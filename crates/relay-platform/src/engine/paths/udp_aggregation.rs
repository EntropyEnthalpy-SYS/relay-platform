//! Authenticated transport for one edge of one approved path.
use super::{Identity, Segment};
use crate::chain::udp::{Plan, Report, Sample};
use crate::engine::*;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, ServerConfig, TransportConfig};
use quinn::{Connection, Endpoint};
use std::num::NonZeroU64;
use tokio::time::timeout;
mod link;
mod packets;
mod schedule;
mod session;
pub(in crate::engine) use packets::Budget;

const ALPN: &[u8] = b"relay-udp-agg/1";

fn server(
    identity: &Identity,
    peers: Vec<Vec<u8>>,
    transport: Arc<TransportConfig>,
) -> Result<ServerConfig> {
    let mut tls = (**identity.server(peers)?.config()).clone();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.migration(false).transport_config(transport);
    Ok(config)
}

fn client(
    identity: &Identity,
    peer: Vec<u8>,
    transport: Arc<TransportConfig>,
) -> Result<ClientConfig> {
    let mut tls = (**identity.client(peer)?.config()).clone();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.resumption = tokio_rustls::rustls::client::Resumption::disabled();
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.transport_config(transport);
    Ok(config)
}

#[cfg(test)]
mod tests;

pub(in crate::engine) struct Running {
    pub(in crate::engine) stop: CancellationToken,
    identity: Identity,
    plan: Plan,
    memory: Budget,
    expiry: StdMutex<Instant>,
    samples: StdMutex<Vec<Sample>>,
}

impl Engine {
    pub(crate) async fn udp_report(&self, identity: &Identity) -> Report {
        let mut report = Report {
            public_key: identity.public(),
            ..Default::default()
        };
        for (id, r) in &self.inner.lock().await.rules {
            if let Some(run) = r.udp_paths.lock().unwrap().as_ref()
                && !run.stop.is_cancelled()
            {
                report
                    .entries
                    .insert(id.clone(), run.samples.lock().unwrap().clone());
            }
        }
        report
    }

    pub(crate) async fn set_udp_paths(&self, identity: &Identity, plans: &[Plan], sent: Instant) {
        let inner = self.inner.lock().await;
        for (id, r) in &inner.rules {
            let mut active = r.udp_paths.lock().unwrap();
            let plan = plans.iter().find(|p| p.route.rule_id == *id);
            let deadline = sent + Duration::from_secs(90);
            if let (Some(run), Some(p)) = (&*active, plan)
                && !run.stop.is_cancelled()
                && run.plan == *p
                && run.identity.public() == identity.public()
            {
                *run.expiry.lock().unwrap() = deadline;
                continue;
            }
            if let Some(old) = active.take() {
                old.stop.cancel();
            }
            let Some(p) = plan else {
                continue;
            };
            if !valid(r, p) || deadline <= Instant::now() {
                tracing::warn!(rule=%id,"refusing stale or invalid UDP path");
                continue;
            }
            let samples = p
                .route
                .segments
                .iter()
                .map(|s| Sample {
                    path: s.path.clone(),
                    ..Default::default()
                })
                .collect();
            *active = Some(Arc::new(Running {
                stop: r.cancel.child_token(),
                identity: identity.clone(),
                plan: p.clone(),
                memory: self.udp_memory.clone(),
                expiry: StdMutex::new(deadline),
                samples: StdMutex::new(samples),
            }));
            for l in inner.listeners.values().filter(|l| l.rule_id == *id) {
                l.update.send_modify(|_| {});
            }
        }
    }
}

fn valid(r: &RuntimeRule, p: &Plan) -> bool {
    let segments = &p.route.segments;
    let Some(first) = segments.first() else {
        return false;
    };
    r.spec.protocol == Protocol::Udp
        && r.spec.enabled
        && !r.spec.targets.is_empty()
        && r.spec
            .targets
            .iter()
            .all(|t| t.paused && t.paused_until_ms.is_none() && !t.draining)
        && (1..=50).contains(&p.reorder_ms)
        && p.digest.len() == 64
        && segments.len() <= crate::chain::paths::MAX_PATHS
        && crate::chain::paths::rule_hash(&r.spec).is_ok_and(|h| h == p.route.rule_hash)
        && p.limits.len() == segments.len()
        && segments.iter().zip(&p.limits).all(|(s, l)| {
            s.path == l.id
                && s.path.len() == 64
                && (s.position == 0) == (first.position == 0)
                && (s.remaining == 0) == (first.remaining == 0)
                && (s.position == 0) == s.predecessor.is_none()
                && (s.remaining == 0) == s.successor.is_none()
                && s.predecessor
                    .iter()
                    .chain(&s.successor)
                    .all(|key| key.len() == 44)
                && (s.position as usize + s.remaining as usize) <= crate::chain::MAX_LAYERS
                && r.spec
                    .targets
                    .get(s.target)
                    .is_some_and(|t| t.via.is_some() == s.successor.is_some())
        })
}

struct Hub {
    run: Arc<Running>,
    rule: Arc<RuntimeRule>,
    meter: Meter,
    stats: Arc<Counters>,
    links: StdMutex<Vec<Option<Connection>>>,
    lanes: StdMutex<Vec<schedule::Lane>>,
    senders: Vec<mpsc::Sender<session::Outbound>>,
    sessions: StdMutex<HashMap<u128, session::Inbox>>,
    tasks: TaskTracker,
    cancel: CancellationToken,
}

impl Running {
    pub(in crate::engine) async fn serve(
        self: &Arc<Self>,
        rule: Arc<RuntimeRule>,
        listener: Arc<UdpSocket>,
        meter: Meter,
        stats: Arc<Counters>,
    ) -> Result<()> {
        let entry = self.plan.route.segments[0].position == 0;
        let lanes = self
            .plan
            .limits
            .iter()
            .map(|l| {
                schedule::Lane::new(
                    std::time::Instant::now(),
                    if entry { l.up } else { l.down },
                    NonZeroU64::new(12_500_000).unwrap(),
                )
            })
            .collect();
        let (senders, receivers): (Vec<_>, Vec<_>) = self
            .plan
            .limits
            .iter()
            .map(|_| mpsc::channel(UDP_QUEUE))
            .unzip();
        let hub = Arc::new(Hub {
            run: self.clone(),
            rule,
            meter,
            stats,
            links: StdMutex::new(vec![None; self.plan.limits.len()]),
            lanes: StdMutex::new(lanes),
            senders,
            sessions: Default::default(),
            tasks: TaskTracker::new(),
            cancel: self.stop.child_token(),
        });
        let _guard = hub.cancel.clone().drop_guard();
        if entry || self.plan.route.segments[0].remaining == 0 {
            for (i, rx) in receivers.into_iter().enumerate() {
                hub.spawn(hub.clone().send_lane(i, entry, rx));
            }
        }
        let expire = async {
            loop {
                let deadline = *self.expiry.lock().unwrap();
                if deadline <= Instant::now()
                    || hub.rule.spec.expires_at_ms.is_some_and(|t| t <= now_ms())
                {
                    break;
                }
                sleep_until(deadline.min(Instant::now() + Duration::from_secs(1))).await;
            }
        };
        tokio::select! {
            _=expire=>Ok(()),
            result=async {if entry {hub.clone().entry(listener).await} else {hub.clone().accept(listener).await}}=>result,
        }
    }
}

impl Hub {
    fn spawn(&self, future: impl Future<Output = Result<()>> + Send + 'static) {
        let stop = self.cancel.clone();
        self.tasks.spawn(async move {
            tokio::select!{biased;_=stop.cancelled()=>{},result=future=>if let Err(error)=result{tracing::debug!(%error,"UDP path task stopped");}}
        });
    }

    fn drop_packet(&self) {
        self.stats.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
    }

    async fn destination(&self, s: &Segment) -> Result<SocketAddr> {
        let target = &self.rule.spec.targets[s.target].address;
        let mut addresses = resolve_destination(&self.rule, target).await?;
        if s.successor.is_none() {
            for listener in &self.run.plan.route.listeners {
                if listener.rsplit(':').next() == target.rsplit(':').next() {
                    let denied = self.rule.resolver.resolve(listener).await?;
                    addresses.retain(|a| !denied.contains(a));
                }
            }
        }
        addresses
            .into_iter()
            .next()
            .context("no approved UDP path destination")
    }
    fn reserve(&self, addr: SocketAddr) -> Result<LoopGuard> {
        self.rule.routes.reserve(
            ListenerKey {
                address: self.rule.spec.listen,
                tcp: false,
            },
            addr,
        )
    }
}
