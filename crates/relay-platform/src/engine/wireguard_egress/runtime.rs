use super::super::{CountGuard, Engine, Limits, ListenerKey, Pace, Reason, UserLimit, user_key};
use super::*;
use crate::{
    model::{Rule, now_ms},
    wireguard::egress::{Grant, LEASE_SECONDS, UdpStatus, valid_public},
};
use anyhow::{Context, Result, ensure};
use boringtun::noise::{Packet, handshake::parse_handshake_anon, rate_limiter::RateLimiter};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use tokio::{
    net::UdpSocket,
    sync::{Semaphore, mpsc, watch},
    task::{JoinHandle, JoinSet},
    time::{Instant as Clock, sleep_until},
};

mod flow;
mod transport;
use transport::Transport;

const POOL: usize = 256 << 20;
// 64 queued packets, bounded stack output batches, application I/O and task state.
// TCP rings acquire additional permits from the same pool, including during copies.
const BASE: u32 = 192 << 10;
type Queued = (Vec<u8>, Option<tokio::sync::OwnedSemaphorePermit>);

struct Running {
    grant: Grant,
    renew: watch::Sender<Clock>,
    task: JoinHandle<Result<()>>,
}

#[derive(Default)]
struct Counts {
    refused: AtomicU64,
    full: AtomicU64,
    queue_drops: AtomicU64,
}

pub(crate) struct Exit {
    engine: Arc<Engine>,
    running: Option<Running>,
    counts: Arc<Counts>,
    pool: Arc<Semaphore>,
}

impl Exit {
    pub(crate) fn new(engine: Arc<Engine>) -> Result<Self> {
        if engine.store.metadata("agent_wg_meters")?.is_some() {
            engine.store.exit_meters(&[])?;
        }
        Ok(Self {
            engine,
            running: None,
            counts: Arc::default(),
            pool: Arc::new(Semaphore::new(POOL)),
        })
    }

    pub(crate) fn status(&self) -> UdpStatus {
        let active = self
            .running
            .as_ref()
            .filter(|r| !r.task.is_finished() && *r.renew.borrow() > Clock::now());
        UdpStatus {
            awg_basic: true,
            applied: active.map(|r| r.grant.revision),
            refused: self.counts.refused.load(Ordering::Relaxed),
            memory_refused: self.counts.full.load(Ordering::Relaxed),
            queue_drops: self.counts.queue_drops.load(Ordering::Relaxed),
            reserved_bytes: (POOL - self.pool.available_permits()) as u64,
            error: (self.running.is_some() && active.is_none()).then(|| "exit stopped".into()),
        }
    }

    pub(crate) async fn stop(&mut self) -> Result<()> {
        if let Some(r) = self.running.take() {
            drop(r.renew);
            if !matches!(r.task.await, Ok(Ok(()))) {
                tracing::warn!("WireGuard exit worker stopped");
            }
            self.engine.meter.release().await?;
            self.engine.store.exit_meters(&[])?;
        }
        Ok(())
    }

    pub(crate) async fn retire_changed(&mut self, next: Option<&Grant>) -> Result<()> {
        if let Some(r) = &self.running
            && (Some(&r.grant) != next || r.task.is_finished() || *r.renew.borrow() <= Clock::now())
        {
            self.stop().await?;
        }
        Ok(())
    }

    pub(crate) async fn apply(
        &mut self,
        grant: &Grant,
        key: StaticSecret,
        sent: Clock,
        controller: &str,
    ) -> Result<()> {
        let until = sent + Duration::from_secs(LEASE_SECONDS);
        ensure!(
            until > Clock::now() && self.engine.revision().await == grant.config_revision,
            "stale exit lease"
        );
        let firewall = self.engine.firewall();
        ensure!(
            firewall.applied_hash().as_ref() == Some(&grant.firewall_hash)
                && firewall.error().is_none(),
            "exit firewall not ready"
        );
        if let Some(r) = &self.running {
            ensure!(
                r.grant == *grant && *r.renew.borrow() > Clock::now(),
                "stale exit worker"
            );
            r.renew.send(until)?;
            return Ok(());
        }
        let settings = &grant.settings;
        ensure!(
            (1280..=1420).contains(&settings.mtu)
                && settings.udp_port != 0
                && (1..=64).contains(&grant.peers.len()),
            "invalid exit settings"
        );
        let panel: HashSet<_> =
            tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host(controller))
                .await??
                .map(|a| a.ip().to_canonical())
                .collect();
        ensure!(
            !panel.is_empty() && !panel.contains(&settings.endpoint),
            "exit overlaps controller"
        );
        let endpoint = std::net::SocketAddr::new(
            if settings.endpoint.is_ipv4() {
                "0.0.0.0".parse()?
            } else {
                "::".parse()?
            },
            settings.udp_port,
        );
        let standard = Transport::bind(endpoint, false).await?;
        let awg = if let Some(port) = settings.awg_port {
            ensure!(port != 0 && port != endpoint.port(), "invalid AWG port");
            Some(Transport::bind(SocketAddr::new(endpoint.ip(), port), true).await?)
        } else {
            None
        };
        let local = local_ips()?;
        let mut seen = HashSet::new();
        let mut keys = HashMap::new();
        let mut peers = vec![];
        let public = PublicKey::from(&key);
        let limiter = Arc::new(RateLimiter::new(&public, 10));
        for (index, spec) in grant.peers.iter().enumerate() {
            let rule = &spec.rule;
            ensure!(
                rule.enabled
                    && rule.id.starts_with("wge_")
                    && restricted::carries_all(&rule.deny_destinations)
                    && valid_public(&spec.public_key),
                "invalid exit identity"
            );
            let bytes: [u8; 32] = STANDARD
                .decode(&spec.public_key)?
                .try_into()
                .ok()
                .context("invalid peer")?;
            let addresses = [spec.ipv4.into(), spec.ipv6.into()];
            ensure!(
                keys.insert(bytes, index).is_none() && addresses.iter().all(|a| seen.insert(*a)),
                "duplicate peer"
            );
            let mut blocked = local.clone();
            blocked.extend(&panel);
            blocked.insert(settings.endpoint);
            let policy = DestinationPolicy::parse_with_ports(
                &rule.allow_destinations,
                &rule.deny_destinations,
                &rule.allow_destination_ports,
                &rule.deny_destination_ports,
            )?;
            let access = Arc::new(Access {
                engine: self.engine.clone(),
                rule: rule.clone(),
                id: rule.id.as_str().into(),
                user: self.engine.user_limits.get(&rule.tenant_id, &rule.owner_id),
                rate: Limits::new(Pace::lanes(
                    rule.rate_bytes_per_sec,
                    rule.rate_limits.as_ref(),
                )),
                active: Arc::default(),
                counts: self.counts.clone(),
                peer: Peer {
                    addresses,
                    local: blocked,
                    policy,
                },
                mtu: settings.mtu as usize,
                ipv6: settings.ipv6,
            });
            peers.push((access, bytes));
        }
        ensure!(until > Clock::now(), "expired exit lease");
        self.engine.store.exit_meters(&grant.peers)?;
        let (renew, mut deadline) = watch::channel(until);
        let pool = self.pool.clone();
        let task = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            let mut alternate_tasks = JoinSet::new();
            // Session keys, receiver indices, replay windows and return addresses
            // belong to one port. Neither port gets a second policy allowance.
            let service = |socket: Transport| Service {
                peers: peers
                    .iter()
                    .enumerate()
                    .map(|(index, (access, bytes))| Client {
                        access: access.clone(),
                        endpoint: None,
                        tunnel: Tunn::new(
                            key.clone(),
                            (*bytes).into(),
                            None,
                            None,
                            index as u32,
                            Some(limiter.clone()),
                        )
                        .with_message_types(socket.types),
                    })
                    .collect(),
                socket,
                local: local.clone(),
                key: key.clone(),
                public,
                limiter: limiter.clone(),
                keys: keys.clone(),
                pool: pool.clone(),
            };
            let result = {
                let worker = service(standard).run(&mut tasks);
                let alternate = async {
                    match awg {
                        Some(socket) => service(socket).run(&mut alternate_tasks).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::pin!(alternate);
                tokio::pin!(worker);
                loop {
                    let end = *deadline.borrow_and_update();
                    tokio::select! {biased;
                        _ = sleep_until(end) => break Ok(()),
                        changed = deadline.changed() => if changed.is_err() { break Ok(()); },
                        result = &mut worker => break result,
                        result = &mut alternate => break result,
                    }
                }
            };
            tasks.shutdown().await;
            alternate_tasks.shutdown().await;
            result
        });
        self.running = Some(Running {
            grant: grant.clone(),
            renew,
            task,
        });
        Ok(())
    }
}

struct Access {
    engine: Arc<Engine>,
    rule: Rule,
    id: Arc<str>,
    user: Arc<UserLimit>,
    rate: Limits,
    active: Arc<AtomicUsize>,
    counts: Arc<Counts>,
    peer: Peer,
    mtu: usize,
    ipv6: bool,
}

impl Access {
    fn block(&self, from: SocketAddr, reason: Reason, detail: impl FnOnce() -> String) {
        self.counts.refused.fetch_add(1, Ordering::Relaxed);
        self.engine
            .stats
            .blocks
            .record(&self.id, "udp", from.ip(), reason, detail);
    }
    fn allowed(&self, from: SocketAddr, target: SocketAddr) -> bool {
        if let Some(outcome) = self
            .engine
            .firewall
            .load()
            .outbound("", Some(target.ip()), target.port())
            .filter(|o| o.denies())
        {
            self.block(from, Reason::Firewall, || outcome.detail());
            return false;
        }
        !self.rule.expires_at_ms.is_some_and(|t| t <= now_ms())
    }
}

struct Client {
    access: Arc<Access>,
    endpoint: Option<SocketAddr>,
    tunnel: Tunn,
}
struct Service {
    socket: Transport,
    local: HashSet<IpAddr>,
    key: StaticSecret,
    public: PublicKey,
    limiter: Arc<RateLimiter>,
    keys: HashMap<[u8; 32], usize>,
    peers: Vec<Client>,
    pool: Arc<Semaphore>,
}

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct Flow {
    index: usize,
    tcp: bool,
    source: SocketAddr,
    target: SocketAddr,
}

impl Service {
    fn enqueue(
        pool: &Arc<Semaphore>,
        sender: &mpsc::Sender<Queued>,
        bytes: &[u8],
        counts: &Counts,
    ) {
        // One producer per flow. The first 64 slots are already charged to BASE.
        let permit = if sender.max_capacity() - sender.capacity() >= 64 {
            let Ok(permit) = pool.clone().try_acquire_many_owned(1536) else {
                counts.queue_drops.fetch_add(1, Ordering::Relaxed);
                return;
            };
            Some(permit)
        } else {
            None
        };
        if sender.try_send((bytes.to_vec(), permit)).is_err() {
            counts.queue_drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn run(mut self, tasks: &mut JoinSet<Flow>) -> Result<()> {
        let (out, mut replies) = mpsc::channel::<(usize, Vec<u8>)>(1024);
        let mut flows: HashMap<Flow, mpsc::Sender<Queued>> = HashMap::new();
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        let mut wire = vec![0; 65536];
        let mut plain = vec![0; 65536];
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    ensure!(local_ips()? == self.local,"node addresses changed");
                    self.limiter.reset_count();
                    for peer in &mut self.peers {
                        if let Some(addr) = peer.endpoint && let TunnResult::WriteToNetwork(bytes) = peer.tunnel.update_timers(&mut plain) {
                            self.socket.send_to(bytes,addr).await?;
                        }
                    }
                }
                Some(done) = tasks.join_next(), if !tasks.is_empty() => { flows.remove(&done?); }
                Some((index,packet)) = replies.recv() => {
                    let peer = &mut self.peers[index];
                    if let Some(addr) = peer.endpoint && let TunnResult::WriteToNetwork(bytes) = peer.tunnel.encapsulate(&packet,&mut plain) {
                        self.socket.send_to(bytes,addr).await?;
                    }
                }
                received = self.socket.udp.recv_from(&mut wire) => {
                    let (n,from) = received?;
                    if n > 1500 || self.peers[0].access.engine.firewall.load().inbound_refusal(None,from.ip()).is_some() { continue; }
                    let packet = self.socket.frame(&wire[..n]);
                    // Verify the MAC and challenge floods before anonymous X25519 lookup.
                    let index = match self.limiter.verify_with_types(Some(from.ip()),packet,&mut plain,self.socket.types) {
                        Ok(Packet::HandshakeInit(init)) => {
                            let Ok(h) = parse_handshake_anon(&self.key,&self.public,&init) else {continue};
                            let Some(&i) = self.keys.get(&h.peer_static_public) else {continue}; i
                        }
                        Ok(Packet::HandshakeResponse(r)) => (r.receiver_idx >> 8) as usize,
                        Ok(Packet::PacketData(d)) => (d.receiver_idx >> 8) as usize,
                        Ok(Packet::PacketCookieReply(r)) => (r.receiver_idx >> 8) as usize,
                        Err(TunnResult::WriteToNetwork(cookie)) => { self.socket.send_to(cookie,from).await?; continue; }
                        Err(_) => continue,
                    };
                    let Some(peer) = self.peers.get_mut(index) else {continue};
                    let a = &peer.access;
                    if let Some(o) = a.engine.firewall.load().inbound_refusal(a.rule.firewall_inbound_set.as_deref(),from.ip()) {
                        a.block(from,Reason::Firewall,||o.detail()); continue;
                    }
                    if !a.rule.permits(from.ip()) || a.rule.expires_at_ms.is_some_and(|t| t<=now_ms()) { continue; }
                    let bytes = match peer.tunnel.decapsulate(Some(from.ip()),packet,&mut plain) {
                        TunnResult::WriteToTunnelV4(bytes,_) | TunnResult::WriteToTunnelV6(bytes,_) => bytes,
                        TunnResult::WriteToNetwork(bytes) => {
                            if bytes.starts_with(&self.socket.types[1].to_le_bytes()) { peer.endpoint = Some(from); }
                            self.socket.send_to(bytes,from).await?;
                            while let TunnResult::WriteToNetwork(bytes) = peer.tunnel.decapsulate(None,&[],&mut plain) {self.socket.send_to(bytes,from).await?;}
                            continue;
                        }
                        _ => continue,
                    };
                    let Some((tcp,source,target,opens)) = a.peer.inspect(bytes,a.mtu) else {
                        a.block(from,Reason::DestinationDenied,||"invalid exit packet or prohibited destination".into()); continue;
                    };
                    if target.is_ipv6() && !a.ipv6 { continue; }
                    peer.endpoint = Some(from);
                    let key = Flow {index,tcp,source,target};
                    if let Some(sender) = flows.get(&key) {
                        Self::enqueue(&self.pool, sender, bytes, &a.counts);
                        continue;
                    }
                    if !opens || !a.allowed(from,target) {continue;}
                    let Some(count) = CountGuard::acquire(a.active.clone(),a.rule.max_connections as usize,a.engine.stats.clone(),tcp) else {
                        a.block(from,Reason::ConnectionLimit,||"exit connection limit".into()); continue;
                    };
                    let Ok(base) = self.pool.clone().try_acquire_many_owned(BASE) else {
                        a.counts.full.fetch_add(1,Ordering::Relaxed); continue;
                    };
                    let (sender,rx) = mpsc::channel(1024);
                    sender.try_send((bytes.to_vec(), None))?;
                    flows.insert(key,sender);
                    let context = flow::Context::new(key,a.clone(),from,out.clone(),self.pool.clone());
                    tasks.spawn(async move {
                        let _guards = (base,count);
                        if let Err(error) = context.run(rx).await {tracing::debug!(%error,"WireGuard flow closed");}
                        key
                    });
                }
            }
        }
    }
}
