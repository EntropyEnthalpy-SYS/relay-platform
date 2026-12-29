//! A plan only exists in memory. The plain, durable rule has no eligible
//! targets, including on an agent that does not implement this protocol.
use super::*;
use crate::chain::paths::{MAX_PATHS, Plan, Report, Sample, Segment, Status};
use crate::health::paths::Selector;
use tokio_rustls::rustls::pki_types::ServerName;
mod pool;
#[cfg(test)]
mod tests;
use pool::Pool;
mod tls;
pub(crate) use tls::Identity;

#[derive(Clone, Copy, PartialEq)]
enum Purpose {
    Business,
    Probe,
    NewlySelected,
}

pub(super) struct Routing {
    locked: StdMutex<Option<usize>>,
    plan: Plan,
    identity: Identity,
    server: Option<tokio_rustls::TlsAcceptor>,
    selector: Arc<StdMutex<Selector>>,
    status: Arc<StdMutex<Status>>,
    pub(super) stop: CancellationToken,
    pools: HashMap<usize, Arc<Pool>>,
}

pub(super) fn clear(rule: &RuntimeRule) {
    if let Some(old) = rule.paths.lock().unwrap().take() {
        old.stop.cancel();
    }
}

impl Engine {
    pub(crate) async fn path_report(&self, identity: &Identity) -> Report {
        let mut entries = std::collections::BTreeMap::new();
        for (id, rule) in &self.inner.lock().await.rules {
            if let Some(r) = rule.paths.lock().unwrap().as_ref()
                && r.server.is_none()
            {
                entries.insert(id.clone(), r.status.lock().unwrap().clone());
            }
        }
        Report {
            link_test: true,
            lock_supported: true,
            public_key: identity.public(),
            entries,
        }
    }

    pub(crate) async fn set_paths(&self, identity: &Identity, plans: &[Plan]) -> Result<()> {
        let inner = self.inner.lock().await;
        for (id, rule) in &inner.rules {
            let Some(plan) = plans.iter().find(|p| p.rule_id == *id) else {
                clear(rule);
                continue;
            };
            let previous = rule.paths.lock().unwrap().clone();
            let mut plan = plan.clone();
            let locked = plan
                .locked
                .take()
                .map(|id| {
                    plan.segments
                        .iter()
                        .position(|s| s.path == id && s.position == 0)
                        .context("unauthorized route lock")
                })
                .transpose()?;
            if let Some(r) = &previous
                && r.plan == plan
                && r.identity.public() == identity.public()
            {
                *r.locked.lock().unwrap() = locked;
                continue;
            }
            clear(rule);
            if crate::chain::paths::rule_hash(&rule.spec)? != plan.rule_hash {
                tracing::warn!(rule=%id,"path authorization does not match running rule");
                continue;
            }
            ensure!(
                rule.spec.protocol == Protocol::Tcp
                    && rule
                        .spec
                        .targets
                        .iter()
                        .all(|t| t.paused && t.paused_until_ms.is_none() && !t.draining)
                    && (1..=MAX_PATHS).contains(&plan.segments.len()),
                "invalid path rule"
            );
            let entry = plan.segments[0].position == 0;
            for s in &plan.segments {
                ensure!(
                    s.path.len() == 64
                        && (s.position == 0) == entry
                        && (s.position == 0) == s.predecessor.is_none()
                        && (s.remaining == 0) == s.successor.is_none()
                        && usize::from(s.position) + usize::from(s.remaining)
                            <= crate::chain::MAX_LAYERS
                        && rule
                            .spec
                            .targets
                            .get(s.target)
                            .is_some_and(|t| t.via.is_some() == s.successor.is_some()),
                    "invalid path segment"
                );
            }
            // Re-keying a peer must not reset recovery or the cooldown on a
            // healthy alternative. Path IDs bind the immutable route order.
            let prior = previous.filter(|r| {
                r.plan
                    .segments
                    .iter()
                    .map(|s| &s.path)
                    .eq(plan.segments.iter().map(|s| &s.path))
            });
            let mut pools = HashMap::new();
            for segment in &plan.segments {
                if let Some(peer) = &segment.successor
                    && !peer.is_empty()
                {
                    ensure!(
                        plan.segments
                            .iter()
                            .filter(|s| s.target == segment.target)
                            .all(|s| s.successor == segment.successor),
                        "inconsistent path peer"
                    );
                    pools.entry(segment.target).or_insert_with(|| {
                        Arc::new(Pool::new(
                            plan.segments
                                .iter()
                                .filter(|s| s.target == segment.target)
                                .count(),
                        ))
                    });
                }
            }
            let routing = Arc::new(Routing {
                locked: StdMutex::new(locked),
                pools,
                plan: plan.clone(),
                identity: identity.clone(),
                server: if entry {
                    None
                } else {
                    Some(
                        identity.server(
                            plan.segments
                                .iter()
                                .filter_map(|s| s.predecessor.clone())
                                .collect(),
                        )?,
                    )
                },
                selector: prior
                    .as_ref()
                    .map(|p| p.selector.clone())
                    .unwrap_or_else(|| Arc::new(StdMutex::new(Selector::new(plan.segments.len())))),
                status: prior.as_ref().map(|p| p.status.clone()).unwrap_or_default(),
                stop: rule.cancel.child_token(),
            });
            *rule.paths.lock().unwrap() = Some(routing.clone());
            for &index in routing.pools.keys() {
                self.tasks.spawn(routing.clone().fill(
                    rule.clone(),
                    index,
                    self.path_idle.clone(),
                    self.tasks.clone(),
                ));
            }
            if entry {
                self.tasks.spawn(routing.probe(
                    rule.clone(),
                    self.stats.clone(),
                    self.probe_slots.clone(),
                    self.tasks.clone(),
                ));
            }
        }
        Ok(())
    }
}

impl Routing {
    async fn probe(
        self: Arc<Self>,
        rule: Arc<RuntimeRule>,
        stats: Arc<Counters>,
        slots: Arc<Semaphore>,
        tasks: TaskTracker,
    ) {
        let mut next = Instant::now()
            + Duration::from_millis(
                (self.status.lock().unwrap().sampled_ms + 1000 - now_ms()).clamp(0, 1000) as u64,
            );
        let mut newly_selected = None;
        loop {
            tokio::select! {biased; _=self.stop.cancelled()=>return, _=sleep_until(next)=>{}}
            let start = Instant::now();
            next = start + Duration::from_secs(1);
            let deadline = start + Duration::from_millis(900);
            let jobs = self.plan.segments.iter().map(|s| async {
                let attempt = async {
                    let _permit = slots.acquire().await?;
                    stats.active_probes.fetch_add(1, Ordering::Relaxed);
                    let _guard = ProbeGuard(stats.clone());
                    let began = Instant::now();
                    let purpose = if newly_selected.as_ref() == Some(&s.path) {
                        Purpose::NewlySelected
                    } else {
                        Purpose::Probe
                    };
                    let (_, hops_us, _) = self.dial(&rule, s, purpose, None, &tasks).await?;
                    Ok::<_, anyhow::Error>(Sample {
                        total_us: began.elapsed().as_micros() as u64,
                        hops_us,
                    })
                };
                timeout_at(deadline, attempt)
                    .await
                    .ok()
                    .and_then(Result::ok)
            });
            let results = tokio::select! {biased; _=self.stop.cancelled()=>return, samples=futures_util::future::join_all(jobs)=>samples};
            let times: Vec<_> = results
                .iter()
                .map(|s| s.as_ref().map(|v| Duration::from_micros(v.total_us)))
                .collect();
            let mut selector = self.selector.lock().unwrap();
            selector.observe(start, &times);
            let lock = *self.locked.lock().unwrap();
            let locked = lock.map(|i| self.plan.segments[i].path.clone());
            let active = selector
                .route(start, lock)
                .map(|i| self.plan.segments[i].path.clone());
            let mut status = self.status.lock().unwrap();
            newly_selected = if status.active != active {
                active.clone()
            } else {
                None
            };
            status.sampled_ms = now_ms();
            status.recommended = selector
                .selected(start)
                .map(|i| self.plan.segments[i].path.clone());
            status.samples = self
                .plan
                .segments
                .iter()
                .map(|s| s.path.clone())
                .zip(results)
                .collect();
            if status.active != active || status.changed_ms == 0 || status.locked != locked {
                status.reason = match (&status.active, &active) {
                    _ if status.locked != locked && locked.is_some() => "locked",
                    _ if status.locked != locked => "automatic",
                    (_, None) => "unavailable",
                    (None, Some(_)) => "healthy",
                    (Some(old), Some(_)) if status.samples[old].is_none() => "failure",
                    _ => "improvement",
                }
                .into();
                status.changed_ms = status.sampled_ms;
                status.active = active;
                status.locked = locked;
                let change = crate::chain::paths::Change {
                    at: status.sampled_ms,
                    active: status.active.clone(),
                    reason: status.reason.clone(),
                };
                if status.changes.len() == 8 {
                    status.changes.pop_front();
                }
                status.changes.push_back(change);
            }
            let at = status.sampled_ms;
            if status
                .trend
                .back()
                .is_none_or(|w| w.rounds >= 10 || at.saturating_sub(w.at) >= 12_000)
            {
                if status.trend.len() == 12 {
                    status.trend.pop_front();
                }
                status.trend.push_back(crate::chain::paths::Window {
                    at,
                    ..Default::default()
                });
            }
            let available = status.active.is_some();
            let latency = status
                .active
                .as_ref()
                .and_then(|id| status.samples[id].as_ref())
                .map(|s| s.total_us);
            let window = status.trend.back_mut().unwrap();
            window.rounds += 1;
            window.available += u8::from(available);
            if let Some(us) = latency {
                window.successes += 1;
                window.sum_us += us;
            }
        }
    }

    pub(super) async fn connect(
        &self,
        rule: &RuntimeRule,
        client: BoxStream,
        session: &Live,
        tasks: &TaskTracker,
    ) -> Result<Option<(BoxStream, BoxStream)>> {
        let setup = Duration::from_millis(rule.spec.connect_timeout_ms);
        let (mut client, segment, purpose) = if let Some(server) = &self.server {
            let mut stream = tokio::time::timeout(setup, server.accept(client)).await??;
            let mut header = [0u8; 68];
            // Expiring an unused TLS socket without close_notify is normal
            // only before the first header byte. Never accept a partial frame.
            match tokio::time::timeout(pool::IDLE + setup, stream.read(&mut header[..1])).await? {
                Ok(0) => return Ok(None),
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(e.into()),
                Ok(_) => (),
            }
            tokio::time::timeout(setup, stream.read_exact(&mut header[1..])).await??;
            ensure!(rule.accepts(session.client()), "path admission expired");
            let peer = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .context("missing path identity")?;
            ensure!(header[0] == 2, "unknown path protocol");
            let purpose = match header[1] {
                0 => Purpose::Business,
                1 => Purpose::Probe,
                2 => Purpose::NewlySelected,
                _ => bail!("unknown path purpose"),
            };
            let segment = self
                .plan
                .segments
                .iter()
                .find(|s| {
                    s.path.as_bytes() == &header[4..]
                        && s.position == header[2]
                        && s.remaining == header[3]
                        && s.predecessor.as_deref() == Some(peer.as_ref())
                })
                .context("unapproved path")?;
            (Box::new(stream) as BoxStream, segment, purpose)
        } else {
            let index = self
                .selector
                .lock()
                .unwrap()
                .route(Instant::now(), *self.locked.lock().unwrap())
                .context("no healthy path")?;
            (client, &self.plan.segments[index], Purpose::Business)
        };
        let deadline = Instant::now() + setup;
        let (target, hops, warm) = timeout_at(
            deadline,
            self.dial(rule, segment, purpose, Some(session), tasks),
        )
        .await??;
        if self.server.is_some() {
            let mut reply = Vec::with_capacity(1 + hops.len() * 8);
            reply.push(u8::from(warm));
            for elapsed in hops {
                reply.extend(elapsed.to_be_bytes());
            }
            timeout_at(deadline, client.write_all(&reply)).await??;
            timeout_at(deadline, client.flush()).await??;
        } else {
            tracing::debug!(warm, "whole path connected");
        }
        Ok((purpose == Purpose::Business).then_some((client, target)))
    }

    async fn dial(
        &self,
        rule: &RuntimeRule,
        s: &Segment,
        purpose: Purpose,
        session: Option<&Live>,
        tasks: &TaskTracker,
    ) -> Result<(BoxStream, Vec<u64>, bool)> {
        let began = Instant::now();
        ensure!(
            !self.stop.is_cancelled() && rule.spec.expires_at_ms.is_none_or(|t| t > now_ms()),
            "path authorization expired"
        );
        let guard = rule.target_guard(s.target).context("path at capacity")?;
        let target = &rule.spec.targets[s.target];
        if s.successor.as_ref().is_some_and(Vec::is_empty) {
            bail!("no verified path successor")
        }
        let mut addresses = resolve_destination(rule, &target.address).await?;
        if s.remaining == 0 {
            for listener in &self.plan.listeners {
                if listener.rsplit(':').next() == target.address.rsplit(':').next() {
                    let blocked = rule.resolver.resolve(listener).await?;
                    addresses.retain(|a| !blocked.contains(a));
                }
            }
        }
        let inlet = ListenerKey {
            address: rule.spec.listen,
            tcp: true,
        };
        let idle = self.pools.get(&s.target).and_then(|p| {
            if purpose == Purpose::NewlySelected {
                p.selected();
            }
            p.take(purpose != Purpose::Business, &addresses)
        });
        let warm = idle.is_some();
        let (stream, address) = match idle {
            Some((stream, address)) => (
                transport::hold(stream, rule.routes.reserve(inlet, address)?),
                address,
            ),
            None => self.open(rule, s, addresses, inlet, tasks).await?,
        };
        if let Some(session) = session {
            session.set_target(s.target, target, Some(address));
        }
        let mut stream = transport::hold(stream, guard);
        if s.remaining == 0 {
            return Ok((stream, vec![began.elapsed().as_micros() as u64], true));
        }
        let mut hops = vec![0];
        let mut header = [0u8; 68];
        header[..4].copy_from_slice(&[2, purpose as u8, s.position + 1, s.remaining - 1]);
        header[4..].copy_from_slice(s.path.as_bytes());
        stream.write_all(&header).await?;
        stream.flush().await?;
        let downstream_warm = stream.read_u8().await? == 1;
        for _ in 0..s.remaining {
            hops.push(stream.read_u64().await?);
        }
        // A warm checkout takes microseconds. Attribute the round trip of
        // the receipt to this edge, excluding time spent further downstream.
        hops[0] = hops
            .iter()
            .skip(1)
            .fold(began.elapsed().as_micros() as u64, |t, hop| {
                t.saturating_sub(*hop)
            });
        Ok((stream, hops, warm && downstream_warm))
    }

    async fn open(
        &self,
        rule: &RuntimeRule,
        s: &Segment,
        addresses: Vec<SocketAddr>,
        inlet: ListenerKey,
        tasks: &TaskTracker,
    ) -> Result<(BoxStream, SocketAddr)> {
        for address in addresses {
            if let Ok((stream, route)) =
                open_tcp_target(rule, s.target, address, inlet, None, tasks).await
            {
                let stream = transport::hold(stream, route);
                let stream: BoxStream = match &s.successor {
                    Some(peer) => Box::new(
                        self.identity
                            .client(peer.clone())?
                            .connect(ServerName::try_from("relay.invalid")?, stream)
                            .await?,
                    ),
                    None => stream,
                };
                return Ok((stream, address));
            }
        }
        bail!("path destination unavailable")
    }
}
