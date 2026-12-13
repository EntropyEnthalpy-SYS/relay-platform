//! One owner per authorized successor, never shared between rule generations.
use super::*;

pub(super) const IDLE: Duration = Duration::from_secs(20);
const MAX_DEPTH: usize = 64;

struct Idle {
    stream: BoxStream,
    address: SocketAddr,
    expires: Instant,
    _slot: tokio::sync::OwnedSemaphorePermit,
}

struct Demand {
    recent: VecDeque<Instant>,
    depth: usize,
    decay: Instant,
}

impl Demand {
    fn update(&mut self, now: Instant, business: bool) -> usize {
        if now >= self.decay {
            self.depth = (self.depth / 2).max(2);
            self.decay = now + Duration::from_secs(10);
        }
        if business {
            while self
                .recent
                .front()
                .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(1))
            {
                self.recent.pop_front();
            }
            if self.recent.len() == MAX_DEPTH {
                self.recent.pop_front();
            }
            self.recent.push_back(now);
            let desired = (self.recent.len() * 2).next_power_of_two().min(MAX_DEPTH);
            if desired >= self.depth {
                self.depth = desired;
                self.decay = now + IDLE;
            }
        }
        self.depth
    }
}

pub(super) struct Pool {
    demand: StdMutex<Demand>,
    business: StdMutex<VecDeque<Idle>>,
    probes: StdMutex<VecDeque<Idle>>,
    reserve: usize,
    taken: tokio::sync::Notify,
}

impl Pool {
    pub(super) fn selected(&self) {
        let mut demand = self.demand.lock().unwrap();
        demand.depth = MAX_DEPTH;
        demand.decay = Instant::now() + IDLE;
        self.taken.notify_one();
    }

    pub(super) fn new(paths: usize) -> Self {
        Self {
            demand: StdMutex::new(Demand {
                recent: VecDeque::new(),
                depth: 2,
                decay: Instant::now() + IDLE,
            }),
            business: Default::default(),
            probes: Default::default(),
            reserve: paths * 2,
            taken: Default::default(),
        }
    }

    pub(super) fn take(
        &self,
        probe: bool,
        addresses: &[SocketAddr],
    ) -> Option<(BoxStream, SocketAddr)> {
        let queue = if probe {
            &self.probes
        } else {
            self.demand.lock().unwrap().update(Instant::now(), true);
            &self.business
        };
        let mut ready = queue.lock().unwrap();
        self.taken.notify_one();
        while let Some(mut idle) = ready.pop_front() {
            // No application bytes are legal before we send the path header.
            if Instant::now() < idle.expires
                && addresses.contains(&idle.address)
                && idle.stream.read(&mut [0]).now_or_never().is_none()
            {
                return Some((idle.stream, idle.address));
            }
        }
        None
    }
}

impl Routing {
    pub(super) async fn fill(
        self: Arc<Self>,
        rule: Arc<RuntimeRule>,
        index: usize,
        slots: Arc<Semaphore>,
        tasks: TaskTracker,
    ) {
        let pool = &self.pools[&index];
        let segment = self
            .plan
            .segments
            .iter()
            .find(|s| s.target == index)
            .unwrap();
        let inlet = ListenerKey {
            address: rule.spec.listen,
            tcp: true,
        };
        let open = |slot| async {
            let addresses = resolve_destination(&rule, &rule.spec.targets[index].address).await?;
            let (stream, address) = self.open(&rule, segment, addresses, inlet, &tasks).await?;
            Ok::<_, anyhow::Error>(Idle {
                stream,
                address,
                // Spread renewal of a newly selected path over four seconds.
                expires: Instant::now() + IDLE
                    - Duration::from_millis(rand::Rng::gen_range(&mut rand::thread_rng(), 0..4000)),
                _slot: slot,
            })
        };
        let mut pending = FuturesUnordered::new();
        let mut retry = Instant::now();
        loop {
            if rule.spec.expires_at_ms.is_some_and(|t| t <= now_ms()) {
                pool.business.lock().unwrap().clear();
                pool.probes.lock().unwrap().clear();
                return;
            }
            let depth = pool.demand.lock().unwrap().update(Instant::now(), false);
            let missing = |queue: &StdMutex<VecDeque<Idle>>, limit| {
                let mut q = queue.lock().unwrap();
                let now = Instant::now();
                q.retain(|i| now < i.expires);
                let excess = q.len().saturating_sub(limit);
                q.drain(..excess);
                limit - q.len()
            };
            let need = missing(&pool.probes, pool.reserve) + missing(&pool.business, depth);
            while pending.len() < need.min(16) && Instant::now() >= retry {
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    break;
                };
                pending.push(tokio::time::timeout(
                    Duration::from_millis(rule.spec.connect_timeout_ms),
                    open(slot),
                ));
            }
            tokio::select! {
                biased;
                _ = self.stop.cancelled() => return,
                Some(result) = pending.next(), if !pending.is_empty() => {
                    if let Ok(Ok(idle)) = result {
                        let mut probes = pool.probes.lock().unwrap();
                        if probes.len() < pool.reserve {
                            probes.push_back(idle);
                        } else {
                            pool.business.lock().unwrap().push_back(idle);
                        }
                    } else {
                        retry = Instant::now() + Duration::from_millis(500);
                    }
                }
                _ = pool.taken.notified() => (),
                _ = sleep(Duration::from_millis(500)) => (),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_grows_but_probes_do_not_keep_idle_capacity() {
        let pool = Pool::new(3);
        let mut demand = pool.demand.lock().unwrap();
        let now = Instant::now();
        for _ in 0..100 {
            demand.update(now, true);
        }
        assert_eq!(demand.depth, 64);
        for t in 1..=60 {
            demand.update(now + Duration::from_secs(t), false);
        }
        assert_eq!(demand.depth, 2);
    }
}
