use crate::{
    connections::{self, Live, Reason},
    datagram, destination_acl,
    health::{self, HealthSet, Observation},
    http_connect, http2_connect,
    metrics::{MeterStats, Timing},
    model::*,
    multipath,
    network::{self, TargetResolver},
    proxy::{self, ConnectionInfo},
    routing::{Endpoint as ListenerKey, LoopGuard, Routes, Topology, local_ips},
    shadowsocks, socks5,
    store::{Admission, AdmissionDecision, MeterFlush, Store},
    transport::{self, BoxStream, PreparedTls},
    websocket,
};
use anyhow::{Context, Result, bail, ensure};
use futures_util::{FutureExt, StreamExt, stream::FuturesUnordered};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex as StdMutex, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{Mutex, Semaphore, mpsc, oneshot, watch},
    task::JoinHandle,
    time::{Instant, sleep, sleep_until, timeout_at},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

mod gateway_front;
mod paths;
pub(crate) use paths::Identity as PathIdentity;
mod rate;
mod ssh;
mod uot;
use rate::{Limiter, Limits, Pace};

const BUFFER_SIZE: usize = 64 * 1024;
/// TCP copy buffers start here and double, up to BUFFER_SIZE, whenever a read
/// fills them, so idle connections stay small and bulk transfers reach full size.
const MIN_STREAM_BUFFER: usize = 4 * 1024;
/// A UDP session holds up to this many datagrams and bytes from its listener,
/// so a burst or a short scheduling pause does not drop datagrams. One that
/// waited longer than UDP_QUEUE_DELAY is dropped when taken, so a throttled
/// session does not build up seconds of delay.
const UDP_QUEUE: usize = 256;
const UDP_QUEUE_BYTES: usize = 256 * 1024;
const UDP_QUEUE_DELAY: Duration = Duration::from_millis(50);

#[derive(Default)]
struct Counters {
    ssh: StdMutex<ssh::Budget>,
    mptcp: Arc<crate::mptcp::Tracker>,
    multipath: Arc<multipath::Counters>,
    active_probes: AtomicU64,
    active_tcp: AtomicU64,
    active_http2_streams: AtomicU64,
    active_udp: AtomicU64,
    accepted_tcp: AtomicU64,
    rejected_connections: AtomicU64,
    failed_connections: AtomicU64,
    dropped_datagrams: AtomicU64,
    forwarded_upload_bytes: AtomicU64,
    forwarded_download_bytes: AtomicU64,
    prewarmed_connections: AtomicU64,
    /// Connection outcomes by rule, target index (`None` for the inbound
    /// side) and configured target address.
    hops: StdMutex<HopCounters>,
    /// Open sessions of every rule, for the controller's snapshots.
    sessions: Arc<connections::Registry>,
    /// Refused connections, UDP sessions and datagrams.
    blocks: connections::Blocks,
}
type HopCounters = HashMap<(String, Option<usize>, String), ConnectionCounts>;
/// Why a connection could not be set up, as counted per hop.
#[derive(Clone, Copy, Debug)]
enum SetupFailure {
    Timeout,
    Refused,
    Dns,
    Closed,
    Other,
}
impl SetupFailure {
    fn of(error: &anyhow::Error) -> Self {
        for cause in error.chain() {
            if cause.is::<tokio::time::error::Elapsed>() {
                return Self::Timeout;
            }
            if let Some(error) = cause.downcast_ref::<io::Error>() {
                return match error.kind() {
                    io::ErrorKind::TimedOut => Self::Timeout,
                    io::ErrorKind::ConnectionRefused => Self::Refused,
                    io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::NotConnected => Self::Closed,
                    _ => Self::Other,
                };
            }
        }
        Self::Other
    }
}
impl Counters {
    fn record_hop(
        &self,
        rule: &str,
        target: Option<(usize, &str)>,
        outcome: std::result::Result<Duration, SetupFailure>,
    ) {
        let key = (
            rule.to_owned(),
            target.map(|(index, _)| index),
            target.map_or_else(String::new, |(_, address)| address.to_owned()),
        );
        let mut hops = self.hops.lock().unwrap();
        let counts = hops.entry(key).or_default();
        counts.attempts += 1;
        match outcome {
            Ok(took) => {
                counts.connected += 1;
                counts.connect_us += took.as_micros().min(u128::from(u64::MAX)) as u64;
            }
            Err(SetupFailure::Timeout) => counts.timeout += 1,
            Err(SetupFailure::Refused) => counts.refused += 1,
            Err(SetupFailure::Dns) => counts.dns += 1,
            Err(SetupFailure::Closed) => counts.closed += 1,
            Err(SetupFailure::Other) => counts.other += 1,
        }
    }
    /// Records why the meter admitted nothing for a session of `rule`.
    fn meter_refused(&self, rule: &RuntimeRule, protocol: &'static str, source: std::net::IpAddr) {
        let spec = &rule.spec;
        let reason = if spec.expires_at_ms.is_some_and(|expiry| expiry <= now_ms()) {
            Reason::Expired
        } else if !spec.budget_ids.is_empty() {
            Reason::Budget
        } else if spec.quota_bytes.is_some() {
            Reason::Quota
        } else {
            Reason::Inactive
        };
        let quota = spec.quota_bytes.unwrap_or_default();
        self.blocks
            .record(&rule.key, protocol, source, reason, || match reason {
                Reason::Expired => "the rule expired".into(),
                Reason::Budget => "shared budget refused or not granted in time".into(),
                Reason::Quota => format!("quota of {quota} bytes used up"),
                _ => "the meter admits nothing: the rule is not active here".into(),
            });
    }
    /// Records a proxy client's destination that the rule refused, when
    /// `error` is such a refusal.
    fn destination_refused(&self, rule: &RuntimeRule, session: &Live, error: &anyhow::Error) {
        if let Some(denied) = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<FirewallDenied>())
        {
            self.blocks.record(
                &rule.key,
                session.protocol(),
                session.client().ip(),
                Reason::Firewall,
                || denied.0.clone(),
            );
        } else if let Some(denied) = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<DestinationDenied>())
        {
            self.blocks.record(
                &rule.key,
                session.protocol(),
                session.client().ip(),
                Reason::DestinationDenied,
                || denied.0.clone(),
            );
        }
    }
    fn snapshot(&self) -> EngineStats {
        EngineStats {
            protocol_gateway: None,
            mptcp: self.mptcp.snapshot(),
            budget_recovery: None,
            mptcp_paths: None,
            authoritative_dns: None,
            wireguard: None,
            reverse_tunnel: None,
            rate_limits: None,
            speed_test: None,
            live_connections: None,
            egress_proxy: None,
            ssh_inbound: None,
            path_routing_v1: None,
            #[cfg(any(test, feature = "test-udp-aggregation"))]
            udp_aggregation_v1: None,
            firewall: None,
            multipath: Some(self.multipath.snapshot()),
            meter: None,
            active_probes: self.active_probes.load(Ordering::Relaxed),
            target_health: vec![],
            system: None,
            active_tcp: self.active_tcp.load(Ordering::Relaxed),
            active_http2_streams: self.active_http2_streams.load(Ordering::Relaxed),
            active_udp: self.active_udp.load(Ordering::Relaxed),
            accepted_tcp: self.accepted_tcp.load(Ordering::Relaxed),
            rejected_connections: self.rejected_connections.load(Ordering::Relaxed),
            failed_connections: self.failed_connections.load(Ordering::Relaxed),
            dropped_datagrams: self.dropped_datagrams.load(Ordering::Relaxed),
            forwarded_upload_bytes: self.forwarded_upload_bytes.load(Ordering::Relaxed),
            forwarded_download_bytes: self.forwarded_download_bytes.load(Ordering::Relaxed),
            prewarmed_connections: self.prewarmed_connections.load(Ordering::Relaxed),
            user_rates: vec![],
            connections: self
                .hops
                .lock()
                .unwrap()
                .iter()
                .map(
                    |((rule_id, target_index, target_address), counts)| ConnectionReport {
                        rule_id: rule_id.clone(),
                        target_index: *target_index,
                        target_address: target_address.clone(),
                        counts: *counts,
                    },
                )
                .collect(),
        }
    }
}

/// A proxy client's destination outside the rule's destination rules, or
/// not a public address.
#[derive(Debug)]
struct DestinationDenied(String);
impl std::fmt::Display for DestinationDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for DestinationDenied {}
/// A destination the server's outbound firewall rule set refuses; the text
/// names the layer, the set and its rule or default action.
#[derive(Debug)]
pub(crate) struct FirewallDenied(pub(crate) String);
impl std::fmt::Display for FirewallDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for FirewallDenied {}
/// A proxy handshake that failed: authentication or anything else. The
/// protocol modules' messages name no credentials and no payload.
fn handshake_refusal(error: &anyhow::Error) -> (Reason, String) {
    let text = format!("{error:#}");
    let reason = if text.contains("authentication failed") || text.contains("failed authentication")
    {
        Reason::AuthFailed
    } else {
        Reason::HandshakeFailed
    };
    (reason, text)
}

struct MeterMessage {
    request: Option<Admission>,
    response: oneshot::Sender<Result<AdmissionDecision>>,
}
#[derive(Default)]
struct MeterCounters {
    batches: Timing,
    requests: AtomicU64,
    failures: AtomicU64,
    waits: Timing,
    waiting: AtomicU64,
    timeouts: AtomicU64,
}
struct BudgetWaitGuard(Arc<MeterCounters>, Instant);
impl Drop for BudgetWaitGuard {
    fn drop(&mut self) {
        self.0.waits.record(self.1.elapsed());
        self.0.waiting.fetch_sub(1, Ordering::Relaxed);
    }
}
/// Bytes reserved durably per rule before traffic spends them in memory. A
/// lane that drains before its refill lands doubles its chunk up to the
/// maximum, so a crash over-counts a rule by at most `MAX_ALLOWANCE_CHUNK`.
const ALLOWANCE_CHUNK: u64 = 4 << 20;
const MAX_ALLOWANCE_CHUNK: u64 = 64 << 20;
#[derive(Default)]
struct Lane {
    available: u64,
    unflushed_upload: u64,
    unflushed_download: u64,
    chunk: u64,
    refilling: bool,
    /// The quota is spent; only a release (new config) clears this.
    dry: bool,
}
impl Lane {
    fn chunk(&self) -> u64 {
        self.chunk.max(ALLOWANCE_CHUNK)
    }
}
enum Take {
    Taken(u64),
    Empty,
    Dry,
}
/// rule id -> meter epoch -> allowance shared by both directions, like the quota
type Allowances = Arc<StdMutex<HashMap<String, HashMap<String, Lane>>>>;
enum ReserveWork {
    Reserve {
        rule_id: String,
        meter_epoch: String,
        wanted: u64,
        minimum: u64,
        /// Receives the bytes now available, 0 when the quota cannot admit `minimum`.
        response: Option<oneshot::Sender<Result<u64>>>,
    },
    Flush {
        release: bool,
        response: Option<oneshot::Sender<Result<()>>>,
    },
}
fn take_flushes(allowances: &Allowances, release: bool) -> Vec<MeterFlush> {
    let mut map = allowances.lock().unwrap();
    let mut flushes = vec![];
    for (rule, epochs) in map.iter_mut() {
        for (epoch, lane) in epochs.iter_mut() {
            let upload = std::mem::take(&mut lane.unflushed_upload);
            let download = std::mem::take(&mut lane.unflushed_download);
            if upload + download > 0 {
                flushes.push(MeterFlush {
                    rule_id: rule.clone(),
                    meter_epoch: epoch.clone(),
                    upload,
                    download,
                });
            }
        }
    }
    if release {
        map.clear();
    }
    flushes
}
/// Keeps counting bytes whose flush failed so a later flush records them.
fn restore_flushes(allowances: &Allowances, flushes: Vec<MeterFlush>) {
    let mut map = allowances.lock().unwrap();
    for flush in flushes {
        let lane = map
            .entry(flush.rule_id)
            .or_default()
            .entry(flush.meter_epoch)
            .or_default();
        lane.unflushed_upload += flush.upload;
        lane.unflushed_download += flush.download;
    }
}
fn spawn_reservations(store: Store, allowances: Allowances) -> mpsc::Sender<ReserveWork> {
    let (sender, mut receiver) = mpsc::channel::<ReserveWork>(1024);
    tokio::spawn(async move {
        // Reservations left by an earlier run are counted before this run
        // reserves anything; a restored state waits for reconciliation first.
        let settle = |store: Store| async move {
            match tokio::task::spawn_blocking(move || store.settle_meter_reservations()).await {
                Ok(Ok(bytes)) => {
                    if bytes > 0 {
                        tracing::warn!(
                            bytes,
                            "counted unreleased meter reservations from the previous run as usage"
                        );
                    }
                    true
                }
                error => {
                    tracing::debug!(?error, "meter reservations not settled yet");
                    false
                }
            }
        };
        let mut settled = settle(store.clone()).await;
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            let work = tokio::select! {
                work = receiver.recv() => match work {
                    Some(work) => work,
                    None => ReserveWork::Flush { release: true, response: None },
                },
                _ = tick.tick() => ReserveWork::Flush { release: false, response: None },
            };
            match work {
                ReserveWork::Reserve {
                    rule_id,
                    meter_epoch,
                    wanted,
                    minimum,
                    response,
                } => {
                    {
                        let mut map = allowances.lock().unwrap();
                        let lane = map
                            .entry(rule_id.clone())
                            .or_default()
                            .entry(meter_epoch.clone())
                            .or_default();
                        // Another request may already have refilled this lane.
                        let enough = if response.is_some() {
                            minimum.max(1)
                        } else {
                            lane.chunk() / 2
                        };
                        if lane.available >= enough {
                            let available = lane.available;
                            lane.refilling &= response.is_some();
                            drop(map);
                            let _ = response.map(|r| r.send(Ok(available)));
                            continue;
                        }
                    }
                    if !settled {
                        settled = settle(store.clone()).await;
                    }
                    let result = if settled {
                        let flushes = take_flushes(&allowances, false);
                        let pending = flushes.clone();
                        let db = store.clone();
                        let (rule, epoch) = (rule_id.clone(), meter_epoch.clone());
                        let result = tokio::task::spawn_blocking(move || {
                            db.reserve_meter(&pending, &rule, &epoch, wanted, minimum)
                        })
                        .await
                        .map_err(anyhow::Error::from)
                        .and_then(|r| r);
                        if result.is_err() {
                            restore_flushes(&allowances, flushes);
                        }
                        result
                    } else {
                        Err(anyhow::anyhow!("durable metering unavailable"))
                    };
                    {
                        let mut map = allowances.lock().unwrap();
                        let lane = map
                            .entry(rule_id)
                            .or_default()
                            .entry(meter_epoch)
                            .or_default();
                        lane.refilling = false;
                        match &result {
                            Ok(granted) => {
                                lane.available += granted;
                                lane.dry = *granted == 0 && minimum <= 1;
                            }
                            Err(error) => tracing::error!(%error, "meter reservation failed"),
                        }
                    }
                    let _ = response.map(|r| r.send(result));
                }
                ReserveWork::Flush { release, response } => {
                    let flushes = take_flushes(&allowances, release);
                    // Nothing was reserved yet, and old rows must survive until settled.
                    let result = if !settled || (flushes.is_empty() && !release) {
                        Ok(())
                    } else {
                        let pending = flushes.clone();
                        let db = store.clone();
                        let result =
                            tokio::task::spawn_blocking(move || db.flush_meters(&pending, release))
                                .await
                                .map_err(anyhow::Error::from)
                                .and_then(|r| r);
                        if let Err(error) = &result {
                            // The runtime cancels queued blocking work when the
                            // process exits; reservations already cover those bytes.
                            if error
                                .downcast_ref::<tokio::task::JoinError>()
                                .is_some_and(|e| e.is_cancelled())
                            {
                                tracing::debug!(%error, "meter flush cancelled at shutdown");
                            } else {
                                tracing::error!(%error, "meter flush failed");
                            }
                            restore_flushes(&allowances, flushes);
                        }
                        result
                    };
                    let _ = response.map(|r| r.send(result));
                    if release && receiver.is_closed() {
                        break;
                    }
                }
            }
        }
    });
    sender
}

#[derive(Clone)]
struct Meter {
    sender: mpsc::Sender<MeterMessage>,
    reservations: mpsc::Sender<ReserveWork>,
    allowances: Allowances,
    store: Store,
    counters: Arc<MeterCounters>,
}
impl Meter {
    fn new(store: Store) -> Self {
        let allowances = Allowances::default();
        let reservations = spawn_reservations(store.clone(), allowances.clone());
        let (sender, mut receiver) = mpsc::channel::<MeterMessage>(1024);
        let actor_store = store.clone();
        let counters = Arc::new(MeterCounters::default());
        let worker_counters = counters.clone();
        tokio::spawn(async move {
            while let Some(first) = receiver.recv().await {
                let mut batch = vec![first];
                while batch.len() < 256 {
                    match receiver.try_recv() {
                        Ok(m) => batch.push(m),
                        Err(_) => break,
                    }
                }
                let requests: Vec<_> = batch.iter().filter_map(|m| m.request.clone()).collect();
                let count = requests.len() as u64;
                let db = actor_store.clone();
                let began = Instant::now();
                let result =
                    tokio::task::spawn_blocking(move || db.admit_batch_detailed(&requests)).await;
                if count > 0 {
                    worker_counters.batches.record(began.elapsed());
                    worker_counters.requests.fetch_add(count, Ordering::Relaxed);
                }
                match result {
                    Ok(Ok(values)) => {
                        let mut iter = values.into_iter();
                        for message in batch {
                            let value = if message.request.is_some() {
                                iter.next().unwrap()
                            } else {
                                AdmissionDecision::Rejected
                            };
                            let _ = message.response.send(Ok(value));
                        }
                    }
                    error => {
                        if count > 0 {
                            worker_counters.failures.fetch_add(1, Ordering::Relaxed);
                        }
                        tracing::error!(?error, "durable metering failed; rejecting payload");
                        for message in batch {
                            let _ = message
                                .response
                                .send(Err(anyhow::anyhow!("durable metering unavailable")));
                        }
                    }
                }
            }
        });
        Self {
            sender,
            reservations,
            allowances,
            store,
            counters,
        }
    }
    fn stats(&self) -> MeterStats {
        MeterStats {
            admission_batches: self.counters.batches.snapshot(),
            admission_requests: self.counters.requests.load(Ordering::Relaxed),
            failed_batches: self.counters.failures.load(Ordering::Relaxed),
            budget_wait: self.counters.waits.snapshot(),
            budget_waiting: self.counters.waiting.load(Ordering::Relaxed),
            budget_timeouts: self.counters.timeouts.load(Ordering::Relaxed),
        }
    }
    /// Spends reserved allowance without touching disk; reserves more when it
    /// runs out. Rules with shared budgets keep the per-request durable path.
    async fn admit(
        &self,
        rule: &Rule,
        upload: bool,
        bytes: usize,
        datagram: bool,
    ) -> Result<Option<usize>> {
        if !rule.budget_ids.is_empty() {
            return self.admit_durably(rule, upload, bytes, datagram).await;
        }
        if rule.expires_at_ms.is_some_and(|t| t <= now_ms()) {
            return Ok(None);
        }
        let bytes = bytes as u64;
        loop {
            let wanted = match self.take(rule, upload, bytes, datagram) {
                Take::Taken(taken) => return Ok(Some(taken as usize)),
                Take::Dry => return Ok(None),
                Take::Empty => self.chunk(rule).max(bytes),
            };
            // Other sessions can drain a fresh grant before this one retries,
            // so only a grant of 0 means the quota cannot admit these bytes.
            let (tx, rx) = oneshot::channel();
            self.reservations
                .send(ReserveWork::Reserve {
                    rule_id: rule.id.clone(),
                    meter_epoch: rule.meter_epoch.clone(),
                    wanted,
                    minimum: if datagram { bytes } else { 1 },
                    response: Some(tx),
                })
                .await
                .context("meter stopped")?;
            if rx.await.context("meter stopped")?? == 0 {
                return Ok(None);
            }
        }
    }
    fn chunk(&self, rule: &Rule) -> u64 {
        self.allowances
            .lock()
            .unwrap()
            .get(&rule.id)
            .and_then(|e| e.get(&rule.meter_epoch))
            .map_or(ALLOWANCE_CHUNK, Lane::chunk)
    }
    fn take(&self, rule: &Rule, upload: bool, bytes: u64, datagram: bool) -> Take {
        let mut map = self.allowances.lock().unwrap();
        let Some(lane) = map
            .get_mut(&rule.id)
            .and_then(|e| e.get_mut(&rule.meter_epoch))
        else {
            return Take::Empty;
        };
        let fits = if datagram {
            bytes <= lane.available
        } else {
            lane.available > 0
        };
        if !fits {
            if lane.dry {
                return Take::Dry;
            }
            if lane.refilling {
                // Demand outran the prefetch; reserve larger chunks.
                lane.chunk = (lane.chunk() * 2).min(MAX_ALLOWANCE_CHUNK);
            }
            return Take::Empty;
        }
        let taken = bytes.min(lane.available);
        lane.available -= taken;
        if upload {
            lane.unflushed_upload += taken;
        } else {
            lane.unflushed_download += taken;
        }
        let chunk = lane.chunk();
        let refill = lane.available < chunk / 2 && !lane.refilling && !lane.dry;
        lane.refilling |= refill;
        drop(map);
        if refill {
            let prefetch = ReserveWork::Reserve {
                rule_id: rule.id.clone(),
                meter_epoch: rule.meter_epoch.clone(),
                wanted: chunk,
                minimum: 1,
                response: None,
            };
            if self.reservations.try_send(prefetch).is_err()
                && let Some(lane) = self
                    .allowances
                    .lock()
                    .unwrap()
                    .get_mut(&rule.id)
                    .and_then(|e| e.get_mut(&rule.meter_epoch))
            {
                lane.refilling = false;
            }
        }
        Take::Taken(taken)
    }
    /// Records spent allowance and returns unused reservations, so new rule
    /// limits apply to the next packet.
    async fn release(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.reservations
            .send(ReserveWork::Flush {
                release: true,
                response: Some(tx),
            })
            .await
            .context("meter stopped")?;
        rx.await.context("meter stopped")?
    }
    async fn admit_durably(
        &self,
        rule: &Rule,
        upload: bool,
        bytes: usize,
        datagram: bool,
    ) -> Result<Option<usize>> {
        let deadline = Instant::now() + Duration::from_millis(rule.connect_timeout_ms);
        loop {
            let budget_updated = self.store.budget_updated();
            let (tx, rx) = oneshot::channel();
            self.sender
                .send(MeterMessage {
                    request: Some(Admission {
                        rule_id: rule.id.clone(),
                        meter_epoch: rule.meter_epoch.clone(),
                        upload,
                        bytes,
                        datagram,
                    }),
                    response: tx,
                })
                .await
                .context("meter stopped")?;
            match rx.await.context("meter stopped")?? {
                AdmissionDecision::Admitted(n) => return Ok(Some(n)),
                AdmissionDecision::Rejected => return Ok(None),
                AdmissionDecision::AwaitingBudget => {
                    if Instant::now() >= deadline {
                        self.counters.timeouts.fetch_add(1, Ordering::Relaxed);
                        return Ok(None);
                    }
                    self.counters.waiting.fetch_add(1, Ordering::Relaxed);
                    let _wait = BudgetWaitGuard(self.counters.clone(), Instant::now());
                    tokio::select! {_=budget_updated=>{},_=sleep_until((Instant::now()+Duration::from_millis(50)).min(deadline))=>{}}
                }
            }
        }
    }
    async fn barrier(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(MeterMessage {
                request: None,
                response: tx,
            })
            .await
            .context("meter stopped")?;
        rx.await??;
        self.release().await
    }
}

/// One of a user's shares (combined, upload or download) on this node.
/// Sends are counted only while the share is held.
struct UserLane {
    rate: Limiter,
    limited: AtomicBool,
    bytes: AtomicU64,
    waited_us: AtomicU64,
}
impl UserLane {
    fn new() -> Self {
        Self {
            rate: Limiter::new(None),
            limited: AtomicBool::new(false),
            bytes: AtomicU64::new(0),
            waited_us: AtomicU64::new(0),
        }
    }
    async fn throttle(&self, bytes: usize, user: u64, session: u64) {
        if !self.limited.load(Ordering::Relaxed) {
            return;
        }
        self.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        let started = Instant::now();
        self.rate.throttle(bytes, user, session).await;
        let waited = started.elapsed().as_micros() as u64;
        // Ignores lock and scheduling noise; a real wait sleeps at least 1 ms.
        if waited >= 100 {
            self.waited_us.fetch_add(waited, Ordering::Relaxed);
        }
    }
    fn report(&self, part: SharePart) -> RateLane {
        RateLane {
            bytes: self.bytes.load(Ordering::Relaxed),
            waited_ms: self.waited_us.load(Ordering::Relaxed) / 1000,
            enforced_bytes_per_sec: Some(part.rate_bytes_per_sec),
        }
    }
}
/// One user's shares of their cross-node limits, used by all of the
/// user's rules on this node: combined, upload and download.
struct UserLimit {
    tenant_id: String,
    owner_id: String,
    lanes: [UserLane; 3],
    share: StdMutex<Option<HeldShare>>,
}
const USER_LANES: [RateDirection; 3] = [
    RateDirection::Combined,
    RateDirection::Upload,
    RateDirection::Download,
];
#[derive(Clone, Copy)]
struct HeldShare {
    /// Combined, upload and download.
    parts: [Option<SharePart>; 3],
    until: Instant,
}
impl HeldShare {
    fn of(share: &UserShare, until: Instant) -> Option<Self> {
        let parts = USER_LANES.map(|direction| {
            share.part(direction).map(|part| SharePart {
                rate_bytes_per_sec: part.rate_bytes_per_sec.max(1),
                fallback_bytes_per_sec: part.fallback_bytes_per_sec.max(1),
            })
        });
        parts
            .iter()
            .any(Option::is_some)
            .then_some(Self { parts, until })
    }
}
impl UserLimit {
    async fn throttle(&self, bytes: usize, user: u64, session: u64, upload: bool) {
        self.lanes[0].throttle(bytes, user, session).await;
        self.lanes[if upload { 1 } else { 2 }]
            .throttle(bytes, user, session)
            .await;
    }
    fn hold(&self, share: Option<HeldShare>) {
        *self.share.lock().unwrap() = share;
        for (index, lane) in self.lanes.iter().enumerate() {
            let part = share.and_then(|s| s.parts[index]);
            lane.limited.store(part.is_some(), Ordering::Relaxed);
            lane.rate.set(part.map(|p| Pace {
                sustained: p.rate_bytes_per_sec,
                burst: None,
            }));
        }
    }
}
fn user_key(tenant_id: &str, owner_id: &str) -> u64 {
    let hash = Sha256::digest(format!("{tenant_id}\0{owner_id}"));
    u64::from_be_bytes(hash[0..8].try_into().unwrap())
}
#[derive(Default)]
struct UserLimits(StdMutex<HashMap<u64, Arc<UserLimit>>>);
impl UserLimits {
    fn get(&self, tenant_id: &str, owner_id: &str) -> Arc<UserLimit> {
        self.0
            .lock()
            .unwrap()
            .entry(user_key(tenant_id, owner_id))
            .or_insert_with(|| {
                Arc::new(UserLimit {
                    tenant_id: tenant_id.into(),
                    owner_id: owner_id.into(),
                    lanes: [UserLane::new(), UserLane::new(), UserLane::new()],
                    share: StdMutex::new(None),
                })
            })
            .clone()
    }
    fn held(&self) -> Vec<(Arc<UserLimit>, HeldShare)> {
        self.0
            .lock()
            .unwrap()
            .values()
            .filter_map(|limit| Some((limit.clone(), (*limit.share.lock().unwrap())?)))
            .collect()
    }
}
struct SharedRule {
    http2_streams: Arc<AtomicUsize>,
    tcp: Arc<AtomicUsize>,
    udp: Arc<AtomicUsize>,
    rate: Limits,
    target_counts: StdMutex<HashMap<String, Weak<AtomicUsize>>>,
}
impl SharedRule {
    fn new(rule: &Rule) -> Self {
        Self {
            target_counts: StdMutex::new(HashMap::new()),
            tcp: Arc::new(AtomicUsize::new(0)),
            http2_streams: Arc::new(AtomicUsize::new(0)),
            udp: Arc::new(AtomicUsize::new(0)),
            rate: Limits::new(Pace::lanes(
                rule.rate_bytes_per_sec,
                rule.rate_limits.as_ref(),
            )),
        }
    }
    fn target_counters(&self, targets: &[Target]) -> Vec<Arc<AtomicUsize>> {
        let mut counts = self.target_counts.lock().unwrap();
        counts.retain(|_, weak| weak.strong_count() > 0);
        targets
            .iter()
            .map(|target| {
                let entry = counts.entry(target.address.clone()).or_default();
                if let Some(count) = entry.upgrade() {
                    count
                } else {
                    let count = Arc::new(AtomicUsize::new(0));
                    *entry = Arc::downgrade(&count);
                    count
                }
            })
            .collect()
    }
}

struct CountGuard {
    count: Arc<AtomicUsize>,
    stats: Arc<Counters>,
    tcp: bool,
}
impl CountGuard {
    fn acquire(
        count: Arc<AtomicUsize>,
        limit: usize,
        stats: Arc<Counters>,
        tcp: bool,
    ) -> Option<Self> {
        let mut current = count.load(Ordering::Relaxed);
        loop {
            if current >= limit {
                return None;
            }
            match count.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(next) => current = next,
            }
        }
        if tcp {
            stats.active_tcp.fetch_add(1, Ordering::Relaxed);
        } else {
            stats.active_udp.fetch_add(1, Ordering::Relaxed);
        }
        Some(Self { count, stats, tcp })
    }
}
impl Drop for CountGuard {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::AcqRel);
        if self.tcp {
            self.stats.active_tcp.fetch_sub(1, Ordering::Relaxed);
        } else {
            self.stats.active_udp.fetch_sub(1, Ordering::Relaxed);
        }
    }
}
struct Http2Guard {
    count: Arc<AtomicUsize>,
    stats: Arc<Counters>,
}
impl Http2Guard {
    fn acquire(count: Arc<AtomicUsize>, limit: u32, stats: Arc<Counters>) -> Option<Self> {
        let mut current = count.load(Ordering::Relaxed);
        loop {
            if current >= limit as usize {
                return None;
            }
            match count.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(next) => current = next,
            }
        }
        stats.active_http2_streams.fetch_add(1, Ordering::Relaxed);
        Some(Self { count, stats })
    }
}
impl Drop for Http2Guard {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::AcqRel);
        self.stats
            .active_http2_streams
            .fetch_sub(1, Ordering::Relaxed);
    }
}
struct TargetGuard(Arc<AtomicUsize>);
impl Drop for TargetGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct RuleResources {
    reverse: Arc<crate::reverse_mux::managed::Server>,
    gateway_auth: Option<socks5::ServerConfig>,
    gateway_upstream: Option<Arc<crate::gateway::Upstream>>,
    mptcp: Arc<crate::mptcp::Tracker>,
    node_rate: Arc<Limits>,
    user_limit: Option<Arc<UserLimit>>,
    salts: Option<shadowsocks::SaltCache>,
    firewall: Arc<crate::firewall::Runtime>,
    gate: shadowsocks::DestGate,
    ssh: Option<Arc<crate::ssh::Server>>,
}

struct RuntimeRule {
    paths: StdMutex<Option<Arc<paths::Routing>>>,
    #[cfg(any(test, feature = "test-udp-aggregation"))]
    udp_paths: StdMutex<Option<Arc<paths::udp_aggregation::Running>>>,
    /// Where a reverse tunnel's public end opens its paths.
    reverse: Option<Arc<crate::reverse_mux::managed::Server>>,
    mptcp: Arc<crate::mptcp::Tracker>,
    shadowsocks: Option<shadowsocks::Server>,
    socks5: Option<socks5::Server>,
    http_connect: Option<http_connect::Server>,
    ssh: Option<Arc<crate::ssh::Server>>,
    destination: destination_acl::DestinationPolicy,
    multipath_server: Option<Arc<multipath::Server>>,
    multipath_client: Option<Arc<Semaphore>>,
    health: Option<Arc<HealthSet>>,
    prewarm: Option<Arc<PrewarmSet>>,
    spec: Rule,
    resolver: Arc<TargetResolver>,
    routes: Arc<Routes>,
    tls: PreparedTls,
    shared: Arc<SharedRule>,
    node_rate: Arc<Limits>,
    cancel: CancellationToken,
    cursor: AtomicU64,
    target_active: Vec<Arc<AtomicUsize>>,
    /// Per target: until when (ms since [`clock`]) a real connect failure keeps it last.
    target_cooldown: Vec<AtomicU64>,
    /// Per egress proxy server, like `target_cooldown`.
    egress_cooldown: Vec<AtomicU64>,
    /// Target that `lowest_latency` currently sends new sessions to.
    preferred: AtomicUsize,
    /// The rule's owner; a node cap rotates between owners.
    user: u64,
    /// The owner's cross-node share. Every listener enforces it, including an
    /// advertised one, because an advertised address can also be reached
    /// directly and topology metadata alone proves no metered upstream.
    user_limit: Option<Arc<UserLimit>>,
    /// The rule id its sessions and block records share.
    key: Arc<str>,
    /// How TCP and UDP clients reach the rule, as sessions name it.
    kinds: [&'static str; 2],
    /// The server's firewall policy, shared by every rule.
    firewall: Arc<crate::firewall::Runtime>,
    /// Destination gate for this rule's client-chosen destinations (Q6).
    /// Always `Strict` in production.
    gate: shadowsocks::DestGate,
    /// Where a protocol gateway's engine takes the clients its public
    /// listener lets in.
    gateway_upstream: Option<Arc<crate::gateway::Upstream>>,
}
/// Orders same-priority targets by probe latency, unmeasured ones last. The
/// current choice is kept until another target is faster by more than 10%
/// plus 1 ms, so close measurements do not move new sessions back and forth.
fn by_latency(
    pool: &[usize],
    latency: impl Fn(usize) -> Option<u64>,
    current: usize,
) -> Vec<usize> {
    let mut sorted = pool.to_vec();
    sorted.sort_by_key(|&index| (latency(index).is_none(), latency(index).unwrap_or(0), index));
    if pool.contains(&current)
        && let (Some(best), Some(held)) = (latency(sorted[0]), latency(current))
        && held <= best + best / 10 + 1000
    {
        sorted.retain(|&index| index != current);
        sorted.insert(0, current);
    }
    sorted
}
/// How long a target that failed a real connection is tried after the others.
const TARGET_COOLDOWN: Duration = Duration::from_secs(10);
fn clock() -> u64 {
    static START: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);
    START.elapsed().as_millis() as u64
}
impl RuntimeRule {
    fn new(
        spec: Rule,
        shared: Option<Arc<SharedRule>>,
        tls: PreparedTls,
        resolver: Arc<TargetResolver>,
        routes: Arc<Routes>,
        resources: RuleResources,
    ) -> Self {
        let shared = shared.unwrap_or_else(|| Arc::new(SharedRule::new(&spec)));
        let target_active = shared.target_counters(&spec.targets);
        let gate = resources.gate;
        Self {
            reverse: spec
                .reverse_tunnel
                .as_ref()
                .map(|_| resources.reverse.clone()),
            shadowsocks: spec.inbound_shadowsocks.as_ref().map(|config| {
                shadowsocks::Server::with_salts(
                    config,
                    resources
                        .salts
                        .unwrap_or_else(|| Arc::new(StdMutex::new(shadowsocks::Salts::default()))),
                )
                .expect("validated configuration")
                .with_gate(gate)
            }),
            socks5: resources
                .gateway_auth
                .as_ref()
                .or(spec.inbound_socks5.as_ref())
                .map(|config| {
                    socks5::Server::new(config)
                        .expect("validated configuration")
                        .with_gate(gate)
                }),
            http_connect: spec.inbound_http_connect.as_ref().map(|config| {
                http_connect::Server::new(config)
                    .expect("validated configuration")
                    .with_gate(gate)
            }),
            ssh: resources.ssh,
            destination: destination_acl::DestinationPolicy::parse_with_ports(
                &spec.allow_destinations,
                &spec.deny_destinations,
                &spec.allow_destination_ports,
                &spec.deny_destination_ports,
            )
            .expect("validated configuration"),
            multipath_server: spec
                .inbound_multipath
                .clone()
                .map(|s| Arc::new(multipath::Server::new(s))),
            multipath_client: spec
                .outbound_multipath
                .as_ref()
                .map(|s| Arc::new(Semaphore::new(usize::from(s.limits.max_sessions)))),
            health: HealthSet::new(&spec),
            paths: StdMutex::default(),
            #[cfg(any(test, feature = "test-udp-aggregation"))]
            udp_paths: StdMutex::default(),
            prewarm: PrewarmSet::new(&spec),
            target_cooldown: spec.targets.iter().map(|_| AtomicU64::new(0)).collect(),
            egress_cooldown: spec
                .egress_proxy
                .iter()
                .flat_map(|egress| &egress.servers)
                .map(|_| AtomicU64::new(0))
                .collect(),
            preferred: AtomicUsize::new(usize::MAX),
            user: user_key(&spec.tenant_id, &spec.owner_id),
            user_limit: resources.user_limit,
            key: Arc::from(spec.id.as_str()),
            kinds: [
                connections::protocol(&spec, false),
                connections::protocol(&spec, true),
            ],
            firewall: resources.firewall,
            gate,
            gateway_upstream: resources.gateway_upstream,
            spec,
            resolver,
            routes,
            tls,
            shared,
            node_rate: resources.node_rate,
            mptcp: resources.mptcp,
            cancel: CancellationToken::new(),
            cursor: AtomicU64::new(0),
            target_active,
        }
    }
    /// Waits for the rule's, the user's and the node's limits: each one's
    /// combined limit, then the one for this direction. `upload` is a send
    /// from this hop's client toward the target. Each limit shares its rate
    /// evenly between users and then between each user's sessions.
    async fn throttle(&self, bytes: usize, upload: bool, session: &Live) {
        let session = session.id();
        self.shared
            .rate
            .throttle(bytes, self.user, session, upload)
            .await;
        if let Some(limit) = &self.user_limit {
            limit.throttle(bytes, self.user, session, upload).await;
        }
        self.node_rate
            .throttle(bytes, self.user, session, upload)
            .await;
    }
    /// Moves a target behind the others for new sessions without waiting for
    /// health probes; it stays eligible, so a lone target is still tried.
    fn cool(&self, index: usize) {
        self.target_cooldown[index].store(
            clock() + TARGET_COOLDOWN.as_millis() as u64,
            Ordering::Relaxed,
        );
    }
    /// Egress proxy servers in their configured order, those that failed in
    /// the last [`TARGET_COOLDOWN`] last.
    fn egress_order(&self) -> Vec<usize> {
        let now = clock();
        let (ready, cooling): (Vec<usize>, Vec<usize>) = (0..self.egress_cooldown.len())
            .partition(|&index| self.egress_cooldown[index].load(Ordering::Relaxed) <= now);
        [ready, cooling].concat()
    }
    fn egress_failed(&self, index: usize) {
        self.egress_cooldown[index].store(
            clock() + TARGET_COOLDOWN.as_millis() as u64,
            Ordering::Relaxed,
        );
    }
    fn egress_recovered(&self, index: usize) {
        self.egress_cooldown[index].store(0, Ordering::Relaxed);
    }
    fn order(&self, source: SocketAddr, inlet: ListenerKey) -> Vec<usize> {
        let targets = &self.spec.targets;
        // Paused targets take no new sessions, not even as a last resort; a
        // timed pause ends here on the agent's clock without a new revision.
        let wall = now_ms();
        let mut eligible: Vec<_> = (0..targets.len())
            .filter(|&index| {
                !targets[index].paused_at(wall)
                    && self.health.as_ref().is_none_or(|health| {
                        health
                            .point(index, inlet.address.port(), inlet.tcp)
                            .eligible()
                    })
                    && targets[index].max_sessions.is_none_or(|limit| {
                        self.target_active[index].load(Ordering::Relaxed) < limit as usize
                    })
            })
            .collect();
        eligible.sort_by_key(|&index| targets[index].priority);
        // Draining targets take new sessions only when nothing else can.
        let (active, mut last_resort): (Vec<_>, Vec<_>) = eligible
            .into_iter()
            .partition(|&index| !targets[index].draining);
        let eligible = if active.is_empty() {
            std::mem::take(&mut last_resort)
        } else {
            active
        };
        if eligible.is_empty() {
            return eligible;
        }
        let preferred = eligible
            .iter()
            .take_while(|&&index| targets[index].priority == targets[eligible[0]].priority)
            .count();
        // Within the top priority, degraded targets wait behind clean ones;
        // lowest_latency already counts loss in its ranking.
        let (clean, degraded): (Vec<usize>, Vec<usize>) =
            eligible[..preferred].iter().partition(|&&index| {
                self.spec.balance == Balance::LowestLatency
                    || self.health.as_ref().is_none_or(|health| {
                        !health
                            .point(index, inlet.address.port(), inlet.tcp)
                            .degraded()
                    })
            });
        let (primary, degraded) = if clean.is_empty() {
            (degraded, vec![])
        } else {
            (clean, degraded)
        };
        let primary = &primary[..];
        let next = self.cursor.fetch_add(1, Ordering::Relaxed);
        let rotate = |first: usize| -> Vec<usize> {
            (0..primary.len())
                .map(|i| primary[(first + i) % primary.len()])
                .collect()
        };
        let pool = match self.spec.balance {
            Balance::WeightedRoundRobin | Balance::SourceHash => {
                let sum: u64 = primary.iter().map(|&i| targets[i].weight as u64).sum();
                let value = if self.spec.balance == Balance::SourceHash {
                    let hash = Sha256::digest(
                        format!("{}:{}", self.spec.id, canonical_ip(source.ip())).as_bytes(),
                    );
                    u64::from_be_bytes(hash[0..8].try_into().unwrap())
                } else {
                    next
                };
                let mut position = value % sum;
                let mut selected = 0;
                for (i, &index) in primary.iter().enumerate() {
                    let t = &targets[index];
                    if position < t.weight as u64 {
                        selected = i;
                        break;
                    }
                    position -= t.weight as u64;
                }
                rotate(selected)
            }
            Balance::LeastConnections => {
                let offset = (next % primary.len() as u64) as usize;
                let first = (0..primary.len())
                    .map(|i| (i + offset) % primary.len())
                    .min_by(|&a, &b| {
                        let ia = primary[a];
                        let ib = primary[b];
                        let ca = self.target_active[ia].load(Ordering::Relaxed) as u64;
                        let cb = self.target_active[ib].load(Ordering::Relaxed) as u64;
                        (ca * targets[ib].weight as u64).cmp(&(cb * targets[ia].weight as u64))
                    })
                    .unwrap();
                rotate(first)
            }
            Balance::LowestLatency => {
                let latency = |index: usize| {
                    self.health.as_ref().and_then(|health| {
                        health
                            .point(index, inlet.address.port(), inlet.tcp)
                            .selection_latency_us()
                    })
                };
                let pool = by_latency(primary, latency, self.preferred.load(Ordering::Relaxed));
                self.preferred.store(pool[0], Ordering::Relaxed);
                pool
            }
            Balance::Random => rotate(rand::Rng::gen_range(
                &mut rand::thread_rng(),
                0..primary.len(),
            )),
        };
        let now = clock();
        let (ready, cooling): (Vec<_>, Vec<_>) = pool
            .into_iter()
            .chain(degraded)
            .chain(eligible[preferred..].iter().copied())
            .partition(|&index| self.target_cooldown[index].load(Ordering::Relaxed) <= now);
        ready
            .into_iter()
            .chain(cooling)
            .chain(last_resort)
            .collect()
    }
    fn target_guard(&self, index: usize) -> Option<TargetGuard> {
        let count = &self.target_active[index];
        if let Some(limit) = self.spec.targets[index].max_sessions {
            let mut current = count.load(Ordering::Relaxed);
            loop {
                if current >= limit as usize {
                    return None;
                }
                match count.compare_exchange_weak(
                    current,
                    current + 1,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(next) => current = next,
                }
            }
        } else {
            count.fetch_add(1, Ordering::Relaxed);
        }
        Some(TargetGuard(count.clone()))
    }
    /// The first firewall layer that refuses a client at `source`: the
    /// server's inbound set, then the rule's. A protocol gateway's local
    /// bridge sees only loopback clients: its public listener judges the
    /// client's own address ([`gateway_front`]).
    fn firewall_refusal(&self, source: std::net::IpAddr) -> Option<crate::firewall::Outcome> {
        let rule_set = self.spec.firewall_inbound_set.as_deref();
        if self.spec.protocol_gateway.is_some()
            || (rule_set.is_none() && !self.firewall.server_inbound())
        {
            return None;
        }
        self.firewall.load().inbound_refusal(rule_set, source)
    }
    /// The server's inbound set's refusal of the sender of PROXY headers:
    /// the rule's publisher chooses whom it trusts, so the server's set
    /// judges the sender as well as the address in the header.
    fn server_firewall_refusal(&self, peer: std::net::IpAddr) -> Option<crate::firewall::Outcome> {
        if self.spec.protocol_gateway.is_some() || !self.firewall.server_inbound() {
            return None;
        }
        self.firewall.load().inbound_refusal(None, peer)
    }
    /// The addresses of `endpoint` that the server's outbound set, then the
    /// rule's destination rules, let this server connect to.
    fn permitted(&self, endpoint: &str, addresses: Vec<SocketAddr>) -> Result<Vec<SocketAddr>> {
        let host = destination_acl::host_from_endpoint(endpoint);
        let addresses = if self.firewall.server_outbound() {
            let (addresses, refused) = self.firewall.load().filter_outbound(host, addresses);
            if let (true, Some(refused)) = (addresses.is_empty(), refused) {
                return Err(FirewallDenied(refused.detail()).into());
            }
            addresses
        } else {
            addresses
        };
        let addresses = self.destination.filter_sockets(host, addresses);
        if addresses.is_empty() {
            return Err(DestinationDenied(format!(
                "destination denied by rule policy: {endpoint}"
            ))
            .into());
        }
        Ok(addresses)
    }
    fn accepts(&self, peer: SocketAddr) -> bool {
        self.firewall_refusal(peer.ip()).is_none()
            && self.spec.permits(peer.ip())
            && self
                .spec
                .expires_at_ms
                .is_none_or(|expiry| expiry > now_ms())
    }
    /// Whether a connection or datagram from `peer` may go on. With PROXY
    /// input the rule's set and lists judge the address in the header
    /// ([`Self::accepts`], once it is read); the sender must be trusted and
    /// pass the server's inbound set.
    fn accepts_transport(&self, peer: SocketAddr) -> bool {
        if let Some(proxy) = &self.spec.inbound_proxy {
            proxy.trusts(peer.ip())
                && self.server_firewall_refusal(peer.ip()).is_none()
                && self
                    .spec
                    .expires_at_ms
                    .is_none_or(|expiry| expiry > now_ms())
        } else {
            self.accepts(peer)
        }
    }
    /// Records why `source` was refused: by [`Self::accepts_transport`]
    /// when `transport`, else by [`Self::accepts`].
    fn refuse(&self, stats: &Counters, udp: bool, source: SocketAddr, transport: bool) {
        let ip = canonical_ip(source.ip());
        let spec = &self.spec;
        let proxied = transport
            && spec
                .inbound_proxy
                .as_ref()
                .is_some_and(|proxy| !proxy.trusts(ip));
        let firewall = || {
            if transport && spec.inbound_proxy.is_some() {
                self.server_firewall_refusal(ip)
            } else {
                self.firewall_refusal(ip)
            }
        };
        if !proxied
            && spec.expires_at_ms.is_none_or(|expiry| expiry > now_ms())
            && let Some(refusal) = firewall()
        {
            stats.blocks.record(
                &self.key,
                self.kinds[udp as usize],
                ip,
                Reason::Firewall,
                || refusal.detail(),
            );
            return;
        }
        let gateway = spec.protocol_gateway.is_some();
        let denied = (!gateway)
            .then(|| spec.deny_sources.iter().find(|n| n.contains(&ip)).copied())
            .flatten();
        let reason = if spec.expires_at_ms.is_some_and(|expiry| expiry <= now_ms()) {
            Reason::Expired
        } else if transport
            && spec
                .inbound_proxy
                .as_ref()
                .is_some_and(|proxy| !proxy.trusts(ip))
        {
            Reason::ProxyUntrusted
        } else if denied.is_some() {
            Reason::SourceDenied
        } else {
            Reason::SourceNotAllowed
        };
        stats
            .blocks
            .record(&self.key, self.kinds[udp as usize], ip, reason, || {
                match (reason, denied) {
                    (Reason::Expired, _) => "the rule expired".into(),
                    (Reason::ProxyUntrusted, _) => "PROXY header sender is not trusted".into(),
                    (Reason::SourceDenied, Some(network)) => {
                        format!("matches deny-list network {network}")
                    }
                    _ if gateway => "the gateway's local bridge takes loopback clients only".into(),
                    _ => "not in the allow list".into(),
                }
            });
    }
    /// Records that no target takes new sessions.
    fn no_target(&self, stats: &Counters, session: &Live) {
        let paused = {
            let now = now_ms();
            self.spec.targets.iter().all(|t| t.paused_at(now))
        };
        stats.blocks.record(
            &self.key,
            session.protocol(),
            session.client().ip(),
            Reason::NoTarget,
            || {
                if paused {
                    "all targets paused".into()
                } else {
                    "no target takes new sessions: paused, unhealthy or full".into()
                }
            },
        );
    }
}

struct ProbeGuard(Arc<Counters>);
impl Drop for ProbeGuard {
    fn drop(&mut self) {
        self.0.active_probes.fetch_sub(1, Ordering::Relaxed);
    }
}
fn start_health(
    rule: Arc<RuntimeRule>,
    slots: Arc<Semaphore>,
    stats: Arc<Counters>,
    tasks: TaskTracker,
) {
    let health = rule.health.as_ref().expect("health worker has policy");
    for (&key, point) in &health.points {
        let rule = rule.clone();
        let stop = health.stop.clone();
        let point = point.clone();
        let slots = slots.clone();
        let stats = stats.clone();
        let probe_tasks = tasks.clone();
        tasks.spawn(async move {
            let mut udp=None;
            // The period follows each result: faster before a target's first
            // acceptance and while a healthy target fails (see probe_period).
            let mut next=Instant::now();
            loop {
                tokio::select!{biased;_=stop.cancelled()=>break,_=sleep_until(next)=>{}}
                let permit=tokio::select!{biased;_=stop.cancelled()=>break,permit=slots.clone().acquire_owned()=>match permit{Ok(p)=>p,Err(_)=>break}};
                stats.active_probes.fetch_add(1,Ordering::Relaxed);let guard=ProbeGuard(stats.clone());
                let began=Instant::now();
                let result=tokio::select!{biased;_=stop.cancelled()=>break,result=tokio::time::timeout(point.probe_timeout(),probe_target(&rule,key,&point,&stats,&probe_tasks,&mut udp))=>result};
                let outcome=match result{Ok(Ok(()))=>Ok(began.elapsed().as_micros().min(u128::from(u64::MAX)) as u64),Ok(Err(error))=>Err(error),Err(_)=>Err(health::Failure::Timeout)};
                if outcome.is_err(){udp=None;}
                point.observe(outcome);drop(guard);drop(permit);
                next=(began+point.probe_period()).max(Instant::now());
            }
        });
    }
}
/// A UDP probe socket kept between successful probes of one target. A fresh
/// source port per probe would open a new session on a downstream relay each
/// interval, held there for its idle timeout; reusing one keeps a single
/// session. Any failure discards it so the next probe starts a new session.
struct UdpProbe {
    address: SocketAddr,
    socket: UdpSocket,
    _route: crate::routing::LoopGuard,
}
async fn probe_target(
    rule: &RuntimeRule,
    key: health::Key,
    point: &Observation,
    stats: &Counters,
    tasks: &TaskTracker,
    udp: &mut Option<UdpProbe>,
) -> std::result::Result<(), health::Failure> {
    use health::{Failure as F, StreamProbe};
    if rule.spec.expires_at_ms.is_some_and(|at| at <= now_ms()) {
        return Err(F::Expired);
    }
    let policy = rule.spec.health_check.as_ref().unwrap();
    let mut inlet = ListenerKey {
        address: rule.spec.listen,
        tcp: key.tcp,
    };
    inlet.address.set_port(key.port);
    let target = rule
        .spec
        .target_address(key.index, key.port)
        .map_err(|_| F::Transport)?;
    let addresses = rule.resolver.resolve(&target).await.map_err(|_| F::Dns)?;
    // B: the owner-configured health probe (an arbitrary Exchange "send a few
    // bytes" probe) must go through the rule's outbound policy, so a tenant
    // rule can no longer probe loopback/link-local/metadata. This also lets D's
    // appended deny list cover health checks. Reuses F::Transport (no new
    // health::Failure variant, which old controllers reject); detail to the log.
    let addresses = rule.permitted(&target, addresses).map_err(|error| {
        tracing::debug!(%target, %error, "health probe target refused by the outbound policy");
        F::Transport
    })?;
    let mut failure = F::Transport;
    for address in addresses {
        let result = async {
            if key.tcp {
                let (stream, route) = open_tcp_target(rule, key.index, address, inlet, None, tasks)
                    .await
                    .map_err(|_| F::Transport)?;
                let mut stream = transport::hold(stream, route);
                if rule.spec.outbound_multipath.is_some() {
                    let spec = multipath::ClientConfig {
                        limits: multipath::Limits {
                            window_frames: 4,
                            max_sessions: 1,
                            ..Default::default()
                        },
                        mode: multipath::Mode::Stripe,
                        min_paths: 1,
                        paths: vec![],
                    };
                    let (session, path) = multipath::Client::create(
                        multipath::Path {
                            stream,
                            slot: key.index,
                            send_weight: 1,
                            receive_weight: 1,
                        },
                        &spec,
                    )
                    .await
                    .map_err(|_| F::Transport)?;
                    stream = session
                        .finish(
                            vec![path],
                            stats.multipath.clone(),
                            tasks.clone(),
                            Box::new(()),
                        )
                        .await
                        .map_err(|_| F::Transport)?;
                }
                if let Some(StreamProbe::Exchange {
                    request_base64,
                    expected_base64,
                    half_close,
                }) = &policy.tcp
                {
                    let request = health::payload(request_base64, false).expect("validated probe");
                    let expected = health::payload(expected_base64, true).expect("validated probe");
                    let mut written = 0;
                    while written < request.len() {
                        let n = stream.write(&request[written..]).await.map_err(|_| F::Io)?;
                        if n == 0 {
                            return Err(F::Io);
                        }
                        written += n;
                        point.traffic(true, n);
                    }
                    stream.flush().await.map_err(|_| F::Io)?;
                    if *half_close {
                        stream.shutdown().await.map_err(|_| F::Io)?;
                    }
                    let mut reply = vec![0; expected.len()];
                    let mut read = 0;
                    while read < reply.len() {
                        let n = stream.read(&mut reply[read..]).await.map_err(|_| F::Io)?;
                        if n == 0 {
                            return Err(F::UnexpectedResponse);
                        }
                        read += n;
                        point.traffic(false, n);
                    }
                    if reply != expected {
                        return Err(F::UnexpectedResponse);
                    }
                }
                // Success depends on setup/response, not on a peer agreeing to close.
                // Dropping the stream also cancels the bounded WS driver.
            } else {
                if udp.as_ref().is_none_or(|cached| cached.address != address) {
                    *udp = None;
                    let route = rule
                        .routes
                        .reserve(inlet, address)
                        .map_err(|_| F::Transport)?;
                    let socket =
                        network::outbound_udp(rule.spec.outbound_bind.as_ref(), address.is_ipv4())
                            .map_err(|_| F::Transport)?;
                    socket.connect(address).await.map_err(|_| F::Transport)?;
                    *udp = Some(UdpProbe {
                        address,
                        socket,
                        _route: route,
                    });
                }
                let socket = &udp.as_ref().expect("probe socket prepared").socket;
                // Discard replies that arrived after an earlier probe finished.
                let mut stale = [0; health::MAX_PROBE_BYTES + 1];
                while socket.try_recv(&mut stale).is_ok() {}
                let probe = policy.udp.as_ref().unwrap();
                let request =
                    health::payload(&probe.request_base64, true).expect("validated probe");
                let expected =
                    health::payload(&probe.expected_base64, true).expect("validated probe");
                let mut wire = if let Some(proxy) = &rule.spec.targets[key.index].proxy_protocol {
                    proxy::encode(
                        proxy,
                        false,
                        ConnectionInfo {
                            source: socket.local_addr().map_err(|_| F::Transport)?,
                            destination: address,
                        },
                    )
                    .map_err(|_| F::Transport)?
                } else {
                    vec![]
                };
                let header = wire.len();
                wire.extend_from_slice(&request);
                let n = socket.send(&wire).await.map_err(|_| F::Io)?;
                point.traffic(true, n.saturating_sub(header));
                if n != wire.len() {
                    return Err(F::Io);
                }
                let mut reply = vec![0; health::MAX_PROBE_BYTES + 1];
                let n = socket.recv(&mut reply).await.map_err(|_| F::Io)?;
                point.traffic(false, n);
                if reply[..n] != expected {
                    return Err(F::UnexpectedResponse);
                }
            }
            Ok(())
        }
        .await;
        match result {
            Ok(()) => return Ok(()),
            Err(error) => failure = error,
        }
    }
    Err(failure)
}

struct ListenerHandle {
    rule_id: String,
    update: watch::Sender<Arc<RuntimeRule>>,
    stop: CancellationToken,
    task: JoinHandle<()>,
    /// Tasks of this listener that use its socket after spawning: a UDP
    /// listener's associations send their replies from it. Registered before
    /// they start; the listener's own task is not one of them.
    work: TaskTracker,
}
/// How long releasing a listener waits for its associations to end once
/// stopped. They end at once when cancelled; one that does not is reported.
const RELEASE_WAIT: Duration = Duration::from_secs(5);
impl ListenerHandle {
    /// Stops the listener and returns once nothing holds its socket: its
    /// task has ended, and so has every association that sends from it, or
    /// `wait` passed and the error says how many still do.
    async fn release(self, key: ListenerKey, wait: Duration) -> Result<()> {
        self.stop.cancel();
        let ended = self.task.await;
        // The listener's task spawned the associations and has ended, even
        // if it failed, so no more can register.
        self.work.close();
        if tokio::time::timeout(wait, self.work.wait()).await.is_err() {
            bail!(
                "{} {} still has {} association(s) using its socket {} ms after it was stopped",
                if key.tcp {
                    "TCP listener"
                } else {
                    "UDP listener"
                },
                key.address,
                self.work.len(),
                wait.as_millis()
            );
        }
        ended.context("listener task failed")
    }
}
enum StagedSocket {
    Tcp(TcpListener),
    Udp(UdpSocket),
    /// A protocol gateway's public listener ([`gateway_front`]).
    GatewayTcp(TcpListener),
    GatewayUdp(UdpSocket),
}
impl StagedSocket {
    /// Binds `key`, one of the listeners of rule `spec`.
    fn bind(key: ListenerKey, spec: &Rule) -> Result<Self> {
        let address = key.address;
        if gateway_front::key(spec) == Some(key) {
            return gateway_front::bind(key)
                .with_context(|| format!("cannot stage gateway listener {address}"));
        }
        let mode = spec.mptcp_inbound();
        Ok(if key.tcp {
            Self::Tcp(
                network::tcp_listener(address, mode)
                    .with_context(|| format!("cannot stage TCP listener {address}"))?,
            )
        } else {
            Self::Udp(
                network::udp_listener(address)
                    .with_context(|| format!("cannot stage UDP listener {address}"))?,
            )
        })
    }
}
/// Whether `a` and `b` are distinct listeners the kernel may not bind at
/// once: same protocol and port, one of them a wildcard, and the same
/// family; or a protocol gateway's public `[::]`, which also takes IPv4
/// ([`gateway_front::bind`]), against either family. `a_public` and
/// `b_public` say which is a gateway's public listener: a rule's own `[::]`
/// is IPv6 only.
fn overlapping(a: ListenerKey, a_public: bool, b: ListenerKey, b_public: bool) -> bool {
    let dual = |k: ListenerKey, public: bool| {
        public && k.address.is_ipv6() && k.address.ip().is_unspecified()
    };
    a != b
        && a.tcp == b.tcp
        && a.address.port() == b.address.port()
        && (a.address.is_ipv4() == b.address.is_ipv4() || dual(a, a_public) || dual(b, b_public))
        && (a.address.ip().is_unspecified() || b.address.ip().is_unspecified())
}
/// The listeners an enabled `spec` opens: its own address for each of its
/// transports, and a protocol gateway's public one as well as its bridge.
fn listener_keys(spec: &Rule) -> Vec<ListenerKey> {
    [true, false]
        .into_iter()
        .filter(|&tcp| {
            if tcp {
                spec.protocol.tcp()
            } else {
                spec.protocol.udp()
            }
        })
        .flat_map(|tcp| {
            spec.listen_addresses()
                .map(move |address| ListenerKey { address, tcp })
        })
        .chain(gateway_front::key(spec))
        .collect()
}
/// Whether `key` is `spec`'s protocol gateway's public listener, another
/// kind of listener than a rule's own.
fn public(spec: &Rule, key: ListenerKey) -> bool {
    gateway_front::key(spec) == Some(key)
}
/// A rule of `new` and the address of a listener it holds in `old` as
/// another kind ([`public`]): an agent running `old` refuses to apply `new`
/// ([`Engine::apply`]), since only a rule that is not listening may turn
/// into a protocol gateway or back. Disabled rules hold no listener.
pub(crate) fn kind_change<'a>(old: &[Rule], new: &'a [Rule]) -> Option<(&'a Rule, SocketAddr)> {
    new.iter().filter(|spec| spec.enabled).find_map(|spec| {
        let previous = old.iter().find(|r| r.enabled && r.id == spec.id)?;
        let held = listener_keys(previous);
        listener_keys(spec)
            .into_iter()
            .find(|&key| held.contains(&key) && public(previous, key) != public(spec, key))
            .map(|key| (spec, key.address))
    })
}
/// Whether `previous` is enabled and holds every listener `spec` holds, each
/// as the same kind: then a configuration [`kind_change`] finds `spec`
/// refused against, it finds `previous` refused against too.
pub(crate) fn listens_as(previous: &Rule, spec: &Rule) -> bool {
    let held = listener_keys(previous);
    previous.enabled
        && listener_keys(spec)
            .into_iter()
            .all(|key| held.contains(&key) && public(previous, key) == public(spec, key))
}
/// Whether [`kind_change`] may find `spec` refused against an enabled rule
/// of its id that is the gateway `gateway`, or an ordinary rule if `None`:
/// two rules that are no gateway, or gateways on the same public listener,
/// hold no listener as different kinds.
pub(crate) fn may_change_kind(gateway: Option<&crate::gateway::Config>, spec: &Rule) -> bool {
    gateway.map(gateway_front::public_key) != gateway_front::key(spec)
}
#[derive(Default)]
struct EngineInner {
    gateway: Option<crate::gateway::Running>,
    config: Option<NodeConfig>,
    listeners: HashMap<ListenerKey, ListenerHandle>,
    rules: HashMap<String, Arc<RuntimeRule>>,
    resolvers: HashMap<Option<DnsCache>, Arc<TargetResolver>>,
    /// Replay state per (method, key), shared by rule revisions so a rename
    /// or rate change keeps a captured request unacceptable.
    shadowsocks_salts: HashMap<Vec<u8>, shadowsocks::SaltCache>,
    /// Listeners of the running revision that a failed change closed and
    /// could not reopen, such as when another program took the port in the
    /// meantime. Every later failed change names them; a change that
    /// succeeds binds what it wants afresh and clears them.
    closed: Vec<String>,
    /// Listeners a saved change removed whose associations outlasted the
    /// wait, so their sockets may still hold the address. Every later failed
    /// change names those that still have associations.
    lingering: Vec<(String, TaskTracker)>,
    stopped: bool,
}

pub struct Engine {
    gateway_executable: Option<PathBuf>,
    gateway_metrics: crate::gateway::Metrics,
    health_runtimes: StdMutex<Vec<Arc<RuntimeRule>>>,
    probe_slots: Arc<Semaphore>,
    path_idle: Arc<Semaphore>,
    #[cfg(any(test, feature = "test-udp-aggregation"))]
    udp_memory: paths::udp_aggregation::Budget,
    store: Store,
    tls_directory: Option<PathBuf>,
    meter: Meter,
    inner: Mutex<EngineInner>,
    stats: Arc<Counters>,
    tasks: TaskTracker,
    routes: Arc<Routes>,
    node_rate: Arc<Limits>,
    user_limits: UserLimits,
    /// Rules whose limits have a burst, for the burst credit report.
    bursts: StdMutex<Vec<(String, Arc<SharedRule>)>>,
    reverse: Arc<crate::reverse_mux::managed::Server>,
    /// The server's firewall policy; every rule reads the newest one.
    firewall: Arc<crate::firewall::Runtime>,
    /// The destination gate every rule and server uses. Always `Strict` in
    /// production (Q6); only tests construct an engine with a relaxed gate.
    gate: shadowsocks::DestGate,
    release_wait: Duration,
}
impl Drop for Engine {
    fn drop(&mut self) {
        // Async callers can be aborted before shutdown(). Never detach live
        // forwarding tasks when the owner of this engine disappears.
        let inner = self.inner.get_mut();
        for rule in inner.rules.values() {
            rule.cancel.cancel();
            if let Some(health) = &rule.health {
                health.cancel();
            }
            if let Some(prewarm) = &rule.prewarm {
                prewarm.stop.cancel();
            }
        }
        for listener in inner.listeners.values() {
            listener.stop.cancel();
            listener.task.abort();
        }
        let runtimes = self
            .health_runtimes
            .get_mut()
            .unwrap_or_else(|error| error.into_inner());
        for rule in runtimes.iter() {
            if let Some(health) = &rule.health {
                health.cancel();
            }
        }
        self.tasks.close();
    }
}
impl Engine {
    pub fn new(store: Store) -> Self {
        Self::with_tls_directory(store, None)
    }
    /// TEST-ONLY. An engine whose data plane admits literal loopback
    /// destinations, so integration tests can deliver to a loopback echo. The
    /// gate reaches every rule and server; production never calls this (the
    /// `DestGate` guard tests enforce it).
    #[doc(hidden)]
    pub fn with_dest_gate(
        store: Store,
        tls_directory: Option<PathBuf>,
        gate: shadowsocks::DestGate,
    ) -> Self {
        Self::with_tls_directory(store, tls_directory).gated(gate)
    }
    /// This engine with `gate`; production passes the default (`Strict`).
    pub(crate) fn gated(mut self, gate: shadowsocks::DestGate) -> Self {
        self.gate = gate;
        self
    }
    pub fn with_tls_directory(store: Store, tls_directory: Option<PathBuf>) -> Self {
        Self {
            gate: shadowsocks::DestGate::default(),
            gateway_executable: std::env::var_os("RELAY_PROTOCOL_ENGINE").map(PathBuf::from),
            gateway_metrics: Arc::new(StdMutex::new(Default::default())),
            health_runtimes: StdMutex::new(vec![]),
            probe_slots: Arc::new(Semaphore::new(health::MAX_CONCURRENT)),
            path_idle: Arc::new(Semaphore::new(512)),
            #[cfg(any(test, feature = "test-udp-aggregation"))]
            udp_memory: Default::default(),
            tls_directory,
            meter: Meter::new(store.clone()),
            store,
            inner: Mutex::new(EngineInner::default()),
            stats: Arc::new(Counters::default()),
            tasks: TaskTracker::new(),
            routes: Arc::new(Routes::default()),
            node_rate: Arc::new(Limits::new([None; 3])),
            user_limits: UserLimits::default(),
            bursts: StdMutex::new(vec![]),
            reverse: Arc::default(),
            firewall: Arc::default(),
            release_wait: RELEASE_WAIT,
        }
    }
    /// The firewall policy in force; the agent replaces it as the
    /// controller sends new ones.
    pub fn firewall(&self) -> &Arc<crate::firewall::Runtime> {
        &self.firewall
    }
    /// The public ends of reverse tunnels: the agent keeps their listeners;
    /// rules with `reverse_tunnel` open their paths here.
    pub fn reverse_tunnels(&self) -> &Arc<crate::reverse_mux::managed::Server> {
        &self.reverse
    }
    /// Holds each controller share until `sent + LEASE`, `sent` being when
    /// the sync request left, so it never outlives the controller's view.
    /// Users left out lose their limit.
    pub fn with_protocol_engine(mut self, executable: PathBuf) -> Self {
        self.gateway_executable = Some(executable);
        self
    }
    pub fn set_user_shares(&self, shares: &[UserShare], sent: Instant) {
        self.hold_user_shares(shares, sent + crate::user_rate::LEASE);
    }
    /// Applies fresh shares while retaining still-running owners that are not
    /// named by the rejected revision. A fresh limit wins for its owner; old
    /// owners keep their previous allocation until the old rule retires.
    pub fn reconcile_user_shares(&self, shares: &[UserShare], sent: Instant) {
        let mut merged: HashMap<u64, UserShare> = self
            .user_shares()
            .into_iter()
            .map(|share| (user_key(&share.tenant_id, &share.owner_id), share))
            .collect();
        for share in shares {
            merged.insert(user_key(&share.tenant_id, &share.owner_id), share.clone());
        }
        let mut shares: Vec<_> = merged.into_values().collect();
        shares.sort_by(|a, b| (&a.tenant_id, &a.owner_id).cmp(&(&b.tenant_id, &b.owner_id)));
        self.hold_user_shares(&shares, sent + crate::user_rate::LEASE);
    }
    /// Extends the shares in force without changing them. Used while a new
    /// configuration is rejected: its listener is still the old one, so its
    /// limit must not expire or be replaced by the failed revision's list.
    pub fn renew_user_shares(&self, sent: Instant) {
        let shares = self.user_shares();
        self.hold_user_shares(&shares, sent + crate::user_rate::LEASE);
    }
    fn hold_user_shares(&self, shares: &[UserShare], until: Instant) {
        let mut kept = std::collections::HashSet::new();
        for share in shares {
            let Some(held) = HeldShare::of(share, until) else {
                continue;
            };
            kept.insert(user_key(&share.tenant_id, &share.owner_id));
            self.user_limits
                .get(&share.tenant_id, &share.owner_id)
                .hold(Some(held));
        }
        let mut limits = self.user_limits.0.lock().unwrap();
        for (key, limit) in limits.iter() {
            if !kept.contains(key) {
                limit.hold(None);
            }
        }
        // Users without rules or a share here.
        limits.retain(|key, limit| kept.contains(key) || Arc::strong_count(limit) > 1);
    }
    /// Shares whose lease ran out drop to their fallback. Returns whether any
    /// share is held, which makes the agent sync every second.
    pub fn expire_user_shares(&self) -> bool {
        let held = self.user_limits.held();
        let now = Instant::now();
        for (limit, share) in &held {
            if share.until > now {
                continue;
            }
            let parts = share.parts.map(|part| {
                part.map(|p| SharePart {
                    rate_bytes_per_sec: p.rate_bytes_per_sec.min(p.fallback_bytes_per_sec),
                    ..p
                })
            });
            if parts != share.parts {
                limit.hold(Some(HeldShare { parts, ..*share }));
            }
        }
        !held.is_empty()
    }
    /// The shares in force, kept across agent restarts.
    pub fn user_shares(&self) -> Vec<UserShare> {
        let mut shares: Vec<_> = self
            .user_limits
            .held()
            .into_iter()
            .map(|(limit, share)| {
                let mut out = UserShare {
                    tenant_id: limit.tenant_id.clone(),
                    owner_id: limit.owner_id.clone(),
                    ..Default::default()
                };
                for (direction, part) in USER_LANES.into_iter().zip(share.parts) {
                    out.set_part(direction, part);
                }
                out
            })
            .collect();
        shares.sort_by(|a, b| (&a.tenant_id, &a.owner_id).cmp(&(&b.tenant_id, &b.owner_id)));
        shares
    }
    /// Restores shares saved before a restart, already expired: until the
    /// controller answers, each user gets at most the fallback.
    pub fn restore_user_shares(&self, shares: &[UserShare]) {
        self.hold_user_shares(shares, Instant::now());
        self.expire_user_shares();
    }
    /// Burst credit of every rule and node limit with a burst. The agent
    /// sends it only to controllers that take it.
    pub fn rate_limit_report(&self) -> RateLimitReport {
        let mut bursts = vec![];
        let node = self
            .node_rate
            .bursts()
            .into_iter()
            .map(|b| (String::new(), b));
        let rules: Vec<_> = self.bursts.lock().unwrap().clone();
        let rules = rules.into_iter().flat_map(|(id, shared)| {
            shared
                .rate
                .bursts()
                .into_iter()
                .map(move |b| (id.clone(), b))
        });
        for (rule_id, (direction, credit_bytes, capacity_bytes)) in node.chain(rules) {
            bursts.push(BurstReport {
                rule_id,
                direction,
                credit_bytes,
                capacity_bytes,
            });
        }
        RateLimitReport { bursts }
    }
    /// Open sessions of the `rules` a controller asked for and the block
    /// records changed after `cursor`. The agent sends it only to
    /// controllers that take it. With `terminations`, for a controller that
    /// ends single sessions, it names this run and carries those answers.
    pub fn connection_report(
        &self,
        rules: &[String],
        cursor: &connections::Cursor,
        terminations: Option<Vec<connections::TerminationResult>>,
    ) -> connections::Report {
        let taken_at_ms = now_ms();
        connections::Report {
            snapshots: rules
                .iter()
                .filter(|rule| identifier(rule))
                .take(connections::MAX_SNAPSHOTS)
                .map(|rule| {
                    // Whether each session can end goes, like the run, only
                    // to a controller that asked for answers.
                    let (tcp, udp, sessions) =
                        self.stats.sessions.snapshot(rule, terminations.is_some());
                    connections::Snapshot {
                        rule_id: rule.clone(),
                        taken_at_ms,
                        tcp,
                        udp,
                        sessions,
                        refused: self.stats.blocks.refused(rule),
                    }
                })
                .collect(),
            blocks: self.stats.blocks.after(cursor),
            instance: if terminations.is_some() {
                self.stats.sessions.instance().to_owned()
            } else {
                String::new()
            },
            terminations: terminations.unwrap_or_default(),
        }
    }
    /// Ends the sessions a controller asked for; see
    /// [`connections::Registry::terminate`].
    pub async fn terminate_sessions(
        &self,
        requests: &[connections::Termination],
    ) -> Vec<connections::TerminationResult> {
        self.stats.sessions.terminate(requests).await
    }
    pub fn stats(&self) -> EngineStats {
        let mut stats = self.stats.snapshot();
        let gateway = self.gateway_metrics.lock().unwrap().clone();
        if gateway.gateways > 0 {
            stats.protocol_gateway = Some(gateway);
        }
        stats.user_rates = self
            .user_limits
            .held()
            .into_iter()
            .map(|(limit, share)| UserRateReport {
                tenant_id: limit.tenant_id.clone(),
                owner_id: limit.owner_id.clone(),
                bytes: limit.lanes[0].bytes.load(Ordering::Relaxed),
                waited_ms: limit.lanes[0].waited_us.load(Ordering::Relaxed) / 1000,
                enforced_bytes_per_sec: share.parts[0].map(|p| p.rate_bytes_per_sec),
                upload: share.parts[1].map(|p| limit.lanes[1].report(p)),
                download: share.parts[2].map(|p| limit.lanes[2].report(p)),
            })
            .collect();
        stats.meter = Some(self.meter.stats());
        for runtime in self.health_runtimes.lock().unwrap().iter() {
            if let Some(health) = &runtime.health {
                stats
                    .target_health
                    .extend(health.reports(&runtime.spec, &runtime.target_active));
            }
        }
        let preferred: HashMap<_, _> = stats
            .target_health
            .iter()
            .filter(|r| r.eligible && r.selection_reason != "draining")
            .fold(HashMap::new(), |mut map, r| {
                map.entry((r.rule_id.clone(), r.listen_port, r.protocol.tcp()))
                    .and_modify(|p: &mut u16| *p = (*p).min(r.priority))
                    .or_insert(r.priority);
                map
            });
        for report in &mut stats.target_health {
            if report.eligible
                && report.selection_reason != "draining"
                && preferred
                    .get(&(
                        report.rule_id.clone(),
                        report.listen_port,
                        report.protocol.tcp(),
                    ))
                    .is_some_and(|&priority| report.priority > priority)
            {
                report.selection_reason = "standby".into();
            }
        }
        stats
    }
    pub async fn revision(&self) -> u64 {
        self.inner
            .lock()
            .await
            .config
            .as_ref()
            .map(|c| c.revision)
            .unwrap_or(0)
    }

    /// Activates `config`, or keeps the running revision and returns why
    /// not. If that revision lost a listener on the way, the error says so
    /// first: the revision then runs without it. Removed listeners whose
    /// sockets associations still hold come next.
    pub async fn apply(&self, config: NodeConfig) -> Result<()> {
        let Err(error) = self.change(config).await else {
            return Ok(());
        };
        let mut inner = self.inner.lock().await;
        inner.lingering.retain(|(_, work)| !work.is_empty());
        let mut notes = vec![];
        if !inner.closed.is_empty() {
            notes.push(format!(
                "listeners of the running revision are closed and could not be reopened: {}",
                inner.closed.join(", ")
            ));
        }
        if !inner.lingering.is_empty() {
            let held: Vec<_> = inner
                .lingering
                .iter()
                .map(|(listener, work)| format!("{listener} ({} association(s))", work.len()))
                .collect();
            notes.push(format!(
                "removed listeners are still held by their associations: {}",
                held.join(", ")
            ));
        }
        if notes.is_empty() {
            return Err(error);
        }
        let message = format!("{}; {error}", notes.join("; "));
        Err(error.context(message))
    }

    async fn change(&self, config: NodeConfig) -> Result<()> {
        config.validate()?;
        let mut inner = self.inner.lock().await;
        ensure!(!inner.stopped, "engine stopped");
        // New quotas, expiry and periods apply to allowance reserved after this point.
        self.meter.release().await?;
        if let Some(old) = &inner.config {
            ensure!(config.node_id == old.node_id, "node identity mismatch");
            ensure!(config.revision >= old.revision, "stale config rejected");
            if config.revision == old.revision {
                ensure!(
                    serde_json::to_value(&config)? == serde_json::to_value(old)?,
                    "same revision with changed content"
                );
                return Ok(());
            }
        }
        let gateway_plan = if config
            .rules
            .iter()
            .any(|r| r.enabled && r.protocol_gateway.is_some())
        {
            let executable = self
                .gateway_executable
                .as_deref()
                .context("protocol gateways require local RELAY_PROTOCOL_ENGINE configuration")?;
            crate::gateway::Plan::prepare(&config, self.tls_directory.as_deref(), executable)
                .await?
        } else {
            None
        };
        let mut wanted = HashMap::new();
        let mut rules = HashMap::new();
        // Cloned so an early rejection leaves the running rules' replay state
        // untouched; the pruned map is installed only after a successful swap.
        let mut salts = inner.shadowsocks_salts.clone();
        let mut staged = HashMap::new();
        let mut resolvers = HashMap::new();
        let mut deferred = vec![];
        let topology = Topology::build(&config, local_ips()?)?;
        for spec in config.rules.iter().filter(|r| r.enabled) {
            network::preflight(spec)
                .with_context(|| format!("outbound binding preflight failed for {}", spec.id))?;
            let resolver = if let Some(existing) = resolvers
                .get(&spec.dns_cache)
                .or_else(|| inner.resolvers.get(&spec.dns_cache))
            {
                Arc::clone(existing)
            } else {
                Arc::new(TargetResolver::new(
                    spec.dns_cache.as_ref(),
                    self.firewall.clone(),
                )?)
            };
            resolvers.insert(spec.dns_cache.clone(), resolver.clone());
            let runtime = if let Some(old) = inner.rules.get(&spec.id).filter(|old| {
                old.spec == *spec && !spec.uses_tls() && spec.protocol_gateway.is_none()
            }) {
                old.clone()
            } else {
                let tls_spec = spec.clone();
                let directory = self.tls_directory.clone();
                let tls = tokio::task::spawn_blocking(move || {
                    PreparedTls::load(&tls_spec, directory.as_deref())
                })
                .await??;
                // An empty host key means the controller did not add the
                // managed one: the configuration is refused, not served
                // without a host key.
                let ssh = spec
                    .inbound_ssh
                    .as_ref()
                    .map(|config| crate::ssh::Server::new(config, spec).map(Arc::new))
                    .transpose()?;
                let mut new = RuntimeRule::new(
                    spec.clone(),
                    inner.rules.get(&spec.id).map(|old| old.shared.clone()),
                    tls,
                    resolver,
                    self.routes.clone(),
                    RuleResources {
                        reverse: self.reverse.clone(),
                        gate: self.gate,
                        gateway_auth: gateway_plan
                            .as_ref()
                            .and_then(|p| p.auth.get(&spec.id))
                            .cloned(),
                        gateway_upstream: gateway_plan.as_ref().and_then(|p| p.upstream(&spec.id)),
                        mptcp: self.stats.mptcp.clone(),
                        node_rate: self.node_rate.clone(),
                        user_limit: Some(self.user_limits.get(&spec.tenant_id, &spec.owner_id)),
                        salts: spec.inbound_shadowsocks.as_ref().map(|config| {
                            let key = shadowsocks::replay_key(config)
                                .expect("Shadowsocks configuration validated above");
                            salts
                                .entry(key)
                                .or_insert_with(|| {
                                    Arc::new(StdMutex::new(shadowsocks::Salts::default()))
                                })
                                .clone()
                        }),
                        firewall: self.firewall.clone(),
                        ssh,
                    },
                );
                if let Some(old) = inner.rules.get(&spec.id)
                    && old.spec.health_check == spec.health_check
                    && old.spec.expires_at_ms == spec.expires_at_ms
                    && crate::topology::route_signature(&old.spec)
                        == crate::topology::route_signature(spec)
                    && old.tls.fingerprint == new.tls.fingerprint
                {
                    new.health = old.health.clone();
                }
                if let Some(old) = inner.rules.get(&spec.id).filter(|old| {
                    !security_policy_changed(&old.spec, spec)
                        && old.tls.fingerprint == new.tls.fingerprint
                }) {
                    new.cancel = old.cancel.clone();
                    new.multipath_server = old.multipath_server.clone();
                    new.multipath_client = old.multipath_client.clone();
                }
                Arc::new(new)
            };
            rules.insert(spec.id.clone(), runtime.clone());
            for key in listener_keys(spec) {
                wanted.insert(key, runtime.clone());
                if let Some(existing) = inner.listeners.get(&key) {
                    ensure!(
                        !key.tcp
                            || existing.update.borrow().spec.mptcp_inbound()
                                == spec.mptcp_inbound(),
                        "changing MPTCP listener mode on an active port requires disabling and applying the rule first"
                    );
                    ensure!(
                        existing.rule_id == spec.id,
                        "listener ownership change requires removing the old listener first"
                    );
                    // A protocol gateway's public listener is another kind.
                    ensure!(
                        public(&existing.update.borrow().spec, key) == public(spec, key),
                        "turning a rule into a protocol gateway or back on an active port requires disabling and applying the rule first"
                    );
                } else {
                    match StagedSocket::bind(key, spec) {
                        Ok(socket) => {
                            staged.insert(key, socket);
                        }
                        Err(error)
                            if error.downcast_ref::<std::io::Error>().map(|e| e.kind())
                                == Some(std::io::ErrorKind::AddrInUse) =>
                        {
                            deferred.push((key, error))
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
        }
        // Moving a listener between one address and the wildcard on the same
        // port cannot bind while the old listener is open, so that old
        // listener closes first; the port is closed for the time of one bind.
        // Any later failure reopens it before returning.
        let mut released = vec![];
        if !deferred.is_empty() {
            let blockers: Vec<Vec<_>> = deferred
                .iter()
                .map(|(key, _)| {
                    inner
                        .listeners
                        .keys()
                        .filter(|old| {
                            !wanted.contains_key(old)
                                && overlapping(
                                    **old,
                                    public(&inner.listeners[*old].update.borrow().spec, **old),
                                    *key,
                                    public(&wanted[key].spec, *key),
                                )
                        })
                        .copied()
                        .collect()
                })
                .collect();
            // Something other than this node's own old listener holds the port.
            if let Some(index) = blockers.iter().position(Vec::is_empty) {
                return Err(deferred.swap_remove(index).1);
            }
            let mut blocking: Vec<_> = blockers.into_iter().flatten().collect();
            blocking.sort_by_key(|key| (key.address, key.tcp));
            blocking.dedup();
            for key in blocking {
                let listener = inner.listeners.remove(&key).expect("listed above");
                released.push((key, listener.update.borrow().clone()));
                if let Err(error) = listener.release(key, self.release_wait).await {
                    self.reopen(&mut inner, released, &mut staged);
                    return Err(error);
                }
            }
            for (key, _) in deferred {
                match StagedSocket::bind(key, &wanted[&key].spec) {
                    Ok(socket) => {
                        staged.insert(key, socket);
                    }
                    Err(error) => {
                        self.reopen(&mut inner, released, &mut staged);
                        return Err(error);
                    }
                }
            }
        }
        // Gateway generations authenticate with fresh private bridge credentials.
        // Their public sockets can start here, but cannot forward through the old
        // native runtimes before this transaction installs the matching credentials.
        let previous_gateway = inner.gateway.as_ref().map(|r| r.plan.clone());
        if let Some(mut running) = inner.gateway.take() {
            running.stop().await;
        }
        let mut next_gateway = if let Some(plan) = &gateway_plan {
            match plan
                .start(
                    self.gateway_executable.clone().expect("validated"),
                    self.gateway_metrics.clone(),
                )
                .await
            {
                Ok(running) => Some(running),
                Err(error) => {
                    self.reopen(&mut inner, released, &mut staged);
                    self.restore_gateway(&mut inner, previous_gateway).await?;
                    return Err(error);
                }
            }
        } else {
            None
        };
        // All native binds and the gateway startup have succeeded before the durable commit.
        let db = self.store.clone();
        let saved = config.clone();
        if let Err(error) = tokio::task::spawn_blocking(move || db.save_agent_config(&saved))
            .await
            .map_err(anyhow::Error::from)
            .and_then(|saved| saved)
        {
            if let Some(running) = &mut next_gateway {
                running.stop().await;
            }
            self.reopen(&mut inner, released, &mut staged);
            self.restore_gateway(&mut inner, previous_gateway).await?;
            return Err(error);
        }
        self.routes.install(topology);
        for (id, old) in &inner.rules {
            if !rules.get(id).is_some_and(|new| Arc::ptr_eq(old, new)) {
                paths::clear(old);
            }
            if let Some(health) = &old.health
                && !rules
                    .get(id)
                    .and_then(|new| new.health.as_ref())
                    .is_some_and(|next| Arc::ptr_eq(health, next))
            {
                health.cancel();
            }
            if let Some(prewarm) = &old.prewarm
                && !rules
                    .get(id)
                    .and_then(|new| new.prewarm.as_ref())
                    .is_some_and(|next| Arc::ptr_eq(prewarm, next))
            {
                prewarm.stop.cancel();
            }
            match rules.get(id) {
                None => old.cancel.cancel(),
                Some(new)
                    if security_policy_changed(&old.spec, &new.spec)
                        || old.tls.fingerprint != new.tls.fingerprint =>
                {
                    old.cancel.cancel()
                }
                _ => {}
            }
        }
        self.node_rate.set(Pace::lanes(
            config.rate_bytes_per_sec,
            config.rate_limits.as_ref(),
        ));
        let mut bursts = vec![];
        for runtime in rules.values() {
            runtime.shared.rate.set(Pace::lanes(
                runtime.spec.rate_bytes_per_sec,
                runtime.spec.rate_limits.as_ref(),
            ));
            if runtime.spec.rate_limits.is_some_and(|l| {
                l.burst.is_some() || l.upload_burst.is_some() || l.download_burst.is_some()
            }) {
                bursts.push((runtime.spec.id.clone(), runtime.shared.clone()));
            }
            if let Some(health) = &runtime.health
                && !inner
                    .rules
                    .get(&runtime.spec.id)
                    .and_then(|old| old.health.as_ref())
                    .is_some_and(|old| Arc::ptr_eq(old, health))
            {
                start_health(
                    runtime.clone(),
                    self.probe_slots.clone(),
                    self.stats.clone(),
                    self.tasks.clone(),
                );
            }
            if let Some(prewarm) = &runtime.prewarm
                && !inner
                    .rules
                    .get(&runtime.spec.id)
                    .and_then(|old| old.prewarm.as_ref())
                    .is_some_and(|old| Arc::ptr_eq(old, prewarm))
            {
                start_prewarm(runtime.clone(), self.tasks.clone());
            }
        }
        let removed: Vec<_> = inner
            .listeners
            .keys()
            .filter(|key| !wanted.contains_key(key))
            .copied()
            .collect();
        for key in removed {
            if let Some(listener) = inner.listeners.remove(&key) {
                // The new revision is saved, so this change stands. A
                // listener whose associations outlast the wait is named by
                // every later failed change, such as one that binds its port.
                let name = format!(
                    "{} {} of rule {}",
                    if key.tcp { "TCP" } else { "UDP" },
                    key.address,
                    listener.rule_id
                );
                let work = listener.work.clone();
                if let Err(error) = listener.release(key, self.release_wait).await {
                    tracing::error!(error = %format!("{error:#}"), "removed listener not released");
                    inner.lingering.push((name, work));
                }
            }
        }
        for (key, runtime) in wanted {
            if let Some(existing) = inner.listeners.get(&key) {
                existing.update.send_replace(runtime);
                continue;
            }
            let socket = staged.remove(&key).expect("every new listener staged");
            inner
                .listeners
                .insert(key, self.start_listener(runtime, socket));
        }
        let mut health_runtimes: Vec<_> = rules
            .values()
            .filter(|r| r.health.is_some())
            .cloned()
            .collect();
        health_runtimes.sort_by(|a, b| a.spec.id.cmp(&b.spec.id));
        *self.health_runtimes.lock().unwrap() = health_runtimes;
        bursts.sort_by(|a, b| a.0.cmp(&b.0));
        *self.bursts.lock().unwrap() = bursts;
        // Counters of removed rules or changed targets would only grow the report.
        self.stats
            .hops
            .lock()
            .unwrap()
            .retain(|(rule, index, address), _| {
                rules.get(rule).is_some_and(|runtime| {
                    index.is_none_or(|i| {
                        runtime
                            .spec
                            .targets
                            .get(i)
                            .is_some_and(|t| t.address == *address)
                    })
                })
            });
        // A set the previous policy had stays only while a rule uses it.
        self.firewall.retain(
            config
                .rules
                .iter()
                .filter_map(|r| r.firewall_inbound_set.clone())
                .collect(),
        );
        inner.rules = rules;
        inner.resolvers = resolvers;
        inner.config = Some(config);
        inner.closed.clear();
        inner.lingering.retain(|(_, work)| !work.is_empty());
        inner.gateway = next_gateway;
        if inner.gateway.is_none() {
            *self.gateway_metrics.lock().unwrap() = Default::default();
        }
        // Old runtimes are gone now; keep only replay state still in use.
        salts.retain(|_, cache| Arc::strong_count(cache) > 1);
        inner.shadowsocks_salts = salts;
        Ok(())
    }

    async fn restore_gateway(
        &self,
        inner: &mut EngineInner,
        plan: Option<Arc<crate::gateway::Plan>>,
    ) -> Result<()> {
        inner.gateway = if let Some(plan) = plan {
            Some(
                plan.start(
                    self.gateway_executable
                        .clone()
                        .context("gateway executable unavailable during rollback")?,
                    self.gateway_metrics.clone(),
                )
                .await
                .context("previous gateway could not be restarted")?,
            )
        } else {
            *self.gateway_metrics.lock().unwrap() = Default::default();
            None
        };
        Ok(())
    }

    fn start_listener(&self, runtime: Arc<RuntimeRule>, socket: StagedSocket) -> ListenerHandle {
        let (update, receiver) = watch::channel(runtime.clone());
        let stop = CancellationToken::new();
        let work = TaskTracker::new();
        let task = match socket {
            StagedSocket::Tcp(socket) => tokio::spawn(tcp_listener(
                socket,
                receiver,
                stop.clone(),
                self.meter.clone(),
                self.stats.clone(),
                self.tasks.clone(),
            )),
            StagedSocket::Udp(socket) => tokio::spawn(udp_listener(
                socket,
                receiver,
                stop.clone(),
                self.meter.clone(),
                self.stats.clone(),
                Spawner {
                    tasks: self.tasks.clone(),
                    work: work.clone(),
                },
            )),
            StagedSocket::GatewayTcp(socket) => tokio::spawn(gateway_front::tcp(
                socket,
                receiver,
                stop.clone(),
                self.stats.clone(),
                self.tasks.clone(),
            )),
            StagedSocket::GatewayUdp(socket) => tokio::spawn(gateway_front::udp(
                socket,
                receiver,
                stop.clone(),
                self.stats.clone(),
                self.tasks.clone(),
            )),
        };
        ListenerHandle {
            rule_id: runtime.spec.id.clone(),
            update,
            stop,
            task,
            work,
        }
    }

    /// Restores listeners closed for a handover that did not complete. The
    /// new sockets staged for it close first: one of them can hold the
    /// address an old listener needs, such as a wildcard on the same port.
    fn reopen(
        &self,
        inner: &mut EngineInner,
        released: Vec<(ListenerKey, Arc<RuntimeRule>)>,
        staged: &mut HashMap<ListenerKey, StagedSocket>,
    ) {
        staged.clear();
        for (key, runtime) in released {
            match StagedSocket::bind(key, &runtime.spec) {
                Ok(socket) => {
                    inner
                        .listeners
                        .insert(key, self.start_listener(runtime, socket));
                }
                Err(error) => {
                    let listener = format!(
                        "{} {} of rule {} ({error:#})",
                        if key.tcp { "TCP" } else { "UDP" },
                        key.address,
                        runtime.spec.id
                    );
                    tracing::error!(%listener, "previous listener could not be reopened");
                    inner.closed.push(listener);
                }
            }
        }
    }

    pub async fn shutdown(&self) -> Result<()> {
        let mut inner = self.inner.lock().await;
        inner.stopped = true;
        if let Some(mut gateway) = inner.gateway.take() {
            gateway.stop().await;
        }
        for runtime in inner.rules.values() {
            runtime.cancel.cancel();
            if let Some(health) = &runtime.health {
                health.cancel();
            }
            if let Some(prewarm) = &runtime.prewarm {
                prewarm.stop.cancel();
            }
        }
        for listener in inner.listeners.values() {
            listener.stop.cancel();
        }
        for (_, listener) in inner.listeners.drain() {
            let _ = listener.task.await;
        }
        self.tasks.close();
        self.tasks.wait().await;
        self.reverse.shutdown();
        self.health_runtimes.lock().unwrap().clear();
        self.bursts.lock().unwrap().clear();
        self.meter.barrier().await?;
        Ok(())
    }
}

fn security_policy_changed(old: &Rule, new: &Rule) -> bool {
    if old.protocol_gateway != new.protocol_gateway || old.mptcp != new.mptcp {
        return true;
    }
    old.inbound_multipath != new.inbound_multipath
        || old.outbound_multipath != new.outbound_multipath
        || old.budget_ids != new.budget_ids
        || ((crate::topology::participates(old) || crate::topology::participates(new))
            && crate::topology::route_signature(old) != crate::topology::route_signature(new))
        || old.inbound_websocket != new.inbound_websocket
        || old.targets.iter().any(|previous| {
            new.targets.iter().any(|current| {
                current.address == previous.address && current.websocket != previous.websocket
            })
        })
        || old
            .targets
            .iter()
            .filter_map(|t| t.websocket.as_ref())
            .collect::<Vec<_>>()
            != new
                .targets
                .iter()
                .filter_map(|t| t.websocket.as_ref())
                .collect::<Vec<_>>()
        || old.inbound_proxy != new.inbound_proxy
        || old.inbound_shadowsocks != new.inbound_shadowsocks
        || old.inbound_socks5 != new.inbound_socks5
        || old.inbound_http_connect != new.inbound_http_connect
        || old.inbound_http2_connect != new.inbound_http2_connect
        || crate::ssh::ends_sessions(old.inbound_ssh.as_ref(), new.inbound_ssh.as_ref())
        || old.egress_proxy != new.egress_proxy
        || old.allow_destinations != new.allow_destinations
        || old.deny_destinations != new.deny_destinations
        || old.targets.iter().any(|previous| {
            new.targets.iter().any(|current| {
                current.address == previous.address
                    && current.proxy_protocol != previous.proxy_protocol
            })
        })
        || old
            .targets
            .iter()
            .filter_map(|t| t.proxy_protocol.as_ref())
            .collect::<Vec<_>>()
            != new
                .targets
                .iter()
                .filter_map(|t| t.proxy_protocol.as_ref())
                .collect::<Vec<_>>()
        || old.outbound_bind != new.outbound_bind
        || old.dns_cache != new.dns_cache
        || old.port_mapping != new.port_mapping
        || old.inbound_tls != new.inbound_tls
        || old
            .targets
            .iter()
            .filter_map(|t| t.tls.as_ref())
            .collect::<Vec<_>>()
            != new
                .targets
                .iter()
                .filter_map(|t| t.tls.as_ref())
                .collect::<Vec<_>>()
        || old.meter_epoch != new.meter_epoch
        || old.protocol != new.protocol
        || old.allow_sources != new.allow_sources
        || old.deny_sources != new.deny_sources
        || old.firewall_inbound_set != new.firewall_inbound_set
        || old.expires_at_ms != new.expires_at_ms
        || old.quota_bytes != new.quota_bytes
        || old.rate_bytes_per_sec != new.rate_bytes_per_sec
        || old.rate_limits != new.rate_limits
        || old.idle_timeout_secs != new.idle_timeout_secs
}

async fn tcp_listener(
    listener: TcpListener,
    updates: watch::Receiver<Arc<RuntimeRule>>,
    stop: CancellationToken,
    meter: Meter,
    stats: Arc<Counters>,
    tasks: TaskTracker,
) {
    let inlet = ListenerKey {
        address: listener.local_addr().expect("bound TCP listener"),
        tcp: true,
    };
    loop {
        let accepted =
            tokio::select! {biased;_=stop.cancelled()=>break,result=listener.accept()=>result};
        let (stream, peer) = match accepted {
            Ok(pair) => pair,
            Err(error) => {
                tracing::warn!(%error,"TCP accept failed");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let rule = updates.borrow().clone();
        if !rule.accepts_transport(peer) {
            stats.rejected_connections.fetch_add(1, Ordering::Relaxed);
            rule.refuse(&stats, false, peer, true);
            continue;
        }
        let Some(guard) = CountGuard::acquire(
            rule.shared.tcp.clone(),
            rule.spec.max_connections as usize,
            stats.clone(),
            true,
        ) else {
            stats.rejected_connections.fetch_add(1, Ordering::Relaxed);
            let limit = rule.spec.max_connections;
            stats.blocks.record(
                &rule.key,
                rule.kinds[0],
                peer.ip(),
                Reason::ConnectionLimit,
                || format!("limit {limit} connections"),
            );
            continue;
        };
        stats.accepted_tcp.fetch_add(1, Ordering::Relaxed);
        // Listed until the task and the tasks it spawned end, however they end.
        let session = stats.sessions.track(
            &rule.key,
            rule.kinds[0],
            false,
            peer,
            connections::terminable(&rule.spec, false),
        );
        let meter = meter.clone();
        let stats = stats.clone();
        tasks.spawn(async move {
            // A session that fails while this is unset counts as an inbound
            // setup failure; cancelled sessions count as neither.
            let settled = AtomicBool::new(false);
            let outcome=tokio::select!{biased;_=rule.cancel.cancelled()=>Ok(()),_=session.cancelled()=>Ok(()),result=tcp_session(stream,inlet,rule.clone(),meter,stats.clone(),guard,session.tasks(),&settled,&session)=>result};
            session.finish().await;
            if let Err(error)=outcome {
                if !settled.load(Ordering::Relaxed) {
                    stats.record_hop(&rule.spec.id, None, Err(SetupFailure::of(&error)));
                }
                stats.failed_connections.fetch_add(1,Ordering::Relaxed);tracing::debug!(rule_id=%rule.spec.id,%error,"TCP session ended");
            }
        });
    }
}

/// A target connection opened up to the point where its PROXY header is
/// written: plain TCP when the header precedes TLS, otherwise after TLS.
struct Dialed {
    mptcp: Option<crate::mptcp::Guard>,
    stream: DialedStream,
    local: SocketAddr,
    address: SocketAddr,
    route: LoopGuard,
    opened: Instant,
}
enum DialedStream {
    Tcp(TcpStream),
    Ready(BoxStream),
}
impl Dialed {
    /// True while the peer has neither closed nor sent anything; a relay
    /// waiting for the PROXY header sends nothing first.
    fn idle_and_open(&mut self) -> bool {
        let mut byte = [0u8; 1];
        match &mut self.stream {
            DialedStream::Tcp(stream) => matches!(
                stream.try_read(&mut byte),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock
            ),
            DialedStream::Ready(stream) => stream.read(&mut byte).now_or_never().is_none(),
        }
    }
}

async fn dial_target(
    rule: &RuntimeRule,
    index: usize,
    address: SocketAddr,
    inlet: ListenerKey,
) -> Result<Dialed> {
    let route = rule.routes.reserve(inlet, address)?;
    let bind = rule
        .spec
        .outbound_multipath
        .as_ref()
        .and_then(|spec| spec.paths[index].outbound_bind.as_ref())
        .or(rule.spec.outbound_bind.as_ref());
    let stream = network::connect_tcp(bind, address, rule.spec.mptcp_outbound()).await?;
    let mptcp = rule.mptcp.track(
        &stream,
        rule.spec.mptcp_outbound(),
        &rule.spec.id,
        "outbound",
    )?;
    stream.set_nodelay(true)?;
    let local = stream.local_addr()?;
    let header_first = rule.spec.targets[index]
        .proxy_protocol
        .as_ref()
        .is_some_and(|p| p.placement == ProxyPlacement::BeforeTls);
    let stream = if header_first {
        DialedStream::Tcp(stream)
    } else {
        DialedStream::Ready(rule.tls.connect(index, stream).await?)
    };
    Ok(Dialed {
        mptcp,
        stream,
        local,
        address,
        route,
        opened: Instant::now(),
    })
}

/// Writes the PROXY header and completes TLS and WebSocket setup.
/// `tasks` takes a WebSocket target's driver (see [`websocket::connect`]).
async fn activate_target(
    rule: &RuntimeRule,
    index: usize,
    dialed: Dialed,
    info: Option<ConnectionInfo>,
    tasks: &TaskTracker,
) -> Result<(BoxStream, LoopGuard)> {
    let info = info.unwrap_or(ConnectionInfo {
        source: dialed.local,
        destination: dialed.address,
    });
    let policy = rule.spec.targets[index].proxy_protocol.as_ref();
    let mut stream = match dialed.stream {
        DialedStream::Tcp(mut stream) => {
            if let Some(policy) = policy {
                stream
                    .write_all(&proxy::encode(policy, true, info)?)
                    .await?;
            }
            rule.tls.connect(index, stream).await?
        }
        DialedStream::Ready(mut stream) => {
            if let Some(policy) = policy {
                stream
                    .write_all(&proxy::encode(policy, true, info)?)
                    .await?;
                stream.flush().await?;
            }
            stream
        }
    };
    if let Some(spec) = &rule.spec.targets[index].websocket {
        stream = websocket::connect(
            stream,
            spec,
            rule.spec.targets[index].tls.is_some(),
            Duration::from_millis(rule.spec.connect_timeout_ms),
            tasks,
        )
        .await?;
    }
    Ok((transport::hold(stream, dialed.mptcp), dialed.route))
}

async fn open_tcp_target(
    rule: &RuntimeRule,
    index: usize,
    address: SocketAddr,
    inlet: ListenerKey,
    info: Option<ConnectionInfo>,
    tasks: &TaskTracker,
) -> Result<(BoxStream, LoopGuard)> {
    let dialed = dial_target(rule, index, address, inlet).await?;
    activate_target(rule, index, dialed, info, tasks).await
}

/// Per target, connections opened before clients need them. A rule's set is
/// replaced, and its connections closed, whenever the rule itself changes.
struct PrewarmSet {
    stop: CancellationToken,
    targets: Vec<Option<Prewarm>>,
}
struct Prewarm {
    size: usize,
    ready: StdMutex<VecDeque<Dialed>>,
    taken: tokio::sync::Notify,
}
impl PrewarmSet {
    fn new(spec: &Rule) -> Option<Arc<Self>> {
        let targets: Vec<_> = spec
            .targets
            .iter()
            .map(|target| {
                target
                    .prewarm
                    .filter(|_| !target.draining)
                    .map(|size| Prewarm {
                        size: usize::from(size),
                        ready: StdMutex::default(),
                        taken: Default::default(),
                    })
            })
            .collect();
        targets.iter().any(Option::is_some).then(|| {
            Arc::new(Self {
                stop: CancellationToken::new(),
                targets,
            })
        })
    }
}
impl Prewarm {
    fn take(&self) -> Option<Dialed> {
        let max_age = Duration::from_millis(PREWARM_MAX_AGE_MS);
        let found = {
            let mut ready = self.ready.lock().unwrap();
            std::iter::from_fn(|| ready.pop_front())
                .find_map(|mut d| (d.opened.elapsed() < max_age && d.idle_and_open()).then_some(d))
        };
        self.taken.notify_one();
        found
    }
}
fn start_prewarm(rule: Arc<RuntimeRule>, tasks: TaskTracker) {
    let Some(set) = rule.prewarm.clone() else {
        return;
    };
    for index in 0..set.targets.len() {
        if set.targets[index].is_some() {
            tasks.spawn(fill_prewarm(rule.clone(), set.clone(), index));
        }
    }
}
async fn fill_prewarm(rule: Arc<RuntimeRule>, set: Arc<PrewarmSet>, index: usize) {
    let pool = set.targets[index].as_ref().expect("pool exists");
    let max_age = Duration::from_millis(PREWARM_MAX_AGE_MS);
    let inlet = ListenerKey {
        address: rule.spec.listen,
        tcp: true,
    };
    let mut backoff = Duration::from_millis(500);
    loop {
        // A paused target keeps no idle connections; filling resumes when a
        // timed pause ends.
        let target = &rule.spec.targets[index];
        if target.paused_at(now_ms()) {
            pool.ready.lock().unwrap().clear();
            let resume = target
                .paused_until_ms
                .map(|until| Duration::from_millis(until.saturating_sub(now_ms()).max(1) as u64));
            tokio::select! {
                biased;
                _ = set.stop.cancelled() => return,
                _ = async {
                    match resume {
                        Some(wait) => sleep(wait).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {}
            }
            continue;
        }
        let full_until = {
            let mut ready = pool.ready.lock().unwrap();
            ready.retain(|d| d.opened.elapsed() < max_age);
            (ready.len() >= pool.size).then(|| ready.front().expect("full pool").opened + max_age)
        };
        if let Some(expiry) = full_until {
            tokio::select! {
                biased;
                _ = set.stop.cancelled() => return,
                _ = pool.taken.notified() => {}
                _ = sleep_until(expiry) => {}
            }
            continue;
        }
        let dial = async {
            let target = rule.spec.target_address(index, rule.spec.listen.port())?;
            let mut last = None;
            let addresses = rule.resolver.resolve(&target).await?;
            for address in rule.permitted(&target, addresses)? {
                match dial_target(&rule, index, address, inlet).await {
                    Ok(dialed) => return Ok(dialed),
                    Err(error) => last = Some(error),
                }
            }
            Err(last.unwrap_or_else(|| anyhow::anyhow!("target has no addresses")))
        };
        let deadline = Instant::now() + Duration::from_millis(rule.spec.connect_timeout_ms);
        let dialed = tokio::select! {
            biased;
            _ = set.stop.cancelled() => return,
            dialed = timeout_at(deadline, dial) => dialed,
        };
        if let Ok(Ok(dialed)) = dialed {
            pool.ready.lock().unwrap().push_back(dialed);
            backoff = Duration::from_millis(500);
        } else {
            tokio::select! {
                biased;
                _ = set.stop.cancelled() => return,
                _ = sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }
}

/// How long a target may take before the next candidate is dialed alongside
/// it: four probe round trips but at least 250 ms, or 1 s when unmeasured.
fn hedge_delay(rule: &RuntimeRule, index: usize, inlet: ListenerKey) -> Duration {
    rule.health
        .as_ref()
        .and_then(|health| {
            health
                .point(index, inlet.address.port(), inlet.tcp)
                .selection_latency_us()
        })
        .map_or(Duration::from_secs(1), |us| {
            Duration::from_micros(us * 4).max(Duration::from_millis(250))
        })
}

fn local_bind_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    if ip.is_unspecified() {
        if ip.is_ipv4() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        }
    } else {
        ip
    }
}

fn bind_peer_allowed(
    rule: &RuntimeRule,
    server: &socks5::Server,
    requested: &shadowsocks::Destination,
    peer: SocketAddr,
) -> bool {
    let shadowsocks::Destination::Ip(requested) = requested else {
        return false;
    };
    if (!requested.ip().is_unspecified() && requested.ip() != peer.ip())
        || (requested.port() != 0 && requested.port() != peer.port())
    {
        return false;
    }
    rule.firewall_refusal(peer.ip()).is_none()
        && rule.spec.permits(peer.ip())
        && rule.permitted(&peer.to_string(), vec![peer]).is_ok()
        && server.permits(peer.ip())
}

/// Why a target was not connected: the kind counted per hop, the text,
/// and the block to record only if all alternatives fail.
type TargetFailure = (SetupFailure, String, Option<Reason>);

fn target_block(error: &anyhow::Error) -> Option<Reason> {
    if error.is::<FirewallDenied>() {
        Some(Reason::Firewall)
    } else if error.is::<DestinationDenied>() {
        Some(Reason::DestinationDenied)
    } else {
        None
    }
}
/// Dials one target: a pre-warmed connection first, then a fresh one.
async fn try_target(
    rule: &RuntimeRule,
    index: usize,
    info: ConnectionInfo,
    inlet: ListenerKey,
    stats: &Counters,
    deadline: Instant,
    tasks: &TaskTracker,
) -> Result<(BoxStream, LoopGuard, Option<SocketAddr>), TargetFailure> {
    if let Some(tunnel) = &rule.spec.reverse_tunnel {
        let Some(server) = &rule.reverse else {
            return Err((
                SetupFailure::Other,
                "reverse tunnel server unavailable".into(),
                None,
            ));
        };
        let idle = Duration::from_secs(rule.spec.idle_timeout_secs);
        return match timeout_at(deadline, server.open_stream(tunnel, idle)).await {
            Ok(Ok(stream)) => Ok((Box::new(stream), LoopGuard::none(), None)),
            // The private server's outbound set refused the target: a
            // firewall block of this client, recorded here.
            Ok(Err(error)) => {
                let refused = error.is::<crate::reverse_mux::managed::Refused>();
                Err((
                    SetupFailure::Other,
                    error.to_string(),
                    refused.then_some(Reason::Firewall),
                ))
            }
            Err(_) => Err((
                SetupFailure::Timeout,
                "reverse tunnel connection timed out".into(),
                None,
            )),
        };
    }
    let mut last = None;
    let target = rule
        .spec
        .target_address(index, inlet.address.port())
        .map_err(|error| (SetupFailure::Other, error.to_string(), None))?;
    let addresses = match timeout_at(deadline, rule.resolver.resolve(&target)).await {
        Ok(Ok(addresses)) => addresses,
        // Every DNS server of the rule refused by the outbound set (B.2): a
        // DNS failure, recorded as the set's block.
        Ok(Err(error)) => {
            return Err((SetupFailure::Dns, error.to_string(), target_block(&error)));
        }
        Err(_) => {
            return Err((
                SetupFailure::Timeout,
                "target resolution timed out".into(),
                None,
            ));
        }
    };
    let addresses = match rule.permitted(&target, addresses) {
        Ok(addresses) => addresses,
        Err(error) => {
            return Err((
                SetupFailure::Other,
                format!("{error:#}"),
                target_block(&error),
            ));
        }
    };
    if let Some(dialed) = rule
        .prewarm
        .as_ref()
        .and_then(|set| set.targets[index].as_ref())
        .and_then(Prewarm::take)
    {
        // A pre-warmed connection that fails to activate falls back to a fresh dial.
        if rule.permitted(&target, vec![dialed.address]).is_err() {
            last = Some((
                SetupFailure::Other,
                "pre-warmed destination denied by rule policy".into(),
                None,
            ));
        } else {
            let remote = dialed.address;
            match timeout_at(
                deadline,
                activate_target(rule, index, dialed, Some(info), tasks),
            )
            .await
            {
                Ok(Ok((stream, route))) => {
                    stats.prewarmed_connections.fetch_add(1, Ordering::Relaxed);
                    return Ok((stream, route, Some(remote)));
                }
                Ok(Err(error)) => last = Some((SetupFailure::of(&error), error.to_string(), None)),
                Err(_) => {
                    last = Some((
                        SetupFailure::Timeout,
                        "pre-warmed connection timed out".into(),
                        None,
                    ))
                }
            }
        }
    }
    for address in addresses {
        match timeout_at(
            deadline,
            open_tcp_target(rule, index, address, inlet, Some(info), tasks),
        )
        .await
        {
            Ok(Ok((stream, route))) => return Ok((stream, route, Some(address))),
            Ok(Err(error)) => last = Some((SetupFailure::of(&error), error.to_string(), None)),
            Err(_) => {
                return Err((
                    SetupFailure::Timeout,
                    "target connection timed out".into(),
                    None,
                ));
            }
        }
    }
    Err(last.unwrap_or((SetupFailure::Other, String::new(), None)))
}

/// Dials targets in order. A target that has not connected within its hedge
/// delay, or by its share of the connect timeout, keeps running while the
/// next one is dialed too, and the first connection wins. Networks that lose
/// a SYN-ACK now cost a fraction of a second instead of half the timeout.
async fn connect_tcp(
    rule: &RuntimeRule,
    info: ConnectionInfo,
    inlet: ListenerKey,
    stats: &Counters,
    session: &Live,
) -> Result<(BoxStream, TargetGuard, LoopGuard)> {
    let deadline = Instant::now() + Duration::from_millis(rule.spec.connect_timeout_ms);
    let order = rule.order(info.source, inlet);
    if order.is_empty() {
        rule.no_target(stats, session);
    }
    let mut pending = order.iter().copied().enumerate();
    let tasks = session.tasks();
    let mut running = FuturesUnordered::new();
    let mut in_flight = vec![];
    let mut next_at = Some(Instant::now());
    let mut last = None;
    // Keep the first policy refusal only if no target connects.
    let mut refused = None;
    loop {
        if next_at.is_some_and(|at| Instant::now() >= at) {
            next_at = None;
            let now = Instant::now();
            for (position, index) in pending.by_ref() {
                if now >= deadline {
                    break;
                }
                let Some(guard) = rule.target_guard(index) else {
                    continue;
                };
                let share = now + (deadline - now) / (order.len() - position) as u32;
                next_at = Some((now + hedge_delay(rule, index, inlet)).min(share));
                in_flight.push(index);
                let started = Instant::now();
                running.push(
                    try_target(rule, index, info, inlet, stats, deadline, &tasks)
                        .map(move |result| (index, guard, started, result)),
                );
                break;
            }
            if running.is_empty() {
                break;
            }
        }
        let hedge = async {
            match next_at {
                Some(at) => sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            Some((index, guard, started, result)) = running.next() => {
                in_flight.retain(|&other| other != index);
                let address = &rule.spec.targets[index].address;
                let outcome = result.as_ref().map(|_| started.elapsed()).map_err(|(kind, _, _)| *kind);
                stats.record_hop(&rule.spec.id, Some((index, address)), outcome);
                match result {
                    Ok((stream, route, remote)) => {
                        session.set_target(index, &rule.spec.targets[index], remote);
                        // Without health probes, a target that lost the race
                        // gets no other verdict, so it waits like a failure.
                        if rule.health.is_none() {
                            for &slow in &in_flight {
                                rule.cool(slow);
                            }
                        }
                        return Ok((stream, guard, route));
                    }
                    Err((_, error, block)) => {
                        if let Some(reason) = block {
                            refused.get_or_insert_with(|| (reason, error.clone()));
                        }
                        last = Some(error);
                        rule.cool(index);
                        next_at = Some(Instant::now());
                    }
                }
            }
            _ = hedge => {}
        }
    }
    if let Some((reason, detail)) = refused {
        stats.blocks.record(
            &rule.key,
            session.protocol(),
            session.client().ip(),
            reason,
            || detail,
        );
    }
    bail!("all targets failed: {}", last.unwrap_or_default())
}

async fn resolve_destination(rule: &RuntimeRule, endpoint: &str) -> Result<Vec<SocketAddr>> {
    let addresses = rule.resolver.resolve(endpoint).await?;
    rule.permitted(endpoint, addresses)
}

/// Connects a proxy client to the destination it named. Every inbound whose
/// clients choose the destination (SOCKS5, HTTP CONNECT, HTTP/2 CONNECT and
/// Shadowsocks) dials here: directly, or through the rule's egress proxy.
/// `allow_private` is the inbound's choice to reach non-public addresses.
async fn connect_proxy_destination(
    rule: &RuntimeRule,
    allow_private: bool,
    destination: &shadowsocks::Destination,
    inlet: ListenerKey,
    session: &Live,
) -> Result<BoxStream> {
    let deadline = Instant::now() + Duration::from_millis(rule.spec.connect_timeout_ms);
    if let Some(egress) = &rule.spec.egress_proxy {
        return timeout_at(
            deadline,
            connect_through_egress(
                rule,
                egress,
                allow_private,
                destination,
                inlet,
                session,
                deadline,
            ),
        )
        .await
        .with_context(|| {
            format!("connection to {destination} through the egress proxy timed out")
        })?;
    }
    timeout_at(deadline, async {
        let addresses = resolve_destination(rule, &destination.to_string()).await?;
        // An address the client wrote is judged as written: the resolver
        // returns `::ffff:127.0.0.1` as 127.0.0.1, which the test-only gate
        // would take for a literal loopback. The rule's lists and outbound
        // set still judge first, as before, so a refusal is the same one the
        // production gate gives.
        if let shadowsocks::Destination::Ip(raw) = destination
            && !rule.gate.admits(raw.ip(), allow_private)
        {
            return Err(DestinationDenied(format!("{destination} is not a public address")).into());
        }
        let mut last = None;
        for address in addresses {
            if !rule.gate.admits(address.ip(), allow_private) {
                last = Some(
                    DestinationDenied(format!("{destination} is not a public address")).into(),
                );
                continue;
            }
            let route = rule.routes.reserve(inlet, address)?;
            match network::connect_tcp(
                rule.spec.outbound_bind.as_ref(),
                address,
                rule.spec.mptcp_outbound(),
            )
            .await
            {
                Ok(stream) => {
                    stream.set_nodelay(true)?;
                    configure_http2_socket(&stream, rule)?;
                    let mptcp = rule.mptcp.track(
                        &stream,
                        rule.spec.mptcp_outbound(),
                        &rule.spec.id,
                        "outbound",
                    )?;
                    session.set_remote(address);
                    return Ok(transport::hold(Box::new(stream), (route, mptcp)));
                }
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(|| anyhow::anyhow!("{destination} has no addresses")))
    })
    .await
    .context("destination connection timed out")?
}

/// What the egress proxy is asked to connect to. The rule's destination
/// rules apply first, as without the proxy. A name goes to the proxy as a
/// name when the rule can judge it by name and port alone; when private
/// addresses are refused (the inbound's default) or address entries could
/// match, the name is resolved here and the permitted addresses are sent
/// instead, so the proxy reaches nothing the rule would not. A name that is
/// not a valid hostname is resolved here too, as without the proxy: the
/// proxy's resolver could read it as another name than the rules judged.
async fn egress_requests(
    rule: &RuntimeRule,
    allow_private: bool,
    destination: &shadowsocks::Destination,
) -> Result<Vec<shadowsocks::Destination>> {
    if let shadowsocks::Destination::Domain(name, port) = destination
        && destination_acl::valid_hostname(&destination_acl::normalize_host(name))
    {
        let undecided = if rule.firewall.server_outbound() {
            match rule.firewall.load().outbound_name(name, *port) {
                Ok(undecided) => undecided,
                Err(refused) => return Err(FirewallDenied(refused.detail()).into()),
            }
        } else {
            false
        };
        match rule.destination.decide_name(name, *port) {
            Some(false) => {
                return Err(DestinationDenied(format!(
                    "destination denied by rule policy: {destination}"
                ))
                .into());
            }
            Some(true) if allow_private && !undecided => return Ok(vec![destination.clone()]),
            _ => {}
        }
    }
    let addresses = resolve_destination(rule, &destination.to_string()).await?;
    // As written, before the resolver's canonical form (see
    // `connect_proxy_destination`).
    if let shadowsocks::Destination::Ip(raw) = destination
        && !rule.gate.admits(raw.ip(), allow_private)
    {
        return Err(DestinationDenied(format!("{destination} is not a public address")).into());
    }
    let addresses: Vec<_> = addresses
        .into_iter()
        .filter(|address| rule.gate.admits(address.ip(), allow_private))
        .map(shadowsocks::Destination::Ip)
        .collect();
    if addresses.is_empty() {
        return Err(DestinationDenied(format!("{destination} is not a public address")).into());
    }
    Ok(addresses)
}

/// Reaches `destination` through the rule's egress proxy: one connection to
/// the proxy per address to try, each opened by [`open_egress`]. The
/// session's remote is the proxy, its next hop.
async fn connect_through_egress(
    rule: &RuntimeRule,
    egress: &crate::egress::Config,
    allow_private: bool,
    destination: &shadowsocks::Destination,
    inlet: ListenerKey,
    session: &Live,
    deadline: Instant,
) -> Result<BoxStream> {
    let mut last = None;
    for request in egress_requests(rule, allow_private, destination).await? {
        let (mut stream, address, route, server) =
            open_egress(rule, egress, inlet, deadline).await?;
        match crate::egress::connect(&mut stream, server, &request).await {
            Ok(()) => {
                configure_http2_socket(&stream, rule)?;
                let mptcp = rule.mptcp.track(
                    &stream,
                    rule.spec.mptcp_outbound(),
                    &rule.spec.id,
                    "outbound",
                )?;
                session.set_remote(address);
                return Ok(transport::hold(Box::new(stream), (route, mptcp)));
            }
            // The next address may be reachable; the proxy said why this one is not.
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("{destination} has no addresses")))
}

/// Connects to the first of the egress proxy's servers that accepts the
/// connection and the credentials, with the rule's outbound bind. Servers
/// that failed in the last [`TARGET_COOLDOWN`] are tried after the others,
/// and each server gets its share of the time left, so one that does not
/// answer leaves time for the next. A refusal (wrong credentials, not a
/// SOCKS5 server) ends the attempt: the other servers share the
/// credentials.
async fn open_egress<'a>(
    rule: &RuntimeRule,
    egress: &'a crate::egress::Config,
    inlet: ListenerKey,
    deadline: Instant,
) -> Result<(TcpStream, SocketAddr, LoopGuard, &'a str)> {
    let order = rule.egress_order();
    let mut last = None;
    for (position, &index) in order.iter().enumerate() {
        let server = egress.servers[index].as_str();
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let share = now + (deadline - now) / (order.len() - position) as u32;
        let attempt = async {
            let mut last = None;
            let addresses = rule.resolver.resolve(server).await.map_err(|error| {
                anyhow::anyhow!("egress proxy {server} cannot be resolved: {error}")
            })?;
            let addresses = if rule.firewall.server_outbound() {
                let (addresses, refused) = rule
                    .firewall
                    .load()
                    .filter_outbound(destination_acl::host_from_endpoint(server), addresses);
                if let (true, Some(refused)) = (addresses.is_empty(), refused) {
                    return Err(anyhow::Error::from(FirewallDenied(format!(
                        "egress proxy {server}: {}",
                        refused.detail()
                    ))));
                }
                addresses
            } else {
                addresses
            };
            let restricted = crate::restricted::carries_all(&rule.spec.deny_destinations);
            for address in addresses {
                if restricted && crate::restricted::reserved(address.ip()) {
                    last = Some(anyhow::Error::from(FirewallDenied(format!(
                        "egress proxy {server}: reserved destination {address}"
                    ))));
                    continue;
                }
                let route = rule.routes.reserve(inlet, address)?;
                match network::connect_tcp(
                    rule.spec.outbound_bind.as_ref(),
                    address,
                    rule.spec.mptcp_outbound(),
                )
                .await
                {
                    Ok(mut stream) => {
                        stream.set_nodelay(true)?;
                        crate::egress::greet(&mut stream, egress, server)
                            .await
                            .map_err(|error| match error.downcast::<crate::egress::Refusal>() {
                                Ok(refusal) => refusal.into(),
                                Err(error) => anyhow::anyhow!(
                                    "egress proxy {server} closed the connection: {error}"
                                ),
                            })?;
                        return Ok((stream, address, route));
                    }
                    Err(error) => {
                        last = Some(anyhow::anyhow!(
                            "egress proxy {server} is unreachable: {error}"
                        ))
                    }
                }
            }
            Err(last.unwrap_or_else(|| anyhow::anyhow!("egress proxy {server} has no addresses")))
        };
        match timeout_at(share, attempt).await {
            Ok(Ok((stream, address, route))) => {
                rule.egress_recovered(index);
                return Ok((stream, address, route, server));
            }
            Ok(Err(error)) if error.is::<crate::egress::Refusal>() => return Err(error),
            // This server's outbound set refuses that upstream: try the next.
            Ok(Err(error)) if error.is::<FirewallDenied>() => last = Some(error),
            Ok(Err(error)) => {
                rule.egress_failed(index);
                last = Some(error);
            }
            Err(_) => {
                rule.egress_failed(index);
                last = Some(anyhow::anyhow!(
                    "egress proxy {server} did not answer in time"
                ));
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no egress proxy server answered in time")))
}

async fn socks5_udp_association(
    rule: Arc<RuntimeRule>,
    socket: Arc<UdpSocket>,
    cancel: CancellationToken,
    inlet: ListenerKey,
    stats: Arc<Counters>,
    meter: Meter,
    session: Arc<Live>,
) {
    let Some(server) = &rule.socks5 else {
        return;
    };
    let mut last_endpoint = String::new();
    let inlet = ListenerKey {
        tcp: false,
        ..inlet
    };
    let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<(SocketAddr, Vec<u8>)>();
    let allowed = Arc::new(StdMutex::new(std::collections::HashSet::<SocketAddr>::new()));
    let mut client = None::<SocketAddr>;
    let mut ipv4 = None::<Arc<UdpSocket>>;
    let mut ipv6 = None::<Arc<UdpSocket>>;
    let mut buffer = vec![0u8; 65_535];
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = rule.cancel.cancelled() => break,
            received = socket.recv_from(&mut buffer) => {
                let (size, peer) = match received {
                    Ok(packet) => packet,
                    Err(error) => {
                        tracing::debug!(%error, "SOCKS5 UDP relay receive failed");
                        break;
                    }
                };
                match client {
                    Some(expected) if expected != peer => {
                        stats.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    // The first datagram claims the association, so its
                    // sender must pass the same inbound checks as a client.
                    None if !rule.accepts(peer) => {
                        stats.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
                        rule.refuse(&stats, true, peer, false);
                        continue;
                    }
                    None => client = Some(peer),
                    _ => {}
                }
                let datagram = match socks5::parse_udp_datagram(&buffer[..size]) {
                    Ok(datagram) => datagram,
                    Err(error) => {
                        stats.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(%error, "SOCKS5 UDP datagram rejected");
                        continue;
                    }
                };
                let endpoint = datagram.destination.to_string();
                if endpoint != last_endpoint {
                    session.set_destination(&endpoint);
                    last_endpoint.clone_from(&endpoint);
                }
                // A lookup that does not answer must not hold an ended session.
                let resolved = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => None,
                    _ = rule.cancel.cancelled() => None,
                    resolved = resolve_destination(&rule, &endpoint) => Some(resolved),
                };
                let Some(resolved) = resolved else {
                    break;
                };
                let addresses = match resolved {
                    Ok(addresses) => addresses,
                    Err(error) => {
                        stats.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
                        stats.destination_refused(&rule, &session, &error);
                        tracing::debug!(%error, rule = %rule.spec.id, "SOCKS5 UDP destination rejected");
                        continue;
                    }
                };
                // As written, before the resolver's canonical form (see
                // `connect_proxy_destination`).
                let written = match &datagram.destination {
                    shadowsocks::Destination::Ip(raw) => server.permits(raw.ip()),
                    shadowsocks::Destination::Domain(..) => true,
                };
                let Some(address) = addresses.into_iter().find(|address| written && server.permits(address.ip())) else {
                    stats.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
                    stats.destination_refused(&rule, &session, &DestinationDenied(format!("{endpoint} is not a public address")).into());
                    continue;
                };
                let family_slot = if address.is_ipv4() { &mut ipv4 } else { &mut ipv6 };
                if family_slot.is_none() {
                    match network::outbound_udp(rule.spec.outbound_bind.as_ref(), address.is_ipv4()) {
                        Ok(outbound) => {
                            let outbound = Arc::new(outbound);
                            *family_slot = Some(outbound.clone());
                            session.tasks().spawn(socks5_udp_replies(
                                outbound,
                                reply_tx.clone(),
                                peer,
                                cancel.clone(),
                                rule.clone(),
                                meter.clone(),
                                stats.clone(),
                                allowed.clone(),
                                session.clone(),
                            ));
                        }
                        Err(error) => {
                            stats.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
                            tracing::debug!(%error, "SOCKS5 UDP outbound socket failed");
                            continue;
                        }
                    }
                }
                let outbound = family_slot.as_ref().expect("created above").clone();
                let route = match rule.routes.reserve(inlet, address) {
                    Ok(route) => route,
                    Err(error) => {
                        stats.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(%error, "SOCKS5 UDP route rejected");
                        continue;
                    }
                };
                let admitted = {
                    let mut remotes = allowed.lock().unwrap();
                    if !remotes.contains(&address) && remotes.len() >= 1024 {
                        false
                    } else {
                        remotes.insert(address);
                        true
                    }
                };
                if !admitted {
                    stats.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let throttled = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => false,
                    _ = rule.throttle(datagram.payload.len(), true, &session) => true,
                };
                if !throttled {
                    break;
                }
                let admitted = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => None,
                    admitted = meter.admit(&rule.spec, true, datagram.payload.len(), true) => admitted.ok().flatten(),
                };
                match admitted {
                    Some(granted) if granted == datagram.payload.len() => {}
                    _ => {
                        stats.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
                        if !cancel.is_cancelled() {
                            stats.meter_refused(&rule, session.protocol(), session.client().ip());
                        }
                        continue;
                    }
                }
                match outbound.send_to(&datagram.payload, address).await {
                    Ok(sent) => {
                        stats.forwarded_upload_bytes.fetch_add(sent as u64, Ordering::Relaxed);
                        session.add_upload(sent as u64);
                    }
                    Err(error) => {
                        stats.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
                        tracing::debug!(%error, "SOCKS5 UDP send failed");
                    }
                }
                drop(route);
            }
            Some((peer, packet)) = reply_rx.recv() => {
                if Some(peer) == client
                    && let Err(error) = socket.send_to(&packet, peer).await
                {
                    tracing::debug!(%error, "SOCKS5 UDP reply send failed");
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn socks5_udp_replies(
    socket: Arc<UdpSocket>,
    reply: tokio::sync::mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>,
    client: SocketAddr,
    cancel: CancellationToken,
    rule: Arc<RuntimeRule>,
    meter: Meter,
    stats: Arc<Counters>,
    allowed: Arc<StdMutex<std::collections::HashSet<SocketAddr>>>,
    session: Arc<Live>,
) {
    let mut buffer = vec![0u8; 65_535];
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            received = socket.recv_from(&mut buffer) => match received {
                Ok((size, source)) => {
                    if !allowed.lock().unwrap().contains(&source) {
                        stats.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let throttled = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => false,
                        _ = rule.throttle(size, false, &session) => true,
                    };
                    if !throttled {
                        break;
                    }
                    let admitted = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => None,
                        admitted = meter.admit(&rule.spec, false, size, true) => admitted.ok().flatten(),
                    };
                    match admitted {
                        Some(granted) if granted == size => {}
                        _ => {
                            stats.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
                            if !cancel.is_cancelled() {
                                stats.meter_refused(&rule, session.protocol(), session.client().ip());
                            }
                            continue;
                        }
                    }
                    stats.forwarded_download_bytes.fetch_add(size as u64, Ordering::Relaxed);
                    session.add_download(size as u64);
                    let packet = socks5::encode_udp_datagram(
                        &shadowsocks::Destination::Ip(source),
                        &buffer[..size],
                    );
                    if reply.send((client, packet)).is_err() {
                        break;
                    }
                }
                Err(error) => {
                    tracing::debug!(%error, "SOCKS5 UDP reply receive failed");
                    break;
                }
            }
        }
    }
}

async fn open_multipath_path(
    rule: &RuntimeRule,
    index: usize,
    info: ConnectionInfo,
    inlet: ListenerKey,
    tasks: &TaskTracker,
) -> Result<multipath::Path> {
    let target_guard = rule
        .target_guard(index)
        .context("multipath target capacity reached")?;
    let target = rule.spec.target_address(index, inlet.address.port())?;
    let addresses = resolve_destination(rule, &target).await?;
    let mut last = None;
    for address in addresses {
        match open_tcp_target(rule, index, address, inlet, Some(info), tasks).await {
            Ok((stream, route)) => {
                let path = &rule.spec.outbound_multipath.as_ref().unwrap().paths[index];
                return Ok(multipath::Path {
                    stream: transport::hold(stream, (target_guard, route)),
                    slot: index,
                    send_weight: path.upload_weight,
                    receive_weight: path.download_weight,
                });
            }
            Err(error) => last = Some(error.to_string()),
        }
    }
    bail!("multipath path failed: {}", last.unwrap_or_default())
}

async fn connect_multipath(
    rule: &RuntimeRule,
    info: ConnectionInfo,
    inlet: ListenerKey,
    stats: Arc<multipath::Counters>,
    tasks: TaskTracker,
    session: &Live,
) -> Result<BoxStream> {
    let spec = rule.spec.outbound_multipath.as_ref().unwrap();
    let permit = rule
        .multipath_client
        .as_ref()
        .unwrap()
        .clone()
        .try_acquire_owned()
        .context("multipath client session limit reached")?;
    let deadline = Instant::now() + Duration::from_millis(rule.spec.connect_timeout_ms);
    // Leave 20% of the common setup budget for the start barrier if a candidate stalls.
    let path_deadline = deadline - Duration::from_millis(rule.spec.connect_timeout_ms / 5);
    timeout_at(deadline, async {
        let mut opens: FuturesUnordered<_> = rule
            .order(info.source, inlet)
            .into_iter()
            .map(|index| {
                timeout_at(
                    path_deadline,
                    open_multipath_path(rule, index, info, inlet, &tasks),
                )
            })
            .collect();
        // A path the server's outbound set refused, kept in the error.
        let mut refused = None;
        let first = loop {
            match opens.next().await {
                Some(Ok(Ok(path))) => break path,
                Some(Ok(Err(error))) => {
                    if let Some(denied) = error.downcast_ref::<FirewallDenied>() {
                        refused.get_or_insert_with(|| denied.0.clone());
                    }
                }
                Some(Err(_)) => {}
                None => {
                    return Err(match refused {
                        Some(detail) => anyhow::Error::from(FirewallDenied(detail)),
                        None => anyhow::anyhow!("no path connected"),
                    }
                    .context("no multipath path connected"));
                }
            }
        };
        session.set_target(first.slot, &rule.spec.targets[first.slot], None);
        // CREATE is attempted once. An ambiguous result must not open another backend.
        let (session, first) = timeout_at(path_deadline, multipath::Client::create(first, spec))
            .await
            .context("multipath create timed out")??;
        let mut paths = vec![first];
        {
            let mut joins = FuturesUnordered::new();
            while !opens.is_empty() || !joins.is_empty() {
                tokio::select! {
                    opened = opens.next(), if !opens.is_empty() => {
                        if let Some(Ok(Ok(path))) = opened {
                            joins.push(timeout_at(path_deadline, session.join(path)));
                        }
                    }
                    joined = joins.next(), if !joins.is_empty() => {
                        if let Some(Ok(Ok(path))) = joined { paths.push(path); }
                    }
                }
            }
        }
        drop(opens);
        session.finish(paths, stats, tasks, Box::new(permit)).await
    })
    .await
    .context("multipath outbound setup timed out")?
}

fn configure_http2_socket(stream: &TcpStream, rule: &RuntimeRule) -> Result<()> {
    if let Some(size) = rule
        .spec
        .inbound_http2_connect
        .as_ref()
        .and_then(|config| config.socket_buffer_bytes)
    {
        let socket = socket2::SockRef::from(stream);
        socket.set_send_buffer_size(size as usize)?;
        socket.set_recv_buffer_size(size as usize)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn tcp_session(
    mut client: TcpStream,
    inlet: ListenerKey,
    rule: Arc<RuntimeRule>,
    meter: Meter,
    stats: Arc<Counters>,
    guard: CountGuard,
    tasks: TaskTracker,
    settled: &AtomicBool,
    session: &Arc<Live>,
) -> Result<()> {
    let mut began = Instant::now();
    client.set_nodelay(true)?;
    let mptcp = rule
        .mptcp
        .track(&client, rule.spec.mptcp_inbound(), &rule.spec.id, "inbound")?;
    configure_http2_socket(&client, &rule)?;
    let peer = client.peer_addr()?;
    let original = ConnectionInfo {
        source: peer,
        destination: client.local_addr()?,
    };
    if let Some(server) = rule.ssh.clone() {
        // The SSH inbound takes no PROXY input, TLS or WebSocket: the peer
        // is the client. Its handshake failures are block records.
        if !rule.accepts(peer) {
            stats.rejected_connections.fetch_add(1, Ordering::Relaxed);
            rule.refuse(&stats, false, peer, false);
            return Ok(());
        }
        settled.store(true, Ordering::Relaxed);
        return ssh::serve(
            client,
            inlet,
            rule.clone(),
            server,
            meter,
            stats,
            (guard, mptcp),
            tasks,
            session.clone(),
            began,
        )
        .await;
    }
    let setup = Duration::from_millis(rule.spec.connect_timeout_ms);
    let mut handshake_deadline = Instant::now() + setup;
    let policy = rule.spec.inbound_proxy.as_ref();
    // A pre-warmed connection idles until the upstream has a client for it;
    // the remaining setup then gets the usual connect timeout.
    let prewarmed = policy.is_some_and(|p| p.accept_prewarmed);
    // A pre-warmed connection is not a setup attempt until its client arrives:
    // one the upstream closes unused is normal.
    settled.store(prewarmed, Ordering::Relaxed);
    let header_deadline = if prewarmed {
        Instant::now() + Duration::from_millis(PREWARM_WAIT_MS)
    } else {
        handshake_deadline
    };
    let mut info = original;
    if let Some(policy) = policy.filter(|p| p.placement == ProxyPlacement::BeforeTls) {
        info = timeout_at(
            header_deadline,
            proxy::read_tcp(&mut client, policy, original),
        )
        .await
        .context("inbound PROXY header timed out")??;
        if prewarmed {
            handshake_deadline = Instant::now() + setup;
            began = Instant::now();
            settled.store(false, Ordering::Relaxed);
        }
    }
    let (mut client, certificate) =
        timeout_at(handshake_deadline, rule.tls.accept_authenticated(client))
            .await
            .context("inbound TLS handshake timed out")??;
    if let Some(policy) = policy.filter(|p| p.placement == ProxyPlacement::InsideTls) {
        info = timeout_at(
            header_deadline,
            proxy::read_tcp(&mut client, policy, original),
        )
        .await
        .context("inbound PROXY header timed out")??;
        if prewarmed {
            handshake_deadline = Instant::now() + setup;
            began = Instant::now();
            settled.store(false, Ordering::Relaxed);
        }
    }
    if info.source != peer {
        session.set_client(info.source);
    }
    if !rule.accepts(info.source) {
        stats.rejected_connections.fetch_add(1, Ordering::Relaxed);
        rule.refuse(&stats, false, info.source, false);
        return Ok(());
    }
    let routing = rule.paths.lock().unwrap().clone();
    if let Some(routing) = routing {
        let forward = async {
            let Some((client, target)) = routing.connect(&rule, client, session, &tasks).await?
            else {
                return Ok(());
            };
            settled.store(true, Ordering::Relaxed);
            relay_tcp(client, target, rule, meter, stats, session).await
        };
        return tokio::select! {
            biased;
            _ = routing.stop.cancelled() => Ok(()),
            result = forward => result,
        };
    }
    let client = if let Some(spec) = &rule.spec.inbound_websocket {
        // A connection that joins a multipath session hands its stream to
        // the session that created it and ends at once, so its driver, which
        // owns the socket, is not its session's (nor, then, its creator's:
        // such sessions cannot be ended alone, see `connections::terminable`);
        // dropping the stream still aborts it.
        let own = TaskTracker::new();
        let driver = if rule.multipath_server.is_some() {
            &own
        } else {
            &tasks
        };
        timeout_at(
            handshake_deadline,
            websocket::accept(
                client,
                spec,
                Duration::from_millis(rule.spec.connect_timeout_ms),
                driver,
            ),
        )
        .await
        .context("inbound WebSocket handshake timed out")??
    } else {
        client
    };
    let client = transport::hold(client, (guard, mptcp));
    settled.store(true, Ordering::Relaxed);
    stats.record_hop(&rule.spec.id, None, Ok(began.elapsed()));
    if let Some(config) = rule.spec.inbound_http2_connect.clone() {
        let dial_rule = rule.clone();
        let dial_stats = stats.clone();
        let relay_rule = rule.clone();
        let relay_stats = stats.clone();
        let (dial_session, relay_session) = (session.clone(), session.clone());
        let session = http2_connect::Session {
            config: Arc::new(config.clone()),
            dial: Arc::new(move |destination| {
                let rule = dial_rule.clone();
                let stats = dial_stats.clone();
                let session = dial_session.clone();
                Box::pin(async move {
                    use hyper::StatusCode;
                    if !rule.accepts(info.source) {
                        rule.refuse(&stats, false, info.source, false);
                        return Err(StatusCode::FORBIDDEN);
                    }
                    let permit = Http2Guard::acquire(
                        rule.shared.http2_streams.clone(),
                        config.max_concurrent_streams,
                        stats.clone(),
                    )
                    .ok_or_else(|| {
                        stats.rejected_connections.fetch_add(1, Ordering::Relaxed);
                        let limit = config.max_concurrent_streams;
                        stats.blocks.record(
                            &rule.key,
                            rule.kinds[0],
                            info.source.ip(),
                            Reason::Http2StreamLimit,
                            || format!("limit {limit} streams"),
                        );
                        StatusCode::TOO_MANY_REQUESTS
                    })?;
                    session.set_destination(&destination.to_string());
                    match connect_proxy_destination(
                        &rule,
                        config.allow_private_destinations,
                        &destination,
                        inlet,
                        &session,
                    )
                    .await
                    {
                        Ok(stream) => Ok(transport::hold(stream, permit)),
                        Err(error) => {
                            stats.failed_connections.fetch_add(1, Ordering::Relaxed);
                            stats.destination_refused(&rule, &session, &error);
                            tracing::debug!(%error, "managed HTTP/2 destination rejected");
                            Err(StatusCode::BAD_GATEWAY)
                        }
                    }
                })
            }),
            relay: Arc::new(move |client, target| {
                let rule = relay_rule.clone();
                let stats = relay_stats.clone();
                let meter = meter.clone();
                let session = relay_session.clone();
                Box::pin(
                    async move { relay_tcp(client, target, rule, meter, stats, &session).await },
                )
            }),
            cancel: rule.cancel.clone(),
            tasks,
            handshake_timeout: setup,
            connect_timeout: setup,
            idle_timeout: Duration::from_secs(rule.spec.idle_timeout_secs),
        };
        return http2_connect::serve_managed(client, session, info.source).await;
    }
    let mut client = if let Some(server) = &rule.multipath_server {
        let identity =
            certificate.context("multipath requires a verified TLS client certificate")?;
        let accepted = timeout_at(
            handshake_deadline,
            server.accept(
                client,
                identity,
                rule.spec.inbound_proxy.as_ref().map(|_| info),
                stats.multipath.clone(),
                tasks.clone(),
            ),
        )
        .await
        .context("multipath inbound setup timed out")??;
        let Some(client) = accepted else {
            return Ok(());
        };
        client
    } else {
        client
    };
    let (client, target) = if let Some(server) = &rule.http_connect {
        let destination = match server.accept(&mut client, handshake_deadline).await {
            Ok(destination) => destination,
            Err(error) => {
                stats.rejected_connections.fetch_add(1, Ordering::Relaxed);
                let (reason, detail) = handshake_refusal(&error);
                stats.blocks.record(
                    &rule.key,
                    session.protocol(),
                    info.source.ip(),
                    reason,
                    || detail,
                );
                tracing::debug!(%error, rule = %rule.spec.id, "HTTP CONNECT request rejected");
                return Ok(());
            }
        };
        session.set_destination(&destination.to_string());
        let target = match connect_proxy_destination(
            &rule,
            rule.spec
                .inbound_http_connect
                .as_ref()
                .unwrap()
                .allow_private_destinations,
            &destination,
            inlet,
            session,
        )
        .await
        {
            Ok(target) => {
                http_connect::ok(&mut client).await?;
                target
            }
            Err(error) => {
                stats.destination_refused(&rule, session, &error);
                let _ = http_connect::reply(&mut client, 502, "Bad Gateway").await;
                return Err(error);
            }
        };
        (client, target)
    } else if let Some(server) = &rule.socks5 {
        let request = match server.accept(&mut client, handshake_deadline).await {
            Ok(request) => request,
            Err(error) => {
                stats.rejected_connections.fetch_add(1, Ordering::Relaxed);
                let (reason, detail) = handshake_refusal(&error);
                stats.blocks.record(
                    &rule.key,
                    session.protocol(),
                    info.source.ip(),
                    reason,
                    || detail,
                );
                tracing::debug!(%error, rule = %rule.spec.id, "SOCKS5 request rejected");
                return Ok(());
            }
        };
        let (destination, bound) = match request {
            socks5::Request::Connect(destination) => (Some(destination), None),
            // A BIND peer would connect to this node, around the egress proxy.
            socks5::Request::Bind(_) if rule.spec.egress_proxy.is_some() => {
                let _ = socks5::reply(&mut client, 7).await;
                return Ok(());
            }
            socks5::Request::Bind(requested) => {
                let listener = match network::tcp_listener(
                    SocketAddr::new(local_bind_ip(info.destination.ip()), 0),
                    rule.spec.mptcp_outbound(),
                ) {
                    Ok(listener) => listener,
                    Err(error) => {
                        let _ = socks5::reply(&mut client, 5).await;
                        return Err(error);
                    }
                };
                let bind_address = listener.local_addr()?;
                socks5::bind_reply(&mut client, bind_address).await?;
                let deadline = Instant::now() + Duration::from_millis(rule.spec.connect_timeout_ms);
                let accepted = loop {
                    let accepted = tokio::select! {
                        biased;
                        _ = rule.cancel.cancelled() => return Ok(()),
                        accepted = timeout_at(deadline, listener.accept()) => accepted,
                    };
                    let (inbound, bound_peer) = match accepted {
                        Ok(Ok(pair)) => pair,
                        _ => {
                            let _ = socks5::reply(&mut client, 5).await;
                            return Ok(());
                        }
                    };
                    if bind_peer_allowed(&rule, server, &requested, bound_peer) {
                        session.set_remote(bound_peer);
                        break (inbound, bound_peer);
                    }
                    tracing::debug!(peer = %bound_peer, "SOCKS5 BIND peer rejected by policy");
                };
                let mptcp = match rule.mptcp.track(
                    &accepted.0,
                    rule.spec.mptcp_outbound(),
                    &rule.spec.id,
                    "bind-peer",
                ) {
                    Ok(guard) => guard,
                    Err(error) => {
                        let _ = socks5::reply(&mut client, 5).await;
                        return Err(error);
                    }
                };
                accepted.0.set_nodelay(true)?;
                socks5::bind_reply(&mut client, accepted.1).await?;
                (None, Some(transport::hold(Box::new(accepted.0), mptcp)))
            }
            socks5::Request::UdpAssociate => {
                if rule.spec.protocol != Protocol::Both {
                    let _ = socks5::reply(&mut client, 7).await;
                    return Ok(());
                }
                let socket =
                    match UdpSocket::bind(SocketAddr::new(local_bind_ip(info.destination.ip()), 0))
                        .await
                    {
                        Ok(socket) => Arc::new(socket),
                        Err(error) => {
                            let _ = socks5::reply(&mut client, 5).await;
                            return Err(error.into());
                        }
                    };
                let relay = socket.local_addr()?;
                socks5::udp_bind_reply(&mut client, relay).await?;
                session.set_protocol("socks5_udp");
                // Ended with the session, also from the panel.
                let cancel = session.child_token();
                let relay_task = tasks.spawn(socks5_udp_association(
                    rule.clone(),
                    socket,
                    cancel.clone(),
                    inlet,
                    stats.clone(),
                    meter.clone(),
                    session.clone(),
                ));
                let mut control = client;
                let mut discard = [0u8; 512];
                loop {
                    tokio::select! {
                        biased;
                        _ = rule.cancel.cancelled() => break,
                        read = control.read(&mut discard) => match read {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                }
                cancel.cancel();
                let _ = relay_task.await;
                return Ok(());
            }
        };
        let target = match (destination, bound) {
            (Some(destination), None) => {
                session.set_destination(&destination.to_string());
                match connect_proxy_destination(
                    &rule,
                    server.allows_private(),
                    &destination,
                    inlet,
                    session,
                )
                .await
                {
                    Ok(target) => {
                        socks5::reply(&mut client, 0).await?;
                        target
                    }
                    Err(error) => {
                        stats.destination_refused(&rule, session, &error);
                        let _ = socks5::reply(&mut client, 5).await;
                        return Err(error);
                    }
                }
            }
            (None, Some(bound)) => bound,
            _ => unreachable!("SOCKS5 request has exactly one destination path"),
        };
        (client, target)
    } else if let Some(server) = &rule.shadowsocks {
        let (destination, ss_session) = match server.accept(client, handshake_deadline).await {
            Ok(accepted) => accepted,
            Err(error) => {
                stats.rejected_connections.fetch_add(1, Ordering::Relaxed);
                let (reason, detail) = handshake_refusal(&error);
                stats.blocks.record(
                    &rule.key,
                    session.protocol(),
                    info.source.ip(),
                    reason,
                    || detail,
                );
                tracing::debug!(%error, rule = %rule.spec.id, "Shadowsocks request rejected");
                return Ok(());
            }
        };
        if let Some(version) = crate::shadowsocks_uot::version(&destination) {
            ensure!(
                rule.spec
                    .inbound_shadowsocks
                    .as_ref()
                    .is_some_and(|s| s.udp_over_tcp),
                "Shadowsocks UDP-over-TCP is disabled"
            );
            session.set_protocol("shadowsocks_uot");
            return uot::relay(ss_session, version, rule, meter, stats, inlet, session).await;
        }
        session.set_destination(&destination.to_string());
        let target = match connect_proxy_destination(
            &rule,
            server.allows_private(),
            &destination,
            inlet,
            session,
        )
        .await
        {
            Ok(target) => target,
            Err(error) => {
                stats.destination_refused(&rule, session, &error);
                return Err(error);
            }
        };
        (Box::new(ss_session) as BoxStream, target)
    } else if rule.spec.outbound_multipath.is_some() {
        let target =
            match connect_multipath(&rule, info, inlet, stats.multipath.clone(), tasks, session)
                .await
            {
                Ok(target) => target,
                Err(error) => {
                    stats.destination_refused(&rule, session, &error);
                    return Err(error);
                }
            };
        (client, target)
    } else {
        let (target, target_guard, route_guard) =
            connect_tcp(&rule, info, inlet, &stats, session).await?;
        (client, transport::hold(target, (target_guard, route_guard)))
    };
    relay_tcp(client, target, rule, meter, stats, session).await
}
async fn relay_tcp(
    client: BoxStream,
    target: BoxStream,
    rule: Arc<RuntimeRule>,
    meter: Meter,
    stats: Arc<Counters>,
    session: &Live,
) -> Result<()> {
    let activity = Arc::new(StdMutex::new(Instant::now()));
    let (cr, cw) = tokio::io::split(client);
    let (tr, tw) = tokio::io::split(target);
    let forward = async {
        tokio::try_join!(
            copy_direction(
                cr,
                tw,
                &rule,
                &meter,
                &stats,
                &activity,
                true,
                session,
                MIN_STREAM_BUFFER
            ),
            copy_direction(
                tr,
                cw,
                &rule,
                &meter,
                &stats,
                &activity,
                false,
                session,
                MIN_STREAM_BUFFER
            )
        )?;
        Ok(())
    };
    tokio::select! {result=forward=>result,_=watch_deadline(&rule.spec,activity.clone())=>Ok(())}
}

async fn watch_deadline(rule: &Rule, activity: Arc<StdMutex<Instant>>) {
    loop {
        let idle = *activity.lock().unwrap() + Duration::from_secs(rule.idle_timeout_secs);
        let expiry = rule
            .expires_at_ms
            .map(|e| Instant::now() + Duration::from_millis((e - now_ms()).max(0) as u64));
        sleep_until(expiry.map(|e| e.min(idle)).unwrap_or(idle)).await;
        if activity.lock().unwrap().elapsed() >= Duration::from_secs(rule.idle_timeout_secs)
            || rule.expires_at_ms.is_some_and(|e| e <= now_ms())
        {
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn copy_direction<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut reader: R,
    mut writer: W,
    rule: &RuntimeRule,
    meter: &Meter,
    stats: &Counters,
    activity: &StdMutex<Instant>,
    upload: bool,
    session: &Live,
    buffer: usize,
) -> Result<()> {
    let mut buffer = vec![0u8; buffer];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            writer.shutdown().await?;
            return Ok(());
        }
        let filled = read == buffer.len();
        *activity.lock().unwrap() = Instant::now();
        rule.throttle(read, upload, session).await;
        let mut offset = 0;
        while offset < read {
            let allowed = meter
                .admit(&rule.spec, upload, read - offset, false)
                .await?
                .unwrap_or(0);
            if allowed == 0 {
                stats.meter_refused(rule, session.protocol(), session.client().ip());
                bail!("quota exhausted, budget unavailable or rule inactive");
            }
            let end = offset + allowed;
            while offset < end {
                let n = writer.write(&buffer[offset..end]).await?;
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::WriteZero).into());
                }
                offset += n;
                // Flush TLS before waiting for more application input or budget.
                writer.flush().await?;
                if upload {
                    stats
                        .forwarded_upload_bytes
                        .fetch_add(n as u64, Ordering::Relaxed);
                    session.add_upload(n as u64);
                } else {
                    stats
                        .forwarded_download_bytes
                        .fetch_add(n as u64, Ordering::Relaxed);
                    session.add_download(n as u64);
                }
                *activity.lock().unwrap() = Instant::now();
            }
        }
        if filled && buffer.len() < BUFFER_SIZE {
            buffer = vec![0u8; (buffer.len() * 2).min(BUFFER_SIZE)];
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct UdpSessionKey {
    peer: SocketAddr,
    local: SocketAddr,
    info: ConnectionInfo,
}
struct UdpEntry {
    generation: u64,
    sender: Backlog<Vec<u8>>,
}
/// The listener's end of a session's datagram queue.
struct Backlog<T> {
    sender: mpsc::Sender<(Instant, usize, T)>,
    bytes: Arc<AtomicUsize>,
}
/// The session's end.
struct Queued<T> {
    receiver: mpsc::Receiver<(Instant, usize, T)>,
    bytes: Arc<AtomicUsize>,
}
fn backlog<T>() -> (Backlog<T>, Queued<T>) {
    let (sender, receiver) = mpsc::channel(UDP_QUEUE);
    let bytes = Arc::new(AtomicUsize::new(0));
    (
        Backlog {
            sender,
            bytes: bytes.clone(),
        },
        Queued { receiver, bytes },
    )
}
impl<T> Backlog<T> {
    /// Queues a datagram of `size` bytes; false when the queue is full or the
    /// session has ended.
    fn push(&self, size: usize, item: T) -> bool {
        if self.bytes.fetch_add(size, Ordering::Relaxed) + size <= UDP_QUEUE_BYTES
            && self.sender.try_send((Instant::now(), size, item)).is_ok()
        {
            return true;
        }
        self.bytes.fetch_sub(size, Ordering::Relaxed);
        false
    }
    fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }
}
impl<T> Queued<T> {
    /// The next datagram that has not waited too long; older ones count as
    /// dropped. Safe to cancel: nothing is taken after the only await.
    async fn recv(&mut self, stats: &Counters) -> Option<T> {
        loop {
            let (queued, size, item) = self.receiver.recv().await?;
            self.bytes.fetch_sub(size, Ordering::Relaxed);
            if queued.elapsed() <= UDP_QUEUE_DELAY {
                return Some(item);
            }
            stats.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
        }
    }
}
/// How a Shadowsocks association is found: the 2022 methods by client
/// session, which survives a change of client address; older ones by address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum AssociationKey {
    Session(u64),
    Peer(UdpSessionKey),
}
struct Association {
    generation: u64,
    sender: Backlog<ClientDatagram>,
    window: shadowsocks::ReplayWindow,
}
/// A Shadowsocks client datagram: where it came from, so replies follow the
/// client's latest address, and where it goes.
struct ClientDatagram {
    from: UdpSessionKey,
    destination: shadowsocks::Destination,
    payload: Vec<u8>,
}
/// Replay windows of 2022 associations that ended, kept for
/// [`shadowsocks::ASSOCIATION_MEMORY`]: an association can end early (rule
/// change, quota), and a captured datagram must not open a fresh one while
/// its timestamp is still accepted.
#[derive(Default)]
struct EndedWindows {
    windows: HashMap<u64, (Instant, shadowsocks::ReplayWindow)>,
    order: VecDeque<(Instant, u64)>,
}
impl EndedWindows {
    fn keep(&mut self, session: u64, window: shadowsocks::ReplayWindow) {
        self.forget_old();
        let now = Instant::now();
        self.windows.insert(session, (now, window));
        self.order.push_back((now, session));
    }
    fn take(&mut self, session: u64) -> Option<shadowsocks::ReplayWindow> {
        self.forget_old();
        self.windows.remove(&session).map(|(_, window)| window)
    }
    fn forget_old(&mut self) {
        while let Some(&(at, session)) = self.order.front() {
            if at.elapsed() < shadowsocks::ASSOCIATION_MEMORY {
                break;
            }
            self.order.pop_front();
            if self
                .windows
                .get(&session)
                .is_some_and(|(kept, _)| *kept == at)
            {
                self.windows.remove(&session);
            }
        }
    }
}
/// An association keeps at most this many loop guards for its destinations;
/// datagrams to further destinations are still checked, not tracked.
const MAX_ROUTE_GUARDS: usize = 1024;
/// Names a Shadowsocks association sends to are looked up again after this.
const NAME_MEMORY: Duration = Duration::from_secs(60);
const MAX_NAMES: usize = 256;

/// Starts a UDP listener's associations: the engine waits for them when it
/// shuts down, and the listener's `work` before its socket is bound again.
struct Spawner {
    tasks: TaskTracker,
    work: TaskTracker,
}
impl Spawner {
    fn spawn(&self, association: impl Future<Output = ()> + Send + 'static) {
        // Both count it from here, before it first runs.
        self.tasks.spawn(self.work.track_future(association));
    }
}

async fn udp_listener(
    listener: UdpSocket,
    mut updates: watch::Receiver<Arc<RuntimeRule>>,
    stop: CancellationToken,
    meter: Meter,
    stats: Arc<Counters>,
    tasks: Spawner,
) {
    let bound = listener.local_addr().expect("bound UDP listener");
    let listener = Arc::new(listener);
    let mut sessions = HashMap::<UdpSessionKey, UdpEntry>::new();
    let (finished_tx, mut finished_rx) = mpsc::unbounded_channel::<(UdpSessionKey, u64)>();
    let mut associations = HashMap::<AssociationKey, Association>::new();
    let mut ended_windows = EndedWindows::default();
    let (ended_tx, mut ended_rx) = mpsc::unbounded_channel::<(AssociationKey, u64)>();
    let mut generation = 0u64;
    let mut buffer = vec![0u8; BUFFER_SIZE];
    loop {
        #[cfg(any(test, feature = "test-udp-aggregation"))]
        {
            let runtime = updates.borrow().clone();
            let aggregation = runtime.udp_paths.lock().unwrap().clone();
            if let Some(running) = aggregation.filter(|a| !a.stop.is_cancelled()) {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = running.stop.cancelled() => continue,
                    result = running.serve(runtime,listener.clone(),meter.clone(),stats.clone()) => {
                        if let Err(error) = result { tracing::warn!(%error, "UDP path stopped"); }
                        running.stop.cancel();
                    }
                }
                continue;
            }
        }
        tokio::select! {
            biased;
            _=stop.cancelled()=>break,
            Some((key,id))=finished_rx.recv()=>{if sessions.get(&key).is_some_and(|s|s.generation==id){sessions.remove(&key);}},
            Some((key,id))=ended_rx.recv()=>{
                if associations.get(&key).is_some_and(|a|a.generation==id) {
                    let ended=associations.remove(&key).unwrap();
                    if let AssociationKey::Session(session)=key {ended_windows.keep(session,ended.window);}
                }
            },
            changed=updates.changed()=>{
                if changed.is_err(){break;}
                sessions.retain(|_,entry|!entry.sender.is_closed());
            },
            received=datagram::receive(&listener,&mut buffer,bound)=>{
                let (size,peer,local)=match received {
                    Ok(packet)=>packet,
                    Err(error)=>{
                        if error.kind()==io::ErrorKind::InvalidData {stats.dropped_datagrams.fetch_add(1,Ordering::Relaxed);continue;}
                        tracing::warn!(%error,"UDP receive failed");sleep(Duration::from_millis(100)).await;continue;
                    }
                };
                let runtime=updates.borrow().clone();
                if !runtime.accepts_transport(peer){stats.dropped_datagrams.fetch_add(1,Ordering::Relaxed);runtime.refuse(&stats,true,peer,true);continue;}
                let original=ConnectionInfo{source:peer,destination:local};
                let (info,header_size)=if let Some(policy)=&runtime.spec.inbound_proxy {
                    match proxy::decode_v2(&buffer[..size],false,policy.max_header_bytes,original) {
                        Ok(decoded)=>decoded,
                        Err(error)=>{stats.dropped_datagrams.fetch_add(1,Ordering::Relaxed);tracing::debug!(rule_id=%runtime.spec.id,%error,"UDP PROXY rejected");continue;}
                    }
                } else {(original,0)};
                if !runtime.accepts(info.source){stats.dropped_datagrams.fetch_add(1,Ordering::Relaxed);runtime.refuse(&stats,true,info.source,false);continue;}
                let key=UdpSessionKey{peer,local,info};
                if let Some(server)=&runtime.shadowsocks {
                    let datagram=match server.open_datagram(&mut buffer[header_size..size],shadowsocks::unix_now()) {
                        Ok(datagram)=>datagram,
                        Err(error)=>{
                            stats.dropped_datagrams.fetch_add(1,Ordering::Relaxed);
                            let (reason,detail)=handshake_refusal(&error);
                            stats.blocks.record(&runtime.key,runtime.kinds[1],info.source.ip(),reason,||detail);
                            tracing::debug!(rule_id=%runtime.spec.id,%error,"Shadowsocks datagram rejected");continue;
                        }
                    };
                    let id=datagram.session.map_or(AssociationKey::Peer(key),AssociationKey::Session);
                    let message=ClientDatagram{from:key,destination:datagram.destination,payload:datagram.payload.to_vec()};
                    if let Some(association)=associations.get_mut(&id).filter(|a|!a.sender.is_closed()) {
                        // Only an authenticated datagram with a fresh timestamp moves the window.
                        if datagram.session.is_some()&&!association.window.accept(datagram.packet_id){stats.dropped_datagrams.fetch_add(1,Ordering::Relaxed);continue;}
                        if !association.sender.push(message.payload.len(),message){stats.dropped_datagrams.fetch_add(1,Ordering::Relaxed);}
                        continue;
                    }
                    // A session seen in the last minute keeps its packet IDs.
                    let mut window=match id {
                        AssociationKey::Session(session)=>associations.remove(&id).map(|a|a.window).or_else(||ended_windows.take(session)).unwrap_or_default(),
                        AssociationKey::Peer(_)=>shadowsocks::ReplayWindow::default(),
                    };
                    let fresh=datagram.session.is_none()||window.accept(datagram.packet_id);
                    let guard=if fresh {CountGuard::acquire(runtime.shared.udp.clone(),runtime.spec.udp_max_sessions as usize,stats.clone(),false)} else {None};
                    let Some(guard)=guard else{
                        if let AssociationKey::Session(session)=id {ended_windows.keep(session,window);}
                        stats.dropped_datagrams.fetch_add(1,Ordering::Relaxed);
                        if fresh {
                            let limit=runtime.spec.udp_max_sessions;
                            stats.blocks.record(&runtime.key,runtime.kinds[1],info.source.ip(),Reason::UdpSessionLimit,||format!("limit {limit} UDP sessions"));
                        }
                        continue;
                    };
                    let (sender,receiver)=backlog();
                    sender.push(message.payload.len(),message);generation=generation.wrapping_add(1);let generation_id=generation;
                    associations.insert(id,Association{generation:generation_id,sender,window});
                    let replies=server.replies(datagram.session);
                    let socket=listener.clone();let meter=meter.clone();let stats=stats.clone();let ended=ended_tx.clone();let listener_stop=stop.clone();
                    let session=stats.sessions.track(&runtime.key,runtime.kinds[1],true,info.source,connections::terminable(&runtime.spec, true));
                    tasks.spawn(async move {
                        let _guard=guard;
                        let outcome=tokio::select!{biased;_=runtime.cancel.cancelled()=>Ok(()),_=listener_stop.cancelled()=>Ok(()),_=session.cancelled()=>Ok(()),result=shadowsocks_association(socket,receiver,replies,runtime.clone(),meter,stats.clone(),&session)=>result};
                        if let Err(error)=outcome{stats.dropped_datagrams.fetch_add(1,Ordering::Relaxed);tracing::debug!(rule_id=%runtime.spec.id,%error,"Shadowsocks association ended");}
                        let _=ended.send((id,generation_id));
                    });
                    continue;
                }
                if sessions.get(&key).is_some_and(|entry|entry.sender.is_closed()){sessions.remove(&key);}
                if let Some(session)=sessions.get(&key) {
                    if !session.sender.push(size-header_size,buffer[header_size..size].to_vec()){stats.dropped_datagrams.fetch_add(1,Ordering::Relaxed);}
                    continue;
                }
                let Some(guard)=CountGuard::acquire(runtime.shared.udp.clone(),runtime.spec.udp_max_sessions as usize,stats.clone(),false) else{
                    stats.dropped_datagrams.fetch_add(1,Ordering::Relaxed);
                    let limit=runtime.spec.udp_max_sessions;
                    stats.blocks.record(&runtime.key,runtime.kinds[1],info.source.ip(),Reason::UdpSessionLimit,||format!("limit {limit} UDP sessions"));
                    continue;
                };
                let (sender,receiver)=backlog();
                sender.push(size-header_size,buffer[header_size..size].to_vec());generation=generation.wrapping_add(1);let id=generation;
                sessions.insert(key,UdpEntry{generation:id,sender});
                let socket=listener.clone();let meter=meter.clone();let stats=stats.clone();let finished=finished_tx.clone();let listener_stop=stop.clone();
                let session=stats.sessions.track(&runtime.key,runtime.kinds[1],true,info.source,connections::terminable(&runtime.spec, true));
                tasks.spawn(async move {
                    let _guard=guard;
                    let outcome=tokio::select!{biased;_=runtime.cancel.cancelled()=>Ok(()),_=listener_stop.cancelled()=>Ok(()),_=session.cancelled()=>Ok(()),result=udp_session(socket,key,receiver,runtime.clone(),meter,stats.clone(),&session)=>result};
                    if let Err(error)=outcome{stats.dropped_datagrams.fetch_add(1,Ordering::Relaxed);tracing::debug!(rule_id=%runtime.spec.id,%error,"UDP session ended");}
                    let _=finished.send((key,id));
                });
            }
        }
    }
}

/// Where a UDP session sends: a connected socket, or a reverse tunnel's
/// datagram association.
enum UdpOutlet {
    Socket(UdpSocket),
    Tunnel(crate::reverse_mux::managed::Datagrams),
}
impl UdpOutlet {
    async fn send(&self, payload: &[u8]) -> io::Result<usize> {
        match self {
            Self::Socket(socket) => socket.send(payload).await,
            Self::Tunnel(tunnel) => tunnel.send(payload).await.map(|()| payload.len()),
        }
    }
    async fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Socket(socket) => socket.recv(buffer).await,
            Self::Tunnel(tunnel) => {
                let payload = tunnel.recv().await.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "reverse tunnel association closed",
                    )
                })?;
                let size = payload.len().min(buffer.len());
                buffer[..size].copy_from_slice(&payload[..size]);
                Ok(size)
            }
        }
    }
}
struct UdpTarget {
    index: usize,
    health: Option<Arc<Observation>>,
    socket: UdpOutlet,
    header: Vec<u8>,
    wire_limit: usize,
    _target_guard: TargetGuard,
    _route_guard: LoopGuard,
}
async fn udp_target(
    rule: &RuntimeRule,
    info: ConnectionInfo,
    inlet: ListenerKey,
    stats: &Counters,
    session: &Live,
) -> Result<UdpTarget> {
    let deadline = Instant::now() + Duration::from_millis(rule.spec.connect_timeout_ms);
    if let Some(tunnel) = &rule.spec.reverse_tunnel {
        let server = rule
            .reverse
            .as_ref()
            .context("reverse tunnel server unavailable")?;
        let guard = rule
            .target_guard(0)
            .context("the tunnel's target has no free session")?;
        let datagrams = timeout_at(deadline, server.open_datagrams(tunnel))
            .await
            .context("reverse tunnel connection timed out")??;
        session.set_target(0, &rule.spec.targets[0], None);
        return Ok(UdpTarget {
            index: 0,
            health: None,
            socket: UdpOutlet::Tunnel(datagrams),
            header: vec![],
            wire_limit: 65507,
            _target_guard: guard,
            _route_guard: LoopGuard::none(),
        });
    }
    let mut last = None;
    // Keep the first policy refusal only if no target is reached.
    let mut refused = None;
    let order = rule.order(info.source, inlet);
    if order.is_empty() {
        rule.no_target(stats, session);
    }
    for index in order {
        let Some(guard) = rule.target_guard(index) else {
            continue;
        };
        let target = rule.spec.target_address(index, inlet.address.port())?;
        let addresses = match timeout_at(deadline, resolve_destination(rule, &target)).await {
            Ok(Ok(a)) => a,
            Ok(Err(error)) => {
                if let Some(reason) = target_block(&error) {
                    refused.get_or_insert_with(|| (reason, error.to_string()));
                }
                last = Some(error.to_string());
                continue;
            }
            Err(_) => bail!("UDP target resolution timed out"),
        };
        for address in addresses {
            match timeout_at(deadline, async {
                let route = rule.routes.reserve(inlet, address)?;
                let socket =
                    network::outbound_udp(rule.spec.outbound_bind.as_ref(), address.is_ipv4())?;
                socket.connect(address).await?;
                let header = rule.spec.targets[index]
                    .proxy_protocol
                    .as_ref()
                    .map(|policy| proxy::encode(policy, false, info))
                    .transpose()?
                    .unwrap_or_default();
                Ok::<_, anyhow::Error>((socket, route, header))
            })
            .await
            {
                Ok(Ok((socket, route, header))) => {
                    session.set_target(index, &rule.spec.targets[index], Some(address));
                    return Ok(UdpTarget {
                        index,
                        health: rule
                            .health
                            .as_ref()
                            .map(|h| h.point(index, inlet.address.port(), false).clone()),
                        socket: UdpOutlet::Socket(socket),
                        header,
                        wire_limit: if address.is_ipv4() { 65507 } else { 65527 },
                        _target_guard: guard,
                        _route_guard: route,
                    });
                }
                Ok(Err(error)) => {
                    last = Some(error.to_string());
                    continue;
                }
                Err(_) => bail!("UDP target connection timed out"),
            }
        }
    }
    if let Some((reason, detail)) = refused {
        stats.blocks.record(
            &rule.key,
            session.protocol(),
            session.client().ip(),
            reason,
            || detail,
        );
    }
    bail!("all UDP targets failed: {}", last.unwrap_or_default())
}

async fn udp_session(
    listener: Arc<UdpSocket>,
    key: UdpSessionKey,
    mut incoming: Queued<Vec<u8>>,
    rule: Arc<RuntimeRule>,
    meter: Meter,
    stats: Arc<Counters>,
    session: &Live,
) -> Result<()> {
    let inlet = ListenerKey {
        address: listener.local_addr()?,
        tcp: false,
    };
    let target = udp_target(&rule, key.info, inlet, &stats, session).await?;
    // The system reports a closed port on the target (ICMP port unreachable)
    // as a refused send or receive. New sessions then try other targets
    // first instead of waiting for health probes to notice.
    let refused = |error: io::Error| {
        if error.kind() == io::ErrorKind::ConnectionRefused {
            rule.cool(target.index);
        }
        error
    };
    let mut buffer = vec![0u8; BUFFER_SIZE];
    loop {
        let deadline = Instant::now() + Duration::from_secs(rule.spec.idle_timeout_secs);
        let deadline = rule
            .spec
            .expires_at_ms
            .map(|e| {
                deadline.min(Instant::now() + Duration::from_millis((e - now_ms()).max(0) as u64))
            })
            .unwrap_or(deadline);
        tokio::select! {
            biased;
            _=async {if let Some(health)=&target.health{health.wait_unavailable().await;}else{std::future::pending::<()>().await;}}=>bail!("UDP target is no longer healthy; session retired without replay"),
            _=sleep_until(deadline)=>return Ok(()),
            message=incoming.recv(&stats)=>{
                let Some(payload)=message else{return Ok(());};
                if payload.len()+target.header.len()>target.wire_limit {stats.dropped_datagrams.fetch_add(1,Ordering::Relaxed);continue;}
                rule.throttle(payload.len(), true, session).await;
                let allowed=meter.admit(&rule.spec,true,payload.len(),true).await?;
                if allowed!=Some(payload.len()){stats.dropped_datagrams.fetch_add(1,Ordering::Relaxed);stats.meter_refused(&rule,rule.kinds[1],key.info.source.ip());return Ok(());}
                let wire=if target.header.is_empty() {payload} else {let mut wire=target.header.clone();wire.extend_from_slice(&payload);wire};
                let sent=target.socket.send(&wire).await.map_err(refused)?;
                ensure!(sent==wire.len(),"partial UDP send");
                stats.forwarded_upload_bytes.fetch_add((sent-target.header.len()) as u64,Ordering::Relaxed);
                session.add_upload((sent-target.header.len()) as u64);
            },
            reply=target.socket.recv(&mut buffer)=>{
                if reply.is_err() && let UdpOutlet::Tunnel(tunnel)=&target.socket && let Some(detail)=tunnel.refusal() {
                    // The private server's outbound set refused the target.
                    stats.blocks.record(&rule.key,rule.kinds[1],key.info.source.ip(),Reason::Firewall,|| crate::reverse_mux::managed::Refused(detail).to_string());
                }
                let size=reply.map_err(refused)?;rule.throttle(size, false, session).await;
                let allowed=meter.admit(&rule.spec,false,size,true).await?;
                if allowed!=Some(size) {stats.dropped_datagrams.fetch_add(1,Ordering::Relaxed);stats.meter_refused(&rule,rule.kinds[1],key.info.source.ip());return Ok(());}
                let sent=datagram::send(&listener,&buffer[..size],key.peer,key.local,inlet.address.ip().is_unspecified()).await?;
                stats.forwarded_download_bytes.fetch_add(sent as u64,Ordering::Relaxed);
                session.add_download(sent as u64);
            }
        }
    }
}

/// Carries one Shadowsocks association: each client datagram goes where it
/// names, and replies to the association's sockets go back to the client's
/// latest address. One socket per address family serves every destination.
async fn shadowsocks_association(
    listener: Arc<UdpSocket>,
    mut incoming: Queued<ClientDatagram>,
    mut replies: shadowsocks::Replies,
    rule: Arc<RuntimeRule>,
    meter: Meter,
    stats: Arc<Counters>,
    session: &Live,
) -> Result<()> {
    let server = rule.shadowsocks.as_ref().expect("Shadowsocks rule");
    let mut last_destination = None::<shadowsocks::Destination>;
    let inlet = ListenerKey {
        address: listener.local_addr()?,
        tcp: false,
    };
    let idle =
        Duration::from_secs(rule.spec.idle_timeout_secs).max(shadowsocks::ASSOCIATION_MEMORY);
    let (mut ipv4, mut ipv6) = (None::<UdpSocket>, None::<UdpSocket>);
    let mut client = None::<UdpSessionKey>;
    let mut routes = HashMap::<SocketAddr, LoopGuard>::new();
    let mut names = HashMap::<String, (Instant, SocketAddr)>::new();
    let mut buffer = vec![0u8; BUFFER_SIZE];
    let mut sealed = Vec::with_capacity(BUFFER_SIZE);
    let dropped = || stats.dropped_datagrams.fetch_add(1, Ordering::Relaxed);
    loop {
        let deadline = Instant::now() + idle;
        let deadline = rule
            .spec
            .expires_at_ms
            .map(|e| {
                deadline.min(Instant::now() + Duration::from_millis((e - now_ms()).max(0) as u64))
            })
            .unwrap_or(deadline);
        tokio::select! {
            biased;
            _=sleep_until(deadline)=>return Ok(()),
            message=incoming.recv(&stats)=>{
                let Some(message)=message else{return Ok(());};
                if client.is_none_or(|c| c.info.source != message.from.info.source) {session.set_client(message.from.info.source);}
                client=Some(message.from);
                if last_destination.as_ref()!=Some(&message.destination) {
                    session.set_destination(&message.destination.to_string());
                    last_destination=Some(message.destination.clone());
                }
                let address=match datagram_address(&rule,server,&message.destination,&mut names).await {
                    Ok(address)=>address,
                    Err(error)=>{dropped();stats.destination_refused(&rule,session,&error);tracing::debug!(rule_id=%rule.spec.id,%error,"Shadowsocks datagram not sent");continue;}
                };
                if !routes.contains_key(&address) {
                    match rule.routes.reserve(inlet,address) {
                        Ok(guard)=>{if routes.len()<MAX_ROUTE_GUARDS{routes.insert(address,guard);}}
                        Err(error)=>{dropped();tracing::debug!(rule_id=%rule.spec.id,%error,"Shadowsocks datagram not sent");continue;}
                    }
                }
                let slot=if address.is_ipv4(){&mut ipv4}else{&mut ipv6};
                if slot.is_none() {
                    match network::outbound_udp(rule.spec.outbound_bind.as_ref(),address.is_ipv4()) {
                        Ok(socket)=>*slot=Some(socket),
                        Err(error)=>{dropped();tracing::debug!(rule_id=%rule.spec.id,%error,"Shadowsocks datagram not sent");continue;}
                    }
                }
                let size=message.payload.len();
                rule.throttle(size, true, session).await;
                let allowed=meter.admit(&rule.spec,true,size,true).await?;
                if allowed!=Some(size){dropped();stats.meter_refused(&rule,rule.kinds[1],session.client().ip());return Ok(());}
                match slot.as_ref().unwrap().send_to(&message.payload,address).await {
                    Ok(_)=>{stats.forwarded_upload_bytes.fetch_add(size as u64,Ordering::Relaxed);session.add_upload(size as u64);}
                    Err(error)=>{dropped();tracing::debug!(rule_id=%rule.spec.id,%error,"Shadowsocks datagram not sent");}
                }
            },
            readable=async {
                match (&ipv4,&ipv6) {
                    (Some(v4),Some(v6))=>tokio::select!{ready=v4.readable()=>ready.map(|_|true),ready=v6.readable()=>ready.map(|_|false)},
                    (Some(v4),None)=>v4.readable().await.map(|_|true),
                    (None,Some(v6))=>v6.readable().await.map(|_|false),
                    (None,None)=>std::future::pending().await,
                }
            }=>{
                let socket=if readable? {ipv4.as_ref()} else {ipv6.as_ref()};
                let (size,source)=match socket.unwrap().try_recv_from(&mut buffer) {
                    Ok(received)=>received,
                    Err(error) if error.kind()==io::ErrorKind::WouldBlock=>continue,
                    Err(error)=>{dropped();tracing::debug!(rule_id=%rule.spec.id,%error,"Shadowsocks reply not received");continue;}
                };
                let source=canonical_address(source);
                if !server.permits(source.ip()){dropped();continue;}
                rule.throttle(size, false, session).await;
                let allowed=meter.admit(&rule.spec,false,size,true).await?;
                if allowed!=Some(size){dropped();stats.meter_refused(&rule,rule.kinds[1],session.client().ip());return Ok(());}
                let client=client.expect("an association starts with a client datagram");
                sealed.clear();
                server.seal_reply(&mut replies,source,&buffer[..size],&mut sealed);
                datagram::send(&listener,&sealed,client.peer,client.local,inlet.address.ip().is_unspecified()).await?;
                stats.forwarded_download_bytes.fetch_add(size as u64,Ordering::Relaxed);
                session.add_download(size as u64);
            }
        }
    }
}

/// Where a Shadowsocks datagram goes. A name is looked up once per
/// [`NAME_MEMORY`] for each association, not for every datagram, and its
/// IPv4 address is preferred: unlike a TCP connect, a datagram sent to an
/// unreachable IPv6 address fails silently, so no other address is tried.
async fn datagram_address(
    rule: &RuntimeRule,
    server: &shadowsocks::Server,
    destination: &shadowsocks::Destination,
    names: &mut HashMap<String, (Instant, SocketAddr)>,
) -> Result<SocketAddr> {
    let address = match destination {
        // As written, before canonicalizing (see `connect_proxy_destination`).
        shadowsocks::Destination::Ip(address) if !server.permits(address.ip()) => {
            return Err(DestinationDenied(format!("{destination} is not a public address")).into());
        }
        shadowsocks::Destination::Ip(address) => canonical_address(*address),
        shadowsocks::Destination::Domain(..) => {
            let name = destination.to_string();
            match names.get(&name) {
                Some((at, address)) if at.elapsed() < NAME_MEMORY => *address,
                _ => {
                    let deadline =
                        Instant::now() + Duration::from_millis(rule.spec.connect_timeout_ms);
                    let address = timeout_at(deadline, resolve_destination(rule, &name))
                        .await
                        .context("name lookup timed out")??
                        .into_iter()
                        .filter(|address| server.permits(address.ip()))
                        .min_by_key(|address| !address.is_ipv4())
                        .ok_or_else(|| {
                            DestinationDenied(format!("{destination} has no public address"))
                        })?;
                    if names.len() >= MAX_NAMES {
                        names.clear();
                    }
                    names.insert(name, (Instant::now(), address));
                    address
                }
            }
        }
    };
    if address.port() == 0 || !server.permits(address.ip()) {
        return Err(DestinationDenied(format!("{destination} is not a public address")).into());
    }
    rule.permitted(&destination.to_string(), vec![address])?;
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::by_latency;

    mod dest_gate_guard {
        use super::super::*;
        use base64::Engine as _;
        use serde_json::json;

        fn free() -> SocketAddr {
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
        }

        #[tokio::test]
        async fn a_missing_reverse_server_never_falls_back_to_direct_tcp_or_udp() {
            let temp = tempfile::tempdir().unwrap();
            let engine = Engine::new(Store::open(&temp.path().join("agent.db")).unwrap());
            let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let spec: Rule = serde_json::from_value(json!({"id":"rt-test","tenant_id":"t","owner_id":"o",
                "name":"test","listen":free(),"protocol":"both","targets":[{"address":trap.local_addr().unwrap()}],
                "meter_epoch":"e","max_connections":16,"udp_max_sessions":16,"idle_timeout_secs":60})).unwrap();
            let tls = PreparedTls::load(&spec, None).unwrap();
            let mut rule = RuntimeRule::new(
                spec,
                None,
                tls,
                Arc::new(TargetResolver::new(None, engine.firewall.clone()).unwrap()),
                engine.routes.clone(),
                RuleResources {
                    reverse: engine.reverse.clone(),
                    gateway_auth: None,
                    gateway_upstream: None,
                    mptcp: engine.stats.mptcp.clone(),
                    node_rate: engine.node_rate.clone(),
                    user_limit: None,
                    salts: None,
                    firewall: engine.firewall.clone(),
                    gate: engine.gate,
                    ssh: None,
                },
            );
            rule.spec.reverse_tunnel = Some("missing".into());
            let info = ConnectionInfo {
                source: free(),
                destination: rule.spec.listen,
            };
            let mut inlet = ListenerKey {
                address: rule.spec.listen,
                tcp: true,
            };
            let err = try_target(
                &rule,
                0,
                info,
                inlet,
                &engine.stats,
                Instant::now() + Duration::from_secs(1),
                &engine.tasks,
            )
            .await
            .err()
            .unwrap();
            assert_eq!(err.1, "reverse tunnel server unavailable");
            inlet.tcp = false;
            let live = engine
                .stats
                .sessions
                .track(&rule.key, "udp", true, info.source, false);
            let err = udp_target(&rule, info, inlet, &engine.stats, &live)
                .await
                .err()
                .unwrap();
            assert_eq!(err.to_string(), "reverse tunnel server unavailable");
        }

        /// Q6 guard (a): every known production construction path gets the
        /// strict gate: `Engine::new`; `Engine::with_tls_directory`, as the
        /// standalone command (main.rs) and `agent::run` (with
        /// `DestGate::default()`) build theirs; the inbound servers'
        /// constructors; and every rule a running engine builds, a protocol
        /// gateway's SOCKS bridge included. The CLI entry points that take
        /// no engine (`http2_connect::serve`, the reverse-mux UDP SOCKS5
        /// client) are checked by what they do in tests/http2_connect.rs and
        /// tests/reverse_mux.rs, and `agent::run` end to end in
        /// tests/connections.rs. Guard (b) catches a path this list misses.
        #[tokio::test]
        async fn gate_production_paths_are_strict() {
            assert!(shadowsocks::DestGate::default().is_strict());
            let temp = tempfile::tempdir().unwrap();
            let store = |name: &str| Store::open(&temp.path().join(name)).unwrap();
            assert!(Engine::new(store("new.db")).gate.is_strict());
            let socks = socks5::ServerConfig {
                username: None,
                password: None,
                allow_private_destinations: true,
            };
            let connect = http_connect::ServerConfig {
                username: None,
                password: None,
                allow_private_destinations: true,
            };
            let ss = shadowsocks::ServerConfig {
                method: shadowsocks::Method::Blake3Aes128Gcm,
                password: base64::engine::general_purpose::STANDARD.encode([7u8; 16]),
                allow_private_destinations: true,
                udp_over_tcp: false,
            };
            assert!(socks5::Server::new(&socks).unwrap().gate.is_strict());
            assert!(
                http_connect::Server::new(&connect)
                    .unwrap()
                    .gate
                    .is_strict()
            );
            assert!(shadowsocks::Server::new(&ss).unwrap().gate.is_strict());

            // A stand-in protocol engine, enough to load a gateway: it names
            // a port for the gateway's inbound as the engine does.
            let stand_in = temp.path().join("sing-box");
            std::fs::write(
                &stand_in,
                format!(
                    "#!/bin/sh\ncase \"$1\" in\n  version) echo 'sing-box version {}' ;;\n  check) exit 0 ;;\n  run) echo 'INFO[0000] inbound/vless[in-gw]: tcp server started at {}' >&2; echo 'INFO[0000] sing-box started (0.00s)' >&2; exec sleep 600 ;;\nesac\n",
                    crate::gateway::ENGINE_VERSION,
                    free()
                ),
            )
            .unwrap();
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&stand_in, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
            let engine =
                Engine::with_tls_directory(store("standalone.db"), Some(temp.path().into()))
                    .with_protocol_engine(stand_in);
            assert!(engine.gate.is_strict());
            let rule = |id: &str, protocol: &str| -> Rule {
                serde_json::from_value(json!({"id": id, "tenant_id": "t", "owner_id": "o",
                    "name": id, "listen": free(), "protocol": protocol, "targets": [],
                    "meter_epoch": "e", "max_connections": 16, "udp_max_sessions": 16,
                    "idle_timeout_secs": 60}))
                .unwrap()
            };
            let mut socks_rule = rule("socks", "tcp");
            socks_rule.inbound_socks5 = Some(socks);
            let mut connect_rule = rule("connect", "tcp");
            connect_rule.inbound_http_connect = Some(connect);
            let mut ss_rule = rule("ss", "tcp");
            ss_rule.inbound_shadowsocks = Some(ss);
            let mut gateway = rule("gw", "both");
            gateway.protocol_gateway = Some(crate::gateway::Config {
                listen: free(),
                protocol: crate::gateway::WireProtocol::Vless {
                    uuid: "bf000d23-0752-40b4-affe-68f7707a9661".into(),
                    vision: false,
                },
                security: crate::gateway::Security::Reality {
                    server_name: "relay.test".into(),
                    handshake: "example.com:443".into(),
                    private_key: base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .encode([11u8; 32]),
                    short_id: "0123456789abcdef".into(),
                    extra_short_ids: vec![],
                    max_time_difference_secs: None,
                },
                allow_private_destinations: true,
            });
            let mut config: NodeConfig = serde_json::from_value(json!({
                "api_version": API_VERSION, "node_id": "node", "revision": 1, "rules": []
            }))
            .unwrap();
            config.rules = vec![socks_rule, connect_rule, ss_rule, gateway];
            engine.apply(config).await.unwrap();
            {
                let inner = engine.inner.lock().await;
                assert_eq!(inner.rules.len(), 4);
                for rule in inner.rules.values() {
                    assert!(rule.gate.is_strict(), "rule {}", rule.key);
                    assert!(rule.socks5.as_ref().is_none_or(|s| s.gate.is_strict()));
                    assert!(
                        rule.http_connect
                            .as_ref()
                            .is_none_or(|s| s.gate.is_strict())
                    );
                    assert!(rule.shadowsocks.as_ref().is_none_or(|s| s.gate.is_strict()));
                }
                assert!(
                    inner.rules["gw"].socks5.is_some(),
                    "the gateway's SOCKS bridge"
                );
                assert!(inner.rules["socks"].socks5.is_some());
                assert!(inner.rules["connect"].http_connect.is_some());
                assert!(inner.rules["ss"].shadowsocks.is_some());
            }
            engine.shutdown().await.unwrap();
        }
    }

    mod listener_release {
        use super::super::*;
        use serde_json::json;

        /// What `to` sends back for `payload`, from a fresh client socket.
        async fn echoed(to: SocketAddr, payload: &[u8]) -> Vec<u8> {
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            client.send_to(payload, to).await.unwrap();
            let mut buf = [0u8; 64];
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf))
                .await
                .expect("no answer")
                .unwrap();
            buf[..n].to_vec()
        }

        /// An engine with one UDP rule on a free port of loopback address
        /// `ip` that forwards to an echo server, after one datagram went
        /// through it.
        async fn answered(ip: [u8; 4]) -> (Engine, NodeConfig, ListenerKey, tempfile::TempDir) {
            let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target = echo.local_addr().unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                while let Ok((n, from)) = echo.recv_from(&mut buf).await {
                    let _ = echo.send_to(&buf[..n], from).await;
                }
            });
            let listen = std::net::UdpSocket::bind(SocketAddr::from((ip, 0)))
                .unwrap()
                .local_addr()
                .unwrap();
            let config: NodeConfig = serde_json::from_value(json!({
                "api_version": API_VERSION, "node_id": "node", "revision": 1,
                "rules": [{"id": "udp", "tenant_id": "t", "owner_id": "o", "name": "UDP",
                    "listen": listen, "protocol": "udp", "targets": [{"address": target.to_string()}],
                    "meter_epoch": "e", "max_connections": 16, "udp_max_sessions": 16,
                    "idle_timeout_secs": 60}]
            }))
            .unwrap();
            let temp = tempfile::tempdir().unwrap();
            let engine = Engine::new(Store::open(&temp.path().join("agent.db")).unwrap());
            engine.apply(config.clone()).await.unwrap();
            assert_eq!(echoed(listen, b"hello").await, b"hello");
            let key = ListenerKey {
                address: listen,
                tcp: false,
            };
            (engine, config, key, temp)
        }

        /// A stand-in for an association that ends only when let go after
        /// its listener stopped; it holds a socket of its own meanwhile.
        fn slow_association(
            listener: &ListenerHandle,
        ) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
            let held = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let address = held.local_addr().unwrap();
            let (go, gate) = tokio::sync::oneshot::channel::<()>();
            let stop = listener.stop.clone();
            listener.work.spawn(async move {
                stop.cancelled().await;
                let _ = gate.await;
                drop(held);
            });
            (address, go)
        }

        #[test]
        fn associations_are_counted_before_they_first_run() {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            runtime.block_on(async {
                let spawner = Spawner {
                    tasks: TaskTracker::new(),
                    work: TaskTracker::new(),
                };
                spawner.spawn(async {});
                // Not yet polled: a release that starts now still waits for it.
                assert_eq!((spawner.tasks.len(), spawner.work.len()), (1, 1));
                spawner.work.close();
                spawner.work.wait().await;
            });
        }

        #[tokio::test]
        async fn a_udp_listener_is_released_after_the_associations_using_its_socket() {
            let (engine, _, key, _temp) = answered([127, 0, 0, 1]).await;
            let listener = engine.inner.lock().await.listeners.remove(&key).unwrap();
            // The association that answered belongs to its listener.
            assert_eq!(listener.work.len(), 1);
            let (held, go) = slow_association(&listener);
            let release = tokio::spawn(listener.release(key, RELEASE_WAIT));
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
            assert!(
                !release.is_finished(),
                "released while an association still used a socket"
            );
            assert!(std::net::UdpSocket::bind(held).is_err());
            go.send(()).unwrap();
            release.await.unwrap().unwrap();
            // Nothing holds either socket any more.
            std::net::UdpSocket::bind(held).unwrap();
            std::net::UdpSocket::bind(key.address).unwrap();
            engine.shutdown().await.unwrap();
        }

        #[tokio::test]
        async fn an_association_that_does_not_end_is_reported_by_the_release() {
            let (engine, _, key, _temp) = answered([127, 0, 0, 1]).await;
            let listener = engine.inner.lock().await.listeners.remove(&key).unwrap();
            let (_held, go) = slow_association(&listener);
            let error = listener
                .release(key, Duration::from_millis(50))
                .await
                .unwrap_err()
                .to_string();
            assert_eq!(
                error,
                format!(
                    "UDP listener {} still has 1 association(s) using its socket 50 ms after it was stopped",
                    key.address
                )
            );
            go.send(()).unwrap();
            engine.shutdown().await.unwrap();
        }

        #[tokio::test]
        async fn a_failed_listener_task_is_reported_once_its_associations_end() {
            let (engine, _, key, _temp) = answered([127, 0, 0, 1]).await;
            let listener = engine.inner.lock().await.listeners.remove(&key).unwrap();
            listener.task.abort();
            let (held, go) = slow_association(&listener);
            let work = listener.work.clone();
            let release = tokio::spawn(listener.release(key, RELEASE_WAIT));
            while !release.is_finished() && !work.is_closed() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert!(
                !release.is_finished(),
                "a failed listener task skipped waiting for its associations"
            );
            go.send(()).unwrap();
            let error = release.await.unwrap().unwrap_err();
            assert_eq!(error.to_string(), "listener task failed");
            std::net::UdpSocket::bind(held).unwrap();
            engine.shutdown().await.unwrap();
        }

        #[tokio::test]
        async fn a_removed_listener_held_past_the_wait_is_named_until_it_is_free() {
            let (mut engine, mut config, one, _temp) = answered([127, 0, 0, 1]).await;
            engine.release_wait = Duration::from_millis(50);
            let (held, go, work) = {
                let inner = engine.inner.lock().await;
                let listener = &inner.listeners[&one];
                let (held, go) = slow_association(listener);
                (held, go, listener.work.clone())
            };
            // The change is saved before the old listener is released, so it
            // stands though that listener's association goes on.
            let elsewhere = std::net::UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap();
            config.revision = 2;
            config.rules[0].listen = elsewhere;
            engine.apply(config.clone()).await.unwrap();
            assert_eq!(engine.revision().await, 2);
            assert_eq!(echoed(elsewhere, b"moved").await, b"moved");
            // The association that answered ends when cancelled; the stand-in
            // does not.
            while work.len() > 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            config.revision = 3;
            config.rules[0].listen = taken.local_addr().unwrap();
            let error = format!("{:#}", engine.apply(config.clone()).await.unwrap_err());
            assert!(
                error.starts_with(&format!(
                    "removed listeners are still held by their associations: UDP {} of rule udp (1 association(s)); ",
                    one.address
                )),
                "{error}"
            );
            assert!(error.contains("Address already in use"), "{error}");
            assert_eq!(engine.revision().await, 2);
            // Once it ends, failures no longer name it.
            go.send(()).unwrap();
            work.wait().await;
            std::net::UdpSocket::bind(held).unwrap();
            let error = format!("{:#}", engine.apply(config.clone()).await.unwrap_err());
            assert!(!error.contains("removed listeners"), "{error}");
            assert_eq!(engine.revision().await, 2);
            assert_eq!(echoed(elsewhere, b"still").await, b"still");
            engine.shutdown().await.unwrap();
        }

        /// Applies `config` while the listener at `key` has an association
        /// that ends only when let go. The change must still be running when
        /// the release closes that listener's work, and the association's
        /// socket must be free when it returns.
        async fn apply_past_a_slow_association(
            engine: &Arc<Engine>,
            config: NodeConfig,
            key: ListenerKey,
        ) -> Result<()> {
            let (held, go, work) = {
                let inner = engine.inner.lock().await;
                let listener = &inner.listeners[&key];
                let (held, go) = slow_association(listener);
                (held, go, listener.work.clone())
            };
            let change = tokio::spawn({
                let engine = engine.clone();
                async move { engine.apply(config).await }
            });
            while !change.is_finished() && !work.is_closed() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert!(
                !change.is_finished(),
                "the change finished without waiting for the old listener's association"
            );
            go.send(()).unwrap();
            let result = change.await.unwrap();
            std::net::UdpSocket::bind(held).expect("the association's socket is still held");
            result
        }

        // Linux routes all of 127.0.0.0/8 locally; the one address is not
        // 127.0.0.1, which some sandboxes mirror and hold for a moment after
        // it closes.
        #[cfg(target_os = "linux")]
        #[tokio::test]
        async fn moves_and_failed_moves_wait_for_the_old_listeners_associations() {
            let (engine, mut config, one, _temp) = answered([127, 0, 0, 3]).await;
            let engine = Arc::new(engine);
            let port = one.address.port();
            let all = ListenerKey {
                address: SocketAddr::from(([0, 0, 0, 0], port)),
                tcp: false,
            };
            let other = SocketAddr::from(([127, 0, 0, 2], port));
            // To the wildcard, and back to one address: each binds only once
            // the old listener on the same port is released.
            config.revision = 2;
            config.rules[0].listen = all.address;
            apply_past_a_slow_association(&engine, config.clone(), one)
                .await
                .unwrap();
            assert_eq!(echoed(other, b"wildcard").await, b"wildcard");
            config.revision = 3;
            config.rules[0].listen = one.address;
            apply_past_a_slow_association(&engine, config.clone(), all)
                .await
                .unwrap();
            assert_eq!(echoed(one.address, b"one").await, b"one");
            // Another program holds 127.0.0.2 on the port, so the wildcard
            // cannot bind: the old listener is released, then reopened.
            let holder = std::net::UdpSocket::bind(other).unwrap();
            config.revision = 4;
            config.rules[0].listen = all.address;
            let error = apply_past_a_slow_association(&engine, config.clone(), one)
                .await
                .unwrap_err();
            assert!(
                format!("{error:#}").contains("Address already in use"),
                "{error:#}"
            );
            assert!(
                !error.to_string().contains("could not be reopened"),
                "{error}"
            );
            assert_eq!(engine.revision().await, 3);
            assert_eq!(echoed(one.address, b"reopened").await, b"reopened");
            drop(holder);
            // To another port: the old listener is removed after the change
            // is saved, and released before the change returns.
            let elsewhere = std::net::UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap();
            config.revision = 5;
            config.rules[0].listen = elsewhere;
            apply_past_a_slow_association(&engine, config.clone(), one)
                .await
                .unwrap();
            assert_eq!(echoed(elsewhere, b"elsewhere").await, b"elsewhere");
            std::net::UdpSocket::bind(one.address).unwrap();
            engine.shutdown().await.unwrap();
        }
    }

    fn order(latencies: &[Option<u64>], current: usize) -> Vec<usize> {
        let pool: Vec<usize> = (0..latencies.len()).collect();
        by_latency(&pool, |index| latencies[index], current)
    }

    #[test]
    fn lowest_latency_orders_measured_targets_first_and_holds_a_close_choice() {
        // No current choice: fastest first, unmeasured last.
        assert_eq!(
            order(&[Some(50_000), Some(10_000), None], usize::MAX),
            [1, 0, 2]
        );
        // Current is within 10% + 1 ms of the best (10 ms -> 12 ms): keep it.
        assert_eq!(order(&[Some(12_000), Some(10_000)], 0), [0, 1]);
        // One microsecond past the margin: switch to the faster target.
        assert_eq!(order(&[Some(12_001), Some(10_000)], 0), [1, 0]);
        // A current target without a measurement does not block switching.
        assert_eq!(order(&[None, Some(10_000)], 0), [1, 0]);
    }
}
