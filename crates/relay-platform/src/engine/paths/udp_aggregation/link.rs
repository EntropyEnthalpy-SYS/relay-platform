//! Each connection carries one approved route. A bidirectional stream
//! establishes it before any datagram is accepted, and each additional
//! stream admits one session before its first datagram on this route.
use super::*;
use packets::{Frame, Kind, decode};
use quinn::{RecvStream, SendStream};

const REFRESH: u32 = 1;
const SEND_BUFFER: usize = 64 * 1024;

#[derive(Default)]
struct Drift {
    minimum: Option<Duration>,
    consecutive: u8,
}

impl Drift {
    fn observe(&mut self, rtt: Duration, idle: bool) -> bool {
        let minimum = self.minimum.get_or_insert(rtt);
        *minimum = (*minimum).min(rtt);
        if idle && rtt >= (*minimum * 2).max(*minimum + Duration::from_millis(20)) {
            self.consecutive = self.consecutive.saturating_add(1);
        } else {
            self.consecutive = 0;
        }
        self.consecutive >= 4
    }
}

fn transport() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()))
        // Submit packets individually, as the ordinary UDP forwarder does.
        .enable_segmentation_offload(false)
        .datagram_send_buffer_size(SEND_BUFFER)
        .datagram_receive_buffer_size(Some(256 * 1024))
        .max_concurrent_uni_streams(0u8.into())
        .max_concurrent_bidi_streams(64u8.into())
        .stream_receive_window(1024u32.into())
        .receive_window(65536u32.into());
    Arc::new(t)
}

fn request(c: &Connection) -> usize {
    c.stable_id()
}

pub(super) async fn open(c: &Connection, id: u128) -> Result<()> {
    let (mut tx, mut rx) = c.open_bi().await?;
    tx.write_all(&id.to_be_bytes()).await?;
    tx.finish()?;
    ensure!(rx.read_to_end(1).await? == [1], "UDP path refused session");
    Ok(())
}

fn binding(plan: &Plan, s: &Segment, position: u8) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("relay UDP path binding v1");
    h.update(plan.entry.as_bytes());
    h.update(plan.digest.as_bytes());
    h.update(s.path.as_bytes());
    h.update(&[position, s.position + s.remaining - position]);
    *h.finalize().as_bytes()
}

impl Hub {
    async fn connect(&self, s: &Segment) -> Result<(Connection, LoopGuard)> {
        let addr = self.destination(s).await?;
        let route = self.reserve(addr)?;
        let socket = network::outbound_udp(self.rule.spec.outbound_bind.as_ref(), addr.is_ipv4())?;
        let ep = Endpoint::new(
            Default::default(),
            None,
            socket.into_std()?,
            Arc::new(quinn::TokioRuntime),
        )?;
        let config = client(
            &self.run.identity,
            s.successor.clone().context("missing successor")?,
            transport(),
        )?;
        let c = ep.connect_with(config, addr, "relay.invalid")?.await?;
        ensure!(c.max_datagram_size().is_some(), "peer lacks datagrams");
        let (mut tx, mut rx) = c.open_bi().await?;
        tx.write_all(&binding(&self.run.plan, s, s.position + 1))
            .await?;
        tx.finish()?;
        ensure!(rx.read_to_end(1).await? == [1], "path rejected");
        Ok((c, route))
    }

    pub(super) async fn dial(self: Arc<Self>, index: usize) -> Result<()> {
        let s = &self.run.plan.route.segments[index];
        let mut allowed = Instant::now();
        let mut cooldown = Duration::from_secs(60);
        loop {
            if let Ok(Ok((conn, _route))) = timeout(Duration::from_secs(5), self.connect(s)).await {
                let result = self.path(index, None, Some(conn.clone()), allowed).await;
                if result.is_ok() {
                    conn.close(REFRESH.into(), b"idle refresh");
                    allowed = Instant::now() + cooldown;
                    cooldown = (cooldown * 2).min(Duration::from_secs(900));
                    tracing::debug!(index, "refreshing idle UDP path");
                    continue;
                }
                self.links.lock().unwrap()[index] = None;
                conn.close(0u8.into(), b"retired");
                if let Err(error) = result {
                    tracing::debug!(%error,"UDP route unavailable");
                }
            }
            self.sample(index, None, None, 0);
            sleep(Duration::from_millis(500)).await;
        }
    }

    pub(super) async fn accept(self: Arc<Self>, socket: Arc<UdpSocket>) -> Result<()> {
        let pins = self
            .run
            .plan
            .route
            .segments
            .iter()
            .filter_map(|s| s.predecessor.clone())
            .collect();
        let config = server(&self.run.identity, pins, transport())?;
        let std_socket = socket2::SockRef::from(socket.as_ref()).try_clone()?;
        let endpoint = Endpoint::new(
            Default::default(),
            Some(config),
            std_socket.into(),
            Arc::new(quinn::TokioRuntime),
        )?;
        let slots = Arc::new(Semaphore::new(24));
        while let Some(incoming) = endpoint.accept().await {
            if !self.rule.accepts(incoming.remote_address()) {
                incoming.ignore();
                continue;
            }
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                incoming.ignore();
                continue;
            };
            if !incoming.remote_address_validated() && incoming.may_retry() {
                let _ = incoming.retry();
                continue;
            }
            let hub = self.clone();
            self.spawn(async move {
                let _slot = slot;
                let (i, prev, next, _route) =
                    timeout(Duration::from_secs(5), hub.bind(incoming)).await??;
                let result = hub.path(i, Some(prev.clone()), next.clone(), Instant::now()).await;
                let refreshing = matches!(prev.close_reason(), Some(quinn::ConnectionError::ApplicationClosed(ref c)) if c.error_code == quinn::VarInt::from(REFRESH));
                if refreshing {
                    if let Some(down) = next {
                        down.close(REFRESH.into(), b"idle refresh");
                    }
                    // Preserve the last sample during reauthentication only.
                    drop(_route);
                    sleep(Duration::from_secs(5)).await;
                }
                prev.close(0u8.into(), b"retired");
                let mut links = hub.links.lock().unwrap();
                if links[i].as_ref().map(request) == Some(request(&prev)) {
                    links[i] = None;
                    hub.sample(i, None, None, 0);
                }
                if refreshing {
                    return Ok(());
                }
                result
            });
        }
        Ok(())
    }

    async fn bind(
        &self,
        incoming: quinn::Incoming,
    ) -> Result<(usize, Connection, Option<Connection>, Option<LoopGuard>)> {
        let prev = incoming.await?;
        let certs = prev
            .peer_identity()
            .and_then(|v| {
                v.downcast::<Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>>()
                    .ok()
            })
            .context("missing UDP peer identity")?;
        let pin = certs.first().context("empty peer identity")?.as_ref();
        let (mut tx, mut rx) = prev.accept_bi().await?;
        let bind = rx.read_to_end(32).await?;
        let plan = &self.run.plan;
        let (i, s) = plan
            .route
            .segments
            .iter()
            .enumerate()
            .find(|(_, s)| {
                s.predecessor.as_deref() == Some(pin) && bind == binding(plan, s, s.position)
            })
            .context("unauthorized UDP path")?;
        let (next, route) = if s.successor.is_some() {
            let (c, r) = self.connect(s).await?;
            (Some(c), Some(r))
        } else {
            (None, None)
        };
        tx.write_all(&[1]).await?;
        tx.finish()?;
        if let Some(old) = self.links.lock().unwrap()[i].replace(prev.clone()) {
            old.close(0u8.into(), b"replaced");
        }
        Ok((i, prev, next, route))
    }

    fn sample(&self, i: usize, rtt: Option<Duration>, conn: Option<&Connection>, mtu: usize) {
        let mut lanes = self.lanes.lock().unwrap();
        let rtt = lanes[i].probe(rtt);
        let mut samples = self.run.samples.lock().unwrap();
        if let Some(c) = conn {
            let stats = c.stats();
            let path = stats.path;
            let rate =
                path.cwnd.saturating_mul(1_000_000) / (path.rtt.as_micros() as u64).max(1000);
            if let Some(rate) = NonZeroU64::new(rate) {
                lanes[i].delivery(
                    std::time::Instant::now(),
                    samples[i].sent,
                    stats.udp_tx.bytes,
                    rate,
                    c.datagram_send_buffer_space() < SEND_BUFFER / 2,
                );
            }
        }
        samples[i].max_frame = mtu;
        samples[i].sampled_ms = now_ms();
        samples[i].rtt_us = rtt.map(|t| t.as_micros() as u64);
        let best = samples
            .iter()
            .filter_map(|s| s.rtt_us)
            .min()
            .unwrap_or_default();
        for s in samples.iter_mut() {
            s.excluded = s
                .rtt_us
                .is_none_or(|us| us > best + 2000 * self.run.plan.reorder_ms as u64);
        }
    }

    async fn path(
        self: &Arc<Self>,
        i: usize,
        prev: Option<Connection>,
        next: Option<Connection>,
        allowed: Instant,
    ) -> Result<()> {
        let entry = prev.is_none();
        let mut drift = Drift::default();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut pending = None;
        // An upstream break leaves the last QUIC hop alive. Both endpoints
        // must independently retire it, even when no more probes arrive.
        let grace = Duration::from_millis(2500);
        let silence = sleep(grace);
        tokio::pin!(silence);
        let mut probes = 0;
        let mut transit = HashMap::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut silence, if entry || next.is_none() => bail!("UDP path probe timed out"),
                _=tick.tick()=>{
                    if let Some(up)=&prev {ensure!(self.rule.accepts(up.remote_address()),"peer revoked");}
                    if let Some(down)=&next {
                        let s=&self.run.plan.route.segments[i];
                        ensure!(timeout(Duration::from_millis(900),self.destination(s)).await??==down.remote_address(),"destination changed");
                        if entry {
                            if pending.is_some() { drift.consecutive = 0; }
                            let id=rand::random();
                            pending=Some((id,Instant::now()));
                            probe(down,Kind::Probe,id,65507,false)?;
                        }
                    }
                    probes=0;
                    transit.retain(|_,v:&mut session::Transit|v.active());
                }
                request=async{prev.as_ref().unwrap().accept_bi().await}, if !entry=>{
                    let (tx,rx)=request?;
                    let upstream=prev.as_ref().unwrap();
                    timeout(Duration::from_secs(2),self.admit_stream(i,upstream,next.as_ref(),tx,rx,&mut transit)).await??;
                }
                packet=async{prev.as_ref().unwrap().read_datagram().await},if !entry=>{
                    let data=packet?;
                    let f=decode(&data).context("invalid upstream frame")?;
                    let up=prev.as_ref().unwrap();
                    match f.kind {
                        Kind::Probe=>{
                            probes+=1;ensure!(probes<=3,"probe flood");
                            let busy = f.offset != 0 || !transit.is_empty() || !self.sessions.lock().unwrap().is_empty();
                            if let Some(down)=&next{probe(down,Kind::Probe,f.seq,f.len,busy)?;}else{
                                probe(up,Kind::Echo,f.seq,f.len,busy)?;
                                pending=Some((f.seq,Instant::now()));
                            }
                        }
                        Kind::Echo=>{
                            if let Some(down) = &next {
                                probe(down, Kind::Echo, f.seq, f.len, f.offset != 0)?;
                            } else if let Some((id, when)) = pending
                                && id == f.seq && when.elapsed() <= Duration::from_millis(900) {
                                pending = None;
                                silence.as_mut().reset(Instant::now() + grace);
                                self.sample(i, Some(when.elapsed()), Some(up), f.len);
                            }
                        }
                        Kind::Data=>{
                            if let Some(down)=&next {
                                if let Some(t)=transit.get_mut(&f.session){t.forward(self,down,&data,true).await?;}else{self.drop_packet();}
                            }else{self.dispatch(i,up,&data);}
                        }
                    }
                }
                packet=async{next.as_ref().unwrap().read_datagram().await},if next.is_some()=>{
                    let data=packet?;
                    let f=decode(&data).context("invalid downstream frame")?;
                    let down=next.as_ref().unwrap();
                    match f.kind {
                        Kind::Echo=>{
                            if let Some(up)=&prev {probe(up,Kind::Echo,f.seq,f.len,f.offset != 0)?;}
                            else if let Some((id,when))=pending && id==f.seq && when.elapsed()<=Duration::from_millis(900) {
                                pending = None;
                                silence.as_mut().reset(Instant::now() + grace);
                                let rtt = when.elapsed();
                                let busy = f.offset != 0;
                                self.sample(i,Some(rtt),Some(down),f.len);
                                down.send_datagram(data)?;
                                // Serialize retirement with insertion of a new client.
                                let sessions = self.sessions.lock().unwrap();
                                if drift.observe(rtt, sessions.is_empty() && !busy) && Instant::now() >= allowed {
                                    self.links.lock().unwrap()[i] = None;
                                    return Ok(());
                                }
                                self.links.lock().unwrap()[i]=Some(down.clone());
                            }
                        }
                        Kind::Data=>{
                            if let Some(up)=&prev {
                                if let Some(t)=transit.get_mut(&f.session){t.forward(self,up,&data,false).await?;}else{self.drop_packet();}
                            }else{self.dispatch(i,down,&data);}
                        }
                        Kind::Probe=>bail!("invalid probe direction"),
                    }
                }
            }
        }
    }

    async fn admit_stream(
        self: &Arc<Self>,
        i: usize,
        prev: &Connection,
        next: Option<&Connection>,
        mut tx: SendStream,
        mut rx: RecvStream,
        transit: &mut HashMap<u128, session::Transit>,
    ) -> Result<()> {
        let id = u128::from_be_bytes(
            rx.read_to_end(16)
                .await?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid OPEN"))?,
        );
        ensure!(id != 0, "reserved session");
        if let Some(down) = next {
            let t = self.transit(i, prev.remote_address(), down.remote_address())?;
            open(down, id).await?;
            transit.insert(id, t);
        } else {
            self.register_exit(i, prev, id).await?;
        }
        tx.write_all(&[1]).await?;
        tx.finish()?;
        Ok(())
    }
}

fn probe(conn: &Connection, kind: Kind, seq: u64, max: usize, busy: bool) -> Result<()> {
    let len = max.min(conn.max_datagram_size().context("no datagrams")?);
    conn.send_datagram(
        Frame {
            kind,
            session: 0,
            seq,
            len,
            offset: usize::from(busy),
            payload: &[],
        }
        .encode()
        .into(),
    )?;
    Ok(())
}

#[test]
fn drift_requires_sustained_idle_increase() {
    let mut drift = Drift::default();
    let ms = Duration::from_millis;
    assert!(!drift.observe(ms(10), true));
    for _ in 0..5 {
        assert!(!drift.observe(ms(29), true));
        assert!(!drift.observe(ms(100), true));
        assert!(!drift.observe(ms(100), false));
    }
    for _ in 0..3 {
        assert!(!drift.observe(ms(30), true));
    }
    assert!(drift.observe(ms(30), true));
}
