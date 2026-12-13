//! Entry and exit own one association each; a new path attaches to the
//! existing target socket. Relays only handle individual authenticated frames.
use super::*;
use packets::{HEADER, Hold, Window, decode, split};

type QueuedPacket = (Vec<u8>, Hold);
pub(super) struct Outbound {
    id: u128,
    seq: u64,
    data: QueuedPacket,
    live: Arc<Live>,
    conn: Connection,
    at: Instant,
}
type Opened = Arc<StdMutex<[Option<usize>; 8]>>;
pub(super) struct Inbox {
    sender: mpsc::Sender<QueuedPacket>,
    opened: Opened,
}

pub(super) struct Transit {
    live: connections::Tracked,
    _count: CountGuard,
    _target: TargetGuard,
    idle: Duration,
    last: Instant,
}

impl Transit {
    pub(super) fn active(&self) -> bool {
        self.last.elapsed() < self.idle && self.live.cancelled().now_or_never().is_none()
    }
    pub(super) async fn forward(
        &mut self,
        hub: &Hub,
        to: &Connection,
        data: &[u8],
        up: bool,
    ) -> Result<()> {
        let len = data.len() - HEADER;
        if !self.active() || to.max_datagram_size().is_none_or(|m| m < data.len()) {
            hub.drop_packet();
            return Ok(());
        }
        hub.charge(&self.live, up, len).await?;
        to.send_datagram_wait(data.to_vec().into()).await?;
        hub.sent(&self.live, up, len);
        self.last = Instant::now();
        Ok(())
    }
}

enum Edge {
    Client(Arc<UdpSocket>, UdpSessionKey, mpsc::Receiver<QueuedPacket>),
    Target {
        socket: UdpSocket,
        _route: LoopGuard,
        _target: TargetGuard,
    },
}

impl Hub {
    fn guard(&self, peer: SocketAddr) -> Result<(CountGuard, connections::Tracked)> {
        let r = &self.rule;
        let guard = CountGuard::acquire(
            r.shared.udp.clone(),
            r.spec.udp_max_sessions as usize,
            self.stats.clone(),
            false,
        )
        .context("UDP session limit")?;
        let session = self.stats.sessions.track(
            &r.key,
            r.kinds[1],
            true,
            peer,
            connections::terminable(&r.spec, true),
        );
        Ok((guard, session))
    }
    pub(super) fn transit(&self, i: usize, peer: SocketAddr, dest: SocketAddr) -> Result<Transit> {
        let index = self.run.plan.route.segments[i].target;
        let target = self.rule.target_guard(index).context("UDP target full")?;
        let (count, live) = self.guard(peer)?;
        live.set_target(index, &self.rule.spec.targets[index], Some(dest));
        Ok(Transit {
            live,
            _count: count,
            _target: target,
            idle: Duration::from_secs(self.rule.spec.idle_timeout_secs),
            last: Instant::now(),
        })
    }

    async fn charge(&self, live: &Live, up: bool, len: usize) -> Result<()> {
        self.rule.throttle(len, up, live).await;
        if self.meter.admit(&self.rule.spec, up, len, true).await? != Some(len) {
            self.stats
                .meter_refused(&self.rule, live.protocol(), live.client().ip());
            self.drop_packet();
            bail!("UDP path allowance exhausted");
        }
        Ok(())
    }
    fn sent(&self, live: &Live, up: bool, len: usize) {
        if up {
            live.add_upload(len as u64);
            self.stats
                .forwarded_upload_bytes
                .fetch_add(len as u64, Ordering::Relaxed);
        } else {
            live.add_download(len as u64);
            self.stats
                .forwarded_download_bytes
                .fetch_add(len as u64, Ordering::Relaxed);
        }
    }

    fn enqueue(&self, tx: &mpsc::Sender<QueuedPacket>, data: &[u8]) {
        if let Some(hold) = self.run.memory.hold(data.len() + 64)
            && tx.try_send((data.to_vec(), hold)).is_ok()
        {
            return;
        }
        self.drop_packet();
    }

    pub(super) fn dispatch(&self, i: usize, c: &Connection, wire: &[u8]) {
        let Some(frame) = decode(wire) else {
            return;
        };
        let sessions = self.sessions.lock().unwrap();
        if let Some(inbox) = sessions.get(&frame.session)
            && inbox.opened.lock().unwrap()[i] == Some(c.stable_id())
        {
            self.run.samples.lock().unwrap()[i].received += 1;
            self.enqueue(&inbox.sender, wire);
        } else {
            self.drop_packet();
        }
    }

    pub(super) async fn entry(self: Arc<Self>, socket: Arc<UdpSocket>) -> Result<()> {
        for i in 0..self.run.plan.limits.len() {
            self.spawn(self.clone().dial(i));
        }
        let bound = socket.local_addr()?;
        let mut peers = HashMap::<UdpSessionKey, mpsc::Sender<QueuedPacket>>::new();
        let mut buf = vec![0; BUFFER_SIZE];
        let mut sweep = tokio::time::interval(Duration::from_secs(1));
        loop {
            let (n, peer, local) = tokio::select! {
                packet=datagram::receive(&socket,&mut buf,bound)=>packet?,
                _=sweep.tick()=>{peers.retain(|_,tx|!tx.is_closed());continue;}
            };
            if !self.rule.accepts(peer) || !self.rule.accepts_transport(peer) {
                self.rule.refuse(&self.stats, true, peer, false);
                self.drop_packet();
                continue;
            }
            let key = UdpSessionKey {
                peer,
                local,
                info: ConnectionInfo {
                    source: peer,
                    destination: local,
                },
            };
            if let Some(tx) = peers.get(&key).filter(|tx| !tx.is_closed()) {
                self.enqueue(tx, &buf[..n]);
                continue;
            }
            let Ok(guard) = self.guard(peer) else {
                self.drop_packet();
                continue;
            };
            let id = rand::random::<u128>().max(1);
            let (sender, rx) = mpsc::channel(32);
            self.enqueue(&sender, &buf[..n]);
            peers.insert(key, sender);
            let mut map = self.sessions.lock().unwrap();
            let inbox = self.start(id, Edge::Client(socket.clone(), key, rx), guard);
            map.insert(id, inbox);
        }
    }

    pub(super) async fn register_exit(
        self: &Arc<Self>,
        i: usize,
        prev: &Connection,
        id: u128,
    ) -> Result<()> {
        let s = &self.run.plan.route.segments[i];
        let dest = self.destination(s).await?;
        let socket = network::outbound_udp(self.rule.spec.outbound_bind.as_ref(), dest.is_ipv4())?;
        socket.connect(dest).await?;
        let mut sessions = self.sessions.lock().unwrap();
        if let std::collections::hash_map::Entry::Vacant(v) = sessions.entry(id) {
            let route = self.reserve(dest)?;
            let target = self.rule.target_guard(s.target).context("target full")?;
            let guard = self.guard(prev.remote_address())?;
            guard
                .1
                .set_target(s.target, &self.rule.spec.targets[s.target], Some(dest));
            v.insert(self.start(
                id,
                Edge::Target {
                    socket,
                    _route: route,
                    _target: target,
                },
                guard,
            ));
        }
        sessions[&id].opened.lock().unwrap()[i] = Some(prev.stable_id());
        Ok(())
    }

    fn start(
        self: &Arc<Self>,
        id: u128,
        edge: Edge,
        guard: (CountGuard, connections::Tracked),
    ) -> Inbox {
        let hub = self.clone();
        let (sender, rx) = mpsc::channel(UDP_QUEUE);
        let opened = Opened::default();
        let mask = opened.clone();
        self.spawn(async move {
            let (_count, live) = guard;
            let result = tokio::select! {
                _=live.cancelled()=>Ok(()),
                r=hub.exchange(id,edge,&live,rx,mask)=>r,
            };
            hub.sessions.lock().unwrap().remove(&id);
            result
        });
        Inbox { sender, opened }
    }

    async fn attach(&self, id: u128, opened: &Opened) {
        let links = self.links.lock().unwrap().clone();
        let mut pending = FuturesUnordered::new();
        for (i, c) in links.into_iter().enumerate() {
            if let Some(c) = c
                && opened.lock().unwrap()[i] != Some(c.stable_id())
            {
                pending.push(async move {
                    if link::open(&c, id).await.is_ok() {
                        opened.lock().unwrap()[i] = Some(c.stable_id());
                    }
                });
            }
        }
        while pending.next().await.is_some() {}
    }

    async fn exchange(
        &self,
        id: u128,
        mut edge: Edge,
        live: &Arc<Live>,
        mut rx: mpsc::Receiver<QueuedPacket>,
        opened: Opened,
    ) -> Result<()> {
        let entry = matches!(edge, Edge::Client(..));
        let mut buf = vec![0; BUFFER_SIZE];
        let mut seq = 0;
        let mut window = Window::new(self.run.plan.reorder_ms, self.run.memory.clone())
            .context("bad reorder window")?;
        let mut refresh = tokio::time::interval(Duration::from_secs(1));
        let idle = Duration::from_secs(self.rule.spec.idle_timeout_secs);
        let mut end = Instant::now() + idle;
        if entry {
            timeout(Duration::from_secs(1), async {
                loop {
                    self.attach(id, &opened).await;
                    if opened.lock().unwrap().iter().any(Option::is_some) {
                        break;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await?;
        }
        loop {
            let now = std::time::Instant::now();
            while let Some((packet, _hold)) = window.pop(now) {
                self.charge(live, !entry, packet.len()).await?;
                match &edge {
                    Edge::Client(socket, key, _) => {
                        datagram::send(
                            socket,
                            &packet,
                            key.peer,
                            key.local,
                            self.rule.spec.listen.ip().is_unspecified(),
                        )
                        .await?;
                    }
                    Edge::Target { socket, .. } => {
                        socket.send(&packet).await?;
                    }
                }
                self.sent(live, !entry, packet.len());
            }
            let wake = window.deadline().map(Instant::from_std).unwrap_or(end);
            let local = async {
                match &mut edge {
                    Edge::Client(_, _, client) => client.recv().await.context("client closed"),
                    Edge::Target { socket, .. } => {
                        let n = socket.recv(&mut buf).await?;
                        let hold = self.run.memory.hold(n + 64).context("UDP queue full")?;
                        Ok((buf[..n].to_vec(), hold))
                    }
                }
            };
            tokio::select! {
                _=sleep_until(end)=>return Ok(()),
                _=sleep_until(wake)=>continue,
                _=refresh.tick(),if entry=>{let _=timeout(Duration::from_millis(900),self.attach(id,&opened)).await;continue;}
                received=rx.recv()=>{
                    let (wire,_hold)=received.context("path closed")?;
                    if !window.push(std::time::Instant::now(),decode(&wire).context("bad frame")?){self.drop_packet();}
                }
                packet=local=>{
                    let data=packet?;
                    self.rule.throttle(data.0.len(), entry, live).await;
                    if !self.stripe(id,seq,data,&opened,live) {self.drop_packet();}
                    seq=seq.checked_add(1).context("sequence exhausted")?;
                }
            }
            end = Instant::now() + idle;
        }
    }

    fn stripe(
        &self,
        id: u128,
        seq: u64,
        data: QueuedPacket,
        opened: &Opened,
        live: &Arc<Live>,
    ) -> bool {
        let wait = Duration::from_millis(self.run.plan.reorder_ms.into());
        {
            let links = self.links.lock().unwrap();
            let active = opened.lock().unwrap();
            let mut ready = 0;
            for (i, link) in links.iter().enumerate() {
                if let Some(c) = link
                    && Some(c.stable_id()) == active[i]
                    && c.close_reason().is_none()
                {
                    ready |= 1 << i;
                }
            }
            let Some((i, at)) = schedule::reserve(
                &mut self.lanes.lock().unwrap(),
                std::time::Instant::now(),
                data.0.len(),
                wait,
                ready,
            ) else {
                return false;
            };
            self.senders[i]
                .try_send(Outbound {
                    id,
                    seq,
                    data,
                    live: live.clone(),
                    conn: links[i].clone().unwrap(),
                    at: at.into(),
                })
                .is_ok()
        }
    }

    pub(super) async fn send_lane(
        self: Arc<Self>,
        i: usize,
        up: bool,
        mut rx: mpsc::Receiver<Outbound>,
    ) -> Result<()> {
        while let Some(Outbound {
            id,
            seq,
            data: (packet, _hold),
            live,
            conn,
            at,
        }) = rx.recv().await
        {
            if at > Instant::now() {
                sleep_until(at).await;
            }
            let send = async {
                let mtu = conn
                    .max_datagram_size()
                    .context("route closed")?
                    .min(self.run.samples.lock().unwrap()[i].max_frame);
                let parts = split(id, seq, &packet, mtu).context("excessive fragments")?;
                if self
                    .meter
                    .admit(&self.rule.spec, up, packet.len(), true)
                    .await?
                    != Some(packet.len())
                {
                    self.stats
                        .meter_refused(&self.rule, live.protocol(), live.client().ip());
                    bail!("UDP allowance exhausted");
                }
                for part in parts {
                    conn.send_datagram_wait(part.into()).await?;
                }
                Ok::<_, anyhow::Error>(())
            };
            tokio::select! {
                biased;
                _=live.cancelled()=>self.drop_packet(),
                _=sleep_until(at+UDP_QUEUE_DELAY)=>self.drop_packet(),
                result=send=>if result.is_ok(){
                    self.sent(&live,up,packet.len());
                    self.run.samples.lock().unwrap()[i].sent+=1;
                }else{self.drop_packet();}
            }
        }
        Ok(())
    }
}
