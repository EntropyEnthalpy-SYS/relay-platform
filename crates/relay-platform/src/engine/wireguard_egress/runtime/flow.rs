use super::*;
use crate::connections::Tracked;
use tokio::{io::AsyncWriteExt, net::TcpStream};

pub(super) struct Context {
    key: Flow,
    access: Arc<Access>,
    tracked: Tracked,
    out: mpsc::Sender<(usize, Vec<u8>)>,
    pool: Arc<Semaphore>,
}

impl Context {
    pub(super) fn new(
        key: Flow,
        access: Arc<Access>,
        from: SocketAddr,
        out: mpsc::Sender<(usize, Vec<u8>)>,
        pool: Arc<Semaphore>,
    ) -> Self {
        let tracked = access.engine.stats.sessions.track(
            &access.id,
            if key.tcp { "tcp" } else { "udp" },
            !key.tcp,
            from,
            true,
        );
        tracked.set_destination(&key.target.to_string());
        tracked.set_remote(key.target);
        Self {
            key,
            access,
            tracked,
            out,
            pool,
        }
    }

    async fn admit(&self, n: usize, upload: bool) -> Result<usize> {
        let a = &self.access;
        let r = &a.rule;
        let user = user_key(&r.tenant_id, &r.owner_id);
        let id = self.tracked.id();
        a.rate.throttle(n, user, id, upload).await;
        a.user.throttle(n, user, id, upload).await;
        a.engine.node_rate.throttle(n, user, id, upload).await;
        ensure!(
            a.allowed(self.tracked.client(), self.key.target),
            "exit policy changed"
        );
        let Some(taken) = a.engine.meter.admit(r, upload, n, !self.key.tcp).await? else {
            let reason = if !r.budget_ids.is_empty() {
                Reason::Budget
            } else {
                Reason::Quota
            };
            a.block(self.tracked.client(), reason, || {
                "exit meter refused payload".into()
            });
            anyhow::bail!("meter refused exit payload");
        };
        if upload {
            self.tracked.add_upload(taken as u64);
        } else {
            self.tracked.add_download(taken as u64);
        }
        Ok(taken)
    }

    pub(super) async fn run(self, input: mpsc::Receiver<Queued>) -> Result<()> {
        let target = self.key.target;
        let a = &self.access;
        let _route = a.engine.routes.reserve(
            ListenerKey {
                address: a.rule.listen,
                tcp: self.key.tcp,
            },
            target,
        )?;
        ensure!(!local_ips()?.contains(&target.ip()), "local destination");
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = rand::random();
        let mut iface = Interface::new(
            config,
            &mut Link {
                mtu: a.mtu,
                input: None,
                output: vec![],
            },
            Instant::now(),
        );
        iface.update_ip_addrs(|ips| ips.push(IpCidr::new(target.ip().into(), 0)).unwrap());
        let expiry = a
            .rule
            .expires_at_ms
            .map(|t| Duration::from_millis(t.saturating_sub(now_ms()).max(0) as u64));
        tokio::select! {
            biased;
            _ = self.tracked.cancelled() => Ok(()),
            _ = tokio::time::sleep(expiry.unwrap_or_default()), if expiry.is_some() => Ok(()),
            result = async { if self.key.tcp { self.tcp(input,iface).await } else {self.udp(input,iface).await} } => result,
        }
    }

    async fn poll(
        &self,
        iface: &mut Interface,
        sockets: &mut SocketSet<'_>,
        packet: Option<&[u8]>,
    ) -> Result<()> {
        let mut link = Link {
            mtu: self.access.mtu,
            input: packet,
            output: vec![],
        };
        iface.poll(Instant::now(), &mut link, sockets);
        for bytes in link.output {
            self.out.send((self.key.index, bytes)).await?;
        }
        Ok(())
    }

    async fn udp(&self, mut input: mpsc::Receiver<Queued>, mut iface: Interface) -> Result<()> {
        let target = self.key.target;
        let socket = UdpSocket::bind(if target.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        socket.connect(target).await?;
        let mtu = self.access.mtu;
        let ring = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 1], vec![0; mtu]);
        let mut inner = udp::Socket::new(ring(), ring());
        inner.bind(target)?;
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(inner);
        let mut reply = vec![0; mtu];
        loop {
            tokio::select! {
                Some((packet, _permit)) = input.recv() => {
                    self.poll(&mut iface,&mut sockets,Some(&packet)).await?;
                    let Ok((data,_))=sockets.get_mut::<udp::Socket>(handle).recv() else {continue};
                    if data.is_empty() {continue;}
                    ensure!(!local_ips()?.contains(&target.ip()),"local destination");
                    ensure!(self.admit(data.len(),true).await? == data.len(),"partial UDP admission");
                    socket.send(data).await?;
                }
                received=socket.recv(&mut reply)=>{
                    let n=received?;
                    if n == 0 || n + if target.is_ipv4(){28}else{48} > mtu {continue;}
                    ensure!(self.admit(n,false).await? == n,"partial UDP admission");
                    sockets.get_mut::<udp::Socket>(handle).send_slice(&reply[..n],self.key.source)?;
                    self.poll(&mut iface,&mut sockets,None).await?;
                }
                _=tokio::time::sleep(Duration::from_secs(60))=>return Ok(()),
            }
        }
    }

    async fn tcp(&self, mut input: mpsc::Receiver<Queued>, mut iface: Interface) -> Result<()> {
        let Some((mut inner, mut windows)) = windows::Windows::open(&self.pool) else {
            self.access.counts.full.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };
        inner.listen(self.key.target)?;
        ensure!(inner.set_receive_ceiling(windows::MAX), "invalid window");
        inner.set_ack_delay(Some(smoltcp::time::Duration::from_millis(2)));
        inner.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(inner);
        let mut upstream = None::<TcpStream>;
        let mut write_closed = false;
        let mut buf = vec![0; 32768];
        let mut idle = Clock::now() + Duration::from_secs(10);
        let mut shrink = Clock::now() + Duration::from_secs(15);
        loop {
            let s = sockets.get_mut::<tcp::Socket>(handle);
            if !s.is_open() || s.state() == tcp::State::TimeWait {
                return Ok(());
            }
            if matches!(s.state(), tcp::State::Established | tcp::State::CloseWait)
                && upstream.is_none()
            {
                ensure!(
                    !local_ips()?.contains(&self.key.target.ip()),
                    "local destination"
                );
                let stream = tokio::time::timeout(
                    Duration::from_secs(10),
                    TcpStream::connect(self.key.target),
                )
                .await??;
                stream.set_nodelay(true)?;
                upstream = Some(stream);
                idle = Clock::now() + Duration::from_secs(300);
            }
            if let Some(stream) = &mut upstream {
                if s.can_recv() {
                    let n = s.recv_queue().min(buf.len());
                    let admitted = self.admit(n, true).await?;
                    let read = s.recv_slice(&mut buf[..admitted])?;
                    tokio::time::timeout_at(idle, stream.write_all(&buf[..read])).await??;
                    windows.received(s, read);
                    idle = Clock::now() + Duration::from_secs(300);
                    shrink = Clock::now() + Duration::from_secs(15);
                }
                if !s.may_recv() && !write_closed {
                    stream.shutdown().await?;
                    write_closed = true;
                }
            }
            let room = if s.can_send() {
                (s.send_capacity() - s.send_queue()).min(buf.len())
            } else {
                0
            };
            let pending = s.can_recv();
            let wait = iface
                .poll_delay(Instant::now(), &sockets)
                .map_or(Duration::from_secs(1), |d| {
                    Duration::from_micros(d.total_micros())
                });
            let mut packet = None;
            tokio::select! {
                _=sleep_until(idle)=>return Ok(()),
                _=sleep_until(shrink)=>{
                    windows.idle(sockets.get_mut::<tcp::Socket>(handle));
                    shrink=Clock::now()+Duration::from_secs(15);
                }
                Some((bytes, _)) = input.recv() => packet = Some(bytes),
                ready=async {upstream.as_ref().unwrap().readable().await}, if room>0 && upstream.is_some()=>{
                    ready?;
                    let s=sockets.get_mut::<tcp::Socket>(handle);
                    match upstream.as_ref().unwrap().try_read(&mut buf[..room]) {
                        Ok(0)=>s.close(),
                        Ok(n)=>{
                            // A reservation boundary is not EOF. Keep the tail until
                            // the next grant, without debiting the first bytes twice.
                            let mut offset=0;
                            while offset<n {
                                let admitted=self.admit(n-offset,false).await?;
                                ensure!(s.send_slice(&buf[offset..offset+admitted])? == admitted,"short TCP enqueue");
                                windows.sent(s,admitted);
                                offset+=admitted;
                            }
                            idle=Clock::now()+Duration::from_secs(300);
                            shrink=Clock::now()+Duration::from_secs(15);
                        }
                        Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>(),
                        Err(e)=>return Err(e.into()),
                    }
                }
                _=async {if pending || wait.is_zero(){tokio::task::yield_now().await;}else{tokio::time::sleep(wait).await;}}=>(),
            }
            self.poll(&mut iface, &mut sockets, packet.as_deref())
                .await?;
        }
    }
}
