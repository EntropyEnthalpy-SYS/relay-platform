//! The connections of a managed SSH inbound ([`crate::ssh`]): the listener
//! judged the client before any byte was sent; here russh runs the SSH
//! session, and each `direct-tcpip` channel dials through
//! [`connect_proxy_destination`], as other inbounds whose clients choose the
//! destination, and is relayed and metered like them.
//!
//! russh spawns its session loop on the runtime, outside the session's task
//! group: dropping what [`russh::server::run_stream`] returns does not end
//! the connection. So one task in the group holds the connection (its
//! connection-limit place included) and awaits the loop; ending the session
//! closes the socket from outside ([`end`]), and the session stays listed
//! until the loop has ended.
//!
//! Each channel is relayed by two tasks, one per direction, never one task
//! for both: while a channel's queue is full, russh's session loop waits on
//! it, so the direction toward the destination has a progress deadline
//! ([`TO_DESTINATION_DEADLINE`]) and ends both tasks when it passes, which
//! drops the channel and frees the loop. All writes to a channel go through
//! its writer ([`russh::Channel::into_stream`]'s write half), which takes
//! the peer's window before queueing a bounded message; `Session::data` and
//! `Handle::data` are refused by clippy.toml.

use super::*;
use crate::ssh::Server;
use russh::server::{Auth, Msg, PublicKeyOffer, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelOpenFailure};
use std::os::fd::AsFd;
use std::pin::Pin;
use std::sync::atomic::AtomicU32;
use std::task::{Context as TaskContext, Poll};
use tokio::time::timeout;

mod budget;
pub(super) use budget::Budget;

/// How long a write toward a destination may wait without the destination
/// taking a byte before the channel ends (only while a write waits).
pub(super) const TO_DESTINATION_DEADLINE: Duration = Duration::from_secs(30);
/// Relay reads take up to one SSH packet and more at once (docs/SSH.md).
const RELAY_BUFFER: usize = 64 * 1024;
/// How long ending a connection waits for the client to be told why, and
/// for russh to end the session on its own, before the socket is closed.
const DISCONNECT_GRACE: Duration = Duration::from_millis(500);

/// What one connection's handler and its task share.
#[derive(Default)]
struct Progress {
    authenticated: AtomicBool,
    /// Authentication attempts refused, public key offers included.
    refused: AtomicU32,
}

/// Serves one accepted SSH client until its connection ends. `held` is what
/// must live as long as the connection (its connection-limit place).
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve<T: Send + Unpin + 'static>(
    client: TcpStream,
    inlet: ListenerKey,
    rule: Arc<RuntimeRule>,
    server: Arc<Server>,
    meter: Meter,
    stats: Arc<Counters>,
    held: T,
    tasks: TaskTracker,
    session: Arc<Live>,
    began: Instant,
) -> Result<()> {
    let source = client.peer_addr()?;
    let Some(pending) = budget::Pending::acquire(
        &stats,
        &rule,
        source.ip(),
        server.max_unauthenticated as usize,
    ) else {
        return Ok(());
    };
    // A second descriptor of the socket, to close it from outside.
    let socket = socket2::Socket::from(client.as_fd().try_clone_to_owned()?);
    let progress = Arc::new(Progress::default());
    let handler = Handler {
        pending: Some(pending),
        rule: rule.clone(),
        server: server.clone(),
        meter,
        stats: stats.clone(),
        session: session.clone(),
        tasks: tasks.clone(),
        inlet,
        source,
        progress: progress.clone(),
        began,
    };
    let stream = transport::hold(
        Box::new(Stalled::new(client, Duration::from_secs(90))),
        held,
    );
    let connection = tasks.spawn(run(
        stream, socket, handler, server, rule, stats, session, progress,
    ));
    connection.await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run(
    stream: BoxStream,
    socket: socket2::Socket,
    handler: Handler,
    server: Arc<Server>,
    rule: Arc<RuntimeRule>,
    stats: Arc<Counters>,
    session: Arc<Live>,
    progress: Arc<Progress>,
) {
    let source = handler.source;
    let _connection = budget::Connection(stats.clone(), session.id());
    let refuse = |reason: Reason, detail: String| {
        stats.rejected_connections.fetch_add(1, Ordering::Relaxed);
        stats
            .blocks
            .record(&rule.key, rule.kinds[0], source.ip(), reason, || detail);
    };
    let deadline = Instant::now() + server.handshake_timeout;
    let timeout_detail = || {
        format!(
            "SSH authentication did not complete within {} s",
            server.handshake_timeout.as_secs()
        )
    };
    // The version exchange happens here, before russh spawns its loop.
    let started = tokio::select! {
        biased;
        _ = session.cancelled() => None,
        _ = rule.cancel.cancelled() => None,
        started = timeout_at(deadline, russh::server::run_stream(server.config.clone(), stream, handler)) => Some(started),
    };
    let mut running = match started {
        None => return,
        Some(Err(_)) => return refuse(Reason::HandshakeFailed, timeout_detail()),
        Some(Ok(Err(error))) => {
            return refuse(
                Reason::HandshakeFailed,
                format!("SSH version exchange failed: {error:#}"),
            );
        }
        Some(Ok(Ok(running))) => running,
    };
    let mut handshake = true;
    let ended = loop {
        tokio::select! {
            biased;
            _ = session.cancelled() => break false,
            _ = rule.cancel.cancelled() => break false,
            _ = sleep_until(deadline), if handshake => {
                handshake = false;
                if progress.authenticated.load(Ordering::Relaxed) {
                    continue;
                }
                refuse(Reason::HandshakeFailed, timeout_detail());
                break false;
            }
            result = &mut running => {
                if let Err(error) = result {
                    tracing::debug!(%error, rule = %rule.spec.id, "SSH session ended");
                }
                break true;
            }
        }
    };
    if !ended {
        end(&running.handle(), &socket, &mut running).await;
    }
    // A client that left before authenticating, and was not timed out.
    if ended && !progress.authenticated.load(Ordering::Relaxed) {
        let refused = progress.refused.load(Ordering::Relaxed);
        if refused > 0 {
            refuse(
                Reason::AuthFailed,
                format!("SSH authentication refused {refused} time(s)"),
            );
        } else {
            refuse(
                Reason::HandshakeFailed,
                "SSH connection closed before authentication".into(),
            );
        }
    }
}

/// Ends a connection whose loop may be stuck: tells the client why if russh
/// takes the message in time, then closes the socket, which russh's reads
/// and writes see whatever it waits on, and waits for the loop to end.
async fn end(
    handle: &russh::server::Handle,
    socket: &socket2::Socket,
    running: &mut russh::server::RunningSession<Handler>,
) {
    let _ = timeout(
        DISCONNECT_GRACE,
        handle.disconnect(
            russh::Disconnect::ByApplication,
            "the connection was ended by the server".into(),
            String::new(),
        ),
    )
    .await;
    if timeout(DISCONNECT_GRACE, &mut *running).await.is_ok() {
        return;
    }
    let _ = socket.shutdown(std::net::Shutdown::Both);
    let _ = running.await;
}

struct Handler {
    pending: Option<budget::Pending>,
    rule: Arc<RuntimeRule>,
    server: Arc<Server>,
    meter: Meter,
    stats: Arc<Counters>,
    session: Arc<Live>,
    tasks: TaskTracker,
    inlet: ListenerKey,
    source: SocketAddr,
    progress: Arc<Progress>,
    began: Instant,
}

impl Handler {
    fn record(&self, reason: Reason, detail: impl FnOnce() -> String) {
        self.stats.blocks.record(
            &self.rule.key,
            self.rule.kinds[0],
            self.source.ip(),
            reason,
            detail,
        );
    }
    fn judged(&self, accepted: bool) -> Auth {
        if accepted {
            Auth::Accept
        } else {
            self.progress.refused.fetch_add(1, Ordering::Relaxed);
            Auth::reject()
        }
    }
    /// Refuses a channel of a kind this server does not serve.
    async fn refuse_channel(&self, kind: &str, reply: russh::server::ChannelOpenHandle) {
        self.record(Reason::HandshakeFailed, || {
            format!("SSH {kind} channel refused: only direct-tcpip is served")
        });
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
    }
    /// Refuses a request on a channel: only data is relayed.
    fn refuse_request(
        &self,
        request: &str,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<()> {
        self.record(Reason::HandshakeFailed, || {
            format!("SSH {request} request refused")
        });
        session.channel_failure(channel)?;
        Ok(())
    }
    fn refuse_global(&self, request: &str) -> bool {
        self.record(Reason::HandshakeFailed, || {
            format!("SSH {request} request refused")
        });
        false
    }
}

impl russh::server::Handler for Handler {
    type Error = anyhow::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth> {
        Ok(self.judged(
            self.server
                .accepts_key(user, offer.public_key, offer.algorithm),
        ))
    }
    async fn auth_publickey(&mut self, user: &str, key: VerifiedPublicKey<'_>) -> Result<Auth> {
        Ok(self.judged(self.server.accepts_key(user, key.public_key, key.algorithm)))
    }
    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth> {
        Ok(self.judged(self.server.accepts_password(user, password)))
    }
    async fn auth_succeeded(&mut self, _session: &mut Session) -> Result<()> {
        self.pending.take();
        self.progress.authenticated.store(true, Ordering::Relaxed);
        self.stats
            .record_hop(&self.rule.spec.id, None, Ok(self.began.elapsed()));
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _originator: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<()> {
        let destination = match crate::ssh::destination(host, port) {
            Ok(destination) => destination,
            Err(error) => {
                self.record(Reason::DestinationDenied, || {
                    format!("SSH direct-tcpip: {error}")
                });
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
                return Ok(());
            }
        };
        let Some(slot) = budget::Slot::acquire(self) else {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        };
        let forward = Forward {
            _slot: slot,
            rule: self.rule.clone(),
            allow_private: self.server.allow_private_destinations,
            meter: self.meter.clone(),
            stats: self.stats.clone(),
            session: self.session.clone(),
            tasks: self.tasks.clone(),
            inlet: self.inlet,
            source: self.source,
        };
        // The session loop handles every packet of the connection; the
        // destination is dialled elsewhere so that it waits for nothing.
        self.tasks
            .spawn(async move { forward.open(channel, destination, reply).await });
        Ok(())
    }
    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<()> {
        self.refuse_channel("session", reply).await;
        Ok(())
    }
    async fn channel_open_x11(
        &mut self,
        _channel: Channel<Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<()> {
        self.refuse_channel("x11", reply).await;
        Ok(())
    }
    async fn channel_open_forwarded_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host: &str,
        _port: u32,
        _originator: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<()> {
        self.refuse_channel("forwarded-tcpip", reply).await;
        Ok(())
    }
    async fn channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _path: &str,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<()> {
        self.refuse_channel("direct-streamlocal", reply).await;
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        _address: &str,
        _port: &mut u32,
        _session: &mut Session,
    ) -> Result<bool> {
        Ok(self.refuse_global("tcpip-forward"))
    }
    async fn cancel_tcpip_forward(
        &mut self,
        _address: &str,
        _port: u32,
        _session: &mut Session,
    ) -> Result<bool> {
        Ok(self.refuse_global("cancel-tcpip-forward"))
    }
    async fn streamlocal_forward(&mut self, _path: &str, _session: &mut Session) -> Result<bool> {
        Ok(self.refuse_global("streamlocal-forward"))
    }
    async fn cancel_streamlocal_forward(
        &mut self,
        _path: &str,
        _session: &mut Session,
    ) -> Result<bool> {
        Ok(self.refuse_global("cancel-streamlocal-forward"))
    }

    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<()> {
        self.refuse_request("pty-req", channel, session)
    }
    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _single_connection: bool,
        _x11_auth_protocol: &str,
        _x11_auth_cookie: &str,
        _x11_screen_number: u32,
        session: &mut Session,
    ) -> Result<()> {
        self.refuse_request("x11-req", channel, session)
    }
    async fn env_request(
        &mut self,
        channel: ChannelId,
        _variable_name: &str,
        _variable_value: &str,
        session: &mut Session,
    ) -> Result<()> {
        self.refuse_request("env", channel, session)
    }
    async fn shell_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<()> {
        self.refuse_request("shell", channel, session)
    }
    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<()> {
        self.refuse_request("exec", channel, session)
    }
    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        _name: &str,
        session: &mut Session,
    ) -> Result<()> {
        self.refuse_request("subsystem", channel, session)
    }
    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<()> {
        self.refuse_request("window-change", channel, session)
    }
    async fn agent_request(&mut self, channel: ChannelId, session: &mut Session) -> Result<bool> {
        self.refuse_request("auth-agent-req", channel, session)?;
        Ok(false)
    }
    async fn signal(
        &mut self,
        channel: ChannelId,
        _signal: russh::Sig,
        session: &mut Session,
    ) -> Result<()> {
        self.refuse_request("signal", channel, session)
    }
}

/// One `direct-tcpip` channel from dialling to its end.
struct Forward {
    _slot: budget::Slot,
    rule: Arc<RuntimeRule>,
    allow_private: bool,
    meter: Meter,
    stats: Arc<Counters>,
    session: Arc<Live>,
    tasks: TaskTracker,
    inlet: ListenerKey,
    source: SocketAddr,
}

impl Forward {
    async fn open(
        self,
        channel: Channel<Msg>,
        destination: shadowsocks::Destination,
        reply: russh::server::ChannelOpenHandle,
    ) {
        let rule = &self.rule;
        if !rule.accepts(self.source) {
            rule.refuse(&self.stats, false, self.source, false);
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return;
        }
        if rule.spec.quota_bytes.is_some() {
            let available = || {
                self.meter
                    .allowances
                    .lock()
                    .unwrap()
                    .get(&rule.spec.id)
                    .and_then(|epochs| epochs.get(&rule.spec.meter_epoch))
                    .is_some_and(|lane| lane.available > 0)
            };
            if !available() {
                let store = self.meter.store.clone();
                let id = rule.spec.id.clone();
                let epoch = rule.spec.meter_epoch.clone();
                let exhausted =
                    tokio::task::spawn_blocking(move || store.quota_exhausted(&id, &epoch)).await;
                match exhausted {
                    Ok(Ok(true)) if !available() => {
                        self.stats.blocks.record(
                            &rule.key,
                            "ssh",
                            self.source.ip(),
                            Reason::Quota,
                            || "SSH rule quota exhausted".into(),
                        );
                        reply
                            .reject(ChannelOpenFailure::AdministrativelyProhibited)
                            .await;
                        return;
                    }
                    Ok(Ok(_)) => (),
                    _ => {
                        reply.reject(ChannelOpenFailure::ResourceShortage).await;
                        return;
                    }
                }
            }
        }
        self.session.set_destination(&destination.to_string());
        let dialled = tokio::select! {
            biased;
            _ = self.session.cancelled() => return,
            _ = rule.cancel.cancelled() => return,
            dialled = connect_proxy_destination(rule, self.allow_private, &destination, self.inlet, &self.session) => dialled,
        };
        let target = match dialled {
            Ok(target) => target,
            Err(error) => {
                self.stats
                    .failed_connections
                    .fetch_add(1, Ordering::Relaxed);
                self.stats.destination_refused(rule, &self.session, &error);
                tracing::debug!(%error, rule = %rule.spec.id, "SSH destination refused");
                let policy = error
                    .chain()
                    .any(|cause| cause.is::<FirewallDenied>() || cause.is::<DestinationDenied>());
                reply
                    .reject(if policy {
                        ChannelOpenFailure::AdministrativelyProhibited
                    } else {
                        ChannelOpenFailure::ConnectFailed
                    })
                    .await;
                return;
            }
        };
        reply.accept().await;
        self.relay(channel, target).await;
    }

    /// Relays until both directions ended, the channel was idle for the
    /// rule's idle timeout, the rule expired or the session was ended.
    async fn relay(self, channel: Channel<Msg>, target: BoxStream) {
        let activity = Arc::new(StdMutex::new(Instant::now()));
        let (from_client, to_client) = tokio::io::split(channel.into_stream());
        let (from_target, to_target) = tokio::io::split(target);
        let this = Arc::new(self);
        let up = {
            let (this, activity) = (this.clone(), activity.clone());
            this.tasks.clone().spawn(async move {
                copy_direction(
                    from_client,
                    Stalled::new(to_target, TO_DESTINATION_DEADLINE),
                    &this.rule,
                    &this.meter,
                    &this.stats,
                    &activity,
                    true,
                    &this.session,
                    RELAY_BUFFER,
                )
                .await
            })
        };
        let down = {
            let (this, activity) = (this.clone(), activity.clone());
            this.tasks.clone().spawn(async move {
                copy_direction(
                    from_target,
                    to_client,
                    &this.rule,
                    &this.meter,
                    &this.stats,
                    &activity,
                    false,
                    &this.session,
                    RELAY_BUFFER,
                )
                .await
            })
        };
        let (up_abort, down_abort) = (up.abort_handle(), down.abort_handle());
        let both = async {
            // A direction that fails ends the other at once: the channel
            // is dropped only when both have ended.
            let mut up = up;
            let mut down = down;
            let (mut up_done, mut down_done) = (false, false);
            while !(up_done && down_done) {
                tokio::select! {
                    result = &mut up, if !up_done => {
                        up_done = true;
                        if !down_done && !matches!(result, Ok(Ok(()))) {
                            down_abort.abort();
                            let _ = (&mut down).await;
                            down_done = true;
                        }
                    }
                    result = &mut down, if !down_done => {
                        down_done = true;
                        if !up_done && !matches!(result, Ok(Ok(()))) {
                            up_abort.abort();
                            let _ = (&mut up).await;
                            up_done = true;
                        }
                    }
                }
            }
        };
        tokio::select! {
            biased;
            _ = this.session.cancelled() => {}
            _ = this.rule.cancel.cancelled() => {}
            _ = watch_deadline(&this.rule.spec, activity.clone()) => {}
            _ = both => return,
        }
        up_abort.abort();
        down_abort.abort();
    }
}

/// A writer whose waits end with an error once `limit` passes without it
/// taking a byte: a timer runs only while a write waits and starts over at
/// each one that completes, so a quiet stream never times out and a slow
/// one does not either while it takes bytes.
struct Stalled<W> {
    inner: W,
    limit: Duration,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<W> Stalled<W> {
    fn new(inner: W, limit: Duration) -> Self {
        Self {
            inner,
            limit,
            timer: None,
        }
    }
    fn waited<T>(
        &mut self,
        cx: &mut TaskContext<'_>,
        poll: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        match poll {
            Poll::Ready(result) => {
                self.timer = None;
                Poll::Ready(result)
            }
            Poll::Pending => {
                let limit = self.limit;
                let timer = self
                    .timer
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
                match timer.as_mut().poll(cx) {
                    Poll::Ready(()) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("no progress for {} s", limit.as_secs()),
                    ))),
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }
}

impl<W: AsyncRead + Unpin> AsyncRead for Stalled<W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Stalled<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.waited(cx, poll)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_flush(cx);
        self.waited(cx, poll)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let poll = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.waited(cx, poll)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Takes `ready` bytes per write when allowed, otherwise waits.
    struct Gate {
        open: Arc<AtomicBool>,
        waker: Arc<StdMutex<Option<std::task::Waker>>>,
    }
    impl AsyncWrite for Gate {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.open.swap(false, Ordering::SeqCst) {
                Poll::Ready(Ok(buf.len().min(1)))
            } else {
                *self.waker.lock().unwrap() = Some(cx.waker().clone());
                Poll::Pending
            }
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    fn gate() -> (Gate, impl Fn()) {
        let open = Arc::new(AtomicBool::new(false));
        let waker = Arc::new(StdMutex::new(None::<std::task::Waker>));
        let (o, w) = (open.clone(), waker.clone());
        (Gate { open, waker }, move || {
            o.store(true, Ordering::SeqCst);
            if let Some(waker) = w.lock().unwrap().take() {
                waker.wake();
            }
        })
    }

    // The deadline itself is a constant; the writer is the same at any limit.
    const LIMIT: Duration = Duration::from_secs(2);

    #[tokio::test]
    async fn a_write_the_destination_never_takes_ends_after_the_deadline() {
        let (inner, _) = gate();
        let mut writer = Stalled::new(inner, LIMIT);
        let started = Instant::now();
        let error = writer.write_all(b"stuck").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let waited = started.elapsed();
        assert!(waited >= LIMIT && waited < LIMIT * 3, "{waited:?}");
    }

    #[tokio::test]
    async fn a_slow_destination_and_a_quiet_one_do_not_time_out() {
        let (inner, allow) = gate();
        let mut writer = Stalled::new(inner, LIMIT);
        // A byte every fifth of the limit, longer than the limit in all:
        // each one restarts the deadline.
        let feeder = tokio::spawn(async move {
            for _ in 0..7 {
                sleep(LIMIT / 5).await;
                allow();
            }
        });
        writer.write_all(b"slower!").await.unwrap();
        feeder.await.unwrap();
        // Nothing waits between writes: no timer runs.
        let (inner, allow) = gate();
        let mut writer = Stalled::new(inner, LIMIT);
        allow();
        writer.write_all(b"x").await.unwrap();
        sleep(LIMIT * 2).await;
        allow();
        writer.write_all(b"y").await.unwrap();
    }
}
