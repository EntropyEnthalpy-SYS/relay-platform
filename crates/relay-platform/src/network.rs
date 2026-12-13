//! Business socket construction. Binding failures never fall back to an unbound socket.
use crate::model::{DnsCache, OutboundBind, Rule, canonical_address};
use anyhow::{Context, Result, ensure};
use hickory_resolver::{
    Resolver, TokioResolver,
    config::{LookupIpStrategy, NameServerConfig, ResolverConfig},
    net::runtime::{
        DnsUdpSocket, RuntimeProvider, TokioHandle, TokioRuntimeProvider, TokioTime,
        iocompat::AsyncIoTokioAsStd,
    },
};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    task::Poll,
    time::Duration,
};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};

/// How a rule resolves its targets' names.
pub(crate) struct TargetResolver(Lookup);
enum Lookup {
    /// No `dns_cache`: the operating system's resolver. The agent's own
    /// path; no rule set judges it (§10.3).
    System,
    /// A `dns_cache` without servers: a cache over the system's resolver
    /// configuration (such as 127.0.0.53). Also the agent's own path.
    SystemConfig(Box<TokioResolver>),
    /// A `dns_cache` with the rule's own servers, each judged by the
    /// server's outbound rule set at every resolution (B.2).
    Servers(Box<Servers>),
}

/// The rule's configured DNS servers (at most four) and a resolver for each
/// subset of them the server's outbound rule set has let through so far,
/// built when first used.
struct Servers {
    policy: DnsCache,
    guard: Arc<ServerGuard>,
    subsets: [OnceLock<std::result::Result<Resolver<GuardedProvider>, String>>; 16],
}

/// The rule's DNS servers as the outbound rule set judges them, shared with
/// the sockets that query them.
pub(crate) struct ServerGuard {
    /// Each server and its address as text, as the rule set matches a host.
    servers: Vec<(SocketAddr, String)>,
    firewall: Arc<crate::firewall::Runtime>,
    /// `generation << 4 | admitted`: which servers the rule set of that
    /// [`crate::firewall::Runtime::generation`] admits; [`UNJUDGED`] before
    /// the first verdict.
    verdicts: AtomicU64,
}
const UNJUDGED: u64 = u64::MAX;
impl ServerGuard {
    fn all(&self) -> u8 {
        (1u8 << self.servers.len()) - 1
    }
    /// The servers the outbound rule set in force admits, one bit each. Only
    /// atomic loads unless the policy changed since the last verdict: then
    /// the servers are judged again, once, without allocating.
    fn admitted(&self) -> u8 {
        if !self.firewall.server_outbound() {
            return self.all();
        }
        let generation = self.firewall.generation() & (u64::MAX >> 4);
        let cached = self.verdicts.load(Ordering::Acquire);
        if cached != UNJUDGED && cached >> 4 == generation {
            return (cached & 0xf) as u8;
        }
        let layers = self.firewall.load();
        let mut admitted = 0u8;
        for (index, (address, host)) in self.servers.iter().enumerate() {
            if !layers.outbound_refuses(host, *address) {
                admitted |= 1 << index;
            }
        }
        self.verdicts
            .store(generation << 4 | u64::from(admitted), Ordering::Release);
        admitted
    }
    /// Whether a query may go to `server` now: checked again by the sockets
    /// before every packet or write, so a lookup under way sends nothing more
    /// to a server the rule set refused meanwhile, retries and kept TCP
    /// connections included.
    fn permits(&self, server: SocketAddr) -> bool {
        self.servers
            .iter()
            .position(|(address, _)| *address == server)
            .is_some_and(|index| self.admitted() & (1 << index) != 0)
    }
    /// Why every server is refused, for the one block record of a lookup.
    fn refusal(&self) -> anyhow::Error {
        let layers = self.firewall.load();
        let detail = self
            .servers
            .iter()
            .filter(|(address, host)| layers.outbound_refuses(host, *address))
            .find_map(|(address, host)| layers.outbound(host, Some(address.ip()), address.port()))
            .map(|refused| refused.detail())
            .unwrap_or_else(|| "refused by the server's outbound rule set".into());
        crate::engine::FirewallDenied(format!(
            "every DNS server of this rule is refused: {detail}"
        ))
        .into()
    }
}

/// [`TokioRuntimeProvider`] whose sockets reach only the servers
/// [`ServerGuard`] admits at the moment they connect, bind or send.
#[derive(Clone)]
struct GuardedProvider {
    inner: TokioRuntimeProvider,
    guard: Arc<ServerGuard>,
}
/// Refused without allocating: the resolver tries its next server.
fn refused() -> std::io::Error {
    std::io::Error::from(std::io::ErrorKind::PermissionDenied)
}
impl RuntimeProvider for GuardedProvider {
    type Handle = TokioHandle;
    type Timer = TokioTime;
    type Udp = GuardedUdp;
    type Tcp = AsyncIoTokioAsStd<GuardedTcp>;

    fn create_handle(&self) -> Self::Handle {
        self.inner.create_handle()
    }
    fn connect_tcp(
        &self,
        server_addr: SocketAddr,
        bind_addr: Option<SocketAddr>,
        timeout: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = std::io::Result<Self::Tcp>>>> {
        let guard = self.guard.clone();
        let connect = guard
            .permits(server_addr)
            .then(|| self.inner.connect_tcp(server_addr, bind_addr, timeout));
        Box::pin(async move {
            let stream = connect.ok_or_else(refused)?.await?.0;
            Ok(AsyncIoTokioAsStd(GuardedTcp {
                stream,
                server: server_addr,
                guard,
            }))
        })
    }
    fn bind_udp(
        &self,
        local_addr: SocketAddr,
        server_addr: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = std::io::Result<Self::Udp>>>> {
        let guard = self.guard.clone();
        Box::pin(async move {
            if !guard.permits(server_addr) {
                return Err(refused());
            }
            let socket = UdpSocket::bind(local_addr).await?;
            Ok(GuardedUdp { socket, guard })
        })
    }
}

/// A resolver's TCP connection to one of the rule's DNS servers; every
/// write asks [`ServerGuard::permits`] first.
pub(crate) struct GuardedTcp {
    stream: TcpStream,
    server: SocketAddr,
    guard: Arc<ServerGuard>,
}
impl tokio::io::AsyncRead for GuardedTcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for GuardedTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if !self.guard.permits(self.server) {
            return Poll::Ready(Err(refused()));
        }
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// A resolver's UDP socket; every datagram asks [`ServerGuard::permits`].
pub(crate) struct GuardedUdp {
    socket: UdpSocket,
    guard: Arc<ServerGuard>,
}
impl DnsUdpSocket for GuardedUdp {
    type Time = TokioTime;
    fn poll_recv_from(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<(usize, SocketAddr)>> {
        DnsUdpSocket::poll_recv_from(&self.socket, cx, buf)
    }
    fn poll_send_to(
        &self,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
        target: SocketAddr,
    ) -> Poll<std::io::Result<usize>> {
        if !self.guard.permits(target) {
            return Poll::Ready(Err(refused()));
        }
        DnsUdpSocket::poll_send_to(&self.socket, cx, buf, target)
    }
}

/// The cache options a rule's `dns_cache` sets on a resolver.
fn configure<P: hickory_resolver::ConnectionProvider>(
    builder: &mut hickory_resolver::ResolverBuilder<P>,
    policy: &DnsCache,
) {
    let options = builder.options_mut();
    options.cache_size = u64::from(policy.capacity);
    options.positive_min_ttl = Some(Duration::ZERO);
    options.negative_min_ttl = Some(Duration::ZERO);
    options.positive_max_ttl = Some(Duration::from_secs(u64::from(policy.max_ttl_secs)));
    options.negative_max_ttl = Some(Duration::from_secs(u64::from(policy.negative_max_ttl_secs)));
    options.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
}

impl Servers {
    /// The resolver over the servers in `admitted`, built on first use. A
    /// new rule set lands on another entry; nothing stale is read.
    fn resolver(&self, admitted: u8) -> Result<&Resolver<GuardedProvider>> {
        self.subsets[usize::from(admitted)]
            .get_or_init(|| {
                let servers = self
                    .guard
                    .servers
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| admitted & (1 << index) != 0)
                    .map(|(_, (address, _))| {
                        let mut server = NameServerConfig::udp_and_tcp(address.ip());
                        for connection in &mut server.connections {
                            connection.port = address.port();
                        }
                        server
                    })
                    .collect();
                let mut builder = Resolver::builder_with_config(
                    ResolverConfig::from_name_servers(servers),
                    GuardedProvider {
                        inner: TokioRuntimeProvider::default(),
                        guard: self.guard.clone(),
                    },
                );
                configure(&mut builder, &self.policy);
                builder
                    .build()
                    .map_err(|error| format!("cannot build DNS resolver: {error}"))
            })
            .as_ref()
            .map_err(|error| anyhow::anyhow!("{error}"))
    }
}

impl TargetResolver {
    /// `firewall` is the server's policy: the rule's own DNS servers are
    /// judged by its outbound set at every resolution (B.2); the system
    /// resolver is not.
    pub fn new(policy: Option<&DnsCache>, firewall: Arc<crate::firewall::Runtime>) -> Result<Self> {
        let Some(policy) = policy else {
            return Ok(Self(Lookup::System));
        };
        if policy.servers.is_empty() {
            let mut builder =
                TokioResolver::builder_tokio().context("cannot read system DNS configuration")?;
            configure(&mut builder, policy);
            return Ok(Self(Lookup::SystemConfig(Box::new(
                builder.build().context("cannot build DNS resolver")?,
            ))));
        }
        ensure!(policy.servers.len() <= 4, "at most four DNS servers");
        let guard = Arc::new(ServerGuard {
            servers: policy
                .servers
                .iter()
                .map(|address| {
                    (
                        *address,
                        crate::destination_acl::normalize_host(&address.ip().to_string()),
                    )
                })
                .collect(),
            firewall,
            verdicts: AtomicU64::new(UNJUDGED),
        });
        let servers = Servers {
            policy: policy.clone(),
            guard,
            subsets: Default::default(),
        };
        // A configuration the resolver library refuses fails here, as before.
        servers.resolver(servers.guard.all())?;
        Ok(Self(Lookup::Servers(Box::new(servers))))
    }

    pub async fn resolve(&self, target: &str) -> Result<Vec<SocketAddr>> {
        let addresses = if let Ok(address) = target.parse::<SocketAddr>() {
            vec![address]
        } else {
            match &self.0 {
                Lookup::System => tokio::net::lookup_host(target).await?.take(64).collect(),
                Lookup::SystemConfig(resolver) => {
                    let (host, port) = target.rsplit_once(':').context("invalid target")?;
                    let port = port.parse()?;
                    resolver
                        .lookup_ip(host)
                        .await?
                        .iter()
                        .take(64)
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect()
                }
                Lookup::Servers(servers) => {
                    let (host, port) = target.rsplit_once(':').context("invalid target")?;
                    let port = port.parse()?;
                    let admitted = servers.guard.admitted();
                    if admitted == 0 {
                        return Err(servers.guard.refusal());
                    }
                    match servers.resolver(admitted)?.lookup_ip(host).await {
                        Ok(lookup) => lookup
                            .iter()
                            .take(64)
                            .map(|ip| SocketAddr::new(ip, port))
                            .collect(),
                        // Refused mid-lookup: still one refusal per lookup.
                        Err(_) if servers.guard.admitted() == 0 => {
                            return Err(servers.guard.refusal());
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
            }
        };
        let mut result = Vec::new();
        for address in addresses {
            let address = canonical_address(address);
            if !address.ip().is_unspecified()
                && !address.ip().is_multicast()
                && !result.contains(&address)
            {
                result.push(address);
            }
        }
        ensure!(!result.is_empty(), "target has no usable unicast address");
        Ok(result)
    }
}

fn bind_interface(socket: &Socket, bind: &OutboundBind, ipv4: bool) -> Result<()> {
    let Some(name) = &bind.interface else {
        return Ok(());
    };
    let interfaces = if_addrs::get_if_addrs().context("cannot enumerate outbound interfaces")?;
    let matching: Vec<_> = interfaces.iter().filter(|i| &i.name == name).collect();
    ensure!(
        !matching.is_empty(),
        "outbound interface does not exist: {name}"
    );
    ensure!(
        bind.ip
            .is_none_or(|ip| matching.iter().any(|i| i.ip() == ip)),
        "outbound IP is not on interface {name}"
    );
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let _ = ipv4;
        socket
            .bind_device(Some(name.as_bytes()))
            .context("cannot bind outbound interface")?;
    }
    #[cfg(target_os = "macos")]
    {
        let index = matching
            .iter()
            .find_map(|i| i.index.and_then(std::num::NonZeroU32::new))
            .context("outbound interface has no index")?;
        if ipv4 {
            socket.bind_device_by_index_v4(Some(index))?;
        } else {
            socket.bind_device_by_index_v6(Some(index))?;
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        let _ = (socket, ipv4);
        anyhow::bail!("interface binding is unsupported on this operating system");
    }
    Ok(())
}

fn source_address(bind: Option<&OutboundBind>, ipv4: bool) -> Result<SocketAddr> {
    if let Some(ip) = bind.and_then(|b| b.ip) {
        ensure!(
            ip.is_ipv4() == ipv4,
            "outbound IP and target use different address families"
        );
        Ok(SocketAddr::new(ip, 0))
    } else if ipv4 {
        Ok("0.0.0.0:0".parse().unwrap())
    } else {
        Ok("[::]:0".parse().unwrap())
    }
}

#[cfg(target_os = "linux")]
fn check_deferred_port_result(
    result: nix::Result<()>,
    protocol: impl FnOnce() -> std::io::Result<Option<Protocol>>,
) -> Result<()> {
    // Linux 6.1 can create MPTCP sockets but does not implement this
    // optimization on them. Keep the socket and the explicit source bind;
    // its ephemeral port will be reserved at bind time on those kernels.
    // Inspect the actual socket: Prefer may already have selected TCP.
    if matches!(
        result,
        Err(nix::errno::Errno::EOPNOTSUPP | nix::errno::Errno::ENOPROTOOPT)
    ) && protocol().context("inspect outbound socket protocol")? == Some(Protocol::MPTCP)
    {
        return Ok(());
    }
    result.context("configure outbound deferred port allocation")
}

fn tcp_socket(
    bind: Option<&OutboundBind>,
    ipv4: bool,
    mode: crate::mptcp::Mode,
) -> Result<TcpSocket> {
    let raw = crate::mptcp::stream_socket(if ipv4 { Domain::IPV4 } else { Domain::IPV6 }, mode)?;
    raw.set_nonblocking(true)?;
    let socket = TcpSocket::from_std_stream(raw.into());
    let reference = SockRef::from(&socket);
    if !ipv4 {
        reference.set_only_v6(true)?;
    }
    if let Some(bind) = bind {
        bind_interface(&reference, bind, ipv4)?;
    }
    // Choose the source port at connect time, per destination. Binding port 0
    // otherwise reserves a port that is unique across all destinations, so one
    // node could hold only one ephemeral range of outbound connections in total
    // and any port in TIME_WAIT would be unusable.
    #[cfg(target_os = "linux")]
    check_deferred_port_result(
        nix::sys::socket::setsockopt(
            &socket,
            nix::sys::socket::sockopt::IpBindAddressNoPort,
            &true,
        ),
        || reference.protocol(),
    )?;
    socket.bind(source_address(bind, ipv4)?)?;
    Ok(socket)
}

pub(crate) async fn connect_tcp(
    bind: Option<&OutboundBind>,
    target: SocketAddr,
    mode: crate::mptcp::Mode,
) -> Result<TcpStream> {
    Ok(tcp_socket(bind, target.is_ipv4(), mode)?
        .connect(target)
        .await?)
}

pub(crate) fn outbound_udp(bind: Option<&OutboundBind>, ipv4: bool) -> Result<UdpSocket> {
    let socket = Socket::new(
        if ipv4 { Domain::IPV4 } else { Domain::IPV6 },
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if !ipv4 {
        socket.set_only_v6(true)?;
    }
    configure_udp(&socket, ipv4)?;
    if let Some(bind) = bind {
        bind_interface(&socket, bind, ipv4)?;
    }
    socket.bind(&source_address(bind, ipv4)?.into())?;
    socket.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(socket.into())?)
}

fn configure_udp(socket: &Socket, ipv4: bool) -> Result<()> {
    // Keep bursts bounded without inheriting very small VPS image defaults.
    // Linux accounts this capacity as datagrams arrive, not as an idle allocation.
    const RECEIVE_CAPACITY: usize = 256 * 1024;
    if socket.recv_buffer_size()? < RECEIVE_CAPACITY {
        socket.set_recv_buffer_size(RECEIVE_CAPACITY)?;
    }
    #[cfg(target_os = "linux")]
    {
        use nix::libc;
        use std::os::fd::AsRawFd;
        // Transparent UDP cannot shrink or replay an application's datagram.
        // Permit IPv4 routers to fragment the first oversized packet, before
        // an ICMP message has populated the kernel's path-MTU cache. Apply this
        // to replies from listeners as well as sockets connecting to targets.
        let (level, option) = if ipv4 {
            (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)
        };
        let value: libc::c_int = libc::IP_PMTUDISC_DONT;
        // SAFETY: socket owns a live descriptor; value and its exact size stay
        // valid for the duration of setsockopt, which does not retain the pointer.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                option,
                (&value as *const libc::c_int).cast(),
                std::mem::size_of_val(&value) as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error()).context("configure UDP fragmentation");
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = ipv4;
    Ok(())
}

pub(crate) fn preflight(rule: &Rule) -> Result<()> {
    for mode in [rule.mptcp_inbound(), rule.mptcp_outbound()] {
        if mode != crate::mptcp::Mode::Off {
            let domain = Domain::for_address(rule.listen);
            crate::mptcp::stream_socket(domain, mode)?;
        }
    }
    if let Some(bind) = &rule.outbound_bind {
        preflight_bind(
            bind,
            &rule
                .targets
                .iter()
                .map(|t| t.address.as_str())
                .collect::<Vec<_>>(),
            rule.protocol.tcp(),
            rule.protocol.udp(),
        )?;
    }
    if let Some(spec) = &rule.outbound_multipath {
        for (path, target) in spec.paths.iter().zip(&rule.targets) {
            if let Some(bind) = &path.outbound_bind {
                preflight_bind(bind, &[&target.address], true, false)?;
            }
        }
    }
    Ok(())
}
fn preflight_bind(bind: &OutboundBind, addresses: &[&str], tcp: bool, udp: bool) -> Result<()> {
    let families = if let Some(ip) = bind.ip {
        vec![ip.is_ipv4()]
    } else if addresses
        .iter()
        .any(|address| address.parse::<SocketAddr>().is_err())
    {
        vec![true, false]
    } else {
        let mut families: Vec<_> = addresses
            .iter()
            .map(|address| canonical_address(address.parse().unwrap()).is_ipv4())
            .collect();
        families.sort();
        families.dedup();
        families
    };
    for ipv4 in families {
        if tcp {
            tcp_socket(Some(bind), ipv4, crate::mptcp::Mode::Off)?;
        }
        if udp {
            outbound_udp(Some(bind), ipv4)?;
        }
    }
    Ok(())
}

pub(crate) fn tcp_listener(address: SocketAddr, mode: crate::mptcp::Mode) -> Result<TcpListener> {
    let socket = crate::mptcp::stream_socket(Domain::for_address(address), mode)?;
    socket.set_reuse_address(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    Ok(TcpListener::from_std(socket.into())?)
}

pub(crate) fn udp_listener(address: SocketAddr) -> Result<UdpSocket> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    configure_udp(&socket, address.is_ipv4())?;
    crate::datagram::configure(&socket, address)?;
    socket.bind(&address.into())?;
    socket.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(socket.into())?)
}

/// B.2: a rule's own DNS servers and the server's outbound rule set.
#[cfg(test)]
mod dns_server_tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::AtomicUsize;

    /// A DNS server on loopback that counts the datagrams it receives and,
    /// when `answer` is set, answers every A question with it (no AAAA).
    async fn dns_server(answer: Option<[u8; 4]>) -> (SocketAddr, Arc<AtomicUsize>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let received = Arc::new(AtomicUsize::new(0));
        let counter = received.clone();
        tokio::spawn(async move {
            let mut query = [0u8; 512];
            while let Ok((size, from)) = socket.recv_from(&mut query).await {
                counter.fetch_add(1, Ordering::SeqCst);
                let Some(ip) = answer else { continue };
                // The question: labels up to the root, then type and class.
                let mut end = 12;
                while end < size && query[end] != 0 {
                    end += 1 + usize::from(query[end]);
                }
                let question = &query[12..end + 5];
                let a = question[question.len() - 4..question.len() - 2] == [0, 1];
                let mut reply = vec![
                    query[0],
                    query[1],
                    0x81,
                    0x80,
                    0,
                    1,
                    0,
                    u8::from(a),
                    0,
                    0,
                    0,
                    0,
                ];
                reply.extend_from_slice(question);
                if a {
                    reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4]);
                    reply.extend_from_slice(&ip);
                }
                let _ = socket.send_to(&reply, from).await;
            }
        });
        (address, received)
    }
    /// A server policy whose outbound set refuses these servers' ports.
    fn refusing(servers: &[SocketAddr]) -> Option<crate::firewall::Desired> {
        let rules: Vec<_> = servers
            .iter()
            .map(|s| {
                json!({"action": "deny", "match": {
                    "destinations": [s.ip().to_string()], "ports": [s.port().to_string()]}})
            })
            .collect();
        Some(
            serde_json::from_value(json!({"hash": format!("{servers:?}"), "policy": {
                "server_outbound": "out",
                "sets": [{"id": "out", "name": "Out", "direction": "outbound",
                    "default_action": "allow", "rules": rules}]}}))
            .unwrap(),
        )
    }
    fn cache(servers: Vec<SocketAddr>) -> DnsCache {
        DnsCache {
            servers,
            capacity: 64,
            max_ttl_secs: 1,
            negative_max_ttl_secs: 1,
        }
    }
    fn subsets(resolver: &TargetResolver) -> Vec<usize> {
        let Lookup::Servers(servers) = &resolver.0 else {
            panic!("the rule's own servers")
        };
        (0..16)
            .filter(|&i| servers.subsets[i].get().is_some())
            .collect()
    }

    #[tokio::test]
    async fn the_outbound_set_in_force_picks_the_servers_of_each_resolution() {
        let (first, first_seen) = dns_server(Some([192, 0, 2, 1])).await;
        let (second, second_seen) = dns_server(Some([192, 0, 2, 2])).await;
        let firewall = Arc::new(crate::firewall::Runtime::default());
        let resolver =
            TargetResolver::new(Some(&cache(vec![first, second])), firewall.clone()).unwrap();
        assert_eq!(subsets(&resolver), [0b11]);
        let answer = |ip: [u8; 4]| vec![SocketAddr::from((ip, 80))];

        // No rule changes between resolutions: only the policy does.
        firewall.apply(refusing(&[first]));
        assert_eq!(
            resolver.resolve("one.test:80").await.unwrap(),
            answer([192, 0, 2, 2])
        );
        assert_eq!(first_seen.load(Ordering::SeqCst), 0);
        firewall.apply(refusing(&[second]));
        let second_before = second_seen.load(Ordering::SeqCst);
        assert_eq!(
            resolver.resolve("two.test:80").await.unwrap(),
            answer([192, 0, 2, 1])
        );
        assert_eq!(second_seen.load(Ordering::SeqCst), second_before);
        // Each verdict has its own resolver: none reads another's state.
        assert_eq!(subsets(&resolver), [0b01, 0b10, 0b11]);

        // Allowed again, both serve.
        firewall.apply(refusing(&[]));
        assert!(resolver.resolve("three.test:80").await.is_ok());

        // Both refused: closed, as one firewall refusal for the block record.
        firewall.apply(refusing(&[first, second]));
        let seen = (
            first_seen.load(Ordering::SeqCst),
            second_seen.load(Ordering::SeqCst),
        );
        let error = resolver.resolve("four.test:80").await.unwrap_err();
        let refused = error
            .downcast_ref::<crate::engine::FirewallDenied>()
            .expect("a firewall refusal");
        assert!(
            refused
                .0
                .contains("every DNS server of this rule is refused"),
            "{}",
            refused.0
        );
        assert_eq!(
            (
                first_seen.load(Ordering::SeqCst),
                second_seen.load(Ordering::SeqCst)
            ),
            seen
        );
        assert_eq!(subsets(&resolver), [0b01, 0b10, 0b11]);
        // An address needs no server at all.
        assert!(resolver.resolve("192.0.2.9:80").await.is_ok());
    }

    #[tokio::test]
    async fn a_lookup_under_way_sends_nothing_more_to_a_server_refused_meanwhile() {
        // Neither answers, so the lookup keeps retrying both.
        let (kept, kept_seen) = dns_server(None).await;
        let (refused, refused_seen) = dns_server(None).await;
        let firewall = Arc::new(crate::firewall::Runtime::default());
        let resolver = Arc::new(
            TargetResolver::new(Some(&cache(vec![kept, refused])), firewall.clone()).unwrap(),
        );
        let lookup = tokio::spawn({
            let resolver = resolver.clone();
            async move { resolver.resolve("slow.test:80").await }
        });
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while kept_seen.load(Ordering::SeqCst) == 0 || refused_seen.load(Ordering::SeqCst) == 0 {
            assert!(std::time::Instant::now() < until, "both servers are asked");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        firewall.apply(refusing(&[refused]));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (kept_then, refused_then) = (
            kept_seen.load(Ordering::SeqCst),
            refused_seen.load(Ordering::SeqCst),
        );
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(
            kept_seen.load(Ordering::SeqCst) > kept_then,
            "the lookup is still retrying"
        );
        assert_eq!(refused_seen.load(Ordering::SeqCst), refused_then);
        lookup.abort();
    }

    #[tokio::test]
    async fn the_system_resolver_is_not_judged_by_the_outbound_set() {
        let firewall = Arc::new(crate::firewall::Runtime::default());
        // Refuses everything a rule's own server could be.
        firewall.apply(
            serde_json::from_value(json!({"hash": "all", "policy": {
                "server_outbound": "out",
                "sets": [{"id": "out", "name": "Out", "direction": "outbound",
                    "default_action": "deny", "rules": []}]}}))
            .unwrap(),
        );
        // No `dns_cache`: the operating system's resolver (127.0.0.53 and
        // the like), the agent's own path.
        let system = TargetResolver::new(None, firewall.clone()).unwrap();
        assert!(matches!(system.0, Lookup::System));
        let addresses = system.resolve("localhost:80").await.unwrap();
        assert!(
            addresses.iter().any(|a| a.ip().is_loopback()),
            "{addresses:?}"
        );
        // A cache over the system's configuration is not judged either.
        let configured = TargetResolver::new(Some(&cache(vec![])), firewall).unwrap();
        assert!(matches!(configured.0, Lookup::SystemConfig(_)));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use nix::errno::Errno;

    #[test]
    fn deferred_port_compatibility_requires_an_actual_mptcp_socket() {
        for error in [Errno::EOPNOTSUPP, Errno::ENOPROTOOPT] {
            assert!(check_deferred_port_result(Err(error), || Ok(Some(Protocol::MPTCP))).is_ok());
            // Includes a Prefer socket that fell back to TCP during creation.
            let tcp = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
            let failure = check_deferred_port_result(Err(error), || tcp.protocol()).unwrap_err();
            assert_eq!(failure.downcast_ref::<Errno>(), Some(&error));
            assert!(check_deferred_port_result(Err(error), || Ok(None)).is_err());
            assert!(
                check_deferred_port_result(Err(error), || {
                    Err(std::io::Error::from_raw_os_error(Errno::EBADF as i32))
                })
                .is_err()
            );
        }
    }

    #[test]
    fn deferred_port_compatibility_preserves_other_errors() {
        for error in [
            Errno::EINVAL,
            Errno::EPERM,
            Errno::EACCES,
            Errno::EBADF,
            Errno::ENOMEM,
        ] {
            let failure = check_deferred_port_result(Err(error), || {
                panic!("other errors must not inspect or fall back")
            })
            .unwrap_err();
            assert_eq!(failure.downcast_ref::<Errno>(), Some(&error));
        }
        check_deferred_port_result(Ok(()), || {
            panic!("successful option needs no protocol query")
        })
        .unwrap();
    }

    #[tokio::test]
    async fn outbound_sockets_take_their_port_at_connect_time() {
        // A port reserved at bind time would be unique across destinations,
        // capping a node at one ephemeral range of outbound connections.
        let socket = super::tcp_socket(None, true, crate::mptcp::Mode::Off).unwrap();
        assert_eq!(socket.local_addr().unwrap().port(), 0);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = socket
            .connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        assert_ne!(stream.local_addr().unwrap().port(), 0);
    }
}
