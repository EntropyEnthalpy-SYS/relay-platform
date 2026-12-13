#![allow(dead_code)]
use relay_platform::model::*;
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

pub const PASSWORD: &str = "test-password-only-29x!";

/// TEST-ONLY. An engine whose data plane admits a literal loopback destination
/// (treated as private, Q6 `DestGate::AllowLoopbackForTests`), so a test can
/// deliver real traffic to a loopback echo. Use it in place of `Engine::new`
/// for proxy data-path tests; production never constructs a relaxed gate (the
/// `DestGate` guard tests enforce that).
pub fn loopback_engine(store: relay_platform::store::Store) -> relay_platform::engine::Engine {
    relay_platform::engine::Engine::with_dest_gate(store, None, loopback_gate())
}

/// TEST-ONLY. [`loopback_engine`] with a TLS directory, in place of
/// `Engine::with_tls_directory`.
pub fn loopback_engine_tls(
    store: relay_platform::store::Store,
    tls_directory: std::path::PathBuf,
) -> relay_platform::engine::Engine {
    relay_platform::engine::Engine::with_dest_gate(store, Some(tls_directory), loopback_gate())
}

/// TEST-ONLY. The relaxed destination gate, for CLI data-path entry points
/// (`http2_connect::serve_with_gate`, `reverse_mux::client_mux_udp_socks5_with_allowlist_gated`).
pub fn loopback_gate() -> relay_platform::shadowsocks::DestGate {
    relay_platform::shadowsocks::DestGate::allow_loopback_for_tests()
}
pub fn free_address() -> SocketAddr {
    free_address_on(std::net::Ipv4Addr::LOCALHOST)
}
/// A port free for TCP and UDP on loopback address `ip`, tried on `ip`
/// itself: a probe bound on 127.0.0.1 is one some sandboxes mirror and hold
/// for a moment after it closes.
pub fn free_address_on(ip: std::net::Ipv4Addr) -> SocketAddr {
    use std::sync::atomic::{AtomicU32, Ordering};
    // Keep test listeners outside the usual ephemeral client-port range.
    // A process-local counter avoids two tests in the same binary randomly
    // choosing the same port; the PID-derived start separates test binaries.
    // Each allocation skips three ports so a test can reserve a short
    // listen range without overlapping the next allocation.
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let start = 12_000u32 + (u32::from(std::process::id() as u16).wrapping_mul(37) % 18_000);
    for _ in 0..4_500 {
        let slot = NEXT.fetch_add(1, Ordering::Relaxed) % 4_500;
        let port = (12_000 + (start - 12_000 + slot * 4) % 18_000) as u16;
        let Ok(listener) = std::net::TcpListener::bind((ip, port)) else {
            continue;
        };
        let address = listener.local_addr().unwrap();
        if let Ok(_udp) = std::net::UdpSocket::bind(address) {
            return address;
        }
    }
    panic!("no free test port in 12000..30000");
}
pub fn rule(target: SocketAddr, protocol: Protocol) -> Rule {
    Rule {
        protocol_gateway: None,
        mptcp: None,
        inbound_multipath: None,
        outbound_multipath: None,
        health_check: None,
        budget_ids: vec![],
        id: "rule-one".into(),
        tenant_id: "default".into(),
        owner_id: "admin".into(),
        name: "Test rule".into(),
        listen: free_address(),
        listen_end_port: None,
        port_mapping: PortMapping::Fixed,
        outbound_bind: None,
        dns_cache: None,
        protocol,
        inbound_tls: None,
        inbound_proxy: None,
        inbound_websocket: None,
        inbound_shadowsocks: None,
        inbound_socks5: None,
        inbound_http_connect: None,
        inbound_http2_connect: None,
        inbound_ssh: None,
        egress_proxy: None,
        advertise: None,
        targets: vec![Target {
            priority: 0,
            max_sessions: None,
            address: target.to_string(),
            weight: 1,
            tls: None,
            proxy_protocol: None,
            websocket: None,
            via: None,
            prewarm: None,
            draining: false,
            paused: false,
            paused_until_ms: None,
        }],
        balance: Balance::WeightedRoundRobin,
        enabled: true,
        connect_timeout_ms: 1000,
        idle_timeout_secs: 10,
        max_connections: 128,
        udp_max_sessions: 64,
        quota_bytes: None,
        expires_at_ms: None,
        rate_bytes_per_sec: None,
        rate_limits: None,
        meter_epoch: "epoch-one".into(),
        allow_sources: vec![],
        allow_destinations: vec![],
        deny_destinations: vec![],
        allow_destination_ports: vec![],
        deny_destination_ports: vec![],
        firewall_inbound_set: None,
        deny_sources: vec![],
        reverse_tunnel: None,
    }
}
pub fn config(rule: Rule) -> NodeConfig {
    NodeConfig {
        api_version: API_VERSION,
        node_id: "node-one".into(),
        revision: 1,
        rules: vec![rule],
        rate_bytes_per_sec: None,
        rate_limits: None,
    }
}
pub struct Echo {
    pub address: SocketAddr,
    stop: CancellationToken,
    task: JoinHandle<()>,
}
impl Drop for Echo {
    fn drop(&mut self) {
        self.stop.cancel();
        self.task.abort();
    }
}
pub async fn tcp_echo() -> Echo {
    tcp_echo_at("127.0.0.1:0", None).await
}
pub async fn tcp_echo_at(bind: &str, marker: Option<u8>) -> Echo {
    let listener = TcpListener::bind(bind).await.unwrap();
    tcp_echo_from(listener, marker)
}
pub async fn tcp_udp_echo() -> (Echo, Echo) {
    tcp_udp_echo_at("127.0.0.1:0").await
}
pub async fn tcp_udp_echo_at(bind: &str) -> (Echo, Echo) {
    // Keep both reservations alive before starting either task. A TCP ephemeral
    // port can already be occupied by an unrelated UDP client in a parallel test.
    for _ in 0..100 {
        let listener = TcpListener::bind(bind).await.unwrap();
        match UdpSocket::bind(listener.local_addr().unwrap()).await {
            Ok(socket) => return (tcp_echo_from(listener, None), udp_echo_from(socket)),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("cannot reserve UDP echo socket: {error}"),
        }
    }
    panic!("cannot reserve a shared TCP/UDP echo port after 100 attempts")
}
fn tcp_echo_from(listener: TcpListener, marker: Option<u8>) -> Echo {
    let address = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let shutdown = stop.clone();
    let task = tokio::spawn(async move {
        loop {
            let pair = tokio::select! {_=shutdown.cancelled()=>break,pair=listener.accept()=>pair};
            let Ok((mut stream, _)) = pair else {
                break;
            };
            let cancel = shutdown.clone();
            tokio::spawn(async move {
                let echo = async {
                    if let Some(marker) = marker {
                        stream.write_all(&[marker]).await?;
                    }
                    let mut buf = [0u8; 64 * 1024];
                    loop {
                        let count = stream.read(&mut buf).await?;
                        if count == 0 {
                            stream.shutdown().await?;
                            break;
                        }
                        stream.write_all(&buf[..count]).await?;
                    }
                    Ok::<(), std::io::Error>(())
                };
                tokio::select! {_=cancel.cancelled()=>{},_=echo=>{}}
            });
        }
    });
    Echo {
        address,
        stop,
        task,
    }
}
/// Explicit receive capacity for burst tests, independent of host sysctls.
pub async fn udp_buffered_echo() -> Echo {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket2::SockRef::from(&socket)
        .set_recv_buffer_size(256 * 1024)
        .unwrap();
    udp_echo_from(socket)
}

pub async fn udp_echo() -> Echo {
    udp_echo_at("127.0.0.1:0").await
}
pub async fn udp_echo_at(bind: &str) -> Echo {
    let socket = UdpSocket::bind(bind).await.unwrap();
    udp_echo_from(socket)
}
fn udp_echo_from(socket: UdpSocket) -> Echo {
    let address = socket.local_addr().unwrap();
    let stop = CancellationToken::new();
    let shutdown = stop.clone();
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 65536];
        loop {
            let packet = tokio::select! {_=shutdown.cancelled()=>break,packet=socket.recv_from(&mut buf)=>packet};
            let Ok((n, peer)) = packet else {
                break;
            };
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    Echo {
        address,
        stop,
        task,
    }
}
pub async fn exchange(address: SocketAddr, payload: &[u8]) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = TcpStream::connect(address).await.unwrap();
        let (mut read, mut write) = stream.split();
        let send = async {
            write.write_all(payload).await.unwrap();
            write.shutdown().await.unwrap();
        };
        let receive = async {
            let mut bytes = vec![];
            read.read_to_end(&mut bytes).await.unwrap();
            bytes
        };
        tokio::join!(send, receive).1
    })
    .await
    .expect("TCP exchange timed out")
}
