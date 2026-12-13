//! IP validation and the in-memory link shared with the isolated kernel fixture.
use crate::{
    destination_acl::DestinationPolicy, restricted, routing::local_ips, shadowsocks::DestGate,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use boringtun::noise::{Tunn, TunnResult};
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    phy::{self, Device, DeviceCapabilities, Medium},
    socket::{tcp, udp},
    time::Instant,
    wire::{HardwareAddress, IpCidr, IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket, UdpPacket},
};
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
#[cfg(test)]
use std::{
    io::{ErrorKind, Read, Write},
    net::{TcpStream, UdpSocket},
};
use x25519_dalek::{PublicKey, StaticSecret};

mod runtime;
pub(crate) use runtime::Exit;
#[cfg(test)]
mod window_tests;
mod windows;

#[cfg(test)]
const MTU: usize = 1380;

struct Peer {
    addresses: [IpAddr; 2],
    local: HashSet<IpAddr>,
    policy: DestinationPolicy,
}

impl Peer {
    fn permits(&self, source: IpAddr, target: SocketAddr) -> bool {
        let ip = target.ip();
        self.addresses.contains(&source)
            && source.is_ipv4() == ip.is_ipv4()
            && target.port() != 0
            && ip.to_canonical() == ip
            && DestGate::default().admits(ip, false)
            && !restricted::reserved(ip)
            && !self.local.contains(&ip)
            && self.policy.permits_socket(target)
    }

    // Never feed unapproved packets to the stack, even if it has a matching socket.
    fn inspect(&self, packet: &[u8], mtu: usize) -> Option<(bool, SocketAddr, SocketAddr, bool)> {
        if packet.len() > mtu {
            return None;
        }
        let (source, ip, protocol, payload): (IpAddr, IpAddr, _, _) = match packet.first()? >> 4 {
            4 => {
                let p = Ipv4Packet::new_checked(packet).ok()?;
                if p.header_len() != 20
                    || p.more_frags()
                    || p.frag_offset() != 0
                    || usize::from(p.total_len()) != packet.len()
                    || !p.verify_checksum()
                {
                    return None;
                }
                (
                    p.src_addr().into(),
                    p.dst_addr().into(),
                    p.next_header(),
                    p.payload(),
                )
            }
            6 => {
                let p = Ipv6Packet::new_checked(packet).ok()?;
                if p.total_len() != packet.len() {
                    return None;
                }
                (
                    p.src_addr().into(),
                    p.dst_addr().into(),
                    p.next_header(),
                    p.payload(),
                )
            }
            _ => return None,
        };
        let (source_port, port, opens) = match protocol {
            IpProtocol::Tcp => {
                let t = TcpPacket::new_checked(payload).ok()?;
                if t.src_port() == 0 || !t.verify_checksum(&source.into(), &ip.into()) {
                    return None;
                }
                (
                    t.src_port(),
                    t.dst_port(),
                    t.syn() && !t.ack() && !t.rst() && !t.fin(),
                )
            }
            IpProtocol::Udp => {
                let u = UdpPacket::new_checked(payload).ok()?;
                if u.src_port() == 0
                    || usize::from(u.len()) != payload.len()
                    || (u.checksum() == 0 && ip.is_ipv6())
                    || (u.checksum() != 0 && !u.verify_checksum(&source.into(), &ip.into()))
                {
                    return None;
                }
                (u.src_port(), u.dst_port(), true)
            }
            _ => return None,
        };
        let target = SocketAddr::new(ip, port);
        self.permits(source, target).then_some((
            protocol == IpProtocol::Tcp,
            SocketAddr::new(source, source_port),
            target,
            opens,
        ))
    }
}

#[test]
fn peer_source_and_public_destination_are_both_required() {
    let peer = Peer {
        addresses: ["10.0.0.2".parse().unwrap(), "fd00::2".parse().unwrap()],
        local: HashSet::from(["8.8.8.8".parse().unwrap()]),
        policy: DestinationPolicy::parse_with_ports(&[], &[], &["443".into()], &[]).unwrap(),
    };
    for ip in [
        "127.0.0.1",
        "::1",
        "fe80::1",
        "169.254.169.254",
        "100.100.100.200",
        "168.63.129.16",
        "fd00:ec2::254",
        "fd20:ce::254",
        "::ffff:127.0.0.1",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b:1::1",
        "8.8.8.8",
        "10.0.0.1",
    ] {
        let target = SocketAddr::new(ip.parse().unwrap(), 443);
        assert!(
            !peer.permits(peer.addresses[usize::from(target.is_ipv6())], target),
            "{ip}"
        );
    }
    for (i, ip) in ["1.1.1.1", "2606:4700:4700::1111"].iter().enumerate() {
        let target = SocketAddr::new(ip.parse().unwrap(), 443);
        assert!(peer.permits(peer.addresses[i], target));
        assert!(!peer.permits(peer.addresses[i], SocketAddr::new(target.ip(), 444)));
        assert!(!peer.permits(target.ip(), target));
    }
}

// Borrow one decrypted packet per poll. Return traffic must go to WireGuard,
// never back into the receive queue as on a smoltcp loopback device.
struct Link<'a> {
    mtu: usize,
    input: Option<&'a [u8]>,
    output: Vec<Vec<u8>>,
}
struct Rx<'a>(&'a [u8]);
struct Tx<'a>(&'a mut Vec<Vec<u8>>);
impl phy::RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = vec![0; len];
        let result = f(&mut frame);
        self.0.push(frame);
        result
    }
}
impl Device for Link<'_> {
    type RxToken<'a>
        = Rx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = Tx<'a>
    where
        Self: 'a;
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
    fn receive(&mut self, _: Instant) -> Option<(Rx<'_>, Tx<'_>)> {
        Some((Rx(self.input.take()?), Tx(&mut self.output)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        // Bound a single poll even if the peer advertises a multi-MiB window.
        (self.output.len() < 16).then_some(Tx(&mut self.output))
    }
}

#[test]
#[ignore = "run tools/hardening/wireguard-egress.py inside a fresh network namespace"]
fn kernel_peer() {
    let key = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let remote: [u8; 32] = STANDARD
        .decode(std::env::var("WG_TEST_PUBLIC").unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let outer = UdpSocket::bind("127.0.0.1:0").unwrap();
    outer
        .set_read_timeout(Some(Duration::from_millis(5)))
        .unwrap();
    let targets: [IpAddr; 2] = [
        "11.22.33.2".parse().unwrap(),
        "2600:1234::2".parse().unwrap(),
    ];
    let peer = Peer {
        addresses: ["10.0.0.2".parse().unwrap(), "fd00::2".parse().unwrap()],
        local: local_ips().unwrap(),
        policy: DestinationPolicy::parse_with_ports(
            &targets.map(|a| a.to_string()),
            &[],
            &["17421".into()],
            &[],
        )
        .unwrap(),
    };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = rand::random();
    let mut iface = Interface::new(
        config,
        &mut Link {
            mtu: MTU,
            input: None,
            output: vec![],
        },
        Instant::now(),
    );
    iface.update_ip_addrs(|addrs| {
        for ip in targets {
            addrs.push(IpCidr::new(ip.into(), 0)).unwrap();
        }
    });
    let mut sockets = SocketSet::new(vec![]);
    let pool = std::sync::Arc::new(tokio::sync::Semaphore::new(16 << 20));
    let mut flows = targets.map(|ip| {
        let target = SocketAddr::new(ip, 17421);
        let buffer =
            || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; MTU * 4]);
        let mut datagrams = udp::Socket::new(buffer(), buffer());
        datagrams.bind(target).unwrap();
        let (stream, windows) = windows::Windows::open(&pool).unwrap();
        (
            target,
            sockets.add(datagrams),
            sockets.add(stream),
            None::<TcpStream>,
            false,
            windows,
        )
    });
    println!(
        "READY {} {}",
        STANDARD.encode(PublicKey::from(&key).as_bytes()),
        outer.local_addr().unwrap()
    );
    let mut tunnel = Tunn::new(key, remote.into(), None, None, 1, None);
    let mut endpoint = None;
    let mut wire = [0; 65536];
    let mut plain = [0; 65536];
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(45) {
        let mut length = None;
        match outer.recv_from(&mut wire) {
            Ok((size, addr)) => {
                let mut input = &wire[..size];
                loop {
                    match tunnel.decapsulate(Some(addr.ip()), input, &mut plain) {
                        TunnResult::WriteToNetwork(bytes) => {
                            if bytes.starts_with(&3_u32.to_le_bytes()) {
                                eprintln!("WireGuard cookie challenge at {:?}", start.elapsed());
                            }
                            outer.send_to(bytes, addr).unwrap();
                            input = &[];
                        }
                        TunnResult::WriteToTunnelV4(bytes, _)
                        | TunnResult::WriteToTunnelV6(bytes, _) => {
                            if peer.inspect(bytes, MTU).is_some() {
                                endpoint = Some(addr);
                                length = Some(bytes.len());
                            }
                            break;
                        }
                        _ => break,
                    }
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => (),
            Err(e) => panic!("{e}"),
        }
        let Some(addr) = endpoint else { continue };
        let mut link = Link {
            mtu: MTU,
            input: length.map(|n| &plain[..n]),
            output: vec![],
        };
        for (target, _, handle, upstream, write_closed, windows) in &mut flows {
            let tcp = sockets.get_mut::<tcp::Socket>(*handle);
            if !tcp.is_open() {
                *upstream = None;
                *write_closed = false;
                windows.idle(tcp);
                tcp.listen(*target).unwrap();
                assert!(tcp.set_receive_ceiling(windows::MAX));
            }
        }
        iface.poll(Instant::now(), &mut link, &mut sockets);
        for (target, datagrams, handle, upstream, write_closed, windows) in &mut flows {
            let udp = sockets.get_mut::<udp::Socket>(*datagrams);
            if let Ok((bytes, meta)) = udp.recv() {
                let out = UdpSocket::bind(if target.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                })
                .unwrap();
                out.connect(*target).unwrap();
                out.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
                out.send(bytes).unwrap();
                let size = out.recv(&mut wire).unwrap();
                udp.send_slice(&wire[..size], meta).unwrap();
            }
            let tcp = sockets.get_mut::<tcp::Socket>(*handle);
            if tcp.can_recv() {
                let out = upstream.get_or_insert_with(|| {
                    let stream =
                        TcpStream::connect_timeout(target, Duration::from_secs(1)).unwrap();
                    stream.set_nonblocking(true).unwrap();
                    stream
                });
                let received = tcp
                    .recv(|data| {
                        let n = match out.write(data) {
                            Ok(n) => n,
                            Err(e) if e.kind() == ErrorKind::WouldBlock => 0,
                            Err(e) => panic!("{e}"),
                        };
                        (n, n)
                    })
                    .unwrap();
                windows.received(tcp, received);
            }
            if !tcp.may_recv()
                && tcp.may_send()
                && !*write_closed
                && let Some(out) = upstream
            {
                out.shutdown(std::net::Shutdown::Write).unwrap();
                *write_closed = true;
            }
            if let Some(out) = upstream
                && tcp.can_send()
            {
                let sent = tcp
                    .send(|buf| match out.read(buf) {
                        Ok(n) => (n, Some(n)),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => (0, None),
                        Err(e) => panic!("{e}"),
                    })
                    .unwrap();
                match sent {
                    Some(0) => tcp.close(),
                    Some(n) => windows.sent(tcp, n),
                    None => (),
                }
            }
        }
        iface.poll(Instant::now(), &mut link, &mut sockets);
        for packet in link.output {
            if let TunnResult::WriteToNetwork(bytes) = tunnel.encapsulate(&packet, &mut wire) {
                outer.send_to(bytes, addr).unwrap();
            }
        }
        if let TunnResult::WriteToNetwork(bytes) = tunnel.update_timers(&mut wire) {
            outer.send_to(bytes, addr).unwrap();
        }
    }
    panic!("fixture timed out");
}
