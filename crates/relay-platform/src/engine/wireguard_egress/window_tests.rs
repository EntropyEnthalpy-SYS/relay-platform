use super::*;
use smoltcp::wire::{Ipv4Repr, TcpControl, TcpRepr, TcpSeqNumber};
use std::net::Ipv4Addr;

// Build checksummed segments so invalid offsets reach TCP rather than being
// discarded by IP validation. Start just before sequence-number wraparound.
fn segment(offset: i32, ack: Option<TcpSeqNumber>, data: &[u8]) -> Vec<u8> {
    let tcp = TcpRepr {
        src_port: 50000,
        dst_port: 443,
        control: if ack.is_some() {
            TcpControl::None
        } else {
            TcpControl::Syn
        },
        seq_number: TcpSeqNumber(-101 + offset),
        ack_number: ack,
        window_len: 8192,
        window_scale: ack.is_none().then_some(2),
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload: data,
    };
    let ip = Ipv4Repr {
        src_addr: Ipv4Addr::new(10, 0, 0, 2),
        dst_addr: Ipv4Addr::new(11, 22, 33, 2),
        next_header: IpProtocol::Tcp,
        payload_len: tcp.buffer_len(),
        hop_limit: 64,
    };
    let mut buf = vec![0; 20 + tcp.buffer_len()];
    let caps = phy::ChecksumCapabilities::default();
    ip.emit(&mut Ipv4Packet::new_unchecked(&mut buf[..]), &caps);
    tcp.emit(
        &mut TcpPacket::new_unchecked(&mut buf[20..]),
        &ip.src_addr.into(),
        &ip.dst_addr.into(),
        &caps,
    );
    buf
}

#[test]
fn resize_keeps_wrapped_and_out_of_order_data_and_rejects_invalid_segments() {
    let mut link = Link {
        mtu: MTU,
        input: None,
        output: vec![],
    };
    let now = Instant::from_millis(0);
    let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut link, now);
    iface.update_ip_addrs(|a| a.push("11.22.33.2/24".parse().unwrap()).unwrap());
    let ring = || tcp::SocketBuffer::new(vec![0; 1024]);
    let mut socket = tcp::Socket::new(ring(), ring());
    assert!(!socket.set_receive_ceiling(windows::MAX));
    socket.listen(443).unwrap();
    assert!(!socket.set_receive_ceiling(usize::MAX));
    assert!(!socket.resize_recv_buffer(vec![]));
    assert!(!socket.resize_send_buffer(vec![]));
    assert!(socket.set_receive_ceiling(windows::MAX));
    socket.set_ack_delay(None);
    let mut sockets = SocketSet::new(vec![]);
    let handle = sockets.add(socket);
    let mut poll = |sockets: &mut SocketSet<'_>, input: &[u8]| {
        let mut link = Link {
            mtu: MTU,
            input: Some(input),
            output: vec![],
        };
        iface.poll(now, &mut link, sockets);
        link.output
    };
    let syn = poll(&mut sockets, &segment(0, None, &[]));
    let reply = TcpPacket::new_checked(&syn[0][20..]).unwrap();
    assert_eq!(reply.window_len(), 1024);
    let ack = Some(reply.seq_number() + 1);
    poll(&mut sockets, &segment(1, ack, &[]));
    poll(&mut sockets, &segment(2049, ack, b"outside"));
    poll(&mut sockets, &segment(1, ack, &[1; 900]));
    let s = sockets.get_mut::<tcp::Socket>(handle);
    assert_eq!(s.recv_slice(&mut [0; 800]).unwrap(), 800);
    assert!(!s.resize_recv_buffer(vec![0; 128]));
    // Advertise the newly freed space before the peer sends across the wrap.
    let updates = poll(&mut sockets, &segment(901, ack, &[]));
    assert_eq!(
        TcpPacket::new_checked(&updates[0][20..])
            .unwrap()
            .window_len(),
        14
    );
    poll(&mut sockets, &segment(1001, ack, &[3; 200]));
    let s = sockets.get_mut::<tcp::Socket>(handle);
    assert_eq!(s.recv_queue(), 100);
    assert!(s.resize_recv_buffer(vec![0; 4096]));
    assert!(!s.resize_recv_buffer(vec![0; 2048]));
    poll(&mut sockets, &segment(901, ack, &[2; 100]));
    let s = sockets.get_mut::<tcp::Socket>(handle);
    let mut data = [0; 400];
    assert_eq!(s.recv_slice(&mut data).unwrap(), 400);
    assert_eq!(data[..100], [1; 100]);
    assert_eq!(data[100..200], [2; 100]);
    assert_eq!(data[200..], [3; 200]);
    assert!(s.resize_recv_buffer(vec![0; 3904]));
    assert_eq!(s.send_slice(b"queued").unwrap(), 6);
    assert!(!s.resize_send_buffer(vec![0; 5]));
    assert!(s.resize_send_buffer(vec![0; 6]));
    assert!(s.resize_send_buffer(vec![0; 2048]));
    let output = poll(&mut sockets, &segment(1201, ack, &[]));
    assert!(
        output
            .iter()
            .any(|p| TcpPacket::new_checked(&p[20..]).unwrap().payload() == b"queued")
    );
}
