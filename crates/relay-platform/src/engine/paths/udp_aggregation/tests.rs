use super::*;
use anyhow::{Context, ensure};
use quinn::congestion::{BbrConfig, CubicConfig, NewRenoConfig};
use quinn::{Connection, Endpoint};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until, timeout};

async fn pair(transport: TransportConfig, wrong: &str) -> Result<(Connection, Connection)> {
    connect_pair(transport, wrong, "127.0.0.1:0".parse()?, None).await
}

async fn connect_pair(
    transport: TransportConfig,
    wrong: &str,
    bind: SocketAddr,
    via: Option<SocketAddr>,
) -> Result<(Connection, Connection)> {
    let a = Identity::new()?;
    let b = Identity::new()?;
    let stale = Identity::new()?;
    let transport = Arc::new(transport);
    let server_pin = if wrong == "server" { &stale } else { &b };
    let client_pin = if wrong == "client" { &stale } else { &a };
    let rx = Endpoint::server(
        server(&b, vec![client_pin.public()], transport.clone())?,
        bind,
    )?;
    let tx = Endpoint::client(SocketAddr::new(bind.ip(), 0))?;
    let outgoing = tx.connect_with(
        client(&a, server_pin.public(), transport)?,
        via.unwrap_or(rx.local_addr()?),
        "relay.invalid",
    )?;
    let incoming = async { Ok::<_, anyhow::Error>(rx.accept().await.context("closed")?.await?) };
    tokio::try_join!(async { Ok::<_, anyhow::Error>(outgoing.await?) }, incoming)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run inside the isolated path-routing.py --udp topology"]
async fn udp_single_quic_stream() -> Result<()> {
    let target = SocketAddr::from((
        [198, 18, 0, 2],
        std::env::var("RELAY_TARGET_PORT")?.parse()?,
    ));
    let entry = SocketAddr::from((
        [198, 18, 0, 10],
        std::env::var("RELAY_ENTRY_PORT")?.parse()?,
    ));
    let mut transport = TransportConfig::default();
    transport
        .congestion_controller_factory(Arc::new(CubicConfig::default()))
        .mtu_discovery_config(None)
        .initial_mtu(1200);
    let (client, server) = timeout(
        Duration::from_secs(10),
        connect_pair(transport, "", target, Some(entry)),
    )
    .await??;
    ensure!(
        server.remote_address().ip() == std::net::Ipv4Addr::new(198, 18, 0, 14),
        "unexpected exit"
    );
    let mut sender = client.open_uni().await?;
    let pump = tokio::spawn(async move {
        let block = vec![0; 65536];
        while sender.write_all(&block).await.is_ok() {}
    });
    let mut stream = timeout(Duration::from_secs(10), server.accept_uni()).await??;
    let start = Instant::now() + Duration::from_secs(10);
    let end = start + Duration::from_secs(60);
    let mut bytes = 0;
    while let Ok(chunk) = tokio::time::timeout_at(end, stream.read_chunk(65536, true)).await {
        let n = chunk?.context("unexpected stream end")?.bytes.len();
        let now = Instant::now();
        if now >= end {
            break;
        }
        if now >= start {
            bytes += n;
        }
    }
    ensure!(!pump.is_finished() && bytes > 0, "stream stopped");
    pump.abort();
    println!("stream_bytes {bytes}");
    Ok(())
}

#[tokio::test]
async fn datagrams_require_both_pins_and_preserve_packet_boundaries() -> Result<()> {
    let wait = Duration::from_secs(3);
    for wrong in ["client", "server"] {
        let err = timeout(wait, pair(TransportConfig::default(), wrong))
            .await?
            .unwrap_err();
        assert!(err.to_string().contains("unapproved path peer"), "{err:#}");
    }
    let (a, b) = timeout(wait, pair(TransportConfig::default(), "")).await??;
    for bytes in [b"a".as_slice(), b"b\0c"] {
        a.send_datagram(bytes.into())?;
        assert_eq!(timeout(wait, b.read_datagram()).await??, bytes);
        b.send_datagram(bytes.into())?;
        assert_eq!(timeout(wait, a.read_datagram()).await??, bytes);
    }
    Ok(())
}

// Measure the receiver, not the size of the sender's QUIC queue. The same
// application clock caps the bare UDP control and all three controllers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run under netem with tools/hardening/udp-congestion.sh"]
async fn udp_congestion_sample() -> Result<()> {
    let algo = std::env::var("RELAY_BENCH_CC")?;
    let mut transport = TransportConfig::default();
    transport
        .initial_mtu(1400)
        .mtu_discovery_config(None)
        .enable_segmentation_offload(false)
        .datagram_send_buffer_size(64 * 1024);
    match algo.as_str() {
        "bbr" => {
            transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
        }
        "reno" => {
            transport.congestion_controller_factory(Arc::new(NewRenoConfig::default()));
        }
        "cubic" => {
            transport.congestion_controller_factory(Arc::new(CubicConfig::default()));
        }
        "bare" => {}
        _ => anyhow::bail!("unknown controller"),
    }
    let bare = algo == "bare";
    let quic = if bare {
        None
    } else {
        Some(timeout(Duration::from_secs(8), pair(transport, "")).await??)
    };
    let rx = UdpSocket::bind("127.0.0.1:0").await?;
    let tx = UdpSocket::bind("127.0.0.1:0").await?;
    tx.connect(rx.local_addr()?).await?;
    rx.connect(tx.local_addr()?).await?;
    let start = Instant::now() + Duration::from_secs(3);
    let end = start + Duration::from_secs(10);
    let len = if bare { 1200 } else { 1230 };
    let sender = quic.as_ref().map(|(a, _)| a.clone());
    let task = tokio::spawn(async move {
        let mut next = Instant::now();
        let mut n = 0u64;
        let mut sent = 0u64;
        let mut skipped = Duration::ZERO;
        while Instant::now() < end {
            let mut data = vec![0; len];
            data[len - 8..].copy_from_slice(&n.to_be_bytes());
            if let Some(a) = &sender {
                a.send_datagram_wait(data.into()).await?;
            } else {
                tx.send(&data).await?;
            }
            n += 1;
            next += Duration::from_micros(96); // 1200 bytes at 100 Mbit/s
            let now = Instant::now();
            sent += u64::from(now >= start);
            if next > now {
                sleep_until(next).await;
            }
            if now > next + Duration::from_millis(2) {
                if now >= start {
                    skipped += now - next;
                }
                next = now;
            }
        }
        Ok::<_, anyhow::Error>((sent, skipped))
    });
    let mut buf = [0; 1500];
    let mut received = 0u64;
    let mut seen = std::collections::HashSet::new();
    loop {
        let packet = async {
            if let Some((_, b)) = &quic {
                let data = b.read_datagram().await?;
                ensure!(data.len() == len);
                buf[..len].copy_from_slice(&data);
            } else {
                ensure!(rx.recv(&mut buf).await? == len);
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            biased;
            _ = sleep_until(end) => break,
            result = packet => result?,
        }
        if Instant::now() >= start && seen.insert(u64::from_be_bytes(buf[len - 8..len].try_into()?))
        {
            received += 1;
        }
    }
    let (sent, skipped) = timeout(Duration::from_secs(3), task).await???;
    println!("application sent {sent}, received {received}, pacing clock skipped {skipped:?}");
    if let Some((sender, _)) = &quic {
        println!("QUIC including warmup: {:?}", sender.stats().path);
    }
    ensure!(received > 0);
    println!(
        "udp-goodput {algo} {:.3}",
        received as f64 * 1200.0 * 8.0 / 10e6
    );
    Ok(())
}
