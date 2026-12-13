mod common;
#[path = "common/mux_cli.rs"]
mod mux_cli;
#[allow(dead_code)]
#[path = "common/tls.rs"]
mod tls;
use relay_platform::reverse_mux;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn one_control_connection_multiplexes_two_public_connections() {
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public.local_addr().unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = target.accept().await.unwrap();
            tasks.push(tokio::spawn(async move {
                let mut buffer = [0u8; 64];
                let size = stream.read(&mut buffer).await.unwrap();
                stream.write_all(&buffer[..size]).await.unwrap();
                stream.shutdown().await.unwrap();
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
    });
    let server = tokio::spawn(reverse_mux::serve_mux(control, public, "mux-token".into()));
    let client = tokio::spawn(reverse_mux::client_mux(
        control_addr,
        target_addr.to_string(),
        "mux-token".into(),
    ));
    let first = timeout(Duration::from_secs(2), TcpStream::connect(public_addr))
        .await
        .unwrap()
        .unwrap();
    let second = timeout(Duration::from_secs(2), TcpStream::connect(public_addr))
        .await
        .unwrap()
        .unwrap();
    let mut a = first;
    let mut b = second;
    a.write_all(b"alpha").await.unwrap();
    b.write_all(b"bravo").await.unwrap();
    let mut ar = [0u8; 5];
    let mut br = [0u8; 5];
    timeout(Duration::from_secs(2), a.read_exact(&mut ar))
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), b.read_exact(&mut br))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((&ar, &br), (b"alpha", b"bravo"));
    timeout(Duration::from_secs(2), echo)
        .await
        .unwrap()
        .unwrap();
    server.abort();
    client.abort();
}

#[tokio::test]
async fn mux_stream_limit_is_validated() {
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let error = reverse_mux::serve_mux_with_limit(control, public, "mux-token".into(), 0)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("max streams"));
}

#[tokio::test]
async fn mux_idle_timeout_is_validated() {
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let error =
        reverse_mux::serve_mux_with_options(control, public, "mux-token".into(), 1, 0, vec![])
            .await
            .unwrap_err();
    assert!(error.to_string().contains("idle timeout"));
}

#[tokio::test]
async fn mux_server_rejects_a_bad_token() {
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = tokio::spawn(reverse_mux::serve_mux(
        control,
        public,
        "right-token".into(),
    ));
    let mut stream = TcpStream::connect(control_addr).await.unwrap();
    stream
        .write_all(b"REVERSE-MUX wrong-token\n")
        .await
        .unwrap();
    let mut reply = [0u8; 5];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"DENY\n");
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn tls_control_connection_still_multiplexes_public_streams() {
    let certs = tls::Certificates::new();
    let acceptor = reverse_mux::tls_acceptor(
        &certs.root.join("server/cert.pem"),
        &certs.root.join("server/key.pem"),
    )
    .unwrap();
    let (connector, name) =
        reverse_mux::tls_connector(&certs.root.join("root/ca.pem"), "relay.test").unwrap();
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public.local_addr().unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut buffer = [0u8; 64];
        let size = stream.read(&mut buffer).await.unwrap();
        stream.write_all(&buffer[..size]).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let server = tokio::spawn(reverse_mux::serve_mux_tls(
        control,
        public,
        "mux-tls-token".into(),
        acceptor,
        8,
        300,
        vec![],
    ));
    let client = tokio::spawn(reverse_mux::client_mux_tls(
        control_addr,
        target_addr.to_string(),
        "mux-tls-token".into(),
        connector,
        name,
    ));
    let mut exposed = timeout(Duration::from_secs(3), TcpStream::connect(public_addr))
        .await
        .unwrap()
        .unwrap();
    exposed.write_all(b"secure").await.unwrap();
    let mut reply = [0u8; 6];
    timeout(Duration::from_secs(3), exposed.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"secure");
    timeout(Duration::from_secs(3), echo)
        .await
        .unwrap()
        .unwrap();
    server.abort();
    client.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn mtls_control_requires_a_client_identity() {
    let certs = tls::Certificates::new();
    let acceptor = reverse_mux::tls_acceptor_with_client_ca(
        &certs.root.join("server/cert.pem"),
        &certs.root.join("server/key.pem"),
        &certs.root.join("root/ca.pem"),
    )
    .unwrap();
    let (connector, name) = reverse_mux::tls_connector_with_identity(
        &certs.root.join("root/ca.pem"),
        "relay.test",
        &certs.root.join("client/cert.pem"),
        &certs.root.join("client/key.pem"),
    )
    .unwrap();
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public.local_addr().unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut buffer = [0u8; 64];
        let size = stream.read(&mut buffer).await.unwrap();
        stream.write_all(&buffer[..size]).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let server = tokio::spawn(reverse_mux::serve_mux_tls(
        control,
        public,
        "mux-mtls-token".into(),
        acceptor,
        8,
        300,
        vec![],
    ));
    let client = tokio::spawn(reverse_mux::client_mux_tls(
        control_addr,
        target_addr.to_string(),
        "mux-mtls-token".into(),
        connector,
        name,
    ));
    let mut exposed = timeout(Duration::from_secs(3), TcpStream::connect(public_addr))
        .await
        .unwrap()
        .unwrap();
    exposed.write_all(b"mutual").await.unwrap();
    let mut reply = [0u8; 6];
    timeout(Duration::from_secs(3), exposed.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"mutual");
    timeout(Duration::from_secs(3), echo)
        .await
        .unwrap()
        .unwrap();
    server.abort();
    client.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn public_tls_terminates_before_the_public_stream() {
    let certs = tls::Certificates::new();
    let acceptor = reverse_mux::tls_acceptor(
        &certs.root.join("server/cert.pem"),
        &certs.root.join("server/key.pem"),
    )
    .unwrap();
    let (connector, name) =
        reverse_mux::tls_connector(&certs.root.join("root/ca.pem"), "relay.test").unwrap();
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public.local_addr().unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut buffer = [0u8; 64];
        let size = stream.read(&mut buffer).await.unwrap();
        stream.write_all(&buffer[..size]).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let server = tokio::spawn(reverse_mux::serve_mux_public_tls(
        control,
        public,
        "public-tls-token".into(),
        acceptor,
        8,
        300,
        vec![],
    ));
    let client = tokio::spawn(reverse_mux::client_mux(
        control_addr,
        target_addr.to_string(),
        "public-tls-token".into(),
    ));
    let tcp = TcpStream::connect(public_addr).await.unwrap();
    let mut exposed = connector.connect(name, tcp).await.unwrap();
    exposed.write_all(b"public").await.unwrap();
    let mut reply = [0u8; 6];
    timeout(Duration::from_secs(3), exposed.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"public");
    timeout(Duration::from_secs(3), echo)
        .await
        .unwrap()
        .unwrap();
    server.abort();
    client.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn public_cidr_allowlist_closes_denied_sources() {
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public.local_addr().unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let server = tokio::spawn(reverse_mux::serve_mux_with_options(
        control,
        public,
        "cidr-token".into(),
        8,
        300,
        vec!["10.0.0.0/8".parse().unwrap()],
    ));
    let client = tokio::spawn(reverse_mux::client_mux(
        control_addr,
        target_addr.to_string(),
        "cidr-token".into(),
    ));
    let mut exposed = timeout(Duration::from_secs(2), TcpStream::connect(public_addr))
        .await
        .unwrap()
        .unwrap();
    let mut byte = [0u8; 1];
    let read = timeout(Duration::from_secs(2), exposed.read(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0);
    server.abort();
    client.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn half_close_keeps_the_reverse_direction_open() {
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public.local_addr().unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let backend = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await.unwrap();
        stream.write_all(b"response-after-eof:").await.unwrap();
        stream.write_all(&request).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let server = tokio::spawn(reverse_mux::serve_mux(
        control,
        public,
        "half-close-token".into(),
    ));
    let client = tokio::spawn(reverse_mux::client_mux(
        control_addr,
        target_addr.to_string(),
        "half-close-token".into(),
    ));
    let mut exposed = timeout(Duration::from_secs(3), TcpStream::connect(public_addr))
        .await
        .unwrap()
        .unwrap();
    exposed.write_all(b"request-body").await.unwrap();
    exposed.shutdown().await.unwrap();
    let mut reply = Vec::new();
    timeout(Duration::from_secs(3), exposed.read_to_end(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, b"response-after-eof:request-body");
    timeout(Duration::from_secs(3), backend)
        .await
        .unwrap()
        .unwrap();
    server.abort();
    client.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn silent_tls_handshake_does_not_block_the_control_accept() {
    let certs = tls::Certificates::new();
    let acceptor = reverse_mux::tls_acceptor(
        &certs.root.join("server/cert.pem"),
        &certs.root.join("server/key.pem"),
    )
    .unwrap();
    let (_connector, _name) =
        reverse_mux::tls_connector(&certs.root.join("root/ca.pem"), "relay.test").unwrap();
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = tokio::spawn(reverse_mux::serve_mux_tls(
        control,
        public,
        "tls-silent-token".into(),
        acceptor,
        8,
        300,
        vec![],
    ));
    let silent = TcpStream::connect(control_addr).await.unwrap();
    let tcp = TcpStream::connect(control_addr).await.unwrap();
    let (connector, name) =
        reverse_mux::tls_connector(&certs.root.join("root/ca.pem"), "relay.test").unwrap();
    let mut legitimate = connector.connect(name, tcp).await.unwrap();
    legitimate
        .write_all(b"REVERSE-MUX tls-silent-token\n")
        .await
        .unwrap();
    let mut reply = [0u8; 6];
    timeout(Duration::from_secs(2), legitimate.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"READY\n");
    drop(silent);
    server.abort();
}

#[test]
fn mux_metrics_identify_the_tunnel_process() {
    let text = reverse_mux::metrics_text();
    assert!(text.contains("relay_reverse_mux_process_available 1"));
    assert!(text.contains("relay_reverse_mux_bytes{direction=\"public_to_target\"} "));
    assert!(text.contains("relay_reverse_mux_control_limit_rejections_total "));
    assert!(text.contains("relay_reverse_mux_stream_limit_rejections_total "));
    assert!(text.contains("relay_reverse_mux_stream_byte_limit_resets_total "));
    assert!(text.contains("relay_reverse_mux_udp_dropped_total "));
    assert!(text.contains("relay_reverse_mux_udp_rate_limited_total "));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn established_tls_controls_do_not_consume_pending_handshake_slots() {
    let certs = tls::Certificates::new();
    let acceptor = reverse_mux::tls_acceptor(
        &certs.root.join("server/cert.pem"),
        &certs.root.join("server/key.pem"),
    )
    .unwrap();
    let (connector, name) =
        reverse_mux::tls_connector(&certs.root.join("root/ca.pem"), "relay.test").unwrap();
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = tokio::spawn(reverse_mux::serve_mux_tls(
        control,
        public,
        "slots".into(),
        acceptor,
        8,
        30,
        vec![],
    ));
    let mut established = Vec::new();
    for index in 0..80 {
        let mut stream = timeout(Duration::from_secs(2), async {
            connector
                .connect(name.clone(), TcpStream::connect(address).await.unwrap())
                .await
        })
        .await
        .unwrap()
        .unwrap();
        stream.write_all(b"REVERSE-MUX slots\n").await.unwrap();
        let mut ready = [0; 6];
        timeout(Duration::from_secs(2), stream.read_exact(&mut ready))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ready, b"READY\n", "control {index}");
        established.push(stream);
    }
    // All 80 remain open concurrently; the 65th must not depend on closing one.
    assert_eq!(established.len(), 80);
    drop(established);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn pending_authentication_stays_bounded_and_releases_slots_on_failure() {
    let certs = tls::Certificates::new();
    let acceptor = reverse_mux::tls_acceptor(
        &certs.root.join("server/cert.pem"),
        &certs.root.join("server/key.pem"),
    )
    .unwrap();
    let (connector, name) =
        reverse_mux::tls_connector(&certs.root.join("root/ca.pem"), "relay.test").unwrap();
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = tokio::spawn(reverse_mux::serve_mux_tls(
        control,
        public,
        "slots".into(),
        acceptor,
        8,
        30,
        vec![],
    ));
    let mut pending = Vec::new();
    for _ in 0..64 {
        let stream = timeout(Duration::from_secs(2), async {
            connector
                .connect(name.clone(), TcpStream::connect(address).await.unwrap())
                .await
        })
        .await
        .unwrap()
        .unwrap();
        pending.push(stream); // TLS complete, token authentication still pending.
    }
    let rejected = timeout(Duration::from_secs(2), async {
        connector
            .connect(name.clone(), TcpStream::connect(address).await.unwrap())
            .await
    })
    .await
    .unwrap();
    assert!(
        rejected.is_err(),
        "unauthenticated controls must retain the 64-slot bound"
    );
    let mut denied = pending.pop().unwrap();
    denied.write_all(b"REVERSE-MUX wrong\n").await.unwrap();
    let mut response = [0; 5];
    timeout(Duration::from_secs(2), denied.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&response, b"DENY\n");
    drop(denied);
    // A failed authentication returns its permit while all other 63 are pending.
    let mut replacement = timeout(Duration::from_secs(2), async {
        connector
            .connect(name, TcpStream::connect(address).await.unwrap())
            .await
    })
    .await
    .unwrap()
    .unwrap();
    replacement.write_all(b"REVERSE-MUX slots\n").await.unwrap();
    let mut ready = [0; 6];
    timeout(Duration::from_secs(2), replacement.read_exact(&mut ready))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&ready, b"READY\n");
    drop(pending);
    drop(replacement);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn healthy_bulk_transfer_and_half_close_keep_all_bytes() {
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public.local_addr().unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let data = vec![0x5a; 8 * 1024 * 1024];
    let expected = data.clone();
    let echo = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await.unwrap();
        assert!(
            request == expected,
            "bulk request length: {} expected: {}",
            request.len(),
            expected.len()
        );
        stream.write_all(&request).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let server = tokio::spawn(reverse_mux::serve_mux(control, public, "bulk".into()));
    let client = tokio::spawn(reverse_mux::client_mux(
        control_addr,
        target_addr.to_string(),
        "bulk".into(),
    ));
    timeout(Duration::from_secs(10), async {
        let mut stream = TcpStream::connect(public_addr).await.unwrap();
        stream.write_all(&data).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        assert!(
            response == data,
            "bulk response length: {} expected: {}",
            response.len(),
            data.len()
        );
        echo.await.unwrap();
    })
    .await
    .unwrap();
    client.abort();
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_plain_control_does_not_block_the_accept() {
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = tokio::spawn(reverse_mux::serve_mux(
        control,
        public,
        "plain-silent-token".into(),
    ));
    let silent = TcpStream::connect(control_addr).await.unwrap();
    let mut legitimate = TcpStream::connect(control_addr).await.unwrap();
    legitimate
        .write_all(b"REVERSE-MUX plain-silent-token\n")
        .await
        .unwrap();
    let mut reply = [0u8; 6];
    timeout(Duration::from_secs(2), legitimate.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"READY\n");
    drop(silent);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn silent_public_tls_handshake_does_not_block_neighbors() {
    let certs = tls::Certificates::new();
    let acceptor = reverse_mux::tls_acceptor(
        &certs.root.join("server/cert.pem"),
        &certs.root.join("server/key.pem"),
    )
    .unwrap();
    let (connector, name) =
        reverse_mux::tls_connector(&certs.root.join("root/ca.pem"), "relay.test").unwrap();
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public.local_addr().unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut buffer = [0u8; 64];
        let size = stream.read(&mut buffer).await.unwrap();
        stream.write_all(&buffer[..size]).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let server = tokio::spawn(reverse_mux::serve_mux_public_tls(
        control,
        public,
        "public-silent-token".into(),
        acceptor,
        8,
        300,
        vec![],
    ));
    let client = tokio::spawn(reverse_mux::client_mux(
        control_addr,
        target_addr.to_string(),
        "public-silent-token".into(),
    ));
    let silent = TcpStream::connect(public_addr).await.unwrap();
    let tcp = TcpStream::connect(public_addr).await.unwrap();
    let mut exposed = connector.connect(name, tcp).await.unwrap();
    exposed.write_all(b"neighbor").await.unwrap();
    let mut reply = [0u8; 8];
    timeout(Duration::from_secs(2), exposed.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"neighbor");
    drop(silent);
    timeout(Duration::from_secs(3), echo)
        .await
        .unwrap()
        .unwrap();
    server.abort();
    client.abort();
}

#[test]
fn max_controls_rejects_an_extra_established_control() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    let temp = tempfile::tempdir().unwrap();
    let server = mux_cli::Server::start(temp.path(), "limit-token", &["--max-controls", "1"]);
    let mut first = TcpStream::connect(server.control).unwrap();
    first
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    first.write_all(b"REVERSE-MUX limit-token\n").unwrap();
    let mut ready = [0u8; 6];
    first.read_exact(&mut ready).unwrap();
    assert_eq!(&ready, b"READY\n");
    let mut second = TcpStream::connect(server.control).unwrap();
    second
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    second.write_all(b"REVERSE-MUX limit-token\n").unwrap();
    let mut denied = [0u8; 5];
    second.read_exact(&mut denied).unwrap();
    assert_eq!(&denied, b"DENY\n");
}

#[test]
fn max_total_streams_rejects_a_second_public_stream() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let temp = tempfile::tempdir().unwrap();
    let mut server = mux_cli::Server::start(
        temp.path(),
        "stream-limit-token",
        &["--max-total-streams", "1"],
    );
    let mut client = server.client(temp.path(), target.local_addr().unwrap());
    let mut first = TcpStream::connect(server.public).unwrap();
    let mut backend = server.accept_target(&mut client, &target);
    backend
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    first.write_all(b"one").unwrap();
    let mut received = [0u8; 3];
    backend.read_exact(&mut received).unwrap();
    assert_eq!(&received, b"one");
    let mut second = TcpStream::connect(server.public).unwrap();
    second
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert_eq!(second.read(&mut [0u8; 1]).unwrap(), 0);
}

#[test]
fn max_stream_bytes_resets_only_the_over_limit_stream() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let temp = tempfile::tempdir().unwrap();
    let mut server = mux_cli::Server::start(
        temp.path(),
        "byte-limit-token",
        &["--max-stream-bytes", "1"],
    );
    let mut client = server.client(temp.path(), target.local_addr().unwrap());
    let mut public_stream = TcpStream::connect(server.public).unwrap();
    let mut backend = server.accept_target(&mut client, &target);
    backend
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    public_stream.write_all(b"a").unwrap();
    let mut first = [0u8; 1];
    backend.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"a");
    public_stream.write_all(b"b").unwrap();
    assert_eq!(backend.read(&mut [0u8; 1]).unwrap(), 0);
    public_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let _ = public_stream.read(&mut [0u8; 1]);
    // Resetting one stream must leave the control connection usable.
    let mut neighbor = TcpStream::connect(server.public).unwrap();
    let mut backend = server.accept_target(&mut client, &target);
    backend
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    neighbor.write_all(b"c").unwrap();
    backend.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"c");
}

#[test]
fn readiness_reports_bound_ports_without_reserving_and_releasing_them() {
    let temp = tempfile::tempdir().unwrap();
    let server = mux_cli::Server::start(
        temp.path(),
        "ready-token",
        &[
            "--max-controls",
            "1",
            "--udp-listen",
            "127.0.0.1:0",
            "--metrics-listen",
            "127.0.0.1:0",
        ],
    );
    assert_ne!(server.control.port(), 0);
    assert_ne!(server.public.port(), 0);
    assert_ne!(server.control, server.public);
    assert!(std::net::TcpListener::bind(server.control).is_err());
    assert!(std::net::TcpListener::bind(server.public).is_err());
    let udp: std::net::SocketAddr = server.ready["udp_listen"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(std::net::UdpSocket::bind(udp).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(temp.path().join("ready.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn invalid_startup_never_reports_readiness_or_overwrites_existing_files() {
    let temp = tempfile::tempdir().unwrap();
    let token = temp.path().join("token");
    std::fs::write(&token, "valid-token").unwrap();
    let ready = temp.path().join("ready.json");
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    for (case, control, extra) in [
        ("busy", busy.local_addr().unwrap().to_string(), vec![]),
        (
            "invalid-tls",
            "127.0.0.1:0".into(),
            vec!["--tls-client-ca", "missing-file"],
        ),
        ("existing-file", "127.0.0.1:0".into(), vec![]),
    ] {
        if case == "existing-file" {
            std::fs::write(&ready, "preserve-me").unwrap();
        }
        let mut args = vec![
            "reverse-mux-server".into(),
            "--control-listen".into(),
            control,
            "--public-listen".into(),
            "127.0.0.1:0".into(),
            "--token-file".into(),
            token.display().to_string(),
            "--ready-file".into(),
            ready.display().to_string(),
        ];
        args.extend(extra.into_iter().map(str::to_owned));
        let mut process = mux_cli::Process::spawn(temp.path(), case, &args);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = process.child.try_wait().unwrap() {
                assert!(!status.success());
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "invalid startup hung: {}",
                process.diagnostic()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        if case == "existing-file" {
            assert_eq!(std::fs::read_to_string(&ready).unwrap(), "preserve-me");
        } else {
            assert!(!ready.exists(), "failed startup emitted readiness");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn udp_datagrams_round_trip_through_the_mux() {
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let public_udp_addr = public_udp.local_addr().unwrap();
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        let (size, peer) = target.recv_from(&mut buffer).await.unwrap();
        target.send_to(&buffer[..size], peer).await.unwrap();
    });
    let server = tokio::spawn(reverse_mux::serve_mux_plain_udp(
        control,
        public,
        "udp-mux-token".into(),
        std::sync::Arc::new(public_udp),
        8,
        300,
        vec![],
    ));
    let client = tokio::spawn(reverse_mux::client_mux_udp(
        control_addr,
        "127.0.0.1:9".into(),
        "udp-mux-token".into(),
        Some(target_addr.to_string()),
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    probe.connect(public_udp_addr).await.unwrap();
    probe.send(b"udp-ping").await.unwrap();
    let mut reply = [0u8; 16];
    let size = timeout(Duration::from_secs(3), probe.recv(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply[..size], b"udp-ping");
    timeout(Duration::from_secs(3), echo)
        .await
        .unwrap()
        .unwrap();
    server.abort();
    client.abort();
}

#[test]
fn udp_cli_forwards_a_datagram_to_the_udp_target() {
    use std::net::{
        Shutdown, TcpListener as StdListener, TcpStream as StdStream, UdpSocket as StdUdp,
    };
    use std::process::{Child, Command, Stdio};
    use std::time::Duration as StdDuration;
    struct Process(Child);
    impl Drop for Process {
        fn drop(&mut self) {
            self.0.kill().ok();
            self.0.wait().ok();
        }
    }
    // Retain all reservations until their distinct ports have been selected.
    let control = StdListener::bind("127.0.0.1:0").unwrap();
    let public = StdListener::bind("127.0.0.1:0").unwrap();
    let public_udp = StdUdp::bind("127.0.0.1:0").unwrap();
    let control_port = control.local_addr().unwrap().port();
    let public_port = public.local_addr().unwrap().port();
    let public_udp_port = public_udp.local_addr().unwrap().port();
    let target = StdUdp::bind("127.0.0.1:0").unwrap();
    let target_port = target.local_addr().unwrap().port();
    target
        .set_read_timeout(Some(StdDuration::from_secs(10)))
        .unwrap();
    let temp = tempfile::tempdir().unwrap();
    let token = temp.path().join("token");
    std::fs::write(&token, "udp-cli-token\n").unwrap();
    let server_log = temp.path().join("server.log");
    let client_log = temp.path().join("client.log");
    drop((control, public, public_udp));
    let mut server = Process(
        Command::new(env!("CARGO_BIN_EXE_relay"))
            .args([
                "reverse-mux-server",
                "--control-listen",
                &format!("127.0.0.1:{control_port}"),
                "--public-listen",
                &format!("127.0.0.1:{public_port}"),
                "--udp-listen",
                &format!("127.0.0.1:{public_udp_port}"),
                "--token-file",
                token.to_str().unwrap(),
                "--max-controls",
                "1",
            ])
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&server_log).unwrap())
            .spawn()
            .unwrap(),
    );
    // Start the real client only after the listener exists. Otherwise Linux can
    // assign its outgoing ephemeral port to a not-yet-bound listener port.
    let deadline = std::time::Instant::now() + StdDuration::from_secs(5);
    loop {
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "server exited: {}",
            std::fs::read_to_string(&server_log).unwrap()
        );
        if let Ok(mut probe) = StdStream::connect(("127.0.0.1", control_port)) {
            use std::io::Read;
            probe
                .set_read_timeout(Some(StdDuration::from_secs(3)))
                .unwrap();
            probe.shutdown(Shutdown::Write).unwrap();
            // Let the server observe EOF and release its only control slot.
            let _ = probe.read(&mut [0u8; 1]);
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "server did not listen: {}",
            std::fs::read_to_string(&server_log).unwrap()
        );
        std::thread::sleep(StdDuration::from_millis(20));
    }
    let mut client = Process(
        Command::new(env!("CARGO_BIN_EXE_relay"))
            .args([
                "reverse-mux-client",
                "--server",
                &format!("127.0.0.1:{control_port}"),
                "--target",
                "127.0.0.1:9",
                "--udp-target",
                &format!("127.0.0.1:{target_port}"),
                "--token-file",
                token.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&client_log).unwrap())
            .spawn()
            .unwrap(),
    );
    let probe = StdUdp::bind("127.0.0.1:0").unwrap();
    probe
        .set_read_timeout(Some(StdDuration::from_millis(100)))
        .unwrap();
    let echo = std::thread::spawn(move || {
        let mut buffer = [0u8; 64];
        let (size, peer) = target.recv_from(&mut buffer).unwrap();
        target.send_to(&buffer[..size], peer).unwrap();
    });
    let deadline = std::time::Instant::now() + StdDuration::from_secs(5);
    loop {
        assert!(
            client.0.try_wait().unwrap().is_none(),
            "client exited: {}",
            std::fs::read_to_string(&client_log).unwrap()
        );
        probe
            .send_to(b"udp-cli", ("127.0.0.1", public_udp_port))
            .unwrap();
        let mut reply = [0u8; 16];
        if let Ok((size, _)) = probe.recv_from(&mut reply) {
            assert_eq!(&reply[..size], b"udp-cli");
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "UDP CLI timed out: {} / {}",
            std::fs::read_to_string(&server_log).unwrap(),
            std::fs::read_to_string(&client_log).unwrap()
        );
    }
    echo.join().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn public_tls_mtls_requires_a_client_identity() {
    let certs = tls::Certificates::new();
    let acceptor = reverse_mux::tls_acceptor_with_client_ca(
        &certs.root.join("server/cert.pem"),
        &certs.root.join("server/key.pem"),
        &certs.root.join("root/ca.pem"),
    )
    .unwrap();
    let (connector, name) =
        reverse_mux::tls_connector(&certs.root.join("root/ca.pem"), "relay.test").unwrap();
    let (identity, identity_name) = reverse_mux::tls_connector_with_identity(
        &certs.root.join("root/ca.pem"),
        "relay.test",
        &certs.root.join("client/cert.pem"),
        &certs.root.join("client/key.pem"),
    )
    .unwrap();
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public.local_addr().unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut buffer = [0u8; 64];
        let size = stream.read(&mut buffer).await.unwrap();
        stream.write_all(&buffer[..size]).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let server = tokio::spawn(reverse_mux::serve_mux_public_tls(
        control,
        public,
        "public-mtls-token".into(),
        acceptor,
        8,
        300,
        vec![],
    ));
    let client = tokio::spawn(reverse_mux::client_mux(
        control_addr,
        target_addr.to_string(),
        "public-mtls-token".into(),
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let tcp = TcpStream::connect(public_addr).await.unwrap();
    if let Ok(mut unauthenticated) = connector.connect(name, tcp).await {
        let _ = unauthenticated.write_all(b"no-identity").await;
        let mut byte = [0u8; 1];
        let result = timeout(Duration::from_secs(1), unauthenticated.read(&mut byte)).await;
        assert!(result.is_err() || matches!(result, Ok(Err(_))) || matches!(result, Ok(Ok(0))));
    }
    let tcp = TcpStream::connect(public_addr).await.unwrap();
    let mut exposed = identity.connect(identity_name, tcp).await.unwrap();
    exposed.write_all(b"mtls").await.unwrap();
    let mut reply = [0u8; 4];
    timeout(Duration::from_secs(2), exposed.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"mtls");
    timeout(Duration::from_secs(2), echo)
        .await
        .unwrap()
        .unwrap();
    server.abort();
    client.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn udp_socks5_mode_reaches_two_targets() {
    use relay_platform::shadowsocks::Destination;
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let public_udp_addr = public_udp.local_addr().unwrap();
    let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first_addr = first.local_addr().unwrap();
    let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second_addr = second.local_addr().unwrap();
    let one = tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        let (size, peer) = first.recv_from(&mut buffer).await.unwrap();
        first.send_to(&buffer[..size], peer).await.unwrap();
    });
    let two = tokio::spawn(async move {
        let mut buffer = [0u8; 64];
        let (size, peer) = second.recv_from(&mut buffer).await.unwrap();
        second.send_to(&buffer[..size], peer).await.unwrap();
    });
    let server = tokio::spawn(reverse_mux::serve_mux_plain_udp(
        control,
        public,
        "udp-socks-token".into(),
        std::sync::Arc::new(public_udp),
        8,
        300,
        vec![],
    ));
    // TEST-ONLY relaxed gate: the two targets are loopback echoes, which Q6
    // refuses in production for every policy.
    let client = tokio::spawn(reverse_mux::client_mux_udp_socks5_with_allowlist_gated(
        control_addr,
        "127.0.0.1:9".into(),
        "udp-socks-token".into(),
        true,
        vec![],
        common::loopback_gate(),
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    probe.connect(public_udp_addr).await.unwrap();
    for (target, payload) in [
        (first_addr, b"one".as_slice()),
        (second_addr, b"two".as_slice()),
    ] {
        let request =
            relay_platform::socks5::encode_udp_datagram(&Destination::Ip(target), payload);
        probe.send(&request).await.unwrap();
        let mut reply = [0u8; 128];
        let size = timeout(Duration::from_secs(3), probe.recv(&mut reply))
            .await
            .unwrap()
            .unwrap();
        let parsed = relay_platform::socks5::parse_udp_datagram(&reply[..size]).unwrap();
        assert_eq!(parsed.destination, Destination::Ip(target));
        assert_eq!(parsed.payload, payload);
    }
    timeout(Duration::from_secs(3), one).await.unwrap().unwrap();
    timeout(Duration::from_secs(3), two).await.unwrap().unwrap();
    server.abort();
    client.abort();
}

/// Q6 on the production command's UDP SOCKS5 client (no injected gate): with
/// private destinations allowed and loopback on the allowlist, a loopback
/// target, plain or IPv4-mapped, still receives nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn the_production_udp_socks5_client_refuses_loopback() {
    use relay_platform::shadowsocks::Destination;
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let public_udp_addr = public_udp.local_addr().unwrap();
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let server = tokio::spawn(reverse_mux::serve_mux_plain_udp(
        control,
        public,
        "udp-q6-token".into(),
        std::sync::Arc::new(public_udp),
        8,
        300,
        vec![],
    ));
    let client = tokio::spawn(reverse_mux::client_mux_udp_socks5_with_allowlist(
        control_addr,
        "127.0.0.1:9".into(),
        "udp-q6-token".into(),
        true,
        vec![
            "127.0.0.0/8".parse::<ipnet::IpNet>().unwrap(),
            "::ffff:127.0.0.0/104".parse::<ipnet::IpNet>().unwrap(),
        ],
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    probe.connect(public_udp_addr).await.unwrap();
    let mapped = std::net::SocketAddr::new("::ffff:127.0.0.1".parse().unwrap(), target_addr.port());
    for destination in [target_addr, mapped] {
        let request =
            relay_platform::socks5::encode_udp_datagram(&Destination::Ip(destination), b"q6");
        probe.send(&request).await.unwrap();
    }
    let mut buffer = [0u8; 16];
    assert!(
        timeout(Duration::from_millis(500), target.recv_from(&mut buffer))
            .await
            .is_err()
    );
    server.abort();
    client.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn udp_socks5_default_rejects_private_targets() {
    use relay_platform::shadowsocks::Destination;
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let public_udp_addr = public_udp.local_addr().unwrap();
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let server = tokio::spawn(reverse_mux::serve_mux_plain_udp(
        control,
        public,
        "udp-private-token".into(),
        std::sync::Arc::new(public_udp),
        8,
        300,
        vec![],
    ));
    // Private destinations off (the CLI default). Under Q6 a loopback target
    // is refused for any policy, so with the production gate this test would
    // pass even if the switch were ignored. The TEST-ONLY relaxed gate admits
    // a literal loopback address as private, so the switch alone refuses it:
    // without the switch check the datagram is delivered and the test fails.
    let client = tokio::spawn(reverse_mux::client_mux_udp_socks5_with_allowlist_gated(
        control_addr,
        "127.0.0.1:9".into(),
        "udp-private-token".into(),
        false,
        vec![],
        common::loopback_gate(),
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    probe.connect(public_udp_addr).await.unwrap();
    let request =
        relay_platform::socks5::encode_udp_datagram(&Destination::Ip(target_addr), b"blocked");
    probe.send(&request).await.unwrap();
    let mut buffer = [0u8; 16];
    assert!(
        timeout(Duration::from_millis(500), target.recv_from(&mut buffer))
            .await
            .is_err()
    );
    server.abort();
    client.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn udp_socks5_allowlist_rejects_an_unlisted_target() {
    use relay_platform::shadowsocks::Destination;
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let public_udp_addr = public_udp.local_addr().unwrap();
    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let server = tokio::spawn(reverse_mux::serve_mux_plain_udp(
        control,
        public,
        "udp-allow-token".into(),
        std::sync::Arc::new(public_udp),
        8,
        300,
        vec![],
    ));
    // Private destinations on, but the target is not on the allowlist. Under
    // Q6 a loopback target is refused for any policy; the TEST-ONLY relaxed
    // gate admits it as private, so only the allowlist refuses it: without the
    // allowlist check the datagram is delivered and the test fails.
    let client = tokio::spawn(reverse_mux::client_mux_udp_socks5_with_allowlist_gated(
        control_addr,
        "127.0.0.1:9".into(),
        "udp-allow-token".into(),
        true,
        vec!["192.0.2.0/24".parse::<ipnet::IpNet>().unwrap()],
        common::loopback_gate(),
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    probe.connect(public_udp_addr).await.unwrap();
    let request =
        relay_platform::socks5::encode_udp_datagram(&Destination::Ip(target_addr), b"blocked");
    probe.send(&request).await.unwrap();
    let mut buffer = [0u8; 16];
    assert!(
        timeout(Duration::from_millis(500), target.recv_from(&mut buffer))
            .await
            .is_err()
    );
    server.abort();
    client.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn udp_target_setup_failure_releases_capacity_for_tcp() {
    let control = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let public = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public.local_addr().unwrap();
    let udp = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let udp_addr = udp.local_addr().unwrap();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        let mut bytes = [0u8; 2];
        stream.read_exact(&mut bytes).await.unwrap();
        stream.write_all(&bytes).await.unwrap();
    });
    let server = tokio::spawn(reverse_mux::serve_mux_plain_udp(
        control,
        public,
        "setup-failure".into(),
        udp,
        1,
        60,
        vec![],
    ));
    let client = tokio::spawn(reverse_mux::client_mux_udp(
        control_addr,
        target_addr.to_string(),
        "setup-failure".into(),
        Some("invalid socket address".into()),
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = reverse_mux::stats().total_streams;
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    probe.send_to(b"failed-setup", udp_addr).await.unwrap();
    timeout(Duration::from_secs(1), async {
        loop {
            let stats = reverse_mux::stats();
            if stats.total_streams > before && stats.active_streams == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut tcp = TcpStream::connect(public_addr).await.unwrap();
    tcp.write_all(b"ok").await.unwrap();
    let mut reply = [0u8; 2];
    timeout(Duration::from_secs(1), tcp.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"ok");
    echo.await.unwrap();
    server.abort();
    client.abort();
}
