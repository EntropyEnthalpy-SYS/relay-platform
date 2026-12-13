//! Managed SSH inbounds through a real engine, with russh's own client.
mod common;
use common::*;
use relay_platform::{
    connections::{Block, Cursor, Session},
    engine::Engine,
    model::*,
    ssh,
    store::Store,
};
use russh::client::{self, Handle};
use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg, key::safe_rng, ssh_key};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant, sleep, timeout},
};

const SSH_PASSWORD: &str = "a long ssh-only password";
const WAIT: Duration = Duration::from_secs(10);

struct Client;
impl client::Handler for Client {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

fn private_key() -> PrivateKey {
    PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap()
}
fn host_key() -> String {
    private_key()
        .to_openssh(ssh_key::LineEnding::LF)
        .unwrap()
        .to_string()
}
fn login(name: &str, key: &PrivateKey) -> ssh::User {
    ssh::User {
        login: name.into(),
        user_id: "u1".into(),
        enabled: true,
        authorized_keys: vec![key.public_key().to_openssh().unwrap()],
        password: Some(SSH_PASSWORD.into()),
    }
}
/// An SSH rule that lets `alice` (with `key` or the password) in.
fn ssh_rule(key: &PrivateKey) -> Rule {
    let mut rule = rule(free_address(), Protocol::Tcp);
    rule.id = "ssh".into();
    rule.targets.clear();
    rule.inbound_ssh = Some(ssh::ServerConfig {
        host_key: host_key(),
        users: vec![login("alice", key)],
        allow_private_destinations: true,
        max_concurrent_channels: 16,
        max_unauthenticated: 256,
        handshake_timeout_secs: 60,
    });
    rule
}
fn store() -> (tempfile::TempDir, Store) {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("agent.db")).unwrap();
    (temp, store)
}
async fn connect(address: SocketAddr) -> Handle<Client> {
    timeout(
        WAIT,
        client::connect(Arc::new(client::Config::default()), address, Client),
    )
    .await
    .unwrap()
    .unwrap()
}
async fn signed_in(address: SocketAddr, key: &PrivateKey) -> Handle<Client> {
    let mut handle = connect(address).await;
    let result = timeout(
        WAIT,
        handle.authenticate_publickey(
            "alice",
            PrivateKeyWithHashAlg::new(Arc::new(key.clone()), None),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(result.success(), "{result:?}");
    handle
}
async fn signed_in_from(source: [u8; 4], address: SocketAddr, key: &PrivateKey) -> Handle<Client> {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::from((source, 0))).unwrap();
    let stream = socket.connect(address).await.unwrap();
    let mut handle = timeout(
        WAIT,
        client::connect_stream(Arc::new(client::Config::default()), stream, Client),
    )
    .await
    .unwrap()
    .unwrap();
    let signed = handle
        .authenticate_publickey(
            "alice",
            PrivateKeyWithHashAlg::new(Arc::new(key.clone()), None),
        )
        .await
        .unwrap();
    assert!(signed.success());
    handle
}
async fn echo_server() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut read, mut write) = socket.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    (address, accepted)
}
/// Sends `size` bytes through `stream` and reads them back.
async fn round_trip<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    size: usize,
) {
    let (mut read, mut write) = tokio::io::split(stream);
    let payload: Vec<u8> = (0..size).map(|n| (n % 251) as u8).collect();
    let expected = payload.clone();
    let writer = tokio::spawn(async move {
        write.write_all(&payload).await.unwrap();
        write
    });
    let mut received = vec![0u8; size];
    timeout(WAIT, read.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert!(received == expected, "the echo differs");
    drop(writer.await.unwrap());
}
fn report(engine: &Engine, rule: &str) -> (String, Vec<Session>, Vec<Block>) {
    let report = engine.connection_report(&[rule.to_owned()], &Cursor::default(), Some(vec![]));
    let sessions = report
        .snapshots
        .into_iter()
        .next()
        .map(|s| s.sessions)
        .unwrap_or_default();
    let blocks = report.blocks.map(|batch| batch.entries).unwrap_or_default();
    (report.instance, sessions, blocks)
}
/// Waits until `rule` has a block with `reason` whose detail has `detail`.
async fn block(engine: &Engine, rule: &str, reason: &str, detail: &str) -> Block {
    let deadline = Instant::now() + WAIT;
    loop {
        let (_, _, blocks) = report(engine, rule);
        if let Some(found) = blocks
            .into_iter()
            .find(|b| b.reason == reason && b.detail.contains(detail))
        {
            return found;
        }
        assert!(
            Instant::now() < deadline,
            "no {reason} block with {detail:?}: {:?}",
            report(engine, rule).2
        );
        sleep(Duration::from_millis(20)).await;
    }
}
/// Waits until `handle`'s connection is gone.
async fn closed(handle: &Handle<Client>) {
    let deadline = Instant::now() + WAIT;
    while !handle.is_closed() {
        assert!(Instant::now() < deadline, "the SSH connection stayed open");
        sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
#[ignore = "needs Python with scripts/requirements-interop.txt"]
async fn library_rejects_unknown_agent_and_forwarded_streamlocal_channels_and_unknown_global_requests()
 {
    let (_temp, db) = store();
    let engine = loopback_engine(db);
    let rule = ssh_rule(&private_key());
    let port = rule.listen.port();
    engine.apply(config(rule)).await.unwrap();
    let mut child = tokio::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../scripts/check_ssh_rejections.py"
        ))
        .arg(port.to_string())
        .stdin(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(SSH_PASSWORD.as_bytes())
        .await
        .unwrap();
    assert!(
        timeout(WAIT, child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    assert!(report(&engine, "ssh").2.is_empty());
    engine.shutdown().await.unwrap();
}

#[test]
fn managed_keys_are_stable_private_and_only_delivered_to_capable_agents() {
    use relay_platform::topology::{ConfigBatch, ConfigUpdate};
    let (temp, db) = store();
    let admin = db.bootstrap(SSH_PASSWORD).unwrap();
    let user = db
        .create_user(
            &admin,
            "default",
            "alice",
            SSH_PASSWORD,
            relay_platform::store::Role::Viewer,
        )
        .unwrap();
    let (node, _) = db.create_node(&admin, "default", "edge").unwrap();
    let id = &node.id;
    let mut rule = ssh_rule(&private_key());
    let ssh = rule.inbound_ssh.as_mut().unwrap();
    ssh.host_key.clear();
    ssh.users[0].user_id.clone_from(&user.id);
    let publish = |revision, r: Rule| db.set_config(&admin, id, revision, vec![r]);
    let key = format!("ssh_host_key:{id}:ssh");
    let reconcile = || {
        db.reconcile(
            id,
            ReconcileRequest {
                lease: None,
                ledger_id: None,
                after: None,
                expected_revision: None,
            },
        )
        .unwrap()
    };
    let ledger_id = reconcile().ledger_id;
    let sync = |supports: bool| {
        db.sync(
            id,
            SyncRequest {
                logs: None,
                lease: None,
                budget: None,
                ledger_id: ledger_id.clone(),
                need_config: true,
                applied_revision: 0,
                apply_error: None,
                usage: vec![],
                stats: EngineStats {
                    ssh_inbound: supports.then(Default::default),
                    ..Default::default()
                },
            },
        )
        .unwrap()
        .config
    };
    assert!(publish(0, rule.clone()).is_err());
    sync(false);
    assert!(publish(0, rule.clone()).is_err());
    sync(true);
    let batch = ConfigBatch {
        updates: vec![ConfigUpdate {
            node_id: id.clone(),
            expected_revision: 0,
            rules: vec![rule.clone()],
            rate_bytes_per_sec: None,
            rate_limits: None,
        }],
    };
    db.preview_configs(&admin, batch).unwrap();
    assert!(db.metadata(&key).unwrap().is_none());
    let mut forged = rule.clone();
    forged.inbound_ssh.as_mut().unwrap().host_key = host_key();
    assert!(publish(0, forged).is_err());
    let saved = publish(0, rule.clone()).unwrap();
    assert!(
        saved.rules[0]
            .inbound_ssh
            .as_ref()
            .unwrap()
            .host_key
            .is_empty()
    );
    let delivered = sync(true).unwrap();
    let bytes = |config: &NodeConfig| serde_json::to_vec(config).unwrap();
    assert!(bytes(&delivered) == bytes(&reconcile().config.unwrap()));
    let private = &delivered.rules[0].inbound_ssh.as_ref().unwrap().host_key;
    let public = ssh::host_key(private)
        .unwrap()
        .public_key()
        .to_openssh()
        .unwrap();
    let view = db.ssh_host(&admin, id, "ssh", false).unwrap();
    assert_eq!(view["public_key"], public);
    assert!(!view.to_string().contains("PRIVATE KEY"));
    assert!(bytes(&db.config(&admin, id, None).unwrap()) == bytes(&saved));
    assert!(sync(false).is_none());
    assert!(db.delete_user(&admin, &user.id).is_err());
    db.set_user_disabled(&admin, &user.id, true).unwrap();
    assert!(
        !sync(true).unwrap().rules[0]
            .inbound_ssh
            .as_ref()
            .unwrap()
            .users[0]
            .enabled
    );
    db.set_user_disabled(&admin, &user.id, false).unwrap();
    assert_eq!(view, db.ssh_host(&admin, id, "ssh", false).unwrap());
    assert!(db.ssh_host(&user, id, "ssh", true).is_err());
    let rotated = db.ssh_host(&admin, id, "ssh", true).unwrap();
    assert_eq!(rotated["generation"], 2);
    assert_ne!(rotated["fingerprint"], view["fingerprint"]);
    let config = sync(true).unwrap();
    assert_eq!(config.revision, 4);
    assert_ne!(
        &config.rules[0].inbound_ssh.as_ref().unwrap().host_key,
        private
    );
    let conn = rusqlite::Connection::open(temp.path().join("agent.db")).unwrap();
    assert!(db.rule_notices(&user, id).unwrap().is_empty());
    assert_eq!(
        conn.execute("DELETE FROM metadata WHERE key=?1", [&key])
            .unwrap(),
        1
    );
    assert!(sync(true).is_none());
    let missing = || {
        db.diagnostic_report(&admin)
            .unwrap()
            .to_string()
            .contains("ssh_host_key_missing")
    };
    assert!(missing());
    assert_eq!(
        serde_json::to_value(db.rule_notices(&user, id).unwrap()).unwrap(),
        serde_json::json!([{"rule_id":"ssh","kind":"ssh_host_key_missing","facts":{}}])
    );
    let err = db
        .reconcile(
            id,
            ReconcileRequest {
                lease: None,
                ledger_id: None,
                after: None,
                expected_revision: None,
            },
        )
        .unwrap_err();
    assert!(err.to_string().contains("missing SSH host key"));
    assert!(sync(false).is_none());
    publish(4, rule).unwrap();
    assert!(!missing());
    assert!(db.rule_notices(&user, id).unwrap().is_empty());
    assert_ne!(
        rotated["fingerprint"],
        db.ssh_host(&admin, id, "ssh", false).unwrap()["fingerprint"]
    );
    assert_eq!(sync(true).unwrap().revision, 5);
    db.set_config(&admin, id, 5, vec![]).unwrap();
    assert!(db.metadata(&key).unwrap().is_none());
}

#[tokio::test]
async fn node_limits_span_rules_and_idle_holders_keep_their_slots() {
    let (echo, _) = echo_server().await;
    let key = private_key();
    let mut a = ssh_rule(&key);
    a.max_connections = 512;
    // The first channels must outlive all 128 key exchanges on slow builders.
    a.idle_timeout_secs = 300;
    let mut b = ssh_rule(&key);
    b.id = "other".into();
    b.max_connections = 512;
    b.idle_timeout_secs = 300;
    let (left, right) = (a.listen, b.listen);
    let mut spec = config(a);
    spec.rules.push(b);
    let (_temp, db) = store();
    let engine = loopback_engine(db);
    engine.apply(spec).await.unwrap();
    let mut pending = vec![];
    for i in 0..16 {
        let mut socket = TcpStream::connect(if i % 2 == 0 { left } else { right })
            .await
            .unwrap();
        let mut banner = [0; 4];
        timeout(WAIT, socket.read_exact(&mut banner))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&banner, b"SSH-");
        pending.push(socket);
    }
    let extra = TcpStream::connect(right).await.unwrap();
    block(&engine, "other", "connection_limit", "16 per source").await;
    drop((extra, pending));
    let open = async |client: &Handle<Client>| {
        client
            .channel_open_direct_tcpip("127.0.0.1", echo.port().into(), "127.0.0.1", 1)
            .await
    };
    let mut clients = vec![];
    let mut channels = vec![];
    for i in 0..128 {
        let client = signed_in(if i % 2 == 0 { left } else { right }, &key).await;
        for _ in 0..4 {
            channels.push(open(&client).await.unwrap());
        }
        clients.push(client);
    }
    let next = signed_in(right, &key).await;
    assert!(matches!(
        open(&next).await,
        Err(russh::Error::ChannelOpenFailure(
            russh::ChannelOpenFailure::ResourceShortage
        ))
    ));
    block(&engine, "other", "connection_limit", "channel limit 512").await;
    for ch in channels.drain(508..) {
        round_trip(ch.into_stream(), 71).await;
    }
    timeout(WAIT, async {
        // An existing holder can open again once a channel slot is free.
        // The session list counts connections, not their individual channels.
        loop {
            if let Ok(channel) = open(&clients[0]).await {
                channels.push(channel);
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(open(&next).await.is_err());
    block(&engine, "other", "connection_limit", "connection limit 128").await;
    clients
        .pop()
        .unwrap()
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await
        .unwrap();
    timeout(WAIT, async {
        loop {
            if let Ok(channel) = open(&next).await {
                break channel;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    drop((clients, channels, next));
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn channel_and_rule_limits_are_independent_and_release_after_close() {
    let (echo, _) = echo_server().await;
    let key = private_key();
    let mut rule = ssh_rule(&key);
    rule.max_connections = 3;
    rule.inbound_ssh.as_mut().unwrap().max_concurrent_channels = 2;
    let listen = rule.listen;
    let (_temp, db) = store();
    let engine = loopback_engine(db);
    engine.apply(config(rule)).await.unwrap();
    let a = signed_in(listen, &key).await;
    let b = signed_in(listen, &key).await;
    let open = async |client: &Handle<Client>| {
        client
            .channel_open_direct_tcpip("127.0.0.1", echo.port().into(), "127.0.0.1", 1)
            .await
    };
    let first = open(&a).await.unwrap();
    let second = open(&a).await.unwrap();
    assert!(matches!(
        open(&a).await,
        Err(russh::Error::ChannelOpenFailure(
            russh::ChannelOpenFailure::ResourceShortage
        ))
    ));
    let other = open(&b).await.unwrap();
    assert!(matches!(
        open(&b).await,
        Err(russh::Error::ChannelOpenFailure(
            russh::ChannelOpenFailure::ResourceShortage
        ))
    ));
    block(&engine, "ssh", "connection_limit", "channel limit 2").await;
    block(
        &engine,
        "ssh",
        "connection_limit",
        "channel limit 3 for the rule",
    )
    .await;
    round_trip(first.into_stream(), 317).await;
    timeout(WAIT, async {
        loop {
            if let Ok(channel) = open(&b).await {
                break channel;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    drop((second, other, a, b));
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn an_exhausted_quota_refuses_new_channels_before_dialling() {
    let (echo, accepted) = echo_server().await;
    let key = private_key();
    let mut rule = ssh_rule(&key);
    rule.quota_bytes = Some(210);
    let listen = rule.listen;
    let (_temp, db) = store();
    let engine = loopback_engine(db.clone());
    engine.apply(config(rule)).await.unwrap();
    let client = signed_in(listen, &key).await;
    let open = || client.channel_open_direct_tcpip("127.0.0.1", echo.port().into(), "127.0.0.1", 1);
    for size in [31, 74] {
        round_trip(open().await.unwrap().into_stream(), size).await;
    }
    assert!(open().await.is_err());
    block(&engine, "ssh", "quota", "exhausted").await;
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    engine.shutdown().await.unwrap();
    let usage = db.agent_usage(false).unwrap();
    assert_eq!((usage[0].upload_bytes, usage[0].download_bytes), (105, 105));
}

#[tokio::test]
async fn a_client_forwards_through_direct_tcpip_with_a_key_or_a_password() {
    let (echo, _) = echo_server().await;
    let key = private_key();
    let rule = ssh_rule(&key);
    let listen = rule.listen;
    let (_temp, store) = store();
    let engine = loopback_engine(store);
    engine.apply(config(rule)).await.unwrap();

    let handle = signed_in(listen, &key).await;
    let channel = handle
        .channel_open_direct_tcpip(echo.ip().to_string(), echo.port().into(), "127.0.0.1", 1)
        .await
        .unwrap();
    let size = 3 * 1024 * 1024 + 17;
    round_trip(channel.into_stream(), size).await;
    let (_, sessions, _) = report(&engine, "ssh");
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    assert_eq!(sessions[0].protocol, "ssh");
    assert_eq!(sessions[0].destination, echo.to_string());
    let deadline = Instant::now() + WAIT;
    loop {
        let stats = engine.stats();
        let (_, sessions, _) = report(&engine, "ssh");
        if stats.forwarded_upload_bytes == size as u64
            && stats.forwarded_download_bytes == size as u64
            && sessions[0].upload_bytes == size as u64
            && sessions[0].download_bytes == size as u64
        {
            break;
        }
        assert!(Instant::now() < deadline, "metered {stats:?} {sessions:?}");
        sleep(Duration::from_millis(20)).await;
    }

    let mut by_password = connect(listen).await;
    assert!(
        by_password
            .authenticate_password("alice", SSH_PASSWORD)
            .await
            .unwrap()
            .success()
    );
    let channel = by_password
        .channel_open_direct_tcpip("localhost", echo.port().into(), "127.0.0.1", 1)
        .await
        .unwrap();
    round_trip(channel.into_stream(), 1000).await;
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn everything_but_direct_tcpip_is_refused_and_recorded() {
    let key = private_key();
    let rule = ssh_rule(&key);
    let listen = rule.listen;
    let (_temp, store) = store();
    let engine = loopback_engine(store);
    engine.apply(config(rule)).await.unwrap();
    // Each from its own source address: records of one source and reason
    // within a minute are one record with the first one's detail.
    let key = &key;
    let from = |n: u8| signed_in_from([127, 0, 0, n], listen, key);
    assert!(from(11).await.channel_open_session().await.is_err());
    assert!(
        from(12)
            .await
            .channel_open_direct_streamlocal("/run/docker.sock")
            .await
            .is_err()
    );
    assert!(from(13).await.tcpip_forward("0.0.0.0", 0).await.is_err());
    assert!(
        from(14)
            .await
            .streamlocal_forward("/tmp/forward.sock")
            .await
            .is_err()
    );
    for (n, detail) in [
        (11, "SSH session channel refused"),
        (12, "SSH direct-streamlocal channel refused"),
        (13, "SSH tcpip-forward request refused"),
        (14, "SSH streamlocal-forward request refused"),
    ] {
        let found = block(&engine, "ssh", "handshake_failed", detail).await;
        assert_eq!(
            (found.protocol.as_str(), found.source, found.count),
            ("ssh", std::net::IpAddr::from([127, 0, 0, n]), 1)
        );
    }
    // Requests on a forwarding channel: only its data is relayed.
    let (echo, _) = echo_server().await;
    let handle = from(15).await;
    let mut channel = handle
        .channel_open_direct_tcpip(echo.ip().to_string(), echo.port().into(), "127.0.0.1", 1)
        .await
        .unwrap();
    channel.exec(true, "id").await.unwrap();
    let answer = timeout(WAIT, async {
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Failure) => return true,
                Some(russh::ChannelMsg::Success) | None => return false,
                Some(_) => {}
            }
        }
    })
    .await
    .unwrap();
    assert!(answer, "the exec request was not refused");
    block(
        &engine,
        "ssh",
        "handshake_failed",
        "SSH exec request refused",
    )
    .await;
    // A refused request leaves the connection usable for what it is for.
    let handle = from(13).await;
    assert!(handle.tcpip_forward("0.0.0.0", 0).await.is_err());
    let channel = handle
        .channel_open_direct_tcpip(echo.ip().to_string(), echo.port().into(), "127.0.0.1", 1)
        .await
        .unwrap();
    round_trip(channel.into_stream(), 10).await;
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn refused_sign_ins_are_recorded_and_disabled_logins_stay_out() {
    let key = private_key();
    let mut rule = ssh_rule(&key);
    let mut bob = login("bob", &private_key());
    bob.enabled = false;
    rule.inbound_ssh.as_mut().unwrap().users.push(bob);
    let listen = rule.listen;
    let (_temp, store) = store();
    let engine = loopback_engine(store);
    engine.apply(config(rule)).await.unwrap();

    let mut handle = connect(listen).await;
    for (user, password) in [
        ("alice", "a long but wrong password"),
        ("bob", SSH_PASSWORD),
        ("carol", SSH_PASSWORD),
    ] {
        assert!(
            !handle
                .authenticate_password(user, password)
                .await
                .unwrap()
                .success()
        );
    }
    let stranger = PrivateKeyWithHashAlg::new(Arc::new(private_key()), None);
    assert!(
        !handle
            .authenticate_publickey("alice", stranger)
            .await
            .unwrap()
            .success()
    );
    drop(handle);
    block(
        &engine,
        "ssh",
        "auth_failed",
        "SSH authentication refused 4 time(s)",
    )
    .await;
    engine.shutdown().await.unwrap();
}

/// As OpenSSH's MaxAuthTries: six refused attempts are answered, the
/// seventh ends the connection.
#[tokio::test]
async fn the_seventh_sign_in_attempt_ends_the_connection() {
    let key = private_key();
    let rule = ssh_rule(&key);
    let listen = rule.listen;
    let (_temp, store) = store();
    let engine = loopback_engine(store);
    engine.apply(config(rule)).await.unwrap();
    let mut handle = connect(listen).await;
    for attempt in 1..=6 {
        let result = handle
            .authenticate_password("alice", "a long but wrong password")
            .await
            .unwrap();
        assert!(
            !result.success() && !handle.is_closed(),
            "attempt {attempt}"
        );
    }
    let _ = handle
        .authenticate_password("alice", "a long but wrong password")
        .await;
    closed(&handle).await;
    block(
        &engine,
        "ssh",
        "auth_failed",
        "SSH authentication refused 6 time(s)",
    )
    .await;
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_refused_source_is_closed_before_the_server_sends_a_byte() {
    let key = private_key();
    let mut rule = ssh_rule(&key);
    rule.deny_sources = vec!["127.0.0.0/8".parse().unwrap()];
    let listen = rule.listen;
    let (_temp, store) = store();
    let engine = loopback_engine(store);
    engine.apply(config(rule)).await.unwrap();
    let mut socket = TcpStream::connect(listen).await.unwrap();
    let mut buffer = [0u8; 64];
    let read = timeout(WAIT, socket.read(&mut buffer)).await.unwrap();
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?} {buffer:?}");
    block(&engine, "ssh", "source_denied", "").await;
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn a_client_that_does_not_sign_in_in_time_is_closed() {
    let key = private_key();
    let mut rule = ssh_rule(&key);
    rule.inbound_ssh.as_mut().unwrap().handshake_timeout_secs = 5;
    let listen = rule.listen;
    let (_temp, store) = store();
    let engine = loopback_engine(store);
    engine.apply(config(rule)).await.unwrap();
    // Silent after connecting, and silent after the key exchange.
    let mut silent = TcpStream::connect(listen).await.unwrap();
    let handle = connect(listen).await;
    let started = Instant::now();
    let mut buffer = vec![0u8; 4096];
    loop {
        match timeout(WAIT, silent.read(&mut buffer)).await.unwrap() {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    closed(&handle).await;
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_secs(4) && waited < Duration::from_secs(8),
        "{waited:?}"
    );
    let found = block(
        &engine,
        "ssh",
        "handshake_failed",
        "did not complete within 5 s",
    )
    .await;
    assert_eq!(found.count, 2);
    engine.shutdown().await.unwrap();
}

/// The identification line, then the server's KEXINIT, as a client reads
/// them before it says anything but its own identification.
#[tokio::test]
async fn the_server_offers_only_the_chosen_algorithms() {
    let key = private_key();
    let rule = ssh_rule(&key);
    let listen = rule.listen;
    let (_temp, store) = store();
    let engine = loopback_engine(store);
    engine.apply(config(rule)).await.unwrap();
    let mut socket = TcpStream::connect(listen).await.unwrap();
    socket.write_all(b"SSH-2.0-probe\r\n").await.unwrap();
    let mut line = vec![];
    while !line.ends_with(b"\r\n") {
        let mut byte = [0u8; 1];
        timeout(WAIT, socket.read_exact(&mut byte))
            .await
            .unwrap()
            .unwrap();
        line.push(byte[0]);
    }
    let line = String::from_utf8(line).unwrap();
    let software = line.trim_end().strip_prefix("SSH-2.0-").unwrap();
    // OpenSSH does not re-key with `Sun_SSH_1.0*` servers (compat.c,
    // SSH_BUG_NOREKEY); this server leaves re-keying to its clients.
    assert!(!software.starts_with("Sun_SSH_1.0"), "{line}");
    let mut length = [0u8; 4];
    timeout(WAIT, socket.read_exact(&mut length))
        .await
        .unwrap()
        .unwrap();
    let mut packet = vec![0u8; u32::from_be_bytes(length) as usize];
    socket.read_exact(&mut packet).await.unwrap();
    let payload = &packet[1..packet.len() - packet[0] as usize];
    assert_eq!(payload[0], 20, "KEXINIT");
    let mut rest = &payload[17..];
    let mut lists = vec![];
    for _ in 0..10 {
        let size = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        lists.push(String::from_utf8(rest[4..4 + size].to_vec()).unwrap());
        rest = &rest[4 + size..];
    }
    let names = |index: usize| lists[index].split(',').collect::<Vec<_>>();
    assert!(
        names(0).contains(&"kex-strict-s-v00@openssh.com"),
        "{lists:?}"
    );
    assert_eq!(names(1), ["ssh-ed25519"]);
    for index in [2, 3] {
        assert_eq!(
            names(index),
            ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"]
        );
    }
    for index in [6, 7] {
        assert_eq!(names(index), ["none"]);
    }
    assert!(
        lists
            .iter()
            .all(|list| !list.contains("sha1") && !list.contains("-ctr") && !list.contains("cbc")),
        "{lists:?}"
    );
    engine.shutdown().await.unwrap();
}

/// The production engine (no test gate): the server's and the rule's
/// destination rules and Q6 judge every channel's destination.
#[tokio::test]
async fn channel_destinations_pass_the_rules_and_never_reach_loopback() {
    let (echo, accepted) = echo_server().await;
    let key = private_key();
    let rule = ssh_rule(&key);
    let listen = rule.listen;
    let (_temp, store) = store();
    let engine = Engine::new(store);
    engine.apply(config(rule.clone())).await.unwrap();
    let handle = signed_in(listen, &key).await;
    for host in [
        echo.ip().to_string(),
        format!("::ffff:{}", echo.ip()),
        "localhost".into(),
    ] {
        let opened = handle
            .channel_open_direct_tcpip(host.clone(), echo.port().into(), "127.0.0.1", 1)
            .await;
        assert!(opened.is_err(), "{host} was reached");
    }
    block(&engine, "ssh", "destination_denied", "").await;
    engine.shutdown().await.unwrap();

    // With loopback let in, as a private address: the inbound's switch and
    // the rule's lists decide.
    let (_temp, store) = self::store();
    let engine = loopback_engine(store);
    let mut private_off = rule.clone();
    private_off
        .inbound_ssh
        .as_mut()
        .unwrap()
        .allow_private_destinations = false;
    engine.apply(config(private_off)).await.unwrap();
    let handle = signed_in(listen, &key).await;
    assert!(
        handle
            .channel_open_direct_tcpip(echo.ip().to_string(), echo.port().into(), "127.0.0.1", 1)
            .await
            .is_err()
    );
    let mut listed = rule.clone();
    listed.deny_destinations = vec![format!("{}/32", echo.ip())];
    let mut node = config(listed);
    node.revision += 1;
    engine.apply(node).await.unwrap();
    let handle = signed_in(listen, &key).await;
    assert!(
        handle
            .channel_open_direct_tcpip(echo.ip().to_string(), echo.port().into(), "127.0.0.1", 1)
            .await
            .is_err()
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn the_agent_refuses_an_inbound_without_its_host_key() {
    let key = private_key();
    let mut rule = ssh_rule(&key);
    rule.inbound_ssh.as_mut().unwrap().host_key.clear();
    let listen = rule.listen;
    let (_temp, store) = store();
    let engine = loopback_engine(store);
    let error = engine.apply(config(rule)).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("the managed SSH host key of rule ssh is missing"),
        "{error:#}"
    );
    assert!(TcpStream::connect(listen).await.is_err());
    engine.shutdown().await.unwrap();
}

/// Ending the session from the panel, and removing the rule, close the SSH
/// connection itself; the session is listed until it has.
#[tokio::test]
async fn ending_the_session_or_the_rule_closes_the_connection() {
    let (echo, _) = echo_server().await;
    let key = private_key();
    let rule = ssh_rule(&key);
    let listen = rule.listen;
    let (_temp, store) = store();
    let engine = loopback_engine(store);
    engine.apply(config(rule.clone())).await.unwrap();
    let handle = signed_in(listen, &key).await;
    let channel = handle
        .channel_open_direct_tcpip(echo.ip().to_string(), echo.port().into(), "127.0.0.1", 1)
        .await
        .unwrap();
    let mut stream = channel.into_stream();
    stream.write_all(b"ping").await.unwrap();
    let mut back = [0u8; 4];
    stream.read_exact(&mut back).await.unwrap();
    let (instance, sessions, _) = report(&engine, "ssh");
    assert_eq!(sessions.len(), 1);
    assert!(sessions[0].terminable);
    let answers = engine
        .terminate_sessions(&[relay_platform::connections::Termination {
            id: "end-1".into(),
            rule_id: "ssh".into(),
            instance,
            session_id: sessions[0].id,
        }])
        .await;
    assert_eq!(answers[0].outcome, "closed", "{answers:?}");
    closed(&handle).await;
    let mut rest = vec![];
    let _ = timeout(WAIT, stream.read_to_end(&mut rest)).await.unwrap();
    assert!(report(&engine, "ssh").1.is_empty());

    let handle = signed_in(listen, &key).await;
    let mut other = rule.clone();
    other.id = "other".into();
    other.listen = free_address();
    let mut node = config(other);
    node.revision = 2;
    engine.apply(node).await.unwrap();
    closed(&handle).await;
    engine.shutdown().await.unwrap();
}

/// Only changes that revoke something end the rule's open sessions.
#[tokio::test]
async fn adding_a_login_keeps_sessions_and_disabling_one_ends_them() {
    let key = private_key();
    let rule = ssh_rule(&key);
    let listen = rule.listen;
    let (_temp, store) = store();
    let engine = loopback_engine(store);
    engine.apply(config(rule.clone())).await.unwrap();
    let handle = signed_in(listen, &key).await;
    let mut added = rule.clone();
    added
        .inbound_ssh
        .as_mut()
        .unwrap()
        .users
        .push(login("bob", &private_key()));
    added.inbound_ssh.as_mut().unwrap().max_concurrent_channels = 4;
    let mut node = config(added.clone());
    node.revision = 2;
    engine.apply(node).await.unwrap();
    sleep(Duration::from_millis(300)).await;
    assert!(!handle.is_closed());
    let mut disabled = added;
    disabled.inbound_ssh.as_mut().unwrap().users[0].enabled = false;
    let mut node = config(disabled);
    node.revision = 3;
    engine.apply(node).await.unwrap();
    closed(&handle).await;
    let mut again = connect(listen).await;
    let refused = again
        .authenticate_publickey(
            "alice",
            PrivateKeyWithHashAlg::new(Arc::new(key.clone()), None),
        )
        .await
        .unwrap();
    assert!(!refused.success());
    engine.shutdown().await.unwrap();
}

/// What the OpenSSH client does against the server: `ssh` and `ssh-keygen`
/// run as real processes (OpenSSH 9.2p1 in the orb).
mod openssh {
    use super::*;
    use std::path::Path;
    use std::process::Stdio;
    use tokio::process::{Child, Command};

    fn keygen(dir: &Path, name: &str, kind: &[&str]) -> String {
        let path = dir.join(name);
        let status = std::process::Command::new("ssh-keygen")
            .args(kind)
            .args(["-q", "-N", "", "-C", "", "-f"])
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::read_to_string(path.with_extension("pub")).unwrap()
    }
    struct Setup {
        dir: tempfile::TempDir,
        listen: SocketAddr,
    }
    impl Setup {
        /// `ssh` with the pinned host key, `extra` options and `args`.
        fn ssh(&self, extra: &[&str], args: &[&str]) -> Command {
            let mut command = Command::new("ssh");
            command
                .args(["-F", "/dev/null", "-o", "StrictHostKeyChecking=yes"])
                .arg("-o")
                .arg(format!(
                    "UserKnownHostsFile={}",
                    self.dir.path().join("known_hosts").display()
                ))
                .args(["-o", "IdentitiesOnly=yes", "-o", "ExitOnForwardFailure=yes"])
                .args(["-o", "ConnectTimeout=5", "-p"])
                .arg(self.listen.port().to_string())
                .args(extra)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .kill_on_drop(true);
            command
        }
        fn key(&self, name: &str) -> String {
            self.dir.path().join(name).display().to_string()
        }
    }
    /// Retries until a local forward at `port` echoes, while `child` runs.
    async fn forwarded(child: &mut Child, port: u16) {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
                round_trip(stream, 64 * 1024).await;
                return;
            }
            if let Some(status) = child.try_wait().unwrap() {
                let mut error = String::new();
                child
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_string(&mut error)
                    .await
                    .unwrap();
                panic!("ssh exited with {status}: {error}");
            }
            assert!(Instant::now() < deadline, "the forward did not come up");
            sleep(Duration::from_millis(50)).await;
        }
    }
    /// Waits for `command` to fail; its standard error.
    async fn fails(mut command: Command) -> String {
        let output = timeout(WAIT, command.output()).await.unwrap().unwrap();
        assert!(!output.status.success());
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    #[tokio::test]
    #[ignore = "runs the OpenSSH client; cargo test --test ssh -- --ignored"]
    async fn openssh_forwards_with_each_supported_credential() {
        let (echo, _) = echo_server().await;
        let dir = tempfile::tempdir().unwrap();
        let ed25519 = keygen(dir.path(), "ed25519", &["-t", "ed25519"]);
        let rsa = keygen(dir.path(), "rsa", &["-t", "rsa", "-b", "3072"]);
        let host = private_key();
        let mut rule = ssh_rule(&private_key());
        let inbound = rule.inbound_ssh.as_mut().unwrap();
        inbound.host_key = host
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap()
            .to_string();
        inbound.users[0].authorized_keys = vec![ed25519, rsa];
        let listen = rule.listen;
        std::fs::write(
            dir.path().join("known_hosts"),
            format!(
                "[127.0.0.1]:{} {}\n",
                listen.port(),
                host.public_key().to_openssh().unwrap()
            ),
        )
        .unwrap();
        let askpass = dir.path().join("askpass");
        std::fs::write(&askpass, format!("#!/bin/sh\necho '{SSH_PASSWORD}'\n")).unwrap();
        std::fs::set_permissions(
            &askpass,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let setup = Setup { dir, listen };
        let (_temp, store) = store();
        let engine = loopback_engine(store);
        engine.apply(config(rule)).await.unwrap();
        let forward = format!("{{}}:{}:{}", echo.ip(), echo.port());

        for (key, algorithms) in [
            ("ed25519", "ssh-ed25519"),
            ("rsa", "rsa-sha2-512"),
            ("rsa", "rsa-sha2-256"),
        ] {
            let port = free_address().port();
            let mut child = setup
                .ssh(
                    &[
                        "-o",
                        "BatchMode=yes",
                        "-o",
                        &format!("PubkeyAcceptedAlgorithms={algorithms}"),
                        "-i",
                        &setup.key(key),
                    ],
                    &[
                        "-N",
                        "-L",
                        &forward.replace("{}", &port.to_string()),
                        "alice@127.0.0.1",
                    ],
                )
                .spawn()
                .unwrap();
            forwarded(&mut child, port).await;
        }
        // A password, from SSH_ASKPASS.
        let port = free_address().port();
        let mut child = setup
            .ssh(
                &[
                    "-o",
                    "PreferredAuthentications=password",
                    "-o",
                    "PubkeyAuthentication=no",
                ],
                &[
                    "-N",
                    "-L",
                    &forward.replace("{}", &port.to_string()),
                    "alice@127.0.0.1",
                ],
            )
            .env("SSH_ASKPASS", &askpass)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("DISPLAY", ":0")
            .spawn()
            .unwrap();
        forwarded(&mut child, port).await;
        // A dynamic forward: the server resolves the name the client sends.
        let port = free_address().port();
        let mut child = setup
            .ssh(
                &["-o", "BatchMode=yes", "-i", &setup.key("ed25519")],
                &["-N", "-D", &port.to_string(), "alice@127.0.0.1"],
            )
            .spawn()
            .unwrap();
        let deadline = Instant::now() + WAIT;
        let mut socks = loop {
            if let Ok(stream) = TcpStream::connect(("127.0.0.1", port)).await {
                break stream;
            }
            assert!(child.try_wait().unwrap().is_none() && Instant::now() < deadline);
            sleep(Duration::from_millis(50)).await;
        };
        socks.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0u8; 2];
        socks.read_exact(&mut method).await.unwrap();
        let mut request = vec![5, 1, 0, 3, 9];
        request.extend_from_slice(b"localhost");
        request.extend_from_slice(&echo.port().to_be_bytes());
        socks.write_all(&request).await.unwrap();
        let mut reply = [0u8; 10];
        timeout(WAIT, socks.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply[1], 0, "{reply:?}");
        round_trip(socks, 4096).await;
        let (_, sessions, _) = report(&engine, "ssh");
        assert!(
            sessions
                .iter()
                .any(|s| s.destination == format!("localhost:{}", echo.port()))
        );

        // SHA-1 RSA signatures are refused, though the key is listed.
        let refused = fails(setup.ssh(
            &[
                "-o",
                "BatchMode=yes",
                "-o",
                "PubkeyAcceptedAlgorithms=ssh-rsa",
                "-i",
                &setup.key("rsa"),
            ],
            &["-N", "alice@127.0.0.1"],
        ))
        .await;
        assert!(refused.contains("Permission denied"), "{refused}");
        // No shell, no command.
        fails(setup.ssh(
            &["-o", "BatchMode=yes", "-i", &setup.key("ed25519")],
            &["alice@127.0.0.1", "true"],
        ))
        .await;
        // Another pinned host key: the client refuses the server.
        let other = private_key().public_key().to_openssh().unwrap();
        std::fs::write(
            setup.dir.path().join("known_hosts"),
            format!("[127.0.0.1]:{} {other}\n", listen.port()),
        )
        .unwrap();
        let mismatch = fails(setup.ssh(
            &["-o", "BatchMode=yes", "-i", &setup.key("ed25519")],
            &["-N", "alice@127.0.0.1"],
        ))
        .await;
        assert!(
            mismatch.contains("Host key verification failed"),
            "{mismatch}"
        );
        engine.shutdown().await.unwrap();
    }
}

/// sing-box's SSH outbound (Go's x/crypto/ssh) against the server: the
/// pinned engine, as for protocol gateways.
#[tokio::test]
#[ignore = "requires the pinned engine; set RELAY_TEST_PROTOCOL_ENGINE and run explicitly"]
async fn sing_box_forwards_with_a_key_or_a_password_and_pins_the_host_key() {
    let executable = std::env::var_os("RELAY_TEST_PROTOCOL_ENGINE")
        .expect("RELAY_TEST_PROTOCOL_ENGINE names the pinned sing-box");
    let (echo, _) = echo_server().await;
    let client_key = private_key();
    let host = private_key();
    let mut rule = ssh_rule(&client_key);
    rule.inbound_ssh.as_mut().unwrap().host_key = host
        .to_openssh(ssh_key::LineEnding::LF)
        .unwrap()
        .to_string();
    let listen = rule.listen;
    let (_temp, store) = store();
    let engine = loopback_engine(store);
    engine.apply(config(rule)).await.unwrap();
    let pinned = host.public_key().to_openssh().unwrap();
    let wrong = private_key().public_key().to_openssh().unwrap();
    let pem = client_key
        .to_openssh(ssh_key::LineEnding::LF)
        .unwrap()
        .to_string();
    let dir = tempfile::tempdir().unwrap();
    for (credential, host_key, works) in [
        (serde_json::json!({"private_key": pem}), &pinned, true),
        (serde_json::json!({"password": SSH_PASSWORD}), &pinned, true),
        (serde_json::json!({"password": SSH_PASSWORD}), &wrong, false),
    ] {
        let socks = free_address();
        let mut outbound = serde_json::json!({
            "type": "ssh", "tag": "ssh", "server": "127.0.0.1",
            "server_port": listen.port(), "user": "alice", "host_key": [host_key]
        });
        outbound
            .as_object_mut()
            .unwrap()
            .extend(credential.as_object().unwrap().clone());
        let path = dir.path().join("config.json");
        std::fs::write(
            &path,
            serde_json::json!({
                "log": {"level": "error"},
                "inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": socks.port()}],
                "outbounds": [outbound]
            })
            .to_string(),
        )
        .unwrap();
        let _child = tokio::process::Command::new(&executable)
            .args(["run", "-c"])
            .arg(&path)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let deadline = Instant::now() + WAIT;
        let mut stream = loop {
            if let Ok(stream) = TcpStream::connect(socks).await {
                break stream;
            }
            assert!(Instant::now() < deadline, "sing-box did not listen");
            sleep(Duration::from_millis(50)).await;
        };
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0u8; 2];
        stream.read_exact(&mut method).await.unwrap();
        let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
        request.extend_from_slice(&echo.port().to_be_bytes());
        stream.write_all(&request).await.unwrap();
        let mut reply = [0u8; 10];
        let replied = timeout(WAIT, stream.read_exact(&mut reply)).await.unwrap();
        if works {
            replied.unwrap();
            assert_eq!(reply[1], 0, "{reply:?}");
            round_trip(stream, 256 * 1024).await;
        } else {
            // sing-box answers the SOCKS client before it dials; nothing
            // comes back through a server whose host key is not the pinned one.
            if replied.is_ok() && reply[1] == 0 {
                stream.write_all(b"x").await.unwrap();
                let mut byte = [0u8; 1];
                let read = timeout(WAIT, stream.read(&mut byte)).await.unwrap();
                assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
            }
        }
    }
    engine.shutdown().await.unwrap();
}
