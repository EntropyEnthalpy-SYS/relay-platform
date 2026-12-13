use super::*;
use crate::shadowsocks::Destination;
use russh::keys::key::safe_rng;
use russh::keys::ssh_key;

// Public key lines made by OpenSSH 9.2p1's ssh-keygen (public material only).
const RSA_2048: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDfTdej7cRAwT6lCWqRg475XIfSj4KlkVlEkJmbz/rf7NaP1FsNRpCC6xbQ3jgacGqVEbie2rQAyQvhTsHpgyWmJDEHZjBHbNEdNXXT3rp80Cj+BAuN7MhBp1SdfmTOV953KbNXQsilMMAwK3gOnRR9yXCsTlpbrHijhCABK/aeN4wXjUco6cMCavclLDbqnKRw9gRdl8glHSzr1FExiY9Er+E/hfrkhlOskCHkku1digzTMBX0p2pyjTQzi+A6D1hM3KcYPgG0bUcDkwhAlL42vJGnq6Eb8Kp6+EkGgz22VOTCN7At0wHp+eHfcS50yBX1i1X84g6ecrZQpsf8Rxsv";
const RSA_1024: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQCuvIIsiChMgUqD/2L3D70OwIveQLG3zlYGtE/nvaKRtDIGV5PjKHi+NEQzDEUMJmuz0LBn3/IKVyxnGkHmJoT3PvFrFxKH7WBKEKjqXXuu0Qho2GpIjUGZi4H2TZN3Hkr7QtF/7+L+Jkys/qrIH7QtpyPXM/U0KSmJpvH1cA0KLw==";
const DSA: &str = "ssh-dss AAAAB3NzaC1kc3MAAACBAIhJnGWI0MfeqlIongZ6ZrLsNQI5S8sPElGvodE266iPOruyjE5eYcHvWAPydHif/DdTnWJu1lt7NTjVsZdleQGDxT1UBI/qckqMPU1xuXOZ9aOHQq6pmgeeeY663epcxeYEz6jU57jcnE8amnfp9gzKQjClpYaJ/S7lo3Un51T3AAAAFQD+V+Eg+TuAYZnhBfoAza3q0YQJUQAAAIA1+7afXD7wEbLyRD43pTd0kt36t4U3onGYJjnRoeBqFE6qTkbvWvVvkt3QbKqmlAXtFlT0ZQnhQTD/7C9pmr5l60bUK87zORo6oHYYaO7zHySn9v3GyQ1XzP30t7al3Ebo7rx1E0TbAH9d5ZgEKr4cbJCjo6Ldv7Yuv5M5X9nVXAAAAIAbups2kHXPPYAWsL+HzJqjhFirBS+aVe1Xl2wBX2sBSx1UZtFpT8z2d2Yc2N+CMhuwq5Pz6cjW1WjN3QLlbATxzfZeFdLNZKjBQwHr5tu1P6CYvAiImyn6SF5i+icPXS2nESh2wC2YVfuA0QIYPMHIpp3pO5yKvonZkrKgveIp5g==";
const CERTIFICATE: &str = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIM7pKTGfhYNhqDusDAStfuPNDqdj48nQ4bmBPTwc5lJdAAAAIDFOWxXhvhdEr7Ao4wZ7JXO1JhadauMznOjUJFvFk9M6AAAAAAAAAAAAAAABAAAABHRlc3QAAAAJAAAABXByb2JlAAAAAAAAAAD//////////wAAAAAAAACCAAAAFXBlcm1pdC1YMTEtZm9yd2FyZGluZwAAAAAAAAAXcGVybWl0LWFnZW50LWZvcndhcmRpbmcAAAAAAAAAFnBlcm1pdC1wb3J0LWZvcndhcmRpbmcAAAAAAAAACnBlcm1pdC1wdHkAAAAAAAAADnBlcm1pdC11c2VyLXJjAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAID3YljNyXT11L9sHSA1qigqRvun/Q08s2VuYZWfrCc02AAAAUwAAAAtzc2gtZWQyNTUxOQAAAEBhgRVeJK/yDPffQai/iNsJthN2yQJuWk+R48y3HuqrlvMhUgOIaer/s3oQJ/ljAdw6xdB99QOQTjFMINoz5qoI";
const SECURITY_KEY: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIDFOWxXhvhdEr7Ao4wZ7JXO1JhadauMznOjUJFvFk9M6AAAABHNzaDo=";
const PASSWORD: &str = "correct horse battery";

fn key(algorithm: Algorithm) -> PrivateKey {
    PrivateKey::random(&mut safe_rng(), algorithm).unwrap()
}
fn line(key: &PrivateKey) -> String {
    key.public_key().to_openssh().unwrap()
}
fn host() -> String {
    key(Algorithm::Ed25519)
        .to_openssh(ssh_key::LineEnding::LF)
        .unwrap()
        .to_string()
}
fn user(login: &str) -> User {
    User {
        login: login.into(),
        user_id: "u1".into(),
        enabled: true,
        authorized_keys: vec![line(&key(Algorithm::Ed25519))],
        password: Some(PASSWORD.into()),
    }
}
fn config() -> ServerConfig {
    ServerConfig {
        host_key: String::new(),
        users: vec![user("alice")],
        allow_private_destinations: false,
        max_concurrent_channels: 16,
        max_unauthenticated: 256,
        handshake_timeout_secs: 60,
    }
}
fn rule(config: ServerConfig) -> Rule {
    let mut rule: Rule = serde_json::from_value(serde_json::json!({
        "id": "r1", "tenant_id": "t1", "owner_id": "o1", "name": "ssh",
        "listen": "0.0.0.0:2222", "protocol": "tcp", "targets": [],
        "meter_epoch": "e1"
    }))
    .unwrap();
    rule.inbound_ssh = Some(config);
    rule
}
fn refused(rule: &Rule) -> String {
    format!("{:#}", rule.validate().unwrap_err())
}

#[test]
fn a_managed_inbound_validates_with_or_without_its_host_key() {
    rule(config()).validate().unwrap();
    let mut literal = config();
    literal.host_key = host();
    rule(literal).validate().unwrap();
    // The defaults of an inbound sent without them.
    let parsed: ServerConfig = serde_json::from_value(serde_json::json!({
        "users": [{"login": "a", "user_id": "u1", "password": PASSWORD}]
    }))
    .unwrap();
    assert_eq!(
        (
            parsed.max_concurrent_channels,
            parsed.max_unauthenticated,
            parsed.handshake_timeout_secs,
            parsed.users[0].enabled,
            parsed.host_key.as_str(),
        ),
        (16, 256, 60, true, "")
    );
}

#[test]
fn the_rule_around_the_inbound_is_checked() {
    let mut udp = rule(config());
    udp.protocol = Protocol::Both;
    assert!(refused(&udp).contains("requires TCP"));
    let mut range = rule(config());
    range.listen_end_port = Some(2223);
    assert!(refused(&range).contains("one port"));
    let mut targets = rule(config());
    targets.targets =
        serde_json::from_value(serde_json::json!([{"address": "1.1.1.1:22"}])).unwrap();
    assert!(refused(&targets).contains("no targets"));
    let mut socks = rule(config());
    socks.inbound_socks5 = Some(serde_json::from_value(serde_json::json!({})).unwrap());
    assert!(refused(&socks).contains("cannot combine a SOCKS5 inbound"));
    let mut tunnel = rule(config());
    tunnel.reverse_tunnel = Some("t1".into());
    assert!(refused(&tunnel).contains("reverse tunnel"));
    let mut proxy = rule(config());
    proxy.inbound_proxy = Some(
        serde_json::from_value(
            serde_json::json!({"version": "v2", "trusted_sources": ["10.0.0.0/8"]}),
        )
        .unwrap(),
    );
    assert!(refused(&proxy).contains("PROXY protocol input"));
    let mut advertised = rule(config());
    advertised.advertise = Some("1.1.1.1:22".into());
    assert!(refused(&advertised).contains("advertised address"));
    let mut mptcp = rule(config());
    mptcp.mptcp = Some(serde_json::from_value(serde_json::json!({"inbound": "prefer"})).unwrap());
    assert!(refused(&mptcp).contains("MPTCP"));
}

#[test]
fn limits_users_and_credentials_have_bounds() {
    let check = |edit: &dyn Fn(&mut ServerConfig)| {
        let mut config = config();
        edit(&mut config);
        rule(config).validate().map_err(|e| format!("{e:#}"))
    };
    assert!(check(&|c| c.max_concurrent_channels = 256).is_ok());
    assert!(check(&|c| c.max_concurrent_channels = 0).is_err());
    assert!(check(&|c| c.max_concurrent_channels = 257).is_err());
    assert!(check(&|c| c.max_unauthenticated = 4096).is_ok());
    assert!(check(&|c| c.max_unauthenticated = 4097).is_err());
    assert!(check(&|c| c.handshake_timeout_secs = 5).is_ok());
    assert!(check(&|c| c.handshake_timeout_secs = 4).is_err());
    assert!(check(&|c| c.handshake_timeout_secs = 301).is_err());
    assert!(
        check(&|c| c.users.clear())
            .unwrap_err()
            .contains("1..64 users")
    );
    assert!(
        check(&|c| c.users = (0..65).map(|n| user(&format!("u{n}"))).collect())
            .unwrap_err()
            .contains("1..64 users")
    );
    assert!(
        check(&|c| c.users.push(user("alice")))
            .unwrap_err()
            .contains("twice")
    );
    assert!(check(&|c| c.users[0].login = "a\nb".into()).is_err());
    assert!(check(&|c| c.users[0].login = "a".repeat(64)).is_ok());
    assert!(check(&|c| c.users[0].login = "a".repeat(65)).is_err());
    assert!(
        check(&|c| c.users[0].user_id = "no spaces".into())
            .unwrap_err()
            .contains("user id")
    );
    assert!(
        check(&|c| {
            c.users[0].authorized_keys.clear();
            c.users[0].password = None;
        })
        .unwrap_err()
        .contains("public key or a password")
    );
    assert!(
        check(&|c| c.users[0].authorized_keys = vec![line(&key(Algorithm::Ed25519)); 9])
            .unwrap_err()
            .contains("more than 8")
    );
    assert!(check(&|c| c.users[0].password = Some("x".repeat(16))).is_ok());
    assert!(check(&|c| c.users[0].password = Some("x".repeat(15))).is_err());
    assert!(check(&|c| c.users[0].password = Some("x".repeat(256))).is_ok());
    assert!(check(&|c| c.users[0].password = Some("x".repeat(257))).is_err());
    let control = check(&|c| c.users[0].password = Some(format!("{}\u{7}", "x".repeat(16))));
    assert!(!control.unwrap_err().contains('\u{7}'));
}

#[test]
fn only_unencrypted_ed25519_host_keys_are_taken_and_none_is_quoted() {
    let rsa = key(Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    })
    .to_openssh(ssh_key::LineEnding::LF)
    .unwrap()
    .to_string();
    let error = format!("{:#}", host_key(&rsa).unwrap_err());
    assert!(error.contains("must be Ed25519"), "{error}");
    let encrypted = key(Algorithm::Ed25519)
        .encrypt(&mut safe_rng(), "secret")
        .unwrap()
        .to_openssh(ssh_key::LineEnding::LF)
        .unwrap()
        .to_string();
    assert!(format!("{:#}", host_key(&encrypted).unwrap_err()).contains("encrypted"));
    let mut broken = host();
    broken.replace_range(60..70, "AAAAAAAAAA");
    let error = format!("{:#}", host_key(&broken).unwrap_err());
    assert!(
        !error.contains("AAAAAAAAAA") && !error.contains("PRIVATE"),
        "{error}"
    );
    let mut config = config();
    config.host_key = rsa;
    assert!(refused(&rule(config)).contains("must be Ed25519"));
}

#[test]
fn client_keys_of_the_listed_types_only() {
    for algorithm in [
        Algorithm::Ed25519,
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        },
        Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521,
        },
    ] {
        client_key(&line(&key(algorithm))).unwrap();
    }
    client_key(RSA_2048).unwrap();
    // A comment after the key is fine.
    client_key(&format!("{RSA_2048} someone@example")).unwrap();
    let error = |text: &str| format!("{:#}", client_key(text).unwrap_err());
    assert!(error(RSA_1024).contains("at least 2048 bits, not 1024"));
    assert!(error(DSA).contains("ssh-dss"));
    assert!(
        error(CERTIFICATE).contains("certificates")
            && error(CERTIFICATE).contains("ssh-ed25519-cert-v01@openssh.com")
    );
    assert!(error(SECURITY_KEY).contains("sk-ssh-ed25519@openssh.com"));
    // The type named and the key inside must agree.
    let blob = RSA_2048.split_whitespace().nth(1).unwrap();
    assert!(error(&format!("ssh-ed25519 {blob}")).contains("ssh-ed25519"));
    // Options before the key are not supported.
    assert!(error(&format!("no-pty {RSA_2048}")).contains("unsupported SSH public key type"));
    let mut config = config();
    config.users[0].authorized_keys = vec![RSA_1024.into()];
    assert!(
        refused(&rule(config)).contains("SSH login alice: RSA SSH keys need at least 2048 bits")
    );
}

#[test]
fn debug_output_hides_the_host_key_and_passwords() {
    let mut config = config();
    config.host_key = host();
    let printed = format!("{config:?}");
    assert!(!printed.contains(PASSWORD) && !printed.contains("OPENSSH"));
    assert!(printed.contains("[REDACTED]") && printed.contains("alice"));
}

#[test]
fn only_revoking_changes_end_open_sessions() {
    let old = config();
    let ends = |edit: &dyn Fn(&mut ServerConfig)| {
        let mut new = old.clone();
        edit(&mut new);
        ends_sessions(Some(&old), Some(&new))
    };
    assert!(!ends(&|_| {}));
    assert!(!ends(&|c| c.users.push(user("bob"))));
    assert!(!ends(&|c| c.max_concurrent_channels = 4));
    assert!(!ends(&|c| c.max_unauthenticated = 4));
    assert!(!ends(&|c| c.handshake_timeout_secs = 10));
    assert!(ends(&|c| c.users.clear()));
    assert!(ends(&|c| c.users[0].enabled = false));
    assert!(ends(&|c| c.users[0].user_id = "u2".into()));
    assert!(ends(&|c| c.users[0].password = None));
    assert!(ends(
        &|c| c.users[0].password = Some("another long password".into())
    ));
    assert!(ends(&|c| c.users[0].authorized_keys.clear()));
    assert!(ends(&|c| c.host_key = host()));
    assert!(ends(&|c| c.allow_private_destinations = true));
    // Order of keys and surrounding spaces do not matter.
    let mut two = old.clone();
    two.users[0].authorized_keys.push(RSA_2048.into());
    let mut reordered = two.clone();
    reordered.users[0].authorized_keys.reverse();
    reordered.users[0].authorized_keys[0] = format!(" {} ", reordered.users[0].authorized_keys[0]);
    assert!(!ends_sessions(Some(&two), Some(&reordered)));
    // Re-enabling a login revokes nothing.
    let mut disabled = old.clone();
    disabled.users[0].enabled = false;
    assert!(!ends_sessions(Some(&disabled), Some(&old)));
    assert!(ends_sessions(Some(&old), None) && ends_sessions(None, Some(&old)));
    assert!(!ends_sessions(None, None));
}

#[test]
fn channel_destinations_parse_like_openssh_sends_them() {
    assert!(
        matches!(destination("192.0.2.1", 80).unwrap(), Destination::Ip(a) if a.to_string() == "192.0.2.1:80")
    );
    assert!(
        matches!(destination("::1", 22).unwrap(), Destination::Ip(a) if a.to_string() == "[::1]:22")
    );
    assert!(
        matches!(destination("[2001:db8::1]", 443).unwrap(), Destination::Ip(a) if a.to_string() == "[2001:db8::1]:443")
    );
    assert!(
        matches!(destination("example.com", 443).unwrap(), Destination::Domain(n, 443) if n == "example.com")
    );
    for (host, port) in [
        ("example.com", 0),
        ("example.com", 65536),
        ("", 80),
        ("a b", 80),
        ("a:b", 80),
        ("[a]", 80),
    ] {
        assert!(destination(host, port).is_err(), "{host}:{port}");
    }
    assert!(destination(&"a".repeat(256), 80).is_err());
}

#[test]
fn a_server_authenticates_only_enabled_logins() {
    let mut config = config();
    config.host_key = host();
    assert!(
        Server::new(
            &ServerConfig {
                host_key: String::new(),
                ..config.clone()
            },
            &rule(config.clone())
        )
        .err()
        .unwrap()
        .to_string()
        .contains("host key of rule r1 is missing")
    );
    let ed = key(Algorithm::Ed25519);
    let rsa = PublicKey::from_openssh(RSA_2048).unwrap();
    config.users[0].authorized_keys = vec![line(&ed), RSA_2048.into()];
    let mut bob = user("bob");
    bob.enabled = false;
    bob.password = Some("bobs own long password".into());
    let mut carol = user("carol");
    carol.password = None;
    config.users.extend([bob, carol]);
    let server = Server::new(&config, &rule(config.clone())).unwrap();
    assert!(server.accepts_key("alice", ed.public_key(), &Algorithm::Ed25519));
    assert!(!server.accepts_key("bob", ed.public_key(), &Algorithm::Ed25519));
    assert!(!server.accepts_key("nobody", ed.public_key(), &Algorithm::Ed25519));
    assert!(server.accepts_key(
        "alice",
        &rsa,
        &Algorithm::Rsa {
            hash: Some(ssh_key::HashAlg::Sha512)
        }
    ));
    assert!(server.accepts_key(
        "alice",
        &rsa,
        &Algorithm::Rsa {
            hash: Some(ssh_key::HashAlg::Sha256)
        }
    ));
    // SHA-1 RSA signatures never.
    assert!(!server.accepts_key("alice", &rsa, &Algorithm::Rsa { hash: None }));
    assert!(server.accepts_password("alice", PASSWORD));
    assert!(!server.accepts_password("alice", "correct horse batter"));
    assert!(!server.accepts_password("alice", ""));
    assert!(!server.accepts_password("bob", "bobs own long password"));
    assert!(!server.accepts_password("carol", PASSWORD));
    assert!(!server.accepts_password("carol", ""));
    assert!(!server.accepts_password("nobody", PASSWORD));
}

#[test]
fn russh_runs_with_the_chosen_settings() {
    let mut config = config();
    config.host_key = host();
    let mut idle = rule(config.clone());
    idle.idle_timeout_secs = 120;
    let settings = &Server::new(&config, &idle).unwrap().config;
    assert_eq!(
        settings
            .preferred
            .cipher
            .iter()
            .map(|c| c.as_ref())
            .collect::<Vec<_>>(),
        ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"]
    );
    assert!(
        !settings
            .preferred
            .key
            .contains(&Algorithm::Rsa { hash: None })
    );
    assert!(settings.preferred.key.contains(&Algorithm::Rsa {
        hash: Some(ssh_key::HashAlg::Sha512)
    }));
    assert!(
        settings
            .preferred
            .kex
            .iter()
            .any(|k| k.as_ref() == "kex-strict-s-v00@openssh.com")
    );
    assert!(
        settings
            .preferred
            .kex
            .iter()
            .all(|k| !k.as_ref().contains("sha1"))
    );
    assert_eq!(
        (
            settings.limits.rekey_write_limit,
            settings.limits.rekey_read_limit
        ),
        (usize::MAX, usize::MAX)
    );
    assert!(settings.limits.rekey_time_limit >= Duration::from_secs(1 << 60));
    assert_eq!(
        (
            settings.window_size,
            settings.maximum_packet_size,
            settings.channel_buffer_size,
            settings.event_buffer_size
        ),
        (1 << 20, 32 * 1024, 16, 10)
    );
    assert_eq!(settings.inactivity_timeout, Some(Duration::from_secs(300)));
    idle.idle_timeout_secs = 900;
    let settings = &Server::new(&config, &idle).unwrap().config;
    assert_eq!(settings.inactivity_timeout, Some(Duration::from_secs(900)));
    assert_eq!(
        (
            settings.keepalive_interval,
            settings.keepalive_max,
            settings.max_auth_attempts
        ),
        (Some(Duration::from_secs(30)), 3, 6)
    );
    assert_eq!(settings.keys.len(), 1);
}
