//! Managed SSH inbounds (docs/SSH.md): an SSH server whose clients forward
//! TCP through `direct-tcpip` channels, each to a destination the client
//! names. This module holds the configuration, its validation and the
//! prepared server; the engine runs the connections (`engine/ssh.rs`).
//!
//! Only `direct-tcpip` channels are served: no session channel, so no shell,
//! exec, SFTP or subsystem exists; no remote forwarding, agent or X11.

use crate::model::{PortMapping, Protocol, Rule, identifier};
use anyhow::{Result, anyhow, bail, ensure};
use russh::keys::{Algorithm, EcdsaCurve, PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;

pub const MAX_USERS: usize = 64;
pub const MAX_KEYS_PER_USER: usize = 8;
pub const MIN_RSA_BITS: usize = 2048;
/// Unauthenticated connections one source may hold on a rule.
pub const UNAUTHENTICATED_PER_SOURCE: usize = 16;
/// As OpenSSH's `MaxAuthTries`; russh disconnects at this count. Public
/// key probes do not count.
pub const MAX_AUTH_ATTEMPTS: usize = 6;
/// The flow-control settings chosen in docs/SSH.md: smaller than russh's
/// defaults, which let its session loop and a channel's queue wait on each
/// other under heavy two-way traffic.
pub const WINDOW_SIZE: u32 = 1024 * 1024;
pub const MAXIMUM_PACKET_SIZE: u32 = 32 * 1024;
pub const CHANNEL_BUFFER_SIZE: usize = 16;
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
pub const KEEPALIVE_MAX: usize = 3;
/// The shortest inactivity timeout: a quiet forward stays up this long
/// even when the rule's idle timeout is shorter.
pub const MIN_INACTIVITY_SECS: u64 = 300;

/// What an agent that runs managed SSH inbounds reports in its stats
/// (`EngineStats.ssh_inbound`, once a controller asked with
/// `SyncResponse.ssh_inbound`): that it is sent tells the controller the
/// agent takes `inbound_ssh` rules.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A managed SSH server whose clients forward TCP through it.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// The managed host key, an OpenSSH-format Ed25519 private key. Empty in
    /// the panel's configuration: the controller keeps the key apart and
    /// adds it only where it sends the configuration to the agent. A literal
    /// key is for `relay standalone`.
    #[serde(default)]
    pub host_key: String,
    pub users: Vec<User>,
    #[serde(default)]
    pub allow_private_destinations: bool,
    /// Forwards one client connection may hold open at once.
    #[serde(default = "default_channels")]
    pub max_concurrent_channels: u32,
    /// Connections of this rule that have not authenticated yet.
    #[serde(default = "default_unauthenticated")]
    pub max_unauthenticated: u32,
    /// From accept until authentication succeeds.
    #[serde(default = "default_handshake")]
    pub handshake_timeout_secs: u64,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct User {
    /// The SSH user name the client sends.
    pub login: String,
    /// The platform user this login is, in the node's tenant.
    pub user_id: String,
    /// False while the platform account is disabled; the controller computes
    /// it on every publish.
    #[serde(default = "enabled")]
    pub enabled: bool,
    /// OpenSSH public key lines: `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`
    /// and `ssh-rsa` keys of at least 2048 bits (signed with rsa-sha2-256/512
    /// only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorized_keys: Vec<String>,
    /// A credential of its own, never the panel password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

fn enabled() -> bool {
    true
}
fn default_channels() -> u32 {
    16
}
fn default_unauthenticated() -> u32 {
    256
}
fn default_handshake() -> u64 {
    60
}

impl std::fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerConfig")
            .field(
                "host_key",
                &if self.host_key.is_empty() {
                    ""
                } else {
                    "[REDACTED]"
                },
            )
            .field("users", &self.users)
            .field(
                "allow_private_destinations",
                &self.allow_private_destinations,
            )
            .field("max_concurrent_channels", &self.max_concurrent_channels)
            .field("max_unauthenticated", &self.max_unauthenticated)
            .field("handshake_timeout_secs", &self.handshake_timeout_secs)
            .finish()
    }
}

impl std::fmt::Debug for User {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("User")
            .field("login", &self.login)
            .field("user_id", &self.user_id)
            .field("enabled", &self.enabled)
            .field("authorized_keys", &self.authorized_keys)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl ServerConfig {
    /// Checks the inbound and the rule around it. An empty host key is
    /// valid here: it stands for the panel's managed key.
    pub fn validate(&self, rule: &Rule) -> Result<()> {
        if !self.host_key.is_empty() {
            host_key(&self.host_key)?;
        }
        ensure!(
            rule.protocol == Protocol::Tcp,
            "a managed SSH inbound requires TCP"
        );
        ensure!(
            rule.listen_end_port.is_none() && rule.port_mapping == PortMapping::Fixed,
            "a managed SSH inbound listens on one port"
        );
        ensure!(
            rule.targets.is_empty(),
            "a managed SSH inbound connects where each client asks; it has no targets"
        );
        for (present, what) in [
            (rule.protocol_gateway.is_some(), "a protocol gateway"),
            (rule.inbound_tls.is_some(), "inbound TLS"),
            (rule.inbound_proxy.is_some(), "PROXY protocol input"),
            (rule.inbound_websocket.is_some(), "a WebSocket inbound"),
            (rule.inbound_shadowsocks.is_some(), "a Shadowsocks inbound"),
            (rule.inbound_socks5.is_some(), "a SOCKS5 inbound"),
            (
                rule.inbound_http_connect.is_some(),
                "an HTTP CONNECT inbound",
            ),
            (
                rule.inbound_http2_connect.is_some(),
                "an HTTP/2 CONNECT inbound",
            ),
            (rule.inbound_multipath.is_some(), "a multipath inbound"),
            (rule.outbound_multipath.is_some(), "a multipath outbound"),
            (rule.reverse_tunnel.is_some(), "a reverse tunnel"),
            (rule.advertise.is_some(), "an advertised address"),
            (rule.health_check.is_some(), "target health checks"),
        ] {
            ensure!(!present, "a managed SSH inbound cannot combine {what}");
        }
        ensure!(
            rule.mptcp_inbound() == crate::mptcp::Mode::Off,
            "a managed SSH inbound cannot accept MPTCP"
        );
        ensure!(
            (1..=256).contains(&self.max_concurrent_channels),
            "SSH channels per connection must be 1..256"
        );
        ensure!(
            (1..=4096).contains(&self.max_unauthenticated),
            "unauthenticated SSH connections must be 1..4096"
        );
        ensure!(
            (5..=300).contains(&self.handshake_timeout_secs),
            "the SSH handshake timeout must be 5..300 seconds"
        );
        ensure!(
            (1..=MAX_USERS).contains(&self.users.len()),
            "a managed SSH inbound needs 1..{MAX_USERS} users"
        );
        let mut logins = HashSet::new();
        for user in &self.users {
            ensure!(
                !user.login.is_empty()
                    && user.login.len() <= 64
                    && !user.login.chars().any(char::is_control),
                "an SSH login must contain 1..64 bytes without control characters"
            );
            ensure!(
                logins.insert(user.login.as_str()),
                "SSH login {} appears twice",
                user.login
            );
            ensure!(
                identifier(&user.user_id),
                "SSH login {} has an invalid user id",
                user.login
            );
            ensure!(
                !user.authorized_keys.is_empty() || user.password.is_some(),
                "SSH login {} needs a public key or a password",
                user.login
            );
            ensure!(
                user.authorized_keys.len() <= MAX_KEYS_PER_USER,
                "SSH login {} has more than {MAX_KEYS_PER_USER} public keys",
                user.login
            );
            for line in &user.authorized_keys {
                client_key(line).map_err(|error| anyhow!("SSH login {}: {error}", user.login))?;
            }
            if let Some(password) = &user.password {
                ensure!(
                    (16..=256).contains(&password.len()) && !password.chars().any(char::is_control),
                    "the SSH password of login {} must contain 16..256 bytes without control characters",
                    user.login
                );
            }
        }
        Ok(())
    }
}

/// Whether changing a rule's inbound from `old` to `new` ends its open SSH
/// sessions: a login removed, disabled or mapped to another platform user,
/// a login's public keys or password changed, the host key rotated, or
/// private destinations turned on or off. Adding a login or changing the
/// limits leaves them open.
pub fn ends_sessions(old: Option<&ServerConfig>, new: Option<&ServerConfig>) -> bool {
    let (Some(old), Some(new)) = (old, new) else {
        return old.is_some() != new.is_some();
    };
    fn keys(user: &User) -> HashSet<&str> {
        user.authorized_keys
            .iter()
            .map(|line| line.trim())
            .collect()
    }
    old.host_key != new.host_key
        || old.allow_private_destinations != new.allow_private_destinations
        || old.users.iter().any(|before| {
            new.users
                .iter()
                .find(|after| after.login == before.login)
                .is_none_or(|after| {
                    (before.enabled && !after.enabled)
                        || after.user_id != before.user_id
                        || after.password != before.password
                        || keys(after) != keys(before)
                })
        })
}

/// Parses a host key: an unencrypted OpenSSH Ed25519 private key. Errors
/// never quote the key.
pub fn host_key(text: &str) -> Result<PrivateKey> {
    let key = PrivateKey::from_openssh(text)
        .map_err(|_| anyhow!("the SSH host key is not an OpenSSH private key"))?;
    ensure!(
        !key.is_encrypted(),
        "the SSH host key must not be encrypted"
    );
    ensure!(
        key.algorithm() == Algorithm::Ed25519,
        "the SSH host key must be Ed25519, not {}",
        key.algorithm()
    );
    Ok(key)
}

/// Parses one authorized public key line and checks that its type is one
/// this server verifies.
pub fn client_key(line: &str) -> Result<PublicKey> {
    let line = line.trim();
    let kind = line.split_whitespace().next().unwrap_or_default();
    let named: String = kind.chars().take(64).collect();
    if kind.contains("-cert-v01@") {
        bail!("OpenSSH certificates are not supported ({named})");
    }
    if kind.starts_with("sk-") {
        bail!("security key SSH keys are not supported ({named})");
    }
    if kind == "ssh-dss" {
        bail!("DSA SSH keys are not supported (ssh-dss)");
    }
    let expected = match kind {
        "ssh-ed25519" => Algorithm::Ed25519,
        "ecdsa-sha2-nistp256" => Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
        "ecdsa-sha2-nistp384" => Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        },
        "ecdsa-sha2-nistp521" => Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP521,
        },
        "ssh-rsa" => Algorithm::Rsa { hash: None },
        _ => bail!("unsupported SSH public key type {named:?}"),
    };
    let key = PublicKey::from_openssh(line).map_err(|_| anyhow!("invalid {named} public key"))?;
    ensure!(
        key.algorithm() == expected,
        "the {named} line holds a {} key",
        key.algorithm()
    );
    if let Some(rsa) = key.key_data().rsa() {
        let bits = rsa.key_size() as usize;
        ensure!(
            bits >= MIN_RSA_BITS,
            "RSA SSH keys need at least {MIN_RSA_BITS} bits, not {bits}"
        );
    }
    Ok(key)
}

/// The SSH identification russh sends: `SSH-2.0-russh_<version>`. Never one
/// that OpenSSH clients read as a server that cannot re-key
/// (`Sun_SSH_1.0*` in compat.c): the server never starts a key re-exchange
/// (see `russh_config`), so the clients' own re-keying is the rotation.
pub fn server_id() -> russh::SshId {
    russh::server::Config::default().server_id
}

/// The destination a `direct-tcpip` channel names. OpenSSH sends an IPv6
/// address without brackets; both forms are taken.
pub fn destination(host: &str, port: u32) -> Result<crate::shadowsocks::Destination> {
    use crate::shadowsocks::Destination;
    let port = u16::try_from(port)
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| anyhow!("invalid destination port {port}"))?;
    let bare = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        return Ok(Destination::Ip(std::net::SocketAddr::new(ip, port)));
    }
    ensure!(
        !host.is_empty()
            && host.len() <= 255
            && !host.contains(|c: char| c.is_whitespace() || c.is_control() || "[]:".contains(c)),
        "invalid destination host"
    );
    Ok(Destination::Domain(host.into(), port))
}

/// A login as the server checks it.
struct Login {
    enabled: bool,
    keys: Vec<PublicKey>,
    /// SHA-256 of the password, so every comparison has the same length.
    password: Option<[u8; 32]>,
}

/// A rule's SSH inbound, ready to serve.
pub struct Server {
    pub config: Arc<russh::server::Config>,
    logins: HashMap<String, Login>,
    pub allow_private_destinations: bool,
    pub max_concurrent_channels: u32,
    pub max_unauthenticated: u32,
    pub handshake_timeout: Duration,
}

impl Server {
    /// Prepares `config` for `rule`; the agent refuses an empty host key,
    /// which means the controller did not add the managed one.
    pub fn new(config: &ServerConfig, rule: &Rule) -> Result<Self> {
        ensure!(
            !config.host_key.is_empty(),
            "the managed SSH host key of rule {} is missing",
            rule.id
        );
        config.validate(rule)?;
        let host = host_key(&config.host_key)?;
        let mut logins = HashMap::new();
        for user in &config.users {
            logins.insert(
                user.login.clone(),
                Login {
                    enabled: user.enabled,
                    keys: user
                        .authorized_keys
                        .iter()
                        .map(|line| client_key(line))
                        .collect::<Result<_>>()?,
                    password: user
                        .password
                        .as_ref()
                        .map(|password| Sha256::digest(password.as_bytes()).into()),
                },
            );
        }
        Ok(Self {
            config: Arc::new(russh_config(host, rule.idle_timeout_secs)),
            logins,
            allow_private_destinations: config.allow_private_destinations,
            max_concurrent_channels: config.max_concurrent_channels,
            max_unauthenticated: config.max_unauthenticated,
            handshake_timeout: Duration::from_secs(config.handshake_timeout_secs),
        })
    }

    /// Whether `login` may sign in with `key` using `algorithm`: never with
    /// SHA-1 RSA signatures.
    pub fn accepts_key(&self, login: &str, key: &PublicKey, algorithm: &Algorithm) -> bool {
        if *algorithm == (Algorithm::Rsa { hash: None }) {
            return false;
        }
        self.logins.get(login).is_some_and(|entry| {
            entry.enabled
                && entry
                    .keys
                    .iter()
                    .any(|known| known.key_data() == key.key_data())
        })
    }

    /// Whether `login` may sign in with `password`. The comparison takes the
    /// same path whatever the lengths, and for unknown logins.
    pub fn accepts_password(&self, login: &str, password: &str) -> bool {
        let offered: [u8; 32] = Sha256::digest(password.as_bytes()).into();
        let entry = self.logins.get(login);
        let expected = entry.and_then(|entry| entry.password).unwrap_or([0; 32]);
        let matched = bool::from(offered.ct_eq(&expected));
        matched && entry.is_some_and(|entry| entry.enabled && entry.password.is_some())
    }
}

/// russh's settings for a rule whose idle timeout is `idle_timeout_secs`.
fn russh_config(host: PrivateKey, idle_timeout_secs: u64) -> russh::server::Config {
    use russh::{MethodKind, MethodSet, Preferred, cipher};
    use std::borrow::Cow;
    russh::server::Config {
        server_id: server_id(),
        methods: MethodSet::from(&[MethodKind::PublicKey, MethodKind::Password][..]),
        auth_rejection_time: Duration::from_secs(1),
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: vec![host],
        // The server never starts a key re-exchange: the limits are set
        // past reach on purpose, bypassing `Limits::new`'s 1 GiB assertion.
        // While a server-started exchange waits for the client, russh still
        // takes channel-open requests and queues their replies without a
        // bound (docs/SSH.md). Clients re-key on their own (OpenSSH and Go's
        // x/crypto/ssh by default); a client-started exchange makes russh
        // disconnect a client that opens channels before finishing it.
        limits: russh::Limits {
            rekey_write_limit: usize::MAX,
            rekey_read_limit: usize::MAX,
            // tokio clamps the sleep to about 30 years.
            rekey_time_limit: Duration::from_secs(u64::MAX / 4),
        },
        window_size: WINDOW_SIZE,
        maximum_packet_size: MAXIMUM_PACKET_SIZE,
        channel_buffer_size: CHANNEL_BUFFER_SIZE,
        preferred: Preferred {
            // No SHA-1 signatures: russh's list without `ssh-rsa`, so
            // `server-sig-algs` does not offer it either.
            key: Cow::Owned(
                Preferred::DEFAULT
                    .key
                    .iter()
                    .filter(|algorithm| **algorithm != Algorithm::Rsa { hash: None })
                    .cloned()
                    .collect(),
            ),
            // AEAD ciphers only: without them a key could outlive the data
            // bound of a CTR cipher, as the server never re-keys.
            cipher: Cow::Borrowed(&[cipher::CHACHA20_POLY1305, cipher::AES_256_GCM]),
            ..Preferred::DEFAULT
        },
        max_auth_attempts: MAX_AUTH_ATTEMPTS,
        inactivity_timeout: Some(Duration::from_secs(
            idle_timeout_secs.max(MIN_INACTIVITY_SECS),
        )),
        keepalive_interval: Some(KEEPALIVE_INTERVAL),
        keepalive_max: KEEPALIVE_MAX,
        nodelay: true,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests;
