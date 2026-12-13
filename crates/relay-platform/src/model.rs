use anyhow::{Result, bail, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    time::{SystemTime, UNIX_EPOCH},
};

pub const API_VERSION: u32 = 1;
pub const MAX_RULES: usize = 512;
pub const MAX_LISTENERS: usize = 4096;
pub const MAX_COUNTER: u64 = i64::MAX as u64;

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
    Both,
}

impl Protocol {
    pub fn tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::Both)
    }
    pub fn udp(self) -> bool {
        matches!(self, Self::Udp | Self::Both)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Balance {
    #[default]
    WeightedRoundRobin,
    SourceHash,
    LeastConnections,
    /// Lowest probe latency among healthy targets of the best priority. Exchange
    /// probes measure through any downstream relays to the final service.
    LowestLatency,
    /// Uniform choice among the usable targets of the best priority; weights
    /// are ignored. Agents older than this value reject the configuration.
    Random,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// Socket address or DNS name:port. IPv6 literals require brackets.
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<RuleRef>,
    #[serde(default = "one")]
    pub weight: u16,
    /// Lower values are preferred; weights balance targets at the same priority.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub priority: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sessions: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsClient>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_protocol: Option<ProxyOutbound>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub websocket: Option<WebSocketClient>,
    /// TCP connections kept open to this target ahead of demand, ready up to
    /// their PROXY header. The next hop must accept pre-warmed connections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prewarm: Option<u16>,
    /// Maintenance: new sessions use this target only when no other target
    /// is usable; existing sessions continue. Omitted when false so agents
    /// older than this field accept the config.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub draining: bool,
    /// Hard pause: no new sessions at all, not even as a last resort;
    /// existing sessions continue and health probes keep running. Omitted
    /// when false so agents older than this field accept the config.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub paused: bool,
    /// With `paused`, the pause ends at this time (ms since the Unix epoch,
    /// on the agent's clock) without a new revision. None pauses until the
    /// operator resumes the target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_until_ms: Option<i64>,
}
pub const MAX_PREWARM: u16 = 32;
impl Target {
    /// Whether the target takes no new sessions at `now` (ms since the epoch).
    pub fn paused_at(&self, now: i64) -> bool {
        self.paused && self.paused_until_ms.is_none_or(|until| now < until)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleRef {
    pub node_id: String,
    pub rule_id: String,
}
fn is_zero(value: &u16) -> bool {
    *value == 0
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSocketServer {
    pub path: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub allowed_origins: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSocketClient {
    pub path: String,
    pub host: String,
    #[serde(default)]
    pub origin: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyVersion {
    V1,
    V2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyAccept {
    V1,
    V2,
    Any,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyPlacement {
    #[default]
    BeforeTls,
    InsideTls,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyInbound {
    pub version: ProxyAccept,
    pub trusted_sources: Vec<IpNet>,
    #[serde(default)]
    pub placement: ProxyPlacement,
    #[serde(default = "proxy_header_limit")]
    pub max_header_bytes: u32,
    /// Wait up to [`PREWARM_WAIT_MS`] instead of the connect timeout for the
    /// header, so an upstream relay can open connections before clients arrive.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accept_prewarmed: bool,
}
/// How long a relay accepting pre-warmed connections waits for their header.
pub const PREWARM_WAIT_MS: u64 = 30_000;
/// How long an upstream keeps a pre-warmed connection before replacing it,
/// well inside the downstream's wait.
pub const PREWARM_MAX_AGE_MS: u64 = 20_000;
fn proxy_header_limit() -> u32 {
    4096
}
impl ProxyInbound {
    pub fn trusts(&self, peer: IpAddr) -> bool {
        self.trusted_sources
            .iter()
            .any(|network| network.contains(&canonical_ip(peer)))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyOutbound {
    pub version: ProxyVersion,
    #[serde(default)]
    pub placement: ProxyPlacement,
    #[serde(default)]
    pub checksum: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsServer {
    /// Local profile ID, never an arbitrary filename or a private key.
    pub identity: String,
    /// When present, require a client certificate signed by this CA profile.
    pub client_ca: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsClient {
    pub server_name: String,
    /// None uses the bundled public root store; Some selects a local CA profile.
    pub ca: Option<String>,
    /// Optional client certificate for mutually authenticated TLS.
    pub identity: Option<String>,
}
fn one() -> u16 {
    1
}
fn connect_timeout() -> u64 {
    5_000
}
fn idle_timeout() -> u64 {
    120
}
fn max_connections() -> u32 {
    4_096
}
fn udp_sessions() -> u32 {
    1_024
}
fn enabled() -> bool {
    true
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortMapping {
    #[default]
    Fixed,
    Offset,
}
impl PortMapping {
    fn fixed(&self) -> bool {
        *self == Self::Fixed
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundBind {
    pub ip: Option<IpAddr>,
    pub interface: Option<String>,
}

pub(crate) fn validate_bind(bind: &OutboundBind) -> Result<()> {
    ensure!(
        bind.ip.is_some() || bind.interface.is_some(),
        "outbound binding requires an IP or interface"
    );
    if let Some(ip) = bind.ip {
        ensure!(
            !ip.is_unspecified() && !ip.is_multicast() && canonical_ip(ip) == ip,
            "outbound IP must be a specific unicast address"
        );
    }
    if let Some(name) = &bind.interface {
        ensure!(
            !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(&c)),
            "invalid outbound interface name"
        );
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsCache {
    #[serde(default)]
    pub servers: Vec<SocketAddr>,
    #[serde(default = "dns_capacity")]
    pub capacity: u32,
    #[serde(default = "dns_max_ttl")]
    pub max_ttl_secs: u32,
    #[serde(default = "dns_negative_ttl")]
    pub negative_max_ttl_secs: u32,
}
fn dns_capacity() -> u32 {
    1024
}
fn dns_max_ttl() -> u32 {
    300
}
fn dns_negative_ttl() -> u32 {
    5
}

pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v) => v.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    }
}
pub fn canonical_address(address: SocketAddr) -> SocketAddr {
    if address.ip() != canonical_ip(address.ip()) {
        SocketAddr::new(canonical_ip(address.ip()), address.port())
    } else {
        address
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_gateway: Option<crate::gateway::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mptcp: Option<crate::mptcp::Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_multipath: Option<crate::multipath::ServerConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_multipath: Option<crate::multipath::ClientConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check: Option<crate::health::HealthCheck>,
    /// Address that predecessor nodes use to reach this listener/range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertise: Option<String>,
    /// Controller-assigned hierarchical budgets. Empty means no global budget.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub budget_ids: Vec<String>,
    pub id: String,
    pub tenant_id: String,
    pub owner_id: String,
    pub name: String,
    pub listen: SocketAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_end_port: Option<u16>,
    #[serde(default, skip_serializing_if = "PortMapping::fixed")]
    pub port_mapping: PortMapping,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_bind: Option<OutboundBind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_cache: Option<DnsCache>,
    pub protocol: Protocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_tls: Option<TlsServer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_proxy: Option<ProxyInbound>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_websocket: Option<WebSocketServer>,
    /// A Shadowsocks server: each client names its destination, so the rule
    /// has no targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_shadowsocks: Option<crate::shadowsocks::ServerConfig>,
    /// A SOCKS5 CONNECT server with optional username/password authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_socks5: Option<crate::socks5::ServerConfig>,
    /// An HTTP CONNECT proxy server with optional Basic authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_http_connect: Option<crate::http_connect::ServerConfig>,
    /// Managed HTTP/2 CONNECT, with Basic and/or hashed Bearer credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_http2_connect: Option<crate::http2_connect::ServerConfig>,
    /// A managed SSH server whose clients forward TCP through it
    /// (`direct-tcpip` only). Each client names its destination, so the rule
    /// has no targets. Only agents that report the capability get such
    /// rules; older agents reject the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_ssh: Option<crate::ssh::ServerConfig>,
    /// The upstream proxy that a SOCKS5, HTTP CONNECT, HTTP/2 CONNECT or
    /// Shadowsocks rule reaches its clients' destinations through. Only
    /// agents that report the capability get such rules; older agents
    /// reject the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_proxy: Option<crate::egress::Config>,
    pub targets: Vec<Target>,
    #[serde(default)]
    pub balance: Balance,
    #[serde(default = "enabled")]
    pub enabled: bool,
    #[serde(default = "connect_timeout")]
    pub connect_timeout_ms: u64,
    #[serde(default = "idle_timeout")]
    pub idle_timeout_secs: u64,
    #[serde(default = "max_connections")]
    pub max_connections: u32,
    #[serde(default = "udp_sessions")]
    pub udp_max_sessions: u32,
    /// Combined admitted application payload bytes, upload + download.
    pub quota_bytes: Option<u64>,
    /// Unix milliseconds. Enforcement is local to the agent.
    pub expires_at_ms: Option<i64>,
    /// Combined application bytes/second, shared by every session in this rule.
    pub rate_bytes_per_sec: Option<u64>,
    /// Upload, download and burst limits next to `rate_bytes_per_sec`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limits: Option<RateLimits>,
    /// A new explicit billing period gets a new identifier. Never inferred from wall time.
    pub meter_epoch: String,
    #[serde(default)]
    pub allow_sources: Vec<IpNet>,
    #[serde(default)]
    pub deny_sources: Vec<IpNet>,
    /// Destination IP/CIDR/domain allowlist; empty means all not denied.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_destinations: Vec<String>,
    /// Destination denylist; evaluated before the allowlist.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_destinations: Vec<String>,
    /// Destination port allowlist (`443`, `8000-8080`, `*`); empty means all.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_destination_ports: Vec<String>,
    /// Destination port denylist; evaluated before the allowlist.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_destination_ports: Vec<String>,
    /// The inbound firewall rule set this rule's clients must pass, after
    /// the server's and before `allow_sources`/`deny_sources`. The set
    /// itself comes with the agent's firewall policy. Only agents that
    /// report the capability get such rules; older agents reject the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall_inbound_set: Option<String>,
    /// The public end of this panel-managed reverse tunnel: the one target
    /// is connected by the tunnel's private server, not by this node. Only
    /// agents that report the capability get such rules; older agents
    /// reject the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverse_tunnel: Option<String>,
}

impl Rule {
    pub fn mptcp_inbound(&self) -> crate::mptcp::Mode {
        self.mptcp.unwrap_or_default().inbound
    }
    pub fn mptcp_outbound(&self) -> crate::mptcp::Mode {
        self.mptcp.unwrap_or_default().outbound
    }
    pub fn listen_addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        (self.listen.port()..=self.listen_end_port.unwrap_or(self.listen.port())).map(|port| {
            let mut address = self.listen;
            address.set_port(port);
            address
        })
    }
    pub fn target_address(&self, index: usize, listen_port: u16) -> Result<String> {
        let target = &self.targets[index].address;
        if self.port_mapping == PortMapping::Fixed {
            return Ok(target.clone());
        }
        ensure!(
            (self.listen.port()..=self.listen_end_port.unwrap_or(self.listen.port()))
                .contains(&listen_port),
            "incoming port lies outside its rule"
        );
        let (host, port) = target
            .rsplit_once(':')
            .ok_or_else(|| anyhow::anyhow!("invalid target"))?;
        let port = port
            .parse::<u16>()?
            .checked_add(listen_port - self.listen.port())
            .ok_or_else(|| anyhow::anyhow!("mapped target port exceeds 65535"))?;
        Ok(format!("{host}:{port}"))
    }
    pub fn uses_tls(&self) -> bool {
        self.inbound_tls.is_some() || self.targets.iter().any(|t| t.tls.is_some())
    }
    pub fn validate(&self) -> Result<()> {
        if let Some(gateway) = &self.protocol_gateway {
            gateway.validate(self)?;
        }
        if let Some(tunnel) = &self.reverse_tunnel {
            ensure!(identifier(tunnel), "invalid reverse tunnel id");
            ensure!(
                self.targets.len() == 1
                    && self.targets.iter().all(|t| t.via.is_none()
                        && t.tls.is_none()
                        && t.proxy_protocol.is_none()
                        && t.websocket.is_none()
                        && t.prewarm.is_none()),
                "a reverse tunnel's public end has one target, reached through the tunnel"
            );
            ensure!(
                self.listen_end_port.is_none()
                    && self.port_mapping == PortMapping::Fixed
                    && self.advertise.is_none()
                    && self.protocol_gateway.is_none()
                    && self.inbound_tls.is_none()
                    && self.inbound_proxy.is_none()
                    && self.inbound_websocket.is_none()
                    && self.inbound_shadowsocks.is_none()
                    && self.inbound_socks5.is_none()
                    && self.inbound_http_connect.is_none()
                    && self.inbound_http2_connect.is_none()
                    && self.inbound_multipath.is_none()
                    && self.outbound_multipath.is_none()
                    && self.outbound_bind.is_none()
                    && self.dns_cache.is_none()
                    && self.health_check.is_none(),
                "a reverse tunnel's public end is a plain listener on one port"
            );
        }
        if let Some(policy) = self.mptcp {
            policy.validate(self.protocol.tcp())?;
        }
        crate::multipath::validate_rule(self)?;
        if let Some(set) = &self.firewall_inbound_set {
            ensure!(identifier(set), "invalid firewall rule set id");
        }
        crate::destination_acl::DestinationPolicy::parse_with_ports(
            &self.allow_destinations,
            &self.deny_destinations,
            &self.allow_destination_ports,
            &self.deny_destination_ports,
        )?;
        ensure!(
            [
                self.inbound_shadowsocks.is_some(),
                self.inbound_socks5.is_some(),
                self.inbound_http_connect.is_some(),
                self.inbound_http2_connect.is_some()
            ]
            .into_iter()
            .filter(|enabled| *enabled)
            .count()
                <= 1,
            "a rule cannot combine proxy inbounds"
        );
        if let Some(config) = &self.inbound_http2_connect {
            config.validate()?;
            ensure!(
                self.protocol == Protocol::Tcp,
                "HTTP/2 CONNECT requires TCP"
            );
            ensure!(
                self.inbound_websocket.is_none()
                    && self.inbound_multipath.is_none()
                    && self.outbound_multipath.is_none()
                    && self.health_check.is_none(),
                "HTTP/2 CONNECT cannot combine WebSocket, multipath or target health probes"
            );
        }
        if let Some(config) = &self.inbound_ssh {
            config.validate(self)?;
        }
        crate::shadowsocks::validate_rule(self)?;
        crate::egress::validate_rule(self)?;
        if let Some(config) = &self.inbound_socks5 {
            crate::socks5::validate(config)?;
            ensure!(
                self.inbound_shadowsocks.is_none() && self.inbound_http_connect.is_none(),
                "a rule cannot combine proxy inbounds"
            );
            ensure!(
                matches!(self.protocol, Protocol::Tcp | Protocol::Both),
                "the SOCKS5 inbound requires a TCP control listener"
            );
            ensure!(
                self.protocol != Protocol::Both || self.listen_end_port.is_none(),
                "SOCKS5 UDP ASSOCIATE requires a single listen port"
            );
        }
        if let Some(config) = &self.inbound_http_connect {
            crate::http_connect::validate(config)?;
            ensure!(
                self.inbound_shadowsocks.is_none() && self.inbound_socks5.is_none(),
                "a rule cannot combine proxy inbounds"
            );
            ensure!(
                self.protocol == Protocol::Tcp,
                "the HTTP CONNECT inbound supports TCP only"
            );
        }
        if let Some(health) = &self.health_check {
            health.validate(self.protocol)?;
        }
        ensure!(
            self.balance != Balance::LowestLatency || self.health_check.is_some(),
            "lowest_latency selection requires a health check to measure targets"
        );
        if let Some(address) = &self.advertise {
            validate_target(address)?;
        }
        ensure!(
            self.budget_ids.len() <= 8
                && self.budget_ids.iter().all(|id| identifier(id))
                && self.budget_ids.iter().collect::<HashSet<_>>().len() == self.budget_ids.len(),
            "invalid or duplicate budget bindings"
        );
        ensure!(
            !self.uses_tls() || self.protocol == Protocol::Tcp,
            "TLS requires TCP-only forwarding; UDP cannot silently bypass encryption"
        );
        if let Some(tls) = &self.inbound_tls {
            ensure!(
                identifier(&tls.identity) && tls.client_ca.as_ref().is_none_or(|id| identifier(id)),
                "invalid inbound TLS profile ID"
            );
        }
        ensure!(
            self.protocol == Protocol::Tcp
                || (self.inbound_websocket.is_none()
                    && self.targets.iter().all(|t| t.websocket.is_none())),
            "WebSocket byte streams require TCP-only forwarding"
        );
        if let Some(ws) = &self.inbound_websocket {
            crate::websocket::validate_server(ws)?;
        }
        if let Some(proxy) = &self.inbound_proxy {
            ensure!(
                !proxy.trusted_sources.is_empty() && proxy.trusted_sources.len() <= 256,
                "PROXY input requires 1..256 explicitly trusted source networks"
            );
            ensure!(
                (16..=65551).contains(&proxy.max_header_bytes),
                "PROXY header limit must be 16..65551 bytes"
            );
            ensure!(
                !self.protocol.udp() || proxy.version == ProxyAccept::V2,
                "UDP PROXY input requires v2"
            );
            ensure!(
                proxy.placement != ProxyPlacement::InsideTls || self.inbound_tls.is_some(),
                "PROXY inside TLS requires inbound TLS"
            );
        }
        for (name, value) in [
            ("id", &self.id),
            ("tenant_id", &self.tenant_id),
            ("owner_id", &self.owner_id),
            ("meter_epoch", &self.meter_epoch),
        ] {
            ensure!(identifier(value), "invalid {name}");
        }
        ensure!(
            !self.name.trim().is_empty() && self.name.len() <= 120,
            "name must contain 1..120 bytes"
        );
        ensure!(
            self.listen.port() != 0,
            "listen port 0 is not a stable configuration"
        );
        ensure!(
            !self.listen.ip().is_multicast(),
            "multicast listeners are unsupported"
        );
        ensure!(
            self.listen.ip() == canonical_ip(self.listen.ip()),
            "use an IPv4 listener instead of an IPv4-mapped IPv6 address"
        );
        let end = self.listen_end_port.unwrap_or(self.listen.port());
        ensure!(
            end >= self.listen.port() && end - self.listen.port() < 256,
            "a listener range must contain 1..256 ports"
        );
        if let Some(bind) = &self.outbound_bind {
            validate_bind(bind)?;
        }
        if let Some(dns) = &self.dns_cache {
            ensure!(
                dns.servers.len() <= 4
                    && dns.servers.iter().all(|s| s.port() != 0
                        && !s.ip().is_unspecified()
                        && !s.ip().is_multicast()),
                "DNS requires at most four unicast resolver addresses"
            );
            ensure!(
                (1..=4096).contains(&dns.capacity)
                    && dns.max_ttl_secs <= 3600
                    && dns.negative_max_ttl_secs <= 60,
                "DNS cache limits exceeded"
            );
        }
        if self.protocol_gateway.is_some()
            || self.inbound_shadowsocks.is_some()
            || self.inbound_socks5.is_some()
            || self.inbound_http_connect.is_some()
            || self.inbound_http2_connect.is_some()
            || self.inbound_ssh.is_some()
        {
            ensure!(
                self.targets.is_empty(),
                "a proxy inbound connects where each client asks; it has no targets"
            );
        } else {
            ensure!(
                !self.targets.is_empty() && self.targets.len() <= 32,
                "requires 1..32 targets"
            );
        }
        let mut targets = HashSet::new();
        let encrypted_targets = self.targets.first().is_some_and(|t| t.tls.is_some());
        for target in &self.targets {
            ensure!(
                target
                    .max_sessions
                    .is_none_or(|n| (1..=1_000_000).contains(&n)),
                "target session limit must be 1..1000000"
            );
            if let Some(reference) = &target.via {
                ensure!(
                    identifier(&reference.node_id) && identifier(&reference.rule_id),
                    "invalid next-hop reference"
                );
            }
            if let Some(ws) = &target.websocket {
                crate::websocket::validate_client(ws)?;
            }
            if let Some(count) = target.prewarm {
                ensure!(
                    (1..=MAX_PREWARM).contains(&count),
                    "pre-warmed connections must be 1..{MAX_PREWARM}"
                );
                ensure!(
                    target.proxy_protocol.is_some(),
                    "pre-warmed connections are activated by a PROXY header; enable PROXY for the target"
                );
                ensure!(
                    self.protocol.tcp() && self.outbound_multipath.is_none(),
                    "pre-warmed connections apply to plain TCP targets"
                );
                ensure!(
                    self.port_mapping == PortMapping::Fixed || self.listen_end_port.is_none(),
                    "pre-warmed connections require one target port"
                );
            }
            if let Some(proxy) = &target.proxy_protocol {
                ensure!(
                    !self.protocol.udp() || proxy.version == ProxyVersion::V2,
                    "UDP PROXY output requires v2"
                );
                ensure!(
                    !proxy.checksum || proxy.version == ProxyVersion::V2,
                    "PROXY CRC32C requires v2"
                );
                ensure!(
                    proxy.placement != ProxyPlacement::InsideTls || target.tls.is_some(),
                    "PROXY inside TLS requires target TLS"
                );
            }
            ensure!(
                target.tls.is_some() == encrypted_targets,
                "all targets in a rule must use the same TLS mode; plaintext downgrade is forbidden"
            );
            if let Some(tls) = &target.tls {
                ensure!(
                    tls.ca.as_ref().is_none_or(|id| identifier(id))
                        && tls.identity.as_ref().is_none_or(|id| identifier(id)),
                    "invalid outbound TLS profile ID"
                );
                tokio_rustls::rustls::pki_types::ServerName::try_from(tls.server_name.as_str())
                    .map_err(|_| anyhow::anyhow!("invalid TLS server name"))?;
            }
            validate_target(&target.address)?;
            let (_, port) = target.address.rsplit_once(':').unwrap();
            ensure!(
                self.port_mapping != PortMapping::Offset
                    || port
                        .parse::<u16>()?
                        .checked_add(end - self.listen.port())
                        .is_some(),
                "mapped target port range exceeds 65535"
            );
            if let (Some(ip), Ok(address)) = (
                self.outbound_bind.as_ref().and_then(|b| b.ip),
                target.address.parse::<SocketAddr>(),
            ) {
                ensure!(
                    ip.is_ipv4() == canonical_address(address).is_ipv4(),
                    "outbound IP and literal target must use the same address family"
                );
            }
            ensure!(
                target.weight > 0 && target.weight <= 1000,
                "target weight must be 1..1000"
            );
            // An elapsed time stays valid: the agent simply uses the target again.
            ensure!(
                target
                    .paused_until_ms
                    .is_none_or(|until| target.paused && until > 0),
                "paused_until_ms requires paused and a positive time"
            );
            ensure!(targets.insert(&target.address), "duplicate target");
            // A tunnel's target is on another server.
            ensure!(
                self.reverse_tunnel.is_some() || target.address != self.listen.to_string(),
                "direct forwarding loop"
            );
        }
        ensure!(
            (100..=60_000).contains(&self.connect_timeout_ms),
            "connect timeout must be 100..60000 ms"
        );
        ensure!(
            (1..=86_400).contains(&self.idle_timeout_secs),
            "idle timeout must be 1..86400 seconds"
        );
        ensure!(
            (1..=1_000_000).contains(&self.max_connections),
            "invalid connection limit"
        );
        ensure!(
            (1..=100_000).contains(&self.udp_max_sessions),
            "invalid UDP session limit"
        );
        ensure!(
            self.quota_bytes.is_none_or(|q| q <= MAX_COUNTER),
            "quota exceeds database range"
        );
        ensure!(
            self.rate_bytes_per_sec
                .is_none_or(|q| (1..=MAX_RATE).contains(&q)),
            "invalid byte rate"
        );
        if let Some(limits) = &self.rate_limits {
            limits.validate(self.rate_bytes_per_sec)?;
        }
        ensure!(
            self.allow_sources.len() <= 256 && self.deny_sources.len() <= 256,
            "too many source networks"
        );
        ensure!(
            self.allow_destinations.len() <= 256
                && self.deny_destinations.len() <= 256
                && self.allow_destination_ports.len() <= 256
                && self.deny_destination_ports.len() <= 256,
            "too many destination patterns"
        );
        Ok(())
    }

    pub fn permits(&self, ip: std::net::IpAddr) -> bool {
        // Gateway public source ACLs are enforced before its SOCKS outbound.
        // This native listener is loopback-only and requires a private per-generation credential.
        if self.protocol_gateway.is_some() {
            return ip.is_loopback();
        }
        let ip = match ip {
            std::net::IpAddr::V6(v) => v.to_ipv4_mapped().map(std::net::IpAddr::V4).unwrap_or(ip),
            _ => ip,
        };
        !self.deny_sources.iter().any(|n| n.contains(&ip))
            && (self.allow_sources.is_empty() || self.allow_sources.iter().any(|n| n.contains(&ip)))
    }
}

pub fn validate_target(address: &str) -> Result<()> {
    ensure!(
        address.len() <= 300 && !address.contains(['/', '\\', '@', ' ', '\n', '\r']),
        "invalid target address"
    );
    if let Ok(addr) = address.parse::<SocketAddr>() {
        ensure!(
            addr.port() != 0 && !addr.ip().is_unspecified() && !addr.ip().is_multicast(),
            "invalid target IP/port"
        );
        return Ok(());
    }
    let Some((host, port)) = address.rsplit_once(':') else {
        bail!("target requires host:port");
    };
    ensure!(
        port.parse::<u16>().is_ok_and(|p| p != 0),
        "invalid target port"
    );
    ensure!(!host.is_empty() && host.len() <= 253, "invalid target host");
    for label in host.trim_end_matches('.').split('.') {
        ensure!(
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "invalid DNS target; use bracketed IPv6 literals"
        );
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub api_version: u32,
    pub node_id: String,
    pub revision: u64,
    pub rules: Vec<Rule>,
    /// Combined application bytes/second across every rule on this node.
    /// Omitted when unset so agents older than this field accept the config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_bytes_per_sec: Option<u64>,
    /// Upload, download and burst limits across every rule on this node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limits: Option<RateLimits>,
}

/// Largest byte rate any speed limit takes.
pub const MAX_RATE: u64 = 1_000_000_000_000;
/// Longest burst time.
pub const MAX_BURST_SECS: u32 = 86_400;

/// A faster rate B that a speed limit with sustained rate S allows for a
/// while. Burst credit holds (B − S) × W bytes and starts full: sending
/// above S spends it at (rate − S), sending below S earns it back at
/// (S − rate) up to that capacity, and without credit the limit is S.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Burst {
    /// B, above the sustained rate.
    pub bytes_per_sec: u64,
    /// W: how long a full credit lasts at B.
    pub secs: u32,
}
impl Burst {
    /// (B − S) × W bytes for sustained rate `sustained`.
    pub fn capacity(&self, sustained: u64) -> u64 {
        self.bytes_per_sec
            .saturating_sub(sustained)
            .saturating_mul(u64::from(self.secs))
    }
}

/// Which bytes a speed limit counts. Upload is what a hop's client sends
/// toward its target, download what comes back from the target.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateDirection {
    Combined,
    Upload,
    Download,
}

/// Speed limits next to a combined `rate_bytes_per_sec`: upload-only and
/// download-only limits, and a burst on any limit that is set. Every limit
/// that is set applies at once. The controller leaves the object out when
/// it is empty and sends it only to agents that report support, because
/// older agents reject unknown fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bytes_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bytes_per_sec: Option<u64>,
    /// Burst of the combined `rate_bytes_per_sec`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<Burst>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_burst: Option<Burst>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_burst: Option<Burst>,
}
impl RateLimits {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
    /// `None` for an empty set, so it is left out of the configuration.
    pub fn normalized(limits: Option<Self>) -> Option<Self> {
        limits.filter(|l| !l.is_empty())
    }
    /// The three limits with `combined` as the combined rate: sustained
    /// rate and burst, by direction.
    pub fn lanes(
        limits: Option<&Self>,
        combined: Option<u64>,
    ) -> [(RateDirection, Option<u64>, Option<Burst>); 3] {
        let l = limits.copied().unwrap_or_default();
        [
            (RateDirection::Combined, combined, l.burst),
            (
                RateDirection::Upload,
                l.upload_bytes_per_sec,
                l.upload_burst,
            ),
            (
                RateDirection::Download,
                l.download_bytes_per_sec,
                l.download_burst,
            ),
        ]
    }
    /// Checks the limits next to the combined rate they extend.
    pub fn validate(&self, combined: Option<u64>) -> Result<()> {
        for (direction, sustained, burst) in Self::lanes(Some(self), combined) {
            let name = match direction {
                RateDirection::Combined => "combined",
                RateDirection::Upload => "upload",
                RateDirection::Download => "download",
            };
            ensure!(
                sustained.is_none_or(|r| (1..=MAX_RATE).contains(&r)),
                "invalid {name} byte rate"
            );
            if let Some(burst) = burst {
                let Some(sustained) = sustained else {
                    bail!("a {name} burst needs a {name} speed limit");
                };
                ensure!(
                    burst.bytes_per_sec > sustained && burst.bytes_per_sec <= MAX_RATE,
                    "the {name} burst rate must be above its speed limit and at most {MAX_RATE} bytes/second"
                );
                ensure!(
                    (1..=MAX_BURST_SECS).contains(&burst.secs),
                    "burst time must be 1..{MAX_BURST_SECS} seconds"
                );
            }
        }
        Ok(())
    }
}

/// For publish requests: a missing field is `None` (keep), `null` is
/// `Some(None)` (clear) and a number is `Some(Some(n))` (set).
pub fn explicit<'de, D, T>(d: D) -> std::result::Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

impl NodeConfig {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.api_version == API_VERSION,
            "unsupported config schema version"
        );
        ensure!(identifier(&self.node_id), "invalid node_id");
        ensure!(self.revision <= MAX_COUNTER, "revision out of range");
        ensure!(self.rules.len() <= MAX_RULES, "too many rules");
        ensure!(
            self.rate_bytes_per_sec
                .is_none_or(|q| (1..=MAX_RATE).contains(&q)),
            "invalid node byte rate"
        );
        if let Some(limits) = &self.rate_limits {
            limits
                .validate(self.rate_bytes_per_sec)
                .map_err(|error| anyhow::anyhow!("node speed limit: {error}"))?;
        }
        let multipath_payload: u64 = self
            .rules
            .iter()
            .filter(|r| r.enabled)
            .map(|r| {
                r.inbound_multipath
                    .as_ref()
                    .map_or(0, |s| s.limits.payload_bound())
                    + r.outbound_multipath
                        .as_ref()
                        .map_or(0, |s| s.limits.payload_bound())
            })
            .sum();
        ensure!(
            multipath_payload <= 512 * 1024 * 1024,
            "node multipath send/reorder reservation exceeds 512 MiB"
        );
        ensure!(
            self.rules
                .iter()
                .filter(|r| r.enabled && r.protocol_gateway.is_some())
                .count()
                <= crate::gateway::MAX_GATEWAYS,
            "at most 64 protocol gateways per node"
        );
        let mut ids = HashSet::new();
        let mut listeners = HashSet::new();
        let mut policies = HashSet::new();
        for rule in &self.rules {
            rule.validate()?;
            ensure!(ids.insert(&rule.id), "duplicate rule id");
            if rule.enabled {
                if let Some(policy) = &rule.dns_cache {
                    policies.insert(policy);
                }
                for address in rule.listen_addresses() {
                    for protocol in [true, false] {
                        if (protocol && rule.protocol.tcp()) || (!protocol && rule.protocol.udp()) {
                            ensure!(listeners.insert((address, protocol)), "duplicate listener");
                        }
                    }
                }
            }
        }
        ensure!(
            listeners.len() <= MAX_LISTENERS,
            "node exceeds 4096 TCP/UDP listeners"
        );
        ensure!(
            policies.len() <= 16,
            "node exceeds sixteen DNS cache policies"
        );
        ensure!(
            self.rules
                .iter()
                .map(crate::health::endpoint_count)
                .sum::<usize>()
                <= crate::health::MAX_ENDPOINTS,
            "node exceeds 256 health-check endpoints (target, mapped port and protocol)"
        );
        crate::routing::validate_static(self)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    pub rule_id: String,
    pub meter_epoch: String,
    pub sequence: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UsageAck {
    pub rule_id: String,
    pub meter_epoch: String,
    pub sequence: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineStats {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_gateway: Option<crate::gateway::Snapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mptcp: Option<crate::mptcp::Snapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_recovery: Option<crate::budget::BudgetRecoveryStats>,
    /// Sent only after the controller sent [`SyncResponse::mptcp_paths`], so
    /// older controllers never receive the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mptcp_paths: Option<crate::mptcp::paths::Report>,
    /// Sent only after the controller sent [`SyncResponse::authoritative_dns`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authoritative_dns: Option<crate::dns_authoritative::ServeStats>,
    /// Sent only after the controller sent [`SyncResponse::wireguard`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard: Option<crate::wireguard::Report>,
    /// Sent only after the controller sent [`SyncResponse::reverse_tunnels`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverse_tunnel: Option<crate::reverse_tunnel::Report>,
    /// Sent only after the controller sent [`SyncResponse::rate_limits`];
    /// that it is sent tells the controller this agent enforces
    /// [`RateLimits`] and directional user shares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limits: Option<RateLimitReport>,
    /// Sent only after the controller sent [`SyncResponse::speed_test`];
    /// that it is sent tells the controller this agent runs speed tests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_test: Option<crate::speed_test::Report>,
    /// Sent only after the controller sent [`SyncResponse::live_connections`];
    /// that it is sent tells the controller this agent keeps live sessions
    /// and block records. The controller takes it out before keeping stats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_connections: Option<crate::connections::Report>,
    /// Sent only after the controller sent [`SyncResponse::egress_proxy`];
    /// that it is sent tells the controller this agent reaches rules'
    /// destinations through their egress proxies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_proxy: Option<crate::egress::Report>,
    /// Sent only after the controller sent [`SyncResponse::ssh_inbound`];
    /// that it is sent tells the controller this agent runs managed SSH
    /// inbounds. The controller keeps it in memory only: it never stores it
    /// in `nodes.stats_json`, which older controllers parse strictly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_inbound: Option<crate::ssh::Report>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_routing_v1: Option<crate::chain::paths::Report>,
    #[cfg(any(test, feature = "test-udp-aggregation"))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_aggregation_v1: Option<crate::chain::udp::Report>,
    /// Sent only after the controller sent [`SyncResponse::firewall`]; that
    /// it is sent tells the controller this agent enforces firewall rule
    /// sets, and which policy is in force.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall: Option<crate::firewall::Report>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multipath: Option<crate::multipath::Stats>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meter: Option<crate::metrics::MeterStats>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub active_probes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_health: Vec<crate::health::TargetHealthReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<crate::system::SystemStats>,
    pub active_tcp: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub active_http2_streams: u64,
    pub active_udp: u64,
    pub accepted_tcp: u64,
    pub rejected_connections: u64,
    pub failed_connections: u64,
    pub dropped_datagrams: u64,
    pub forwarded_upload_bytes: u64,
    pub forwarded_download_bytes: u64,
    /// New TCP connections served by a pre-warmed target connection.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub prewarmed_connections: u64,
    /// Users whose cross-node limit this agent holds a share of. Omitted when
    /// empty so controllers older than this field accept the stats.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_rates: Vec<UserRateReport>,
    /// Real TCP connection outcomes per rule hop since the agent started.
    /// Omitted when empty so controllers older than this field accept the stats.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connections: Vec<ConnectionReport>,
}
/// Completed attempts on one hop of a rule: its inbound side (`target_index`
/// is `None`: TLS, PROXY and WebSocket setup of accepted connections) or one
/// configured target (dials, including hedged dials that finished).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConnectionReport {
    pub rule_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_index: Option<usize>,
    /// The configured target address; empty for the inbound side.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_address: String,
    pub counts: ConnectionCounts,
}
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConnectionCounts {
    pub attempts: u64,
    pub connected: u64,
    /// Failures by cause; their sum is `attempts - connected`.
    pub timeout: u64,
    pub refused: u64,
    pub dns: u64,
    /// The peer closed or reset the connection during setup.
    pub closed: u64,
    pub other: u64,
    /// Setup time of the connected attempts, summed.
    pub connect_us: u64,
}
impl ConnectionCounts {
    pub fn failed(&self) -> u64 {
        self.timeout + self.refused + self.dns + self.closed + self.other
    }
    fn fields(&self) -> [u64; 8] {
        [
            self.attempts,
            self.connected,
            self.timeout,
            self.refused,
            self.dns,
            self.closed,
            self.other,
            self.connect_us,
        ]
    }
    fn from_fields(f: [u64; 8]) -> Self {
        let [
            attempts,
            connected,
            timeout,
            refused,
            dns,
            closed,
            other,
            connect_us,
        ] = f;
        Self {
            attempts,
            connected,
            timeout,
            refused,
            dns,
            closed,
            other,
            connect_us,
        }
    }
    /// What happened since `earlier`. Counters restart from zero with the
    /// agent, so when any went backwards the current values are the change.
    pub fn since(&self, earlier: &Self) -> Self {
        let (now, then) = (self.fields(), earlier.fields());
        if now.iter().zip(&then).any(|(a, b)| a < b) {
            return *self;
        }
        Self::from_fields(std::array::from_fn(|i| now[i] - then[i]))
    }
    pub fn add(&mut self, other: &Self) {
        let (a, b) = (self.fields(), other.fields());
        *self = Self::from_fields(std::array::from_fn(|i| a[i].saturating_add(b[i])));
    }
}
/// Burst credit of the rule and node limits with a burst.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RateLimitReport {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bursts: Vec<BurstReport>,
}
impl RateLimitReport {
    /// A node has at most `MAX_RULES` rules and itself, with three limits each.
    pub fn within_limits(&self) -> bool {
        self.bursts.len() <= (MAX_RULES + 1) * 3
            && self.bursts.iter().all(|b| b.rule_id.len() <= 80)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BurstReport {
    /// The rule; empty for the node's own limits.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule_id: String,
    pub direction: RateDirection,
    /// Credit left now; below `capacity_bytes` while a burst is in use or
    /// has not been earned back.
    pub credit_bytes: u64,
    pub capacity_bytes: u64,
}
/// An agent's counters for one user under a cross-node speed limit.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UserRateReport {
    pub tenant_id: String,
    pub owner_id: String,
    /// Application bytes of this user's rules since the agent started,
    /// counted while a combined share is held.
    pub bytes: u64,
    /// Time sends waited for this user's combined share since the agent started.
    pub waited_ms: u64,
    /// The combined bytes/second in force now.
    pub enforced_bytes_per_sec: Option<u64>,
    /// The upload share's counters, while one is held. Only controllers
    /// that send directional shares get them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<RateLane>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download: Option<RateLane>,
}
impl UserRateReport {
    pub fn lane(&self, direction: RateDirection) -> Option<RateLane> {
        match direction {
            RateDirection::Combined => Some(RateLane {
                bytes: self.bytes,
                waited_ms: self.waited_ms,
                enforced_bytes_per_sec: self.enforced_bytes_per_sec,
            }),
            RateDirection::Upload => self.upload,
            RateDirection::Download => self.download,
        }
    }
}
/// One share's counters in a [`UserRateReport`].
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RateLane {
    pub bytes: u64,
    pub waited_ms: u64,
    pub enforced_bytes_per_sec: Option<u64>,
}
/// This node's part of a user's total speed limit, kept for
/// [`crate::user_rate::LEASE`]; afterwards at most `fallback_bytes_per_sec`.
/// The combined part is left out only for a user with upload or download
/// limits alone, which the controller sends only to agents that report
/// support; so are `upload` and `download`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UserShare {
    pub tenant_id: String,
    pub owner_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_bytes_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_bytes_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<SharePart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download: Option<SharePart>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SharePart {
    pub rate_bytes_per_sec: u64,
    pub fallback_bytes_per_sec: u64,
}
impl UserShare {
    pub fn part(&self, direction: RateDirection) -> Option<SharePart> {
        match direction {
            RateDirection::Combined => self.rate_bytes_per_sec.map(|rate| SharePart {
                rate_bytes_per_sec: rate,
                fallback_bytes_per_sec: self.fallback_bytes_per_sec.unwrap_or(rate),
            }),
            RateDirection::Upload => self.upload,
            RateDirection::Download => self.download,
        }
    }
    pub fn set_part(&mut self, direction: RateDirection, part: Option<SharePart>) {
        match direction {
            RateDirection::Combined => {
                self.rate_bytes_per_sec = part.map(|p| p.rate_bytes_per_sec);
                self.fallback_bytes_per_sec = part.map(|p| p.fallback_bytes_per_sec);
            }
            RateDirection::Upload => self.upload = part,
            RateDirection::Download => self.download = part,
        }
    }
}
fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}
impl EngineStats {
    pub fn business_idle(&self) -> bool {
        self.active_tcp == 0
            && self.active_udp == 0
            && self
                .multipath
                .as_ref()
                .is_none_or(|stats| stats.active_sessions == 0 && stats.active_paths == 0)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<crate::lease::LeaseProof>,
    #[serde(default)]
    pub budget: Option<crate::budget::BudgetExchange>,
    pub ledger_id: String,
    #[serde(default)]
    pub need_config: bool,
    pub applied_revision: u64,
    pub apply_error: Option<String>,
    pub usage: Vec<Usage>,
    pub stats: EngineStats,
    /// New log lines. Agents send them only after the controller asked with
    /// [`SyncResponse::log_cursor`], so older controllers never receive them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logs: Option<crate::logs::Batch>,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct SyncResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_rotation: Option<crate::credential::RotationRequest>,
    pub budget: Option<crate::budget::BudgetReply>,
    /// Changes on each controller process start; prompts already-running agents
    /// to replay counters that a restored controller may have forgotten.
    pub controller_instance: String,
    pub config: Option<NodeConfig>,
    pub acknowledgements: Vec<UsageAck>,
    pub server_time_ms: i64,
    /// Every user limit this node takes part in; `None` from controllers
    /// older than cross-node limits, which agents treat as no limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_rates: Option<Vec<UserShare>>,
    /// The last log line the controller holds from this node; agents send
    /// the lines after it with their next report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_cursor: Option<crate::logs::Cursor>,
    /// The MPTCP paths this node should have; empty when none are set or the
    /// feature is off. `None` from controllers older than the feature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mptcp_paths: Option<crate::mptcp::paths::Paths>,
    /// What this node answers for the authoritative DNS pool; empty when it
    /// is in no zone or the feature is off. `None` from older controllers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authoritative_dns: Option<crate::dns_authoritative::Snapshot>,
    /// The WireGuard interfaces this node should have; empty when it is in
    /// no network or the feature is off. `None` from older controllers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard: Option<crate::wireguard::Desired>,
    /// The reverse tunnels this node serves or dials; empty when none.
    /// `None` from older controllers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverse_tunnels: Option<crate::reverse_tunnel::Desired>,
    /// The controller takes [`EngineStats::rate_limits`]; false from
    /// controllers older than upload, download and burst limits.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rate_limits: bool,
    /// The controller takes [`EngineStats::speed_test`]; false from
    /// controllers older than speed tests.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub speed_test: bool,
    /// The speed-test tasks this node runs now; sent only to agents that
    /// reported support, and omitted when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub speed_test_tasks: Vec<crate::speed_test::Task>,
    /// The controller takes [`EngineStats::live_connections`]; false from
    /// controllers older than live connections and block records.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub live_connections: bool,
    /// Rules whose open sessions the controller asks for; the agent answers
    /// with its next report. Sent only to agents that reported support, and
    /// omitted when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub live_connection_requests: Vec<String>,
    /// The last block record the controller holds from this node; the agent
    /// sends the records changed after it. Sent only to agents that
    /// reported support.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_cursor: Option<crate::connections::Cursor>,
    /// The controller takes [`EngineStats::egress_proxy`]; false from
    /// controllers older than egress proxies.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub egress_proxy: bool,
    /// The controller takes [`EngineStats::ssh_inbound`]; false from
    /// controllers older than managed SSH inbounds.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ssh_inbound: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_routing_v1: Option<Vec<crate::chain::paths::Plan>>,
    #[cfg(any(test, feature = "test-udp-aggregation"))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_aggregation_v1: Option<Vec<crate::chain::udp::Plan>>,
    /// The node's firewall policy as a [`crate::firewall::Desired`]: its
    /// hash, and the policy unless the agent reported it applied that hash.
    /// Kept as JSON so a policy this agent cannot read does not stop the
    /// sync. `None` from controllers older than rule sets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firewall: Option<serde_json::Value>,
    /// The controller takes `connections::Report::instance` and
    /// `terminations`; false from controllers older than ending single
    /// sessions, which would reject those fields.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub connection_termination: bool,
    /// Sessions to end; sent only to agents that reported their run, only
    /// for that run, and omitted when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connection_terminations: Vec<crate::connections::Termination>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct UsageCursor {
    pub rule_id: String,
    pub meter_epoch: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<crate::lease::LeaseProof>,
    pub ledger_id: Option<String>,
    pub after: Option<UsageCursor>,
    pub expected_revision: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileResponse {
    pub node_id: String,
    pub ledger_id: String,
    pub revision: u64,
    pub usage: Vec<Usage>,
    pub next: Option<UsageCursor>,
    /// The final page carries the configuration for the same revision.
    pub config: Option<NodeConfig>,
}
