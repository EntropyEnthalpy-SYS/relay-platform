//! Client subscription rendering. A subscription is a named snapshot of the
//! rules a user owns, rendered for common clients. It never contains controller
//! credentials; the public token is an independent, revocable subscription key.
use crate::model::{Rule, now_ms};
use anyhow::{Context as _, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub mod routing;
use routing::{Plan, Policy, Routing};

pub const TOKEN_PREFIX: &str = "rsub_";
pub const MAX_SUBSCRIPTIONS: usize = 1000;
pub const MAX_EXPIRY_DAYS: u32 = 3650;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    SingBox,
    V2ray,
    Clash,
    Surge,
    Shadowrocket,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Template {
    /// Prefix for client-visible entry names.
    pub name_prefix: String,
    /// Replace the address clients dial. Useful for a NAT/public hostname.
    pub host: Option<String>,
    /// Include only nodes carrying at least one of these tags.
    pub node_tags: Vec<String>,
    /// Advertise UDP support in generated clients.
    pub udp: bool,
    /// Proxies written into this subscription, as before the pool existed;
    /// each one's `via` says how clients reach it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub upstreams: Vec<Upstream>,
    /// Proxies from the pool, by id: a change in the pool reaches every
    /// subscription that picked the proxy.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pool: Vec<PoolPick>,
    /// Whether the owner's relay rules become entries. Without them the
    /// subscription carries only the user's own proxies, as when each
    /// person the panel serves has a subscription of their own nodes.
    #[serde(skip_serializing_if = "is_true")]
    pub relay_entries: bool,
    /// The routing of the built-in template 全部走代理, from before routing
    /// templates; see [`Subscription::routing`]. Stored as `true` while that
    /// template is picked, so a version without templates routes the link
    /// the same way.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub all_proxy: bool,
}
impl Default for Template {
    fn default() -> Self {
        Self {
            name_prefix: String::new(),
            host: None,
            node_tags: vec![],
            udp: true,
            upstreams: vec![],
            pool: vec![],
            relay_entries: true,
            all_proxy: false,
        }
    }
}
fn is_true(value: &bool) -> bool {
    *value
}
pub const MAX_UPSTREAMS: usize = 8;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamKind {
    Socks5,
    Shadowsocks,
}
/// How a client reaches an upstream's server.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    /// Through this subscription's relay entries (the `中转节点` group),
    /// as every upstream did before `via` existed.
    #[default]
    Relay,
    /// Straight from the client, like any other node. Other upstreams can
    /// ride it.
    Direct,
    /// Through another upstream of the same subscription, by name: client →
    /// that upstream → this one → site.
    Proxy(String),
}
impl Via {
    fn is_relay(&self) -> bool {
        *self == Self::Relay
    }
}
/// A proxy the user already has, exported as a client entry. The client
/// builds any chain itself (mihomo `dialer-proxy`, sing-box
/// `detour`, Surge `underlying-proxy`); relay nodes on the way only see an
/// ordinary connection to `server:port`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: UpstreamKind,
    pub server: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Shadowsocks only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<crate::shadowsocks::Method>,
    #[serde(default, skip_serializing_if = "Via::is_relay")]
    pub via: Via,
    /// From then on the proxy is left out of the subscription, for example
    /// when a rented address ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
}
impl Upstream {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            label(&self.name, 64),
            "upstream proxy names must be 1..64 bytes without surrounding whitespace or control characters"
        );
        // Clients reserve these policy names; a proxy named like one breaks the profile.
        ensure!(
            ![
                "DIRECT",
                "REJECT",
                "REJECT-DROP",
                "PASS",
                "COMPATIBLE",
                "GLOBAL"
            ]
            .iter()
            .any(|reserved| reserved.eq_ignore_ascii_case(&self.name)),
            "upstream proxy name “{}” is reserved by proxy clients",
            self.name
        );
        normalize_host(&self.server)?;
        ensure!(self.port != 0, "upstream proxy port must be 1..65535");
        let credential = |value: &Option<String>| {
            value
                .as_deref()
                .is_none_or(|v| !v.is_empty() && v.len() <= 255 && !v.chars().any(char::is_control))
        };
        ensure!(
            credential(&self.username) && credential(&self.password),
            "upstream proxy usernames and passwords must be 1..255 bytes without control characters"
        );
        match self.kind {
            UpstreamKind::Socks5 => ensure!(
                self.method.is_none() && self.username.is_some() == self.password.is_some(),
                "a SOCKS5 upstream takes a username and password together, or neither, and no method"
            ),
            UpstreamKind::Shadowsocks => {
                let (Some(method), Some(password), None) =
                    (self.method, &self.password, &self.username)
                else {
                    bail!("a Shadowsocks upstream needs a method and password, and no username");
                };
                crate::shadowsocks::ServerConfig {
                    method,
                    password: password.clone(),
                    allow_private_destinations: false,
                    udp_over_tcp: false,
                }
                .key()?;
            }
        }
        Ok(())
    }
}
/// The most proxies one owner keeps in the pool, and one subscription picks.
pub const MAX_POOL: usize = 500;
pub const MAX_PICKS: usize = 64;
/// A proxy entered once and picked into any number of subscriptions. Its
/// `upstream` has the default `via`: each subscription says how clients
/// reach it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolNode {
    pub id: String,
    pub tenant_id: String,
    pub owner_id: String,
    pub created_at_ms: i64,
    pub upstream: Upstream,
}
/// A pool proxy in a subscription. `via` names a front by its pool id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolPick {
    pub id: String,
    pub via: Via,
}
#[derive(Clone, Debug, Serialize)]
pub struct PoolNodeView {
    pub id: String,
    pub owner_id: String,
    pub created_at_ms: i64,
    #[serde(flatten)]
    pub upstream: Upstream,
    /// The subscriptions the caller can see that pick this proxy.
    pub used_by: Vec<PoolUse>,
    /// How many other subscriptions pick it.
    pub other_uses: usize,
    /// Categories the panel sorts it under; links never carry them.
    pub categories: Vec<String>,
}
#[derive(Clone, Debug, Serialize)]
pub struct PoolUse {
    pub id: String,
    pub name: String,
    /// Proxies of that subscription that dial through this one.
    pub riders: Vec<String>,
}
fn label(value: &str, maximum: usize) -> bool {
    !value.trim().is_empty()
        && value == value.trim()
        && value.len() <= maximum
        && !value.chars().any(char::is_control)
}
fn hostname(value: &str) -> bool {
    if value.len() > 253 || value.ends_with('.') {
        return false;
    }
    value.split('.').all(|part| {
        !part.is_empty()
            && part.len() <= 63
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !part.starts_with('-')
            && !part.ends_with('-')
    })
}
/// A client-facing host: hostname, IPv4, or IPv6 with optional brackets.
pub(crate) fn normalize_host(raw: &str) -> Result<String> {
    let raw = raw.trim();
    ensure!(
        !raw.is_empty()
            && raw.len() <= 253
            && !raw
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '@' | '#' | '?')),
        "subscription host must be a hostname or IP address"
    );
    let bare = raw
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(raw);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    ensure!(hostname(bare), "subscription host is not a valid hostname");
    Ok(bare.to_ascii_lowercase())
}
/// The address in front of `/sub/<token>` in the links the panel shows, for
/// a domain kept for subscriptions: `https://` or `http://`, a host and an
/// optional port, no path. Returned without a trailing slash.
pub fn link_base(value: &str) -> Result<String> {
    let value = value.trim().trim_end_matches('/');
    let (scheme, authority) = value
        .split_once("://")
        .map(|(scheme, rest)| (scheme.to_ascii_lowercase(), rest))
        .filter(|(scheme, _)| scheme == "https" || scheme == "http")
        .context("a subscription link address starts with https:// or http://")?;
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if host.ends_with(']') || !host.contains(':') => (host, Some(port)),
        _ => (authority, None),
    };
    let host = normalize_host(host)
        .context("a subscription link address names a host and an optional port, no path")?;
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    Ok(match port {
        None => format!("{scheme}://{host}"),
        Some(port) => {
            let port = port
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .context("the port of a subscription link address must be 1..65535")?;
            format!("{scheme}://{host}:{port}")
        }
    })
}
/// What Shadowrocket's QR scanner adds as a subscription: the link in
/// standard base64 after `sub://`, and the name it shows after `#`.
pub fn shadowrocket_link(url: &str, name: &str) -> String {
    format!(
        "sub://{}#{}",
        general_purpose::STANDARD.encode(url),
        percent(name)
    )
}
impl Template {
    pub fn validate(&self) -> Result<()> {
        if self.name_prefix.len() > 64 || self.name_prefix.chars().any(char::is_control) {
            bail!("subscription name prefix must be 0..64 bytes without control characters");
        }
        if let Some(host) = &self.host {
            normalize_host(host)?;
        }
        if self.node_tags.len() > 16 || self.node_tags.iter().any(|tag| !label(tag, 64)) || {
            let mut seen = std::collections::HashSet::new();
            self.node_tags.iter().any(|tag| !seen.insert(tag.as_str()))
        } {
            bail!("subscription node tags must be 0..16 unique labels");
        }
        let mut names = std::collections::HashSet::new();
        for upstream in &self.upstreams {
            upstream
                .validate()
                .with_context(|| format!("upstream proxy “{}”", upstream.name))?;
            ensure!(
                names.insert(upstream.name.as_str()),
                "upstream proxy names must be unique"
            );
        }
        for upstream in &self.upstreams {
            let mut current = upstream;
            let mut hops = 0;
            while let Via::Proxy(front) = &current.via {
                let Some(next) = self.upstreams.iter().find(|u| &u.name == front) else {
                    bail!(
                        "upstream proxy “{}” dials through “{front}”, which is not one of this subscription's proxies",
                        current.name
                    );
                };
                hops += 1;
                ensure!(
                    hops <= self.upstreams.len() && next.name != upstream.name,
                    "upstream proxy “{}” dials through itself in a loop",
                    upstream.name
                );
                current = next;
            }
        }
        Ok(())
    }
    /// How many proxies a client passes before reaching `upstream`'s own
    /// server, counting only this template's proxies. Validated templates
    /// have no loops.
    fn depth(&self, upstream: &Upstream) -> usize {
        let mut current = upstream;
        let mut depth = 0;
        while let Via::Proxy(front) = &current.via {
            let Some(next) = self.upstreams.iter().find(|u| &u.name == front) else {
                break;
            };
            if depth > self.upstreams.len() {
                break;
            }
            depth += 1;
            current = next;
        }
        depth
    }
    /// This template with its pool picks looked up in `pool` and added to
    /// its upstreams, ready for [`render`], and the picks it leaves out: a
    /// proxy gone from the pool, a name another proxy of the subscription
    /// has, or a front that is not in the subscription. A proxy whose front
    /// is left out is left out too, never dialed directly instead.
    pub fn resolve(&self, pool: &[PoolNode]) -> (Template, Vec<Skipped>) {
        let mut skipped = vec![];
        let skip = |pick: &PoolPick, name: &str, reason: &str| Skipped {
            rule_id: format!("pool:{}", pick.id),
            rule_name: name.into(),
            reason: reason.into(),
        };
        let mut names: Vec<&str> = self.upstreams.iter().map(|u| u.name.as_str()).collect();
        let mut present = vec![];
        for pick in &self.pool {
            let Some(node) = pool.iter().find(|node| node.id == pick.id) else {
                skipped.push(skip(pick, &pick.id, "this proxy was deleted from the pool"));
                continue;
            };
            let name = node.upstream.name.as_str();
            if names.contains(&name) {
                skipped.push(skip(
                    pick,
                    name,
                    "another proxy of this subscription has the same name",
                ));
                continue;
            }
            names.push(name);
            present.push((pick, node));
        }
        loop {
            let ids: Vec<&str> = present.iter().map(|(pick, _)| pick.id.as_str()).collect();
            let (kept, gone): (Vec<_>, Vec<_>) =
                present.into_iter().partition(|(pick, _)| match &pick.via {
                    Via::Proxy(front) => *front != pick.id && ids.contains(&front.as_str()),
                    Via::Direct | Via::Relay => true,
                });
            present = kept;
            if gone.is_empty() {
                break;
            }
            for (pick, node) in gone {
                skipped.push(skip(
                    pick,
                    &node.upstream.name,
                    "the proxy it dials through is not in this subscription; choose again how clients reach it",
                ));
            }
        }
        let mut upstreams = self.upstreams.clone();
        for (pick, node) in &present {
            let mut upstream = node.upstream.clone();
            upstream.via = match &pick.via {
                Via::Proxy(front) => Via::Proxy(
                    present
                        .iter()
                        .find(|(other, _)| other.id == *front)
                        .map(|(_, node)| node.upstream.name.clone())
                        .unwrap_or_default(),
                ),
                via => via.clone(),
            };
            upstreams.push(upstream);
        }
        let template = Template {
            upstreams,
            pool: vec![],
            ..self.clone()
        };
        (template, skipped)
    }
}

pub const MAX_ALLOW_SOURCES: usize = 64;
pub const MAX_ROTATION_GRACE_MINUTES: u32 = 1440;

/// What an owner chooses for a link. Creating and editing take the same
/// settings; the token, owner and usage counters are not among them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub name: String,
    pub format: Format,
    pub template: Template,
    /// Networks that may fetch the public link; empty allows every source.
    pub allow_sources: Vec<IpNet>,
    /// One line for whoever manages the link, such as who it is for.
    pub note: Option<String>,
    /// The routing template's id; `None` follows the owner's default. The
    /// store checks that the template exists.
    pub routing: Option<String>,
    /// Categories the panel sorts the link under; links never carry them.
    /// `None` keeps the current ones on an edit and means none on creation.
    pub categories: Option<Vec<String>>,
}
pub const MAX_NOTE_CHARS: usize = 200;
impl Settings {
    pub fn new(name: &str, format: Format, template: Template) -> Self {
        Self {
            name: name.into(),
            format,
            template,
            allow_sources: vec![],
            note: None,
            routing: None,
            categories: None,
        }
    }
    /// Checks what an owner may store. Pool picks are checked against the
    /// pool by the store.
    pub fn validate(&self) -> Result<()> {
        self.template.validate()?;
        ensure!(
            self.template.upstreams.len() <= MAX_UPSTREAMS,
            "a subscription takes at most {MAX_UPSTREAMS} upstream proxies"
        );
        ensure!(
            self.template.pool.len() <= MAX_PICKS,
            "a subscription picks at most {MAX_PICKS} proxies from the pool"
        );
        let mut picked = std::collections::HashSet::new();
        ensure!(
            self.template
                .pool
                .iter()
                .all(|pick| picked.insert(pick.id.as_str())),
            "a subscription picks each pool proxy once"
        );
        ensure!(
            self.allow_sources.len() <= MAX_ALLOW_SOURCES,
            "a subscription takes at most {MAX_ALLOW_SOURCES} allowed source networks"
        );
        ensure!(
            self.note.as_deref().is_none_or(|note| {
                note.chars().count() <= MAX_NOTE_CHARS && !note.chars().any(char::is_control)
            }),
            "a subscription note is one line of at most {MAX_NOTE_CHARS} characters"
        );
        Ok(())
    }
}

/// The most categories one subscription or pool proxy has, and the most
/// characters in one.
pub const MAX_CATEGORIES: usize = 8;
pub const MAX_CATEGORY_CHARS: usize = 32;
/// Category names as stored: trimmed, in the given order, without blanks or
/// repeats. The panel takes several in one line separated by commas or `、`,
/// so a name cannot contain them.
pub fn categories(values: &[String]) -> Result<Vec<String>> {
    let mut kept: Vec<String> = vec![];
    for value in values.iter().map(|value| value.trim()) {
        if value.is_empty() || kept.iter().any(|known| known == value) {
            continue;
        }
        ensure!(
            value.chars().count() <= MAX_CATEGORY_CHARS
                && !value
                    .chars()
                    .any(|c| c.is_control() || matches!(c, ',' | '，' | '、')),
            "category “{value}”: at most {MAX_CATEGORY_CHARS} characters, without commas, 、 or control characters"
        );
        kept.push(value.to_owned());
    }
    Ok(kept)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Subscription {
    pub id: String,
    pub tenant_id: String,
    pub owner_id: String,
    pub name: String,
    pub format: Format,
    pub template: Template,
    pub token_hash: String,
    pub created_at_ms: i64,
    pub expires_at_ms: Option<i64>,
    pub last_used_ms: Option<i64>,
    pub uses: u64,
    /// Fetches from other sources look like an unknown token.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_sources: Vec<IpNet>,
    /// The token replaced by the last rotation, valid until
    /// `previous_token_expires_at_ms`. Only its hash is kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_token_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_token_expires_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The routing template, by id: a built-in id such as
    /// [`routing::BALANCED`] or a stored template. `None` follows the
    /// owner's default template. Kept outside `template`, which rejects
    /// unknown fields, so versions without templates still read the record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing: Option<String>,
}
impl Subscription {
    pub fn permits_source(&self, source: IpAddr) -> bool {
        let source = match source {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(source),
            v4 => v4,
        };
        self.allow_sources.is_empty() || self.allow_sources.iter().any(|n| n.contains(&source))
    }
    /// Whether `hash` opens this subscription at `now`: the current token,
    /// or the previous one inside its grace period.
    pub fn accepts(&self, hash: &str, now: i64) -> bool {
        self.token_hash == hash
            || (self.previous_token_hash.as_deref() == Some(hash)
                && self
                    .previous_token_expires_at_ms
                    .is_some_and(|until| now < until))
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct SubscriptionView {
    pub id: String,
    pub owner_id: String,
    pub name: String,
    pub format: Format,
    pub template: Template,
    pub created_at_ms: i64,
    pub expires_at_ms: Option<i64>,
    pub last_used_ms: Option<i64>,
    pub uses: u64,
    pub allow_sources: Vec<IpNet>,
    /// While set and in the future, the link before the last rotation still works.
    pub previous_token_expires_at_ms: Option<i64>,
    pub note: Option<String>,
    pub routing: Option<String>,
    /// Kept beside the record; the store fills them in.
    pub categories: Vec<String>,
}
impl From<&Subscription> for SubscriptionView {
    fn from(value: &Subscription) -> Self {
        Self {
            id: value.id.clone(),
            owner_id: value.owner_id.clone(),
            name: value.name.clone(),
            format: value.format,
            template: value.template.clone(),
            created_at_ms: value.created_at_ms,
            expires_at_ms: value.expires_at_ms,
            last_used_ms: value.last_used_ms,
            uses: value.uses,
            allow_sources: value.allow_sources.clone(),
            previous_token_expires_at_ms: value
                .previous_token_hash
                .as_ref()
                .and(value.previous_token_expires_at_ms),
            note: value.note.clone(),
            routing: value.routing.clone(),
            categories: vec![],
        }
    }
}

/// The parts of `Subscription-Userinfo` Relay can fill truthfully; the
/// header leaves out the others.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Bytes the owner's user budget has consumed. Budgets count both
    /// directions together, so this is reported as `download` and `upload`
    /// is left out.
    pub used_bytes: Option<u64>,
    /// The user budget's limit.
    pub total_bytes: Option<u64>,
    /// When the owner's plan entitlement ends.
    pub expires_at_ms: Option<i64>,
}
impl Usage {
    /// `download=…; total=…; expire=…` with `expire` in Unix seconds, or
    /// `None` when nothing is known.
    pub fn header(&self) -> Option<String> {
        let mut parts = vec![];
        if let Some(used) = self.used_bytes {
            parts.push(format!("download={used}"));
        }
        if let Some(total) = self.total_bytes {
            parts.push(format!("total={total}"));
        }
        if let Some(expiry) = self.expires_at_ms {
            parts.push(format!("expire={}", expiry.div_euclid(1000)));
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }
}

/// One rule that may become a subscription entry, with its node context.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub node_name: String,
    pub node_tags: Vec<String>,
    pub rule: Rule,
}
#[derive(Clone, Debug, Serialize)]
pub struct Entry {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub password: String,
    pub udp: bool,
    /// An upstream proxy that clients reach through another entry or the
    /// relay entries.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub chained: bool,
    /// The entry a chained proxy dials through; absent for the relay entries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    #[serde(skip)]
    front: Option<Front>,
    #[serde(skip)]
    udp_over_tcp: bool,
    #[serde(skip)]
    outbound: Option<serde_json::Value>,
    #[serde(skip)]
    upstream: Option<Upstream>,
    /// A managed gateway, rendered as a Surge line or a share link.
    #[serde(skip)]
    gateway: Option<crate::gateway::Config>,
}
/// What a chained upstream dials through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Front {
    /// The relay entries' group, `中转节点`.
    Relay,
    /// Another entry, by index; renderers use that entry's name in their format.
    Entry(usize),
}
/// Client configs share one namespace for proxies and groups.
fn free_name(base: &str, taken: &[&str]) -> String {
    let mut name = base.to_owned();
    while taken.contains(&name.as_str()) {
        name.push('_');
    }
    name
}
/// The default selection lists the user's chained proxies first, then the
/// relay entries; the chain's first hop selects among the relay entries.
/// Groups have the generic names other subscriptions use, so a profile does
/// not name the panel that served it.
struct Groups {
    main: String,
    via: String,
    /// `自动选择`, when the plan has it; see [`Plan::auto`].
    auto: Option<String>,
    /// The routing plan's category groups, in order.
    categories: Vec<String>,
}
impl Groups {
    /// Group names free of the entry names and of each other.
    fn new(names: &[String], plan: &Plan) -> Self {
        let mut taken: Vec<String> = names.to_vec();
        let mut take = |base: &str| {
            let name = free_name(base, &taken.iter().map(String::as_str).collect::<Vec<_>>());
            taken.push(name.clone());
            name
        };
        let main = take("节点选择");
        let via = take("中转节点");
        let auto = plan.auto.then(|| take("自动选择"));
        let categories = plan.groups.iter().map(|(name, _)| take(name)).collect();
        Self {
            main,
            via,
            auto,
            categories,
        }
    }
    /// A policy's name in a format whose entry names are `names` and whose
    /// direct policy is `direct`.
    fn policy<'a>(&'a self, policy: Policy, names: &'a [String], direct: &'a str) -> &'a str {
        match policy {
            Policy::Direct => direct,
            Policy::Main => &self.main,
            Policy::Auto => self.auto.as_deref().unwrap_or(&self.main),
            Policy::Entry(index) => &names[index],
            Policy::Group(index) => &self.categories[index],
        }
    }
}
/// Entry names by role, in the order clients list them.
struct Selection<'a> {
    /// Proxies that ride another entry first, so the user's chains stay
    /// the default, then the user's own direct proxies, then relay entries.
    main: Vec<&'a str>,
    /// How many of `main` ride another entry.
    chained: usize,
    /// Entries the client dials itself: the user's direct proxies, then
    /// relay entries. `自动选择` tests these.
    dialed: Vec<&'a str>,
    relay: Vec<&'a str>,
    /// Whether any proxy rides the relay entries' group.
    via_relay: bool,
    /// Entry indices in `main` order.
    order: Vec<usize>,
}
impl Selection<'_> {
    /// `节点选择`: the user's chains first, so they stay the default, then
    /// `extra` (`自动选择`, and Surge's `Fallback`), then the entries the
    /// client dials itself.
    fn main_group<'a>(&'a self, extra: &[&'a str]) -> Vec<&'a str> {
        [&self.main[..self.chained], extra, &self.dialed].concat()
    }
}
fn selection<'a>(entries: &'a [Entry], names: &'a [String]) -> Selection<'a> {
    let pick = |keep: fn(&Entry) -> bool| -> Vec<usize> {
        (0..entries.len()).filter(|&i| keep(&entries[i])).collect()
    };
    let chained = pick(|e| e.front.is_some());
    let own = pick(|e| e.upstream.is_some() && e.front.is_none());
    let relay = pick(|e| e.upstream.is_none());
    let named = |indices: &[usize]| -> Vec<&'a str> {
        indices.iter().map(|&i| names[i].as_str()).collect()
    };
    let order = [chained.as_slice(), &own, &relay].concat();
    Selection {
        main: named(&order),
        chained: chained.len(),
        dialed: named(&[own.as_slice(), &relay].concat()),
        relay: named(&relay),
        via_relay: entries.iter().any(|e| e.front == Some(Front::Relay)),
        order,
    }
}
/// The name a chained entry's dial field takes in a format whose entry
/// names are `names`.
fn front_name<'a>(entry: &Entry, names: &'a [String], groups: &'a Groups) -> Option<&'a str> {
    match entry.front? {
        Front::Relay => Some(&groups.via),
        Front::Entry(index) => Some(&names[index]),
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct Skipped {
    pub rule_id: String,
    pub rule_name: String,
    pub reason: String,
}
#[derive(Clone, Debug, Serialize)]
pub struct Rendered {
    pub content: String,
    pub content_type: &'static str,
    pub entries: Vec<Entry>,
    pub skipped: Vec<Skipped>,
    #[serde(skip)]
    format: Format,
    /// Filled for public fetches; see [`Usage`].
    #[serde(skip)]
    pub usage: Usage,
    /// The subscription's name, for public fetches: clients such as Clash
    /// Verge name the imported profile after it.
    #[serde(skip)]
    pub title: Option<String>,
    /// The routing `content` follows, for [`Rendered::for_client`].
    #[serde(skip)]
    routing: Routing,
}
impl Rendered {
    /// The profile as `client` gets it: a Clash profile for a mihomo client
    /// also carries DNS settings and far more mainland China sites by name.
    /// Shadowrocket imports the same format but documents neither, so it and
    /// every client not known to run mihomo get `content` as rendered.
    pub fn for_client(mut self, client: Client) -> Result<Self> {
        if self.format == Format::Clash && client != Client::Other {
            let plan = routing::plan(&self.routing, &self.entries);
            self.content = clash(&self.entries, &plan, client)?;
        }
        Ok(self)
    }
    /// Surge keeps a profile updated only while its first line names the URL
    /// it came from; other formats are refreshed by the client's own setting.
    pub fn with_update_url(mut self, url: &str) -> Self {
        if self.format == Format::Surge {
            self.content.insert_str(
                0,
                &format!("#!MANAGED-CONFIG {url} interval=86400 strict=false\n"),
            );
        }
        self
    }
}

pub(crate) fn percent(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
fn client_name(template: &Template, node: &str, rule: &str, port: u16, multiple: bool) -> String {
    let base = if template.name_prefix.is_empty() {
        format!("{node} · {rule}")
    } else {
        format!("{}{node} · {rule}", template.name_prefix)
    };
    if multiple {
        format!("{base} ({port})")
    } else {
        base
    }
}
/// Surge reads a comma as the next field and `=` as a group parameter.
fn surge_name(name: &str) -> String {
    name.replace([',', '=', '\n', '\r'], " ").trim().to_owned()
}
fn uri(entry: &Entry) -> Result<String> {
    if let Some(gateway) = &entry.gateway {
        return gateway
            .share_link(&entry.host, entry.port, &entry.name)?
            .context("render() skips gateways without a share link");
    }
    let userinfo = if entry.method.starts_with("2022-") {
        format!("{}:{}", percent(&entry.method), percent(&entry.password))
    } else {
        general_purpose::URL_SAFE_NO_PAD.encode(format!("{}:{}", entry.method, entry.password))
    };
    let host = if entry.host.contains(':') && !entry.host.starts_with('[') {
        format!("[{}]", entry.host)
    } else {
        entry.host.clone()
    };
    Ok(format!(
        "ss://{userinfo}@{host}:{}#{}",
        entry.port,
        percent(&entry.name)
    ))
}
fn unique_names(entries: &mut [Entry]) {
    let mut counts = std::collections::HashMap::<String, usize>::new();
    for entry in entries {
        let seen = counts.entry(entry.name.clone()).or_insert(0);
        if *seen > 0 {
            entry.name = format!("{} #{}", entry.name, *seen + 1);
        }
        if let Some(outbound) = &mut entry.outbound {
            let key = if outbound.get("tag").is_some() {
                "tag"
            } else {
                "name"
            };
            outbound[key] = entry.name.clone().into();
        }
        *seen += 1;
    }
}
/// The URL `自动选择` tests proxies with, as Surge's `proxy-test-url`.
const TEST_URL: &str = "http://www.gstatic.com/generate_204";
/// Encrypted DNS in mainland China, Alibaba's and Tencent's: sites a client
/// dials directly and its proxy servers' names resolve here. Every server
/// is given by address, so nothing resolves it first; their certificates
/// name these addresses.
const CHINA_DNS: [&str; 2] = ["223.5.5.5", "1.12.12.12"];
/// Encrypted DNS abroad, Cloudflare's and Google's, asked through the main
/// group: what else a client looks up never reaches the local network.
const ABROAD_DNS: [&str; 2] = ["1.1.1.1", "8.8.8.8"];
/// DNS over HTTPS at `address`, at the path all four servers above answer.
fn doh(address: &str) -> String {
    format!("https://{address}/dns-query")
}
/// Who fetches a Clash profile, as far as its content depends on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Client {
    /// Shadowrocket and every client not known to run mihomo.
    Other,
    /// A client known to run mihomo, which reads the profile's `dns`
    /// section. `geosite`: it puts the geosite.dat it ships in the core's
    /// directory before a profile loads, so a `GEOSITE` rule loads without
    /// the download that fails the whole profile when it fails.
    Mihomo { geosite: bool },
}
impl Client {
    /// What Clash Verge gets, which the panel's previews show.
    pub const CLASH_VERGE: Self = Self::Mihomo { geosite: true };
    /// The client fetching with `user_agent`. Clients run mihomo when they
    /// send Clash Verge Rev's `clash-verge/v2.5.10`, FlClash's
    /// `FlClash/v0.9.5 clash-verge Platform/android`, Clash Meta for
    /// Android's `ClashMetaForAndroid/2.11.37.Meta` or mihomo's own
    /// `clash.meta/v1.19.34`. The three apps ship a geosite.dat and copy it
    /// into the core's directory before a profile loads from the releases
    /// below on. Clash Verge Rev 2.0.0 and 2.0.1 skip the copy on Linux, and
    /// its 1.x versions share the agent with the original Clash Verge, which
    /// could run a core without GEOSITE.
    pub fn from_user_agent(user_agent: &str) -> Self {
        let agent = user_agent.to_ascii_lowercase();
        let mihomo = [
            "clash-verge",
            "flclash",
            "clashmetaforandroid",
            "clash.meta",
            "mihomo",
        ]
        .iter()
        .any(|name| agent.contains(name));
        if !mihomo {
            return Self::Other;
        }
        let geosite = [
            ("clash-verge/v", (2, 0, 2)),
            ("flclash/v", (0, 8, 9)),
            ("clashmetaforandroid/", (2, 9, 0)),
        ]
        .into_iter()
        .any(|(prefix, first)| {
            agent
                .strip_prefix(prefix)
                .and_then(version)
                .is_some_and(|version| version >= first)
        });
        Self::Mihomo { geosite }
    }
}
/// The first three numbers of a version such as `2.4.3+autobuild.1122`.
fn version(text: &str) -> Option<(u32, u32, u32)> {
    let mut numbers = text.split('.').map(|part| {
        let digits = part.len() - part.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        part[..digits].parse().ok()
    });
    Some((numbers.next()??, numbers.next()??, numbers.next()??))
}
/// The Clash profile's `dns` section, which only mihomo reads. Apps under
/// Clash Verge's TUN mode get a placeholder address at once (`fake-ip`), so
/// sites the rules send to a proxy reach it by name and are never looked
/// up on the device. mihomo looks up a site only to dial it directly, which
/// uses the mainland servers, or to match `GEOIP,CN` for a site no rule
/// lists, which asks the servers abroad through `main`. Naming the proxy
/// servers' resolver also makes Clash Verge turn off its own DNS override
/// for the profile. With `geosite`, names the client looks up itself in
/// `geosite:cn` go to the mainland servers too.
fn mihomo_dns(main: &str, geosite: bool) -> Result<String> {
    use serde_yaml::{Mapping, Value};
    fn list<T: Into<Value>>(items: impl IntoIterator<Item = T>) -> Value {
        Value::Sequence(items.into_iter().map(Into::into).collect())
    }
    let mut dns = Mapping::new();
    for (key, value) in [
        ("enable", Value::from(true)),
        ("ipv6", Value::from(false)),
        ("enhanced-mode", Value::from("fake-ip")),
        ("fake-ip-range", Value::from("198.18.0.1/16")),
        // Names that need their real address: the local network, the ones
        // Windows resolves to decide whether it is online, time servers,
        // STUN servers, through which calls and games find a direct path,
        // and QQ's sign-in helper on the device itself (127.0.0.1).
        (
            "fake-ip-filter",
            list([
                "+.lan",
                "+.local",
                "+.msftconnecttest.com",
                "+.msftncsi.com",
                "time.*.com",
                "ntp.*.com",
                "+.ntp.org",
                "+.stun.*.*",
                "+.stun.*.*.*",
                "localhost.ptlogin2.qq.com",
            ]),
        ),
        (
            "nameserver",
            list(ABROAD_DNS.map(|address| format!("{}#{main}", doh(address)))),
        ),
        ("proxy-server-nameserver", list(CHINA_DNS.map(doh))),
        ("direct-nameserver", list(CHINA_DNS.map(doh))),
    ] {
        dns.insert(Value::from(key), value);
    }
    if geosite {
        let mut policy = Mapping::new();
        policy.insert(Value::from("geosite:cn"), list(CHINA_DNS.map(doh)));
        dns.insert(Value::from("nameserver-policy"), Value::Mapping(policy));
    }
    let mut root = Mapping::new();
    root.insert(Value::from("dns"), Value::Mapping(dns));
    Ok(serde_yaml::to_string(&Value::Mapping(root))?)
}
/// The Clash profile as `client` gets it.
fn clash(entries: &[Entry], plan: &Plan, client: Client) -> Result<String> {
    use serde_yaml::{Mapping, Value};
    let names: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
    let groups = Groups::new(&names, plan);
    let mut proxies = vec![];
    for entry in entries {
        if let Some(proxy) = &entry.outbound {
            proxies.push(serde_yaml::to_value(proxy)?);
            continue;
        }
        let socks = entry.upstream.as_ref().map(|u| u.kind) == Some(UpstreamKind::Socks5);
        let mut proxy = Mapping::new();
        proxy.insert(Value::from("name"), Value::from(entry.name.clone()));
        proxy.insert(
            Value::from("type"),
            Value::from(if socks { "socks5" } else { "ss" }),
        );
        proxy.insert(Value::from("server"), Value::from(entry.host.clone()));
        proxy.insert(Value::from("port"), Value::from(entry.port));
        if socks {
            if let Some(Upstream {
                username: Some(user),
                password: Some(pass),
                ..
            }) = &entry.upstream
            {
                proxy.insert(Value::from("username"), Value::from(user.clone()));
                proxy.insert(Value::from("password"), Value::from(pass.clone()));
            }
        } else {
            proxy.insert(Value::from("cipher"), Value::from(entry.method.clone()));
            proxy.insert(Value::from("password"), Value::from(entry.password.clone()));
        }
        proxy.insert(Value::from("udp"), Value::from(entry.udp));
        if entry.udp_over_tcp {
            proxy.insert(Value::from("udp-over-tcp"), Value::from(true));
            proxy.insert(Value::from("udp-over-tcp-version"), Value::from(2));
        }
        // mihomo and Shadowrocket both chain through this field: on an
        // iPhone, Shadowrocket shows the front as the proxy's 「代理通过」.
        if let Some(front) = front_name(entry, &names, &groups) {
            proxy.insert(Value::from("dialer-proxy"), Value::from(front));
        }
        proxies.push(Value::Mapping(proxy));
    }
    let lists = selection(entries, &names);
    let policy = |policy: Policy| groups.policy(policy, &names, "DIRECT");
    let group = |name: &str, kind: &str, members: Vec<&str>| {
        let mut group = Mapping::new();
        group.insert(Value::from("name"), Value::from(name));
        group.insert(Value::from("type"), Value::from(kind));
        group.insert(
            Value::from("proxies"),
            Value::Sequence(members.into_iter().map(Value::from).collect()),
        );
        group
    };
    let mut proxy_groups = vec![Value::Mapping(group(
        &groups.main,
        "select",
        lists.main_group(groups.auto.as_deref().as_slice()),
    ))];
    if let Some(name) = &groups.auto {
        let mut auto = group(name, "url-test", lists.dialed.clone());
        auto.insert(Value::from("url"), Value::from(TEST_URL));
        auto.insert(Value::from("interval"), Value::from(300));
        proxy_groups.push(Value::Mapping(auto));
    }
    if lists.via_relay {
        proxy_groups.push(Value::Mapping(group(
            &groups.via,
            "select",
            lists.relay.clone(),
        )));
    }
    for (index, &(_, first)) in plan.groups.iter().enumerate() {
        let members = routing::members(first, &lists.order, plan.auto)
            .into_iter()
            .map(policy)
            .collect();
        proxy_groups.push(Value::Mapping(group(
            &groups.categories[index],
            "select",
            members,
        )));
    }
    // Rule types Shadowrocket also reads; it takes IPv6 ranges in `IP-CIDR`.
    let mut rules: Vec<String> = plan
        .rules
        .iter()
        .map(|(matcher, target)| routing::line(matcher, policy(*target), "IP-CIDR"))
        .collect();
    if let Some(china) = plan.china {
        let china = policy(china);
        // Far more mainland sites by name, for mihomo alone and before the
        // address rule, which would look them up abroad: the client's own
        // geosite.dat where it ships one, the inline list elsewhere.
        match client {
            Client::Mihomo { geosite: true } => rules.push(format!("GEOSITE,cn,{china}")),
            Client::Mihomo { geosite: false } => rules.extend(
                routing::china_domains().map(|domain| format!("DOMAIN-SUFFIX,{domain},{china}")),
            ),
            Client::Other => {}
        }
        rules.push(format!("GEOIP,CN,{china}"));
    }
    rules.push(format!("MATCH,{}", groups.main));
    let mut root = Mapping::new();
    // The rules below decide between the proxy and direct.
    root.insert(Value::from("mode"), Value::from("rule"));
    root.insert(Value::from("proxies"), Value::Sequence(proxies));
    root.insert(Value::from("proxy-groups"), Value::Sequence(proxy_groups));
    root.insert(
        Value::from("rules"),
        Value::Sequence(rules.into_iter().map(Value::from).collect()),
    );
    let mut profile = serde_yaml::to_string(&Value::Mapping(root))?;
    if let Client::Mihomo { geosite } = client {
        profile.push_str(&mihomo_dns(&groups.main, geosite)?);
    }
    Ok(profile)
}
fn surge(entries: &[Entry], plan: &Plan) -> Result<String> {
    let mut names = Vec::with_capacity(entries.len());
    let mut counts = std::collections::HashMap::<String, usize>::new();
    for entry in entries {
        let mut name = surge_name(&entry.name);
        let seen = counts.entry(name.clone()).or_insert(0);
        if *seen > 0 {
            name = format!("{name} #{}", *seen + 1);
        }
        *seen += 1;
        names.push(name);
    }
    let groups = Groups::new(&names, plan);
    let taken: Vec<&str> = names
        .iter()
        .chain([&groups.main, &groups.via])
        .chain(&groups.auto)
        .chain(&groups.categories)
        .map(String::as_str)
        .collect();
    // Surge's other test group comes and goes with `自动选择`: neither has
    // anything to choose from one entry.
    let fallback = groups.auto.as_ref().map(|_| free_name("Fallback", &taken));
    // A complete profile: Surge's Rule, Global and Direct outbound modes all
    // work on it as is. Apple system traffic stays direct; the routing
    // template decides the rest, and what it leaves goes to the main group.
    // Surge has one resolver, which goes direct: the mainland servers, over
    // HTTPS, after which it asks the system's only to check the network.
    // Sites sent to a proxy reach it by name.
    let mut out = format!(
        "[General]\nloglevel = notify\ndns-server = system\n\
         encrypted-dns-server = {}\n\
         skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, 169.254.0.0/16, localhost, *.local\n\
         exclude-simple-hostnames = true\n\
         internet-test-url = http://www.apple.com/library/test/success.html\n\
         proxy-test-url = http://www.gstatic.com/generate_204\n[Proxy]\n",
        CHINA_DNS.map(doh).join(", "),
    );
    for (entry, name) in entries.iter().zip(&names) {
        if let Some(gateway) = &entry.gateway {
            out.push_str(&format!("{name} = {}\n", gateway.surge_proxy(&entry.host)?));
            continue;
        }
        let host = if entry.host.contains(':') && !entry.host.starts_with('[') {
            format!("[{}]", entry.host)
        } else {
            entry.host.clone()
        };
        let protocol = match &entry.upstream {
            Some(Upstream {
                kind: UpstreamKind::Socks5,
                username: Some(user),
                password: Some(pass),
                ..
            }) => {
                format!("socks5, {host}, {}, {user}, {pass}", entry.port)
            }
            Some(Upstream {
                kind: UpstreamKind::Socks5,
                ..
            }) => format!("socks5, {host}, {}", entry.port),
            _ => format!(
                "ss, {host}, {}, encrypt-method={}, password={}",
                entry.port, entry.method, entry.password
            ),
        };
        out.push_str(&format!("{name} = {protocol}, udp-relay={}", entry.udp));
        if let Some(front) = front_name(entry, &names, &groups) {
            out.push_str(&format!(", underlying-proxy={front}"));
        }
        out.push('\n');
    }
    let lists = selection(entries, &names);
    let policy = |policy: Policy| groups.policy(policy, &names, "DIRECT");
    let tests: Vec<&str> = groups
        .auto
        .iter()
        .chain(&fallback)
        .map(String::as_str)
        .collect();
    out.push_str(&format!(
        "[Proxy Group]\n{} = select, {}\n",
        groups.main,
        lists.main_group(&tests).join(", "),
    ));
    if let (Some(auto), Some(fallback)) = (&groups.auto, &fallback) {
        let dialed = lists.dialed.join(", ");
        out.push_str(&format!(
            "{auto} = url-test, {dialed}\n{fallback} = fallback, {dialed}\n"
        ));
    }
    if lists.via_relay {
        out.push_str(&format!(
            "{} = select, {}\n",
            groups.via,
            lists.relay.join(", ")
        ));
    }
    for (index, &(_, first)) in plan.groups.iter().enumerate() {
        let members: Vec<&str> = routing::members(first, &lists.order, plan.auto)
            .into_iter()
            .map(policy)
            .collect();
        out.push_str(&format!(
            "{} = select, {}\n",
            groups.categories[index],
            members.join(", ")
        ));
    }
    out.push_str("[Rule]\nRULE-SET,SYSTEM,DIRECT\n");
    for (matcher, target) in &plan.rules {
        out.push_str(&routing::line(matcher, policy(*target), "IP-CIDR6"));
        out.push('\n');
    }
    if let Some(china) = plan.china {
        out.push_str(&format!("GEOIP,CN,{}\n", policy(china)));
    }
    // `dns-failed`: a destination whose lookup for the GEOIP rule fails
    // still reaches the main group.
    out.push_str(&format!("FINAL,{},dns-failed\n", groups.main));
    Ok(out)
}

/// Renders a stable snapshot of the candidate rules. Disabled rules and
/// non-Shadowsocks inbounds become explicit `skipped` reasons rather than
/// silently disappearing from a preview. `routing` shapes the groups and
/// rules of the formats that carry them (Clash, Surge, sing-box).
pub fn render(
    format: Format,
    template: &Template,
    routing: &Routing,
    candidates: &[Candidate],
) -> Result<Rendered> {
    template.validate()?;
    let candidates = if template.relay_entries {
        candidates
    } else {
        &[]
    };
    let mut entries = vec![];
    let mut skipped = vec![];
    for candidate in candidates {
        let rule = &candidate.rule;
        if !rule.enabled {
            skipped.push(Skipped {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                reason: "rule is disabled".into(),
            });
            continue;
        }
        if !template.node_tags.is_empty()
            && !template
                .node_tags
                .iter()
                .any(|tag| candidate.node_tags.contains(tag))
        {
            skipped.push(Skipped {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                reason: "node tag is not selected".into(),
            });
            continue;
        }
        if let Some(gateway) = &rule.protocol_gateway {
            let skip = |reason: &str| Skipped {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                reason: reason.into(),
            };
            let host = if let Some(host) = &template.host {
                normalize_host(host)?
            } else if !gateway.listen.ip().is_unspecified() {
                gateway.listen.ip().to_string()
            } else {
                skipped.push(skip(
                    "gateway listener is wildcard; set a public template host",
                ));
                continue;
            };
            let port = gateway.listen.port();
            let name = client_name(template, &candidate.node_name, &rule.name, port, false);
            let udp = template.udp && rule.protocol.udp();
            let outbound = match format {
                Format::Clash => Some(gateway.mihomo_proxy(&host, &name, udp)?),
                Format::SingBox => {
                    let mut outbound = gateway.client_outbound(&host, &name)?;
                    if !udp
                        && !matches!(
                            gateway.protocol,
                            crate::gateway::WireProtocol::AnyTls { .. }
                        )
                    {
                        outbound["network"] = "tcp".into();
                    }
                    Some(outbound)
                }
                // Surge has no VLESS and cannot quote every password.
                Format::Surge => {
                    if let Err(error) = gateway.surge_proxy(&host) {
                        skipped.push(skip(&format!("{error:#}")));
                        continue;
                    }
                    None
                }
                Format::V2ray | Format::Shadowrocket => {
                    if gateway.share_link(&host, port, &name)?.is_none() {
                        skipped.push(skip(&format!(
                            "{} has no share link; use sing_box, Clash/mihomo or Surge",
                            gateway.protocol.kind()
                        )));
                        continue;
                    }
                    None
                }
            };
            entries.push(Entry {
                name,
                host,
                port,
                method: gateway.protocol.kind().into(),
                password: String::new(),
                udp,
                udp_over_tcp: false,
                outbound,
                chained: false,
                via: None,
                front: None,
                upstream: None,
                gateway: Some(gateway.clone()),
            });
            continue;
        }
        let Some(shadowsocks) = &rule.inbound_shadowsocks else {
            skipped.push(Skipped {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                reason: "not a Shadowsocks inbound; a subscription client needs a proxy protocol"
                    .into(),
            });
            continue;
        };
        if !template.node_tags.is_empty()
            && !template
                .node_tags
                .iter()
                .any(|tag| candidate.node_tags.contains(tag))
        {
            skipped.push(Skipped {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                reason: "node tag is not selected".into(),
            });
            continue;
        }
        if format == Format::Surge
            && shadowsocks
                .password
                .chars()
                .any(|c| matches!(c, ',' | '\n' | '\r'))
        {
            skipped.push(Skipped {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                reason: "Surge cannot represent a comma or newline in the password".into(),
            });
            continue;
        }
        let start = rule.listen.port();
        let end = rule.listen_end_port.unwrap_or(start);
        let width = end.saturating_sub(start);
        let (advertise_host, advertise_port) = match &rule.advertise {
            Some(value) => {
                let (host, port) = crate::topology::endpoint(value)?;
                (Some(host), port)
            }
            None => (None, 0),
        };
        let override_host = match &template.host {
            Some(value) => Some(normalize_host(value)?),
            None => None,
        };
        let host = if let Some(host) = override_host {
            host
        } else if let Some(host) = advertise_host.as_deref() {
            host.to_owned()
        } else if !rule.listen.ip().is_unspecified() {
            rule.listen.ip().to_string()
        } else {
            skipped.push(Skipped {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                reason: "listener is wildcard and has no advertise or template host".into(),
            });
            continue;
        };
        for offset in 0..=width {
            let port = if advertise_host.is_some() {
                let Some(port) = advertise_port.checked_add(offset) else {
                    skipped.push(Skipped {
                        rule_id: rule.id.clone(),
                        rule_name: rule.name.clone(),
                        reason: "advertised port range overflows 65535".into(),
                    });
                    continue;
                };
                port
            } else {
                let Some(port) = start.checked_add(offset) else {
                    break;
                };
                port
            };
            entries.push(Entry {
                name: client_name(template, &candidate.node_name, &rule.name, port, width > 0),
                host: host.clone(),
                port,
                method: method_name(shadowsocks.method),
                password: shadowsocks.password.clone(),
                udp: template.udp
                    && (rule.protocol.udp()
                        || (shadowsocks.udp_over_tcp
                            && matches!(format, Format::SingBox | Format::Clash))),
                udp_over_tcp: template.udp && shadowsocks.udp_over_tcp,
                outbound: None,
                chained: false,
                via: None,
                front: None,
                upstream: None,
                gateway: None,
            });
        }
    }
    let relay_entries = entries.len();
    let now = now_ms();
    // Fronts before the proxies that ride them, so each proxy knows whether
    // its front made it in. A proxy whose front is left out is left out too,
    // never dialed directly instead.
    let mut order: Vec<&Upstream> = template.upstreams.iter().collect();
    order.sort_by_key(|upstream| template.depth(upstream));
    let mut placed = std::collections::HashMap::<&str, usize>::new();
    for upstream in order {
        let skip = |reason: &str| Skipped {
            rule_id: format!("upstream:{}", upstream.name),
            rule_name: upstream.name.clone(),
            reason: reason.into(),
        };
        let front = match &upstream.via {
            Via::Direct => None,
            Via::Relay => Some(Front::Relay),
            Via::Proxy(name) => match placed.get(name.as_str()) {
                Some(&index) => Some(Front::Entry(index)),
                None => {
                    skipped.push(skip(&format!(
                        "dials through “{name}”, which is left out of this subscription"
                    )));
                    continue;
                }
            },
        };
        let lists_links = matches!(format, Format::V2ray | Format::Shadowrocket);
        let reason = if upstream.expires_at_ms.is_some_and(|end| end <= now) {
            Some("this proxy has expired")
        } else if front.is_some() && lists_links {
            Some(
                "this format cannot express a proxy chain; use Clash/mihomo (Clash Verge and Shadowrocket both read it), sing_box or Surge",
            )
        } else if upstream.kind == UpstreamKind::Socks5 && lists_links {
            Some("this format lists Shadowsocks links only; use Clash/mihomo, sing_box or Surge")
        } else if front == Some(Front::Relay) && relay_entries == 0 {
            Some("no relay node entry to connect through")
        } else if format == Format::Surge
            && [&upstream.username, &upstream.password]
                .into_iter()
                .flatten()
                .any(|value| value.contains(','))
        {
            Some("Surge cannot represent a comma in the upstream username or password")
        } else {
            None
        };
        if let Some(reason) = reason {
            skipped.push(skip(reason));
            continue;
        }
        placed.insert(&upstream.name, entries.len());
        entries.push(Entry {
            name: upstream.name.clone(),
            host: normalize_host(&upstream.server)?,
            port: upstream.port,
            method: upstream
                .method
                .map(method_name)
                .unwrap_or_else(|| "socks5".into()),
            password: upstream.password.clone().unwrap_or_default(),
            udp: template.udp,
            chained: front.is_some(),
            via: None,
            front,
            udp_over_tcp: false,
            outbound: None,
            upstream: Some(upstream.clone()),
            gateway: None,
        });
    }
    unique_names(&mut entries);
    for index in 0..entries.len() {
        if let Some(Front::Entry(front)) = entries[index].front {
            entries[index].via = Some(entries[front].name.clone());
        }
    }
    let content_type = match format {
        Format::Clash => "text/yaml; charset=utf-8",
        Format::SingBox => "application/json; charset=utf-8",
        _ => "text/plain; charset=utf-8",
    };
    let plan = routing::plan(routing, &entries);
    // Share-link lists carry no rules, so no target of theirs is missing.
    if matches!(format, Format::SingBox | Format::Clash | Format::Surge) {
        skipped.extend(plan.skipped.iter().cloned());
    }
    let content = match format {
        Format::SingBox => {
            let names: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
            // Selector names cannot collide with an arbitrary user-facing rule label.
            let groups = Groups::new(&names, &plan);
            let mut outbounds: Vec<_> = entries.iter().map(|entry| entry.outbound.clone().unwrap_or_else(|| {
                let mut value = match &entry.upstream {
                    Some(upstream) if upstream.kind == UpstreamKind::Socks5 => {
                        let mut value = serde_json::json!({"type":"socks","tag":entry.name,"server":entry.host,"server_port":entry.port,"version":"5"});
                        if let (Some(user), Some(pass)) = (&upstream.username, &upstream.password) {
                            value["username"] = user.clone().into();
                            value["password"] = pass.clone().into();
                        }
                        value
                    }
                    _ => serde_json::json!({"type":"shadowsocks","tag":entry.name,"server":entry.host,"server_port":entry.port,"method":entry.method,"password":entry.password}),
                };
                if !entry.udp { value["network"] = "tcp".into(); }
                else if entry.udp_over_tcp { value["udp_over_tcp"] = serde_json::json!({"enabled":true,"version":2}); }
                // A detour replaces every other dial field, udp_fragment included.
                else if entry.front.is_none() { value["udp_fragment"] = true.into(); }
                if let Some(front) = front_name(entry, &names, &groups) { value["detour"] = front.into(); }
                value
            })).collect();
            if entries.is_empty() {
                serde_json::to_string_pretty(
                    &serde_json::json!({"outbounds":[],"route":{"rules":[{"action":"reject"}]}}),
                )?
            } else {
                sing_box_routing(&entries, &names, &groups, &plan, &mut outbounds)?
            }
        }
        Format::Clash => clash(&entries, &plan, Client::Other)?,
        Format::Surge => surge(&entries, &plan)?,
        Format::V2ray => {
            let lines = entries.iter().map(uri).collect::<Result<Vec<_>>>()?;
            general_purpose::STANDARD.encode(lines.join("\n"))
        }
        Format::Shadowrocket => entries
            .iter()
            .map(uri)
            .collect::<Result<Vec<_>>>()?
            .join("\n"),
    };
    Ok(Rendered {
        content,
        content_type,
        entries,
        skipped,
        format,
        usage: Usage::default(),
        title: None,
        routing: routing.clone(),
    })
}
/// The sing-box groups and route after the entries' outbounds, the same
/// groups and rules as the other formats, and its DNS servers. Rules match
/// without resolving a domain (a `resolve` action would hand proxies an
/// address instead of the domain), so the mainland China list matches
/// connections to an address.
fn sing_box_routing(
    entries: &[Entry],
    names: &[String],
    groups: &Groups,
    plan: &Plan,
    outbounds: &mut Vec<serde_json::Value>,
) -> Result<String> {
    use serde_json::{Value, json};
    let lists = selection(entries, names);
    let taken: Vec<&str> = names
        .iter()
        .chain([&groups.main, &groups.via])
        .chain(&groups.auto)
        .chain(&groups.categories)
        .map(String::as_str)
        .collect();
    let direct = free_name("DIRECT", &taken);
    let policy = |policy: Policy| groups.policy(policy, names, &direct);
    let main = lists.main_group(groups.auto.as_deref().as_slice());
    outbounds.push(json!({"type":"selector","tag":groups.main,"outbounds":main}));
    if let Some(auto) = &groups.auto {
        outbounds.push(json!({"type":"urltest","tag":auto,"outbounds":lists.dialed}));
    }
    if lists.via_relay {
        outbounds.push(json!({"type":"selector","tag":groups.via,"outbounds":lists.relay}));
    }
    for (index, &(_, first)) in plan.groups.iter().enumerate() {
        let members: Vec<&str> = routing::members(first, &lists.order, plan.auto)
            .into_iter()
            .map(policy)
            .collect();
        outbounds
            .push(json!({"type":"selector","tag":groups.categories[index],"outbounds":members}));
    }
    outbounds.push(json!({"type":"direct","tag":direct}));
    // Consecutive rules with one target become one sing-box rule, whose
    // fields match when any of them does.
    let mut rules: Vec<Value> = vec![];
    let mut last = None;
    for (matcher, target) in &plan.rules {
        let outbound = policy(*target);
        if last != Some(outbound) {
            rules.push(json!({ "outbound": outbound }));
            last = Some(outbound);
        }
        let (field, value) = match matcher {
            routing::Matcher::Suffix(value) => ("domain_suffix", value.to_string()),
            routing::Matcher::Keyword(value) => ("domain_keyword", value.to_string()),
            routing::Matcher::Network(network) => ("ip_cidr", network.to_string()),
        };
        let rule = rules.last_mut().expect("a rule was pushed");
        match rule.get_mut(field).and_then(Value::as_array_mut) {
            Some(values) => values.push(value.into()),
            None => rule[field] = json!([value]),
        }
    }
    if let Some(china) = plan.china {
        rules.push(json!({
            "ip_cidr": routing::china_networks().collect::<Vec<_>>(),
            "outbound": policy(china),
        }));
    }
    // What the client dials itself, sites sent direct and the proxy
    // servers' names, resolves on the mainland server. Lookups that reach
    // the DNS router any other way, as from a TUN inbound, go abroad
    // through the main group.
    let dns = json!({
        "servers": [
            {"type": "https", "tag": "mainland", "server": CHINA_DNS[0]},
            {"type": "https", "tag": "abroad", "server": ABROAD_DNS[0], "detour": groups.main},
        ],
        "final": "abroad",
    });
    Ok(serde_json::to_string_pretty(&json!({
        "dns": dns,
        "outbounds": outbounds,
        "route": {"rules": rules, "final": groups.main, "default_domain_resolver": "mainland"},
    }))?)
}
fn method_name(method: crate::shadowsocks::Method) -> String {
    serde_json::to_value(method)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{method:?}"))
}

pub fn token() -> String {
    use rand::RngCore;
    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    format!(
        "{TOKEN_PREFIX}{}",
        raw.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}
pub fn token_hash(value: &str) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(value.as_bytes()))
}
pub fn expiry(now: i64, days: u32) -> Result<i64> {
    ensure!(
        (1..=MAX_EXPIRY_DAYS).contains(&days),
        "subscription expiry must be 1..={MAX_EXPIRY_DAYS} days"
    );
    Ok(now.saturating_add(i64::from(days) * 86_400_000))
}
pub fn now() -> i64 {
    now_ms()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Protocol, Rule};

    /// Most tests here are about entries, which every template renders
    /// alike; they use the rules subscriptions had before templates.
    fn render(format: Format, template: &Template, candidates: &[Candidate]) -> Result<Rendered> {
        super::render(
            format,
            template,
            &routing::builtin(routing::MINIMAL).unwrap(),
            candidates,
        )
    }

    fn rule() -> Rule {
        Rule {
            protocol_gateway: None,
            mptcp: None,
            inbound_multipath: None,
            outbound_multipath: None,
            health_check: None,
            budget_ids: vec![],
            id: "ss-rule".into(),
            tenant_id: "default".into(),
            owner_id: "user".into(),
            name: "Tokyo".into(),
            listen: "0.0.0.0:8388".parse().unwrap(),
            listen_end_port: None,
            port_mapping: crate::model::PortMapping::Fixed,
            outbound_bind: None,
            dns_cache: None,
            protocol: Protocol::Both,
            inbound_tls: None,
            inbound_proxy: None,
            inbound_websocket: None,
            inbound_shadowsocks: Some(crate::shadowsocks::ServerConfig {
                method: crate::shadowsocks::Method::Blake3Aes256Gcm,
                password: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".into(),
                allow_private_destinations: false,
                udp_over_tcp: false,
            }),
            inbound_socks5: None,
            inbound_http_connect: None,
            inbound_http2_connect: None,
            inbound_ssh: None,
            egress_proxy: None,
            firewall_inbound_set: None,
            advertise: Some("edge.example.com:9000".into()),
            targets: vec![],
            balance: crate::model::Balance::WeightedRoundRobin,
            enabled: true,
            connect_timeout_ms: 1000,
            idle_timeout_secs: 10,
            max_connections: 128,
            udp_max_sessions: 64,
            quota_bytes: None,
            expires_at_ms: None,
            rate_bytes_per_sec: None,
            rate_limits: None,
            meter_epoch: "epoch".into(),
            allow_sources: vec![],
            allow_destinations: vec![],
            deny_destinations: vec![],
            allow_destination_ports: vec![],
            deny_destination_ports: vec![],
            deny_sources: vec![],
            reverse_tunnel: None,
        }
    }
    fn candidates() -> Vec<Candidate> {
        vec![Candidate {
            node_name: "edge".into(),
            node_tags: vec!["prod".into()],
            rule: rule(),
        }]
    }

    #[test]
    fn native_udp_profiles_allow_fragmentation_without_changing_tcp_only_profiles() {
        for udp in [true, false] {
            let template = Template {
                udp,
                ..Default::default()
            };
            let result = render(Format::SingBox, &template, &candidates()).unwrap();
            let value: serde_json::Value = serde_json::from_str(&result.content).unwrap();
            if udp {
                assert_eq!(value["outbounds"][0]["udp_fragment"], true);
            } else {
                assert!(value["outbounds"][0].get("udp_fragment").is_none());
            }
        }
    }

    #[test]
    fn optional_uot_is_exported_only_in_formats_that_represent_it() {
        let mut candidate = candidates().remove(0);
        candidate
            .rule
            .inbound_shadowsocks
            .as_mut()
            .unwrap()
            .udp_over_tcp = true;
        let sing = render(Format::SingBox, &Template::default(), &[candidate.clone()]).unwrap();
        let json: serde_json::Value = serde_json::from_str(&sing.content).unwrap();
        assert_eq!(json["outbounds"][0]["udp_over_tcp"]["version"], 2);
        let clash = render(Format::Clash, &Template::default(), &[candidate.clone()]).unwrap();
        assert!(clash.content.contains("udp-over-tcp: true"));
        let no_udp = Template {
            udp: false,
            ..Default::default()
        };
        let sing = render(Format::SingBox, &no_udp, &[candidate]).unwrap();
        let json: serde_json::Value = serde_json::from_str(&sing.content).unwrap();
        assert_eq!(json["outbounds"][0]["network"], "tcp");
        assert!(json["outbounds"][0].get("udp_over_tcp").is_none());
    }

    #[test]
    fn renders_each_format_and_keeps_skipped_rules_visible() {
        let template = Template {
            name_prefix: "My ".into(),
            node_tags: vec!["prod".into()],
            ..Default::default()
        };
        let mut candidates = candidates();
        let mut plain = rule();
        plain.id = "plain".into();
        plain.inbound_shadowsocks = None;
        plain.targets.push(crate::model::Target {
            priority: 0,
            max_sessions: None,
            address: "127.0.0.1:9".into(),
            weight: 1,
            tls: None,
            proxy_protocol: None,
            websocket: None,
            via: None,
            prewarm: None,
            draining: false,
            paused: false,
            paused_until_ms: None,
        });
        candidates.push(Candidate {
            node_name: "edge".into(),
            node_tags: vec!["prod".into()],
            rule: plain,
        });
        let clash = render(Format::Clash, &template, &candidates).unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(&clash.content).unwrap();
        assert_eq!(parsed["proxies"][0]["server"], "edge.example.com");
        assert_eq!(parsed["proxies"][0]["port"], 9000);
        assert_eq!(parsed["proxies"][0]["cipher"], "2022-blake3-aes-256-gcm");
        assert_eq!(parsed["proxies"][0]["udp"], true);
        assert_eq!(clash.entries.len(), 1);
        assert_eq!(clash.skipped.len(), 1);
        assert!(clash.skipped[0].reason.contains("not a Shadowsocks"));

        let v2ray = render(Format::V2ray, &template, &candidates).unwrap();
        let lines = String::from_utf8(
            general_purpose::STANDARD
                .decode(v2ray.content.as_bytes())
                .unwrap(),
        )
        .unwrap();
        assert!(lines.starts_with("ss://2022-blake3-aes-256-gcm:"));
        assert!(lines.contains("@edge.example.com:9000#My%20edge%20%C2%B7%20Tokyo"));

        let surge = render(Format::Surge, &template, &candidates).unwrap();
        assert!(
            surge
                .content
                .contains("My edge · Tokyo = ss, edge.example.com, 9000")
        );
        assert!(surge.content.contains("udp-relay=true"));
        assert!(surge.skipped[0].reason.contains("not a Shadowsocks"));
        // A complete profile: Surge has no MATCH rule, and FINAL must come last.
        // With one entry there is nothing to test, so no 自动选择 or Fallback.
        assert!(surge.content.starts_with("[General]\n"));
        assert!(
            surge.content.contains(
                "[Proxy Group]\n节点选择 = select, My edge · Tokyo\n\
             AI = select, 节点选择, DIRECT, My edge · Tokyo\n\
             国内服务 = select, DIRECT, 节点选择, My edge · Tokyo\n[Rule]\n\
             RULE-SET,SYSTEM,DIRECT\nDOMAIN-SUFFIX,local,DIRECT\nIP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n"
            ),
            "{}",
            surge.content
        );
        // Surge's LAN rule set would look up every domain before the domain
        // rules; local addresses match without a lookup instead.
        assert!(!surge.content.contains("RULE-SET,LAN"));
        assert!(
            surge
                .content
                .contains("\nIP-CIDR6,fe80::/10,DIRECT,no-resolve\n")
        );
        assert!(surge.content.contains("\nDOMAIN-SUFFIX,chatgpt.com,AI\n"));
        assert!(
            surge
                .content
                .ends_with("\nGEOIP,CN,国内服务\nFINAL,节点选择,dns-failed\n"),
            "{}",
            surge.content
        );
        let url = "https://panel.example.com/sub/rsub_1";
        assert!(surge.clone().with_update_url(url).content.starts_with(
            "#!MANAGED-CONFIG https://panel.example.com/sub/rsub_1 interval=86400 strict=false\n[General]\n"
        ));
        assert_eq!(v2ray.clone().with_update_url(url).content, v2ray.content);
    }

    #[test]
    fn labels_and_hosts_are_validated_and_wildcards_are_skipped() {
        let template = Template {
            node_tags: vec!["no".into()],
            ..Template::default()
        };
        let rendered = render(Format::V2ray, &template, &candidates()).unwrap();
        assert!(rendered.entries.is_empty());
        assert!(rendered.skipped[0].reason.contains("node tag"));
        assert!(normalize_host("2001:db8::1").is_ok());
        assert!(normalize_host("https://edge.example").is_err());
        assert!(normalize_host("edge example").is_err());
        let mut wildcard = rule();
        wildcard.advertise = None;
        let candidate = vec![Candidate {
            node_name: "edge".into(),
            node_tags: vec![],
            rule: wildcard,
        }];
        let rendered = render(Format::V2ray, &Template::default(), &candidate).unwrap();
        assert!(rendered.entries.is_empty());
        assert!(rendered.skipped[0].reason.contains("wildcard"));

        // A link address is a scheme, a host and a port at most.
        for (input, expected) in [
            ("HTTPS://Sub.Example.com/", "https://sub.example.com"),
            ("http://203.0.113.5:8080", "http://203.0.113.5:8080"),
            ("https://[2001:db8::1]:8443", "https://[2001:db8::1]:8443"),
            ("https://[2001:db8::1]", "https://[2001:db8::1]"),
        ] {
            assert_eq!(link_base(input).unwrap(), expected, "{input}");
        }
        for input in [
            "sub.example.com",
            "ftp://sub.example.com",
            "https://sub.example.com/path",
            "https://user@sub.example.com",
            "https://sub.example.com:0",
            "https://sub.example.com:70000",
            "https://",
        ] {
            assert!(link_base(input).is_err(), "{input}");
        }
        assert_eq!(
            shadowrocket_link("https://sub.example.com/sub/rsub_1", "张三 iPhone"),
            "sub://aHR0cHM6Ly9zdWIuZXhhbXBsZS5jb20vc3ViL3JzdWJfMQ==#%E5%BC%A0%E4%B8%89%20iPhone"
        );
    }

    #[test]
    fn port_ranges_expand_and_names_stay_unique() {
        let mut rule = rule();
        rule.listen = "0.0.0.0:9000".parse().unwrap();
        rule.listen_end_port = Some(9002);
        rule.advertise = Some("edge.example.com:19000".into());
        let rendered = render(
            Format::Shadowrocket,
            &Template::default(),
            &[Candidate {
                node_name: "edge".into(),
                node_tags: vec![],
                rule,
            }],
        )
        .unwrap();
        assert_eq!(rendered.entries.len(), 3);
        assert_eq!(rendered.entries[0].port, 19000);
        assert_eq!(rendered.entries[2].port, 19002);
        assert_eq!(rendered.entries.len(), 3);
        for entry in &rendered.entries {
            assert!(entry.name.contains("(1900"));
        }
    }

    fn upstreams() -> Vec<Upstream> {
        vec![
            Upstream {
                name: "Home".into(),
                kind: UpstreamKind::Socks5,
                server: "home.example.net".into(),
                port: 1080,
                username: Some("alice".into()),
                password: Some("s3cret".into()),
                method: None,
                via: Via::Relay,
                expires_at_ms: None,
            },
            // Named like the default group, so the groups have to move aside.
            Upstream {
                name: "节点选择".into(),
                kind: UpstreamKind::Shadowsocks,
                server: "203.0.113.9".into(),
                port: 8388,
                username: None,
                password: Some("pw".into()),
                method: Some(crate::shadowsocks::Method::Aes256Gcm),
                via: Via::Relay,
                expires_at_ms: None,
            },
        ]
    }

    #[test]
    fn upstreams_chain_through_relay_entries_in_formats_that_express_it() {
        let template = Template {
            upstreams: upstreams(),
            ..Default::default()
        };
        let front = "edge · Tokyo";

        let clash = render(Format::Clash, &template, &candidates()).unwrap();
        assert_eq!(clash.entries.iter().filter(|e| e.chained).count(), 2);
        let parsed: serde_yaml::Value = serde_yaml::from_str(&clash.content).unwrap();
        let proxies = parsed["proxies"].as_sequence().unwrap();
        assert_eq!(proxies.len(), 3);
        assert!(
            proxies[0].get("dialer-proxy").is_none(),
            "relay entries dial directly"
        );
        let home = &proxies[1];
        assert_eq!(home["type"], "socks5");
        assert_eq!(home["server"], "home.example.net");
        assert_eq!(home["port"], 1080);
        assert_eq!(home["username"], "alice");
        assert_eq!(home["password"], "s3cret");
        assert_eq!(proxies[2]["type"], "ss");
        assert_eq!(proxies[2]["cipher"], "aes-256-gcm");
        let via = home["dialer-proxy"].as_str().unwrap();
        assert_eq!(proxies[2]["dialer-proxy"], via);
        let groups = parsed["proxy-groups"].as_sequence().unwrap();
        let members = |name: &str| -> Vec<String> {
            let group = groups.iter().find(|g| g["name"] == name).unwrap();
            group["proxies"]
                .as_sequence()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect()
        };
        let rules = parsed["rules"].as_sequence().unwrap();
        let main = rules[rules.len() - 1]
            .as_str()
            .unwrap()
            .strip_prefix("MATCH,")
            .unwrap();
        assert!(
            !proxies
                .iter()
                .any(|p| p["name"] == main || p["name"] == via),
            "groups and proxies share one namespace"
        );
        // Both proxies ride the relay entry, the only entry dialed directly,
        // so there is no 自动选择.
        assert_eq!(members(main), ["Home", "节点选择", front]);
        assert_eq!(members(via), [front]);

        let sing = render(Format::SingBox, &template, &candidates()).unwrap();
        let json: serde_json::Value = serde_json::from_str(&sing.content).unwrap();
        let outbounds = json["outbounds"].as_array().unwrap();
        let tagged = |tag: &str| outbounds.iter().find(|o| o["tag"] == tag).unwrap();
        let home = tagged("Home");
        assert_eq!(home["type"], "socks");
        assert_eq!(home["version"], "5");
        assert_eq!(home["username"], "alice");
        assert!(home.get("udp_fragment").is_none());
        let via = home["detour"].as_str().unwrap();
        assert_eq!(tagged("节点选择")["type"], "shadowsocks");
        assert_eq!(tagged("节点选择")["detour"], via);
        assert!(tagged(front).get("detour").is_none());
        assert_eq!(tagged(via)["type"], "selector");
        assert_eq!(tagged(via)["outbounds"], serde_json::json!([front]));
        let main = json["route"]["final"].as_str().unwrap();
        assert_eq!(
            tagged(main)["outbounds"],
            serde_json::json!(["Home", "节点选择", front])
        );

        let surge = render(Format::Surge, &template, &candidates()).unwrap();
        for line in [
            "\nHome = socks5, home.example.net, 1080, alice, s3cret, udp-relay=true, underlying-proxy=中转节点\n",
            "\n节点选择 = ss, 203.0.113.9, 8388, encrypt-method=aes-256-gcm, password=pw, udp-relay=true, underlying-proxy=中转节点\n",
            // An entry named like the main group pushes the group to `节点选择_`;
            // the groups and FINAL follow the rename.
            "[Proxy Group]\n节点选择_ = select, Home, 节点选择, edge · Tokyo\n中转节点 = select, edge · Tokyo\n\
             AI = select, 节点选择_, DIRECT, Home, 节点选择, edge · Tokyo\n\
             国内服务 = select, DIRECT, 节点选择_, Home, 节点选择, edge · Tokyo\n[Rule]\n\
             RULE-SET,SYSTEM,DIRECT\nDOMAIN-SUFFIX,local,DIRECT\n",
            "\nGEOIP,CN,国内服务\nFINAL,节点选择_,dns-failed\n",
        ] {
            assert!(surge.content.contains(line), "{}", surge.content);
        }

        for format in [Format::V2ray, Format::Shadowrocket] {
            let rendered = render(format, &template, &candidates()).unwrap();
            assert_eq!(rendered.entries.len(), 1);
            assert_eq!(rendered.skipped.len(), 2);
            assert!(
                rendered
                    .skipped
                    .iter()
                    .all(|s| s.reason.contains("proxy chain"))
            );
        }
        let alone = render(Format::Clash, &template, &[]).unwrap();
        assert!(alone.entries.is_empty());
        assert_eq!(alone.skipped.len(), 2);
        assert!(
            alone
                .skipped
                .iter()
                .all(|s| s.reason.contains("no relay node entry"))
        );
    }

    /// The user's own Shadowsocks server as the front and a SOCKS5 exit that
    /// clients reach through it: client → front → exit → site.
    fn front_and_exit() -> Vec<Upstream> {
        vec![
            // Listed first, so the default has to come from the chain, not the order.
            Upstream {
                name: "US home".into(),
                kind: UpstreamKind::Socks5,
                server: "198.51.100.20".into(),
                port: 1080,
                username: Some("user".into()),
                password: Some("socks-pass".into()),
                method: None,
                via: Via::Proxy("HK SS".into()),
                expires_at_ms: None,
            },
            Upstream {
                name: "HK SS".into(),
                kind: UpstreamKind::Shadowsocks,
                server: "hk.example.net".into(),
                port: 8388,
                username: None,
                password: Some("ss-pass".into()),
                method: Some(crate::shadowsocks::Method::Aes256Gcm),
                via: Via::Direct,
                expires_at_ms: None,
            },
        ]
    }

    #[test]
    fn own_proxies_chain_through_each_other_without_relay_entries() {
        let template = Template {
            upstreams: front_and_exit(),
            ..Default::default()
        };
        let clash = render(Format::Clash, &template, &[]).unwrap();
        assert!(clash.skipped.is_empty(), "{:?}", clash.skipped);
        let parsed: serde_yaml::Value = serde_yaml::from_str(&clash.content).unwrap();
        let proxy = |name: &str| {
            parsed["proxies"]
                .as_sequence()
                .unwrap()
                .iter()
                .find(|p| p["name"] == name)
                .unwrap()
                .clone()
        };
        let (exit, front) = (proxy("US home"), proxy("HK SS"));
        assert_eq!(
            (&exit["type"], &exit["server"], &exit["port"]),
            (&"socks5".into(), &"198.51.100.20".into(), &1080.into())
        );
        assert_eq!(exit["dialer-proxy"], "HK SS");
        assert!(
            front.get("dialer-proxy").is_none(),
            "the front is dialed directly"
        );
        assert_eq!(
            (&front["type"], &front["cipher"]),
            (&"ss".into(), &"aes-256-gcm".into())
        );
        let groups = parsed["proxy-groups"].as_sequence().unwrap();
        let members = |name: &str| -> Vec<&str> {
            groups
                .iter()
                .find(|g| g["name"] == name)
                .unwrap_or_else(|| panic!("no group {name}"))["proxies"]
                .as_sequence()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect()
        };
        assert_eq!(
            members("节点选择"),
            ["US home", "HK SS"],
            "the chain is the default"
        );
        // The client dials only the front itself, so there is no 自动选择.
        assert!(groups.iter().all(|g| g["name"] != "自动选择"));
        assert_eq!(members("AI"), ["节点选择", "DIRECT", "US home", "HK SS"]);
        assert_eq!(
            members("国内服务"),
            ["DIRECT", "节点选择", "US home", "HK SS"]
        );
        assert!(
            groups.iter().all(|g| g["name"] != "中转节点"),
            "no proxy rides the relay entries"
        );
        let rules: Vec<&str> = parsed["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap())
            .collect();
        assert!(rules.contains(&"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,chatgpt.com,AI"));
        let china = rules
            .iter()
            .position(|r| *r == "GEOIP,CN,国内服务")
            .unwrap();
        assert!(
            rules
                .iter()
                .position(|r| *r == "DOMAIN-SUFFIX,cn,国内服务")
                .unwrap()
                < china
        );
        assert_eq!(rules.last(), Some(&"MATCH,节点选择"));
        assert_eq!(parsed["mode"], "rule");
        assert_eq!(
            clash
                .entries
                .iter()
                .find(|e| e.chained)
                .unwrap()
                .via
                .as_deref(),
            Some("HK SS")
        );

        let sing = render(Format::SingBox, &template, &[]).unwrap();
        let json: serde_json::Value = serde_json::from_str(&sing.content).unwrap();
        let outbounds = json["outbounds"].as_array().unwrap();
        let tagged = |tag: &str| outbounds.iter().find(|o| o["tag"] == tag).unwrap();
        assert_eq!(tagged("US home")["detour"], "HK SS");
        assert!(tagged("HK SS").get("detour").is_none());
        assert_eq!(tagged("HK SS")["udp_fragment"], true);

        let surge = render(Format::Surge, &template, &[]).unwrap();
        for line in [
            "\nUS home = socks5, 198.51.100.20, 1080, user, socks-pass, udp-relay=true, underlying-proxy=HK SS\n",
            "\nHK SS = ss, hk.example.net, 8388, encrypt-method=aes-256-gcm, password=ss-pass, udp-relay=true\n",
            "\n节点选择 = select, US home, HK SS\nAI = select,",
        ] {
            assert!(surge.content.contains(line), "{line}\n{}", surge.content);
        }

        // Share-link lists keep the front as a node of its own and say why the exit is missing.
        for format in [Format::V2ray, Format::Shadowrocket] {
            let rendered = render(format, &template, &[]).unwrap();
            assert_eq!(rendered.entries.len(), 1);
            assert_eq!(rendered.entries[0].name, "HK SS");
            assert_eq!(rendered.skipped.len(), 1);
            assert!(rendered.skipped[0].reason.contains("proxy chain"));
        }
        let links = render(Format::Shadowrocket, &template, &[]).unwrap();
        assert!(
            links.content.starts_with("ss://")
                && links.content.ends_with("@hk.example.net:8388#HK%20SS")
        );

        // A subscription of only the user's own nodes leaves the owner's
        // relay rules out; a proxy that needs them is skipped and says why.
        let mut upstreams = front_and_exit();
        upstreams.push(Upstream {
            name: "Office".into(),
            via: Via::Relay,
            ..upstreams[0].clone()
        });
        let own_only = Template {
            upstreams,
            relay_entries: false,
            ..Default::default()
        };
        let rendered = render(Format::Clash, &own_only, &candidates()).unwrap();
        let names: Vec<&str> = rendered.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["HK SS", "US home"]);
        assert_eq!(rendered.skipped.len(), 1);
        assert_eq!(rendered.skipped[0].rule_name, "Office");
        assert!(rendered.skipped[0].reason.contains("relay"));
        // Such a subscription shows nothing of the panel in any format: no
        // relay node, and no group or comment named after the product.
        for format in [
            Format::SingBox,
            Format::V2ray,
            Format::Clash,
            Format::Surge,
            Format::Shadowrocket,
        ] {
            let content = render(format, &own_only, &candidates()).unwrap().content;
            let text = match format {
                Format::V2ray => {
                    String::from_utf8(general_purpose::STANDARD.decode(&content).unwrap()).unwrap()
                }
                _ => content,
            };
            assert!(text.contains("hk.example.net"), "{format:?}: {text}");
            for trace in ["edge.example.com", "Tokyo", "Relay"] {
                assert!(!text.contains(trace), "{format:?} shows {trace}: {text}");
            }
        }
        assert_eq!(
            render(Format::Clash, &Template::default(), &candidates())
                .unwrap()
                .entries
                .len(),
            1,
            "relay entries stay in by default"
        );

        // Everything through the proxy: local networks stay direct, nothing
        // else is split off.
        let all = routing::builtin(routing::ALL_PROXY).unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(
            &super::render(Format::Clash, &template, &all, &[])
                .unwrap()
                .content,
        )
        .unwrap();
        let groups: Vec<&str> = parsed["proxy-groups"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|g| g["name"].as_str().unwrap())
            .collect();
        assert_eq!(groups, ["节点选择"]);
        let rules: Vec<&str> = parsed["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap())
            .collect();
        assert_eq!(rules.first(), Some(&"DOMAIN-SUFFIX,local,DIRECT"));
        assert!(rules.contains(&"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"));
        assert_eq!(rules.last(), Some(&"MATCH,节点选择"));
        assert!(
            rules.iter().all(|r| r.ends_with(",DIRECT")
                || r.ends_with(",no-resolve")
                || *r == "MATCH,节点选择"),
            "{rules:?}"
        );
        let surge = super::render(Format::Surge, &template, &all, &[])
            .unwrap()
            .content;
        assert!(
            surge.contains("[Rule]\nRULE-SET,SYSTEM,DIRECT\nDOMAIN-SUFFIX,local,DIRECT\n")
                && surge.ends_with(
                    "\nIP-CIDR6,fe80::/10,DIRECT,no-resolve\nFINAL,节点选择,dns-failed\n"
                ),
            "{surge}"
        );
        assert!(!surge.contains("GEOIP"), "{surge}");
    }

    #[test]
    fn a_chain_follows_its_front_through_renames_and_drops_with_it() {
        // The front is named like a relay entry, so it is renamed; the exit
        // has to name the renamed entry, not the relay entry.
        let mut upstreams = front_and_exit();
        upstreams[1].name = "edge · Tokyo".into();
        upstreams[0].via = Via::Proxy("edge · Tokyo".into());
        let template = Template {
            upstreams,
            ..Default::default()
        };
        let clash = render(Format::Clash, &template, &candidates()).unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(&clash.content).unwrap();
        let proxies = parsed["proxies"].as_sequence().unwrap();
        let exit = proxies.iter().find(|p| p["name"] == "US home").unwrap();
        assert_eq!(exit["dialer-proxy"], "edge · Tokyo #2");
        assert!(proxies.iter().any(|p| p["name"] == "edge · Tokyo #2"
            && p["type"] == "ss"
            && p["server"] == "hk.example.net"));

        // An expired front takes its riders with it instead of exposing them.
        let mut expired = template.clone();
        expired.upstreams[1].expires_at_ms = Some(1);
        let rendered = render(Format::Clash, &expired, &candidates()).unwrap();
        assert_eq!(rendered.entries.len(), 1, "only the relay entry is left");
        let reasons: Vec<(&str, &str)> = rendered
            .skipped
            .iter()
            .map(|s| (s.rule_name.as_str(), s.reason.as_str()))
            .collect();
        assert_eq!(reasons.len(), 2, "{reasons:?}");
        assert_eq!(reasons[0], ("edge · Tokyo", "this proxy has expired"));
        assert!(reasons[1].0 == "US home" && reasons[1].1.contains("left out"));
        let mut later = template.clone();
        later.upstreams[1].expires_at_ms = Some(now_ms() + 86_400_000);
        assert_eq!(
            render(Format::Clash, &later, &candidates())
                .unwrap()
                .entries
                .len(),
            3
        );

        // Surge cannot carry a comma in a credential: the front drops there, so does the exit.
        let mut comma = template;
        comma.upstreams[1].password = Some("pa,ss".into());
        let surge = render(Format::Surge, &comma, &candidates()).unwrap();
        assert_eq!(surge.skipped.len(), 2);
        assert!(!surge.content.contains("US home"));
        assert_eq!(
            render(Format::Clash, &comma, &candidates())
                .unwrap()
                .skipped
                .len(),
            0
        );
    }

    #[test]
    fn pool_picks_follow_the_pool_and_never_fall_back_to_direct() {
        let mut pool: Vec<PoolNode> = front_and_exit()
            .into_iter()
            .zip(["exit", "front"])
            .map(|(mut upstream, id)| {
                upstream.via = Via::default();
                PoolNode {
                    id: id.into(),
                    tenant_id: "default".into(),
                    owner_id: "admin".into(),
                    created_at_ms: 0,
                    upstream,
                }
            })
            .collect();
        let pick = |id: &str, via: Via| PoolPick { id: id.into(), via };
        let template = Template {
            pool: vec![
                pick("exit", Via::Proxy("front".into())),
                pick("front", Via::Direct),
            ],
            relay_entries: false,
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&template).unwrap()["pool"],
            serde_json::json!([{"id": "exit", "via": {"proxy": "front"}}, {"id": "front", "via": "direct"}])
        );
        assert!(
            serde_json::to_value(Template::default())
                .unwrap()
                .get("pool")
                .is_none(),
            "a template without picks stores as before"
        );

        // The pool names and addresses the proxies; a change there reaches the chain.
        pool[1].upstream.name = "HK SS 2".into();
        pool[1].upstream.server = "hk2.example.net".into();
        let (resolved, skipped) = template.resolve(&pool);
        assert!(skipped.is_empty(), "{skipped:?}");
        let clash = render(Format::Clash, &resolved, &candidates()).unwrap();
        let parsed: serde_yaml::Value = serde_yaml::from_str(&clash.content).unwrap();
        let proxies = parsed["proxies"].as_sequence().unwrap();
        let exit = proxies.iter().find(|p| p["name"] == "US home").unwrap();
        assert_eq!(exit["dialer-proxy"], "HK SS 2");
        assert!(
            proxies
                .iter()
                .any(|p| p["name"] == "HK SS 2" && p["server"] == "hk2.example.net")
        );
        assert_eq!(proxies.len(), 2, "relay entries stay out");

        // A front that is no longer picked takes its riders out with it,
        // down the chain, instead of leaving them to be dialed directly.
        let mut office = pool[0].clone();
        office.id = "office".into();
        office.upstream.name = "Office".into();
        pool.push(office);
        let dangling = Template {
            pool: vec![
                pick("office", Via::Proxy("exit".into())),
                pick("exit", Via::Proxy("front".into())),
            ],
            ..template.clone()
        };
        let (resolved, skipped) = dangling.resolve(&pool);
        assert!(resolved.upstreams.is_empty());
        let left: Vec<&str> = skipped.iter().map(|s| s.rule_name.as_str()).collect();
        assert_eq!(left, ["US home", "Office"]);
        assert!(skipped.iter().all(|s| s.reason.contains("choose again")));
        // So does a front deleted from the pool.
        let (resolved, skipped) = template.resolve(&pool[..1]);
        assert!(resolved.upstreams.is_empty());
        assert_eq!(skipped[0].reason, "this proxy was deleted from the pool");
        assert_eq!(skipped[1].rule_name, "US home");

        // A proxy written into the subscription keeps its name; a pick that
        // collides with it is left out, and the exit does not ride the
        // written proxy of that name in its place.
        let mut written = front_and_exit()[1].clone();
        written.name = "HK SS 2".into();
        let mixed = Template {
            upstreams: vec![written.clone()],
            ..template.clone()
        };
        let (resolved, skipped) = mixed.resolve(&pool);
        assert_eq!(resolved.upstreams, [written]);
        assert!(skipped[0].rule_name == "HK SS 2" && skipped[0].reason.contains("same name"));
        assert!(skipped[1].rule_name == "US home" && skipped[1].reason.contains("choose again"));
    }

    #[test]
    fn chain_settings_are_validated_and_stored_compactly() {
        let parsed: Template = serde_json::from_value(serde_json::json!({"upstreams": [
            {"name": "Exit", "type": "socks5", "server": "198.51.100.20", "port": 1080, "via": {"proxy": "Front"}},
            {"name": "Front", "type": "shadowsocks", "server": "hk.example.net", "port": 8388,
             "method": "aes-256-gcm", "password": "pw", "via": "direct", "expires_at_ms": 1798761600000i64},
            {"name": "Legacy", "type": "socks5", "server": "203.0.113.1", "port": 1080},
        ]}))
        .unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.upstreams[0].via, Via::Proxy("Front".into()));
        assert_eq!(
            parsed.upstreams[2].via,
            Via::Relay,
            "records without via keep riding the relay"
        );
        let stored = serde_json::to_value(&parsed).unwrap();
        assert_eq!(
            stored["upstreams"][0]["via"],
            serde_json::json!({"proxy": "Front"})
        );
        assert_eq!(stored["upstreams"][1]["via"], "direct");
        assert!(stored["upstreams"][2].get("via").is_none());
        assert!(stored["upstreams"][2].get("expires_at_ms").is_none());

        let invalid = |change: fn(&mut Vec<Upstream>)| {
            let mut upstreams = front_and_exit();
            change(&mut upstreams);
            Template {
                upstreams,
                ..Default::default()
            }
            .validate()
            .map_err(|error| format!("{error:#}"))
            .unwrap_err()
        };
        assert!(invalid(|u| u[0].via = Via::Proxy("Nowhere".into())).contains("not one of"));
        assert!(invalid(|u| u[1].via = Via::Proxy("HK SS".into())).contains("loop"));
        assert!(invalid(|u| u[1].via = Via::Proxy("US home".into())).contains("loop"));
        assert!(invalid(|u| u[1].name = "direct".into()).contains("reserved"));
    }

    #[test]
    fn gateways_reach_surge_v2ray_and_shadowrocket_where_the_client_supports_them() {
        const UUID: &str = "bf000d23-0752-40b4-affe-68f7707a9661";
        let tls = serde_json::json!({"type":"certificate","identity":"server","server_name":"relay.example"});
        let gateway = |name: &str,
                       port: u16,
                       protocol: serde_json::Value,
                       security: &serde_json::Value| {
            let mut rule = rule();
            rule.id = format!("gw-{port}");
            rule.name = name.into();
            rule.listen = format!("127.0.0.1:{}", 20_000 + port).parse().unwrap();
            rule.advertise = None;
            rule.inbound_shadowsocks = None;
            rule.protocol_gateway = Some(
                serde_json::from_value(serde_json::json!({"listen":format!("0.0.0.0:{port}"),"protocol":protocol,"security":security}))
                    .unwrap(),
            );
            Candidate {
                node_name: "edge".into(),
                node_tags: vec![],
                rule,
            }
        };
        let reality = serde_json::json!({"type":"reality","server_name":"www.example.com","handshake":"www.example.com:443",
            "private_key":general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]),"short_id":"0123"});
        let candidates = vec![
            gateway(
                "VLESS",
                8443,
                serde_json::json!({"type":"vless","uuid":UUID,"vision":true}),
                &reality,
            ),
            gateway(
                "VMess",
                443,
                serde_json::json!({"type":"vmess","uuid":UUID}),
                &tls,
            ),
            gateway(
                "Trojan",
                444,
                serde_json::json!({"type":"trojan","password":"trojan-password-1234"}),
                &tls,
            ),
            // Same name on the same node: links carry the renamed entry.
            gateway(
                "Trojan",
                445,
                serde_json::json!({"type":"trojan","password":"comma,password-12345"}),
                &tls,
            ),
            // No certificate server name: clients send the host they dial.
            gateway(
                "TUIC",
                446,
                serde_json::json!({"type":"tuic","uuid":UUID,"password":"tuic-password-12345","congestion_control":"cubic"}),
                &serde_json::json!({"type":"certificate","identity":"server"}),
            ),
            gateway(
                "Hysteria2",
                447,
                serde_json::json!({"type":"hysteria2","password":"hy2-password-123456",
                "obfs":{"type":"salamander","password":"obfs-password-12345"}}),
                &tls,
            ),
            gateway(
                "AnyTLS",
                448,
                serde_json::json!({"type":"any_tls","password":"anytls-password-1234"}),
                &tls,
            ),
        ];
        let template = Template {
            host: Some("edge.example".into()),
            ..Default::default()
        };
        let reasons = |rendered: &Rendered| -> Vec<(String, String)> {
            rendered
                .skipped
                .iter()
                .map(|s| (s.rule_id.clone(), s.reason.clone()))
                .collect()
        };

        // Lines as the Surge manual writes them (manual.nssurge.com/policies).
        let surge = render(Format::Surge, &template, &candidates).unwrap();
        for line in [
            format!("\nedge · VMess = vmess, edge.example, 443, username={UUID}, vmess-aead=true, tls=true, sni=relay.example\n"),
            "\nedge · Trojan = trojan, edge.example, 444, password=trojan-password-1234, sni=relay.example\n".into(),
            format!("\nedge · TUIC = tuic-v5, edge.example, 446, uuid={UUID}, password=tuic-password-12345\n"),
            "\nedge · Hysteria2 = hysteria2, edge.example, 447, password=hy2-password-123456, salamander-password=obfs-password-12345, sni=relay.example\n".into(),
            "\nedge · AnyTLS = anytls, edge.example, 448, password=anytls-password-1234, sni=relay.example\n".into(),
            "\n节点选择 = select, 自动选择, Fallback, edge · VMess, edge · Trojan, edge · TUIC, edge · Hysteria2, edge · AnyTLS\n".into(),
        ] {
            assert!(surge.content.contains(&line), "{line}\n{}", surge.content);
        }
        assert!(
            !surge.content.contains("udp-relay"),
            "Surge relays UDP over these by itself"
        );
        let skipped = reasons(&surge);
        assert_eq!(skipped.len(), 2, "{skipped:?}");
        assert_eq!(skipped[0].0, "gw-8443");
        assert!(skipped[0].1.contains("Surge does not support VLESS"));
        assert_eq!(skipped[1].0, "gw-445");
        assert!(skipped[1].1.contains("Surge cannot represent a comma"));
        let surge6 = render(
            Format::Surge,
            &Template {
                host: Some("[2001:db8::1]".into()),
                ..Default::default()
            },
            &candidates,
        )
        .unwrap();
        assert!(surge6.content.contains(
            "\nedge · Trojan = trojan, [2001:db8::1], 444, password=trojan-password-1234, sni=relay.example\n"
        ));
        assert!(surge6.content.contains(&format!(
            "\nedge · TUIC = tuic-v5, [2001:db8::1], 446, uuid={UUID}, password=tuic-password-12345\n"
        )));

        let v2ray = render(Format::V2ray, &template, &candidates).unwrap();
        let decoded = String::from_utf8(
            general_purpose::STANDARD
                .decode(v2ray.content.as_bytes())
                .unwrap(),
        )
        .unwrap();
        let lines: Vec<&str> = decoded.lines().collect();
        assert_eq!(lines.len(), 6, "{decoded}");
        assert!(lines[0].starts_with(&format!("vless://{UUID}@edge.example:8443?")));
        assert!(
            lines[0].contains("&security=reality&") && lines[0].ends_with("#edge%20%C2%B7%20VLESS")
        );
        let vmess: serde_json::Value = serde_json::from_slice(
            &general_purpose::STANDARD
                .decode(lines[1].strip_prefix("vmess://").unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            (&vmess["ps"], &vmess["add"], &vmess["port"]),
            (
                &"edge · VMess".into(),
                &"edge.example".into(),
                &"443".into()
            )
        );
        assert_eq!(
            lines[2],
            "trojan://trojan-password-1234@edge.example:444?security=tls&sni=relay.example&type=tcp#edge%20%C2%B7%20Trojan"
        );
        assert_eq!(
            lines[3],
            "trojan://comma%2Cpassword-12345@edge.example:445?security=tls&sni=relay.example&type=tcp#edge%20%C2%B7%20Trojan%20%232"
        );
        assert_eq!(
            lines[4],
            format!(
                "tuic://{UUID}:tuic-password-12345@edge.example:446?sni=edge.example&alpn=h3&congestion_control=cubic#edge%20%C2%B7%20TUIC"
            )
        );
        assert_eq!(
            lines[5],
            "hysteria2://hy2-password-123456@edge.example:447/?sni=relay.example&obfs=salamander&obfs-password=obfs-password-12345#edge%20%C2%B7%20Hysteria2"
        );
        assert_eq!(
            reasons(&v2ray),
            [(
                "gw-448".to_owned(),
                "anytls has no share link; use sing_box, Clash/mihomo or Surge".to_owned()
            )]
        );
        let shadowrocket = render(Format::Shadowrocket, &template, &candidates).unwrap();
        assert_eq!(shadowrocket.content, decoded);
        assert_eq!(reasons(&shadowrocket), reasons(&v2ray));

        // sing-box and Clash/mihomo still carry every gateway.
        for format in [Format::SingBox, Format::Clash] {
            let rendered = render(format, &template, &candidates).unwrap();
            assert_eq!((rendered.entries.len(), rendered.skipped.len()), (7, 0));
        }

        // Gateway entries are relay entries, so Surge chains upstreams through them.
        let chained = render(
            Format::Surge,
            &Template {
                upstreams: upstreams(),
                ..template.clone()
            },
            &candidates,
        )
        .unwrap();
        assert!(chained.content.contains(
            "\n中转节点 = select, edge · VMess, edge · Trojan, edge · TUIC, edge · Hysteria2, edge · AnyTLS\n"
        ));
        assert!(chained.content.contains(", underlying-proxy=中转节点\n"));
        assert_eq!(chained.skipped.len(), 2);
    }

    #[test]
    fn upstream_proxies_are_validated() {
        // Field names as API clients send them in POST /subscriptions.
        let key = general_purpose::STANDARD.encode([7u8; 16]);
        let parsed: Template = serde_json::from_value(serde_json::json!({"upstreams": [
            {"name": "Home", "type": "socks5", "server": "home.example.net", "port": 1080},
            {"name": "Office", "type": "shadowsocks", "server": "[2001:db8::7]", "port": 8388,
             "method": "2022-blake3-aes-128-gcm", "password": key},
        ]}))
        .unwrap();
        parsed.validate().unwrap();
        assert!(
            serde_json::from_value::<Template>(serde_json::json!({"upstreams": [
                {"name": "X", "type": "socks5", "server": "x.example", "port": 1, "uuid": "u"}
            ]}))
            .is_err()
        );
        // Records without upstreams stay readable by earlier releases.
        assert!(
            !serde_json::to_string(&Template::default())
                .unwrap()
                .contains("upstreams")
        );
        let rejected = |index: usize, change: fn(&mut Upstream)| {
            let mut template = Template {
                upstreams: upstreams(),
                ..Default::default()
            };
            template.validate().unwrap();
            change(&mut template.upstreams[index]);
            template.validate().is_err()
        };
        assert!(rejected(0, |u| u.password = None));
        assert!(rejected(0, |u| u.method =
            Some(crate::shadowsocks::Method::Aes256Gcm)));
        assert!(rejected(0, |u| u.server = "https://home.example.net".into()));
        assert!(rejected(0, |u| u.port = 0));
        assert!(rejected(0, |u| u.name = "Home ".into()));
        assert!(rejected(0, |u| u.username = Some("a\nb".into())));
        assert!(rejected(1, |u| u.method = None));
        assert!(rejected(1, |u| u.username = Some("bob".into())));
        assert!(rejected(1, |u| {
            u.method = Some(crate::shadowsocks::Method::Blake3Aes256Gcm)
        }));
        assert!(rejected(1, |u| u.name = "Home".into()));
        let too_many = Template {
            upstreams: (0..=MAX_UPSTREAMS)
                .map(|i| Upstream {
                    name: format!("p{i}"),
                    ..upstreams().remove(0)
                })
                .collect(),
            ..Default::default()
        };
        too_many.validate().unwrap();
        assert!(
            Settings::new("phone", Format::Clash, too_many)
                .validate()
                .is_err(),
            "a stored subscription writes in at most {MAX_UPSTREAMS} proxies"
        );
    }

    #[test]
    fn stored_records_load_unchanged_and_grace_ends_at_its_deadline() {
        // A record written before source lists and rotation grace existed.
        let stored = serde_json::json!({"id":"s","tenant_id":"default","owner_id":"admin","name":"phone","format":"v2ray","template":{"name_prefix":"","host":null,"node_tags":[],"udp":true},"token_hash":"aa","created_at_ms":1,"expires_at_ms":null,"last_used_ms":null,"uses":0});
        let mut record: Subscription = serde_json::from_value(stored.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(&record).unwrap(),
            stored,
            "records that use neither feature keep their stored shape"
        );
        assert!(record.permits_source("198.51.100.1".parse().unwrap()));
        assert!(!record.accepts("bb", 0));
        record.previous_token_hash = Some("bb".into());
        record.previous_token_expires_at_ms = Some(1_000);
        assert!(record.accepts("aa", 5_000));
        assert!(record.accepts("bb", 999) && !record.accepts("bb", 1_000));
        assert!(!record.accepts("cc", 0));
        record.allow_sources = vec!["203.0.113.0/24".parse().unwrap()];
        assert!(record.permits_source("::ffff:203.0.113.1".parse().unwrap()));
        assert!(!record.permits_source("203.0.114.1".parse().unwrap()));

        assert_eq!(Usage::default().header(), None);
        let usage = Usage {
            used_bytes: Some(0),
            total_bytes: None,
            expires_at_ms: Some(1_999),
        };
        assert_eq!(usage.header().as_deref(), Some("download=0; expire=1"));
    }

    #[test]
    fn tokens_are_prefixed_hashed_and_expire() {
        let token = token();
        assert!(token.starts_with(TOKEN_PREFIX) && token.len() == TOKEN_PREFIX.len() + 64);
        assert_eq!(token_hash(&token).len(), 64);
        assert!(expiry(now(), 1).unwrap() > now());
        assert!(expiry(now(), 0).is_err());
        assert!(expiry(now(), MAX_EXPIRY_DAYS + 1).is_err());
    }

    #[test]
    fn geosite_rules_go_only_to_clients_that_ship_the_database() {
        let with = Client::Mihomo { geosite: true };
        let without = Client::Mihomo { geosite: false };
        for (agent, client) in [
            ("clash-verge/v2.5.10", with),
            ("clash-verge/v2.0.2", with),
            ("clash-verge/v2.0.10", with),
            ("clash-verge/v2.4.3+autobuild.1122.f2b8c1d", with),
            ("FlClash/v0.9.5 clash-verge Platform/android", with),
            ("FlClash/v0.8.33 clash-verge/v1.6.6 Platform/windows", with),
            ("ClashMetaForAndroid/2.11.37.Meta", with),
            ("ClashMetaForAndroid/2.9.0.Alpha", with),
            // Linux builds of 2.0.0 and 2.0.1 left geosite.dat out.
            ("clash-verge/v2.0.1", without),
            ("clash-verge/v1.7.7", without),
            ("clash-verge/unknown", without),
            ("ClashMetaForAndroid/2.8.9.Meta", without),
            // mihomo itself, and FlClash before 0.8.33.
            ("clash.meta/v1.19.34", without),
            ("clash.meta", without),
            (
                "Shadowrocket/2070 CFNetwork/1568.100.1 Darwin/24.0.0",
                Client::Other,
            ),
            ("", Client::Other),
        ] {
            assert_eq!(Client::from_user_agent(agent), client, "{agent}");
        }
    }
}
