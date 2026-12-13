//! D (v10 §9): inside every publish, the controller adds the reserved
//! destinations ([`crate::restricted::RESTRICTED`]) and the node's own
//! listening addresses to the deny list of each rule that a system
//! administrator does not own. Agents already enforce that list on resolved
//! addresses; nothing new is stored.
use super::*;
use crate::restricted::{self, RESTRICTED};
use crate::topology::{RuleNotice, RuleNoticeKind};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

/// `deny_destinations` holds at most this many entries (`Rule::validate`).
const LIMIT: usize = 256;

/// Whether `user` is a real, enabled system administrator in the `users`
/// table. The one test of X1's condition 1: the actor's own `role` is never
/// trusted, so synthetic actors (`federation`, `reverse-tunnel`, a chain
/// refresh's `SYSTEM`) and disabled administrators are never exempt.
pub(super) fn enabled_system_admin(conn: &Connection, user: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id=?1 AND role='system_admin' AND disabled=0)",
        [user],
        |r| r.get(0),
    )?)
}

/// Whether the owner `user` is a system administrator: D leaves such a
/// rule alone only under X1's two conditions.
pub(super) fn system_admin_owner(conn: &Connection, user: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id=?1 AND role='system_admin')",
        [user],
        |r| r.get(0),
    )?)
}

/// The node's own addresses as D sees them: the literal listening IPs in
/// its configuration (§9.4), and those it listened on earlier.
struct OwnAddresses<'a> {
    conn: &'a Connection,
    node: &'a str,
    /// Entries for the addresses in this configuration, sorted.
    current: Vec<String>,
    /// Whether an address absent from this configuration was ever a
    /// listening address in the node's configuration history.
    earlier: HashMap<IpAddr, bool>,
}
impl<'a> OwnAddresses<'a> {
    fn new(conn: &'a Connection, node: &'a str, rules: &[Rule]) -> Self {
        let ips: BTreeSet<IpAddr> = rules.iter().flat_map(listening_ips).collect();
        Self {
            conn,
            node,
            current: ips
                .into_iter()
                .map(restricted::self_entry)
                .filter(|e| !restricted::is_reserved_entry(e))
                .collect(),
            earlier: HashMap::new(),
        }
    }
    /// Whether `entry` is one D added for an address this node no longer
    /// listens on (§9.4): one of the form D writes whose address an earlier
    /// configuration of the node listened on.
    fn stale(&mut self, entry: &str) -> Result<bool> {
        if restricted::is_reserved_entry(entry) {
            return Ok(false);
        }
        let Some(ip) = restricted::self_entry_ip(entry) else {
            return Ok(false);
        };
        if self.current.iter().any(|e| e == entry) {
            return Ok(false);
        }
        if let Some(known) = self.earlier.get(&ip) {
            return Ok(*known);
        }
        let prefix = match ip {
            IpAddr::V4(v4) => format!("{v4}:"),
            IpAddr::V6(v6) => format!("[{v6}]:"),
        };
        let earlier: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM config_history h, json_each(h.config_json,'$.rules') r
             WHERE h.node_id=?1 AND instr(h.config_json,?2)>0
             AND (substr(json_extract(r.value,'$.listen'),1,length(?2))=?2
                  OR substr(json_extract(r.value,'$.protocol_gateway.listen'),1,length(?2))=?2))",
            params![self.node, prefix],
            |r| r.get(0),
        )?;
        self.earlier.insert(ip, earlier);
        Ok(earlier)
    }
    /// Whether D wrote `entry`, or would: a reserved entry, or one for an
    /// address the node listens on now or did before.
    fn panel_entry(&mut self, entry: &str) -> Result<bool> {
        Ok(restricted::is_reserved_entry(entry)
            || self.current.iter().any(|e| e == entry)
            || self.stale(entry)?)
    }
    /// The entries of `deny` that the rule's publisher wrote: without D's,
    /// each once, in their order.
    fn own(&mut self, deny: &[String]) -> Result<Vec<String>> {
        let mut own: Vec<String> = vec![];
        for entry in deny {
            if !self.panel_entry(entry)? && !own.contains(entry) {
                own.push(entry.clone());
            }
        }
        Ok(own)
    }
}

/// The literal IPs a rule listens on that are this node's own: neither
/// loopback nor the wildcard.
pub(super) fn listening_ips(rule: &Rule) -> impl Iterator<Item = IpAddr> + '_ {
    std::iter::once(rule.listen.ip())
        .chain(rule.protocol_gateway.as_ref().map(|g| g.listen.ip()))
        .map(crate::model::canonical_ip)
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast())
}

/// Whether `rule` is new or modified against `previous` by v10 §9.0's
/// definition: any difference but D's own entries counts, `enabled` too.
/// The budgets a rule carries are not compared: every publish assigns them
/// again, whatever the publisher sent.
fn changed(previous: Option<&Rule>, rule: &Rule, own: &mut OwnAddresses<'_>) -> Result<bool> {
    let Some(previous) = previous else {
        return Ok(true);
    };
    if previous == rule {
        return Ok(false);
    }
    let mut before = previous.clone();
    let mut after = rule.clone();
    for (side, deny) in [
        (&mut before, &previous.deny_destinations),
        (&mut after, &rule.deny_destinations),
    ] {
        side.deny_destinations = own.own(deny)?;
        side.budget_ids.clear();
    }
    Ok(before != after)
}

// Unlike ordinary change detection, compare even panel entries and budgets.
fn run_state_only(previous: &Rule, rule: &Rule) -> bool {
    let mut expected = previous.clone();
    expected.enabled = rule.enabled;
    for (before, after) in expected.targets.iter_mut().zip(&rule.targets) {
        before.paused = after.paused;
        before.paused_until_ms = after.paused_until_ms;
    }
    expected == *rule
}

/// How long `rule`'s deny list would be with D's entries if its owner
/// enabled it again as it is (§9.3a): its own entries, without stale ones,
/// plus every reserved entry and every current own-address entry. The
/// publish and `rule-notices` share it, so the notice shows exactly when
/// re-enabling would be refused.
fn facts(rule: &Rule, own: &mut OwnAddresses<'_>) -> Result<(Vec<String>, BTreeMap<String, u64>)> {
    let entries = own.own(&rule.deny_destinations)?;
    let facts = BTreeMap::from([
        ("own".to_string(), entries.len() as u64),
        ("reserved".to_string(), RESTRICTED.len() as u64),
        ("self_ip".to_string(), own.current.len() as u64),
    ]);
    Ok((entries, facts))
}
fn overflows(facts: &BTreeMap<String, u64>) -> bool {
    facts.values().sum::<u64>() > LIMIT as u64
}

/// The publish-time refusals for a new or modified rule that D covers:
/// a literal target in its deny list that this publish adds (§9.6), and a
/// literal reserved upstream proxy (§9.7b) or DNS server (§9.7c).
fn refuse_reserved_literals(
    rule: &Rule,
    previous: Option<&Rule>,
    current: &[String],
) -> Result<()> {
    for target in &rule.targets {
        let Ok(address) = target.address.parse::<std::net::SocketAddr>() else {
            continue;
        };
        if previous.is_some_and(|p| p.targets.iter().any(|t| t.address == target.address)) {
            continue;
        }
        let ip = crate::model::canonical_ip(address.ip());
        if restricted::reserved(ip) || current.contains(&restricted::self_entry(ip)) {
            return reject(
                400,
                format!(
                    "rule {} targets {}, which the panel refuses for rules a system administrator does not own: it is reserved or one of this server's own addresses",
                    rule.name, target.address
                ),
            );
        }
    }
    for server in rule.egress_proxy.iter().flat_map(|e| &e.servers) {
        if server
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|a| restricted::reserved(a.ip()))
        {
            return reject(
                400,
                format!(
                    "rule {} uses upstream proxy {server}, a reserved address the panel refuses for rules a system administrator does not own",
                    rule.name
                ),
            );
        }
    }
    for server in rule.dns_cache.iter().flat_map(|d| &d.servers) {
        if restricted::reserved(server.ip()) {
            return reject(
                400,
                format!(
                    "rule {} resolves through DNS server {server}, a reserved address the panel refuses for rules a system administrator does not own; leave the DNS servers empty to use the system resolver",
                    rule.name
                ),
            );
        }
    }
    Ok(())
}

/// `base`, each entry once, followed by the reserved entries and then the
/// own-address entries it lacks.
fn completed(base: &[String], current: &[String]) -> Vec<String> {
    let mut list: Vec<String> = vec![];
    for entry in base
        .iter()
        .map(String::as_str)
        .chain(RESTRICTED)
        .chain(current.iter().map(String::as_str))
    {
        if !list.iter().any(|e| e == entry) {
            list.push(entry.to_string());
        }
    }
    list.sort_unstable();
    list
}

/// Runs inside every publish of `old.node_id`, after the merges that render
/// rules and before validation: completes the deny list of each rule D
/// covers (X1, §9.5), refuses what a new or modified rule must not carry,
/// and publishes disabled, without the entries, an unmodified rule whose
/// list would grow past the limit (§9.3a), reporting it.
///
/// The public end of a panel-managed reverse tunnel is left alone: it never
/// dials its target (its private server does, v10 §9.7a), so the list
/// would do nothing there.
pub(super) fn merge(
    conn: &Connection,
    actor: &Actor,
    old: &NodeConfig,
    rules: &mut [Rule],
    restore: Option<&chains::Restore>,
) -> Result<Vec<RuleNotice>> {
    let mut own = OwnAddresses::new(conn, &old.node_id, rules);
    let current = own.current.clone();
    let mut owners: HashMap<String, bool> = HashMap::new();
    let actor_admin = enabled_system_admin(conn, &actor.id)?;
    let mut notices = vec![];
    for rule in rules.iter_mut() {
        if rule.reverse_tunnel.is_some() {
            continue;
        }
        let previous = old.rules.iter().find(|r| r.id == rule.id);
        let changed = changed(previous, rule, &mut own)?;
        let owner_admin = match owners.get(&rule.owner_id) {
            Some(admin) => *admin,
            None => {
                let admin = system_admin_owner(conn, &rule.owner_id)?;
                owners.insert(rule.owner_id.clone(), admin);
                admin
            }
        };
        if owner_admin {
            // On an exempt rule even a single reserved entry may be a
            // deliberate administrator denial. Removing it is a policy edit.
            let preserve = previous.is_some_and(|p| {
                !restricted::carries_all(&p.deny_destinations)
                    && ((!changed && p.deny_destinations == rule.deny_destinations)
                        || (restore.is_some() && run_state_only(p, rule)))
            });
            // A real administrator can explicitly remove restrictions. An
            // unrelated publish must still update a restricted rule's self IPs.
            if preserve
                || (actor_admin
                    && (changed
                        || previous.is_some_and(|p| p.deny_destinations != rule.deny_destinations)))
            {
                continue;
            }
        }
        if changed {
            refuse_reserved_literals(rule, previous, &current)?;
        }
        let (entries, facts) = facts(rule, &mut own)?;
        if overflows(&facts) {
            if changed {
                return reject(
                    400,
                    format!(
                        "rule {} has too many destination patterns once the panel's reserved entries are added; shorten its own list",
                        rule.name
                    ),
                );
            }
            rule.enabled = false;
            rule.deny_destinations = entries;
            notices.push(RuleNotice {
                rule_id: rule.id.clone(),
                kind: RuleNoticeKind::ReservedOverflow,
                facts,
            });
            continue;
        }
        let mut without_stale = vec![];
        for entry in &rule.deny_destinations {
            if !own.stale(entry)? {
                without_stale.push(entry.clone());
            }
        }
        // An unmodified rule keeps entries for addresses the node no longer
        // listens on, so an unrelated publish changes no list but by adding
        // what is missing; a modified one sheds them (§9.4), as does an
        // unmodified one that would otherwise pass the limit.
        let mut list = completed(
            if changed {
                &without_stale
            } else {
                &rule.deny_destinations
            },
            &current,
        );
        if list.len() > LIMIT {
            list = completed(&without_stale, &current);
        }
        rule.deny_destinations = list;
    }
    Ok(notices)
}

/// Keep display metadata outside Rule: editors submit the latter verbatim.
pub(super) fn panel_destinations(
    conn: &Connection,
    actor: &Actor,
    configs: &[NodeConfig],
) -> Result<BTreeMap<String, Vec<String>>> {
    let mut result = BTreeMap::new();
    for config in configs {
        let own = OwnAddresses::new(conn, &config.node_id, &config.rules);
        for rule in &config.rules {
            if rule.reverse_tunnel.is_some()
                || !restricted::carries_all(&rule.deny_destinations)
                || (actor.role == Role::SystemAdmin && system_admin_owner(conn, &rule.owner_id)?)
            {
                continue;
            }
            result.insert(
                rule.id.clone(),
                rule.deny_destinations
                    .iter()
                    .filter(|e| restricted::is_reserved_entry(e) || own.current.contains(e))
                    .cloned()
                    .collect(),
            );
        }
    }
    Ok(result)
}

/// The `reserved_overflow` notices of `config`, the node's current desired
/// configuration: its disabled rules not owned by a system administrator
/// that re-enabling as they are would push past the limit.
pub(super) fn notices(conn: &Connection, config: &NodeConfig) -> Result<Vec<RuleNotice>> {
    let mut own = OwnAddresses::new(conn, &config.node_id, &config.rules);
    let mut notices = vec![];
    for rule in &config.rules {
        if rule.enabled
            || rule.reverse_tunnel.is_some()
            || system_admin_owner(conn, &rule.owner_id)?
        {
            continue;
        }
        let (_, facts) = facts(rule, &mut own)?;
        if overflows(&facts) {
            notices.push(RuleNotice {
                rule_id: rule.id.clone(),
                kind: RuleNoticeKind::ReservedOverflow,
                facts,
            });
        }
    }
    Ok(notices)
}
