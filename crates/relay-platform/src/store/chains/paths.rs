//! Durable rules stay paused. Only authenticated, path-aware agents receive
//! a separate, local slice of the approved paths and live neighbor pins.
use super::*;
use crate::chain::paths::{Path, Plan, Report, Segment, Status};
#[cfg(any(test, feature = "test-udp-aggregation"))]
use crate::chain::udp;
use crate::telemetry::Telemetry;

#[derive(Serialize, Deserialize)]
struct Binding {
    entry: String,
    rule_hash: String,
    optional: bool,
    targets: Vec<Option<String>>,
    listeners: Vec<String>,
}

fn prefix(node: &str) -> String {
    format!("path_rule:{node}:")
}
pub(in crate::store) fn optional_node(conn: &Connection, node: &str) -> Result<bool> {
    Ok(load::<Binding>(conn, &prefix(node))?
        .iter()
        .any(|(_, b)| b.optional))
}
pub(super) fn require_transit(conn: &Connection, config: &NodeConfig) -> Result<()> {
    let node = &config.node_id;
    if config.rate_limits.is_some()
        || config.rate_bytes_per_sec.is_some()
        || firewall_sets::binding(conn, node)? != Default::default()
        || conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM budgets WHERE scope='node' AND scope_id=?1)",
            [node],
            |r| r.get::<_, bool>(0),
        )?
    {
        return reject(
            409,
            "cannot skip a layer with firewall, rate or budget policy",
        );
    }
    Ok(())
}

pub(in crate::store) fn protect(
    conn: &Connection,
    old: &NodeConfig,
    new: &NodeConfig,
) -> Result<()> {
    for (id, binding) in load::<Binding>(conn, &prefix(&old.node_id))? {
        if binding.optional {
            require_transit(conn, new)?;
        }
        let before = old.rules.iter().find(|r| r.id == id);
        if before.is_none() || before != new.rules.iter().find(|r| r.id == id) {
            return reject(
                409,
                "stop and rebuild the managed whole path before editing its rules",
            );
        }
    }
    Ok(())
}

fn report(conn: &Connection, live: &Telemetry, node: &str) -> Result<Option<Report>> {
    Ok(current(conn, live, node)?.and_then(|s| s.path_routing_v1))
}

fn current(conn: &Connection, live: &Telemetry, node: &str) -> Result<Option<EngineStats>> {
    let last: Option<Option<i64>> = conn
        .query_row(
            "SELECT last_seen_ms FROM nodes WHERE id=?1 AND token_hash IS NOT NULL",
            [node],
            |r| r.get(0),
        )
        .optional()?;
    let Some(last) = last else { return Ok(None) };
    let (seen, raw) = live.current(node, last, String::new());
    if raw.is_empty() || !seen.is_some_and(|t| (0..=90_000).contains(&now_ms().saturating_sub(t))) {
        return Ok(None);
    }
    Ok(Some(serde_json::from_str::<EngineStats>(&raw)?))
}

#[cfg(any(test, feature = "test-udp-aggregation"))]
fn udp_key(conn: &Connection, live: &Telemetry, node: &str) -> Result<Option<Vec<u8>>> {
    Ok(current(conn, live, node)?
        .and_then(|s| s.udp_aggregation_v1)
        .map(|r| r.public_key))
}

#[cfg(any(test, feature = "test-udp-aggregation"))]
pub(super) fn require_udp_agents(
    conn: &Connection,
    live: &Telemetry,
    hops: &[PlannedHop],
) -> Result<()> {
    let mut keys = HashSet::new();
    for hop in hops {
        if !udp_key(conn, live, &hop.node_id)?.is_some_and(|k| keys.insert(k)) {
            return reject(
                409,
                "UDP aggregation requires distinct, online udp_aggregation_v1 agents",
            );
        }
    }
    Ok(())
}

pub(super) fn require_agents(
    conn: &Connection,
    live: &Telemetry,
    hops: &[PlannedHop],
) -> Result<()> {
    let mut keys = HashSet::new();
    for hop in hops {
        if !report(conn, live, &hop.node_id)?.is_some_and(|r| keys.insert(r.public_key)) {
            return reject(
                409,
                "whole-path routing requires distinct, online path_routing_v1 agents",
            );
        }
    }
    Ok(())
}

pub(super) fn save(
    tx: &Transaction<'_>,
    hops: &[PlannedHop],
    paths: &[Path],
    configs: &[NodeConfig],
) -> Result<()> {
    let listeners: Vec<_> = hops
        .iter()
        .flat_map(|h| [h.advertise.clone(), h.listen.to_string()])
        .collect();
    for hop in hops {
        let rule = configs
            .iter()
            .find(|c| c.node_id == hop.node_id)
            .and_then(|c| c.rules.iter().find(|r| r.id == hop.rule_id))
            .context("missing managed rule")?;
        let binding = Binding {
            entry: hops[0].rule_id.clone(),
            rule_hash: crate::chain::paths::rule_hash(rule)?,
            optional: paths.iter().any(|p| p.skipped_layers.contains(&hop.layer)),
            targets: rule
                .targets
                .iter()
                .map(|t| t.via.as_ref().map(|v| v.node_id.clone()))
                .collect(),
            listeners: if rule.targets[0].via.is_none() {
                listeners.clone()
            } else {
                vec![]
            },
        };
        put(
            tx,
            &format!("{}{}", prefix(&hop.node_id), hop.rule_id),
            &binding,
        )?;
    }
    Ok(())
}

pub(in crate::store) fn plans(
    conn: &Connection,
    live: &Telemetry,
    node: &str,
) -> Result<Vec<Plan>> {
    let mut result = vec![];
    let mut keys = BTreeMap::new();
    for (rule_id, b) in load::<Binding>(conn, &prefix(node))? {
        let Some(preview) =
            get::<ChainUse>(conn, &format!("{USE}{}", b.entry))?.and_then(|r| r.path_routing)
        else {
            continue;
        };
        result.push(local_plan(rule_id, b, node, preview.paths, |id| {
            if let Some(key) = keys.get(id) {
                return Ok(Vec::clone(key));
            }
            // A missing pin must never turn a relay into an entry or an exit.
            let key = report(conn, live, id)?
                .map(|r| r.public_key)
                .unwrap_or_default();
            keys.insert(id.clone(), key.clone());
            Ok(key)
        })?);
    }
    Ok(result)
}

#[cfg(any(test, feature = "test-udp-aggregation"))]
pub(in crate::store) fn udp_plans(
    conn: &Connection,
    live: &Telemetry,
    node: &str,
) -> Result<Vec<udp::Plan>> {
    let mut plans = vec![];
    for (rule_id, b) in load::<Binding>(conn, &prefix(node))? {
        let Some(record) = get::<ChainUse>(conn, &format!("{USE}{}", b.entry))? else {
            continue;
        };
        let Some(preview) = record.udp_aggregation else {
            continue;
        };
        let mut keys = BTreeMap::new();
        let mut distinct = HashSet::new();
        let nodes = std::iter::once(&record.entry_node_id)
            .chain(record.layers.iter().flatten().map(|h| &h.node_id));
        for id in nodes {
            let Some(key) = udp_key(conn, live, id)? else {
                break;
            };
            distinct.insert(key.clone());
            keys.insert(id, key);
        }
        if distinct.len() != 1 + record.layers.iter().map(Vec::len).sum::<usize>() {
            continue;
        }
        let entry = b.entry.clone();
        let route = local_plan(rule_id, b, node, preview.paths, |id| {
            keys.get(id).cloned().context("missing UDP neighbor")
        })?;
        let limits = preview
            .limits
            .into_iter()
            .filter(|l| route.segments.iter().any(|s| s.path == l.id))
            .collect();
        plans.push(udp::Plan {
            route,
            limits,
            entry,
            digest: preview.digest,
            reorder_ms: preview.reorder_ms,
        });
    }
    Ok(plans)
}

fn local_plan(
    rule_id: String,
    b: Binding,
    node: &str,
    paths: Vec<Path>,
    mut neighbor: impl FnMut(&String) -> Result<Vec<u8>>,
) -> Result<Plan> {
    let mut segments = vec![];
    for p in paths {
        let Some(i) = p.nodes.iter().position(|n| n == node) else {
            continue;
        };
        let next = p.nodes.get(i + 1);
        segments.push(Segment {
            path: p.id,
            position: i as u8,
            remaining: (p.nodes.len() - i - 1) as u8,
            predecessor: i
                .checked_sub(1)
                .map(|j| neighbor(&p.nodes[j]))
                .transpose()?,
            successor: next.map(&mut neighbor).transpose()?,
            target: b
                .targets
                .iter()
                .position(|n| n.as_ref() == next)
                .context("path does not match rule")?,
        });
    }
    Ok(Plan {
        rule_id,
        rule_hash: b.rule_hash,
        segments,
        listeners: b.listeners,
    })
}

fn lookup(conn: &Connection, actor: &Actor, id: &str, entry: &str) -> Result<ChainUse> {
    let chain = visible_chain(conn, actor, id)?;
    match get::<ChainUse>(conn, &format!("{USE}{entry}"))? {
        Some(record) if record.chain_id == chain.id && record.whole_paths() => Ok(record),
        _ => reject(404, "whole path not found"),
    }
}

impl Store {
    #[cfg(any(test, feature = "test-udp-aggregation"))]
    pub fn udp_path_status(
        &self,
        actor: &Actor,
        id: &str,
        entry: &str,
    ) -> Result<Option<Vec<udp::Sample>>> {
        let conn = self.0.lock().unwrap();
        let record = lookup(&conn, actor, id, entry)?;
        if record.udp_aggregation.is_none() {
            return reject(404, "UDP path not found");
        }
        Ok(current(&conn, &self.4, &record.entry_node_id)?
            .and_then(|s| s.udp_aggregation_v1)
            .and_then(|mut r| r.entries.remove(entry)))
    }
    pub fn path_status(&self, actor: &Actor, id: &str, entry: &str) -> Result<Option<Status>> {
        let conn = self.0.lock().unwrap();
        let record = lookup(&conn, actor, id, entry)?;
        Ok(report(&conn, &self.4, &record.entry_node_id)?
            .and_then(|mut r| r.entries.remove(entry))
            .filter(|s| (0..=90_000).contains(&now_ms().saturating_sub(s.sampled_ms))))
    }
    pub fn stop_paths(&self, actor: &Actor, id: &str, entry: &str) -> Result<()> {
        if actor.role != Role::SystemAdmin {
            return reject(403, "only a system administrator can stop whole paths");
        }
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        let record = lookup(&tx, actor, id, entry)?;
        let mut configs = topology::all_configs(&tx)?;
        let mut updates = vec![];
        let root = Hop {
            node_id: record.entry_node_id,
            rule_id: entry.into(),
        };
        for hop in std::iter::once(&root).chain(record.layers.iter().flatten()) {
            let Some(mut config) = configs.remove(&hop.node_id) else {
                continue;
            };
            tx.execute(
                "DELETE FROM metadata WHERE key=?1",
                [format!("{}{}", prefix(&hop.node_id), hop.rule_id)],
            )?;
            let rule = config
                .rules
                .iter_mut()
                .find(|r| r.id == hop.rule_id)
                .context("missing path rule")?;
            rule.enabled = false;
            updates.push(ConfigUpdate {
                node_id: config.node_id,
                expected_revision: config.revision,
                rules: config.rules,
                rate_limits: None,
                rate_bytes_per_sec: None,
            });
        }
        topology::publish_in(
            &tx,
            &mut self.3.lock().unwrap(),
            actor,
            ConfigBatch { updates },
        )?;
        tx.execute(
            "DELETE FROM metadata WHERE key=?1",
            [format!("{USE}{entry}")],
        )?;
        audit(&tx, &actor.id, "forwarding_chain.stop_paths", entry, "{}")?;
        tx.commit()?;
        self.2.config.notify_waiters();
        Ok(())
    }
}
