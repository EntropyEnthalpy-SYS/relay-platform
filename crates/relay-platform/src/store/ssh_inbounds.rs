//! Only Agent responses contain the private host key. The desired revision,
//! previews, history and rollbacks all use the same empty placeholder.
use super::*;
use crate::topology::{ConfigBatch, ConfigUpdate};
use russh::keys::{Algorithm, HashAlg, PrivateKey, key::safe_rng, ssh_key::LineEnding};
use serde_json::{Value, json};

#[derive(Serialize, Deserialize)]
struct Host {
    private_key: String,
    created_at_ms: i64,
    generation: u64,
}

pub(super) fn key(node: &str, rule: &str) -> String {
    format!("ssh_host_key:{node}:{rule}")
}

fn read(conn: &Connection, node: &str, rule: &str) -> Result<Option<Host>> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM metadata WHERE key=?1",
            [key(node, rule)],
            |r| r.get(0),
        )
        .optional()?;
    raw.map(|s| serde_json::from_str(&s).context("invalid SSH host key record"))
        .transpose()
}

fn generate(tx: &Transaction<'_>, node: &str, rule: &str, generation: u64) -> Result<Host> {
    let private = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519)?;
    let host = Host {
        private_key: private.to_openssh(LineEnding::LF)?.to_string(),
        created_at_ms: now_ms(),
        generation,
    };
    tx.execute("INSERT INTO metadata(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![key(node,rule),serde_json::to_string(&host)?])?;
    Ok(host)
}

pub(super) fn merge(conn: &Connection, config: &mut NodeConfig, tenant: &str) -> Result<()> {
    // No rules are synthesized here. ServerConfig::validate rejects a
    // reverse tunnel on an SSH rule immediately after this merge.
    for rule in &mut config.rules {
        let Some(ssh) = &mut rule.inbound_ssh else {
            continue;
        };
        if !ssh.host_key.is_empty() {
            if !read(conn, &config.node_id, &rule.id)?
                .is_some_and(|h| h.private_key == ssh.host_key)
            {
                return reject(
                    400,
                    "the managed SSH host key cannot be set here; use the rotate endpoint",
                );
            }
            ssh.host_key.clear();
        }
        for login in &mut ssh.users {
            let disabled: Option<bool> = conn
                .query_row(
                    "SELECT disabled FROM users WHERE id=?1 AND tenant_id=?2",
                    params![login.user_id, tenant],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(disabled) = disabled else {
                return reject(403, "SSH user must belong to node tenant");
            };
            login.enabled = !disabled;
        }
    }
    Ok(())
}

pub(super) fn ensure_keys(tx: &Transaction<'_>, config: &NodeConfig) -> Result<()> {
    let node = &config.node_id;
    let mut obsolete = tx
        .prepare("SELECT key FROM metadata WHERE key GLOB 'ssh_host_key:'||?1||':*'")?
        .query_map([node], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<std::collections::HashSet<_>>>()?;
    for rule in config.rules.iter().filter(|r| r.inbound_ssh.is_some()) {
        obsolete.remove(&key(node, &rule.id));
        if let Some(host) = read(tx, node, &rule.id)? {
            crate::ssh::host_key(&host.private_key)?;
        } else {
            generate(tx, node, &rule.id, 1)?;
        }
    }
    for k in obsolete {
        tx.execute("DELETE FROM metadata WHERE key=?1", [k])?;
    }
    Ok(())
}

pub(super) fn for_agent(
    conn: &Connection,
    node: &str,
    revision: u64,
    supported: bool,
) -> Result<Option<NodeConfig>> {
    let mut config: NodeConfig = serde_json::from_str(&conn.query_row(
        "SELECT config_json FROM config_history WHERE node_id=?1 AND revision=?2",
        params![node, revision],
        |r| r.get::<_, String>(0),
    )?)?;
    for rule in &mut config.rules {
        let Some(ssh) = &mut rule.inbound_ssh else {
            continue;
        };
        if !supported {
            return Ok(None);
        }
        let Some(host) = read(conn, node, &rule.id)? else {
            tracing::warn!(node,rule=%rule.id,"missing SSH host key; republish this node");
            return Ok(None);
        };
        ssh.host_key = host.private_key;
    }
    Ok(Some(config))
}

pub(super) fn supported(seen: Option<i64>, stats: &EngineStats) -> bool {
    seen.is_some_and(|t| (0..=90_000).contains(&now_ms().saturating_sub(t)))
        && stats.ssh_inbound.is_some()
}

fn update(config: NodeConfig) -> ConfigUpdate {
    ConfigUpdate {
        node_id: config.node_id,
        expected_revision: config.revision,
        rules: config.rules,
        rate_bytes_per_sec: None,
        rate_limits: None,
    }
}

impl Store {
    pub(super) fn require_ssh(
        &self,
        conn: &Connection,
        actor: &Actor,
        batch: &ConfigBatch,
    ) -> Result<()> {
        for update in &batch.updates {
            let enabled = |r: &Rule| r.enabled && r.inbound_ssh.is_some();
            if !update.rules.iter().any(enabled) {
                continue;
            }
            let node = &update.node_id;
            require_node(conn, actor, node, true)?;
            let (name, seen, previous):(String,Option<i64>,String) = conn.query_row("SELECT n.name,n.last_seen_ms,c.config_json FROM nodes n JOIN config_history c ON c.node_id=n.id AND c.revision=n.desired_revision WHERE n.id=?1",[node],|r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
            let old: NodeConfig = serde_json::from_str(&previous)?;
            if !update
                .rules
                .iter()
                .any(|r| enabled(r) && !old.rules.iter().any(|p| p.id == r.id && enabled(p)))
            {
                continue;
            }
            let (seen, stats) = self.4.current(node, seen, String::new());
            if seen.is_none() {
                return reject(
                    409,
                    format!(
                        "server {name} has not connected to the panel yet; adding a managed SSH inbound needs its agent to report in first"
                    ),
                );
            }
            if !supported(seen, &serde_json::from_str(&stats).unwrap_or_default()) {
                return reject(
                    409,
                    format!(
                        "server {name} has not reported that it runs managed SSH inbounds in its current run; wait for its next synchronization (or upgrade its agent), then add or enable the SSH inbound again"
                    ),
                );
            }
        }
        Ok(())
    }

    pub fn ssh_host(&self, actor: &Actor, node: &str, rule: &str, rotate: bool) -> Result<Value> {
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        require_node(&tx, actor, node, rotate)?;
        let Some(mut host) = read(&tx, node, rule)? else {
            return reject(404, "SSH host key not found");
        };
        if rotate {
            let config = topology::all_configs(&tx)?
                .remove(node)
                .context("missing node configuration")?;
            host = generate(&tx, node, rule, host.generation + 1)?;
            topology::publish_in(
                &tx,
                &mut self.3.lock().unwrap(),
                actor,
                ConfigBatch {
                    updates: vec![update(config)],
                },
            )?;
            audit(
                &tx,
                &actor.id,
                "ssh.rotate",
                rule,
                &json!({"generation":host.generation}).to_string(),
            )?;
        }
        let private = crate::ssh::host_key(&host.private_key)?;
        let public = private.public_key();
        let view = json!({"algorithm":"ssh-ed25519","public_key":public.to_openssh()?,"fingerprint":public.fingerprint(HashAlg::Sha256).to_string(),"generation":host.generation,"created_at_ms":host.created_at_ms});
        tx.commit()?;
        if rotate {
            self.2.config.notify_waiters();
        }
        Ok(view)
    }

    pub(super) fn ssh_user_change(
        &self,
        tx: &Transaction<'_>,
        actor: &Actor,
        user: &str,
        deleting: bool,
    ) -> Result<bool> {
        let mut updates = Vec::new();
        for config in topology::all_configs(tx)?.into_values() {
            if let Some(rule) = config.rules.iter().find(|r| {
                r.inbound_ssh
                    .as_ref()
                    .is_some_and(|s| s.users.iter().any(|u| u.user_id == user))
            }) {
                if deleting {
                    return reject(
                        409,
                        format!("remove this user's SSH login from rule {} first", rule.name),
                    );
                }
                updates.push(update(config));
            }
        }
        if updates.is_empty() {
            return Ok(false);
        }
        topology::publish_in(
            tx,
            &mut self.3.lock().unwrap(),
            actor,
            ConfigBatch { updates },
        )?;
        Ok(true)
    }
}
