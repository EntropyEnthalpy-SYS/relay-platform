//! Exit drafts and key enrollment are independent of overlay membership.
use super::*;
use crate::wireguard::egress::*;
use crate::{destination_acl::DestinationPolicy, restricted, shadowsocks::DestGate};
use std::net::{IpAddr, Ipv6Addr};

const SWITCH: &str = "wireguard-egress";

fn authorize(conn: &Connection, actor: &Actor) -> Result<()> {
    require_admin(actor)?;
    if !restricted_destinations::enabled_system_admin(conn, &actor.id)? {
        return reject(
            403,
            "exit management requires an active system administrator",
        );
    }
    features::require(conn, SWITCH, "WireGuard internet exits")
}

pub(crate) fn desired(
    tx: &Transaction<'_>,
    node: &str,
    stats: &EngineStats,
    ready: Option<(u64, &str)>,
) -> Result<Option<KeyRequest>> {
    if !features::enabled(tx, SWITCH)? {
        return Ok(None);
    }
    let Some(mut exit) = read::<Exit>(tx, "egress", node)? else {
        return Ok(None);
    };
    let report = stats.wireguard.as_ref().and_then(|w| w.egress_v1.as_ref());
    // Pin the first authenticated report. A replacement agent must not silently
    // change the key clients use, even if it inherited the node identity.
    if exit.public_key.is_none()
        && let Some(report) = report
        && report.generation == exit.keys.generation
        && valid_public(&report.public_key)
        && !exit
            .devices
            .iter()
            .any(|d| d.public_key == report.public_key)
    {
        exit.public_key = Some(report.public_key.clone());
        write(tx, "egress", node, &exit)?;
    }
    // A stale or incompatible policy stops only the exit, never ordinary sync.
    exit.keys.grant = None;
    if exit.enabled
        && let Some((revision, hash)) = ready
        && let Some(r) = report
        && r.udp
            .as_ref()
            .is_some_and(|u| exit.settings.awg_port.is_none() || u.awg_basic)
        && r.generation == exit.keys.generation
        && Some(&r.public_key) == exit.public_key.as_ref()
        && stats.rate_limits.is_some()
        && stats
            .firewall
            .as_ref()
            .is_some_and(|f| f.error.is_none() && f.applied_hash.as_deref() == Some(hash))
        && let Ok(grant) = grant(tx, &exit, revision, hash)
        && !grant.peers.is_empty()
    {
        exit.keys.grant = Some(grant);
    }
    Ok(Some(exit.keys))
}

pub(crate) fn configured(conn: &Connection, node: &str) -> Result<Option<Exit>> {
    read(conn, "egress", node)
}

pub(crate) fn disable_all(tx: &Transaction<'_>) -> Result<()> {
    for mut exit in all::<Exit>(tx, "egress")?.into_iter().filter(|e| e.enabled) {
        exit.enabled = false;
        exit.revision += 1;
        exit.draining_until_ms = now_ms() + LEASE_SECONDS as i64 * 1000;
        write(tx, "egress", &exit.node_id, &exit)?;
    }
    Ok(())
}

fn grant(conn: &Connection, exit: &Exit, config_revision: u64, hash: &str) -> Result<Grant> {
    let node = &exit.node_id;
    settings(conn, node, &exit.settings)?;
    ensure!(
        node_profiles::read(conn, node)?
            .settings
            .lifecycle(now_ms())
            == crate::node::NodeLifecycle::Active,
        "inactive exit node"
    );
    let policy = firewall_sets::policy(conn, node)?;
    if let Some(id) = &policy.server_outbound {
        let set = policy
            .sets
            .iter()
            .find(|s| &s.id == id)
            .context("missing outbound firewall")?;
        ensure!(
            set.rules
                .iter()
                .flat_map(|r| &r.matches.destinations)
                .all(|d| d.parse::<IpAddr>().is_ok() || d.parse::<ipnet::IpNet>().is_ok()),
            "exit requires IP-only firewall destinations"
        );
    }
    let mut denied: Vec<String> = restricted::RESTRICTED
        .iter()
        .map(|s| s.to_string())
        .collect();
    denied.push(exit.settings.endpoint.to_string());
    if let Some(config) = reverse_tunnels::current_config(conn, node)? {
        for ip in config
            .rules
            .iter()
            .flat_map(restricted_destinations::listening_ips)
        {
            let ip = ip.to_string();
            if !denied.contains(&ip) {
                denied.push(ip);
            }
        }
    }
    let mut peers = vec![];
    for d in exit.devices.iter().filter(|d| d.enabled) {
        let tenant: Option<String> = conn.query_row(
            "SELECT b.tenant_id FROM rule_bindings b JOIN rule_epochs e ON e.rule_id=b.rule_id JOIN users u ON u.id=b.owner_id AND u.tenant_id=b.tenant_id JOIN nodes n ON n.id=b.node_id AND n.tenant_id=b.tenant_id WHERE b.node_id=?1 AND b.rule_id=?2 AND b.owner_id=?3 AND e.meter_epoch=?4 AND u.disabled=0",
            params![node,d.id,d.owner_id,d.meter_epoch], |r| r.get(0)).optional()?;
        let Some(tenant) = tenant else { continue };
        let p = &d.policy;
        if p.expires_at_ms.is_some_and(|t| t <= now_ms()) {
            continue;
        }
        validate_policy(conn, &tenant, p)?;
        let mut deny = p.deny_destinations.clone();
        deny.extend_from_slice(&denied);
        ensure!(deny.len() <= 256, "exit deny list exceeds capacity");
        // This rule is a metering and policy identity only, never a NodeConfig listener.
        let mut rule: Rule = serde_json::from_value(serde_json::json!({
            "id":d.id,"owner_id":d.owner_id,"tenant_id":tenant,"meter_epoch":d.meter_epoch,
            "name":"WireGuard","protocol":"both","targets":[],
            "listen":std::net::SocketAddr::new(exit.settings.endpoint,exit.settings.udp_port),
            "deny_destinations":deny,"allow_destinations":p.allow_destinations,
            "allow_destination_ports":p.allow_destination_ports,"deny_destination_ports":p.deny_destination_ports,
            "allow_sources":p.allow_sources,"deny_sources":p.deny_sources,
            "firewall_inbound_set":p.firewall_inbound_set,"quota_bytes":p.quota_bytes,
            "expires_at_ms":p.expires_at_ms,"rate_bytes_per_sec":p.rate_bytes_per_sec,"rate_limits":p.rate_limits
        }))?;
        if let Some(max) = p.max_connections {
            rule.max_connections = max;
        }
        rule.budget_ids = budgets::bindings(conn, node, &rule)?;
        peers.push(Peer {
            public_key: d.public_key.clone(),
            ipv4: d.ipv4,
            ipv6: d.ipv6,
            rule,
        });
    }
    Ok(Grant {
        revision: exit.revision,
        config_revision,
        firewall_hash: hash.into(),
        settings: exit.settings.clone(),
        peers,
    })
}

fn settings(conn: &Connection, node: &str, s: &Settings) -> Result<()> {
    let public = |ip: IpAddr| {
        ip.to_canonical() == ip
            && DestGate::default().admits(ip, false)
            && !restricted::reserved(ip)
    };
    if !public(s.endpoint)
        || s.udp_port == 0
        || s.awg_port.is_some_and(|p| p == 0 || p == s.udp_port)
        || !(1280..=1420).contains(&s.mtu)
        || !(1..=wg::MAX_DNS_SERVERS).contains(&s.dns.len())
        || s.dns
            .iter()
            .any(|&ip| !public(ip) || ip == s.endpoint || (!s.ipv6 && ip.is_ipv6()))
    {
        return reject(
            400,
            "expected a public exit, a UDP port, MTU 1280..1420 and reachable public DNS addresses",
        );
    }
    let config = reverse_tunnels::current_config(conn, node)?;
    let reserved = reverse_tunnels::reserved_ports(conn, node)?;
    for port in std::iter::once(s.udp_port).chain(s.awg_port) {
        port_clash(conn, node, port, "")?;
        if config.as_ref().is_some_and(|c| {
            c.rules
                .iter()
                .any(|r| r.listen_addresses().any(|a| a.port() == port))
        }) || reserved.iter().any(|&(a, b)| (a..=b).contains(&port))
        {
            return reject(409, "exit port already in use");
        }
    }
    Ok(())
}

fn validate_policy(conn: &Connection, tenant: &str, p: &Policy) -> Result<()> {
    if p.allow_sources.len() > 256
        || p.deny_sources.len() > 256
        || p.allow_destinations.len() > 256
        || p.deny_destinations.len() + restricted::RESTRICTED.len() > 256
        || p.allow_destination_ports.len() > 256
        || p.deny_destination_ports.len() > 256
        || p.max_connections
            .is_some_and(|n| !(1..=1_000_000).contains(&n))
        || p.quota_bytes.is_some_and(|q| q == 0 || q > i64::MAX as u64)
        || p.allow_destinations
            .iter()
            .chain(&p.deny_destinations)
            .any(|s| s.parse::<IpAddr>().is_err() && s.parse::<ipnet::IpNet>().is_err())
    {
        return reject(400, "invalid exit limits or non-IP destination policy");
    }
    p.rate_limits
        .validate(p.rate_bytes_per_sec)
        .or_else(invalid)?;
    DestinationPolicy::parse_with_ports(
        &p.allow_destinations,
        &p.deny_destinations,
        &p.allow_destination_ports,
        &p.deny_destination_ports,
    )
    .or_else(invalid)?;
    if let Some(id) = &p.firewall_inbound_set
        && !firewall_sets::load(conn, id)?.is_some_and(|set| {
            set.direction == crate::firewall::Direction::Inbound
                && set.tenant_id.as_deref().is_none_or(|t| t == tenant)
        })
    {
        return reject(400, "invalid inbound firewall set");
    }
    Ok(())
}

fn check_key(exit: &Exit, key: &str) -> Result<()> {
    if !valid_public(key) {
        return reject(400, "invalid WireGuard public key");
    }
    if exit.public_key.as_deref() == Some(key) || exit.devices.iter().any(|d| d.public_key == key) {
        return reject(409, "public key already in use");
    }
    Ok(())
}

fn device<'a>(exit: &'a mut Exit, id: &str) -> Result<&'a mut Device> {
    match exit.devices.iter_mut().find(|d| d.id == id) {
        Some(d) => Ok(d),
        None => reject(404, "exit device not found"),
    }
}

impl Store {
    fn exit_status(&self, conn: &Connection, exit: Exit) -> Result<Status> {
        let node = &exit.node_id;
        let (seen, stats) = conn.query_row(
            "SELECT last_seen_ms,stats_json FROM nodes WHERE id=?1",
            [node],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let (seen, stats) = self.4.current(node, seen, stats);
        let fresh = seen
            .is_some_and(|t| (0..crate::telemetry::OFFLINE_AFTER_MS).contains(&(now_ms() - t)))
            && self.4.latest(node).is_some();
        let report = serde_json::from_str::<EngineStats>(&stats)
            .ok()
            .and_then(|stats| stats.wireguard)
            .and_then(|w| w.egress_v1)
            .filter(|r| {
                fresh
                    && r.generation == exit.keys.generation
                    && Some(&r.public_key) == exit.public_key.as_ref()
            });
        let key_confirmed = report.is_some();
        let udp = report.as_ref().and_then(|r| r.udp.clone());
        let prepared_public_key = report
            .and_then(|r| r.prepared)
            .filter(|(id, k)| Some(id) == exit.keys.prepare.as_ref() && check_key(&exit, k).is_ok())
            .map(|(_, key)| key);
        Ok(Status {
            enabled: exit.enabled,
            exit,
            key_confirmed,
            prepared_public_key,
            udp,
        })
    }

    pub fn wireguard_exits(&self, actor: &Actor) -> Result<Vec<Status>> {
        let conn = self.0.lock().unwrap();
        authorize(&conn, actor)?;
        all::<Exit>(&conn, "egress")?
            .into_iter()
            .map(|e| self.exit_status(&conn, e))
            .collect()
    }

    pub fn wireguard_exit(&self, actor: &Actor, node: &str) -> Result<Status> {
        let conn = self.0.lock().unwrap();
        authorize(&conn, actor)?;
        require_node(&conn, actor, node, false)?;
        match read(&conn, "egress", node)? {
            Some(exit) => self.exit_status(&conn, exit),
            None => reject(404, "exit not found"),
        }
    }

    pub fn create_wireguard_exit(&self, actor: &Actor, input: Create) -> Result<Status> {
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        authorize(&tx, actor)?;
        let node = &input.node_id;
        require_node(&tx, actor, node, true)?;
        if read::<Exit>(&tx, "egress", node)?.is_some() {
            return reject(409, "node already has an exit");
        }
        settings(&tx, node, &input.settings)?;
        let exit = Exit {
            node_id: node.clone(),
            revision: 1,
            enabled: false,
            draining_until_ms: 0,
            settings: input.settings,
            keys: KeyRequest {
                generation: Uuid::new_v4().to_string(),
                prepare: None,
                grant: None,
            },
            public_key: None,
            devices: vec![],
        };
        write(&tx, "egress", node, &exit)?;
        audit(&tx, &actor.id, "wireguard.egress.create", node, "{}")?;
        let status = self.exit_status(&tx, exit)?;
        tx.commit()?;
        Ok(status)
    }

    fn change_exit(
        &self,
        actor: &Actor,
        node: &str,
        revision: u64,
        action: &str,
        change: impl FnOnce(&Transaction<'_>, &str, &mut Exit) -> Result<()>,
    ) -> Result<Status> {
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        authorize(&tx, actor)?;
        let tenant = require_node(&tx, actor, node, true)?;
        let Some(mut exit) = read::<Exit>(&tx, "egress", node)? else {
            return reject(404, "exit not found");
        };
        if exit.revision != revision {
            return reject(409, "exit changed; reload before editing");
        }
        let was_enabled = exit.enabled;
        change(&tx, &tenant, &mut exit)?;
        if was_enabled {
            exit.draining_until_ms = now_ms() + LEASE_SECONDS as i64 * 1000;
        }
        exit.revision += 1;
        write(&tx, "egress", node, &exit)?;
        if exit.enabled {
            let policy = firewall_sets::policy(&tx, node)?;
            firewall_sets::check_size(&tx, node, &policy)?;
            if grant(&tx, &exit, 0, &policy.hash()).is_err() {
                return reject(409, "exit settings, owner or IP-only policy not ready");
            }
        }
        audit(&tx, &actor.id, action, node, "{}")?;
        let status = self.exit_status(&tx, exit)?;
        tx.commit()?;
        Ok(status)
    }

    pub fn update_wireguard_exit(
        &self,
        actor: &Actor,
        node: &str,
        input: Update,
    ) -> Result<Status> {
        self.change_exit(
            actor,
            node,
            input.expected_revision,
            "wireguard.egress.update",
            |tx, _, exit| {
                if input.enabled == Some(true)
                    && (self.exit_status(tx, exit.clone())?.udp.is_none()
                        || !firewall_sets::supported(tx, node)?
                        || !rate_limits::supported(tx, node)?)
                {
                    return reject(409, "agent has no managed UDP exit capability");
                }
                if let Some(enabled) = input.enabled {
                    exit.enabled = enabled;
                }
                if let Some(s) = input.settings {
                    settings(tx, node, &s)?;
                    exit.settings = s;
                }
                if exit.enabled
                    && exit.settings.awg_port.is_some()
                    && !self
                        .exit_status(tx, exit.clone())?
                        .udp
                        .is_some_and(|u| u.awg_basic)
                {
                    return reject(409, "agent has no basic AmneziaWG capability");
                }
                Ok(())
            },
        )
    }

    pub fn register_exit_device(
        &self,
        actor: &Actor,
        node: &str,
        input: Register,
    ) -> Result<Status> {
        self.change_exit(
            actor,
            node,
            input.expected_revision,
            "wireguard.egress.register",
            |tx, tenant, exit| {
                if exit.devices.len() >= MAX_MEMBERS {
                    return reject(409, "exit device limit reached");
                }
                let owner: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM users WHERE id=?1 AND tenant_id=?2 AND disabled=0)",
                params![input.owner_id,tenant],|r|r.get(0))?;
                if !owner {
                    return reject(400, "invalid exit owner");
                }
                check_key(exit, &input.public_key)?;
                validate_policy(tx, tenant, &input.policy)?;
                let networks = all::<Network>(tx, "network")?;
                let host = exit.devices.len() as u8 + 2;
                let Some(ipv4) = (0..=255)
                    .map(|i| Ipv4Addr::new(10, 254, i, host))
                    .find(|ip| !networks.iter().any(|n| n.cidr.contains(ip)))
                else {
                    return reject(409, "no free exit address");
                };
                let ipv6 = Ipv6Addr::new(0xfd00, 0x7265, 0x6c61, 0x7900, 0, 0, 0, host.into());
                let id = format!("wge_{}", Uuid::new_v4());
                let meter_epoch = Uuid::new_v4().to_string();
                tx.execute(
                "INSERT INTO rule_bindings(rule_id,node_id,tenant_id,owner_id) VALUES(?1,?2,?3,?4)",
                params![id,node,tenant,input.owner_id])?;
                tx.execute(
                    "INSERT INTO rule_epochs(rule_id,meter_epoch) VALUES(?1,?2)",
                    params![id, meter_epoch],
                )?;
                exit.devices.push(Device {
                    id,
                    owner_id: input.owner_id,
                    meter_epoch,
                    public_key: input.public_key,
                    ipv4,
                    ipv6,
                    enabled: false,
                    policy: input.policy,
                });
                Ok(())
            },
        )
    }

    pub fn edit_exit_device(
        &self,
        actor: &Actor,
        node: &str,
        id: &str,
        input: Edit,
    ) -> Result<Status> {
        self.change_exit(
            actor,
            node,
            input.expected_revision,
            "wireguard.egress.device",
            |tx, tenant, exit| {
                let d = device(exit, id)?;
                if let Some(p) = input.policy {
                    validate_policy(tx, tenant, &p)?;
                    d.policy = p;
                }
                if let Some(on) = input.enabled {
                    d.enabled = on;
                }
                Ok(())
            },
        )
    }

    pub fn rekey_exit_device(
        &self,
        actor: &Actor,
        node: &str,
        id: &str,
        input: Rekey,
    ) -> Result<Status> {
        self.change_exit(
            actor,
            node,
            input.expected_revision,
            "wireguard.egress.rekey",
            |_, _, exit| {
                check_key(exit, &input.public_key)?;
                device(exit, id)?.public_key = input.public_key;
                Ok(())
            },
        )
    }

    pub fn rotate_exit(&self, actor: &Actor, node: &str, input: Rotate) -> Result<Status> {
        let id = input.rotation_id;
        if Uuid::parse_str(&id).is_err() {
            return reject(400, "rotation ID must be a UUID");
        }
        let status = self.wireguard_exit(actor, node)?;
        let keys = &status.exit.keys;
        if (keys.generation == id && input.confirm_public_key == status.exit.public_key)
            || (keys.prepare.as_ref() == Some(&id) && input.confirm_public_key.is_none())
        {
            return Ok(status);
        }
        self.change_exit(
            actor,
            node,
            input.expected_revision,
            "wireguard.egress.rotate",
            |tx, _, exit| {
                let live = self.exit_status(tx, exit.clone())?;
                if !live.key_confirmed {
                    return reject(409, "awaiting current node key confirmation");
                }
                if let Some(key) = input.confirm_public_key {
                    if exit.keys.prepare.as_ref() != Some(&id)
                        || live.prepared_public_key.as_ref() != Some(&key)
                    {
                        return reject(409, "prepared key not confirmed");
                    }
                    exit.keys = KeyRequest {
                        generation: id,
                        prepare: None,
                        grant: None,
                    };
                    exit.public_key = Some(key);
                } else {
                    if exit.keys.prepare.is_some() || id == exit.keys.generation {
                        return reject(409, "rotation already in progress or completed");
                    }
                    exit.keys.prepare = Some(id);
                }
                Ok(())
            },
        )
    }
}
