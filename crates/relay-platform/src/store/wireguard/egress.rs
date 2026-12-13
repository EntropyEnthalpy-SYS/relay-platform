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
    report: Option<&KeyReport>,
) -> Result<Option<KeyRequest>> {
    if !features::enabled(tx, SWITCH)? {
        return Ok(None);
    }
    let Some(mut exit) = read::<Exit>(tx, "egress", node)? else {
        return Ok(None);
    };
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
    Ok(Some(exit.keys))
}

fn settings(conn: &Connection, node: &str, s: &Settings) -> Result<()> {
    let public = |ip: IpAddr| {
        ip.to_canonical() == ip
            && DestGate::default().admits(ip, false)
            && !restricted::reserved(ip)
    };
    if !public(s.endpoint)
        || s.udp_port == 0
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
    port_clash(conn, node, s.udp_port, "")?;
    if reverse_tunnels::current_config(conn, node)?.is_some_and(|c| {
        c.rules
            .iter()
            .any(|r| r.listen_addresses().any(|a| a.port() == s.udp_port))
    }) || reverse_tunnels::reserved_ports(conn, node)?
        .iter()
        .any(|&(a, b)| (a..=b).contains(&s.udp_port))
    {
        return reject(409, "exit port already in use");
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
        let prepared_public_key = report
            .and_then(|r| r.prepared)
            .filter(|(id, k)| Some(id) == exit.keys.prepare.as_ref() && check_key(&exit, k).is_ok())
            .map(|(_, key)| key);
        Ok(Status {
            exit,
            key_confirmed,
            prepared_public_key,
            enabled: false,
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
            settings: input.settings,
            keys: KeyRequest {
                generation: Uuid::new_v4().to_string(),
                prepare: None,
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
        change(&tx, &tenant, &mut exit)?;
        exit.revision += 1;
        write(&tx, "egress", node, &exit)?;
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
                // This agent generation only prepares keys. Never infer data-plane
                // support from an overlay report or even a confirmed exit key.
                if input.enabled == Some(true) {
                    return reject(409, "agent has no managed UDP exit capability");
                }
                if let Some(s) = input.settings {
                    settings(tx, node, &s)?;
                    exit.settings = s;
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
