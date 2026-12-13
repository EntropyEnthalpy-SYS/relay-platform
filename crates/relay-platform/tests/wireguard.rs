//! WireGuard networks through the store and sync: the switch, node keys
//! reported by agents, rendered interfaces, member states and deletion rules.
//! The kernel side runs in scripts/check_linux_wireguard.py (root only).
mod common;
use common::*;
use relay_platform::{
    model::*,
    store::{Actor, Rejection, Role, Store},
    wireguard::{self, Desired, Report},
};
use serde_json::json;

fn rejection<T: std::fmt::Debug>(result: anyhow::Result<T>) -> u16 {
    result
        .unwrap_err()
        .downcast_ref::<Rejection>()
        .unwrap()
        .status
}
fn ledger(db: &Store, node: &str) -> String {
    db.reconcile(
        node,
        ReconcileRequest {
            lease: None,
            ledger_id: None,
            after: None,
            expected_revision: None,
        },
    )
    .unwrap()
    .ledger_id
}
/// One agent report; returns what the controller wants the node to have.
fn sync(db: &Store, node: &str, ledger: &str, report: Option<Report>) -> Desired {
    let stats = EngineStats {
        wireguard: report,
        ..EngineStats::default()
    };
    db.sync(
        node,
        SyncRequest {
            logs: None,
            lease: None,
            budget: None,
            ledger_id: ledger.into(),
            need_config: false,
            applied_revision: 0,
            apply_error: None,
            usage: vec![],
            stats,
        },
    )
    .unwrap()
    .wireguard
    .expect("this controller always sends a desired state")
}
fn report(private_key: &str, applied: &str) -> Report {
    Report {
        public_key: Some(wireguard::public_key(private_key).unwrap()),
        ready: true,
        applied: applied.into(),
        ..Report::default()
    }
}
fn input<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> T {
    serde_json::from_value(value).unwrap()
}

#[test]
fn exit_keys_are_independent_of_overlay_support_and_rotation_requires_a_fresh_report() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("controller.db");
    let db = Store::open(&path).unwrap();
    let admin = db.bootstrap(PASSWORD).unwrap();
    let node = db.create_node(&admin, "default", "exit").unwrap().0.id;
    let ledger = ledger(&db, &node);
    let create = |ip: &str| {
        input(
            json!({"node_id":node,"settings":{"endpoint":ip,"udp_port":51821,"mtu":1380,"ipv6":true,"dns":["1.1.1.1"]}}),
        )
    };
    let before = sync(&db, &node, &ledger, None);
    assert!(
        serde_json::to_value(&before)
            .unwrap()
            .get("egress_v1")
            .is_none()
    );
    assert_eq!(
        rejection(db.create_wireguard_exit(&admin, create("11.22.33.1"))),
        409
    );
    db.set_feature(&admin, "wireguard-egress", true).unwrap();
    let fake = Actor {
        id: "not-an-admin".into(),
        ..admin.clone()
    };
    assert_eq!(rejection(db.wireguard_exits(&fake)), 403);
    for ip in [
        "169.254.169.254",
        "10.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "168.63.129.16",
    ] {
        assert_eq!(rejection(db.create_wireguard_exit(&admin, create(ip))), 400);
    }
    for port in [0, 51821] {
        let mut bad: wireguard::egress::Create = create("11.22.33.1");
        bad.settings.awg_port = Some(port);
        assert_eq!(rejection(db.create_wireguard_exit(&admin, bad)), 400);
    }
    let draft = db
        .create_wireguard_exit(&admin, create("11.22.33.1"))
        .unwrap();
    assert!(!draft.enabled && !draft.key_confirmed);
    let desired = sync(&db, &node, &ledger, None);
    assert_eq!(desired.digest, before.digest);
    assert!(!desired.enabled && desired.interfaces.is_empty());
    let generation = desired.egress_v1.unwrap().generation;
    assert_eq!(
        rejection(db.update_wireguard_exit(
            &admin,
            &node,
            input(json!({"expected_revision":1,"enabled":true}))
        )),
        409
    );
    let key = || wireguard::public_key(&wireguard::private_key()).unwrap();
    let public_key = key();
    let mut agent = Report {
        egress_v1: Some(wireguard::egress::KeyReport {
            generation,
            public_key: public_key.clone(),
            prepared: None,
            udp: None,
        }),
        ..Default::default()
    };
    sync(&db, &node, &ledger, Some(agent.clone()));
    assert!(db.wireguard_exit(&admin, &node).unwrap().key_confirmed);
    let id = uuid::Uuid::new_v4().to_string();
    let rotate = |rev: u64, k: Option<&str>| {
        input(json!({"expected_revision":rev,"rotation_id":id,"confirm_public_key":k}))
    };
    for _ in 0..2 {
        assert_eq!(
            db.rotate_exit(&admin, &node, rotate(1, None))
                .unwrap()
                .exit
                .revision,
            2
        );
    }
    let next = key();
    agent.egress_v1.as_mut().unwrap().prepared = Some((id.clone(), next.clone()));
    sync(&db, &node, &ledger, Some(agent.clone()));
    assert_eq!(
        rejection(db.rotate_exit(&admin, &node, rotate(2, Some(&public_key)))),
        409
    );
    sync(&db, &node, &ledger, None);
    assert_eq!(
        rejection(db.rotate_exit(&admin, &node, rotate(2, Some(&next)))),
        409
    );
    sync(&db, &node, &ledger, Some(agent.clone()));
    for _ in 0..2 {
        let changed = db
            .rotate_exit(&admin, &node, rotate(2, Some(&next)))
            .unwrap();
        assert!(!changed.key_confirmed);
        assert_eq!(changed.exit.revision, 3);
    }
    let updated = sync(&db, &node, &ledger, Some(agent.clone()));
    assert_eq!(updated.egress_v1.unwrap().generation, id);
    agent.egress_v1 = Some(wireguard::egress::KeyReport {
        generation: id,
        public_key: next,
        prepared: None,
        udp: None,
    });
    sync(&db, &node, &ledger, Some(agent.clone()));
    assert!(db.wireguard_exit(&admin, &node).unwrap().key_confirmed);
    drop(db);
    let db = Store::open(&path).unwrap();
    assert!(!db.wireguard_exit(&admin, &node).unwrap().key_confirmed);
    sync(&db, &node, &ledger, Some(agent));
    assert!(db.wireguard_exit(&admin, &node).unwrap().key_confirmed);
    db.set_feature(&admin, "wireguard-egress", false).unwrap();
    assert_eq!(sync(&db, &node, &ledger, None), before);
}

#[test]
fn exit_device_rekey_preserves_meter_and_never_accepts_secrets_or_privilege_overrides() {
    let temp = tempfile::tempdir().unwrap();
    let db = Store::open(&temp.path().join("controller.db")).unwrap();
    let admin = db.bootstrap(PASSWORD).unwrap();
    let node = db.create_node(&admin, "default", "exit").unwrap().0.id;
    db.set_feature(&admin, "wireguard-egress", true).unwrap();
    db.create_wireguard_exit(&admin,input(json!({"node_id":node,"settings":{"endpoint":"11.22.33.1","udp_port":51821,"mtu":1380,"ipv6":true,"dns":["1.1.1.1"]}}))).unwrap();
    let key = || wireguard::public_key(&wireguard::private_key()).unwrap();
    let new = json!({"expected_revision":1,"owner_id":admin.id,"public_key":key()});
    for field in [
        "private_key",
        "budget",
        "meter_epoch",
        "allow_private_destinations",
    ] {
        let mut bad = new.clone();
        bad[field] = json!(true);
        assert!(serde_json::from_value::<wireguard::egress::Register>(bad).is_err());
    }
    for policy in [
        json!({"deny_destinations":["example.com"]}),
        json!({"rate_bytes_per_sec":0}),
        json!({"firewall_inbound_set":"missing"}),
    ] {
        let mut bad = new.clone();
        bad["policy"] = policy;
        assert_eq!(
            rejection(db.register_exit_device(&admin, &node, input(bad))),
            400
        );
    }
    let status = db
        .register_exit_device(&admin, &node, input(new.clone()))
        .unwrap();
    let d = &status.exit.devices[0];
    assert!(!d.enabled);
    assert_eq!(
        rejection(db.register_exit_device(&admin, &node, input(new))),
        409
    );
    let rekey = |k: &str| input(json!({"expected_revision":2,"public_key":k}));
    assert_eq!(
        rejection(db.rekey_exit_device(&admin, &node, &d.id, rekey(&d.public_key))),
        409
    );
    assert_eq!(
        rejection(db.rekey_exit_device(
            &admin,
            &node,
            &d.id,
            rekey(&format!("{}=", "A".repeat(43)))
        )),
        400
    );
    let changed = db
        .rekey_exit_device(&admin, &node, &d.id, rekey(&key()))
        .unwrap();
    let after = &changed.exit.devices[0];
    assert_eq!(
        (&d.id, &d.meter_epoch, d.ipv4, d.ipv6),
        (&after.id, &after.meter_epoch, after.ipv4, after.ipv6)
    );
    assert_ne!(after.public_key, d.public_key);
    let mut collision = rule(free_address(), Protocol::Tcp);
    collision.id = d.id.clone();
    collision.owner_id = admin.id.clone();
    collision.tenant_id = admin.tenant_id.clone();
    assert_eq!(
        rejection(db.set_config(&admin, &node, 0, vec![collision])),
        409
    );
    assert!(db.config(&admin, &node, None).unwrap().rules.is_empty());
}

#[test]
fn nodes_join_with_reported_keys_and_get_their_peers_through_sync() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("controller.db");
    let db = Store::open(&path).unwrap();
    let admin = db.bootstrap(PASSWORD).unwrap();
    let mut nodes = vec![];
    for name in ["hub", "home", "spare"] {
        let (node, _) = db.create_node(&admin, "default", name).unwrap();
        let ledger = ledger(&db, &node.id);
        nodes.push((node.id, ledger, wireguard::private_key()));
    }
    let [
        (hub, hub_ledger, hub_key),
        (home, home_ledger, home_key),
        (spare, spare_ledger, spare_key),
    ] = nodes.try_into().unwrap();
    // Older controllers reject unknown statistics: an agent without a
    // report sends exactly what it sent before.
    assert!(
        serde_json::to_value(EngineStats::default())
            .unwrap()
            .get("wireguard")
            .is_none()
    );

    // Off: an empty, disabled state, and every change is refused.
    let off = sync(&db, &hub, &hub_ledger, None);
    assert!(!off.enabled && off.interfaces.is_empty());
    let network = json!({"name":"office","cidr":"10.88.0.0/24"});
    assert_eq!(
        rejection(db.create_wireguard_network(&admin, input(network.clone()))),
        409
    );
    db.set_feature(&admin, "wireguard", true).unwrap();
    let tenant_admin = Actor {
        role: Role::TenantAdmin,
        ..admin.clone()
    };
    assert_eq!(
        rejection(db.create_wireguard_network(&tenant_admin, input(network.clone()))),
        403
    );
    assert_eq!(rejection(db.wireguard(&tenant_admin)), 403);
    let office = db.create_wireguard_network(&admin, input(network)).unwrap();
    assert_eq!(
        rejection(db.create_wireguard_network(
            &admin,
            input(json!({"name":"inner","cidr":"10.88.0.128/25"}))
        )),
        409,
        "overlapping ranges are refused"
    );
    let add =
        |value: serde_json::Value| db.create_wireguard_member(&admin, &office.id, input(value));

    // A node joins only after its agent reported a key.
    assert!(sync(&db, &home, &home_ledger, None).enabled);
    assert_eq!(rejection(add(json!({"kind":"node","node_id":home}))), 409);
    sync(&db, &home, &home_ledger, Some(report(&home_key, "")));
    sync(&db, &hub, &hub_ledger, Some(report(&hub_key, "")));
    sync(&db, &spare, &spare_ledger, Some(report(&spare_key, "")));
    assert_eq!(
        rejection(add(json!({"kind":"device","name":"phone"}))),
        409,
        "a device needs a public node to connect to"
    );
    assert_eq!(
        rejection(add(
            json!({"kind":"node","node_id":hub,"endpoint":"10.88.0.9"})
        )),
        400,
        "an endpoint inside the network would route the tunnel through itself"
    );
    let hub_member = add(json!({"kind":"node","node_id":hub,"endpoint":"203.0.113.1"}))
        .unwrap()
        .member;
    add(json!({"kind":"node","node_id":home})).unwrap();
    assert_eq!(
        (
            hub_member.address.to_string(),
            hub_member.endpoint.as_deref()
        ),
        ("10.88.0.1".to_string(), Some("203.0.113.1:51820"))
    );
    assert_eq!(rejection(add(json!({"kind":"node","node_id":home}))), 409);

    // A device gets its key pair once; the panel keeps only the public key.
    let phone = add(json!({"kind":"device","name":"phone"})).unwrap();
    let config = phone.config.clone().unwrap();
    let private = config
        .lines()
        .find_map(|line| line.strip_prefix("PrivateKey = "))
        .unwrap()
        .to_string();
    assert_eq!(
        phone.member.public_key,
        Some(wireguard::public_key(&private).unwrap())
    );
    assert_eq!(phone.member.via.as_deref(), Some(hub_member.id.as_str()));
    assert!(config.contains("Endpoint = 203.0.113.1:51820\nAllowedIPs = 10.88.0.0/24\n"));
    assert!(
        phone
            .qr_svg
            .as_deref()
            .is_some_and(|svg| svg.contains("<svg"))
    );
    let own_key = add(json!({"kind":"device","name":"laptop","public_key":wireguard::public_key(&wireguard::private_key()).unwrap()})).unwrap();
    assert!(own_key.qr_svg.is_none() && !own_key.config.unwrap().contains(&private));
    let rekeyed = db
        .rekey_wireguard_device(&admin, &phone.member.id, Default::default())
        .unwrap();
    assert_ne!(rekeyed.member.public_key, phone.member.public_key);
    let raw = rusqlite::Connection::open(&path).unwrap();
    let leaked: i64 = raw
        .query_row(
            "SELECT (SELECT COUNT(*) FROM metadata WHERE instr(value,?1)>0)+(SELECT COUNT(*) FROM audit WHERE instr(detail,?1)>0)",
            [&private],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(leaked, 0, "a device private key is never stored");

    // The node behind NAT gets one peer: the hub, carrying both devices.
    let desired = sync(&db, &home, &home_ledger, Some(report(&home_key, "")));
    let [interface] = desired.interfaces.as_slice() else {
        panic!("{desired:?}");
    };
    assert_eq!(
        interface.name,
        format!("rwg-{}", &office.id.replace('-', "")[..8])
    );
    assert_eq!(
        (interface.address.to_string(), interface.prefix),
        ("10.88.0.2".to_string(), 24)
    );
    let [peer] = interface.peers.as_slice() else {
        panic!("{interface:?}");
    };
    assert_eq!(peer.public_key, wireguard::public_key(&hub_key).unwrap());
    assert_eq!(
        (peer.endpoint.as_deref(), peer.keepalive),
        (Some("203.0.113.1:51820"), Some(25))
    );
    let allowed: Vec<String> = peer.allowed_ips.iter().map(ToString::to_string).collect();
    assert_eq!(allowed, ["10.88.0.1/32", "10.88.0.3/32", "10.88.0.4/32"]);
    let hub_desired = sync(&db, &hub, &hub_ledger, Some(report(&hub_key, "")));
    assert!(hub_desired.interfaces[0].forwarding);
    assert_eq!(hub_desired.interfaces[0].peers.len(), 3);

    // States follow what each agent applied.
    let state = |label: &str| {
        db.wireguard(&admin).unwrap().networks[0]
            .members
            .iter()
            .find(|m| m.label == label)
            .unwrap()
            .state
    };
    assert_eq!(state("home"), "updating");
    sync(
        &db,
        &home,
        &home_ledger,
        Some(report(&home_key, &desired.digest)),
    );
    assert_eq!(state("home"), "up");
    assert_eq!(state("phone"), "idle");
    let view = db.wireguard(&admin).unwrap();
    let pair = view.networks[0]
        .pairs
        .iter()
        .find(|p| (p.a.as_str(), p.b.as_str()) == ("hub", "home"))
        .unwrap();
    assert_eq!(pair.path, "direct");
    assert!(view.nodes.iter().all(|n| n.key_reported));

    // A hub keeps its endpoint while devices use it, and nodes in a network
    // cannot be deleted; the stored key goes with a deleted node.
    assert_eq!(
        rejection(db.update_wireguard_member(
            &admin,
            &hub_member.id,
            input(json!({"kind":"node"}))
        )),
        409
    );
    assert_eq!(
        rejection(db.delete_wireguard_member(&admin, &hub_member.id)),
        409
    );
    let moved = db
        .update_wireguard_member(
            &admin,
            &hub_member.id,
            input(json!({"kind":"node","endpoint":"vpn.example.com:51999"})),
        )
        .unwrap();
    assert_eq!(
        (moved.address, moved.endpoint.as_deref()),
        (hub_member.address, Some("vpn.example.com:51999"))
    );
    let moved = sync(&db, &home, &home_ledger, Some(report(&home_key, "")));
    assert_eq!(
        moved.interfaces[0].peers[0].endpoint.as_deref(),
        Some("vpn.example.com:51999")
    );
    let spare_member = add(json!({"kind":"node","node_id":spare})).unwrap().member;
    assert_eq!(rejection(db.delete_node(&admin, &spare)), 409);
    db.delete_wireguard_member(&admin, &spare_member.id)
        .unwrap();
    db.delete_node(&admin, &spare).unwrap();
    let kept: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM metadata WHERE key=?1",
            [format!("wg_node_key:{spare}")],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(kept, 0);

    // The switch stays on while a network exists; afterwards nodes get an
    // empty, disabled state and remove their links.
    assert_eq!(rejection(db.set_feature(&admin, "wireguard", false)), 409);
    db.delete_wireguard_network(&admin, &office.id).unwrap();
    db.set_feature(&admin, "wireguard", false).unwrap();
    let after = sync(
        &db,
        &home,
        &home_ledger,
        Some(report(&home_key, &desired.digest)),
    );
    assert!(!after.enabled && after.interfaces.is_empty());
}

#[test]
fn device_settings_preshared_keys_and_the_switch_reach_the_agents() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("controller.db");
    let db = Store::open(&path).unwrap();
    let admin = db.bootstrap(PASSWORD).unwrap();
    db.set_feature(&admin, "wireguard", true).unwrap();
    let mut nodes = vec![];
    for name in ["hub", "home"] {
        let (node, _) = db.create_node(&admin, "default", name).unwrap();
        let ledger = ledger(&db, &node.id);
        let key = wireguard::private_key();
        // The hub's agent at first predates preshared keys.
        sync(&db, &node.id, &ledger, Some(report(&key, "")));
        nodes.push((node.id, ledger, key));
    }
    let [(hub, hub_ledger, hub_key), (home, home_ledger, home_key)] = nodes.try_into().unwrap();
    let upgraded = || Report {
        preshared_keys: true,
        ..report(&hub_key, "")
    };

    assert_eq!(
        rejection(db.create_wireguard_network(
            &admin,
            input(json!({"name":"office","cidr":"10.88.0.0/24","dns":["dns.example.com"]}))
        )),
        400
    );
    let office = db
        .create_wireguard_network(
            &admin,
            input(json!({"name":"office","cidr":"10.88.0.0/24","dns":["1.1.1.1","2606:4700:4700::1111"]})),
        )
        .unwrap();
    let add =
        |value: serde_json::Value| db.create_wireguard_member(&admin, &office.id, input(value));
    add(json!({"kind":"node","node_id":hub,"endpoint":"203.0.113.1"})).unwrap();
    for device_only in [
        json!({"kind":"node","node_id":home,"keepalive":10}),
        json!({"kind":"node","node_id":home,"enabled":false}),
        json!({"kind":"node","node_id":home,"allowed_ips":["0.0.0.0/0"]}),
        json!({"kind":"node","node_id":home,"preshared_key":true}),
    ] {
        assert_eq!(rejection(add(device_only.clone())), 400, "{device_only}");
    }
    add(json!({"kind":"node","node_id":home})).unwrap();

    // A preshared key needs an entry node whose agent writes it.
    let device = json!({"kind":"device","name":"phone","allowed_ips":["10.88.0.0/24","192.168.50.0/24"],"keepalive":15,"preshared_key":true});
    assert_eq!(rejection(add(device.clone())), 409);
    let mut bad = device.clone();
    bad["allowed_ips"] = json!(["192.168.50.1/24"]);
    assert_eq!(rejection(add(bad)), 400);
    sync(&db, &hub, &hub_ledger, Some(upgraded()));
    let phone = add(device).unwrap();
    let config = phone.config.clone().unwrap();
    assert!(
        config
            .contains("Address = 10.88.0.3/24\nDNS = 1.1.1.1, 2606:4700:4700::1111\nMTU = 1420\n"),
        "{config}"
    );
    assert!(
        config.contains("AllowedIPs = 10.88.0.0/24, 192.168.50.0/24\nPersistentKeepalive = 15\n"),
        "{config}"
    );
    let psk = config
        .lines()
        .find_map(|line| line.strip_prefix("PresharedKey = "))
        .unwrap()
        .to_string();
    assert!(wireguard::valid_key(&psk));
    let phone_key = phone.member.public_key.clone().unwrap();

    // The hub's entry for the phone carries the key; the home node reaches
    // the phone through the hub without it.
    let entry = |desired: &Desired, key: &str| {
        desired.interfaces[0]
            .peers
            .iter()
            .find(|p| p.public_key == key)
            .cloned()
    };
    let hub_desired = sync(&db, &hub, &hub_ledger, Some(upgraded()));
    assert_eq!(
        entry(&hub_desired, &phone_key).unwrap().preshared_key,
        Some(psk.clone())
    );
    let hub_public = wireguard::public_key(&hub_key).unwrap();
    let home_desired = sync(&db, &home, &home_ledger, Some(report(&home_key, "")));
    let via_hub = entry(&home_desired, &hub_public).unwrap();
    assert_eq!(via_hub.preshared_key, None);
    assert!(
        via_hub
            .allowed_ips
            .contains(&"10.88.0.3/32".parse().unwrap())
    );

    // Shown once: not in the panel's view or the audit log; kept for the hub.
    let member_view = |db: &Store| {
        db.wireguard(&admin).unwrap().networks[0]
            .members
            .iter()
            .find(|m| m.member.id == phone.member.id)
            .map(|m| (m.state, m.preshared_key, m.member.enabled))
            .unwrap()
    };
    assert_eq!(member_view(&db), ("idle", true, true));
    assert!(
        !serde_json::to_string(&db.wireguard(&admin).unwrap())
            .unwrap()
            .contains(&psk)
    );
    let raw = rusqlite::Connection::open(&path).unwrap();
    let count = |sql: &str| -> i64 { raw.query_row(sql, [&psk], |r| r.get(0)).unwrap() };
    assert_eq!(
        count("SELECT COUNT(*) FROM audit WHERE instr(detail,?1)>0"),
        0
    );
    assert_eq!(
        count("SELECT COUNT(*) FROM metadata WHERE key GLOB 'wg_psk:*' AND instr(value,?1)>0"),
        1
    );
    // An entry node that later reports no preshared-key support shows why
    // the device cannot connect.
    sync(&db, &hub, &hub_ledger, Some(report(&hub_key, "")));
    assert_eq!(member_view(&db).0, "error");
    sync(&db, &hub, &hub_ledger, Some(upgraded()));

    // An edit keeps the settings it leaves out; the preshared key changes
    // only with a new key.
    let edit = |value: serde_json::Value| {
        db.update_wireguard_member(&admin, &phone.member.id, input(value))
    };
    let renamed = edit(json!({"kind":"device","name":"phone-2"})).unwrap();
    assert_eq!(
        (
            renamed.keepalive,
            renamed.allowed_ips.len(),
            renamed.enabled
        ),
        (Some(15), 2, true)
    );
    assert_eq!(
        rejection(edit(
            json!({"kind":"device","name":"phone-2","preshared_key":false})
        )),
        400
    );

    // Switched off, the phone leaves every node's peers and routes; switched
    // on, the same key and preshared key come back unchanged.
    edit(json!({"kind":"device","name":"phone-2","enabled":false})).unwrap();
    let off = sync(&db, &hub, &hub_ledger, Some(upgraded()));
    assert!(entry(&off, &phone_key).is_none());
    let home_off = sync(&db, &home, &home_ledger, Some(report(&home_key, "")));
    assert!(
        !entry(&home_off, &hub_public)
            .unwrap()
            .allowed_ips
            .contains(&"10.88.0.3/32".parse().unwrap())
    );
    assert_eq!(member_view(&db), ("disabled", true, false));
    edit(json!({"kind":"device","name":"phone-2","enabled":true})).unwrap();
    assert_eq!(
        sync(&db, &hub, &hub_ledger, Some(upgraded())).digest,
        hub_desired.digest
    );
    assert_eq!(
        sync(&db, &home, &home_ledger, Some(report(&home_key, ""))).digest,
        home_desired.digest
    );

    // A new key brings a new preshared key, or drops it on request.
    let rekeyed = db
        .rekey_wireguard_device(&admin, &phone.member.id, Default::default())
        .unwrap();
    let config = rekeyed.config.unwrap();
    let new_psk = config
        .lines()
        .find_map(|line| line.strip_prefix("PresharedKey = "))
        .unwrap();
    assert_ne!(new_psk, psk);
    assert!(config.contains("PersistentKeepalive = 15\n"));
    let dropped = db
        .rekey_wireguard_device(
            &admin,
            &phone.member.id,
            input(json!({"preshared_key": false})),
        )
        .unwrap();
    assert!(!dropped.config.unwrap().contains("PresharedKey"));
    let new_key = dropped.member.public_key.unwrap();
    assert_eq!(
        entry(&sync(&db, &hub, &hub_ledger, Some(upgraded())), &new_key)
            .unwrap()
            .preshared_key,
        None
    );

    // Network DNS: an edit without it keeps it, an empty list removes it.
    let update = |value: serde_json::Value| {
        db.update_wireguard_network(&admin, &office.id, input(value))
            .unwrap()
            .dns
            .len()
    };
    assert_eq!(update(json!({"name":"office-2"})), 2);
    assert_eq!(update(json!({"name":"office-2","dns":[]})), 0);
    let plain = db
        .rekey_wireguard_device(&admin, &phone.member.id, Default::default())
        .unwrap()
        .config
        .unwrap();
    assert!(!plain.contains("DNS ="), "{plain}");

    // The stored preshared key goes with the device or the network.
    db.rekey_wireguard_device(
        &admin,
        &phone.member.id,
        input(json!({"preshared_key": true})),
    )
    .unwrap();
    db.delete_wireguard_member(&admin, &phone.member.id)
        .unwrap();
    let left: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM metadata WHERE key GLOB 'wg_psk:*'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(left, 0);
}

/// What `key` sees of the peers `(key, endpoint, handshake, rx)` on `network`.
fn seen(private_key: &str, network: &str, peers: &[(&str, Option<&str>, u64, u64)]) -> Report {
    Report {
        interfaces: vec![wireguard::InterfaceReport {
            network_id: network.into(),
            name: wireguard::interface_name(network),
            error: None,
            peers: peers
                .iter()
                .map(
                    |(key, endpoint, handshake, rx_bytes)| wireguard::PeerReport {
                        public_key: wireguard::public_key(key).unwrap(),
                        endpoint: endpoint.map(str::to_string),
                        handshake: *handshake,
                        rx_bytes: *rx_bytes,
                        tx_bytes: 0,
                    },
                )
                .collect(),
        }],
        probes: true,
        ..report(private_key, "")
    }
}
/// Each peer of the node's only interface as `endpoint keepalive allowed`, by key.
fn entries(desired: &Desired) -> std::collections::BTreeMap<String, String> {
    desired.interfaces[0]
        .peers
        .iter()
        .map(|p| {
            let allowed: Vec<String> = p.allowed_ips.iter().map(|n| n.addr().to_string()).collect();
            (
                p.public_key.clone(),
                format!(
                    "{} {} {}",
                    p.endpoint.as_deref().unwrap_or("-"),
                    p.keepalive.unwrap_or(0),
                    allowed.join(",")
                ),
            )
        })
        .collect()
}

#[test]
fn nat_traversal_moves_a_pair_behind_nats_off_the_relay_and_back() {
    let temp = tempfile::tempdir().unwrap();
    let db = Store::open(&temp.path().join("controller.db")).unwrap();
    let admin = db.bootstrap(PASSWORD).unwrap();
    let (mut nodes, mut credentials) = (vec![], vec![]);
    for name in ["relay", "a", "b"] {
        let (node, token) = db.create_node(&admin, "default", name).unwrap();
        let credential = relay_platform::store::secret();
        db.enroll(&node.id, &token, &credential).unwrap();
        let ledger = ledger(&db, &node.id);
        nodes.push((node.id, ledger, wireguard::private_key()));
        credentials.push(credential);
    }
    let [
        (relay, relay_ledger, relay_key),
        (a, a_ledger, a_key),
        (b, b_ledger, b_key),
    ] = nodes.try_into().unwrap();
    let b_credential = credentials.pop().unwrap();
    let public = |key: &str| wireguard::public_key(key).unwrap();

    // NAT traversal works on top of WireGuard networking.
    assert_eq!(
        rejection(db.set_feature(&admin, "nat-traversal", true)),
        409
    );
    db.set_feature(&admin, "wireguard", true).unwrap();
    for (node, ledger, key) in [
        (&relay, &relay_ledger, &relay_key),
        (&a, &a_ledger, &a_key),
        (&b, &b_ledger, &b_key),
    ] {
        sync(&db, node, ledger, Some(report(key, "")));
    }
    let office = db
        .create_wireguard_network(
            &admin,
            input(json!({"name":"office","cidr":"10.88.0.0/24"})),
        )
        .unwrap();
    for value in [
        json!({"kind":"node","node_id":relay,"endpoint":"203.0.113.1"}),
        json!({"kind":"node","node_id":a}),
        json!({"kind":"node","node_id":b}),
    ] {
        db.create_wireguard_member(&admin, &office.id, input(value))
            .unwrap();
    }
    // The relay hears both through their NATs; `a` and `b` reach it.
    let relay_sees = seen(
        &relay_key,
        &office.id,
        &[
            (&a_key, Some("198.51.100.2:40001"), 1000, 1),
            (&b_key, Some("198.51.100.3:40002"), 1000, 1),
        ],
    );
    let via_relay = |key: &str| {
        seen(
            key,
            &office.id,
            &[(&relay_key, Some("203.0.113.1:51820"), 1000, 1)],
        )
    };
    sync(&db, &relay, &relay_ledger, Some(relay_sees.clone()));
    sync(&db, &b, &b_ledger, Some(via_relay(&b_key)));
    let relayed = sync(&db, &a, &a_ledger, Some(via_relay(&a_key)));
    assert_eq!(
        entries(&relayed),
        [(
            public(&relay_key),
            "203.0.113.1:51820 25 10.88.0.1,10.88.0.3".to_string()
        )]
        .into()
    );
    let view = db.wireguard(&admin).unwrap();
    let pair = |view: &wireguard::View| {
        let pair = view.networks[0]
            .pairs
            .iter()
            .find(|p| p.a == "a" && p.b == "b")
            .unwrap();
        (pair.path, pair.punched)
    };
    assert_eq!(pair(&view), ("relayed", false), "switched off: no attempt");

    db.set_feature(&admin, "nat-traversal", true).unwrap();
    sync(&db, &a, &a_ledger, Some(via_relay(&a_key)));
    // The probe: `a` gets an entry at `b`'s NAT address that carries nothing
    // yet, and `b`'s watch returns so it gets its entry at once.
    let probing = sync(&db, &a, &a_ledger, Some(via_relay(&a_key)));
    assert_eq!(
        entries(&probing),
        [
            (
                public(&relay_key),
                "203.0.113.1:51820 25 10.88.0.1,10.88.0.3".to_string()
            ),
            (public(&b_key), "198.51.100.3:40002 25 ".to_string()),
        ]
        .into()
    );
    assert!(db.node_watch(&b_credential).unwrap().1);
    assert!(!db.node_watch(&b_credential).unwrap().1, "once");
    assert_eq!(pair(&db.wireguard(&admin).unwrap()), ("probing", false));
    let b_probing = sync(&db, &b, &b_ledger, Some(via_relay(&b_key)));
    assert_eq!(
        entries(&b_probing)[&public(&a_key)],
        "198.51.100.2:40001 25 "
    );

    // Both sides handshake through their NATs: traffic leaves the relay.
    let punched = |key: &str, other: &str, rx| {
        seen(
            key,
            &office.id,
            &[
                (&relay_key, Some("203.0.113.1:51820"), 1000, 1),
                (other, Some("198.51.100.9:1"), 2000, rx),
            ],
        )
    };
    sync(&db, &b, &b_ledger, Some(punched(&b_key, &a_key, 92)));
    let direct = sync(&db, &a, &a_ledger, Some(punched(&a_key, &b_key, 92)));
    assert_eq!(
        entries(&direct),
        [
            (
                public(&relay_key),
                "203.0.113.1:51820 25 10.88.0.1".to_string()
            ),
            (
                public(&b_key),
                "198.51.100.3:40002 25 10.88.0.3".to_string()
            ),
        ]
        .into()
    );
    assert_eq!(pair(&db.wireguard(&admin).unwrap()), ("direct", true));
    assert!(db.node_watch(&b_credential).unwrap().1);

    // Switching it off puts the pair back on the relay.
    db.set_feature(&admin, "nat-traversal", false).unwrap();
    let back = sync(&db, &a, &a_ledger, Some(punched(&a_key, &b_key, 184)));
    assert_eq!(entries(&back), entries(&relayed));
    // WireGuard stays on while NAT traversal is on, even without networks.
    db.set_feature(&admin, "nat-traversal", true).unwrap();
    db.delete_wireguard_network(&admin, &office.id).unwrap();
    assert_eq!(rejection(db.set_feature(&admin, "wireguard", false)), 409);
    db.set_feature(&admin, "nat-traversal", false).unwrap();
    db.set_feature(&admin, "wireguard", false).unwrap();
}
