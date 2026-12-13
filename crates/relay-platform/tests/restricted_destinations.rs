mod common;
use common::*;
use relay_platform::{
    model::*,
    store::{Actor, Rejection, Role, Store},
    topology::{ConfigBatch, ConfigUpdate},
};
use serde_json::json;

struct Panel {
    dir: tempfile::TempDir,
    db: Store,
    root: Actor,
    tenant: Actor,
    node: String,
}

impl Panel {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = Store::open(&dir.path().join("controller.db")).unwrap();
        let root = db.bootstrap(PASSWORD).unwrap();
        let tenant = db
            .create_user(&root, "default", "operator", PASSWORD, Role::TenantAdmin)
            .unwrap();
        let node = db.create_node(&root, "default", "edge").unwrap().0.id;
        Self {
            dir,
            db,
            root,
            tenant,
            node,
        }
    }
    fn rule(&self) -> Rule {
        let mut r = rule("192.0.2.1:443".parse().unwrap(), Protocol::Tcp);
        r.owner_id = self.tenant.id.clone();
        r
    }
    fn save(&self, actor: &Actor, revision: u64, r: Rule) -> anyhow::Result<Rule> {
        Ok(self
            .db
            .set_config(actor, &self.node, revision, vec![r])?
            .rules
            .remove(0))
    }
    fn legacy(&self, r: &Rule) {
        let conn = rusqlite::Connection::open(self.dir.path().join("controller.db")).unwrap();
        assert_eq!(conn.execute("UPDATE config_history SET config_json=json_set(config_json,'$.rules',json(?1)) WHERE node_id=?2 AND revision=0",rusqlite::params![serde_json::to_string(&[r]).unwrap(),self.node]).unwrap(),1);
    }
}

#[test]
fn only_real_admin_writes_can_grant_an_exemption() {
    let p = Panel::new();
    let mut r = p.rule();
    r.owner_id = p.root.id.clone();
    let mut restricted = p.save(&p.tenant, 0, r).unwrap();
    assert_eq!(restricted.deny_destinations.len(), 23);
    restricted.deny_destinations.clear();
    let mut exempt = p.save(&p.root, 1, restricted).unwrap();
    assert!(exempt.deny_destinations.is_empty());
    exempt.targets[0].address = "127.0.0.1:8080".into();
    let mut r = p.save(&p.root, 2, exempt).unwrap();
    assert_eq!(p.save(&p.tenant, 3, r.clone()).unwrap(), r);
    r.name.push('!');
    let mut r = p.save(&p.tenant, 4, r).unwrap();
    assert_eq!(r.deny_destinations.len(), 23);
    r.deny_destinations.clear();
    assert_eq!(p.save(&p.tenant, 5, r).unwrap().deny_destinations.len(), 23);
}

#[test]
fn deleting_an_admins_single_reserved_entry_is_not_an_unrelated_publish() {
    let p = Panel::new();
    let mut rule = p.rule();
    rule.owner_id = p.root.id.clone();
    rule.deny_destinations.push("127.0.0.0/8".into());
    let mut saved = p.save(&p.root, 0, rule).unwrap();
    assert_eq!(p.save(&p.tenant, 1, saved.clone()).unwrap(), saved);
    saved.deny_destinations.clear();
    let protected = p.save(&p.tenant, 2, saved).unwrap();
    assert_eq!(protected.deny_destinations.len(), 23);
    let view = p.db.topology(&p.tenant).unwrap();
    assert_eq!(
        view["panel_destinations"][&protected.id],
        json!(protected.deny_destinations)
    );
    assert!(p.db.topology(&p.root).unwrap()["panel_destinations"][&protected.id].is_null());
}

#[test]
fn new_literals_are_refused_and_stale_self_entries_expire_on_edit() {
    let p = Panel::new();
    let mut r = p.rule();
    r.listen = "192.0.2.8:9001".parse().unwrap();
    for addr in [
        "127.0.0.1:80",
        "[::ffff:127.0.0.1]:80",
        "169.254.169.254:80",
        "192.0.2.8:8080",
    ] {
        let mut changed = r.clone();
        changed.targets[0].address = addr.into();
        let err = p
            .save(&p.root, 0, changed)
            .unwrap_err()
            .downcast::<Rejection>()
            .unwrap();
        assert_eq!(err.status, 400);
        assert!(err.message.contains(addr));
    }
    let mut dns = r.clone();
    dns.dns_cache = Some(serde_json::from_value(json!({"servers":["127.0.0.53:53"]})).unwrap());
    assert!(
        p.save(&p.tenant, 0, dns)
            .unwrap_err()
            .to_string()
            .contains("127.0.0.53")
    );
    let mut proxy = r.clone();
    proxy.egress_proxy = Some(
        serde_json::from_value(json!({"kind":"socks5","servers":["127.0.0.1:1080"]})).unwrap(),
    );
    assert!(
        p.save(&p.tenant, 0, proxy)
            .unwrap_err()
            .to_string()
            .contains("127.0.0.1:1080")
    );
    let mut r = p.save(&p.root, 0, r).unwrap();
    assert!(r.deny_destinations.contains(&"192.0.2.8/32".into()));
    r.listen = "[2001:db8::2]:9001".parse().unwrap();
    let r = p.save(&p.root, 1, r).unwrap();
    assert_eq!(r.deny_destinations.len(), 24);
    assert!(r.deny_destinations.contains(&"2001:db8::2/128".into()));
}

#[test]
fn legacy_overflow_disables_only_the_oversized_rule_until_shortened() {
    let p = Panel::new();
    let mut legacy = p.rule();
    legacy.targets[0].address = "127.0.0.1:8080".into();
    legacy.deny_destinations = (0..250).map(|i| format!("x{i}.example")).collect();
    p.legacy(&legacy);
    let mut other = p.rule();
    other.id = "other".into();
    let result =
        p.db.publish_configs(
            &p.tenant,
            ConfigBatch {
                updates: vec![ConfigUpdate {
                    node_id: p.node.clone(),
                    expected_revision: 0,
                    rules: vec![legacy.clone(), other],
                    rate_bytes_per_sec: None,
                    rate_limits: None,
                }],
            },
        )
        .unwrap();
    let rules = &result.configs[0].rules;
    assert!(!rules[0].enabled && rules[1].enabled);
    assert_eq!(rules[0].deny_destinations.len(), 250);
    let notices = p.db.rule_notices(&p.tenant, &p.node).unwrap();
    assert_eq!(result.notices, notices);
    assert_eq!(
        serde_json::to_value(notices).unwrap(),
        json!([{"rule_id":legacy.id,"kind":"reserved_overflow","facts":{"reserved":23,"own":250,"self_ip":0}}])
    );
    let foreign = p.db.create_tenant(&p.root, "other").unwrap();
    let node = p.db.create_node(&p.root, &foreign, "foreign").unwrap().0;
    for id in [&node.id[..], "missing"] {
        assert_eq!(
            p.db.rule_notices(&p.tenant, id)
                .unwrap_err()
                .downcast::<Rejection>()
                .unwrap()
                .status,
            404
        );
    }
    for n in [250, 234] {
        legacy.deny_destinations.truncate(n);
        assert_eq!(
            p.save(&p.tenant, 1, legacy.clone())
                .unwrap_err()
                .downcast::<Rejection>()
                .unwrap()
                .status,
            400
        );
    }
    legacy.deny_destinations.truncate(233);
    let enabled = p.save(&p.tenant, 1, legacy).unwrap();
    assert!(enabled.enabled);
    assert_eq!(enabled.deny_destinations.len(), 256);
    assert!(p.db.rule_notices(&p.tenant, &p.node).unwrap().is_empty());
}
