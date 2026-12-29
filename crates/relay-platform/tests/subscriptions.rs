mod common;
use common::*;
use relay_platform::{
    api::{self, AppState},
    model::*,
    shadowsocks,
    store::{Actor, Rejection, Role, Store},
    subscription,
};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

fn ss_rule() -> Rule {
    let mut rule = rule("127.0.0.1:9".parse().unwrap(), Protocol::Both);
    rule.id = "ss".into();
    rule.owner_id = "admin".into();
    rule.name = "Tokyo".into();
    rule.inbound_shadowsocks = Some(shadowsocks::ServerConfig {
        method: shadowsocks::Method::Blake3Aes256Gcm,
        password: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".into(),
        allow_private_destinations: false,
        udp_over_tcp: false,
    });
    rule.targets.clear();
    rule.advertise = Some("edge.example.com:9000".into());
    rule
}
fn rejection(error: anyhow::Error) -> u16 {
    error.downcast_ref::<Rejection>().unwrap().status
}
/// A client address outside every test allowlist.
fn anywhere() -> IpAddr {
    "198.51.100.1".parse().unwrap()
}
fn settings(name: &str, format: subscription::Format) -> subscription::Settings {
    subscription::Settings::new(name, format, subscription::Template::default())
}

#[tokio::test]
async fn subscriptions_are_scoped_rotated_and_rendered_without_a_session() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("controller.db")).unwrap();
    store.set_kind("controller").unwrap();
    let admin = store.bootstrap(PASSWORD).unwrap();
    let (node, enrollment) = store.create_node(&admin, "default", "edge").unwrap();
    store
        .enroll(&node.id, &enrollment, &relay_platform::store::secret())
        .unwrap();
    store
        .set_config(&admin, &node.id, 0, vec![ss_rule()])
        .unwrap();
    let other_tenant = store.create_tenant(&admin, "other").unwrap();
    let other = store
        .create_user(
            &admin,
            &other_tenant,
            "outsider",
            PASSWORD,
            relay_platform::store::Role::Viewer,
        )
        .unwrap();

    // A mistake in the template is the caller's to fix: a 400 that names it.
    let invalid: subscription::Template = serde_json::from_value(json!({"upstreams": [
        {"name": "Home", "type": "socks5", "server": "home.example.net", "port": 0}
    ]}))
    .unwrap();
    let error = store
        .create_subscription(
            &admin,
            None,
            subscription::Settings::new("phone", subscription::Format::Clash, invalid),
            30,
        )
        .unwrap_err();
    let error = error.downcast_ref::<Rejection>().unwrap();
    assert_eq!(error.status, 400);
    assert!(
        error.message.contains("Home") && error.message.contains("port"),
        "{}",
        error.message
    );

    let (view, token) = store
        .create_subscription(
            &admin,
            None,
            settings("phone", subscription::Format::V2ray),
            30,
        )
        .unwrap();
    assert!(token.starts_with(subscription::TOKEN_PREFIX));
    assert_eq!(store.subscriptions(&admin).unwrap().len(), 1);
    assert!(store.subscriptions(&other).unwrap().is_empty());
    assert_eq!(
        rejection(store.render_subscription(&other, &view.id).unwrap_err()),
        403
    );
    // A tenant administrator does not gain control over a system
    // administrator's private subscription.
    let tenant_admin = store
        .create_user(
            &admin,
            "default",
            "tenant-admin",
            PASSWORD,
            relay_platform::store::Role::TenantAdmin,
        )
        .unwrap();
    assert!(store.subscriptions(&tenant_admin).unwrap().is_empty());
    assert_eq!(
        rejection(
            store
                .render_subscription(&tenant_admin, &view.id)
                .unwrap_err()
        ),
        403
    );
    // Every user's links carry the link address, so only system
    // administrators set it.
    assert_eq!(
        rejection(
            store
                .set_subscription_link_base(&tenant_admin, Some("https://sub.example.com"))
                .unwrap_err()
        ),
        403
    );
    assert_eq!(
        rejection(
            store
                .rotate_subscription(&tenant_admin, &view.id, 0)
                .unwrap_err()
        ),
        403
    );

    let preview = store.render_subscription(&admin, &view.id).unwrap();
    assert_eq!(preview.entries.len(), 1);
    assert_eq!(preview.entries[0].host, "edge.example.com");
    assert_eq!(preview.entries[0].port, 9000);
    let public = store
        .render_public_subscription(&token, anywhere())
        .unwrap();
    let decoded = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        public.content.as_bytes(),
    )
    .unwrap();
    let decoded = String::from_utf8(decoded).unwrap();
    assert!(
        decoded.starts_with("ss://2022-blake3-aes-256-gcm:"),
        "{decoded}"
    );
    assert!(decoded.contains("@edge.example.com:9000#edge%20%C2%B7%20Tokyo"));

    let (rotated, fresh) = store.rotate_subscription(&admin, &view.id, 0).unwrap();
    assert_ne!(fresh, token);
    assert_eq!(rotated.id, view.id);
    assert_eq!(rotated.previous_token_expires_at_ms, None);
    assert_eq!(
        rejection(
            store
                .render_public_subscription(&token, anywhere())
                .unwrap_err()
        ),
        401
    );
    assert!(store.render_public_subscription(&fresh, anywhere()).is_ok());
    store.delete_subscription(&admin, &view.id).unwrap();
    assert!(store.subscriptions(&admin).unwrap().is_empty());
    assert_eq!(
        rejection(
            store
                .render_public_subscription(&fresh, anywhere())
                .unwrap_err()
        ),
        401
    );
}

#[tokio::test]
async fn subscription_records_and_hashed_tokens_survive_a_reopen() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("controller.db");
    let token = {
        let store = Store::open(&path).unwrap();
        store.set_kind("controller").unwrap();
        let admin = store.bootstrap(PASSWORD).unwrap();
        let (node, enrollment) = store.create_node(&admin, "default", "edge").unwrap();
        store
            .enroll(&node.id, &enrollment, &relay_platform::store::secret())
            .unwrap();
        store
            .set_config(&admin, &node.id, 0, vec![ss_rule()])
            .unwrap();
        let (_, token) = store
            .create_subscription(
                &admin,
                None,
                settings("persisted", subscription::Format::Shadowrocket),
                7,
            )
            .unwrap();
        token
    };
    let store = Store::open(&path).unwrap();
    let (_, admin) = store.login("admin", PASSWORD).unwrap();
    assert_eq!(store.subscriptions(&admin).unwrap().len(), 1);
    assert!(
        store
            .render_public_subscription(&token, anywhere())
            .unwrap()
            .content
            .contains("ss://")
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn encrypted_backup_restores_original_subscription() {
    use relay_platform::store::backups::Schedule;
    use std::{fs, process::Command};
    // Isolate the service environment, including the disposable keyring.
    if std::env::var_os("RELAY_TEST_BACKUP_CHILD").is_none() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let result = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "encrypted_backup_restores_original_subscription",
                "--nocapture",
            ])
            .env("RELAY_TEST_BACKUP_CHILD", "1")
            .env("GNUPGHOME", root.path().join("keyring"))
            .env("RELAY_MIGRATION_DIR", root.path())
            .env("RELAY_BACKUP_DIR", root.path().join("remote"))
            .env("RELAY_BACKUP_PUBLIC_KEY", root.path().join("recipient.gpg"))
            .current_dir(root.path())
            .status()
            .unwrap();
        assert!(result.success());
        return;
    }
    let db = Store::open(std::path::Path::new("./original.db")).unwrap();
    db.enable_recovery_log(std::path::Path::new("./source.log"))
        .unwrap();
    db.set_kind("controller").unwrap();
    let admin = db.bootstrap(PASSWORD).unwrap();
    let (node, enrollment) = db.create_node(&admin, "default", "edge").unwrap();
    db.enroll(&node.id, &enrollment, &relay_platform::store::secret())
        .unwrap();
    db.set_config(&admin, &node.id, 0, vec![ss_rule()]).unwrap();
    let config = db.config(&admin, &node.id, None).unwrap();
    let ledger = db
        .reconcile(
            &node.id,
            ReconcileRequest {
                lease: None,
                ledger_id: None,
                after: None,
                expected_revision: None,
            },
        )
        .unwrap();
    db.sync(
        &node.id,
        SyncRequest {
            logs: None,
            lease: None,
            budget: None,
            ledger_id: ledger.ledger_id,
            need_config: false,
            applied_revision: config.revision,
            apply_error: None,
            stats: EngineStats::default(),
            usage: vec![Usage {
                rule_id: "ss".into(),
                meter_epoch: config.rules[0].meter_epoch.clone(),
                sequence: 1,
                upload_bytes: 137,
                download_bytes: 8675,
            }],
        },
    )
    .unwrap();
    let pool = db
        .add_pool_nodes(
            &admin,
            serde_json::from_value(json!([
                {"name":"Front","type":"socks5","server":"192.0.2.1","port":1080},
                {"name":"Exit","type":"socks5","server":"192.0.2.2","port":1080}
            ]))
            .unwrap(),
            &[],
        )
        .unwrap();
    let template = subscription::Template {
        relay_entries: false,
        pool: vec![
            subscription::PoolPick {
                id: pool[0].id.clone(),
                via: subscription::Via::Direct,
            },
            subscription::PoolPick {
                id: pool[1].id.clone(),
                via: subscription::Via::Proxy(pool[0].id.clone()),
            },
        ],
        ..Default::default()
    };
    let (_, chained) = db
        .create_subscription(
            &admin,
            None,
            subscription::Settings::new("chain", subscription::Format::Clash, template),
            7,
        )
        .unwrap();
    let chain_before = db
        .render_public_subscription(&chained, anywhere())
        .unwrap()
        .content;
    assert!(chain_before.contains("dialer-proxy"));
    let (_, token) = db
        .create_subscription(
            &admin,
            None,
            settings("persisted", subscription::Format::Shadowrocket),
            7,
        )
        .unwrap();
    let url = format!("http://subscriber.example.invalid/sub/{token}");
    let download = async |store: Store| {
        let (addr, stop) = serve(store).await;
        let response = reqwest::Client::builder()
            .no_proxy()
            .resolve("subscriber.example.invalid", addr)
            .build()
            .unwrap()
            .get(&url)
            .send()
            .await
            .map_err(|e| e.without_url())
            .unwrap();
        assert_eq!(response.status(), 200);
        let text = response.text().await.unwrap();
        stop.cancel();
        text
    };
    let original = download(db.clone()).await;
    assert!(original.contains("ss://"));
    let viewer = db
        .create_user(&admin, "default", "reader", PASSWORD, Role::Viewer)
        .unwrap();
    assert!(db.backup_settings(&viewer, None).is_err());
    assert!(db.backup_settings(&admin, None).unwrap()["minute_utc"].is_null());
    db.backup_now(&admin).unwrap();
    assert_eq!(
        db.backup_settings(&admin, None).unwrap()["result"]["error"],
        "mount"
    );
    fs::create_dir("remote").unwrap();
    relay_platform::store::private_directory("keyring".as_ref()).unwrap();
    fs::write("remote/.relay-backup", []).unwrap();
    let gpg = |args: &[&str]| {
        assert!(
            Command::new("gpg")
                .args(["--batch", "--no-options"])
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    };
    gpg(&[
        "--pinentry-mode",
        "loopback",
        "--passphrase",
        "",
        "--quick-generate-key",
        "restore@example.invalid",
        "rsa2048",
        "encr",
        "1d",
    ]);
    gpg(&["-o", "recipient.gpg", "--export"]);
    db.backup_settings(
        &admin,
        Some(Schedule {
            minute_utc: Some(0),
        }),
    )
    .unwrap();
    let stop = CancellationToken::new();
    let job = tokio::spawn(relay_platform::store::backups::run(
        db.clone(),
        stop.clone(),
    ));
    let result = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let view = db.backup_settings(&admin, None).unwrap();
            if !view["running"].as_bool().unwrap() && view["result"]["scheduled_day"].is_number() {
                break view["result"].clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    stop.cancel();
    job.await.unwrap();
    drop(db);
    assert!(result["error"].is_null(), "{result}");
    let file = format!("remote/{}", result["file"].as_str().unwrap());
    assert_eq!(fs::read_dir("remote").unwrap().count(), 2);
    use sha2::{Digest, Sha256};
    let wizard = Store::open("./wizard.db".as_ref()).unwrap();
    let operator = wizard.bootstrap(PASSWORD).unwrap();
    let fingerprint = format!("{:x}", Sha256::digest(fs::read(&file).unwrap()));
    let migrate = |actor, isolated, offline| {
        wizard.migrate_backup(
            actor,
            relay_platform::store::backups::Migration {
                isolated,
                offline,
                fingerprint: fingerprint.clone(),
            },
        )
    };
    assert!(migrate(&operator, true, true).is_err());
    fs::write("isolated.sha256", &fingerprint).unwrap();
    fs::write("backup.tar.gpg", b"corrupt").unwrap();
    assert!(migrate(&operator, true, true).is_err());
    assert!(!std::path::Path::new("restored").exists());
    fs::copy(&file, "backup.tar.gpg").unwrap();
    assert!(migrate(&viewer, true, true).is_err());
    assert!(migrate(&operator, false, true).is_err());
    assert!(migrate(&operator, true, false).is_err());
    let receipt = migrate(&operator, true, true).unwrap();
    assert_eq!(receipt["counts"], json!([2, 1, 2, 0, 1, 1, 2]));
    assert!(migrate(&operator, true, true).is_err());
    fs::rename("restored", "offline").unwrap();
    let offline = Store::open("offline/controller.sqlite".as_ref()).unwrap();
    offline
        .enable_recovery_log("offline/recovery.log".as_ref())
        .unwrap();
    assert_eq!(
        offline
            .metadata("budget_allocation_paused")
            .unwrap()
            .as_deref(),
        Some("true")
    );
    assert!(download(offline).await == original);
    fs::write("isolated.sha256", format!("final:{fingerprint}")).unwrap();
    assert_eq!(
        migrate(&operator, true, false).unwrap()["report"]["budget_allocation_paused"],
        false
    );
    let db = Store::open("restored/controller.sqlite".as_ref()).unwrap();
    db.enable_recovery_log("restored/recovery.log".as_ref())
        .unwrap();
    let (_, admin) = db.login("admin", PASSWORD).unwrap();
    assert_eq!(db.login("reader", PASSWORD).unwrap().1.id, viewer.id);
    assert_eq!(db.nodes(&admin).unwrap()[0].id, node.id);
    assert_eq!(db.subscription_pool(&admin).unwrap().len(), 2);
    assert!(
        db.render_public_subscription(&chained, anywhere())
            .unwrap()
            .content
            == chain_before
    );
    assert!(
        serde_json::to_value(db.config(&admin, &node.id, None).unwrap()).unwrap()
            == serde_json::to_value(config).unwrap()
    );
    let usage = db.rule_usage(&admin).unwrap();
    assert_eq!(
        (usage[0].upload_bytes, usage[0].download_bytes),
        (137, 8675)
    );
    assert!(download(db).await == original);
}

async fn serve(store: Store) -> (SocketAddr, CancellationToken) {
    serve_state(AppState::new(store).with_trusted_proxies(vec!["127.0.0.1".parse().unwrap()])).await
}

async fn serve_state(state: AppState) -> (SocketAddr, CancellationToken) {
    let stop = CancellationToken::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = api::router(state.with_shutdown(stop.clone()));
    let shutdown = stop.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await
        .unwrap();
    });
    (address, stop)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_subscription_http_rotation_and_rate_limit_are_real() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("controller.db")).unwrap();
    store.set_kind("controller").unwrap();
    let admin = store.bootstrap(PASSWORD).unwrap();
    let (node, enrollment) = store.create_node(&admin, "default", "edge").unwrap();
    store
        .enroll(&node.id, &enrollment, &relay_platform::store::secret())
        .unwrap();
    store
        .set_config(&admin, &node.id, 0, vec![ss_rule()])
        .unwrap();
    let (direct, direct_stop) = serve_state(AppState::new(store.clone())).await;
    let (address, stop) = serve(store).await;
    let origin = format!("http://{address}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let login: Value = client
        .post(format!("{origin}/api/v1/auth/login"))
        .json(&json!({"username": "admin", "password": PASSWORD}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let session = login["token"].as_str().unwrap().to_owned();
    let token_response: Value = client
        .post(format!("{origin}/api/v1/api-tokens"))
        .bearer_auth(&session)
        .json(&json!({"name": "sub-read", "scopes": ["read"], "expires_in_days": 1}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let read_token = token_response["token"].as_str().unwrap().to_owned();
    assert_eq!(
        client
            .get(format!("{origin}/api/v1/subscriptions"))
            .bearer_auth(&read_token)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .post(format!("{origin}/api/v1/subscriptions"))
            .bearer_auth(&read_token)
            .json(&json!({"name": "nope", "format": "v2ray"}))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let created: Value = client
        .post(format!("{origin}/api/v1/subscriptions"))
        .bearer_auth(&session)
        .json(&json!({
            "name": "phone",
            "format": "clash",
            "template": {"name_prefix": "My "},
            "expires_in_days": 30,
            "note": "  Alice · 年付  "
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = created["token"].as_str().unwrap().to_owned();
    let id = created["subscription"]["id"].as_str().unwrap().to_owned();
    // The new link comes back whole, on the address the panel was reached
    // at, with Shadowrocket's form of it for the QR code.
    let shadowrocket = |url: &str, name: &str| {
        use base64::Engine as _;
        format!(
            "sub://{}#{name}",
            base64::engine::general_purpose::STANDARD.encode(url)
        )
    };
    let url = format!("{origin}/sub/{token}");
    assert_eq!(created["url"], url.as_str());
    assert_eq!(created["shadowrocket_url"], shadowrocket(&url, "phone"));
    assert!(created["qr_svg"].as_str().unwrap().contains("<svg"));
    assert_eq!(created["subscription"]["note"], "Alice · 年付");
    let response = client
        .get(format!("{origin}/sub/{token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["content-type"],
        "text/yaml; charset=utf-8"
    );
    // Clash Verge names the profile after the subscription.
    assert_eq!(
        response.headers()["content-disposition"],
        "attachment; filename*=UTF-8''phone"
    );
    assert_eq!(response.headers()["profile-update-interval"], "24");
    let body = response.text().await.unwrap();
    let yaml: serde_yaml::Value = serde_yaml::from_str(&body).unwrap();
    assert_eq!(yaml["proxies"][0]["server"], "edge.example.com");
    assert!(yaml.get("dns").is_none());
    // Clients known to run mihomo get DNS settings and, just before the
    // mainland address rule, far more mainland sites by name: from the
    // geosite.dat Clash Verge, FlClash and Clash Meta for Android ship, or
    // listed in the profile for the others. Shadowrocket, which reads the
    // format too, gets it as before.
    let fetch = |agent: &'static str| {
        let request = client
            .get(format!("{origin}/sub/{token}"))
            .header("user-agent", agent);
        async move { request.send().await.unwrap().text().await.unwrap() }
    };
    let rules = |profile: &serde_yaml::Value| -> Vec<String> {
        let rules = profile["rules"].as_sequence().unwrap().iter();
        rules
            .map(|rule| rule.as_str().unwrap().to_owned())
            .collect()
    };
    let before = rules(&yaml);
    let address_rule = before.iter().position(|rule| rule == "GEOIP,CN,国内服务");
    let address_rule = address_rule.unwrap();
    // The rest of the profile stays as it was.
    let others = |profile: &serde_yaml::Value| {
        let mut profile = profile.clone();
        let mapping = profile.as_mapping_mut().unwrap();
        mapping.remove("rules");
        mapping.remove("dns");
        profile
    };
    let verge = fetch("clash-verge/v2.5.10").await;
    for agent in [
        "FlClash/v0.9.5 clash-verge Platform/android",
        "ClashMetaForAndroid/2.11.37.Meta",
    ] {
        assert_eq!(fetch(agent).await, verge, "{agent}");
    }
    let verge_yaml: serde_yaml::Value = serde_yaml::from_str(&verge).unwrap();
    let mut expected = before.clone();
    expected.insert(address_rule, "GEOSITE,cn,国内服务".into());
    assert_eq!(rules(&verge_yaml), expected);
    assert_eq!(others(&verge_yaml), others(&yaml));
    let dns = &verge_yaml["dns"];
    assert_eq!(dns["direct-nameserver"][0], "https://223.5.5.5/dns-query");
    assert_eq!(dns["nameserver"][0], "https://1.1.1.1/dns-query#节点选择");
    assert_eq!(
        dns["nameserver-policy"]["geosite:cn"][0],
        "https://223.5.5.5/dns-query"
    );
    // mihomo itself, and Clash Verge releases that may lack geosite.dat.
    for agent in ["clash.meta/v1.19.34", "clash-verge/v2.0.1"] {
        let listed: serde_yaml::Value = serde_yaml::from_str(&fetch(agent).await).unwrap();
        let listed_rules = rules(&listed);
        let added = listed_rules.len() - before.len();
        assert!(added > 5000, "{agent}: {added}");
        assert_eq!(listed_rules[..address_rule], before[..address_rule]);
        assert_eq!(listed_rules[address_rule + added..], before[address_rule..]);
        let list = &listed_rules[address_rule..address_rule + added];
        assert!(
            list.iter()
                .all(|rule| rule.starts_with("DOMAIN-SUFFIX,") && rule.ends_with(",国内服务"))
        );
        assert!(list.contains(&"DOMAIN-SUFFIX,eastmoney.com,国内服务".to_owned()));
        assert_eq!(others(&listed), others(&yaml));
        assert_eq!(listed["dns"]["nameserver"], dns["nameserver"]);
        assert!(listed["dns"].get("nameserver-policy").is_none());
    }
    assert_eq!(
        fetch("Shadowrocket/2070 CFNetwork/1568.100.1 Darwin/24.0.0 iPhone14,2").await,
        body
    );

    let preview: Value = client
        .get(format!("{origin}/api/v1/subscriptions/{id}/preview"))
        .bearer_auth(&session)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(preview["entries"][0]["name"], "My edge · Tokyo");
    // The preview shows what Clash Verge gets.
    assert_eq!(preview["content"], verge.as_str());

    // Surge updates a profile from the URL in its first line: the address the
    // client used, as the HTTPS reverse proxy forwards it.
    let surge: Value = client
        .post(format!("{origin}/api/v1/subscriptions"))
        .bearer_auth(&session)
        .json(&json!({"name": "mac", "format": "surge"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let surge_token = surge["token"].as_str().unwrap();
    let direct_profile = client
        .get(format!("http://{direct}/sub/{surge_token}"))
        .header("x-forwarded-proto", "https")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(direct_profile.starts_with(&format!("#!MANAGED-CONFIG http://{direct}/sub/")));
    direct_stop.cancel();
    let fetch = |host: &str, proto: Option<&str>| {
        let mut request = client
            .get(format!("{origin}/sub/{surge_token}"))
            .header("host", host);
        if let Some(proto) = proto {
            request = request.header("x-forwarded-proto", proto);
        }
        async move { request.send().await.unwrap().text().await.unwrap() }
    };
    let profile = fetch("panel.example.com", Some("https")).await;
    assert!(
        profile.starts_with(&format!(
            "#!MANAGED-CONFIG https://panel.example.com/sub/{surge_token} interval=86400 strict=false\n[General]\n"
        )),
        "{profile}"
    );
    assert!(
        profile.ends_with("FINAL,节点选择,dns-failed\n"),
        "{profile}"
    );
    assert!(
        fetch(&address.to_string(), None)
            .await
            .starts_with(&format!(
                "#!MANAGED-CONFIG http://{address}/sub/{surge_token} "
            ))
    );
    assert!(
        fetch("panel.example.com\"x", Some("https"))
            .await
            .starts_with("[General]\n"),
        "a host that cannot be written into the line leaves the profile unmanaged"
    );

    // A domain kept for subscriptions replaces that address in new links.
    let link_base = |body: Value, bearer: &str| {
        client
            .put(format!("{origin}/api/v1/subscriptions/settings"))
            .bearer_auth(bearer)
            .json(&body)
            .send()
    };
    assert_eq!(
        link_base(json!({"link_base": "https://sub.example.com"}), &read_token)
            .await
            .unwrap()
            .status(),
        403
    );
    for invalid in [
        "sub.example.com",
        "https://sub.example.com/sub",
        "ftp://sub.example.com",
    ] {
        assert_eq!(
            link_base(json!({ "link_base": invalid }), &session)
                .await
                .unwrap()
                .status(),
            400,
            "{invalid}"
        );
    }
    let saved: Value = link_base(json!({"link_base": "HTTPS://Sub.Example.com/"}), &session)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(saved["link_base"], "https://sub.example.com");
    let read: Value = client
        .get(format!("{origin}/api/v1/subscriptions/settings"))
        .bearer_auth(&read_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(read["link_base"], "https://sub.example.com");
    // The owner's own proxies go into the pool once, as a pasted list...
    let pool: Value = client
        .post(format!("{origin}/api/v1/subscriptions/pool"))
        .bearer_auth(&session)
        .json(&json!({"nodes": [
            {"name": "HK SS", "type": "shadowsocks", "server": "hk.example.net", "port": 8388,
             "method": "aes-256-gcm", "password": "ss-pass"},
            {"name": "US home", "type": "socks5", "server": "198.51.100.20", "port": 1080}]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (front, exit) = (pool[0]["id"].clone(), pool[1]["id"].clone());
    // ...and a subscription picks them, fetched through that domain. It
    // shows nothing of the panel in any format or header: not the relay
    // node the owner also has, not the panel's address, not the product.
    let own = json!({"relay_entries": false, "pool": [
        {"id": exit, "via": {"proxy": front}}, {"id": front, "via": "direct"}]});
    let fetch_own = |token: String| {
        client
            .get(format!("{origin}/sub/{token}"))
            .header("host", "sub.example.com")
            .header("x-forwarded-proto", "https")
            .send()
    };
    let mut clash_token = String::new();
    for format in ["clash", "sing_box", "surge", "v2ray", "shadowrocket"] {
        let created: Value = client
            .post(format!("{origin}/api/v1/subscriptions"))
            .bearer_auth(&session)
            .json(&json!({"name": "张三 iPhone", "format": format, "template": own}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let token = created["token"].as_str().unwrap().to_owned();
        if format == "clash" {
            clash_token = token.clone();
        }
        let response = fetch_own(token).await.unwrap();
        assert_eq!(response.status(), 200, "{format}");
        let headers = format!("{:?}", response.headers()).to_lowercase();
        let mut body = response.text().await.unwrap();
        if format == "v2ray" {
            use base64::Engine as _;
            body = String::from_utf8(
                base64::engine::general_purpose::STANDARD
                    .decode(&body)
                    .unwrap(),
            )
            .unwrap();
        }
        assert!(body.contains("hk.example.net"), "{format}: {body}");
        for trace in ["edge.example.com", "Tokyo", "Relay", &address.to_string()] {
            assert!(!body.contains(trace), "{format} shows {trace}: {body}");
        }
        for trace in ["edge.example.com", "relay", &address.to_string()] {
            assert!(
                !headers.contains(trace),
                "{format} shows {trace}: {headers}"
            );
        }
    }
    // The pool says where each proxy is used. One in use is deleted only
    // when confirmed, and a change to it reaches every link that picks it.
    let listed: Value = client
        .get(format!("{origin}/api/v1/subscriptions/pool"))
        .bearer_auth(&session)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed[0]["used_by"].as_array().unwrap().len(), 5);
    assert_eq!(listed[0]["used_by"][0]["riders"], json!(["US home"]));
    let front_url = format!(
        "{origin}/api/v1/subscriptions/pool/{}",
        front.as_str().unwrap()
    );
    let refused = client
        .delete(&front_url)
        .bearer_auth(&session)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 409);
    let moved = client
        .put(&front_url)
        .bearer_auth(&session)
        .json(
            &json!({"name": "HK SS", "type": "shadowsocks", "server": "hk2.example.net",
                      "port": 8388, "method": "aes-256-gcm", "password": "ss-pass"}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(moved.status(), 200);
    let profile = fetch_own(clash_token).await.unwrap().text().await.unwrap();
    assert!(profile.contains("server: hk2.example.net"), "{profile}");

    let rotated: Value = client
        .post(format!("{origin}/api/v1/subscriptions/{id}/rotate"))
        .bearer_auth(&session)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let fresh = rotated["token"].as_str().unwrap().to_owned();
    assert_ne!(fresh, token);
    let url = format!("https://sub.example.com/sub/{fresh}");
    assert_eq!(rotated["url"], url.as_str());
    assert_eq!(rotated["shadowrocket_url"], shadowrocket(&url, "phone"));
    let cleared: Value = link_base(json!({"link_base": null}), &session)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cleared["link_base"], Value::Null);
    assert_eq!(
        client
            .get(format!("{origin}/sub/{token}"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        client
            .get(format!("{origin}/sub/{fresh}"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // The per-token bucket allows 60 requests in a minute and then 429.
    let mut limited = false;
    for _ in 0..62 {
        let status = client
            .get(format!("{origin}/sub/{fresh}"))
            .send()
            .await
            .unwrap()
            .status();
        if status == 429 {
            limited = true;
            break;
        }
    }
    assert!(limited, "subscription polling was never rate limited");
    stop.cancel();
    tokio::time::sleep(Duration::from_millis(50)).await;
}

const GIB: u64 = 1 << 30;

fn controller() -> (tempfile::TempDir, Store, Actor) {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::open(&temp.path().join("controller.db")).unwrap();
    store.set_kind("controller").unwrap();
    let admin = store.bootstrap(PASSWORD).unwrap();
    (temp, store, admin)
}
fn publish(store: &Store, admin: &Actor, rules: Vec<Rule>) -> String {
    let (node, enrollment) = store.create_node(admin, "default", "edge").unwrap();
    store
        .enroll(&node.id, &enrollment, &relay_platform::store::secret())
        .unwrap();
    store.set_config(admin, &node.id, 0, rules).unwrap();
    node.id
}
fn refusal(error: anyhow::Error) -> (u16, String) {
    let rejection = error.downcast_ref::<Rejection>().unwrap();
    (rejection.status, rejection.message.clone())
}
fn v2ray_lines(content: &str) -> String {
    String::from_utf8(
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, content).unwrap(),
    )
    .unwrap()
}

#[test]
fn editing_keeps_the_token_and_changes_what_clients_receive() {
    use subscription::{Format, Settings, Template};
    let (_temp, store, admin) = controller();
    publish(&store, &admin, vec![ss_rule()]);
    let carol = store
        .create_user(&admin, "default", "carol", PASSWORD, Role::Viewer)
        .unwrap();
    let tenant_admin = store
        .create_user(
            &admin,
            "default",
            "tenant-admin",
            PASSWORD,
            Role::TenantAdmin,
        )
        .unwrap();
    let other_tenant = store.create_tenant(&admin, "other").unwrap();
    let outsider = store
        .create_user(
            &admin,
            &other_tenant,
            "outsider",
            PASSWORD,
            Role::TenantAdmin,
        )
        .unwrap();

    let (view, token) = store
        .create_subscription(&admin, None, settings("phone", Format::V2ray), 30)
        .unwrap();
    let before = store
        .render_public_subscription(&token, anywhere())
        .unwrap();
    assert!(v2ray_lines(&before.content).contains("#edge%20%C2%B7%20Tokyo"));

    let edited = store
        .update_subscription(
            &admin,
            &view.id,
            Settings::new(
                "phone (edited)",
                Format::Clash,
                Template {
                    name_prefix: "Edited ".into(),
                    ..Default::default()
                },
            ),
            None,
        )
        .unwrap();
    assert_eq!(edited.id, view.id);
    assert_eq!(edited.name, "phone (edited)");
    assert_eq!(edited.created_at_ms, view.created_at_ms);
    assert_eq!(
        edited.expires_at_ms, view.expires_at_ms,
        "None keeps the expiry"
    );
    // The same token now serves the edited settings.
    let after = store
        .render_public_subscription(&token, anywhere())
        .unwrap();
    assert_eq!(after.content_type, "text/yaml; charset=utf-8");
    let yaml: serde_yaml::Value = serde_yaml::from_str(&after.content).unwrap();
    assert_eq!(yaml["proxies"][0]["name"], "Edited edge · Tokyo");
    assert_eq!(store.subscriptions(&admin).unwrap().len(), 1);

    let renewed = store
        .update_subscription(&admin, &view.id, settings("phone", Format::Clash), Some(2))
        .unwrap();
    let expiry = renewed.expires_at_ms.unwrap();
    assert!(expiry > now_ms() + 2 * 86_400_000 - 60_000 && expiry <= now_ms() + 2 * 86_400_000);

    // Invalid settings are the caller's to fix, and change nothing.
    let invalid: subscription::Template = serde_json::from_value(json!({"upstreams": [
        {"name": "Home", "type": "socks5", "server": "home.example.net", "port": 0}
    ]}))
    .unwrap();
    let too_many = Settings {
        allow_sources: (0..=subscription::MAX_ALLOW_SOURCES)
            .map(|n| format!("10.0.{n}.0/24").parse().unwrap())
            .collect(),
        ..settings("x", Format::Clash)
    };
    for (bad, days) in [
        (settings(" padded", Format::Clash), None),
        (settings("x", Format::Clash), Some(0)),
        (Settings::new("x", Format::Clash, invalid), None),
        (too_many, None),
    ] {
        assert_eq!(
            rejection(
                store
                    .update_subscription(&admin, &view.id, bad, days)
                    .unwrap_err()
            ),
            400
        );
    }
    assert_eq!(store.subscription(&admin, &view.id).unwrap().name, "phone");

    // The rules that govern creating a link for its owner govern editing it.
    for actor in [&tenant_admin, &carol, &outsider] {
        assert_eq!(
            rejection(
                store
                    .update_subscription(actor, &view.id, settings("taken", Format::V2ray), None)
                    .unwrap_err()
            ),
            403
        );
    }
    let (carols, _) = store
        .create_subscription(
            &admin,
            Some(&carol.id),
            settings("carol", Format::V2ray),
            30,
        )
        .unwrap();
    assert_eq!(
        rejection(
            store
                .update_subscription(&carol, &carols.id, settings("mine", Format::V2ray), None)
                .unwrap_err()
        ),
        403,
        "read-only accounts cannot create links, so they cannot edit them"
    );
    let managed = store
        .update_subscription(
            &tenant_admin,
            &carols.id,
            settings("carol 2", Format::V2ray),
            None,
        )
        .unwrap();
    assert_eq!(managed.owner_id, carol.id);
    assert_eq!(store.subscription(&admin, &view.id).unwrap().name, "phone");
}

#[test]
fn pool_proxies_are_picked_by_reference_and_deleted_only_when_confirmed() {
    use subscription::{Format, PoolPick, Settings, Template, Upstream, Via};
    let (_temp, store, admin) = controller();
    let carol = store
        .create_user(&admin, "default", "carol", PASSWORD, Role::Viewer)
        .unwrap();
    let tenant_admin = store
        .create_user(
            &admin,
            "default",
            "tenant-admin",
            PASSWORD,
            Role::TenantAdmin,
        )
        .unwrap();
    let proxies: Vec<Upstream> = serde_json::from_value(json!([
        {"name": "HK SS", "type": "shadowsocks", "server": "hk.example.net", "port": 8388,
         "method": "aes-256-gcm", "password": "ss-pass"},
        {"name": "US home", "type": "socks5", "server": "198.51.100.20", "port": 1080,
         "username": "user", "password": "socks-pass"},
    ]))
    .unwrap();
    // Read-only accounts keep no pool, and a pasted list goes in whole or not at all.
    assert_eq!(
        rejection(
            store
                .add_pool_nodes(&carol, proxies.clone(), &[])
                .unwrap_err()
        ),
        403
    );
    let mut twice = proxies.clone();
    twice.push(proxies[0].clone());
    assert_eq!(
        rejection(store.add_pool_nodes(&admin, twice, &[]).unwrap_err()),
        400
    );
    assert!(store.subscription_pool(&admin).unwrap().is_empty());
    let added = store.add_pool_nodes(&admin, proxies, &[]).unwrap();
    let (front, exit) = (added[0].id.clone(), added[1].id.clone());
    // How clients reach a proxy is each subscription's choice, not the pool's.
    let mut riding = added[1].upstream.clone();
    riding.via = Via::Direct;
    assert_eq!(
        rejection(
            store
                .update_pool_node(&admin, &exit, riding, None)
                .unwrap_err()
        ),
        400
    );

    let picks = |exit_via: Via| Template {
        pool: vec![
            PoolPick {
                id: exit.clone(),
                via: exit_via,
            },
            PoolPick {
                id: front.clone(),
                via: Via::Direct,
            },
        ],
        relay_entries: false,
        ..Default::default()
    };
    let chained = picks(Via::Proxy(front.clone()));
    let (view, token) = store
        .create_subscription(
            &admin,
            Some(&carol.id),
            Settings::new("carol", Format::Clash, chained.clone()),
            30,
        )
        .unwrap();
    let clash = |token: &str| -> serde_yaml::Value {
        let rendered = store.render_public_subscription(token, anywhere()).unwrap();
        serde_yaml::from_str(&rendered.content).unwrap()
    };
    let proxy = |yaml: &serde_yaml::Value, name: &str| {
        yaml["proxies"]
            .as_sequence()
            .unwrap()
            .iter()
            .find(|p| p["name"] == name)
            .cloned()
            .unwrap()
    };
    let yaml = clash(&token);
    assert_eq!(proxy(&yaml, "US home")["dialer-proxy"], "HK SS");
    assert_eq!(
        yaml["proxy-groups"][0]["proxies"][0], "US home",
        "the chain is the default"
    );

    // A change in the pool reaches the subscription on its next fetch.
    let mut moved = added[0].upstream.clone();
    moved.name = "HK SS 2".into();
    moved.server = "hk2.example.net".into();
    let updated = store.update_pool_node(&admin, &front, moved, None).unwrap();
    assert_eq!(updated.used_by.len(), 1);
    assert_eq!(updated.used_by[0].name, "carol");
    assert_eq!(updated.used_by[0].riders, ["US home"]);
    let yaml = clash(&token);
    assert_eq!(proxy(&yaml, "US home")["dialer-proxy"], "HK SS 2");
    assert_eq!(proxy(&yaml, "HK SS 2")["server"], "hk2.example.net");

    // Picks are checked against the pool: an unknown proxy, a front the
    // subscription does not pick, and a loop.
    let unknown = Template {
        pool: vec![PoolPick {
            id: "nowhere".into(),
            via: Via::Direct,
        }],
        ..Default::default()
    };
    let lone = Template {
        pool: vec![chained.pool[0].clone()],
        ..Default::default()
    };
    let mut looped = chained.clone();
    looped.pool[1].via = Via::Proxy(exit.clone());
    for bad in [unknown, lone, looped] {
        assert_eq!(
            rejection(
                store
                    .update_subscription(
                        &admin,
                        &view.id,
                        Settings::new("x", Format::Clash, bad),
                        None
                    )
                    .unwrap_err()
            ),
            400
        );
    }

    // A tenant administrator neither sees nor picks the system
    // administrator's proxies, but can still edit carol's link that has them.
    assert!(store.subscription_pool(&tenant_admin).unwrap().is_empty());
    assert_eq!(
        rejection(
            store
                .create_subscription(
                    &tenant_admin,
                    Some(&carol.id),
                    Settings::new("tablet", Format::Clash, picks(Via::Direct)),
                    30
                )
                .unwrap_err()
        ),
        400
    );
    assert_eq!(
        rejection(
            store
                .delete_pool_node(&tenant_admin, &front, true)
                .unwrap_err()
        ),
        404
    );
    store
        .update_subscription(
            &tenant_admin,
            &view.id,
            Settings::new("carol 2", Format::Clash, chained.clone()),
            None,
        )
        .unwrap();

    // Deleting a proxy in use takes a confirmation. The exit that rode it
    // then waits for a new choice instead of being dialed directly.
    let (status, message) = refusal(store.delete_pool_node(&admin, &front, false).unwrap_err());
    assert_eq!(status, 409);
    assert!(message.contains("“carol 2”"), "{message}");
    store.delete_pool_node(&admin, &front, true).unwrap();
    let left = store.subscription(&admin, &view.id).unwrap().template;
    assert_eq!(left.pool, [chained.pool[0].clone()]);
    let preview = store.render_subscription(&admin, &view.id).unwrap();
    assert!(preview.entries.is_empty());
    assert!(
        preview.skipped[0].reason.contains("choose again"),
        "{:?}",
        preview.skipped
    );
    assert_eq!(
        rejection(
            store
                .render_public_subscription(&token, anywhere())
                .unwrap_err()
        ),
        409
    );
    assert_eq!(
        rejection(
            store
                .update_subscription(
                    &admin,
                    &view.id,
                    Settings::new("carol 2", Format::Clash, left),
                    None
                )
                .unwrap_err()
        ),
        400,
        "saving asks for that choice"
    );
    let pool = store.subscription_pool(&admin).unwrap();
    assert_eq!(pool.len(), 1);
    assert_eq!(pool[0].used_by[0].id, view.id);

    // An account that keeps pool proxies is deleted after them.
    let mine = store
        .add_pool_nodes(&tenant_admin, vec![added[1].upstream.clone()], &[])
        .unwrap();
    assert_eq!(
        rejection(store.delete_user(&admin, &tenant_admin.id).unwrap_err()),
        409
    );
    store
        .delete_pool_node(&tenant_admin, &mine[0].id, false)
        .unwrap();
    store.delete_user(&admin, &tenant_admin.id).unwrap();
}

#[test]
fn categories_sort_links_and_pool_proxies_but_never_reach_clients() {
    use subscription::{Format, PoolPick, Settings, Template, Upstream, Via};
    let (_temp, store, admin) = controller();
    let carol = store
        .create_user(&admin, "default", "carol", PASSWORD, Role::Viewer)
        .unwrap();
    let tenant_admin = store
        .create_user(
            &admin,
            "default",
            "tenant-admin",
            PASSWORD,
            Role::TenantAdmin,
        )
        .unwrap();
    let other_tenant = store.create_tenant(&admin, "other").unwrap();
    let outsider = store
        .create_user(
            &admin,
            &other_tenant,
            "outsider",
            PASSWORD,
            Role::TenantAdmin,
        )
        .unwrap();
    let proxies: Vec<Upstream> = serde_json::from_value(json!([
        {"name": "HK SS", "type": "shadowsocks", "server": "hk.example.net", "port": 8388,
         "method": "aes-256-gcm", "password": "ss-pass"},
        {"name": "US home", "type": "socks5", "server": "198.51.100.20", "port": 1080,
         "username": "user", "password": "socks-pass"},
    ]))
    .unwrap();
    let strings = |values: &[&str]| values.iter().map(|v| v.to_string()).collect::<Vec<_>>();
    // Every added proxy gets the categories, trimmed and named once.
    let added = store
        .add_pool_nodes(
            &admin,
            proxies,
            &strings(&[" 香港线路 ", "客户甲", "香港线路"]),
        )
        .unwrap();
    assert_eq!(added[1].categories, ["香港线路", "客户甲"]);
    let (front, exit) = (added[0].id.clone(), added[1].id.clone());
    let template = Template {
        pool: vec![
            PoolPick {
                id: exit.clone(),
                via: Via::Proxy(front.clone()),
            },
            PoolPick {
                id: front.clone(),
                via: Via::Direct,
            },
        ],
        relay_entries: false,
        ..Default::default()
    };
    let mut links = vec![];
    for format in [
        Format::SingBox,
        Format::V2ray,
        Format::Clash,
        Format::Surge,
        Format::Shadowrocket,
    ] {
        let (view, token) = store
            .create_subscription(
                &admin,
                Some(&carol.id),
                Settings {
                    note: Some("备注甲乙".into()),
                    categories: Some(strings(&["年付客户"])),
                    ..Settings::new("carol", format, template.clone())
                },
                30,
            )
            .unwrap();
        assert_eq!(view.categories, ["年付客户"]);
        links.push((view.id, token));
    }
    let ids: Vec<String> = links.iter().map(|(id, _)| id.clone()).collect();
    // Categories and notes are for whoever manages the links: no format
    // carries them, and records keep the shape older versions read.
    for (id, token) in &links {
        let rendered = store.render_public_subscription(token, anywhere()).unwrap();
        let served = format!(
            "{}{}",
            rendered.content,
            serde_json::to_string(&rendered).unwrap()
        );
        assert!(!rendered.entries.is_empty());
        for private in ["年付客户", "备注甲乙", "香港线路", "客户甲"] {
            assert!(!served.contains(private), "{private} in {served}");
        }
        let record: Value = serde_json::from_str(
            &store
                .metadata(&format!("subscription:{id}"))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(record.get("categories").is_none(), "{record}");
    }
    let stored: Value = serde_json::from_str(
        &store
            .metadata(&format!("subscription_pool:{exit}"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(stored.get("categories").is_none(), "{stored}");

    // An edit without categories keeps them; an empty list clears them.
    let edit = |categories: Option<Vec<String>>| {
        store.update_subscription(
            &admin,
            &ids[4],
            Settings {
                categories,
                ..Settings::new("carol", Format::Shadowrocket, template.clone())
            },
            None,
        )
    };
    assert_eq!(edit(None).unwrap().categories, ["年付客户"]);
    assert!(edit(Some(vec![])).unwrap().categories.is_empty());
    let key = |kind: &str, id: &str| format!("subscription_category:{kind}:{id}");
    assert!(
        store
            .metadata(&key("subscription", &ids[4]))
            .unwrap()
            .is_none()
    );

    // A batch takes categories off, then puts the new ones on, for every
    // item it names or for none.
    store
        .categorize(
            &admin,
            &ids[..2],
            std::slice::from_ref(&exit),
            &strings(&["续费"]),
            &strings(&["年付客户", "客户甲"]),
        )
        .unwrap();
    let subscription_categories = |actor: &Actor| -> Vec<(String, Vec<String>)> {
        store
            .subscriptions(actor)
            .unwrap()
            .into_iter()
            .map(|view| (view.id, view.categories))
            .collect()
    };
    let pool_categories = |actor: &Actor| -> Vec<(String, Vec<String>)> {
        store
            .subscription_pool(actor)
            .unwrap()
            .into_iter()
            .map(|view| (view.id, view.categories))
            .collect()
    };
    let after_batch = subscription_categories(&admin);
    let of = |id: &str| {
        after_batch
            .iter()
            .find(|(seen, _)| seen == id)
            .unwrap()
            .1
            .clone()
    };
    assert_eq!(of(&ids[0]), ["续费"]);
    assert_eq!(of(&ids[1]), ["续费"]);
    assert_eq!(of(&ids[2]), ["年付客户"], "an item not named is left alone");
    let pool_after = pool_categories(&admin);
    assert_eq!(
        pool_after,
        [
            (front.clone(), strings(&["香港线路", "客户甲"])),
            (exit.clone(), strings(&["香港线路", "续费"]))
        ]
    );
    // Refused batches change nothing: a read-only owner, a tenant
    // administrator naming a system administrator's proxy beside a link
    // they may manage, an administrator of another tenant, too many
    // categories, a name with a separator, and an id that does not exist.
    let refused = [
        (
            carol.id.as_str(),
            ids[2].as_str(),
            None,
            strings(&["新"]),
            403,
        ),
        (
            tenant_admin.id.as_str(),
            ids[2].as_str(),
            Some(front.as_str()),
            strings(&["新"]),
            404,
        ),
        (
            outsider.id.as_str(),
            ids[2].as_str(),
            None,
            strings(&["新"]),
            403,
        ),
        (
            admin.id.as_str(),
            ids[2].as_str(),
            None,
            strings(&["1", "2", "3", "4", "5", "6", "7", "8"]),
            400,
        ),
        (
            admin.id.as_str(),
            ids[2].as_str(),
            None,
            strings(&["香港,日本"]),
            400,
        ),
        (admin.id.as_str(), "nowhere", None, strings(&["新"]), 404),
    ];
    let actors = [&admin, &carol, &tenant_admin, &outsider];
    for (actor, subscription, proxy, add, expected) in refused {
        let actor = actors.iter().find(|a| a.id == actor).unwrap();
        let pool: Vec<String> = proxy.into_iter().map(str::to_owned).collect();
        assert_eq!(
            rejection(
                store
                    .categorize(actor, &[subscription.to_owned()], &pool, &add, &[])
                    .unwrap_err()
            ),
            expected,
            "{add:?}"
        );
        assert_eq!(subscription_categories(&admin), after_batch);
        assert_eq!(pool_categories(&admin), pool_after);
    }
    // Others see the categories of what they can see and nothing else.
    assert!(pool_categories(&tenant_admin).is_empty());
    assert_eq!(subscription_categories(&tenant_admin), after_batch);
    assert!(subscription_categories(&outsider).is_empty());
    store
        .categorize(&tenant_admin, &ids[2..3], &[], &strings(&["租户"]), &[])
        .unwrap();
    assert_eq!(
        store.subscription(&admin, &ids[2]).unwrap().categories,
        ["年付客户", "租户"]
    );

    // Deleting an item deletes its categories.
    store.delete_subscription(&admin, &ids[0]).unwrap();
    assert!(
        store
            .metadata(&key("subscription", &ids[0]))
            .unwrap()
            .is_none()
    );
    store.delete_pool_node(&admin, &exit, true).unwrap();
    assert!(store.metadata(&key("pool", &exit)).unwrap().is_none());
    assert!(store.metadata(&key("pool", &front)).unwrap().is_some());
}

#[test]
fn routing_templates_are_picked_defaulted_and_deleted_only_when_confirmed() {
    use subscription::{
        Format, Settings, Template,
        routing::{self, Category, CustomRule, Match, Routing, Target},
    };
    let (temp, store, admin) = controller();
    publish(&store, &admin, vec![ss_rule()]);
    let carol = store
        .create_user(&admin, "default", "carol", PASSWORD, Role::Viewer)
        .unwrap();
    let dave = store
        .create_user(&admin, "default", "dave", PASSWORD, Role::TenantAdmin)
        .unwrap();
    let other_tenant = store.create_tenant(&admin, "other").unwrap();
    let outsider = store
        .create_user(
            &admin,
            &other_tenant,
            "outsider",
            PASSWORD,
            Role::TenantAdmin,
        )
        .unwrap();
    // The profile a link serves now.
    let profile = |token: &str| -> serde_yaml::Value {
        let served = store.render_public_subscription(token, anywhere()).unwrap();
        serde_yaml::from_str(&served.content).unwrap()
    };
    let has = |profile: &serde_yaml::Value, line: &str| {
        profile["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .any(|rule| rule.as_str() == Some(line))
    };
    let with = |name: &str, routing: &str| Settings {
        routing: Some(routing.into()),
        ..settings(name, Format::Clash)
    };
    let youtube = "DOMAIN-SUFFIX,youtube.com,YouTube";
    let china = "GEOIP,CN,国内服务";

    // Without a pick a link follows its owner's default: the balanced
    // built-in until they set another.
    let (plain, plain_token) = store
        .create_subscription(&admin, None, settings("plain", Format::Clash), 30)
        .unwrap();
    assert_eq!(plain.routing, None);
    assert_eq!(
        store.routing_catalog(&admin).unwrap().default,
        routing::BALANCED
    );
    let served = profile(&plain_token);
    assert!(has(&served, youtube) && has(&served, china));

    // A user's own template, stored as clients read it.
    let custom = Routing {
        categories: [
            (Category::Private, Target::Direct),
            (Category::Ai, Target::Proxy("edge · Tokyo".into())),
        ]
        .into(),
        rules: vec![CustomRule {
            kind: Match::Domain,
            value: " *.Example.COM ".into(),
            target: Target::Direct,
        }],
    };
    assert_eq!(
        rejection(
            store
                .create_routing_template(&carol, "mine", custom.clone())
                .unwrap_err()
        ),
        403
    );
    let mine = store
        .create_routing_template(&admin, "仅 AI", custom.clone())
        .unwrap();
    assert_eq!(mine.routing.rules[0].value, "example.com");
    assert_eq!(
        rejection(
            store
                .create_routing_template(&admin, "仅 AI", Routing::default())
                .unwrap_err()
        ),
        400,
        "one owner's names are unique"
    );

    // A new default changes every link without a pick on its next fetch.
    store.set_default_routing(&admin, &mine.id).unwrap();
    let served = profile(&plain_token);
    assert!(has(&served, "DOMAIN-SUFFIX,example.com,DIRECT"));
    assert!(has(&served, "DOMAIN-SUFFIX,chatgpt.com,AI"));
    assert!(!has(&served, youtube) && !has(&served, china));
    let ai = served["proxy-groups"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|group| group["name"] == "AI")
        .unwrap();
    assert_eq!(ai["proxies"][0], "edge · Tokyo");

    // A pick wins over the default. Another tenant's template is neither
    // listed nor pickable.
    let (_, picked_token) = store
        .create_subscription(&admin, None, with("picked", routing::MINIMAL), 30)
        .unwrap();
    let served = profile(&picked_token);
    assert!(!has(&served, youtube) && has(&served, china));
    assert!(
        store
            .routing_catalog(&outsider)
            .unwrap()
            .templates
            .iter()
            .all(|template| template.id != mine.id)
    );
    assert_eq!(
        rejection(
            store
                .create_subscription(&outsider, None, with("x", &mine.id), 30)
                .unwrap_err()
        ),
        400
    );

    // Links that sent everything to the proxy before templates route with
    // 全部走代理, and `all_proxy` stays true exactly while it is picked, so
    // an older version still routes them the same way.
    let everything = Template {
        all_proxy: true,
        ..Default::default()
    };
    let (legacy, legacy_token) = store
        .create_subscription(
            &admin,
            None,
            Settings::new("legacy", Format::Clash, everything.clone()),
            30,
        )
        .unwrap();
    assert_eq!(legacy.routing.as_deref(), Some(routing::ALL_PROXY));
    assert!(legacy.template.all_proxy);
    // As written before templates: the flag without a pick.
    rusqlite::Connection::open(temp.path().join("controller.db"))
        .unwrap()
        .execute(
            "UPDATE metadata SET value=json_remove(value,'$.routing') WHERE key=?1",
            [format!("subscription:{}", legacy.id)],
        )
        .unwrap();
    assert_eq!(
        store.subscription(&admin, &legacy.id).unwrap().routing,
        None
    );
    let served = profile(&legacy_token);
    assert!(!has(&served, china) && !has(&served, "DOMAIN-SUFFIX,chatgpt.com,AI"));
    let catalog = store.routing_catalog(&admin).unwrap();
    let users = |id: &str| -> Vec<String> {
        let template = catalog.templates.iter().find(|t| t.id == id).unwrap();
        template.used_by.iter().map(|u| u.name.clone()).collect()
    };
    assert_eq!(users(routing::ALL_PROXY), ["legacy"]);
    assert_eq!(users(routing::MINIMAL), ["picked"]);
    assert_eq!(users(&mine.id), ["plain"]);
    let edited = store
        .update_subscription(
            &admin,
            &legacy.id,
            Settings {
                routing: Some(routing::BALANCED.into()),
                ..Settings::new("legacy", Format::Clash, everything)
            },
            None,
        )
        .unwrap();
    assert_eq!(edited.routing.as_deref(), Some(routing::BALANCED));
    assert!(!edited.template.all_proxy);
    assert!(has(&profile(&legacy_token), china));

    // A template in use is deleted only when confirmed; its links and
    // owners then follow the balanced default.
    let (pins, pins_token) = store
        .create_subscription(&admin, None, with("pins", &mine.id), 30)
        .unwrap();
    let (status, message) = refusal(
        store
            .delete_routing_template(&admin, &mine.id, false)
            .unwrap_err(),
    );
    assert_eq!(status, 409);
    assert!(
        message.contains("“pins”") && message.contains("default"),
        "{message}"
    );
    assert!(has(
        &profile(&pins_token),
        "DOMAIN-SUFFIX,example.com,DIRECT"
    ));
    store
        .delete_routing_template(&admin, &mine.id, true)
        .unwrap();
    assert_eq!(store.subscription(&admin, &pins.id).unwrap().routing, None);
    let catalog = store.routing_catalog(&admin).unwrap();
    assert_eq!(catalog.default, routing::BALANCED);
    assert!(catalog.templates.iter().all(|t| t.id != mine.id));
    assert!(has(&profile(&pins_token), youtube));
    assert!(has(&profile(&plain_token), youtube));

    // A deleted account's templates go with it.
    let daves = store
        .create_routing_template(&dave, "dave's", custom)
        .unwrap();
    store.delete_user(&admin, &dave.id).unwrap();
    assert!(
        store
            .routing_catalog(&admin)
            .unwrap()
            .templates
            .iter()
            .all(|t| t.id != daves.id)
    );
}

#[test]
fn fetches_from_other_sources_look_like_an_unknown_token() {
    use subscription::{Format, Settings};
    let (_temp, store, admin) = controller();
    publish(&store, &admin, vec![ss_rule()]);
    let (view, token) = store
        .create_subscription(
            &admin,
            None,
            Settings {
                allow_sources: vec![
                    "203.0.113.0/24".parse().unwrap(),
                    "2001:db8::/32".parse().unwrap(),
                ],
                ..settings("office", Format::V2ray)
            },
            30,
        )
        .unwrap();
    assert_eq!(view.allow_sources.len(), 2);
    let unknown = format!("{}{}", subscription::TOKEN_PREFIX, "0".repeat(64));
    let expected = refusal(
        store
            .render_public_subscription(&unknown, anywhere())
            .unwrap_err(),
    );
    assert_eq!(expected.0, 401);
    for source in [
        "198.51.100.1",
        "203.0.114.9",
        "2001:db9::1",
        "::ffff:198.51.100.1",
    ] {
        assert_eq!(
            refusal(
                store
                    .render_public_subscription(&token, source.parse().unwrap())
                    .unwrap_err()
            ),
            expected,
            "{source}"
        );
    }
    let used = store.subscription(&admin, &view.id).unwrap();
    assert_eq!(
        (used.uses, used.last_used_ms),
        (0, None),
        "a refused fetch is not a use"
    );
    for source in ["203.0.113.9", "::ffff:203.0.113.9", "2001:db8::7"] {
        assert!(
            store
                .render_public_subscription(&token, source.parse().unwrap())
                .is_ok(),
            "{source}"
        );
    }
    assert_eq!(store.subscription(&admin, &view.id).unwrap().uses, 1);
    // An edit without a list lets every source fetch again.
    store
        .update_subscription(&admin, &view.id, settings("office", Format::V2ray), None)
        .unwrap();
    assert!(store.render_public_subscription(&token, anywhere()).is_ok());
}

#[test]
fn rotation_grace_keeps_only_the_replaced_token_until_it_ends() {
    let (temp, store, admin) = controller();
    publish(&store, &admin, vec![ss_rule()]);
    let (view, first) = store
        .create_subscription(
            &admin,
            None,
            settings("phone", subscription::Format::V2ray),
            30,
        )
        .unwrap();
    let works = |token: &str| store.render_public_subscription(token, anywhere()).is_ok();
    assert_eq!(
        rejection(
            store
                .rotate_subscription(
                    &admin,
                    &view.id,
                    subscription::MAX_ROTATION_GRACE_MINUTES + 1
                )
                .unwrap_err()
        ),
        400
    );
    assert!(works(&first), "a refused rotation changes nothing");

    let before = now_ms();
    let (rotated, second) = store.rotate_subscription(&admin, &view.id, 30).unwrap();
    let until = rotated.previous_token_expires_at_ms.unwrap();
    assert!(until >= before + 30 * 60_000 && until <= now_ms() + 30 * 60_000);
    assert_eq!(
        store
            .subscription(&admin, &view.id)
            .unwrap()
            .previous_token_expires_at_ms,
        Some(until)
    );
    assert!(
        works(&first),
        "the replaced token works inside the grace period"
    );
    assert!(works(&second));

    // Only the token a rotation replaces is kept.
    let (_, third) = store.rotate_subscription(&admin, &view.id, 30).unwrap();
    assert!(!works(&first));
    assert!(works(&second) && works(&third));

    // After the grace period the replaced token is refused and forgotten.
    let raw = rusqlite::Connection::open(temp.path().join("controller.db")).unwrap();
    let key = format!("subscription:{}", view.id);
    raw.execute(
        "UPDATE metadata SET value=json_set(value,'$.previous_token_expires_at_ms',?1) WHERE key=?2",
        rusqlite::params![now_ms() - 1, key],
    )
    .unwrap();
    assert_eq!(
        refusal(
            store
                .render_public_subscription(&second, anywhere())
                .unwrap_err()
        ),
        refusal(
            store
                .render_public_subscription(
                    &format!("{}{}", subscription::TOKEN_PREFIX, "0".repeat(64)),
                    anywhere()
                )
                .unwrap_err()
        )
    );
    assert!(works(&third));
    let stored: String = raw
        .query_row("SELECT value FROM metadata WHERE key=?1", [&key], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(!stored.contains("previous_token"), "{stored}");
    let index = |raw: &rusqlite::Connection| -> u64 {
        raw.query_row(
            "SELECT COUNT(*) FROM metadata WHERE key GLOB 'subscription_token:*'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(index(&raw), 1);

    // Zero keeps the original behaviour: the old token stops at once.
    let (rotated, fourth) = store.rotate_subscription(&admin, &view.id, 0).unwrap();
    assert_eq!(rotated.previous_token_expires_at_ms, None);
    assert!(!works(&third) && works(&fourth));
    // Deleting removes a token in its grace period too; only hashes were stored.
    let (_, fifth) = store.rotate_subscription(&admin, &view.id, 60).unwrap();
    let dump: Vec<String> = raw
        .prepare("SELECT key || value FROM metadata")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for token in [&first, &second, &third, &fourth, &fifth] {
        assert!(!dump.iter().any(|row| row.contains(token.as_str())));
    }
    assert_eq!(index(&raw), 2);
    store.delete_subscription(&admin, &view.id).unwrap();
    assert!(!works(&fourth) && !works(&fifth));
    assert_eq!(index(&raw), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn usage_header_reports_the_owners_budget_and_plan() {
    use relay_platform::budget::{BudgetScope, NewBudget};
    let (temp, store, admin) = controller();
    let carol = store
        .create_user(&admin, "default", "carol", PASSWORD, Role::Viewer)
        .unwrap();
    let dave = store
        .create_user(&admin, "default", "dave", PASSWORD, Role::Viewer)
        .unwrap();
    // The administrator has a paid plan: 100 GiB for 30 days.
    store
        .set_feature(&admin, "plan-entitlements", true)
        .unwrap();
    let plan = store
        .create_commerce_plan(
            &admin,
            relay_platform::commerce::PlanInput {
                name: "Monthly".into(),
                description: "30 days".into(),
                price_cents: 1_000,
                duration_days: 30,
                traffic_bytes: Some(100 * GIB),
                enabled: true,
                traffic_reset: Default::default(),
                top_up: None,
            },
        )
        .unwrap();
    store
        .adjust_wallet(&admin, &admin.id, 10_000, "topup-admin", "test")
        .unwrap();
    let order = store.create_order(&admin, &plan.id).unwrap();
    store.pay_order(&admin, &order.id).unwrap();
    let entitlement = store.entitlement(&admin, &admin.id).unwrap().unwrap();
    let budget = entitlement.budget.unwrap();
    assert_eq!(budget.limit_bytes, 100 * GIB);
    // Carol has a user budget without a plan; Dave has neither.
    store
        .create_budget(
            &admin,
            NewBudget {
                scope: BudgetScope::User,
                scope_id: carol.id.clone(),
                name: "carol".into(),
                limit_bytes: 1 << 20,
                quantum_bytes: 4096,
            },
        )
        .unwrap();
    let owned = |owner: &str, id: &str, port: u16| {
        let mut rule = ss_rule();
        rule.id = id.into();
        rule.owner_id = owner.into();
        rule.advertise = Some(format!("edge.example.com:{port}"));
        rule
    };
    publish(
        &store,
        &admin,
        vec![
            ss_rule(),
            owned(&carol.id, "carol-ss", 9001),
            owned(&dave.id, "dave-ss", 9002),
        ],
    );
    // 5 GiB used, plus a 4 MiB reservation not used yet: only use counts.
    rusqlite::Connection::open(temp.path().join("controller.db"))
        .unwrap()
        .execute(
            "UPDATE budgets SET committed_bytes=?1,consumed_bytes=?2 WHERE id=?3",
            rusqlite::params![5 * GIB + (4 << 20), 5 * GIB, budget.id],
        )
        .unwrap();
    let link = |owner: Option<&str>| {
        // A 7-day link: its own expiry is not the plan's.
        store
            .create_subscription(
                &admin,
                owner,
                settings("link", subscription::Format::V2ray),
                7,
            )
            .unwrap()
            .1
    };
    let (mine, carols, daves) = (link(None), link(Some(&carol.id)), link(Some(&dave.id)));
    let header = |token: &str| {
        store
            .render_public_subscription(token, anywhere())
            .unwrap()
            .usage
            .header()
    };
    let expected = format!(
        "download={}; total={}; expire={}",
        5 * GIB,
        100 * GIB,
        entitlement.entitlement.expires_at_ms / 1000
    );
    assert_eq!(header(&mine).as_deref(), Some(expected.as_str()));
    assert_eq!(
        header(&carols).as_deref(),
        Some("download=0; total=1048576")
    );
    assert_eq!(header(&daves), None);
    // Carol buys a plan that resets weekly after using 300 bytes: her header
    // reports the current cycle, not the budget's lifetime counters.
    let weekly = store
        .create_commerce_plan(
            &admin,
            relay_platform::commerce::PlanInput {
                name: "Weekly".into(),
                description: String::new(),
                price_cents: 0,
                duration_days: 28,
                traffic_bytes: Some(GIB),
                enabled: true,
                traffic_reset: relay_platform::commerce::TrafficReset::EveryDays(7),
                top_up: None,
            },
        )
        .unwrap();
    let set_carols_use = |bytes: u64| {
        rusqlite::Connection::open(temp.path().join("controller.db"))
            .unwrap()
            .execute(
                "UPDATE budgets SET committed_bytes=?1,consumed_bytes=?1 WHERE scope='user' AND scope_id=?2",
                rusqlite::params![bytes, carol.id],
            )
            .unwrap();
    };
    set_carols_use(300);
    let (_, carol_session) = store.login("carol", PASSWORD).unwrap();
    let order = store.create_order(&carol_session, &weekly.id).unwrap();
    store.pay_order(&carol_session, &order.id).unwrap();
    set_carols_use(800);
    let carols_plan = store
        .entitlement(&carol_session, &carol.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        header(&carols),
        Some(format!(
            "download=500; total={GIB}; expire={}",
            carols_plan.entitlement.expires_at_ms / 1000
        ))
    );

    let (address, stop) = serve(store.clone()).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let fetch = |token: String| {
        let request = client.get(format!("http://{address}/sub/{token}"));
        async move { request.send().await.unwrap() }
    };
    let response = fetch(mine).await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["subscription-userinfo"],
        expected.as_str()
    );
    let response = fetch(daves).await;
    assert_eq!(response.status(), 200);
    assert!(response.headers().get("subscription-userinfo").is_none());
    stop.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edits_source_lists_and_rotation_grace_over_http() {
    let (_temp, store, admin) = controller();
    publish(&store, &admin, vec![ss_rule()]);
    drop(admin);
    let (direct, direct_stop) = serve_state(AppState::new(store.clone())).await;
    let (address, stop) = serve(store).await;
    let origin = format!("http://{address}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let login: Value = client
        .post(format!("{origin}/api/v1/auth/login"))
        .json(&json!({"username": "admin", "password": PASSWORD}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let session = login["token"].as_str().unwrap().to_owned();
    let read_only: Value = client
        .post(format!("{origin}/api/v1/api-tokens"))
        .bearer_auth(&session)
        .json(&json!({"name": "sub-read", "scopes": ["read"], "expires_in_days": 1}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let read_only = read_only["token"].as_str().unwrap().to_owned();
    let created: Value = client
        .post(format!("{origin}/api/v1/subscriptions"))
        .bearer_auth(&session)
        .json(&json!({"name": "office", "format": "clash", "allow_sources": ["203.0.113.0/24"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = created["subscription"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        created["subscription"]["allow_sources"],
        json!(["203.0.113.0/24"])
    );
    let token = created["token"].as_str().unwrap().to_owned();
    let fetch = |token: &str, forwarded: Option<&str>| {
        let mut request = client.get(format!("{origin}/sub/{token}"));
        if let Some(forwarded) = forwarded {
            request = request.header("x-forwarded-for", forwarded);
        }
        async move {
            let response = request.send().await.unwrap();
            let status = response.status().as_u16();
            let content_type = response.headers()["content-type"].clone();
            (status, content_type, response.text().await.unwrap())
        }
    };
    // The proxy on this host appends the visitor last; earlier entries are claims.
    let unknown = format!("{}{}", subscription::TOKEN_PREFIX, "1".repeat(64));
    let refused = fetch(&unknown, Some("198.51.100.7")).await;
    assert_eq!(refused.0, 401);
    assert_eq!(fetch(&token, Some("198.51.100.7")).await, refused);
    assert_eq!(
        fetch(&token, Some("203.0.113.9, 198.51.100.7")).await,
        refused
    );
    assert_eq!(fetch(&token, None).await, refused, "loopback is not listed");
    let spoof = client
        .get(format!("http://{direct}/sub/{token}"))
        .header("x-forwarded-for", "203.0.113.9")
        .send()
        .await
        .unwrap();
    assert_eq!(spoof.status(), 401);
    direct_stop.cancel();
    assert_eq!(
        fetch(&token, Some("198.51.100.7, 203.0.113.9")).await.0,
        200
    );

    let edit = json!({"name": "laptop", "format": "v2ray", "template": {"name_prefix": "Edited "}});
    let status = |request: reqwest::RequestBuilder| async move {
        request.send().await.unwrap().status().as_u16()
    };
    assert_eq!(
        status(
            client
                .put(format!("{origin}/api/v1/subscriptions/{id}"))
                .bearer_auth(&read_only)
                .json(&edit)
        )
        .await,
        403
    );
    let edited: Value = client
        .put(format!("{origin}/api/v1/subscriptions/{id}"))
        .bearer_auth(&session)
        .json(&edit)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(edited["id"], id.as_str());
    assert_eq!(edited["name"], "laptop");
    assert_eq!(edited["allow_sources"], json!([]), "PUT replaces the list");
    let (code, _, body) = fetch(&token, None).await;
    assert_eq!(code, 200);
    assert!(v2ray_lines(&body).contains("#Edited%20edge"), "{body}");
    assert_eq!(
        status(
            client
                .put(format!("{origin}/api/v1/subscriptions/{id}"))
                .bearer_auth(&session)
                .json(&json!({"name": "laptop", "format": "v2ray", "token": "rsub_x"}))
        )
        .await,
        422,
        "the token is not a setting"
    );

    let rotate = |body: Option<Value>| {
        let mut request = client
            .post(format!("{origin}/api/v1/subscriptions/{id}/rotate"))
            .bearer_auth(&session);
        if let Some(body) = body {
            request = request.json(&body);
        }
        async move {
            let response = request.send().await.unwrap();
            (
                response.status().as_u16(),
                response.json::<Value>().await.unwrap(),
            )
        }
    };
    assert_eq!(rotate(Some(json!({"grace_minutes": 1441}))).await.0, 400);
    let (code, graced) = rotate(Some(json!({"grace_minutes": 5}))).await;
    assert_eq!(code, 200);
    assert!(
        graced["subscription"]["previous_token_expires_at_ms"]
            .as_i64()
            .unwrap()
            > now_ms()
    );
    let fresh = graced["token"].as_str().unwrap().to_owned();
    assert_eq!(fetch(&token, None).await.0, 200, "inside the grace period");
    assert_eq!(fetch(&fresh, None).await.0, 200);
    // Without a body a rotation ends the old links at once, as before.
    let (code, plain) = rotate(None).await;
    assert_eq!(code, 200);
    assert!(plain["subscription"]["previous_token_expires_at_ms"].is_null());
    let latest = plain["token"].as_str().unwrap();
    assert_eq!(fetch(&token, None).await.0, 401);
    assert_eq!(fetch(&fresh, None).await.0, 401);
    assert_eq!(fetch(latest, None).await.0, 200);

    // Categories come with added proxies, with a proxy's edit beside its
    // fields, which stay strict, and in batches that need write access.
    let reply = |request: reqwest::RequestBuilder| async move {
        let response = request.send().await.unwrap();
        (
            response.status().as_u16(),
            response.json::<Value>().await.unwrap(),
        )
    };
    let (code, pooled) = reply(
        client
            .post(format!("{origin}/api/v1/subscriptions/pool"))
            .bearer_auth(&session)
            .json(&json!({"nodes": [{"name": "HK", "type": "socks5", "server": "hk.example.net", "port": 1080}], "categories": ["香港"]})),
    )
    .await;
    assert_eq!(code, 200, "{pooled}");
    assert_eq!(pooled[0]["categories"], json!(["香港"]));
    let node = pooled[0]["id"].as_str().unwrap().to_owned();
    let put = |body: Value| {
        client
            .put(format!("{origin}/api/v1/subscriptions/pool/{node}"))
            .bearer_auth(&session)
            .json(&body)
    };
    let proxy = json!({"name": "HK", "type": "socks5", "server": "hk.example.net", "port": 1081});
    let mut strict = proxy.clone();
    strict["colour"] = json!("red");
    strict["categories"] = json!(["备用"]);
    assert_eq!(status(put(strict)).await, 422);
    let mut categorized = proxy.clone();
    categorized["categories"] = json!(["备用"]);
    let (code, edited) = reply(put(categorized)).await;
    assert_eq!(
        (code, &edited["port"], &edited["categories"]),
        (200, &json!(1081), &json!(["备用"]))
    );
    let (code, kept) = reply(put(proxy)).await;
    assert_eq!(
        (code, &kept["categories"]),
        (200, &json!(["备用"])),
        "omitted categories stay"
    );
    let batch = json!({"subscriptions": [id], "pool": [node], "add": ["续费"], "remove": ["备用"]});
    let categorize = |token: &str| {
        client
            .post(format!("{origin}/api/v1/subscriptions/categories"))
            .bearer_auth(token)
            .json(&batch)
    };
    assert_eq!(status(categorize(&read_only)).await, 403);
    assert_eq!(status(categorize(&session)).await, 200);
    let (_, listed) = reply(
        client
            .get(format!("{origin}/api/v1/subscriptions"))
            .bearer_auth(&read_only),
    )
    .await;
    assert_eq!(listed[0]["categories"], json!(["续费"]));
    let (_, pool) = reply(
        client
            .get(format!("{origin}/api/v1/subscriptions/pool"))
            .bearer_auth(&read_only),
    )
    .await;
    assert_eq!(pool[0]["categories"], json!(["续费"]));
    stop.cancel();
    tokio::time::sleep(Duration::from_millis(50)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gateway_rules_have_share_links_and_qr_codes() {
    use relay_platform::gateway::{Config, Obfuscation, Security, WireProtocol};
    let (_temp, store, admin) = controller();
    let gateway = |id: &str, protocol: WireProtocol| {
        let mut rule = rule("127.0.0.1:9".parse().unwrap(), Protocol::Tcp);
        rule.id = id.into();
        rule.name = format!("{id} rule");
        rule.targets.clear();
        rule.protocol_gateway = Some(Config {
            listen: free_address(),
            protocol,
            security: Security::Certificate {
                identity: "server".into(),
                server_name: Some("relay.example".into()),
            },
            allow_private_destinations: false,
        });
        rule
    };
    let hysteria = gateway(
        "hy2",
        WireProtocol::Hysteria2 {
            password: "client-password-12345".into(),
            obfs: Some(Obfuscation::Salamander {
                password: "obfuscation-password-1".into(),
            }),
            masquerade: None,
        },
    );
    let listen_port = hysteria.protocol_gateway.as_ref().unwrap().listen.port();
    let node = publish(
        &store,
        &admin,
        vec![
            hysteria,
            gateway(
                "anytls",
                WireProtocol::AnyTls {
                    password: "client-password-12345".into(),
                },
            ),
            ss_rule(),
        ],
    );
    let other_tenant = store.create_tenant(&admin, "other").unwrap();
    store
        .create_user(
            &admin,
            &other_tenant,
            "outsider",
            PASSWORD,
            Role::TenantAdmin,
        )
        .unwrap();
    drop(admin);
    let (address, stop) = serve(store).await;
    let origin = format!("http://{address}");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let login = |username: &str| {
        let request = client
            .post(format!("{origin}/api/v1/auth/login"))
            .json(&json!({"username": username, "password": PASSWORD}));
        async move {
            let value: Value = request.send().await.unwrap().json().await.unwrap();
            value["token"].as_str().unwrap().to_owned()
        }
    };
    let session = login("admin").await;
    let share = |session: &str, rule: &str, query: &str| {
        let request = client
            .get(format!(
                "{origin}/api/v1/nodes/{node}/rules/{rule}/share?{query}"
            ))
            .bearer_auth(session);
        async move {
            let response = request.send().await.unwrap();
            (
                response.status().as_u16(),
                response.json::<Value>().await.unwrap(),
            )
        }
    };
    let (code, body) = share(&session, "hy2", "host=edge.example.com").await;
    assert_eq!(code, 200, "{body}");
    let uri = body["uri"].as_str().unwrap();
    assert!(
        uri.starts_with(&format!(
            "hysteria2://client-password-12345@edge.example.com:{listen_port}/?"
        )),
        "{uri}"
    );
    assert!(uri.contains("obfs=salamander&obfs-password=obfuscation-password-1"));
    assert!(uri.ends_with("#hy2%20rule"), "{uri}");
    assert!(body["qr_svg"].as_str().unwrap().contains("<svg"));
    let (code, body) = share(&session, "hy2", "host=2001:db8::1&port=443&name=Phone").await;
    assert_eq!(code, 200, "{body}");
    assert!(
        body["uri"]
            .as_str()
            .unwrap()
            .contains("@[2001:db8::1]:443/?")
    );
    assert!(body["uri"].as_str().unwrap().ends_with("#Phone"));

    assert_eq!(
        share(&session, "anytls", "host=edge.example.com").await.0,
        409
    );
    assert_eq!(share(&session, "ss", "host=edge.example.com").await.0, 409);
    assert_eq!(
        share(&session, "missing", "host=edge.example.com").await.0,
        404
    );
    assert_eq!(
        share(&session, "hy2", "host=https://edge.example.com")
            .await
            .0,
        400
    );
    // Another tenant cannot read the node's configuration, so not its links.
    let outsider = login("outsider").await;
    let (code, body) = share(&outsider, "hy2", "host=edge.example.com").await;
    assert_eq!(code, 404);
    assert!(body.get("uri").is_none());
    stop.cancel();
    tokio::time::sleep(Duration::from_millis(50)).await;
}
