use super::*;
use serde_json::json;
use tokio::time::timeout;

#[tokio::test]
async fn old_handshakes_idle_and_busy_streams_do_not_survive_reauthorization() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let engine = Engine::new(Store::open(&temp.path().join("agent.db"))?);
    let target = TcpListener::bind("127.0.0.1:0").await?;
    let listen = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let mut config: NodeConfig = serde_json::from_value(json!({
        "api_version": API_VERSION, "node_id":"node", "revision":1,
        "rules":[{"id":"exit","tenant_id":"tenant","owner_id":"owner","name":"Exit",
            "listen":listen,"protocol":"tcp","meter_epoch":"e",
            "targets":[{"address":target.local_addr()?.to_string(),"paused":true}]}]
    }))?;
    engine.apply(config.clone()).await?;
    let server = Identity::new()?;
    let mut client = Identity::new()?;
    let mut plan = Plan {
        locked: None,
        rule_id: "exit".into(),
        rule_hash: crate::chain::paths::rule_hash(&config.rules[0])?,
        segments: vec![Segment {
            path: "a".repeat(64),
            position: 1,
            remaining: 0,
            predecessor: None,
            successor: None,
            target: 0,
        }],
        listeners: vec![],
    };
    let mut header = [b'a'; 68];
    header[..4].copy_from_slice(&[2, 0, 1, 0]);
    let wait = Duration::from_secs(3);
    for change in ["rekey", "revoke", "policy", "disable"] {
        plan.segments[0].predecessor = Some(client.public());
        engine
            .set_paths(&server, std::slice::from_ref(&plan))
            .await?;
        let connector = client.client(server.public())?;
        let connect = async || {
            connector
                .connect(
                    ServerName::try_from("relay.invalid").unwrap(),
                    TcpStream::connect(listen).await?,
                )
                .await
        };
        let mut busy = connect().await?;
        busy.write_all(&header).await?;
        let (mut destination, _) = timeout(wait, target.accept()).await??;
        let mut receipt = [0; 9];
        timeout(wait, busy.read_exact(&mut receipt)).await??;
        busy.write_all(b"x").await?;
        assert_eq!(timeout(wait, destination.read_u8()).await??, b'x');
        let mut idle = connect().await?;
        let mut handshake = TcpStream::connect(listen).await?;
        timeout(wait, async {
            while engine.stats().active_tcp != 3 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        match change {
            "rekey" => {
                client = Identity::new()?;
                plan.segments[0].predecessor = Some(client.public());
                engine
                    .set_paths(&server, std::slice::from_ref(&plan))
                    .await?;
            }
            "revoke" => engine.set_paths(&server, &[]).await?,
            _ => {
                config.revision += 1;
                if change == "policy" {
                    config.rules[0].deny_destinations = vec!["127.0.0.0/8".into()];
                } else {
                    config.rules[0].enabled = false;
                }
                engine.apply(config.clone()).await?;
            }
        }
        for stream in [&mut idle, &mut busy] {
            assert!(timeout(wait, stream.read_u8()).await?.is_err(), "{change}");
        }
        assert!(timeout(wait, handshake.read_u8()).await?.is_err());
        assert!(timeout(wait, destination.read_u8()).await?.is_err());
        if change == "policy" {
            plan.rule_hash = crate::chain::paths::rule_hash(&config.rules[0])?;
            engine
                .set_paths(&server, std::slice::from_ref(&plan))
                .await?;
        }
        if let Ok(mut stale) = connect().await {
            let _ = stale.write_all(&header).await;
            assert!(timeout(wait, stale.read_u8()).await?.is_err());
        }
        assert!(
            timeout(Duration::from_millis(100), target.accept())
                .await
                .is_err()
        );
        if change == "policy" {
            config.revision += 1;
            config.rules[0].deny_destinations.clear();
            engine.apply(config.clone()).await?;
            plan.rule_hash = crate::chain::paths::rule_hash(&config.rules[0])?;
        }
    }
    engine.shutdown().await
}
