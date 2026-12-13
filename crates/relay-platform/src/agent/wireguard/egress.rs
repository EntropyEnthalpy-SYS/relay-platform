use super::*;
use crate::wireguard::egress::{KeyReport, KeyRequest};
use serde::{Deserialize, Serialize};

const KEYS: &str = "agent_wireguard_egress_keys";

// A single atomic update preserves both keys across a crash during rotation.
#[derive(Serialize, Deserialize)]
struct Keys {
    current: (String, String),
    next: Option<(String, String)>,
}

pub(super) fn current(store: &Store, request: &KeyRequest) -> Result<x25519_dalek::StaticSecret> {
    let keys: Keys = serde_json::from_str(&store.metadata(KEYS)?.context("missing exit key")?)?;
    ensure!(keys.current.0 == request.generation, "exit key changed");
    Ok(wg::decode_key(&keys.current.1)?.into())
}

pub(super) fn reconcile(store: &Store, request: &KeyRequest) -> Result<KeyReport> {
    let valid = |id: &str| uuid::Uuid::parse_str(id).is_ok();
    ensure!(
        valid(&request.generation)
            && request
                .prepare
                .as_ref()
                .is_none_or(|id| valid(id) && id != &request.generation),
        "invalid key generation"
    );
    let stored = store.metadata(KEYS)?;
    let mut keys: Keys = match &stored {
        Some(raw) => serde_json::from_str(raw)?,
        None => Keys {
            current: (request.generation.clone(), wg::private_key()),
            next: None,
        },
    };
    if keys.current.0 != request.generation {
        keys.current = keys
            .next
            .take()
            .filter(|(id, _)| id == &request.generation)
            .context("exit key was not prepared")?;
    }
    if let Some(id) = &request.prepare
        && keys.next.as_ref().is_none_or(|(next, _)| next != id)
    {
        keys.next = Some((id.clone(), wg::private_key()));
    }
    let report = KeyReport {
        generation: keys.current.0.clone(),
        public_key: wg::public_key(&keys.current.1)?,
        udp: None,
        prepared: match &keys.next {
            Some((id, key)) if Some(id) == request.prepare.as_ref() => {
                Some((id.clone(), wg::public_key(key)?))
            }
            _ => None,
        },
    };
    let encoded = serde_json::to_string(&keys)?;
    if stored.as_ref() != Some(&encoded) {
        store.set_metadata(KEYS, &encoded)?;
    }
    Ok(report)
}

#[test]
fn prepared_key_survives_restart_and_only_activates_on_confirmation() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("agent.db");
    let store = Store::open(&path).unwrap();
    let mut request = KeyRequest {
        generation: uuid::Uuid::new_v4().to_string(),
        prepare: None,
        grant: None,
    };
    let first = reconcile(&store, &request).unwrap();
    assert!(store.metadata(KEY).unwrap().is_none());
    request.prepare = Some(uuid::Uuid::new_v4().to_string());
    let staged = reconcile(&store, &request).unwrap();
    assert_eq!(first.public_key, staged.public_key);
    let keys: Keys = serde_json::from_str(&store.metadata(KEYS).unwrap().unwrap()).unwrap();
    let report = serde_json::to_string(&staged).unwrap();
    assert!(!report.contains(&keys.current.1) && !report.contains(&keys.next.unwrap().1));
    drop(store);
    let store = Store::open(&path).unwrap();
    assert_eq!(reconcile(&store, &request).unwrap(), staged);
    let (generation, public_key) = staged.prepared.unwrap();
    let active = reconcile(
        &store,
        &KeyRequest {
            generation,
            prepare: None,
            grant: None,
        },
    )
    .unwrap();
    assert_eq!(active.public_key, public_key);
    assert_ne!(active.public_key, first.public_key);
    assert!(reconcile(&store, &request).is_err());
}
