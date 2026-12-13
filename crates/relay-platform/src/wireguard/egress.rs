//! Public control-plane records only. Key preparation never authorizes forwarding.
use super::*;
use crate::model::RateLimits;
use std::net::Ipv6Addr;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRequest {
    pub generation: String,
    pub prepare: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyReport {
    pub generation: String,
    pub public_key: String,
    pub prepared: Option<(String, String)>,
}

impl KeyReport {
    pub(super) fn within_limits(&self) -> bool {
        self.generation.len() <= 64
            && self.public_key.len() <= 44
            && self
                .prepared
                .as_ref()
                .is_none_or(|(id, key)| id.len() <= 64 && key.len() <= 44)
    }
}

// Reject low-order points and noncanonical aliases of another device's key.
pub(crate) fn valid_public(text: &str) -> bool {
    let Ok(bytes) = decode_key(text) else {
        return false;
    };
    let mut prime = [255; 32];
    prime[0] = 237;
    prime[31] = 127;
    bytes.iter().rev().lt(prime.iter().rev()) && x25519_dalek::x25519([42; 32], bytes) != [0; 32]
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub endpoint: IpAddr,
    pub udp_port: u16,
    pub mtu: u16,
    pub ipv6: bool,
    pub dns: Vec<IpAddr>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub allow_sources: Vec<IpNet>,
    pub deny_sources: Vec<IpNet>,
    pub allow_destinations: Vec<String>,
    pub deny_destinations: Vec<String>,
    pub allow_destination_ports: Vec<String>,
    pub deny_destination_ports: Vec<String>,
    pub firewall_inbound_set: Option<String>,
    pub expires_at_ms: Option<i64>,
    pub quota_bytes: Option<u64>,
    pub max_connections: Option<u32>,
    pub rate_bytes_per_sec: Option<u64>,
    pub rate_limits: RateLimits,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub owner_id: String,
    pub meter_epoch: String,
    pub public_key: String,
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
    pub enabled: bool,
    pub policy: Policy,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Exit {
    pub node_id: String,
    pub revision: u64,
    pub settings: Settings,
    pub keys: KeyRequest,
    pub public_key: Option<String>,
    pub devices: Vec<Device>,
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub exit: Exit,
    pub key_confirmed: bool,
    pub prepared_public_key: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Create {
    pub node_id: String,
    pub settings: Settings,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    pub expected_revision: u64,
    pub settings: Option<Settings>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Register {
    pub expected_revision: u64,
    pub owner_id: String,
    pub public_key: String,
    #[serde(default)]
    pub policy: Policy,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edit {
    pub expected_revision: u64,
    pub policy: Option<Policy>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rekey {
    pub expected_revision: u64,
    pub public_key: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rotate {
    pub expected_revision: u64,
    pub rotation_id: String,
    pub confirm_public_key: Option<String>,
}
