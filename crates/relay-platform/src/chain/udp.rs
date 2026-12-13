//! Operator confirmation binds rates and skew to the same concrete routes
//! as TCP. Per-path IDs stay stable when editing just the limits.
use super::paths;
use crate::store::reject;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::num::NonZeroU64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub route: paths::Plan,
    pub entry: String,
    pub digest: String,
    pub reorder_ms: u8,
    pub limits: Vec<Limit>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Report {
    pub public_key: Vec<u8>,
    pub entries: std::collections::BTreeMap<String, Vec<Sample>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Sample {
    pub path: String,
    pub rtt_us: Option<u64>,
    pub sampled_ms: i64,
    pub max_frame: usize,
    pub sent: u64,
    pub received: u64,
    pub excluded: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Stripe,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limit {
    pub id: String,
    #[serde(rename = "up_Bps", skip_serializing_if = "Option::is_none")]
    pub up: Option<NonZeroU64>,
    #[serde(rename = "down_Bps", skip_serializing_if = "Option::is_none")]
    pub down: Option<NonZeroU64>,
}

fn default_wait() -> u8 {
    8
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub mode: Mode,
    #[serde(default = "default_wait")]
    pub reorder_ms: u8,
    pub optional_layers: Vec<usize>,
    pub skip_edges: Vec<paths::SkipEdge>,
    #[serde(default)]
    pub paths: Vec<Limit>,
    pub confirmed_digest: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Preview {
    pub paths: Vec<paths::Path>,
    pub target: String,
    pub probes_per_minute: usize,
    pub reorder_ms: u8,
    pub limits: Vec<Limit>,
    pub digest: String,
}

impl Request {
    pub(crate) fn routing(&self) -> paths::Request {
        paths::Request {
            optional_layers: self.optional_layers.clone(),
            skip_edges: self.skip_edges.clone(),
            confirmed_paths: vec![],
        }
    }

    pub(crate) fn preview(&self, routes: paths::Preview) -> Result<Preview> {
        if !(1..=50).contains(&self.reorder_ms) {
            return reject(400, "UDP reorder wait must be 1..50 ms");
        }
        if routes.paths.len() < 2
            || routes
                .paths
                .iter()
                .any(|p| p.nodes.last() != routes.paths[0].nodes.last())
        {
            return reject(
                400,
                "UDP aggregation needs at least two paths to the same exit",
            );
        }
        let limits = if self.paths.is_empty() {
            routes
                .paths
                .iter()
                .map(|p| Limit {
                    id: p.id.clone(),
                    ..Default::default()
                })
                .collect()
        } else {
            if !self
                .paths
                .iter()
                .map(|l| &l.id)
                .eq(routes.paths.iter().map(|p| &p.id))
            {
                return reject(
                    409,
                    "preview UDP paths again and include each path once in order",
                );
            }
            self.paths.clone()
        };
        let digest = blake3::hash(&serde_json::to_vec(&(
            "udp-stripe-v1",
            self.reorder_ms,
            &limits,
        ))?)
        .to_hex()
        .to_string();
        Ok(Preview {
            paths: routes.paths,
            target: routes.target,
            probes_per_minute: routes.connections_per_minute,
            reorder_ms: self.reorder_ms,
            limits,
            digest,
        })
    }
}
