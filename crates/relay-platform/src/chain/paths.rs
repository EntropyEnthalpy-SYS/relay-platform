//! Whole paths are approved together, before a forwarding exists. Bind the
//! confirmation to stable endpoints, never the random rule IDs from plan.
use super::{BuildInput, Chain, PlannedHop};
use crate::store::{Actor, Role, reject};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const MAX_PATHS: usize = 8;

#[derive(Clone, Debug, Deserialize, Serialize, Hash, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SkipEdge {
    pub from: usize,
    pub to: usize,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default)]
    pub convert_rule_id: Option<String>,
    pub optional_layers: Vec<usize>,
    pub skip_edges: Vec<SkipEdge>,
    #[serde(default)]
    pub confirmed_paths: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Path {
    pub id: String,
    pub nodes: Vec<String>,
    pub skipped_layers: Vec<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Preview {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked: Option<String>,
    pub paths: Vec<Path>,
    pub target: String,
    pub connections_per_minute: usize,
}

/// Public keys are per Agent process. Only adjacent pins travel to a node.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Segment {
    pub path: String,
    pub position: u8,
    pub remaining: u8,
    pub predecessor: Option<Vec<u8>>,
    pub successor: Option<Vec<u8>>,
    pub target: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Plan {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked: Option<String>,
    pub rule_id: String,
    pub rule_hash: String,
    pub segments: Vec<Segment>,
    pub listeners: Vec<String>,
}

pub(crate) fn rule_hash(rule: &crate::model::Rule) -> Result<String> {
    Ok(blake3::hash(&serde_json::to_vec(rule)?)
        .to_hex()
        .to_string())
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Status {
    #[serde(default)]
    pub recommended: Option<String>,
    #[serde(default)]
    pub locked: Option<String>,
    #[serde(default)]
    pub changes: std::collections::VecDeque<Change>,
    #[serde(default)]
    pub trend: std::collections::VecDeque<Window>,
    pub active: Option<String>,
    pub changed_ms: i64,
    pub reason: String,
    pub sampled_ms: i64,
    pub samples: std::collections::BTreeMap<String, Option<Sample>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Change {
    pub at: i64,
    pub active: Option<String>,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Window {
    pub at: i64,
    pub rounds: u8,
    pub available: u8,
    pub successes: u8,
    pub sum_us: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sample {
    pub total_us: u64,
    pub hops_us: Vec<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    #[serde(default)]
    pub link_test: bool,
    #[serde(default)]
    pub lock_supported: bool,
    pub public_key: Vec<u8>,
    pub entries: std::collections::BTreeMap<String, Status>,
}

impl Request {
    pub(crate) fn validate(&self, actor: &Actor, exit: usize) -> Result<()> {
        if actor.role != Role::SystemAdmin {
            return reject(403, "only system administrators can authorize whole paths");
        }
        let mut optional = HashSet::new();
        for &layer in &self.optional_layers {
            if !(1..exit).contains(&layer) || !optional.insert(layer) {
                return reject(400, "optional layers must be distinct intermediate layers");
            }
        }
        let mut edges = HashSet::new();
        let mut skipped = HashSet::new();
        for edge in &self.skip_edges {
            if edge.to > exit || edge.to.saturating_sub(edge.from) < 2 || !edges.insert(edge) {
                return reject(400, "invalid or duplicate forward skip edge");
            }
            skipped.extend(edge.from + 1..edge.to);
        }
        if skipped != optional {
            return reject(
                400,
                "skipped layers must exactly match authorized optional layers",
            );
        }
        Ok(())
    }

    pub(crate) fn preview(
        &self,
        chain: &Chain,
        input: &BuildInput,
        owner: &str,
        hops: &[PlannedHop],
    ) -> Result<Preview> {
        let endpoints: Vec<_> = hops
            .iter()
            .map(|h| (h.layer, &h.node_id, h.listen, &h.advertise))
            .collect();
        let mut nodes = HashSet::new();
        for hop in hops {
            if !nodes.insert(&hop.node_id)
                || hop.advertise.eq_ignore_ascii_case(&input.target)
                || input.target.parse().ok() == Some(hop.listen)
            {
                return reject(400, "whole path would loop back to a chain node");
            }
        }
        let binding = serde_json::to_vec(&(
            &self.convert_rule_id,
            &chain.id,
            &chain.layers,
            owner,
            &input.target,
            endpoints,
            &self.skip_edges,
        ))?;
        let mut paths = vec![];
        let mut pending = vec![(0, vec![input.entry_node_id.clone()], Vec::<usize>::new())];
        while let Some((layer, nodes, skipped_layers)) = pending.pop() {
            if layer == chain.layers.len() {
                let mut hash = blake3::Hasher::new();
                hash.update(&binding);
                hash.update(&serde_json::to_vec(&nodes)?);
                paths.push(Path {
                    id: hash.finalize().to_hex().to_string(),
                    nodes,
                    skipped_layers,
                });
                continue;
            }
            for next in hops.iter().rev().filter(|h| {
                h.layer == layer + 1
                    || self.skip_edges.contains(&SkipEdge {
                        from: layer,
                        to: h.layer,
                    })
            }) {
                // Every pending prefix has at least one completion. Bound the
                // search even for six large groups with many skip edges.
                if paths.len() + pending.len() >= MAX_PATHS {
                    return reject(400, "whole-path routing allows at most 8 complete paths");
                }
                let mut route = nodes.clone();
                route.push(next.node_id.clone());
                let mut skipped = skipped_layers.clone();
                skipped.extend(layer + 1..next.layer);
                pending.push((next.layer, route, skipped));
            }
        }
        Ok(Preview {
            locked: None,
            connections_per_minute: paths.len() * 60,
            paths,
            target: input.target.clone(),
        })
    }
}
