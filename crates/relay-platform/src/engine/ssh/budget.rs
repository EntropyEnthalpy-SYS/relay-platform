use super::*;
use std::net::IpAddr;

/// Shared by every revision on this engine. An idle connection can still
/// hold queued output after its last channel has gone away.
#[derive(Default)]
pub(crate) struct Budget {
    unauthenticated: HashMap<Arc<str>, usize>,
    sources: HashMap<IpAddr, usize>,
    channels: usize,
    holders: HashMap<u64, usize>,
    rules: HashMap<Arc<str>, usize>,
}

fn release<K: Eq + std::hash::Hash>(counts: &mut HashMap<K, usize>, key: &K) {
    let count = counts.get_mut(key).unwrap();
    *count -= 1;
    if *count == 0 {
        counts.remove(key);
    }
}

pub(super) struct Pending {
    stats: Arc<Counters>,
    rule: Arc<str>,
    source: IpAddr,
}

fn limited(
    stats: &Counters,
    rule: &RuntimeRule,
    source: IpAddr,
    limit: &'static str,
    detail: impl FnOnce() -> String,
) {
    stats.rejected_connections.fetch_add(1, Ordering::Relaxed);
    stats
        .blocks
        .record_limited(&rule.key, rule.kinds[0], source, limit, detail);
}

impl Pending {
    pub(super) fn acquire(
        stats: &Arc<Counters>,
        rule: &RuntimeRule,
        source: IpAddr,
        max: usize,
    ) -> Option<Self> {
        let source = crate::model::canonical_ip(source);
        let mut budget = stats.ssh.lock().unwrap();
        if budget
            .unauthenticated
            .get(&rule.key)
            .copied()
            .unwrap_or_default()
            >= max
        {
            drop(budget);
            limited(stats, rule, source, "ssh-unauth-256", || {
                format!("unauthenticated limit {max}")
            });
            return None;
        }
        if budget.sources.get(&source).copied().unwrap_or_default()
            >= crate::ssh::UNAUTHENTICATED_PER_SOURCE
        {
            drop(budget);
            limited(stats, rule, source, "ssh-unauth-src-16", || {
                "unauthenticated limit 16 per source".into()
            });
            return None;
        }
        *budget.unauthenticated.entry(rule.key.clone()).or_default() += 1;
        *budget.sources.entry(source).or_default() += 1;
        Some(Self {
            stats: stats.clone(),
            rule: rule.key.clone(),
            source,
        })
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        let mut budget = self.stats.ssh.lock().unwrap();
        release(&mut budget.unauthenticated, &self.rule);
        release(&mut budget.sources, &self.source);
    }
}

pub(super) struct Connection(pub Arc<Counters>, pub u64);
impl Drop for Connection {
    fn drop(&mut self) {
        self.0.ssh.lock().unwrap().holders.remove(&self.1);
    }
}

pub(super) struct Slot {
    stats: Arc<Counters>,
    rule: Arc<str>,
    id: u64,
}

impl Budget {
    fn reserve(
        &mut self,
        id: u64,
        rule: &Arc<str>,
        per_connection: usize,
        per_rule: usize,
    ) -> Result<(), &'static str> {
        if self.channels >= 512 {
            return Err("ssh-ch-512");
        }
        let held = self.holders.get(&id);
        if held.is_none() && self.holders.len() >= 128 {
            return Err("ssh-conn-128");
        }
        if held.copied().unwrap_or_default() >= per_connection {
            return Err("ssh-ch-16");
        }
        if self.rules.get(rule).copied().unwrap_or_default() >= per_rule {
            return Err("ssh-rule-512");
        }
        self.channels += 1;
        *self.holders.entry(id).or_default() += 1;
        *self.rules.entry(rule.clone()).or_default() += 1;
        Ok(())
    }
}

impl Slot {
    pub(super) fn acquire(handler: &Handler) -> Option<Self> {
        let id = handler.session.id();
        let rule = &handler.rule;
        let per_connection = handler.server.max_concurrent_channels as usize;
        let per_rule = rule.spec.max_connections.min(512) as usize;
        let result =
            handler
                .stats
                .ssh
                .lock()
                .unwrap()
                .reserve(id, &rule.key, per_connection, per_rule);
        if let Err(limit) = result {
            limited(
                &handler.stats,
                rule,
                handler.source.ip(),
                limit,
                || match limit {
                    "ssh-ch-512" => "SSH channel limit 512 for this server".into(),
                    "ssh-conn-128" => {
                        "SSH channel-holding connection limit 128 for this server".into()
                    }
                    "ssh-ch-16" => format!("channel limit {per_connection}"),
                    _ => format!("channel limit {per_rule} for the rule"),
                },
            );
            return None;
        }
        Some(Self {
            stats: handler.stats.clone(),
            rule: rule.key.clone(),
            id,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut budget = self.stats.ssh.lock().unwrap();
        budget.channels -= 1;
        release(&mut budget.rules, &self.rule);
        // The connection task may already have exited.
        if let Some(count) = budget.holders.get_mut(&self.id) {
            *count -= 1;
        }
    }
}
