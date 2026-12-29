//! One observation per distinct entry report, not per controller poll. Keep
//! routing decisions separately: an Agent repeats its last eight changes.
use super::*;
use crate::chain::paths::{Change, Report, Sample};
use rusqlite::OptionalExtension;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Default, Serialize, Deserialize)]
pub struct Window {
    at: i64,
    last: i64,
    attempts: u32,
    successes: u32,
    // Full route first, then each segment in order.
    sums: Vec<u64>,
    differences: Vec<u64>,
    pairs: u32,
    previous: Vec<u64>,
    first_failure: Option<i64>,
    last_failure: Option<i64>,
}

impl Window {
    fn observe(&mut self, at: i64, sample: Option<&Sample>) {
        if at <= self.last {
            return;
        }
        self.at = bucket(at);
        self.last = at;
        self.attempts += 1;
        let Some(sample) = sample else {
            self.first_failure.get_or_insert(at);
            self.last_failure = Some(at);
            self.previous.clear();
            return;
        };
        let times: Vec<_> = std::iter::once(sample.total_us)
            .chain(sample.hops_us.iter().copied())
            .collect();
        self.successes += 1;
        self.sums.resize(times.len(), 0);
        self.differences.resize(times.len(), 0);
        for (sum, t) in self.sums.iter_mut().zip(&times) {
            *sum = sum.saturating_add(*t);
        }
        if self.previous.len() == times.len() {
            self.pairs += 1;
            for ((diff, t), prev) in self.differences.iter_mut().zip(&times).zip(&self.previous) {
                *diff = diff.saturating_add(t.abs_diff(*prev));
            }
        }
        self.previous = times;
    }
}

type Key = (String, String, String, i64);
#[derive(Default)]
pub struct Pending {
    samples: HashMap<Key, BTreeMap<i64, Option<Sample>>>,
    changes: HashMap<Key, Change>,
}

impl Pending {
    pub fn record(&mut self, node: &str, now: i64, report: &Report) {
        for (entry, status) in &report.entries {
            let at = status.sampled_ms;
            if entry.len() > 128 || now.abs_diff(at) > 90_000 {
                continue;
            }
            for (path, sample) in &status.samples {
                let key = (node.into(), entry.clone(), path.clone(), bucket(at));
                self.samples
                    .entry(key)
                    .or_default()
                    .insert(at, sample.clone());
            }
            for c in &status.changes {
                if c.at <= at && now.saturating_sub(c.at) <= RETAIN_MS {
                    self.changes
                        .insert((node.into(), entry.clone(), String::new(), c.at), c.clone());
                }
            }
        }
    }
}

pub(super) fn write(conn: &Connection, pending: &Pending, cutoff: i64) -> Result<()> {
    let mut read = conn.prepare_cached(
        "SELECT data FROM link_history WHERE node=? AND entry=? AND path=? AND at_ms=?",
    )?;
    let mut save = conn.prepare_cached("INSERT OR REPLACE INTO link_history VALUES(?,?,?,?,?)")?;
    for ((node, entry, path, time), samples) in &pending.samples {
        let raw: Option<String> = read
            .query_row(params![node, entry, path, time], |r| r.get(0))
            .optional()?;
        let mut window: Window = raw
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?
            .unwrap_or_default();
        for (&at, sample) in samples {
            window.observe(at, sample.as_ref());
        }
        save.execute(params![
            node,
            entry,
            path,
            time,
            serde_json::to_string(&window)?
        ])?;
    }
    let mut event = conn.prepare_cached("INSERT OR IGNORE INTO link_history VALUES(?,?,?,?,?)")?;
    for ((node, entry, path, time), change) in &pending.changes {
        event.execute(params![
            node,
            entry,
            path,
            time,
            serde_json::to_string(change)?
        ])?;
    }
    conn.execute("DELETE FROM link_history WHERE at_ms<?", [cutoff])?;
    Ok(())
}

impl History {
    pub fn route(
        &self,
        node: &str,
        entry: &str,
        path: &str,
        since: i64,
    ) -> Result<(Vec<Window>, Vec<Change>)> {
        let conn = self.0.lock().unwrap();
        let mut q=conn.prepare_cached("SELECT data FROM link_history WHERE node=? AND entry=? AND path=? AND at_ms>=? ORDER BY at_ms DESC LIMIT ?")?;
        let mut windows = vec![];
        let mut rows = q.query(params![node, entry, path, since, 2017])?;
        while let Some(row) = rows.next()? {
            windows.push(serde_json::from_str(&row.get::<_, String>(0)?)?);
        }
        drop(rows);
        let mut changes = vec![];
        let mut rows = q.query(params![node, entry, "", since, 500])?;
        while let Some(row) = rows.next()? {
            changes.push(serde_json::from_str(&row.get::<_, String>(0)?)?);
        }
        Ok((windows, changes))
    }
}
