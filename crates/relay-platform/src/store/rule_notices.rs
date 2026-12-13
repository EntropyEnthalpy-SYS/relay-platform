//! `GET /api/v1/nodes/{node}/rule-notices` (v10 §9.11): what the panel
//! shows on a node's rules, derived from the controller's current state on
//! every request. Nothing is stored and nothing is written; each kind has
//! one collector that appends its notices.
use super::*;
use crate::topology::{RuleNotice, RuleNoticeKind};

impl Store {
    /// Visible exactly as `GET …/config` is: another tenant's node, or none,
    /// is 404.
    pub fn rule_notices(&self, actor: &Actor, node: &str) -> Result<Vec<RuleNotice>> {
        let conn = self.0.lock().unwrap();
        require_node(&conn, actor, node, false)?;
        let Some(config) = reverse_tunnels::current_config(&conn, node)? else {
            return Ok(vec![]);
        };
        let mut notices = restricted_destinations::notices(&conn, &config)?;
        for rule in config.rules.iter().filter(|r| r.inbound_ssh.is_some()) {
            if !conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM metadata WHERE key=?1)",
                [ssh_inbounds::key(node, &rule.id)],
                |row| row.get::<_, bool>(0),
            )? {
                notices.push(RuleNotice {
                    rule_id: rule.id.clone(),
                    kind: RuleNoticeKind::SshHostKeyMissing,
                    facts: Default::default(),
                });
            }
        }
        Ok(notices)
    }
}
