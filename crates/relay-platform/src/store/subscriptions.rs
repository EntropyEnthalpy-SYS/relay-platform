//! Client subscriptions persisted in `metadata`, so schema v5 and the recovery
//! journal remain unchanged. Token hashes are indexed separately from records.
use super::*;
use crate::node::NodeLifecycle;
use crate::subscription::{
    self, Candidate, MAX_POOL, MAX_ROTATION_GRACE_MINUTES, MAX_SUBSCRIPTIONS, PoolNode,
    PoolNodeView, PoolUse, Rendered, Settings, Subscription, SubscriptionView, Template, Upstream,
    Usage, Via,
};
use std::net::IpAddr;

const LINK_BASE_KEY: &str = "subscription_link_base";
fn record_key(id: &str) -> String {
    format!("subscription:{id}")
}
fn index_key(hash: &str) -> String {
    format!("subscription_token:{hash}")
}
/// Pool proxies sit beside the subscriptions; `subscription:*` does not
/// match these keys, so older versions do not see them.
fn pool_key(id: &str) -> String {
    format!("subscription_pool:{id}")
}
fn read_pool_node(conn: &Connection, id: &str) -> Result<Option<PoolNode>> {
    let value: Option<String> = conn
        .query_row(
            "SELECT value FROM metadata WHERE key=?1",
            [pool_key(id)],
            |r| r.get(0),
        )
        .optional()?;
    Ok(value.map(|s| serde_json::from_str(&s)).transpose()?)
}
fn write_pool_node(tx: &Transaction<'_>, node: &PoolNode) -> Result<()> {
    tx.execute(
        "INSERT INTO metadata(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![pool_key(&node.id), serde_json::to_string(node)?],
    )?;
    Ok(())
}
fn pool_nodes(conn: &Connection) -> Result<Vec<PoolNode>> {
    let mut q = conn.prepare(
        "SELECT value FROM metadata WHERE key GLOB 'subscription_pool:*' ORDER BY json_extract(value,'$.upstream.name'),key",
    )?;
    q.query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .map(|value| serde_json::from_str(&value).context("invalid stored pool proxy"))
        .collect()
}
/// The pool proxies `template` picks that still exist.
fn picked(conn: &Connection, template: &Template) -> Result<Vec<PoolNode>> {
    let mut nodes = vec![];
    for pick in &template.pool {
        nodes.extend(read_pool_node(conn, &pick.id)?);
    }
    Ok(nodes)
}
fn all_subscriptions(conn: &Connection) -> Result<Vec<Subscription>> {
    let mut q = conn.prepare(
        "SELECT value FROM metadata WHERE key GLOB 'subscription:*' AND key NOT GLOB 'subscription_token:*' ORDER BY key",
    )?;
    q.query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .map(|value| serde_json::from_str(&value).context("invalid stored subscription"))
        .collect()
}
/// A pool proxy is checked like the proxies written into a subscription,
/// and has no `via`: each subscription that picks it chooses one.
fn validate_pool_proxy(upstream: &Upstream) -> Result<()> {
    if upstream.via != Via::default() {
        return reject(
            400,
            "a pool proxy has no via; choose how clients reach it in each subscription",
        );
    }
    upstream
        .validate()
        .or_else(|error| reject(400, format!("pool proxy “{}”: {error:#}", upstream.name)))
}
/// Pool proxies one owner keeps have distinct names, so the picks of one
/// subscription do too.
fn pool_name_taken(nodes: &[PoolNode], owner: &str, name: &str, except: Option<&str>) -> bool {
    nodes.iter().any(|node| {
        node.owner_id == owner && node.upstream.name == name && Some(node.id.as_str()) != except
    })
}
/// Checks a template's pool picks for `actor`: each one exists, and a pick
/// the record did not already have is a proxy the actor can see. Then the
/// picks must resolve without leaving one out, which also checks names and
/// chains across the written and picked proxies.
fn check_picks(
    conn: &Connection,
    actor: &Actor,
    template: &Template,
    kept: &Template,
) -> Result<()> {
    let pool = picked(conn, template)?;
    for pick in &template.pool {
        let known = kept.pool.iter().any(|old| old.id == pick.id);
        match pool.iter().find(|node| node.id == pick.id) {
            Some(node) if known || sees(conn, actor, &node.tenant_id, &node.owner_id)? => {}
            _ => return reject(400, format!("pool proxy {} does not exist", pick.id)),
        }
    }
    let (resolved, skipped) = template.resolve(&pool);
    if let Some(skip) = skipped.first() {
        return reject(
            400,
            format!("pool proxy “{}”: {}", skip.rule_name, skip.reason),
        );
    }
    resolved
        .validate()
        .or_else(|error| reject(400, format!("{error:#}")))
}
/// A record's entries, with its pool picks as they are in the pool now.
fn render_record(conn: &Connection, record: &Subscription) -> Result<Rendered> {
    let candidates = candidates(conn, record)?;
    let (template, skipped) = record.template.resolve(&picked(conn, &record.template)?);
    let mut rendered = subscription::render(record.format, &template, &candidates)?;
    rendered.skipped.extend(skipped);
    Ok(rendered)
}
fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 120
        || name.trim() != name
        || name.chars().any(char::is_control)
    {
        return reject(
            400,
            "subscription name must contain 1..120 bytes without surrounding whitespace or control characters",
        );
    }
    Ok(())
}
fn validate_settings(settings: &Settings) -> Result<()> {
    validate_name(&settings.name)?;
    if let Err(error) = settings.validate() {
        return reject(400, format!("{error:#}"));
    }
    Ok(())
}
/// A blank note is no note.
fn note(value: Option<String>) -> Option<String> {
    value
        .map(|note| note.trim().to_owned())
        .filter(|note| !note.is_empty())
}
fn expiry(days: u32) -> Result<i64> {
    subscription::expiry(now_ms(), days).or_else(|error| reject(400, format!("{error:#}")))
}
fn read_record(conn: &Connection, id: &str) -> Result<Option<Subscription>> {
    let value: Option<String> = conn
        .query_row(
            "SELECT value FROM metadata WHERE key=?1",
            [record_key(id)],
            |r| r.get(0),
        )
        .optional()?;
    Ok(value.map(|s| serde_json::from_str(&s)).transpose()?)
}
fn write_record(tx: &Transaction<'_>, record: &Subscription) -> Result<()> {
    tx.execute(
        "INSERT INTO metadata(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![record_key(&record.id), serde_json::to_string(record)?],
    )?;
    Ok(())
}
fn owner_is_system_admin(conn: &Connection, tenant: &str, owner: &str) -> Result<bool> {
    Ok(conn
        .query_row(
            "SELECT role='system_admin' FROM users WHERE id=?1 AND tenant_id=?2",
            params![owner, tenant],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(false))
}
/// Who sees what an owner keeps here, subscriptions and pool proxies alike:
/// system administrators everything, tenant administrators what users of
/// their tenant other than system administrators keep, others their own.
fn sees(conn: &Connection, actor: &Actor, tenant: &str, owner: &str) -> Result<bool> {
    if actor.role == Role::SystemAdmin {
        return Ok(true);
    }
    if !actor.permits_tenant(tenant) {
        return Ok(false);
    }
    if actor.id == owner {
        return Ok(true);
    }
    Ok(actor.role == Role::TenantAdmin && !owner_is_system_admin(conn, tenant, owner)?)
}
fn visible(conn: &Connection, actor: &Actor, record: &Subscription) -> Result<bool> {
    sees(conn, actor, &record.tenant_id, &record.owner_id)
}
fn manager(conn: &Connection, actor: &Actor, record: &Subscription) -> Result<()> {
    if !actor.may_write() {
        return reject(403, "read-only users cannot manage subscriptions");
    }
    if !visible(conn, actor, record)? {
        return reject(403, "subscription belongs to another user or tenant");
    }
    Ok(())
}
/// The pool proxy `id`, once `actor` may change it.
fn pool_manager(conn: &Connection, actor: &Actor, id: &str) -> Result<PoolNode> {
    if !actor.may_write() {
        return reject(403, "read-only users cannot change the pool");
    }
    match read_pool_node(conn, id)? {
        Some(node) if sees(conn, actor, &node.tenant_id, &node.owner_id)? => Ok(node),
        _ => reject(404, "pool proxy not found"),
    }
}
fn pool_view(
    conn: &Connection,
    actor: &Actor,
    node: &PoolNode,
    nodes: &[PoolNode],
    subscriptions: &[Subscription],
) -> Result<PoolNodeView> {
    let mut used_by = vec![];
    let mut other_uses = 0;
    for record in subscriptions {
        if !record.template.pool.iter().any(|pick| pick.id == node.id) {
            continue;
        }
        if !visible(conn, actor, record)? {
            other_uses += 1;
            continue;
        }
        let riders = record
            .template
            .pool
            .iter()
            .filter(|pick| pick.via == Via::Proxy(node.id.clone()))
            .filter_map(|pick| nodes.iter().find(|other| other.id == pick.id))
            .map(|rider| rider.upstream.name.clone())
            .collect();
        used_by.push(PoolUse {
            id: record.id.clone(),
            name: record.name.clone(),
            riders,
        });
    }
    Ok(PoolNodeView {
        id: node.id.clone(),
        owner_id: node.owner_id.clone(),
        created_at_ms: node.created_at_ms,
        upstream: node.upstream.clone(),
        used_by,
        other_uses,
    })
}
fn owner_actor(conn: &Connection, actor: &Actor, owner: Option<&str>) -> Result<Actor> {
    let Some(owner) = owner else {
        if !actor.may_write() {
            return reject(403, "read-only users cannot create subscriptions");
        }
        return Ok(actor.clone());
    };
    super::accounts::require_user_manager(conn, actor, owner)
}
impl Store {
    pub fn create_subscription(
        &self,
        actor: &Actor,
        owner: Option<&str>,
        settings: Settings,
        expires_in_days: u32,
    ) -> Result<(SubscriptionView, String)> {
        validate_settings(&settings)?;
        let expires_at_ms = expiry(expires_in_days)?;
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        let owner = owner_actor(&tx, actor, owner)?;
        check_picks(&tx, actor, &settings.template, &Template::default())?;
        let existing: u64 = tx.query_row(
            "SELECT COUNT(*) FROM metadata WHERE key GLOB 'subscription:*' AND key NOT GLOB 'subscription_token:*' AND json_extract(value,'$.owner_id')=?1",
            [&owner.id],
            |r| r.get(0),
        )?;
        if existing >= MAX_SUBSCRIPTIONS as u64 {
            return reject(
                409,
                format!("a user may keep at most {MAX_SUBSCRIPTIONS} subscriptions"),
            );
        }
        let value = subscription::token();
        let record = Subscription {
            id: Uuid::new_v4().to_string(),
            tenant_id: owner.tenant_id.clone(),
            owner_id: owner.id.clone(),
            name: settings.name,
            format: settings.format,
            template: settings.template,
            token_hash: subscription::token_hash(&value),
            created_at_ms: now_ms(),
            expires_at_ms: Some(expires_at_ms),
            last_used_ms: None,
            uses: 0,
            allow_sources: settings.allow_sources,
            previous_token_hash: None,
            previous_token_expires_at_ms: None,
            note: note(settings.note),
        };
        write_record(&tx, &record)?;
        tx.execute(
            "INSERT INTO metadata(key,value) VALUES(?1,?2)",
            params![index_key(&record.token_hash), record.id],
        )?;
        audit(
            &tx,
            &actor.id,
            "subscription.create",
            &record.id,
            &serde_json::json!({"owner_id":record.owner_id,"format":record.format,"name":record.name}).to_string(),
        )?;
        tx.commit()?;
        Ok((SubscriptionView::from(&record), value))
    }

    pub fn subscriptions(&self, actor: &Actor) -> Result<Vec<SubscriptionView>> {
        let conn = self.0.lock().unwrap();
        let mut views = vec![];
        for record in all_subscriptions(&conn)? {
            if visible(&conn, actor, &record)? {
                views.push(SubscriptionView::from(&record));
            }
        }
        Ok(views)
    }

    pub fn subscription(&self, actor: &Actor, id: &str) -> Result<SubscriptionView> {
        let conn = self.0.lock().unwrap();
        let record = read_record(&conn, id)?.context("subscription not found")?;
        if !visible(&conn, actor, &record)? {
            return reject(403, "subscription belongs to another user or tenant");
        }
        Ok(SubscriptionView::from(&record))
    }

    /// Changes a link's settings in place: the token, owner, creation time
    /// and usage counters stay. `expires_in_days` restarts the expiry from
    /// now; `None` keeps the current one. Editing needs the rights that
    /// managing the link and creating one for its owner need.
    pub fn update_subscription(
        &self,
        actor: &Actor,
        id: &str,
        settings: Settings,
        expires_in_days: Option<u32>,
    ) -> Result<SubscriptionView> {
        validate_settings(&settings)?;
        let expires_at_ms = expires_in_days.map(expiry).transpose()?;
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        let mut record = read_record(&tx, id)?.context("subscription not found")?;
        manager(&tx, actor, &record)?;
        if actor.id != record.owner_id {
            super::accounts::require_user_manager(&tx, actor, &record.owner_id)?;
        }
        check_picks(&tx, actor, &settings.template, &record.template)?;
        record.name = settings.name;
        record.format = settings.format;
        record.template = settings.template;
        record.allow_sources = settings.allow_sources;
        record.note = note(settings.note);
        if let Some(expiry) = expires_at_ms {
            record.expires_at_ms = Some(expiry);
        }
        write_record(&tx, &record)?;
        audit(
            &tx,
            &actor.id,
            "subscription.update",
            &record.id,
            &serde_json::json!({"owner_id":record.owner_id,"format":record.format,"name":record.name}).to_string(),
        )?;
        tx.commit()?;
        Ok(SubscriptionView::from(&record))
    }

    /// Issues a new token. With `grace_minutes` above zero the replaced token
    /// keeps working until the grace period ends; only the token this
    /// rotation replaces is kept, so an earlier one stops at once.
    pub fn rotate_subscription(
        &self,
        actor: &Actor,
        id: &str,
        grace_minutes: u32,
    ) -> Result<(SubscriptionView, String)> {
        if grace_minutes > MAX_ROTATION_GRACE_MINUTES {
            return reject(
                400,
                format!("rotation grace period must be 0..={MAX_ROTATION_GRACE_MINUTES} minutes"),
            );
        }
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        let mut record = read_record(&tx, id)?.context("subscription not found")?;
        manager(&tx, actor, &record)?;
        let old = record.token_hash.clone();
        if let Some(previous) = record.previous_token_hash.take() {
            tx.execute("DELETE FROM metadata WHERE key=?1", [index_key(&previous)])?;
        }
        record.previous_token_expires_at_ms = None;
        if grace_minutes > 0 {
            record.previous_token_hash = Some(old);
            record.previous_token_expires_at_ms =
                Some(now_ms().saturating_add(i64::from(grace_minutes) * 60_000));
        } else {
            tx.execute("DELETE FROM metadata WHERE key=?1", [index_key(&old)])?;
        }
        let value = subscription::token();
        record.token_hash = subscription::token_hash(&value);
        record.last_used_ms = None;
        record.uses = 0;
        write_record(&tx, &record)?;
        tx.execute(
            "INSERT INTO metadata(key,value) VALUES(?1,?2)",
            params![index_key(&record.token_hash), record.id],
        )?;
        audit(
            &tx,
            &actor.id,
            "subscription.rotate",
            &record.id,
            &serde_json::json!({"owner_id":record.owner_id,"grace_minutes":grace_minutes})
                .to_string(),
        )?;
        tx.commit()?;
        Ok((SubscriptionView::from(&record), value))
    }

    /// The address links are shown with, when one is set; see
    /// [`subscription::link_base`].
    pub fn subscription_link_base(&self) -> Result<Option<String>> {
        self.metadata(LINK_BASE_KEY)
    }
    /// Sets or, with `None` or blank, clears the link address. Only system
    /// administrators change it, since every user's links carry it.
    pub fn set_subscription_link_base(
        &self,
        actor: &Actor,
        value: Option<&str>,
    ) -> Result<Option<String>> {
        if actor.role != Role::SystemAdmin {
            return reject(403, "system administrator required");
        }
        let value = value
            .filter(|value| !value.trim().is_empty())
            .map(|value| {
                subscription::link_base(value).or_else(|error| reject(400, format!("{error:#}")))
            })
            .transpose()?;
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        match &value {
            Some(base) => tx.execute(
                "INSERT INTO metadata(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![LINK_BASE_KEY, base],
            )?,
            None => tx.execute("DELETE FROM metadata WHERE key=?1", [LINK_BASE_KEY])?,
        };
        audit(
            &tx,
            &actor.id,
            "subscription.link_base",
            LINK_BASE_KEY,
            &serde_json::json!({ "link_base": value }).to_string(),
        )?;
        tx.commit()?;
        Ok(value)
    }

    pub fn delete_subscription(&self, actor: &Actor, id: &str) -> Result<()> {
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        let record = read_record(&tx, id)?.context("subscription not found")?;
        manager(&tx, actor, &record)?;
        tx.execute("DELETE FROM metadata WHERE key=?1", [record_key(id)])?;
        for hash in std::iter::once(&record.token_hash).chain(&record.previous_token_hash) {
            tx.execute("DELETE FROM metadata WHERE key=?1", [index_key(hash)])?;
        }
        audit(
            &tx,
            &actor.id,
            "subscription.delete",
            id,
            &serde_json::json!({"owner_id":record.owner_id}).to_string(),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The pool proxies `actor` can see, by name, each with the
    /// subscriptions that pick it.
    pub fn subscription_pool(&self, actor: &Actor) -> Result<Vec<PoolNodeView>> {
        let conn = self.0.lock().unwrap();
        let nodes = pool_nodes(&conn)?;
        let subscriptions = all_subscriptions(&conn)?;
        let mut views = vec![];
        for node in &nodes {
            if sees(&conn, actor, &node.tenant_id, &node.owner_id)? {
                views.push(pool_view(&conn, actor, node, &nodes, &subscriptions)?);
            }
        }
        Ok(views)
    }

    /// Adds proxies to `actor`'s pool, all or none, as when pasting a list
    /// of links.
    pub fn add_pool_nodes(
        &self,
        actor: &Actor,
        upstreams: Vec<Upstream>,
    ) -> Result<Vec<PoolNodeView>> {
        if !actor.may_write() {
            return reject(403, "read-only users cannot change the pool");
        }
        if upstreams.is_empty() {
            return reject(400, "add at least one proxy");
        }
        for upstream in &upstreams {
            validate_pool_proxy(upstream)?;
        }
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        let mut nodes = pool_nodes(&tx)?;
        let kept = nodes
            .iter()
            .filter(|node| node.owner_id == actor.id)
            .count();
        if kept + upstreams.len() > MAX_POOL {
            return reject(
                409,
                format!("a user keeps at most {MAX_POOL} proxies in the pool"),
            );
        }
        let mut views = vec![];
        for upstream in upstreams {
            if pool_name_taken(&nodes, &actor.id, &upstream.name, None) {
                return reject(
                    400,
                    format!("the pool already has a proxy named “{}”", upstream.name),
                );
            }
            let node = PoolNode {
                id: Uuid::new_v4().to_string(),
                tenant_id: actor.tenant_id.clone(),
                owner_id: actor.id.clone(),
                created_at_ms: now_ms(),
                upstream,
            };
            write_pool_node(&tx, &node)?;
            audit(
                &tx,
                &actor.id,
                "subscription.pool.create",
                &node.id,
                &serde_json::json!({"name": node.upstream.name, "type": node.upstream.kind})
                    .to_string(),
            )?;
            views.push(PoolNodeView {
                id: node.id.clone(),
                owner_id: node.owner_id.clone(),
                created_at_ms: node.created_at_ms,
                upstream: node.upstream.clone(),
                used_by: vec![],
                other_uses: 0,
            });
            nodes.push(node);
        }
        tx.commit()?;
        Ok(views)
    }

    /// Changes a pool proxy in place; every subscription that picks it
    /// serves the change on its next fetch.
    pub fn update_pool_node(
        &self,
        actor: &Actor,
        id: &str,
        upstream: Upstream,
    ) -> Result<PoolNodeView> {
        validate_pool_proxy(&upstream)?;
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        let mut node = pool_manager(&tx, actor, id)?;
        let nodes = pool_nodes(&tx)?;
        if pool_name_taken(&nodes, &node.owner_id, &upstream.name, Some(id)) {
            return reject(
                400,
                format!("the pool already has a proxy named “{}”", upstream.name),
            );
        }
        node.upstream = upstream;
        write_pool_node(&tx, &node)?;
        audit(
            &tx,
            &actor.id,
            "subscription.pool.update",
            id,
            &serde_json::json!({"name": node.upstream.name, "type": node.upstream.kind})
                .to_string(),
        )?;
        let view = pool_view(
            &tx,
            actor,
            &node,
            &pool_nodes(&tx)?,
            &all_subscriptions(&tx)?,
        )?;
        tx.commit()?;
        Ok(view)
    }

    /// Deletes a pool proxy. While subscriptions pick it, only with `force`,
    /// which takes it out of them; a proxy that dialed through it then
    /// waits for a new choice instead of being dialed directly.
    pub fn delete_pool_node(&self, actor: &Actor, id: &str, force: bool) -> Result<()> {
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        let node = pool_manager(&tx, actor, id)?;
        let users: Vec<Subscription> = all_subscriptions(&tx)?
            .into_iter()
            .filter(|record| record.template.pool.iter().any(|pick| pick.id == id))
            .collect();
        if !users.is_empty() && !force {
            let mut names = vec![];
            for record in &users {
                if visible(&tx, actor, record)? {
                    names.push(format!("“{}”", record.name));
                }
            }
            let others = users.len() - names.len();
            if others > 0 {
                names.push(format!("{others} other"));
            }
            return reject(
                409,
                format!(
                    "“{}” is in {} subscription(s): {}; delete it with force=true to take it out of them",
                    node.upstream.name,
                    users.len(),
                    names.join(", ")
                ),
            );
        }
        for mut record in users.iter().cloned() {
            record.template.pool.retain(|pick| pick.id != id);
            write_record(&tx, &record)?;
        }
        tx.execute("DELETE FROM metadata WHERE key=?1", [pool_key(id)])?;
        audit(
            &tx,
            &actor.id,
            "subscription.pool.delete",
            id,
            &serde_json::json!({"name": node.upstream.name, "subscriptions": users.len()})
                .to_string(),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Renders a managed subscription after checking visibility.
    pub fn render_subscription(&self, actor: &Actor, id: &str) -> Result<Rendered> {
        let conn = self.0.lock().unwrap();
        let record = read_record(&conn, id)?.context("subscription not found")?;
        if !visible(&conn, actor, &record)? {
            return reject(403, "subscription belongs to another user or tenant");
        }
        render_record(&conn, &record)
    }

    /// Public rendering by opaque token. The token is independent of a login
    /// session and can be rotated or deleted without touching the account.
    /// `source` is the client address; a source outside the link's
    /// `allow_sources` gets the same answer as an unknown token.
    pub fn render_public_subscription(&self, token: &str, source: IpAddr) -> Result<Rendered> {
        if !token.starts_with(subscription::TOKEN_PREFIX)
            || token.len() != subscription::TOKEN_PREFIX.len() + 64
            || !token[subscription::TOKEN_PREFIX.len()..]
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return reject(401, "subscription token invalid or expired");
        }
        let hash = subscription::token_hash(token);
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        let id: Option<String> = tx
            .query_row(
                "SELECT value FROM metadata WHERE key=?1",
                [index_key(&hash)],
                |r| r.get(0),
            )
            .optional()?;
        let Some(record) = id
            .as_deref()
            .map(|id| read_record(&tx, id))
            .transpose()?
            .flatten()
        else {
            return reject(401, "subscription token invalid or expired");
        };
        if !record.accepts(&hash, now_ms()) {
            if record.previous_token_hash.as_deref() == Some(hash.as_str()) {
                // The grace period is over: forget the old token for good.
                let mut updated = record.clone();
                updated.previous_token_hash = None;
                updated.previous_token_expires_at_ms = None;
                write_record(&tx, &updated)?;
                tx.execute("DELETE FROM metadata WHERE key=?1", [index_key(&hash)])?;
                tx.commit()?;
            }
            return reject(401, "subscription token invalid or expired");
        }
        if record
            .expires_at_ms
            .is_some_and(|expiry| expiry <= now_ms())
            || !record.permits_source(source)
        {
            return reject(401, "subscription token invalid or expired");
        }
        let enabled: bool = tx
            .query_row(
                "SELECT disabled=0 FROM users WHERE id=?1 AND tenant_id=?2",
                params![record.owner_id, record.tenant_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(false);
        if !enabled {
            return reject(401, "subscription token invalid or expired");
        }
        let mut rendered = render_record(&tx, &record)?;
        if rendered.entries.is_empty() {
            return reject(
                409,
                "subscription has no entries this client format can use",
            );
        }
        if record
            .last_used_ms
            .is_none_or(|last| now_ms().saturating_sub(last) >= 60_000)
        {
            let mut updated = record.clone();
            updated.last_used_ms = Some(now_ms());
            updated.uses = updated.uses.saturating_add(1);
            write_record(&tx, &updated)?;
        }
        rendered.usage = usage(&tx, &record.owner_id)?;
        rendered.title = Some(record.name.clone());
        tx.commit()?;
        Ok(rendered)
    }
}

/// What the owner's user budget and plan entitlement say, for the
/// `Subscription-Userinfo` header. Tenant and node budgets are shared with
/// other users and are not reported.
fn usage(conn: &Connection, owner: &str) -> Result<Usage> {
    let mut usage = Usage::default();
    if let Some(budget) = super::budgets::user_budget(conn, owner)? {
        // A plan that resets reports the current cycle: use and room since its start.
        let baseline = super::commerce::cycle_baseline(conn, owner, &budget.id)?.unwrap_or(0);
        usage.used_bytes = Some(budget.consumed_bytes.saturating_sub(baseline));
        // A plan without a traffic cap raises the limit to the counter
        // maximum; there is no total to report.
        if budget.limit_bytes < MAX_COUNTER {
            usage.total_bytes = Some(budget.limit_bytes.saturating_sub(baseline));
        }
    }
    if let Some(plan) = super::commerce::plan(conn, owner)? {
        // A plan refunded before its end lapsed early; its stored end is
        // not when it stopped.
        if plan.state != crate::commerce::EntitlementState::Lapsed || plan.expires_at_ms <= now_ms()
        {
            usage.expires_at_ms = Some(plan.expires_at_ms);
        }
    }
    Ok(usage)
}

fn candidates(conn: &Connection, record: &Subscription) -> Result<Vec<Candidate>> {
    let mut q = conn.prepare(
        "SELECT n.id,n.name,c.config_json FROM nodes n JOIN config_history c ON c.node_id=n.id AND c.revision=n.desired_revision WHERE n.tenant_id=?1 ORDER BY n.name,n.id",
    )?;
    let nodes: Vec<(String, String, String)> = q
        .query_map([&record.tenant_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    drop(q);
    let mut candidates = vec![];
    for (node_id, node_name, config_json) in nodes {
        let profile = super::node_profiles::read(conn, &node_id)?;
        if profile.settings.lifecycle(now_ms()) != NodeLifecycle::Active {
            continue;
        }
        let config: NodeConfig = serde_json::from_str(&config_json)?;
        for rule in config.rules {
            if rule.owner_id != record.owner_id || rule.tenant_id != record.tenant_id {
                continue;
            }
            candidates.push(Candidate {
                node_name: node_name.clone(),
                node_tags: profile.settings.tags.clone(),
                rule,
            });
        }
    }
    Ok(candidates)
}
