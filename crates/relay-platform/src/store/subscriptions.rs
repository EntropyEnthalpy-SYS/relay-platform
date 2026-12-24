//! Client subscriptions persisted in `metadata`, so schema v5 and the recovery
//! journal remain unchanged. Token hashes are indexed separately from records.
use super::*;
use crate::node::NodeLifecycle;
use crate::subscription::routing::{
    self, Catalog, MAX_TEMPLATES, Routing, StoredTemplate, TemplateUse, TemplateView,
};
use crate::subscription::{
    self, Candidate, MAX_CATEGORIES, MAX_POOL, MAX_ROTATION_GRACE_MINUTES, MAX_SUBSCRIPTIONS,
    PoolNode, PoolNodeView, PoolUse, Rendered, Settings, Skipped, Subscription, SubscriptionView,
    Template, Upstream, Usage, Via,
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
/// Categories sit beside the subscriptions and pool proxies they sort, as a
/// JSON list, so older versions keep them when they rewrite a record and
/// nothing that renders a link reads them. `kind` is [`SUBSCRIPTION`] or
/// [`POOL`].
fn category_key(kind: &str, id: &str) -> String {
    format!("subscription_category:{kind}:{id}")
}
const SUBSCRIPTION: &str = "subscription";
const POOL: &str = "pool";
/// The most items one call to [`Store::categorize`] changes.
const MAX_CATEGORIZED: usize = 2000;
fn read_categories(conn: &Connection, kind: &str, id: &str) -> Result<Vec<String>> {
    let value: Option<String> = conn
        .query_row(
            "SELECT value FROM metadata WHERE key=?1",
            [category_key(kind, id)],
            |r| r.get(0),
        )
        .optional()?;
    Ok(value
        .map(|s| serde_json::from_str(&s))
        .transpose()?
        .unwrap_or_default())
}
/// Stores `categories`; none deletes the key.
fn write_categories(
    tx: &Transaction<'_>,
    kind: &str,
    id: &str,
    categories: &[String],
) -> Result<()> {
    if categories.is_empty() {
        tx.execute(
            "DELETE FROM metadata WHERE key=?1",
            [category_key(kind, id)],
        )?;
    } else {
        tx.execute(
            "INSERT INTO metadata(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![category_key(kind, id), serde_json::to_string(categories)?],
        )?;
    }
    Ok(())
}
/// Categories as one item may have them.
fn checked_categories(values: &[String]) -> Result<Vec<String>> {
    let categories =
        subscription::categories(values).or_else(|error| reject(400, format!("{error:#}")))?;
    if categories.len() > MAX_CATEGORIES {
        return reject(
            400,
            format!("an item has at most {MAX_CATEGORIES} categories"),
        );
    }
    Ok(categories)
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
/// A record's entries, with its pool picks as they are in the pool now and
/// its routing template as it is now.
fn render_record(conn: &Connection, record: &Subscription) -> Result<Rendered> {
    let candidates = candidates(conn, record)?;
    let (template, skipped) = record.template.resolve(&picked(conn, &record.template)?);
    let (id, routing) = effective_routing(conn, record)?;
    let mut rendered = subscription::render(record.format, &template, &routing, &candidates)?;
    rendered.skipped.extend(skipped);
    if let Some(picked) = record.routing.as_ref().filter(|picked| **picked != id) {
        rendered.skipped.push(Skipped {
            rule_id: "routing".into(),
            rule_name: picked.clone(),
            reason: "this routing template no longer exists; the default template is used".into(),
        });
    }
    Ok(rendered)
}

/// Routing templates sit beside the subscriptions, like the pool; older
/// versions read only `subscription:*` and do not see them.
fn routing_key(id: &str) -> String {
    format!("subscription_routing:{id}")
}
/// Each user's default template, by id; none means [`routing::BALANCED`].
fn routing_default_key(owner: &str) -> String {
    format!("subscription_routing_default:{owner}")
}
fn read_routing(conn: &Connection, id: &str) -> Result<Option<StoredTemplate>> {
    let value: Option<String> = conn
        .query_row(
            "SELECT value FROM metadata WHERE key=?1",
            [routing_key(id)],
            |r| r.get(0),
        )
        .optional()?;
    Ok(value.map(|s| serde_json::from_str(&s)).transpose()?)
}
fn write_routing(tx: &Transaction<'_>, stored: &StoredTemplate) -> Result<()> {
    tx.execute(
        "INSERT INTO metadata(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![routing_key(&stored.id), serde_json::to_string(stored)?],
    )?;
    Ok(())
}
fn all_routing(conn: &Connection) -> Result<Vec<StoredTemplate>> {
    let mut q = conn.prepare(
        "SELECT value FROM metadata WHERE key GLOB 'subscription_routing:*' ORDER BY json_extract(value,'$.name'),key",
    )?;
    q.query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .map(|value| serde_json::from_str(&value).context("invalid stored routing template"))
        .collect()
}
/// The rules of template `id`, built-in or stored, if it exists.
fn lookup_routing(conn: &Connection, id: &str) -> Result<Option<Routing>> {
    if let Some(routing) = routing::builtin(id) {
        return Ok(Some(routing));
    }
    Ok(read_routing(conn, id)?.map(|stored| stored.routing))
}
/// `owner`'s default template: the one they set while it exists, else
/// the balanced built-in.
fn default_routing(conn: &Connection, owner: &str) -> Result<String> {
    let id: Option<String> = conn
        .query_row(
            "SELECT value FROM metadata WHERE key=?1",
            [routing_default_key(owner)],
            |r| r.get(0),
        )
        .optional()?;
    Ok(match id {
        Some(id) if lookup_routing(conn, &id)?.is_some() => id,
        _ => routing::BALANCED.into(),
    })
}
/// The template a record routes with, by id: its pick, else 全部走代理 for
/// a record from before templates that sent everything to the proxy, else
/// its owner's default. A picked template deleted since falls back to the
/// default.
fn effective_routing(conn: &Connection, record: &Subscription) -> Result<(String, Routing)> {
    let picked = record
        .routing
        .clone()
        .or_else(|| record.template.all_proxy.then(|| routing::ALL_PROXY.into()));
    if let Some(id) = picked
        && let Some(routing) = lookup_routing(conn, &id)?
    {
        return Ok((id, routing));
    }
    let id = default_routing(conn, &record.owner_id)?;
    let routing = lookup_routing(conn, &id)?.unwrap_or_default();
    Ok((id, routing))
}
/// Checks the template a subscription picks: a built-in, a template the
/// actor can see, or the one the record already has. A record from before
/// templates that sent everything to the proxy picks 全部走代理, and
/// `all_proxy` stays `true` exactly while that template is picked, so a
/// version without templates routes the link the same way.
fn check_routing(
    conn: &Connection,
    actor: &Actor,
    settings: &mut Settings,
    kept: Option<&str>,
) -> Result<()> {
    if settings.routing.is_none() && settings.template.all_proxy {
        settings.routing = Some(routing::ALL_PROXY.into());
    }
    if let Some(id) = &settings.routing
        && routing::builtin(id).is_none()
    {
        match read_routing(conn, id)? {
            Some(stored)
                if kept == Some(id.as_str())
                    || sees(conn, actor, &stored.tenant_id, &stored.owner_id)? => {}
            _ => return reject(400, format!("routing template {id} does not exist")),
        }
    }
    settings.template.all_proxy = settings.routing.as_deref() == Some(routing::ALL_PROXY);
    Ok(())
}
/// Takes the stored templates `ids` out of every subscription that picks
/// them and every default that names them, then deletes them: those
/// subscriptions follow their owner's default from then on.
pub(super) fn drop_routing(tx: &Transaction<'_>, ids: &[String]) -> Result<()> {
    for mut record in all_subscriptions(tx)? {
        if record.routing.as_ref().is_some_and(|id| ids.contains(id)) {
            record.routing = None;
            write_record(tx, &record)?;
        }
    }
    for id in ids {
        tx.execute(
            "DELETE FROM metadata WHERE key GLOB 'subscription_routing_default:*' AND value=?1",
            [id],
        )?;
        tx.execute("DELETE FROM metadata WHERE key=?1", [routing_key(id)])?;
    }
    Ok(())
}
/// Deletes a user's own templates and default along with the account.
pub(super) fn drop_user_routing(tx: &Transaction<'_>, owner: &str) -> Result<()> {
    let ids: Vec<String> = all_routing(tx)?
        .into_iter()
        .filter(|stored| stored.owner_id == owner)
        .map(|stored| stored.id)
        .collect();
    drop_routing(tx, &ids)?;
    tx.execute(
        "DELETE FROM metadata WHERE key=?1",
        [routing_default_key(owner)],
    )?;
    Ok(())
}
/// The stored template `id`, once `actor` may change it.
fn routing_manager(conn: &Connection, actor: &Actor, id: &str) -> Result<StoredTemplate> {
    if !actor.may_write() {
        return reject(403, "read-only users cannot change routing templates");
    }
    match read_routing(conn, id)? {
        Some(stored) if sees(conn, actor, &stored.tenant_id, &stored.owner_id)? => Ok(stored),
        _ => reject(404, "routing template not found"),
    }
}
/// A template's name and rules as a user may store them.
fn checked_routing(name: &str, routing: Routing) -> Result<Routing> {
    routing::validate_name(name).or_else(|error| reject(400, format!("{error:#}")))?;
    routing
        .normalized()
        .or_else(|error| reject(400, format!("{error:#}")))
}
fn routing_name_taken(
    conn: &Connection,
    owner: &str,
    name: &str,
    except: Option<&str>,
) -> Result<bool> {
    Ok(all_routing(conn)?.iter().any(|stored| {
        stored.owner_id == owner && stored.name == name && Some(stored.id.as_str()) != except
    }))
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
        categories: read_categories(conn, POOL, &node.id)?,
    })
}
fn subscription_view(conn: &Connection, record: &Subscription) -> Result<SubscriptionView> {
    Ok(SubscriptionView {
        categories: read_categories(conn, SUBSCRIPTION, &record.id)?,
        ..SubscriptionView::from(record)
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
        mut settings: Settings,
        expires_in_days: u32,
    ) -> Result<(SubscriptionView, String)> {
        validate_settings(&settings)?;
        let categories = checked_categories(&settings.categories.take().unwrap_or_default())?;
        let expires_at_ms = expiry(expires_in_days)?;
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        let owner = owner_actor(&tx, actor, owner)?;
        check_picks(&tx, actor, &settings.template, &Template::default())?;
        check_routing(&tx, actor, &mut settings, None)?;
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
            routing: settings.routing,
        };
        write_record(&tx, &record)?;
        write_categories(&tx, SUBSCRIPTION, &record.id, &categories)?;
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
        let view = subscription_view(&tx, &record)?;
        tx.commit()?;
        Ok((view, value))
    }

    pub fn subscriptions(&self, actor: &Actor) -> Result<Vec<SubscriptionView>> {
        let conn = self.0.lock().unwrap();
        let mut views = vec![];
        for record in all_subscriptions(&conn)? {
            if visible(&conn, actor, &record)? {
                views.push(subscription_view(&conn, &record)?);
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
        subscription_view(&conn, &record)
    }

    /// Changes a link's settings in place: the token, owner, creation time
    /// and usage counters stay. `expires_in_days` restarts the expiry from
    /// now; `None` keeps the current one. Editing needs the rights that
    /// managing the link and creating one for its owner need.
    pub fn update_subscription(
        &self,
        actor: &Actor,
        id: &str,
        mut settings: Settings,
        expires_in_days: Option<u32>,
    ) -> Result<SubscriptionView> {
        validate_settings(&settings)?;
        let categories = settings
            .categories
            .take()
            .map(|values| checked_categories(&values))
            .transpose()?;
        let expires_at_ms = expires_in_days.map(expiry).transpose()?;
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        let mut record = read_record(&tx, id)?.context("subscription not found")?;
        manager(&tx, actor, &record)?;
        if actor.id != record.owner_id {
            super::accounts::require_user_manager(&tx, actor, &record.owner_id)?;
        }
        check_picks(&tx, actor, &settings.template, &record.template)?;
        check_routing(&tx, actor, &mut settings, record.routing.as_deref())?;
        record.routing = settings.routing;
        record.name = settings.name;
        record.format = settings.format;
        record.template = settings.template;
        record.allow_sources = settings.allow_sources;
        record.note = note(settings.note);
        if let Some(expiry) = expires_at_ms {
            record.expires_at_ms = Some(expiry);
        }
        write_record(&tx, &record)?;
        if let Some(categories) = categories {
            write_categories(&tx, SUBSCRIPTION, &record.id, &categories)?;
        }
        audit(
            &tx,
            &actor.id,
            "subscription.update",
            &record.id,
            &serde_json::json!({"owner_id":record.owner_id,"format":record.format,"name":record.name}).to_string(),
        )?;
        let view = subscription_view(&tx, &record)?;
        tx.commit()?;
        Ok(view)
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
        let view = subscription_view(&tx, &record)?;
        tx.commit()?;
        Ok((view, value))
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
        write_categories(&tx, SUBSCRIPTION, id, &[])?;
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

    /// The categories, the templates `actor` can use (built-ins first),
    /// each with the subscriptions that route with it, and `actor`'s default.
    pub fn routing_catalog(&self, actor: &Actor) -> Result<Catalog> {
        let conn = self.0.lock().unwrap();
        let mut uses = std::collections::HashMap::<String, (Vec<TemplateUse>, usize)>::new();
        for record in all_subscriptions(&conn)? {
            let (id, _) = effective_routing(&conn, &record)?;
            let entry = uses.entry(id).or_default();
            if visible(&conn, actor, &record)? {
                entry.0.push(TemplateUse {
                    id: record.id.clone(),
                    name: record.name.clone(),
                });
            } else {
                entry.1 += 1;
            }
        }
        let mut view = |id: &str, name: &str, owner: Option<&str>, routing: Routing| {
            let (used_by, other_uses) = uses.remove(id).unwrap_or_default();
            TemplateView {
                id: id.into(),
                name: name.into(),
                builtin: owner.is_none(),
                owner_id: owner.map(str::to_owned),
                routing,
                used_by,
                other_uses,
            }
        };
        let mut templates: Vec<TemplateView> = routing::builtins()
            .into_iter()
            .map(|(id, name, routing)| view(id, name, None, routing))
            .collect();
        for stored in all_routing(&conn)? {
            if sees(&conn, actor, &stored.tenant_id, &stored.owner_id)? {
                templates.push(view(
                    &stored.id,
                    &stored.name,
                    Some(&stored.owner_id),
                    stored.routing,
                ));
            }
        }
        Ok(Catalog {
            categories: routing::categories(),
            templates,
            default: default_routing(&conn, &actor.id)?,
        })
    }

    /// Adds a routing template to `actor`'s own.
    pub fn create_routing_template(
        &self,
        actor: &Actor,
        name: &str,
        routing: Routing,
    ) -> Result<TemplateView> {
        if !actor.may_write() {
            return reject(403, "read-only users cannot change routing templates");
        }
        let routing = checked_routing(name, routing)?;
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        let kept = all_routing(&tx)?
            .iter()
            .filter(|stored| stored.owner_id == actor.id)
            .count();
        if kept >= MAX_TEMPLATES {
            return reject(
                409,
                format!("a user keeps at most {MAX_TEMPLATES} routing templates"),
            );
        }
        if routing_name_taken(&tx, &actor.id, name, None)? {
            return reject(
                400,
                format!("you already have a routing template named “{name}”"),
            );
        }
        let stored = StoredTemplate {
            id: Uuid::new_v4().to_string(),
            tenant_id: actor.tenant_id.clone(),
            owner_id: actor.id.clone(),
            name: name.into(),
            created_at_ms: now_ms(),
            routing,
        };
        write_routing(&tx, &stored)?;
        audit(
            &tx,
            &actor.id,
            "subscription.routing.create",
            &stored.id,
            &serde_json::json!({ "name": stored.name }).to_string(),
        )?;
        tx.commit()?;
        Ok(TemplateView {
            id: stored.id,
            name: stored.name,
            builtin: false,
            owner_id: Some(stored.owner_id),
            routing: stored.routing,
            used_by: vec![],
            other_uses: 0,
        })
    }

    /// Changes a stored template in place: every subscription that routes
    /// with it serves the change on its next fetch.
    pub fn update_routing_template(
        &self,
        actor: &Actor,
        id: &str,
        name: &str,
        routing: Routing,
    ) -> Result<()> {
        let routing = checked_routing(name, routing)?;
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        let mut stored = routing_manager(&tx, actor, id)?;
        if routing_name_taken(&tx, &stored.owner_id, name, Some(id))? {
            return reject(
                400,
                format!("a routing template named “{name}” already exists"),
            );
        }
        stored.name = name.into();
        stored.routing = routing;
        write_routing(&tx, &stored)?;
        audit(
            &tx,
            &actor.id,
            "subscription.routing.update",
            id,
            &serde_json::json!({ "name": stored.name }).to_string(),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Deletes a stored template. While subscriptions pick it or a user has
    /// it as default, only with `force`; those subscriptions then follow
    /// their owner's default, and those users get the balanced built-in.
    pub fn delete_routing_template(&self, actor: &Actor, id: &str, force: bool) -> Result<()> {
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        let stored = routing_manager(&tx, actor, id)?;
        let users: Vec<Subscription> = all_subscriptions(&tx)?
            .into_iter()
            .filter(|record| record.routing.as_deref() == Some(id))
            .collect();
        let defaults: u64 = tx.query_row(
            "SELECT COUNT(*) FROM metadata WHERE key GLOB 'subscription_routing_default:*' AND value=?1",
            [id],
            |r| r.get(0),
        )?;
        if (!users.is_empty() || defaults > 0) && !force {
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
            let mut reasons = vec![];
            if !users.is_empty() {
                reasons.push(format!(
                    "{} subscription(s) use it: {}",
                    users.len(),
                    names.join(", ")
                ));
            }
            if defaults > 0 {
                reasons.push(format!("{defaults} user(s) have it as their default"));
            }
            return reject(
                409,
                format!(
                    "“{}” is in use: {}; delete it with force=true to switch them to the default",
                    stored.name,
                    reasons.join("; ")
                ),
            );
        }
        drop_routing(&tx, &[id.to_owned()])?;
        audit(
            &tx,
            &actor.id,
            "subscription.routing.delete",
            id,
            &serde_json::json!({"name": stored.name, "subscriptions": users.len(), "defaults": defaults})
                .to_string(),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Sets the template `actor`'s subscriptions route with when they pick
    /// none. The balanced built-in is the default without a setting.
    pub fn set_default_routing(&self, actor: &Actor, id: &str) -> Result<String> {
        if !actor.may_write() {
            return reject(403, "read-only users cannot change routing templates");
        }
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        if routing::builtin(id).is_none() {
            match read_routing(&tx, id)? {
                Some(stored) if sees(&tx, actor, &stored.tenant_id, &stored.owner_id)? => {}
                _ => return reject(400, format!("routing template {id} does not exist")),
            }
        }
        if id == routing::BALANCED {
            tx.execute(
                "DELETE FROM metadata WHERE key=?1",
                [routing_default_key(&actor.id)],
            )?;
        } else {
            tx.execute(
                "INSERT INTO metadata(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![routing_default_key(&actor.id), id],
            )?;
        }
        audit(&tx, &actor.id, "subscription.routing.default", id, "{}")?;
        tx.commit()?;
        Ok(id.to_owned())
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
    /// of links; each one gets `categories`.
    pub fn add_pool_nodes(
        &self,
        actor: &Actor,
        upstreams: Vec<Upstream>,
        categories: &[String],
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
        let categories = checked_categories(categories)?;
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
            write_categories(&tx, POOL, &node.id, &categories)?;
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
                categories: categories.clone(),
            });
            nodes.push(node);
        }
        tx.commit()?;
        Ok(views)
    }

    /// Changes a pool proxy in place; every subscription that picks it
    /// serves the change on its next fetch. `categories`, when given,
    /// replace its categories.
    pub fn update_pool_node(
        &self,
        actor: &Actor,
        id: &str,
        upstream: Upstream,
        categories: Option<&[String]>,
    ) -> Result<PoolNodeView> {
        validate_pool_proxy(&upstream)?;
        let categories = categories.map(checked_categories).transpose()?;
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
        if let Some(categories) = &categories {
            write_categories(&tx, POOL, id, categories)?;
        }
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
        write_categories(&tx, POOL, id, &[])?;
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

    /// Takes `remove` off and puts `add` on the subscriptions and pool
    /// proxies named, all or none, each of which `actor` must be able to
    /// change.
    pub fn categorize(
        &self,
        actor: &Actor,
        subscriptions: &[String],
        pool: &[String],
        add: &[String],
        remove: &[String],
    ) -> Result<()> {
        let add = checked_categories(add)?;
        let remove =
            subscription::categories(remove).or_else(|error| reject(400, format!("{error:#}")))?;
        if add.is_empty() && remove.is_empty() {
            return reject(400, "name the categories to add or remove");
        }
        if subscriptions.is_empty() && pool.is_empty() {
            return reject(400, "choose subscriptions or pool proxies");
        }
        if subscriptions.len() + pool.len() > MAX_CATEGORIZED {
            return reject(
                400,
                format!("categorize at most {MAX_CATEGORIZED} items at once"),
            );
        }
        let mut conn = self.0.lock().unwrap();
        let tx = conn.transaction()?;
        let change = |tx: &Transaction<'_>, kind: &str, id: &str, name: &str| -> Result<()> {
            let mut categories = read_categories(tx, kind, id)?;
            categories.retain(|category| !remove.contains(category));
            for category in &add {
                if !categories.contains(category) {
                    categories.push(category.clone());
                }
            }
            if categories.len() > MAX_CATEGORIES {
                return reject(
                    400,
                    format!("“{name}” would have more than {MAX_CATEGORIES} categories"),
                );
            }
            write_categories(tx, kind, id, &categories)
        };
        for id in subscriptions {
            let Some(record) = read_record(&tx, id)? else {
                return reject(404, "subscription not found");
            };
            manager(&tx, actor, &record)?;
            change(&tx, SUBSCRIPTION, id, &record.name)?;
        }
        for id in pool {
            let node = pool_manager(&tx, actor, id)?;
            change(&tx, POOL, id, &node.upstream.name)?;
        }
        audit(
            &tx,
            &actor.id,
            "subscription.categorize",
            "subscription_category",
            &serde_json::json!({"subscriptions": subscriptions, "pool": pool, "add": add, "remove": remove})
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
