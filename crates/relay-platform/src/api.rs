use crate::{
    budget::{Budget, BudgetOverview, BudgetUpdate, NewBudget},
    model::*,
    store::{Actor, Rejection, Role, Scope, Store, reject},
    subscription::{Format, Settings, Template},
};
use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

const LATENCY_BUCKETS: [f64; 11] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

struct ApiMetrics {
    total: AtomicU64,
    success: AtomicU64,
    client_error: AtomicU64,
    server_error: AtomicU64,
    latency_buckets: [AtomicU64; LATENCY_BUCKETS.len()],
    latency_sum_micros: AtomicU64,
    latency_count: AtomicU64,
}

impl Default for ApiMetrics {
    fn default() -> Self {
        Self {
            total: AtomicU64::new(0),
            success: AtomicU64::new(0),
            client_error: AtomicU64::new(0),
            server_error: AtomicU64::new(0),
            latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            latency_sum_micros: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    trusted_proxies: Arc<[std::net::IpAddr]>,
    api_metrics: Arc<ApiMetrics>,
    instance: String,
    login_attempts: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
    second_factor_failures: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
    login_slots: Arc<Semaphore>,
    subscription_hits: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
    sync_queue: crate::sync_queue::SyncQueue,
    /// Ends agent watches so a graceful shutdown need not wait for them.
    stopping: tokio_util::sync::CancellationToken,
}
impl AppState {
    pub fn new(store: Store) -> Self {
        Self {
            sync_queue: crate::sync_queue::SyncQueue::new(store.clone(), 16).unwrap(),
            store,
            trusted_proxies: Arc::default(),
            api_metrics: Arc::new(ApiMetrics::default()),
            instance: uuid::Uuid::new_v4().to_string(),
            login_attempts: Arc::new(Mutex::new(HashMap::new())),
            second_factor_failures: Arc::new(Mutex::new(HashMap::new())),
            login_slots: Arc::new(Semaphore::new(4)),
            subscription_hits: Arc::new(Mutex::new(HashMap::new())),
            stopping: Default::default(),
        }
    }
    pub fn with_trusted_proxies(mut self, addresses: Vec<std::net::IpAddr>) -> Self {
        self.trusted_proxies = addresses.into();
        self
    }
    pub fn with_shutdown(mut self, stopping: tokio_util::sync::CancellationToken) -> Self {
        self.stopping = stopping;
        self
    }
    pub fn with_sync_batch_size(mut self, size: usize) -> anyhow::Result<Self> {
        self.sync_queue = crate::sync_queue::SyncQueue::new(self.store.clone(), size)?;
        Ok(self)
    }
    fn login_allowed(&self, source: String) -> bool {
        let now = Instant::now();
        let mut map = self.login_attempts.lock().unwrap();
        map.retain(|_, (_, until)| *until > now);
        if !map.contains_key(&source) && map.len() >= 4096 {
            return false;
        }
        let entry = map
            .entry(source)
            .or_insert((0, now + Duration::from_secs(300)));
        entry.0 += 1;
        entry.0 <= 30
    }
    /// Wrong second-factor codes are limited per account, independent of source address.
    /// Public subscription polling is capped per token. The map stores hashes,
    /// never the bearer value, and is bounded so random paths cannot grow it.
    fn subscription_allowed(&self, token: &str) -> bool {
        let key = crate::subscription::token_hash(token);
        let now = Instant::now();
        let mut map = self.subscription_hits.lock().unwrap();
        map.retain(|_, (_, until)| *until > now);
        if !map.contains_key(&key) && map.len() >= 4096 {
            return false;
        }
        let entry = map.entry(key).or_insert((0, now + Duration::from_secs(60)));
        entry.0 += 1;
        entry.0 <= 60
    }
    fn second_factor_locked(&self, username: &str, failed: bool) -> bool {
        let now = Instant::now();
        let mut map = self.second_factor_failures.lock().unwrap();
        map.retain(|_, (_, until)| *until > now);
        if failed && map.len() < 4096 {
            map.entry(username.to_owned())
                .or_insert((0, now + Duration::from_secs(300)))
                .0 += 1;
        }
        map.get(username).is_some_and(|(count, _)| *count >= 10)
    }
}

pub struct ApiError(anyhow::Error);
impl From<anyhow::Error> for ApiError {
    fn from(value: anyhow::Error) -> Self {
        Self(value)
    }
}
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = if let Some(error) = self.0.downcast_ref::<Rejection>() {
            (
                StatusCode::from_u16(error.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                error.message.clone(),
            )
        } else {
            tracing::error!(error=%self.0,"API operation failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal operation failed".into(),
            )
        };
        let mut body = serde_json::json!({"error":message});
        if let Some(lines) = self.0.downcast_ref::<crate::shared_rule::LineErrors>()
            && status != StatusCode::INTERNAL_SERVER_ERROR
        {
            body["lines"] = serde_json::json!(lines.0);
        }
        (status, Json(body)).into_response()
    }
}
type ApiResult<T> = Result<Json<T>, ApiError>;

async fn database<T: Send + 'static>(
    store: Store,
    f: impl FnOnce(Store) -> anyhow::Result<T> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(move || f(store))
        .await
        .map_err(|e| ApiError(e.into()))?
        .map_err(ApiError)
}
fn bearer(headers: &HeaderMap) -> anyhow::Result<String> {
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .filter(|s| {
            let secret = s.strip_prefix(crate::store::API_TOKEN_PREFIX).unwrap_or(s);
            secret.len() == 64 && secret.bytes().all(|b| b.is_ascii_hexdigit())
        })
    else {
        return reject(401, "Bearer credential required");
    };
    Ok(token.to_owned())
}
async fn require_session(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let token = bearer(request.headers())?;
    let (actor, scopes) = database(state.store, move |db| db.authenticate(&token)).await?;
    if let Some(scopes) = &scopes
        && !scope_permits(scopes, request.method(), request.uri().path())
    {
        return Err(Rejection {
            status: 403,
            message: "API token scope does not permit this request".into(),
        }
        .into());
    }
    request.extensions_mut().insert(actor);
    request.extensions_mut().insert(TokenScopes(scopes));
    Ok(next.run(request).await)
}
/// The scopes of the API token a request came with; `None` for a session.
#[derive(Clone)]
struct TokenScopes(Option<Vec<Scope>>);
/// API tokens narrow the owner's role: reads need `read`, writes need the
/// scope of their resource. Account security and token management stay
/// limited to interactive sessions, so a token cannot extend itself.
fn scope_permits(scopes: &[Scope], method: &Method, path: &str) -> bool {
    let path = path.strip_prefix("/api/v1/").unwrap_or(path);
    if path.starts_with("account/")
        || path.starts_with("dns/")
        || path.starts_with("wireguard")
        || path.starts_with("federation")
        || path.starts_with("commerce/")
        || path.starts_with("tickets")
        || path == "templates"
        || path.starts_with("templates/")
        || path == "diagnostics/mptcp"
        || (path.starts_with("features/") && method != Method::GET)
        || path.starts_with("recovery/")
        || path.contains("/templates/")
        || path.starts_with("api-tokens")
        || path.ends_with("/mfa/reset")
        || path == "auth/logout"
    {
        return false;
    }
    if path.starts_with("subscriptions") {
        return if method == Method::GET || method == Method::HEAD {
            scopes.contains(&Scope::Read)
        } else {
            scopes.contains(&Scope::UsersWrite)
        };
    }
    if path.starts_with("announcements") {
        return if method == Method::GET || method == Method::HEAD {
            scopes.contains(&Scope::Read)
        } else {
            scopes.contains(&Scope::UsersWrite)
        };
    }
    let needed = if method == Method::GET || method == Method::HEAD || path == "firewall/test" {
        Scope::Read
    } else if path.starts_with("nodes")
        || path.starts_with("configurations/")
        || path.starts_with("shared-rules")
        || path.starts_with("endpoint-groups")
        || path.starts_with("chains")
        || path.starts_with("reverse-tunnels")
        || path.starts_with("speed-tests")
        || path.starts_with("firewall/sets")
    {
        Scope::NodesWrite
    } else if path.starts_with("budgets") {
        Scope::BudgetsWrite
    } else if path.starts_with("users") || path == "tenants" {
        Scope::UsersWrite
    } else {
        return false;
    };
    scopes.contains(&needed)
}
async fn security_headers(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    // Strip both claims together, before login, source ACLs and URL generation.
    if !request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .is_some_and(|peer| state.trusted_proxies.contains(&peer.0.ip()))
    {
        request.headers_mut().remove("x-forwarded-for");
        request.headers_mut().remove("x-forwarded-proto");
    }
    let mut response = next.run(request).await;
    for (name, value) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        (
            "content-security-policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        ),
    ] {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}

async fn api_metrics_middleware(
    State(state): State<AppState>,
    request: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    let started = Instant::now();
    let response = next.run(request).await;
    let micros = started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
    state.api_metrics.total.fetch_add(1, Ordering::Relaxed);
    state
        .api_metrics
        .latency_sum_micros
        .fetch_add(micros, Ordering::Relaxed);
    state
        .api_metrics
        .latency_count
        .fetch_add(1, Ordering::Relaxed);
    for (index, bucket) in LATENCY_BUCKETS.iter().enumerate() {
        if micros <= (*bucket * 1_000_000.0) as u64 {
            state.api_metrics.latency_buckets[index].fetch_add(1, Ordering::Relaxed);
        }
    }
    if response.status().is_success() {
        state.api_metrics.success.fetch_add(1, Ordering::Relaxed);
    } else if response.status().is_server_error() {
        state
            .api_metrics
            .server_error
            .fetch_add(1, Ordering::Relaxed);
    } else {
        state
            .api_metrics
            .client_error
            .fetch_add(1, Ordering::Relaxed);
    }
    response
}

mod wireguard_egress;

pub fn router(state: AppState) -> Router {
    let authenticated = Router::new()
        .route("/api/v1/session", get(session))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/nodes", get(nodes).post(create_node))
        .route("/api/v1/nodes/profiles", post(update_node_profiles))
        .route("/api/v1/nodes/{node}", delete(delete_node))
        .route(
            "/api/v1/nodes/{node}/profile",
            axum::routing::put(update_node_profile),
        )
        .route("/api/v1/nodes/{node}/config", get(config).put(publish))
        .route("/api/v1/nodes/{node}/history", get(history))
        .route("/api/v1/nodes/{node}/rule-notices", get(rule_notices))
        .route("/api/v1/nodes/{node}/credential", get(node_credential))
        .route(
            "/api/v1/nodes/{node}/credential/revoke",
            post(revoke_credential),
        )
        .route(
            "/api/v1/nodes/{node}/credential/replace",
            post(replace_credential),
        )
        .route(
            "/api/v1/nodes/{node}/credential/rotate",
            post(request_rotation),
        )
        .route("/api/v1/nodes/{node}/health", get(node_health))
        .route("/api/v1/nodes/{node}/rollback", post(rollback))
        .route(
            "/api/v1/nodes/{node}/rules/{rule}/ssh",
            get(ssh_host::<false>),
        )
        .route(
            "/api/v1/nodes/{node}/rules/{rule}/ssh/rotate",
            post(ssh_host::<true>),
        )
        .route(
            "/api/v1/nodes/{node}/rules/{rule}/share",
            get(share_gateway_rule),
        )
        .route(
            "/api/v1/nodes/{node}/rules/{rule}/connections",
            get(rule_connections),
        )
        .route(
            "/api/v1/nodes/{node}/rules/{rule}/connections/terminate",
            post(terminate_session),
        )
        .route(
            "/api/v1/nodes/{node}/rules/{rule}/connections/terminations/{id}",
            get(session_termination),
        )
        .route("/api/v1/nodes/{node}/blocks", get(node_blocks))
        .route(
            "/api/v1/nodes/{node}/firewall",
            get(node_firewall).put(bind_node_firewall),
        )
        .route(
            "/api/v1/firewall/sets",
            get(firewall_sets).post(create_firewall_set),
        )
        .route(
            "/api/v1/firewall/sets/{id}",
            get(firewall_set)
                .put(update_firewall_set)
                .delete(delete_firewall_set),
        )
        .route("/api/v1/firewall/test", post(test_firewall))
        .route("/api/v1/nodes/{node}/drain", post(drain))
        .route("/api/v1/topology", get(topology))
        .route("/api/v1/telemetry", get(telemetry))
        .route("/api/v1/history", get(monitoring_history))
        .route("/api/v1/logs", get(logs))
        .route("/api/v1/diagnostics/report", get(diagnostic_report))
        .route("/api/v1/configurations/preview", post(preview_batch))
        .route(
            "/api/v1/configurations/allocate-endpoints",
            post(allocate_endpoints),
        )
        .route("/api/v1/configurations/publish", post(publish_batch))
        .route(
            "/api/v1/shared-rules",
            get(shared_rules).post(create_shared_rule),
        )
        .route("/api/v1/shared-rules/precheck", post(precheck_shared_rule))
        .route("/api/v1/shared-rules/from-rule", post(extend_rule))
        .route(
            "/api/v1/shared-rules/{id}",
            axum::routing::put(update_shared_rule).delete(delete_shared_rule),
        )
        .route("/api/v1/shared-rules/{id}/pause", post(pause_shared_rule))
        .route(
            "/api/v1/endpoint-groups",
            get(endpoint_groups).post(create_endpoint_group),
        )
        .route(
            "/api/v1/endpoint-groups/{id}",
            axum::routing::put(update_endpoint_group).delete(delete_endpoint_group),
        )
        .route("/api/v1/chains", get(chains).post(create_chain))
        .route(
            "/api/v1/chains/{id}",
            axum::routing::put(update_chain).delete(delete_chain),
        )
        .route("/api/v1/chains/{id}/plan", post(plan_chain))
        .route("/api/v1/chains/{id}/apply", post(apply_chain))
        .route(
            "/api/v1/chains/{id}/uses/{entry}/paths",
            get(path_status).put(lock_path).delete(stop_paths),
        )
        .route(
            "/api/v1/chains/{id}/uses/{entry}/paths/{path}/history",
            get(path_history),
        )
        .route(
            "/api/v1/chains/{id}/uses/{entry}/refresh/plan",
            post(plan_chain_refresh),
        )
        .route(
            "/api/v1/chains/{id}/uses/{entry}/refresh",
            post(refresh_chain_use),
        )
        .route(
            "/api/v1/chains/{id}/uses/{entry}/refresh/cancel",
            post(cancel_chain_refresh),
        )
        .route(
            "/api/v1/chains/{id}/uses/{entry}/sync",
            axum::routing::put(set_chain_auto_sync),
        )
        .route(
            "/api/v1/reverse-tunnels",
            get(reverse_tunnels).post(create_reverse_tunnel),
        )
        .route(
            "/api/v1/reverse-tunnels/{id}",
            axum::routing::put(update_reverse_tunnel).delete(delete_reverse_tunnel),
        )
        .route(
            "/api/v1/speed-tests",
            get(speed_tests).post(start_speed_test),
        )
        .route(
            "/api/v1/speed-tests/path",
            get(speed_test_path).post(start_path_speed_test),
        )
        .route(
            "/api/v1/speed-tests/{id}",
            get(speed_test).delete(cancel_speed_test),
        )
        .route("/api/v1/users", get(users).post(create_user))
        .route(
            "/api/v1/users/{user}/revoke-sessions",
            post(revoke_sessions),
        )
        .route("/api/v1/users/{user}/mfa/reset", post(reset_second_factor))
        .route("/api/v1/account/password", post(change_password))
        .route("/api/v1/users/{user}/password", post(reset_user_password))
        .route(
            "/api/v1/users/{user}/disabled",
            axum::routing::put(set_user_disabled),
        )
        .route(
            "/api/v1/users/{user}/note",
            axum::routing::put(set_user_note),
        )
        .route("/api/v1/users/{user}", delete(delete_user))
        .route(
            "/api/v1/users/{user}/rate",
            get(user_rate).put(set_user_rate),
        )
        .route("/api/v1/account/mfa", get(second_factor_status))
        .route("/api/v1/account/mfa/setup", post(begin_second_factor))
        .route("/api/v1/account/mfa/enable", post(enable_second_factor))
        .route("/api/v1/account/mfa/disable", post(disable_second_factor))
        .route("/api/v1/api-tokens", get(api_tokens).post(create_api_token))
        .route("/api/v1/api-tokens/{id}", delete(revoke_api_token))
        .route(
            "/api/v1/subscriptions",
            get(subscriptions).post(create_subscription),
        )
        .route(
            "/api/v1/subscriptions/settings",
            get(subscription_settings).put(set_subscription_settings),
        )
        .route(
            "/api/v1/subscriptions/pool",
            get(subscription_pool).post(add_pool_nodes),
        )
        .route(
            "/api/v1/subscriptions/categories",
            post(categorize_subscriptions),
        )
        .route(
            "/api/v1/subscriptions/routing",
            get(routing_catalog).post(create_routing_template),
        )
        .route(
            "/api/v1/subscriptions/routing/default",
            put(set_default_routing),
        )
        .route(
            "/api/v1/subscriptions/routing/preview",
            post(preview_routing),
        )
        .route(
            "/api/v1/subscriptions/routing/{id}",
            put(update_routing_template).delete(delete_routing_template),
        )
        .route(
            "/api/v1/subscriptions/pool/{id}",
            delete(delete_pool_node).put(update_pool_node),
        )
        .route(
            "/api/v1/subscriptions/{id}",
            get(subscription)
                .put(update_subscription)
                .delete(delete_subscription),
        )
        .route(
            "/api/v1/subscriptions/{id}/rotate",
            post(rotate_subscription),
        )
        .route(
            "/api/v1/subscriptions/{id}/preview",
            get(preview_subscription),
        )
        .route("/api/v1/diagnostics/mptcp", get(mptcp_diagnostics))
        .route("/api/v1/tickets", get(tickets).post(create_ticket))
        .route("/api/v1/templates", get(templates).post(create_template))
        .route("/api/v1/templates/{id}/versions", get(template_versions))
        .route("/api/v1/templates/{id}/diff", get(template_diff))
        .route(
            "/api/v1/templates/{id}/versions/{version}/rollback",
            post(rollback_template),
        )
        .route(
            "/api/v1/templates/{id}",
            axum::routing::put(update_template).delete(delete_template),
        )
        .route("/api/v1/nodes/{node}/templates/{id}", post(apply_template))
        .route(
            "/api/v1/nodes/{node}/templates/{id}/preview",
            post(preview_template),
        )
        .route("/api/v1/templates/{id}/rollout", post(rollout_template))
        .route(
            "/api/v1/templates/{id}/rollouts/{rollout_id}/retry",
            post(retry_rollout),
        )
        .route("/api/v1/tickets/{id}", get(ticket))
        .route("/api/v1/tickets/{id}/messages", post(reply_ticket))
        .route(
            "/api/v1/tickets/{id}/status",
            axum::routing::put(set_ticket_status),
        )
        .route(
            "/api/v1/commerce/gift-codes",
            get(commerce_gift_codes).post(create_gift_code),
        )
        .route(
            "/api/v1/commerce/gift-codes/{id}",
            axum::routing::put(update_gift_code).delete(delete_gift_code),
        )
        .route("/api/v1/commerce/gift-codes/redeem", post(redeem_gift_code))
        .route(
            "/api/v1/commerce/coupons",
            get(commerce_coupons).post(create_coupon),
        )
        .route(
            "/api/v1/commerce/coupons/{id}",
            axum::routing::put(update_coupon).delete(delete_coupon),
        )
        .route(
            "/api/v1/commerce/plans",
            get(commerce_plans).post(create_commerce_plan),
        )
        .route(
            "/api/v1/commerce/plans/{id}",
            axum::routing::put(update_commerce_plan).delete(delete_commerce_plan),
        )
        .route("/api/v1/commerce/wallet", get(commerce_wallet))
        .route("/api/v1/commerce/entitlement", get(own_entitlement))
        .route("/api/v1/commerce/entitlements", get(entitlements))
        .route(
            "/api/v1/commerce/entitlements/{user}/activate",
            post(activate_entitlement),
        )
        .route(
            "/api/v1/commerce/entitlements/{user}/auto-top-up",
            axum::routing::put(set_auto_top_up),
        )
        .route(
            "/api/v1/commerce/entitlements/{user}/reset",
            post(reset_entitlement_traffic),
        )
        .route(
            "/api/v1/commerce/wallets/{user}/adjust",
            post(adjust_wallet),
        )
        .route(
            "/api/v1/commerce/orders",
            get(commerce_orders).post(create_order),
        )
        .route("/api/v1/commerce/orders/{id}/pay", post(pay_order))
        .route("/api/v1/commerce/orders/{id}/refund", post(refund_order))
        .route("/api/v1/commerce/orders/{id}/payment", post(create_payment))
        .route(
            "/api/v1/commerce/webhook",
            get(commerce_webhook).put(set_commerce_webhook),
        )
        .route(
            "/api/v1/announcements",
            get(announcements).post(create_announcement),
        )
        .route("/api/v1/announcements/manage", get(manage_announcements))
        .route(
            "/api/v1/announcements/{id}",
            axum::routing::put(update_announcement).delete(delete_announcement),
        )
        .route(
            "/api/v1/dns/providers",
            get(dns_providers).post(create_dns_provider),
        )
        .route(
            "/api/v1/dns/providers/{id}",
            get(dns_provider)
                .put(update_dns_provider)
                .delete(delete_dns_provider),
        )
        .route("/api/v1/dns/providers/{id}/test", post(test_dns_provider))
        .route("/api/v1/dns/zones", get(dns_zones).post(create_dns_zone))
        .route(
            "/api/v1/dns/zones/{id}",
            get(dns_zone).put(update_dns_zone).delete(delete_dns_zone),
        )
        .route(
            "/api/v1/dns/zones/{id}/records",
            get(dns_records).post(create_dns_record),
        )
        .route("/api/v1/dns/zones/{id}/reconcile", post(reconcile_dns_zone))
        .route(
            "/api/v1/dns/records/{id}",
            get(dns_record)
                .put(update_dns_record)
                .delete(delete_dns_record),
        )
        .route("/api/v1/dns/records/{id}/ddns", post(dns_ddns))
        .route("/api/v1/dns/authoritative", get(authoritative_dns))
        .route(
            "/api/v1/dns/authoritative/zones",
            post(create_authoritative_zone),
        )
        .route(
            "/api/v1/dns/authoritative/zones/{id}",
            axum::routing::put(update_authoritative_zone).delete(delete_authoritative_zone),
        )
        .route(
            "/api/v1/dns/authoritative/zones/{id}/members",
            post(create_authoritative_member),
        )
        .route(
            "/api/v1/dns/authoritative/members/{id}",
            axum::routing::put(update_authoritative_member).delete(delete_authoritative_member),
        )
        .route(
            "/api/v1/dns/authoritative/zones/{id}/records",
            post(create_authoritative_record),
        )
        .route(
            "/api/v1/dns/authoritative/records/{id}",
            axum::routing::put(update_authoritative_record).delete(delete_authoritative_record),
        )
        .route("/api/v1/wireguard", get(wireguard))
        .nest("/api/v1/wireguard/egresses", wireguard_egress::routes())
        .route("/api/v1/wireguard/networks", post(create_wireguard_network))
        .route(
            "/api/v1/wireguard/networks/{id}",
            axum::routing::put(update_wireguard_network).delete(delete_wireguard_network),
        )
        .route(
            "/api/v1/wireguard/networks/{id}/members",
            post(create_wireguard_member),
        )
        .route(
            "/api/v1/wireguard/members/{id}",
            axum::routing::put(update_wireguard_member).delete(delete_wireguard_member),
        )
        .route(
            "/api/v1/wireguard/members/{id}/rekey",
            post(rekey_wireguard_device),
        )
        .route("/api/v1/tenants", post(create_tenant))
        .route("/api/v1/usage", get(usage))
        .route("/api/v1/budgets", get(budgets).post(create_budget))
        .route("/api/v1/budgets/{id}", axum::routing::put(update_budget))
        .route(
            "/api/v1/budgets/{id}/reservations",
            get(budget_reservations),
        )
        .route("/api/v1/alerts", get(alerts))
        .route(
            "/api/v1/alerts/settings",
            axum::routing::put(set_alert_settings),
        )
        .route("/api/v1/alerts/channels", post(create_alert_channel))
        .route(
            "/api/v1/alerts/channels/{id}",
            axum::routing::put(update_alert_channel).delete(delete_alert_channel),
        )
        .route(
            "/api/v1/alerts/channels/{id}/test",
            post(test_alert_channel),
        )
        .route("/api/v1/audit", get(audit))
        .route("/api/v1/recovery", get(recovery_status))
        .route(
            "/api/v1/recovery/backups",
            get(backup_status).put(schedule_backup).post(backup_now),
        )
        .route("/api/v1/recovery/migrate", post(migrate_backup))
        .route("/api/v1/recovery/budgets", get(budget_recovery))
        .route(
            "/api/v1/recovery/budgets/runs/{node}/write-off",
            post(write_off_budget_run),
        )
        .route(
            "/api/v1/recovery/budgets/quarantine/exit",
            post(exit_budget_quarantine),
        )
        .route("/api/v1/control/metrics", get(control_metrics))
        .route("/api/v1/metrics", get(prometheus_metrics))
        .route("/api/v1/capabilities", get(capabilities))
        .route("/api/v1/federation", get(federation))
        .route("/api/v1/federation/grants", post(create_federation_grant))
        .route(
            "/api/v1/federation/grants/{id}",
            axum::routing::put(update_federation_grant).delete(delete_federation_grant),
        )
        .route(
            "/api/v1/federation/grants/{id}/invite",
            post(invite_federation_grant),
        )
        .route(
            "/api/v1/federation/grants/{id}/pause",
            post(pause_federation_grant),
        )
        .route(
            "/api/v1/federation/grants/{id}/resume",
            post(resume_federation_grant),
        )
        .route(
            "/api/v1/federation/grants/{id}/revoke",
            post(revoke_federation_grant),
        )
        .route("/api/v1/federation/remotes", post(add_federation_remote))
        .route(
            "/api/v1/federation/remotes/{id}",
            delete(delete_federation_remote),
        )
        .route(
            "/api/v1/federation/remotes/{id}/rules",
            axum::routing::put(federation_remote_rules),
        )
        .route(
            "/api/v1/federation/remotes/{id}/sync",
            post(sync_federation_remote),
        )
        .route("/api/v1/features", get(features))
        .route("/api/v1/features/{id}", axum::routing::put(set_feature))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_session,
        ));
    Router::new()
        .merge(authenticated)
        .route(
            "/api/v1/commerce/payments/callback",
            post(commerce_payment_callback),
        )
        .route("/sub/{token}", get(public_subscription))
        .route("/healthz", get(health))
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/agent/enroll", post(enroll))
        .route("/api/v1/agent/credential/rotate", post(rotate_credential))
        .route("/api/v1/agent/lease", post(exchange_lease))
        .route("/api/v1/agent/lease/release", post(release_lease))
        .route("/api/v1/agent/budgets/recover", post(recover_agent_budget))
        .route("/api/v1/agent/reconcile", post(reconcile))
        .route("/api/v1/agent/sync", post(sync))
        .route("/api/v1/agent/watch", get(watch_config))
        .route("/api/v1/federation/peer/redeem", post(peer_redeem))
        .route("/api/v1/federation/peer/grant", get(peer_grant))
        .route(
            "/api/v1/federation/peer/grant/rules",
            axum::routing::put(peer_rules),
        )
        .route("/api/v1/federation/peer/grant/ack", post(peer_ack))
        .route(
            "/",
            get(|| async { Html(include_str!("../../../web/index.html")) }),
        )
        .route(
            "/assets/app.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../web/app.js"),
                )
            }),
        )
        .route(
            "/assets/exit-config.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../web/exit-config.js"),
                )
            }),
        )
        .route(
            "/assets/workflows.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../web/workflows.js"),
                )
            }),
        )
        .route(
            "/assets/globe.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../web/globe.js"),
                )
            }),
        )
        .route(
            "/assets/console-ui.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../web/console-ui.js"),
                )
            }),
        )
        .route(
            "/assets/i18n.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../web/i18n.js"),
                )
            }),
        )
        .route(
            "/assets/i18n-en.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("../../../web/i18n-en.js"),
                )
            }),
        )
        .route(
            "/assets/style.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("../../../web/style.css"),
                )
            }),
        )
        .route(
            "/assets/inter.woff2",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "font/woff2")],
                    include_bytes!("../../../web/fonts/InterVariable-latin.woff2").as_slice(),
                )
            }),
        )
        .fallback(|| async {
            (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error":"route not found"})),
            )
        })
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            api_metrics_middleware,
        ))
        .with_state(state)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    username: String,
    password: String,
    /// Six-digit authenticator code or a recovery code; required once two-factor login is on.
    #[serde(default)]
    second_factor: Option<String>,
}
#[derive(Serialize)]
struct LoginResponse {
    token: String,
    user: Actor,
    expires_in_seconds: u32,
}
/// The client's address, for sign-in limits and subscription source lists.
/// Only a trusted proxy's headers survive `security_headers`. Use the entry
/// it appended, never earlier claims from the client.
fn client_address(peer: SocketAddr, headers: &HeaderMap) -> std::net::IpAddr {
    let forwarded = headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.rsplit(',').next())
        .and_then(|value| value.trim().parse::<std::net::IpAddr>().ok());
    forwarded.unwrap_or(peer.ip())
}
async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(input): Json<Login>,
) -> Result<Response, ApiError> {
    if input.username.len() > 80
        || input.password.len() > 1024
        || input.second_factor.as_ref().is_some_and(|c| c.len() > 32)
    {
        return Err(Rejection {
            status: 400,
            message: "credentials exceed limits".into(),
        }
        .into());
    }
    if !state.login_allowed(client_address(peer, &headers).to_string()) {
        return Err(Rejection {
            status: 429,
            message: "too many login attempts; retry in five minutes".into(),
        }
        .into());
    }
    let _slot = state.login_slots.clone().try_acquire_owned().map_err(|_| {
        ApiError(
            Rejection {
                status: 429,
                message: "login service busy".into(),
            }
            .into(),
        )
    })?;
    if state.second_factor_locked(&input.username, false) {
        return Err(Rejection {
            status: 429,
            message: "too many invalid two-factor codes; retry in five minutes".into(),
        }
        .into());
    }
    let username = input.username.clone();
    let result = database(state.store.clone(), move |db| {
        db.login_with_second_factor(
            &input.username,
            &input.password,
            input.second_factor.as_deref(),
        )
    })
    .await;
    let message = match &result {
        Err(ApiError(e)) => e.downcast_ref::<Rejection>().map(|r| r.message.as_str()),
        Ok(_) => None,
    };
    if message == Some(crate::store::SECOND_FACTOR_INVALID) {
        state.second_factor_locked(&username, true);
    }
    if message == Some(crate::store::SECOND_FACTOR_REQUIRED) {
        let body = serde_json::json!({"error":crate::store::SECOND_FACTOR_REQUIRED,"second_factor_required":true});
        return Ok((StatusCode::UNAUTHORIZED, Json(body)).into_response());
    }
    let (token, user) = result?;
    Ok(Json(LoginResponse {
        token,
        user,
        expires_in_seconds: 8 * 60 * 60,
    })
    .into_response())
}
impl From<Rejection> for ApiError {
    fn from(value: Rejection) -> Self {
        Self(value.into())
    }
}
async fn session(axum::Extension(actor): axum::Extension<Actor>) -> Json<Actor> {
    Json(actor)
}
async fn logout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<serde_json::Value> {
    let token = bearer(&headers)?;
    database(state.store, move |db| db.logout(&token)).await?;
    Ok(Json(serde_json::json!({"ok":true})))
}
async fn nodes(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Query(filter): Query<crate::node::NodeFilter>,
) -> ApiResult<Vec<crate::store::Node>> {
    Ok(Json(
        database(state.store, move |db| db.nodes_filtered(&actor, filter)).await?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewNode {
    name: String,
    tenant_id: Option<String>,
    /// Omitted or `null`: availability mode, which keeps forwarding while the
    /// controller is unreachable. `{}` or `{"ttl_ms":..}`: strict lease.
    #[serde(default)]
    lease_policy: Option<crate::lease::LeasePolicy>,
    #[serde(default)]
    settings: crate::node::NodeSettings,
}
async fn create_node(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<NewNode>,
) -> ApiResult<serde_json::Value> {
    let tenant = input.tenant_id.unwrap_or_else(|| actor.tenant_id.clone());
    let (node, token) = database(state.store, move |db| {
        db.create_node_with_settings(
            &actor,
            &tenant,
            &input.name,
            input.lease_policy,
            input.settings,
        )
    })
    .await?;
    Ok(Json(
        serde_json::json!({"node":node,"enrollment_token":token}),
    ))
}
async fn update_node_profile(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
    Json(input): Json<crate::node::NodeUpdate>,
) -> ApiResult<crate::node::NodeUpdateResult> {
    Ok(Json(
        database(state.store, move |db| db.update_node(&actor, &node, input)).await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeProfileBatch {
    updates: Vec<crate::node::NodeBatchEntry>,
}
async fn update_node_profiles(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<NodeProfileBatch>,
) -> ApiResult<Vec<crate::node::NodeUpdateResult>> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_nodes(&actor, input.updates)
        })
        .await?,
    ))
}
async fn ssh_host<const ROTATE: bool>(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path((node, rule)): Path<(String, String)>,
) -> ApiResult<serde_json::Value> {
    Ok(Json(
        database(state.store, move |db| {
            db.ssh_host(&actor, &node, &rule, ROTATE)
        })
        .await?,
    ))
}
async fn config(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
) -> ApiResult<NodeConfig> {
    Ok(Json(
        database(state.store, move |db| db.config(&actor, &node, None)).await?,
    ))
}

async fn rule_notices(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
) -> ApiResult<Vec<crate::topology::RuleNotice>> {
    Ok(Json(
        database(state.store, move |db| db.rule_notices(&actor, &node)).await?,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publish {
    expected_revision: u64,
    rules: Vec<Rule>,
    #[serde(default, deserialize_with = "crate::model::explicit")]
    rate_bytes_per_sec: Option<Option<u64>>,
    /// Omitted keeps the node's upload, download and burst limits.
    #[serde(default, deserialize_with = "crate::model::explicit")]
    rate_limits: Option<Option<RateLimits>>,
}
async fn publish(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
    Json(input): Json<Publish>,
) -> ApiResult<NodeConfig> {
    Ok(Json(
        database(state.store, move |db| {
            db.set_config_with_limits(
                &actor,
                &node,
                input.expected_revision,
                input.rules,
                input.rate_bytes_per_sec,
                input.rate_limits,
            )
        })
        .await?,
    ))
}
async fn history(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
) -> ApiResult<Vec<serde_json::Value>> {
    Ok(Json(
        database(state.store, move |db| db.history(&actor, &node)).await?,
    ))
}

async fn node_health(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
) -> ApiResult<serde_json::Value> {
    Ok(Json(
        database(state.store, move |db| db.node_health(&actor, &node)).await?,
    ))
}

async fn topology(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<serde_json::Value> {
    Ok(Json(
        database(state.store, move |db| db.topology(&actor)).await?,
    ))
}
async fn telemetry(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<serde_json::Value> {
    Ok(Json(
        database(state.store, move |db| db.telemetry(&actor)).await?,
    ))
}
#[derive(Deserialize)]
struct HistoryQuery {
    range: String,
}
async fn monitoring_history(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Query(query): Query<HistoryQuery>,
) -> ApiResult<serde_json::Value> {
    Ok(Json(
        database(state.store, move |db| {
            db.monitoring_history(&actor, &query.range)
        })
        .await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LogsQuery {
    /// A node id or `controller`; every source when omitted.
    source: Option<String>,
    #[serde(default)]
    after: u64,
}
async fn logs(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Query(query): Query<LogsQuery>,
) -> ApiResult<serde_json::Value> {
    Ok(Json(
        database(state.store, move |db| {
            db.logs(&actor, query.source.as_deref(), query.after)
        })
        .await?,
    ))
}
async fn diagnostic_report(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<serde_json::Value> {
    Ok(Json(
        database(state.store, move |db| db.diagnostic_report(&actor)).await?,
    ))
}
async fn allocate_endpoints(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<crate::node::EndpointRequest>,
) -> ApiResult<crate::node::EndpointAllocation> {
    Ok(Json(
        database(state.store, move |db| db.allocate_endpoints(&actor, input)).await?,
    ))
}
async fn preview_batch(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(batch): Json<crate::topology::ConfigBatch>,
) -> ApiResult<crate::topology::BatchResult> {
    Ok(Json(
        database(state.store, move |db| db.preview_configs(&actor, batch)).await?,
    ))
}
async fn publish_batch(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(batch): Json<crate::topology::ConfigBatch>,
) -> ApiResult<crate::topology::BatchResult> {
    Ok(Json(
        database(state.store, move |db| db.publish_configs(&actor, batch)).await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SharedRuleBody {
    name: String,
    node_ids: Vec<String>,
    listen_port: u16,
    rule: serde_json::Value,
}
impl SharedRuleBody {
    fn input(self) -> anyhow::Result<crate::shared_rule::SharedRuleInput> {
        Ok(crate::shared_rule::SharedRuleInput {
            name: self.name,
            node_ids: self.node_ids,
            listen_port: self.listen_port,
            rule: crate::shared_rule::rule_from_json(self.rule)?,
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SharedRulePrecheck {
    #[serde(default)]
    id: Option<String>,
    node_ids: Vec<String>,
    listen_port: Option<u16>,
    rule: serde_json::Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SharedRulePause {
    paused: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SharedRuleDelete {
    #[serde(default)]
    keep_rules: bool,
}
async fn shared_rules(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::shared_rule::SharedRuleView>> {
    Ok(Json(
        database(state.store, move |db| db.shared_rules(&actor)).await?,
    ))
}
async fn precheck_shared_rule(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<SharedRulePrecheck>,
) -> ApiResult<crate::shared_rule::Precheck> {
    Ok(Json(
        database(state.store, move |db| {
            let input = crate::shared_rule::PrecheckInput {
                id: input.id,
                node_ids: input.node_ids,
                listen_port: input.listen_port,
                rule: crate::shared_rule::rule_from_json(input.rule)?,
            };
            db.precheck_shared_rule(&actor, input)
        })
        .await?,
    ))
}
async fn create_shared_rule(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<SharedRuleBody>,
) -> ApiResult<crate::shared_rule::SharedRuleView> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_shared_rule(&actor, input.input()?)
        })
        .await?,
    ))
}
async fn extend_rule(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<crate::shared_rule::FromRuleInput>,
) -> ApiResult<crate::shared_rule::SharedRuleView> {
    Ok(Json(
        database(state.store, move |db| db.extend_rule(&actor, input)).await?,
    ))
}
async fn update_shared_rule(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<SharedRuleBody>,
) -> ApiResult<crate::shared_rule::SharedRuleView> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_shared_rule(&actor, &id, input.input()?)
        })
        .await?,
    ))
}
async fn pause_shared_rule(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<SharedRulePause>,
) -> ApiResult<crate::shared_rule::SharedRuleView> {
    Ok(Json(
        database(state.store, move |db| {
            db.pause_shared_rule(&actor, &id, input.paused)
        })
        .await?,
    ))
}
async fn delete_shared_rule(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Query(query): Query<SharedRuleDelete>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| {
        db.delete_shared_rule(&actor, &id, query.keep_rules)
    })
    .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn reverse_tunnels(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::reverse_tunnel::TunnelView>> {
    Ok(Json(
        database(state.store, move |db| db.reverse_tunnels(&actor)).await?,
    ))
}
/// A body that does not parse is invalid input (400), like the other
/// checks of a tunnel.
fn tunnel_input(body: serde_json::Value) -> anyhow::Result<crate::reverse_tunnel::TunnelInput> {
    serde_json::from_value(body).map_err(|error| {
        Rejection {
            status: 400,
            message: format!("invalid reverse tunnel: {error}"),
        }
        .into()
    })
}
async fn create_reverse_tunnel(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<crate::reverse_tunnel::TunnelView> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_reverse_tunnel(&actor, tunnel_input(body)?)
        })
        .await?,
    ))
}
async fn update_reverse_tunnel(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<crate::reverse_tunnel::TunnelView> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_reverse_tunnel(&actor, &id, tunnel_input(body)?)
        })
        .await?,
    ))
}
async fn delete_reverse_tunnel(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.delete_reverse_tunnel(&actor, &id)).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
/// A body that does not parse is invalid input (400), like the other
/// checks of a rule set.
fn firewall_body<T: serde::de::DeserializeOwned>(
    body: serde_json::Value,
    what: &str,
) -> anyhow::Result<T> {
    serde_json::from_value(body).map_err(|error| {
        Rejection {
            status: 400,
            message: format!("invalid {what}: {error}"),
        }
        .into()
    })
}
async fn firewall_sets(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::firewall::SetView>> {
    Ok(Json(
        database(state.store, move |db| db.firewall_sets(&actor)).await?,
    ))
}
async fn firewall_set(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::firewall::SetView> {
    Ok(Json(
        database(state.store, move |db| db.firewall_set(&actor, &id)).await?,
    ))
}
async fn create_firewall_set(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<crate::firewall::SetView> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_firewall_set(&actor, firewall_body(body, "firewall rule set")?)
        })
        .await?,
    ))
}
async fn update_firewall_set(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<crate::firewall::SetView> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_firewall_set(&actor, &id, firewall_body(body, "firewall rule set")?)
        })
        .await?,
    ))
}
async fn delete_firewall_set(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.delete_firewall_set(&actor, &id)).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn node_firewall(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
) -> ApiResult<crate::firewall::NodeStatus> {
    Ok(Json(
        database(state.store, move |db| db.node_firewall(&actor, &node)).await?,
    ))
}
async fn bind_node_firewall(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<crate::firewall::NodeStatus> {
    Ok(Json(
        database(state.store, move |db| {
            db.bind_node_firewall(&actor, &node, firewall_body(body, "server binding")?)
        })
        .await?,
    ))
}
async fn test_firewall(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<crate::firewall::TestResult> {
    Ok(Json(
        database(state.store, move |db| {
            db.test_firewall(&actor, firewall_body(body, "firewall test")?)
        })
        .await?,
    ))
}
async fn speed_tests(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::speed_test::JobView>> {
    Ok(Json(
        database(state.store, move |db| db.speed_tests(&actor)).await?,
    ))
}
async fn speed_test(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::speed_test::JobView> {
    Ok(Json(
        database(state.store, move |db| db.speed_test(&actor, &id)).await?,
    ))
}
/// A body that does not parse is invalid input (400), like the other
/// checks of a test's parameters.
fn speed_test_input<T: serde::de::DeserializeOwned>(body: serde_json::Value) -> anyhow::Result<T> {
    serde_json::from_value(body).map_err(|error| {
        Rejection {
            status: 400,
            message: format!("invalid speed test: {error}"),
        }
        .into()
    })
}
async fn start_speed_test(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<crate::speed_test::JobView> {
    Ok(Json(
        database(state.store, move |db| {
            db.start_speed_test(&actor, speed_test_input(body)?)
        })
        .await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathQuery {
    node_id: String,
    rule_id: String,
}
async fn speed_test_path(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Query(query): Query<PathQuery>,
) -> ApiResult<crate::speed_test::PathPlan> {
    Ok(Json(
        database(state.store, move |db| {
            db.speed_test_path(&actor, &query.node_id, &query.rule_id)
        })
        .await?,
    ))
}
async fn start_path_speed_test(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(body): Json<serde_json::Value>,
) -> ApiResult<crate::speed_test::JobView> {
    Ok(Json(
        database(state.store, move |db| {
            db.start_path_speed_test(&actor, speed_test_input(body)?)
        })
        .await?,
    ))
}
async fn cancel_speed_test(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::speed_test::JobView> {
    Ok(Json(
        database(state.store, move |db| db.cancel_speed_test(&actor, &id)).await?,
    ))
}
async fn endpoint_groups(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::chain::GroupView>> {
    Ok(Json(
        database(state.store, move |db| db.endpoint_groups(&actor)).await?,
    ))
}
async fn create_endpoint_group(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<crate::chain::GroupInput>,
) -> ApiResult<crate::chain::GroupView> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_endpoint_group(&actor, input)
        })
        .await?,
    ))
}
async fn update_endpoint_group(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<crate::chain::GroupInput>,
) -> ApiResult<crate::chain::GroupView> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_endpoint_group(&actor, &id, input)
        })
        .await?,
    ))
}
async fn delete_endpoint_group(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.delete_endpoint_group(&actor, &id)).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn chains(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::chain::ChainView>> {
    Ok(Json(
        database(state.store, move |db| db.chains(&actor)).await?,
    ))
}
async fn create_chain(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<crate::chain::ChainInput>,
) -> ApiResult<crate::chain::ChainView> {
    Ok(Json(
        database(state.store, move |db| db.create_chain(&actor, input)).await?,
    ))
}
async fn update_chain(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<crate::chain::ChainInput>,
) -> ApiResult<crate::chain::ChainView> {
    Ok(Json(
        database(state.store, move |db| db.update_chain(&actor, &id, input)).await?,
    ))
}
async fn delete_chain(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.delete_chain(&actor, &id)).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn plan_chain(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<crate::chain::BuildInput>,
) -> ApiResult<crate::chain::ChainPlan> {
    Ok(Json(
        database(state.store, move |db| db.plan_chain(&actor, &id, input)).await?,
    ))
}
async fn apply_chain(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<crate::chain::BuildInput>,
) -> ApiResult<crate::chain::ChainApplied> {
    Ok(Json(
        database(state.store, move |db| db.apply_chain(&actor, &id, input)).await?,
    ))
}
async fn path_status(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path((id, entry)): Path<(String, String)>,
) -> ApiResult<Option<crate::chain::paths::Status>> {
    Ok(Json(
        database(state.store, move |db| db.path_status(&actor, &id, &entry)).await?,
    ))
}
async fn path_history(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path((id, entry, path)): Path<(String, String, String)>,
) -> ApiResult<serde_json::Value> {
    Ok(Json(
        database(state.store, move |db| {
            db.path_history(&actor, &id, &entry, &path)
        })
        .await?,
    ))
}
async fn lock_path(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path((id, entry)): Path<(String, String)>,
    Json(path): Json<String>,
) -> ApiResult<()> {
    database(state.store, move |db| {
        db.lock_path(&actor, &id, &entry, path)
    })
    .await?;
    Ok(Json(()))
}
async fn stop_paths(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path((id, entry)): Path<(String, String)>,
) -> ApiResult<()> {
    Ok(Json(
        database(state.store, move |db| db.stop_paths(&actor, &id, &entry)).await?,
    ))
}
async fn plan_chain_refresh(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path((id, entry)): Path<(String, String)>,
    Json(input): Json<crate::chain::RefreshPlanInput>,
) -> ApiResult<crate::chain::RefreshPlan> {
    Ok(Json(
        database(state.store, move |db| {
            db.plan_chain_refresh(&actor, &id, &entry, input)
        })
        .await?,
    ))
}
async fn refresh_chain_use(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path((id, entry)): Path<(String, String)>,
    Json(input): Json<crate::chain::RefreshInput>,
) -> ApiResult<crate::chain::RefreshView> {
    Ok(Json(
        database(state.store, move |db| {
            db.refresh_chain_use(&actor, &id, &entry, input)
        })
        .await?,
    ))
}
async fn cancel_chain_refresh(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path((id, entry)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> ApiResult<crate::chain::RefreshView> {
    // The body is optional, also with a JSON content type as the panel sends.
    let input: crate::chain::CancelInput = if body.iter().all(u8::is_ascii_whitespace) {
        Default::default()
    } else {
        // As the JSON extractor: bad syntax 400, an unknown field 422.
        serde_json::from_slice(&body).map_err(|error| Rejection {
            status: if error.is_data() { 422 } else { 400 },
            message: format!("invalid cancel request: {error}"),
        })?
    };
    Ok(Json(
        database(state.store, move |db| {
            db.cancel_chain_refresh(&actor, &id, &entry, input)
        })
        .await?,
    ))
}
async fn set_chain_auto_sync(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path((id, entry)): Path<(String, String)>,
    Json(input): Json<crate::chain::AutoSyncInput>,
) -> ApiResult<crate::chain::UseView> {
    Ok(Json(
        database(state.store, move |db| {
            db.set_chain_auto_sync(&actor, &id, &entry, input)
        })
        .await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Drain {
    draining: bool,
}
async fn drain(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
    Json(input): Json<Drain>,
) -> ApiResult<crate::topology::BatchResult> {
    Ok(Json(
        database(state.store, move |db| {
            db.drain_node(&actor, &node, input.draining)
        })
        .await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rollback {
    revision: u64,
    expected_revision: u64,
}
async fn rollback(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
    Json(input): Json<Rollback>,
) -> ApiResult<NodeConfig> {
    Ok(Json(
        database(state.store, move |db| {
            let previous = db.config(&actor, &node, Some(input.revision))?;
            db.set_config_with_limits(
                &actor,
                &node,
                input.expected_revision,
                previous.rules,
                Some(previous.rate_bytes_per_sec),
                Some(previous.rate_limits),
            )
        })
        .await?,
    ))
}
async fn users(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::store::UserSummary>> {
    Ok(Json(
        database(state.store, move |db| db.users(&actor)).await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangePassword {
    current_password: String,
    new_password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminPassword {
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetUserDisabled {
    disabled: bool,
}
async fn change_password(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    headers: HeaderMap,
    Json(input): Json<ChangePassword>,
) -> ApiResult<serde_json::Value> {
    let token = bearer(&headers)?;
    database(state.store, move |db| {
        db.change_password(&actor, &input.current_password, &input.new_password, &token)
    })
    .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn reset_user_password(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(user): Path<String>,
    Json(input): Json<AdminPassword>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| {
        db.reset_password(&actor, &user, &input.password)
    })
    .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn set_user_disabled(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(user): Path<String>,
    Json(input): Json<SetUserDisabled>,
) -> ApiResult<serde_json::Value> {
    let disabled = database(state.store, move |db| {
        db.set_user_disabled(&actor, &user, input.disabled)
    })
    .await?;
    Ok(Json(serde_json::json!({"disabled": disabled})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserNote {
    note: Option<String>,
}
async fn set_user_note(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(user): Path<String>,
    Json(input): Json<UserNote>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| {
        db.set_user_note(&actor, &user, input.note.as_deref())
    })
    .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn delete_user(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(user): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.delete_user(&actor, &user)).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewUser {
    username: String,
    password: String,
    role: Role,
    tenant_id: Option<String>,
}
async fn create_user(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<NewUser>,
) -> ApiResult<Actor> {
    let tenant = input.tenant_id.unwrap_or_else(|| actor.tenant_id.clone());
    Ok(Json(
        database(state.store, move |db| {
            db.create_user(
                &actor,
                &tenant,
                &input.username,
                &input.password,
                input.role,
            )
        })
        .await?,
    ))
}
async fn revoke_sessions(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(user): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.revoke_sessions(&actor, &user)).await?;
    Ok(Json(serde_json::json!({"ok":true})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordConfirmation {
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecondFactorCode {
    code: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DisableSecondFactor {
    password: String,
    code: String,
}
async fn second_factor_status(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<crate::store::SecondFactorStatus> {
    Ok(Json(
        database(state.store, move |db| db.second_factor_status(&actor)).await?,
    ))
}
async fn begin_second_factor(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<PasswordConfirmation>,
) -> ApiResult<serde_json::Value> {
    let setup = database(state.store, move |db| {
        db.begin_second_factor(&actor, &input.password)
    })
    .await?;
    let qr = qrcode::QrCode::new(setup.otpauth_uri.as_bytes())
        .map_err(|e| ApiError(anyhow::anyhow!("QR encoding failed: {e}")))?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(200, 200)
        .build();
    Ok(Json(
        serde_json::json!({"secret":setup.secret,"otpauth_uri":setup.otpauth_uri,"qr_svg":qr}),
    ))
}
async fn enable_second_factor(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<SecondFactorCode>,
) -> ApiResult<serde_json::Value> {
    let codes = database(state.store, move |db| {
        db.enable_second_factor(&actor, &input.code)
    })
    .await?;
    Ok(Json(serde_json::json!({"recovery_codes":codes})))
}
async fn disable_second_factor(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<DisableSecondFactor>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| {
        db.disable_second_factor(&actor, &input.password, &input.code)
    })
    .await?;
    Ok(Json(serde_json::json!({"ok":true})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserRate {
    rate_bytes_per_sec: Option<u64>,
    /// Omitted keeps the user's upload limit; `null` clears it.
    #[serde(default, deserialize_with = "crate::model::explicit")]
    upload_bytes_per_sec: Option<Option<u64>>,
    #[serde(default, deserialize_with = "crate::model::explicit")]
    download_bytes_per_sec: Option<Option<u64>>,
}
async fn set_user_rate(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(user): Path<String>,
    Json(input): Json<UserRate>,
) -> ApiResult<crate::store::UserRateView> {
    Ok(Json(
        database(state.store, move |db| {
            db.set_user_rates(
                &actor,
                &user,
                crate::store::UserRateChange {
                    rate_bytes_per_sec: input.rate_bytes_per_sec,
                    upload_bytes_per_sec: input.upload_bytes_per_sec,
                    download_bytes_per_sec: input.download_bytes_per_sec,
                },
            )?;
            db.user_rate(&actor, &user)
        })
        .await?,
    ))
}
async fn user_rate(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(user): Path<String>,
) -> ApiResult<crate::store::UserRateView> {
    Ok(Json(
        database(state.store, move |db| db.user_rate(&actor, &user)).await?,
    ))
}
async fn reset_second_factor(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(user): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.reset_second_factor(&actor, &user)).await?;
    Ok(Json(serde_json::json!({"ok":true})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewApiToken {
    name: String,
    scopes: Vec<Scope>,
    expires_in_days: u32,
}
async fn api_tokens(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::store::ApiToken>> {
    Ok(Json(
        database(state.store, move |db| db.api_tokens(&actor)).await?,
    ))
}
async fn create_api_token(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<NewApiToken>,
) -> ApiResult<serde_json::Value> {
    let (token, record) = database(state.store, move |db| {
        db.create_api_token(&actor, &input.name, &input.scopes, input.expires_in_days)
    })
    .await?;
    Ok(Json(serde_json::json!({"token":token,"api_token":record})))
}
async fn revoke_api_token(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.revoke_api_token(&actor, &id)).await?;
    Ok(Json(serde_json::json!({"ok":true})))
}
async fn alerts(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<serde_json::Value> {
    Ok(Json(
        database(state.store, move |db| db.alert_overview(&actor)).await?,
    ))
}
async fn set_alert_settings(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(settings): Json<crate::alerts::Settings>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| {
        db.set_alert_settings(&actor, settings)
    })
    .await?;
    Ok(Json(serde_json::json!({"ok":true})))
}
async fn create_alert_channel(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(channel): Json<crate::alerts::Channel>,
) -> ApiResult<crate::alerts::ChannelView> {
    Ok(Json(
        database(state.store, move |db| {
            db.save_alert_channel(&actor, None, channel)
        })
        .await?,
    ))
}
async fn update_alert_channel(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(channel): Json<crate::alerts::Channel>,
) -> ApiResult<crate::alerts::ChannelView> {
    Ok(Json(
        database(state.store, move |db| {
            db.save_alert_channel(&actor, Some(&id), channel)
        })
        .await?,
    ))
}
async fn delete_alert_channel(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.delete_alert_channel(&actor, &id)).await?;
    Ok(Json(serde_json::json!({"ok":true})))
}
async fn test_alert_channel(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    let store = state.store.clone();
    let channel = database(state.store, move |db| db.alert_channel(&actor, &id)).await?;
    crate::alerts::test(&channel, &store.alerts())
        .await
        .or_else(|error| reject(502, format!("test message failed: {error:#}")))
        .map_err(ApiError)?;
    Ok(Json(serde_json::json!({"ok":true})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewTenant {
    name: String,
}
async fn create_tenant(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<NewTenant>,
) -> ApiResult<serde_json::Value> {
    let name = input.name.clone();
    let id = database(state.store, move |db| db.create_tenant(&actor, &input.name)).await?;
    Ok(Json(serde_json::json!({"id":id,"name":name})))
}
async fn usage(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<serde_json::Value>> {
    Ok(Json(
        database(state.store, move |db| db.reported_usage(&actor)).await?,
    ))
}
async fn audit(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<serde_json::Value>> {
    Ok(Json(
        database(state.store, move |db| db.audit_log(&actor)).await?,
    ))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub node_id: String,
    pub enrollment_token: String,
    pub credential: String,
    #[serde(default)]
    pub identity_revision_supported: bool,
}
#[derive(Serialize, Deserialize)]
pub struct EnrollmentResponse {
    pub enrolled: bool,
    #[serde(default = "initial_credential_revision")]
    pub credential_revision: u64,
}
fn initial_credential_revision() -> u64 {
    1
}
async fn enroll(
    State(state): State<AppState>,
    Json(input): Json<Enrollment>,
) -> ApiResult<EnrollmentResponse> {
    if !identifier(&input.node_id) || input.enrollment_token.len() != 64 {
        return Err(Rejection {
            status: 400,
            message: "invalid enrollment request".into(),
        }
        .into());
    }
    let credential_revision = database(state.store, move |db| {
        db.enroll_with_capability(
            &input.node_id,
            &input.enrollment_token,
            &input.credential,
            input.identity_revision_supported,
        )
    })
    .await?;
    Ok(Json(EnrollmentResponse {
        enrolled: true,
        credential_revision,
    }))
}
async fn reconcile(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ReconcileRequest>,
) -> ApiResult<ReconcileResponse> {
    let token = bearer(&headers)?;
    Ok(Json(
        database(state.store, move |db| {
            db.reconcile_authenticated(
                &token,
                input,
                headers
                    .get("x-relay-ssh-inbound")
                    .is_some_and(|value| value == "1"),
            )
        })
        .await?,
    ))
}
async fn node_credential(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
) -> ApiResult<crate::credential::CredentialStatus> {
    Ok(Json(
        database(state.store, move |db| {
            db.node_credential_status(&actor, &node)
        })
        .await?,
    ))
}
async fn delete_node(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.delete_node(&actor, &node)).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn revoke_credential(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
    Json(input): Json<crate::credential::RevokeCredential>,
) -> ApiResult<crate::credential::CredentialStatus> {
    Ok(Json(
        database(state.store, move |db| {
            db.revoke_node_credential(&actor, &node, input)
        })
        .await?,
    ))
}
async fn replace_credential(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
    Json(input): Json<crate::credential::ReplaceCredential>,
) -> ApiResult<crate::credential::CredentialStatus> {
    Ok(Json(
        database(state.store, move |db| {
            db.replace_node_credential(&actor, &node, input)
        })
        .await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestRotation {
    expected_revision: u64,
}
async fn request_rotation(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
    Json(input): Json<RequestRotation>,
) -> ApiResult<crate::credential::CredentialStatus> {
    Ok(Json(
        database(state.store, move |db| {
            db.request_credential_rotation(&actor, &node, input.expected_revision)
        })
        .await?,
    ))
}
async fn rotate_credential(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<crate::credential::RotateCredential>,
) -> ApiResult<crate::credential::RotationReceipt> {
    let token = bearer(&headers)?;
    Ok(Json(
        database(state.store, move |db| {
            db.rotate_node_credential(&token, input)
        })
        .await?,
    ))
}
async fn exchange_lease(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<crate::lease::LeaseRequest>,
) -> ApiResult<crate::lease::LeaseReply> {
    let token = bearer(&headers)?;
    Ok(Json(
        database(state.store, move |db| db.exchange_lease(&token, input)).await?,
    ))
}
async fn release_lease(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<crate::lease::LeaseRelease>,
) -> ApiResult<serde_json::Value> {
    let token = bearer(&headers)?;
    database(state.store, move |db| db.release_lease(&token, input)).await?;
    Ok(Json(serde_json::json!({"released":true})))
}
async fn recover_agent_budget(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<crate::budget::BudgetRecoveryRequest>,
) -> ApiResult<crate::budget::BudgetReply> {
    let token = bearer(&headers)?;
    Ok(Json(
        database(state.store, move |db| db.recover_budget_run(&token, input)).await?,
    ))
}
async fn sync(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<SyncRequest>,
) -> ApiResult<SyncResponse> {
    let token = bearer(&headers)?;
    let mut result = state.sync_queue.submit(token, input).await?;
    result.controller_instance = state.instance;
    if headers
        .get("x-relay-path-routing")
        .is_some_and(|h| h == "1")
    {
        result.path_routing_v1.get_or_insert_with(Vec::new);
    } else {
        result.path_routing_v1 = None;
    }
    Ok(Json(result))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchQuery {
    after: u64,
}
/// Long poll: answers once the node's desired revision exceeds `after`, or
/// after 25 s with the unchanged revision. Agents then sync immediately.
async fn watch_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<WatchQuery>,
) -> ApiResult<serde_json::Value> {
    let token = bearer(&headers)?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(25);
    loop {
        let published = state.store.config_published();
        let credential = token.clone();
        let (
            revision,
            wireguard_changed,
            tunnels_changed,
            speed_tests_changed,
            connections_asked,
            firewall_changed,
        ) = database(state.store.clone(), move |db| db.node_watch(&credential)).await?;
        let mut reply = serde_json::json!({ "desired_revision": revision });
        if wireguard_changed {
            reply["wireguard_changed"] = true.into();
        }
        if tunnels_changed {
            reply["reverse_tunnels_changed"] = true.into();
        }
        if speed_tests_changed {
            reply["speed_tests_changed"] = true.into();
        }
        if connections_asked {
            reply["connections_requested"] = true.into();
        }
        if firewall_changed {
            reply["firewall_changed"] = true.into();
        }
        let reply = Json(reply);
        if revision > query.after
            || wireguard_changed
            || tunnels_changed
            || speed_tests_changed
            || connections_asked
            || firewall_changed
        {
            return Ok(reply);
        }
        tokio::select! {
            changed = tokio::time::timeout_at(deadline, published) => if changed.is_err() {
                return Ok(reply);
            },
            _ = state.stopping.cancelled() => return Ok(reply),
        }
    }
}
async fn control_metrics(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<crate::sync_queue::SyncQueueStats> {
    if actor.role != Role::SystemAdmin {
        return Err(Rejection {
            status: 403,
            message: "control metrics require system administrator access".into(),
        }
        .into());
    }
    Ok(Json(state.sync_queue.stats()))
}
async fn prometheus_metrics(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> Result<(StatusCode, HeaderMap, String), ApiError> {
    let actor_for_nodes = actor.clone();
    let nodes = database(state.store.clone(), move |db| db.nodes(&actor_for_nodes)).await?;
    let actor_for_usage = actor.clone();
    let usage = database(state.store.clone(), move |db| {
        db.rule_usage(&actor_for_usage)
    })
    .await?;
    let budgets = database(state.store.clone(), move |db| db.budgets(&actor)).await?;
    let journal = database(state.store, |db| db.recovery_log_status()).await?;
    let mut body = format!(
        "# HELP relay_build_info Build identity.\n# TYPE relay_build_info gauge\nrelay_build_info{{version=\"{}\"}} 1\n",
        env!("CARGO_PKG_VERSION")
    );
    body.push_str("# HELP relay_api_requests HTTP requests handled by the controller.\n# TYPE relay_api_requests counter\n");
    body.push_str(&format!(
        "relay_api_requests{{class=\"total\"}} {}\n",
        state.api_metrics.total.load(Ordering::Relaxed)
    ));
    for (class, value) in [
        ("success", state.api_metrics.success.load(Ordering::Relaxed)),
        (
            "client_error",
            state.api_metrics.client_error.load(Ordering::Relaxed),
        ),
        (
            "server_error",
            state.api_metrics.server_error.load(Ordering::Relaxed),
        ),
    ] {
        body.push_str(&format!(
            "relay_api_requests{{class=\"{class}\"}} {value}\n"
        ));
    }
    body.push_str("# HELP relay_api_request_duration_seconds API request duration.\n# TYPE relay_api_request_duration_seconds histogram\n");
    for (index, bucket) in LATENCY_BUCKETS.iter().enumerate() {
        body.push_str(&format!(
            "relay_api_request_duration_seconds_bucket{{le=\"{bucket}\"}} {}\n",
            state.api_metrics.latency_buckets[index].load(Ordering::Relaxed)
        ));
    }
    let count = state.api_metrics.latency_count.load(Ordering::Relaxed);
    body.push_str(&format!(
        "relay_api_request_duration_seconds_bucket{{le=\"+Inf\"}} {count}\n"
    ));
    body.push_str(&format!(
        "relay_api_request_duration_seconds_sum {}\n",
        state.api_metrics.latency_sum_micros.load(Ordering::Relaxed) as f64 / 1_000_000.0
    ));
    body.push_str(&format!(
        "relay_api_request_duration_seconds_count {count}\n"
    ));
    let mux = crate::reverse_mux::stats();
    let mux_total = mux.active_controls + mux.active_streams;
    body.push_str("# HELP relay_reverse_mux_process_available 1 when the mux runs in this process; CLI deployments expose metrics at the mux --metrics-listen address.\n# TYPE relay_reverse_mux_process_available gauge\n");
    body.push_str(&format!(
        "relay_reverse_mux_process_available {}\n",
        u8::from(mux_total > 0)
    ));
    body.push_str("# HELP relay_reverse_mux_controls Authorized reverse mux control connections.\n# TYPE relay_reverse_mux_controls gauge\n");
    body.push_str(&format!(
        "relay_reverse_mux_controls {}\n",
        mux.active_controls
    ));
    body.push_str(&format!(
        "relay_reverse_mux_controls_total {}\n",
        mux.total_controls
    ));
    body.push_str("# HELP relay_reverse_mux_streams Public mux streams.\n# TYPE relay_reverse_mux_streams gauge\n");
    body.push_str(&format!(
        "relay_reverse_mux_streams {}\n",
        mux.active_streams
    ));
    body.push_str(&format!(
        "relay_reverse_mux_streams_total {}\n",
        mux.total_streams
    ));
    body.push_str("# HELP relay_reverse_mux_bytes Bytes forwarded by the mux server.\n# TYPE relay_reverse_mux_bytes counter\n");
    body.push_str(&format!(
        "relay_reverse_mux_bytes{{direction=\"public_to_target\"}} {}\n",
        mux.public_to_target_bytes
    ));
    body.push_str(&format!(
        "relay_reverse_mux_bytes{{direction=\"target_to_public\"}} {}\n",
        mux.target_to_public_bytes
    ));
    body.push_str("# HELP relay_rule_usage Cumulative rule usage from the ledger.\n# TYPE relay_rule_usage counter\n");
    for item in &usage {
        for (kind, value) in [
            ("upload_bytes", item.upload_bytes),
            ("download_bytes", item.download_bytes),
        ] {
            body.push_str(&format!(
                "relay_rule_usage{{node=\"{}\",rule=\"{}\",tenant=\"{}\",direction=\"{}\"}} {}\n",
                metric_label(&item.node_id),
                metric_label(&item.rule_id),
                metric_label(&item.tenant_id),
                kind,
                value
            ));
        }
        body.push_str(&format!(
            "relay_rule_reported_timestamp_seconds{{node=\"{}\",rule=\"{}\",tenant=\"{}\"}} {}\n",
            metric_label(&item.node_id),
            metric_label(&item.rule_id),
            metric_label(&item.tenant_id),
            item.reported_at_ms as f64 / 1000.0
        ));
    }
    body.push_str("# HELP relay_budget Budget limits and usage.\n# TYPE relay_budget gauge\n");
    for budget in &budgets.budgets {
        for (kind, value) in [
            ("limit_bytes", budget.limit_bytes),
            ("quantum_bytes", budget.quantum_bytes),
            ("committed_bytes", budget.committed_bytes),
            ("consumed_bytes", budget.consumed_bytes),
            ("revision", budget.revision),
        ] {
            body.push_str(&format!(
                "relay_budget{{budget=\"{}\",tenant=\"{}\",scope=\"{}\",scope_id=\"{}\",kind=\"{}\"}} {}\n",
                metric_label(&budget.id),
                metric_label(&budget.tenant_id),
                budget.scope.as_str(),
                metric_label(&budget.scope_id),
                kind,
                value
            ));
        }
    }
    body.push_str("# HELP relay_recovery_journal Controller recovery journal.\n# TYPE relay_recovery_journal gauge\n");
    body.push_str(&format!(
        "relay_recovery_journal{{kind=\"enabled\"}} {}\n",
        u8::from(journal.enabled)
    ));
    body.push_str(&format!(
        "relay_recovery_journal{{kind=\"healthy\"}} {}\n",
        u8::from(journal.healthy)
    ));
    if let Some(head) = &journal.head {
        body.push_str(&format!(
            "relay_recovery_journal{{kind=\"sequence\"}} {}\n",
            head.sequence
        ));
        body.push_str(&format!(
            "relay_recovery_journal{{kind=\"committed_bytes\"}} {}\n",
            head.committed_bytes
        ));
    }
    body.push_str(
        "# HELP relay_node_up Node presence in the controller.\n# TYPE relay_node_up gauge\n",
    );
    for node in &nodes {
        body.push_str(&format!(
            "relay_node_up{{node=\"{}\",tenant=\"{}\"}} 1\n",
            metric_label(&node.id),
            metric_label(&node.tenant_id)
        ));
    }
    body.push_str("# HELP relay_node_applied_revision Last applied configuration revision.\n# TYPE relay_node_applied_revision gauge\n");
    for node in &nodes {
        body.push_str(&format!(
            "relay_node_applied_revision{{node=\"{}\"}} {}\n",
            metric_label(&node.id),
            node.applied_revision
        ));
    }
    body.push_str("# HELP relay_node_desired_revision Desired configuration revision.\n# TYPE relay_node_desired_revision gauge\n");
    for node in &nodes {
        body.push_str(&format!(
            "relay_node_desired_revision{{node=\"{}\"}} {}\n",
            metric_label(&node.id),
            node.desired_revision
        ));
    }
    body.push_str("# HELP relay_node_config_in_sync Whether applied equals desired.\n# TYPE relay_node_config_in_sync gauge\n");
    for node in &nodes {
        body.push_str(&format!(
            "relay_node_config_in_sync{{node=\"{}\"}} {}\n",
            metric_label(&node.id),
            u8::from(node.applied_revision == node.desired_revision)
        ));
    }
    body.push_str("# HELP relay_node_last_seen_timestamp_seconds Last sync as Unix seconds.\n# TYPE relay_node_last_seen_timestamp_seconds gauge\n");
    for node in &nodes {
        if let Some(seen) = node.last_seen_ms {
            body.push_str(&format!(
                "relay_node_last_seen_timestamp_seconds{{node=\"{}\"}} {}\n",
                metric_label(&node.id),
                seen as f64 / 1000.0
            ));
        }
    }
    body.push_str("# HELP relay_node_active_http2_streams Active HTTP/2 tunnels, including destination setup.\n# TYPE relay_node_active_http2_streams gauge\n");
    for node in &nodes {
        body.push_str(&format!(
            "relay_node_active_http2_streams{{node=\"{}\"}} {}\n",
            metric_label(&node.id),
            node.stats.active_http2_streams
        ));
    }
    for (name, help, counter) in [
        (
            "mptcp_active_sockets",
            "Active sockets with an explicit MPTCP policy.",
            false,
        ),
        (
            "mptcp_negotiated_total",
            "Sockets confirmed to negotiate MPTCP at setup.",
            true,
        ),
        (
            "mptcp_fallback_total",
            "Sockets observed using TCP under a preferred MPTCP policy.",
            true,
        ),
        (
            "mptcp_required_rejections_total",
            "Sockets rejected because required MPTCP could not be confirmed.",
            true,
        ),
    ] {
        body.push_str(&format!(
            "# HELP relay_node_{name} {help}\n# TYPE relay_node_{name} {}\n",
            if counter { "counter" } else { "gauge" }
        ));
        for node in &nodes {
            let value = node.stats.mptcp.as_ref().map_or(0, |m| match name {
                "mptcp_active_sockets" => m.active_sockets,
                "mptcp_negotiated_total" => m.negotiated_total,
                "mptcp_fallback_total" => m.fallback_total,
                _ => m.required_rejections,
            });
            body.push_str(&format!(
                "relay_node_{name}{{node=\"{}\"}} {value}\n",
                metric_label(&node.id)
            ));
        }
    }
    body.push_str("# HELP relay_node_active_tcp Active TCP connections.\n# TYPE relay_node_active_tcp gauge\n");
    for node in &nodes {
        body.push_str(&format!(
            "relay_node_active_tcp{{node=\"{}\"}} {}\n",
            metric_label(&node.id),
            node.stats.active_tcp
        ));
    }
    body.push_str(
        "# HELP relay_node_active_udp Active UDP sessions.\n# TYPE relay_node_active_udp gauge\n",
    );
    for node in &nodes {
        body.push_str(&format!(
            "relay_node_active_udp{{node=\"{}\"}} {}\n",
            metric_label(&node.id),
            node.stats.active_udp
        ));
    }
    body.push_str("# HELP relay_node_accepted_tcp_total Accepted TCP connections.\n# TYPE relay_node_accepted_tcp_total counter\n");
    for node in &nodes {
        body.push_str(&format!(
            "relay_node_accepted_tcp_total{{node=\"{}\"}} {}\n",
            metric_label(&node.id),
            node.stats.accepted_tcp
        ));
    }
    body.push_str("# HELP relay_node_rejected_connections_total Rejected connections.\n# TYPE relay_node_rejected_connections_total counter\n");
    for node in &nodes {
        body.push_str(&format!(
            "relay_node_rejected_connections_total{{node=\"{}\"}} {}\n",
            metric_label(&node.id),
            node.stats.rejected_connections
        ));
    }
    body.push_str("# HELP relay_node_failed_connections_total Failed connections.\n# TYPE relay_node_failed_connections_total counter\n");
    for node in &nodes {
        body.push_str(&format!(
            "relay_node_failed_connections_total{{node=\"{}\"}} {}\n",
            metric_label(&node.id),
            node.stats.failed_connections
        ));
    }
    body.push_str("# HELP relay_node_dropped_datagrams_total Dropped datagrams.\n# TYPE relay_node_dropped_datagrams_total counter\n");
    for node in &nodes {
        body.push_str(&format!(
            "relay_node_dropped_datagrams_total{{node=\"{}\"}} {}\n",
            metric_label(&node.id),
            node.stats.dropped_datagrams
        ));
    }
    body.push_str("# HELP relay_node_prewarmed_connections_total Pre-warmed TCP connections.\n# TYPE relay_node_prewarmed_connections_total counter\n");
    for node in &nodes {
        body.push_str(&format!(
            "relay_node_prewarmed_connections_total{{node=\"{}\"}} {}\n",
            metric_label(&node.id),
            node.stats.prewarmed_connections
        ));
    }
    body.push_str(
        "# HELP relay_meter Budget and admission counters.\n# TYPE relay_meter counter\n",
    );
    for node in &nodes {
        if let Some(meter) = &node.stats.meter {
            for (kind, value) in [
                ("admission_batches", meter.admission_batches.samples),
                ("admission_requests", meter.admission_requests),
                ("failed_batches", meter.failed_batches),
                ("budget_waiting", meter.budget_waiting),
                ("budget_timeouts", meter.budget_timeouts),
                ("budget_wait_us_total", meter.budget_wait.total_us),
                ("budget_wait_us_max", meter.budget_wait.max_us),
            ] {
                body.push_str(&format!(
                    "relay_meter{{node=\"{}\",kind=\"{}\"}} {}\n",
                    metric_label(&node.id),
                    kind,
                    value
                ));
            }
        }
    }
    body.push_str("# HELP relay_budget_recovery Budget recovery counters.\n# TYPE relay_budget_recovery counter\n");
    for node in &nodes {
        if let Some(recovery) = &node.stats.budget_recovery {
            for (kind, value) in [
                ("validated_grants", recovery.validated_grants),
                (
                    "recovered_pending_grants",
                    recovery.recovered_pending_grants,
                ),
                ("cancelled_requests", recovery.cancelled_requests),
                ("open_grants", recovery.open_grants),
            ] {
                body.push_str(&format!(
                    "relay_budget_recovery{{node=\"{}\",kind=\"{}\"}} {}\n",
                    metric_label(&node.id),
                    kind,
                    value
                ));
            }
        }
    }
    body.push_str(
        "# HELP relay_node_system Resource statistics.\n# TYPE relay_node_system gauge\n",
    );
    for node in &nodes {
        if let Some(system) = &node.stats.system {
            for (kind, value) in [
                ("cpu_percent", system.cpu_percent.map(f64::from)),
                (
                    "process_cpu_percent",
                    system.process_cpu_percent.map(f64::from),
                ),
                ("rss_bytes", system.rss_bytes.map(|value| value as f64)),
                (
                    "memory_total_bytes",
                    system.memory_total_bytes.map(|value| value as f64),
                ),
                (
                    "memory_available_bytes",
                    system.memory_available_bytes.map(|value| value as f64),
                ),
                ("load_1m", system.load_1m.map(f64::from)),
            ] {
                if let Some(value) = value {
                    body.push_str(&format!(
                        "relay_node_system{{node=\"{}\",kind=\"{}\"}} {}\n",
                        metric_label(&node.id),
                        kind,
                        value
                    ));
                }
            }
        }
    }
    body.push_str("# HELP relay_multipath_active_sessions Active aggregation sessions.\n# TYPE relay_multipath_active_sessions gauge\n");
    for node in &nodes {
        if let Some(stats) = &node.stats.multipath {
            body.push_str(&format!(
                "relay_multipath_active_sessions{{node=\"{}\"}} {}\n",
                metric_label(&node.id),
                stats.active_sessions
            ));
        }
    }
    body.push_str("# HELP relay_multipath_active_paths Active aggregation paths.\n# TYPE relay_multipath_active_paths gauge\n");
    for node in &nodes {
        if let Some(stats) = &node.stats.multipath {
            body.push_str(&format!(
                "relay_multipath_active_paths{{node=\"{}\"}} {}\n",
                metric_label(&node.id),
                stats.active_paths
            ));
        }
    }
    body.push_str("# HELP relay_multipath_payload_bytes Aggregation payload counters.\n# TYPE relay_multipath_payload_bytes counter\n");
    for node in &nodes {
        if let Some(stats) = &node.stats.multipath {
            for (kind, value) in [
                ("sent", stats.sent_payload_bytes),
                ("replicated", stats.replicated_payload_bytes),
                ("retransmitted", stats.retransmitted_payload_bytes),
                ("received", stats.received_payload_bytes),
                ("duplicate", stats.duplicate_payload_bytes),
                ("delivered", stats.delivered_payload_bytes),
            ] {
                body.push_str(&format!(
                    "relay_multipath_payload_bytes{{node=\"{}\",kind=\"{}\"}} {}\n",
                    metric_label(&node.id),
                    kind,
                    value
                ));
            }
        }
    }
    body.push_str("# HELP relay_multipath_failed_paths_total Failed aggregation paths.\n# TYPE relay_multipath_failed_paths_total counter\n");
    for node in &nodes {
        if let Some(stats) = &node.stats.multipath {
            body.push_str(&format!(
                "relay_multipath_failed_paths_total{{node=\"{}\"}} {}\n",
                metric_label(&node.id),
                stats.failed_paths
            ));
        }
    }
    body.push_str("# HELP relay_target_eligible Target health eligibility.\n# TYPE relay_target_eligible gauge\n");
    for node in &nodes {
        for target in &node.stats.target_health {
            body.push_str(&format!(
                "relay_target_eligible{{node=\"{}\",rule=\"{}\",target=\"{}\",status=\"{}\"}} {}\n",
                metric_label(&node.id),
                metric_label(&target.rule_id),
                metric_label(&target.target_address),
                health_status(target.status),
                u8::from(target.eligible)
            ));
        }
    }
    body.push_str("# HELP relay_target_latency_us Target probe latency.\n# TYPE relay_target_latency_us gauge\n");
    for node in &nodes {
        for target in &node.stats.target_health {
            if let Some(latency) = target.latency_ewma_us {
                body.push_str(&format!(
                    "relay_target_latency_us{{node=\"{}\",rule=\"{}\",target=\"{}\"}} {}\n",
                    metric_label(&node.id),
                    metric_label(&target.rule_id),
                    metric_label(&target.target_address),
                    latency
                ));
            }
        }
    }
    body.push_str("# HELP relay_target_window_failures Failed probes in the recent window.\n# TYPE relay_target_window_failures gauge\n");
    for node in &nodes {
        for target in &node.stats.target_health {
            body.push_str(&format!(
                "relay_target_window_failures{{node=\"{}\",rule=\"{}\",target=\"{}\"}} {}\n",
                metric_label(&node.id),
                metric_label(&target.rule_id),
                metric_label(&target.target_address),
                target.window_failures
            ));
        }
    }
    body.push_str("# HELP relay_target_active_sessions Active sessions for a target.\n# TYPE relay_target_active_sessions gauge\n");
    for node in &nodes {
        for target in &node.stats.target_health {
            body.push_str(&format!(
                "relay_target_active_sessions{{node=\"{}\",rule=\"{}\",target=\"{}\"}} {}\n",
                metric_label(&node.id),
                metric_label(&target.rule_id),
                metric_label(&target.target_address),
                target.active_sessions
            ));
        }
    }
    body.push_str("# HELP relay_target_completed_checks_total Completed target probes.\n# TYPE relay_target_completed_checks_total counter\n");
    for node in &nodes {
        for target in &node.stats.target_health {
            body.push_str(&format!(
                "relay_target_completed_checks_total{{node=\"{}\",rule=\"{}\",target=\"{}\"}} {}\n",
                metric_label(&node.id),
                metric_label(&target.rule_id),
                metric_label(&target.target_address),
                target.completed_checks
            ));
        }
    }
    body.push_str("# HELP relay_node_forwarded_bytes Forwarded application bytes.\n# TYPE relay_node_forwarded_bytes counter\n");
    for node in &nodes {
        body.push_str(&format!(
            "relay_node_forwarded_bytes{{node=\"{}\",direction=\"upload\"}} {}\n",
            metric_label(&node.id),
            node.stats.forwarded_upload_bytes
        ));
        body.push_str(&format!(
            "relay_node_forwarded_bytes{{node=\"{}\",direction=\"download\"}} {}\n",
            metric_label(&node.id),
            node.stats.forwarded_download_bytes
        ));
    }
    body.push_str("# HELP relay_node_apply_error Nodes with a configuration apply error.\n# TYPE relay_node_apply_error gauge\n");
    for node in &nodes {
        if let Some(error) = &node.apply_error {
            body.push_str(&format!(
                "relay_node_apply_error{{node=\"{}\",error=\"{}\"}} 1\n",
                metric_label(&node.id),
                metric_label(error)
            ));
        }
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4"),
    );
    Ok((StatusCode::OK, headers, body))
}

fn health_status(status: crate::health::Status) -> &'static str {
    match status {
        crate::health::Status::Unknown => "unknown",
        crate::health::Status::Healthy => "healthy",
        crate::health::Status::Unhealthy => "unhealthy",
        crate::health::Status::Recovering => "recovering",
        crate::health::Status::Stale => "stale",
    }
}

fn metric_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

async fn health(State(state): State<AppState>) -> (StatusCode, Json<serde_json::Value>) {
    let healthy = database(state.store, |db| db.recovery_log_status())
        .await
        .is_ok_and(|s| s.healthy);
    (
        if healthy {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(
            serde_json::json!({"status":if healthy {"ok"}else{"recovery_log_unavailable"},"version":env!("CARGO_PKG_VERSION")}),
        ),
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewSubscription {
    name: String,
    format: Format,
    #[serde(default)]
    template: Template,
    #[serde(default = "default_subscription_days")]
    expires_in_days: u32,
    /// System administrators and tenant administrators may create a
    /// subscription for another user in their scope.
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    allow_sources: Vec<ipnet::IpNet>,
    #[serde(default)]
    note: Option<String>,
    /// The routing template's id; omitted follows the owner's default.
    #[serde(default)]
    routing: Option<String>,
    #[serde(default)]
    categories: Vec<String>,
}
/// The editable settings; omitted `template`, `allow_sources` and `routing`
/// are reset to their defaults, an omitted `expires_in_days` keeps the
/// expiry and omitted `categories` keep the categories.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubscriptionUpdate {
    name: String,
    format: Format,
    #[serde(default)]
    template: Template,
    #[serde(default)]
    expires_in_days: Option<u32>,
    #[serde(default)]
    allow_sources: Vec<ipnet::IpNet>,
    /// Omitted or blank clears the note.
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    routing: Option<String>,
    #[serde(default)]
    categories: Option<Vec<String>>,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rotation {
    #[serde(default)]
    grace_minutes: u32,
}
fn default_subscription_days() -> u32 {
    365
}
async fn subscriptions(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::subscription::SubscriptionView>> {
    Ok(Json(
        database(state.store, move |db| db.subscriptions(&actor)).await?,
    ))
}
async fn create_subscription(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    headers: HeaderMap,
    Json(input): Json<NewSubscription>,
) -> ApiResult<serde_json::Value> {
    let (subscription, token, base) = database(state.store, move |db| {
        let (subscription, token) = db.create_subscription(
            &actor,
            input.user_id.as_deref(),
            Settings {
                allow_sources: input.allow_sources,
                note: input.note,
                routing: input.routing,
                categories: Some(input.categories),
                ..Settings::new(&input.name, input.format, input.template)
            },
            input.expires_in_days,
        )?;
        Ok((subscription, token, db.subscription_link_base()?))
    })
    .await?;
    issued_subscription(subscription, token, base, &headers)
}
/// A QR code of `content`, as SVG.
fn qr_svg(content: &str) -> Result<String, ApiError> {
    Ok(qrcode::QrCode::new(content.as_bytes())
        .map_err(|e| ApiError(anyhow::anyhow!("QR encoding failed: {e}")))?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(240, 240)
        .build())
}
/// A new token with the link built from it: on the configured link address,
/// else on the address this request came to, and Shadowrocket's form of it
/// as a QR code. A Clash link also gets Shadowrocket's link that installs
/// and uses it as a configuration, rules included, and that link as a QR
/// code for the iPhone's Camera app.
fn issued_subscription(
    subscription: crate::subscription::SubscriptionView,
    token: String,
    base: Option<String>,
    headers: &HeaderMap,
) -> ApiResult<serde_json::Value> {
    let Some(base) = base.or_else(|| request_origin(headers)) else {
        return Ok(Json(
            serde_json::json!({"subscription": subscription, "token": token}),
        ));
    };
    let url = format!("{base}/sub/{token}");
    let shadowrocket = crate::subscription::shadowrocket_link(&url, &subscription.name);
    let mut issued = serde_json::json!({
        "subscription": subscription,
        "token": token,
        "url": url,
        "qr_svg": qr_svg(&shadowrocket)?,
        "shadowrocket_url": shadowrocket,
    });
    if subscription.format == Format::Clash {
        let config = format!("shadowrocket://config/add/{url}");
        issued["config_qr_svg"] = qr_svg(&config)?.into();
        issued["shadowrocket_config_url"] = config.into();
    }
    Ok(Json(issued))
}
/// `scheme://host` the client used, as the HTTPS reverse proxy forwards it.
fn request_origin(headers: &HeaderMap) -> Option<String> {
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .filter(|host| {
            !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b))
        })?;
    let scheme = match headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
    {
        Some("https") => "https",
        _ => "http",
    };
    Some(format!("{scheme}://{host}"))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubscriptionSettings {
    link_base: Option<String>,
}
async fn subscription_settings(State(state): State<AppState>) -> ApiResult<serde_json::Value> {
    let base = database(state.store, |db| db.subscription_link_base()).await?;
    Ok(Json(serde_json::json!({ "link_base": base })))
}
async fn set_subscription_settings(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<SubscriptionSettings>,
) -> ApiResult<serde_json::Value> {
    let base = database(state.store, move |db| {
        db.set_subscription_link_base(&actor, input.link_base.as_deref())
    })
    .await?;
    Ok(Json(serde_json::json!({ "link_base": base })))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewPoolNodes {
    nodes: Vec<crate::subscription::Upstream>,
    /// Every added proxy gets these.
    #[serde(default)]
    categories: Vec<String>,
}
/// Categories to take off (`remove`) and then put on (`add`) the named
/// subscriptions and pool proxies.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Categorize {
    #[serde(default)]
    subscriptions: Vec<String>,
    #[serde(default)]
    pool: Vec<String>,
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PoolDelete {
    /// Also take the proxy out of the subscriptions that pick it.
    #[serde(default)]
    force: bool,
}
async fn subscription_pool(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::subscription::PoolNodeView>> {
    Ok(Json(
        database(state.store, move |db| db.subscription_pool(&actor)).await?,
    ))
}
async fn add_pool_nodes(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<NewPoolNodes>,
) -> ApiResult<Vec<crate::subscription::PoolNodeView>> {
    Ok(Json(
        database(state.store, move |db| {
            db.add_pool_nodes(&actor, input.nodes, &input.categories)
        })
        .await?,
    ))
}
async fn categorize_subscriptions(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<Categorize>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| {
        db.categorize(
            &actor,
            &input.subscriptions,
            &input.pool,
            &input.add,
            &input.remove,
        )
    })
    .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
/// The body is the proxy, which rejects unknown fields; a `categories` list
/// beside its fields replaces the proxy's categories.
async fn update_pool_node(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(mut input): Json<serde_json::Value>,
) -> ApiResult<crate::subscription::PoolNodeView> {
    let invalid = |error: serde_json::Error| Rejection {
        status: 422,
        message: format!("invalid pool proxy: {error}"),
    };
    let categories: Option<Vec<String>> = input
        .as_object_mut()
        .and_then(|body| body.remove("categories"))
        .map(serde_json::from_value)
        .transpose()
        .map_err(invalid)?;
    let upstream: crate::subscription::Upstream = serde_json::from_value(input).map_err(invalid)?;
    Ok(Json(
        database(state.store, move |db| {
            db.update_pool_node(&actor, &id, upstream, categories.as_deref())
        })
        .await?,
    ))
}
async fn delete_pool_node(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Query(query): Query<PoolDelete>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| {
        db.delete_pool_node(&actor, &id, query.force)
    })
    .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoutingTemplateInput {
    name: String,
    routing: crate::subscription::routing::Routing,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DefaultRouting {
    id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoutingPreview {
    format: Format,
    routing: crate::subscription::routing::Routing,
}
async fn routing_catalog(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<crate::subscription::routing::Catalog> {
    Ok(Json(
        database(state.store, move |db| db.routing_catalog(&actor)).await?,
    ))
}
async fn create_routing_template(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<RoutingTemplateInput>,
) -> ApiResult<crate::subscription::routing::TemplateView> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_routing_template(&actor, &input.name, input.routing)
        })
        .await?,
    ))
}
async fn update_routing_template(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<RoutingTemplateInput>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| {
        db.update_routing_template(&actor, &id, &input.name, input.routing)
    })
    .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn delete_routing_template(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Query(query): Query<PoolDelete>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| {
        db.delete_routing_template(&actor, &id, query.force)
    })
    .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn set_default_routing(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<DefaultRouting>,
) -> ApiResult<serde_json::Value> {
    let id = database(state.store, move |db| {
        db.set_default_routing(&actor, &input.id)
    })
    .await?;
    Ok(Json(serde_json::json!({"default": id})))
}
/// What a template generates before any subscription uses it: the profile
/// of a sample subscription with a Shadowsocks front and a SOCKS5 exit, a
/// Clash one as Clash Verge gets it.
async fn preview_routing(
    Json(input): Json<RoutingPreview>,
) -> ApiResult<crate::subscription::Rendered> {
    let routing = input.routing.normalized().map_err(|error| Rejection {
        status: 400,
        message: format!("{error:#}"),
    })?;
    Ok(Json(
        crate::subscription::render(
            input.format,
            &crate::subscription::routing::sample_template(),
            &routing,
            &[],
        )?
        .for_client(crate::subscription::Client::CLASH_VERGE)?,
    ))
}
async fn subscription(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::subscription::SubscriptionView> {
    Ok(Json(
        database(state.store, move |db| db.subscription(&actor, &id)).await?,
    ))
}
async fn update_subscription(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<SubscriptionUpdate>,
) -> ApiResult<crate::subscription::SubscriptionView> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_subscription(
                &actor,
                &id,
                Settings {
                    allow_sources: input.allow_sources,
                    note: input.note,
                    routing: input.routing,
                    categories: input.categories,
                    ..Settings::new(&input.name, input.format, input.template)
                },
                input.expires_in_days,
            )
        })
        .await?,
    ))
}
/// The body is optional: `{"grace_minutes": n}` keeps the replaced link
/// working for n minutes; none, or 0, ends it at once.
async fn rotate_subscription(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<serde_json::Value> {
    let input: Rotation = if body.iter().all(u8::is_ascii_whitespace) {
        Rotation::default()
    } else {
        serde_json::from_slice(&body).map_err(|error| Rejection {
            status: 400,
            message: format!("invalid rotation request: {error}"),
        })?
    };
    let (subscription, token, base) = database(state.store, move |db| {
        let (subscription, token) = db.rotate_subscription(&actor, &id, input.grace_minutes)?;
        Ok((subscription, token, db.subscription_link_base()?))
    })
    .await?;
    issued_subscription(subscription, token, base, &headers)
}
async fn delete_subscription(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.delete_subscription(&actor, &id)).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
/// Previews show a Clash profile as Clash Verge gets it, `dns` included.
async fn preview_subscription(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::subscription::Rendered> {
    Ok(Json(
        database(state.store, move |db| db.render_subscription(&actor, &id))
            .await?
            .for_client(crate::subscription::Client::CLASH_VERGE)?,
    ))
}
async fn public_subscription(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if !state.subscription_allowed(&token) {
        return Err(Rejection {
            status: 429,
            message: "subscription token is rate limited; retry in one minute".into(),
        }
        .into());
    }
    // The response only reaches someone who already holds the token.
    let url = request_origin(&headers).map(|origin| format!("{origin}/sub/{token}"));
    let source = client_address(peer, &headers);
    let mut rendered = database(state.store, move |db| {
        db.render_public_subscription(&token, source)
    })
    .await?;
    if let Some(url) = url {
        rendered = rendered.with_update_url(&url);
    }
    let client = headers
        .get(header::USER_AGENT)
        .and_then(|agent| agent.to_str().ok())
        .map_or(
            crate::subscription::Client::Other,
            crate::subscription::Client::from_user_agent,
        );
    rendered = rendered.for_client(client)?;
    let mut response = Response::new(Body::from(rendered.content));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(rendered.content_type),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    if let Some(value) = rendered
        .usage
        .header()
        .and_then(|value| HeaderValue::from_str(&value).ok())
    {
        response
            .headers_mut()
            .insert("subscription-userinfo", value);
    }
    // Clash Verge names the imported profile after the file name and
    // refreshes it at this interval, in hours.
    if let Some(title) = &rendered.title {
        let disposition = format!(
            "attachment; filename*=UTF-8''{}",
            crate::subscription::percent(title)
        );
        if let Ok(value) = HeaderValue::from_str(&disposition) {
            response
                .headers_mut()
                .insert(header::CONTENT_DISPOSITION, value);
        }
    }
    response
        .headers_mut()
        .insert("profile-update-interval", HeaderValue::from_static("24"));
    Ok(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareQuery {
    host: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    name: Option<String>,
}
/// A rule's open sessions, asked of its agent on demand, and its counters.
async fn rule_connections(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    axum::Extension(TokenScopes(scopes)): axum::Extension<TokenScopes>,
    Path((node, rule)): Path<(String, String)>,
) -> ApiResult<crate::connections::RuleView> {
    // Offered only where ending one would be allowed: a token needs the
    // scope that writes nodes.
    let may_end = scopes.as_deref().is_none_or(|scopes| {
        scope_permits(
            scopes,
            &Method::POST,
            &format!("/api/v1/nodes/{node}/rules/{rule}/connections/terminate"),
        )
    });
    Ok(Json(
        database(state.store, move |db| {
            db.rule_connections(&actor, &node, &rule, may_end)
        })
        .await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TerminateSession {
    instance: String,
    session_id: u64,
    #[serde(default)]
    confirm: bool,
}
/// Asks the node's agent to end one session; 202 for a new request, 200 for
/// the same request made before.
async fn terminate_session(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path((node, rule)): Path<(String, String)>,
    Json(input): Json<TerminateSession>,
) -> Result<(StatusCode, Json<crate::connections::TerminationView>), ApiError> {
    let (created, view) = database(state.store, move |db| {
        db.terminate_session(
            &actor,
            &node,
            &rule,
            &input.instance,
            input.session_id,
            input.confirm,
        )
    })
    .await?;
    let status = if created {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(view)))
}
async fn session_termination(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path((node, rule, id)): Path<(String, String, String)>,
) -> ApiResult<crate::connections::TerminationView> {
    Ok(Json(
        database(state.store, move |db| {
            db.session_termination(&actor, &node, &rule, &id)
        })
        .await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BlocksQuery {
    rule_id: Option<String>,
    limit: Option<usize>,
    /// `next_before` of the previous page.
    before: Option<i64>,
}
/// A node's kept block records, newest change first, one page at a time.
async fn node_blocks(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
    Query(query): Query<BlocksQuery>,
) -> ApiResult<crate::connections::BlocksView> {
    Ok(Json(
        database(state.store, move |db| {
            db.node_blocks(
                &actor,
                &node,
                query.rule_id.as_deref(),
                query.before,
                query.limit.unwrap_or(200),
            )
        })
        .await?,
    ))
}
/// A protocol gateway rule's share link and its QR code. The link holds the
/// same client material as the rule's subscription export: whoever may read
/// the node's configuration may read it.
async fn share_gateway_rule(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path((node, rule)): Path<(String, String)>,
    Query(query): Query<ShareQuery>,
) -> ApiResult<serde_json::Value> {
    let config = database(state.store, move |db| db.config(&actor, &node, None)).await?;
    let Some(rule) = config.rules.into_iter().find(|r| r.id == rule) else {
        return Err(Rejection {
            status: 404,
            message: "rule not found".into(),
        }
        .into());
    };
    let Some(gateway) = &rule.protocol_gateway else {
        return Err(Rejection {
            status: 409,
            message: "rule is not a managed protocol gateway".into(),
        }
        .into());
    };
    let name = query.name.unwrap_or_else(|| rule.name.clone());
    if name.len() > 120 {
        return Err(Rejection {
            status: 400,
            message: "share link name must be at most 120 bytes".into(),
        }
        .into());
    }
    let link = gateway
        .share_link(
            &query.host,
            query.port.unwrap_or(gateway.listen.port()),
            name.trim(),
        )
        .map_err(|error| Rejection {
            status: 400,
            message: format!("{error:#}"),
        })?;
    let Some(uri) = link else {
        return Err(Rejection {
            status: 409,
            message: format!(
                "{} has no widely supported share link; use a subscription",
                gateway.protocol.kind()
            ),
        }
        .into());
    };
    let qr = qrcode::QrCode::new(uri.as_bytes())
        .map_err(|e| ApiError(anyhow::anyhow!("QR encoding failed: {e}")))?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(200, 200)
        .build();
    Ok(Json(serde_json::json!({"uri": uri, "qr_svg": qr})))
}

async fn mptcp_diagnostics(
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<crate::mptcp::Capability> {
    if actor.role != Role::SystemAdmin {
        return Err(ApiError(
            Rejection {
                status: 403,
                message: "system administrator required for MPTCP diagnostics".into(),
            }
            .into(),
        ));
    }
    Ok(Json(crate::mptcp::detect()))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RolloutInput {
    batch_size: usize,
    #[serde(default)]
    rollback_on_failure: bool,
    #[serde(default)]
    canary_percent: Option<u8>,
    #[serde(default)]
    require_healthy: bool,
    #[serde(default)]
    require_target_health: bool,
    #[serde(default)]
    wait_for_apply_ms: Option<u64>,
    targets: Vec<crate::template::RolloutTargetInput>,
}
async fn retry_rollout(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path((template_id, rollout_id)): Path<(String, String)>,
) -> ApiResult<crate::template::RolloutReport> {
    Ok(Json(
        database(state.store, move |db| {
            db.retry_rollout(&actor, &template_id, &rollout_id)
        })
        .await?,
    ))
}
async fn rollout_template(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<RolloutInput>,
) -> ApiResult<crate::template::RolloutReport> {
    let targets = input
        .targets
        .into_iter()
        .map(|target| {
            let listen = target.listen.parse().map_err(|_| {
                ApiError(
                    Rejection {
                        status: 400,
                        message: format!("invalid rollout listen for {}", target.node_id),
                    }
                    .into(),
                )
            })?;
            Ok(crate::template::RolloutTarget {
                node_id: target.node_id,
                expected_revision: target.expected_revision,
                name: target.name,
                listen,
                variables: target.variables,
                template_version: target.template_version,
            })
        })
        .collect::<std::result::Result<Vec<_>, ApiError>>()?;
    Ok(Json(
        database(state.store, move |db| {
            db.rollout_template(
                &actor,
                &id,
                &targets,
                input.batch_size,
                input.rollback_on_failure,
                input.canary_percent,
                input.require_healthy,
                input.require_target_health,
                input.wait_for_apply_ms,
            )
        })
        .await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewTemplate {
    name: String,
    listen: String,
}
async fn preview_template(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path((node, id)): Path<(String, String)>,
    Json(input): Json<PreviewTemplate>,
) -> ApiResult<crate::template::TemplatePreview> {
    let listen: std::net::SocketAddr = input.listen.parse().map_err(|_| {
        ApiError(
            Rejection {
                status: 400,
                message: "invalid listen address".into(),
            }
            .into(),
        )
    })?;
    Ok(Json(
        database(state.store, move |db| {
            db.preview_template(&actor, &node, &id, &input.name, listen)
        })
        .await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyTemplate {
    expected_revision: u64,
    name: String,
    listen: String,
    #[serde(default)]
    variables: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    template_version: Option<u64>,
}
async fn templates(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::template::RuleTemplate>> {
    Ok(Json(
        database(state.store, move |db| db.templates(&actor)).await?,
    ))
}
async fn create_template(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<crate::template::TemplateInput>,
) -> ApiResult<crate::template::RuleTemplate> {
    Ok(Json(
        database(state.store, move |db| db.create_template(&actor, input)).await?,
    ))
}
async fn update_template(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<crate::template::TemplateInput>,
) -> ApiResult<crate::template::RuleTemplate> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_template(&actor, &id, input)
        })
        .await?,
    ))
}
async fn delete_template(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.delete_template(&actor, &id)).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn template_versions(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<Vec<crate::template::RuleTemplate>> {
    Ok(Json(
        database(state.store, move |db| db.template_versions(&actor, &id)).await?,
    ))
}
#[derive(Deserialize)]
struct TemplateDiffQuery {
    from: u64,
    to: u64,
}
async fn template_diff(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Query(query): Query<TemplateDiffQuery>,
) -> ApiResult<crate::template::TemplateDiff> {
    Ok(Json(
        database(state.store, move |db| {
            db.template_diff(&actor, &id, query.from, query.to)
        })
        .await?,
    ))
}
async fn rollback_template(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path((id, version)): Path<(String, u64)>,
) -> ApiResult<crate::template::RuleTemplate> {
    Ok(Json(
        database(state.store, move |db| {
            db.rollback_template(&actor, &id, version)
        })
        .await?,
    ))
}
async fn apply_template(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path((node, id)): Path<(String, String)>,
    Json(input): Json<ApplyTemplate>,
) -> ApiResult<NodeConfig> {
    let listen: std::net::SocketAddr = input.listen.parse().map_err(|_| {
        ApiError(
            Rejection {
                status: 400,
                message: "invalid listen address".into(),
            }
            .into(),
        )
    })?;
    Ok(Json(
        database(state.store, move |db| {
            db.apply_template_with_variables(
                &actor,
                &node,
                &id,
                input.expected_revision,
                &input.name,
                listen,
                &input.variables,
                input.template_version,
            )
        })
        .await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewTicketInput {
    subject: String,
    body: String,
    #[serde(default = "ticket_normal")]
    priority: crate::ticket::TicketPriority,
}
fn ticket_normal() -> crate::ticket::TicketPriority {
    crate::ticket::TicketPriority::Normal
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketReplyInput {
    body: String,
    #[serde(default)]
    internal: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketStatusInput {
    status: crate::ticket::TicketStatus,
}
async fn tickets(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::ticket::Ticket>> {
    Ok(Json(
        database(state.store, move |db| db.tickets(&actor)).await?,
    ))
}
async fn ticket(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::ticket::TicketView> {
    Ok(Json(
        database(state.store, move |db| db.ticket(&actor, &id)).await?,
    ))
}
async fn create_ticket(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<NewTicketInput>,
) -> ApiResult<crate::ticket::TicketView> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_ticket(
                &actor,
                crate::ticket::NewTicket {
                    subject: input.subject,
                    body: input.body,
                    priority: input.priority,
                },
            )
        })
        .await?,
    ))
}
async fn reply_ticket(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<TicketReplyInput>,
) -> ApiResult<crate::ticket::TicketView> {
    Ok(Json(
        database(state.store, move |db| {
            db.reply_ticket(&actor, &id, &input.body, input.internal)
        })
        .await?,
    ))
}
async fn set_ticket_status(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<TicketStatusInput>,
) -> ApiResult<crate::ticket::TicketView> {
    Ok(Json(
        database(state.store, move |db| {
            db.set_ticket_status(&actor, &id, input.status)
        })
        .await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommerceGiftCodeInput {
    code: String,
    amount_cents: i64,
    #[serde(default = "announcement_start")]
    starts_at_ms: i64,
    #[serde(default)]
    ends_at_ms: Option<i64>,
    #[serde(default)]
    max_redemptions: Option<u32>,
    #[serde(default = "commerce_enabled")]
    enabled: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RedeemGiftCode {
    code: String,
}
impl From<CommerceGiftCodeInput> for crate::commerce::GiftCodeInput {
    fn from(value: CommerceGiftCodeInput) -> Self {
        Self {
            code: value.code,
            amount_cents: value.amount_cents,
            starts_at_ms: value.starts_at_ms,
            ends_at_ms: value.ends_at_ms,
            max_redemptions: value.max_redemptions,
            enabled: value.enabled,
        }
    }
}
async fn commerce_gift_codes(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::commerce::GiftCode>> {
    Ok(Json(
        database(state.store, move |db| db.commerce_gift_codes(&actor)).await?,
    ))
}
async fn create_gift_code(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<CommerceGiftCodeInput>,
) -> ApiResult<crate::commerce::GiftCode> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_gift_code(&actor, input.into())
        })
        .await?,
    ))
}
async fn update_gift_code(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<CommerceGiftCodeInput>,
) -> ApiResult<crate::commerce::GiftCode> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_gift_code(&actor, &id, input.into())
        })
        .await?,
    ))
}
async fn delete_gift_code(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.delete_gift_code(&actor, &id)).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn redeem_gift_code(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<RedeemGiftCode>,
) -> ApiResult<crate::commerce::Wallet> {
    Ok(Json(
        database(state.store, move |db| {
            db.redeem_gift_code(&actor, &input.code)
        })
        .await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommerceCouponInput {
    code: String,
    kind: crate::commerce::CouponKind,
    value: i64,
    #[serde(default)]
    min_amount_cents: i64,
    #[serde(default = "announcement_start")]
    starts_at_ms: i64,
    #[serde(default)]
    ends_at_ms: Option<i64>,
    #[serde(default)]
    max_redemptions: Option<u32>,
    #[serde(default = "commerce_enabled")]
    enabled: bool,
}
impl From<CommerceCouponInput> for crate::commerce::CouponInput {
    fn from(value: CommerceCouponInput) -> Self {
        Self {
            code: value.code,
            kind: value.kind,
            value: value.value,
            min_amount_cents: value.min_amount_cents,
            starts_at_ms: value.starts_at_ms,
            ends_at_ms: value.ends_at_ms,
            max_redemptions: value.max_redemptions,
            enabled: value.enabled,
        }
    }
}
async fn commerce_coupons(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::commerce::Coupon>> {
    Ok(Json(
        database(state.store, move |db| db.commerce_coupons(&actor)).await?,
    ))
}
async fn create_coupon(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<CommerceCouponInput>,
) -> ApiResult<crate::commerce::Coupon> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_coupon(&actor, input.into())
        })
        .await?,
    ))
}
async fn update_coupon(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<CommerceCouponInput>,
) -> ApiResult<crate::commerce::Coupon> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_coupon(&actor, &id, input.into())
        })
        .await?,
    ))
}
async fn delete_coupon(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.delete_coupon(&actor, &id)).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommercePlanInput {
    name: String,
    #[serde(default)]
    description: String,
    price_cents: i64,
    duration_days: u32,
    #[serde(default)]
    traffic_bytes: Option<u64>,
    #[serde(default = "commerce_enabled")]
    enabled: bool,
    #[serde(default)]
    traffic_reset: crate::commerce::TrafficReset,
    #[serde(default)]
    top_up: Option<crate::commerce::TopUp>,
}
fn commerce_enabled() -> bool {
    true
}
impl From<CommercePlanInput> for crate::commerce::PlanInput {
    fn from(value: CommercePlanInput) -> Self {
        Self {
            name: value.name,
            description: value.description,
            price_cents: value.price_cents,
            duration_days: value.duration_days,
            traffic_bytes: value.traffic_bytes,
            enabled: value.enabled,
            traffic_reset: value.traffic_reset,
            top_up: value.top_up,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletAdjustment {
    delta_cents: i64,
    reference: String,
    #[serde(default)]
    description: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewOrder {
    plan_id: String,
    #[serde(default)]
    coupon_code: Option<String>,
}
async fn commerce_plans(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::commerce::Plan>> {
    Ok(Json(
        database(state.store, move |db| db.commerce_plans(&actor)).await?,
    ))
}
async fn create_commerce_plan(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<CommercePlanInput>,
) -> ApiResult<crate::commerce::Plan> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_commerce_plan(&actor, input.into())
        })
        .await?,
    ))
}
async fn update_commerce_plan(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<CommercePlanInput>,
) -> ApiResult<crate::commerce::Plan> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_commerce_plan(&actor, &id, input.into())
        })
        .await?,
    ))
}
async fn delete_commerce_plan(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.delete_commerce_plan(&actor, &id)).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn commerce_wallet(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<crate::commerce::WalletView> {
    let user = actor.id.clone();
    Ok(Json(
        database(state.store, move |db| db.wallet(&actor, &user)).await?,
    ))
}
async fn own_entitlement(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Option<crate::commerce::EntitlementView>> {
    let user = actor.id.clone();
    Ok(Json(
        database(state.store, move |db| db.entitlement(&actor, &user)).await?,
    ))
}
async fn entitlements(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::commerce::EntitlementView>> {
    Ok(Json(
        database(state.store, move |db| db.entitlements(&actor)).await?,
    ))
}
async fn activate_entitlement(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(user): Path<String>,
) -> ApiResult<crate::commerce::EntitlementView> {
    Ok(Json(
        database(state.store, move |db| {
            db.activate_entitlement(&actor, &user)
        })
        .await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AutoTopUp {
    enabled: bool,
}
async fn set_auto_top_up(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(user): Path<String>,
    Json(input): Json<AutoTopUp>,
) -> ApiResult<crate::commerce::EntitlementView> {
    Ok(Json(
        database(state.store, move |db| {
            db.set_auto_top_up(&actor, &user, input.enabled)
        })
        .await?,
    ))
}
async fn reset_entitlement_traffic(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(user): Path<String>,
) -> ApiResult<crate::commerce::EntitlementView> {
    Ok(Json(
        database(state.store, move |db| {
            db.reset_entitlement_traffic(&actor, &user)
        })
        .await?,
    ))
}
async fn adjust_wallet(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(user): Path<String>,
    Json(input): Json<WalletAdjustment>,
) -> ApiResult<crate::commerce::Wallet> {
    Ok(Json(
        database(state.store, move |db| {
            db.adjust_wallet(
                &actor,
                &user,
                input.delta_cents,
                &input.reference,
                &input.description,
            )
        })
        .await?,
    ))
}
async fn commerce_orders(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::commerce::Order>> {
    Ok(Json(
        database(state.store, move |db| db.orders(&actor)).await?,
    ))
}
async fn create_order(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<NewOrder>,
) -> ApiResult<crate::commerce::Order> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_order_with_coupon(&actor, &input.plan_id, input.coupon_code.as_deref())
        })
        .await?,
    ))
}
async fn pay_order(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::commerce::Order> {
    Ok(Json(
        database(state.store, move |db| db.pay_order(&actor, &id)).await?,
    ))
}
async fn refund_order(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::commerce::Order> {
    Ok(Json(
        database(state.store, move |db| db.refund_order(&actor, &id)).await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebhookSet {
    secret: String,
    #[serde(default = "commerce_enabled")]
    enabled: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PaymentCallback {
    payment_id: String,
    status: crate::commerce::PaymentStatus,
    #[serde(default)]
    external_id: Option<String>,
    amount_cents: i64,
}
async fn commerce_webhook(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<crate::commerce::WebhookView> {
    Ok(Json(
        database(state.store, move |db| db.commerce_webhook(&actor)).await?,
    ))
}
async fn set_commerce_webhook(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<WebhookSet>,
) -> ApiResult<crate::commerce::WebhookView> {
    Ok(Json(
        database(state.store, move |db| {
            db.set_commerce_webhook(&actor, &input.secret, input.enabled)
        })
        .await?,
    ))
}
async fn create_payment(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::commerce::Payment> {
    Ok(Json(
        database(state.store, move |db| db.create_payment(&actor, &id)).await?,
    ))
}
/// Public gateway callback. Authentication is the HMAC over the exact raw body.
async fn commerce_payment_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    let webhook = database(state.store.clone(), move |db| db.commerce_webhook_secret())
        .await?
        .ok_or_else(|| {
            ApiError(
                Rejection {
                    status: 409,
                    message: "payment webhook is not configured".into(),
                }
                .into(),
            )
        })?;
    if !webhook.enabled {
        return Err(Rejection {
            status: 409,
            message: "payment webhook is disabled".into(),
        }
        .into());
    }
    let signature = headers
        .get("x-relay-signature")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("sha256=").or(Some(value)))
        .and_then(hex_decode)
        .ok_or_else(|| {
            ApiError(
                Rejection {
                    status: 401,
                    message: "missing or invalid payment signature".into(),
                }
                .into(),
            )
        })?;
    let expected = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, webhook.secret.as_bytes()),
        &body,
    );
    let expected = expected.as_ref();
    let mismatch = signature.len() != expected.len()
        || signature
            .iter()
            .zip(expected)
            .fold(0u8, |diff, (left, right)| diff | (left ^ right))
            != 0;
    if mismatch {
        return Err(Rejection {
            status: 401,
            message: "payment signature rejected".into(),
        }
        .into());
    }
    let input: PaymentCallback = serde_json::from_slice(&body).map_err(|_| {
        ApiError(
            Rejection {
                status: 400,
                message: "invalid payment callback JSON".into(),
            }
            .into(),
        )
    })?;
    let (payment, duplicate) = database(state.store, move |db| {
        db.settle_external_payment(
            &input.payment_id,
            input.status,
            input.external_id.as_deref(),
            input.amount_cents,
        )
    })
    .await?;
    Ok(Json(
        serde_json::json!({"payment": payment, "duplicate": duplicate}),
    ))
}
fn hex_decode(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).ok())
        .collect()
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnnouncementInput {
    #[serde(default)]
    tenant_id: Option<String>,
    title: String,
    body: String,
    severity: crate::announcement::Severity,
    #[serde(default = "announcement_start")]
    starts_at_ms: i64,
    #[serde(default)]
    ends_at_ms: Option<i64>,
    #[serde(default = "announcement_enabled")]
    enabled: bool,
}
fn announcement_start() -> i64 {
    now_ms()
}
fn announcement_enabled() -> bool {
    true
}
async fn announcements(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::announcement::Announcement>> {
    Ok(Json(
        database(state.store, move |db| db.announcements(&actor)).await?,
    ))
}
async fn manage_announcements(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::announcement::Announcement>> {
    Ok(Json(
        database(state.store, move |db| db.manage_announcements(&actor)).await?,
    ))
}
async fn create_announcement(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<AnnouncementInput>,
) -> ApiResult<crate::announcement::Announcement> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_announcement(
                &actor,
                crate::announcement::AnnouncementDraft {
                    tenant_id: input.tenant_id,
                    title: input.title,
                    body: input.body,
                    severity: input.severity,
                    starts_at_ms: input.starts_at_ms,
                    ends_at_ms: input.ends_at_ms,
                    enabled: input.enabled,
                },
            )
        })
        .await?,
    ))
}
async fn update_announcement(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<AnnouncementInput>,
) -> ApiResult<crate::announcement::Announcement> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_announcement(
                &actor,
                &id,
                crate::announcement::AnnouncementDraft {
                    tenant_id: input.tenant_id,
                    title: input.title,
                    body: input.body,
                    severity: input.severity,
                    starts_at_ms: input.starts_at_ms,
                    ends_at_ms: input.ends_at_ms,
                    enabled: input.enabled,
                },
            )
        })
        .await?,
    ))
}
async fn delete_announcement(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.delete_announcement(&actor, &id)).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewDnsProvider {
    name: String,
    kind: crate::dns::ProviderKind,
    #[serde(default)]
    endpoint: Option<String>,
    token: String,
    /// 0 or absent: no provider minimum.
    #[serde(default)]
    min_ttl: u32,
    /// Webhook only: zones the receiver manages.
    #[serde(default)]
    zones: Option<Vec<String>>,
    /// Webhook only: request timeout, 1..=30 s (15 when absent).
    #[serde(default)]
    timeout_secs: Option<u32>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateDnsProvider {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    token: Option<String>,
    /// 0 removes the minimum; absent leaves it unchanged.
    #[serde(default)]
    min_ttl: Option<u32>,
    #[serde(default)]
    zones: Option<Vec<String>>,
    #[serde(default)]
    timeout_secs: Option<u32>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewDnsZone {
    provider_id: String,
    name: String,
    mode: crate::dns::ZoneMode,
    #[serde(default)]
    min_keep: u32,
    #[serde(default = "default_failover_confirm")]
    failover_confirm_secs: u32,
}
fn default_failover_confirm() -> u32 {
    crate::dns::DEFAULT_FAILOVER_CONFIRM_SECS
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateDnsZone {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    mode: Option<crate::dns::ZoneMode>,
    #[serde(default)]
    min_keep: Option<u32>,
    #[serde(default)]
    failover_confirm_secs: Option<u32>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewDnsRecord {
    name: String,
    #[serde(rename = "type")]
    record_type: crate::dns::RecordType,
    content: String,
    #[serde(default = "default_dns_ttl")]
    ttl: u32,
    #[serde(default)]
    proxied: bool,
    #[serde(default)]
    health: Option<crate::dns::HealthGate>,
}
fn default_dns_ttl() -> u32 {
    300
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateDnsRecord {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    ttl: Option<u32>,
    #[serde(default)]
    proxied: Option<bool>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    health: Option<crate::dns::HealthGate>,
    #[serde(default)]
    clear_health: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DdnsUpdate {
    content: String,
}
async fn dns_providers(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::dns::ProviderView>> {
    Ok(Json(
        database(state.store, move |db| db.dns_providers(&actor)).await?,
    ))
}
async fn dns_provider(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::dns::ProviderView> {
    Ok(Json(
        database(state.store, move |db| db.dns_provider(&actor, &id)).await?,
    ))
}
async fn create_dns_provider(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<NewDnsProvider>,
) -> ApiResult<crate::dns::ProviderView> {
    // A webhook has no default receiver URL.
    let endpoint = input.endpoint.unwrap_or_else(|| match input.kind {
        crate::dns::ProviderKind::Cloudflare => "https://api.cloudflare.com/client/v4".into(),
        crate::dns::ProviderKind::Webhook => String::new(),
    });
    Ok(Json(
        database(state.store, move |db| {
            db.create_dns_provider(
                &actor,
                &input.name,
                input.kind,
                &endpoint,
                &input.token,
                input.min_ttl,
                crate::dns::WebhookSettings {
                    zones: input.zones,
                    timeout_secs: input.timeout_secs,
                },
            )
        })
        .await?,
    ))
}
/// Checks the stored credentials by listing the zones they can see.
async fn test_dns_provider(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::dns::ProviderTest> {
    // Check the system-administrator scope before touching provider secrets.
    let provider = database(state.store, move |db| {
        db.dns_provider(&actor, &id)?;
        db.dns_provider_raw(&id)
    })
    .await?;
    Ok(Json(
        crate::dns::test_provider(crate::dns::http_client(), &provider)
            .await
            .map_err(ApiError)?,
    ))
}
async fn update_dns_provider(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<UpdateDnsProvider>,
) -> ApiResult<crate::dns::ProviderView> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_dns_provider(
                &actor,
                &id,
                input.name.as_deref(),
                input.endpoint.as_deref(),
                input.token.as_deref(),
                input.min_ttl,
                crate::dns::WebhookSettings {
                    zones: input.zones,
                    timeout_secs: input.timeout_secs,
                },
            )
        })
        .await?,
    ))
}
async fn delete_dns_provider(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.delete_dns_provider(&actor, &id)).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn dns_zones(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::dns::ZoneView>> {
    let zones = database(state.store.clone(), move |db| db.dns_zones(&actor)).await?;
    let runtime = state.store.dns_runtime();
    Ok(Json(
        zones
            .into_iter()
            .map(|zone| runtime.zone_view(zone))
            .collect(),
    ))
}
async fn dns_zone(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::dns::ZoneView> {
    let zone = database(state.store.clone(), move |db| db.dns_zone(&actor, &id)).await?;
    Ok(Json(state.store.dns_runtime().zone_view(zone)))
}
async fn create_dns_zone(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<NewDnsZone>,
) -> ApiResult<crate::dns::Zone> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_dns_zone(
                &actor,
                &input.provider_id,
                &input.name,
                input.mode,
                input.min_keep,
                input.failover_confirm_secs,
            )
        })
        .await?,
    ))
}
async fn update_dns_zone(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<UpdateDnsZone>,
) -> ApiResult<crate::dns::Zone> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_dns_zone(
                &actor,
                &id,
                input.name.as_deref(),
                input.mode,
                input.min_keep,
                input.failover_confirm_secs,
            )
        })
        .await?,
    ))
}
async fn delete_dns_zone(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| db.delete_dns_zone(&actor, &id)).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn authoritative_dns(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<crate::dns_authoritative::PoolView> {
    Ok(Json(
        database(state.store, move |db| db.authoritative_dns(&actor)).await?,
    ))
}
async fn create_authoritative_zone(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<crate::dns_authoritative::ZoneInput>,
) -> ApiResult<crate::dns_authoritative::Zone> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_authoritative_zone(&actor, input)
        })
        .await?,
    ))
}
async fn update_authoritative_zone(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<crate::dns_authoritative::ZoneInput>,
) -> ApiResult<crate::dns_authoritative::Zone> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_authoritative_zone(&actor, &id, input)
        })
        .await?,
    ))
}
async fn delete_authoritative_zone(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| {
        db.delete_authoritative_zone(&actor, &id)
    })
    .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn create_authoritative_member(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(zone): Path<String>,
    Json(input): Json<crate::dns_authoritative::MemberInput>,
) -> ApiResult<crate::dns_authoritative::Member> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_authoritative_member(&actor, &zone, input)
        })
        .await?,
    ))
}
async fn update_authoritative_member(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<crate::dns_authoritative::MemberInput>,
) -> ApiResult<crate::dns_authoritative::Member> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_authoritative_member(&actor, &id, input)
        })
        .await?,
    ))
}
async fn delete_authoritative_member(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| {
        db.delete_authoritative_member(&actor, &id)
    })
    .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn create_authoritative_record(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(zone): Path<String>,
    Json(input): Json<crate::dns_authoritative::RecordInput>,
) -> ApiResult<crate::dns_authoritative::Record> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_authoritative_record(&actor, &zone, input)
        })
        .await?,
    ))
}
async fn update_authoritative_record(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<crate::dns_authoritative::RecordInput>,
) -> ApiResult<crate::dns_authoritative::Record> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_authoritative_record(&actor, &id, input)
        })
        .await?,
    ))
}
async fn delete_authoritative_record(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| {
        db.delete_authoritative_record(&actor, &id)
    })
    .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn dns_records(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(zone): Path<String>,
) -> ApiResult<Vec<crate::dns::RecordView>> {
    Ok(Json(
        database(state.store, move |db| db.dns_records(&actor, &zone)).await?,
    ))
}
async fn dns_record(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::dns::RecordView> {
    Ok(Json(
        database(state.store, move |db| db.dns_record(&actor, &id)).await?,
    ))
}
async fn create_dns_record(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(zone): Path<String>,
    Json(input): Json<NewDnsRecord>,
) -> ApiResult<crate::dns::RecordView> {
    let record = crate::store::NewDnsRecord {
        name: input.name,
        record_type: input.record_type,
        content: input.content,
        ttl: input.ttl,
        proxied: input.proxied,
        health: input.health,
    };
    Ok(Json(
        database(state.store, move |db| {
            db.create_dns_record(&actor, &zone, record)
        })
        .await?,
    ))
}
async fn update_dns_record(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<UpdateDnsRecord>,
) -> ApiResult<crate::dns::RecordView> {
    let patch = crate::store::DnsRecordPatch {
        name: input.name,
        content: input.content,
        ttl: input.ttl,
        proxied: input.proxied,
        enabled: input.enabled,
        health: input.health,
        clear_health: input.clear_health,
    };
    Ok(Json(
        database(state.store, move |db| {
            db.update_dns_record(&actor, &id, patch)
        })
        .await?,
    ))
}
async fn delete_dns_record(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    let store = state.store.clone();
    let actor2 = actor.clone();
    let record_id = id.clone();
    let record = database(store.clone(), move |db| db.dns_record(&actor2, &record_id)).await?;
    let zone = database(store.clone(), {
        let actor = actor.clone();
        let zone_id = record.zone_id.clone();
        move |db| db.dns_zone(&actor, &zone_id)
    })
    .await?;
    // A sync pass of the zone must not recreate the record between the
    // provider deletion and the local one.
    let lock = store.dns_runtime().zone_lock(&zone.id);
    let _pass = lock.lock().await;
    if zone.mode == crate::dns::ZoneMode::Apply
        && let Some(remote_id) = record.provider_record_id.as_deref()
    {
        let provider = database(store.clone(), {
            let provider_id = zone.provider_id.clone();
            move |db| db.dns_provider_raw(&provider_id)
        })
        .await?;
        let client = crate::dns::Client::new(&store, crate::dns::http_client(), &provider, &zone)
            .map_err(ApiError)?;
        client
            .delete(&zone.name, remote_id)
            .await
            .map_err(ApiError)?;
    }
    database(store, move |db| db.delete_dns_record(&actor, &id)).await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn reconcile_dns_zone(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::dns::ReconcileResult> {
    // Check the system-administrator scope before touching provider secrets.
    database(state.store.clone(), {
        let actor = actor.clone();
        let id = id.clone();
        move |db| db.dns_zone(&actor, &id)
    })
    .await?;
    let result = crate::dns::reconcile(&state.store, &crate::dns::http_client(), &id)
        .await
        .map_err(ApiError)?;
    Ok(Json(result))
}
async fn dns_ddns(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<DdnsUpdate>,
) -> ApiResult<crate::dns::ReconcileResult> {
    let (zone_id, record_type) = database(state.store.clone(), {
        let actor = actor.clone();
        let id = id.clone();
        move |db| {
            db.dns_record(&actor, &id)
                .map(|record| (record.zone_id, record.record_type))
        }
    })
    .await?;
    if !matches!(
        record_type,
        crate::dns::RecordType::A | crate::dns::RecordType::Aaaa
    ) {
        return Err(Rejection {
            status: 400,
            message: "DDNS only updates A or AAAA records".into(),
        }
        .into());
    }
    database(state.store.clone(), move |db| {
        db.update_dns_record(
            &actor,
            &id,
            crate::store::DnsRecordPatch {
                content: Some(input.content),
                ..Default::default()
            },
        )
        .map(|_| ())
    })
    .await?;
    let result = crate::dns::reconcile(&state.store, &crate::dns::http_client(), &zone_id)
        .await
        .map_err(ApiError)?;
    Ok(Json(result))
}

async fn features(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<Vec<crate::store::FeatureState>> {
    Ok(Json(
        database(state.store, move |db| db.features(&actor)).await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FeatureSwitch {
    enabled: bool,
}
async fn set_feature(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<FeatureSwitch>,
) -> ApiResult<crate::store::FeatureState> {
    Ok(Json(
        database(state.store, move |db| {
            db.set_feature(&actor, &id, input.enabled)
        })
        .await?,
    ))
}
async fn wireguard(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<crate::wireguard::View> {
    Ok(Json(
        database(state.store, move |db| db.wireguard(&actor)).await?,
    ))
}
async fn create_wireguard_network(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<crate::wireguard::NetworkInput>,
) -> ApiResult<crate::wireguard::Network> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_wireguard_network(&actor, input)
        })
        .await?,
    ))
}
async fn update_wireguard_network(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<crate::wireguard::NetworkInput>,
) -> ApiResult<crate::wireguard::Network> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_wireguard_network(&actor, &id, input)
        })
        .await?,
    ))
}
async fn delete_wireguard_network(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| {
        db.delete_wireguard_network(&actor, &id)
    })
    .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn create_wireguard_member(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(network): Path<String>,
    Json(input): Json<crate::wireguard::MemberInput>,
) -> ApiResult<crate::wireguard::Issued> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_wireguard_member(&actor, &network, input)
        })
        .await?,
    ))
}
async fn update_wireguard_member(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<crate::wireguard::MemberInput>,
) -> ApiResult<crate::wireguard::Member> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_wireguard_member(&actor, &id, input)
        })
        .await?,
    ))
}
async fn delete_wireguard_member(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| {
        db.delete_wireguard_member(&actor, &id)
    })
    .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
/// The body is optional: an empty one keeps the device's preshared-key choice.
async fn rekey_wireguard_device(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> ApiResult<crate::wireguard::Issued> {
    let input = match body.iter().all(u8::is_ascii_whitespace) {
        true => crate::wireguard::RekeyInput::default(),
        false => serde_json::from_slice(&body).map_err(|error| Rejection {
            status: 400,
            message: format!("invalid request body: {error}"),
        })?,
    };
    Ok(Json(
        database(state.store, move |db| {
            db.rekey_wireguard_device(&actor, &id, input)
        })
        .await?,
    ))
}
async fn federation(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<crate::federation::View> {
    Ok(Json(
        database(state.store, move |db| db.federation(&actor)).await?,
    ))
}
async fn create_federation_grant(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<crate::federation::GrantInput>,
) -> ApiResult<crate::federation::Grant> {
    Ok(Json(
        database(state.store, move |db| {
            db.create_federation_grant(&actor, input)
        })
        .await?,
    ))
}
async fn update_federation_grant(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<crate::federation::GrantInput>,
) -> ApiResult<crate::federation::Grant> {
    Ok(Json(
        database(state.store, move |db| {
            db.update_federation_grant(&actor, &id, input)
        })
        .await?,
    ))
}
async fn delete_federation_grant(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| {
        db.delete_federation_grant(&actor, &id)
    })
    .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteInput {
    /// This panel's address as other panels reach it.
    owner_url: String,
}
async fn invite_federation_grant(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<InviteInput>,
) -> ApiResult<crate::federation::Issued> {
    Ok(Json(
        database(state.store, move |db| {
            db.invite_federation_grant(&actor, &id, &input.owner_url)
        })
        .await?,
    ))
}
async fn grant_state(
    state: AppState,
    actor: Actor,
    id: String,
    next: crate::federation::State,
) -> ApiResult<crate::federation::Grant> {
    Ok(Json(
        database(state.store, move |db| {
            db.set_federation_grant_state(&actor, &id, next)
        })
        .await?,
    ))
}
async fn pause_federation_grant(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::federation::Grant> {
    grant_state(state, actor, id, crate::federation::State::Paused).await
}
async fn resume_federation_grant(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::federation::Grant> {
    grant_state(state, actor, id, crate::federation::State::Active).await
}
async fn revoke_federation_grant(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::federation::Grant> {
    grant_state(state, actor, id, crate::federation::State::Revoked).await
}
/// The owner panel's refusal, passed on. A 401 would sign the administrator
/// out of this panel, so it becomes a 409.
fn peer_failure(error: crate::federation::PeerError) -> ApiError {
    let status = match error.status {
        Some(status @ (400 | 403 | 409)) => status,
        Some(401) => 409,
        _ => 502,
    };
    ApiError(
        Rejection {
            status,
            message: error.message,
        }
        .into(),
    )
}
async fn add_federation_remote(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<crate::federation::RemoteInput>,
) -> ApiResult<crate::federation::Remote> {
    let (owner, invite_id, invite_secret) = crate::federation::parse_invite(&input.invite)
        .map_err(|e| {
            ApiError(
                Rejection {
                    status: 400,
                    message: format!("{e:#}"),
                }
                .into(),
            )
        })?;
    let checker = actor.clone();
    let label = input.label.clone();
    let panel_id = database(state.store.clone(), move |db| {
        db.prepare_federation_remote(&checker, &label)
    })
    .await?;
    let request = crate::federation::RedeemRequest {
        invite_id,
        invite_secret,
        panel_id,
    };
    let redeemed =
        crate::federation::redeem(&crate::federation::client(), owner.as_str(), &request)
            .await
            .map_err(peer_failure)?;
    Ok(Json(
        database(state.store, move |db| {
            db.add_federation_remote(&actor, owner.as_str(), &input.label, redeemed)
        })
        .await?,
    ))
}
async fn delete_federation_remote(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    database(state.store, move |db| {
        db.delete_federation_remote(&actor, &id)
    })
    .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn federation_remote_rules(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(request): Json<crate::federation::RulesRequest>,
) -> ApiResult<crate::federation::Remote> {
    let remote_id = id.clone();
    let remote = database(state.store.clone(), move |db| {
        db.federation_remote(&actor, &remote_id)
    })
    .await?;
    let outcome =
        crate::federation::put_rules(&crate::federation::client(), &remote, &request).await;
    let failure = outcome.as_ref().err().cloned();
    // A refusal of the rules changes nothing; only success or revocation is kept.
    if failure.as_ref().is_some_and(|e| !e.revoked) {
        return Err(peer_failure(failure.unwrap()));
    }
    let recorded = database(state.store, move |db| {
        db.record_federation_remote(&id, outcome)
    })
    .await?;
    match failure {
        Some(error) => Err(peer_failure(error)),
        None => Ok(Json(recorded)),
    }
}
async fn sync_federation_remote(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
) -> ApiResult<crate::federation::Remote> {
    let remote_id = id.clone();
    database(state.store.clone(), move |db| {
        db.federation_remote(&actor, &remote_id)
    })
    .await?;
    Ok(Json(
        crate::federation::sync(&state.store, &crate::federation::client(), &id)
            .await
            .map_err(ApiError)?,
    ))
}
async fn peer_redeem(
    State(state): State<AppState>,
    Json(request): Json<crate::federation::RedeemRequest>,
) -> ApiResult<crate::federation::Redeemed> {
    Ok(Json(
        database(state.store, move |db| db.redeem_federation_invite(request)).await?,
    ))
}
async fn peer_grant(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<crate::federation::Shared> {
    let secret = bearer(&headers)?;
    Ok(Json(
        database(state.store, move |db| db.peer_federation_grant(&secret)).await?,
    ))
}
async fn peer_rules(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<crate::federation::RulesRequest>,
) -> ApiResult<crate::federation::Shared> {
    let secret = bearer(&headers)?;
    Ok(Json(
        database(state.store, move |db| {
            db.peer_federation_rules(&secret, request)
        })
        .await?,
    ))
}
async fn peer_ack(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(statement): Json<crate::federation::Statement>,
) -> ApiResult<serde_json::Value> {
    let secret = bearer(&headers)?;
    database(state.store, move |db| {
        db.peer_federation_ack(&secret, statement)
    })
    .await?;
    Ok(Json(serde_json::json!({"ok": true})))
}
async fn capabilities() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "version":env!("CARGO_PKG_VERSION"),"stage":"development","database":"sqlite-single-controller",
        "available":["two-factor-login","scoped-api-tokens","client-subscriptions","dns-records","ddns","announcements","commerce-wallet","commerce-orders","commerce-payments","commerce-coupons","commerce-gifts","http-connect","http2-connect-managed","protocol-gateways","protocol-client-exports","destination-acl","config-templates","mptcp-diagnostics","mptcp-rule-transport","mptcp","nat-pmp","pcp","upnp","tickets","node-identity-revocation-replacement","node-credential-rotation","node-inventory-lifecycle","durable-budget-run-recovery","node-execution-leases","commerce-entitlements","tcp","udp","ipv4","ipv6","dns-targets","port-ranges","outbound-binding","dns-ttl-cache","node-local-loop-protection","proxy-protocol-tcp-v1-v2","proxy-protocol-udp-v2","udp-destination-tracking","websocket","secure-websocket","declared-multi-node-topology","atomic-config-batch","target-health-checks","priority-capacity-selection","lowest-latency-selection","node-telemetry","connection-history","live-logs","diagnostic-report","connection-prewarm","alert-notifications","smtp-alerts","tenant-alerts","multipath-aggregation","weighted-round-robin","source-hash","least-connections","source-cidr-acl","per-rule-quota","per-rule-bandwidth","durable-usage","config-revisions","tenant-isolation","session-revocation","tls-data-transport","mutual-tls","backup-reconciliation","global-user-budgets","global-rate-limits","hierarchical-budgets","budget-reservation-return","controller-recovery-log","budget-disaster-recovery","dns-authoritative-pool","wireguard","nat-traversal","federation"],
        "pending":["dns-health-removal","postgresql-ha"]
    }))
}

async fn migrate_backup(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(request): Json<crate::store::backups::Migration>,
) -> ApiResult<serde_json::Value> {
    Ok(Json(
        database(state.store, move |db| db.migrate_backup(&actor, request)).await?,
    ))
}
async fn backup_status(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<serde_json::Value> {
    Ok(Json(
        database(state.store, move |db| db.backup_settings(&actor, None)).await?,
    ))
}
async fn schedule_backup(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(schedule): Json<crate::store::backups::Schedule>,
) -> ApiResult<serde_json::Value> {
    Ok(Json(
        database(state.store, move |db| {
            db.backup_settings(&actor, Some(schedule))
        })
        .await?,
    ))
}
async fn backup_now(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<()> {
    database(state.store, move |db| db.backup_now(&actor)).await?;
    Ok(Json(()))
}
async fn recovery_status(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<crate::journal::JournalStatus> {
    Ok(Json(
        database(state.store, move |db| {
            if actor.role != Role::SystemAdmin {
                return crate::store::reject(
                    403,
                    "recovery status requires system administrator access",
                );
            }
            db.recovery_log_status()
        })
        .await?,
    ))
}

async fn budgets(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<BudgetOverview> {
    Ok(Json(
        database(state.store, move |db| db.budgets(&actor)).await?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReservationQuery {
    after: Option<String>,
}
async fn budget_reservations(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Query(query): Query<ReservationQuery>,
) -> ApiResult<crate::budget::ReservationPage> {
    Ok(Json(
        database(state.store, move |db| {
            db.budget_reservations(&actor, &id, query.after.as_deref())
        })
        .await?,
    ))
}
async fn budget_recovery(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
) -> ApiResult<crate::budget::BudgetRecoveryView> {
    Ok(Json(
        database(state.store, move |db| db.budget_recovery(&actor)).await?,
    ))
}
async fn write_off_budget_run(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(node): Path<String>,
    Json(input): Json<crate::budget::RunWriteOff>,
) -> ApiResult<crate::budget::RecoveryReceipt> {
    Ok(Json(
        database(state.store, move |db| {
            db.write_off_budget_run(&actor, &node, input)
        })
        .await?,
    ))
}
async fn exit_budget_quarantine(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<crate::budget::QuarantineExit>,
) -> ApiResult<crate::budget::RecoveryReceipt> {
    Ok(Json(
        database(state.store, move |db| {
            db.exit_budget_quarantine(&actor, input)
        })
        .await?,
    ))
}
async fn create_budget(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Json(input): Json<NewBudget>,
) -> ApiResult<Budget> {
    Ok(Json(
        database(state.store, move |db| db.create_budget(&actor, input)).await?,
    ))
}
async fn update_budget(
    State(state): State<AppState>,
    axum::Extension(actor): axum::Extension<Actor>,
    Path(id): Path<String>,
    Json(input): Json<BudgetUpdate>,
) -> ApiResult<Budget> {
    Ok(Json(
        database(state.store, move |db| db.update_budget(&actor, &id, input)).await?,
    ))
}
