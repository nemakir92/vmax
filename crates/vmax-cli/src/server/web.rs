//! HTTP routes for V-max Server: pages, sign-in, the person's API, the admin API, the WebSocket
//! relay and V-max Ops.
//!
//! Browser security:
//! * session cookie `vmax_sid`: random, HttpOnly, SameSite=Strict, Secure on https; only its
//!   SHA-256 is stored; it expires after `session_hours`;
//! * every state-changing API call must carry `X-Vmax: 1` (a header other sites can't send
//!   without a CORS preflight, which this server never grants) and, when present, a same-site
//!   Origin; the WebSocket checks Origin too;
//! * strict Content-Security-Policy (no inline script), no framing by other sites, no referrer;
//! * sign-in is rate-limited per address and per username; unknown usernames cost the same
//!   time as wrong passwords.

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{any, get, post, put};
use axum::{Json, Router};
use base64::Engine;
use futures::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use super::db::{month_start, now, MemberPatch, Project, ProjectPatch, User};
use super::runner::{is_link, real_dir, user_dirs, valid_project, Policy};
use super::{crypto, gateway, make_link, AppState};

const LOGIN_HTML: &str = include_str!("../server_page/login.html");
const INVITE_HTML: &str = include_str!("../server_page/invite.html");
const APP_HTML: &str = include_str!("../server_page/app.html");
const CLI_HTML: &str = include_str!("../server_page/cli.html");
const ADMIN_HTML: &str = include_str!("../server_page/admin.html");
const PAGES_JS: &str = include_str!("../server_page/pages.js");
const APP_JS: &str = include_str!("../server_page/app.js");
const ADMIN_JS: &str = include_str!("../server_page/admin.js");
const TASKS_HTML: &str = include_str!("../server_page/tasks.html");
const TASKS_JS: &str = include_str!("../server_page/tasks.js");
const SERVER_CSS: &str = include_str!("../server_page/server.css");
const CHAT_JS: &str = include_str!("../../../../editors/vscode/media/chat.js");
const CHAT_CSS: &str = include_str!("../../../../editors/vscode/media/chat.css");
const ICON: &[u8] = include_bytes!("../../../../editors/vscode/media/icon.png");
const OPS_HTML: &str = include_str!("../ops_page/index.html");
const OPS_JS: &str = include_str!("../ops_page/app.js");
const OPS_CSS: &str = include_str!("../ops_page/app.css");

type St = State<Arc<AppState>>;
type ApiResult = Result<Json<Value>, ApiError>;

pub struct ApiError(pub StatusCode, pub String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1}))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError(StatusCode::BAD_REQUEST, format!("{e:#}"))
    }
}

/// The same answer for an id that doesn't exist and one that belongs to another organisation or
/// isn't shared with the caller, so ids can't be probed.
fn not_found(what: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, format!("no such {what}"))
}

fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into())
}

fn forbidden(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::FORBIDDEN, msg.into())
}

pub fn router(st: Arc<AppState>) -> Router {
    let api = Router::new()
        .route("/api/login", post(login))
        .route("/api/auth/methods", get(auth_methods))
        .route("/api/cli/start", post(cli_start))
        .route("/api/cli/poll", post(cli_poll))
        .route("/api/cli/info", get(cli_info))
        .route("/api/cli/approve", post(cli_approve))
        .route("/api/cli/logout", post(cli_logout))
        .route("/api/usage", get(token_usage))
        .route("/api/usage/team", get(token_team_usage))
        .route("/api/me/terminals", get(my_terminals))
        .route("/api/me/git", get(my_git))
        .route("/api/me/git/{host}", put(put_git).delete(drop_git))
        .route(
            "/api/me/terminals/{id}",
            axum::routing::delete(drop_terminal),
        )
        .route("/api/logout", post(logout))
        .route("/api/invite", get(invite_info).post(invite_accept))
        .route("/api/me", get(me))
        .route("/api/me/password", put(change_password))
        .route(
            "/api/me/keys/{provider}",
            put(put_own_key).delete(drop_own_key),
        )
        .route("/api/projects", get(projects).post(create_project))
        .route(
            "/api/projects/{id}",
            get(project_get).patch(project_patch).delete(project_delete),
        )
        .route("/api/conversations", get(conversations))
        .route(
            "/api/conversations/{id}",
            put(rename_conversation).delete(forget_conversation),
        )
        .route("/api/files", get(files))
        .route("/api/upload", post(upload))
        .route("/api/admin/overview", get(admin_overview))
        .route("/api/admin/invites", post(admin_invite))
        .route(
            "/api/admin/invites/{id}",
            axum::routing::delete(admin_revoke_invite),
        )
        .route(
            "/api/admin/users/{id}",
            axum::routing::patch(admin_update_user),
        )
        .route("/api/admin/users/{id}/reset", post(admin_reset))
        .route("/api/admin/users/{id}/stop", post(admin_stop))
        .route(
            "/api/admin/keys/{provider}",
            put(admin_put_key).delete(admin_drop_key),
        )
        .route("/api/admin/settings", put(admin_settings))
        .route("/api/admin/teams", get(admin_teams).post(admin_create_team))
        .route(
            "/api/admin/teams/{id}",
            axum::routing::patch(admin_update_team).delete(admin_delete_team),
        )
        .route("/api/admin/projects", get(admin_projects))
        .route("/api/admin/log", get(admin_log))
        .route("/api/admin/usage", get(admin_usage))
        .route("/api/admin/stop-server", post(admin_stop_server));
    Router::new()
        .route("/", get(root))
        .route("/login", get(login_page))
        .route("/invite/{token}", get(invite_page))
        .route("/auth/sso", get(sso_start))
        .route("/auth/sso/callback", get(sso_callback))
        .route("/app", get(app_page))
        .route("/tasks", get(tasks_page))
        .route("/cli", get(cli_page))
        .route("/admin", get(admin_page))
        .route("/admin/ops/", get(ops_page))
        .route("/admin/ops", get(|| async { Redirect::to("/admin/ops/") }))
        .route(
            "/admin/ops/app.js",
            get(|| async { asset("text/javascript", OPS_JS) }),
        )
        .route(
            "/admin/ops/app.css",
            get(|| async { asset("text/css", OPS_CSS) }),
        )
        .route("/admin/ops/api/summary", get(ops_summary))
        .route(
            "/static/pages.js",
            get(|| async { asset("text/javascript", PAGES_JS) }),
        )
        .route(
            "/static/app.js",
            get(|| async { asset("text/javascript", APP_JS) }),
        )
        .route(
            "/static/admin.js",
            get(|| async { asset("text/javascript", ADMIN_JS) }),
        )
        .route(
            "/static/tasks.js",
            get(|| async { asset("text/javascript", TASKS_JS) }),
        )
        .route(
            "/static/chat.js",
            get(|| async { asset("text/javascript", CHAT_JS) }),
        )
        .route(
            "/static/chat.css",
            get(|| async { asset("text/css", CHAT_CSS) }),
        )
        .route(
            "/static/server.css",
            get(|| async { asset("text/css", SERVER_CSS) }),
        )
        .route(
            "/static/icon.png",
            get(|| async {
                (
                    [
                        (header::CONTENT_TYPE, "image/png"),
                        (header::CACHE_CONTROL, "max-age=3600"),
                    ],
                    ICON,
                )
            }),
        )
        .route(
            "/healthz",
            get(|| async { Json(json!({"ok": true, "version": env!("CARGO_PKG_VERSION")})) }),
        )
        .route("/ws", get(ws))
        .merge(api)
        .merge(super::api::router())
        .layer(middleware::from_fn_with_state(st.clone(), guard))
        // The gateway is for sandboxes only: no cookies, its own token, bigger bodies.
        .route(
            "/gw/{provider}/{*rest}",
            any(gateway::handle).layer(DefaultBodyLimit::max(64 << 20)),
        )
        // Git for sandboxes (pushes can be large).
        .route(
            "/git/{host}/{*path}",
            any(super::git::proxy).layer(DefaultBodyLimit::disable()),
        )
        .route("/metrics", get(metrics))
        .layer(DefaultBodyLimit::max(16 << 20))
        .layer(middleware::from_fn_with_state(st.clone(), origin_guard))
        .with_state(st)
}

fn asset(ct: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, format!("{ct}; charset=utf-8")),
            (header::CACHE_CONTROL, "no-cache".into()),
        ],
        body,
    )
        .into_response()
}

fn html(body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Origin the browser must come from: the public URL, else whatever Host it used.
fn origin_ok(st: &AppState, headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    if let Some(p) = &st.cfg.public_url {
        let want = p.trim_end_matches('/');
        // Scheme + host[:port] of the public URL.
        let want = match want.find("://").map(|i| i + 3) {
            Some(i) => match want[i..].find('/') {
                Some(j) => &want[..i + j],
                None => want,
            },
            None => want,
        };
        return origin == want;
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    origin == format!("http://{host}") || origin == format!("https://{host}")
}

/// Security headers on every answer; CSRF checks on every state-changing API call.
async fn guard(State(st): St, req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    let unsafe_method = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    // API v1 calls with a bearer credential carry no cookie a browser could send for another
    // site (browsers don't add Authorization headers by themselves), so they need no marker.
    let bearer_v1 = req.uri().path().starts_with("/api/v1/")
        && req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("Bearer "));
    if is_api && unsafe_method && !bearer_v1 {
        let marked = req
            .headers()
            .get("x-vmax")
            .map(|v| v == "1")
            .unwrap_or(false);
        if !marked || !origin_ok(&st, req.headers()) {
            return ApiError(StatusCode::FORBIDDEN, "cross-site request refused".into())
                .into_response();
        }
    }
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    let set = |h: &mut HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(h, "content-security-policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'");
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "SAMEORIGIN");
    set(h, "referrer-policy", "no-referrer");
    set(
        h,
        "permissions-policy",
        "camera=(), microphone=(), geolocation=()",
    );
    set(h, "cross-origin-opener-policy", "same-origin");
    if st.secure_cookies {
        set(h, "strict-transport-security", "max-age=31536000");
    }
    if is_api {
        set(h, header::CACHE_CONTROL.as_str(), "no-store");
    }
    resp
}

// ───────────────────────────── sessions ─────────────────────────────

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix("vmax_sid=").map(String::from))
}

/// Behind CloudFront: everything not from this machine must carry the secret header CloudFront
/// adds, so the origin can't be used directly (bypassing HTTPS and the web firewall).
async fn origin_guard(State(st): St, req: Request, next: Next) -> Response {
    if let Some((name, value)) = &st.origin_secret {
        let local = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip().is_loopback())
            .unwrap_or(false);
        let got = req
            .headers()
            .get(name.as_str())
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let ok = got.len() == value.len()
            && got
                .bytes()
                .zip(value.bytes())
                .fold(0u8, |a, (x, y)| a | (x ^ y))
                == 0;
        if !local && !ok {
            return (StatusCode::FORBIDDEN, "use the server's public address").into_response();
        }
    }
    next.run(req).await
}

pub(super) fn current(st: &AppState, headers: &HeaderMap) -> Option<User> {
    let t = cookie_token(headers)?;
    st.touch();
    st.db
        .web_session_user(&crypto::token_hash(&t))
        .ok()
        .flatten()
}

fn need_user(st: &AppState, headers: &HeaderMap) -> Result<User, ApiError> {
    current(st, headers).ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "please sign in".into()))
}

fn need_admin(st: &AppState, headers: &HeaderMap) -> Result<User, ApiError> {
    let u = need_user(st, headers)?;
    if !u.is_admin() {
        return Err(forbidden("admins only"));
    }
    Ok(u)
}

fn session_cookie(st: &AppState, token: &str, max_age: i64) -> String {
    format!(
        "vmax_sid={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{}",
        if st.secure_cookies { "; Secure" } else { "" }
    )
}

fn client_ip(st: &AppState, headers: &HeaderMap, peer: SocketAddr) -> String {
    if st.cfg.trust_proxy {
        // The last entry is the one our own proxy added (CloudFront appends the client's address
        // to whatever the client sent; Caddy and the nginx example replace it).
        if let Some(f) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
        {
            return f.trim().to_string();
        }
    }
    peer.ip().to_string()
}

/// Sign in and return the Set-Cookie value.
fn start_session(st: &AppState, u: &User, ip: &str) -> Result<String, ApiError> {
    let t = crypto::token();
    let ttl = st.cfg.session_hours.max(1) * 3600;
    st.db
        .add_web_session(&u.org, &crypto::token_hash(&t), u.id, ttl, ip)?;
    st.db.touch_login(u.id);
    Ok(session_cookie(st, &t, ttl))
}

// ── sign-in rate limit ──

fn locked(st: &AppState, keys: &[String]) -> Option<i64> {
    let m = st.limiter.lock().unwrap();
    keys.iter()
        .filter_map(|k| m.get(k))
        .map(|(_, until)| until - now())
        .filter(|s| *s > 0)
        .max()
}

fn failed(st: &AppState, keys: &[String]) {
    let mut m = st.limiter.lock().unwrap();
    if m.len() > 10_000 {
        m.retain(|_, (_, until)| *until > now() - 3600);
    }
    for k in keys {
        // Five tries per username; more per address, since an office shares one address.
        let free = if k.starts_with("ip:") { 25 } else { 5 };
        let e = m.entry(k.clone()).or_insert((0, 0));
        e.0 += 1;
        if e.0 >= free {
            let secs = (30i64 << (e.0 - free).min(5)).min(900);
            e.1 = now() + secs;
        }
    }
}

fn succeeded(st: &AppState, keys: &[String]) {
    let mut m = st.limiter.lock().unwrap();
    for k in keys {
        m.remove(k);
    }
}

// ───────────────────────────── pages ─────────────────────────────

async fn root(State(st): St, headers: HeaderMap) -> Response {
    if current(&st, &headers).is_some() {
        Redirect::to("/app").into_response()
    } else {
        Redirect::to("/login").into_response()
    }
}

async fn login_page(State(st): St, headers: HeaderMap) -> Response {
    if current(&st, &headers).is_some() {
        return Redirect::to("/app").into_response();
    }
    html(LOGIN_HTML.to_string())
}

async fn invite_page() -> Response {
    html(INVITE_HTML.to_string())
}

async fn app_page(State(st): St, headers: HeaderMap) -> Response {
    match current(&st, &headers) {
        Some(_) => html(APP_HTML.to_string()),
        None => Redirect::to("/login?next=/app").into_response(),
    }
}

async fn tasks_page(State(st): St, headers: HeaderMap) -> Response {
    match current(&st, &headers) {
        Some(_) => html(TASKS_HTML.to_string()),
        None => Redirect::to("/login?next=/tasks").into_response(),
    }
}

async fn admin_page(State(st): St, headers: HeaderMap) -> Response {
    match current(&st, &headers) {
        Some(u) if u.is_admin() => html(ADMIN_HTML.to_string()),
        Some(_) => Redirect::to("/app").into_response(),
        None => Redirect::to("/login?next=/admin").into_response(),
    }
}

async fn ops_page(State(st): St, headers: HeaderMap) -> Response {
    match current(&st, &headers) {
        Some(u) if u.is_admin() => html(OPS_HTML.replace("{{TITLE}}", &html_escape("V-max Ops"))),
        Some(_) => Redirect::to("/app").into_response(),
        None => Redirect::to("/login").into_response(),
    }
}

async fn ops_summary(
    State(st): St,
    headers: HeaderMap,
    axum::extract::RawQuery(q): axum::extract::RawQuery,
) -> Result<Json<Value>, ApiError> {
    let a = need_admin(&st, &headers)?;
    let q = crate::ops::Query::from_params(&q.unwrap_or_default());
    // Each person's own usage log (written inside their sandbox): numbers and names only.
    let dirs: Vec<std::path::PathBuf> = st
        .db
        .users(&a.org)?
        .iter()
        .map(|u| user_dirs(&st.data, u.id).home.join(".vmax"))
        .filter(|v| !is_link(v) && !is_link(&v.join("usage")))
        .map(|v| v.join("usage"))
        .filter(|d| d.is_dir())
        .collect();
    let mut v = tokio::task::spawn_blocking(move || crate::ops::summary_for(&dirs, &q))
        .await
        .map_err(|e| bad(e.to_string()))?;
    // Host paths are not the admin's business.
    if let Some(s) = v.get_mut("source") {
        s["dirs"] = json!(["people's usage logs"]);
    }
    Ok(Json(v))
}

// ───────────────────────────── sign-in ─────────────────────────────

async fn login(
    State(st): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> Result<Response, ApiError> {
    let username = b["username"].as_str().unwrap_or("").trim().to_lowercase();
    let password = b["password"].as_str().unwrap_or("");
    let ip = client_ip(&st, &headers, peer);
    let keys = vec![format!("ip:{ip}"), format!("user:{username}")];
    if let Some(wait) = locked(&st, &keys) {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            format!("too many attempts; try again in {wait} s"),
        ));
    }
    let found = st.db.account_by_name(&username)?;
    let (account, hash) = match found {
        Some(a) if a.pw_hash.is_some() => {
            let h = a.pw_hash.clone().unwrap_or_default();
            (Some(a), h)
        }
        _ => (None, crypto::dummy_hash().to_string()),
    };
    let pw = password.to_string();
    let ok = tokio::task::spawn_blocking(move || crypto::verify_password(&pw, &hash))
        .await
        .unwrap_or(false);
    // The organisation to sign in to: the account's oldest active membership.
    let member = match (&account, ok) {
        (Some(a), true) => Some(st.db.sign_in_member(a.id)?),
        _ => None,
    };
    let u = match member {
        Some(Some(u)) if !password_allowed(&st, &u) => {
            return Err(forbidden(
                "sign in with your company account (the button above)",
            ));
        }
        Some(Some(u)) => u,
        Some(None) => return Err(forbidden("this account is disabled")),
        None => {
            failed(&st, &keys);
            return Err(ApiError(
                StatusCode::UNAUTHORIZED,
                "wrong username or password".into(),
            ));
        }
    };
    succeeded(&st, &keys);
    let cookie = start_session(&st, &u, &ip)?;
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(json!({"ok": true, "admin": u.is_admin()})),
    )
        .into_response())
}

async fn logout(State(st): St, headers: HeaderMap) -> Response {
    if let Some(t) = cookie_token(&headers) {
        st.db.drop_web_session(&crypto::token_hash(&t));
    }
    (
        [(header::SET_COOKIE, session_cookie(&st, "", 0))],
        Json(json!({"ok": true})),
    )
        .into_response()
}

async fn invite_info(State(st): St, Query(q): Query<HashMap<String, String>>) -> ApiResult {
    let t = q.get("token").cloned().unwrap_or_default();
    match st.db.invite(&crypto::token_hash(&t))? {
        Some(i) => Ok(Json(json!({"kind": i.kind, "username": i.username}))),
        None => Err(ApiError(
            StatusCode::NOT_FOUND,
            "this link has expired or was already used".into(),
        )),
    }
}

async fn invite_accept(
    State(st): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> Result<Response, ApiError> {
    let t = b["token"].as_str().unwrap_or("");
    let th = crypto::token_hash(t);
    let ip = client_ip(&st, &headers, peer);
    let keys = vec![format!("ip:{ip}")];
    if let Some(wait) = locked(&st, &keys) {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            format!("too many attempts; try again in {wait} s"),
        ));
    }
    let Some(inv) = st.db.invite(&th)? else {
        failed(&st, &keys);
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "this link has expired or was already used".into(),
        ));
    };
    let pw = b["password"].as_str().unwrap_or("").to_string();
    let hash = tokio::task::spawn_blocking(move || crypto::hash_password(&pw))
        .await
        .map_err(|e| bad(e.to_string()))??;
    let (kind, username, org) = (inv.kind.clone(), inv.username.clone(), inv.org.clone());
    let uid = if kind == "reset" {
        let id = inv.user_id.ok_or_else(|| bad("bad link"))?;
        st.db.set_password(id, &hash)?;
        id
    } else {
        let name = b["name"]
            .as_str()
            .unwrap_or("")
            .trim()
            .chars()
            .take(80)
            .collect::<String>();
        let km = st.runtime_settings(&org).default_key_mode;
        st.db
            .create_user(&org, &username, &name, &inv.role, &hash, &km)?
    };
    st.db.drop_invite(&th);
    st.db.log(
        &org,
        &username,
        if kind == "reset" {
            "password-set"
        } else {
            "account-created"
        },
        &username,
        "",
    );
    let u = st
        .db
        .user(&org, uid)?
        .ok_or_else(|| bad("account missing"))?;
    if !u.active {
        return Err(forbidden("this account is disabled"));
    }
    let cookie = start_session(&st, &u, &ip)?;
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({"ok": true}))).into_response())
}

// ───────────────────────────── single sign-on ─────────────────────────────

/// With single sign-on on, passwords are only for break-glass use (by default admins only).
fn password_allowed(st: &AppState, u: &User) -> bool {
    match &st.cfg.sso {
        None => true,
        Some(s) => match s.password_login.as_str() {
            "all" => true,
            "admins" => u.is_admin(),
            _ => false,
        },
    }
}

async fn auth_methods(State(st): St) -> Json<Value> {
    Json(json!({
        "sso": st.cfg.sso.as_ref().map(|s| json!({"label": s.label})),
        "password": st.cfg.sso.as_ref().map(|s| s.password_login != "none").unwrap_or(true),
        "password_admins_only": st.cfg.sso.as_ref().map(|s| s.password_login == "admins").unwrap_or(false),
    }))
}

fn sso_redirect_uri(st: &AppState) -> String {
    st.link("/auth/sso/callback")
}

fn sso_page(title: &str, msg: &str) -> Response {
    let body = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{t} · V-max</title><link rel=\"stylesheet\" href=\"/static/server.css\"></head><body><div class=\"center\"><main class=\"card\">\
         <div class=\"brand\"><img src=\"/static/icon.png\" alt=\"\">V-max</div><h1>{t}</h1><p class=\"muted\">{m}</p>\
         <p><a href=\"/login\">Back to sign-in</a></p></main></div></body></html>",
        t = html_escape(title),
        m = html_escape(msg)
    );
    (
        StatusCode::FORBIDDEN,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        body,
    )
        .into_response()
}

async fn sso_start(State(st): St, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(cfg) = st.cfg.sso.clone() else {
        return Redirect::to("/login").into_response();
    };
    let next = q.get("next").cloned().unwrap_or_else(|| "/app".into());
    match st
        .sso
        .start(&cfg, &st.client, &sso_redirect_uri(&st), &next)
        .await
    {
        Ok((url, state)) => {
            let cookie = format!(
                "vmax_sso={state}; Path=/auth/sso; HttpOnly; SameSite=Lax; Max-Age=600{}",
                if st.secure_cookies { "; Secure" } else { "" }
            );
            (
                [(header::SET_COOKIE, cookie), (header::LOCATION, url)],
                StatusCode::SEE_OTHER,
            )
                .into_response()
        }
        Err(e) => sso_page(
            "Sign-in is unavailable",
            &format!("Could not reach the sign-in provider: {e:#}"),
        ),
    }
}

async fn sso_callback(
    State(st): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let Some(cfg) = st.cfg.sso.clone() else {
        return Redirect::to("/login").into_response();
    };
    if let Some(e) = q.get("error") {
        return sso_page(
            "Sign-in was cancelled",
            &format!("The sign-in provider said: {e}"),
        );
    }
    let cookie_state = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix("vmax_sso=").map(String::from));
    let (code, state) = (
        q.get("code").cloned().unwrap_or_default(),
        q.get("state").cloned().unwrap_or_default(),
    );
    let (id, next) = match st
        .sso
        .finish(
            &cfg,
            &st.client,
            &sso_redirect_uri(&st),
            &code,
            &state,
            cookie_state.as_deref(),
        )
        .await
    {
        Ok(x) => x,
        Err(e) => {
            if let Ok(o) = st.db.home_org() {
                st.db
                    .log(&o, "sso", "sign-in-refused", "", &format!("{e:#}"));
            }
            return sso_page("Sign-in failed", &format!("{e:#}"));
        }
    };
    // Single sign-on is set up per server, for the server's own organisation.
    let org = match st.db.home_org() {
        Ok(o) => o,
        Err(e) => return sso_page("Sign-in failed", &format!("{e:#}")),
    };
    // Find or create the account, bound to this identity.
    let user = match st.db.member_by_name(&org, &id.email) {
        Ok(Some(u)) => {
            match st.db.sso_sub(u.id) {
                Some(s) if s != id.subject => {
                    st.db.log(
                        &org,
                        &id.email,
                        "sign-in-refused",
                        &id.email,
                        "different account at the provider",
                    );
                    return sso_page("Sign-in refused", "This email address belongs to a different account at the sign-in provider. Ask an administrator.");
                }
                Some(_) => {}
                None => {
                    let _ = st.db.bind_sso(u.id, &id.subject);
                }
            }
            u
        }
        Ok(None) if cfg.auto_create => {
            let role = if cfg.is_admin(&id.email) {
                "admin"
            } else {
                "member"
            };
            let km = st.runtime_settings(&org).default_key_mode;
            match st.db.create_user(&org, &id.email, &id.name, role, "", &km) {
                Ok(uid) => {
                    let _ = st.db.bind_sso(uid, &id.subject);
                    st.db.log(
                        &org,
                        &id.email,
                        "account-created",
                        &id.email,
                        "single sign-on",
                    );
                    match st.db.user(&org, uid) {
                        Ok(Some(u)) => u,
                        _ => return sso_page("Sign-in failed", "account missing"),
                    }
                }
                Err(e) => return sso_page("Sign-in failed", &format!("{e:#}")),
            }
        }
        Ok(None) => {
            return sso_page(
                "No account yet",
                &format!(
                    "{} has no V-max account. Ask an administrator to add you.",
                    id.email
                ),
            );
        }
        Err(e) => return sso_page("Sign-in failed", &format!("{e:#}")),
    };
    if !user.active {
        return sso_page(
            "Account disabled",
            "Your V-max account is disabled. Ask an administrator.",
        );
    }
    if cfg.is_admin(&id.email) && !user.is_admin() {
        let p = MemberPatch {
            role: Some("admin".into()),
            ..Default::default()
        };
        let _ = st.db.update_user(&org, user.id, &p);
    }
    if user.name.is_empty() && !id.name.is_empty() {
        let p = MemberPatch {
            name: Some(id.name.trim().to_string()),
            ..Default::default()
        };
        let _ = st.db.update_user(&org, user.id, &p);
    }
    let ip = client_ip(&st, &headers, peer);
    let cookie = match start_session(&st, &user, &ip) {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    st.db
        .log(&org, &user.username, "sso-sign-in", &user.username, &ip);
    // A page that moves on by itself: a same-site navigation, so the SameSite=Strict session
    // cookie is sent (it would not be on a redirect that started at the provider).
    let next = super::sso::safe_next(&next);
    let body = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\"><meta http-equiv=\"refresh\" content=\"0;url={n}\">\
         <title>Signing in · V-max</title><link rel=\"stylesheet\" href=\"/static/server.css\"></head><body><div class=\"center\">\
         <main class=\"card\"><p>Signed in. <a href=\"{n}\">Continue</a></p></main></div></body></html>",
        n = html_escape(&next)
    );
    let clear = format!(
        "vmax_sso=; Path=/auth/sso; HttpOnly; SameSite=Lax; Max-Age=0{}",
        if st.secure_cookies { "; Secure" } else { "" }
    );
    (
        axum::response::AppendHeaders([
            (header::SET_COOKIE, cookie),
            (header::SET_COOKIE, clear),
            (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ]),
        body,
    )
        .into_response()
}

// ───────────────────────────── terminals (`vmax login --server`) ─────────────────────────────
//
// The terminal asks for a code, shows a link, and polls. The person opens the link in a browser
// where they are signed in, checks that the code matches the one in their terminal, and allows
// it. The terminal then receives a token (90 days, revocable) that the gateway accepts.

const CLI_TTL: i64 = 90 * 86400;

fn cli_code() -> String {
    const A: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ23456789";
    let raw = uuid::Uuid::new_v4();
    let s: String = raw.as_bytes()[..8]
        .iter()
        .map(|b| A[*b as usize % A.len()] as char)
        .collect();
    format!("{}-{}", &s[..4], &s[4..])
}

async fn cli_start(State(st): St, Json(b): Json<Value>) -> ApiResult {
    let name: String = b["name"]
        .as_str()
        .unwrap_or("terminal")
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect();
    let poll = crypto::token();
    let code = {
        let mut m = st.cli_pending.lock().unwrap();
        m.retain(|_, p| now() - p.created < 600);
        if m.len() > 1000 {
            return Err(ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "too many terminal sign-ins in progress".into(),
            ));
        }
        let code = cli_code();
        m.insert(
            code.clone(),
            super::CliPending {
                poll_hash: crypto::token_hash(&poll),
                name,
                created: now(),
                outcome: None,
            },
        );
        code
    };
    Ok(Json(
        json!({"code": code, "poll": poll, "url": st.link(&format!("/cli?code={code}")), "expires_in": 600}),
    ))
}

async fn cli_poll(State(st): St, Json(b): Json<Value>) -> ApiResult {
    let ph = crypto::token_hash(b["poll"].as_str().unwrap_or(""));
    let mut m = st.cli_pending.lock().unwrap();
    let Some(code) = m
        .iter()
        .find(|(_, p)| p.poll_hash == ph)
        .map(|(c, _)| c.clone())
    else {
        return Ok(Json(json!({"status": "expired"})));
    };
    let p = m.get(&code).unwrap();
    if now() - p.created > 600 {
        m.remove(&code);
        return Ok(Json(json!({"status": "expired"})));
    }
    match &p.outcome {
        None => Ok(Json(json!({"status": "pending"}))),
        Some(Err(())) => {
            m.remove(&code);
            Ok(Json(json!({"status": "denied"})))
        }
        Some(Ok((token, _uid))) => {
            let token = token.clone();
            m.remove(&code);
            drop(m);
            let u = st
                .db
                .cli_token_user(&crypto::token_hash(&token))
                .ok_or_else(|| bad("account missing"))?;
            let rs = st.runtime_settings(&u.org);
            let providers: Vec<Value> = st
                .cfg
                .providers
                .iter()
                .map(|(n, c)| json!({"name": n, "kind": c.kind, "max_tokens_field": c.max_tokens_field, "send_reasoning": c.send_reasoning}))
                .collect();
            Ok(Json(json!({
                "status": "ok", "token": token, "user": u.username, "name": u.name,
                "providers": providers, "default_model": rs.default_model, "allowed_models": rs.allowed_models,
                "server": st.cfg.base_url(), "expires_in": CLI_TTL,
            })))
        }
    }
}

async fn cli_page(
    State(st): St,
    headers: HeaderMap,
    axum::extract::RawQuery(q): axum::extract::RawQuery,
) -> Response {
    match current(&st, &headers) {
        Some(_) => html(CLI_HTML.to_string()),
        None => {
            let next = format!("/cli?{}", q.unwrap_or_default());
            let enc: String = next
                .bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() || b"-_./".contains(&b) {
                        (b as char).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect();
            Redirect::to(&format!("/login?next={enc}")).into_response()
        }
    }
}

async fn cli_info(
    State(st): St,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    need_user(&st, &headers)?;
    let code = q.get("code").cloned().unwrap_or_default().to_uppercase();
    let m = st.cli_pending.lock().unwrap();
    match m
        .get(&code)
        .filter(|p| now() - p.created < 600 && p.outcome.is_none())
    {
        Some(p) => Ok(Json(json!({"code": code, "name": p.name}))),
        None => Err(ApiError(
            StatusCode::NOT_FOUND,
            "this code has expired or was already used; run `vmax login --server` again".into(),
        )),
    }
}

async fn cli_approve(State(st): St, headers: HeaderMap, Json(b): Json<Value>) -> ApiResult {
    let u = need_user(&st, &headers)?;
    let code = b["code"].as_str().unwrap_or("").to_uppercase();
    let allow = b["allow"].as_bool().unwrap_or(false);
    if allow && !u.can_run() {
        return Err(forbidden("viewers can't connect a terminal"));
    }
    let mut m = st.cli_pending.lock().unwrap();
    let Some(p) = m
        .get_mut(&code)
        .filter(|p| now() - p.created < 600 && p.outcome.is_none())
    else {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "this code has expired or was already used".into(),
        ));
    };
    if !allow {
        p.outcome = Some(Err(()));
        return Ok(Json(json!({"ok": true})));
    }
    let token = format!("vcli-{}", crypto::token());
    st.db
        .add_cli_token(&u.org, &crypto::token_hash(&token), u.id, &p.name, CLI_TTL)?;
    let name = p.name.clone();
    p.outcome = Some(Ok((token, u.id)));
    drop(m);
    st.db
        .log(&u.org, &u.username, "terminal-allowed", &u.username, &name);
    Ok(Json(json!({"ok": true})))
}

/// `vmax logout --server`: the terminal revokes its own token.
async fn cli_logout(State(st): St, headers: HeaderMap) -> ApiResult {
    let t = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    Ok(Json(
        json!({"ok": st.db.drop_cli_token_by_hash(&crypto::token_hash(t))}),
    ))
}

async fn my_git(State(st): St, headers: HeaderMap) -> ApiResult {
    let u = need_user(&st, &headers)?;
    let have = st.db.key_hints(&u.org, u.id)?;
    let hosts: Vec<Value> = st
        .cfg
        .git_hosts
        .iter()
        .map(|h| {
            let k = super::git::key_name(&h.host);
            json!({"host": h.host, "kind": h.kind,
                   "connected": have.iter().find(|x| x["provider"] == k.as_str()).map(|x| x["hint"].clone())})
        })
        .collect();
    Ok(Json(json!({"hosts": hosts})))
}

async fn put_git(
    State(st): St,
    headers: HeaderMap,
    Path(host): Path<String>,
    Json(b): Json<Value>,
) -> ApiResult {
    let u = need_user(&st, &headers)?;
    let h = st
        .cfg
        .git_hosts
        .iter()
        .find(|h| h.host == host)
        .cloned()
        .ok_or_else(|| bad("unknown Git host"))?;
    let token = check_key(b["token"].as_str().unwrap_or(""))?;
    let account = super::git::verify_token(&st.client, &h, &token).await?;
    let k = super::git::key_name(&h.host);
    let hint = format!(
        "{} {}",
        if account.is_empty() {
            "token".into()
        } else {
            format!("@{account}")
        },
        crypto::hint(&token)
    );
    super::keys::store(&*st.db, &st.vault, &u.org, u.id, &k, &token, &hint)?;
    st.db
        .log(&u.org, &u.username, "git-connected", &h.host, &hint);
    Ok(Json(json!({"ok": true, "hint": hint})))
}

async fn drop_git(State(st): St, headers: HeaderMap, Path(host): Path<String>) -> ApiResult {
    let u = need_user(&st, &headers)?;
    let ok = st.db.drop_key(&u.org, u.id, &super::git::key_name(&host))?;
    if ok {
        st.db
            .log(&u.org, &u.username, "git-disconnected", &host, "");
    }
    Ok(Json(json!({"ok": ok})))
}

async fn my_terminals(State(st): St, headers: HeaderMap) -> ApiResult {
    let u = need_user(&st, &headers)?;
    Ok(Json(
        json!({"terminals": st.db.cli_tokens(&u.org, u.id)?, "command": format!("vmax login --server {}", st.cfg.base_url())}),
    ))
}

async fn drop_terminal(State(st): St, headers: HeaderMap, Path(id): Path<i64>) -> ApiResult {
    let u = need_user(&st, &headers)?;
    let ok = st.db.drop_cli_token(&u.org, u.id, id)?;
    if ok {
        st.db.log(
            &u.org,
            &u.username,
            "terminal-revoked",
            &u.username,
            &id.to_string(),
        );
    }
    Ok(Json(json!({"ok": ok})))
}

// ───────────────────────────── the person ─────────────────────────────

fn budget_json(st: &AppState, u: &User) -> Value {
    let rs = st.runtime_settings(&u.org);
    let limit = if u.key_mode == "own" {
        None
    } else {
        u.budget_usd.or(rs.default_budget_usd)
    };
    json!({"limit_usd": limit, "spent_usd": st.db.org_spend(&u.org, u.id, month_start()), "key_mode": u.key_mode})
}

/// `/usage` in a terminal or a sandbox: this person's spend and budget, by gateway token (not
/// by browser session), so it works wherever their models already do.
async fn token_usage(State(st): St, headers: HeaderMap) -> ApiResult {
    let u = gateway::token_user(&st, &headers).map_err(|(c, m)| ApiError(c, m.into()))?;
    let since = month_start().min(now() - 6 * 86400);
    let days = st.db.spend_by_day(&u.org, since, Some(u.id))?;
    Ok(Json(json!({
        "user": u.username,
        "budget": budget_json(&st, &u),
        "days": days,
        "month_start": month_start(),
    })))
}

/// `/usage team`: everyone's spend this month, for admins, by gateway token.
async fn token_team_usage(State(st): St, headers: HeaderMap) -> ApiResult {
    let u = gateway::token_user(&st, &headers).map_err(|(c, m)| ApiError(c, m.into()))?;
    if !u.is_admin() {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "only administrators can see the team's usage".into(),
        ));
    }
    let rs = st.runtime_settings(&u.org);
    let since = month_start();
    let spend: HashMap<i64, Value> = st
        .db
        .spend_by_user(&u.org, since)?
        .into_iter()
        .map(|v| (v["user_id"].as_i64().unwrap_or(0), v))
        .collect();
    let mut users: Vec<Value> = st
        .db
        .users(&u.org)?
        .into_iter()
        .map(|p| {
            let limit = if p.key_mode == "own" {
                None
            } else {
                p.budget_usd.or(rs.default_budget_usd)
            };
            let m = spend.get(&p.id).cloned().unwrap_or(
                json!({"calls": 0, "cost_usd": 0.0, "org_cost_usd": 0.0, "tokens": 0, "errors": 0}),
            );
            json!({"username": p.username, "name": p.name, "active": p.active,
                   "key_mode": p.key_mode, "limit_usd": limit, "month": m})
        })
        .collect();
    users.sort_by(|a, b| {
        b["month"]["cost_usd"]
            .as_f64()
            .unwrap_or(0.0)
            .total_cmp(&a["month"]["cost_usd"].as_f64().unwrap_or(0.0))
    });
    Ok(Json(json!({
        "month_start": since,
        "users": users,
        "models": st.db.spend_by_model(&u.org, since)?,
        "days": st.db.spend_by_day(&u.org, since, None)?,
    })))
}

async fn me(State(st): St, headers: HeaderMap) -> ApiResult {
    let u = need_user(&st, &headers)?;
    let rs = st.runtime_settings(&u.org);
    let mine = st.db.teams_of(&u.org, u.id)?;
    let teams: Vec<Value> = st
        .db
        .teams(&u.org)?
        .into_iter()
        .filter(|t| mine.contains(&t.id))
        .map(|t| json!({"id": t.id, "name": t.name}))
        .collect();
    let providers: Vec<Value> = st
        .cfg
        .providers
        .iter()
        .filter(|(n, c)| vmax_core::providers::key_required(n, c))
        .map(|(n, _)| json!(n))
        .collect();
    Ok(Json(json!({
        "user": {"id": u.id, "username": u.username, "name": u.name, "role": u.role, "key_mode": u.key_mode},
        "org": st.db.org(&u.org).map(|o| json!({"name": o.name, "slug": o.slug})).unwrap_or(Value::Null),
        "teams": teams,
        "can_run": u.can_run(),
        "admin": u.is_admin(),
        "allowed_modes": rs.allowed_modes,
        "default_model": rs.default_model,
        "allowed_models": rs.allowed_models,
        "budget": budget_json(&st, &u),
        "keys": st.db.key_hints(&u.org, u.id)?,
        "providers": providers,
        "version": env!("CARGO_PKG_VERSION"),
        "has_password": st.db.account_by_name(&u.username)?.and_then(|a| a.pw_hash).map(|h| !h.is_empty()).unwrap_or(false),
        "sso": st.cfg.sso.is_some(),
    })))
}

async fn change_password(
    State(st): St,
    headers: HeaderMap,
    Json(b): Json<Value>,
) -> Result<Response, ApiError> {
    let u = need_user(&st, &headers)?;
    let hash = st
        .db
        .account_by_name(&u.username)?
        .ok_or_else(|| bad("account missing"))?
        .pw_hash
        .unwrap_or_default();
    let cur = b["current"].as_str().unwrap_or("").to_string();
    let ok = tokio::task::spawn_blocking(move || crypto::verify_password(&cur, &hash))
        .await
        .unwrap_or(false);
    if !ok {
        return Err(forbidden("the current password is wrong"));
    }
    let new = b["new"].as_str().unwrap_or("").to_string();
    let h = tokio::task::spawn_blocking(move || crypto::hash_password(&new))
        .await
        .map_err(|e| bad(e.to_string()))??;
    st.db.set_password(u.id, &h)?;
    st.db
        .log(&u.org, &u.username, "password-changed", &u.username, "");
    // set_password signed out every browser; sign this one back in.
    let cookie = start_session(&st, &u, "")?;
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({"ok": true}))).into_response())
}

pub(super) fn check_key(key: &str) -> Result<String, ApiError> {
    let k = key.trim();
    if k.len() < 8 || k.len() > 512 || k.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(bad("that doesn't look like an API key"));
    }
    Ok(k.to_string())
}

async fn put_own_key(
    State(st): St,
    headers: HeaderMap,
    Path(provider): Path<String>,
    Json(b): Json<Value>,
) -> ApiResult {
    let u = need_user(&st, &headers)?;
    if u.key_mode != "own" {
        return Err(forbidden("your account uses the organisation's keys"));
    }
    if !st.cfg.providers.contains_key(&provider) {
        return Err(bad("unknown provider"));
    }
    let k = check_key(b["key"].as_str().unwrap_or(""))?;
    super::keys::store(
        &*st.db,
        &st.vault,
        &u.org,
        u.id,
        &provider,
        &k,
        &crypto::hint(&k),
    )?;
    st.db.log(
        &u.org,
        &u.username,
        "own-key-set",
        &provider,
        &crypto::hint(&k),
    );
    Ok(Json(json!({"ok": true, "hint": crypto::hint(&k)})))
}

async fn drop_own_key(
    State(st): St,
    headers: HeaderMap,
    Path(provider): Path<String>,
) -> ApiResult {
    let u = need_user(&st, &headers)?;
    let gone = st.db.drop_key(&u.org, u.id, &provider)?;
    if gone {
        st.db
            .log(&u.org, &u.username, "own-key-removed", &provider, "");
    }
    Ok(Json(json!({"ok": gone})))
}

/// Folder names in a person's workspace, with when each last changed (newest first).
pub(super) fn workspace_folders(st: &AppState, user: i64) -> Vec<(i64, String)> {
    let work = user_dirs(&st.data, user).work;
    let mut v: Vec<(i64, String)> = std::fs::read_dir(&work)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
                .filter_map(|e| {
                    let n = e.file_name().to_string_lossy().to_string();
                    let m = e
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    valid_project(&n).then_some((m, n))
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort_by_key(|p| std::cmp::Reverse(p.0));
    v
}

pub(super) fn project_json(p: &Project, modified: Option<i64>) -> Value {
    json!({"id": p.id, "name": p.name, "owner": p.owner_name, "visibility": p.visibility,
           "team_id": p.team_id, "repo_url": p.repo_url, "default_branch": p.default_branch,
           "created": p.created, "modified": modified})
}

/// The caller's projects (their workspace folders, each with a record) and the projects others
/// share with them.
async fn projects(State(st): St, headers: HeaderMap) -> ApiResult {
    let u = need_user(&st, &headers)?;
    // Folders made inside the sandbox get their record here.
    let folders: HashMap<String, i64> = workspace_folders(&st, u.id)
        .into_iter()
        .map(|(m, n)| (n, m))
        .collect();
    let all = st.db.projects(&u.org)?;
    for n in folders.keys() {
        if !all.iter().any(|p| p.owner == u.id && &p.name == n) {
            st.db.ensure_project(&u.org, u.id, n)?;
        }
    }
    let all = st.db.projects(&u.org)?;
    let mut mine: Vec<&Project> = all.iter().filter(|p| p.owner == u.id).collect();
    // Most recently changed first; projects without a folder yet after them.
    mine.sort_by_key(|p| std::cmp::Reverse(folders.get(&p.name).copied().unwrap_or(p.created)));
    let teams = st.db.teams_of(&u.org, u.id)?;
    let shared: Vec<Value> = all
        .iter()
        .filter(|p| p.owner != u.id && p.readable_by(&u, &teams))
        .map(|p| project_json(p, None))
        .collect();
    let mine: Vec<Value> = mine
        .into_iter()
        .map(|p| project_json(p, folders.get(&p.name).copied()))
        .collect();
    Ok(Json(json!({"projects": mine, "shared": shared})))
}

async fn create_project(State(st): St, headers: HeaderMap, Json(b): Json<Value>) -> ApiResult {
    let u = need_user(&st, &headers)?;
    if !u.can_run() {
        return Err(forbidden("viewers can't create projects"));
    }
    let name = b["name"].as_str().unwrap_or("").trim().to_string();
    if name.is_empty() || !valid_project(&name) {
        return Err(bad(
            "project names use letters, digits and . _ - (no spaces)",
        ));
    }
    let d = user_dirs(&st.data, u.id).work.join(&name);
    if d.exists() {
        return Err(bad("that project already exists"));
    }
    std::fs::create_dir_all(&d).map_err(|e| bad(e.to_string()))?;
    st.runners.backend().adopt(&d);
    let p = st.db.ensure_project(&u.org, u.id, &name)?;
    Ok(Json(json!({"ok": true, "name": name, "id": p.id})))
}

/// A project the caller may read: their own or shared with them. Anything else is "no such
/// project", whether it exists or not. Admins also reach every project, to manage it.
pub(super) fn readable_project(
    st: &AppState,
    u: &User,
    id: &str,
    manage: bool,
) -> Result<Project, ApiError> {
    let p = st
        .db
        .project(&u.org, id)?
        .ok_or_else(|| not_found("project"))?;
    let teams = st.db.teams_of(&u.org, u.id)?;
    if p.readable_by(u, &teams) || (manage && p.manageable_by(u)) {
        Ok(p)
    } else {
        Err(not_found("project"))
    }
}

async fn project_get(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> ApiResult {
    let u = need_user(&st, &headers)?;
    let p = readable_project(&st, &u, &id, false)?;
    Ok(Json(json!({
        "project": project_json(&p, None),
        "conversations": st.db.project_conversations(&u.org, &p.id)?,
        "can_manage": p.manageable_by(&u),
    })))
}

async fn project_patch(
    State(st): St,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(b): Json<Value>,
) -> ApiResult {
    let u = need_user(&st, &headers)?;
    let p = readable_project(&st, &u, &id, true)?;
    if !p.manageable_by(&u) {
        return Err(forbidden(
            "only the project's owner or an admin can change it",
        ));
    }
    let patch = ProjectPatch::parse(&b).map_err(|e| bad(e.to_string()))?;
    // People share with their own teams; admins with any team of the organisation.
    if let Some(Some(t)) = &patch.team_id {
        if !u.is_admin() && !st.db.teams_of(&u.org, u.id)?.contains(t) {
            return Err(bad("you can only share with a team you are in"));
        }
    }
    if !st.db.update_project(&u.org, &p.id, &patch)? {
        return Err(not_found("project"));
    }
    st.db.log(
        &u.org,
        &u.username,
        "project-updated",
        &p.name,
        &b.to_string(),
    );
    let p = st
        .db
        .project(&u.org, &p.id)?
        .ok_or_else(|| not_found("project"))?;
    Ok(Json(json!({"ok": true, "project": project_json(&p, None)})))
}

async fn project_delete(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> ApiResult {
    let u = need_user(&st, &headers)?;
    let p = readable_project(&st, &u, &id, true)?;
    if !p.manageable_by(&u) {
        return Err(forbidden(
            "only the project's owner or an admin can remove it",
        ));
    }
    if !st.db.delete_project(&u.org, &p.id)? {
        return Err(not_found("project"));
    }
    st.db.log(
        &u.org,
        &u.username,
        "project-removed",
        &p.name,
        &p.owner_name,
    );
    Ok(Json(
        json!({"ok": true, "note": "The record is gone; the folder stays in its owner's workspace and comes back as a private project if it is used again."}),
    ))
}

async fn conversations(State(st): St, headers: HeaderMap) -> ApiResult {
    let u = need_user(&st, &headers)?;
    let live: Vec<String> = st
        .runners
        .get(u.id)
        .map(|r| r.live_sessions().into_iter().map(|(s, _)| s).collect())
        .unwrap_or_default();
    Ok(Json(
        json!({"conversations": st.db.conversations(&u.org, u.id)?, "live": live}),
    ))
}

async fn rename_conversation(
    State(st): St,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(b): Json<Value>,
) -> ApiResult {
    let u = need_user(&st, &headers)?;
    Ok(Json(
        json!({"ok": st.db.rename_conversation(&u.org, u.id, &id, b["title"].as_str().unwrap_or(""))?}),
    ))
}

async fn forget_conversation(
    State(st): St,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let u = need_user(&st, &headers)?;
    Ok(Json(
        json!({"ok": st.db.forget_conversation(&u.org, u.id, &id)?}),
    ))
}

/// Fuzzy file search for @-mentions, inside one project.
async fn files(
    State(st): St,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    let u = need_user(&st, &headers)?;
    let project = q.get("project").cloned().unwrap_or_default();
    if !valid_project(&project) {
        return Err(bad("bad project"));
    }
    let root = user_dirs(&st.data, u.id).work.join(&project);
    if is_link(&root) {
        return Err(bad("that project folder is a link"));
    }
    let query = q.get("q").cloned().unwrap_or_default().to_lowercase();
    Ok(Json(json!({"items": search_files(root, query).await})))
}

/// Up to 12 files under `root` whose paths match `query` (fuzzy), for @-mentions. Shared with
/// API v1. Links are not followed.
pub(super) async fn search_files(root: std::path::PathBuf, query: String) -> Vec<String> {
    tokio::task::spawn_blocking(move || {
        let mut out: Vec<(usize, String)> = vec![];
        let walk = ignore::WalkBuilder::new(&root)
            .hidden(true)
            .follow_links(false)
            .max_depth(Some(12))
            .build();
        for (n, e) in walk.flatten().enumerate() {
            if n > 20_000 {
                break;
            }
            if !e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                continue;
            }
            let Ok(rel) = e.path().strip_prefix(&root) else {
                continue;
            };
            let rel = rel.to_string_lossy().to_string();
            if let Some(score) = fuzzy(&rel.to_lowercase(), &query) {
                out.push((score, rel));
            }
        }
        out.sort();
        out.into_iter().take(12).map(|(_, r)| r).collect::<Vec<_>>()
    })
    .await
    .unwrap_or_default()
}

/// Subsequence match; lower is better (gaps + length).
fn fuzzy(hay: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return Some(hay.len());
    }
    let mut it = hay.char_indices();
    let mut last = 0usize;
    let mut gaps = 0usize;
    for c in needle.chars() {
        let (i, _) = it.find(|(_, h)| *h == c)?;
        gaps += i.saturating_sub(last);
        last = i + 1;
    }
    Some(gaps * 4 + hay.len())
}

/// Pasted images go to ~/uploads inside the person's sandbox.
async fn upload(State(st): St, headers: HeaderMap, Json(b): Json<Value>) -> ApiResult {
    let u = need_user(&st, &headers)?;
    let mime = b["mime"].as_str().unwrap_or("");
    let ext = match mime {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        _ => return Err(bad("only PNG, JPEG, GIF and WebP images can be pasted")),
    };
    let data = base64::engine::general_purpose::STANDARD
        .decode(b["data"].as_str().unwrap_or(""))
        .map_err(|_| bad("bad image data"))?;
    if data.len() > 10 << 20 {
        return Err(bad("images up to 10 MB"));
    }
    let home = user_dirs(&st.data, u.id).home;
    std::fs::create_dir_all(&home).map_err(|e| bad(e.to_string()))?;
    let dir = home.join("uploads");
    real_dir(&dir).map_err(|e| bad(e.to_string()))?;
    let name = format!(
        "paste-{}-{}.{ext}",
        now(),
        &uuid::Uuid::new_v4().simple().to_string()[..6]
    );
    {
        use std::io::Write;
        // create_new never writes through a link.
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(&name))
            .map_err(|e| bad(e.to_string()))?;
        f.write_all(&data).map_err(|e| bad(e.to_string()))?;
    }
    Ok(Json(json!({"path": format!("/home/vmax/uploads/{name}")})))
}

// ───────────────────────────── WebSocket relay ─────────────────────────────

async fn ws(State(st): St, headers: HeaderMap, up: WebSocketUpgrade) -> Response {
    if !origin_ok(&st, &headers) {
        return (StatusCode::FORBIDDEN, "origin not allowed").into_response();
    }
    let Some(u) = current(&st, &headers) else {
        return (StatusCode::UNAUTHORIZED, "please sign in").into_response();
    };
    up.max_message_size(8 << 20)
        .on_upgrade(move |sock| relay(st, u, sock))
}

async fn relay(st: Arc<AppState>, u: User, sock: WebSocket) {
    let (mut sink, mut source) = sock.split();
    let runner = match st.runner_for(&u).await {
        Ok(r) => r,
        Err(e) => {
            let m = json!({"jsonrpc": "2.0", "method": "server/error", "params": {"message": format!("{e:#}")}});
            let _ = sink.send(Message::Text(m.to_string().into())).await;
            let _ = sink.close().await;
            return;
        }
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Value>();
    let conn = runner.attach(tx);
    let writer = tokio::spawn(async move {
        // Pings keep the connection open through proxies (CloudFront closes idle ones).
        let mut ping = tokio::time::interval(std::time::Duration::from_secs(25));
        ping.tick().await;
        loop {
            tokio::select! {
                v = rx.recv() => {
                    let Some(v) = v else { break };
                    if sink.send(Message::Text(v.to_string().into())).await.is_err() {
                        break;
                    }
                }
                _ = ping.tick() => {
                    if sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = sink.close().await;
    });
    let user_id = u.id;
    while let Some(Ok(m)) = source.next().await {
        match m {
            Message::Text(t) => {
                // Re-read the account each time: a disabled person is cut off at once.
                st.touch();
                let Ok(Some(cur)) = st.db.user(&u.org, user_id) else {
                    break;
                };
                if !cur.active {
                    break;
                }
                let rs = st.runtime_settings(&u.org);
                let pol = Policy {
                    allowed_modes: rs.allowed_modes,
                    allowed_models: rs.allowed_models,
                };
                runner.handle_client(conn, t.as_str(), &*st.db, &pol);
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    runner.detach(conn);
    writer.abort();
}

// ───────────────────────────── admin ─────────────────────────────

async fn admin_overview(State(st): St, headers: HeaderMap) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    let rs = st.runtime_settings(&a.org);
    let spend: HashMap<i64, Value> = st
        .db
        .spend_by_user(&a.org, month_start())?
        .into_iter()
        .map(|v| (v["user_id"].as_i64().unwrap_or(0), v))
        .collect();
    let users: Vec<Value> = st
        .db
        .users(&a.org)?
        .into_iter()
        .map(|u| {
            let r = st.runners.get(u.id);
            let limit = if u.key_mode == "own" { None } else { u.budget_usd.or(rs.default_budget_usd) };
            json!({
                "id": u.id, "username": u.username, "name": u.name, "role": u.role, "active": u.active,
                "key_mode": u.key_mode, "budget_usd": u.budget_usd, "limit_usd": limit,
                "created": u.created, "last_login": u.last_login,
                "month": spend.get(&u.id).cloned().unwrap_or(json!({"calls": 0, "cost_usd": 0.0, "org_cost_usd": 0.0, "tokens": 0, "errors": 0})),
                "own_keys": st.db.key_hints(&a.org, u.id).unwrap_or_default(),
                "runner": r.map(|r| json!({
                    "started": r.started, "connections": r.connections(),
                    "last_activity": r.last_activity.load(std::sync::atomic::Ordering::Relaxed),
                    "sessions": r.live_sessions().len(), "pid": r.pid,
                })),
            })
        })
        .collect();
    let org_keys = st.db.key_hints(&a.org, 0)?;
    let providers: Vec<Value> = st
        .cfg
        .providers
        .iter()
        .map(|(n, c)| {
            let env_key = c.api_key_env.as_ref().map(|e| std::env::var(e).map(|v| !v.is_empty()).unwrap_or(false)).unwrap_or(false);
            json!({
                "name": n, "kind": c.kind, "base_url": c.base_url,
                "key_required": vmax_core::providers::key_required(n, c),
                "org_key": org_keys.iter().find(|k| k["provider"] == n.as_str()).map(|k| k["hint"].clone()),
                "env_key": env_key, "env_name": c.api_key_env,
            })
        })
        .collect();
    let limits = st.org_limits(&a.org);
    Ok(Json(json!({
        "org": st.db.org(&a.org)?,
        "limits": {"sandboxes": limits.sandboxes, "budget_usd": limits.budget_usd, "tasks": limits.tasks},
        "users": users,
        "invites": st.db.invites(&a.org)?,
        "settings": rs,
        "providers": providers,
        "server": {
            "version": env!("CARGO_PKG_VERSION"),
            "database": st.db.kind(),
            "sandbox": st.cfg.sandbox.driver, "limits": st.cgroups,
            "memory_mb": st.cfg.sandbox.memory_mb, "max_processes": st.cfg.sandbox.max_processes,
            "idle_minutes": st.cfg.sandbox.idle_minutes,
            "max_runners": st.cfg.max_runners, "active_runners": st.runners.all().len(),
            "public_url": st.cfg.base_url(),
            "sso": st.cfg.sso.as_ref().map(|s| json!({"allowed_domains": s.allowed_domains, "auto_create": s.auto_create})),
            "egress": {"on": st.egress_on, "enforced": std::path::Path::new("/run/vmax-server/egress-enforced").exists()},
            "idle_stop": st.cfg.idle_stop.as_ref().map(|i| i.after_minutes),
            "disk_gb": (!st.cfg.quota_command.is_empty()).then_some(st.cfg.disk_gb),
            "started": st.started,
        },
    })))
}

async fn admin_invite(State(st): St, headers: HeaderMap, Json(b): Json<Value>) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    Ok(Json(invite_member(&st, &a, &b)?))
}

/// Invites someone (or, with single sign-on, lets their company account in). Shared with API v1.
pub(super) fn invite_member(st: &AppState, a: &User, b: &Value) -> Result<Value, ApiError> {
    let username = b["username"].as_str().unwrap_or("").trim().to_lowercase();
    let role = b["role"].as_str().unwrap_or("member");
    if !matches!(role, "admin" | "member" | "viewer") {
        return Err(bad("role must be admin, member or viewer"));
    }
    if !super::db::valid_username(&username) {
        return Err(bad("usernames use letters, digits and . _ - @"));
    }
    if st.db.account_by_name(&username)?.is_some() {
        return Err(bad("that username already has an account"));
    }
    if let Some(s) = &st.cfg.sso {
        // With single sign-on, adding someone means allowing their company account in.
        let domain = username.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
        if !s
            .allowed_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain))
        {
            return Err(bad(format!(
                "enter their company email address ({})",
                s.allowed_domains.join(", ")
            )));
        }
        let km = st.runtime_settings(&a.org).default_key_mode;
        st.db.create_user(&a.org, &username, "", role, "", &km)?;
        st.db
            .log(&a.org, &a.username, "user-added", &username, role);
        return Ok(
            json!({"added": true, "note": "They can now sign in with their company account."}),
        );
    }
    let l = make_link(&*st.db, &a.org, "invite", &username, role, None, a.id, 72)?;
    st.db.log(&a.org, &a.username, "invite", &username, role);
    Ok(json!({"link": st.link(&l), "expires_hours": 72}))
}

async fn admin_revoke_invite(
    State(st): St,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    let ok = st.db.revoke_invite(&a.org, &id)?;
    if ok {
        st.db.log(&a.org, &a.username, "invite-revoked", &id, "");
    }
    Ok(Json(json!({"ok": ok})))
}

async fn admin_update_user(
    State(st): St,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(b): Json<Value>,
) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    update_member(&st, &a, id, &b)?;
    Ok(Json(json!({"ok": true})))
}

/// Changes a member's role, status, key mode, budget or name. Shared with API v1.
pub(super) fn update_member(st: &AppState, a: &User, id: i64, b: &Value) -> Result<(), ApiError> {
    let u = st
        .db
        .user(&a.org, id)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such account".into()))?;
    let patch = MemberPatch::parse(b).map_err(|e| bad(e.to_string()))?;
    if patch.role.is_some() && u.is_owner() {
        return Err(bad("the owner's role can't be changed"));
    }
    let demote = patch.role.as_deref().map(|r| r != "admin").unwrap_or(false);
    let disable = b["active"].as_bool() == Some(false);
    if (demote || disable) && u.is_admin() && u.active && st.db.active_admins(&a.org)? <= 1 {
        return Err(bad("this is the last active admin"));
    }
    if disable && u.id == a.id {
        return Err(bad("you can't disable your own account"));
    }
    st.db.update_user(&a.org, id, &patch)?;
    if disable {
        st.runners.stop_user(id);
        st.tasks.cancel_user(&a.org, id);
    }
    let mut changes: Vec<String> = vec![];
    for k in ["role", "active", "key_mode", "budget_usd", "name"] {
        if let Some(v) = b.get(k) {
            changes.push(format!("{k}={v}"));
        }
    }
    st.db.log(
        &a.org,
        &a.username,
        "user-updated",
        &u.username,
        &changes.join(" "),
    );
    Ok(())
}

async fn admin_reset(State(st): St, headers: HeaderMap, Path(id): Path<i64>) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    let u = st
        .db
        .user(&a.org, id)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such account".into()))?;
    let l = make_link(
        &*st.db,
        &a.org,
        "reset",
        &u.username,
        &u.role,
        Some(u.id),
        a.id,
        24,
    )?;
    st.db
        .log(&a.org, &a.username, "password-link", &u.username, "");
    Ok(Json(json!({"link": st.link(&l), "expires_hours": 24})))
}

async fn admin_stop(State(st): St, headers: HeaderMap, Path(id): Path<i64>) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    // Only people in the admin's own organisation.
    let u = st
        .db
        .user(&a.org, id)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such account".into()))?;
    let ok = st.runners.stop_user(id);
    if ok {
        st.db
            .log(&a.org, &a.username, "session-stopped", &u.username, "");
    }
    Ok(Json(json!({"ok": ok})))
}

async fn admin_put_key(
    State(st): St,
    headers: HeaderMap,
    Path(provider): Path<String>,
    Json(b): Json<Value>,
) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    Ok(Json(set_org_key(&st, &a, &provider, &b)?))
}

/// Stores the organisation's key for a provider. Shared with API v1.
pub(super) fn set_org_key(
    st: &AppState,
    a: &User,
    provider: &str,
    b: &Value,
) -> Result<Value, ApiError> {
    let provider = provider.to_string();
    if !st.cfg.providers.contains_key(&provider) {
        return Err(bad("unknown provider"));
    }
    let k = check_key(b["key"].as_str().unwrap_or(""))?;
    super::keys::store(
        &*st.db,
        &st.vault,
        &a.org,
        0,
        &provider,
        &k,
        &crypto::hint(&k),
    )?;
    st.db.log(
        &a.org,
        &a.username,
        "org-key-set",
        &provider,
        &crypto::hint(&k),
    );
    Ok(json!({"ok": true, "hint": crypto::hint(&k)}))
}

async fn admin_drop_key(
    State(st): St,
    headers: HeaderMap,
    Path(provider): Path<String>,
) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    let ok = st.db.drop_key(&a.org, 0, &provider)?;
    if ok {
        st.db
            .log(&a.org, &a.username, "org-key-removed", &provider, "");
    }
    Ok(Json(json!({"ok": ok})))
}

async fn admin_settings(State(st): St, headers: HeaderMap, Json(b): Json<Value>) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    apply_settings(&st, &a, &b)?;
    Ok(Json(
        json!({"ok": true, "settings": st.runtime_settings(&a.org), "note": "policy changes apply when a person's session next starts"}),
    ))
}

/// Checks and saves organisation settings (name, defaults, modes, models, internet, policy).
/// Shared with API v1.
pub(super) fn apply_settings(st: &AppState, a: &User, b: &Value) -> Result<(), ApiError> {
    const MODES: &[&str] = &["default", "accept-edits", "plan", "bypass"];
    if let Some(v) = b.get("org_name") {
        let n = v.as_str().ok_or_else(|| bad("org_name must be text"))?;
        let before = st.db.org(&a.org)?.name;
        if n.trim() != before {
            st.db.rename_org(&a.org, n)?;
            st.db.log(
                &a.org,
                &a.username,
                "organisation-renamed",
                n.trim(),
                &before,
            );
        }
    }
    if let Some(v) = b.get("default_model") {
        let m = v
            .as_str()
            .ok_or_else(|| bad("default_model must be text"))?;
        st.db
            .set_setting(&a.org, "default_model", &json!(m.trim()))?;
    }
    if let Some(v) = b.get("default_key_mode") {
        let m = v
            .as_str()
            .filter(|m| *m == "org" || *m == "own")
            .ok_or_else(|| bad("default_key_mode must be org or own"))?;
        st.db.set_setting(&a.org, "default_key_mode", &json!(m))?;
    }
    if let Some(v) = b.get("default_budget_usd") {
        if !(v.is_null() || v.as_f64().map(|x| x >= 0.0).unwrap_or(false)) {
            return Err(bad("default_budget_usd must be a number ≥ 0 or empty"));
        }
        st.db.set_setting(&a.org, "default_budget_usd", v)?;
    }
    if let Some(v) = b.get("allowed_modes") {
        let m: Vec<String> =
            serde_json::from_value(v.clone()).map_err(|_| bad("allowed_modes must be a list"))?;
        if m.is_empty() || m.iter().any(|x| !MODES.contains(&x.as_str())) {
            return Err(bad(
                "allowed_modes: choose from default, accept-edits, plan, bypass",
            ));
        }
        st.db.set_setting(&a.org, "allowed_modes", &json!(m))?;
    }
    if let Some(v) = b.get("allowed_models") {
        let m: Vec<String> =
            serde_json::from_value(v.clone()).map_err(|_| bad("allowed_models must be a list"))?;
        let m: Vec<String> = m
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        st.db.set_setting(&a.org, "allowed_models", &json!(m))?;
    }
    if let Some(v) = b.get("egress_mode") {
        let m = v
            .as_str()
            .filter(|m| *m == "allowlist" || *m == "open")
            .ok_or_else(|| bad("egress_mode must be allowlist or open"))?;
        st.db.set_setting(&a.org, "egress_mode", &json!(m))?;
    }
    if let Some(v) = b.get("egress_allow") {
        let m: Vec<String> =
            serde_json::from_value(v.clone()).map_err(|_| bad("egress_allow must be a list"))?;
        let m: Vec<String> = m
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        for h in &m {
            let bare = h.strip_prefix("*.").unwrap_or(h);
            if bare.is_empty()
                || !bare
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                || !bare.contains('.')
            {
                return Err(bad(format!(
                    "'{h}' is not a host name (use example.com or *.example.com)"
                )));
            }
        }
        st.db.set_setting(&a.org, "egress_allow", &json!(m))?;
    }
    if let Some(v) = b.get("policy") {
        if !v.is_object() {
            return Err(bad("policy must be a JSON object"));
        }
        // Must be a valid managed policy.
        serde_json::from_value::<vmax_core::managed::ManagedPolicy>(v.clone())
            .map_err(|e| bad(format!("policy: {e}")))?;
        st.db.set_setting(&a.org, "policy", v)?;
    }
    let keys: Vec<&str> = b
        .as_object()
        .map(|o| o.keys().map(|k| k.as_str()).collect())
        .unwrap_or_default();
    st.db
        .log(&a.org, &a.username, "settings-changed", &keys.join(","), "");
    Ok(())
}

async fn admin_stop_server(State(st): St, headers: HeaderMap) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    if st.cfg.idle_stop.is_none() {
        return Err(bad(
            "stopping the machine isn't set up on this server (idle_stop in server.json)",
        ));
    }
    st.db.log(
        &a.org,
        &a.username,
        "machine-stopped",
        "",
        "from the admin page",
    );
    let s = st.clone();
    tokio::spawn(async move { super::stop_machine(&s).await });
    Ok(Json(json!({"ok": true})))
}

/// Prometheus-style numbers, for this machine only (CloudWatch agent or similar).
async fn metrics(State(st): St, ConnectInfo(peer): ConnectInfo<SocketAddr>) -> Response {
    if !peer.ip().is_loopback() {
        return (StatusCode::NOT_FOUND, "").into_response();
    }
    let runners = st.runners.all();
    let conns: usize = runners.iter().map(|r| r.connections()).sum();
    let today = now() - now().rem_euclid(86400);
    let spend: f64 = st
        .db
        .home_org()
        .and_then(|o| st.db.spend_by_user(&o, today))
        .unwrap_or_default()
        .iter()
        .map(|v| v["cost_usd"].as_f64().unwrap_or(0.0))
        .sum();
    let users = st.db.user_count().unwrap_or(0);
    let body = format!(
        "# TYPE vmax_active_sandboxes gauge\nved_active_sandboxes {}\n\
         # TYPE vmax_open_tabs gauge\nved_open_tabs {}\n\
         # TYPE vmax_accounts gauge\nved_accounts {}\n\
         # TYPE vmax_spend_today_usd gauge\nved_spend_today_usd {:.4}\n\
         # TYPE vmax_internet_blocked_total counter\nved_internet_blocked_total {}\n\
         # TYPE vmax_seconds_since_activity gauge\nved_seconds_since_activity {}\n\
         # TYPE vmax_uptime_seconds gauge\nved_uptime_seconds {}\n",
        runners.len(),
        conns,
        users,
        spend,
        st.egress.blocked.load(std::sync::atomic::Ordering::Relaxed),
        now() - st.last_activity.load(std::sync::atomic::Ordering::Relaxed),
        now() - st.started,
    );
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body).into_response()
}

async fn admin_teams(State(st): St, headers: HeaderMap) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    Ok(Json(json!({"teams": st.db.teams(&a.org)?})))
}

async fn admin_create_team(State(st): St, headers: HeaderMap, Json(b): Json<Value>) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    let name = b["name"].as_str().unwrap_or("");
    let id = st.db.create_team(&a.org, name)?;
    st.db
        .log(&a.org, &a.username, "team-created", name.trim(), "");
    Ok(Json(json!({"ok": true, "id": id})))
}

async fn admin_update_team(
    State(st): St,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(b): Json<Value>,
) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    let team = st
        .db
        .teams(&a.org)?
        .into_iter()
        .find(|t| t.id == id)
        .ok_or_else(|| not_found("team"))?;
    if let Some(n) = b.get("name") {
        let n = n.as_str().ok_or_else(|| bad("name must be text"))?;
        st.db.rename_team(&a.org, &team.id, n)?;
    }
    if let Some(m) = b.get("members") {
        let members: Vec<i64> = serde_json::from_value(m.clone())
            .map_err(|_| bad("members must be a list of account ids"))?;
        if !st.db.set_team_members(&a.org, &team.id, &members)? {
            return Err(not_found("team"));
        }
    }
    st.db.log(
        &a.org,
        &a.username,
        "team-updated",
        &team.name,
        &b.to_string(),
    );
    Ok(Json(json!({"ok": true})))
}

async fn admin_delete_team(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    let team = st
        .db
        .teams(&a.org)?
        .into_iter()
        .find(|t| t.id == id)
        .ok_or_else(|| not_found("team"))?;
    if !st.db.delete_team(&a.org, &team.id)? {
        return Err(not_found("team"));
    }
    st.db
        .log(&a.org, &a.username, "team-deleted", &team.name, "");
    Ok(Json(json!({"ok": true})))
}

/// Every project in the organisation, for managing sharing. Names and owners only: an admin
/// reads a project's conversations only when it is shared with them.
async fn admin_projects(State(st): St, headers: HeaderMap) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    let v: Vec<Value> = st
        .db
        .projects(&a.org)?
        .iter()
        .map(|p| project_json(p, None))
        .collect();
    Ok(Json(json!({"projects": v})))
}

async fn admin_log(State(st): St, headers: HeaderMap) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    Ok(Json(json!({"log": st.db.admin_log(&a.org, 300)?})))
}

async fn admin_usage(
    State(st): St,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    let a = need_admin(&st, &headers)?;
    let days: i64 = q
        .get("days")
        .and_then(|d| d.parse().ok())
        .unwrap_or(30)
        .clamp(1, 400);
    let since = now() - days * 86400;
    Ok(Json(json!({
        "days": days,
        "by_day": st.db.spend_by_day(&a.org, since, None)?,
        "by_user": st.db.spend_by_user(&a.org, since)?,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzzy_prefers_tight_matches() {
        assert!(fuzzy("src/main.rs", "main").unwrap() < fuzzy("src/mod/a/i/n.rs", "main").unwrap());
        assert!(fuzzy("readme.md", "xyz").is_none());
    }
}
