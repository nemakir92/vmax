//! API v1: the versioned REST API of V-max Server, under `/api/v1`.
//!
//! One door for programs, the CLI, IDE plugins, SDKs and (gradually) the web app. Three
//! credentials, each resolving to one member of one organisation and a set of scopes:
//!
//! * API keys (`Authorization: Bearer vk_…`), made in the browser by a member for themselves.
//!   A key acts as that member (their sandbox, budget and role) within its scopes; a scope the
//!   member's role doesn't allow is dropped. Disabling the member revokes their keys.
//! * Terminal tokens (`vmax login --server`): `read` and `run`.
//! * The browser session cookie: everything the member's role allows. State-changing calls by
//!   cookie need the same anti-forgery header as the rest of `/api`.
//!
//! Scopes: `read` (look), `run` (start and steer sessions, change one's own projects), `admin`
//! (manage the organisation; also needs an owner or admin role).
//!
//! Conventions: JSON; errors as `{"error": {"code", "message"}}`; lists as
//! `{"data": [...], "next_cursor"}` with `?limit=` (1–100, default 50) and `?cursor=`; an
//! `Idempotency-Key` header on session starts; a rate limit per credential with `RateLimit-*`
//! headers. [`ROUTES`] lists every endpoint; the OpenAPI description is generated from it.

use super::db::{ApiKey, Project, ProjectPatch, Task, User};
use super::runner::{Client, Policy, Runner};
use super::web::{self, ApiError};
use super::{crypto, tasks, AppState};
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use base64::Engine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

type St = State<Arc<AppState>>;
type Q = Query<HashMap<String, String>>;
type R = Result<Response, E>;

// ───────────────────────────── the route table ─────────────────────────────

/// One endpoint, for the OpenAPI description and the docs.
pub struct Route {
    pub method: &'static str,
    pub path: &'static str,
    /// "none", "read", "run" or "admin".
    pub scope: &'static str,
    pub tag: &'static str,
    pub summary: &'static str,
    /// Request body fields: (name, JSON type, description).
    pub body: &'static [(&'static str, &'static str, &'static str)],
    /// Query parameters: (name, JSON type, description).
    pub query: &'static [(&'static str, &'static str, &'static str)],
}

const PAGE: &[(&str, &str, &str)] = &[
    ("limit", "integer", "Items per page, 1–100 (default 50)"),
    ("cursor", "string", "`next_cursor` from the previous page"),
];

macro_rules! route {
    ($m:literal, $p:literal, $s:literal, $t:literal, $sum:literal) => {
        route!($m, $p, $s, $t, $sum, &[], &[])
    };
    ($m:literal, $p:literal, $s:literal, $t:literal, $sum:literal, $b:expr) => {
        route!($m, $p, $s, $t, $sum, $b, &[])
    };
    ($m:literal, $p:literal, $s:literal, $t:literal, $sum:literal, $b:expr, $q:expr) => {
        Route {
            method: $m,
            path: $p,
            scope: $s,
            tag: $t,
            summary: $sum,
            body: $b,
            query: $q,
        }
    };
}

pub const ROUTES: &[Route] = &[
    route!("get", "/openapi.json", "none", "meta", "This description (OpenAPI 3.1)"),
    route!("get", "/me", "read", "meta", "Who the credential acts as: member, organisation, teams, scopes"),
    // projects
    route!("get", "/projects", "read", "projects", "Your projects and those shared with you",
        &[], &[("all", "boolean", "Every project of the organisation, for managing sharing (admin scope)"),
               ("limit", "integer", "Items per page, 1–100 (default 50)"),
               ("cursor", "string", "`next_cursor` from the previous page")]),
    route!("post", "/projects", "run", "projects", "Create a project (a folder in your workspace)",
        &[("name", "string", "Folder name: letters, digits, . _ -")]),
    route!("get", "/projects/{id}", "read", "projects", "A project you own or that is shared with you"),
    route!("patch", "/projects/{id}", "run", "projects",
        "Change sharing or repository (owner; admins need the admin scope)",
        &[("visibility", "string", "private, team or org"),
          ("team_id", "string", "The team to share with (visibility team)"),
          ("repo_url", "string", "https://, ssh:// or git@ address"),
          ("default_branch", "string", "Branch name")]),
    route!("delete", "/projects/{id}", "run", "projects",
        "Remove the project's record; the folder stays (owner; admins need the admin scope)"),
    route!("get", "/projects/{id}/files", "read", "projects", "Find files in your project (fuzzy)",
        &[], &[("q", "string", "Part of a path")]),
    route!("post", "/projects/{id}/sessions", "run", "sessions",
        "Start an agent session in your project, optionally with a first message",
        &[("prompt", "string", "First message (optional)"),
          ("model", "string", "provider/model (optional)"),
          ("permission_mode", "string", "default, accept-edits, plan or bypass, as the organisation allows")]),
    // sessions
    route!("get", "/sessions", "read", "sessions", "Your sessions, newest first",
        &[], &[("project_id", "string", "Only this project's sessions (also projects shared with you)"),
               ("limit", "integer", "Items per page, 1–100 (default 50)"),
               ("cursor", "string", "`next_cursor` from the previous page")]),
    route!("get", "/sessions/{id}", "read", "sessions",
        "A session of yours; with the run scope also its messages (resuming it if needed)"),
    route!("patch", "/sessions/{id}", "run", "sessions", "Rename a session", &[("title", "string", "New title")]),
    route!("delete", "/sessions/{id}", "run", "sessions", "Remove a session from your list"),
    route!("post", "/sessions/{id}/messages", "run", "sessions",
        "Send a message (resumes the session if it isn't running)",
        &[("text", "string", "A message, /command or @file mention")]),
    route!("post", "/sessions/{id}/interrupt", "run", "sessions", "Stop what the agent is doing"),
    route!("get", "/sessions/{id}/events", "read", "sessions",
        "Live events (server-sent events): the same JSON as `vmax serve` notifications"),
    route!("post", "/sessions/{id}/approvals/{request}", "run", "sessions",
        "Answer an approval, plan or confirmation request",
        &[("decision", "string", "Approvals: once, always or deny"),
          ("feedback", "string", "Approvals: why (optional)"),
          ("mode", "string", "Plans: accept-edits, default, or null to keep planning"),
          ("yes", "boolean", "Confirmations")]),
    // tasks
    route!("post", "/projects/{id}/tasks", "run", "tasks",
        "Queue a background task in your project: an agent run in its own copy, on its own branch",
        &[("prompt", "string", "What to do"),
          ("title", "string", "A short name (optional; taken from the prompt)"),
          ("model", "string", "provider/model (optional)"),
          ("permission_mode", "string", "default, accept-edits or plan, as the organisation allows (default accept-edits)")]),
    route!("get", "/tasks", "read", "tasks", "Tasks in your projects and in projects shared with you, newest first",
        &[], &[("project_id", "string", "Only this project's tasks"),
               ("status", "string", "queued, running, needs_input, done, failed or stopped"),
               ("limit", "integer", "Items per page, 1–100 (default 50)"),
               ("cursor", "string", "`next_cursor` from the previous page")]),
    route!("get", "/tasks/{id}", "read", "tasks", "A task: status, branch, what changed, the agent's last reply, open requests"),
    route!("get", "/tasks/{id}/log", "read", "tasks", "What the agent said and did, in order",
        &[], &[("after", "integer", "Only entries after this number (`n`)")]),
    route!("get", "/tasks/{id}/events", "read", "tasks",
        "Live events (server-sent events) while it runs: task/status, task/log, session/event, task/end"),
    route!("get", "/tasks/{id}/diff", "read", "tasks", "The task's changes as a unified diff (base…branch)"),
    route!("post", "/tasks/{id}/messages", "run", "tasks",
        "Follow up on a finished task: it runs again with this message, in the same copy and conversation",
        &[("text", "string", "The message")]),
    route!("post", "/tasks/{id}/approvals/{request}", "run", "tasks",
        "Answer an approval, plan or confirmation request of a waiting task",
        &[("decision", "string", "Approvals: once, always or deny"),
          ("feedback", "string", "Approvals: why (optional)"),
          ("mode", "string", "Plans: accept-edits, default, or null to keep planning"),
          ("yes", "boolean", "Confirmations")]),
    route!("post", "/tasks/{id}/cancel", "run", "tasks", "Stop a queued or running task (its work so far stays on the branch)"),
    route!("delete", "/tasks/{id}", "run", "tasks", "Remove a task that isn't running, and its copy of the project",
        &[], &[("delete_branch", "boolean", "Also delete its branch")]),
    // usage
    route!("get", "/usage", "read", "usage",
        "Your spend and budget; with the admin scope also the organisation's by person, model and day",
        &[], &[("days", "integer", "How far back, 1–366 (default 30)")]),
    // API keys
    route!("get", "/api-keys", "read", "api-keys", "Your API keys (with the admin scope and all=true: the organisation's)",
        &[], &[("all", "boolean", "Every member's keys (admin scope)")]),
    route!("post", "/api-keys", "read", "api-keys",
        "Make an API key for yourself; only from a signed-in browser. The key is shown once",
        &[("name", "string", "What it is for"),
          ("scopes", "array", "Some of read, run, admin"),
          ("expires_days", "integer", "Days until it expires (optional)")]),
    route!("delete", "/api-keys/{id}", "read", "api-keys", "Revoke one of your keys (any key with the admin scope)"),
    // administration
    route!("get", "/members", "admin", "admin", "Members of the organisation", &[], PAGE),
    route!("patch", "/members/{id}", "admin", "admin", "Change a member",
        &[("role", "string", "admin, member or viewer"), ("active", "boolean", "false disables them at once"),
          ("key_mode", "string", "org or own"), ("budget_usd", "number", "Monthly limit, or null"),
          ("name", "string", "Display name")]),
    route!("get", "/invites", "admin", "admin", "Open invite and password links"),
    route!("post", "/invites", "admin", "admin", "Invite someone (returns a one-time sign-up link)",
        &[("username", "string", "Their username or company email"), ("role", "string", "admin, member or viewer")]),
    route!("delete", "/invites/{id}", "admin", "admin", "Revoke an open link"),
    route!("get", "/teams", "admin", "admin", "Teams and their members", &[], PAGE),
    route!("post", "/teams", "admin", "admin", "Create a team", &[("name", "string", "Team name")]),
    route!("patch", "/teams/{id}", "admin", "admin", "Rename a team or set its members",
        &[("name", "string", "Team name"), ("members", "array", "Member ids")]),
    route!("delete", "/teams/{id}", "admin", "admin", "Delete a team (its projects become private)"),
    route!("get", "/provider-keys", "admin", "admin", "The organisation's model provider keys (hints only)"),
    route!("put", "/provider-keys/{provider}", "admin", "admin", "Set the organisation's key for a provider",
        &[("key", "string", "The API key")]),
    route!("delete", "/provider-keys/{provider}", "admin", "admin", "Remove the organisation's key for a provider"),
    route!("get", "/policy", "admin", "admin", "Organisation settings: defaults, modes, models, internet access, policy"),
    route!("put", "/policy", "admin", "admin", "Change organisation settings (any subset)",
        &[("org_name", "string", "Organisation name"), ("default_model", "string", "provider/model"),
          ("default_key_mode", "string", "org or own"), ("default_budget_usd", "number", "Or null"),
          ("allowed_modes", "array", "Permission modes"), ("allowed_models", "array", "provider/model prefixes"),
          ("egress_mode", "string", "allowlist or open"), ("egress_allow", "array", "Host names"),
          ("policy", "object", "Managed settings for every sandbox")]),
    route!("get", "/audit-log", "admin", "admin", "The organisation's audit log, newest first",
        &[], &[("limit", "integer", "How many entries, 1–1000 (default 200)")]),
];

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/v1/openapi.json", get(openapi))
        .route("/api/v1/me", get(me))
        .route("/api/v1/projects", get(projects).post(create_project))
        .route(
            "/api/v1/projects/{id}",
            get(project_get).patch(project_patch).delete(project_delete),
        )
        .route("/api/v1/projects/{id}/files", get(project_files))
        .route("/api/v1/projects/{id}/sessions", post(start_session))
        .route("/api/v1/sessions", get(sessions))
        .route(
            "/api/v1/sessions/{id}",
            get(session_get)
                .patch(session_rename)
                .delete(session_forget),
        )
        .route("/api/v1/sessions/{id}/messages", post(session_message))
        .route("/api/v1/sessions/{id}/interrupt", post(session_interrupt))
        .route("/api/v1/sessions/{id}/events", get(session_events))
        .route(
            "/api/v1/sessions/{id}/approvals/{request}",
            post(session_answer),
        )
        .route("/api/v1/projects/{id}/tasks", post(create_task))
        .route("/api/v1/tasks", get(list_tasks))
        .route("/api/v1/tasks/{id}", get(task_get).delete(task_delete))
        .route("/api/v1/tasks/{id}/log", get(task_log))
        .route("/api/v1/tasks/{id}/events", get(task_events))
        .route("/api/v1/tasks/{id}/diff", get(task_diff))
        .route("/api/v1/tasks/{id}/messages", post(task_message))
        .route("/api/v1/tasks/{id}/approvals/{request}", post(task_answer))
        .route("/api/v1/tasks/{id}/cancel", post(task_cancel))
        .route("/api/v1/usage", get(usage))
        .route("/api/v1/api-keys", get(api_keys).post(create_api_key))
        .route("/api/v1/api-keys/{id}", delete(drop_api_key))
        .route("/api/v1/members", get(members))
        .route("/api/v1/members/{id}", patch(member_patch))
        .route("/api/v1/invites", get(invites).post(invite))
        .route("/api/v1/invites/{id}", delete(revoke_invite))
        .route("/api/v1/teams", get(teams).post(create_team))
        .route("/api/v1/teams/{id}", patch(team_patch).delete(team_delete))
        .route("/api/v1/provider-keys", get(provider_keys))
        .route(
            "/api/v1/provider-keys/{provider}",
            put(provider_key_put).delete(provider_key_delete),
        )
        .route("/api/v1/policy", get(policy_get).put(policy_put))
        .route("/api/v1/audit-log", get(audit_log))
        .route_layer(middleware::from_fn(rate_limit))
}

// ───────────────────────────── errors ─────────────────────────────

/// An API v1 error: `{"error": {"code", "message"}}`.
#[derive(Debug)]
pub struct E(StatusCode, &'static str, String);

fn code_for(s: StatusCode) -> &'static str {
    match s.as_u16() {
        400 => "bad_request",
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not_found",
        409 => "conflict",
        429 => "rate_limited",
        503 => "unavailable",
        _ => "internal",
    }
}

impl E {
    fn new(s: StatusCode, msg: impl Into<String>) -> E {
        E(s, code_for(s), msg.into())
    }
    fn bad(msg: impl Into<String>) -> E {
        E::new(StatusCode::BAD_REQUEST, msg)
    }
    fn forbidden(msg: impl Into<String>) -> E {
        E::new(StatusCode::FORBIDDEN, msg)
    }
    fn not_found(what: &str) -> E {
        E::new(StatusCode::NOT_FOUND, format!("no such {what}"))
    }
    fn conflict(msg: impl Into<String>) -> E {
        E::new(StatusCode::CONFLICT, msg)
    }
}

impl IntoResponse for E {
    fn into_response(self) -> Response {
        (
            self.0,
            Json(json!({"error": {"code": self.1, "message": self.2}})),
        )
            .into_response()
    }
}

impl From<anyhow::Error> for E {
    fn from(e: anyhow::Error) -> E {
        E::bad(format!("{e:#}"))
    }
}

impl From<ApiError> for E {
    fn from(e: ApiError) -> E {
        E::new(e.0, e.1)
    }
}

/// A JSON request body; anything else is a `bad_request` in the API's error format.
pub struct Body(Value);

impl<S: Send + Sync> axum::extract::FromRequest<S> for Body {
    type Rejection = E;

    async fn from_request(req: Request, state: &S) -> Result<Self, E> {
        match Json::<Value>::from_request(req, state).await {
            Ok(Json(v)) => Ok(Body(v)),
            Err(e) => Err(E::bad(format!("send a JSON body ({})", e.body_text()))),
        }
    }
}

fn ok(v: Value) -> R {
    Ok(Json(v).into_response())
}

fn created(v: Value) -> R {
    Ok((StatusCode::CREATED, Json(v)).into_response())
}

// ───────────────────────────── credentials ─────────────────────────────

#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct Scopes {
    pub read: bool,
    pub run: bool,
    pub admin: bool,
}

impl Scopes {
    fn parse(s: &str) -> Scopes {
        let has = |w| s.split_whitespace().any(|x| x == w);
        Scopes {
            read: has("read"),
            run: has("run"),
            admin: has("admin"),
        }
    }

    fn names(&self) -> Vec<&'static str> {
        let mut v = vec![];
        if self.read {
            v.push("read");
        }
        if self.run {
            v.push("run");
        }
        if self.admin {
            v.push("admin");
        }
        v
    }

    /// What a role allows at most.
    fn of_role(u: &User) -> Scopes {
        Scopes {
            read: true,
            run: u.can_run(),
            admin: u.is_admin(),
        }
    }

    fn and(self, o: Scopes) -> Scopes {
        Scopes {
            read: self.read && o.read,
            run: self.run && o.run,
            admin: self.admin && o.admin,
        }
    }
}

/// Who is calling: a member, with the scopes this credential has.
pub struct Caller {
    pub user: User,
    pub scopes: Scopes,
    /// "api_key", "terminal" or "browser".
    pub via: &'static str,
    pub key: Option<ApiKey>,
}

impl Caller {
    fn need(&self, scope: &str) -> Result<(), E> {
        let has = match scope {
            "read" => self.scopes.read,
            "run" => self.scopes.run,
            "admin" => self.scopes.admin,
            _ => false,
        };
        if has {
            return Ok(());
        }
        Err(E::forbidden(match (scope, self.via) {
            ("run", _) if !self.user.can_run() => {
                "viewers can read what is shared with them but can't run sessions".to_string()
            }
            ("admin", _) if !self.user.is_admin() => "only admins can do this".to_string(),
            _ => format!("this needs the '{scope}' scope, which this credential doesn't have"),
        }))
    }
}

fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|v| v.trim().to_string())
}

/// The caller. With an `Authorization` header only that header counts: a cookie that happens
/// to be present is ignored.
fn caller(st: &AppState, headers: &HeaderMap) -> Result<Caller, E> {
    let unauthorized = |m: &str| E::new(StatusCode::UNAUTHORIZED, m);
    if let Some(b) = bearer(headers) {
        let h = crypto::token_hash(&b);
        if b.starts_with("vk_") {
            let (user, key) = st
                .db
                .api_key_user(&h)
                .ok_or_else(|| unauthorized("unknown, expired or revoked API key"))?;
            st.touch();
            let scopes = Scopes::parse(&key.scopes).and(Scopes::of_role(&user));
            return Ok(Caller {
                user,
                scopes,
                via: "api_key",
                key: Some(key),
            });
        }
        if b.starts_with("vcli-") {
            let user = st.db.cli_token_user(&h).ok_or_else(|| {
                unauthorized("this terminal's sign-in has expired or was revoked")
            })?;
            st.touch();
            let scopes = Scopes {
                read: true,
                run: true,
                admin: false,
            }
            .and(Scopes::of_role(&user));
            return Ok(Caller {
                user,
                scopes,
                via: "terminal",
                key: None,
            });
        }
        return Err(unauthorized("unknown credential"));
    }
    let user = web::current(st, headers)
        .ok_or_else(|| unauthorized("send an API key (Authorization: Bearer vk_…) or sign in"))?;
    Ok(Caller {
        scopes: Scopes::of_role(&user),
        user,
        via: "browser",
        key: None,
    })
}

fn auth(st: &AppState, headers: &HeaderMap, scope: &str) -> Result<Caller, E> {
    let c = caller(st, headers)?;
    c.need(scope)?;
    Ok(c)
}

// ───────────────────────────── rate limits and idempotency ─────────────────────────────

/// Requests per minute per credential (a burst of this many, refilled steadily).
pub const RATE_PER_MINUTE: f64 = 120.0;

fn buckets() -> &'static Mutex<HashMap<String, (f64, f64)>> {
    static B: OnceLock<Mutex<HashMap<String, (f64, f64)>>> = OnceLock::new();
    B.get_or_init(Mutex::default)
}

fn now_f() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Takes one request from the credential's bucket: (allowed, remaining, seconds until full).
fn take(key: &str) -> (bool, u64, u64) {
    let mut m = buckets().lock().unwrap_or_else(|e| e.into_inner());
    let t = now_f();
    if m.len() > 100_000 {
        m.retain(|_, (_, last)| t - *last < 120.0);
    }
    let (tokens, last) = m.entry(key.to_string()).or_insert((RATE_PER_MINUTE, t));
    *tokens = (*tokens + (t - *last) * RATE_PER_MINUTE / 60.0).min(RATE_PER_MINUTE);
    *last = t;
    let allowed = *tokens >= 1.0;
    if allowed {
        *tokens -= 1.0;
    }
    let reset = ((RATE_PER_MINUTE - *tokens) * 60.0 / RATE_PER_MINUTE).ceil() as u64;
    (allowed, tokens.floor() as u64, reset)
}

/// The bucket a request counts against: its credential, else its address.
fn bucket_key(req: &Request) -> String {
    let h = req.headers();
    if let Some(b) = bearer(h) {
        return format!("cred:{}", crypto::token_hash(&b));
    }
    let cookie = h
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix("vmax_sid=").map(String::from));
    if let Some(c) = cookie {
        return format!("cred:{}", crypto::token_hash(&c));
    }
    let ip = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip().to_string())
        .unwrap_or_default();
    format!("ip:{ip}")
}

async fn rate_limit(req: Request, next: Next) -> Response {
    let (allowed, remaining, reset) = take(&bucket_key(&req));
    let mut resp = if allowed {
        next.run(req).await
    } else {
        let mut r = E::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests; slow down (see the RateLimit headers)",
        )
        .into_response();
        r.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(1u64));
        r
    };
    let h = resp.headers_mut();
    h.insert("ratelimit-limit", HeaderValue::from(RATE_PER_MINUTE as u64));
    h.insert("ratelimit-remaining", HeaderValue::from(remaining));
    h.insert("ratelimit-reset", HeaderValue::from(reset));
    resp
}

type Remembered = (f64, u16, Value);

fn remembered() -> &'static Mutex<HashMap<String, Remembered>> {
    static M: OnceLock<Mutex<HashMap<String, Remembered>>> = OnceLock::new();
    M.get_or_init(Mutex::default)
}

/// The key under which a request with an `Idempotency-Key` header is remembered (24 hours), per
/// member: the same key from two people are two requests.
fn idempotency(headers: &HeaderMap, c: &Caller) -> Result<Option<String>, E> {
    let Some(k) = headers.get("idempotency-key") else {
        return Ok(None);
    };
    let k = k
        .to_str()
        .ok()
        .filter(|k| !k.is_empty() && k.len() <= 200)
        .ok_or_else(|| E::bad("Idempotency-Key must be 1–200 visible characters"))?;
    Ok(Some(format!(
        "{}:{}:{}",
        c.user.org.id(),
        c.user.id,
        crypto::token_hash(k)
    )))
}

fn recall(key: &str) -> Option<Response> {
    let mut m = remembered().lock().unwrap_or_else(|e| e.into_inner());
    let t = now_f();
    m.retain(|_, (when, _, _)| t - *when < 86_400.0);
    m.get(key).map(|(_, status, body)| {
        let mut r = Json(body.clone()).into_response();
        *r.status_mut() = StatusCode::from_u16(*status).unwrap_or(StatusCode::OK);
        r.headers_mut()
            .insert("idempotent-replayed", HeaderValue::from_static("true"));
        r
    })
}

fn remember(key: &str, status: StatusCode, body: &Value) {
    remembered()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key.to_string(), (now_f(), status.as_u16(), body.clone()));
}

// ───────────────────────────── paging ─────────────────────────────

/// One page of `items`: `{"data": [...], "next_cursor": "…" or null}`. The cursor is opaque to
/// callers (today an offset into the list).
fn page(items: Vec<Value>, q: &HashMap<String, String>) -> Result<Value, E> {
    let limit = match q.get("limit") {
        None => 50,
        Some(l) => l
            .parse::<usize>()
            .ok()
            .filter(|l| (1..=100).contains(l))
            .ok_or_else(|| E::bad("limit must be 1–100"))?,
    };
    let start = match q.get("cursor").filter(|c| !c.is_empty()) {
        None => 0,
        Some(c) => base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(c)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.strip_prefix("o:").and_then(|n| n.parse::<usize>().ok()))
            .ok_or_else(|| E::bad("bad cursor"))?,
    };
    let total = items.len();
    let data: Vec<Value> = items.into_iter().skip(start).take(limit).collect();
    let next = (start + limit < total).then(|| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("o:{}", start + limit))
    });
    Ok(json!({"data": data, "next_cursor": next}))
}

// ───────────────────────────── meta ─────────────────────────────

async fn me(State(st): St, headers: HeaderMap) -> R {
    let c = auth(&st, &headers, "read")?;
    let u = &c.user;
    let org = st.db.org(&u.org)?;
    let mine = st.db.teams_of(&u.org, u.id)?;
    let teams: Vec<Value> = st
        .db
        .teams(&u.org)?
        .into_iter()
        .filter(|t| mine.contains(&t.id))
        .map(|t| json!({"id": t.id, "name": t.name}))
        .collect();
    ok(json!({
        "user": {"id": u.id, "username": u.username, "name": u.name, "role": u.role, "key_mode": u.key_mode},
        "organisation": {"id": org.id, "slug": org.slug, "name": org.name},
        "teams": teams,
        "scopes": c.scopes.names(),
        "credential": c.via,
        "api_key": c.key.as_ref().map(|k| json!({"id": k.id, "name": k.name, "expires": k.expires})),
    }))
}

async fn openapi() -> Response {
    Json(openapi_doc()).into_response()
}

/// The OpenAPI 3.1 description, generated from [`ROUTES`].
pub fn openapi_doc() -> Value {
    let mut paths = serde_json::Map::new();
    for r in ROUTES {
        let mut params: Vec<Value> = r
            .path
            .split('/')
            .filter_map(|s| s.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
            .map(|n| json!({"name": n, "in": "path", "required": true, "schema": {"type": "string"}}))
            .collect();
        for (n, t, d) in r.query {
            params.push(json!({"name": n, "in": "query", "required": false, "description": d, "schema": {"type": t}}));
        }
        if r.path.ends_with("/sessions") && r.method == "post" {
            params.push(json!({"name": "Idempotency-Key", "in": "header", "required": false,
                "description": "Repeat a start safely: the same key within 24 hours returns the first answer",
                "schema": {"type": "string"}}));
        }
        let mut op = json!({
            "summary": r.summary,
            "tags": [r.tag],
            "operationId": format!("{}{}", r.method, r.path.replace(['/', '{', '}', '.', '-'], "_")),
            "parameters": params,
            "responses": {
                "200": {"description": "OK", "content": {"application/json": {}}},
                "default": {"description": "An error", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Error"}}}},
            },
        });
        if r.path.ends_with("/events") {
            op["responses"]["200"] =
                json!({"description": "A stream of events", "content": {"text/event-stream": {}}});
        }
        if r.scope == "none" {
            op["security"] = json!([]);
        } else {
            op["x-scope"] = json!(r.scope);
            op["description"] = json!(format!("Needs the `{}` scope.", r.scope));
        }
        if !r.body.is_empty() {
            let props: serde_json::Map<String, Value> = r
                .body
                .iter()
                .map(|(n, t, d)| {
                    let schema = match *t {
                        "array" => json!({"type": "array", "description": d, "items": {}}),
                        _ => json!({"type": t, "description": d}),
                    };
                    (n.to_string(), schema)
                })
                .collect();
            op["requestBody"] = json!({"content": {"application/json": {"schema": {"type": "object", "properties": props}}}});
        }
        paths
            .entry(format!("/api/v1{}", r.path))
            .or_insert_with(|| json!({}))[r.method] = op;
    }
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "V-max Server API",
            "version": format!("1 (V-max {})", env!("CARGO_PKG_VERSION")),
            "description": "See docs/api.md. Lists are paged ({data, next_cursor}); errors are {error: {code, message}}.",
        },
        "servers": [{"url": "/"}],
        "security": [{"apiKey": []}],
        "components": {
            "securitySchemes": {"apiKey": {"type": "http", "scheme": "bearer", "description": "An API key (vk_…) or a terminal token"}},
            "schemas": {"Error": {"type": "object", "properties": {"error": {"type": "object", "properties": {
                "code": {"type": "string", "enum": ["bad_request", "unauthorized", "forbidden", "not_found", "conflict", "rate_limited", "unavailable", "internal"]},
                "message": {"type": "string"}}}}}},
        },
        "paths": paths,
    })
}

// ───────────────────────────── projects ─────────────────────────────

fn project_out(p: &Project, u: &User, modified: Option<i64>) -> Value {
    let mut v = web::project_json(p, modified);
    v["access"] = json!(if p.owner == u.id { "owner" } else { "shared" });
    v
}

async fn projects(State(st): St, headers: HeaderMap, Query(q): Q) -> R {
    let c = auth(&st, &headers, "read")?;
    let u = &c.user;
    if q.get("all").map(|v| v == "true").unwrap_or(false) {
        // Every project of the organisation, to manage sharing: names and owners only.
        c.need("admin")?;
        let items: Vec<Value> = st
            .db
            .projects(&u.org)?
            .iter()
            .map(|p| project_out(p, u, None))
            .collect();
        return ok(page(items, &q)?);
    }
    let folders: HashMap<String, i64> = web::workspace_folders(&st, u.id)
        .into_iter()
        .map(|(m, n)| (n, m))
        .collect();
    let all = st.db.projects(&u.org)?;
    for n in folders.keys() {
        if u.can_run() && !all.iter().any(|p| p.owner == u.id && &p.name == n) {
            st.db.ensure_project(&u.org, u.id, n)?;
        }
    }
    let all = st.db.projects(&u.org)?;
    let teams = st.db.teams_of(&u.org, u.id)?;
    let mut mine: Vec<&Project> = all.iter().filter(|p| p.owner == u.id).collect();
    mine.sort_by_key(|p| std::cmp::Reverse(folders.get(&p.name).copied().unwrap_or(p.created)));
    let items: Vec<Value> = mine
        .into_iter()
        .map(|p| project_out(p, u, folders.get(&p.name).copied()))
        .chain(
            all.iter()
                .filter(|p| p.owner != u.id && p.readable_by(u, &teams))
                .map(|p| project_out(p, u, None)),
        )
        .collect();
    ok(page(items, &q)?)
}

async fn create_project(State(st): St, headers: HeaderMap, Body(b): Body) -> R {
    let c = auth(&st, &headers, "run")?;
    let u = &c.user;
    let name = b["name"].as_str().unwrap_or("").trim().to_string();
    if name.is_empty() || !super::runner::valid_project(&name) {
        return Err(E::bad(
            "project names use letters, digits and . _ - (no spaces)",
        ));
    }
    let d = super::runner::user_dirs(&st.data, u.id).work.join(&name);
    if d.exists()
        || st
            .db
            .projects(&u.org)?
            .iter()
            .any(|p| p.owner == u.id && p.name == name)
    {
        return Err(E::conflict("you already have a project with that name"));
    }
    std::fs::create_dir_all(&d).map_err(|e| E::bad(e.to_string()))?;
    st.runners.backend().adopt(&d);
    let p = st.db.ensure_project(&u.org, u.id, &name)?;
    st.db
        .log(&u.org, &u.username, "project-created", &name, c.via);
    created(project_out(&p, u, None))
}

async fn project_get(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> R {
    let c = auth(&st, &headers, "read")?;
    let p = web::readable_project(&st, &c.user, &id, false)?;
    let mut v = project_out(&p, &c.user, None);
    v["can_manage"] = json!(p.manageable_by(&c.user));
    ok(v)
}

/// A project the caller may change: their own (run scope), or as an admin (admin scope).
fn manageable(st: &AppState, c: &Caller, id: &str) -> Result<Project, E> {
    let p = web::readable_project(st, &c.user, id, c.scopes.admin)?;
    if p.owner == c.user.id {
        c.need("run")?;
    } else if c.user.is_admin() {
        c.need("admin")?;
    } else {
        return Err(E::forbidden(
            "only the project's owner or an admin can change it",
        ));
    }
    Ok(p)
}

async fn project_patch(
    State(st): St,
    headers: HeaderMap,
    Path(id): Path<String>,
    Body(b): Body,
) -> R {
    let c = auth(&st, &headers, "read")?;
    let p = manageable(&st, &c, &id)?;
    let patch = ProjectPatch::parse(&b)?;
    if let Some(Some(t)) = &patch.team_id {
        if !c.scopes.admin && !st.db.teams_of(&c.user.org, c.user.id)?.contains(t) {
            return Err(E::bad("you can only share with a team you are in"));
        }
    }
    if !st.db.update_project(&c.user.org, &p.id, &patch)? {
        return Err(E::not_found("project"));
    }
    st.db.log(
        &c.user.org,
        &c.user.username,
        "project-updated",
        &p.name,
        &b.to_string(),
    );
    let p = st
        .db
        .project(&c.user.org, &p.id)?
        .ok_or_else(|| E::not_found("project"))?;
    ok(project_out(&p, &c.user, None))
}

async fn project_delete(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> R {
    let c = auth(&st, &headers, "read")?;
    let p = manageable(&st, &c, &id)?;
    if !st.db.delete_project(&c.user.org, &p.id)? {
        return Err(E::not_found("project"));
    }
    st.db.log(
        &c.user.org,
        &c.user.username,
        "project-removed",
        &p.name,
        &p.owner_name,
    );
    ok(json!({"deleted": true}))
}

/// The caller's own project (only the owner works in its folder).
fn own_project(st: &AppState, c: &Caller, id: &str) -> Result<Project, E> {
    let p = web::readable_project(st, &c.user, id, false)?;
    if p.owner != c.user.id {
        return Err(E::forbidden("only the project's owner works in its folder"));
    }
    Ok(p)
}

async fn project_files(
    State(st): St,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Q,
) -> R {
    let c = auth(&st, &headers, "read")?;
    let p = own_project(&st, &c, &id)?;
    let root = super::runner::user_dirs(&st.data, c.user.id)
        .work
        .join(&p.name);
    if super::runner::is_link(&root) {
        return Err(E::bad("that project folder is a link"));
    }
    let query = q.get("q").cloned().unwrap_or_default().to_lowercase();
    ok(json!({"data": web::search_files(root, query).await}))
}

// ───────────────────────────── sessions ─────────────────────────────

const RPC_WAIT: Duration = Duration::from_secs(60);

fn policy(st: &AppState, u: &User) -> Policy {
    let rs = st.runtime_settings(&u.org);
    Policy {
        allowed_modes: rs.allowed_modes,
        allowed_models: rs.allowed_models,
    }
}

async fn runner_of(st: &Arc<AppState>, c: &Caller) -> Result<Arc<Runner>, E> {
    c.need("run")?;
    st.runner_for(&c.user)
        .await
        .map_err(|e| E::new(StatusCode::SERVICE_UNAVAILABLE, format!("{e:#}")))
}

async fn rpc(
    st: &Arc<AppState>,
    c: &Caller,
    r: &Arc<Runner>,
    method: &str,
    params: Value,
) -> Result<Value, E> {
    let mut client = Client::attach(r.clone());
    client
        .call(method, params, &*st.db, &policy(st, &c.user), RPC_WAIT)
        .await
        .map_err(|e| {
            let m = format!("{e:#}");
            if m.contains("not allowed") || m.contains("bad ") {
                E::bad(m)
            } else {
                E::conflict(m)
            }
        })
}

/// Where a session of the caller's is: running in their sandbox, or saved.
struct SessionRef {
    project: String,
    live: bool,
}

fn own_session(st: &AppState, c: &Caller, sid: &str) -> Result<SessionRef, E> {
    if let Some(r) = st.runners.get(c.user.id) {
        if r.org == c.user.org {
            if let Some((_, p)) = r.live_sessions().into_iter().find(|(s, _)| s == sid) {
                return Ok(SessionRef {
                    project: p,
                    live: true,
                });
            }
        }
    }
    match st.db.conversation_project(&c.user.org, c.user.id, sid) {
        Some(project) => Ok(SessionRef {
            project,
            live: false,
        }),
        None => Err(E::not_found("session")),
    }
}

/// The caller's sandbox with the session running in it (resumed if it was saved).
async fn running(st: &Arc<AppState>, c: &Caller, sid: &str) -> Result<Arc<Runner>, E> {
    let s = own_session(st, c, sid)?;
    let r = runner_of(st, c).await?;
    if !s.live && !r.live_sessions().iter().any(|(x, _)| x == sid) {
        rpc(
            st,
            c,
            &r,
            "session/create",
            json!({"project": s.project, "resume": sid}),
        )
        .await?;
    }
    Ok(r)
}

async fn start_session(
    State(st): St,
    headers: HeaderMap,
    Path(id): Path<String>,
    Body(b): Body,
) -> R {
    let c = auth(&st, &headers, "run")?;
    let idem = idempotency(&headers, &c)?;
    if let Some(k) = &idem {
        if let Some(r) = recall(k) {
            return Ok(r);
        }
    }
    let p = own_project(&st, &c, &id)?;
    let dir = super::runner::user_dirs(&st.data, c.user.id)
        .work
        .join(&p.name);
    if super::runner::is_link(&dir) {
        return Err(E::bad("that project folder is a link"));
    }
    if !dir.exists() {
        std::fs::create_dir_all(&dir).map_err(|e| E::bad(e.to_string()))?;
        st.runners.backend().adopt(&dir);
    }
    let r = runner_of(&st, &c).await?;
    let mut params = json!({"project": p.name});
    if let Some(m) = b["model"].as_str() {
        params["model"] = json!(m);
    }
    if let Some(m) = b["permission_mode"].as_str() {
        params["permissionMode"] = json!(m);
    }
    let res = rpc(&st, &c, &r, "session/create", params).await?;
    let sid = res["sessionId"].as_str().unwrap_or("").to_string();
    let prompt = b["prompt"].as_str().unwrap_or("").trim().to_string();
    if !prompt.is_empty() {
        rpc(
            &st,
            &c,
            &r,
            "session/send",
            json!({"sessionId": sid, "text": prompt}),
        )
        .await?;
    }
    let out = json!({
        "id": sid, "project_id": p.id, "model": res["model"], "permission_mode": res["permissionMode"],
        "prompt_sent": !prompt.is_empty(), "warnings": res["warnings"],
    });
    if let Some(k) = &idem {
        remember(k, StatusCode::CREATED, &out);
    }
    created(out)
}

async fn sessions(
    State(st): St,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> R {
    let c = auth(&st, &headers, "read")?;
    let u = &c.user;
    let live: Vec<String> = st
        .runners
        .get(u.id)
        .filter(|r| r.org == u.org)
        .map(|r| r.live_sessions().into_iter().map(|(s, _)| s).collect())
        .unwrap_or_default();
    let items: Vec<Value> = match q.get("project_id") {
        Some(pid) => {
            let p = web::readable_project(&st, u, pid, false)?;
            st.db
                .project_conversations(&u.org, &p.id)?
                .into_iter()
                .map(|mut v| {
                    v["project_id"] = json!(p.id);
                    v["live"] = json!(p.owner == u.id && live.iter().any(|s| v["id"] == json!(s)));
                    v
                })
                .collect()
        }
        None => st
            .db
            .conversations(&u.org, u.id)?
            .into_iter()
            .map(|mut v| {
                v["user"] = json!(u.username);
                v["live"] = json!(live.iter().any(|s| v["id"] == json!(s)));
                v
            })
            .collect(),
    };
    ok(page(items, &q)?)
}

async fn session_get(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> R {
    let c = auth(&st, &headers, "read")?;
    let s = own_session(&st, &c, &id)?;
    let title = st
        .db
        .conversations(&c.user.org, c.user.id)?
        .into_iter()
        .find(|v| v["id"] == json!(id))
        .map(|v| v["title"].clone())
        .unwrap_or(Value::Null);
    let mut out = json!({"id": id, "project": s.project, "title": title, "live": s.live});
    if c.scopes.run {
        let r = running(&st, &c, &id).await?;
        let h = rpc(&st, &c, &r, "session/history", json!({"sessionId": id})).await?;
        let status = rpc(&st, &c, &r, "session/status", json!({"sessionId": id}))
            .await
            .unwrap_or(Value::Null);
        out["live"] = json!(true);
        out["messages"] = h["messages"].clone();
        out["status"] = status;
    }
    ok(out)
}

async fn session_rename(
    State(st): St,
    headers: HeaderMap,
    Path(id): Path<String>,
    Body(b): Body,
) -> R {
    let c = auth(&st, &headers, "run")?;
    let t = b["title"]
        .as_str()
        .ok_or_else(|| E::bad("title must be text"))?;
    if !st.db.rename_conversation(&c.user.org, c.user.id, &id, t)? {
        return Err(E::not_found("session"));
    }
    ok(json!({"id": id, "title": t.trim()}))
}

async fn session_forget(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> R {
    let c = auth(&st, &headers, "run")?;
    if !st.db.forget_conversation(&c.user.org, c.user.id, &id)? {
        return Err(E::not_found("session"));
    }
    ok(json!({"deleted": true}))
}

async fn session_message(
    State(st): St,
    headers: HeaderMap,
    Path(id): Path<String>,
    Body(b): Body,
) -> R {
    let c = auth(&st, &headers, "run")?;
    let text = b["text"].as_str().unwrap_or("");
    if text.trim().is_empty() {
        return Err(E::bad("text is empty"));
    }
    let r = running(&st, &c, &id).await?;
    rpc(
        &st,
        &c,
        &r,
        "session/send",
        json!({"sessionId": id, "text": text}),
    )
    .await?;
    Ok((StatusCode::ACCEPTED, Json(json!({"accepted": true}))).into_response())
}

async fn session_interrupt(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> R {
    let c = auth(&st, &headers, "run")?;
    let s = own_session(&st, &c, &id)?;
    if !s.live {
        return Err(E::conflict("the session isn't running"));
    }
    let r = runner_of(&st, &c).await?;
    let res = rpc(&st, &c, &r, "session/interrupt", json!({"sessionId": id})).await?;
    ok(json!({"interrupted": res["interrupted"]}))
}

async fn session_answer(
    State(st): St,
    headers: HeaderMap,
    Path((id, request)): Path<(String, String)>,
    Body(b): Body,
) -> R {
    let c = auth(&st, &headers, "run")?;
    own_session(&st, &c, &id)?;
    let r = runner_of(&st, &c).await?;
    let n = r
        .pending_request(&request)
        .filter(|n| n["params"]["sessionId"] == json!(id))
        .ok_or_else(|| E::not_found("request"))?;
    let (method, params) = answer_for(&n, &request, &b)?;
    rpc(&st, &c, &r, method, params).await?;
    ok(json!({"answered": true}))
}

/// The answer to an approval, plan or confirmation request, from an API body.
fn answer_for(n: &Value, request: &str, b: &Value) -> Result<(&'static str, Value), E> {
    Ok(match n["method"].as_str().unwrap_or("") {
        "approval/request" => {
            let d = b["decision"].as_str().unwrap_or("");
            if !matches!(d, "once" | "always" | "deny") {
                return Err(E::bad("decision must be once, always or deny"));
            }
            let mut p = json!({"requestId": request, "decision": d});
            if let Some(f) = b["feedback"].as_str() {
                p["feedback"] = json!(f);
            }
            ("approval/respond", p)
        }
        "plan/request" => {
            let m = &b["mode"];
            if !(m.is_null() || matches!(m.as_str(), Some("accept-edits") | Some("default"))) {
                return Err(E::bad("mode must be accept-edits, default or null"));
            }
            ("plan/respond", json!({"requestId": request, "mode": m}))
        }
        "confirm/request" => {
            let y = b["yes"]
                .as_bool()
                .ok_or_else(|| E::bad("yes must be true or false"))?;
            ("confirm/respond", json!({"requestId": request, "yes": y}))
        }
        _ => return Err(E::not_found("request")),
    })
}

async fn session_events(
    State(st): St,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, E> {
    let c = auth(&st, &headers, "read")?;
    let s = own_session(&st, &c, &id)?;
    let r = st
        .runners
        .get(c.user.id)
        .filter(|r| r.org == c.user.org && s.live)
        .ok_or_else(|| E::conflict("the session isn't running; send it a message to resume it"))?;
    let client = Client::attach(r);
    let sid = id.clone();
    let stream = futures::stream::unfold(client, move |mut client| {
        let sid = sid.clone();
        async move {
            loop {
                let m = client.next_message().await?;
                let method = m["method"].as_str().unwrap_or("").to_string();
                if method.is_empty() || method == "server/hello" {
                    continue;
                }
                let p = &m["params"];
                let ours = p["sessionId"] == json!(sid)
                    || method == "server/answered"
                    || method == "server/runnerStopped";
                if !ours {
                    continue;
                }
                let ev = Event::default().event(method.clone()).data(p.to_string());
                if method == "server/runnerStopped" {
                    // Send it, then end.
                    return Some((Ok::<_, std::convert::Infallible>(ev), client));
                }
                return Some((Ok(ev), client));
            }
        }
    });
    Ok(Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response())
}

// ───────────────────────────── tasks ─────────────────────────────

/// Most tasks one member may have queued or running at once.
const MAX_ACTIVE_TASKS: usize = 50;

/// A task in a project the caller may read.
fn readable_task(st: &AppState, c: &Caller, id: &str) -> Result<Task, E> {
    task_for(st, c, id, false)
}

/// A task in a project the caller may read, or (`as_admin`, with the admin scope) any task of
/// the organisation.
fn task_for(st: &AppState, c: &Caller, id: &str, as_admin: bool) -> Result<Task, E> {
    if !super::db::valid_id(id) {
        return Err(E::not_found("task"));
    }
    let t = st
        .db
        .task(&c.user.org, id)?
        .ok_or_else(|| E::not_found("task"))?;
    let admin = as_admin && c.user.is_admin() && c.scopes.admin;
    web::readable_project(st, &c.user, &t.project_id, admin).map_err(|_| E::not_found("task"))?;
    Ok(t)
}

/// A task the caller made (the run scope is needed to change it).
fn own_task(st: &AppState, c: &Caller, id: &str) -> Result<Task, E> {
    let t = readable_task(st, c, id)?;
    if t.user_id != c.user.id {
        return Err(E::forbidden(
            "only the person who made the task can do that",
        ));
    }
    c.need("run")?;
    Ok(t)
}

fn task_out(st: &AppState, t: &Task, c: &Caller) -> Value {
    let mut v = tasks::task_json(st, t);
    v["can_manage"] = json!(t.user_id == c.user.id && c.scopes.run);
    v
}

async fn create_task(
    State(st): St,
    headers: HeaderMap,
    Path(id): Path<String>,
    Body(b): Body,
) -> R {
    let c = auth(&st, &headers, "run")?;
    if !c.user.can_run() {
        return Err(E::forbidden("viewers can't run tasks"));
    }
    let idem = idempotency(&headers, &c)?;
    if let Some(k) = &idem {
        if let Some(r) = recall(k) {
            return Ok(r);
        }
    }
    let p = own_project(&st, &c, &id)?;
    let dir = super::runner::user_dirs(&st.data, c.user.id)
        .work
        .join(&p.name);
    if super::runner::is_link(&dir) || !dir.is_dir() {
        return Err(E::conflict("the project's folder doesn't exist yet"));
    }
    let prompt = b["prompt"].as_str().unwrap_or("").trim().to_string();
    if prompt.is_empty() {
        return Err(E::bad("prompt is empty"));
    }
    if prompt.len() > 100_000 {
        return Err(E::bad("prompt is too long (at most 100,000 characters)"));
    }
    let title = match b["title"].as_str().map(str::trim) {
        Some(t) if !t.is_empty() => super::db::title_from(t),
        _ => super::db::title_from(&prompt),
    };
    let pol = policy(&st, &c.user);
    let model = match b["model"].as_str().map(str::trim).filter(|m| !m.is_empty()) {
        Some(m) => {
            let (prov, model) = vmax_core::config::Settings::provider_and_model(m);
            if !super::gateway::model_allowed(&pol.allowed_models, &prov, &model) {
                return Err(E::bad(format!(
                    "the model {m} is not allowed on this server"
                )));
            }
            Some(m.to_string())
        }
        None => None,
    };
    let allowed = |m: &str| pol.allowed_modes.iter().any(|a| a == m);
    let mode = match b["permission_mode"].as_str() {
        Some(m) if allowed(m) => m.to_string(),
        Some(m) => {
            return Err(E::bad(format!(
                "the permission mode '{m}' is not allowed on this server"
            )))
        }
        None if allowed("accept-edits") => "accept-edits".into(),
        None => pol
            .allowed_modes
            .first()
            .cloned()
            .unwrap_or_else(|| "default".into()),
    };
    let active = st
        .db
        .tasks(&c.user.org)?
        .iter()
        .filter(|t| t.user_id == c.user.id && t.active())
        .count();
    if active >= MAX_ACTIVE_TASKS {
        return Err(E::conflict(format!(
            "you have {active} tasks queued or running; wait for some to finish"
        )));
    }
    let id = super::db::new_id();
    let t = Task {
        branch: tasks::branch_for(&id),
        id,
        project_id: p.id.clone(),
        project: p.name.clone(),
        user_id: c.user.id,
        username: c.user.username.clone(),
        title,
        prompt,
        model,
        mode,
        status: "queued".into(),
        created: super::db::now(),
        ..Default::default()
    };
    st.db.create_task(&c.user.org, &t)?;
    st.db.log(
        &c.user.org,
        &c.user.username,
        "task-created",
        &t.title,
        &t.id,
    );
    st.tasks.wake();
    let out = task_out(&st, &t, &c);
    if let Some(k) = &idem {
        remember(k, StatusCode::CREATED, &out);
    }
    created(out)
}

async fn list_tasks(State(st): St, headers: HeaderMap, Query(q): Q) -> R {
    let c = auth(&st, &headers, "read")?;
    let u = &c.user;
    if let Some(s) = q.get("status") {
        if !super::db::TASK_STATUSES.contains(&s.as_str()) {
            return Err(E::bad(
                "status must be queued, running, needs_input, done, failed or stopped",
            ));
        }
    }
    let teams = st.db.teams_of(&u.org, u.id)?;
    let readable: HashMap<String, bool> = st
        .db
        .projects(&u.org)?
        .into_iter()
        .map(|p| {
            let r = p.owner == u.id || p.readable_by(u, &teams);
            (p.id, r)
        })
        .collect();
    let items: Vec<Value> = st
        .db
        .tasks(&u.org)?
        .iter()
        .filter(|t| readable.get(&t.project_id).copied().unwrap_or(false))
        .filter(|t| {
            q.get("project_id")
                .map(|p| p == &t.project_id)
                .unwrap_or(true)
        })
        .filter(|t| q.get("status").map(|s| s == &t.status).unwrap_or(true))
        .map(|t| task_out(&st, t, &c))
        .collect();
    ok(page(items, &q)?)
}

async fn task_get(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> R {
    let c = auth(&st, &headers, "read")?;
    let t = readable_task(&st, &c, &id)?;
    ok(task_out(&st, &t, &c))
}

async fn task_log(State(st): St, headers: HeaderMap, Path(id): Path<String>, Query(q): Q) -> R {
    let c = auth(&st, &headers, "read")?;
    let t = readable_task(&st, &c, &id)?;
    let after: u64 = match q.get("after") {
        None => 0,
        Some(a) => a.parse().map_err(|_| E::bad("after must be a number"))?,
    };
    let data = tasks::read_log(&st.data, &t.id, after, 500);
    let last = data.last().and_then(|v| v["n"].as_u64()).unwrap_or(after);
    ok(json!({"data": data, "after": last, "running": t.active()}))
}

async fn task_events(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> R {
    let c = auth(&st, &headers, "read")?;
    let t = readable_task(&st, &c, &id)?;
    let first = Event::default()
        .event("task/status")
        .data(task_out(&st, &t, &c).to_string());
    let org = c.user.org.clone();
    /// Where a follower is: the first event to send, waiting for a queued task to start,
    /// following a running one, or done.
    enum Follow {
        First(Event),
        Waiting,
        Following(tokio::sync::broadcast::Receiver<(String, Value)>),
        Done,
    }
    let stream = futures::stream::unfold(Follow::First(first), move |state| {
        let st = st.clone();
        let (org, id) = (org.clone(), t.id.clone());
        async move {
            let mut state = state;
            loop {
                match state {
                    Follow::First(ev) => {
                        return Some((Ok::<_, std::convert::Infallible>(ev), Follow::Waiting))
                    }
                    Follow::Done => return None,
                    Follow::Waiting => {
                        if let Some(l) = st.tasks.live(&id) {
                            state = Follow::Following(l.events.subscribe());
                            continue;
                        }
                        // Not running: still queued (wait), or over (end).
                        match st.db.task(&org, &id).ok().flatten() {
                            Some(t) if t.active() => {
                                tokio::time::sleep(Duration::from_millis(400)).await;
                            }
                            _ => {
                                let ev = Event::default().event("task/end").data("{}");
                                return Some((Ok(ev), Follow::Done));
                            }
                        }
                    }
                    Follow::Following(mut rx) => match rx.recv().await {
                        Ok((name, data)) => {
                            let end = name == "task/end";
                            let ev = Event::default().event(name).data(data.to_string());
                            let next = if end {
                                Follow::Done
                            } else {
                                Follow::Following(rx)
                            };
                            return Some((Ok(ev), next));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            state = Follow::Following(rx);
                        }
                        Err(_) => state = Follow::Waiting,
                    },
                }
            }
        }
    });
    Ok(Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response())
}

/// The member a task runs as (Git steps run in their sandbox).
fn task_owner(st: &AppState, c: &Caller, t: &Task) -> Result<User, E> {
    st.db
        .user(&c.user.org, t.user_id)?
        .ok_or_else(|| E::conflict("the task's author is no longer a member"))
}

async fn task_diff(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> R {
    let c = auth(&st, &headers, "read")?;
    let t = readable_task(&st, &c, &id)?;
    let Some(base) = t.base.clone() else {
        return Err(E::conflict("the task hasn't started yet"));
    };
    let owner = task_owner(&st, &c, &t)?;
    let v = tasks::git_step(
        &st,
        &owner,
        &[
            "diff",
            "--project",
            &t.project,
            "--branch",
            &t.branch,
            "--base",
            &base,
        ],
    )
    .await
    .map_err(|e| E::conflict(format!("{e:#}")))?;
    ok(json!({"diff": v["diff"], "truncated": v["truncated"], "base": base, "branch": t.branch}))
}

async fn task_message(
    State(st): St,
    headers: HeaderMap,
    Path(id): Path<String>,
    Body(b): Body,
) -> R {
    let c = auth(&st, &headers, "run")?;
    let mut t = own_task(&st, &c, &id)?;
    let text = b["text"].as_str().unwrap_or("").trim().to_string();
    if text.is_empty() {
        return Err(E::bad("text is empty"));
    }
    if text.len() > 100_000 {
        return Err(E::bad("text is too long"));
    }
    if t.active() {
        return Err(E::conflict(
            "the task is still queued or running; answer its requests or wait for it to finish",
        ));
    }
    t.next_message = Some(text);
    t.status = "queued".into();
    t.error = None;
    if !st.db.save_task(&c.user.org, &t)? {
        return Err(E::not_found("task"));
    }
    st.tasks.wake();
    Ok((StatusCode::ACCEPTED, Json(task_out(&st, &t, &c))).into_response())
}

async fn task_answer(
    State(st): St,
    headers: HeaderMap,
    Path((id, request)): Path<(String, String)>,
    Body(b): Body,
) -> R {
    let c = auth(&st, &headers, "run")?;
    let t = own_task(&st, &c, &id)?;
    let r = st
        .runners
        .task(&t.id)
        .ok_or_else(|| E::not_found("request"))?;
    let n = r
        .pending_request(&request)
        .ok_or_else(|| E::not_found("request"))?;
    let (method, params) = answer_for(&n, &request, &b)?;
    rpc(&st, &c, &r, method, params).await?;
    ok(json!({"answered": true}))
}

async fn task_cancel(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> R {
    let c = auth(&st, &headers, "run")?;
    let mut t = task_for(&st, &c, &id, true)?;
    // Its author, or an admin with the admin scope (a task gone astray).
    if t.user_id != c.user.id {
        if !c.user.is_admin() {
            return Err(E::forbidden(
                "only the person who made the task can do that",
            ));
        }
        c.need("admin")?;
    }
    if t.status == "queued" && st.tasks.live(&t.id).is_none() {
        t.status = "stopped".into();
        t.error = Some("stopped before it started".into());
        t.next_message = None;
        t.finished = Some(super::db::now());
        st.db.save_task(&c.user.org, &t)?;
    } else if !st.tasks.cancel(&t.id) {
        return Err(E::conflict("the task isn't running"));
    }
    st.db
        .log(&c.user.org, &c.user.username, "task-stop", &t.title, &t.id);
    ok(json!({"stopping": true, "id": t.id}))
}

async fn task_delete(State(st): St, headers: HeaderMap, Path(id): Path<String>, Query(q): Q) -> R {
    let c = auth(&st, &headers, "run")?;
    let t = own_task(&st, &c, &id)?;
    if t.active() || st.tasks.live(&t.id).is_some() {
        return Err(E::conflict("stop the task first"));
    }
    let delete_branch = q.get("delete_branch").map(|v| v == "true").unwrap_or(false);
    let mut branch_deleted = false;
    if t.base.is_some() {
        let mut args = vec![
            "remove",
            "--project",
            &t.project,
            "--id",
            &t.id,
            "--branch",
            &t.branch,
        ];
        if delete_branch {
            args.push("--delete-branch");
        }
        let v = tasks::git_step(&st, &c.user, &args)
            .await
            .map_err(|e| E::conflict(format!("removing the task's copy failed: {e:#}")))?;
        branch_deleted = v["branch_deleted"].as_bool().unwrap_or(false);
    }
    st.db.delete_task(&c.user.org, &t.id)?;
    tasks::remove_files(&st.data, &t.id);
    st.db.log(
        &c.user.org,
        &c.user.username,
        "task-removed",
        &t.title,
        &t.id,
    );
    ok(json!({"deleted": true, "branch_deleted": branch_deleted}))
}

// ───────────────────────────── usage ─────────────────────────────

async fn usage(State(st): St, headers: HeaderMap, Query(q): Q) -> R {
    let c = auth(&st, &headers, "read")?;
    let u = &c.user;
    let days: i64 = match q.get("days") {
        None => 30,
        Some(d) => d
            .parse()
            .ok()
            .filter(|d| (1..=366).contains(d))
            .ok_or_else(|| E::bad("days must be 1–366"))?,
    };
    let since = super::db::now() - days * 86_400;
    let rs = st.runtime_settings(&u.org);
    let limit = if u.key_mode == "own" {
        None
    } else {
        u.budget_usd.or(rs.default_budget_usd)
    };
    let mut out = json!({
        "since": since,
        "me": {
            "key_mode": u.key_mode, "limit_usd": limit,
            "spent_this_month_usd": st.db.org_spend(&u.org, u.id, super::db::month_start()),
            "by_day": st.db.spend_by_day(&u.org, since, Some(u.id))?,
        },
    });
    if c.scopes.admin {
        out["organisation"] = json!({
            "by_user": st.db.spend_by_user(&u.org, since)?,
            "by_model": st.db.spend_by_model(&u.org, since)?,
            "by_day": st.db.spend_by_day(&u.org, since, None)?,
        });
    }
    ok(out)
}

// ───────────────────────────── API keys ─────────────────────────────

fn key_out(k: &ApiKey) -> Value {
    json!({"id": k.id, "name": k.name, "prefix": k.prefix, "scopes": k.scopes.split_whitespace().collect::<Vec<_>>(),
           "user_id": k.user_id, "user": k.username, "created": k.created, "expires": k.expires, "last_used": k.last_used})
}

async fn api_keys(State(st): St, headers: HeaderMap, Query(q): Q) -> R {
    let c = auth(&st, &headers, "read")?;
    let all = q.get("all").map(|v| v == "true").unwrap_or(false);
    if all {
        c.need("admin")?;
    }
    let keys = st.db.api_keys(&c.user.org, (!all).then_some(c.user.id))?;
    ok(json!({"data": keys.iter().map(key_out).collect::<Vec<_>>(), "next_cursor": null}))
}

async fn create_api_key(State(st): St, headers: HeaderMap, Body(b): Body) -> R {
    let c = auth(&st, &headers, "read")?;
    // A key can't make more keys: a leaked key must not be able to outlive its revocation.
    if c.via != "browser" {
        return Err(E::forbidden(
            "API keys are made in the browser, while signed in",
        ));
    }
    let name: String = b["name"]
        .as_str()
        .unwrap_or("")
        .trim()
        .chars()
        .take(80)
        .collect();
    if name.is_empty() {
        return Err(E::bad("give the key a name (what it is for)"));
    }
    let wanted: Vec<String> = serde_json::from_value(b["scopes"].clone())
        .map_err(|_| E::bad("scopes must be a list of read, run, admin"))?;
    if wanted.is_empty()
        || wanted
            .iter()
            .any(|s| !matches!(s.as_str(), "read" | "run" | "admin"))
    {
        return Err(E::bad("scopes must be a list of read, run, admin"));
    }
    let asked = Scopes::parse(&wanted.join(" "));
    let allowed = Scopes::of_role(&c.user);
    if asked.and(allowed) != asked {
        return Err(E::forbidden("your role doesn't allow one of those scopes"));
    }
    let mut asked = asked;
    asked.read = true;
    let expires = match &b["expires_days"] {
        Value::Null => None,
        v => Some(
            v.as_i64()
                .filter(|d| (1..=3650).contains(d))
                .ok_or_else(|| E::bad("expires_days must be 1–3650"))?
                * 86_400
                + super::db::now(),
        ),
    };
    let secret = format!("vk_{}", crypto::token());
    let prefix: String = secret.chars().take(11).collect();
    let id = st.db.create_api_key(
        &c.user.org,
        c.user.id,
        &name,
        &prefix,
        &crypto::token_hash(&secret),
        &asked.names().join(" "),
        expires,
    )?;
    st.db.log(
        &c.user.org,
        &c.user.username,
        "api-key-created",
        &name,
        &format!("{prefix}… {}", asked.names().join(" ")),
    );
    created(json!({
        "id": id, "key": secret, "prefix": prefix, "name": name, "scopes": asked.names(), "expires": expires,
        "note": "Copy the key now: it is shown only once.",
    }))
}

async fn drop_api_key(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> R {
    let c = auth(&st, &headers, "read")?;
    let only = (!c.scopes.admin).then_some(c.user.id);
    if !st.db.drop_api_key(&c.user.org, &id, only)? {
        return Err(E::not_found("API key"));
    }
    st.db
        .log(&c.user.org, &c.user.username, "api-key-revoked", &id, c.via);
    ok(json!({"deleted": true}))
}

// ───────────────────────────── administration ─────────────────────────────

async fn members(State(st): St, headers: HeaderMap, Query(q): Q) -> R {
    let c = auth(&st, &headers, "admin")?;
    let items: Vec<Value> = st
        .db
        .users(&c.user.org)?
        .iter()
        .map(|u| {
            json!({"id": u.id, "username": u.username, "name": u.name, "role": u.role, "active": u.active,
                   "key_mode": u.key_mode, "budget_usd": u.budget_usd, "created": u.created, "last_login": u.last_login})
        })
        .collect();
    ok(page(items, &q)?)
}

async fn member_patch(
    State(st): St,
    headers: HeaderMap,
    Path(id): Path<String>,
    Body(b): Body,
) -> R {
    let c = auth(&st, &headers, "admin")?;
    let id: i64 = id.parse().map_err(|_| E::not_found("account"))?;
    web::update_member(&st, &c.user, id, &b)?;
    let u = st
        .db
        .user(&c.user.org, id)?
        .ok_or_else(|| E::not_found("account"))?;
    ok(
        json!({"id": u.id, "username": u.username, "role": u.role, "active": u.active,
              "key_mode": u.key_mode, "budget_usd": u.budget_usd, "name": u.name}),
    )
}

async fn invites(State(st): St, headers: HeaderMap) -> R {
    let c = auth(&st, &headers, "admin")?;
    ok(json!({"data": st.db.invites(&c.user.org)?, "next_cursor": null}))
}

async fn invite(State(st): St, headers: HeaderMap, Body(b): Body) -> R {
    let c = auth(&st, &headers, "admin")?;
    created(web::invite_member(&st, &c.user, &b)?)
}

async fn revoke_invite(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> R {
    let c = auth(&st, &headers, "admin")?;
    if !st.db.revoke_invite(&c.user.org, &id)? {
        return Err(E::not_found("invite"));
    }
    st.db
        .log(&c.user.org, &c.user.username, "invite-revoked", &id, "");
    ok(json!({"deleted": true}))
}

async fn teams(State(st): St, headers: HeaderMap, Query(q): Q) -> R {
    let c = auth(&st, &headers, "admin")?;
    let items: Vec<Value> = st
        .db
        .teams(&c.user.org)?
        .iter()
        .map(|t| serde_json::to_value(t).unwrap_or(Value::Null))
        .collect();
    ok(page(items, &q)?)
}

async fn create_team(State(st): St, headers: HeaderMap, Body(b): Body) -> R {
    let c = auth(&st, &headers, "admin")?;
    let name = b["name"].as_str().unwrap_or("");
    let id = st.db.create_team(&c.user.org, name)?;
    st.db.log(
        &c.user.org,
        &c.user.username,
        "team-created",
        name.trim(),
        "",
    );
    created(json!({"id": id, "name": name.trim(), "members": []}))
}

fn team_of(st: &AppState, c: &Caller, id: &str) -> Result<super::db::Team, E> {
    st.db
        .teams(&c.user.org)?
        .into_iter()
        .find(|t| t.id == id)
        .ok_or_else(|| E::not_found("team"))
}

async fn team_patch(State(st): St, headers: HeaderMap, Path(id): Path<String>, Body(b): Body) -> R {
    let c = auth(&st, &headers, "admin")?;
    let t = team_of(&st, &c, &id)?;
    if let Some(n) = b.get("name") {
        let n = n.as_str().ok_or_else(|| E::bad("name must be text"))?;
        st.db.rename_team(&c.user.org, &t.id, n)?;
    }
    if let Some(m) = b.get("members") {
        let members: Vec<i64> = serde_json::from_value(m.clone())
            .map_err(|_| E::bad("members must be a list of member ids"))?;
        if !st.db.set_team_members(&c.user.org, &t.id, &members)? {
            return Err(E::not_found("team"));
        }
    }
    st.db.log(
        &c.user.org,
        &c.user.username,
        "team-updated",
        &t.name,
        &b.to_string(),
    );
    ok(serde_json::to_value(team_of(&st, &c, &id)?).unwrap_or(Value::Null))
}

async fn team_delete(State(st): St, headers: HeaderMap, Path(id): Path<String>) -> R {
    let c = auth(&st, &headers, "admin")?;
    let t = team_of(&st, &c, &id)?;
    if !st.db.delete_team(&c.user.org, &t.id)? {
        return Err(E::not_found("team"));
    }
    st.db
        .log(&c.user.org, &c.user.username, "team-deleted", &t.name, "");
    ok(json!({"deleted": true}))
}

async fn provider_keys(State(st): St, headers: HeaderMap) -> R {
    let c = auth(&st, &headers, "admin")?;
    let hints = st.db.key_hints(&c.user.org, 0)?;
    let data: Vec<Value> = st
        .cfg
        .providers
        .iter()
        .map(|(n, p)| {
            json!({"provider": n, "kind": p.kind, "key_required": vmax_core::providers::key_required(n, p),
                   "hint": hints.iter().find(|k| k["provider"] == n.as_str()).map(|k| k["hint"].clone())})
        })
        .collect();
    ok(json!({"data": data, "next_cursor": null}))
}

async fn provider_key_put(
    State(st): St,
    headers: HeaderMap,
    Path(provider): Path<String>,
    Body(b): Body,
) -> R {
    let c = auth(&st, &headers, "admin")?;
    if !st.cfg.providers.contains_key(&provider) {
        return Err(E::not_found("provider"));
    }
    let v = web::set_org_key(&st, &c.user, &provider, &b)?;
    ok(json!({"provider": provider, "hint": v["hint"]}))
}

async fn provider_key_delete(State(st): St, headers: HeaderMap, Path(provider): Path<String>) -> R {
    let c = auth(&st, &headers, "admin")?;
    if !st.db.drop_key(&c.user.org, 0, &provider)? {
        return Err(E::not_found("key"));
    }
    st.db.log(
        &c.user.org,
        &c.user.username,
        "org-key-removed",
        &provider,
        "",
    );
    ok(json!({"deleted": true}))
}

fn policy_out(st: &AppState, c: &Caller) -> Result<Value, E> {
    let mut v = serde_json::to_value(st.runtime_settings(&c.user.org)).unwrap_or(json!({}));
    v["org_name"] = json!(st.db.org(&c.user.org)?.name);
    let l = st.org_limits(&c.user.org);
    // Set by the server operator; read-only here.
    v["limits"] = json!({"sandboxes": l.sandboxes, "budget_usd": l.budget_usd, "tasks": l.tasks});
    Ok(v)
}

async fn policy_get(State(st): St, headers: HeaderMap) -> R {
    let c = auth(&st, &headers, "admin")?;
    ok(policy_out(&st, &c)?)
}

async fn policy_put(State(st): St, headers: HeaderMap, Body(b): Body) -> R {
    let c = auth(&st, &headers, "admin")?;
    if !b.is_object() {
        return Err(E::bad("send a JSON object"));
    }
    web::apply_settings(&st, &c.user, &b)?;
    ok(policy_out(&st, &c)?)
}

async fn audit_log(State(st): St, headers: HeaderMap, Query(q): Q) -> R {
    let c = auth(&st, &headers, "admin")?;
    let limit: i64 = match q.get("limit") {
        None => 200,
        Some(l) => l
            .parse()
            .ok()
            .filter(|l| (1..=1000).contains(l))
            .ok_or_else(|| E::bad("limit must be 1–1000"))?,
    };
    ok(json!({"data": st.db.admin_log(&c.user.org, limit)?, "next_cursor": null}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_and_cursors() {
        let items: Vec<Value> = (0..5).map(|i| json!(i)).collect();
        let q = |l: &str, c: Option<&str>| {
            let mut m = HashMap::new();
            m.insert("limit".to_string(), l.to_string());
            if let Some(c) = c {
                m.insert("cursor".to_string(), c.to_string());
            }
            m
        };
        let p1 = page(items.clone(), &q("2", None)).unwrap();
        assert_eq!(p1["data"], json!([0, 1]));
        let c = p1["next_cursor"].as_str().unwrap().to_string();
        let p2 = page(items.clone(), &q("2", Some(&c))).unwrap();
        assert_eq!(p2["data"], json!([2, 3]));
        let c = p2["next_cursor"].as_str().unwrap().to_string();
        let p3 = page(items.clone(), &q("2", Some(&c))).unwrap();
        assert_eq!(
            (p3["data"].clone(), p3["next_cursor"].clone()),
            (json!([4]), Value::Null)
        );
        assert_eq!(
            page(items.clone(), &q("5", None)).unwrap()["next_cursor"],
            Value::Null
        );
        assert!(page(items.clone(), &q("0", None)).is_err());
        assert!(page(items, &q("2", Some("not-a-cursor"))).is_err());
    }

    #[test]
    fn scopes_never_exceed_the_role() {
        let s = Scopes::parse("read run admin");
        let viewer = Scopes {
            read: true,
            run: false,
            admin: false,
        };
        assert_eq!(s.and(viewer).names(), vec!["read"]);
        assert_eq!(Scopes::parse("run nonsense").names(), vec!["run"]);
    }

    #[test]
    fn rate_limit_buckets() {
        let k = format!("test:{}", super::super::db::new_id());
        for _ in 0..(RATE_PER_MINUTE as usize) {
            assert!(take(&k).0);
        }
        let (allowed, remaining, reset) = take(&k);
        assert!(!allowed && remaining == 0 && reset > 0);
    }

    #[test]
    fn openapi_lists_every_route() {
        let d = openapi_doc();
        assert_eq!(d["openapi"], "3.1.0");
        for r in ROUTES {
            let p = &d["paths"][format!("/api/v1{}", r.path)][r.method];
            assert!(p.is_object(), "{} {}", r.method, r.path);
        }
        assert_eq!(
            d["paths"]["/api/v1/openapi.json"]["get"]["security"],
            json!([])
        );
        assert!(
            d["paths"]["/api/v1/projects/{id}/sessions"]["post"]["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["name"] == "Idempotency-Key")
        );
    }
}
