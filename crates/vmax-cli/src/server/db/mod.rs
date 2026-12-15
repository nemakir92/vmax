//! V-max Server storage: one interface, [`Store`], over SQLite (the default) and Postgres.
//!
//! Every row that belongs to an organisation carries its `org_id`, and every method that reads or
//! writes such rows takes an [`OrgScope`]. An `OrgScope` can only be made inside this module, from
//! a checked membership, browser session, terminal token or invite, so code elsewhere cannot query
//! an organisation it has not been let into. On Postgres, row-level security checks `org_id` a
//! second time.
//!
//! Accounts (`users`) are people, not seats: one account can belong to several organisations, and
//! its role, key mode, budget and whether it is active live on the membership.
//!
//! Nothing here is readable by the agent: the data folder is never mounted into a sandbox, and the
//! database URL is never passed to one.

pub mod postgres;
pub mod sqlite;

use anyhow::{anyhow, bail, Result};
use serde::Serialize;
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;

/// The storage behind the server.
pub type Db = dyn Store;

/// Proof that the caller was let into one organisation. Only this module can make one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OrgScope(String);

impl OrgScope {
    pub fn id(&self) -> &str {
        &self.0
    }

    /// Only for ids that came out of the database (a membership, session, token or invite row).
    fn checked(id: String) -> OrgScope {
        OrgScope(id)
    }
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Start of the current calendar month (UTC), as a unix time.
pub fn month_start() -> i64 {
    use chrono::{Datelike, TimeZone};
    let n = chrono::Utc::now();
    chrono::Utc
        .with_ymd_and_hms(n.year(), n.month(), 1, 0, 0, 0)
        .single()
        .map(|t| t.timestamp())
        .unwrap_or(0)
}

/// A new identifier: a UUIDv7 string (unique across installs, sortable by time).
pub fn new_id() -> String {
    uuid::Uuid::now_v7().to_string()
}

/// True for the ids `new_id` makes (and nothing that could break out of a quoted SQL string).
pub fn valid_id(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok() && id.len() == 36
}

pub fn valid_username(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= 64
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
        && !u.starts_with(['.', '-'])
}

/// A person as a member of one organisation.
#[derive(Debug, Clone, Serialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub name: String,
    /// "owner", "admin" or "member".
    pub role: String,
    pub active: bool,
    pub key_mode: String,
    pub budget_usd: Option<f64>,
    pub created: i64,
    pub last_login: Option<i64>,
    #[serde(skip)]
    pub org: OrgScope,
}

impl User {
    /// Owners and admins manage the organisation.
    pub fn is_admin(&self) -> bool {
        matches!(self.role.as_str(), "owner" | "admin")
    }

    pub fn is_owner(&self) -> bool {
        self.role == "owner"
    }
}

/// An account, independent of any organisation: what signing in needs.
#[derive(Debug, Clone)]
pub struct Account {
    pub id: i64,
    pub pw_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Org {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub created: i64,
}

/// A valid invite or password-reset link.
#[derive(Debug, Clone)]
pub struct Invite {
    /// "invite" (new account) or "reset" (set a new password).
    pub kind: String,
    pub username: String,
    pub role: String,
    /// The account, for a reset.
    pub user_id: Option<i64>,
    pub org: OrgScope,
}

/// A change to a member, checked before it reaches the database.
#[derive(Debug, Default)]
pub struct MemberPatch {
    pub name: Option<String>,
    pub role: Option<String>,
    pub active: Option<bool>,
    pub key_mode: Option<String>,
    /// Some(None) clears the budget.
    pub budget_usd: Option<Option<f64>>,
}

impl MemberPatch {
    pub fn parse(patch: &Value) -> Result<MemberPatch> {
        let mut p = MemberPatch {
            name: patch["name"].as_str().map(|n| n.trim().to_string()),
            active: patch["active"].as_bool(),
            ..Default::default()
        };
        if let Some(r) = patch["role"].as_str() {
            if !matches!(r, "admin" | "member") {
                bail!("role must be admin or member");
            }
            p.role = Some(r.to_string());
        }
        if let Some(k) = patch["key_mode"].as_str() {
            if !matches!(k, "org" | "own") {
                bail!("key_mode must be org or own");
            }
            p.key_mode = Some(k.to_string());
        }
        if let Some(b) = patch.get("budget_usd") {
            p.budget_usd = Some(if b.is_null() {
                None
            } else {
                Some(
                    b.as_f64()
                        .filter(|x| *x >= 0.0 && x.is_finite())
                        .ok_or_else(|| anyhow!("budget must be a number ≥ 0 or empty"))?,
                )
            });
        }
        Ok(p)
    }
}

/// One model call, for the ledger.
pub struct Call<'a> {
    pub user: i64,
    pub provider: &'a str,
    pub model: &'a str,
    pub key_mode: &'a str,
    pub status: u16,
    pub ms: u64,
    pub usage: &'a vmax_core::types::Usage,
    pub cost: f64,
}

/// A conversation title from its first message: whitespace folded, at most 80 characters.
pub fn title_from(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(80)
        .collect()
}

/// The server's storage. Methods that touch an organisation's rows take its [`OrgScope`]; the
/// others work on accounts or on credentials that are checked before a scope is handed out.
pub trait Store: Send + Sync {
    /// "sqlite" or "postgres".
    fn kind(&self) -> &'static str;

    // ── organisations ──

    /// The organisation this server was set up with (the oldest). For the server operator's own
    /// commands and for single sign-on, which is configured per server in the selfhost profile.
    fn home_org(&self) -> Result<OrgScope>;
    /// A new organisation. Nothing in the product calls this yet: creating organisations arrives
    /// with organisation administration (K2) and sign-up (Phase 7).
    #[allow(dead_code)]
    fn create_org(&self, name: &str, slug: &str) -> Result<OrgScope>;
    fn org(&self, s: &OrgScope) -> Result<Org>;
    fn rename_org(&self, s: &OrgScope, name: &str) -> Result<()>;
    /// An organisation setting (what was global before organisations: policy, models, budgets).
    fn setting(&self, s: &OrgScope, key: &str) -> Option<Value>;
    fn set_setting(&self, s: &OrgScope, key: &str, v: &Value) -> Result<()>;

    // ── accounts and members ──

    /// Accounts on the whole server.
    fn user_count(&self) -> Result<i64>;
    fn account_by_name(&self, username: &str) -> Result<Option<Account>>;
    /// A new account that joins the organisation. Fails if the username is taken.
    fn create_user(
        &self,
        s: &OrgScope,
        username: &str,
        name: &str,
        role: &str,
        pw_hash: &str,
        key_mode: &str,
    ) -> Result<i64>;
    /// Adds an existing account to the organisation (no-op if it is already a member).
    #[allow(dead_code)]
    fn add_member(&self, s: &OrgScope, user: i64, role: &str, key_mode: &str) -> Result<()>;
    fn user(&self, s: &OrgScope, id: i64) -> Result<Option<User>>;
    fn member_by_name(&self, s: &OrgScope, username: &str) -> Result<Option<User>>;
    fn users(&self, s: &OrgScope) -> Result<Vec<User>>;
    /// Active owners and admins.
    fn active_admins(&self, s: &OrgScope) -> Result<i64>;
    /// The organisation an account signs in to: its oldest active membership.
    fn sign_in_member(&self, user: i64) -> Result<Option<User>>;
    fn update_user(&self, s: &OrgScope, id: i64, patch: &MemberPatch) -> Result<()>;
    fn touch_login(&self, id: i64);
    /// A new password signs the account out everywhere.
    fn set_password(&self, id: i64, pw_hash: &str) -> Result<()>;
    /// The single-sign-on subject an account is bound to, if any.
    fn sso_sub(&self, id: i64) -> Option<String>;
    fn bind_sso(&self, id: i64, sub: &str) -> Result<()>;
    /// Forget sign-in bindings (one account, or all), so the next single sign-on binds afresh.
    fn clear_sso(&self, id: Option<i64>) -> Result<usize>;

    // ── browser sessions ──

    fn add_web_session(
        &self,
        s: &OrgScope,
        token_hash: &str,
        user: i64,
        ttl: i64,
        ip: &str,
    ) -> Result<()>;
    /// The active member a browser session belongs to.
    fn web_session_user(&self, token_hash: &str) -> Result<Option<User>>;
    fn drop_web_session(&self, token_hash: &str);

    // ── invites and password resets ──

    #[allow(clippy::too_many_arguments)]
    fn add_invite(
        &self,
        s: &OrgScope,
        token_hash: &str,
        kind: &str,
        username: &str,
        role: &str,
        user_id: Option<i64>,
        by: i64,
        ttl: i64,
    ) -> Result<()>;
    fn invite(&self, token_hash: &str) -> Result<Option<Invite>>;
    fn drop_invite(&self, token_hash: &str);
    fn invites(&self, s: &OrgScope) -> Result<Vec<Value>>;
    fn revoke_invite(&self, s: &OrgScope, id_prefix: &str) -> Result<bool>;

    // ── terminal tokens (`vmax login --server`) ──

    fn add_cli_token(
        &self,
        s: &OrgScope,
        token_hash: &str,
        user: i64,
        name: &str,
        ttl: i64,
    ) -> Result<()>;
    /// The active member a terminal token belongs to (and marks it used).
    fn cli_token_user(&self, token_hash: &str) -> Option<User>;
    fn cli_tokens(&self, s: &OrgScope, user: i64) -> Result<Vec<Value>>;
    fn drop_cli_token(&self, s: &OrgScope, user: i64, id: i64) -> Result<bool>;
    fn drop_cli_token_by_hash(&self, token_hash: &str) -> bool;

    // ── provider keys (encrypted by the caller); owner 0 = the organisation ──

    fn put_key(
        &self,
        s: &OrgScope,
        owner: i64,
        provider: &str,
        nonce: &[u8],
        ct: &[u8],
        hint: &str,
    ) -> Result<()>;
    #[allow(clippy::type_complexity)]
    fn key(&self, s: &OrgScope, owner: i64, provider: &str) -> Result<Option<(Vec<u8>, Vec<u8>)>>;
    fn drop_key(&self, s: &OrgScope, owner: i64, provider: &str) -> Result<bool>;
    /// [{provider, hint, updated}] for one owner. Never the key itself.
    fn key_hints(&self, s: &OrgScope, owner: i64) -> Result<Vec<Value>>;

    // ── ledger ──

    fn add_call(&self, s: &OrgScope, c: &Call<'_>);
    /// Spend on the organisation's keys since `since` (calls on a person's own key don't count).
    fn org_spend(&self, s: &OrgScope, user: i64, since: i64) -> f64;
    fn spend_by_user(&self, s: &OrgScope, since: i64) -> Result<Vec<Value>>;
    fn spend_by_model(&self, s: &OrgScope, since: i64) -> Result<Vec<Value>>;
    fn spend_by_day(&self, s: &OrgScope, since: i64, user: Option<i64>) -> Result<Vec<Value>>;

    // ── conversations ──

    fn upsert_conversation(&self, s: &OrgScope, user: i64, id: &str, project: &str);
    /// Set the title from the first message, if there is none yet.
    fn title_conversation(&self, s: &OrgScope, user: i64, id: &str, text: &str);
    fn rename_conversation(&self, s: &OrgScope, user: i64, id: &str, title: &str) -> Result<bool>;
    fn forget_conversation(&self, s: &OrgScope, user: i64, id: &str) -> Result<bool>;
    fn conversations(&self, s: &OrgScope, user: i64) -> Result<Vec<Value>>;
    fn conversation_project(&self, s: &OrgScope, user: i64, id: &str) -> Option<String>;

    // ── audit log ──

    fn log(&self, s: &OrgScope, actor: &str, action: &str, target: &str, detail: &str);
    fn admin_log(&self, s: &OrgScope, limit: i64) -> Result<Vec<Value>>;

    /// A consistent copy of the whole database (safe while the server runs).
    fn backup_to(&self, path: &Path) -> Result<()>;
}

/// Where the database is: `VMAX_SERVER_DATABASE_URL`, else `database` in server.json, else SQLite
/// in the data folder.
pub fn database_url(configured: Option<&str>) -> Option<String> {
    std::env::var("VMAX_SERVER_DATABASE_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| configured.map(String::from))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty() && v != "sqlite")
}

/// Opens (and migrates) the server's database.
pub fn open(data: &Path, url: Option<&str>) -> Result<Arc<Db>> {
    match url {
        None => Ok(Arc::new(sqlite::Sqlite::open(&data.join("vmax.db"))?)),
        Some(u) if u.starts_with("postgres://") || u.starts_with("postgresql://") => {
            Ok(Arc::new(postgres::Postgres::open(u)?))
        }
        Some(_) => bail!("database must be \"sqlite\" or a postgres:// URL"),
    }
}

/// The URL with any password replaced, for messages.
pub fn redact_url(url: &str) -> String {
    match (url.find("://"), url.rfind('@')) {
        (Some(s), Some(at)) if at > s => {
            let creds = &url[s + 3..at];
            match creds.split_once(':') {
                Some((u, _)) => format!("{}{u}:***{}", &url[..s + 3], &url[at..]),
                None => url.to_string(),
            }
        }
        _ => url.to_string(),
    }
}

#[cfg(test)]
pub(crate) mod tests;
