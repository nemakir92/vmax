//! The SQLite store: one file (WAL) in the data folder. The default, and what every V-max Server
//! before Project K used.
//!
//! Migrations are numbered and tracked in `PRAGMA user_version`. A database made before
//! organisations existed (user_version 0 with a `users` table) is copied to `vmax.db.pre-k` and
//! then moved into one organisation in a single transaction.

use super::{
    new_id, now, team_name, title_from, valid_username, Account, ApiKey, Call, Invite, MemberPatch,
    Org, OrgScope, Project, ProjectPatch, SealedKey, Store, Task, Team, User,
};
use anyhow::{anyhow, bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The schema version this build writes.
pub const SCHEMA_VERSION: i64 = 4;

pub(crate) const V1: &str = r#"
CREATE TABLE IF NOT EXISTS organisations (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  settings TEXT NOT NULL DEFAULT '{}',
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL DEFAULT '',
  pw_hash TEXT,
  sso_sub TEXT,
  created INTEGER NOT NULL,
  last_login INTEGER
);
CREATE TABLE IF NOT EXISTS memberships (
  org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'member',
  key_mode TEXT NOT NULL DEFAULT 'org',
  budget_usd REAL,
  active INTEGER NOT NULL DEFAULT 1,
  created INTEGER NOT NULL,
  PRIMARY KEY (org_id, user_id)
);
CREATE INDEX IF NOT EXISTS memberships_user ON memberships(user_id);
CREATE TABLE IF NOT EXISTS web_sessions (
  token_hash TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  ip TEXT
);
CREATE TABLE IF NOT EXISTS invites (
  token_hash TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,              -- 'invite' (new account) or 'reset' (set a new password)
  username TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member',
  user_id INTEGER,
  created_by INTEGER,
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS keys (
  org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  owner INTEGER NOT NULL,          -- 0 = the organisation's key, otherwise a user id
  provider TEXT NOT NULL,
  nonce BLOB NOT NULL,
  ct BLOB NOT NULL,
  hint TEXT NOT NULL,
  updated INTEGER NOT NULL,
  PRIMARY KEY (org_id, owner, provider)
);
CREATE TABLE IF NOT EXISTS ledger (
  id INTEGER PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  ts INTEGER NOT NULL,
  user_id INTEGER NOT NULL,
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  key_mode TEXT NOT NULL,
  status INTEGER NOT NULL,
  ms INTEGER NOT NULL,
  input_tokens INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0,
  cache_read_tokens INTEGER NOT NULL DEFAULT 0,
  cache_write_tokens INTEGER NOT NULL DEFAULT 0,
  cost_usd REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ledger_org_user_ts ON ledger(org_id, user_id, ts);
CREATE INDEX IF NOT EXISTS ledger_org_ts ON ledger(org_id, ts);
CREATE TABLE IF NOT EXISTS conversations (
  org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  id TEXT NOT NULL,
  user_id INTEGER NOT NULL,
  project TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL,
  updated INTEGER NOT NULL,
  PRIMARY KEY (org_id, user_id, id)
);
CREATE TABLE IF NOT EXISTS cli_tokens (
  id INTEGER PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  last_used INTEGER
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_log (
  id INTEGER PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  ts INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS admin_log_org ON admin_log(org_id, id);
"#;

/// Projects, teams and per-organisation data keys (K2).
const V2: &str = r#"
ALTER TABLE organisations ADD COLUMN dek_nonce BLOB;
ALTER TABLE organisations ADD COLUMN dek_ct BLOB;
ALTER TABLE keys ADD COLUMN wrap INTEGER NOT NULL DEFAULT 0;
ALTER TABLE conversations ADD COLUMN project_id TEXT;
CREATE INDEX IF NOT EXISTS conversations_project ON conversations(org_id, project_id);
CREATE TABLE IF NOT EXISTS teams (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  created INTEGER NOT NULL,
  UNIQUE (org_id, name)
);
CREATE TABLE IF NOT EXISTS team_members (
  org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  team_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY (team_id, user_id)
);
CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  visibility TEXT NOT NULL DEFAULT 'private',
  team_id TEXT REFERENCES teams(id) ON DELETE SET NULL,
  repo_url TEXT NOT NULL DEFAULT '',
  default_branch TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL,
  UNIQUE (org_id, owner_id, name)
);
"#;

/// API keys (K3).
const V3: &str = r#"
CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL DEFAULT '',
  prefix TEXT NOT NULL,
  hash TEXT NOT NULL UNIQUE,
  scopes TEXT NOT NULL,
  created INTEGER NOT NULL,
  expires INTEGER,
  last_used INTEGER
);
CREATE INDEX IF NOT EXISTS api_keys_org ON api_keys(org_id, user_id);
"#;

/// Background tasks (K5).
const V4: &str = r#"
CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organisations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  prompt TEXT NOT NULL,
  model TEXT,
  mode TEXT NOT NULL,
  status TEXT NOT NULL,
  branch TEXT NOT NULL,
  base TEXT,
  head TEXT,
  session_id TEXT,
  next_message TEXT,
  result TEXT,
  error TEXT,
  changes TEXT,
  cost_usd REAL NOT NULL DEFAULT 0,
  created INTEGER NOT NULL,
  started INTEGER,
  finished INTEGER
);
CREATE INDEX IF NOT EXISTS tasks_org ON tasks(org_id, created);
CREATE INDEX IF NOT EXISTS tasks_status ON tasks(status, created);
"#;

/// Tables that existed before organisations.
const LEGACY_TABLES: [&str; 8] = [
    "users",
    "web_sessions",
    "invites",
    "keys",
    "ledger",
    "conversations",
    "cli_tokens",
    "admin_log",
];

/// How each legacy table's rows move into the new schema (?1 = the organisation).
const LEGACY_COPY: [(&str, &str); 7] = [
    (
        "web_sessions",
        "INSERT INTO web_sessions(token_hash, org_id, user_id, created, expires, ip) \
         SELECT token_hash, ?1, user_id, created, expires, ip FROM legacy_web_sessions \
         WHERE user_id IN (SELECT id FROM users)",
    ),
    (
        "invites",
        "INSERT INTO invites(token_hash, org_id, kind, username, role, user_id, created_by, created, expires) \
         SELECT token_hash, ?1, kind, username, role, user_id, created_by, created, expires FROM legacy_invites",
    ),
    (
        "keys",
        "INSERT INTO keys(org_id, owner, provider, nonce, ct, hint, updated) \
         SELECT ?1, owner, provider, nonce, ct, hint, updated FROM legacy_keys",
    ),
    (
        "ledger",
        "INSERT INTO ledger(id, org_id, ts, user_id, provider, model, key_mode, status, ms, input_tokens, \
         output_tokens, cache_read_tokens, cache_write_tokens, cost_usd) \
         SELECT id, ?1, ts, user_id, provider, model, key_mode, status, ms, input_tokens, output_tokens, \
         cache_read_tokens, cache_write_tokens, cost_usd FROM legacy_ledger",
    ),
    (
        "conversations",
        "INSERT INTO conversations(org_id, id, user_id, project, title, created, updated) \
         SELECT ?1, id, user_id, project, title, created, updated FROM legacy_conversations",
    ),
    (
        "cli_tokens",
        "INSERT INTO cli_tokens(id, org_id, token_hash, user_id, name, created, expires, last_used) \
         SELECT id, ?1, token_hash, user_id, name, created, expires, last_used FROM legacy_cli_tokens \
         WHERE user_id IN (SELECT id FROM users)",
    ),
    (
        "admin_log",
        "INSERT INTO admin_log(id, org_id, ts, actor, action, target, detail) \
         SELECT id, ?1, ts, actor, action, target, detail FROM legacy_admin_log",
    ),
];

const MEMBER: &str = "SELECT u.id, u.username, u.name, m.role, m.active, m.key_mode, m.budget_usd, \
                      u.created, u.last_login, m.org_id FROM memberships m JOIN users u ON u.id = m.user_id";

fn member_from(r: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
    Ok(User {
        id: r.get(0)?,
        username: r.get(1)?,
        name: r.get(2)?,
        role: r.get(3)?,
        active: r.get::<_, i64>(4)? != 0,
        key_mode: r.get(5)?,
        budget_usd: r.get(6)?,
        created: r.get(7)?,
        last_login: r.get(8)?,
        org: OrgScope::checked(r.get(9)?),
    })
}

const PROJECT: &str = "SELECT p.id, p.name, p.owner_id, u.username, p.visibility, p.team_id, \
                       p.repo_url, p.default_branch, p.created FROM projects p JOIN users u ON u.id = p.owner_id";

fn project_from(r: &rusqlite::Row<'_>) -> rusqlite::Result<Project> {
    Ok(Project {
        id: r.get(0)?,
        name: r.get(1)?,
        owner: r.get(2)?,
        owner_name: r.get(3)?,
        visibility: r.get(4)?,
        team_id: r.get(5)?,
        repo_url: r.get(6)?,
        default_branch: r.get(7)?,
        created: r.get(8)?,
    })
}

const API_KEY: &str = "SELECT k.id, k.user_id, u.username, k.name, k.prefix, k.scopes, k.created, \
                       k.expires, k.last_used FROM api_keys k JOIN users u ON u.id = k.user_id";

fn api_key_from(r: &rusqlite::Row<'_>) -> rusqlite::Result<ApiKey> {
    Ok(ApiKey {
        id: r.get(0)?,
        user_id: r.get(1)?,
        username: r.get(2)?,
        name: r.get(3)?,
        prefix: r.get(4)?,
        scopes: r.get(5)?,
        created: r.get(6)?,
        expires: r.get(7)?,
        last_used: r.get(8)?,
    })
}

const TASK: &str = "SELECT t.id, t.project_id, p.name, t.user_id, u.username, t.title, t.prompt, t.model, \
                    t.mode, t.status, t.branch, t.base, t.head, t.session_id, t.next_message, t.result, \
                    t.error, t.changes, t.cost_usd, t.created, t.started, t.finished \
                    FROM tasks t JOIN projects p ON p.id = t.project_id JOIN users u ON u.id = t.user_id";

fn task_from(r: &rusqlite::Row<'_>) -> rusqlite::Result<Task> {
    Ok(Task {
        id: r.get(0)?,
        project_id: r.get(1)?,
        project: r.get(2)?,
        user_id: r.get(3)?,
        username: r.get(4)?,
        title: r.get(5)?,
        prompt: r.get(6)?,
        model: r.get(7)?,
        mode: r.get(8)?,
        status: r.get(9)?,
        branch: r.get(10)?,
        base: r.get(11)?,
        head: r.get(12)?,
        session_id: r.get(13)?,
        next_message: r.get(14)?,
        result: r.get(15)?,
        error: r.get(16)?,
        changes: r.get(17)?,
        cost_usd: r.get(18)?,
        created: r.get(19)?,
        started: r.get(20)?,
        finished: r.get(21)?,
    })
}

pub struct Sqlite(Mutex<Connection>);

/// Where the copy taken before the move to organisations goes.
pub fn pre_k_path(db: &Path) -> PathBuf {
    let mut s = db.as_os_str().to_owned();
    s.push(".pre-k");
    PathBuf::from(s)
}

fn table_exists(c: &Connection, name: &str) -> Result<bool> {
    Ok(c.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
        [name],
        |r| r.get::<_, i64>(0),
    )? > 0)
}

fn has_column(c: &Connection, table: &str, col: &str) -> Result<bool> {
    let mut st = c.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols = st
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(cols.iter().any(|c| c == col))
}

fn ensure_home_org(c: &Connection) -> Result<()> {
    let n: i64 = c.query_row("SELECT COUNT(*) FROM organisations", [], |r| r.get(0))?;
    if n == 0 {
        c.execute(
            "INSERT INTO organisations(id, slug, name, created) VALUES(?1, 'default', 'My organisation', ?2)",
            params![new_id(), now()],
        )?;
    }
    Ok(())
}

/// Moves a database from before organisations into one organisation. Runs in one transaction:
/// either everything moves or nothing changes.
fn upgrade_legacy(c: &mut Connection, path: &Path) -> Result<()> {
    // A fresh copy every time: after a rollback and a second upgrade, the first copy is stale.
    let mut backup = pre_k_path(path);
    if backup.exists() {
        let stamp = chrono::Utc::now().format("%Y%m%d%H%M%S");
        backup = PathBuf::from(format!("{}-{stamp}", backup.display()));
    }
    c.execute("VACUUM INTO ?1", [backup.to_string_lossy().to_string()])
        .with_context(|| format!("copying the database to {}", backup.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600));
    }
    eprintln!(
        "vmax server: moving the database into an organisation (a copy from before is at {})",
        backup.display()
    );
    if !has_column(c, "users", "sso_sub")? {
        c.execute("ALTER TABLE users ADD COLUMN sso_sub TEXT", [])?;
    }
    c.execute_batch("PRAGMA foreign_keys=OFF;")?;
    let r = (|| -> Result<()> {
        let tx = c.transaction()?;
        let mut existed = vec![];
        for t in LEGACY_TABLES {
            if table_exists(&tx, t)? {
                tx.execute_batch(&format!("ALTER TABLE {t} RENAME TO legacy_{t};"))?;
                existed.push(t);
            }
        }
        // The old ledger index moved with its table; free the name.
        tx.execute_batch("DROP INDEX IF EXISTS ledger_user_ts;")?;
        tx.execute_batch(V1)?;
        // Settings that were global become the organisation's.
        let mut settings = Map::new();
        {
            let mut st = tx.prepare("SELECT key, value FROM settings")?;
            let rows =
                st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (k, v) = row?;
                settings.insert(k, serde_json::from_str(&v).unwrap_or(Value::String(v)));
            }
        }
        let org = new_id();
        tx.execute(
            "INSERT INTO organisations(id, slug, name, settings, created) VALUES(?1, 'default', 'My organisation', ?2, ?3)",
            params![org, Value::Object(settings).to_string(), now()],
        )?;
        tx.execute("DELETE FROM settings", [])?;
        // The oldest admin (an active one if there is one) becomes the owner.
        let owner: Option<i64> = tx
            .query_row(
                "SELECT id FROM legacy_users WHERE role='admin' ORDER BY active DESC, created, id LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        tx.execute(
            "INSERT INTO users(id, username, name, pw_hash, sso_sub, created, last_login) \
             SELECT id, username, name, pw_hash, sso_sub, created, last_login FROM legacy_users",
            [],
        )?;
        tx.execute(
            "INSERT INTO memberships(org_id, user_id, role, key_mode, budget_usd, active, created) \
             SELECT ?1, id, CASE WHEN id = ?2 THEN 'owner' WHEN role = 'admin' THEN 'admin' ELSE 'member' END, \
                    key_mode, budget_usd, active, created FROM legacy_users",
            params![org, owner.unwrap_or(-1)],
        )?;
        for (t, sql) in LEGACY_COPY {
            if existed.contains(&t) {
                tx.execute(sql, [&org])?;
            }
        }
        for t in existed {
            tx.execute_batch(&format!("DROP TABLE legacy_{t};"))?;
        }
        let bad: i64 = tx.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| {
            r.get(0)
        })?;
        if bad > 0 {
            bail!("{bad} rows point at missing accounts or organisations");
        }
        tx.execute_batch("PRAGMA user_version=1;")?;
        tx.commit()?;
        Ok(())
    })();
    c.execute_batch("PRAGMA foreign_keys=ON;")?;
    r.with_context(|| {
        format!(
            "moving the database into an organisation failed and nothing was changed; \
             a copy from before is at {}",
            backup.display()
        )
    })
}

impl Sqlite {
    pub fn open(path: &Path) -> Result<Sqlite> {
        let mut c = Connection::open(path)?;
        c.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;",
        )?;
        let version: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            bail!(
                "{} was written by a newer V-max (schema {version}); install that version or newer",
                path.display()
            );
        }
        let mut version = version;
        if version == 0 && table_exists(&c, "users")? {
            upgrade_legacy(&mut c, path)?;
            version = 1;
        }
        // Numbered steps, each in its own transaction.
        for (v, sql) in [(1, V1), (2, V2), (3, V3), (4, V4)] {
            if version < v {
                let tx = c.transaction()?;
                tx.execute_batch(sql)?;
                tx.execute_batch(&format!("PRAGMA user_version={v};"))?;
                tx.commit()?;
                version = v;
            }
        }
        ensure_home_org(&c)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [
                path.to_path_buf(),
                path.with_extension("db-wal"),
                path.with_extension("db-shm"),
            ] {
                let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
            }
        }
        Ok(Sqlite(Mutex::new(c)))
    }

    fn c(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn rows(
        &self,
        sql: &str,
        p: impl rusqlite::Params,
        f: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<Value>,
    ) -> Result<Vec<Value>> {
        let c = self.c();
        let mut st = c.prepare(sql)?;
        let v = st.query_map(p, f)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }
}

fn is_constraint(e: &rusqlite::Error) -> bool {
    matches!(e, rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation)
}

/// The first admin of an organisation becomes its owner.
fn role_for(c: &Connection, org: &str, role: &str) -> Result<String> {
    if role == "admin" {
        let owners: i64 = c.query_row(
            "SELECT COUNT(*) FROM memberships WHERE org_id=?1 AND role='owner'",
            [org],
            |r| r.get(0),
        )?;
        if owners == 0 {
            return Ok("owner".into());
        }
    }
    Ok(role.to_string())
}

pub(super) fn org_name(name: &str) -> Result<String> {
    let n: String = name.trim().chars().take(80).collect();
    if n.is_empty() {
        bail!("the organisation needs a name");
    }
    Ok(n)
}

pub(super) fn check_slug(slug: &str) -> Result<()> {
    let ok = !slug.is_empty()
        && slug.len() <= 48
        && slug
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !slug.starts_with('-');
    if !ok {
        bail!("slugs use lowercase letters, digits and - (up to 48 characters)");
    }
    Ok(())
}

pub(super) fn check_setting_key(key: &str) -> Result<()> {
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
        bail!("bad setting name");
    }
    Ok(())
}

impl Store for Sqlite {
    fn kind(&self) -> &'static str {
        "sqlite"
    }

    // ── organisations ──

    fn home_org(&self) -> Result<OrgScope> {
        let id: String = self.c().query_row(
            "SELECT id FROM organisations ORDER BY created, id LIMIT 1",
            [],
            |r| r.get(0),
        )?;
        Ok(OrgScope::checked(id))
    }

    fn create_org(&self, name: &str, slug: &str) -> Result<OrgScope> {
        let name = org_name(name)?;
        check_slug(slug)?;
        let id = new_id();
        self.c()
            .execute(
                "INSERT INTO organisations(id, slug, name, created) VALUES(?1, ?2, ?3, ?4)",
                params![id, slug, name, now()],
            )
            .map_err(|e| {
                if is_constraint(&e) {
                    anyhow!("the slug '{slug}' is taken")
                } else {
                    e.into()
                }
            })?;
        Ok(OrgScope::checked(id))
    }

    fn org(&self, s: &OrgScope) -> Result<Org> {
        Ok(self.c().query_row(
            "SELECT id, slug, name, created FROM organisations WHERE id=?1",
            [s.id()],
            |r| {
                Ok(Org {
                    id: r.get(0)?,
                    slug: r.get(1)?,
                    name: r.get(2)?,
                    created: r.get(3)?,
                })
            },
        )?)
    }

    fn orgs(&self) -> Result<Vec<Org>> {
        let c = self.c();
        let mut st =
            c.prepare("SELECT id, slug, name, created FROM organisations ORDER BY created, id")?;
        let v = st
            .query_map([], |r| {
                Ok(Org {
                    id: r.get(0)?,
                    slug: r.get(1)?,
                    name: r.get(2)?,
                    created: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    fn org_by_slug(&self, slug: &str) -> Result<Option<OrgScope>> {
        Ok(self
            .c()
            .query_row("SELECT id FROM organisations WHERE slug=?1", [slug], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .map(OrgScope::checked))
    }

    fn org_dek(&self, s: &OrgScope) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        Ok(self
            .c()
            .query_row(
                "SELECT dek_nonce, dek_ct FROM organisations WHERE id=?1 AND dek_ct IS NOT NULL",
                [s.id()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    fn set_org_dek(&self, s: &OrgScope, nonce: &[u8], ct: &[u8]) -> Result<bool> {
        Ok(self.c().execute(
            "UPDATE organisations SET dek_nonce=?1, dek_ct=?2 WHERE id=?3 AND dek_ct IS NULL",
            params![nonce, ct, s.id()],
        )? > 0)
    }

    fn rename_org(&self, s: &OrgScope, name: &str) -> Result<()> {
        let name = org_name(name)?;
        self.c().execute(
            "UPDATE organisations SET name=?1 WHERE id=?2",
            params![name, s.id()],
        )?;
        Ok(())
    }

    fn setting(&self, s: &OrgScope, key: &str) -> Option<Value> {
        let t: String = self
            .c()
            .query_row(
                "SELECT settings FROM organisations WHERE id=?1",
                [s.id()],
                |r| r.get(0),
            )
            .ok()?;
        serde_json::from_str::<Value>(&t).ok()?.get(key).cloned()
    }

    fn set_setting(&self, s: &OrgScope, key: &str, v: &Value) -> Result<()> {
        check_setting_key(key)?;
        self.c().execute(
            "UPDATE organisations SET settings = json_set(settings, '$.' || ?1, json(?2)) WHERE id=?3",
            params![key, v.to_string(), s.id()],
        )?;
        Ok(())
    }

    // ── accounts and members ──

    fn user_count(&self) -> Result<i64> {
        Ok(self
            .c()
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?)
    }

    fn account_by_name(&self, username: &str) -> Result<Option<Account>> {
        Ok(self
            .c()
            .query_row(
                "SELECT id, pw_hash FROM users WHERE username=?1",
                [username],
                |r| {
                    Ok(Account {
                        id: r.get(0)?,
                        pw_hash: r.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    fn create_user(
        &self,
        s: &OrgScope,
        username: &str,
        name: &str,
        role: &str,
        pw_hash: &str,
        key_mode: &str,
    ) -> Result<i64> {
        if !valid_username(username) {
            bail!("usernames use letters, digits and . _ - @ (up to 64 characters)");
        }
        let mut c = self.c();
        let tx = c.transaction()?;
        tx.execute(
            "INSERT INTO users(username, name, pw_hash, created) VALUES(?1, ?2, ?3, ?4)",
            params![username, name.trim(), pw_hash, now()],
        )
        .map_err(|e| {
            if is_constraint(&e) {
                anyhow!("the username '{username}' is taken")
            } else {
                e.into()
            }
        })?;
        let id = tx.last_insert_rowid();
        let role = role_for(&tx, s.id(), role)?;
        tx.execute(
            "INSERT INTO memberships(org_id, user_id, role, key_mode, created) VALUES(?1, ?2, ?3, ?4, ?5)",
            params![s.id(), id, role, key_mode, now()],
        )?;
        tx.commit()?;
        Ok(id)
    }

    fn add_member(&self, s: &OrgScope, user: i64, role: &str, key_mode: &str) -> Result<()> {
        let mut c = self.c();
        let tx = c.transaction()?;
        let role = role_for(&tx, s.id(), role)?;
        tx.execute(
            "INSERT OR IGNORE INTO memberships(org_id, user_id, role, key_mode, created) VALUES(?1, ?2, ?3, ?4, ?5)",
            params![s.id(), user, role, key_mode, now()],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn user(&self, s: &OrgScope, id: i64) -> Result<Option<User>> {
        Ok(self
            .c()
            .query_row(
                &format!("{MEMBER} WHERE m.org_id=?1 AND u.id=?2"),
                params![s.id(), id],
                member_from,
            )
            .optional()?)
    }

    fn member_by_name(&self, s: &OrgScope, username: &str) -> Result<Option<User>> {
        Ok(self
            .c()
            .query_row(
                &format!("{MEMBER} WHERE m.org_id=?1 AND u.username=?2"),
                params![s.id(), username],
                member_from,
            )
            .optional()?)
    }

    fn users(&self, s: &OrgScope) -> Result<Vec<User>> {
        let c = self.c();
        let mut st = c.prepare(&format!(
            "{MEMBER} WHERE m.org_id=?1 ORDER BY u.username COLLATE NOCASE"
        ))?;
        let v = st
            .query_map([s.id()], member_from)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    fn active_admins(&self, s: &OrgScope) -> Result<i64> {
        Ok(self.c().query_row(
            "SELECT COUNT(*) FROM memberships WHERE org_id=?1 AND role IN ('owner','admin') AND active=1",
            [s.id()],
            |r| r.get(0),
        )?)
    }

    fn sign_in_member(&self, user: i64) -> Result<Option<User>> {
        Ok(self
            .c()
            .query_row(
                &format!(
                    "{MEMBER} WHERE u.id=?1 AND m.active=1 ORDER BY m.created, m.org_id LIMIT 1"
                ),
                [user],
                member_from,
            )
            .optional()?)
    }

    fn update_user(&self, s: &OrgScope, id: i64, p: &MemberPatch) -> Result<()> {
        let mut c = self.c();
        let tx = c.transaction()?;
        let role: Option<String> = tx
            .query_row(
                "SELECT role FROM memberships WHERE org_id=?1 AND user_id=?2",
                params![s.id(), id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(role) = role else {
            bail!("no such member");
        };
        if p.role.is_some() && role == "owner" {
            bail!("the owner's role can't be changed");
        }
        if let Some(n) = &p.name {
            tx.execute("UPDATE users SET name=?1 WHERE id=?2", params![n, id])?;
        }
        let set = |col: &str, v: &dyn rusqlite::ToSql| -> Result<()> {
            tx.execute(
                &format!("UPDATE memberships SET {col}=?1 WHERE org_id=?2 AND user_id=?3"),
                params![v, s.id(), id],
            )?;
            Ok(())
        };
        if let Some(r) = &p.role {
            set("role", r)?;
        }
        if let Some(k) = &p.key_mode {
            set("key_mode", k)?;
        }
        if let Some(b) = &p.budget_usd {
            set("budget_usd", b)?;
        }
        if let Some(a) = p.active {
            set("active", &(a as i64))?;
            if !a {
                tx.execute(
                    "DELETE FROM web_sessions WHERE org_id=?1 AND user_id=?2",
                    params![s.id(), id],
                )?;
                tx.execute(
                    "DELETE FROM api_keys WHERE org_id=?1 AND user_id=?2",
                    params![s.id(), id],
                )?;
                tx.execute(
                    "DELETE FROM cli_tokens WHERE org_id=?1 AND user_id=?2",
                    params![s.id(), id],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn touch_login(&self, id: i64) {
        let _ = self.c().execute(
            "UPDATE users SET last_login=?1 WHERE id=?2",
            params![now(), id],
        );
    }

    fn set_password(&self, id: i64, pw_hash: &str) -> Result<()> {
        let c = self.c();
        c.execute(
            "UPDATE users SET pw_hash=?1 WHERE id=?2",
            params![pw_hash, id],
        )?;
        c.execute("DELETE FROM web_sessions WHERE user_id=?1", [id])?;
        Ok(())
    }

    fn sso_sub(&self, id: i64) -> Option<String> {
        self.c()
            .query_row("SELECT sso_sub FROM users WHERE id=?1", [id], |r| {
                r.get::<_, Option<String>>(0)
            })
            .optional()
            .ok()
            .flatten()
            .flatten()
    }

    fn bind_sso(&self, id: i64, sub: &str) -> Result<()> {
        self.c().execute(
            "UPDATE users SET sso_sub=?1 WHERE id=?2 AND sso_sub IS NULL",
            params![sub, id],
        )?;
        Ok(())
    }

    fn clear_sso(&self, id: Option<i64>) -> Result<usize> {
        Ok(match id {
            Some(i) => self
                .c()
                .execute("UPDATE users SET sso_sub=NULL WHERE id=?1", [i])?,
            None => self.c().execute("UPDATE users SET sso_sub=NULL", [])?,
        })
    }

    // ── browser sessions ──

    fn add_web_session(
        &self,
        s: &OrgScope,
        token_hash: &str,
        user: i64,
        ttl: i64,
        ip: &str,
    ) -> Result<()> {
        let c = self.c();
        c.execute("DELETE FROM web_sessions WHERE expires < ?1", [now()])?;
        c.execute(
            "INSERT INTO web_sessions(token_hash, org_id, user_id, created, expires, ip) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![token_hash, s.id(), user, now(), now() + ttl, ip],
        )?;
        Ok(())
    }

    fn web_session_user(&self, token_hash: &str) -> Result<Option<User>> {
        Ok(self
            .c()
            .query_row(
                &format!(
                    "{MEMBER} JOIN web_sessions s ON s.org_id = m.org_id AND s.user_id = m.user_id \
                     WHERE s.token_hash=?1 AND s.expires > ?2 AND m.active = 1"
                ),
                params![token_hash, now()],
                member_from,
            )
            .optional()?)
    }

    fn drop_web_session(&self, token_hash: &str) {
        let _ = self
            .c()
            .execute("DELETE FROM web_sessions WHERE token_hash=?1", [token_hash]);
    }

    // ── invites and password resets ──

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
    ) -> Result<()> {
        let c = self.c();
        // One outstanding link per account and organisation: a new one replaces the old.
        c.execute(
            "DELETE FROM invites WHERE (org_id=?1 AND username=?2 COLLATE NOCASE) OR expires < ?3",
            params![s.id(), username, now()],
        )?;
        c.execute(
            "INSERT INTO invites(token_hash, org_id, kind, username, role, user_id, created_by, created, expires) \
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![token_hash, s.id(), kind, username, role, user_id, by, now(), now() + ttl],
        )?;
        Ok(())
    }

    fn invite(&self, token_hash: &str) -> Result<Option<Invite>> {
        Ok(self
            .c()
            .query_row(
                "SELECT kind, username, role, user_id, org_id FROM invites WHERE token_hash=?1 AND expires > ?2",
                params![token_hash, now()],
                |r| {
                    Ok(Invite {
                        kind: r.get(0)?,
                        username: r.get(1)?,
                        role: r.get(2)?,
                        user_id: r.get(3)?,
                        org: OrgScope::checked(r.get(4)?),
                    })
                },
            )
            .optional()?)
    }

    fn drop_invite(&self, token_hash: &str) {
        let _ = self
            .c()
            .execute("DELETE FROM invites WHERE token_hash=?1", [token_hash]);
    }

    fn invites(&self, s: &OrgScope) -> Result<Vec<Value>> {
        self.rows(
            "SELECT substr(token_hash, 1, 12), kind, username, role, created, expires FROM invites \
             WHERE org_id=?1 AND expires > ?2 ORDER BY created DESC",
            params![s.id(), now()],
            |r| {
                Ok(json!({"id": r.get::<_, String>(0)?, "kind": r.get::<_, String>(1)?,
                          "username": r.get::<_, String>(2)?, "role": r.get::<_, String>(3)?,
                          "created": r.get::<_, i64>(4)?, "expires": r.get::<_, i64>(5)?}))
            },
        )
    }

    fn revoke_invite(&self, s: &OrgScope, id_prefix: &str) -> Result<bool> {
        if id_prefix.len() < 12 || !id_prefix.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(false);
        }
        Ok(self.c().execute(
            "DELETE FROM invites WHERE org_id=?1 AND substr(token_hash, 1, 12) = ?2",
            params![s.id(), id_prefix],
        )? > 0)
    }

    // ── terminal tokens ──

    fn add_cli_token(
        &self,
        s: &OrgScope,
        token_hash: &str,
        user: i64,
        name: &str,
        ttl: i64,
    ) -> Result<()> {
        let c = self.c();
        c.execute("DELETE FROM cli_tokens WHERE expires < ?1", [now()])?;
        c.execute(
            "INSERT INTO cli_tokens(token_hash, org_id, user_id, name, created, expires) VALUES(?1,?2,?3,?4,?5,?6)",
            params![token_hash, s.id(), user, name, now(), now() + ttl],
        )?;
        Ok(())
    }

    fn cli_token_user(&self, token_hash: &str) -> Option<User> {
        let c = self.c();
        let u = c
            .query_row(
                &format!(
                    "{MEMBER} JOIN cli_tokens t ON t.org_id = m.org_id AND t.user_id = m.user_id \
                     WHERE t.token_hash=?1 AND t.expires > ?2 AND m.active = 1"
                ),
                params![token_hash, now()],
                member_from,
            )
            .optional()
            .ok()
            .flatten()?;
        let _ = c.execute(
            "UPDATE cli_tokens SET last_used=?1 WHERE token_hash=?2 AND (last_used IS NULL OR last_used < ?1 - 300)",
            params![now(), token_hash],
        );
        Some(u)
    }

    fn cli_tokens(&self, s: &OrgScope, user: i64) -> Result<Vec<Value>> {
        self.rows(
            "SELECT id, name, created, expires, last_used FROM cli_tokens \
             WHERE org_id=?1 AND user_id=?2 AND expires > ?3 ORDER BY created DESC",
            params![s.id(), user, now()],
            |r| {
                Ok(json!({"id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "created": r.get::<_, i64>(2)?,
                          "expires": r.get::<_, i64>(3)?, "last_used": r.get::<_, Option<i64>>(4)?}))
            },
        )
    }

    fn drop_cli_token(&self, s: &OrgScope, user: i64, id: i64) -> Result<bool> {
        Ok(self.c().execute(
            "DELETE FROM cli_tokens WHERE org_id=?1 AND user_id=?2 AND id=?3",
            params![s.id(), user, id],
        )? > 0)
    }

    fn drop_cli_token_by_hash(&self, token_hash: &str) -> bool {
        self.c()
            .execute("DELETE FROM cli_tokens WHERE token_hash=?1", [token_hash])
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    // ── keys ──

    fn put_key(
        &self,
        s: &OrgScope,
        owner: i64,
        provider: &str,
        nonce: &[u8],
        ct: &[u8],
        wrap: i32,
        hint: &str,
    ) -> Result<()> {
        self.c().execute(
            "INSERT INTO keys(org_id, owner, provider, nonce, ct, wrap, hint, updated) VALUES(?1,?2,?3,?4,?5,?6,?7,?8) \
             ON CONFLICT(org_id, owner, provider) DO UPDATE SET nonce=excluded.nonce, ct=excluded.ct, \
             wrap=excluded.wrap, hint=excluded.hint, updated=excluded.updated",
            params![s.id(), owner, provider, nonce, ct, wrap, hint, now()],
        )?;
        Ok(())
    }

    fn key(&self, s: &OrgScope, owner: i64, provider: &str) -> Result<Option<SealedKey>> {
        Ok(self
            .c()
            .query_row(
                "SELECT nonce, ct, wrap FROM keys WHERE org_id=?1 AND owner=?2 AND provider=?3",
                params![s.id(), owner, provider],
                |r| {
                    Ok(SealedKey {
                        nonce: r.get(0)?,
                        ct: r.get(1)?,
                        wrap: r.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    fn unwrapped_keys(&self, s: &OrgScope) -> Result<Vec<(i64, String, SealedKey)>> {
        let c = self.c();
        let mut st = c.prepare(
            "SELECT owner, provider, nonce, ct, wrap FROM keys WHERE org_id=?1 AND wrap=0",
        )?;
        let v = st
            .query_map([s.id()], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    SealedKey {
                        nonce: r.get(2)?,
                        ct: r.get(3)?,
                        wrap: r.get(4)?,
                    },
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    fn rewrap_key(
        &self,
        s: &OrgScope,
        owner: i64,
        provider: &str,
        old_nonce: &[u8],
        nonce: &[u8],
        ct: &[u8],
        wrap: i32,
    ) -> Result<bool> {
        Ok(self.c().execute(
            "UPDATE keys SET nonce=?1, ct=?2, wrap=?3 WHERE org_id=?4 AND owner=?5 AND provider=?6 AND nonce=?7",
            params![nonce, ct, wrap, s.id(), owner, provider, old_nonce],
        )? > 0)
    }

    fn drop_key(&self, s: &OrgScope, owner: i64, provider: &str) -> Result<bool> {
        Ok(self.c().execute(
            "DELETE FROM keys WHERE org_id=?1 AND owner=?2 AND provider=?3",
            params![s.id(), owner, provider],
        )? > 0)
    }

    fn key_hints(&self, s: &OrgScope, owner: i64) -> Result<Vec<Value>> {
        self.rows(
            "SELECT provider, hint, updated FROM keys WHERE org_id=?1 AND owner=?2 ORDER BY provider",
            params![s.id(), owner],
            |r| {
                Ok(json!({"provider": r.get::<_, String>(0)?, "hint": r.get::<_, String>(1)?,
                          "updated": r.get::<_, i64>(2)?}))
            },
        )
    }

    // ── ledger ──

    fn add_call(&self, s: &OrgScope, c: &Call<'_>) {
        let u = c.usage;
        let _ = self.c().execute(
            "INSERT INTO ledger(org_id, ts, user_id, provider, model, key_mode, status, ms, input_tokens, \
             output_tokens, cache_read_tokens, cache_write_tokens, cost_usd) \
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![s.id(), now(), c.user, c.provider, c.model, c.key_mode, c.status, c.ms as i64,
                    u.input_tokens as i64, u.output_tokens as i64, u.cache_read_tokens as i64,
                    u.cache_write_tokens as i64, c.cost],
        );
    }

    fn org_spend(&self, s: &OrgScope, user: i64, since: i64) -> f64 {
        self.c()
            .query_row(
                "SELECT COALESCE(SUM(cost_usd), 0) FROM ledger \
                 WHERE org_id=?1 AND user_id=?2 AND ts >= ?3 AND key_mode='org'",
                params![s.id(), user, since],
                |r| r.get(0),
            )
            .unwrap_or(0.0)
    }

    fn spend_by_user(&self, s: &OrgScope, since: i64) -> Result<Vec<Value>> {
        self.rows(
            "SELECT user_id, COUNT(*), COALESCE(SUM(cost_usd),0), \
                    COALESCE(SUM(CASE WHEN key_mode='org' THEN cost_usd ELSE 0 END),0), \
                    COALESCE(SUM(input_tokens + output_tokens),0), \
                    COALESCE(SUM(CASE WHEN status >= 400 THEN 1 ELSE 0 END),0) \
             FROM ledger WHERE org_id=?1 AND ts >= ?2 GROUP BY user_id",
            params![s.id(), since],
            |r| {
                Ok(
                    json!({"user_id": r.get::<_, i64>(0)?, "calls": r.get::<_, i64>(1)?,
                          "cost_usd": r.get::<_, f64>(2)?, "org_cost_usd": r.get::<_, f64>(3)?,
                          "tokens": r.get::<_, i64>(4)?, "errors": r.get::<_, i64>(5)?}),
                )
            },
        )
    }

    fn spend_by_model(&self, s: &OrgScope, since: i64) -> Result<Vec<Value>> {
        self.rows(
            "SELECT provider || '/' || model AS m, COUNT(*), COALESCE(SUM(cost_usd),0), \
                    COALESCE(SUM(input_tokens + output_tokens),0) \
             FROM ledger WHERE org_id=?1 AND ts >= ?2 GROUP BY m ORDER BY 3 DESC",
            params![s.id(), since],
            |r| {
                Ok(
                    json!({"model": r.get::<_, String>(0)?, "calls": r.get::<_, i64>(1)?,
                          "cost_usd": r.get::<_, f64>(2)?, "tokens": r.get::<_, i64>(3)?}),
                )
            },
        )
    }

    fn spend_by_day(&self, s: &OrgScope, since: i64, user: Option<i64>) -> Result<Vec<Value>> {
        self.rows(
            "SELECT date(ts, 'unixepoch') AS d, COUNT(*), COALESCE(SUM(cost_usd),0) FROM ledger \
             WHERE org_id=?1 AND ts >= ?2 AND (?3 IS NULL OR user_id = ?3) GROUP BY d ORDER BY d",
            params![s.id(), since, user],
            |r| {
                Ok(
                    json!({"day": r.get::<_, String>(0)?, "calls": r.get::<_, i64>(1)?,
                          "cost_usd": r.get::<_, f64>(2)?}),
                )
            },
        )
    }

    // ── conversations ──

    fn upsert_conversation(&self, s: &OrgScope, user: i64, id: &str, project: &str) {
        let _ = self.c().execute(
            "INSERT INTO conversations(org_id, id, user_id, project, project_id, created, updated) \
             VALUES(?1,?2,?3,?4,(SELECT id FROM projects WHERE org_id=?1 AND owner_id=?3 AND name=?4),?5,?5) \
             ON CONFLICT(org_id, user_id, id) DO UPDATE SET updated=excluded.updated",
            params![s.id(), id, user, project, now()],
        );
    }

    fn title_conversation(&self, s: &OrgScope, user: i64, id: &str, text: &str) {
        let c = self.c();
        let _ = c.execute(
            "UPDATE conversations SET title=?1 WHERE org_id=?2 AND user_id=?3 AND id=?4 AND title=''",
            params![title_from(text), s.id(), user, id],
        );
        let _ = c.execute(
            "UPDATE conversations SET updated=?1 WHERE org_id=?2 AND user_id=?3 AND id=?4",
            params![now(), s.id(), user, id],
        );
    }

    fn rename_conversation(&self, s: &OrgScope, user: i64, id: &str, title: &str) -> Result<bool> {
        let t: String = title.trim().chars().take(120).collect();
        Ok(self.c().execute(
            "UPDATE conversations SET title=?1 WHERE org_id=?2 AND user_id=?3 AND id=?4",
            params![t, s.id(), user, id],
        )? > 0)
    }

    fn forget_conversation(&self, s: &OrgScope, user: i64, id: &str) -> Result<bool> {
        Ok(self.c().execute(
            "DELETE FROM conversations WHERE org_id=?1 AND user_id=?2 AND id=?3",
            params![s.id(), user, id],
        )? > 0)
    }

    fn conversations(&self, s: &OrgScope, user: i64) -> Result<Vec<Value>> {
        self.rows(
            "SELECT id, project, title, created, updated FROM conversations \
             WHERE org_id=?1 AND user_id=?2 ORDER BY updated DESC LIMIT 200",
            params![s.id(), user],
            |r| {
                Ok(
                    json!({"id": r.get::<_, String>(0)?, "project": r.get::<_, String>(1)?,
                          "title": r.get::<_, String>(2)?, "created": r.get::<_, i64>(3)?,
                          "updated": r.get::<_, i64>(4)?}),
                )
            },
        )
    }

    fn conversation_project(&self, s: &OrgScope, user: i64, id: &str) -> Option<String> {
        self.c()
            .query_row(
                "SELECT project FROM conversations WHERE org_id=?1 AND user_id=?2 AND id=?3",
                params![s.id(), user, id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    // ── teams ──

    fn create_team(&self, s: &OrgScope, name: &str) -> Result<String> {
        let name = team_name(name)?;
        let id = new_id();
        self.c()
            .execute(
                "INSERT INTO teams(id, org_id, name, created) VALUES(?1, ?2, ?3, ?4)",
                params![id, s.id(), name, now()],
            )
            .map_err(|e| {
                if is_constraint(&e) {
                    anyhow!("there is already a team called '{name}'")
                } else {
                    e.into()
                }
            })?;
        Ok(id)
    }

    fn teams(&self, s: &OrgScope) -> Result<Vec<Team>> {
        let c = self.c();
        let mut st = c.prepare(
            "SELECT id, name, created FROM teams WHERE org_id=?1 ORDER BY name COLLATE NOCASE",
        )?;
        let mut v = st
            .query_map([s.id()], |r| {
                Ok(Team {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    members: vec![],
                    created: r.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut st = c.prepare(
            "SELECT team_id, user_id FROM team_members WHERE org_id=?1 ORDER BY user_id",
        )?;
        let rows = st
            .query_map([s.id()], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (t, u) in rows {
            if let Some(team) = v.iter_mut().find(|x| x.id == t) {
                team.members.push(u);
            }
        }
        Ok(v)
    }

    fn rename_team(&self, s: &OrgScope, id: &str, name: &str) -> Result<bool> {
        let name = team_name(name)?;
        Ok(self
            .c()
            .execute(
                "UPDATE teams SET name=?1 WHERE org_id=?2 AND id=?3",
                params![name, s.id(), id],
            )
            .map_err(|e| {
                if is_constraint(&e) {
                    anyhow!("there is already a team called '{name}'")
                } else {
                    e.into()
                }
            })?
            > 0)
    }

    fn delete_team(&self, s: &OrgScope, id: &str) -> Result<bool> {
        let mut c = self.c();
        let tx = c.transaction()?;
        tx.execute(
            "UPDATE projects SET visibility='private', team_id=NULL WHERE org_id=?1 AND team_id=?2",
            params![s.id(), id],
        )?;
        tx.execute(
            "DELETE FROM team_members WHERE org_id=?1 AND team_id=?2",
            params![s.id(), id],
        )?;
        let n = tx.execute(
            "DELETE FROM teams WHERE org_id=?1 AND id=?2",
            params![s.id(), id],
        )?;
        tx.commit()?;
        Ok(n > 0)
    }

    fn set_team_members(&self, s: &OrgScope, id: &str, members: &[i64]) -> Result<bool> {
        let mut c = self.c();
        let tx = c.transaction()?;
        let found: i64 = tx.query_row(
            "SELECT COUNT(*) FROM teams WHERE org_id=?1 AND id=?2",
            params![s.id(), id],
            |r| r.get(0),
        )?;
        if found == 0 {
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM team_members WHERE org_id=?1 AND team_id=?2",
            params![s.id(), id],
        )?;
        for u in members {
            let member: i64 = tx.query_row(
                "SELECT COUNT(*) FROM memberships WHERE org_id=?1 AND user_id=?2",
                params![s.id(), u],
                |r| r.get(0),
            )?;
            if member == 0 {
                bail!("no such member: {u}");
            }
            tx.execute(
                "INSERT OR IGNORE INTO team_members(org_id, team_id, user_id) VALUES(?1, ?2, ?3)",
                params![s.id(), id, u],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    fn teams_of(&self, s: &OrgScope, user: i64) -> Result<Vec<String>> {
        let c = self.c();
        let mut st =
            c.prepare("SELECT team_id FROM team_members WHERE org_id=?1 AND user_id=?2")?;
        let v = st
            .query_map(params![s.id(), user], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    // ── projects ──

    fn ensure_project(&self, s: &OrgScope, owner: i64, name: &str) -> Result<Project> {
        if name.is_empty() || name.len() > 64 {
            bail!("bad project name");
        }
        {
            let c = self.c();
            c.execute(
                "INSERT OR IGNORE INTO projects(id, org_id, owner_id, name, created) \
                 SELECT ?1, ?2, ?3, ?4, ?5 WHERE EXISTS \
                   (SELECT 1 FROM memberships WHERE org_id=?2 AND user_id=?3)",
                params![new_id(), s.id(), owner, name, now()],
            )?;
            // Conversations started before the record existed join it.
            c.execute(
                "UPDATE conversations SET project_id = (SELECT id FROM projects WHERE org_id=?1 AND owner_id=?2 AND name=?3) \
                 WHERE org_id=?1 AND user_id=?2 AND project=?3 AND project_id IS NULL",
                params![s.id(), owner, name],
            )?;
        }
        self.c()
            .query_row(
                &format!("{PROJECT} WHERE p.org_id=?1 AND p.owner_id=?2 AND p.name=?3"),
                params![s.id(), owner, name],
                project_from,
            )
            .optional()?
            .ok_or_else(|| anyhow!("no such member"))
    }

    fn project(&self, s: &OrgScope, id: &str) -> Result<Option<Project>> {
        Ok(self
            .c()
            .query_row(
                &format!("{PROJECT} WHERE p.org_id=?1 AND p.id=?2"),
                params![s.id(), id],
                project_from,
            )
            .optional()?)
    }

    fn projects(&self, s: &OrgScope) -> Result<Vec<Project>> {
        let c = self.c();
        let mut st = c.prepare(&format!(
            "{PROJECT} WHERE p.org_id=?1 ORDER BY p.name COLLATE NOCASE, u.username"
        ))?;
        let v = st
            .query_map([s.id()], project_from)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    fn update_project(&self, s: &OrgScope, id: &str, p: &ProjectPatch) -> Result<bool> {
        let mut c = self.c();
        let tx = c.transaction()?;
        let found: i64 = tx.query_row(
            "SELECT COUNT(*) FROM projects WHERE org_id=?1 AND id=?2",
            params![s.id(), id],
            |r| r.get(0),
        )?;
        if found == 0 {
            return Ok(false);
        }
        if let Some(Some(t)) = &p.team_id {
            let ok: i64 = tx.query_row(
                "SELECT COUNT(*) FROM teams WHERE org_id=?1 AND id=?2",
                params![s.id(), t],
                |r| r.get(0),
            )?;
            if ok == 0 {
                bail!("no such team");
            }
        }
        let set = |col: &str, v: &dyn rusqlite::ToSql| -> Result<()> {
            tx.execute(
                &format!("UPDATE projects SET {col}=?1 WHERE org_id=?2 AND id=?3"),
                params![v, s.id(), id],
            )?;
            Ok(())
        };
        if let Some(t) = &p.team_id {
            set("team_id", t)?;
        }
        if let Some(v) = &p.visibility {
            set("visibility", v)?;
        }
        if let Some(r) = &p.repo_url {
            set("repo_url", r)?;
        }
        if let Some(b) = &p.default_branch {
            set("default_branch", b)?;
        }
        let (vis, team): (String, Option<String>) = tx.query_row(
            "SELECT visibility, team_id FROM projects WHERE org_id=?1 AND id=?2",
            params![s.id(), id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if vis == "team" && team.is_none() {
            bail!("choose the team to share the project with");
        }
        tx.commit()?;
        Ok(true)
    }

    fn delete_project(&self, s: &OrgScope, id: &str) -> Result<bool> {
        let mut c = self.c();
        let tx = c.transaction()?;
        tx.execute(
            "UPDATE conversations SET project_id=NULL WHERE org_id=?1 AND project_id=?2",
            params![s.id(), id],
        )?;
        let n = tx.execute(
            "DELETE FROM projects WHERE org_id=?1 AND id=?2",
            params![s.id(), id],
        )?;
        tx.commit()?;
        Ok(n > 0)
    }

    fn project_conversations(&self, s: &OrgScope, project: &str) -> Result<Vec<Value>> {
        self.rows(
            "SELECT c.id, c.title, u.username, c.created, c.updated FROM conversations c \
             JOIN users u ON u.id = c.user_id \
             WHERE c.org_id=?1 AND c.project_id=?2 ORDER BY c.updated DESC LIMIT 200",
            params![s.id(), project],
            |r| {
                Ok(
                    json!({"id": r.get::<_, String>(0)?, "title": r.get::<_, String>(1)?,
                          "user": r.get::<_, String>(2)?, "created": r.get::<_, i64>(3)?,
                          "updated": r.get::<_, i64>(4)?}),
                )
            },
        )
    }

    // ── tasks ──

    fn create_task(&self, s: &OrgScope, t: &Task) -> Result<()> {
        let n = self.c().execute(
            "INSERT INTO tasks(id, org_id, project_id, user_id, title, prompt, model, mode, status, branch, \
             next_message, created) \
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12 WHERE EXISTS \
               (SELECT 1 FROM projects WHERE org_id=?2 AND id=?3 AND owner_id=?4) AND EXISTS \
               (SELECT 1 FROM memberships WHERE org_id=?2 AND user_id=?4 AND active=1)",
            params![t.id, s.id(), t.project_id, t.user_id, t.title, t.prompt, t.model, t.mode,
                    t.status, t.branch, t.next_message, t.created],
        )?;
        if n == 0 {
            bail!("no such project");
        }
        Ok(())
    }

    fn task(&self, s: &OrgScope, id: &str) -> Result<Option<Task>> {
        Ok(self
            .c()
            .query_row(
                &format!("{TASK} WHERE t.org_id=?1 AND t.id=?2"),
                params![s.id(), id],
                task_from,
            )
            .optional()?)
    }

    fn tasks(&self, s: &OrgScope) -> Result<Vec<Task>> {
        let c = self.c();
        let mut st = c.prepare(&format!(
            "{TASK} WHERE t.org_id=?1 ORDER BY t.created DESC, t.id LIMIT 2000"
        ))?;
        let v = st
            .query_map([s.id()], task_from)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    fn save_task(&self, s: &OrgScope, t: &Task) -> Result<bool> {
        Ok(self.c().execute(
            "UPDATE tasks SET title=?3, status=?4, base=?5, head=?6, session_id=?7, next_message=?8, \
             result=?9, error=?10, changes=?11, cost_usd=?12, started=?13, finished=?14 \
             WHERE org_id=?1 AND id=?2",
            params![s.id(), t.id, t.title, t.status, t.base, t.head, t.session_id, t.next_message,
                    t.result, t.error, t.changes, t.cost_usd, t.started, t.finished],
        )? > 0)
    }

    fn delete_task(&self, s: &OrgScope, id: &str) -> Result<bool> {
        Ok(self.c().execute(
            "DELETE FROM tasks WHERE org_id=?1 AND id=?2",
            params![s.id(), id],
        )? > 0)
    }

    fn queued_tasks(&self) -> Result<Vec<(OrgScope, Task)>> {
        let c = self.c();
        let mut st = c.prepare(&format!(
            "SELECT x.*, t.org_id FROM ({TASK} WHERE t.status='queued') x \
             JOIN tasks t ON t.id = x.id ORDER BY x.created, x.id LIMIT 500"
        ))?;
        let v = st
            .query_map([], |r| Ok((OrgScope::checked(r.get(22)?), task_from(r)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    fn stop_unfinished_tasks(&self, message: &str) -> Result<usize> {
        Ok(self.c().execute(
            "UPDATE tasks SET status='stopped', error=?1, finished=?2 WHERE status IN ('running','needs_input')",
            params![message, now()],
        )?)
    }

    // ── API keys ──

    fn create_api_key(
        &self,
        s: &OrgScope,
        user: i64,
        name: &str,
        prefix: &str,
        hash: &str,
        scopes: &str,
        expires: Option<i64>,
    ) -> Result<String> {
        let id = new_id();
        let n = self.c().execute(
            "INSERT INTO api_keys(id, org_id, user_id, name, prefix, hash, scopes, created, expires) \
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9 WHERE EXISTS \
               (SELECT 1 FROM memberships WHERE org_id=?2 AND user_id=?3)",
            params![id, s.id(), user, name, prefix, hash, scopes, now(), expires],
        )?;
        if n == 0 {
            bail!("no such member");
        }
        Ok(id)
    }

    fn api_keys(&self, s: &OrgScope, user: Option<i64>) -> Result<Vec<ApiKey>> {
        let c = self.c();
        let mut st = c.prepare(&format!(
            "{API_KEY} WHERE k.org_id=?1 AND (?2 IS NULL OR k.user_id=?2) ORDER BY k.created DESC, k.id"
        ))?;
        let v = st
            .query_map(params![s.id(), user], api_key_from)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    fn drop_api_key(&self, s: &OrgScope, id: &str, user: Option<i64>) -> Result<bool> {
        Ok(self.c().execute(
            "DELETE FROM api_keys WHERE org_id=?1 AND id=?2 AND (?3 IS NULL OR user_id=?3)",
            params![s.id(), id, user],
        )? > 0)
    }

    fn api_key_user(&self, hash: &str) -> Option<(User, ApiKey)> {
        let c = self.c();
        let key = c
            .query_row(
                &format!("{API_KEY} WHERE k.hash=?1 AND (k.expires IS NULL OR k.expires > ?2)"),
                params![hash, now()],
                api_key_from,
            )
            .optional()
            .ok()
            .flatten()?;
        let org: String = c
            .query_row("SELECT org_id FROM api_keys WHERE id=?1", [&key.id], |r| {
                r.get(0)
            })
            .ok()?;
        let user = c
            .query_row(
                &format!("{MEMBER} WHERE m.org_id=?1 AND m.user_id=?2 AND m.active=1"),
                params![org, key.user_id],
                member_from,
            )
            .optional()
            .ok()
            .flatten()?;
        let _ = c.execute(
            "UPDATE api_keys SET last_used=?1 WHERE id=?2 AND (last_used IS NULL OR last_used < ?1 - 60)",
            params![now(), key.id],
        );
        Some((user, key))
    }

    // ── audit log ──

    fn log(&self, s: &OrgScope, actor: &str, action: &str, target: &str, detail: &str) {
        let _ = self.c().execute(
            "INSERT INTO admin_log(org_id, ts, actor, action, target, detail) VALUES(?1,?2,?3,?4,?5,?6)",
            params![s.id(), now(), actor, action, target, detail],
        );
    }

    fn admin_log(&self, s: &OrgScope, limit: i64) -> Result<Vec<Value>> {
        self.rows(
            "SELECT ts, actor, action, target, detail FROM admin_log WHERE org_id=?1 ORDER BY id DESC LIMIT ?2",
            params![s.id(), limit],
            |r| {
                Ok(json!({"ts": r.get::<_, i64>(0)?, "actor": r.get::<_, String>(1)?,
                          "action": r.get::<_, String>(2)?, "target": r.get::<_, String>(3)?,
                          "detail": r.get::<_, String>(4)?}))
            },
        )
    }

    fn backup_to(&self, path: &Path) -> Result<()> {
        let tmp = path.with_extension("tmp");
        let _ = std::fs::remove_file(&tmp);
        self.c()
            .execute("VACUUM INTO ?1", [tmp.to_string_lossy().to_string()])?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}
