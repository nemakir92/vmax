//! One suite of storage tests, run against SQLite always and against Postgres when
//! `VMAX_TEST_PG` names an empty database owned by an ordinary (non-superuser) role.

use super::*;
use serde_json::json;

fn usage(i: u64, o: u64) -> vmax_core::types::Usage {
    vmax_core::types::Usage {
        input_tokens: i,
        output_tokens: o,
        ..Default::default()
    }
}

fn call<'a>(user: i64, key_mode: &'a str, u: &'a vmax_core::types::Usage, cost: f64) -> Call<'a> {
    Call {
        user,
        provider: "anthropic",
        model: "m",
        key_mode,
        status: 200,
        ms: 10,
        usage: u,
        cost,
    }
}

fn patch(v: serde_json::Value) -> MemberPatch {
    MemberPatch::parse(&v).unwrap()
}

/// Accounts, members, sessions, ledger and conversations within one organisation.
fn one_org(db: &Db) {
    let a = db.home_org().unwrap();
    assert_eq!(db.org(&a).unwrap().slug, "default");
    db.rename_org(&a, "  Acme  ").unwrap();
    assert_eq!(db.org(&a).unwrap().name, "Acme");
    assert!(db.rename_org(&a, "   ").is_err());

    // Settings belong to the organisation; null is kept (a cleared budget).
    assert!(db.setting(&a, "default_model").is_none());
    db.set_setting(&a, "default_model", &json!("anthropic/x"))
        .unwrap();
    db.set_setting(&a, "default_budget_usd", &json!(null))
        .unwrap();
    db.set_setting(&a, "policy", &json!({"disable": ["cloud"]}))
        .unwrap();
    assert_eq!(db.setting(&a, "default_model"), Some(json!("anthropic/x")));
    assert_eq!(db.setting(&a, "default_budget_usd"), Some(json!(null)));
    assert_eq!(db.setting(&a, "policy").unwrap()["disable"][0], "cloud");
    assert!(db.set_setting(&a, "x'); drop", &json!(1)).is_err());

    // The first admin becomes the owner; later admins stay admins.
    let ana = db
        .create_user(&a, "ana", "Ana", "admin", "h", "org")
        .unwrap();
    let bob = db.create_user(&a, "bob", "", "admin", "h", "org").unwrap();
    let cy = db
        .create_user(&a, "cy@example.com", "", "member", "", "own")
        .unwrap();
    assert_eq!(db.user(&a, ana).unwrap().unwrap().role, "owner");
    assert_eq!(db.user(&a, bob).unwrap().unwrap().role, "admin");
    assert!(db.user(&a, ana).unwrap().unwrap().is_admin());
    assert!(db.create_user(&a, "ANA", "", "member", "h", "org").is_err());
    assert!(db
        .create_user(&a, "../x", "", "member", "h", "org")
        .is_err());
    assert_eq!(db.user_count().unwrap(), 3);
    assert_eq!(db.account_by_name("Ana").unwrap().unwrap().id, ana);
    assert_eq!(
        db.member_by_name(&a, "CY@example.com")
            .unwrap()
            .unwrap()
            .key_mode,
        "own"
    );
    assert_eq!(
        db.users(&a)
            .unwrap()
            .iter()
            .map(|u| u.username.as_str())
            .collect::<Vec<_>>(),
        ["ana", "bob", "cy@example.com"]
    );
    assert_eq!(db.active_admins(&a).unwrap(), 2);
    assert_eq!(db.sign_in_member(ana).unwrap().unwrap().org, a);

    // The owner's role is fixed; bad patches are refused before the database.
    assert!(db
        .update_user(&a, ana, &patch(json!({"role": "member"})))
        .is_err());
    assert!(MemberPatch::parse(&json!({"role": "owner"})).is_err());
    assert!(MemberPatch::parse(&json!({"budget_usd": -1})).is_err());
    db.update_user(
        &a,
        bob,
        &patch(json!({"role": "member", "budget_usd": 5, "name": " Bob "})),
    )
    .unwrap();
    let b = db.user(&a, bob).unwrap().unwrap();
    assert_eq!(
        (b.role.as_str(), b.budget_usd, b.name.as_str()),
        ("member", Some(5.0), "Bob")
    );
    db.update_user(&a, bob, &patch(json!({"budget_usd": null})))
        .unwrap();
    assert_eq!(db.user(&a, bob).unwrap().unwrap().budget_usd, None);

    // Sessions and terminal tokens end when a member is disabled.
    db.add_web_session(&a, "s-bob", bob, 60, "1.2.3.4").unwrap();
    db.add_cli_token(&a, "t-bob", bob, "laptop", 60).unwrap();
    assert_eq!(db.web_session_user("s-bob").unwrap().unwrap().id, bob);
    assert_eq!(db.cli_token_user("t-bob").unwrap().org, a);
    assert_eq!(db.cli_tokens(&a, bob).unwrap().len(), 1);
    db.update_user(&a, bob, &patch(json!({"active": false})))
        .unwrap();
    assert!(db.web_session_user("s-bob").unwrap().is_none());
    assert!(db.cli_token_user("t-bob").is_none());
    assert!(db.sign_in_member(bob).unwrap().is_none());
    db.update_user(&a, bob, &patch(json!({"active": true})))
        .unwrap();

    // A new password signs the account out.
    db.add_web_session(&a, "s-ana", ana, 60, "").unwrap();
    db.set_password(ana, "h2").unwrap();
    assert!(db.web_session_user("s-ana").unwrap().is_none());
    assert_eq!(
        db.account_by_name("ana")
            .unwrap()
            .unwrap()
            .pw_hash
            .as_deref(),
        Some("h2")
    );
    db.add_cli_token(&a, "t-ana", ana, "x", 60).unwrap();
    let tid = db.cli_tokens(&a, ana).unwrap()[0]["id"].as_i64().unwrap();
    assert!(db.drop_cli_token(&a, ana, tid).unwrap());
    db.add_cli_token(&a, "t-ana2", ana, "x", 60).unwrap();
    assert!(db.drop_cli_token_by_hash("t-ana2"));

    // Single sign-on binding.
    db.bind_sso(cy, "sub-1").unwrap();
    db.bind_sso(cy, "sub-2").unwrap();
    assert_eq!(db.sso_sub(cy).as_deref(), Some("sub-1"));
    assert_eq!(db.clear_sso(Some(cy)).unwrap(), 1);
    assert!(db.sso_sub(cy).is_none());

    // Invites carry their organisation; a new one for the same name replaces the old.
    db.add_invite(
        &a,
        "aaaaaaaaaaaa1",
        "invite",
        "dee",
        "member",
        None,
        ana,
        60,
    )
    .unwrap();
    db.add_invite(&a, "bbbbbbbbbbbb2", "invite", "DEE", "admin", None, ana, 60)
        .unwrap();
    assert!(db.invite("aaaaaaaaaaaa1").unwrap().is_none());
    let i = db.invite("bbbbbbbbbbbb2").unwrap().unwrap();
    assert_eq!((i.role.as_str(), &i.org), ("admin", &a));
    assert_eq!(db.invites(&a).unwrap().len(), 1);
    assert!(db.revoke_invite(&a, "bbbbbbbbbbbb").unwrap());
    assert!(db.invite("bbbbbbbbbbbb2").unwrap().is_none());

    // Keys.
    db.put_key(&a, 0, "anthropic", b"n", b"c", "sk-…1").unwrap();
    db.put_key(&a, 0, "anthropic", b"n2", b"c2", "sk-…2")
        .unwrap();
    assert_eq!(
        db.key(&a, 0, "anthropic").unwrap(),
        Some((b"n2".to_vec(), b"c2".to_vec()))
    );
    assert_eq!(db.key_hints(&a, 0).unwrap()[0]["hint"], "sk-…2");
    assert!(db.drop_key(&a, 0, "anthropic").unwrap());
    assert!(db.key(&a, 0, "anthropic").unwrap().is_none());

    // The ledger: only calls on the organisation's keys count against a budget.
    let u = usage(10, 5);
    db.add_call(&a, &call(ana, "org", &u, 1.5));
    db.add_call(&a, &call(ana, "own", &u, 4.0));
    assert!((db.org_spend(&a, ana, 0) - 1.5).abs() < 1e-9);
    let by_user = db.spend_by_user(&a, 0).unwrap();
    assert_eq!(by_user[0]["tokens"], 30);
    assert!((by_user[0]["org_cost_usd"].as_f64().unwrap() - 1.5).abs() < 1e-9);
    assert_eq!(db.spend_by_model(&a, 0).unwrap()[0]["model"], "anthropic/m");
    let days = db.spend_by_day(&a, 0, Some(ana)).unwrap();
    assert_eq!(days[0]["calls"], 2);
    assert_eq!(days[0]["day"].as_str().unwrap().len(), 10);
    assert!(db.spend_by_day(&a, 0, Some(bob)).unwrap().is_empty());

    // Conversations.
    db.upsert_conversation(&a, ana, "s1", "app");
    db.title_conversation(&a, ana, "s1", "  fix   the tests  please ");
    db.title_conversation(&a, ana, "s1", "second message");
    assert_eq!(
        db.conversations(&a, ana).unwrap()[0]["title"],
        "fix the tests please"
    );
    assert_eq!(
        db.conversation_project(&a, ana, "s1").as_deref(),
        Some("app")
    );
    assert!(db.rename_conversation(&a, ana, "s1", "Tests").unwrap());
    assert!(db.forget_conversation(&a, ana, "s1").unwrap());
    assert!(db.conversations(&a, ana).unwrap().is_empty());

    db.log(&a, "ana", "did", "x", "");
    assert_eq!(db.admin_log(&a, 10).unwrap()[0]["action"], "did");
}

/// Nothing of one organisation is visible to, or changeable from, another.
fn two_orgs(db: &Db) {
    let a = db.home_org().unwrap();
    let b = db.create_org("Beta", "beta").unwrap();
    assert!(db.create_org("Again", "beta").is_err());
    assert!(db.create_org("Bad", "Bad Slug").is_err());
    assert_ne!(a, b);
    assert_eq!(db.home_org().unwrap(), a);

    let ana = db.create_user(&a, "ana2", "", "admin", "h", "org").unwrap();
    let zed = db.create_user(&b, "zed", "", "admin", "h", "org").unwrap();
    assert_eq!(db.user(&b, zed).unwrap().unwrap().role, "owner");

    // Members.
    assert!(db.user(&b, ana).unwrap().is_none());
    assert!(db.member_by_name(&b, "ana2").unwrap().is_none());
    assert!(db.users(&b).unwrap().iter().all(|u| u.id != ana));
    assert!(db.users(&a).unwrap().iter().all(|u| u.id != zed));
    assert!(db
        .update_user(&b, ana, &patch(json!({"active": false})))
        .is_err());
    assert!(db.user(&a, ana).unwrap().unwrap().active);
    assert_eq!(db.sign_in_member(zed).unwrap().unwrap().org, b);

    // Settings and names.
    db.set_setting(&b, "default_model", &json!("openai/y"))
        .unwrap();
    assert_ne!(db.setting(&a, "default_model"), Some(json!("openai/y")));
    assert_eq!(db.org(&b).unwrap().name, "Beta");

    // Keys.
    db.put_key(&a, 0, "openai", b"n", b"secret-a", "a").unwrap();
    assert!(db.key(&b, 0, "openai").unwrap().is_none());
    assert!(db.key_hints(&b, 0).unwrap().is_empty());
    assert!(!db.drop_key(&b, 0, "openai").unwrap());
    db.put_key(&b, 0, "openai", b"n", b"secret-b", "b").unwrap();
    assert_eq!(db.key(&a, 0, "openai").unwrap().unwrap().1, b"secret-a");

    // Usage.
    let u = usage(1, 1);
    db.add_call(&a, &call(ana, "org", &u, 2.0));
    assert!(db.spend_by_user(&b, 0).unwrap().is_empty());
    assert!(db.spend_by_model(&b, 0).unwrap().is_empty());
    assert_eq!(db.org_spend(&b, ana, 0), 0.0);

    // Conversations.
    db.upsert_conversation(&a, ana, "c-a", "app");
    assert!(db.conversations(&b, ana).unwrap().is_empty());
    assert!(db.conversation_project(&b, ana, "c-a").is_none());
    assert!(!db.rename_conversation(&b, ana, "c-a", "x").unwrap());
    assert!(!db.forget_conversation(&b, ana, "c-a").unwrap());
    assert_eq!(db.conversations(&a, ana).unwrap().len(), 1);

    // Invites, terminals, the audit log.
    db.add_invite(
        &a,
        "cccccccccccc3",
        "invite",
        "eve",
        "member",
        None,
        ana,
        60,
    )
    .unwrap();
    assert!(db.invites(&b).unwrap().is_empty());
    assert!(!db.revoke_invite(&b, "cccccccccccc").unwrap());
    assert!(db.invite("cccccccccccc3").unwrap().is_some());
    db.add_cli_token(&a, "t-a", ana, "x", 60).unwrap();
    let tid = db.cli_tokens(&a, ana).unwrap()[0]["id"].as_i64().unwrap();
    assert!(db.cli_tokens(&b, ana).unwrap().is_empty());
    assert!(!db.drop_cli_token(&b, ana, tid).unwrap());
    db.log(&a, "ana2", "secret-action", "", "");
    assert!(db
        .admin_log(&b, 50)
        .unwrap()
        .iter()
        .all(|e| e["action"] != "secret-action"));

    // A session belongs to the organisation it was started in.
    db.add_web_session(&b, "s-zed", zed, 60, "").unwrap();
    assert_eq!(db.web_session_user("s-zed").unwrap().unwrap().org, b);
}

pub(crate) fn suite(db: &Db) {
    one_org(db);
    two_orgs(db);
}

#[test]
fn sqlite_store() {
    let d = tempfile::tempdir().unwrap();
    let db = sqlite::Sqlite::open(&d.path().join("t.db")).unwrap();
    suite(&db);
    // Reopening is a no-op.
    drop(db);
    let db = sqlite::Sqlite::open(&d.path().join("t.db")).unwrap();
    assert_eq!(db.user_count().unwrap(), 5);
}

#[test]
fn postgres_store() {
    let Ok(url) = std::env::var("VMAX_TEST_PG") else {
        eprintln!("VMAX_TEST_PG not set: skipping the Postgres store tests");
        return;
    };
    postgres::Postgres::reset_for_tests(&url).unwrap();
    let db = postgres::Postgres::open(&url).unwrap();
    suite(&db);

    // Row-level security holds even for a query that forgets its org_id.
    let a = db.home_org().unwrap();
    let b = db.member_by_name(&a, "ana").unwrap().unwrap().org;
    assert_eq!(b, a);
    let beta = db
        .sign_in_member(db.account_by_name("zed").unwrap().unwrap().id)
        .unwrap()
        .unwrap()
        .org;
    assert_eq!(db.count_as(&beta, "organisations").unwrap(), 1);
    assert_eq!(db.count_as(&beta, "memberships").unwrap(), 1);
    assert_eq!(db.count_as(&beta, "keys").unwrap(), 1);
    assert_eq!(db.count_as(&beta, "ledger").unwrap(), 0);
    assert_eq!(db.count_as(&beta, "conversations").unwrap(), 0);
    assert_eq!(db.count_as(&beta, "admin_log").unwrap(), 0);
    assert!(db.count_as(&a, "memberships").unwrap() >= 4);
    assert!(db.backup_to(std::path::Path::new("/tmp/x")).is_err());

    // Opening again runs no migration twice.
    drop(db);
    let db = postgres::Postgres::open(&url).unwrap();
    assert_eq!(db.user_count().unwrap(), 5);
}

#[test]
fn ids_and_urls() {
    let id = new_id();
    assert!(valid_id(&id));
    assert!(!valid_id("x' OR '1'='1"));
    assert!(new_id() > id, "UUIDv7 sorts by time");
    assert_eq!(
        redact_url("postgres://app:s3cret@db.internal:5432/vmax?sslmode=require"),
        "postgres://app:***@db.internal:5432/vmax?sslmode=require"
    );
    assert_eq!(redact_url("postgres://db/vmax"), "postgres://db/vmax");
    assert!(open(std::path::Path::new("/tmp"), Some("mysql://x")).is_err());
}

/// The schema of every V-max Server before organisations (0.11 to 0.19).
const LEGACY_SCHEMA: &str = r#"
CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT 'member', active INTEGER NOT NULL DEFAULT 1,
  pw_hash TEXT, key_mode TEXT NOT NULL DEFAULT 'org', budget_usd REAL, created INTEGER NOT NULL,
  last_login INTEGER, sso_sub TEXT);
CREATE TABLE web_sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created INTEGER NOT NULL, expires INTEGER NOT NULL, ip TEXT);
CREATE TABLE invites (token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, username TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member', user_id INTEGER, created_by INTEGER, created INTEGER NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE keys (owner INTEGER NOT NULL, provider TEXT NOT NULL, nonce BLOB NOT NULL, ct BLOB NOT NULL,
  hint TEXT NOT NULL, updated INTEGER NOT NULL, PRIMARY KEY (owner, provider));
CREATE TABLE ledger (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, user_id INTEGER NOT NULL, provider TEXT NOT NULL,
  model TEXT NOT NULL, key_mode TEXT NOT NULL, status INTEGER NOT NULL, ms INTEGER NOT NULL,
  input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0,
  cache_read_tokens INTEGER NOT NULL DEFAULT 0, cache_write_tokens INTEGER NOT NULL DEFAULT 0, cost_usd REAL NOT NULL DEFAULT 0);
CREATE INDEX ledger_user_ts ON ledger(user_id, ts);
CREATE TABLE conversations (id TEXT NOT NULL, user_id INTEGER NOT NULL, project TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL, updated INTEGER NOT NULL, PRIMARY KEY (user_id, id));
CREATE TABLE cli_tokens (id INTEGER PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL DEFAULT '',
  created INTEGER NOT NULL, expires INTEGER NOT NULL, last_used INTEGER);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE admin_log (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '');
"#;

#[test]
fn upgrade_from_before_organisations() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("vmax.db");
    let far = now() + 3600;
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(LEGACY_SCHEMA).unwrap();
        c.execute_batch(&format!(
            "INSERT INTO users(id, username, name, role, active, pw_hash, key_mode, budget_usd, created) VALUES
               (1, 'old-admin', 'Old', 'admin', 0, 'h1', 'org', NULL, 10),
               (2, 'ana', 'Ana', 'admin', 1, 'h2', 'org', 25.0, 20),
               (3, 'bob', '', 'member', 1, 'h3', 'own', NULL, 30);
             INSERT INTO web_sessions VALUES ('sess', 2, 1, {far}, '1.1.1.1');
             INSERT INTO invites VALUES ('inv', 'invite', 'cy', 'member', NULL, 2, 1, {far});
             INSERT INTO keys VALUES (0, 'anthropic', x'01', x'02', 'sk-…org', 5), (3, 'openai', x'03', x'04', 'sk-…bob', 6);
             INSERT INTO ledger(ts, user_id, provider, model, key_mode, status, ms, cost_usd) VALUES ({n}, 2, 'anthropic', 'm', 'org', 200, 5, 3.25);
             INSERT INTO conversations VALUES ('s1', 2, 'app', 'Fix it', 1, 2);
             INSERT INTO cli_tokens(token_hash, user_id, name, created, expires) VALUES ('vcli', 3, 'laptop', 1, {far});
             INSERT INTO settings VALUES ('default_model', '\"openai/gpt-5\"'), ('default_budget_usd', 'null');
             INSERT INTO admin_log(ts, actor, action) VALUES (1, 'cli', 'init');",
            n = now()
        ))
        .unwrap();
    }
    let db = sqlite::Sqlite::open(&path).unwrap();
    assert!(sqlite::pre_k_path(&path).exists(), "a copy is kept");
    let org = db.home_org().unwrap();

    // People keep their accounts, roles, budgets and status; the oldest active admin owns.
    let users = db.users(&org).unwrap();
    let get = |n: &str| users.iter().find(|u| u.username == n).unwrap().clone();
    assert_eq!(
        (get("old-admin").role.as_str(), get("old-admin").active),
        ("admin", false)
    );
    assert_eq!(
        (get("ana").role.as_str(), get("ana").budget_usd),
        ("owner", Some(25.0))
    );
    assert_eq!(
        (get("bob").role.as_str(), get("bob").key_mode.as_str()),
        ("member", "own")
    );
    assert_eq!(
        db.account_by_name("bob")
            .unwrap()
            .unwrap()
            .pw_hash
            .as_deref(),
        Some("h3")
    );

    // Signed-in browsers and terminals keep working.
    assert_eq!(db.web_session_user("sess").unwrap().unwrap().id, 2);
    assert_eq!(db.cli_token_user("vcli").unwrap().id, 3);
    assert_eq!(db.invite("inv").unwrap().unwrap().org, org);

    // Keys, usage, conversations, settings and the log move into the organisation.
    assert_eq!(db.key(&org, 0, "anthropic").unwrap().unwrap().1, vec![2]);
    assert_eq!(db.key_hints(&org, 3).unwrap()[0]["hint"], "sk-…bob");
    assert!((db.org_spend(&org, 2, 0) - 3.25).abs() < 1e-9);
    assert_eq!(db.conversations(&org, 2).unwrap()[0]["title"], "Fix it");
    assert_eq!(
        db.setting(&org, "default_model"),
        Some(json!("openai/gpt-5"))
    );
    assert_eq!(db.admin_log(&org, 5).unwrap()[0]["action"], "init");

    // New rows get fresh ids after the copied ones.
    let dee = db
        .create_user(&org, "dee", "", "member", "h", "org")
        .unwrap();
    assert_eq!(dee, 4);

    // Opening again changes nothing.
    drop(db);
    let db = sqlite::Sqlite::open(&path).unwrap();
    assert_eq!(db.users(&db.home_org().unwrap()).unwrap().len(), 4);
}

#[test]
fn refuses_a_newer_schema() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("vmax.db");
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch("PRAGMA user_version=99;").unwrap();
    }
    let e = sqlite::Sqlite::open(&path).err().unwrap().to_string();
    assert!(e.contains("newer V-max"), "{e}");
}
