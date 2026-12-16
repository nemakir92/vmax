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
    db.put_key(&a, 0, "anthropic", b"n", b"c", 0, "sk-…1")
        .unwrap();
    db.put_key(&a, 0, "anthropic", b"n2", b"c2", 0, "sk-…2")
        .unwrap();
    assert_eq!(
        db.key(&a, 0, "anthropic").unwrap(),
        Some(SealedKey {
            nonce: b"n2".to_vec(),
            ct: b"c2".to_vec(),
            wrap: 0
        })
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
    db.put_key(&a, 0, "openai", b"n", b"secret-a", 0, "a")
        .unwrap();
    assert!(db.key(&b, 0, "openai").unwrap().is_none());
    assert!(db.key_hints(&b, 0).unwrap().is_empty());
    assert!(!db.drop_key(&b, 0, "openai").unwrap());
    db.put_key(&b, 0, "openai", b"n", b"secret-b", 0, "b")
        .unwrap();
    assert_eq!(db.key(&a, 0, "openai").unwrap().unwrap().ct, b"secret-a");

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

    // Projects and teams.
    let pa = db.ensure_project(&a, ana, "secret-app").unwrap();
    assert!(db.project(&b, &pa.id).unwrap().is_none());
    assert!(db.projects(&b).unwrap().iter().all(|p| p.id != pa.id));
    let share = ProjectPatch::parse(&json!({"visibility": "org"})).unwrap();
    assert!(!db.update_project(&b, &pa.id, &share).unwrap());
    assert!(!db.delete_project(&b, &pa.id).unwrap());
    assert_eq!(
        db.project(&a, &pa.id).unwrap().unwrap().visibility,
        "private"
    );
    assert!(
        db.ensure_project(&b, ana, "sneaky").is_err(),
        "ana is not in b"
    );
    db.upsert_conversation(&a, ana, "c-p", "secret-app");
    assert!(db.project_conversations(&b, &pa.id).unwrap().is_empty());
    assert_eq!(db.project_conversations(&a, &pa.id).unwrap().len(), 1);
    let ta = db.create_team(&a, "A team").unwrap();
    let tb = db.create_team(&b, "A team").unwrap();
    assert!(db.teams(&b).unwrap().iter().all(|t| t.id != ta));
    assert!(!db.rename_team(&b, &ta, "x").unwrap());
    assert!(!db.delete_team(&b, &ta).unwrap());
    assert!(!db.set_team_members(&b, &ta, &[zed]).unwrap());
    assert!(
        db.set_team_members(&b, &tb, &[ana]).is_err(),
        "ana is not in b"
    );
    assert!(
        db.set_team_members(&a, &ta, &[zed]).is_err(),
        "zed is not in a"
    );
    let to_b_team = ProjectPatch::parse(&json!({"visibility": "team", "team_id": tb})).unwrap();
    assert!(db.update_project(&a, &pa.id, &to_b_team).is_err());
    assert!(db.teams_of(&b, ana).unwrap().is_empty());

    // Data keys and stored keys.
    assert!(db.set_org_dek(&b, b"nb", b"kb").unwrap());
    assert_ne!(db.org_dek(&a).unwrap(), db.org_dek(&b).unwrap());
    assert!(
        !db.rewrap_key(&b, 0, "openai", b"n", b"x", b"y", 1)
            .unwrap_or(false)
            || db.key(&b, 0, "openai").unwrap().unwrap().ct == b"y"
    );
    assert_eq!(db.key(&a, 0, "openai").unwrap().unwrap().ct, b"secret-a");

    // API keys.
    let ka = db
        .create_api_key(&a, ana, "a-key", "vk_a", "hash-a-key", "read", None)
        .unwrap();
    assert!(db.api_keys(&b, None).unwrap().iter().all(|k| k.id != ka));
    assert!(!db.drop_api_key(&b, &ka, None).unwrap());
    assert!(db
        .create_api_key(&b, ana, "x", "vk_b", "hash-b-x", "read", None)
        .is_err());
    assert_eq!(db.api_key_user("hash-a-key").unwrap().0.org, a);

    // Operator lookups.
    assert_eq!(db.org_by_slug("beta").unwrap(), Some(b.clone()));
    assert!(db.org_by_slug("nope").unwrap().is_none());
    assert_eq!(db.orgs().unwrap().len(), 2);

    // A session belongs to the organisation it was started in.
    db.add_web_session(&b, "s-zed", zed, 60, "").unwrap();
    assert_eq!(db.web_session_user("s-zed").unwrap().unwrap().org, b);
}

/// Projects, teams, sharing and the viewer role, within one organisation.
fn projects_and_teams(db: &Db) {
    let a = db.home_org().unwrap();
    let own = db.create_user(&a, "pat", "", "member", "h", "org").unwrap();
    let mate = db.create_user(&a, "mia", "", "member", "h", "org").unwrap();
    let outsider = db.create_user(&a, "oz", "", "member", "h", "org").unwrap();
    let viewer = db.create_user(&a, "vic", "", "viewer", "h", "org").unwrap();
    let as_user = |id| db.user(&a, id).unwrap().unwrap();
    assert!(!as_user(viewer).can_run());
    assert!(as_user(own).can_run());
    db.update_user(&a, outsider, &patch(json!({"role": "viewer"})))
        .unwrap();
    db.update_user(&a, outsider, &patch(json!({"role": "member"})))
        .unwrap();

    // A folder someone works in becomes a private project; asking again returns the same one.
    db.upsert_conversation(&a, own, "c1", "app");
    let p = db.ensure_project(&a, own, "app").unwrap();
    assert_eq!(db.ensure_project(&a, own, "app").unwrap().id, p.id);
    assert_eq!(
        (p.visibility.as_str(), p.owner_name.as_str()),
        ("private", "pat")
    );
    assert!(db.ensure_project(&a, own, "").is_err());
    // Conversations from before the record joined it; new ones join it at once.
    db.upsert_conversation(&a, own, "c2", "app");
    let convs = db.project_conversations(&a, &p.id).unwrap();
    assert_eq!(convs.len(), 2);
    assert_eq!(convs[0]["user"], "pat");
    // Another person's folder of the same name is a different project.
    let theirs = db.ensure_project(&a, mate, "app").unwrap();
    assert_ne!(theirs.id, p.id);

    let teams_of = |id| db.teams_of(&a, id).unwrap();
    let readable = |pr: &Project, id| pr.readable_by(&as_user(id), &teams_of(id));
    assert!(readable(&p, own) && !readable(&p, mate) && !readable(&p, viewer));

    // Teams.
    let t = db.create_team(&a, " Platform ").unwrap();
    assert!(db.create_team(&a, "Platform").is_err());
    assert!(db.create_team(&a, "  ").is_err());
    assert!(db.set_team_members(&a, &t, &[own, mate, viewer]).unwrap());
    assert!(db.set_team_members(&a, &t, &[own, 999_999]).is_err());
    assert_eq!(db.teams(&a).unwrap()[0].members, vec![own, mate, viewer]);
    assert_eq!(teams_of(mate), vec![t.clone()]);
    assert!(db.rename_team(&a, &t, "Platform team").unwrap());
    assert_eq!(db.teams(&a).unwrap()[0].name, "Platform team");
    assert!(!db.set_team_members(&a, &new_id(), &[own]).unwrap());

    // Sharing with the team, then the organisation.
    let share = |v| ProjectPatch::parse(&v).unwrap();
    assert!(db
        .update_project(&a, &p.id, &share(json!({"visibility": "team"})))
        .is_err());
    assert!(db
        .update_project(
            &a,
            &p.id,
            &share(json!({"visibility": "team", "team_id": new_id()}))
        )
        .is_err());
    assert!(db
        .update_project(
            &a,
            &p.id,
            &share(json!({"visibility": "team", "team_id": t, "repo_url": "https://github.com/acme/app", "default_branch": "main"}))
        )
        .unwrap());
    let p = db.project(&a, &p.id).unwrap().unwrap();
    assert_eq!(
        (p.repo_url.as_str(), p.default_branch.as_str()),
        ("https://github.com/acme/app", "main")
    );
    assert!(readable(&p, mate) && readable(&p, viewer) && !readable(&p, outsider));
    assert!(p.manageable_by(&as_user(own)) && !p.manageable_by(&as_user(mate)));
    assert!(ProjectPatch::parse(&json!({"repo_url": "file:///etc"})).is_err());
    assert!(ProjectPatch::parse(&json!({"default_branch": "-x"})).is_err());
    assert!(ProjectPatch::parse(&json!({"visibility": "public"})).is_err());
    db.update_project(&a, &p.id, &share(json!({"visibility": "org"})))
        .unwrap();
    assert!(readable(&db.project(&a, &p.id).unwrap().unwrap(), outsider));

    // Deleting a team makes its projects private again.
    db.update_project(
        &a,
        &p.id,
        &share(json!({"visibility": "team", "team_id": t})),
    )
    .unwrap();
    assert!(db.delete_team(&a, &t).unwrap());
    assert!(!db.delete_team(&a, &t).unwrap());
    let p = db.project(&a, &p.id).unwrap().unwrap();
    assert_eq!(
        (p.visibility.as_str(), p.team_id.clone()),
        ("private", None)
    );
    assert!(teams_of(mate).is_empty());

    // Removing the record keeps the conversations, unlinked.
    assert!(db.delete_project(&a, &p.id).unwrap());
    assert!(db.project(&a, &p.id).unwrap().is_none());
    assert!(db.project_conversations(&a, &p.id).unwrap().is_empty());
    assert_eq!(db.conversations(&a, own).unwrap().len(), 2);
    assert!(db.projects(&a).unwrap().iter().any(|x| x.id == theirs.id));
}

/// Data keys: one per organisation, set once; old keys re-wrapped only if unchanged.
fn data_keys(db: &Db) {
    let a = db.home_org().unwrap();
    assert!(db.org_dek(&a).unwrap().is_none());
    assert!(db.set_org_dek(&a, b"n1", b"k1").unwrap());
    assert!(!db.set_org_dek(&a, b"n2", b"k2").unwrap());
    assert_eq!(
        db.org_dek(&a).unwrap(),
        Some((b"n1".to_vec(), b"k1".to_vec()))
    );
    db.put_key(&a, 0, "old", b"nonce-old", b"ct", 0, "x")
        .unwrap();
    db.put_key(&a, 0, "new", b"nonce-new", b"ct", 1, "x")
        .unwrap();
    let un = db.unwrapped_keys(&a).unwrap();
    assert_eq!(un.len(), 1);
    assert_eq!(un[0].1, "old");
    assert!(!db
        .rewrap_key(&a, 0, "old", b"stale", b"n", b"c", 1)
        .unwrap());
    assert!(db
        .rewrap_key(&a, 0, "old", b"nonce-old", b"n", b"c", 1)
        .unwrap());
    assert_eq!(db.key(&a, 0, "old").unwrap().unwrap().wrap, 1);
    assert!(db.unwrapped_keys(&a).unwrap().is_empty());
    db.drop_key(&a, 0, "old").unwrap();
    db.drop_key(&a, 0, "new").unwrap();
}

/// API keys act as their member while that member is active and the key unexpired.
fn api_keys(db: &Db) {
    let a = db.home_org().unwrap();
    let kim = db.create_user(&a, "kim", "", "member", "h", "org").unwrap();
    let id = db
        .create_api_key(&a, kim, "ci", "vk_abcd1234", "hash-kim", "read run", None)
        .unwrap();
    assert!(db
        .create_api_key(&a, 999_999, "x", "vk_x", "hash-x", "read", None)
        .is_err());
    let (u, k) = db.api_key_user("hash-kim").unwrap();
    assert_eq!(
        (u.id, k.id.as_str(), k.scopes.as_str(), &u.org),
        (kim, id.as_str(), "read run", &a)
    );
    assert!(db.api_key_user("nope").is_none());
    assert_eq!(db.api_keys(&a, Some(kim)).unwrap()[0].name, "ci");
    assert!(db.api_keys(&a, None).unwrap().iter().any(|k| k.id == id));
    // Expired keys don't work.
    db.create_api_key(
        &a,
        kim,
        "old",
        "vk_old",
        "hash-old",
        "read",
        Some(now() - 1),
    )
    .unwrap();
    assert!(db.api_key_user("hash-old").is_none());
    // Only the owner's own key can be revoked through their user id.
    assert!(!db.drop_api_key(&a, &id, Some(kim + 1)).unwrap());
    assert!(db.drop_api_key(&a, &id, Some(kim)).unwrap());
    assert!(db.api_key_user("hash-kim").is_none());
    // Disabling a member revokes their keys.
    db.create_api_key(&a, kim, "ci2", "vk_2", "hash-kim2", "read", None)
        .unwrap();
    db.update_user(&a, kim, &patch(json!({"active": false})))
        .unwrap();
    assert!(db.api_key_user("hash-kim2").is_none());
    assert!(db
        .api_keys(&a, Some(kim))
        .unwrap()
        .iter()
        .all(|k| k.name != "ci2"));
}

/// Tasks belong to a project of their creator's, stay in their organisation, and the scheduler
/// sees every organisation's queue.
fn tasks(db: &Db) {
    let a = db.home_org().unwrap();
    let b = db.create_org("Tasks B", "tasks-b").unwrap();
    let tia = db.create_user(&a, "tia", "", "member", "h", "org").unwrap();
    let tom = db.create_user(&a, "tom", "", "member", "h", "org").unwrap();
    let bo = db
        .create_user(&b, "bo-tasks", "", "member", "h", "org")
        .unwrap();
    let pa = db.ensure_project(&a, tia, "site").unwrap();
    let pb = db.ensure_project(&b, bo, "api").unwrap();
    let new_task = |id: &str, project: &str, user: i64| Task {
        id: id.into(),
        project_id: project.into(),
        user_id: user,
        title: "Fix the footer".into(),
        prompt: "Fix the footer".into(),
        mode: "accept-edits".into(),
        status: "queued".into(),
        branch: format!("vmax/task-{id}"),
        created: now(),
        ..Default::default()
    };
    let ta = new_task("ta1", &pa.id, tia);
    db.create_task(&a, &ta).unwrap();
    // Only in a project of one's own, in the same organisation.
    assert!(db.create_task(&a, &new_task("ta2", &pa.id, tom)).is_err());
    assert!(db.create_task(&a, &new_task("ta3", &pb.id, tia)).is_err());
    assert!(db.create_task(&b, &new_task("ta4", &pa.id, tia)).is_err());
    db.create_task(&b, &new_task("tb1", &pb.id, bo)).unwrap();
    let got = db.task(&a, "ta1").unwrap().unwrap();
    assert_eq!(
        (
            got.project.as_str(),
            got.username.as_str(),
            got.status.as_str()
        ),
        ("site", "tia", "queued")
    );
    // Another organisation sees nothing of it, and can't change or delete it.
    assert!(db.task(&b, "ta1").unwrap().is_none());
    assert!(db.tasks(&b).unwrap().iter().all(|t| t.id != "ta1"));
    let mut hijack = got.clone();
    hijack.status = "done".into();
    assert!(!db.save_task(&b, &hijack).unwrap());
    assert!(!db.delete_task(&b, "ta1").unwrap());
    // The scheduler sees both queues, each with its organisation.
    let q = db.queued_tasks().unwrap();
    assert!(q.iter().any(|(o, t)| t.id == "ta1" && o == &a));
    assert!(q.iter().any(|(o, t)| t.id == "tb1" && o == &b));
    // A run saves what it did.
    let mut t = got;
    t.status = "running".into();
    t.base = Some("abc1234".into());
    t.started = Some(now());
    assert!(db.save_task(&a, &t).unwrap());
    assert!(db
        .queued_tasks()
        .unwrap()
        .iter()
        .all(|(_, t)| t.id != "ta1"));
    // A restart stops what was running, in every organisation.
    assert!(db.stop_unfinished_tasks("the server restarted").unwrap() >= 1);
    let t = db.task(&a, "ta1").unwrap().unwrap();
    assert_eq!(t.status, "stopped");
    assert_eq!(t.error.as_deref(), Some("the server restarted"));
    assert_eq!(t.base.as_deref(), Some("abc1234"));
    assert!(db.tasks(&a).unwrap().iter().any(|t| t.id == "ta1"));
    // Removing the project's record removes its tasks.
    assert!(db.delete_project(&b, &pb.id).unwrap());
    assert!(db.task(&b, "tb1").unwrap().is_none());
    assert!(db.delete_task(&a, "ta1").unwrap());
    assert!(db.task(&a, "ta1").unwrap().is_none());
}

pub(crate) fn suite(db: &Db) {
    one_org(db);
    api_keys(db);
    projects_and_teams(db);
    data_keys(db);
    two_orgs(db);
    tasks(db);
}

#[test]
fn sqlite_store() {
    let d = tempfile::tempdir().unwrap();
    let db = sqlite::Sqlite::open(&d.path().join("t.db")).unwrap();
    suite(&db);
    // Reopening is a no-op.
    drop(db);
    let db = sqlite::Sqlite::open(&d.path().join("t.db")).unwrap();
    assert_eq!(db.user_count().unwrap(), 13);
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
    assert_eq!(db.count_as(&beta, "teams").unwrap(), 1);
    assert_eq!(db.count_as(&beta, "team_members").unwrap(), 0);
    assert_eq!(db.count_as(&beta, "projects").unwrap(), 0);
    assert_eq!(db.count_as(&beta, "api_keys").unwrap(), 0);
    assert!(db.count_as(&a, "projects").unwrap() >= 2);
    assert_eq!(db.count_as(&beta, "ledger").unwrap(), 0);
    assert_eq!(db.count_as(&beta, "conversations").unwrap(), 0);
    assert_eq!(db.count_as(&beta, "admin_log").unwrap(), 0);
    assert!(db.count_as(&a, "memberships").unwrap() >= 8);
    assert!(db.backup_to(std::path::Path::new("/tmp/x")).is_err());

    // Opening again runs no migration twice.
    drop(db);
    let db = postgres::Postgres::open(&url).unwrap();
    assert_eq!(db.user_count().unwrap(), 13);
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
    assert_eq!(db.key(&org, 0, "anthropic").unwrap().unwrap().ct, vec![2]);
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

#[test]
fn upgrade_from_k1() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("vmax.db");
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(sqlite::V1).unwrap();
        c.execute_batch(
            "INSERT INTO organisations(id, slug, name, settings, created) VALUES('0190a0a0-0000-7000-8000-000000000001', 'default', 'Acme', '{}', 1);
             INSERT INTO users(id, username, name, pw_hash, created) VALUES(1, 'ana', 'Ana', 'h', 1);
             INSERT INTO memberships(org_id, user_id, role, created) VALUES('0190a0a0-0000-7000-8000-000000000001', 1, 'owner', 1);
             INSERT INTO keys(org_id, owner, provider, nonce, ct, hint, updated) VALUES('0190a0a0-0000-7000-8000-000000000001', 0, 'anthropic', x'01', x'02', 'h', 1);
             INSERT INTO conversations(org_id, id, user_id, project, title, created, updated) VALUES('0190a0a0-0000-7000-8000-000000000001', 's1', 1, 'app', 'Old chat', 1, 1);
             PRAGMA user_version=1;",
        )
        .unwrap();
    }
    let db = sqlite::Sqlite::open(&path).unwrap();
    let org = db.home_org().unwrap();
    // Keys keep working and are marked as still under the master key, for re-wrapping.
    assert_eq!(db.key(&org, 0, "anthropic").unwrap().unwrap().wrap, 0);
    assert_eq!(db.unwrapped_keys(&org).unwrap().len(), 1);
    // The folder's project picks up the conversation held in it.
    let p = db.ensure_project(&org, 1, "app").unwrap();
    assert_eq!(
        db.project_conversations(&org, &p.id).unwrap()[0]["title"],
        "Old chat"
    );
    let v: i64 = rusqlite::Connection::open(&path)
        .unwrap()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, sqlite::SCHEMA_VERSION);
}
