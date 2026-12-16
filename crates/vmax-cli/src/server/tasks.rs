//! Background tasks (Project K, K5): an agent run in its own sandbox, in its own copy of a
//! project (a Git worktree inside the person's workspace), on its own branch.
//!
//! A task is queued, picked up by the scheduler when the server and the organisation have room,
//! and run like a session nobody watches. When it needs an answer (an approval, a plan) it
//! waits as `needs_input` until someone answers on the task board. When the agent finishes,
//! whatever it left uncommitted is committed on the task's branch, which stays for the person to
//! review, merge or push. A follow-up message runs it again in the same copy and conversation.
//!
//! Git runs only inside the person's sandbox (`vmax task-git`), never in the server: a
//! repository's settings could make Git run commands, and the server must never run code a
//! sandbox wrote.

use super::db::{now, OrgScope, Task, User};
use super::runner::{Client, Policy, Runner};
use super::AppState;
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{broadcast, Notify};

/// Told to the agent with the first message of every task.
pub fn task_note(branch: &str) -> String {
    format!(
        "\n\n---\nYou are running as a background task. Nobody is watching: work on your own until the \
         task is done. You are in a separate Git worktree of the project, on the branch `{branch}`; the \
         person's own checkout is not affected. Commit your work on this branch with clear messages \
         (anything left uncommitted is committed for you at the end). Don't push or switch branches. \
         End with a short summary of what you changed and anything the person should check."
    )
}

/// Most of one reply or output kept in a task's log.
const LOG_TEXT: usize = 20_000;
/// A task's log stops growing at this size.
const LOG_MAX_BYTES: u64 = 8 << 20;
/// How long a Git step in the sandbox may take.
const GIT_WAIT: Duration = Duration::from_secs(180);

#[derive(Default)]
pub struct Tasks {
    live: Mutex<HashMap<String, Arc<Live>>>,
    wake: Notify,
}

/// A task that is running now.
pub struct Live {
    pub org: OrgScope,
    pub user: i64,
    /// (event name, data) for anyone following the task.
    pub events: broadcast::Sender<(String, Value)>,
    cancel: Notify,
    cancelled: AtomicBool,
    seq: AtomicU64,
    log: PathBuf,
}

impl Live {
    fn emit(&self, name: &str, data: Value) {
        let _ = self.events.send((name.to_string(), data));
    }

    /// Adds a line to the task's log and tells followers.
    fn record(&self, mut entry: Value) {
        let n = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        entry["n"] = json!(n);
        entry["ts"] = json!(now());
        if std::fs::metadata(&self.log)
            .map(|m| m.len() < LOG_MAX_BYTES)
            .unwrap_or(true)
        {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.log)
            {
                let _ = writeln!(f, "{entry}");
            }
        }
        self.emit("task/log", entry);
    }
}

impl Tasks {
    /// Look at the queue now (a task was added or finished).
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    pub fn live(&self, id: &str) -> Option<Arc<Live>> {
        self.live.lock().unwrap().get(id).cloned()
    }

    pub fn running(&self) -> usize {
        self.live.lock().unwrap().len()
    }

    /// Stops every running task of a member (disabled, for one).
    pub fn cancel_user(&self, org: &OrgScope, user: i64) {
        let ids: Vec<String> = self
            .live
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, l)| &l.org == org && l.user == user)
            .map(|(id, _)| id.clone())
            .collect();
        for id in ids {
            self.cancel(&id);
        }
    }

    /// Stops a running task. False if it isn't running.
    pub fn cancel(&self, id: &str) -> bool {
        match self.live(id) {
            Some(l) => {
                l.cancelled.store(true, Ordering::SeqCst);
                l.cancel.notify_one();
                true
            }
            None => false,
        }
    }
}

/// The folder holding tasks' logs.
pub fn dir(data: &Path) -> PathBuf {
    data.join("tasks")
}

fn safe_id(id: &str) -> bool {
    super::db::valid_id(id)
}

/// The task's log: what the agent said and did, one JSON object a line.
pub fn log_path(data: &Path, id: &str) -> PathBuf {
    dir(data).join(format!("{id}.jsonl"))
}

/// Log entries after `after`, at most `limit`.
pub fn read_log(data: &Path, id: &str, after: u64, limit: usize) -> Vec<Value> {
    if !safe_id(id) {
        return vec![];
    }
    let Ok(t) = std::fs::read_to_string(log_path(data, id)) else {
        return vec![];
    };
    t.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["n"].as_u64().unwrap_or(0) > after)
        .take(limit)
        .collect()
}

/// Removes a task's files on the server (its log and its sandbox's error log).
pub fn remove_files(data: &Path, id: &str) {
    if safe_id(id) {
        let _ = std::fs::remove_file(log_path(data, id));
        let _ = std::fs::remove_file(dir(data).join(format!("{id}.log")));
        let _ = std::fs::remove_file(dir(data).join(format!("{id}.log.1")));
    }
}

fn clip(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut cut = n;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &s[..cut])
}

/// A task as the API shows it.
pub fn task_json(st: &AppState, t: &Task) -> Value {
    let pending: Vec<Value> = if t.status == "needs_input" {
        st.runners
            .task(&t.id)
            .map(|r| r.pending_requests())
            .unwrap_or_default()
            .into_iter()
            .map(|n| {
                let mut p = n["params"].clone();
                p["kind"] = json!(n["method"]
                    .as_str()
                    .unwrap_or("")
                    .trim_end_matches("/request"));
                p
            })
            .collect()
    } else {
        vec![]
    };
    json!({
        "id": t.id, "project_id": t.project_id, "project": t.project, "user": t.username,
        "title": t.title, "prompt": t.prompt, "model": t.model, "permission_mode": t.mode,
        "status": t.status, "branch": t.branch, "base": t.base, "head": t.head,
        "changes": t.changes.as_deref().and_then(|c| serde_json::from_str::<Value>(c).ok()),
        "result": t.result, "error": t.error, "cost_usd": t.cost_usd, "session_id": t.session_id,
        "follow_up_queued": t.next_message.is_some(),
        "created": t.created, "started": t.started, "finished": t.finished,
        "pending": pending,
    })
}

/// Runs one `vmax task-git` step in the person's sandbox and returns its JSON.
pub async fn git_step(st: &AppState, user: &User, args: &[&str]) -> Result<Value> {
    let rs = st.runtime_settings(&user.org);
    let mut a = vec!["task-git".to_string()];
    a.extend(args.iter().map(|s| s.to_string()));
    let (ok, out, err) = st
        .runners
        .run_once(
            &user.org,
            user.id,
            &user.username,
            &st.launch(user, &rs),
            a,
            GIT_WAIT,
        )
        .await?;
    if !ok {
        let msg = err
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("the Git step failed")
            .trim()
            .to_string();
        bail!("{msg}");
    }
    serde_json::from_str(out.trim()).map_err(|_| anyhow!("unexpected output from the Git step"))
}

/// Picks queued tasks up while the server and their organisations have room.
pub async fn scheduler(st: Arc<AppState>) {
    loop {
        if let Err(e) = tick(&st) {
            eprintln!("vmax server: task queue: {e:#}");
        }
        if st.tasks.running() > 0 {
            st.touch();
        }
        tokio::select! {
            _ = st.tasks.wake.notified() => {}
            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
        }
    }
}

fn tick(st: &Arc<AppState>) -> Result<()> {
    let max = st.cfg.tasks.max_parallel.max(1);
    if st.tasks.running() >= max {
        return Ok(());
    }
    for (org, mut t) in st.db.queued_tasks()? {
        if st.tasks.running() >= max {
            break;
        }
        if st.tasks.live(&t.id).is_some() {
            continue;
        }
        if let Some(lim) = st.org_limits(&org).tasks {
            let n = st
                .tasks
                .live
                .lock()
                .unwrap()
                .values()
                .filter(|l| l.org == org)
                .count() as u64;
            if n >= lim {
                continue;
            }
        }
        let user = match st.db.user(&org, t.user_id)? {
            Some(u) if u.active && u.can_run() => u,
            _ => {
                t.status = "failed".into();
                t.error = Some("the member who made this task can no longer run it".into());
                t.finished = Some(now());
                st.db.save_task(&org, &t)?;
                continue;
            }
        };
        std::fs::create_dir_all(dir(&st.data))?;
        let log = log_path(&st.data, &t.id);
        let seq = read_log(&st.data, &t.id, 0, usize::MAX)
            .last()
            .and_then(|v| v["n"].as_u64())
            .unwrap_or(0);
        let live = Arc::new(Live {
            org: org.clone(),
            user: user.id,
            events: broadcast::channel(512).0,
            cancel: Notify::new(),
            cancelled: AtomicBool::new(false),
            seq: AtomicU64::new(seq),
            log,
        });
        st.tasks
            .live
            .lock()
            .unwrap()
            .insert(t.id.clone(), live.clone());
        let st2 = st.clone();
        tokio::spawn(async move {
            run(st2, org, t, user, live).await;
        });
    }
    Ok(())
}

fn save(st: &AppState, org: &OrgScope, t: &Task, live: &Live) {
    if let Err(e) = st.db.save_task(org, t) {
        eprintln!("vmax server: saving task {}: {e:#}", t.id);
    }
    live.emit("task/status", task_json(st, t));
}

/// One run of a task, from the queue to done, failed or stopped.
async fn run(st: Arc<AppState>, org: OrgScope, mut t: Task, user: User, live: Arc<Live>) {
    t.status = "running".into();
    t.started.get_or_insert(now());
    t.finished = None;
    t.error = None;
    save(&st, &org, &t, &live);
    st.db
        .log(&org, &user.username, "task-started", &t.title, &t.id);

    let outcome = run_agent(&st, &org, &mut t, &user, &live).await;
    // Whatever happened, stop the sandbox before Git looks at the copy.
    if let Some(r) = st.runners.task(&t.id) {
        r.stop();
        for _ in 0..100 {
            if !r.alive() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    let cancelled = live.cancelled.load(Ordering::SeqCst);
    match outcome {
        Ok(result) => {
            t.status = "done".into();
            t.result = Some(clip(&result, LOG_TEXT));
        }
        Err(_) if cancelled => {
            t.status = "stopped".into();
            t.error = Some("stopped by request".into());
        }
        Err(e) => {
            t.status = "failed".into();
            t.error = Some(format!("{e:#}"));
        }
    }
    // Commit what the agent left and describe the branch.
    if let Some(base) = t.base.clone() {
        let msg = if t.status == "done" {
            t.title.clone()
        } else {
            format!("{} (unfinished: {})", t.title, t.status)
        };
        match git_step(
            &st,
            &user,
            &["finish", "--id", &t.id, "--base", &base, "--message", &msg],
        )
        .await
        {
            Ok(v) => {
                t.head = v["head"].as_str().map(String::from);
                t.changes = Some(
                    json!({"commits": v["commits"], "files": v["files"], "insertions": v["insertions"],
                           "deletions": v["deletions"]})
                    .to_string(),
                );
            }
            Err(e) => {
                let note = format!("saving the changes on the branch failed: {e:#}");
                t.error = Some(match t.error.take() {
                    Some(prev) => format!("{prev}; {note}"),
                    None => note,
                });
            }
        }
    }
    t.finished = Some(now());
    live.record(json!({"type": "status", "status": t.status, "error": t.error}));
    save(&st, &org, &t, &live);
    st.db.log(
        &org,
        &user.username,
        &format!("task-{}", t.status),
        &t.title,
        &t.id,
    );
    st.tasks.live.lock().unwrap().remove(&t.id);
    live.emit("task/end", json!({"status": t.status}));
    st.tasks.wake();
}

fn policy(st: &AppState, org: &OrgScope) -> Policy {
    let rs = st.runtime_settings(org);
    Policy {
        allowed_modes: rs.allowed_modes,
        allowed_models: rs.allowed_models,
    }
}

/// Prepares the copy, starts the sandbox and talks to the agent until it is done. Returns its
/// last reply.
async fn run_agent(
    st: &Arc<AppState>,
    org: &OrgScope,
    t: &mut Task,
    user: &User,
    live: &Arc<Live>,
) -> Result<String> {
    let prep = git_step(
        st,
        user,
        &[
            "prepare",
            "--project",
            &t.project,
            "--id",
            &t.id,
            "--branch",
            &t.branch,
        ],
    )
    .await?;
    if t.base.is_none() {
        t.base = prep["base"].as_str().map(String::from);
        st.db.save_task(org, t)?;
    }
    let rs = st.runtime_settings(org);
    let runner = st
        .runners
        .start_task(org, user.id, &user.username, &t.id, st.launch(user, &rs))
        .await?;
    // One connection listens; another makes calls (a call drops what arrives meanwhile).
    let mut events = Client::attach(runner.clone());
    let mut ctl = Client::attach(runner.clone());
    let pol = policy(st, org);
    let wait = Duration::from_secs(120);
    let mut params = json!({"project": "", "permissionMode": t.mode});
    if let Some(m) = &t.model {
        params["model"] = json!(m);
    }
    if let Some(s) = &t.session_id {
        params["resume"] = json!(s);
    }
    let res = ctl
        .call("session/create", params, &*st.db, &pol, wait)
        .await?;
    let sid = res["sessionId"].as_str().unwrap_or("").to_string();
    if sid.is_empty() {
        bail!("the agent didn't start a session");
    }
    if t.session_id.as_deref() != Some(&sid) {
        t.session_id = Some(sid.clone());
        st.db.save_task(org, t)?;
    }
    let text = match t.next_message.take() {
        Some(m) => m,
        None => format!("{}{}", t.prompt, task_note(&t.branch)),
    };
    live.record(json!({"type": "user", "text": clip(&text, LOG_TEXT)}));
    ctl.call(
        "session/send",
        json!({"sessionId": sid, "text": text}),
        &*st.db,
        &pol,
        wait,
    )
    .await?;
    st.db.save_task(org, t)?;

    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(st.cfg.tasks.max_minutes.max(1) * 60);
    let input_wait = Duration::from_secs(st.cfg.tasks.input_wait_minutes.max(1) * 60);
    let mut waiting_since: Option<tokio::time::Instant> = None;
    loop {
        let input_deadline = waiting_since.map(|w| w + input_wait);
        let msg = tokio::select! {
            m = events.next_message() => m,
            _ = tokio::time::sleep_until(deadline) => {
                let _ = ctl.call("session/interrupt", json!({"sessionId": sid}), &*st.db, &pol, wait).await;
                bail!("stopped after {} minutes (the server's limit for a task)", st.cfg.tasks.max_minutes);
            }
            _ = async {
                match input_deadline {
                    Some(d) => tokio::time::sleep_until(d).await,
                    None => std::future::pending().await,
                }
            } => {
                bail!("stopped after waiting {} minutes for an answer", st.cfg.tasks.input_wait_minutes);
            }
            _ = live.cancel.notified() => {
                let _ = ctl.call("session/interrupt", json!({"sessionId": sid}), &*st.db, &pol, wait).await;
                bail!("stopped by request");
            }
        };
        let Some(m) = msg else {
            bail!("the task's sandbox stopped");
        };
        let method = m["method"].as_str().unwrap_or("");
        let p = &m["params"];
        match method {
            "server/runnerStopped" => {
                bail!(
                    "the task's sandbox stopped ({})",
                    p["reason"].as_str().unwrap_or("?")
                )
            }
            "approval/request" | "plan/request" | "confirm/request"
                if p["sessionId"] == json!(sid) =>
            {
                live.record(json!({"type": "request", "kind": method.trim_end_matches("/request"),
                                   "summary": p["summary"].as_str().or(p["question"].as_str()).unwrap_or("a plan to approve"),
                                   "tool": p["tool"], "request_id": p["requestId"]}));
                if t.status != "needs_input" {
                    t.status = "needs_input".into();
                    save(st, org, t, live);
                }
                waiting_since.get_or_insert(tokio::time::Instant::now());
            }
            "server/answered" => {
                live.record(json!({"type": "answered", "request_id": p["requestId"]}));
                if runner_waiting(&runner, &sid) {
                    continue;
                }
                waiting_since = None;
                if t.status == "needs_input" {
                    t.status = "running".into();
                    save(st, org, t, live);
                }
            }
            "session/output" if p["sessionId"] == json!(sid) => {
                live.record(json!({"type": "output", "text": clip(p["text"].as_str().unwrap_or(""), LOG_TEXT)}));
            }
            "session/event" if p["sessionId"] == json!(sid) => {
                let ev = &p["event"];
                live.emit("session/event", ev.clone());
                let main = ev["agent"].as_str().map(|a| a == "main").unwrap_or(true);
                match ev["type"].as_str().unwrap_or("") {
                    "assistant_text" => live.record(json!({"type": "assistant", "agent": ev["agent"],
                                                            "text": clip(ev["text"].as_str().unwrap_or(""), LOG_TEXT)})),
                    "tool_start" => live.record(json!({"type": "tool", "agent": ev["agent"], "name": ev["name"],
                                                        "input": clip(&ev["input"].to_string(), 400)})),
                    "tool_end" => live.record(json!({"type": "tool_result", "agent": ev["agent"], "name": ev["name"],
                                                      "error": ev["is_error"],
                                                      "output": clip(ev["output"].as_str().unwrap_or(""), 600)})),
                    "permission_denied" => live.record(json!({"type": "denied", "tool": ev["tool"], "reason": ev["reason"]})),
                    "notice" => live.record(json!({"type": "notice", "text": ev["message"]})),
                    "done" if main => {
                        let result = ev["result"].as_str().unwrap_or("").to_string();
                        if let Ok(s) = ctl.call("session/status", json!({"sessionId": sid}), &*st.db, &pol, wait).await {
                            t.cost_usd += s["costUsd"].as_f64().unwrap_or(0.0);
                        }
                        return Ok(result);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

fn runner_waiting(r: &Runner, sid: &str) -> bool {
    r.pending_requests()
        .iter()
        .any(|n| n["params"]["sessionId"] == json!(sid))
}

/// The branch a new task works on. Ids start with the time, so the random end names it.
pub fn branch_for(id: &str) -> String {
    let hex: String = id.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    format!("vmax/task-{}", &hex[hex.len().saturating_sub(10)..])
}

/// After a restart nothing is running: tasks that were are marked stopped (their work so far
/// stays in their copy; a follow-up message continues them).
pub fn after_restart(db: &super::db::Db) {
    match db.stop_unfinished_tasks(
        "the server restarted while this task ran; send a message to continue it",
    ) {
        Ok(0) => {}
        Ok(n) => eprintln!(
            "vmax server: {n} task(s) were running when the server stopped; marked stopped"
        ),
        Err(e) => eprintln!("vmax server: checking tasks after a restart: {e:#}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branches_logs_and_clipping() {
        assert_eq!(
            branch_for("01a279ef-9b90-77c8-b6b1-7dbb100b803f"),
            "vmax/task-bb100b803f"
        );
        assert_eq!(clip("héllo", 2), "h…");
        assert_eq!(clip("abc", 5), "abc");
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir(d.path())).unwrap();
        let live = Live {
            org: OrgScope::checked_for_tests("o"),
            user: 1,
            events: broadcast::channel(4).0,
            cancel: Notify::new(),
            cancelled: AtomicBool::new(false),
            seq: AtomicU64::new(0),
            log: log_path(d.path(), "abcd1234"),
        };
        let id = "0b9e5c1a-6d2f-4c1e-9a7b-3f2d1c0b9a88";
        let live = Live {
            log: log_path(d.path(), id),
            ..live
        };
        live.record(json!({"type": "user", "text": "hi"}));
        live.record(json!({"type": "assistant", "text": "hello"}));
        let all = read_log(d.path(), id, 0, 100);
        assert_eq!(all.len(), 2);
        assert_eq!(read_log(d.path(), id, 1, 100)[0]["text"], "hello");
        // A name that could leave the folder reads nothing.
        assert!(read_log(d.path(), "../x", 0, 10).is_empty());
        remove_files(d.path(), id);
        assert!(read_log(d.path(), id, 0, 10).is_empty());
    }
}
