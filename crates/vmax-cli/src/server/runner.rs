//! Runners: one sandboxed `vmax serve --stdio` per signed-in user, and the relay between that
//! process and the user's browser tabs.
//!
//! Sandbox (bubblewrap, `sandbox.driver = "bwrap"`):
//! * fresh mount, PID, IPC, UTS and user namespaces; all capabilities dropped; no new privileges;
//! * the system (`/usr`, `/etc`, …) read-only; the user's own `work` and `home` folders writable;
//!   nothing else of the host — in particular not the server's data folder, other users' folders
//!   or any key;
//! * a clean environment holding only a gateway token that is useless outside this server;
//! * the organisation policy mounted read-only (`VMAX_MANAGED_SETTINGS`);
//! * memory, process-count and CPU limits through a cgroup when the server runs with a delegated
//!   cgroup (systemd `Delegate=yes`);
//! * killed with the server (`--die-with-parent`) and after `idle_minutes` with no open tab.
//!
//! Relay: requests from tabs are checked against an allowlist, their ids rewritten (several tabs
//! share one process) and their working folders pinned inside `/work`. Notifications go to every
//! tab. Open approval / plan / confirm requests are kept and replayed to a tab that connects later.

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot};

use super::db::{now, Db, OrgScope};
use super::sandbox::{RunnerBackend, SandboxSpec};
use super::{crypto, SandboxCfg};

pub type ConnTx = mpsc::UnboundedSender<Value>;

/// Where a user's files live on the host.
pub struct UserDirs {
    pub work: PathBuf,
    pub home: PathBuf,
    pub log: PathBuf,
}

pub fn user_dirs(data: &Path, user: i64) -> UserDirs {
    let base = data.join("users").join(user.to_string());
    UserDirs {
        work: base.join("work"),
        home: base.join("home"),
        log: base.join("runner.log"),
    }
}

/// "" (the workspace root) or one folder name: letters, digits, `.`, `_`, `-`; no leading dot.
pub fn valid_project(p: &str) -> bool {
    p.is_empty()
        || (p.len() <= 64
            && !p.starts_with('.')
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
}

/// True if `p` is a symbolic link. Anything inside a person's `work` and `home` can be a link
/// made from inside their sandbox, pointing anywhere on the host; the server (which is not
/// sandboxed) must never follow one.
pub fn is_link(p: &Path) -> bool {
    std::fs::symlink_metadata(p)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// Make `dir` (directly inside a folder the server controls) a real directory, removing a link
/// left in its place.
pub fn real_dir(dir: &Path) -> Result<()> {
    if is_link(dir) {
        std::fs::remove_file(dir)?;
    }
    std::fs::create_dir_all(dir)?;
    if is_link(dir) || !dir.is_dir() {
        bail!("{} is not a directory", dir.display());
    }
    Ok(())
}

/// Write a file in a real directory without following a link at `path`: a new file is created
/// next to it and renamed over it (rename replaces a link instead of writing through it).
pub fn write_no_follow(path: &Path, content: &[u8]) -> Result<()> {
    use std::io::Write;
    let dir = path.parent().ok_or_else(|| anyhow!("no parent"))?;
    let tmp = dir.join(format!(".vmax-tmp-{}", uuid::Uuid::new_v4().simple()));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    f.write_all(content)?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn sandbox_cwd(project: &str) -> String {
    if project.is_empty() {
        "/work".into()
    } else {
        format!("/work/{project}")
    }
}

/// Where task runs keep their copies of projects, inside the person's workspace.
pub const TASKS_DIR: &str = ".vmax-tasks";

/// A task's working folder inside its sandbox.
pub fn task_cwd(task: &str) -> String {
    format!("/work/{TASKS_DIR}/{task}")
}

fn project_of(cwd: &str) -> String {
    cwd.strip_prefix("/work")
        .unwrap_or("")
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("")
        .to_string()
}

pub struct Runner {
    /// The organisation this sandbox works for. A sandbox never serves two organisations.
    pub org: OrgScope,
    pub user: i64,
    pub username: String,
    /// The task this sandbox runs, if it is a task run's.
    pub task: Option<String>,
    pub started: i64,
    pub last_activity: AtomicI64,
    stdin: mpsc::UnboundedSender<String>,
    next_id: AtomicU64,
    next_conn: AtomicU64,
    /// our request id → (connection, the tab's id, method, params)
    calls: Mutex<HashMap<String, (u64, Value, String, Value)>>,
    conns: Mutex<HashMap<u64, ConnTx>>,
    /// requestId → the request notification, until someone answers it
    pending: Mutex<HashMap<String, Value>>,
    /// live session id → project
    sessions: Mutex<HashMap<String, String>>,
    alive: AtomicBool,
    kill: Mutex<Option<oneshot::Sender<()>>>,
    token_hash: String,
    pub pid: Option<u32>,
}

#[derive(Clone, Default)]
pub struct Policy {
    pub allowed_modes: Vec<String>,
    pub allowed_models: Vec<String>,
}

fn rpc_error(id: &Value, msg: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": msg}})
}

impl Runner {
    pub fn alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    pub fn connections(&self) -> usize {
        self.conns.lock().unwrap().len()
    }

    pub fn live_sessions(&self) -> Vec<(String, String)> {
        self.sessions
            .lock()
            .unwrap()
            .iter()
            .map(|(a, b)| (a.clone(), b.clone()))
            .collect()
    }

    fn touch(&self) {
        self.last_activity.store(now(), Ordering::Relaxed);
    }

    fn broadcast(&self, v: &Value) {
        for tx in self.conns.lock().unwrap().values() {
            let _ = tx.send(v.clone());
        }
    }

    /// Attach a tab. It first gets the live sessions and any unanswered requests.
    pub fn attach(&self, tx: ConnTx) -> u64 {
        let id = self.next_conn.fetch_add(1, Ordering::SeqCst);
        let live: Vec<Value> = self
            .live_sessions()
            .into_iter()
            .map(|(s, p)| json!({"sessionId": s, "project": p}))
            .collect();
        let _ = tx.send(
            json!({"jsonrpc": "2.0", "method": "server/hello", "params": {"sessions": live}}),
        );
        for n in self.pending.lock().unwrap().values() {
            let _ = tx.send(n.clone());
        }
        self.conns.lock().unwrap().insert(id, tx);
        self.touch();
        id
    }

    pub fn detach(&self, conn: u64) {
        self.conns.lock().unwrap().remove(&conn);
        self.calls.lock().unwrap().retain(|_, v| v.0 != conn);
        self.touch();
    }

    /// A message from a tab. Errors are answered to that tab only.
    pub fn handle_client(&self, conn: u64, raw: &str, db: &Db, policy: &Policy) {
        self.touch();
        let reply = |v: Value| {
            if let Some(tx) = self.conns.lock().unwrap().get(&conn) {
                let _ = tx.send(v);
            }
        };
        if raw.len() > 4 << 20 {
            return reply(rpc_error(&Value::Null, "message too large"));
        }
        let Ok(msg) = serde_json::from_str::<Value>(raw) else {
            return reply(rpc_error(&Value::Null, "parse error"));
        };
        let Some(id) = msg.get("id").cloned() else {
            return; // notifications from tabs are not part of the protocol
        };
        let method = msg["method"].as_str().unwrap_or("").to_string();
        let mut params = msg.get("params").cloned().unwrap_or(json!({}));
        if !params.is_object() {
            params = json!({});
        }
        if let Err(e) = self.check(&method, &mut params, db, policy) {
            return reply(rpc_error(&id, &e.to_string()));
        }
        if !self.alive() {
            return reply(rpc_error(
                &id,
                "your V-max session stopped; reload the page to start it again",
            ));
        }
        if method.ends_with("/respond") {
            if let Some(r) = params["requestId"].as_str() {
                self.pending.lock().unwrap().remove(r);
                // Other tabs: this request is settled.
                self.broadcast(&json!({"jsonrpc": "2.0", "method": "server/answered", "params": {"requestId": r, "answer": params}}));
            }
        }
        let ours = format!("s{}", self.next_id.fetch_add(1, Ordering::SeqCst));
        self.calls
            .lock()
            .unwrap()
            .insert(ours.clone(), (conn, id, method.clone(), params.clone()));
        let line =
            json!({"jsonrpc": "2.0", "id": ours, "method": method, "params": params}).to_string();
        if self.stdin.send(line).is_err() {
            self.calls.lock().unwrap().remove(&ours);
        }
    }

    /// The allowlist. Rewrites params where the server decides (working folders).
    fn check(&self, method: &str, p: &mut Value, db: &Db, policy: &Policy) -> Result<()> {
        let mode_ok = |m: &str| policy.allowed_modes.iter().any(|a| a == m);
        match method {
            "initialize" | "models/list" | "auth/status" | "session/interrupt"
            | "session/status" | "session/history" | "session/close" | "session/setReasoning"
            | "approval/respond" | "plan/respond" | "confirm/respond" => Ok(()),
            "session/create" => {
                let project = p["project"].as_str().unwrap_or("").to_string();
                if !valid_project(&project) {
                    bail!("bad project name");
                }
                if let Some(m) = p["permissionMode"].as_str() {
                    if !mode_ok(m) {
                        bail!("the permission mode '{m}' is not allowed on this server");
                    }
                }
                if let Some(m) = p["model"].as_str() {
                    let (prov, model) = vmax_core::config::Settings::provider_and_model(m);
                    if !super::gateway::model_allowed(&policy.allowed_models, &prov, &model) {
                        bail!("the model {m} is not allowed on this server");
                    }
                }
                if let Some(r) = p["resume"].as_str() {
                    if r.is_empty()
                        || r.len() > 128
                        || !r.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    {
                        bail!("bad session id");
                    }
                    // Resume in the folder the conversation started in.
                    if let Some(pr) = db.conversation_project(&self.org, self.user, r) {
                        if valid_project(&pr) {
                            p["project"] = json!(pr);
                        }
                    }
                }
                if let Some(t) = &self.task {
                    // A task run works only in its own copy of the project.
                    p["cwd"] = json!(task_cwd(t));
                    return Ok(());
                }
                let project = p["project"].as_str().unwrap_or("").to_string();
                // A folder someone works in is a project of theirs.
                if !project.is_empty() {
                    db.ensure_project(&self.org, self.user, &project)?;
                }
                p["cwd"] = json!(sandbox_cwd(&project));
                Ok(())
            }
            "session/list" | "commands/list" => {
                let project = p["project"].as_str().unwrap_or("").to_string();
                if !valid_project(&project) {
                    bail!("bad project name");
                }
                p["cwd"] = json!(sandbox_cwd(&project));
                Ok(())
            }
            "session/send" => {
                let text = p["text"].as_str().unwrap_or("");
                let sid = p["sessionId"].as_str().unwrap_or("");
                // A conversation is listed once something is said in it.
                if self.task.is_some() {
                    // A task's conversation is the task's, not one of the person's sessions.
                    return Ok(());
                }
                let project = self.sessions.lock().unwrap().get(sid).cloned();
                if let Some(project) = project {
                    if !sid.starts_with("ephemeral-") {
                        db.upsert_conversation(&self.org, self.user, sid, &project);
                    }
                }
                if !text.trim().is_empty() && !text.starts_with('/') {
                    db.title_conversation(&self.org, self.user, sid, text);
                }
                Ok(())
            }
            "session/setMode" => {
                let m = p["mode"].as_str().unwrap_or("");
                if !mode_ok(m) {
                    bail!("the permission mode '{m}' is not allowed on this server");
                }
                Ok(())
            }
            "auth/login" => bail!("API keys are managed by V-max Server: your administrator sets them, or add your own in Settings if your account uses its own keys"),
            _ => bail!("method not available here: {method}"),
        }
    }

    /// A line from the process.
    fn handle_server(&self, line: &str) {
        self.touch();
        let Ok(mut v) = serde_json::from_str::<Value>(line) else {
            return;
        };
        if v.get("method").is_some() && v.get("id").is_none() {
            let m = v["method"].as_str().unwrap_or("");
            if matches!(m, "approval/request" | "plan/request" | "confirm/request") {
                if let Some(r) = v["params"]["requestId"].as_str() {
                    self.pending
                        .lock()
                        .unwrap()
                        .insert(r.to_string(), v.clone());
                }
            }
            return self.broadcast(&v);
        }
        let Some(ours) = v["id"].as_str().map(String::from) else {
            return;
        };
        let Some((conn, theirs, method, params)) = self.calls.lock().unwrap().remove(&ours) else {
            return;
        };
        if v.get("result").is_some() {
            match method.as_str() {
                "session/create" => {
                    if let Some(sid) = v["result"]["sessionId"].as_str().map(String::from) {
                        let sid = sid.as_str();
                        let project = project_of(params["cwd"].as_str().unwrap_or("/work"));
                        self.sessions
                            .lock()
                            .unwrap()
                            .insert(sid.to_string(), project.clone());
                        v["result"]["project"] = json!(project);
                        // Other tabs learn about it too.
                        self.broadcast(
                            &json!({"jsonrpc": "2.0", "method": "server/sessionStarted",
                                              "params": {"sessionId": sid, "project": project}}),
                        );
                    }
                }
                "session/close" => {
                    if let Some(sid) = params["sessionId"].as_str() {
                        self.sessions.lock().unwrap().remove(sid);
                        self.pending
                            .lock()
                            .unwrap()
                            .retain(|_, n| n["params"]["sessionId"] != sid);
                    }
                }
                _ => {}
            }
        }
        v["id"] = theirs;
        if let Some(tx) = self.conns.lock().unwrap().get(&conn) {
            let _ = tx.send(v);
        }
    }

    /// An unanswered approval, plan or confirmation request.
    pub fn pending_request(&self, request: &str) -> Option<Value> {
        self.pending.lock().unwrap().get(request).cloned()
    }

    /// Every unanswered request.
    pub fn pending_requests(&self) -> Vec<Value> {
        self.pending.lock().unwrap().values().cloned().collect()
    }

    pub fn stop(&self) {
        let _ = self
            .stdin
            .send(json!({"jsonrpc": "2.0", "id": "stop", "method": "shutdown"}).to_string());
        if let Some(k) = self.kill.lock().unwrap().take() {
            // Give it a moment to save sessions, then kill.
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                let _ = k.send(());
            });
        }
    }
}

pub struct Runners {
    map: Mutex<HashMap<i64, Arc<Runner>>>,
    /// task id → its sandbox
    tasks: Mutex<HashMap<String, Arc<Runner>>>,
    /// gateway token hash → (organisation, user)
    tokens: Mutex<HashMap<String, (OrgScope, i64)>>,
    starting: tokio::sync::Mutex<()>,
    cgroup: Option<PathBuf>,
    backend: Arc<dyn RunnerBackend>,
}

/// What a runner needs from the server to start.
pub struct Launch<'a> {
    pub data: &'a Path,
    pub vmax_bin: &'a Path,
    pub sandbox: &'a SandboxCfg,
    pub gateway_base: &'a str,
    pub providers: Value,
    pub default_model: &'a str,
    pub policy_json: &'a Value,
    pub max_runners: usize,
    /// Most sandboxes one organisation may run at once (its limit), if any.
    pub org_max_runners: Option<usize>,
    pub git_hosts: &'a [super::git::GitHost],
    /// Port of the internet-allowlist proxy, when it is on.
    pub egress_port: Option<u16>,
    /// Disk limit: (command, gigabytes)
    pub quota: (&'a [String], u64),
    /// (name, email) for Git commits
    pub identity: (String, Option<String>),
}

impl Runners {
    pub fn new(cgroup: Option<PathBuf>, backend: Arc<dyn RunnerBackend>) -> Runners {
        Runners {
            map: Mutex::default(),
            tasks: Mutex::default(),
            tokens: Mutex::default(),
            starting: tokio::sync::Mutex::new(()),
            cgroup,
            backend,
        }
    }

    /// The organisation and person a sandbox's gateway token belongs to.
    pub fn user_for_token(&self, hash: &str) -> Option<(OrgScope, i64)> {
        self.tokens.lock().unwrap().get(hash).cloned()
    }

    /// Where sandboxes run.
    pub fn backend(&self) -> &Arc<dyn RunnerBackend> {
        &self.backend
    }

    pub fn get(&self, user: i64) -> Option<Arc<Runner>> {
        self.map
            .lock()
            .unwrap()
            .get(&user)
            .filter(|r| r.alive())
            .cloned()
    }

    pub fn all(&self) -> Vec<Arc<Runner>> {
        self.map
            .lock()
            .unwrap()
            .values()
            .filter(|r| r.alive())
            .cloned()
            .collect()
    }

    pub fn stop_user(&self, user: i64) -> bool {
        match self.map.lock().unwrap().get(&user) {
            Some(r) if r.alive() => {
                r.stop();
                true
            }
            _ => false,
        }
    }

    /// Stop runners nobody has looked at for `idle` seconds.
    pub fn reap(&self, idle: i64) {
        for r in self.all() {
            if r.connections() == 0 && now() - r.last_activity.load(Ordering::Relaxed) > idle {
                eprintln!("vmax server: stopping idle session for {}", r.username);
                r.stop();
            }
        }
    }

    /// The user's runner, started if needed.
    pub async fn ensure(
        self: &Arc<Self>,
        org: &OrgScope,
        user: i64,
        username: &str,
        l: Launch<'_>,
    ) -> Result<Arc<Runner>> {
        let same_org = |r: Arc<Runner>| -> Result<Arc<Runner>> {
            if &r.org != org {
                bail!("this account already has a session running for another organisation");
            }
            Ok(r)
        };
        if let Some(r) = self.get(user) {
            return same_org(r);
        }
        let _g = self.starting.lock().await;
        if let Some(r) = self.get(user) {
            return same_org(r);
        }
        if self.all().len() >= l.max_runners {
            bail!(
                "the server is at its limit of {} active users; try again in a few minutes",
                l.max_runners
            );
        }
        if let Some(max) = l.org_max_runners {
            let n = self.all().iter().filter(|r| &r.org == org).count();
            if n >= max {
                bail!(
                    "your organisation is at its limit of {max} running sessions; try again when someone \
                     has finished, or ask your administrator"
                );
            }
        }
        let r = self.spawn(org, user, username, &l, None).await?;
        self.map.lock().unwrap().insert(user, r.clone());
        Ok(r)
    }

    /// A task run's own sandbox: the person's workspace and home, its own process (or
    /// container) and gateway token. Limits on task runs are the scheduler's.
    pub async fn start_task(
        self: &Arc<Self>,
        org: &OrgScope,
        user: i64,
        username: &str,
        task: &str,
        l: Launch<'_>,
    ) -> Result<Arc<Runner>> {
        let _g = self.starting.lock().await;
        if self.task(task).is_some() {
            bail!("this task is already running");
        }
        let r = self.spawn(org, user, username, &l, Some(task)).await?;
        self.tasks
            .lock()
            .unwrap()
            .insert(task.to_string(), r.clone());
        Ok(r)
    }

    /// The sandbox of a running task.
    pub fn task(&self, task: &str) -> Option<Arc<Runner>> {
        self.tasks
            .lock()
            .unwrap()
            .get(task)
            .filter(|r| r.alive())
            .cloned()
    }

    /// Every task sandbox that is running.
    pub fn task_runners(&self) -> Vec<Arc<Runner>> {
        self.tasks
            .lock()
            .unwrap()
            .values()
            .filter(|r| r.alive())
            .cloned()
            .collect()
    }

    /// Runs `vmax <args>` once in a fresh sandbox of the person's (the same folders, policy and
    /// limits as their own), and returns (success, stdout, stderr). The server never runs Git in
    /// a workspace itself: a repository's own settings could make Git run its commands.
    pub async fn run_once(
        &self,
        org: &OrgScope,
        user: i64,
        username: &str,
        l: &Launch<'_>,
        args: Vec<String>,
        timeout: std::time::Duration,
    ) -> Result<(bool, String, String)> {
        let label = format!("x{}", crypto::token()[..10].to_lowercase());
        // A token nobody recognises: one-off commands get no model or Git access.
        let token = format!("vgw-{}", crypto::token());
        let (dirs, policy_file, gitconfig) = self.prepare(org, user, l, &token, &label)?;
        let (mut cmd, name) = self.backend.command(&SandboxSpec {
            org,
            user,
            username,
            dirs: &dirs,
            vmax_bin: l.vmax_bin,
            policy: &policy_file,
            gitconfig: &gitconfig,
            token: &token,
            gateway_base: l.gateway_base,
            egress_port: None,
            label,
            args,
        })?;
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let child = cmd
            .spawn()
            .with_context(|| format!("starting the sandbox ({})", self.backend.name()))?;
        let out = tokio::time::timeout(timeout, child.wait_with_output()).await;
        let _ = std::fs::remove_file(&gitconfig);
        let b = self.backend.clone();
        let _ = tokio::task::spawn_blocking(move || b.stop(&name)).await;
        let out =
            out.map_err(|_| anyhow!("the command took longer than {}s", timeout.as_secs()))??;
        let text = |b: &[u8]| String::from_utf8_lossy(b).to_string();
        Ok((out.status.success(), text(&out.stdout), text(&out.stderr)))
    }

    /// Folders, settings, policy and Git settings for a sandbox of the person's.
    fn prepare(
        &self,
        org: &OrgScope,
        user: i64,
        l: &Launch<'_>,
        token: &str,
        label: &str,
    ) -> Result<(UserDirs, PathBuf, PathBuf)> {
        let dirs = user_dirs(l.data, user);
        std::fs::create_dir_all(&dirs.work)?;
        std::fs::create_dir_all(&dirs.home)?;
        real_dir(&dirs.home.join(".vmax"))?;
        write_user_settings(
            &dirs.home.join(".vmax").join("settings.json"),
            l.providers.clone(),
            l.default_model,
        )?;
        // Each organisation's policy in its own file.
        std::fs::create_dir_all(l.data.join("runtime"))?;
        let policy_file = l
            .data
            .join("runtime")
            .join(format!("policy-{}.json", org.id()));
        crypto::write_private(
            &policy_file,
            serde_json::to_string_pretty(l.policy_json)?.as_bytes(),
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Read by the sandboxed process (same OS user); not secret.
            let _ = std::fs::set_permissions(&policy_file, std::fs::Permissions::from_mode(0o644));
        }
        // Git settings for this sandbox (read-only inside): GitHub/GitLab via the Git proxy.
        // One file per sandbox: each holds that sandbox's own token.
        let gitconfig = l.data.join("runtime").join(if label == format!("u{user}") {
            format!("user-{user}.gitconfig")
        } else {
            format!("user-{user}-{label}.gitconfig")
        });
        crypto::write_private(
            &gitconfig,
            super::git::sandbox_gitconfig(
                l.git_hosts,
                l.gateway_base,
                token,
                &l.identity.0,
                l.identity.1.as_deref(),
            )
            .as_bytes(),
        )?;
        self.backend.prepare(&dirs, &[&policy_file, &gitconfig])?;
        Ok((dirs, policy_file, gitconfig))
    }

    /// Starts a session sandbox: the person's own (`task` None) or a task run's.
    async fn spawn(
        self: &Arc<Self>,
        org: &OrgScope,
        user: i64,
        username: &str,
        l: &Launch<'_>,
        task: Option<&str>,
    ) -> Result<Arc<Runner>> {
        let label = match task {
            Some(t) => format!("t{t}"),
            None => format!("u{user}"),
        };
        if task.is_none() {
            if let Some((cmd, args)) = l.quota.0.split_first() {
                let dirs = user_dirs(l.data, user);
                let st = std::process::Command::new(cmd)
                    .args(args)
                    .arg(user.to_string())
                    .arg(&dirs.work)
                    .arg(&dirs.home)
                    .arg(l.quota.1.to_string())
                    .status();
                if !st.map(|s| s.success()).unwrap_or(false) {
                    eprintln!("vmax server: setting the disk limit for {username} failed");
                }
            }
        }
        let token = format!("vgw-{}", crypto::token());
        let token_hash = crypto::token_hash(&token);
        let (dirs, policy_file, gitconfig) = self.prepare(org, user, l, &token, &label)?;
        let (mut cmd, sandbox_name) = self.backend.command(&SandboxSpec {
            org,
            user,
            username,
            dirs: &dirs,
            vmax_bin: l.vmax_bin,
            policy: &policy_file,
            gitconfig: &gitconfig,
            token: &token,
            gateway_base: l.gateway_base,
            egress_port: l.egress_port,
            label,
            args: SandboxSpec::serve(),
        })?;
        // A task run shares the person's cgroup with their own sandbox: their limits hold for
        // everything they run together.
        let cg = if self.backend.host_cgroup() {
            self.cgroup
                .as_ref()
                .and_then(|base| user_cgroup(base, user, l.sandbox).ok())
        } else {
            None
        };
        #[cfg(unix)]
        {
            let cg_procs = cg.as_ref().and_then(|p| {
                std::ffi::CString::new(p.join("cgroup.procs").to_string_lossy().as_bytes()).ok()
            });
            // SAFETY: only async-signal-safe calls (open/write/close/setrlimit) between fork
            // and exec, on data prepared before the fork.
            unsafe {
                cmd.pre_exec(move || {
                    if let Some(p) = &cg_procs {
                        let fd = libc::open(p.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                        if fd >= 0 {
                            libc::write(fd, b"0".as_ptr() as *const libc::c_void, 1);
                            libc::close(fd);
                        }
                    }
                    let core = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: 0,
                    };
                    libc::setrlimit(libc::RLIMIT_CORE, &core);
                    Ok(())
                });
            }
        }
        let log_path = match task {
            Some(t) => l.data.join("tasks").join(format!("{t}.log")),
            None => dirs.log.clone(),
        };
        if let Some(parent) = log_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        rotate_log(&log_path);
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)?;
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(log)
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .with_context(|| format!("starting the sandbox ({})", self.backend.name()))?;
        let pid = child.id();
        let mut stdin = child.stdin.take().ok_or_else(|| anyhow!("no stdin"))?;
        let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
        let (in_tx, mut in_rx) = mpsc::unbounded_channel::<String>();
        let (kill_tx, kill_rx) = oneshot::channel::<()>();
        let r = Arc::new(Runner {
            org: org.clone(),
            user,
            username: username.to_string(),
            task: task.map(String::from),
            started: now(),
            last_activity: AtomicI64::new(now()),
            stdin: in_tx,
            next_id: AtomicU64::new(1),
            next_conn: AtomicU64::new(1),
            calls: Mutex::default(),
            conns: Mutex::default(),
            pending: Mutex::default(),
            sessions: Mutex::default(),
            alive: AtomicBool::new(true),
            kill: Mutex::new(Some(kill_tx)),
            token_hash: token_hash.clone(),
            pid,
        });
        tokio::spawn(async move {
            while let Some(l) = in_rx.recv().await {
                if stdin.write_all(l.as_bytes()).await.is_err()
                    || stdin.write_all(b"\n").await.is_err()
                    || stdin.flush().await.is_err()
                {
                    break;
                }
            }
        });
        let r2 = r.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(l)) = lines.next_line().await {
                r2.handle_server(&l);
            }
        });
        let (r3, me, cg2) = (r.clone(), self.clone(), cg.clone());
        let own_gitconfig = task.is_some().then(|| gitconfig.clone());
        tokio::spawn(async move {
            let status = tokio::select! {
                s = child.wait() => s.map(|s| s.to_string()).unwrap_or_else(|e| e.to_string()),
                _ = kill_rx => { let _ = child.kill().await; "stopped".into() }
            };
            r3.alive.store(false, Ordering::SeqCst);
            {
                let b = me.backend.clone();
                let name = sandbox_name.clone();
                let _ = tokio::task::spawn_blocking(move || b.stop(&name)).await;
            }
            me.tokens.lock().unwrap().remove(&r3.token_hash);
            match &r3.task {
                Some(t) => {
                    let mut m = me.tasks.lock().unwrap();
                    if m.get(t).map(|x| Arc::ptr_eq(x, &r3)).unwrap_or(false) {
                        m.remove(t);
                    }
                }
                None => {
                    let mut m = me.map.lock().unwrap();
                    if m.get(&r3.user)
                        .map(|x| Arc::ptr_eq(x, &r3))
                        .unwrap_or(false)
                    {
                        m.remove(&r3.user);
                    }
                }
            }
            if let Some(g) = own_gitconfig {
                let _ = std::fs::remove_file(g);
            }
            r3.broadcast(&json!({"jsonrpc": "2.0", "method": "server/runnerStopped", "params": {"reason": status}}));
            r3.conns.lock().unwrap().clear();
            // The person's cgroup stays while another of their sandboxes is in it.
            if let Some(c) = cg2 {
                let _ = std::fs::remove_dir(c);
            }
        });
        self.tokens
            .lock()
            .unwrap()
            .insert(token_hash, (org.clone(), user));
        Ok(r)
    }
}

/// The settings file inside the sandbox: providers point at the gateway. The user's own choices
/// (model, reasoning, …) in an existing file are kept.
fn write_user_settings(path: &Path, providers: Value, default_model: &str) -> Result<()> {
    let mut s: Value = (!is_link(path))
        .then(|| std::fs::read_to_string(path).ok())
        .flatten()
        .and_then(|t| serde_json::from_str(&t).ok())
        .filter(|v: &Value| v.is_object())
        .unwrap_or_else(|| json!({}));
    s["providers"] = providers;
    s["update_check"] = json!(false);
    if s["model"].as_str().map(|m| m.is_empty()).unwrap_or(true) && !default_model.is_empty() {
        s["model"] = json!(default_model);
    }
    write_no_follow(path, serde_json::to_string_pretty(&s)?.as_bytes())
}

fn rotate_log(p: &Path) {
    if std::fs::metadata(p)
        .map(|m| m.len() > 5 << 20)
        .unwrap_or(false)
    {
        let _ = std::fs::rename(p, p.with_extension("log.1"));
    }
}

/// Set up cgroup v2 delegation: the server moves itself into a leaf so per-user groups can
/// get controllers. Returns the parent folder for per-user groups, or None (no limits).
pub fn cgroup_setup() -> Option<PathBuf> {
    let own = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let rel = own
        .lines()
        .find_map(|l| l.strip_prefix("0::"))?
        .trim()
        .to_string();
    let base = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
    let leaf = base.join("server");
    let base = if base.ends_with("server") {
        base.parent()?.to_path_buf()
    } else {
        std::fs::create_dir_all(&leaf).ok()?;
        std::fs::write(leaf.join("cgroup.procs"), "0").ok()?;
        base
    };
    std::fs::write(base.join("cgroup.subtree_control"), "+memory +pids +cpu").ok()?;
    // All sandboxes live under one group, so a firewall rule can match them together.
    let sb = base.join("sandboxes");
    std::fs::create_dir_all(&sb).ok()?;
    std::fs::write(sb.join("cgroup.subtree_control"), "+memory +pids +cpu").ok()?;
    Some(sb)
}

fn user_cgroup(base: &Path, user: i64, sb: &SandboxCfg) -> Result<PathBuf> {
    let d = base.join(format!("user-{user}"));
    std::fs::create_dir_all(&d)?;
    if sb.memory_mb > 0 {
        std::fs::write(
            d.join("memory.max"),
            (sb.memory_mb * 1024 * 1024).to_string(),
        )?;
        let _ = std::fs::write(d.join("memory.swap.max"), "0");
    }
    if sb.max_processes > 0 {
        std::fs::write(d.join("pids.max"), sb.max_processes.to_string())?;
    }
    let _ = std::fs::write(d.join("cpu.weight"), "100");
    Ok(d)
}

/// A client of a runner on the server itself (API v1): its own connection, like a browser tab,
/// going through the same allowlist and rewrites.
pub struct Client {
    runner: Arc<Runner>,
    conn: u64,
    rx: mpsc::UnboundedReceiver<Value>,
    next: u64,
}

impl Client {
    pub fn attach(runner: Arc<Runner>) -> Client {
        let (tx, rx) = mpsc::unbounded_channel();
        let conn = runner.attach(tx);
        Client {
            runner,
            conn,
            rx,
            next: 1,
        }
    }

    /// One request; other messages that arrive meanwhile are dropped.
    pub async fn call(
        &mut self,
        method: &str,
        params: Value,
        db: &Db,
        policy: &Policy,
        wait: std::time::Duration,
    ) -> Result<Value> {
        let id = format!("api-{}", self.next);
        self.next += 1;
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        self.runner
            .handle_client(self.conn, &msg.to_string(), db, policy);
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let m = tokio::time::timeout_at(deadline, self.rx.recv())
                .await
                .map_err(|_| anyhow!("the session did not answer in time"))?
                .ok_or_else(|| anyhow!("the session stopped"))?;
            if m["id"] != json!(id) {
                continue;
            }
            if let Some(e) = m.get("error") {
                bail!("{}", e["message"].as_str().unwrap_or("request failed"));
            }
            return Ok(m["result"].clone());
        }
    }

    /// The next message from the runner (notifications and answers to this client).
    pub async fn next_message(&mut self) -> Option<Value> {
        self.rx.recv().await
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.runner.detach(self.conn);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::db::Store;

    #[test]
    fn links_from_sandboxes_are_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let victim = d.path().join("victim");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("settings.json"), r#"{"model":"secret/stuff"}"#).unwrap();
        let home = d.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        std::os::unix::fs::symlink(&victim, home.join(".vmax")).unwrap();
        real_dir(&home.join(".vmax")).unwrap();
        assert!(!is_link(&home.join(".vmax")));
        std::os::unix::fs::symlink(
            victim.join("settings.json"),
            home.join(".vmax/settings.json"),
        )
        .unwrap();
        write_user_settings(&home.join(".vmax/settings.json"), json!({}), "a/b").unwrap();
        // The victim's file is untouched and was not read into ours.
        assert_eq!(
            std::fs::read_to_string(victim.join("settings.json")).unwrap(),
            r#"{"model":"secret/stuff"}"#
        );
        let ours = std::fs::read_to_string(home.join(".vmax/settings.json")).unwrap();
        assert!(ours.contains("a/b") && !ours.contains("secret"));
    }

    #[test]
    fn projects_stay_inside_work() {
        assert!(valid_project(""));
        assert!(valid_project("my-app_2.0"));
        for bad in [
            "..",
            "../x",
            "a/b",
            ".vmax",
            "-x/../..",
            "a b",
            &"x".repeat(65),
        ] {
            assert!(!valid_project(bad), "{bad}");
        }
        assert_eq!(sandbox_cwd(""), "/work");
        assert_eq!(project_of("/work/app/src"), "app");
        assert_eq!(project_of("/work"), "");
    }

    fn runner(
        org: OrgScope,
    ) -> (
        Arc<Runner>,
        mpsc::UnboundedReceiver<String>,
        mpsc::UnboundedReceiver<Value>,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        let r = Arc::new(Runner {
            org,
            user: 1,
            username: "ana".into(),
            task: None,
            started: 0,
            last_activity: AtomicI64::new(0),
            stdin: tx,
            next_id: AtomicU64::new(1),
            next_conn: AtomicU64::new(1),
            calls: Mutex::default(),
            conns: Mutex::default(),
            pending: Mutex::default(),
            sessions: Mutex::default(),
            alive: AtomicBool::new(true),
            kill: Mutex::new(None),
            token_hash: String::new(),
            pid: None,
        });
        let (ctx, crx) = mpsc::unbounded_channel();
        r.attach(ctx);
        (r, rx, crx)
    }

    #[test]
    fn relay_checks_rewrites_and_routes() {
        let d = tempfile::tempdir().unwrap();
        let db = super::super::db::sqlite::Sqlite::open(&d.path().join("t.db")).unwrap();
        let org = db.home_org().unwrap();
        // The runner below works for account 1.
        assert_eq!(
            db.create_user(&org, "ana", "", "member", "h", "org")
                .unwrap(),
            1
        );
        let pol = Policy {
            allowed_modes: vec!["default".into(), "plan".into()],
            allowed_models: vec![],
        };
        let (r, mut to_proc, mut to_tab) = runner(org.clone());
        let hello = to_tab.try_recv().unwrap();
        assert_eq!(hello["method"], "server/hello");

        // cwd is pinned; the tab's own cwd is ignored.
        r.handle_client(1, r#"{"jsonrpc":"2.0","id":7,"method":"session/create","params":{"cwd":"/etc","project":"app"}}"#, &db, &pol);
        let sent: Value = serde_json::from_str(&to_proc.try_recv().unwrap()).unwrap();
        assert_eq!(sent["params"]["cwd"], "/work/app");
        let ours = sent["id"].as_str().unwrap().to_string();
        r.handle_server(
            &json!({"jsonrpc":"2.0","id":ours,"result":{"sessionId":"abc"}}).to_string(),
        );
        let _started = to_tab.try_recv().unwrap();
        let back = to_tab.try_recv().unwrap();
        assert_eq!(back["id"], 7);
        assert_eq!(back["result"]["project"], "app");
        assert_eq!(db.conversations(&org, 1).unwrap().len(), 0);
        r.handle_client(1, r#"{"jsonrpc":"2.0","id":12,"method":"session/send","params":{"sessionId":"abc","text":"hello there"}}"#, &db, &pol);
        let _ = to_proc.try_recv().unwrap();
        let c = db.conversations(&org, 1).unwrap();
        assert_eq!(
            (c.len(), c[0]["project"].as_str(), c[0]["title"].as_str()),
            (1, Some("app"), Some("hello there"))
        );

        // Refused: bypass, auth/login, unknown methods, path escapes.
        for bad in [
            r#"{"jsonrpc":"2.0","id":8,"method":"session/setMode","params":{"sessionId":"abc","mode":"bypass"}}"#,
            r#"{"jsonrpc":"2.0","id":9,"method":"auth/login","params":{"provider":"anthropic","key":"x"}}"#,
            r#"{"jsonrpc":"2.0","id":10,"method":"shutdown"}"#,
            r#"{"jsonrpc":"2.0","id":11,"method":"session/create","params":{"project":"../other"}}"#,
        ] {
            r.handle_client(1, bad, &db, &pol);
            let e = to_tab.try_recv().unwrap();
            assert!(e.get("error").is_some(), "{bad}");
        }
        assert!(to_proc.try_recv().is_err());

        // Approval requests are kept for tabs that connect later, until answered.
        r.handle_server(r#"{"jsonrpc":"2.0","method":"approval/request","params":{"sessionId":"abc","requestId":"r1"}}"#);
        let (ctx2, mut crx2) = mpsc::unbounded_channel();
        let c2 = r.attach(ctx2);
        let _hello = crx2.try_recv().unwrap();
        assert_eq!(crx2.try_recv().unwrap()["params"]["requestId"], "r1");
        r.handle_client(c2, r#"{"jsonrpc":"2.0","id":1,"method":"approval/respond","params":{"requestId":"r1","decision":"once"}}"#, &db, &pol);
        assert!(r.pending.lock().unwrap().is_empty());
    }
}
