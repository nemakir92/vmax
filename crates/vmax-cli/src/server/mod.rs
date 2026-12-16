//! `vmax server`: V-max for a whole team on one machine.
//!
//! People sign in from a browser and chat with V-max as they would in VS Code. Each person gets a
//! sandboxed `vmax serve` with a private workspace; model calls go through a gateway that holds
//! the API keys, so no key is ever inside a sandbox. Admins manage accounts, keys, budgets and
//! limits from `/admin`, and see usage in V-max Ops at `/admin/ops/`.
//!
//! Layout of the data folder (default `/var/lib/vmax-server`, mode 0700):
//! * `server.json` — deployment settings (address, public URL, sandbox limits, providers)
//! * `vmax.db` — accounts, sessions, invites, encrypted keys, spend ledger, admin log
//! * `master.key` — encrypts provider keys at rest (0600; or `VMAX_SERVER_MASTER_KEY`)
//! * `users/<id>/work` — the person's projects; `users/<id>/home` — their V-max home in the sandbox
//! * `policy.json` — the organisation policy given to every sandbox (read-only inside)

mod api;
pub mod crypto;
pub mod db;
pub mod egress;
pub mod gateway;
pub mod git;
pub mod keys;
pub mod runner;
pub mod sandbox;
pub mod sso;
pub mod tasks;
mod web;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use vmax_core::config::{ProviderConfig, ProviderKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SandboxCfg {
    /// "bwrap" (bubblewrap on this machine) or "docker" (a container per person). "none" is for
    /// development and needs --allow-no-sandbox.
    pub driver: String,
    /// Memory limit per person (MiB), applied when the server has a delegated cgroup.
    pub memory_mb: u64,
    /// Process limit per person, applied the same way.
    pub max_processes: u64,
    /// Stop a person's sandbox after this long with no open tab and no activity.
    pub idle_minutes: u64,
    /// Extra host folders made visible read-only (e.g. "/opt/toolchains").
    pub extra_ro_binds: Vec<PathBuf>,
    /// Server environment variables copied into sandboxes when set (proxy and CA settings).
    /// Never put secrets here: everything in a sandbox is readable by the agent.
    pub pass_env: Vec<String>,
    /// CPU limit per person (cores; 0 = none). Docker only.
    pub cpus: f64,
    /// Settings of the Docker driver.
    pub docker: DockerCfg,
}

/// The Docker driver: a container per person on an internal network.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DockerCfg {
    /// The image sandboxes run: V-max with git, ripgrep and common toolchains. An organisation
    /// can use its own image built on it.
    pub image: String,
    /// The internal network sandboxes join. Created if missing; refused if it can reach the
    /// internet or lets containers reach each other.
    pub network: String,
    /// The Docker CLI (Docker, or Podman with its Docker-compatible CLI).
    pub cli: String,
    /// "uid:gid" sandboxes run as (default: the server's own account, or 1000 if that is root).
    pub user: Option<String>,
    /// Where the data folder is for the Docker daemon, if the server sees it at another path
    /// (when the server itself runs in a container).
    pub host_data: Option<PathBuf>,
    /// Mount this server's vmax binary instead of the image's (keeps both on one version when
    /// the server runs on the host).
    pub mount_binary: bool,
    /// Size of each sandbox's /tmp (MiB).
    pub tmp_mb: u64,
}

impl Default for DockerCfg {
    fn default() -> Self {
        DockerCfg {
            image: format!(
                "ghcr.io/nemakir92/vmax-runner:{}",
                env!("CARGO_PKG_VERSION")
            ),
            network: "vmax-sandboxes".into(),
            cli: "docker".into(),
            user: None,
            host_data: None,
            mount_binary: false,
            tmp_mb: 1024,
        }
    }
}

impl Default for SandboxCfg {
    fn default() -> Self {
        SandboxCfg {
            driver: "bwrap".into(),
            memory_mb: 4096,
            max_processes: 1024,
            idle_minutes: 30,
            extra_ro_binds: vec![],
            pass_env: [
                "HTTPS_PROXY",
                "HTTP_PROXY",
                "NO_PROXY",
                "https_proxy",
                "http_proxy",
                "no_proxy",
                "VMAX_CA_BUNDLE",
                "SSL_CERT_FILE",
            ]
            .map(String::from)
            .to_vec(),
            cpus: 0.0,
            docker: DockerCfg::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Address to listen on. Keep 127.0.0.1 and put a TLS reverse proxy (Caddy, nginx) in front.
    pub listen: String,
    /// The address people use, e.g. "https://vmax.example.com". Used for links and for checking
    /// the Origin of browser requests; with https it also marks cookies Secure.
    pub public_url: Option<String>,
    /// Take the client address from X-Forwarded-For (only behind your own reverse proxy).
    pub trust_proxy: bool,
    /// Most people with a running sandbox at once.
    pub max_runners: usize,
    /// How long a sign-in lasts (hours).
    pub session_hours: i64,
    pub sandbox: SandboxCfg,
    /// Model providers the gateway can reach. Keys are set in the admin page (stored encrypted)
    /// or in the server's environment (`api_key_env`).
    pub providers: BTreeMap<String, ProviderConfig>,
    /// The vmax binary run inside sandboxes (default: this one).
    pub vmax_binary: Option<PathBuf>,
    /// Single sign-on (OpenID Connect): Cognito, Google or another provider.
    pub sso: Option<sso::SsoCfg>,
    /// Git hosts people can connect (Settings → Git) and use through the Git proxy.
    pub git_hosts: Vec<git::GitHost>,
    /// Port (on 127.0.0.1) of the internet-allowlist proxy for sandboxes; 0 turns it off.
    pub egress_port: u16,
    /// Stop the machine when nobody has used the server for a while.
    pub idle_stop: Option<IdleStop>,
    /// Requests from anywhere but this machine must carry this header (name and the environment
    /// variable holding its value), as set by CloudFront. Blocks direct access to the origin.
    pub origin_secret: Option<OriginSecret>,
    /// Run when a person's sandbox starts, to set their disk limit:
    /// `<command…> <user id> <work folder> <home folder> <gigabytes>`.
    pub quota_command: Vec<String>,
    /// Disk limit per person (GB) passed to `quota_command`.
    pub disk_gb: u64,
    /// "selfhost" (the default: an install of one company, or a few) or "saas" (a public service
    /// hosting invited organisations: needs Postgres, Docker sandboxes and https, and limits each
    /// organisation's sandboxes by default).
    pub profile: String,
    /// Where accounts, keys and usage are kept: "sqlite" (a file in the data folder, the default)
    /// or a postgres:// URL. `VMAX_SERVER_DATABASE_URL` overrides it, so the password can stay
    /// out of this file.
    pub database: Option<String>,
    /// Background tasks: each runs in its own sandbox, on its own branch.
    pub tasks: TasksCfg,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TasksCfg {
    /// Most tasks running at once on this server; more wait in the queue.
    pub max_parallel: usize,
    /// A task still working after this long is stopped.
    pub max_minutes: u64,
    /// A task waiting this long for an answer (an approval) is stopped.
    pub input_wait_minutes: u64,
}

impl Default for TasksCfg {
    fn default() -> Self {
        TasksCfg {
            max_parallel: 4,
            max_minutes: 60,
            input_wait_minutes: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IdleStop {
    pub after_minutes: u64,
    /// Don't stop within this long of starting.
    pub min_uptime_minutes: u64,
    /// The command that stops the machine. The default, `systemctl poweroff`, needs a polkit rule
    /// letting the server's user power off (the AWS setup installs one); on EC2 a power-off stops
    /// the instance, keeping its disks.
    pub command: Vec<String>,
}

impl Default for IdleStop {
    fn default() -> Self {
        IdleStop {
            after_minutes: 30,
            min_uptime_minutes: 15,
            command: vec!["systemctl".into(), "poweroff".into()],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OriginSecret {
    pub header: String,
    pub value_env: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        let providers = vmax_core::config::Settings::default()
            .providers
            .into_iter()
            .filter(|(_, c)| c.kind != ProviderKind::Mock)
            .collect();
        ServerConfig {
            listen: "127.0.0.1:8080".into(),
            public_url: None,
            trust_proxy: false,
            max_runners: 150,
            session_hours: 12,
            sandbox: SandboxCfg::default(),
            providers,
            vmax_binary: None,
            sso: None,
            git_hosts: git::default_hosts(),
            egress_port: 3128,
            idle_stop: None,
            origin_secret: None,
            quota_command: vec![],
            disk_gb: 20,
            database: None,
            profile: "selfhost".into(),
            tasks: TasksCfg::default(),
        }
    }
}

impl ServerConfig {
    pub fn load(data: &Path) -> Result<ServerConfig> {
        let p = data.join("server.json");
        let t = std::fs::read_to_string(&p)
            .with_context(|| format!("reading {} (run `vmax server init` first)", p.display()))?;
        serde_json::from_str(&t).with_context(|| format!("parsing {}", p.display()))
    }

    pub fn base_url(&self) -> String {
        self.public_url
            .clone()
            .unwrap_or_else(|| format!("http://{}", self.listen))
            .trim_end_matches('/')
            .to_string()
    }
}

/// Settings admins change at runtime (kept in the database).
#[derive(Debug, Clone, Serialize)]
pub struct RuntimeSettings {
    pub default_model: String,
    /// "org" (the organisation's keys) or "own" for new accounts.
    pub default_key_mode: String,
    /// Monthly limit on the organisation's keys per person; None = no limit.
    pub default_budget_usd: Option<f64>,
    pub allowed_modes: Vec<String>,
    /// Prefixes of "provider/model"; empty = any.
    pub allowed_models: Vec<String>,
    /// Managed settings given to every sandbox (see docs/admin.md).
    pub policy: Value,
    /// "allowlist" (only `egress_allow`) or "open" (any public https site).
    pub egress_mode: String,
    pub egress_allow: Vec<String>,
}

pub fn default_policy() -> Value {
    json!({
        "permissions": {"disable_bypass": true},
        "disable": ["cloud", "daemon", "ops"],
        "disable_update_check": true,
        "disable_self_update": true
    })
}

pub struct AppState {
    pub cfg: ServerConfig,
    pub data: PathBuf,
    pub db: Arc<db::Db>,
    pub vault: crypto::Vault,
    pub runners: Arc<runner::Runners>,
    pub client: reqwest::Client,
    pub vmax_bin: PathBuf,
    pub gateway_base: String,
    pub price_settings: vmax_core::config::Settings,
    pub limiter: Mutex<HashMap<String, (u32, i64)>>,
    pub secure_cookies: bool,
    pub cgroups: bool,
    pub sso: sso::Sso,
    /// Terminal sign-ins waiting for approval in the browser.
    pub cli_pending: Mutex<HashMap<String, CliPending>>,
    /// Last time anyone used the server (for stopping the machine when idle).
    pub last_activity: std::sync::atomic::AtomicI64,
    pub egress: egress::Egress,
    pub egress_on: bool,
    pub started: i64,
    pub origin_secret: Option<(String, String)>,
    pub stopping: std::sync::atomic::AtomicBool,
    /// Background tasks running now, and the queue's wake-up.
    pub tasks: tasks::Tasks,
}

pub struct CliPending {
    pub poll_hash: String,
    pub name: String,
    pub created: i64,
    /// Some(Ok((token, user id))) once approved, Some(Err(())) once denied.
    pub outcome: Option<std::result::Result<(String, i64), ()>>,
}

impl AppState {
    pub fn touch(&self) {
        self.last_activity
            .store(db::now(), std::sync::atomic::Ordering::Relaxed);
    }

    /// An organisation's runtime settings.
    pub fn runtime_settings(&self, org: &db::OrgScope) -> RuntimeSettings {
        let g = |k: &str| self.db.setting(org, k);
        let strings = |v: Option<Value>, d: &[&str]| -> Vec<String> {
            v.and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_else(|| d.iter().map(|s| s.to_string()).collect())
        };
        RuntimeSettings {
            default_model: g("default_model")
                .and_then(|v| v.as_str().map(String::from))
                .unwrap_or_else(|| vmax_core::config::Settings::default().model),
            default_key_mode: g("default_key_mode")
                .and_then(|v| v.as_str().map(String::from))
                .filter(|m| m == "org" || m == "own")
                .unwrap_or_else(|| "org".into()),
            default_budget_usd: match g("default_budget_usd") {
                Some(v) => v.as_f64(),
                None => Some(50.0),
            },
            allowed_modes: strings(g("allowed_modes"), &["default", "accept-edits", "plan"]),
            allowed_models: strings(g("allowed_models"), &[]),
            policy: g("policy")
                .filter(|v| v.is_object())
                .unwrap_or_else(default_policy),
            egress_mode: g("egress_mode")
                .and_then(|v| v.as_str().map(String::from))
                .filter(|m| m == "allowlist" || m == "open")
                .unwrap_or_else(|| "allowlist".into()),
            egress_allow: g("egress_allow")
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_else(egress::default_allowlist),
        }
    }

    /// Provider settings for inside a sandbox: every provider points at the gateway.
    pub fn sandbox_providers(&self) -> Value {
        let mut m = serde_json::Map::new();
        for (name, c) in &self.cfg.providers {
            let mut p = json!({
                "kind": serde_json::to_value(&c.kind).unwrap_or(json!("openai")),
                "base_url": format!("{}/gw/{name}", self.gateway_base),
                "api_key_env": "VMAX_GATEWAY_TOKEN",
            });
            if let Some(f) = &c.max_tokens_field {
                p["max_tokens_field"] = json!(f);
            }
            if c.send_reasoning {
                p["send_reasoning"] = json!(true);
            }
            m.insert(name.clone(), p);
        }
        Value::Object(m)
    }

    pub async fn runner_for(&self, user: &db::User) -> Result<Arc<runner::Runner>> {
        if !user.can_run() {
            bail!("viewers can read what is shared with them but can't start sessions");
        }
        let rs = self.runtime_settings(&user.org);
        self.runners
            .ensure(&user.org, user.id, &user.username, self.launch(user, &rs))
            .await
    }

    /// What a sandbox of this person's starts with.
    pub fn launch<'a>(&'a self, user: &db::User, rs: &'a RuntimeSettings) -> runner::Launch<'a> {
        runner::Launch {
            data: &self.data,
            vmax_bin: &self.vmax_bin,
            sandbox: &self.cfg.sandbox,
            gateway_base: &self.gateway_base,
            providers: self.sandbox_providers(),
            default_model: &rs.default_model,
            policy_json: &rs.policy,
            max_runners: self.cfg.max_runners,
            org_max_runners: self.org_limits(&user.org).sandboxes.map(|n| n as usize),
            git_hosts: &self.cfg.git_hosts,
            egress_port: self.egress_on.then_some(self.cfg.egress_port),
            quota: (&self.cfg.quota_command, self.cfg.disk_gb),
            identity: (
                if user.name.is_empty() {
                    user.username.clone()
                } else {
                    user.name.clone()
                },
                user.username.contains('@').then(|| user.username.clone()),
            ),
        }
    }

    pub fn link(&self, path: &str) -> String {
        format!("{}{path}", self.cfg.base_url())
    }
}

/// Create a one-time link to set a password (new account or reset). Valid for `hours`.
/// Stop every sandbox, then run the configured command that stops the machine.
pub async fn stop_machine(st: &AppState) {
    let Some(is) = &st.cfg.idle_stop else { return };
    if st.stopping.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    for r in st
        .runners
        .all()
        .into_iter()
        .chain(st.runners.task_runners())
    {
        r.stop();
    }
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    if let Some((cmd, args)) = is.command.split_first() {
        eprintln!("stopping the machine: {}", is.command.join(" "));
        if let Err(e) = std::process::Command::new(cmd).args(args).status() {
            eprintln!("could not stop the machine: {e}");
            st.stopping
                .store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

fn daily_backup(st: &AppState) -> Result<()> {
    if st.db.kind() != "sqlite" {
        // Postgres is backed up by pg_dump or the provider's snapshots.
        return Ok(());
    }
    let dir = st.data.join("backups");
    std::fs::create_dir_all(&dir)?;
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let target = dir.join(format!("vmax-{today}.db"));
    if target.exists() {
        return Ok(());
    }
    st.db.backup_to(&target)?;
    let mut old: Vec<_> = std::fs::read_dir(&dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().map(|x| x == "db").unwrap_or(false))
        .collect();
    old.sort();
    while old.len() > 7 {
        let _ = std::fs::remove_file(old.remove(0));
    }
    Ok(())
}

/// Every folder in everyone's workspace gets a project record (private, owned by that person).
/// Links are skipped: they may have been made inside a sandbox. Returns how many were new.
fn sync_projects(db: &db::Db, data: &Path) -> Result<usize> {
    let mut added = 0;
    for o in db.orgs()? {
        let Some(org) = db.org_by_slug(&o.slug)? else {
            continue;
        };
        let known: std::collections::HashSet<(i64, String)> = db
            .projects(&org)?
            .into_iter()
            .map(|p| (p.owner, p.name))
            .collect();
        for u in db.users(&org)? {
            let Ok(rd) = std::fs::read_dir(runner::user_dirs(data, u.id).work) else {
                continue;
            };
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                let dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
                if dir && runner::valid_project(&name) && !known.contains(&(u.id, name.clone())) {
                    db.ensure_project(&org, u.id, &name)?;
                    added += 1;
                }
            }
        }
    }
    Ok(added)
}

/// Tell systemd (Type=notify) the server is ready, so firewall rules that refer to its
/// sandbox group can be loaded after it exists.
fn notify_ready() {
    #[cfg(target_os = "linux")]
    if let Ok(p) = std::env::var("NOTIFY_SOCKET") {
        use std::os::unix::net::UnixDatagram;
        let Ok(s) = UnixDatagram::unbound() else {
            return;
        };
        let r = if let Some(name) = p.strip_prefix('@') {
            use std::os::linux::net::SocketAddrExt;
            std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
                .and_then(|a| s.send_to_addr(b"READY=1", &a))
        } else {
            s.send_to(b"READY=1", &p)
        };
        if let Err(e) = r {
            eprintln!("could not notify systemd: {e}");
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn make_link(
    db: &db::Db,
    org: &db::OrgScope,
    kind: &str,
    username: &str,
    role: &str,
    user_id: Option<i64>,
    by: i64,
    hours: i64,
) -> Result<String> {
    let t = crypto::token();
    db.add_invite(
        org,
        &crypto::token_hash(&t),
        kind,
        username,
        role,
        user_id,
        by,
        hours * 3600,
    )?;
    Ok(format!("/invite/{t}"))
}

// ───────────────────────────── command line ─────────────────────────────

#[derive(clap::Subcommand, Debug, Clone)]
pub enum ServerCmd {
    /// Create the data folder, configuration and a sign-up link for the first admin
    Init {
        /// Admin username
        #[arg(long, default_value = "admin")]
        admin: String,
        /// Public address, e.g. https://vmax.example.com
        #[arg(long)]
        public_url: Option<String>,
        /// Address to listen on
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
        /// Where sessions run: bwrap (bubblewrap on this machine) or docker (a container per person)
        #[arg(long, default_value = "bwrap", value_parser = ["bwrap", "docker"])]
        sandbox: String,
        /// selfhost (one company) or saas (a public service for invited organisations)
        #[arg(long, default_value = "selfhost", value_parser = ["selfhost", "saas"])]
        profile: String,
    },
    /// Run the server
    Start {
        /// Run sessions without a sandbox (development only; never on a shared machine)
        #[arg(long)]
        allow_no_sandbox: bool,
        /// Run as root anyway (sandboxes would then run as root too; not recommended)
        #[arg(long)]
        allow_root: bool,
    },
    /// Make a sign-up link for a new account
    AddUser {
        username: String,
        #[arg(long, conflicts_with = "viewer")]
        admin: bool,
        /// Can read what is shared with them, but can't start sessions or call models
        #[arg(long)]
        viewer: bool,
        /// Organisation slug (default: the server's first organisation)
        #[arg(long)]
        org: Option<String>,
    },
    /// Make a link that sets a new password
    ResetPassword {
        username: String,
        #[arg(long)]
        org: Option<String>,
    },
    /// Store an organisation API key (read from stdin) for a provider
    SetKey {
        provider: String,
        #[arg(long)]
        org: Option<String>,
    },
    /// Disable an account at once: signs it out everywhere and revokes its terminals
    DisableUser {
        username: String,
        #[arg(long)]
        org: Option<String>,
    },
    /// Organisations on this server
    #[command(subcommand)]
    Org(OrgCmd),
    /// After changing sign-in provider: let accounts bind to the new one at their next sign-in
    /// (matched by email address)
    ResetSso {
        username: Option<String>,
        #[arg(long, conflicts_with = "username")]
        all: bool,
    },
    /// Show accounts, keys and settings
    Status {
        #[arg(long)]
        org: Option<String>,
    },
}

#[derive(clap::Subcommand, Debug, Clone)]
pub enum OrgCmd {
    /// List the organisations
    List,
    /// Set an organisation's limits, which its admins can't change. Without options: show them
    Limits {
        slug: String,
        /// Sandboxes it may run at once (0 = no limit)
        #[arg(long)]
        sandboxes: Option<u64>,
        /// Monthly spend on its own keys at the organisation level, in USD ("none" = no limit)
        #[arg(long)]
        budget: Option<String>,
        /// Background tasks it may run at once (0 = no limit beyond the server's)
        #[arg(long)]
        tasks: Option<u64>,
    },
    /// Create an organisation and a sign-up link for its first admin (who becomes its owner)
    Create {
        /// Short name used in commands: lowercase letters, digits and -
        slug: String,
        /// Display name
        #[arg(long)]
        name: String,
        /// Username of its first admin (a new account)
        #[arg(long)]
        admin: String,
    },
}

/// Sandboxes an organisation may run at once in the saas profile unless the operator set another
/// limit.
pub const SAAS_DEFAULT_SANDBOXES: u64 = 5;
/// Tasks an organisation may run at once in the saas profile unless the operator set another
/// limit.
pub const SAAS_DEFAULT_TASKS: u64 = 2;

/// Limits the server operator sets on an organisation (`vmax server org limits`); its admins
/// can't change them. None = no limit.
pub struct OrgLimits {
    pub sandboxes: Option<u64>,
    pub budget_usd: Option<f64>,
    pub tasks: Option<u64>,
}

impl AppState {
    pub fn org_limits(&self, org: &db::OrgScope) -> OrgLimits {
        org_limits(&*self.db, &self.cfg, org)
    }
}

pub fn org_limits(db: &db::Db, cfg: &ServerConfig, org: &db::OrgScope) -> OrgLimits {
    let sandboxes = match db.setting(org, "limit_sandboxes") {
        Some(Value::Number(n)) => n.as_u64().filter(|n| *n > 0),
        Some(_) => None,
        None if cfg.profile == "saas" => Some(SAAS_DEFAULT_SANDBOXES),
        None => None,
    };
    let budget_usd = db
        .setting(org, "limit_budget_usd")
        .and_then(|v| v.as_f64())
        .filter(|b| *b >= 0.0);
    let tasks = match db.setting(org, "limit_tasks") {
        Some(Value::Number(n)) => n.as_u64().filter(|n| *n > 0),
        Some(_) => None,
        None if cfg.profile == "saas" => Some(SAAS_DEFAULT_TASKS),
        None => None,
    };
    OrgLimits {
        sandboxes,
        budget_usd,
        tasks,
    }
}

/// What the saas profile requires, checked at start-up.
pub fn check_profile(
    cfg: &ServerConfig,
    database_url: Option<&str>,
    allow_no_sandbox: bool,
) -> Result<()> {
    match cfg.profile.as_str() {
        "selfhost" => Ok(()),
        "saas" => {
            if database_url.is_none() {
                bail!(
                    "the saas profile needs Postgres: set \"database\" or VMAX_SERVER_DATABASE_URL"
                );
            }
            if cfg.sandbox.driver != "docker" {
                bail!("the saas profile needs the docker sandbox driver (a container per person on an internal network)");
            }
            if allow_no_sandbox {
                bail!("--allow-no-sandbox isn't allowed in the saas profile");
            }
            if !cfg.base_url().starts_with("https://") {
                bail!("the saas profile needs an https public_url");
            }
            Ok(())
        }
        p => bail!("unknown profile '{p}' (use selfhost or saas)"),
    }
}

/// The organisation a command works on: `--org <slug>`, or the server's first.
fn pick_org(db: &db::Db, slug: &Option<String>) -> Result<db::OrgScope> {
    match slug {
        None => db.home_org(),
        Some(s) => db
            .org_by_slug(s)?
            .ok_or_else(|| anyhow!("no organisation '{s}' (see `vmax server org list`)")),
    }
}

pub fn data_dir(arg: Option<PathBuf>) -> PathBuf {
    arg.or_else(|| std::env::var_os("VMAX_SERVER_DATA").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("/var/lib/vmax-server"))
}

fn open_db(data: &Path) -> Result<Arc<db::Db>> {
    let configured = ServerConfig::load(data).ok().and_then(|c| c.database);
    db::open(data, db::database_url(configured.as_deref()).as_deref())
}

pub async fn run(cmd: ServerCmd, data: PathBuf) -> Result<i32> {
    match cmd {
        ServerCmd::Init {
            admin,
            public_url,
            listen,
            sandbox,
            profile,
        } => {
            std::fs::create_dir_all(&data)
                .with_context(|| format!("creating {}", data.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700))?;
            }
            let cfg_path = data.join("server.json");
            let cfg = if cfg_path.exists() {
                println!("keeping the existing {}", cfg_path.display());
                ServerConfig::load(&data)?
            } else {
                let mut c = ServerConfig {
                    listen,
                    profile,
                    ..Default::default()
                };
                if let Some(u) = public_url {
                    let u = u.trim_end_matches('/').to_string();
                    if !u.starts_with("http://") && !u.starts_with("https://") {
                        bail!("--public-url must start with https:// (or http:// for testing)");
                    }
                    c.trust_proxy = u.starts_with("https://");
                    c.public_url = Some(u);
                }
                c.sandbox.driver = sandbox;
                crypto::write_private(&cfg_path, serde_json::to_string_pretty(&c)?.as_bytes())?;
                println!("wrote {}", cfg_path.display());
                c
            };
            crypto::Vault::open(&data)?;
            let db = open_db(&data)?;
            let org = db.home_org()?;
            if db.user_count()? > 0 {
                println!("accounts already exist; use `vmax server add-user` or `reset-password`");
            } else {
                if !db::valid_username(&admin) {
                    bail!("bad admin username");
                }
                let l = make_link(&*db, &org, "invite", &admin, "admin", None, 0, 24)?;
                db.log(&org, "cli", "init", &admin, "");
                println!(
                    "\nOpen this link within 24 hours to set the password for '{admin}':\n  {}{l}\n",
                    cfg.base_url()
                );
            }
            println!(
                "Then start the server with: vmax server start --data {}",
                data.display()
            );
            Ok(0)
        }
        ServerCmd::AddUser {
            username,
            admin,
            viewer,
            org,
        } => {
            let cfg = ServerConfig::load(&data)?;
            let db = open_db(&data)?;
            if !db::valid_username(&username) {
                bail!("usernames use letters, digits and . _ - @");
            }
            if db.account_by_name(&username)?.is_some() {
                bail!("'{username}' already has an account; use `vmax server reset-password`");
            }
            let org = pick_org(&*db, &org)?;
            let role = if admin {
                "admin"
            } else if viewer {
                "viewer"
            } else {
                "member"
            };
            let l = make_link(&*db, &org, "invite", &username, role, None, 0, 72)?;
            db.log(&org, "cli", "invite", &username, role);
            println!(
                "Sign-up link for {username} (valid 3 days):\n  {}{l}",
                cfg.base_url()
            );
            Ok(0)
        }
        ServerCmd::ResetPassword { username, org } => {
            let cfg = ServerConfig::load(&data)?;
            let db = open_db(&data)?;
            let org = pick_org(&*db, &org)?;
            let u = db
                .member_by_name(&org, &username)?
                .ok_or_else(|| anyhow!("no account '{username}'"))?;
            let l = make_link(&*db, &org, "reset", &u.username, &u.role, Some(u.id), 0, 24)?;
            db.log(&org, "cli", "reset-password", &u.username, "");
            println!(
                "Password link for {} (valid 24 hours):\n  {}{l}",
                u.username,
                cfg.base_url()
            );
            Ok(0)
        }
        ServerCmd::SetKey { provider, org } => {
            let cfg = ServerConfig::load(&data)?;
            if !cfg.providers.contains_key(&provider) {
                bail!("unknown provider '{provider}' (see server.json)");
            }
            let db = open_db(&data)?;
            let vault = crypto::Vault::open(&data)?;
            eprintln!("Paste the {provider} API key and press Enter:");
            let key = if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                rpassword::read_password()?
            } else {
                let mut s = String::new();
                std::io::stdin().read_line(&mut s)?;
                s
            };
            let key = key.trim();
            if key.is_empty() || key.chars().any(char::is_whitespace) {
                bail!("that doesn't look like an API key");
            }
            let org = pick_org(&*db, &org)?;
            keys::store(&*db, &vault, &org, 0, &provider, key, &crypto::hint(key))?;
            db.log(&org, "cli", "set-key", &provider, &crypto::hint(key));
            println!(
                "saved the organisation key for {provider} ({})",
                crypto::hint(key)
            );
            Ok(0)
        }
        ServerCmd::DisableUser { username, org } => {
            let db = open_db(&data)?;
            let org = pick_org(&*db, &org)?;
            let u = db
                .member_by_name(&org, &username)?
                .ok_or_else(|| anyhow!("no account '{username}'"))?;
            if u.is_admin() && u.active && db.active_admins(&org)? <= 1 {
                bail!("'{}' is the last active admin", u.username);
            }
            db.update_user(
                &org,
                u.id,
                &db::MemberPatch {
                    active: Some(false),
                    ..Default::default()
                },
            )?;
            db.log(&org, "cli", "user-updated", &u.username, "active=false");
            println!(
                "disabled {} (signed out everywhere; terminals revoked)",
                u.username
            );
            Ok(0)
        }
        ServerCmd::ResetSso { username, all } => {
            let db = open_db(&data)?;
            let id = match (&username, all) {
                (Some(n), _) => Some(
                    db.account_by_name(n)?
                        .ok_or_else(|| anyhow!("no account '{n}'"))?
                        .id,
                ),
                (None, true) => None,
                (None, false) => bail!("give a username, or --all"),
            };
            let n = db.clear_sso(id)?;
            let org = db.home_org()?;
            db.log(
                &org,
                "cli",
                "sso-reset",
                username.as_deref().unwrap_or("all"),
                "",
            );
            println!("{n} account(s) will bind to the sign-in provider at their next sign-in");
            Ok(0)
        }
        ServerCmd::Status { org } => {
            let cfg = ServerConfig::load(&data)?;
            let db = open_db(&data)?;
            let org = pick_org(&*db, &org)?;
            let o = db.org(&org)?;
            println!("data:    {}", data.display());
            println!(
                "database: {}",
                match db::database_url(cfg.database.as_deref()) {
                    Some(u) => db::redact_url(&u),
                    None => format!("sqlite ({})", data.join("vmax.db").display()),
                }
            );
            println!("organisation: {} ({})", o.name, o.slug);
            println!("profile: {}", cfg.profile);
            println!("address: {} (public: {})", cfg.listen, cfg.base_url());
            println!("sandbox: {}", cfg.sandbox.driver);
            let keys: Vec<String> = db
                .key_hints(&org, 0)?
                .iter()
                .map(|k| {
                    format!(
                        "{} {}",
                        k["provider"].as_str().unwrap_or(""),
                        k["hint"].as_str().unwrap_or("")
                    )
                })
                .collect();
            println!(
                "org keys: {}",
                if keys.is_empty() {
                    "none".into()
                } else {
                    keys.join(", ")
                }
            );
            for u in db.users(&org)? {
                println!(
                    "  {:<24} {:<7} {:<8} keys:{}",
                    u.username,
                    u.role,
                    if u.active { "active" } else { "disabled" },
                    u.key_mode
                );
            }
            Ok(0)
        }
        ServerCmd::Org(OrgCmd::List) => {
            let db = open_db(&data)?;
            for o in db.orgs()? {
                let n = db
                    .org_by_slug(&o.slug)?
                    .map(|s| db.users(&s).map(|u| u.len()).unwrap_or(0))
                    .unwrap_or(0);
                println!("{:<24} {:<32} {n} member(s)", o.slug, o.name);
            }
            Ok(0)
        }
        ServerCmd::Org(OrgCmd::Limits {
            slug,
            sandboxes,
            budget,
            tasks,
        }) => {
            let cfg = ServerConfig::load(&data)?;
            let db = open_db(&data)?;
            let org = pick_org(&*db, &Some(slug.clone()))?;
            if let Some(n) = sandboxes {
                db.set_setting(&org, "limit_sandboxes", &json!(n))?;
                db.log(&org, "cli", "limit-changed", "sandboxes", &n.to_string());
            }
            if let Some(b) = budget {
                let v = if b == "none" {
                    Value::Null
                } else {
                    json!(b
                        .parse::<f64>()
                        .ok()
                        .filter(|x| *x >= 0.0 && x.is_finite())
                        .ok_or_else(|| anyhow!("--budget takes a number of dollars or none"))?)
                };
                db.set_setting(&org, "limit_budget_usd", &v)?;
                db.log(&org, "cli", "limit-changed", "budget", &b);
            }
            if let Some(n) = tasks {
                db.set_setting(&org, "limit_tasks", &json!(n))?;
                db.log(&org, "cli", "limit-changed", "tasks", &n.to_string());
            }
            let l = org_limits(&*db, &cfg, &org);
            println!(
                "{slug}: sandboxes {}, tasks at once {}, monthly budget {}",
                l.sandboxes
                    .map(|n| n.to_string())
                    .unwrap_or("unlimited".into()),
                l.tasks.map(|n| n.to_string()).unwrap_or("unlimited".into()),
                l.budget_usd
                    .map(|b| format!("${b:.2}"))
                    .unwrap_or("unlimited".into())
            );
            Ok(0)
        }
        ServerCmd::Org(OrgCmd::Create { slug, name, admin }) => {
            let cfg = ServerConfig::load(&data)?;
            let db = open_db(&data)?;
            if !db::valid_username(&admin) {
                bail!("usernames use letters, digits and . _ - @");
            }
            if db.account_by_name(&admin)?.is_some() {
                bail!(
                    "'{admin}' already has an account; choose a new username for this \
                     organisation's first admin (one account in several organisations comes later)"
                );
            }
            let org = db.create_org(&name, &slug)?;
            let l = make_link(&*db, &org, "invite", &admin, "admin", None, 0, 72)?;
            db.log(&org, "cli", "organisation-created", &slug, &name);
            db.log(&org, "cli", "invite", &admin, "admin");
            println!(
                "Created {} ({slug}). Sign-up link for its first admin, {admin} (valid 3 days):\n  {}{l}",
                name.trim(),
                cfg.base_url()
            );
            Ok(0)
        }
        ServerCmd::Start {
            allow_no_sandbox,
            allow_root,
        } => start(data, allow_no_sandbox, allow_root).await,
    }
}

async fn start(data: PathBuf, allow_no_sandbox: bool, allow_root: bool) -> Result<i32> {
    let cfg = ServerConfig::load(&data)?;
    // SAFETY: geteuid has no preconditions.
    // Docker sandboxes run as their own account whatever the server runs as (in a container, the
    // server is often root to reach the Docker socket); the others run as the server's account.
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 && !allow_root && cfg.sandbox.driver != "docker" {
        bail!(
            "don't run V-max Server as root: everyone's sandbox would run as root too and could read \
             root-only files. Create a system user (see docs/server.md), use the docker sandbox \
             driver, or pass --allow-root"
        );
    }
    if let Some(s) = &cfg.sso {
        s.check()?;
        if !sso::secure_url(&cfg.base_url()) {
            bail!("single sign-on needs an https public_url");
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(&data)?.permissions().mode();
        if m & 0o077 != 0 {
            bail!(
                "{} is readable by other users (mode {:o}); run: chmod 700 {}",
                data.display(),
                m & 0o777,
                data.display()
            );
        }
    }
    check_profile(
        &cfg,
        db::database_url(cfg.database.as_deref()).as_deref(),
        allow_no_sandbox,
    )?;
    if cfg.sandbox.driver == "none" {
        if !allow_no_sandbox {
            bail!(
                "sandbox.driver is \"none\": every person could read every other person's files. \
                 Use \"bwrap\" or \"docker\", or pass --allow-no-sandbox for a single-user test"
            );
        }
        eprintln!("warning: running WITHOUT a sandbox (development only)");
    }
    let backend: Arc<dyn sandbox::RunnerBackend> = sandbox::backend(&cfg.sandbox, &data)?.into();
    backend.check()?;
    let vmax_bin = match &cfg.vmax_binary {
        Some(b) => b.clone(),
        None => std::env::current_exe()?,
    };
    let vault = crypto::Vault::open(&data)?;
    let db = open_db(&data)?;
    // Keys saved before organisations had data keys move under them (once; a no-op after).
    match keys::rewrap_all(&*db, &vault) {
        Ok(0) => {}
        Ok(n) => eprintln!(
            "vmax server: {n} stored key(s) now encrypted with their organisation's data key"
        ),
        Err(e) => eprintln!("vmax server: warning: could not move stored keys to data keys: {e:#}"),
    }
    match sync_projects(&*db, &data) {
        Ok(0) => {}
        Ok(n) => eprintln!("vmax server: {n} workspace folder(s) registered as projects"),
        Err(e) => eprintln!("vmax server: warning: could not register workspace folders: {e:#}"),
    }
    let cgroup = runner::cgroup_setup();
    let listener = tokio::net::TcpListener::bind(&cfg.listen)
        .await
        .with_context(|| format!("listening on {}", cfg.listen))?;
    // Where sandboxes reach the server: this machine, or (Docker) the sandbox network's gateway
    // address, where the server then also listens.
    let sandbox_host = backend.server_host();
    let sandbox_listener = match &sandbox_host {
        Some(h) => {
            let port = listener.local_addr()?.port();
            let covered = listener.local_addr()?.ip().is_unspecified();
            if covered {
                None
            } else {
                Some(
                    tokio::net::TcpListener::bind((h.as_str(), port))
                        .await
                        .with_context(|| format!("listening for sandboxes on {h}:{port}"))?,
                )
            }
        }
        None => None,
    };
    let egress_ip = sandbox_host.clone().unwrap_or_else(|| "127.0.0.1".into());
    let egress_listener = if cfg.egress_port > 0 {
        Some(
            tokio::net::TcpListener::bind((egress_ip.as_str(), cfg.egress_port))
                .await
                .with_context(|| {
                    format!(
                        "starting the internet-allowlist proxy on {egress_ip}:{}",
                        cfg.egress_port
                    )
                })?,
        )
    } else {
        None
    };
    let origin_secret = match &cfg.origin_secret {
        Some(o) => {
            let v = std::env::var(&o.value_env).unwrap_or_default();
            if v.len() < 16 {
                bail!("origin_secret: set {} (16+ characters)", o.value_env);
            }
            Some((o.header.to_ascii_lowercase(), v))
        }
        None => None,
    };
    let addr = listener.local_addr()?;
    let gw_ip = if let Some(h) = &sandbox_host {
        h.clone()
    } else if addr.ip().is_unspecified() {
        "127.0.0.1".to_string()
    } else if addr.is_ipv6() {
        format!("[{}]", addr.ip())
    } else {
        addr.ip().to_string()
    };
    let secure = cfg
        .public_url
        .as_deref()
        .map(|u| u.starts_with("https://"))
        .unwrap_or(false);
    let st = Arc::new(AppState {
        gateway_base: format!("http://{gw_ip}:{}", addr.port()),
        runners: Arc::new(runner::Runners::new(
            if backend.host_cgroup() {
                cgroup.clone()
            } else {
                None
            },
            backend.clone(),
        )),
        client: vmax_core::net::client_builder()?
            .timeout(std::time::Duration::from_secs(900))
            .build()?,
        price_settings: vmax_core::config::Settings::default(),
        limiter: Mutex::default(),
        secure_cookies: secure,
        cgroups: cgroup.is_some(),
        sso: sso::Sso::default(),
        cli_pending: Mutex::default(),
        last_activity: std::sync::atomic::AtomicI64::new(db::now()),
        egress: egress::Egress::default(),
        egress_on: egress_listener.is_some(),
        started: db::now(),
        origin_secret,
        stopping: std::sync::atomic::AtomicBool::new(false),
        tasks: tasks::Tasks::default(),
        cfg,
        data,
        db,
        vault,
        vmax_bin,
    });
    if !st.cgroups && backend.host_cgroup() {
        eprintln!("note: no delegated cgroup, so per-person memory and process limits are off (run under systemd with Delegate=yes; see docs/server.md)");
    }
    let idle = (st.cfg.sandbox.idle_minutes.max(1) * 60) as i64;
    let reaper = st.runners.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            t.tick().await;
            reaper.reap(idle);
        }
    });
    if let Some(l) = egress_listener {
        tokio::spawn(egress::serve(st.clone(), l));
    }
    tasks::after_restart(&*st.db);
    tokio::spawn(tasks::scheduler(st.clone()));
    if let Some(is) = st.cfg.idle_stop.clone() {
        let s = st.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                t.tick().await;
                let now = db::now();
                let last = s.last_activity.load(std::sync::atomic::Ordering::Relaxed);
                if s.runners.all().is_empty()
                    && s.tasks.running() == 0
                    && now - last > (is.after_minutes.max(1) * 60) as i64
                    && now - s.started > (is.min_uptime_minutes * 60) as i64
                {
                    if let Ok(o) = s.db.home_org() {
                        s.db.log(
                            &o,
                            "server",
                            "machine-stopped",
                            "",
                            &format!("idle for {} min", is.after_minutes),
                        );
                    }
                    stop_machine(&s).await;
                    break;
                }
            }
        });
    }
    // A consistent copy of the database every day (kept 7 days), for backups to pick up.
    let b = st.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            t.tick().await;
            if let Err(e) = daily_backup(&b) {
                eprintln!("database backup failed: {e:#}");
            }
        }
    });
    println!(
        "V-max Server listening on http://{addr}  (open {})",
        st.cfg.base_url()
    );
    let app = web::router(st.clone());
    if let Some(l) = sandbox_listener {
        let a = app
            .clone()
            .into_make_service_with_connect_info::<std::net::SocketAddr>();
        tokio::spawn(async move {
            if let Err(e) = axum::serve(l, a).await {
                eprintln!("vmax server: the listener for sandboxes stopped: {e}");
            }
        });
    }
    notify_ready();
    let stopping = st.runners.clone();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        #[cfg(unix)]
        {
            let mut term =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("signal handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
        eprintln!("stopping…");
        for r in stopping.all() {
            r.stop();
        }
    })
    .await?;
    Ok(0)
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    #[test]
    fn saas_profile_requirements() {
        let mut c = ServerConfig {
            profile: "saas".into(),
            public_url: Some("https://vmax.example.com".into()),
            ..Default::default()
        };
        c.sandbox.driver = "docker".into();
        let pg = Some("postgres://db/vmax");
        assert!(check_profile(&c, pg, false).is_ok());
        assert!(check_profile(&c, None, false)
            .unwrap_err()
            .to_string()
            .contains("Postgres"));
        assert!(check_profile(&c, pg, true).is_err());
        c.public_url = Some("http://vmax.example.com".into());
        assert!(check_profile(&c, pg, false)
            .unwrap_err()
            .to_string()
            .contains("https"));
        c.public_url = Some("https://vmax.example.com".into());
        c.sandbox.driver = "bwrap".into();
        assert!(check_profile(&c, pg, false)
            .unwrap_err()
            .to_string()
            .contains("docker"));
        c.profile = "selfhost".into();
        assert!(check_profile(&c, None, true).is_ok());
        c.profile = "cloud".into();
        assert!(check_profile(&c, None, false).is_err());
    }
}
