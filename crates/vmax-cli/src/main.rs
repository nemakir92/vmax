//! `vmax` — the V-max command-line interface.

mod banner;
mod clipboard;
mod cloud;
mod daemon;
mod eval;
mod login;
mod mcp_cmd;
mod ops;
mod repl;
mod review;
mod serve;
mod server;
mod session;
mod task_git;
mod term;
mod tracker;
mod tui;
mod update;
mod usage;
mod wizard;

use anyhow::{Context, Result};
use base64::Engine;
use clap::{Parser, Subcommand, ValueEnum};
use std::io::{IsTerminal, Read};
use std::path::PathBuf;
use std::sync::Arc;

use vmax_core::config::{self, find_project_root};
use vmax_core::security::permissions::PermissionMode;
use vmax_core::security::sandbox;
use vmax_core::session::SessionStore;
use vmax_core::tools::{Cancel, DenyAllApprover};
use vmax_core::types::{AgentEvent, ContentBlock, ImageData, Usage};
use vmax_core::{build, RuntimeOptions};

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq)]
enum OutputFormat {
    Text,
    Json,
    StreamJson,
}

#[derive(Parser, Debug)]
#[command(
    name = "vmax",
    version,
    about = "V-max — a secure, model-agnostic coding agent"
)]
struct Cli {
    /// Initial prompt (interactive) or the task to run (with -p)
    prompt: Option<String>,
    /// Headless: run the prompt non-interactively and print the result
    #[arg(short = 'p', long = "print")]
    print: bool,
    #[arg(long, value_enum, default_value = "text")]
    output_format: OutputFormat,
    /// With stream-json: also emit text_delta events while replies are being written
    #[arg(long)]
    include_partial_messages: bool,
    /// Model as provider/model, e.g. anthropic/claude-sonnet-5-5, openai/gpt-5, ollama/qwen2.5-coder:32b
    #[arg(short, long, global = true)]
    model: Option<String>,
    /// default | accept-edits | plan | bypass
    #[arg(long)]
    permission_mode: Option<PermissionMode>,
    /// Permission rules to allow, e.g. "Bash(cargo test:*)" "Edit"
    #[arg(long, num_args = 1..)]
    allowed_tools: Vec<String>,
    /// Permission rules to deny
    #[arg(long, num_args = 1..)]
    disallowed_tools: Vec<String>,
    /// Extra directories the agent may access
    #[arg(long, num_args = 1..)]
    add_dir: Vec<PathBuf>,
    /// Continue the most recent session in this project
    #[arg(short = 'c', long = "continue")]
    continue_latest: bool,
    /// Resume a specific session id
    #[arg(short, long)]
    resume: Option<String>,
    /// Run this session in a new isolated git worktree
    #[arg(short, long)]
    worktree: Option<String>,
    #[arg(long)]
    max_turns: Option<usize>,
    /// Reasoning effort: none | minimal | low | medium | high | xhigh | max
    #[arg(long, global = true)]
    effort: Option<vmax_core::reasoning::Effort>,
    /// Thinking: auto (the model decides) | on | off
    #[arg(long, global = true)]
    thinking: Option<vmax_core::reasoning::ThinkingMode>,
    /// Attach image(s) to the first prompt
    #[arg(long, num_args = 1..)]
    image: Vec<PathBuf>,
    /// Honour this project's .vmax/settings.json (hooks, MCP, allow rules) without asking
    #[arg(long)]
    trust_project: bool,
    /// Run shell commands without the OS sandbox. Only inside disposable containers/VMs.
    #[arg(long)]
    dangerously_skip_sandbox: bool,
    /// Show full tool output
    #[arg(short, long)]
    verbose: bool,
    #[arg(long)]
    cwd: Option<PathBuf>,
    /// Use the classic line-based prompt instead of the full-screen interface
    #[arg(long)]
    classic: bool,
    /// Don't save this session to disk (used by `vmax eval`)
    #[arg(long, hide = true)]
    no_session_persistence: bool,
    /// Never ask on the terminal whether to trust project settings (used by `vmax serve`)
    #[arg(long, hide = true)]
    no_trust_prompt: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
enum AuditCmd {
    /// Check that audit files are complete and unmodified (hash chain)
    Verify { files: Vec<PathBuf> },
    /// Show the most recent audit records
    Tail {
        #[arg(short, default_value_t = 20)]
        n: usize,
    },
}

#[derive(Subcommand, Debug)]
enum BrowserCmd {
    /// Show which browser the Browser tool will use
    Check,
    /// Download Chromium with Playwright (needs Node.js or Python)
    Install,
}

#[derive(Subcommand, Debug)]
enum CloudCmd {
    /// Run a task in a disposable container; the result comes back as a branch
    Run {
        task: String,
        /// Repository (default: the current one)
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Container image with git and your toolchain (default: buildpack-deps:bookworm)
        #[arg(long)]
        image: Option<String>,
        /// docker or podman (default: whichever is installed)
        #[arg(long)]
        engine: Option<String>,
        /// Push the branch and open a pull request with gh
        #[arg(long)]
        pr: bool,
        /// Keep the container afterwards (for debugging)
        #[arg(long)]
        keep: bool,
        #[arg(long, default_value_t = 100)]
        max_turns: usize,
        /// Most model requests the run may make
        #[arg(long, default_value_t = 400)]
        max_requests: u64,
        /// A Linux vmax binary to run in the container (needed on macOS hosts)
        #[arg(long)]
        vmax_binary: Option<PathBuf>,
    },
    /// Push a branch from an earlier cloud run and open a pull request
    Pr { branch: String },
}

#[derive(Subcommand, Debug)]
#[allow(clippy::large_enum_variant)] // parsed once from the command line
enum DaemonCmd {
    /// Add (or replace) a job
    Add {
        name: String,
        #[arg(long)]
        prompt: String,
        /// Interval: 30m, 2h, 1d
        #[arg(long)]
        every: Option<String>,
        /// Cron line in local time: "0 9 * * 1-5"
        #[arg(long)]
        cron: Option<String>,
        /// Project directory (default: current)
        #[arg(long = "dir")]
        dir: Option<PathBuf>,
        /// plan (read-only, default) | default | accept-edits | bypass
        #[arg(long, default_value = "plan")]
        mode: String,
        /// Allow rules for unattended runs, e.g. "Bash(gh pr list:*)"
        #[arg(long = "allow")]
        allow: Vec<String>,
        /// always | failure | change | never
        #[arg(long = "notify-on", default_value = "always")]
        notify_on: String,
        /// Slack / Discord / Teams incoming-webhook URL
        #[arg(long = "notify-webhook")]
        notify_webhook: Option<String>,
        /// Desktop notification (notify-send / macOS)
        #[arg(long = "notify-desktop")]
        notify_desktop: bool,
        /// Command to run (gets VMAX_JOB, VMAX_STATUS, VMAX_RESULT)
        #[arg(long = "notify-command")]
        notify_command: Option<String>,
    },
    /// List jobs, their schedule and last result
    List,
    /// Remove a job
    Remove { name: String },
    /// Run a job now, in the foreground
    Run { name: String },
    /// Show recent results
    Logs {
        name: Option<String>,
        #[arg(short, default_value_t = 5)]
        n: usize,
    },
    /// Run the scheduler in the foreground
    Start,
    /// Install as a background service (systemd user unit / launchd agent)
    Install,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// List sessions for this project
    Sessions,
    /// Review and trust this project's .vmax/settings.json
    Trust,
    /// Diagnose configuration, providers and sandbox
    Doctor,
    /// Store an API key securely (OS keychain, or a file only you can read)
    Login {
        /// anthropic | openai | openrouter | any configured provider
        provider: Option<String>,
        /// Sign this terminal in to a V-max Server (approve it in the browser); model calls then
        /// use the company's keys through the server
        #[arg(long, value_name = "URL", conflicts_with = "provider")]
        server: Option<String>,
    },
    /// Remove stored API keys (all, or one provider)
    Logout {
        provider: Option<String>,
        /// Sign this terminal out of its V-max Server
        #[arg(long, conflicts_with = "provider")]
        server: bool,
    },
    /// Show which API keys are available and where they come from
    Auth,
    /// Guided setup: provider, key, default model, system check
    Setup,
    /// Update vmax to the latest release (verifies the checksum)
    Update {
        /// Only check whether an update is available
        #[arg(long)]
        check: bool,
        /// Install a specific version, e.g. 0.4.0
        #[arg(long)]
        version: Option<String>,
        /// Reinstall even if already up to date
        #[arg(long)]
        force: bool,
        /// Also verify the GitHub build-provenance attestation (needs `gh`)
        #[arg(long)]
        verify_attestation: bool,
    },
    /// Measure the agent on a task suite (`smoke` = built-in), or produce SWE-bench predictions
    Eval {
        /// Suite file (JSON) or `smoke`
        suite: Option<String>,
        /// Generate predictions for these SWE-bench instances (JSONL) instead
        #[arg(long)]
        swebench: Option<PathBuf>,
        /// Only the first N SWE-bench instances
        #[arg(long)]
        limit: Option<usize>,
        /// Run tasks whose id contains this (repeatable)
        #[arg(long = "task")]
        only: Vec<String>,
        /// Tasks in parallel
        #[arg(short, long, default_value_t = 2)]
        jobs: usize,
        /// Run each task N times (pass rates over repeats)
        #[arg(long, default_value_t = 1)]
        repeat: usize,
        /// Output directory (default: ./vmax-eval-<suite>-<time>)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Keep the working directories of passing runs too
        #[arg(long)]
        keep: bool,
        /// Apply each task's reference solution instead of running the agent (validates a suite)
        #[arg(long)]
        oracle: bool,
    },
    /// App server for editors and other front-ends (JSON-RPC over stdio or a local WebSocket)
    Serve {
        /// Speak JSON-RPC on stdin/stdout (for editor extensions)
        #[arg(long)]
        stdio: bool,
        /// WebSocket port on 127.0.0.1 (0 = any free port)
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Browser origins allowed to connect (e.g. tauri://localhost)
        #[arg(long = "allow-origin")]
        allow_origin: Vec<String>,
    },
    /// The Git steps of a V-max Server task run (run by the server inside a sandbox)
    #[command(name = "task-git", hide = true)]
    TaskGit {
        #[command(subcommand)]
        op: task_git::Op,
    },
    /// Delegate a task to a disposable container (result: a branch or pull request)
    Cloud {
        #[command(subcommand)]
        cmd: CloudCmd,
    },
    /// Check for, or install, the headless browser used by the Browser tool
    Browser {
        #[command(subcommand)]
        cmd: BrowserCmd,
    },
    /// Inspect the audit trail
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    /// Read-only review of this branch's changes; can post it on the GitHub pull request
    Review(review::ReviewArgs),
    /// MCP servers: list them, sign in to HTTP servers with OAuth, sign out
    Mcp {
        #[command(subcommand)]
        cmd: mcp_cmd::McpCmd,
    },
    /// Show the organisation policy (managed settings) in force, if any
    Policy,
    /// What model calls cost: today, this week, this month or any period; export as JSON or CSV
    Usage {
        /// today, yesterday, week, month, last-month, all, a number of days (30d) or a month (2026-11)
        period: Option<String>,
        /// Print the summary as JSON
        #[arg(long, conflicts_with = "csv")]
        json: bool,
        /// Print one line per model call as CSV (for spreadsheets)
        #[arg(long)]
        csv: bool,
    },
    /// Open a local web page with usage, cost, speed, errors and safety decisions
    Ops {
        /// Port to listen on (0 = any free port)
        #[arg(long, default_value_t = 8787)]
        port: u16,
        /// Address to listen on. Keep the default (127.0.0.1) unless the page must be reachable
        /// from other machines; every data request still needs the token.
        #[arg(long, default_value = "127.0.0.1")]
        host: std::net::IpAddr,
        /// Read logs from this folder instead of your own usage log (repeatable). For a team,
        /// point it at a folder of users' audit or usage logs; subfolders are searched.
        #[arg(long = "dir")]
        dirs: Vec<PathBuf>,
        /// Don't open a browser
        #[arg(long)]
        no_open: bool,
        /// Print the summary as JSON and exit (no server)
        #[arg(long)]
        summary: bool,
        /// Days covered by --summary
        #[arg(long, default_value_t = 7.0)]
        days: f64,
        /// Page title (e.g. your team's name)
        #[arg(long, default_value = "V-max Ops")]
        title: String,
    },
    /// V-max Server: V-max for your team in the browser (accounts, sandboxes, key gateway, admin page)
    Server {
        /// Data folder (default: $VMAX_SERVER_DATA or /var/lib/vmax-server)
        #[arg(long, global = true)]
        data: Option<PathBuf>,
        #[command(subcommand)]
        cmd: server::ServerCmd,
    },
    /// Scheduled background jobs with notifications
    Daemon {
        #[command(subcommand)]
        cmd: DaemonCmd,
    },
    /// Re-run a headless prompt on an interval (monitoring / babysitting loops)
    Loop {
        /// Interval in seconds
        #[arg(long, default_value_t = 600)]
        every: u64,
        /// Stop after N iterations (0 = forever)
        #[arg(long, default_value_t = 0)]
        times: u64,
        prompt: String,
    },
}

pub fn load_image(p: &std::path::Path) -> Result<ImageData> {
    let bytes = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
    let mt = match p
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase())
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        _ => anyhow::bail!("unsupported image type: {}", p.display()),
    };
    Ok(ImageData {
        media_type: mt.into(),
        data: base64::engine::general_purpose::STANDARD.encode(bytes),
    })
}

fn options(
    cli: &Cli,
    cwd: PathBuf,
    approver: Arc<dyn vmax_core::tools::Approver>,
    events: vmax_core::tools::EventSink,
    cancel: Cancel,
) -> RuntimeOptions {
    let mut o = RuntimeOptions::new(cwd, approver, events);
    o.model = cli.model.clone();
    o.mode = cli.permission_mode;
    o.allowed_tools = cli.allowed_tools.clone();
    o.disallowed_tools = cli.disallowed_tools.clone();
    o.add_dirs = cli.add_dir.clone();
    o.resume = cli.resume.clone();
    o.continue_latest = cli.continue_latest;
    o.trust_project = cli.trust_project;
    o.dangerously_skip_sandbox = cli.dangerously_skip_sandbox;
    o.worktree = cli.worktree.clone();
    o.max_turns = cli.max_turns;
    o.effort = cli.effort;
    o.thinking = cli.thinking;
    o.persist_session = !cli.no_session_persistence;
    o.cancel = cancel;
    o
}

async fn run_headless(cli: &Cli, cwd: PathBuf, prompt: String) -> Result<i32> {
    let fmt = cli.output_format;
    let root = find_project_root(&std::fs::canonicalize(&cwd)?);
    let tracker = tracker::Tracker::new(
        config::load(&root, cli.trust_project)
            .map(|l| l.settings)
            .unwrap_or_default(),
    );
    let tr = tracker.clone();
    let partial = cli.include_partial_messages;
    let events: vmax_core::tools::EventSink = Arc::new(move |e: AgentEvent| {
        tr.on_event(&e);
        if !partial
            && matches!(
                e,
                AgentEvent::TextDelta { .. }
                    | AgentEvent::ThinkingDelta { .. }
                    | AgentEvent::StreamReset { .. }
            )
        {
            return;
        }
        match fmt {
            OutputFormat::StreamJson => {
                println!("{}", serde_json::to_string(&e).unwrap_or_default())
            }
            OutputFormat::Text => match &e {
                AgentEvent::Notice { message } => eprintln!("! {message}"),
                AgentEvent::PermissionDenied { tool, reason, .. } => {
                    eprintln!("✗ {tool}: {reason}")
                }
                AgentEvent::ToolStart { agent, name, .. } => {
                    if agent == "main" {
                        eprintln!("● {name}")
                    } else {
                        eprintln!("● [{agent}] {name}")
                    }
                }
                AgentEvent::TeamMessage { from, to, text } => {
                    eprintln!("✉ {from} → {to}: {}", text.lines().next().unwrap_or(""))
                }
                _ => {}
            },
            OutputFormat::Json => {}
        }
    });
    let cancel = Cancel::default();
    let c2 = cancel.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        c2.cancel();
    });
    let mut rt = build(options(cli, cwd, Arc::new(DenyAllApprover), events, cancel)).await?;
    for w in &rt.warnings {
        eprintln!("warning: {w}");
    }
    let mut content = vec![ContentBlock::Text { text: prompt }];
    for p in &cli.image {
        content.push(ContentBlock::Image {
            image: load_image(p)?,
        });
    }
    let session_id = rt
        .agent
        .session
        .as_ref()
        .map(|s| s.id.clone())
        .unwrap_or_default();
    let res = match rt.agent.run(content).await {
        Ok(first) => vmax_core::team::drive_until_quiet(&mut rt.agent, &rt.team, first).await,
        Err(e) => {
            rt.team.shutdown().await;
            Err(e)
        }
    };
    if let Some(a) = &rt.agent.ctx.audit {
        a.record("session_end", serde_json::json!({"ok": res.is_ok()}));
        a.flush().await;
    }
    let usage: Usage = tracker.total_usage();
    let _ = rt.agent.usage;
    let (cost, unpriced) = tracker.cost();
    let cost_usd = if unpriced && cost == 0.0 {
        serde_json::Value::Null
    } else {
        serde_json::json!((cost * 1e6).round() / 1e6)
    };
    let wt_report = rt.worktree.as_ref().map(|w| w.finish());
    let (ok, text) = match res {
        Ok(t) => (true, t),
        Err(e) => (false, format!("{e:#}")),
    };
    match fmt {
        OutputFormat::Text => {
            if ok {
                println!("{text}");
            } else {
                eprintln!("error: {text}");
            }
            if let Some(r) = wt_report {
                eprintln!("{r}");
            }
        }
        _ => println!(
            "{}",
            serde_json::json!({"type":"result","is_error":!ok,"result":text,"session_id":session_id,
                "usage":usage,"total_cost_usd":cost_usd,"worktree":wt_report})
        ),
    }
    Ok(if ok { 0 } else { 1 })
}

async fn doctor(cwd: &std::path::Path) -> Result<()> {
    let root = find_project_root(cwd);
    let loaded = config::load(&root, false)?;
    let s = &loaded.settings;
    println!("V-max {}", env!("CARGO_PKG_VERSION"));
    println!("project root:   {}", root.display());
    println!("vmax home:       {}", config::vmax_home().display());
    println!("model:          {}", s.model);
    println!(
        "sandbox:        {:?} (mode {:?}, network {}{})",
        sandbox::detect(),
        s.sandbox.mode,
        s.sandbox.network,
        if !s.sandbox.network && !sandbox::blocks_network(sandbox::detect()) {
            ", but this sandbox cannot block it"
        } else {
            ""
        }
    );
    if let Some(p) = &s.managed {
        println!(
            "policy:         {}{}",
            p.source
                .as_ref()
                .map(|s| s.display().to_string())
                .unwrap_or_default(),
            p.message
                .as_ref()
                .map(|m| format!(" — {m}"))
                .unwrap_or_default()
        );
    }
    if s.audit.enabled {
        println!("audit log:      {}", audit_dir(s).display());
    }
    if s.usage_log.enabled {
        println!(
            "usage log:      {} (see it with `vmax ops`)",
            vmax_core::audit::usage_dir(s).display()
        );
    } else {
        println!("usage log:      off");
    }
    if let Some(e) = &s.telemetry.otlp_endpoint {
        println!("telemetry:      OTLP → {e}");
    }
    println!(
        "browser:        {}",
        vmax_core::tools::browser::find_browser(s.browser.path.as_deref())
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none (vmax browser install)".into())
    );
    match sandbox::self_test(cwd, &s.sandbox) {
        Ok(_) => println!("sandbox test:   ✓ commands run inside the sandbox"),
        Err(e) => println!("sandbox test:   ✗ {e}"),
    }
    println!(
        "permission mode:{:?}",
        s.permissions.mode.unwrap_or_default()
    );
    println!(
        "project trusted:{}",
        if loaded.project_settings_hash.is_none() {
            "n/a (no project settings)".to_string()
        } else {
            loaded.project_trusted.to_string()
        }
    );
    println!("providers:");
    for (name, p) in &s.providers {
        let key = match vmax_core::credentials::resolve_cfg(name, p) {
            Some((k, src)) => format!(
                "✓ {} from {}",
                vmax_core::credentials::mask(&k),
                src.label()
            ),
            None if vmax_core::providers::key_required(name, p) => {
                format!("✗ no key — vmax login {name}")
            }
            None => "no key needed".into(),
        };
        println!(
            "  {name:<11} {:?} {} [{key}]",
            p.kind,
            p.base_url.clone().unwrap_or_default()
        );
    }
    let instr = vmax_core::instructions::instruction_files(&root, cwd);
    println!(
        "instruction files: {}",
        if instr.is_empty() {
            "none".into()
        } else {
            instr
                .iter()
                .map(|(p, _)| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    let ext = vmax_core::extensions::load(&root);
    println!(
        "skills: {}  commands: {}  agents: {}  plugins: {}",
        ext.skills.len(),
        ext.commands.len(),
        ext.agents.len(),
        ext.plugins.len()
    );
    println!(
        "mcp servers: {}",
        s.mcp_servers.keys().cloned().collect::<Vec<_>>().join(", ")
    );
    println!(
        "ripgrep: {}",
        if std::process::Command::new("rg")
            .arg("--version")
            .output()
            .is_ok()
        {
            "found"
        } else {
            "missing (slower fallback)"
        }
    );
    for w in &loaded.warnings {
        println!("warning: {w}");
    }

    // Network check for the active model's provider.
    let (pname, _) = config::Settings::provider_and_model(&s.model);
    if let Some(p) = s.providers.get(&pname) {
        if let Some(base) = &p.base_url {
            println!("\nnetwork check ({pname}):");
            for var in [
                "HTTPS_PROXY",
                "https_proxy",
                "HTTP_PROXY",
                "ALL_PROXY",
                "NO_PROXY",
            ] {
                if let Ok(v) = std::env::var(var) {
                    println!("  {var}={v}");
                }
            }
            for var in vmax_core::net::CA_ENV_VARS {
                if let Ok(v) = std::env::var(var) {
                    println!("  {var}={v}");
                }
            }
            match vmax_core::net::probe(base).await {
                Ok(code) => println!("  ✓ reached {base} (HTTP {code})"),
                Err(e) => {
                    println!("  ✗ cannot reach {base}\n    {e}");
                    if let Some(h) = vmax_core::net::hint(&e) {
                        println!("    hint: {h}");
                    }
                }
            }
        }
    }
    Ok(())
}

fn trust(cwd: &std::path::Path) -> Result<()> {
    let root = find_project_root(cwd);
    let loaded = config::load(&root, false)?;
    let Some(hash) = loaded.project_settings_hash else {
        println!(
            "No .vmax/settings.json in {} — nothing to trust.",
            root.display()
        );
        return Ok(());
    };
    for f in ["settings.json", "settings.local.json"] {
        let p = config::project_config_dir(&root).join(f);
        if let Ok(s) = std::fs::read_to_string(&p) {
            println!("── {} ──\n{s}", p.display());
        }
    }
    println!("\nTrusting allows these settings to run hooks (shell commands), start MCP servers, add allow-rules and providers.");
    print!("Trust this exact content? [y/N] ");
    use std::io::Write;
    std::io::stdout().flush()?;
    let mut a = String::new();
    std::io::stdin().read_line(&mut a)?;
    if a.trim().eq_ignore_ascii_case("y") {
        config::trust::grant(&root, &hash)?;
        println!("Trusted. (Any change to these files will require trusting again.)");
    } else {
        println!("Not trusted.");
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    // The Windows sandbox runs commands through this binary: `vmax __sandbox-exec <spec>`.
    // Handle it before anything else (no settings, no logging, no terminal setup).
    {
        let args: Vec<String> = std::env::args().collect();
        if args.get(1).map(String::as_str) == Some(sandbox::HELPER_ARG) {
            std::process::exit(sandbox::helper_main(&args[2..]));
        }
    }
    let cli = Cli::parse();
    // Which surface this process is, for the usage log (a value set by a parent, such as the
    // daemon starting a job, is kept).
    if std::env::var_os("VMAX_SURFACE").is_none() {
        let surface = match &cli.cmd {
            Some(Cmd::Serve { .. }) => "serve",
            Some(Cmd::Eval { .. }) => "eval",
            Some(Cmd::Daemon { .. }) => "daemon",
            Some(Cmd::Cloud { .. }) => "cloud",
            Some(Cmd::Loop { .. }) => "loop",
            _ if cli.print => "headless",
            _ => "terminal",
        };
        std::env::set_var("VMAX_SURFACE", surface);
    }
    let code = match policy_gate(&cli).and(Ok(())) {
        Err(e) => {
            eprintln!("{}error:{} {e:#}", term::RED, term::RESET);
            std::process::exit(1);
        }
        Ok(()) => match real_main(cli).await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("{}error:{} {e:#}", term::RED, term::RESET);
                1
            }
        },
    };
    std::process::exit(code);
}

async fn real_main(cli: Cli) -> Result<i32> {
    let cwd = match &cli.cwd {
        Some(c) => c.clone(),
        None => std::env::current_dir()?,
    };
    match &cli.cmd {
        Some(Cmd::Sessions) => {
            let pdir = config::project_dir(&find_project_root(&std::fs::canonicalize(&cwd)?));
            for s in SessionStore::list(&pdir) {
                println!("{}  {}  {}", s.id, s.modified, s.preview);
            }
            return Ok(0);
        }
        Some(Cmd::Trust) => {
            trust(&cwd)?;
            return Ok(0);
        }
        Some(Cmd::Doctor) => {
            doctor(&cwd).await?;
            return Ok(0);
        }
        Some(Cmd::Eval {
            suite,
            swebench,
            limit,
            only,
            jobs,
            repeat,
            out,
            keep,
            oracle,
        }) => {
            let opts = eval::Opts {
                oracle: *oracle,
                model: cli.model.clone(),
                jobs: *jobs,
                repeat: *repeat,
                out: out.clone(),
                keep: *keep,
                only: only.clone(),
            };
            return match swebench {
                Some(p) => eval::swebench(p, *limit, opts).await,
                None => eval::run(suite.as_deref().unwrap_or("smoke"), opts).await,
            };
        }
        Some(Cmd::Serve {
            stdio,
            port,
            allow_origin,
        }) => {
            return if *stdio {
                serve::run_stdio().await
            } else {
                serve::run_ws(*port, allow_origin.clone()).await
            };
        }
        Some(Cmd::TaskGit { op }) => {
            return Ok(task_git::run(op));
        }
        Some(Cmd::Review(args)) => {
            return review::run(&cli, args, cwd).await;
        }
        Some(Cmd::Mcp { cmd }) => {
            return mcp_cmd::run(cmd, &cwd).await;
        }
        Some(Cmd::Policy) => {
            match vmax_core::managed::load()? {
                None => println!(
                    "No organisation policy. (Admins deploy one at {}.)",
                    vmax_core::managed::system_path().display()
                ),
                Some(p) => {
                    println!(
                        "Policy: {}",
                        p.source
                            .as_ref()
                            .map(|s| s.display().to_string())
                            .unwrap_or_default()
                    );
                    if let Some(m) = &p.message {
                        println!("{m}");
                    }
                    println!("{}", serde_json::to_string_pretty(&p)?);
                }
            }
            return Ok(0);
        }
        Some(Cmd::Server { data, cmd }) => {
            return server::run(cmd.clone(), server::data_dir(data.clone())).await;
        }
        Some(Cmd::Usage { period, json, csv }) => {
            let s = config::load(&find_project_root(&cwd), false)?.settings;
            let out = usage::cli(&s, period.as_deref(), *json, *csv)?;
            if *json || *csv {
                print!("{}", out.trim_end());
                println!();
            } else {
                let plain = std::env::var_os("NO_COLOR").is_some()
                    || !std::io::IsTerminal::is_terminal(&std::io::stdout());
                println!("{}", if plain { serve::strip_ansi(&out) } else { out });
            }
            return Ok(0);
        }
        Some(Cmd::Ops {
            port,
            host,
            dirs,
            no_open,
            summary,
            days,
            title,
        }) => {
            let s = config::load(&find_project_root(&cwd), false)?.settings;
            let dirs = if dirs.is_empty() {
                vec![vmax_core::audit::usage_dir(&s)]
            } else {
                dirs.clone()
            };
            if *summary {
                let q = ops::Query {
                    days: *days,
                    ..Default::default()
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&ops::summary_for(&dirs, &q))?
                );
                return Ok(0);
            }
            if !s.usage_log.enabled && dirs.len() == 1 && dirs[0] == vmax_core::audit::usage_dir(&s)
            {
                eprintln!("note: the usage log is turned off (usage_log.enabled = false); the page shows only older records");
            }
            ops::serve(ops::Options {
                host: *host,
                port: *port,
                dirs,
                open: !*no_open && std::io::stdout().is_terminal(),
                token: std::env::var("VMAX_OPS_TOKEN")
                    .ok()
                    .filter(|t| t.len() >= 16),
                title: title.clone(),
            })
            .await?;
            return Ok(0);
        }
        Some(Cmd::Audit { cmd }) => {
            let s = config::load(&find_project_root(&cwd), false)?.settings;
            let dir = audit_dir(&s);
            match cmd {
                AuditCmd::Verify { files } => {
                    let files: Vec<PathBuf> = if files.is_empty() {
                        let mut v: Vec<PathBuf> = std::fs::read_dir(&dir)
                            .map(|r| {
                                r.flatten()
                                    .map(|e| e.path())
                                    .filter(|p| {
                                        p.extension().map(|e| e == "jsonl").unwrap_or(false)
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        v.sort();
                        v
                    } else {
                        files.clone()
                    };
                    if files.is_empty() {
                        println!("No audit files in {} (is the audit log enabled? \"audit\": {{\"enabled\": true}})", dir.display());
                        return Ok(1);
                    }
                    let mut bad = false;
                    for f in files {
                        match vmax_core::audit::verify(&f) {
                            Ok(n) => println!("✓ {} — {n} records, chain intact", f.display()),
                            Err((line, why)) => {
                                bad = true;
                                println!("✗ {} — line {line}: {why}", f.display())
                            }
                        }
                    }
                    return Ok(if bad { 1 } else { 0 });
                }
                AuditCmd::Tail { n } => {
                    let mut v: Vec<PathBuf> = std::fs::read_dir(&dir)
                        .map(|r| r.flatten().map(|e| e.path()).collect())
                        .unwrap_or_default();
                    v.sort();
                    let Some(last) = v.pop() else {
                        println!("No audit records in {}", dir.display());
                        return Ok(0);
                    };
                    let text = std::fs::read_to_string(&last)?;
                    let lines: Vec<&str> = text.lines().collect();
                    for l in &lines[lines.len().saturating_sub(*n)..] {
                        let r: serde_json::Value = serde_json::from_str(l).unwrap_or_default();
                        println!(
                            "{}  {:<14} {:<10} {:<16} {}",
                            r["ts"].as_str().unwrap_or("").get(..19).unwrap_or(""),
                            r["event"].as_str().unwrap_or(""),
                            r["tool"].as_str().unwrap_or(""),
                            r["decision"]
                                .as_str()
                                .map(String::from)
                                .or_else(|| r["is_error"].as_bool().map(|e| if e {
                                    "error".into()
                                } else {
                                    "ok".into()
                                }))
                                .unwrap_or_default(),
                            r["subject"]
                                .as_str()
                                .unwrap_or("")
                                .chars()
                                .take(80)
                                .collect::<String>()
                        );
                    }
                    return Ok(0);
                }
            }
        }
        Some(Cmd::Browser { cmd }) => {
            let settings = config::load(&find_project_root(&cwd), false)?.settings;
            let found = vmax_core::tools::browser::find_browser(settings.browser.path.as_deref());
            match cmd {
                BrowserCmd::Check => {
                    match &found {
                        Some(p) => println!("Browser tool will use: {}", p.display()),
                        None => println!("No browser found. Run `vmax browser install`, install Chrome/Chromium, or set browser.path in settings."),
                    }
                    return Ok(if found.is_some() { 0 } else { 1 });
                }
                BrowserCmd::Install => {
                    if let Some(p) = &found {
                        println!("Already available: {}", p.display());
                        return Ok(0);
                    }
                    let tries: [(&str, &[&str]); 2] = [
                        ("npx", &["-y", "playwright", "install", "chromium"]),
                        ("python3", &["-m", "playwright", "install", "chromium"]),
                    ];
                    for (bin, args) in tries {
                        eprintln!("trying: {bin} {}", args.join(" "));
                        if std::process::Command::new(bin)
                            .args(args)
                            .status()
                            .map(|s| s.success())
                            .unwrap_or(false)
                        {
                            if let Some(p) = vmax_core::tools::browser::find_browser(None) {
                                println!("Installed: {}", p.display());
                                return Ok(0);
                            }
                        }
                    }
                    anyhow::bail!("could not install Chromium automatically. Install Node.js (then rerun) or Chrome/Chromium with your package manager. On Debian/Ubuntu Chromium also needs its system libraries: `npx playwright install-deps chromium`.");
                }
            }
        }
        Some(Cmd::Cloud { cmd }) => {
            return match cmd {
                CloudCmd::Run {
                    task,
                    repo,
                    image,
                    engine,
                    pr,
                    keep,
                    max_turns,
                    max_requests,
                    vmax_binary,
                } => {
                    cloud::run_cloud(cloud::Opts {
                        task: task.clone(),
                        repo: repo.clone(),
                        model: cli.model.clone(),
                        image: image.clone(),
                        engine: engine.clone(),
                        pr: *pr,
                        keep: *keep,
                        max_turns: *max_turns,
                        max_requests: *max_requests,
                        vmax_binary: vmax_binary.clone(),
                    })
                    .await
                }
                CloudCmd::Pr { branch } => cloud::pr(branch).await,
            };
        }
        Some(Cmd::Daemon { cmd }) => {
            return match cmd {
                DaemonCmd::Add {
                    name,
                    prompt,
                    every,
                    cron,
                    dir,
                    mode,
                    allow,
                    notify_on,
                    notify_webhook,
                    notify_desktop,
                    notify_command,
                } => daemon::add(
                    name,
                    prompt,
                    every.as_deref(),
                    cron.as_deref(),
                    dir.clone(),
                    cli.model.clone(),
                    mode,
                    allow.clone(),
                    daemon::Notify {
                        on: notify_on.clone(),
                        webhook: notify_webhook.clone(),
                        desktop: *notify_desktop,
                        command: notify_command.clone(),
                    },
                ),
                DaemonCmd::List => daemon::list(),
                DaemonCmd::Remove { name } => daemon::remove(name),
                DaemonCmd::Run { name } => daemon::run_now(name).await,
                DaemonCmd::Logs { name, n } => daemon::logs(name.as_deref(), *n),
                DaemonCmd::Start => daemon::start().await,
                DaemonCmd::Install => daemon::install(),
            };
        }
        Some(Cmd::Login {
            server: Some(url), ..
        }) => return login::server_login(url).await,
        Some(Cmd::Login { provider, .. }) => return login::login(provider.clone()).await,
        Some(Cmd::Logout { server: true, .. }) => return login::server_logout().await,
        Some(Cmd::Logout { provider, .. }) => return login::logout(provider.clone()),
        Some(Cmd::Auth) => return login::status(),
        Some(Cmd::Setup) => {
            return Ok(if wizard::run().await?.is_some() { 0 } else { 1 });
        }
        Some(Cmd::Update {
            check,
            version,
            force,
            verify_attestation,
        }) => {
            update::run(*check, version.clone(), *force, *verify_attestation).await?;
            return Ok(0);
        }
        Some(Cmd::Loop {
            every,
            times,
            prompt,
        }) => {
            let mut i = 0u64;
            loop {
                i += 1;
                eprintln!("── loop iteration {i} at {} ──", chrono_now());
                let _ = run_headless(&cli, cwd.clone(), prompt.clone()).await;
                if *times > 0 && i >= *times {
                    return Ok(0);
                }
                tokio::time::sleep(std::time::Duration::from_secs(*every)).await;
            }
        }
        None => {}
    }

    // Piped stdin is appended to the prompt (e.g. `cat error.log | vmax -p "explain"`).
    // If a prompt is given, only wait briefly for piped data (stdin may be an idle pipe in CI).
    let mut prompt = cli.prompt.clone().unwrap_or_default();
    if cli.print && !std::io::stdin().is_terminal() {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = String::new();
            let _ = std::io::stdin().read_to_string(&mut buf);
            let _ = tx.send(buf);
        });
        let buf = if prompt.is_empty() {
            rx.recv().unwrap_or_default()
        } else {
            rx.recv_timeout(std::time::Duration::from_millis(300))
                .unwrap_or_default()
        };
        if !buf.trim().is_empty() {
            prompt = if prompt.is_empty() {
                buf
            } else {
                format!("{prompt}\n\n<stdin>\n{buf}\n</stdin>")
            };
        }
    }
    if cli.print {
        anyhow::ensure!(
            !prompt.trim().is_empty(),
            "-p needs a prompt (argument or stdin)"
        );
        return run_headless(&cli, cwd, prompt).await;
    }
    let tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if tty && wizard::needs_setup(cli.model.as_deref()) {
        wizard::run().await?;
    }
    let full_screen = tty
        && !cli.classic
        && config::vmax_env("CLASSIC").is_none()
        && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true);
    if full_screen {
        tui::run(&cli, cwd, prompt).await
    } else {
        repl::run(&cli, cwd, prompt).await
    }
}

/// Refuse features the organisation's policy switches off, before anything starts.
fn policy_gate(cli: &Cli) -> Result<()> {
    let Some(p) = vmax_core::managed::load()? else {
        return Ok(());
    };
    let feature = match &cli.cmd {
        Some(Cmd::Cloud { .. }) => Some("cloud"),
        Some(Cmd::Daemon { .. }) => Some("daemon"),
        Some(Cmd::Eval { .. }) => Some("eval"),
        Some(Cmd::Serve { .. }) => Some("serve"),
        Some(Cmd::Ops { .. }) => Some("ops"),
        _ => None,
    };
    if let Some(f) = feature {
        if p.disabled(f) {
            anyhow::bail!(
                "`vmax {f}` is disabled by your organisation's policy{}",
                p.message
                    .as_ref()
                    .map(|m| format!(" ({m})"))
                    .unwrap_or_default()
            );
        }
    }
    Ok(())
}

fn audit_dir(s: &config::Settings) -> PathBuf {
    s.audit
        .dir
        .as_deref()
        .map(|d| {
            config::expand_tilde(&d.replace("{user}", &std::env::var("USER").unwrap_or_default()))
        })
        .unwrap_or_else(|| config::vmax_home().join("audit"))
}

fn chrono_now() -> String {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix {t}")
}
