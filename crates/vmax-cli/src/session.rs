//! Front-end–independent interactive session: what a typed line does (slash commands, `#` notes,
//! messages to agents). The full-screen UI and the classic prompt both drive a `Session` and
//! implement `Ui` for the few things that differ (printing, confirming, focus).

use anyhow::Result;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::load_image;
use crate::term::{BOLD, CYAN, DIM, GREEN, RED, RESET, YELLOW};
use crate::tracker::{fmt_tokens, Tracker};
use vmax_core::agent::Agent;
use vmax_core::extensions::{expand_command, Extensions};
use vmax_core::instructions;
use vmax_core::mcp::McpClient;
use vmax_core::security::paths::PathVerdict;
use vmax_core::security::permissions::PermissionMode;
use vmax_core::session::SessionStore;
use vmax_core::team::{MemberState, Team, LEAD, USER};
use vmax_core::tools::ToolCtx;
use vmax_core::types::{ContentBlock, Message, Role};

/// What a front-end must provide. Strings passed to `print` may contain ANSI colour codes.
#[async_trait::async_trait]
pub trait Ui: Send + Sync {
    fn print(&self, s: &str);
    /// Ask a yes/no question; false on anything but yes.
    async fn confirm(&self, question: &str) -> bool;
    fn focus(&self) -> String;
    /// Switch which agent the user is talking to (the UI shows that agent's activity).
    fn set_focus(&self, agent: &str);
}

pub enum Flow {
    Continue,
    Exit,
}

/// Built-in slash commands: (name, args hint, description). Used by /help and completion.
pub const COMMANDS: &[(&str, &str, &str)] = &[
    ("help", "", "show commands and shortcuts"),
    (
        "agent",
        "[name]",
        "list agents, or switch who you are talking to",
    ),
    ("team", "", "teammates and the shared task board"),
    (
        "msg",
        "<agent> <text>",
        "message one agent without switching",
    ),
    ("stop", "<name|all>", "stop a teammate"),
    ("model", "[provider/model]", "show or switch the model"),
    (
        "router",
        "",
        "model rules, fallbacks and budget downshift in effect",
    ),
    (
        "effort",
        "[level]",
        "reasoning effort: low | medium | high | xhigh | max | default",
    ),
    (
        "think",
        "[on|off|auto|show|hide]",
        "turn thinking on or off, or show / hide it",
    ),
    ("mode", "[mode]", "default | accept-edits | plan | bypass"),
    ("plan", "", "toggle read-only plan mode"),
    ("status", "", "version, model, key source, sandbox, cost"),
    ("cost", "", "session cost and tokens per agent"),
    (
        "usage",
        "[period|budget|team]",
        "cost by day, model and session; forecast, cache savings, budgets",
    ),
    ("context", "", "how full the context window is"),
    (
        "compact",
        "[focus]",
        "summarise older history to free context",
    ),
    ("copy", "", "copy the last response to the clipboard"),
    (
        "image",
        "[message]",
        "send the image on your clipboard (also ctrl+v / alt+v)",
    ),
    ("clear", "", "start a fresh conversation"),
    (
        "review",
        "[target]",
        "read-only code review of your changes",
    ),
    ("security-review", "", "security review of pending changes"),
    ("init", "", "create or improve VMAX.md"),
    ("commit", "[notes]", "commit the current changes"),
    ("pr", "[notes]", "open a pull request"),
    ("checkpoints", "", "list file checkpoints"),
    (
        "rewind",
        "<n>",
        "restore files and conversation to checkpoint n",
    ),
    ("snapshot", "", "save a git snapshot of the working tree"),
    ("snapshots", "", "list git snapshots"),
    ("restore", "<ref>", "restore files from a git snapshot"),
    ("memory", "", "show project memory"),
    (
        "remember",
        "<fact>",
        "add to project memory (or start a line with #)",
    ),
    ("todos", "", "the agent's todo list"),
    ("skills", "", "available skills"),
    ("agents", "", "available subagent types"),
    ("commands", "", "custom slash commands"),
    ("mcp", "", "connected MCP servers"),
    ("permissions", "", "active permission rules"),
    (
        "allow",
        "<rule>",
        "allow a rule for this session, e.g. Bash(npm test:*)",
    ),
    ("sessions", "", "recent sessions in this project"),
    ("exit", "", "quit"),
];

pub const SHORTCUTS: &str = "\
Shortcuts
  enter            send                       alt+enter / ctrl+j   new line
  esc              interrupt the running agent (twice: clear input)
  ctrl+c           clear input · interrupt · press twice to quit      ctrl+d  quit
  ↑ / ↓            input history              pgup / pgdn / wheel   scroll
  ctrl+o           expand / collapse tool output and thinking        ctrl+l  redraw
  ctrl+v / alt+v   attach the image on the clipboard (or /image)
  tab              complete a /command        shift+drag            select text
Prefixes:  /command   # remember a fact   @file include a file or image
Say \"ultrathink\" in a prompt to use maximum reasoning effort for that request.";

fn builtin_prompt(name: &str, args: &str) -> Option<(String, bool)> {
    // (prompt, read_only)
    let p = match name {
        "init" => ("Analyze this codebase and create (or improve, if it exists) a concise VMAX.md at the project root for future agent sessions: \
            exact build / test / lint / run commands (verify them), architecture overview and key directories, coding conventions, and gotchas. \
            Don't list obvious things. If AGENTS.md or CLAUDE.md exist, incorporate their important content.".to_string(), false),
        "review" => (format!("Do a thorough code review of {}. Use git to see the changes. Look for: correctness bugs, edge cases, security issues, \
            concurrency problems, error handling, performance, missing/weak tests, and inconsistency with the codebase's conventions. \
            Do NOT modify anything. Report findings ranked by severity with file:line, a concrete failure scenario, and a suggested fix. \
            Say clearly if you found nothing significant.",
            if args.is_empty() { "the current uncommitted changes (git diff HEAD plus untracked files)".to_string() } else { args.to_string() }), true),
        "security-review" => ("Perform a security review of the pending changes on this branch (git diff against the default branch, plus uncommitted changes). \
            Focus on injection, authn/authz flaws, secrets in code, unsafe deserialization, path traversal, SSRF, insecure crypto, dependency risks. \
            Only report issues with a plausible exploit path, ranked by severity with file:line and remediation. Do not modify files.".to_string(), true),
        "commit" => (format!("Create a git commit for the current changes. Run git status, git diff and git log -5 to match message style. \
            Stage only relevant files (never secrets or build artifacts). Write a concise message explaining why. Don't push. {args}"), false),
        "pr" => (format!("Open a pull request for the current work. If on the default branch, create a descriptive branch first. Commit any pending relevant changes, \
            push with `git push -u origin HEAD`, then create the PR with `gh pr create` (or `glab mr create` for GitLab) with a clear title and a body containing \
            a summary and a test plan. Return the PR URL. {args}"), false),
        _ => return None,
    };
    Some(p)
}

pub fn git(root: &Path, args: &[&str]) -> Result<String> {
    let o = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()?;
    anyhow::ensure!(
        o.status.success(),
        "{}",
        String::from_utf8_lossy(&o.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// Current branch (or short commit when detached), if `root` is a git checkout.
pub fn git_branch(root: &Path) -> Option<String> {
    let b = git(root, &["rev-parse", "--abbrev-ref", "HEAD"]).ok()?;
    if b == "HEAD" {
        git(root, &["rev-parse", "--short", "HEAD"]).ok()
    } else {
        Some(b)
    }
}

/// Write text to the system clipboard with the OSC 52 escape (works over SSH and in WSL).
pub fn copy_to_clipboard(text: &str) {
    use base64::Engine;
    use std::io::Write;
    let b64 = base64::engine::general_purpose::STANDARD.encode(text);
    let mut out = std::io::stdout().lock();
    let _ = write!(out, "\x1b]52;c;{b64}\x07");
    let _ = out.flush();
}

#[derive(Clone)]
pub struct Session {
    pub agent: Arc<tokio::sync::Mutex<Agent>>,
    pub team: Arc<Team>,
    pub ctx: ToolCtx,
    pub project_root: PathBuf,
    pub project_dir: PathBuf,
    pub extensions: Arc<Extensions>,
    pub mcp: Vec<Arc<McpClient>>,
    pub tool_names: Arc<Vec<String>>,
    pub tracker: Tracker,
    pub skip_sandbox: bool,
    /// Copy of main's reasoning settings that status lines can read while main is busy.
    pub reasoning: Arc<std::sync::Mutex<vmax_core::reasoning::ReasoningSettings>>,
}

impl Session {
    /// Turn a typed line into content blocks, inlining `@file` mentions (text or images).
    pub fn prepare_input(&self, line: &str) -> Vec<ContentBlock> {
        let ctx = &self.ctx;
        let mut blocks = vec![ContentBlock::Text {
            text: line.to_string(),
        }];
        for tok in line.split_whitespace().filter_map(|t| t.strip_prefix('@')) {
            let tok = tok.trim_end_matches([',', '.', ')', ';']);
            let path = ctx.resolve(tok);
            if !path.is_file() {
                continue;
            }
            if let PathVerdict::Deny(_) = ctx.perms.paths.check_read(&path) {
                continue;
            }
            if let Ok(img) = load_image(&path) {
                blocks.push(ContentBlock::Image { image: img });
            } else if let Some(text) = pdf_text(&path) {
                ctx.mark_read(&path);
                blocks.push(ContentBlock::Text { text });
            } else if let Ok(text) = std::fs::read_to_string(&path) {
                if text.len() <= 100_000 {
                    ctx.mark_read(&path);
                    blocks.push(ContentBlock::Text {
                        text: format!("<file path=\"{}\">\n{}\n</file>", path.display(), text),
                    });
                }
            }
        }
        blocks
    }

    pub fn is_running(&self, agent: &str) -> bool {
        self.team
            .members()
            .iter()
            .any(|m| m.name == agent && m.state == MemberState::Running)
    }

    /// Interrupt `agent` if it is running. Returns whether anything was interrupted.
    pub fn interrupt(&self, agent: &str) -> bool {
        match self.team.cancel_of(agent) {
            Some(c) if self.is_running(agent) => {
                c.cancel();
                true
            }
            _ => false,
        }
    }

    pub fn mode(&self) -> PermissionMode {
        self.ctx.perms.mode()
    }

    /// Text of the last assistant reply in main's conversation (for /copy).
    async fn last_reply(&self) -> Option<String> {
        let a = self.agent.lock().await;
        a.messages
            .iter()
            .rev()
            .filter(|m: &&Message| m.role == Role::Assistant)
            .find_map(|m| {
                let t: String = m
                    .content
                    .iter()
                    .filter_map(|b| match b {
                        ContentBlock::Text { text } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                (!t.trim().is_empty()).then_some(t)
            })
    }

    pub fn agent_list(&self, focus: &str) -> String {
        let mut th = self.tracker.threads();
        for m in self.team.members() {
            let e = th.entry(m.name.clone()).or_default();
            e.kind = if m.name == LEAD {
                "lead".into()
            } else {
                "teammate".into()
            };
            e.status = match m.state {
                MemberState::Running => "running".into(),
                MemberState::Idle => "idle".into(),
                MemberState::Stopped => "stopped".into(),
            };
            if e.activity.is_empty() || m.state != MemberState::Running {
                e.activity = m.activity.clone();
            }
        }
        let mut out = format!(
            "{DIM}   {:<22} {:<9} {:<9} {:>8}  activity{RESET}\n",
            "agent", "kind", "status", "tokens"
        );
        for (name, i) in th {
            let mark = if name == focus {
                format!("{CYAN}→{RESET}")
            } else {
                " ".into()
            };
            let st = match i.status.as_str() {
                "running" => format!("{GREEN}{:<9}{RESET}", "running"),
                s => format!("{DIM}{:<9}{RESET}", s),
            };
            out += &format!(
                " {mark} {:<22} {:<9} {st} {:>8}  {DIM}{}{RESET}\n",
                name,
                i.kind,
                fmt_tokens(i.tokens),
                i.activity.chars().take(60).collect::<String>()
            );
        }
        out += &format!("{DIM}switch with /agent <name>{RESET}");
        out
    }

    /// The MCP prompt behind a `/mcp__server__prompt` command.
    fn mcp_prompt(&self, name: &str) -> Option<(Arc<McpClient>, vmax_core::mcp::McpPromptInfo)> {
        self.mcp.iter().find_map(|c| {
            let p = c
                .prompts
                .lock()
                .unwrap()
                .iter()
                .find(|p| vmax_core::mcp::prompt_command(&c.server, &p.name) == name)
                .cloned()?;
            Some((c.clone(), p))
        })
    }

    /// `(command, description)` of every MCP prompt, for /help and completion.
    pub fn mcp_prompt_commands(&self) -> Vec<(String, String)> {
        self.mcp
            .iter()
            .flat_map(|c| {
                c.prompts
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|p| {
                        (
                            vmax_core::mcp::prompt_command(&c.server, &p.name),
                            format!("[{}] {}", c.server, p.description),
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn help_text(&self) -> String {
        let mut s = format!("{BOLD}Commands{RESET}\n");
        for (n, a, d) in COMMANDS {
            let left = format!("/{n} {a}");
            s += &format!("  {CYAN}{left:<26}{RESET} {d}\n");
        }
        if !self.extensions.commands.is_empty() {
            s += &format!("{BOLD}Custom commands{RESET}\n");
            for c in self.extensions.commands.iter() {
                s += &format!("  {CYAN}/{:<25}{RESET} {}\n", c.name, c.description);
            }
        }
        let prompts = self.mcp_prompt_commands();
        if !prompts.is_empty() {
            s += &format!("{BOLD}MCP prompts{RESET}\n");
            for (n, d) in prompts {
                s += &format!("  {CYAN}/{n:<25}{RESET} {d}\n");
            }
        }
        s + SHORTCUTS
    }

    async fn status_text(&self) -> String {
        let a = self.agent.lock().await;
        let (pname, _) = vmax_core::config::Settings::provider_and_model(&a.provider_spec);
        let key = self
            .ctx
            .settings
            .providers
            .get(&pname)
            .map(|p| match vmax_core::credentials::resolve_cfg(&pname, p) {
                Some((k, src)) => format!(
                    "{} {DIM}(from {}){RESET}",
                    vmax_core::credentials::mask(&k),
                    src.label()
                ),
                None if vmax_core::providers::key_required(&pname, p) => {
                    format!("{RED}missing{RESET} — run `vmax login {pname}`")
                }
                None => "not needed".into(),
            })
            .unwrap_or_default();
        let sandbox = if self.skip_sandbox {
            format!("{RED}off{RESET}")
        } else {
            format!("{:?}", vmax_core::security::sandbox::detect()).to_lowercase()
        };
        format!(
            "V-max {}\n  model     {}\n  reasoning {}\n  api key   {key}\n  mode      {:?}\n  sandbox   {sandbox}\n  project   {}\n  session   {}\n  cost      {}",
            env!("CARGO_PKG_VERSION"),
            a.provider_spec,
            a.reasoning.label(),
            self.mode(),
            self.project_root.display(),
            a.session.as_ref().map(|s| s.id.as_str()).unwrap_or("-"),
            self.tracker.cost_label().unwrap_or_else(|| "unknown (no price for this model)".into())
        )
    }

    /// Handle one line typed by the user.
    pub async fn submit(&self, ui: &dyn Ui, line: &str) -> Result<Flow> {
        let line = line.trim();
        if line.is_empty() {
            return Ok(Flow::Continue);
        }
        if let Some(note) = line.strip_prefix('#') {
            instructions::append_memory(&self.project_dir, note.trim())?;
            ui.print(&format!("{DIM}saved to project memory{RESET}"));
            return Ok(Flow::Continue);
        }
        if let Some(cmdline) = line.strip_prefix('/') {
            let (name, args) = cmdline
                .split_once(char::is_whitespace)
                .map(|(a, b)| (a, b.trim()))
                .unwrap_or((cmdline, ""));
            return self.command(ui, name, args).await;
        }
        // Plain message → focused agent (delivered now if idle, or at its next step if running).
        let focus = ui.focus();
        if !self.team.is_member(&focus) {
            ui.print(&format!(
                "{RED}{focus} can't receive messages{RESET} — /agent main to switch back"
            ));
            return Ok(Flow::Continue);
        }
        let running = self.is_running(&focus);
        match self
            .team
            .send(USER, &focus, self.prepare_input(line), false)
        {
            Err(e) => ui.print(&format!("{RED}{e}{RESET}")),
            Ok(_) if running => ui.print(&format!(
                "{DIM}↳ queued for {focus}; delivered at its next step{RESET}"
            )),
            Ok(_) => {}
        }
        Ok(Flow::Continue)
    }

    async fn command(&self, ui: &dyn Ui, name: &str, args: &str) -> Result<Flow> {
        let busy =
            format!("{YELLOW}main is busy — try again when it is idle (esc interrupts it){RESET}");
        let ctx = &self.ctx;
        let perms = &ctx.perms;
        let tm = &self.team;
        match name {
            "exit" | "quit" => return Ok(Flow::Exit),
            "help" | "?" => ui.print(&self.help_text()),
            "agent" => {
                if args.is_empty() {
                    ui.print(&self.agent_list(&ui.focus()));
                } else {
                    let known = tm.is_member(args) || self.tracker.thread(args).is_some();
                    if !known {
                        ui.print(&format!("{RED}no agent named '{args}'{RESET} (see /agent)"));
                    } else {
                        ui.set_focus(args);
                        if args == LEAD {
                            ui.print(&format!("{DIM}You're talking to main again.{RESET}"));
                        } else if tm.is_member(args) {
                            ui.print(&format!(
                                "{DIM}You're now talking to {args}. /agent main to switch back.{RESET}"
                            ));
                        } else {
                            ui.print(&format!(
                                "{DIM}{args} is a one-shot subagent: you can watch it, but not message it.{RESET}"
                            ));
                        }
                    }
                }
            }
            "team" => ui.print(&tm.board_text()),
            "msg" => match args.split_once(' ') {
                Some((to, text)) => match tm.send(USER, to, self.prepare_input(text), false) {
                    Ok(r) => ui.print(&format!("{DIM}{r}{RESET}")),
                    Err(e) => ui.print(&format!("{RED}{e}{RESET}")),
                },
                None => ui.print("usage: /msg <agent> <message>"),
            },
            "stop" => {
                if args == "all" {
                    for m in tm.members().into_iter().filter(|m| m.name != LEAD) {
                        tm.request_stop(&m.name);
                    }
                    ui.print(&format!("{DIM}stopping all teammates{RESET}"));
                } else if tm.request_stop(args) {
                    ui.print(&format!("{DIM}stopping {args}{RESET}"));
                } else {
                    ui.print(&format!("{RED}no teammate named '{args}'{RESET}"));
                }
            }
            "clear" => match self.agent.try_lock() {
                Ok(mut a) => {
                    a.replace_history(vec![]);
                    ui.print(&format!("{DIM}conversation cleared{RESET}"));
                }
                Err(_) => ui.print(&busy),
            },
            "model" => {
                if args.is_empty() {
                    match self.agent.try_lock() {
                        Ok(a) => ui.print(&format!("model: {}", a.provider_spec)),
                        Err(_) => ui.print(&busy),
                    }
                } else {
                    match (
                        vmax_core::providers::build(&ctx.settings, args),
                        self.agent.try_lock(),
                    ) {
                        (Ok((p, m)), Ok(mut a)) => {
                            if a.model != m {
                                // Thinking signatures belong to the model that wrote them.
                                a.drop_thinking();
                            }
                            a.provider = p;
                            a.model = m;
                            a.provider_spec = args.to_string();
                            ui.print(&format!(
                                "{GREEN}main switched to {args}{RESET} {DIM}(new teammates use it too){RESET}"
                            ));
                        }
                        (Err(e), _) => ui.print(&format!("{RED}{e}{RESET}")),
                        (_, Err(_)) => ui.print(&busy),
                    }
                }
            }
            "effort" | "think" | "thinking" => match self.agent.try_lock() {
                Err(_) => ui.print(&busy),
                Ok(mut a) => {
                    let msg = reasoning_command(&mut a.reasoning, name, args);
                    *self.reasoning.lock().unwrap() = a.reasoning.clone();
                    ui.print(&msg);
                }
            },
            "mode" => match args.parse::<PermissionMode>() {
                Ok(PermissionMode::Bypass)
                    if vmax_core::security::sandbox::detect()
                        == vmax_core::security::sandbox::SandboxKind::None
                        && !self.skip_sandbox =>
                {
                    ui.print(&format!(
                        "{RED}bypass requires an OS sandbox (or --dangerously-skip-sandbox at startup){RESET}"
                    ))
                }
                Ok(m) => {
                    perms.set_mode(m);
                    ui.print(&format!("mode: {m:?}"));
                }
                Err(_) if args.is_empty() => ui.print(&format!("mode: {:?}", perms.mode())),
                Err(e) => ui.print(&format!("{RED}{e}{RESET}")),
            },
            "plan" => {
                let m = if perms.mode() == PermissionMode::Plan {
                    PermissionMode::Default
                } else {
                    PermissionMode::Plan
                };
                perms.set_mode(m);
                ui.print(&format!("mode: {m:?}"));
            }
            "status" => ui.print(&self.status_text().await),
            "compact" => match self.agent.try_lock() {
                Ok(mut a) => {
                    ui.print(&format!("{DIM}compacting…{RESET}"));
                    if let Err(e) = a.compact(if args.is_empty() { None } else { Some(args) }).await
                    {
                        ui.print(&format!("{RED}{e}{RESET}"));
                    }
                }
                Err(_) => ui.print(&busy),
            },
            "context" => match self.agent.try_lock() {
                Ok(a) => {
                    let est = vmax_core::compaction::total_tokens(&a.messages)
                        + a.system_prompt.len() / 4;
                    let w = ctx.settings.context_window;
                    let used = self
                        .tracker
                        .thread(LEAD)
                        .map(|t| t.last_input as usize)
                        .filter(|n| *n > 0)
                        .unwrap_or(est);
                    let pct = used as f64 * 100.0 / w as f64;
                    let bar_w = 30usize;
                    let filled = ((pct / 100.0) * bar_w as f64).round().min(bar_w as f64) as usize;
                    ui.print(&format!(
                        "Context  {CYAN}{}{DIM}{}{RESET}  ~{} / {} tokens ({pct:.0}%) · {} messages · auto-compacts at {:.0}%",
                        "█".repeat(filled),
                        "░".repeat(bar_w - filled),
                        fmt_tokens(used as u64),
                        fmt_tokens(w as u64),
                        a.messages.len(),
                        ctx.settings.compact_threshold * 100.0
                    ));
                }
                Err(_) => ui.print(&busy),
            },
            "router" => ui.print(&ctx.router.describe()),
            "cost" => ui.print(&self.tracker.report()),
            "usage" => ui.print(
                &crate::usage::command(args, &ctx.settings, &self.tracker, &ctx.budget).await,
            ),
            "image" => match crate::clipboard::image() {
                Ok(p) => {
                    let text = if args.is_empty() { "Here is a screenshot." } else { args };
                    let line = format!("{text} @{}", p.display());
                    ui.print(&format!("{DIM}📎 attached {}{RESET}", p.display()));
                    let focus = ui.focus();
                    if let Err(e) = self.team.send(USER, &focus, self.prepare_input(&line), false) {
                        ui.print(&format!("{RED}{e}{RESET}"));
                    }
                }
                Err(e) => ui.print(&format!("{YELLOW}{e}{RESET}")),
            },
            "copy" => match self.last_reply().await {
                Some(t) => {
                    copy_to_clipboard(&t);
                    ui.print(&format!(
                        "{DIM}copied the last response ({} chars) to the clipboard{RESET}",
                        t.chars().count()
                    ));
                }
                None => ui.print(&format!("{DIM}nothing to copy yet{RESET}")),
            },
            "checkpoints" => {
                let list = ctx.checkpoints.list();
                if list.is_empty() {
                    ui.print(&format!("{DIM}no checkpoints yet{RESET}"));
                }
                for c in list {
                    ui.print(&format!(
                        "  #{:<3} {}  {} file(s)  {}",
                        c.index,
                        c.created,
                        c.files.len(),
                        c.label
                    ));
                }
            }
            "rewind" => match (args.parse::<usize>(), self.agent.try_lock()) {
                (Ok(n), Ok(mut a)) => match a.rewind(n) {
                    Ok(files) => ui.print(&format!(
                        "{GREEN}rewound to checkpoint #{n}; restored {} file(s){RESET}",
                        files.len()
                    )),
                    Err(e) => ui.print(&format!("{RED}{e}{RESET}")),
                },
                (Err(_), _) => ui.print("usage: /rewind <checkpoint#>  (see /checkpoints)"),
                (_, Err(_)) => ui.print(&busy),
            },
            "snapshot" => {
                let root = &self.project_root;
                let r = (|| -> Result<String> {
                    let sha = git(root, &["stash", "create", "vmax snapshot"])?;
                    let sha = if sha.is_empty() {
                        git(root, &["rev-parse", "HEAD"])?
                    } else {
                        sha
                    };
                    let name = format!(
                        "refs/vmax/snapshots/{}",
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)?
                            .as_secs()
                    );
                    git(root, &["update-ref", &name, &sha])?;
                    Ok(name)
                })();
                match r {
                    Ok(n) => ui.print(&format!("{GREEN}snapshot saved: {n}{RESET}")),
                    Err(e) => ui.print(&format!("{RED}snapshot failed: {e}{RESET}")),
                }
            }
            "snapshots" => {
                let r = git(
                    &self.project_root,
                    &[
                        "for-each-ref",
                        "--format=%(refname) %(objectname:short)",
                        "refs/vmax/snapshots",
                    ],
                )
                .unwrap_or_default();
                ui.print(if r.is_empty() { "no snapshots" } else { &r });
            }
            "restore" => {
                if args.is_empty() {
                    ui.print("usage: /restore <ref>");
                } else if ui
                    .confirm(&format!("Overwrite tracked files with {args}?"))
                    .await
                {
                    match git(&self.project_root, &["checkout", args, "--", "."]) {
                        Ok(_) => ui.print(&format!("{GREEN}restored{RESET}")),
                        Err(e) => ui.print(&format!("{RED}{e}{RESET}")),
                    }
                }
            }
            "memory" => ui.print(
                &instructions::read_memory(&self.project_dir)
                    .unwrap_or_else(|| "(no memory yet)".into()),
            ),
            "remember" => {
                instructions::append_memory(&self.project_dir, args)?;
                ui.print(&format!("{DIM}saved{RESET}"));
            }
            "todos" => {
                let todos = ctx.todos.lock().unwrap().clone();
                ui.print(&serde_json::to_string_pretty(&todos).unwrap_or_default());
            }
            "skills" => ui.print(&list_or_none(
                self.extensions
                    .skills
                    .iter()
                    .map(|s| format!("  {} — {}", s.name, s.description)),
                "no skills installed",
            )),
            "agents" => ui.print(&list_or_none(
                self.extensions
                    .agents
                    .iter()
                    .map(|s| format!("  {} — {}", s.name, s.description)),
                "no custom agent types",
            )),
            "commands" => ui.print(&list_or_none(
                self.extensions
                    .commands
                    .iter()
                    .map(|s| format!("  /{} — {} ({})", s.name, s.description, s.source)),
                "no custom commands",
            )),
            "mcp" => ui.print(&list_or_none(
                self.mcp.iter().map(|c| {
                    let n = self
                        .tool_names
                        .iter()
                        .filter(|tl| tl.starts_with(&format!("mcp__{}__", c.server)))
                        .count();
                    let mut parts = vec![format!("{n} tools")];
                    if c.supports("resources") {
                        parts.push("resources".into());
                    }
                    let prompts = c.prompts.lock().unwrap().clone();
                    if !prompts.is_empty() {
                        parts.push(format!(
                            "prompts: {}",
                            prompts
                                .iter()
                                .map(|p| format!("/{}", vmax_core::mcp::prompt_command(&c.server, &p.name)))
                                .collect::<Vec<_>>()
                                .join(" ")
                        ));
                    }
                    if c.signed_in() == Some(true) {
                        parts.push("signed in".into());
                    }
                    format!("  {} — {}", c.server, parts.join(" · "))
                }),
                "no MCP servers connected (servers that need a sign-in: `vmax mcp login <server>`)",
            )),
            "permissions" => ui.print(&perms.rules_summary()),
            "allow" => {
                perms.allow_for_session(args);
                ui.print(&format!("allowed for this session: {args}"));
            }
            "sessions" => {
                for s in SessionStore::list(&self.project_dir).iter().take(15) {
                    ui.print(&format!("  {}  {}  {}", s.id, s.modified, s.preview));
                }
                ui.print(&format!("{DIM}resume with: vmax -r <id>{RESET}"));
            }
            other => {
                let (prompt, read_only) = if let Some(p) = builtin_prompt(other, args) {
                    p
                } else if let Some(c) = self.extensions.commands.iter().find(|c| c.name == other) {
                    (expand_command(&c.body, args), false)
                } else if let Some((client, p)) = self.mcp_prompt(other) {
                    let typed = match vmax_core::mcp::prompt_args(&p, args) {
                        Ok(a) => a,
                        Err(missing) => {
                            let usage: Vec<String> = p
                                .arguments
                                .iter()
                                .map(|a| if a.required { format!("<{}>", a.name) } else { format!("[{}]", a.name) })
                                .collect();
                            ui.print(&format!("{RED}/{other}: {missing}{RESET}  usage: /{other} {}", usage.join(" ")));
                            return Ok(Flow::Continue);
                        }
                    };
                    match client.get_prompt(&p.name, &typed).await {
                        Ok(text) if !text.trim().is_empty() => (text, false),
                        Ok(_) => {
                            ui.print(&format!("{DIM}/{other}: the server returned an empty prompt{RESET}"));
                            return Ok(Flow::Continue);
                        }
                        Err(e) => {
                            ui.print(&format!("{RED}/{other}: {e}{RESET}"));
                            return Ok(Flow::Continue);
                        }
                    }
                } else {
                    ui.print(&format!("{RED}unknown command /{other}{RESET} (try /help)"));
                    return Ok(Flow::Continue);
                };
                let _ = tm.send(USER, LEAD, vec![ContentBlock::Text { text: prompt }], read_only);
            }
        }
        Ok(Flow::Continue)
    }
}

/// `@file.pdf`: the PDF's text by page, up to 100,000 characters (the Read tool reads the rest,
/// and shows scanned pages as images).
fn pdf_text(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    if !vmax_core::tools::pdf::is_pdf(path, &bytes) || bytes.len() > 64 * 1024 * 1024 {
        return None;
    }
    let pages = vmax_core::tools::pdf::extract_sync(&bytes).ok()?;
    let mut out = format!(
        "<file path=\"{}\" pages=\"{}\">\n",
        path.display(),
        pages.len()
    );
    for (i, p) in pages.iter().enumerate() {
        let chunk = format!("--- page {} ---\n{}\n", i + 1, p.trim());
        if out.len() + chunk.len() > 100_000 {
            out.push_str(&format!(
                "… (pages {}-{} not included: use the Read tool with pages)\n",
                i + 1,
                pages.len()
            ));
            break;
        }
        out.push_str(&chunk);
    }
    out.push_str("</file>");
    Some(out)
}

fn list_or_none(items: impl Iterator<Item = String>, none: &str) -> String {
    let v: Vec<String> = items.collect();
    if v.is_empty() {
        format!("{DIM}{none}{RESET}")
    } else {
        v.join("\n")
    }
}

/// Ask, in the plain terminal before any UI starts, whether to trust project settings that can
/// run code. Returns whether project settings should be honoured.
pub fn trust_gate(cli: &crate::Cli, root: &Path) -> Result<bool> {
    use std::io::Write;
    if cli.trust_project {
        return Ok(true);
    }
    let loaded = vmax_core::config::load(root, false)?;
    if cli.no_trust_prompt {
        // Non-terminal front-ends (vmax serve) ask through their own UI instead.
        return Ok(loaded.project_trusted);
    }
    let (Some(hash), false) = (&loaded.project_settings_hash, loaded.project_trusted) else {
        return Ok(loaded.project_trusted);
    };
    eprintln!(
        "{YELLOW}This project has .vmax/settings.json that may run hooks, start MCP servers, or add allow-rules.{RESET}\n{}",
        loaded.warnings.iter().map(|w| format!("  • {w}")).collect::<Vec<_>>().join("\n")
    );
    eprint!("Trust this project's settings? Review them with `vmax trust` first if unsure. [y/N] ");
    let _ = std::io::stderr().flush();
    let mut a = String::new();
    std::io::stdin().read_line(&mut a)?;
    if a.trim().eq_ignore_ascii_case("y") {
        vmax_core::config::trust::grant(root, hash)?;
        return Ok(true);
    }
    Ok(false)
}

/// Everything an interactive front-end needs once the runtime is up.
pub struct Launched {
    pub session: Session,
    pub warnings: Vec<String>,
    pub banner: crate::banner::OwnedBannerInfo,
    pub worktree: Option<vmax_core::worktree::Worktree>,
    pub main_actor: tokio::task::JoinHandle<()>,
    pub context_window: usize,
}

/// Build the runtime, start main as a background actor and queue the initial prompt.
/// `sink` receives every agent event *after* the tracker has seen it.
pub async fn launch(
    cli: &crate::Cli,
    cwd: PathBuf,
    approver: Arc<dyn vmax_core::tools::Approver>,
    sink: vmax_core::tools::EventSink,
    initial: &str,
) -> Result<Launched> {
    let root = vmax_core::config::find_project_root(&std::fs::canonicalize(&cwd)?);
    let trust = trust_gate(cli, &root)?;
    let loaded = vmax_core::config::load(&root, trust)?;
    let tracker = Tracker::new(loaded.settings.clone());
    let tr = tracker.clone();
    let events: vmax_core::tools::EventSink = Arc::new(move |e| {
        tr.on_event(&e);
        sink(e);
    });
    let mut opts = crate::options(
        cli,
        cwd,
        approver,
        events,
        vmax_core::tools::Cancel::default(),
    );
    opts.trust_project = trust;
    let rt = vmax_core::build(opts).await?;

    let sid = rt
        .agent
        .session
        .as_ref()
        .map(|s| s.id.clone())
        .unwrap_or_default();
    let mode_s = format!("{:?}", rt.agent.perms().mode())
        .to_lowercase()
        .replace("acceptedits", "accept-edits");
    let sandbox_s = match vmax_core::security::sandbox::detect() {
        _ if cli.dangerously_skip_sandbox => "off".to_string(),
        vmax_core::security::sandbox::SandboxKind::Bubblewrap => "bubblewrap".into(),
        vmax_core::security::sandbox::SandboxKind::Seatbelt => "seatbelt".into(),
        vmax_core::security::sandbox::SandboxKind::RestrictedToken => "restricted-token".into(),
        vmax_core::security::sandbox::SandboxKind::None => "unavailable".into(),
    };
    let has_instr =
        !instructions::instruction_files(&rt.project_root, &rt.agent.ctx.cwd).is_empty();
    let banner = crate::banner::OwnedBannerInfo {
        version: env!("CARGO_PKG_VERSION").into(),
        model: rt.agent.provider_spec.clone(),
        mode: mode_s,
        sandbox: sandbox_s,
        cwd: rt.agent.ctx.cwd.clone(),
        session: sid[..sid.len().min(8)].to_string(),
        resumed: rt.agent.messages.len(),
        has_instructions: has_instr,
    };
    let warnings: Vec<String> = rt
        .warnings
        .iter()
        .filter(|w| trust || !w.contains("untrusted"))
        .cloned()
        .collect();
    let context_window = rt.agent.ctx.settings.context_window;
    let vmax_core::Runtime {
        agent,
        team,
        project_root,
        project_dir,
        extensions,
        mcp_clients,
        worktree,
        ..
    } = rt;
    let ctx = agent.ctx.clone();
    let tool_names: Vec<String> = agent.tools.iter().map(|x| x.name()).collect();
    let reasoning = Arc::new(std::sync::Mutex::new(agent.reasoning.clone()));
    let agent = Arc::new(tokio::sync::Mutex::new(agent));
    let main_actor =
        vmax_core::team::spawn_actor(team.clone(), agent.clone(), LEAD.to_string(), None);
    let session = Session {
        agent,
        team,
        ctx,
        project_root,
        project_dir,
        extensions,
        mcp: mcp_clients,
        tool_names: Arc::new(tool_names),
        tracker,
        skip_sandbox: cli.dangerously_skip_sandbox,
        reasoning,
    };
    let mut first: Vec<ContentBlock> = vec![];
    if !initial.trim().is_empty() {
        first = session.prepare_input(initial);
    }
    for p in &cli.image {
        first.push(ContentBlock::Image {
            image: load_image(p)?,
        });
    }
    if !first.is_empty() {
        let _ = session.team.send(USER, LEAD, first, false);
    }
    Ok(Launched {
        session,
        warnings,
        banner,
        worktree,
        main_actor,
        context_window,
    })
}

impl Launched {
    /// Stop every agent and report on the session worktree, if any.
    pub async fn shutdown(self) -> Option<String> {
        if let Some(c) = self.session.team.cancel_of(LEAD) {
            c.cancel();
        }
        self.session.team.shutdown().await;
        self.main_actor.abort();
        if let Some(a) = &self.session.ctx.audit {
            a.record("session_end", serde_json::json!({}));
            a.flush().await;
        }
        self.worktree.as_ref().map(|w| w.finish())
    }

    pub fn session_id(&self) -> String {
        self.session
            .agent
            .try_lock()
            .ok()
            .and_then(|a| a.session.as_ref().map(|s| s.id.clone()))
            .unwrap_or_default()
    }
}

/// `/effort` and `/think`: change `r` and describe the result.
pub fn reasoning_command(
    r: &mut vmax_core::reasoning::ReasoningSettings,
    name: &str,
    args: &str,
) -> String {
    use vmax_core::reasoning::{Effort, ThinkingMode};
    if name == "effort" {
        return match args {
            "" => format!(
                "{}  {DIM}(set with /effort low | medium | high | xhigh | max | default; \"ultrathink\" in a prompt uses max for that request){RESET}",
                r.label()
            ),
            "default" | "auto" | "reset" => {
                r.effort = None;
                format!("{DIM}effort: the model's default{RESET}")
            }
            _ => match args.parse::<Effort>() {
                Ok(e) => {
                    r.effort = Some(e);
                    if e != Effort::None && r.thinking == ThinkingMode::Off {
                        r.thinking = ThinkingMode::Auto;
                    }
                    format!("{DIM}{}{RESET}", r.label())
                }
                Err(e) => format!("{RED}{e}{RESET}"),
            },
        };
    }
    match args {
        "" => format!(
            "thinking {} · {} · {}",
            r.thinking,
            r.label(),
            if r.show { "shown" } else { "hidden" }
        ),
        "show" => {
            r.show = true;
            format!("{DIM}thinking will be shown{RESET}")
        }
        "hide" => {
            r.show = false;
            format!("{DIM}thinking hidden (the model still thinks; replies start sooner){RESET}")
        }
        other => match other.parse::<ThinkingMode>() {
            Ok(m) => {
                r.thinking = m;
                if m != ThinkingMode::Off && r.effort == Some(Effort::None) {
                    r.effort = None;
                }
                format!("{DIM}thinking {m}{RESET}")
            }
            Err(e) => format!("{RED}{e}{RESET}"),
        },
    }
}

#[cfg(test)]
mod reasoning_command_tests {
    use super::reasoning_command;
    use vmax_core::reasoning::{Effort, ReasoningSettings, ThinkingMode};

    #[test]
    fn effort_and_think_commands() {
        let mut r = ReasoningSettings::default();
        assert!(reasoning_command(&mut r, "effort", "").contains("effort default"));
        reasoning_command(&mut r, "effort", "xhigh");
        assert_eq!(r.effort, Some(Effort::Xhigh));
        reasoning_command(&mut r, "think", "off");
        assert_eq!(r.thinking, ThinkingMode::Off);
        assert_eq!(r.label(), "thinking off");
        // Choosing an effort turns thinking back on.
        reasoning_command(&mut r, "effort", "low");
        assert_eq!(r.thinking, ThinkingMode::Auto);
        reasoning_command(&mut r, "think", "hide");
        assert!(!r.show);
        reasoning_command(&mut r, "effort", "default");
        assert_eq!(r.effort, None);
        assert!(reasoning_command(&mut r, "effort", "huge").contains("unknown effort"));
        assert!(reasoning_command(&mut r, "think", "maybe").contains("unknown thinking"));
    }
}
