//! Assembles a ready-to-run Agent from settings, CLI options, extensions, MCP servers and sessions.
//! Shared by the CLI, headless mode and the programmatic SDK.

use anyhow::{bail, Result};
use async_trait::async_trait;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::agent::Agent;
use crate::checkpoint::CheckpointStore;
use crate::config::{self, find_project_root, project_dir, Settings};
use crate::extensions::{self, Extensions};
use crate::hooks::Hooks;
use crate::instructions;
use crate::mcp::McpClient;
use crate::prompt::{self, PromptInfo};
use crate::providers::{self, Provider};
use crate::security::permissions::{PermissionEngine, PermissionMode};
use crate::security::sandbox::{self, SandboxKind};
use crate::security::secrets::scrubbed_env;
use crate::session::SessionStore;
use crate::tools::{
    builtin_tools, meta::McpTool, Approver, Cancel, EventSink, SubagentRunner, Tool, ToolCtx,
};
use crate::types::AgentEvent;
use crate::worktree;

pub struct RuntimeOptions {
    pub cwd: PathBuf,
    pub model: Option<String>,
    pub mode: Option<PermissionMode>,
    pub allowed_tools: Vec<String>,
    pub disallowed_tools: Vec<String>,
    pub add_dirs: Vec<PathBuf>,
    pub resume: Option<String>,
    pub continue_latest: bool,
    pub trust_project: bool,
    pub dangerously_skip_sandbox: bool,
    pub worktree: Option<String>,
    pub max_turns: Option<usize>,
    /// Overrides `reasoning.effort` / `reasoning.thinking` from settings.
    pub effort: Option<crate::reasoning::Effort>,
    pub thinking: Option<crate::reasoning::ThinkingMode>,
    pub persist_session: bool,
    pub approver: Arc<dyn Approver>,
    pub events: EventSink,
    pub cancel: Cancel,
}

impl RuntimeOptions {
    pub fn new(cwd: PathBuf, approver: Arc<dyn Approver>, events: EventSink) -> Self {
        Self {
            cwd,
            model: None,
            mode: None,
            allowed_tools: vec![],
            disallowed_tools: vec![],
            add_dirs: vec![],
            resume: None,
            continue_latest: false,
            trust_project: false,
            dangerously_skip_sandbox: false,
            worktree: None,
            max_turns: None,
            effort: None,
            thinking: None,
            persist_session: true,
            approver,
            events,
            cancel: Cancel::default(),
        }
    }
}

pub struct Runtime {
    pub agent: Agent,
    pub warnings: Vec<String>,
    pub project_root: PathBuf,
    pub project_dir: PathBuf,
    pub extensions: Arc<Extensions>,
    pub mcp_clients: Vec<Arc<McpClient>>,
    pub worktree: Option<worktree::Worktree>,
    pub needs_trust: Option<String>,
    pub team: Arc<crate::team::Team>,
}

/// A built provider and the model id it serves.
type ProviderEntry = (Arc<dyn Provider>, String);

/// Builds subagents on demand for the Task tool.
struct SubagentFactory {
    settings: Arc<Settings>,
    parent_spec: String,
    all_tools: Vec<Arc<dyn Tool>>,
    hooks: Arc<Hooks>,
    extensions: Arc<Extensions>,
    sandboxed: bool,
    providers: Mutex<HashMap<String, ProviderEntry>>,
}

const SUBAGENT_ROLE: &str = "You are a subagent. Complete the delegated task autonomously and end with a concise, complete report of findings/changes — the parent only sees your final message.";

fn teammate_role(name: &str) -> String {
    format!(
        "You are `{name}`, a long-lived teammate in an agent team led by `main`. You run in parallel with other teammates and keep your \
context between turns.\n\
- Your first message is your brief from main. Messages from others arrive as <team_message from=\"...\"> blocks — they may arrive \
mid-task; take them into account.\n\
- Work the shared board: TeamBoard to look, TeamTaskClaim before starting a task, TeamTaskUpdate to done (concise result: what \
changed, where, how verified) or blocked (why). Finishing a task notifies its creator automatically.\n\
- Use SendMessage to ask or tell specific teammates things (e.g. an API contract), or `main` for decisions/questions. Keep messages short.\n\
- Stay in your lane: don't edit files another teammate owns without coordinating. Verify your work (build/tests) before marking done.\n\
- When you have nothing left to do, just end your turn; you'll be woken when there is new mail or a task for you. Don't poll or wait."
    )
}

impl SubagentFactory {
    fn provider_for(&self, spec: &str) -> Result<(Arc<dyn Provider>, String)> {
        let mut cache = self.providers.lock().unwrap();
        if let Some(p) = cache.get(spec) {
            return Ok(p.clone());
        }
        let p = providers::build(&self.settings, spec)?;
        cache.insert(spec.to_string(), p.clone());
        Ok(p)
    }

    /// Shared construction for one-shot subagents and long-lived teammates.
    fn prepare(
        &self,
        agent_type: &Option<String>,
        label: String,
        use_worktree: bool,
        parent: &ToolCtx,
        teammate: bool,
        model: Option<&str>,
    ) -> Result<(Agent, Option<worktree::Worktree>)> {
        let def = match agent_type {
            Some(t) => Some(
                self.extensions
                    .agents
                    .iter()
                    .find(|a| &a.name == t)
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("unknown agent_type '{t}'"))?,
            ),
            None => None,
        };
        // Routing: "small" → the configured small model, "main"/"inherit" → the parent's model,
        // anything else in an agent definition → that model. The model can only choose between
        // main and small; arbitrary models come from definitions the user wrote.
        let wanted = model
            .map(String::from)
            .or_else(|| def.as_ref().and_then(|d| d.model.clone()));
        let spec = match wanted.as_deref() {
            Some("small") | Some("haiku") => self
                .settings
                .effective_small_model()
                .unwrap_or_else(|| self.parent_spec.clone()),
            None | Some("main") | Some("inherit") => self.parent_spec.clone(),
            Some(m) => m.to_string(),
        };
        let (provider, model) = self.provider_for(&spec)?;
        let team_tools: Vec<&str> = vec![
            "SpawnTeammate",
            "StopTeammate",
            "SendMessage",
            "TeamBoard",
            "TeamTaskCreate",
            "TeamTaskClaim",
            "TeamTaskUpdate",
        ];
        let tools: Vec<Arc<dyn Tool>> = self
            .all_tools
            .iter()
            .filter(|t| t.name() != "ExitPlanMode")
            // bounded recursion: subagents/teammates don't spawn further Task subagents
            .filter(|t| t.name() != "Task" || parent.depth + 1 < 2)
            .filter(|t| {
                let n = t.name();
                if teammate {
                    !crate::tools::team::LEAD_ONLY.contains(&n.as_str())
                } else {
                    !team_tools.contains(&n.as_str())
                }
            })
            .filter(|t| match def.as_ref().and_then(|d| d.tools.as_ref()) {
                Some(list) => {
                    let n = t.name();
                    // teammates always keep their coordination tools
                    (teammate && team_tools.contains(&n.as_str()))
                        || list.iter().any(|x| {
                            x == &n || (x.starts_with("mcp__") && n.starts_with(x.as_str()))
                        })
                }
                None => true,
            })
            .cloned()
            .collect();

        let mut ctx = parent.clone();
        ctx.agent_name = label.clone();
        ctx.depth = parent.depth + 1;
        ctx.read_files = Arc::default();
        ctx.todos = Arc::default();
        if teammate {
            ctx.cancel = Cancel::default();
        }
        let wt = if use_worktree {
            // Language servers are rooted at the main checkout, not this worktree.
            ctx.lsp = None;
            let w = worktree::create(&parent.cwd, &label.replace(':', "-"))?;
            let p = &self.settings.permissions;
            ctx.perms = Arc::new(PermissionEngine::new(
                parent.perms.mode(),
                &p.allow,
                &p.ask,
                &p.deny,
                vec![w.path.clone()],
            ));
            ctx.cwd = w.path.clone();
            ctx.checkpoints = Arc::new(CheckpointStore::new(None));
            (ctx.events)(AgentEvent::Notice {
                message: format!(
                    "[{label}] working in worktree {} (branch {})",
                    w.path.display(),
                    w.branch
                ),
            });
            Some(w)
        } else {
            None
        };
        let role = if teammate {
            let base = teammate_role(&label);
            match &def {
                Some(d) => format!("{base}\n\n# Your specialty\n{}", d.prompt),
                None => base,
            }
        } else {
            def.as_ref()
                .map(|d| d.prompt.clone())
                .unwrap_or_else(|| SUBAGENT_ROLE.to_string())
        };
        let sys = prompt::build(&PromptInfo {
            cwd: &ctx.cwd,
            model: &spec,
            instructions: &instructions::instruction_files(&ctx.cwd, &ctx.cwd),
            memory: None,
            extensions: &self.extensions,
            agent_prompt: Some(&role),
            sandboxed: self.sandboxed,
        });
        let agent = Agent::new(
            label,
            provider,
            spec,
            model,
            tools,
            ctx,
            self.hooks.clone(),
            sys,
            None,
            self.settings.max_turns,
        );
        Ok((agent, wt))
    }
}

#[async_trait]
impl SubagentRunner for SubagentFactory {
    async fn run_subagent(
        &self,
        agent_type: Option<String>,
        description: String,
        prompt_text: String,
        use_worktree: bool,
        parent: &ToolCtx,
        model: Option<String>,
    ) -> Result<String> {
        let label = format!(
            "{}:{}",
            agent_type.as_deref().unwrap_or("task"),
            description
        );
        let (mut agent, wt) = self.prepare(
            &agent_type,
            label,
            use_worktree,
            parent,
            false,
            model.as_deref(),
        )?;
        let res = agent
            .run(vec![crate::types::ContentBlock::Text { text: prompt_text }])
            .await;
        let mut out = res?;
        if let Some(w) = wt {
            out.push_str(&format!("\n\n[worktree] {}", w.finish()));
        }
        Ok(out)
    }

    fn build_teammate(
        &self,
        name: &str,
        agent_type: Option<String>,
        worktree: bool,
        parent: &ToolCtx,
    ) -> Result<(Agent, Option<worktree::Worktree>)> {
        self.prepare(&agent_type, name.to_string(), worktree, parent, true, None)
    }
}

pub async fn build(opts: RuntimeOptions) -> Result<Runtime> {
    let cwd = std::fs::canonicalize(&opts.cwd)?;
    let mut project_root = find_project_root(&cwd);
    let loaded = config::load(&project_root, opts.trust_project)?;
    let mut warnings = loaded.warnings;
    let needs_trust = if loaded.project_trusted {
        None
    } else {
        loaded.project_settings_hash.clone()
    };
    let mut settings = loaded.settings;
    if let Some(m) = opts.model {
        settings.model = m;
    }
    if let Some(t) = opts.max_turns {
        settings.max_turns = t;
    }
    if opts.effort.is_some() {
        settings.reasoning.effort = opts.effort;
    }
    if let Some(t) = opts.thinking {
        settings.reasoning.thinking = t;
    }
    let policy = settings.managed.clone();
    if policy
        .as_ref()
        .map(|p| p.permissions.managed_allow_only)
        .unwrap_or(false)
    {
        if !opts.allowed_tools.is_empty() {
            warnings.push("--allowed-tools is ignored: your organisation's policy only allows its own allow-rules".into());
        }
    } else {
        settings.permissions.allow.extend(opts.allowed_tools);
    }
    settings.permissions.deny.extend(opts.disallowed_tools);

    // Whole-session worktree isolation.
    let mut cwd = cwd;
    let wt = match &opts.worktree {
        Some(name) => {
            let w = worktree::create(&cwd, name)?;
            cwd = w.path.clone();
            project_root = w.path.clone();
            Some(w)
        }
        None => None,
    };

    let mode = opts.mode.or(settings.permissions.mode).unwrap_or_default();
    if let Some(p) = &policy {
        if p.permissions.disable_bypass
            && (mode == PermissionMode::Bypass || opts.dangerously_skip_sandbox)
        {
            anyhow::bail!("bypass mode and --dangerously-skip-sandbox are disabled by your organisation's policy ({})", p.source.as_ref().map(|s| s.display().to_string()).unwrap_or_default());
        }
        if p.require_sandbox && opts.dangerously_skip_sandbox {
            anyhow::bail!("your organisation's policy requires the OS sandbox; --dangerously-skip-sandbox is not allowed");
        }
    }
    let sandbox_kind = if opts.dangerously_skip_sandbox {
        SandboxKind::None
    } else {
        sandbox::detect()
    };
    if mode == PermissionMode::Bypass
        && sandbox_kind == SandboxKind::None
        && !opts.dangerously_skip_sandbox
    {
        bail!("bypass mode requires a working OS sandbox (bubblewrap on Linux, sandbox-exec on macOS, a restricted token on Windows). Pass --dangerously-skip-sandbox only inside a disposable container/VM.");
    }
    // The sandbox can be installed yet fail for this machine's layout; say so up front instead of
    // letting every shell command fail with a bwrap error.
    if sandbox_kind != SandboxKind::None {
        if let Err(e) = sandbox::self_test(&cwd, &settings.sandbox) {
            warnings.push(format!(
                "the OS sandbox failed its self-test, so shell commands will fail: {e}. Run `vmax doctor` for details."
            ));
        }
    }

    let mut roots = vec![project_root.clone()];
    if cwd != project_root && !cwd.starts_with(&project_root) {
        roots.push(cwd.clone());
    }
    roots.extend(opts.add_dirs.iter().cloned());
    roots.extend(settings.permissions.additional_directories.iter().cloned());
    let p = &settings.permissions;
    let perms = Arc::new(PermissionEngine::new(
        mode, &p.allow, &p.ask, &p.deny, roots,
    ));

    let extensions = Arc::new(extensions::load(&project_root));
    let mut hooks_map = settings.hooks.clone();
    for (k, v) in &extensions.plugin_hooks {
        hooks_map.entry(k.clone()).or_default().extend(v.clone());
    }
    let env = scrubbed_env(&settings.env.passthrough);
    let hooks = Arc::new(Hooks::new(hooks_map, cwd.clone(), env.clone()));

    // MCP servers (settings + plugins). Failures are warnings, not fatal.
    let mut tools: Vec<Arc<dyn Tool>> = builtin_tools();
    tools.extend(crate::tools::team::tools());
    let mut mcp_clients = vec![];
    let mut servers = settings.mcp_servers.clone();
    servers.extend(extensions.plugin_mcp.clone());
    for (name, cfg) in &servers {
        match McpClient::connect(name, cfg, &env).await {
            Ok(c) => match c.list_tools().await {
                Ok(list) => {
                    for info in list {
                        tools.push(Arc::new(McpTool {
                            client: c.clone(),
                            info,
                        }));
                    }
                    mcp_clients.push(c);
                }
                Err(e) => warnings.push(format!("MCP '{name}': listing tools failed: {e}")),
            },
            Err(e) => warnings.push(format!("MCP '{name}': {e}")),
        }
    }
    if settings.image_generation.model.is_some() {
        tools.push(Arc::new(crate::tools::image_gen::GenerateImageTool));
    }
    let resource_servers: Vec<Arc<McpClient>> = mcp_clients
        .iter()
        .filter(|c| c.supports("resources"))
        .cloned()
        .collect();
    if !resource_servers.is_empty() {
        tools.push(Arc::new(crate::tools::meta::ListMcpResourcesTool {
            clients: resource_servers.clone(),
        }));
        tools.push(Arc::new(crate::tools::meta::ReadMcpResourceTool {
            clients: resource_servers,
        }));
    }

    let (provider, model) = providers::build(&settings, &settings.model)?;
    // A small model that can't be built (e.g. no key for its provider) just falls back to main.
    let small = settings
        .effective_small_model()
        .and_then(|s| providers::build(&settings, &s).ok());

    let pdir = project_dir(&project_root);
    let session = if opts.persist_session {
        let s = if let Some(id) = &opts.resume {
            SessionStore::open(&pdir, id)?
        } else if opts.continue_latest {
            match SessionStore::latest_id(&pdir) {
                Some(id) => SessionStore::open(&pdir, &id)?,
                None => SessionStore::create(&pdir, &cwd, &settings.model)?,
            }
        } else {
            SessionStore::create(&pdir, &cwd, &settings.model)?
        };
        Some(Arc::new(s))
    } else {
        None
    };
    let checkpoints =
        Arc::new(CheckpointStore::new(session.as_ref().map(|s| {
            pdir.join("checkpoints").join(format!("{}.json", s.id))
        })));

    let instr = instructions::instruction_files(&project_root, &cwd);
    let memory = instructions::read_memory(&pdir);
    let system = prompt::build(&PromptInfo {
        cwd: &cwd,
        model: &settings.model,
        instructions: &instr,
        memory: memory.as_deref(),
        extensions: &extensions,
        agent_prompt: None,
        sandboxed: sandbox_kind != SandboxKind::None,
    });

    let settings = Arc::new(settings);
    let factory: Arc<dyn SubagentRunner> = Arc::new(SubagentFactory {
        settings: settings.clone(),
        parent_spec: settings.model.clone(),
        all_tools: tools.clone(),
        hooks: hooks.clone(),
        extensions: extensions.clone(),
        sandboxed: sandbox_kind != SandboxKind::None,
        providers: Mutex::default(),
    });
    let team = crate::team::Team::new(
        session
            .as_ref()
            .map(|s| pdir.join("teams").join(format!("{}.json", s.id))),
        6,
    );
    team.set_events(opts.events.clone());
    team.register(crate::team::LEAD, "lead", opts.cancel.clone(), None);
    let lsp = settings.lsp.then(|| {
        Arc::new(crate::lsp::LspManager::new(
            cwd.clone(),
            settings.clone(),
            perms.paths.roots.clone(),
            opts.dangerously_skip_sandbox,
        ))
    });
    let audit = crate::audit::Audit::from_settings(
        &settings,
        session
            .as_ref()
            .map(|s| s.id.as_str())
            .unwrap_or("ephemeral"),
        &cwd,
    );
    if let Some(a) = &audit {
        a.record(
            "session_start",
            serde_json::json!({"model": settings.model, "mode": format!("{mode:?}"),
                "sandbox": format!("{sandbox_kind:?}"), "resumed": opts.resume.is_some() || opts.continue_latest}),
        );
    }
    let budget = crate::budget::Budget::from_settings(&settings);
    let router = crate::router::Router::new(settings.clone());
    let ctx = ToolCtx {
        lsp,
        audit,
        budget,
        router,
        agent_name: "main".into(),
        cwd: cwd.clone(),
        project_dir: pdir.clone(),
        settings: settings.clone(),
        perms,
        checkpoints,
        read_files: Arc::default(),
        todos: Arc::default(),
        extensions: extensions.clone(),
        approver: opts.approver,
        events: opts.events.clone(),
        subagents: Some(factory),
        no_sandbox: opts.dangerously_skip_sandbox,
        cancel: opts.cancel,
        depth: 0,
        team: team.clone(),
    };
    let mut agent = Agent::new(
        "main".into(),
        provider,
        settings.model.clone(),
        model,
        tools,
        ctx,
        hooks.clone(),
        system,
        session.clone(),
        settings.max_turns,
    );
    agent.small_model = small;
    if let Some(s) = &session {
        agent.messages = s.load()?;
        (opts.events)(AgentEvent::SessionStart {
            session_id: s.id.clone(),
            model: settings.model.clone(),
            cwd: cwd.display().to_string(),
        });
    }
    if let crate::hooks::HookOutcome::Continue { context: Some(c) } =
        hooks.run("SessionStart", None, serde_json::json!({})).await
    {
        agent
            .system_prompt
            .push_str(&format!("\n# Session start context (from hooks)\n{c}\n"));
    }
    Ok(Runtime {
        agent,
        warnings,
        project_root,
        project_dir: pdir,
        extensions,
        mcp_clients,
        worktree: wt,
        needs_trust,
        team,
    })
}
