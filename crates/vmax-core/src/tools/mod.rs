//! Tool trait, execution context and the built-in tool registry.

pub mod bash;
pub mod browser;
pub mod code;
pub mod fs;
pub mod image_gen;
pub mod meta;
pub mod patch;
pub mod pdf;
pub mod team;
pub mod web;

use async_trait::async_trait;
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;
use tokio::sync::Notify;

use crate::checkpoint::CheckpointStore;
use crate::config::Settings;
use crate::extensions::Extensions;
use crate::security::permissions::{PermissionEngine, PermissionMode, Subject, ToolKind};
use crate::team::Team;
use crate::types::{AgentEvent, ImageData, ToolSpec};

#[derive(Debug, Clone, Default)]
pub struct ToolOutput {
    pub content: String,
    pub is_error: bool,
    pub images: Vec<ImageData>,
}

impl ToolOutput {
    pub fn ok(s: impl Into<String>) -> Self {
        Self {
            content: s.into(),
            ..Default::default()
        }
    }
    pub fn err(s: impl Into<String>) -> Self {
        Self {
            content: s.into(),
            is_error: true,
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Approval {
    Once,
    /// Allow this and similar calls for the rest of the session.
    Always,
    Deny(Option<String>),
}

/// How the harness asks a human. The CLI prompts on the terminal; headless mode denies;
/// SDK / IDE / remote surfaces implement their own.
#[async_trait]
pub trait Approver: Send + Sync {
    /// `always_rule` is the permission rule that will be remembered if the user picks "always".
    async fn approve_tool(
        &self,
        agent: &str,
        tool: &str,
        summary: &str,
        reason: &str,
        always_rule: &str,
    ) -> Approval;
    /// Returns the mode to switch to, or None to keep planning.
    async fn approve_plan(&self, plan: &str) -> Option<PermissionMode>;
    /// Like `approve_tool`, with a preview of the change (e.g. a diff) when the tool has one.
    /// Front-ends that can show it override this; the default ignores the preview.
    async fn approve_tool_with_preview(&self, req: ApprovalRequest<'_>) -> Approval {
        self.approve_tool(
            req.agent,
            req.tool,
            req.summary,
            req.reason,
            req.always_rule,
        )
        .await
    }
}

/// One file as a tool call would leave it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ProposedFile {
    pub path: PathBuf,
    /// None: the file doesn't exist yet.
    pub original: Option<String>,
    /// None: the file will be deleted.
    pub proposed: Option<String>,
}

/// Everything a front-end needs to ask the user about one tool call.
pub struct ApprovalRequest<'a> {
    pub agent: &'a str,
    pub tool: &'a str,
    pub summary: &'a str,
    pub reason: &'a str,
    pub always_rule: &'a str,
    pub preview: Option<&'a str>,
    pub files: &'a [ProposedFile],
}

pub struct DenyAllApprover;

#[async_trait]
impl Approver for DenyAllApprover {
    async fn approve_tool(&self, _: &str, _: &str, _: &str, reason: &str, _: &str) -> Approval {
        Approval::Deny(Some(format!("{reason}; running non-interactively — allow it with --allowed-tools or a settings rule")))
    }
    async fn approve_plan(&self, _: &str) -> Option<PermissionMode> {
        None
    }
}

#[derive(Clone, Default)]
pub struct Cancel(Arc<(AtomicBool, Notify)>);

impl Cancel {
    pub fn cancel(&self) {
        self.0 .0.store(true, Ordering::SeqCst);
        self.0 .1.notify_waiters();
    }
    pub fn is_cancelled(&self) -> bool {
        self.0 .0.load(Ordering::SeqCst)
    }
    pub fn reset(&self) {
        self.0 .0.store(false, Ordering::SeqCst);
    }
    pub async fn cancelled(&self) {
        while !self.is_cancelled() {
            let n = self.0 .1.notified();
            if self.is_cancelled() {
                return;
            }
            let _ = tokio::time::timeout(std::time::Duration::from_millis(250), n).await;
        }
    }
}

pub type EventSink = Arc<dyn Fn(AgentEvent) + Send + Sync>;

#[async_trait]
pub trait SubagentRunner: Send + Sync {
    async fn run_subagent(
        &self,
        agent_type: Option<String>,
        description: String,
        prompt: String,
        worktree: bool,
        parent: &ToolCtx,
        model: Option<String>,
    ) -> anyhow::Result<String>;
    /// Build (but don't start) a long-lived teammate agent.
    fn build_teammate(
        &self,
        name: &str,
        agent_type: Option<String>,
        worktree: bool,
        parent: &ToolCtx,
    ) -> anyhow::Result<(crate::agent::Agent, Option<crate::worktree::Worktree>)>;
}

#[derive(Clone)]
pub struct ToolCtx {
    pub agent_name: String,
    pub cwd: PathBuf,
    pub project_dir: PathBuf,
    pub settings: Arc<Settings>,
    pub perms: Arc<PermissionEngine>,
    pub checkpoints: Arc<CheckpointStore>,
    /// Files read in this agent's context with their mtime at read time (read-before-write + staleness).
    pub read_files: Arc<Mutex<HashMap<PathBuf, Option<SystemTime>>>>,
    pub todos: Arc<Mutex<Vec<Value>>>,
    pub extensions: Arc<Extensions>,
    pub approver: Arc<dyn Approver>,
    pub events: EventSink,
    pub subagents: Option<Arc<dyn SubagentRunner>>,
    pub no_sandbox: bool,
    pub cancel: Cancel,
    pub depth: usize,
    pub team: Arc<Team>,
    /// Language servers for this workspace (None inside worktrees or when disabled).
    pub lsp: Option<Arc<crate::lsp::LspManager>>,
    /// Audit trail / telemetry, when configured.
    pub audit: Option<Arc<crate::audit::Audit>>,
    /// Your daily / monthly spending limits, shared by every agent of the session.
    pub budget: Arc<crate::budget::Budget>,
    /// Model rules, fallbacks and budget downshift, shared by every agent of the session.
    pub router: Arc<crate::router::Router>,
}

impl ToolCtx {
    pub fn resolve(&self, p: &str) -> PathBuf {
        crate::security::paths::resolve(&self.cwd, p)
    }
    pub fn mark_read(&self, p: &PathBuf) {
        let m = std::fs::metadata(p).and_then(|m| m.modified()).ok();
        self.read_files.lock().unwrap().insert(p.clone(), m);
    }
    pub fn notice(&self, msg: impl Into<String>) {
        (self.events)(AgentEvent::Notice {
            message: msg.into(),
        });
    }
}

#[async_trait]
pub trait Tool: Send + Sync {
    fn name(&self) -> String;
    fn description(&self) -> String;
    fn schema(&self) -> Value;
    fn kind(&self) -> ToolKind;
    /// What the permission engine evaluates (path, command, domain).
    fn subject(&self, _input: &Value, _ctx: &ToolCtx) -> Subject {
        Subject::None
    }
    /// What the call would change, shown before approval (a unified diff for file edits).
    /// Must not modify anything.
    /// Every path or command this call touches. Tools that touch several (ApplyPatch) override
    /// this, and each one is permission-checked.
    fn subjects(&self, input: &Value, ctx: &ToolCtx) -> Vec<Subject> {
        vec![self.subject(input, ctx)]
    }
    fn preview(&self, _input: &Value, _ctx: &ToolCtx) -> Option<String> {
        None
    }
    /// The files this call would change, with full before/after text, so front-ends can show
    /// a real side-by-side diff. Empty for tools that don't edit files.
    fn proposed(&self, _input: &Value, _ctx: &ToolCtx) -> Vec<ProposedFile> {
        vec![]
    }
    /// One-line human summary for approval prompts and the transcript.
    fn summarize(&self, input: &Value) -> String {
        let s = input.to_string();
        s.chars().take(200).collect()
    }
    /// Safe to run in parallel with other concurrency-safe calls in the same turn.
    fn concurrency_safe(&self) -> bool {
        self.kind() == ToolKind::ReadOnly
    }
    async fn call(&self, input: Value, ctx: &ToolCtx) -> ToolOutput;

    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: self.name(),
            description: self.description(),
            input_schema: self.schema(),
        }
    }
}

pub fn builtin_tools() -> Vec<Arc<dyn Tool>> {
    vec![
        Arc::new(fs::ReadTool),
        Arc::new(fs::WriteTool),
        Arc::new(fs::EditTool),
        Arc::new(patch::ApplyPatchTool),
        Arc::new(code::SymbolsTool::default()),
        Arc::new(code::LspTool),
        Arc::new(browser::BrowserTool::default()),
        Arc::new(fs::GlobTool),
        Arc::new(fs::GrepTool),
        Arc::new(bash::BashTool),
        Arc::new(web::WebFetchTool),
        Arc::new(meta::TodoWriteTool),
        Arc::new(meta::SkillTool),
        Arc::new(meta::MemoryTool),
        Arc::new(meta::ExitPlanModeTool),
        Arc::new(meta::TaskTool),
    ]
}

pub(crate) fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(|x| x.as_str())
}

/// Keep head and tail of very long outputs.
pub fn truncate_middle(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let head = s.floor_char_boundary(max * 2 / 3);
    let tail = s.ceil_char_boundary(s.len() - max / 3);
    format!(
        "{}\n\n[... {} characters truncated ...]\n\n{}",
        &s[..head],
        tail - head,
        &s[tail..]
    )
}
