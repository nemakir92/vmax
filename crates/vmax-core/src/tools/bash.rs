//! Shell execution — sandboxed, environment-scrubbed, time-limited, cancellable.

use async_trait::async_trait;
use serde_json::{json, Value};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::{s, truncate_middle, Tool, ToolCtx, ToolOutput};
use crate::security::permissions::{Subject, ToolKind};
use crate::security::sandbox::{self, SandboxKind};
use crate::security::secrets::scrubbed_env;

static WARNED: AtomicBool = AtomicBool::new(false);
static NET_WARNED: AtomicBool = AtomicBool::new(false);

pub struct BashTool;

#[async_trait]
impl Tool for BashTool {
    fn name(&self) -> String {
        "Bash".into()
    }
    fn description(&self) -> String {
        "Run a shell command in the project root (each call starts fresh; use `cd dir && cmd` for other dirs). \
         Use for builds, tests, git and other CLIs. Prefer Read/Glob/Grep over cat/find/grep. \
         Runs inside an OS sandbox when available: writes outside the workspace and network access may be blocked. \
         Default timeout 120s (max 600s)."
            .into()
    }
    fn schema(&self) -> Value {
        json!({"type":"object","properties":{
            "command":{"type":"string"},
            "description":{"type":"string","description":"5-10 word summary of what it does"},
            "timeout_secs":{"type":"integer"}},"required":["command"]})
    }
    fn kind(&self) -> ToolKind {
        ToolKind::Execute
    }
    fn subject(&self, input: &Value, _ctx: &ToolCtx) -> Subject {
        Subject::Command(s(input, "command").unwrap_or("").to_string())
    }
    fn summarize(&self, input: &Value) -> String {
        s(input, "command").unwrap_or("").into()
    }
    async fn call(&self, input: Value, ctx: &ToolCtx) -> ToolOutput {
        let Some(command) = s(&input, "command") else {
            return ToolOutput::err("command is required");
        };
        let timeout = input
            .get("timeout_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(120)
            .clamp(1, 600);
        let roots = ctx.perms.paths.roots.clone();
        let (argv, kind) = match sandbox::wrap(
            command,
            &ctx.cwd,
            &roots,
            &ctx.settings.sandbox,
            ctx.no_sandbox,
        ) {
            Ok(x) => x,
            Err(e) => return ToolOutput::err(e.to_string()),
        };
        if kind != SandboxKind::None
            && !sandbox::blocks_network(kind)
            && !ctx.settings.sandbox.network
            && !NET_WARNED.swap(true, Ordering::SeqCst)
        {
            ctx.notice("The Windows sandbox confines files but cannot block network access; network commands still need your approval unless a rule allows them.");
        }
        if kind == SandboxKind::None && !ctx.no_sandbox && !WARNED.swap(true, Ordering::SeqCst) {
            ctx.notice("No OS sandbox available (install bubblewrap on Linux); shell commands run unsandboxed, guarded by permissions only.");
        }
        let mut cmd = tokio::process::Command::from(sandbox::command(&argv));
        cmd.current_dir(&ctx.cwd)
            .env_clear()
            .envs(scrubbed_env(&ctx.settings.env.passthrough))
            .env("VMAX_AGENT", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("PAGER", "cat")
            .env("GIT_PAGER", "cat")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return ToolOutput::err(format!("failed to start: {e}")),
        };
        let res = tokio::select! {
            r = tokio::time::timeout(Duration::from_secs(timeout), child.wait_with_output()) => r,
            _ = ctx.cancel.cancelled() => return ToolOutput::err("interrupted by user"),
        };
        match res {
            Err(_) => ToolOutput::err(format!(
                "command timed out after {timeout}s (process killed)"
            )),
            Ok(Err(e)) => ToolOutput::err(e.to_string()),
            Ok(Ok(o)) => {
                let mut out = String::from_utf8_lossy(&o.stdout).to_string();
                let err = String::from_utf8_lossy(&o.stderr);
                if !err.trim().is_empty() {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str(&err);
                }
                let code = o.status.code().unwrap_or(-1);
                let mut content = truncate_middle(out.trim_end(), 30_000);
                if code != 0 {
                    content.push_str(&format!("\n[exit code {code}]"));
                }
                if content.trim().is_empty() {
                    content = "(no output)".into();
                }
                ToolOutput {
                    content,
                    is_error: code != 0,
                    images: vec![],
                }
            }
        }
    }
}
