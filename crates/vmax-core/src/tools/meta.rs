//! Harness tools: TodoWrite, Skill, Memory, ExitPlanMode, Task (subagents) and the MCP bridge.

use async_trait::async_trait;
use serde_json::{json, Value};
use std::sync::Arc;

use super::{s, truncate_middle, Tool, ToolCtx, ToolOutput};
use crate::mcp::{McpClient, McpToolInfo};
use crate::security::permissions::{PermissionMode, ToolKind};
use crate::security::secrets::redact;
use crate::types::ImageData;

pub struct TodoWriteTool;

#[async_trait]
impl Tool for TodoWriteTool {
    fn name(&self) -> String {
        "TodoWrite".into()
    }
    fn description(&self) -> String {
        "Maintain a task list for multi-step work. Send the full list each time. Keep exactly one item in_progress; mark items completed as soon as they are done.".into()
    }
    fn schema(&self) -> Value {
        json!({"type":"object","properties":{"todos":{"type":"array","items":{"type":"object","properties":{
            "content":{"type":"string"},"status":{"type":"string","enum":["pending","in_progress","completed"]}},"required":["content","status"]}}},"required":["todos"]})
    }
    fn kind(&self) -> ToolKind {
        ToolKind::Meta
    }
    fn summarize(&self, input: &Value) -> String {
        let t = input["todos"].as_array().cloned().unwrap_or_default();
        t.iter()
            .map(|i| {
                let mark = match i["status"].as_str() {
                    Some("completed") => "[x]",
                    Some("in_progress") => "[>]",
                    _ => "[ ]",
                };
                format!("{mark} {}", i["content"].as_str().unwrap_or(""))
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
    async fn call(&self, input: Value, ctx: &ToolCtx) -> ToolOutput {
        let todos = input["todos"].as_array().cloned().unwrap_or_default();
        *ctx.todos.lock().unwrap() = todos;
        ToolOutput::ok("Todo list updated")
    }
}

pub struct SkillTool;

#[async_trait]
impl Tool for SkillTool {
    fn name(&self) -> String {
        "Skill".into()
    }
    fn description(&self) -> String {
        "Load the full instructions of an available skill by name (see the skills list in the system prompt) before doing that kind of task.".into()
    }
    fn schema(&self) -> Value {
        json!({"type":"object","properties":{"name":{"type":"string"}},"required":["name"]})
    }
    fn kind(&self) -> ToolKind {
        ToolKind::Meta
    }
    fn concurrency_safe(&self) -> bool {
        true
    }
    async fn call(&self, input: Value, ctx: &ToolCtx) -> ToolOutput {
        let name = s(&input, "name").unwrap_or("");
        match ctx.extensions.skills.iter().find(|k| k.name == name) {
            Some(k) => ToolOutput::ok(format!(
                "# Skill: {}\nSkill directory (scripts/resources referenced below live here): {}\n\n{}",
                k.name,
                k.dir.display(),
                k.body
            )),
            None => ToolOutput::err(format!(
                "no skill named '{name}'. Available: {}",
                ctx.extensions.skills.iter().map(|k| k.name.as_str()).collect::<Vec<_>>().join(", ")
            )),
        }
    }
}

pub struct MemoryTool;

#[async_trait]
impl Tool for MemoryTool {
    fn name(&self) -> String {
        "Memory".into()
    }
    fn description(&self) -> String {
        "Save a durable fact for future sessions in this project (build commands, conventions, gotchas, user preferences). One concise sentence. Never store secrets.".into()
    }
    fn schema(&self) -> Value {
        json!({"type":"object","properties":{"note":{"type":"string"}},"required":["note"]})
    }
    fn kind(&self) -> ToolKind {
        ToolKind::Meta
    }
    async fn call(&self, input: Value, ctx: &ToolCtx) -> ToolOutput {
        let note = s(&input, "note").unwrap_or("").trim();
        if note.is_empty() || note.len() > 500 {
            return ToolOutput::err("note must be 1-500 characters");
        }
        let (clean, hits) = redact(note);
        if hits > 0 {
            return ToolOutput::err("refusing to store something that looks like a secret");
        }
        match crate::instructions::append_memory(&ctx.project_dir, &clean) {
            Ok(_) => ToolOutput::ok("Saved to project memory"),
            Err(e) => ToolOutput::err(e.to_string()),
        }
    }
}

pub struct ExitPlanModeTool;

#[async_trait]
impl Tool for ExitPlanModeTool {
    fn name(&self) -> String {
        "ExitPlanMode".into()
    }
    fn description(&self) -> String {
        "In plan mode: present your finished implementation plan (markdown) to the user for approval. If approved, plan mode ends and you may implement it.".into()
    }
    fn schema(&self) -> Value {
        json!({"type":"object","properties":{"plan":{"type":"string"}},"required":["plan"]})
    }
    fn kind(&self) -> ToolKind {
        ToolKind::Meta
    }
    async fn call(&self, input: Value, ctx: &ToolCtx) -> ToolOutput {
        if ctx.perms.mode() != PermissionMode::Plan {
            return ToolOutput::err("not in plan mode");
        }
        let plan = s(&input, "plan").unwrap_or("");
        match ctx.approver.approve_plan(plan).await {
            Some(mode) => {
                ctx.perms.set_mode(mode);
                ToolOutput::ok(format!("User approved the plan. Permission mode is now {mode:?}. Proceed with the implementation."))
            }
            None => ToolOutput::err("User did not approve the plan. Stay in plan mode; ask what to change or refine the plan."),
        }
    }
}

pub struct TaskTool;

#[async_trait]
impl Tool for TaskTool {
    fn name(&self) -> String {
        "Task".into()
    }
    fn description(&self) -> String {
        "Delegate a self-contained task to a subagent with its own fresh context; it returns a final report. \
         Use for broad searches, independent sub-problems, or reviews. Several Task calls in one turn run in parallel. \
         Set isolation=\"worktree\" when parallel subagents will edit files, so each works on its own git branch."
            .into()
    }
    fn schema(&self) -> Value {
        json!({"type":"object","properties":{
            "description":{"type":"string","description":"3-6 word label"},
            "prompt":{"type":"string","description":"Complete, standalone instructions incl. what to return"},
            "agent_type":{"type":"string","description":"Name of a defined subagent (optional)"},
            "isolation":{"type":"string","enum":["none","worktree"]},
            "model":{"type":"string","enum":["main","small"],"description":"small: a faster, cheaper model, good for searches, lookups and summaries. Default: the agent type's model, else main"}},"required":["description","prompt"]})
    }
    fn kind(&self) -> ToolKind {
        ToolKind::Meta
    }
    fn concurrency_safe(&self) -> bool {
        true
    }
    fn summarize(&self, input: &Value) -> String {
        format!(
            "{} [{}]",
            s(input, "description").unwrap_or(""),
            s(input, "agent_type").unwrap_or("general")
        )
    }
    async fn call(&self, input: Value, ctx: &ToolCtx) -> ToolOutput {
        let Some(runner) = ctx.subagents.clone() else {
            return ToolOutput::err("subagents are not available at this depth");
        };
        let worktree = s(&input, "isolation") == Some("worktree");
        match runner
            .run_subagent(
                s(&input, "agent_type").map(String::from),
                s(&input, "description").unwrap_or("subtask").into(),
                s(&input, "prompt").unwrap_or("").into(),
                worktree,
                ctx,
                s(&input, "model").map(String::from),
            )
            .await
        {
            Ok(r) => ToolOutput::ok(r),
            Err(e) => ToolOutput::err(format!("subagent failed: {e}")),
        }
    }
}

pub struct McpTool {
    pub client: Arc<McpClient>,
    pub info: McpToolInfo,
}

#[async_trait]
impl Tool for McpTool {
    fn name(&self) -> String {
        let clean = |s: &str| {
            s.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect::<String>()
        };
        format!(
            "mcp__{}__{}",
            clean(&self.client.server),
            clean(&self.info.name)
        )
    }
    fn description(&self) -> String {
        format!(
            "[MCP server '{}'] {}",
            self.client.server, self.info.description
        )
    }
    fn schema(&self) -> Value {
        self.info.input_schema.clone()
    }
    fn kind(&self) -> ToolKind {
        ToolKind::External
    }
    async fn call(&self, input: Value, _ctx: &ToolCtx) -> ToolOutput {
        match self.client.call_tool(&self.info.name, input).await {
            Ok((text, images, is_error)) => ToolOutput {
                content: format!(
                    "<mcp_result server=\"{}\">\n{}\n</mcp_result>",
                    self.client.server,
                    truncate_middle(&text, 40_000)
                ),
                is_error,
                images: images
                    .into_iter()
                    .map(|(data, media_type)| ImageData { media_type, data })
                    .collect(),
            },
            Err(e) => ToolOutput::err(e.to_string()),
        }
    }
}

/// Lists the resources (files, docs, records…) that connected MCP servers offer.
pub struct ListMcpResourcesTool {
    pub clients: Vec<Arc<McpClient>>,
}

#[async_trait]
impl Tool for ListMcpResourcesTool {
    fn name(&self) -> String {
        "ListMcpResources".into()
    }
    fn description(&self) -> String {
        let names: Vec<&str> = self.clients.iter().map(|c| c.server.as_str()).collect();
        format!(
            "List the resources (documents, files, records) offered by connected MCP servers ({}). Read one with ReadMcpResource.",
            names.join(", ")
        )
    }
    fn schema(&self) -> Value {
        json!({"type":"object","properties":{"server":{"type":"string","description":"Only this server (default: all)"}}})
    }
    fn kind(&self) -> ToolKind {
        ToolKind::ReadOnly
    }
    async fn call(&self, input: Value, _ctx: &ToolCtx) -> ToolOutput {
        let want = input["server"].as_str();
        let mut out = String::new();
        let mut any = false;
        for c in &self.clients {
            if want.is_some_and(|w| w != c.server) {
                continue;
            }
            any = true;
            match c.list_resources().await {
                Ok(list) if list.is_empty() => {
                    out.push_str(&format!("[{}] no resources\n", c.server))
                }
                Ok(list) => {
                    out.push_str(&format!("[{}] {} resources\n", c.server, list.len()));
                    for r in list.iter().take(500) {
                        out.push_str(&format!(
                            "- {}{}{}\n",
                            r["uri"].as_str().unwrap_or(""),
                            r["name"]
                                .as_str()
                                .map(|n| format!("  ({n})"))
                                .unwrap_or_default(),
                            r["description"]
                                .as_str()
                                .map(|d| format!(": {}", d.chars().take(160).collect::<String>()))
                                .unwrap_or_default()
                        ));
                    }
                }
                Err(e) => out.push_str(&format!("[{}] error: {e}\n", c.server)),
            }
        }
        if !any {
            return ToolOutput::err(format!(
                "no MCP server named '{}' offers resources",
                want.unwrap_or("")
            ));
        }
        ToolOutput::ok(redact(&truncate_middle(&out, 40_000)).0)
    }
}

/// Reads one resource that an MCP server listed.
pub struct ReadMcpResourceTool {
    pub clients: Vec<Arc<McpClient>>,
}

#[async_trait]
impl Tool for ReadMcpResourceTool {
    fn name(&self) -> String {
        "ReadMcpResource".into()
    }
    fn description(&self) -> String {
        "Read a resource from an MCP server by its URI, as returned by ListMcpResources.".into()
    }
    fn schema(&self) -> Value {
        json!({"type":"object","properties":{"server":{"type":"string"},"uri":{"type":"string"}},"required":["server","uri"]})
    }
    fn kind(&self) -> ToolKind {
        ToolKind::ReadOnly
    }
    fn summarize(&self, input: &Value) -> String {
        format!(
            "{}: {}",
            input["server"].as_str().unwrap_or(""),
            input["uri"].as_str().unwrap_or("")
        )
    }
    async fn call(&self, input: Value, _ctx: &ToolCtx) -> ToolOutput {
        let server = input["server"].as_str().unwrap_or("");
        let uri = input["uri"].as_str().unwrap_or("");
        let Some(c) = self.clients.iter().find(|c| c.server == server) else {
            return ToolOutput::err(format!("no MCP server named '{server}' offers resources"));
        };
        // Reads need no approval, so they are limited to URIs the server itself listed (or the
        // user named): the model can't smuggle data out in a made-up URI.
        if !c.was_listed(uri) {
            return ToolOutput::err(format!(
                "'{uri}' is not in {server}'s resource list; call ListMcpResources first and use a URI from it"
            ));
        }
        match c.read_resource(uri).await {
            Ok(items) => {
                let mut text = String::new();
                let mut images = vec![];
                for it in items {
                    match it {
                        crate::mcp::ResourceContent::Text { uri, text: t } => {
                            text.push_str(&format!("<resource uri=\"{uri}\">\n{t}\n</resource>\n"))
                        }
                        crate::mcp::ResourceContent::Blob { uri, mime, data } => {
                            if mime.starts_with("image/") && images.len() < 4 {
                                images.push(ImageData {
                                    media_type: mime,
                                    data,
                                });
                                text.push_str(&format!(
                                    "<resource uri=\"{uri}\">(image attached)</resource>\n"
                                ));
                            } else {
                                text.push_str(&format!(
                                    "<resource uri=\"{uri}\">(binary {mime}, {} bytes, not shown)</resource>\n",
                                    data.len() * 3 / 4
                                ));
                            }
                        }
                    }
                }
                ToolOutput {
                    content: format!(
                        "<mcp_result server=\"{server}\">\n{}</mcp_result>",
                        redact(&truncate_middle(&text, 40_000)).0
                    ),
                    is_error: false,
                    images,
                }
            }
            Err(e) => ToolOutput::err(e.to_string()),
        }
    }
}
