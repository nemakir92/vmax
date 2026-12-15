//! The agent loop: model call → tool calls (permission-checked, hooked, sandboxed, redacted) →
//! results → repeat, with compaction, self-correction nudges, Stop-hook continuation and interrupts.

use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

use crate::compaction;
use crate::hooks::{HookOutcome, Hooks};
use crate::prompt::PLAN_MODE;
use crate::providers::Provider;
use crate::security::permissions::{Decision, PermissionEngine, PermissionMode};
use crate::security::secrets::redact;
use crate::session::SessionStore;
use crate::tools::{Approval, Tool, ToolCtx, ToolOutput};
use crate::types::*;

pub struct Agent {
    pub name: String,
    pub provider: Arc<dyn Provider>,
    pub provider_spec: String,
    pub model: String,
    pub small_model: Option<(Arc<dyn Provider>, String)>,
    pub tools: Vec<Arc<dyn Tool>>,
    pub ctx: ToolCtx,
    pub hooks: Arc<Hooks>,
    pub system_prompt: String,
    pub messages: Vec<Message>,
    pub session: Option<Arc<SessionStore>>,
    pub usage: Usage,
    pub max_turns: usize,
    /// Thinking / effort for this agent (starts from settings; `/effort` and `/think` change it).
    pub reasoning: crate::reasoning::ReasoningSettings,
    failure_counts: HashMap<String, usize>,
    /// Prompt size the provider reported for the latest call (exact, unlike our estimate).
    last_prompt_tokens: usize,
    /// Files changed since the last before-finish checks ran.
    edited: Vec<std::path::PathBuf>,
}

impl Agent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: String,
        provider: Arc<dyn Provider>,
        provider_spec: String,
        model: String,
        tools: Vec<Arc<dyn Tool>>,
        ctx: ToolCtx,
        hooks: Arc<Hooks>,
        system_prompt: String,
        session: Option<Arc<SessionStore>>,
        max_turns: usize,
    ) -> Self {
        let reasoning = ctx.settings.reasoning.clone();
        Self {
            name,
            provider,
            provider_spec,
            model,
            small_model: None,
            tools,
            ctx,
            hooks,
            system_prompt,
            messages: vec![],
            session,
            usage: Usage::default(),
            max_turns,
            reasoning,
            failure_counts: HashMap::new(),
            last_prompt_tokens: 0,
            edited: vec![],
        }
    }

    /// Remove reasoning blocks from the history (e.g. before switching to another model, which
    /// can't verify the previous model's thinking signatures).
    pub fn drop_thinking(&mut self) {
        for m in self.messages.iter_mut() {
            if m.content.iter().any(|b| !b.is_thinking()) {
                m.content.retain(|b| !b.is_thinking());
            } else {
                m.content = vec![ContentBlock::Text {
                    text: "(thinking omitted)".into(),
                }];
            }
        }
    }

    pub fn perms(&self) -> &Arc<PermissionEngine> {
        &self.ctx.perms
    }

    fn emit(&self, e: AgentEvent) {
        (self.ctx.events)(e);
    }

    fn persist(&self, m: &Message) {
        if let Some(s) = &self.session {
            let _ = s.append(m);
        }
    }

    pub fn replace_history(&mut self, msgs: Vec<Message>) {
        self.messages = msgs;
        if let Some(s) = &self.session {
            let _ = s.reset(&self.messages);
        }
    }

    fn push(&mut self, m: Message) {
        // Merge consecutive user messages (e.g. after an interrupted model call).
        if m.role == Role::User {
            if let Some(last) = self.messages.last_mut() {
                if last.role == Role::User {
                    last.content.extend(m.content.clone());
                    if let Some(s) = &self.session {
                        let _ = s.reset(&self.messages);
                    }
                    return;
                }
            }
        }
        self.persist(&m);
        self.messages.push(m);
    }

    fn tool_specs(&self) -> Vec<ToolSpec> {
        self.tools.iter().map(|t| t.spec()).collect()
    }

    fn system(&self) -> String {
        if self.ctx.perms.mode() == PermissionMode::Plan {
            format!("{}{}", self.system_prompt, PLAN_MODE)
        } else {
            self.system_prompt.clone()
        }
    }

    /// Context size used for the compaction decision: the provider's exact count when we have
    /// one, our estimate otherwise (whichever is larger, since new messages came since).
    pub fn context_tokens(&self) -> usize {
        compaction::total_tokens(&self.messages).max(self.last_prompt_tokens)
    }

    /// Manually or automatically compact the conversation.
    ///
    /// Automatic compaction is staged: first old tool output is trimmed (no model call, nothing
    /// the agent said is lost); only if that isn't enough is the older history summarised, by the
    /// small model when one is available. The todo list and the files in play survive either way.
    pub async fn compact(&mut self, focus: Option<&str>) -> Result<()> {
        let before = self.context_tokens();
        let _ = self
            .hooks
            .run("PreCompact", None, json!({"tokens": before}))
            .await;
        let window = self.ctx.settings.context_window;
        if focus.is_none() {
            let mut light = self.messages.clone();
            compaction::elide_old_outputs(&mut light, 8);
            let after = compaction::total_tokens(&light);
            if (after as f32) < window as f32 * 0.5 {
                self.replace_history(light);
                self.last_prompt_tokens = 0;
                self.emit(AgentEvent::Compacted {
                    before_tokens: before,
                    after_tokens: after,
                });
                return Ok(());
            }
        }
        let (p, m) = match &self.small_model {
            Some((p, m)) => (p.clone(), m.clone()),
            None => (self.provider.clone(), self.model.clone()),
        };
        let keep = (window as f32 * 0.15) as usize;
        let mut new = compaction::compact(p.as_ref(), &m, &self.messages, keep, focus).await?;
        if let Some(note) = self.working_set_note() {
            if let Some(first) = new.first_mut() {
                first.content.push(ContentBlock::Text { text: note });
            }
        }
        // Only a summary of those files is left in context: make the agent read them again
        // before editing (the read-before-write guard enforces it).
        self.ctx.read_files.lock().unwrap().clear();
        let after = compaction::total_tokens(&new);
        self.replace_history(new);
        self.last_prompt_tokens = 0;
        self.emit(AgentEvent::Compacted {
            before_tokens: before,
            after_tokens: after,
        });
        Ok(())
    }

    /// What the agent was in the middle of, restated after a summary: todos and files touched.
    fn working_set_note(&self) -> Option<String> {
        let todos = self.ctx.todos.lock().unwrap().clone();
        let mut files: Vec<String> = self
            .ctx
            .read_files
            .lock()
            .unwrap()
            .keys()
            .map(|p| {
                p.strip_prefix(&self.ctx.cwd)
                    .unwrap_or(p)
                    .display()
                    .to_string()
            })
            .collect();
        files.sort();
        files.truncate(40);
        if todos.is_empty() && files.is_empty() {
            return None;
        }
        let mut s = String::from("<working_set>\n");
        if !todos.is_empty() {
            s.push_str("Your todo list:\n");
            for t in &todos {
                s.push_str(&format!(
                    "- [{}] {}\n",
                    t["status"].as_str().unwrap_or("pending"),
                    t["content"].as_str().unwrap_or("")
                ));
            }
        }
        if !files.is_empty() {
            s.push_str("Files you have read or edited (re-read before editing, your memory of them is summarised):\n");
            for f in files {
                s.push_str(&format!("- {f}\n"));
            }
        }
        s.push_str("</working_set>");
        Some(s)
    }

    /// Run one user prompt to completion. Returns the final assistant text.
    pub async fn run(&mut self, prompt: Vec<ContentBlock>) -> Result<String> {
        let base = crate::router::Route {
            provider: self.provider.clone(),
            model: self.model.clone(),
            spec: self.provider_spec.clone(),
        };
        if self.ctx.depth == 0 {
            self.route_prompt(&prompt);
        }
        let result = self.run_prompt(prompt).await;
        // A routed or fallback model lasts for one prompt; the next prompt is routed afresh
        // (a budget downshift is re-applied by `route_prompt`).
        self.switch_model(base);
        result
    }

    /// Start this prompt on the model the router picks, if any.
    fn route_prompt(&mut self, prompt: &[ContentBlock]) {
        let text: String = prompt
            .iter()
            .filter_map(|b| match b {
                ContentBlock::Text { text } => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n");
        let has_images = prompt
            .iter()
            .any(|b| matches!(b, ContentBlock::Image { .. }));
        let Some((spec, why)) = self.ctx.router.choose(&text, has_images) else {
            return;
        };
        if spec == self.provider_spec {
            return;
        }
        match self.ctx.router.resolve(&spec) {
            Ok(r) => {
                self.switch_model(r);
                self.emit(AgentEvent::Notice {
                    message: format!("router: {spec} for this prompt ({why})"),
                });
            }
            Err(e) => self.emit(AgentEvent::Notice {
                message: format!(
                    "router: can't use {spec} ({why}): {e}; staying on {}",
                    self.provider_spec
                ),
            }),
        }
    }

    /// Point this agent at another model, dropping thinking the new model can't verify.
    fn switch_model(&mut self, r: crate::router::Route) {
        if r.spec == self.provider_spec && r.model == self.model {
            return;
        }
        if r.model != self.model {
            self.drop_thinking();
        }
        self.provider = r.provider;
        self.model = r.model;
        self.provider_spec = r.spec;
    }

    /// Switch to the next configured fallback that can be built. Returns its spec.
    fn next_fallback(&mut self, tried: &mut Vec<String>) -> Option<String> {
        for spec in self.ctx.router.fallbacks_after(tried) {
            tried.push(spec.clone());
            match self.ctx.router.resolve(&spec) {
                Ok(r) => {
                    self.switch_model(r);
                    return Some(spec);
                }
                Err(e) => self.emit(AgentEvent::Notice {
                    message: format!("router: fallback {spec} unavailable: {e}"),
                }),
            }
        }
        None
    }

    async fn run_prompt(&mut self, prompt: Vec<ContentBlock>) -> Result<String> {
        self.ctx.cancel.reset();
        let prompt_text: String = prompt
            .iter()
            .filter_map(|b| {
                if let ContentBlock::Text { text } = b {
                    Some(text.as_str())
                } else {
                    None
                }
            })
            .collect();
        let mut content = prompt;
        match self
            .hooks
            .run("UserPromptSubmit", None, json!({"prompt": prompt_text}))
            .await
        {
            HookOutcome::Block(r) => {
                return Err(anyhow!("prompt blocked by UserPromptSubmit hook: {r}"))
            }
            HookOutcome::Continue { context: Some(c) } => content.push(ContentBlock::Text {
                text: format!("<hook_context>\n{c}\n</hook_context>"),
            }),
            _ => {}
        }
        self.ctx
            .checkpoints
            .begin(&prompt_text, self.messages.len());
        self.push(Message {
            role: Role::User,
            content,
        });
        // "ultrathink" in the prompt raises this request's effort to max.
        let mut reasoning = self.reasoning.request();
        if self.reasoning.keywords && self.reasoning.thinking != crate::reasoning::ThinkingMode::Off
        {
            if let Some(e) = crate::reasoning::keyword_effort(&prompt_text) {
                reasoning.effort = Some(e);
                self.emit(AgentEvent::Notice {
                    message: format!("effort {e} for this request"),
                });
            }
        }

        let mut turns = 0;
        let mut check_rounds = 0;
        let mut stop_hook_rounds = 0;
        let mut continuation_nudges = 0;
        loop {
            if turns >= self.max_turns {
                let msg = format!(
                    "Stopped after reaching the maximum of {} turns.",
                    self.max_turns
                );
                self.emit(AgentEvent::Notice {
                    message: msg.clone(),
                });
                return Ok(msg);
            }
            turns += 1;

            let limit = (self.ctx.settings.context_window as f32
                * self.ctx.settings.compact_threshold) as usize;
            if self.context_tokens() > limit {
                if let Err(e) = self.compact(None).await {
                    self.emit(AgentEvent::Notice {
                        message: format!("auto-compaction failed: {e}"),
                    });
                }
            }

            // Deliver team / user messages that arrived while working (steering).
            if self.ctx.team.is_member(&self.name) {
                let mails = self.ctx.team.take_mail(&self.name);
                if !mails.is_empty() {
                    let content = crate::team::mail_to_content(mails, &self.name);
                    self.push(Message {
                        role: Role::User,
                        content,
                    });
                }
            }
            match self.ctx.budget.check() {
                crate::budget::Verdict::Stop(msg) => {
                    self.emit(AgentEvent::Notice {
                        message: msg.clone(),
                    });
                    return Ok(msg);
                }
                crate::budget::Verdict::Warn(msg) => {
                    self.emit(AgentEvent::Notice { message: msg });
                    if let Some(spec) = self.ctx.router.downshift() {
                        match self.ctx.router.resolve(&spec) {
                            Ok(r) => {
                                self.switch_model(r);
                                self.emit(AgentEvent::Notice {
                                    message: format!(
                                        "router: budget warning reached, using {spec} for the rest of the session"
                                    ),
                                });
                            }
                            Err(e) => self.emit(AgentEvent::Notice {
                                message: format!("router: can't switch to {spec}: {e}"),
                            }),
                        }
                    }
                }
                crate::budget::Verdict::Ok => {}
            }
            let mut tried = vec![self.provider_spec.clone()];
            let (resp, call_ms) = loop {
                let req = CompletionRequest {
                    model: self.model.clone(),
                    system: self.system(),
                    messages: self.messages.clone(),
                    tools: self.tool_specs(),
                    max_tokens: self.ctx.settings.max_output_tokens,
                    cache_key: self
                        .session
                        .as_ref()
                        .map(|s| format!("{}:{}", s.id, self.name)),
                    reasoning: Some(reasoning),
                };
                let call_started = std::time::Instant::now();
                let resp = if self.ctx.settings.stream {
                    let events = self.ctx.events.clone();
                    let agent = self.name.clone();
                    let show = reasoning.show;
                    let on = move |d: crate::providers::StreamDelta| match d {
                        crate::providers::StreamDelta::Text(text) => {
                            events(AgentEvent::TextDelta {
                                agent: agent.clone(),
                                text,
                            })
                        }
                        crate::providers::StreamDelta::Thinking(text) => {
                            if show {
                                events(AgentEvent::ThinkingDelta {
                                    agent: agent.clone(),
                                    text,
                                })
                            }
                        }
                        crate::providers::StreamDelta::Reset => events(AgentEvent::StreamReset {
                            agent: agent.clone(),
                        }),
                    };
                    tokio::select! {
                        r = self.provider.stream(&req, &on) => r,
                        _ = self.ctx.cancel.cancelled() => return Err(anyhow!("interrupted")),
                    }
                } else {
                    tokio::select! {
                        r = self.provider.complete(&req) => r,
                        _ = self.ctx.cancel.cancelled() => return Err(anyhow!("interrupted")),
                    }
                };
                let call_ms = call_started.elapsed().as_millis() as u64;
                match resp {
                    Ok(r) => break (r, call_ms),
                    Err(e) => {
                        if let Some(a) = &self.ctx.audit {
                            a.record(
                            "model_error",
                            json!({"agent": self.name, "model": self.provider_spec, "ms": call_ms,
                                   "error_kind": error_kind(&e)}),
                        );
                            a.count(
                                "vmax.model.errors",
                                &[
                                    ("model", self.provider_spec.as_str()),
                                    ("kind", error_kind(&e)),
                                ],
                                1.0,
                            );
                        }
                        if crate::router::is_failover_error(&e) {
                            let failed = self.provider_spec.clone();
                            if let Some(next) = self.next_fallback(&mut tried) {
                                if self.ctx.settings.stream {
                                    self.emit(AgentEvent::StreamReset {
                                        agent: self.name.clone(),
                                    });
                                }
                                self.emit(AgentEvent::Notice {
                                    message: format!(
                                        "router: {failed} failed ({}), switching to {next}",
                                        error_kind(&e)
                                    ),
                                });
                                continue;
                            }
                        }
                        return Err(e);
                    }
                }
            };
            self.usage += resp.usage;
            self.last_prompt_tokens = resp.usage.input_tokens as usize;
            if let Some(price) = crate::pricing::lookup(&self.ctx.settings, &self.provider_spec) {
                self.ctx
                    .budget
                    .add(crate::pricing::cost(&resp.usage, &price));
            }
            if let Some(a) = &self.ctx.audit {
                let u = resp.usage;
                let m = self.provider_spec.as_str();
                a.count(
                    "vmax.tokens",
                    &[("model", m), ("type", "input")],
                    u.input_tokens as f64,
                );
                a.count(
                    "vmax.tokens",
                    &[("model", m), ("type", "output")],
                    u.output_tokens as f64,
                );
                a.count(
                    "vmax.tokens",
                    &[("model", m), ("type", "cache_read")],
                    u.cache_read_tokens as f64,
                );
                let cost = crate::pricing::lookup(&self.ctx.settings, m)
                    .map(|price| crate::pricing::cost(&u, &price));
                if let Some(c) = cost {
                    a.count("vmax.cost.usd", &[("model", m)], c);
                }
                a.record(
                    "model_call",
                    json!({"agent": self.name, "model": m, "input_tokens": u.input_tokens,
                    "output_tokens": u.output_tokens, "cache_read_tokens": u.cache_read_tokens,
                    "cache_write_tokens": u.cache_write_tokens,
                    "reasoning_tokens": u.reasoning_tokens, "ms": call_ms, "cost_usd": cost}),
                );
            }
            self.emit(AgentEvent::Usage {
                agent: self.name.clone(),
                usage: resp.usage,
                model: self.provider_spec.clone(),
            });

            let thought = resp.thinking();
            if reasoning.show && !thought.trim().is_empty() {
                self.emit(AgentEvent::Thinking {
                    agent: self.name.clone(),
                    text: thought,
                });
            }
            let text: String = resp
                .content
                .iter()
                .filter_map(|b| {
                    if let ContentBlock::Text { text } = b {
                        Some(text.as_str())
                    } else {
                        None
                    }
                })
                .collect();
            if !text.trim().is_empty() {
                self.emit(AgentEvent::AssistantText {
                    agent: self.name.clone(),
                    text: text.clone(),
                });
            }
            let calls: Vec<(String, String, Value)> = resp
                .content
                .iter()
                .filter_map(|b| {
                    if let ContentBlock::ToolUse { id, name, input } = b {
                        Some((id.clone(), name.clone(), input.clone()))
                    } else {
                        None
                    }
                })
                .collect();
            if resp.content.is_empty() {
                self.push(Message {
                    role: Role::Assistant,
                    content: vec![ContentBlock::Text {
                        text: "(no response)".into(),
                    }],
                });
            } else {
                self.push(Message {
                    role: Role::Assistant,
                    content: resp.content.clone(),
                });
            }

            if calls.is_empty() {
                if resp.stop_reason == StopReason::MaxTokens && continuation_nudges < 3 {
                    continuation_nudges += 1;
                    self.push(Message::user_text("Your response was cut off by the output limit. Continue exactly where you left off."));
                    continue;
                }
                // Configured checks (lint, type-check, tests) on what was edited; failures go back
                // to the agent. Bounded so a check that can't pass doesn't loop forever.
                if !self.edited.is_empty() && check_rounds < 3 {
                    let root = self.ctx.cwd.clone();
                    let edited = std::mem::take(&mut self.edited);
                    let todo = crate::checks::select(
                        &self.ctx.settings.checks,
                        crate::config::CheckWhen::BeforeFinish,
                        &edited,
                        &root,
                    );
                    if !todo.is_empty() {
                        let results = crate::checks::run(&todo, &self.ctx, &self.name).await;
                        if let Some(fb) = crate::checks::feedback(&results) {
                            check_rounds += 1;
                            // Re-check the same files after the fix.
                            self.edited = edited;
                            self.push(Message::user_text(format!(
                                "{fb}\nThese automatic checks failed after your changes. Fix the problems (don't disable or skip the checks), then finish."
                            )));
                            continue;
                        }
                    }
                } else if check_rounds >= 3 {
                    self.edited.clear();
                }
                // Stop hook can deterministically force the agent to keep going (e.g. until tests pass).
                let event = if self.ctx.depth > 0 {
                    "SubagentStop"
                } else {
                    "Stop"
                };
                if stop_hook_rounds < 5 {
                    if let HookOutcome::Block(reason) = self
                        .hooks
                        .run(event, None, json!({"last_message": text}))
                        .await
                    {
                        stop_hook_rounds += 1;
                        self.push(Message::user_text(format!("<stop_hook_feedback>\n{reason}\n</stop_hook_feedback>\nAddress this before finishing.")));
                        continue;
                    }
                }
                self.emit(AgentEvent::Done {
                    agent: self.name.clone(),
                    result: text.clone(),
                    turns,
                });
                return Ok(text);
            }

            let edits_before = self.edited.len();
            let mut results = self.execute_calls(calls).await;
            if self.edited.len() > edits_before {
                let batch: Vec<std::path::PathBuf> = self.edited[edits_before..].to_vec();
                let todo = crate::checks::select(
                    &self.ctx.settings.checks,
                    crate::config::CheckWhen::AfterEdit,
                    &batch,
                    &self.ctx.cwd,
                );
                if !todo.is_empty() {
                    let r = crate::checks::run(&todo, &self.ctx, &self.name).await;
                    if let Some(fb) = crate::checks::feedback(&r) {
                        results.push(ContentBlock::Text {
                            text: format!("{fb}Automatic checks found problems after these edits."),
                        });
                    }
                }
                // Compiler errors from the language server, so mistakes surface immediately.
                if let Some(lsp) = self.ctx.lsp.clone() {
                    if let Some(errs) = lsp.errors_after_edit(&batch).await {
                        let id = format!("diag_{}", uuid::Uuid::new_v4().simple());
                        self.emit(AgentEvent::ToolStart {
                            agent: self.name.clone(),
                            id: id.clone(),
                            name: "Diagnostics".into(),
                            input: json!({"files": batch.iter().map(|p| crate::lsp::rel(&self.ctx.cwd, p)).collect::<Vec<_>>()}),
                        });
                        self.emit(AgentEvent::ToolEnd {
                            agent: self.name.clone(),
                            id,
                            name: "Diagnostics".into(),
                            output: errs.clone(),
                            is_error: true,
                        });
                        results.push(ContentBlock::Text {
                            text: format!("<diagnostics source=\"language server\">\n{errs}\n</diagnostics>\nThe language server reports these errors in the files you just changed. Fix them unless they are expected mid-refactor."),
                        });
                    }
                }
            }
            self.push(Message {
                role: Role::User,
                content: results,
            });
            if self.ctx.cancel.is_cancelled() {
                return Err(anyhow!("interrupted"));
            }
        }
    }

    async fn execute_calls(&mut self, calls: Vec<(String, String, Value)>) -> Vec<ContentBlock> {
        let all_safe = calls.iter().all(|(_, n, _)| {
            self.tools
                .iter()
                .find(|t| t.name() == *n)
                .map(|t| t.concurrency_safe())
                .unwrap_or(true)
        });
        let outputs: Vec<ToolOutput> = if all_safe && calls.len() > 1 {
            futures::future::join_all(
                calls
                    .iter()
                    .map(|(id, n, i)| self.execute_one(id, n, i.clone())),
            )
            .await
        } else {
            let mut v = vec![];
            for (id, n, i) in &calls {
                if self.ctx.cancel.is_cancelled() {
                    v.push(ToolOutput::err("interrupted by user before running"));
                    continue;
                }
                v.push(self.execute_one(id, n, i.clone()).await);
            }
            v
        };
        let mut blocks = vec![];
        for ((id, name, input), mut out) in calls.into_iter().zip(outputs) {
            if !out.is_error {
                if let Some(t) = self.tools.iter().find(|t| t.name() == name) {
                    if t.kind() == crate::security::permissions::ToolKind::Edit {
                        for subj in t.subjects(&input, &self.ctx) {
                            if let crate::security::permissions::Subject::Path(p) = subj {
                                if !self.edited.contains(&p) {
                                    self.edited.push(p);
                                }
                            }
                        }
                    }
                }
            }
            // Self-correction: nudge when the same call keeps failing.
            let key = format!("{name}:{input}");
            if out.is_error {
                let c = self.failure_counts.entry(key).or_insert(0);
                *c += 1;
                if *c >= 3 {
                    out.content.push_str("\n\n[This identical call has now failed 3+ times. Stop repeating it: re-read the relevant files, reconsider the root cause, and try a different approach.]");
                }
            } else {
                self.failure_counts.remove(&key);
            }
            blocks.push(ContentBlock::ToolResult {
                tool_use_id: id,
                content: out.content,
                is_error: out.is_error,
                images: out.images,
            });
        }
        blocks
    }

    async fn execute_one(&self, id: &str, name: &str, input: Value) -> ToolOutput {
        let Some(tool) = self.tools.iter().find(|t| t.name() == name).cloned() else {
            return ToolOutput::err(format!(
                "unknown tool '{name}'. Available: {}",
                self.tools
                    .iter()
                    .map(|t| t.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        };
        if let Some(raw) = input.get("_raw_arguments") {
            return ToolOutput::err(format!("tool arguments were not valid JSON: {raw}"));
        }
        let ctx = &self.ctx;
        let subject = tool.subject(&input, ctx);
        // Every subject is checked; the strictest answer wins (any deny, else any ask).
        let mut decision = Decision::Allow;
        for subj in tool.subjects(&input, ctx) {
            match ctx.perms.evaluate(name, tool.kind(), &subj) {
                Decision::Deny(r) => {
                    decision = Decision::Deny(r);
                    break;
                }
                Decision::Ask(r) if decision == Decision::Allow => decision = Decision::Ask(r),
                _ => {}
            }
        }

        match self
            .hooks
            .run(
                "PreToolUse",
                Some(name),
                json!({"tool_name": name, "tool_input": input}),
            )
            .await
        {
            HookOutcome::Block(r) => {
                self.emit(AgentEvent::PermissionDenied {
                    agent: self.name.clone(),
                    tool: name.into(),
                    reason: r.clone(),
                });
                return ToolOutput::err(format!("Blocked by PreToolUse hook: {r}"));
            }
            HookOutcome::Allow => {
                if matches!(decision, Decision::Ask(_)) {
                    decision = Decision::Allow;
                }
            }
            _ => {}
        }

        let audit = ctx.audit.clone();
        // What the call touched, secrets redacted (a command line can carry a token).
        let subject_s = redact(&match &subject {
            crate::security::permissions::Subject::Path(p) => p.display().to_string(),
            crate::security::permissions::Subject::Command(c) => c.clone(),
            crate::security::permissions::Subject::Domain(d) => d.clone(),
            crate::security::permissions::Subject::None => String::new(),
        })
        .0;
        let asked = std::time::Instant::now();
        let rec = |a: &crate::audit::Audit, decision: &str, reason: &str| {
            let waited = matches!(
                decision,
                "approved_once" | "approved_always" | "denied_by_user"
            );
            a.record(
                "tool_decision",
                json!({"agent": self.name, "tool": name, "subject": subject_s, "decision": decision,
                       "reason": reason, "mode": format!("{:?}", ctx.perms.mode()), "input": a.tool_input(&input),
                       "wait_ms": waited.then(|| asked.elapsed().as_millis() as u64)}),
            );
            a.count(
                "vmax.tool.decisions",
                &[("tool", name), ("decision", decision)],
                1.0,
            );
        };
        match decision {
            Decision::Deny(r) => {
                if let Some(a) = &audit {
                    rec(a, "deny", &r);
                }
                self.emit(AgentEvent::PermissionDenied {
                    agent: self.name.clone(),
                    tool: name.into(),
                    reason: r.clone(),
                });
                return ToolOutput::err(format!("Permission denied: {r}"));
            }
            Decision::Ask(reason) => {
                let rule = PermissionEngine::suggest_rule(name, tool.kind(), &subject);
                let preview = tool.preview(&input, ctx);
                let files = tool.proposed(&input, ctx);
                match ctx
                    .approver
                    .approve_tool_with_preview(crate::tools::ApprovalRequest {
                        agent: &self.name,
                        tool: name,
                        summary: &tool.summarize(&input),
                        reason: &reason,
                        always_rule: &rule,
                        preview: preview.as_deref(),
                        files: &files,
                    })
                    .await
                {
                    Approval::Once => {
                        if let Some(a) = &audit {
                            rec(a, "approved_once", &reason);
                        }
                    }
                    Approval::Always => {
                        if let Some(a) = &audit {
                            rec(a, "approved_always", &format!("{reason}; rule {rule}"));
                        }
                        ctx.perms.allow_for_session(&rule)
                    }
                    Approval::Deny(fb) => {
                        if let Some(a) = &audit {
                            rec(a, "denied_by_user", fb.as_deref().unwrap_or(""));
                        }
                        self.emit(AgentEvent::PermissionDenied {
                            agent: self.name.clone(),
                            tool: name.into(),
                            reason: "denied by user".into(),
                        });
                        return ToolOutput::err(match fb {
                        Some(f) if !f.is_empty() => format!("The user denied this tool call and said: {f}"),
                        _ => "The user denied this tool call. Do not retry it; ask how to proceed or take another approach.".into(),
                    });
                    }
                }
            }
            Decision::Allow => {
                if let Some(a) = &audit {
                    rec(a, "allow", "");
                }
            }
        }

        let started = std::time::Instant::now();
        self.emit(AgentEvent::ToolStart {
            agent: self.name.clone(),
            id: id.into(),
            name: name.into(),
            input: input.clone(),
        });
        let mut out = tool.call(input.clone(), ctx).await;

        match self.hooks.run("PostToolUse", Some(name), json!({"tool_name": name, "tool_input": input, "tool_output": out.content, "is_error": out.is_error})).await {
            HookOutcome::Block(r) => {
                out.content.push_str(&format!("\n\n<post_tool_hook_feedback>\n{r}\n</post_tool_hook_feedback>"));
                out.is_error = true;
            }
            HookOutcome::Continue { context: Some(c) } => out.content.push_str(&format!("\n\n<post_tool_hook_output>\n{c}\n</post_tool_hook_output>")),
            _ => {}
        }

        let (clean, hits) = redact(&out.content);
        out.content = if hits > 0 {
            format!("{clean}\n[{hits} secret(s) redacted]")
        } else {
            clean
        };
        if let Some(a) = &audit {
            a.record(
                "tool_result",
                json!({"agent": self.name, "tool": name, "subject": subject_s, "is_error": out.is_error,
                       "ms": started.elapsed().as_millis() as u64, "output_bytes": out.content.len()}),
            );
            a.count(
                "vmax.tool.calls",
                &[
                    ("tool", name),
                    ("result", if out.is_error { "error" } else { "ok" }),
                ],
                1.0,
            );
        }
        self.emit(AgentEvent::ToolEnd {
            agent: self.name.clone(),
            id: id.into(),
            name: name.into(),
            output: out.content.clone(),
            is_error: out.is_error,
        });
        out
    }

    /// Rewind files and conversation to the start of checkpoint `index`.
    pub fn rewind(&mut self, index: usize) -> Result<Vec<std::path::PathBuf>> {
        let (mc, files) = self.ctx.checkpoints.rewind(index)?;
        let mut msgs = self.messages.clone();
        msgs.truncate(mc);
        self.replace_history(msgs);
        self.ctx.read_files.lock().unwrap().clear();
        Ok(files)
    }
}

/// A short, stable category for a failed model call (no message text: it may echo content).
pub fn error_kind(e: &anyhow::Error) -> &'static str {
    let s = format!("{e:#}").to_ascii_lowercase();
    if s.contains("429") || s.contains("rate limit") || s.contains("rate_limit") {
        "rate_limit"
    } else if s.contains("529") || s.contains("overloaded") {
        "overloaded"
    } else if s.contains("401")
        || s.contains("403")
        || s.contains("api key")
        || s.contains("authentication")
    {
        "auth"
    } else if s.contains("timed out") || s.contains("timeout") {
        "timeout"
    } else if s.contains("context")
        && (s.contains("too long") || s.contains("length") || s.contains("exceed"))
    {
        "context_length"
    } else if s.contains(" 400")
        || s.contains("400 ")
        || s.contains("invalid_request")
        || s.contains("bad request")
    {
        "bad_request"
    } else if s.contains(" 5")
        && (s.contains("500") || s.contains("502") || s.contains("503") || s.contains("504"))
    {
        "server"
    } else if s.contains("connect") || s.contains("dns") || s.contains("network") {
        "network"
    } else {
        "other"
    }
}
