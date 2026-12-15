//! Full-screen terminal UI: scrolling transcript, multi-line input box, inline approval panels
//! with diff previews, a spinner and a status line (model · context · cost · branch · mode).
//!
//! Agents run as background actors; their events and approval requests arrive on one channel,
//! so the screen stays live while they work and you can keep typing to steer them.

pub mod input;
pub mod markdown;
pub mod theme;
pub mod view;
pub mod wrap;

use anyhow::Result;
use crossterm::event::{
    DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture, Event,
    EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, KeyboardEnhancementFlags,
    MouseEventKind, PopKeyboardEnhancementFlags, PushKeyboardEnhancementFlags,
};
use crossterm::{execute, terminal};
use futures::StreamExt;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Paragraph};
use ratatui::{DefaultTerminal, Frame};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

use crate::session::{launch, Flow, Session, Ui, COMMANDS};
use crate::tracker::{fmt_tokens, short_input};
use crate::Cli;
use input::TextInput;
use view::{Entry, Kind};
use vmax_core::security::permissions::PermissionMode;
use vmax_core::tools::{Approval, ApprovalRequest, Approver};
use vmax_core::types::AgentEvent;
use wrap::{truncate_line, width_of, wrap};

// ───────────────────────────── channel between agents and the screen ─────────────────────────────

enum UiMsg {
    Agent(AgentEvent),
    Ask(Ask),
    Print(String),
    Focus(String),
    Notice(String),
    Exit,
}

enum Ask {
    Tool {
        agent: String,
        tool: String,
        summary: String,
        reason: String,
        rule: String,
        preview: Option<String>,
        tx: oneshot::Sender<Approval>,
    },
    Plan {
        plan: String,
        tx: oneshot::Sender<Option<PermissionMode>>,
    },
    Confirm {
        question: String,
        tx: oneshot::Sender<bool>,
    },
}

struct TuiApprover {
    tx: mpsc::UnboundedSender<UiMsg>,
}

#[async_trait::async_trait]
impl Approver for TuiApprover {
    async fn approve_tool(
        &self,
        agent: &str,
        tool: &str,
        summary: &str,
        reason: &str,
        rule: &str,
    ) -> Approval {
        self.approve_tool_with_preview(ApprovalRequest {
            agent,
            tool,
            summary,
            reason,
            always_rule: rule,
            preview: None,
            files: &[],
        })
        .await
    }

    async fn approve_tool_with_preview(&self, r: ApprovalRequest<'_>) -> Approval {
        let (tx, rx) = oneshot::channel();
        let ask = Ask::Tool {
            agent: r.agent.into(),
            tool: r.tool.into(),
            summary: r.summary.into(),
            reason: r.reason.into(),
            rule: r.always_rule.into(),
            preview: r.preview.map(str::to_string),
            tx,
        };
        if self.tx.send(UiMsg::Ask(ask)).is_err() {
            return Approval::Deny(Some("the interface closed".into()));
        }
        rx.await.unwrap_or(Approval::Deny(None))
    }

    async fn approve_plan(&self, plan: &str) -> Option<PermissionMode> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(UiMsg::Ask(Ask::Plan {
                plan: plan.to_string(),
                tx,
            }))
            .ok()?;
        rx.await.ok().flatten()
    }
}

#[derive(Clone)]
struct TuiUi {
    tx: mpsc::UnboundedSender<UiMsg>,
    focus: Arc<Mutex<String>>,
}

#[async_trait::async_trait]
impl Ui for TuiUi {
    fn print(&self, s: &str) {
        let _ = self.tx.send(UiMsg::Print(s.to_string()));
    }
    async fn confirm(&self, question: &str) -> bool {
        let (tx, rx) = oneshot::channel();
        if self
            .tx
            .send(UiMsg::Ask(Ask::Confirm {
                question: question.to_string(),
                tx,
            }))
            .is_err()
        {
            return false;
        }
        rx.await.unwrap_or(false)
    }
    fn focus(&self) -> String {
        self.focus.lock().unwrap().clone()
    }
    fn set_focus(&self, agent: &str) {
        *self.focus.lock().unwrap() = agent.to_string();
        let _ = self.tx.send(UiMsg::Focus(agent.to_string()));
    }
}

// ───────────────────────────── terminal setup / teardown ─────────────────────────────

fn enter(mouse: bool) -> Result<DefaultTerminal> {
    let t = ratatui::init();
    execute!(std::io::stdout(), EnableBracketedPaste)?;
    if mouse {
        execute!(std::io::stdout(), EnableMouseCapture)?;
    }
    if terminal::supports_keyboard_enhancement().unwrap_or(false) {
        let _ = execute!(
            std::io::stdout(),
            PushKeyboardEnhancementFlags(KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES)
        );
    }
    Ok(t)
}

fn leave() {
    let _ = execute!(
        std::io::stdout(),
        PopKeyboardEnhancementFlags,
        DisableMouseCapture,
        DisableBracketedPaste
    );
    ratatui::restore();
}

// ───────────────────────────── input history ─────────────────────────────

fn history_path() -> PathBuf {
    vmax_core::config::vmax_home().join("history.txt")
}

fn load_history() -> Vec<String> {
    let Ok(s) = std::fs::read_to_string(history_path()) else {
        return vec![];
    };
    let mut v: Vec<String> = s
        .lines()
        .map(|l| serde_json::from_str::<String>(l).unwrap_or_else(|_| l.to_string()))
        .collect();
    if v.len() > 1000 {
        v.drain(..v.len() - 1000);
    }
    v
}

fn append_history(line: &str) {
    use std::io::Write;
    let p = history_path();
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    if let Ok(mut f) = o.open(&p) {
        let _ = writeln!(f, "{}", serde_json::to_string(line).unwrap_or_default());
    }
}

// ───────────────────────────── app state ─────────────────────────────

struct App {
    session: Session,
    ui: TuiUi,
    entries: Vec<Entry>,
    tool_at: HashMap<String, usize>,
    /// Entry index of each agent's reply that is still streaming in.
    streaming: HashMap<String, usize>,
    /// Agent → index of its live thinking entry.
    thinking: HashMap<String, usize>,
    input: TextInput,
    /// Lines scrolled up from the bottom (0 = following the newest output).
    scroll: usize,
    expand: bool,
    asks: VecDeque<Ask>,
    /// Set while typing "what to do instead" after denying a tool call.
    feedback: Option<TextInput>,
    history: Vec<String>,
    hist_pos: Option<usize>,
    draft: String,
    completion: usize,
    run_started: HashMap<String, Instant>,
    branch: Option<String>,
    branch_at: Instant,
    notice: Option<String>,
    flash: Option<(String, Instant)>,
    ctrl_c_at: Option<Instant>,
    frame: usize,
    mouse: bool,
    context_window: usize,
    model: String,
    sandbox: String,
    quit: bool,
}

impl App {
    fn focus(&self) -> String {
        self.ui.focus()
    }

    fn push(&mut self, agent: &str, kind: Kind) {
        self.entries.push(Entry::new(agent, kind));
    }

    fn print(&mut self, s: &str) {
        self.push("", Kind::Ansi(s.to_string()));
    }

    fn flash(&mut self, s: impl Into<String>) {
        self.flash = Some((s.into(), Instant::now()));
    }

    /// An entry was inserted at `at`: move every stored index at or after it.
    fn shift_indexes(&mut self, at: usize) {
        for m in [&mut self.tool_at, &mut self.streaming, &mut self.thinking] {
            for i in m.values_mut() {
                if *i >= at {
                    *i += 1;
                }
            }
        }
    }

    /// The agent moved on from thinking (text or a tool call started): stop the animation.
    fn end_thinking(&mut self, agent: &str) {
        if let Some(&i) = self.thinking.get(agent) {
            if let Some(Entry {
                kind: Kind::Thinking { started, took, .. },
                ..
            }) = self.entries.get_mut(i)
            {
                if took.is_none() {
                    *took = Some(started.elapsed());
                }
                self.entries[i].invalidate();
            }
        }
    }

    fn on_agent(&mut self, e: AgentEvent) {
        match e {
            AgentEvent::ThinkingDelta { agent, text } => {
                if let Some(&i) = self.thinking.get(&agent) {
                    if let Some(Entry {
                        kind:
                            Kind::Thinking {
                                text: t,
                                took: None,
                                ..
                            },
                        ..
                    }) = self.entries.get_mut(i)
                    {
                        t.push_str(&text);
                        self.entries[i].invalidate();
                        return;
                    }
                }
                self.thinking.insert(agent.clone(), self.entries.len());
                self.push(
                    &agent,
                    Kind::Thinking {
                        text,
                        started: Instant::now(),
                        took: None,
                    },
                );
            }
            AgentEvent::Thinking { agent, text } => {
                // Final text for the block that streamed, or a new block (no streaming).
                if let Some(i) = self.thinking.remove(&agent) {
                    if let Some(Entry {
                        kind:
                            Kind::Thinking {
                                text: t,
                                started,
                                took,
                            },
                        ..
                    }) = self.entries.get_mut(i)
                    {
                        *t = text;
                        if took.is_none() {
                            *took = Some(started.elapsed());
                        }
                        self.entries[i].invalidate();
                        return;
                    }
                }
                // Keep it before the reply text that has already streamed.
                let at = self
                    .streaming
                    .get(&agent)
                    .copied()
                    .unwrap_or(self.entries.len());
                let entry = Entry::new(
                    &agent,
                    Kind::Thinking {
                        text,
                        started: Instant::now(),
                        took: Some(std::time::Duration::ZERO),
                    },
                );
                if at < self.entries.len() {
                    self.entries.insert(at, entry);
                    self.shift_indexes(at);
                } else {
                    self.entries.push(entry);
                }
            }
            AgentEvent::TextDelta { agent, text } => {
                self.end_thinking(&agent);
                if let Some(&i) = self.streaming.get(&agent) {
                    if let Some(Entry {
                        kind: Kind::Assistant(t),
                        ..
                    }) = self.entries.get_mut(i)
                    {
                        t.push_str(&text);
                        self.entries[i].invalidate();
                        return;
                    }
                }
                self.streaming.insert(agent.clone(), self.entries.len());
                self.push(&agent, Kind::Assistant(text));
            }
            AgentEvent::StreamReset { agent } => {
                if let Some(i) = self.thinking.get(&agent).copied() {
                    if let Some(Entry {
                        kind: Kind::Thinking { text, took, .. },
                        ..
                    }) = self.entries.get_mut(i)
                    {
                        text.clear();
                        *took = None;
                    }
                    if let Some(e) = self.entries.get_mut(i) {
                        e.invalidate();
                    }
                }
                if let Some(i) = self.streaming.get(&agent).copied() {
                    if let Some(Entry {
                        kind: Kind::Assistant(t),
                        ..
                    }) = self.entries.get_mut(i)
                    {
                        t.clear();
                    }
                    if let Some(e) = self.entries.get_mut(i) {
                        e.invalidate();
                    }
                }
            }
            AgentEvent::AssistantText { agent, text } => {
                if let Some(i) = self.streaming.remove(&agent) {
                    if let Some(Entry {
                        kind: Kind::Assistant(t),
                        ..
                    }) = self.entries.get_mut(i)
                    {
                        *t = text;
                        self.entries[i].invalidate();
                        return;
                    }
                }
                if !text.trim().is_empty() {
                    self.push(&agent, Kind::Assistant(text))
                }
            }
            AgentEvent::ToolStart {
                agent,
                id,
                name,
                input,
            } => {
                self.streaming.remove(&agent);
                self.end_thinking(&agent);
                self.thinking.remove(&agent);
                if name == "TodoWrite" {
                    let items = input["todos"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                        .iter()
                        .map(|t| {
                            (
                                t["status"].as_str().unwrap_or("pending").to_string(),
                                t["content"].as_str().unwrap_or("").to_string(),
                            )
                        })
                        .collect();
                    self.push(&agent, Kind::Todos(items));
                    return;
                }
                let summary: String = short_input(&name, &input).chars().take(160).collect();
                self.tool_at.insert(id, self.entries.len());
                self.push(
                    &agent,
                    Kind::Tool {
                        name,
                        summary,
                        output: None,
                        is_error: false,
                        started: Instant::now(),
                        took: None,
                    },
                );
            }
            AgentEvent::ToolEnd {
                id,
                output: out,
                is_error: err,
                ..
            } => {
                if let Some(&i) = self.tool_at.get(&id) {
                    if let Some(entry) = self.entries.get_mut(i) {
                        if let Kind::Tool {
                            output,
                            is_error,
                            started,
                            took,
                            ..
                        } = &mut entry.kind
                        {
                            *output = Some(out);
                            *is_error = err;
                            *took = Some(started.elapsed());
                        }
                        entry.invalidate();
                    }
                    self.tool_at.remove(&id);
                }
            }
            AgentEvent::PermissionDenied {
                agent,
                tool,
                reason,
            } => self.push(&agent, Kind::Denied { tool, reason }),
            AgentEvent::TeamMessage { from, to, text } if from != "user" => {
                self.push("", Kind::Message { from, to, text })
            }
            AgentEvent::Notice { message } => {
                self.print(&format!("\x1b[2m{message}\x1b[0m"));
            }
            AgentEvent::Compacted {
                before_tokens,
                after_tokens,
            } => self.print(&format!(
                "\x1b[2m⟳ context compacted: ~{} → ~{} tokens\x1b[0m",
                fmt_tokens(before_tokens as u64),
                fmt_tokens(after_tokens as u64)
            )),
            AgentEvent::AgentStatus {
                agent,
                status,
                detail,
            } => {
                match status.as_str() {
                    "running" => {
                        self.run_started
                            .entry(agent.clone())
                            .or_insert_with(Instant::now);
                    }
                    _ => {
                        self.run_started.remove(&agent);
                        self.streaming.remove(&agent);
                    }
                }
                if status == "stopped" && agent != "main" {
                    let d = if detail.is_empty() {
                        String::new()
                    } else {
                        format!(": {detail}")
                    };
                    self.push(
                        &agent,
                        Kind::Ansi(format!("\x1b[2m■ {agent} stopped{d}\x1b[0m")),
                    );
                }
            }
            _ => {}
        }
    }

    fn on_msg(&mut self, m: UiMsg) {
        match m {
            UiMsg::Agent(e) => self.on_agent(e),
            UiMsg::Ask(a) => {
                if self.asks.is_empty() {
                    self.scroll = 0;
                }
                self.asks.push_back(a)
            }
            UiMsg::Print(s) => self.print(&s),
            UiMsg::Focus(agent) => {
                for e in &mut self.entries {
                    e.invalidate();
                }
                self.scroll = 0;
                self.print(&format!("\x1b[36m━━ now talking to {agent} ━━\x1b[0m"));
            }
            UiMsg::Notice(n) => self.notice = Some(n),
            UiMsg::Exit => self.quit = true,
        }
    }

    // ───────────── keys ─────────────

    fn on_key(&mut self, k: KeyEvent, term: &mut DefaultTerminal) {
        if k.kind != KeyEventKind::Press {
            return;
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let alt = k.modifiers.contains(KeyModifiers::ALT);

        // Global keys.
        match (k.code, ctrl) {
            (KeyCode::Char('l'), true) => {
                let _ = term.clear();
                return;
            }
            (KeyCode::Char('o'), true) => {
                self.expand = !self.expand;
                self.flash(if self.expand {
                    "tool output and thinking expanded"
                } else {
                    "tool output and thinking collapsed"
                });
                return;
            }
            (KeyCode::PageUp, _) => {
                self.scroll += 10;
                return;
            }
            (KeyCode::PageDown, _) => {
                self.scroll = self.scroll.saturating_sub(10);
                return;
            }
            (KeyCode::Char('d'), true) if self.asks.is_empty() && self.input.is_empty() => {
                self.quit = true;
                return;
            }
            _ => {}
        }

        if !self.asks.is_empty() {
            self.on_ask_key(k);
            return;
        }

        match (k.code, ctrl, alt) {
            (KeyCode::Char('c'), true, _) => self.ctrl_c(),
            (KeyCode::Esc, ..) => {
                let f = self.focus();
                if self.session.interrupt(&f) {
                    self.print(&format!(
                        "\x1b[33m⏹ interrupted {f} — tell it what to do instead\x1b[0m"
                    ));
                } else if !self.input.is_empty() {
                    self.input.clear();
                }
            }
            (KeyCode::Enter, _, true) | (KeyCode::Char('j'), true, _) => self.input.insert('\n'),
            (KeyCode::Enter, ..) if k.modifiers.contains(KeyModifiers::SHIFT) => {
                self.input.insert('\n')
            }
            (KeyCode::Enter, ..) => {
                // A trailing backslash continues the line, like a shell.
                let t = self.input.text();
                if t.ends_with('\\') {
                    self.input.backspace();
                    self.input.insert('\n');
                } else if self.popup().is_some() && self.complete() {
                    // completed a partial command; a second enter sends it
                } else {
                    self.send();
                }
            }
            (KeyCode::Tab, ..) => {
                self.complete();
            }
            (KeyCode::Backspace, _, true) | (KeyCode::Char('w'), true, _) => {
                self.input.delete_word_back()
            }
            (KeyCode::Backspace, ..) => self.input.backspace(),
            (KeyCode::Delete, ..) => self.input.delete(),
            (KeyCode::Left, true, _) | (KeyCode::Char('b'), _, true) => self.input.word_left(),
            (KeyCode::Right, true, _) | (KeyCode::Char('f'), _, true) => self.input.word_right(),
            (KeyCode::Left, ..) | (KeyCode::Char('b'), true, _) => self.input.left(),
            (KeyCode::Right, ..) | (KeyCode::Char('f'), true, _) => self.input.right(),
            (KeyCode::Home, ..) | (KeyCode::Char('a'), true, _) => self.input.home(),
            (KeyCode::End, ..) | (KeyCode::Char('e'), true, _) => self.input.end(),
            (KeyCode::Char('v'), true, _) | (KeyCode::Char('v'), false, true) => self.paste_image(),
            (KeyCode::Char('k'), true, _) => self.input.kill_to_end(),
            (KeyCode::Char('u'), true, _) => self.input.kill_to_start(),
            (KeyCode::Up, ..) => {
                if let Some(n) = self.popup().map(|p| p.len()) {
                    self.completion = (self.completion + n - 1) % n.max(1);
                } else if !self.input.up() {
                    self.history_prev();
                }
            }
            (KeyCode::Down, ..) => {
                if let Some(n) = self.popup().map(|p| p.len()) {
                    self.completion = (self.completion + 1) % n.max(1);
                } else if !self.input.down() {
                    self.history_next();
                }
            }
            (KeyCode::Char(c), false, false) | (KeyCode::Char(c), false, true) if !alt => {
                self.input.insert(c);
                self.completion = 0;
            }
            _ => {}
        }
    }

    /// Ctrl+V / Alt+V: attach the clipboard image, if there is one. (Terminals paste text
    /// themselves, as bracketed paste, so this only matters when the clipboard holds an image.)
    fn paste_image(&mut self) {
        match crate::clipboard::image() {
            Ok(p) => {
                let pre = if self.input.is_empty() || self.input.text().ends_with(' ') {
                    ""
                } else {
                    " "
                };
                self.input.insert_str(&format!("{pre}@{} ", p.display()));
                self.flash("📎 image attached");
            }
            Err(e) => self.flash(format!("{e}")),
        }
    }

    fn ctrl_c(&mut self) {
        let f = self.focus();
        if !self.input.is_empty() {
            self.input.clear();
            return;
        }
        if self.session.interrupt(&f) {
            self.print(&format!("\x1b[33m⏹ interrupted {f}\x1b[0m"));
            return;
        }
        match self.ctrl_c_at {
            Some(t) if t.elapsed() < Duration::from_millis(1500) => self.quit = true,
            _ => {
                self.ctrl_c_at = Some(Instant::now());
                self.flash("press ctrl+c again to quit");
            }
        }
    }

    fn on_ask_key(&mut self, k: KeyEvent) {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        // Typing feedback after "n".
        if let Some(fb) = &mut self.feedback {
            match k.code {
                KeyCode::Enter => {
                    let text = fb.text().trim().to_string();
                    self.feedback = None;
                    self.answer_tool(Approval::Deny((!text.is_empty()).then_some(text)));
                }
                KeyCode::Esc => {
                    self.feedback = None;
                    self.answer_tool(Approval::Deny(None));
                }
                KeyCode::Backspace => fb.backspace(),
                KeyCode::Left => fb.left(),
                KeyCode::Right => fb.right(),
                KeyCode::Char('c') if ctrl => {
                    self.feedback = None;
                    self.answer_tool(Approval::Deny(None));
                }
                KeyCode::Char(c) if !ctrl => fb.insert(c),
                _ => {}
            }
            return;
        }
        let Some(front) = self.asks.front() else {
            return;
        };
        let key = match k.code {
            KeyCode::Char(c) if !ctrl => c.to_ascii_lowercase(),
            KeyCode::Enter => 'y',
            KeyCode::Esc => 'n',
            KeyCode::Char('c') if ctrl => 'n',
            _ => return,
        };
        match front {
            Ask::Tool { .. } => match key {
                'y' | '1' => self.answer_tool(Approval::Once),
                'a' | '2' => self.answer_tool(Approval::Always),
                'n' | '3' if k.code == KeyCode::Esc || ctrl => {
                    self.answer_tool(Approval::Deny(None))
                }
                'n' | '3' => self.feedback = Some(TextInput::default()),
                _ => {}
            },
            Ask::Plan { .. } => {
                let ans = match key {
                    'a' | '1' => Some(Some(PermissionMode::AcceptEdits)),
                    'y' | '2' => Some(Some(PermissionMode::Default)),
                    'n' | '3' => Some(None),
                    _ => None,
                };
                if let Some(a) = ans {
                    if let Some(Ask::Plan { plan, tx }) = self.asks.pop_front() {
                        self.push("main", Kind::Plan(plan));
                        let label = match a {
                            Some(PermissionMode::AcceptEdits) => "approved · auto-accepting edits",
                            Some(_) => "approved · will ask before edits",
                            None => "kept planning",
                        };
                        self.print(&format!("\x1b[2m  plan {label}\x1b[0m"));
                        let _ = tx.send(a);
                    }
                }
            }
            Ask::Confirm { .. } => {
                let yes = match key {
                    'y' => true,
                    'n' => false,
                    _ => return,
                };
                if let Some(Ask::Confirm { tx, .. }) = self.asks.pop_front() {
                    let _ = tx.send(yes);
                }
            }
        }
    }

    fn answer_tool(&mut self, a: Approval) {
        if let Some(Ask::Tool {
            agent,
            tool,
            summary,
            rule,
            tx,
            ..
        }) = self.asks.pop_front()
        {
            let note = match &a {
                Approval::Once => None,
                Approval::Always => {
                    Some(format!("\x1b[2m  ✓ allowed {rule} for this session\x1b[0m"))
                }
                Approval::Deny(fb) => Some(format!(
                    "\x1b[31m  ✗ denied {tool}({}){}\x1b[0m",
                    summary.chars().take(60).collect::<String>(),
                    fb.as_ref().map(|f| format!(" — “{f}”")).unwrap_or_default()
                )),
            };
            if let Some(n) = note {
                self.push(&agent, Kind::Ansi(n));
            }
            let _ = tx.send(a);
        }
    }

    // ───────────── input helpers ─────────────

    fn command_names(&self) -> Vec<(String, String, String)> {
        let mut v: Vec<(String, String, String)> = COMMANDS
            .iter()
            .map(|(n, a, d)| (n.to_string(), a.to_string(), d.to_string()))
            .collect();
        v.push((
            "mouse".into(),
            "".into(),
            "toggle mouse capture (wheel scroll vs. text selection)".into(),
        ));
        for c in &self.session.extensions.commands {
            v.push((c.name.clone(), String::new(), c.description.clone()));
        }
        for (n, d) in self.session.mcp_prompt_commands() {
            v.push((n, String::new(), d));
        }
        v
    }

    /// Matching commands while typing the first word of a `/command`.
    fn popup(&self) -> Option<Vec<(String, String, String)>> {
        let t = self.input.text();
        let partial = t.strip_prefix('/')?;
        if partial.contains(char::is_whitespace) || t.contains('\n') {
            return None;
        }
        let m: Vec<_> = self
            .command_names()
            .into_iter()
            .filter(|(n, ..)| n.starts_with(partial) && n != partial)
            .take(8)
            .collect();
        (!m.is_empty()).then_some(m)
    }

    /// Complete the selected command. Returns whether anything changed.
    fn complete(&mut self) -> bool {
        let Some(p) = self.popup() else { return false };
        let (name, args, _) = &p[self.completion.min(p.len() - 1)];
        self.input.set(&format!(
            "/{name}{}",
            if args.is_empty() { "" } else { " " }
        ));
        self.completion = 0;
        true
    }

    fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let i = match self.hist_pos {
            None => {
                self.draft = self.input.text();
                self.history.len() - 1
            }
            Some(0) => 0,
            Some(i) => i - 1,
        };
        self.hist_pos = Some(i);
        self.input.set(&self.history[i].clone());
    }

    fn history_next(&mut self) {
        match self.hist_pos {
            None => {}
            Some(i) if i + 1 < self.history.len() => {
                self.hist_pos = Some(i + 1);
                self.input.set(&self.history[i + 1].clone());
            }
            Some(_) => {
                self.hist_pos = None;
                let d = std::mem::take(&mut self.draft);
                self.input.set(&d);
            }
        }
    }

    fn send(&mut self) {
        let line = self.input.text();
        let trimmed = line.trim().to_string();
        if trimmed.is_empty() {
            return;
        }
        self.input.clear();
        self.hist_pos = None;
        self.scroll = 0;
        if self.history.last() != Some(&trimmed) {
            self.history.push(trimmed.clone());
            append_history(&trimmed);
        }

        // Commands handled by the screen itself.
        match trimmed.as_str() {
            "/exit" | "/quit" => {
                self.quit = true;
                return;
            }
            "/mouse" => {
                self.mouse = !self.mouse;
                let _ = if self.mouse {
                    execute!(std::io::stdout(), EnableMouseCapture)
                } else {
                    execute!(std::io::stdout(), DisableMouseCapture)
                };
                self.flash(if self.mouse {
                    "mouse on: wheel scrolls (shift+drag selects text)"
                } else {
                    "mouse off: drag selects text, use pgup/pgdn to scroll"
                });
                return;
            }
            "/clear" => {
                self.entries.clear();
                self.tool_at.clear();
                self.streaming.clear();
                self.thinking.clear();
            }
            _ => {}
        }

        let focus = self.focus();
        if trimmed.starts_with('/') {
            self.print(&format!("\x1b[2m› {trimmed}\x1b[0m"));
        } else if let Some(n) = trimmed.strip_prefix('#') {
            self.print(&format!("\x1b[2m# {}\x1b[0m", n.trim()));
        } else {
            self.push(&focus, Kind::User(trimmed.clone()));
        }
        let session = self.session.clone();
        let ui = self.ui.clone();
        tokio::spawn(async move {
            match session.submit(&ui as &dyn Ui, &trimmed).await {
                Ok(Flow::Exit) => {
                    let _ = ui.tx.send(UiMsg::Exit);
                }
                Ok(Flow::Continue) => {}
                Err(e) => ui.print(&format!("\x1b[31m{e:#}\x1b[0m")),
            }
        });
    }

    fn tick(&mut self) {
        self.frame = self.frame.wrapping_add(1);
        if self.branch_at.elapsed() > Duration::from_secs(5) {
            self.branch = crate::session::git_branch(&self.session.project_root);
            self.branch_at = Instant::now();
        }
        if let Some((_, t)) = &self.flash {
            if t.elapsed() > Duration::from_secs(4) {
                self.flash = None;
            }
        }
    }

    // ───────────── drawing ─────────────

    fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        let w = area.width;
        let focus = self.focus();

        // Bottom panel: approval / plan / confirm, or the input box.
        let (panel, cursor) = self.bottom_panel(w);
        let panel_h = (panel.len() as u16).min(area.height.saturating_sub(4).max(3));
        let running = self.session.is_running(&focus);
        let spin_h = u16::from(running);
        let popup = if self.asks.is_empty() {
            self.popup()
        } else {
            None
        };
        let popup_h = popup.as_ref().map(|p| p.len() as u16).unwrap_or(0);

        let [body, spin, pop, inp, status] = Layout::vertical([
            Constraint::Min(1),
            Constraint::Length(spin_h),
            Constraint::Length(popup_h),
            Constraint::Length(panel_h),
            Constraint::Length(1),
        ])
        .areas(area);

        self.draw_transcript(f, body, &focus);
        if running {
            f.render_widget(Paragraph::new(self.spinner_line(&focus, w as usize)), spin);
        }
        if let Some(p) = popup {
            let lines: Vec<Line> = p
                .iter()
                .enumerate()
                .map(|(i, (n, a, d))| {
                    let sel = i == self.completion.min(p.len() - 1);
                    let st = if sel {
                        Style::default()
                            .fg(theme::ACCENT)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(theme::TEXT)
                    };
                    let name = format!(
                        "  /{n}{}",
                        if a.is_empty() {
                            String::new()
                        } else {
                            format!(" {a}")
                        }
                    );
                    let pad = 26usize.saturating_sub(width_of(&name)).max(1);
                    truncate_line(
                        Line::from(vec![
                            Span::styled(name, st),
                            Span::raw(" ".repeat(pad)),
                            Span::styled(d.clone(), Style::default().fg(theme::DIM)),
                        ]),
                        w as usize,
                    )
                })
                .collect();
            f.render_widget(Clear, pop);
            f.render_widget(Paragraph::new(lines), pop);
        }

        // Input box or panel.
        let skip = panel.len().saturating_sub(panel_h as usize);
        let shown: Vec<Line> = panel.into_iter().skip(skip).collect();
        f.render_widget(Paragraph::new(shown), inp);
        if let Some((r, c)) = cursor {
            let r = (r as usize).saturating_sub(skip) as u16;
            if r < inp.height {
                f.set_cursor_position((inp.x + c, inp.y + r));
            }
        }
        f.render_widget(Paragraph::new(self.status_line(&focus, w as usize)), status);
    }

    fn draw_transcript(&mut self, f: &mut Frame, area: Rect, focus: &str) {
        let h = area.height as usize;
        let w = area.width.saturating_sub(1).max(10);
        let need = h + self.scroll;
        let mut chunks: Vec<Vec<Line<'static>>> = vec![];
        let mut count = 0usize;
        for e in self.entries.iter_mut().rev() {
            let l = e.lines(w, focus, self.expand, self.frame / 4);
            count += l.len();
            chunks.push(l);
            if count >= need {
                break;
            }
        }
        let mut all: Vec<Line<'static>> = chunks.into_iter().rev().flatten().collect();
        // Clamp scrolling at the top.
        if all.len() < need {
            self.scroll = all.len().saturating_sub(h);
        }
        let end = all.len().saturating_sub(self.scroll);
        let start = end.saturating_sub(h);
        let mut view: Vec<Line<'static>> = all.drain(start..end).collect();
        // Keep the newest content right above the input (a short transcript sits at the bottom).
        if view.len() < h && self.scroll == 0 {
            let mut pad = vec![Line::default(); h - view.len()];
            pad.extend(view);
            view = pad;
        }
        f.render_widget(
            Paragraph::new(view),
            Rect {
                x: area.x + 1,
                width: w,
                ..area
            },
        );
        if self.scroll > 0 {
            let tag = format!(" ↓ {} lines below · pgdn ", self.scroll);
            let tw = width_of(&tag) as u16;
            let r = Rect {
                x: area.x + area.width.saturating_sub(tw + 1),
                y: area.y + area.height.saturating_sub(1),
                width: tw.min(area.width),
                height: 1,
            };
            f.render_widget(
                Paragraph::new(Span::styled(
                    tag,
                    Style::default().fg(theme::USER_BG).bg(theme::ACCENT),
                )),
                r,
            );
        }
    }

    fn spinner_line(&self, focus: &str, w: usize) -> Line<'static> {
        let secs = self
            .run_started
            .get(focus)
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);
        let th = self.session.tracker.thread(focus).unwrap_or_default();
        let glyph = view::SPINNER[self.frame % view::SPINNER.len()];
        let t = (self.frame % 40) as f64 / 40.0;
        let wave = if t < 0.5 { t * 2.0 } else { 2.0 - t * 2.0 };
        let mut spans = vec![
            Span::styled(
                format!(" {glyph} "),
                Style::default().fg(theme::gradient(wave)),
            ),
            Span::styled(
                if th.activity.is_empty() {
                    "Working…".to_string()
                } else {
                    format!("{}…", th.activity)
                },
                Style::default()
                    .fg(theme::gradient(wave))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("  {secs}s"), Style::default().fg(theme::DIM)),
        ];
        if th.tokens > 0 {
            spans.push(Span::styled(
                format!(" · {} tokens", fmt_tokens(th.tokens)),
                Style::default().fg(theme::DIM),
            ));
        }
        spans.push(Span::styled(
            " · esc to interrupt",
            Style::default().fg(theme::FAINT),
        ));
        truncate_line(Line::from(spans), w)
    }

    fn mode_badge(&self) -> Option<(String, ratatui::style::Color)> {
        match self.session.mode() {
            PermissionMode::Default => None,
            PermissionMode::Plan => Some(("⏸ plan mode".into(), theme::ACCENT)),
            PermissionMode::AcceptEdits => Some(("⏵⏵ accept edits".into(), theme::GREEN)),
            PermissionMode::Bypass => Some(("⚠ bypass permissions".into(), theme::RED)),
        }
    }

    /// Lines for the bottom panel and, for the input box, the cursor position within them.
    fn bottom_panel(&self, w: u16) -> (Vec<Line<'static>>, Option<(u16, u16)>) {
        let wi = w as usize;
        if let Some(a) = self.asks.front() {
            return (self.ask_panel(a, wi), None);
        }
        let focus = self.focus();
        let inner = wi.saturating_sub(4).max(4);
        let border_style = Style::default().fg(if self.input.is_empty() {
            theme::FAINT
        } else {
            theme::DIM
        });
        let prompt = if focus == "main" {
            "› ".to_string()
        } else {
            format!("→{focus} › ")
        };
        let pw = width_of(&prompt);
        let (mut body, (cr, cc)) = if self.input.is_empty() {
            let hint = if self.session.is_running(&focus) {
                "type to steer the agent while it works…"
            } else {
                "ask anything · / for commands · @ to attach a file · # to remember"
            };
            (
                vec![Line::from(Span::styled(
                    hint,
                    Style::default().fg(theme::FAINT),
                ))],
                (0, 0),
            )
        } else {
            self.input
                .layout(inner.saturating_sub(pw), Style::default().fg(theme::TEXT))
        };
        let max_rows = 10usize;
        let skip = (cr as usize + 1).saturating_sub(max_rows);
        body = body.into_iter().skip(skip).take(max_rows).collect();
        let cr = cr as usize - skip;

        let top_label = self.mode_badge();
        let mut top = vec![Span::styled("╭", border_style)];
        let mut used = 1;
        if let Some((label, c)) = &top_label {
            let s = format!("─ {label} ");
            used += width_of(&s);
            top.push(Span::styled("─ ", border_style));
            top.push(Span::styled(
                format!("{label} "),
                Style::default().fg(*c).add_modifier(Modifier::BOLD),
            ));
        }
        top.push(Span::styled(
            "─".repeat(wi.saturating_sub(used + 1)),
            border_style,
        ));
        top.push(Span::styled("╮", border_style));
        let mut lines = vec![Line::from(top)];
        for (i, l) in body.into_iter().enumerate() {
            let pre = if i == 0 {
                Span::styled(
                    prompt.clone(),
                    Style::default()
                        .fg(theme::ACCENT)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::raw(" ".repeat(pw))
            };
            let lw = l.width();
            let mut spans = vec![Span::styled("│ ", border_style), pre];
            spans.extend(l.spans);
            spans.push(Span::raw(" ".repeat(inner.saturating_sub(pw + lw))));
            spans.push(Span::styled(" │", border_style));
            lines.push(Line::from(spans));
        }
        lines.push(Line::from(Span::styled(
            format!("╰{}╯", "─".repeat(wi.saturating_sub(2))),
            border_style,
        )));
        (
            lines,
            Some(((cr + 1) as u16, (2 + pw + cc as usize) as u16)),
        )
    }

    fn ask_panel(&self, a: &Ask, w: usize) -> Vec<Line<'static>> {
        let inner = w.saturating_sub(4).max(10);
        let (color, title, mut body, keys): (_, String, Vec<Line<'static>>, Vec<(&str, String)>) =
            match a {
                Ask::Tool {
                    agent,
                    tool,
                    summary,
                    reason,
                    rule,
                    preview,
                    ..
                } => {
                    let mut body = vec![];
                    let who = if agent == "main" {
                        String::new()
                    } else {
                        format!("[{agent}] ")
                    };
                    body.extend(wrap(
                        vec![
                            Span::styled(
                                who,
                                Style::default()
                                    .fg(theme::agent_color(agent))
                                    .add_modifier(Modifier::BOLD),
                            ),
                            Span::styled(
                                tool.clone(),
                                Style::default()
                                    .fg(theme::TEXT)
                                    .add_modifier(Modifier::BOLD),
                            ),
                            Span::styled(format!("({summary})"), Style::default().fg(theme::TEXT)),
                        ],
                        inner,
                        vec![],
                        vec![Span::raw("  ")],
                    ));
                    if let Some(p) = preview {
                        let mut d = view::diff_lines(p, inner);
                        let n = d.len();
                        if n > 24 {
                            d.truncate(24);
                            d.push(Line::from(Span::styled(
                                format!("… +{} more diff lines", n - 24),
                                Style::default().fg(theme::FAINT),
                            )));
                        }
                        body.extend(d);
                    }
                    body.extend(wrap(
                        vec![Span::styled(
                            reason.clone(),
                            Style::default().fg(theme::DIM),
                        )],
                        inner,
                        vec![],
                        vec![],
                    ));
                    let mut keys = vec![
                        ("y", "yes".to_string()),
                        ("a", format!("yes, always allow {rule} this session")),
                        ("n", "no, and tell it what to do instead".to_string()),
                    ];
                    if self.asks.len() > 1 {
                        keys.push(("", format!("{} more waiting", self.asks.len() - 1)));
                    }
                    (theme::YELLOW, "Permission required".to_string(), body, keys)
                }
                Ask::Plan { plan, .. } => {
                    let mut body = markdown::render(
                        plan.trim(),
                        inner,
                        Style::default().fg(theme::TEXT),
                        vec![],
                        vec![],
                    );
                    let n = body.len();
                    if n > 30 {
                        body.truncate(30);
                        body.push(Line::from(Span::styled(
                            format!(
                                "… +{} lines (the full plan is kept in the transcript)",
                                n - 30
                            ),
                            Style::default().fg(theme::FAINT),
                        )));
                    }
                    (
                        theme::ACCENT,
                        "Ready to code? Here is the plan".to_string(),
                        body,
                        vec![
                            ("a", "yes, and auto-accept edits".to_string()),
                            ("y", "yes, ask before each edit".to_string()),
                            ("n", "no, keep planning".to_string()),
                        ],
                    )
                }
                Ask::Confirm { question, .. } => (
                    theme::ACCENT,
                    "Confirm".to_string(),
                    wrap(
                        vec![Span::styled(
                            question.clone(),
                            Style::default().fg(theme::TEXT),
                        )],
                        inner,
                        vec![],
                        vec![],
                    ),
                    vec![("y", "yes".to_string()), ("n", "no".to_string())],
                ),
            };
        body.push(Line::default());
        if let Some(fb) = &self.feedback {
            body.push(Line::from(Span::styled(
                "What should it do instead? (enter to send · esc to just deny)",
                Style::default().fg(theme::DIM),
            )));
            let (l, _) = fb.layout(inner.saturating_sub(2), Style::default().fg(theme::TEXT));
            for (i, x) in l.into_iter().enumerate() {
                let mut sp = vec![Span::styled(
                    if i == 0 { "› " } else { "  " },
                    Style::default().fg(theme::ACCENT),
                )];
                sp.extend(x.spans);
                if i == 0 && fb.is_empty() {
                    sp.push(Span::styled("▏", Style::default().fg(theme::ACCENT)));
                }
                body.push(Line::from(sp));
            }
        } else {
            for (k, d) in keys {
                let line = if k.is_empty() {
                    Line::from(Span::styled(
                        format!("  {d}"),
                        Style::default().fg(theme::FAINT),
                    ))
                } else {
                    Line::from(vec![
                        Span::styled(
                            format!("  {k} "),
                            Style::default().fg(color).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(d, Style::default().fg(theme::TEXT)),
                    ])
                };
                body.push(truncate_line(line, inner));
            }
        }
        // Frame it.
        let bs = Style::default().fg(color);
        let t = format!(" {title} ");
        let mut out = vec![Line::from(vec![
            Span::styled("╭─", bs),
            Span::styled(t.clone(), bs.add_modifier(Modifier::BOLD)),
            Span::styled("─".repeat(w.saturating_sub(width_of(&t) + 3)), bs),
            Span::styled("╮", bs),
        ])];
        for l in body {
            let lw = l.width();
            let mut sp = vec![Span::styled("│ ", bs)];
            sp.extend(l.spans);
            sp.push(Span::raw(" ".repeat(inner.saturating_sub(lw))));
            sp.push(Span::styled(" │", bs));
            out.push(Line::from(sp));
        }
        out.push(Line::from(Span::styled(
            format!("╰{}╯", "─".repeat(w.saturating_sub(2))),
            bs,
        )));
        out
    }

    fn status_line(&self, focus: &str, w: usize) -> Line<'static> {
        let dim = Style::default().fg(theme::DIM);
        let sep = || Span::styled(" · ", Style::default().fg(theme::FAINT));
        if let Some((msg, _)) = &self.flash {
            return Line::from(Span::styled(
                format!(" {msg}"),
                Style::default().fg(theme::YELLOW),
            ));
        }
        let mut left = vec![Span::styled(" ✦ ", Style::default().fg(theme::VIOLET))];
        let model = self
            .session
            .tracker
            .thread(focus)
            .map(|t| t.model)
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| self.model.clone());
        left.push(Span::styled(model, Style::default().fg(theme::TEXT)));
        if focus == "main" {
            let label = self.session.reasoning.lock().unwrap().label();
            if label != "effort default" {
                left.push(sep());
                left.push(Span::styled(label, Style::default().fg(theme::VIOLET)));
            }
        }
        if let Some(fr) = self
            .session
            .tracker
            .context_fraction(focus, self.context_window)
        {
            let pct = (fr * 100.0).round() as u32;
            let c = if pct >= 85 {
                theme::RED
            } else if pct >= 60 {
                theme::YELLOW
            } else {
                theme::DIM
            };
            left.push(sep());
            left.push(Span::styled(format!("ctx {pct}%"), Style::default().fg(c)));
        }
        if let Some(c) = self.session.tracker.cost_label() {
            left.push(sep());
            left.push(Span::styled(c, dim));
        }
        // Today's spend across all sessions (from the usage log), with the daily budget.
        let budget = &self.session.ctx.budget;
        let cfg = budget.settings();
        let today = budget.spent().today;
        let (this_session, _) = self.session.tracker.cost();
        if today >= this_session + 0.005 || cfg.daily_usd.is_some() {
            let mut label = format!("{} today", vmax_core::pricing::format_usd(today));
            let mut style = dim;
            if let Some(limit) = cfg.daily_usd.filter(|l| *l > 0.0) {
                let f = today / limit;
                label += &format!(" ({:.0}%)", f * 100.0);
                if f >= 1.0 {
                    style = Style::default().fg(theme::RED);
                } else if f >= cfg.warn_at {
                    style = Style::default().fg(theme::YELLOW);
                }
            }
            left.push(sep());
            left.push(Span::styled(label, style));
        }
        if let Some(b) = &self.branch {
            left.push(sep());
            left.push(Span::styled(format!("⎇ {b}"), dim));
        }
        let mut right: Vec<Span<'static>> = vec![];
        if let Some(n) = &self.notice {
            right.push(Span::styled(n.clone(), Style::default().fg(theme::ACCENT)));
            right.push(sep());
        }
        if !self.asks.is_empty() {
            right.push(Span::styled(
                format!("{} waiting", self.asks.len()),
                Style::default().fg(theme::YELLOW),
            ));
            right.push(sep());
        }
        let others = self
            .session
            .tracker
            .threads()
            .iter()
            .filter(|(n, t)| n.as_str() != focus && t.status == "running")
            .count();
        if others > 0 {
            right.push(Span::styled(
                format!("{others} agent{} busy", if others > 1 { "s" } else { "" }),
                dim,
            ));
            right.push(sep());
        }
        if focus != "main" {
            right.push(Span::styled(
                format!("→ {focus}"),
                Style::default().fg(theme::agent_color(focus)),
            ));
            right.push(sep());
        }
        let sb_c = if self.sandbox == "off" || self.sandbox == "unavailable" {
            theme::RED
        } else {
            theme::DIM
        };
        right.push(Span::styled(
            format!("sandbox {}", self.sandbox),
            Style::default().fg(sb_c),
        ));
        right.push(Span::raw(" "));
        let lw: usize = left.iter().map(|s| s.width()).sum();
        let rw: usize = right.iter().map(|s| s.width()).sum();
        if lw + rw < w {
            left.push(Span::raw(" ".repeat(w - lw - rw)));
            left.extend(right);
            Line::from(left)
        } else {
            truncate_line(Line::from(left), w)
        }
    }
}

// ───────────────────────────── entry point ─────────────────────────────

pub async fn run(cli: &Cli, cwd: PathBuf, initial: String) -> Result<i32> {
    let (tx, mut rx) = mpsc::unbounded_channel::<UiMsg>();
    let etx = tx.clone();
    let sink: vmax_core::tools::EventSink = Arc::new(move |e: AgentEvent| {
        let _ = etx.send(UiMsg::Agent(e));
    });
    let approver = Arc::new(TuiApprover { tx: tx.clone() });
    // `launch` may ask the trust question on the plain terminal, so it runs before the screen.
    let launched = launch(cli, cwd, approver, sink, &initial).await?;
    let session = launched.session.clone();
    let model = launched.banner.model.clone();
    let sandbox = launched.banner.sandbox.clone();
    let ui = TuiUi {
        tx: tx.clone(),
        focus: Arc::new(Mutex::new("main".into())),
    };

    let mut app = App {
        session: session.clone(),
        ui,
        entries: vec![],
        tool_at: HashMap::new(),
        streaming: HashMap::new(),
        thinking: HashMap::new(),
        input: TextInput::default(),
        scroll: 0,
        expand: false,
        asks: VecDeque::new(),
        feedback: None,
        history: load_history(),
        hist_pos: None,
        draft: String::new(),
        completion: 0,
        run_started: HashMap::new(),
        branch: crate::session::git_branch(&session.project_root),
        branch_at: Instant::now(),
        notice: None,
        flash: None,
        ctrl_c_at: None,
        frame: 0,
        mouse: std::env::var_os("VMAX_NO_MOUSE").is_none(),
        context_window: launched.context_window,
        model,
        sandbox,
        quit: false,
    };
    app.push(
        "",
        Kind::Banner(crate::banner::render(&launched.banner.borrow())),
    );
    for w in &launched.warnings {
        app.print(&format!("\x1b[33mwarning: {w}\x1b[0m"));
    }
    if !initial.trim().is_empty() {
        app.push("main", Kind::User(initial.trim().to_string()));
    }
    {
        let tx = tx.clone();
        tokio::spawn(async move {
            if let Some(n) = crate::update::notice().await {
                let _ = tx.send(UiMsg::Notice(n));
            }
        });
    }

    // Always give the terminal back, even on panic.
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        leave();
        prev(info);
    }));
    let mut term = enter(app.mouse)?;
    let mut events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let res: Result<()> = async {
        loop {
            term.draw(|f| app.draw(f))?;
            tokio::select! {
                ev = events.next() => match ev {
                    Some(Ok(Event::Key(k))) => app.on_key(k, &mut term),
                    Some(Ok(Event::Paste(s))) => {
                        let s = s.replace("\r\n", "\n").replace('\r', "\n");
                        if let Some(fb) = &mut app.feedback { fb.insert_str(&s) } else if app.asks.is_empty() { app.input.insert_str(&s) }
                    }
                    Some(Ok(Event::Mouse(m))) => match m.kind {
                        MouseEventKind::ScrollUp => app.scroll += 3,
                        MouseEventKind::ScrollDown => app.scroll = app.scroll.saturating_sub(3),
                        _ => {}
                    },
                    Some(Ok(_)) => {}
                    Some(Err(e)) => return Err(e.into()),
                    None => break,
                },
                m = rx.recv() => match m {
                    Some(m) => {
                        app.on_msg(m);
                        // Drain whatever else is queued before redrawing.
                        while let Ok(m) = rx.try_recv() { app.on_msg(m); }
                    }
                    None => break,
                },
                _ = tick.tick() => app.tick(),
            }
            if app.quit {
                break;
            }
        }
        Ok(())
    }
    .await;
    leave();
    let _ = std::panic::take_hook();

    // Refuse anything still waiting so agents can wind down.
    for a in app.asks.drain(..) {
        match a {
            Ask::Tool { tx, .. } => {
                let _ = tx.send(Approval::Deny(Some("the user quit".into())));
            }
            Ask::Plan { tx, .. } => {
                let _ = tx.send(None);
            }
            Ask::Confirm { tx, .. } => {
                let _ = tx.send(false);
            }
        }
    }
    res?;

    let cost = session.tracker.cost_label();
    let sid = launched.session_id();
    if let Some(r) = launched.shutdown().await {
        println!("{r}");
    }
    println!(
        "\x1b[2msession {sid}{} · resume with: vmax -r {sid}\x1b[0m",
        cost.map(|c| format!(" · {c}")).unwrap_or_default()
    );
    Ok(0)
}
