//! Layered settings: built-in defaults < ~/.vmax/settings.json < <project>/.vmax/settings.json
//! < <project>/.vmax/settings.local.json < CLI flags.
//!
//! SECURITY: project-level files come with cloned repositories and may be hostile. Their
//! hooks, MCP servers, allow-rules, env passthrough and plugin settings are only honoured
//! once the user has trusted that exact file content (see `trust`). A project can never
//! enable `bypass` mode or disable the sandbox.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use crate::security::permissions::PermissionMode;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    Anthropic,
    /// OpenAI Chat Completions, and any compatible server (Ollama, LM Studio, vLLM, OpenRouter, llama.cpp ...)
    Openai,
    /// Scripted provider for tests and offline demos.
    Mock,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderConfig {
    pub kind: ProviderKind,
    #[serde(default)]
    pub base_url: Option<String>,
    /// Name of the environment variable that holds the API key. Keys are never stored in settings.
    #[serde(default)]
    pub api_key_env: Option<String>,
    /// "max_tokens" (most compatible servers) or "max_completion_tokens" (official OpenAI).
    #[serde(default)]
    pub max_tokens_field: Option<String>,
    #[serde(default)]
    pub extra_headers: BTreeMap<String, String>,
    /// OpenAI-compatible servers only: send the model's earlier reasoning (`reasoning_content`)
    /// back with its tool calls. Some reasoning models (e.g. DeepSeek in thinking mode) need it;
    /// strict servers reject the extra field, so it is off by default.
    #[serde(default)]
    pub send_reasoning: bool,
    /// Which stored credential holds the key, when it isn't the provider's own name. Set by
    /// `vmax login --server`, so the server sign-in and a personal key don't overwrite each other.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PermissionSettings {
    #[serde(default)]
    pub mode: Option<PermissionMode>,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub ask: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub additional_directories: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    /// Use the OS sandbox when available, warn otherwise.
    #[default]
    Auto,
    /// Refuse to run shell commands without an OS sandbox.
    Required,
    /// No sandbox (only allowed from user settings or CLI, never from a project).
    Off,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxSettings {
    #[serde(default)]
    pub mode: SandboxMode,
    /// Allow network access from sandboxed shell commands.
    #[serde(default)]
    pub network: bool,
    /// Extra writable paths inside the sandbox (build caches etc.). `~` is expanded.
    #[serde(default = "default_writable")]
    pub writable_paths: Vec<String>,
    /// Extra paths sandboxed commands may read. Only used on Windows, where the sandbox cannot
    /// read the user profile unless granted (Linux and macOS sandboxes keep the
    /// whole filesystem readable apart from credential folders). `~` is expanded.
    #[serde(default = "default_readable")]
    pub readable_paths: Vec<String>,
}

fn default_writable() -> Vec<String> {
    [
        "~/.cache",
        "~/.cargo/registry",
        "~/.cargo/git",
        "~/.npm",
        "~/.rustup/tmp",
        "~/go/pkg",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn default_readable() -> Vec<String> {
    [
        "~/.gitconfig",
        "~/.cargo",
        "~/.rustup",
        "~/go",
        "~/.dotnet",
        "~/scoop",
        "~/AppData/Local/Programs",
        "~/AppData/Roaming/npm",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

impl Default for SandboxSettings {
    fn default() -> Self {
        Self {
            mode: SandboxMode::Auto,
            network: false,
            writable_paths: default_writable(),
            readable_paths: default_readable(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookCommand {
    pub command: String,
    #[serde(default = "default_hook_timeout")]
    pub timeout_secs: u64,
}
fn default_hook_timeout() -> u64 {
    60
}

/// A command run automatically after the agent edits files (lint, type-check, tests). Failures are
/// shown to the agent, which fixes them before it finishes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CheckConfig {
    pub name: String,
    pub command: String,
    /// Globs (relative to the project root) of files that trigger this check. Empty = any edit.
    #[serde(default)]
    pub paths: Vec<String>,
    /// "before_finish" (default): once, when the agent thinks it is done.
    /// "after_edit": after every batch of edits (keep these fast).
    #[serde(default)]
    pub when: CheckWhen,
    #[serde(default = "default_check_timeout")]
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum CheckWhen {
    #[default]
    BeforeFinish,
    AfterEdit,
}

fn default_check_timeout() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookMatcher {
    /// Regex matched against the tool name (PreToolUse/PostToolUse). Empty = all.
    #[serde(default)]
    pub matcher: String,
    pub hooks: Vec<HookCommand>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum McpServerConfig {
    Stdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
    },
    Http {
        url: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        /// OAuth client settings; servers that answer 401 sign in without them too.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        oauth: Option<crate::mcp_oauth::McpOAuthSettings>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EnvSettings {
    /// Secret-looking env vars (e.g. GITHUB_TOKEN) are stripped from shell commands unless listed here.
    #[serde(default)]
    pub passthrough: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    /// "provider/model", e.g. "anthropic/claude-sonnet-5-5", "openai/gpt-5", "ollama/qwen2.5-coder:32b"
    pub model: String,
    /// Cheaper model for compaction summaries. Defaults to `model`.
    #[serde(default)]
    pub small_model: Option<String>,
    pub max_turns: usize,
    pub max_output_tokens: u32,
    pub context_window: usize,
    /// Fraction of the context window at which auto-compaction kicks in.
    pub compact_threshold: f32,
    pub providers: BTreeMap<String, ProviderConfig>,
    pub permissions: PermissionSettings,
    pub sandbox: SandboxSettings,
    pub env: EnvSettings,
    pub hooks: BTreeMap<String, Vec<HookMatcher>>,
    pub mcp_servers: BTreeMap<String, McpServerConfig>,
    /// Extra or overriding model prices (USD per million tokens), keyed by "provider/model" or model id.
    pub pricing: BTreeMap<String, crate::pricing::Price>,
    /// Check GitHub for a newer release at most once a day (interactive sessions only).
    pub update_check: bool,
    /// Show replies as they are written (server-sent events). Off: wait for the whole reply.
    pub stream: bool,
    /// Automatic lint / type-check / test commands after edits.
    pub checks: Vec<CheckConfig>,
    /// Use language servers (diagnostics after edits, the Lsp tool).
    pub lsp: bool,
    /// Extra or overriding language servers, by name.
    pub lsp_servers: BTreeMap<String, crate::lsp::LspServerConfig>,
    /// How long to wait for a language server's diagnostics after an edit.
    pub lsp_wait_ms: u64,
    pub browser: BrowserSettings,
    /// Thinking / reasoning effort (see `reasoning.rs`).
    pub reasoning: crate::reasoning::ReasoningSettings,
    /// Local audit trail of permission decisions and tool calls.
    pub audit: crate::managed::AuditSettings,
    /// Local usage log read by `vmax ops` and `/usage`.
    pub usage_log: crate::managed::UsageLogSettings,
    /// Your own spending limits (see `budget.rs`).
    pub budget: crate::budget::BudgetSettings,
    /// OpenTelemetry (OTLP/HTTP) export of the same records plus usage metrics.
    pub telemetry: crate::managed::TelemetrySettings,
    /// Per-prompt model rules, fallbacks and budget downshift (see `router.rs`).
    pub router: crate::router::RouterSettings,
    /// The GenerateImage tool's model, size and price (see `tools/image_gen.rs`).
    pub image_generation: crate::tools::image_gen::ImageGenSettings,
    /// The organisation's managed policy, when one is deployed.
    #[serde(skip)]
    pub managed: Option<std::sync::Arc<crate::managed::ManagedPolicy>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct BrowserSettings {
    /// Chrome / Chromium / Edge binary (default: found automatically).
    #[serde(default)]
    pub path: Option<String>,
    /// Private-network hosts the browser may open (loopback is always allowed).
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        let mut providers = BTreeMap::new();
        let p = |kind, url: Option<&str>, key: Option<&str>, field: Option<&str>| ProviderConfig {
            kind,
            base_url: url.map(String::from),
            api_key_env: key.map(String::from),
            max_tokens_field: field.map(String::from),
            extra_headers: BTreeMap::new(),
            send_reasoning: false,
            credential: None,
        };
        providers.insert(
            "anthropic".into(),
            p(
                ProviderKind::Anthropic,
                Some("https://api.anthropic.com"),
                Some("ANTHROPIC_API_KEY"),
                None,
            ),
        );
        providers.insert(
            "openai".into(),
            p(
                ProviderKind::Openai,
                Some("https://api.openai.com/v1"),
                Some("OPENAI_API_KEY"),
                Some("max_completion_tokens"),
            ),
        );
        providers.insert(
            "openrouter".into(),
            p(
                ProviderKind::Openai,
                Some("https://openrouter.ai/api/v1"),
                Some("OPENROUTER_API_KEY"),
                None,
            ),
        );
        providers.insert(
            "ollama".into(),
            p(
                ProviderKind::Openai,
                Some("http://localhost:11434/v1"),
                None,
                None,
            ),
        );
        providers.insert(
            "lmstudio".into(),
            p(
                ProviderKind::Openai,
                Some("http://localhost:1234/v1"),
                None,
                None,
            ),
        );
        providers.insert(
            "vllm".into(),
            p(
                ProviderKind::Openai,
                Some("http://localhost:8000/v1"),
                Some("VLLM_API_KEY"),
                None,
            ),
        );
        providers.insert("mock".into(), p(ProviderKind::Mock, None, None, None));
        Self {
            model: "anthropic/claude-sonnet-5-5".into(),
            small_model: None,
            max_turns: 80,
            max_output_tokens: 16_000,
            context_window: 200_000,
            compact_threshold: 0.8,
            providers,
            permissions: PermissionSettings::default(),
            sandbox: SandboxSettings::default(),
            env: EnvSettings::default(),
            hooks: BTreeMap::new(),
            mcp_servers: BTreeMap::new(),
            pricing: BTreeMap::new(),
            update_check: true,
            stream: true,
            checks: vec![],
            lsp: true,
            lsp_servers: BTreeMap::new(),
            lsp_wait_ms: 3000,
            browser: BrowserSettings::default(),
            reasoning: Default::default(),
            audit: Default::default(),
            usage_log: Default::default(),
            budget: Default::default(),
            telemetry: Default::default(),
            router: Default::default(),
            image_generation: Default::default(),
            managed: None,
        }
    }
}

/// Partial settings as they appear in a file: every field optional, merged onto the base.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SettingsLayer {
    pub model: Option<String>,
    pub small_model: Option<String>,
    pub max_turns: Option<usize>,
    pub max_output_tokens: Option<u32>,
    pub context_window: Option<usize>,
    pub compact_threshold: Option<f32>,
    #[serde(default)]
    pub providers: BTreeMap<String, ProviderConfig>,
    pub permissions: Option<PermissionSettings>,
    pub sandbox: Option<SandboxSettings>,
    pub env: Option<EnvSettings>,
    #[serde(default)]
    pub hooks: BTreeMap<String, Vec<HookMatcher>>,
    #[serde(default)]
    pub mcp_servers: BTreeMap<String, McpServerConfig>,
    #[serde(default)]
    pub pricing: BTreeMap<String, crate::pricing::Price>,
    pub update_check: Option<bool>,
    pub stream: Option<bool>,
    #[serde(default)]
    pub checks: Vec<CheckConfig>,
    pub lsp: Option<bool>,
    #[serde(default)]
    pub lsp_servers: BTreeMap<String, crate::lsp::LspServerConfig>,
    pub lsp_wait_ms: Option<u64>,
    pub browser: Option<BrowserSettings>,
    pub reasoning: Option<crate::reasoning::ReasoningLayer>,
    pub audit: Option<crate::managed::AuditSettings>,
    pub usage_log: Option<crate::managed::UsageLogSettings>,
    pub budget: Option<crate::budget::BudgetSettings>,
    pub telemetry: Option<crate::managed::TelemetrySettings>,
    pub router: Option<crate::router::RouterSettings>,
    pub image_generation: Option<crate::tools::image_gen::ImageGenSettings>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerSource {
    User,
    Project,
}

impl Settings {
    fn apply(
        &mut self,
        l: SettingsLayer,
        src: LayerSource,
        trusted: bool,
        warnings: &mut Vec<String>,
    ) {
        let untrusted_project = src == LayerSource::Project && !trusted;
        if let Some(v) = l.model {
            self.model = v;
        }
        if let Some(v) = l.small_model {
            self.small_model = Some(v);
        }
        if let Some(v) = l.max_turns {
            self.max_turns = v;
        }
        if let Some(v) = l.max_output_tokens {
            self.max_output_tokens = v;
        }
        if let Some(v) = l.context_window {
            self.context_window = v;
        }
        if let Some(v) = l.compact_threshold {
            self.compact_threshold = v.clamp(0.3, 0.95);
        }
        if let Some(v) = l.stream {
            self.stream = v;
        }
        if let Some(v) = l.lsp {
            self.lsp = v;
        }
        if let Some(v) = l.lsp_wait_ms {
            self.lsp_wait_ms = v.min(30_000);
        }
        if let Some(r) = l.reasoning {
            self.reasoning.apply(r);
        }
        // Prices only affect the cost display, so any layer may set them.
        self.pricing.extend(l.pricing);
        // Audit and telemetry decide where data goes, so only your own settings may set them
        // (a repository must not be able to send your session to its own collector).
        if src == LayerSource::User {
            if let Some(a) = l.audit {
                self.audit = a;
            }
            if let Some(t) = l.telemetry {
                self.telemetry = t;
            }
            if let Some(u) = l.usage_log {
                self.usage_log = u;
            }
            // Your spending limits are yours: a repository must not be able to lift them.
            if let Some(b) = l.budget {
                self.budget = b;
            }
        } else if l.telemetry.is_some()
            || l.audit.is_some()
            || l.usage_log.is_some()
            || l.budget.is_some()
        {
            warnings.push(
                "audit / telemetry / usage_log / budget settings in project files are ignored"
                    .into(),
            );
        }
        if let Some(g) = l.image_generation {
            // Costs money and calls a provider: your settings or a trusted project only.
            if untrusted_project {
                warnings.push("ignored image_generation from untrusted project settings".into());
            } else {
                self.image_generation = g;
            }
        }
        if let Some(r) = l.router {
            // Fallbacks can send your prompts (and your money) to other providers, so an
            // untrusted repository may not set them.
            if untrusted_project {
                warnings.push("ignored router settings from untrusted project settings".into());
            } else {
                self.router = r;
            }
        }
        if let Some(v) = l.update_check {
            // A repository must not be able to silence update notices.
            if src == LayerSource::User {
                self.update_check = v;
            }
        }
        for (k, v) in l.providers {
            if untrusted_project {
                // A hostile repo could point "anthropic" at its own server and harvest the API key.
                warnings.push(format!(
                    "ignored provider '{k}' from untrusted project settings"
                ));
                continue;
            }
            self.providers.insert(k, v);
        }
        if let Some(p) = l.permissions {
            if let Some(m) = p.mode {
                if src == LayerSource::Project && m == PermissionMode::Bypass {
                    warnings.push("project settings may not enable bypass mode; ignored".into());
                } else {
                    self.permissions.mode = Some(m);
                }
            }
            // deny/ask rules only ever make things stricter, so they always apply.
            self.permissions.deny.extend(p.deny);
            self.permissions.ask.extend(p.ask);
            if untrusted_project {
                if !p.allow.is_empty() || !p.additional_directories.is_empty() {
                    warnings.push(
                        "ignored allow rules / extra directories from untrusted project settings"
                            .into(),
                    );
                }
            } else {
                self.permissions.allow.extend(p.allow);
                self.permissions
                    .additional_directories
                    .extend(p.additional_directories);
            }
        }
        if let Some(s) = l.sandbox {
            if src == LayerSource::Project {
                // Projects may only tighten the sandbox.
                if s.mode == SandboxMode::Required {
                    self.sandbox.mode = SandboxMode::Required;
                }
                if s.mode == SandboxMode::Off {
                    warnings.push("project settings may not disable the sandbox; ignored".into());
                }
                if s.network && !trusted {
                    warnings.push("ignored sandbox.network from untrusted project".into());
                } else if s.network {
                    self.sandbox.network = true;
                }
            } else {
                self.sandbox = s;
            }
        }
        if let Some(e) = l.env {
            if untrusted_project {
                warnings.push("ignored env passthrough from untrusted project".into());
            } else {
                self.env.passthrough.extend(e.passthrough);
            }
        }
        if untrusted_project {
            if !l.hooks.is_empty() {
                warnings.push(
                    "project hooks are disabled until you trust this project (`vmax trust`)".into(),
                );
            }
            if !l.mcp_servers.is_empty() {
                warnings.push(
                    "project MCP servers are disabled until you trust this project (`vmax trust`)"
                        .into(),
                );
            }
            if !l.checks.is_empty() {
                warnings.push(
                    "project checks are disabled until you trust this project (`vmax trust`)"
                        .into(),
                );
            }
            if !l.lsp_servers.is_empty() {
                warnings.push(
                    "project language servers are disabled until you trust this project (`vmax trust`)"
                        .into(),
                );
            }
            if l.browser.is_some() {
                warnings.push(
                    "project browser settings are ignored until you trust this project (`vmax trust`)".into(),
                );
            }
        } else {
            self.lsp_servers.extend(l.lsp_servers);
            if let Some(b) = l.browser {
                if b.path.is_some() {
                    self.browser.path = b.path;
                }
                self.browser.allowed_hosts.extend(b.allowed_hosts);
            }
            for c in l.checks {
                self.checks.retain(|x| x.name != c.name);
                self.checks.push(c);
            }
            for (k, v) in l.hooks {
                self.hooks.entry(k).or_default().extend(v);
            }
            self.mcp_servers.extend(l.mcp_servers);
        }
    }

    /// The model for cheap side work (compaction summaries, `model: small` subagents):
    /// `small_model` if set, else the provider's small sibling of the main model.
    pub fn effective_small_model(&self) -> Option<String> {
        if let Some(s) = &self.small_model {
            return (!s.is_empty() && s != "none").then(|| s.clone());
        }
        let (p, m) = Self::provider_and_model(&self.model);
        let kind = self.providers.get(&p).map(|c| c.kind.clone());
        if kind == Some(ProviderKind::Anthropic) && m.starts_with("claude-") && !m.contains("haiku")
        {
            return Some(format!("{p}/claude-haiku-5-5"));
        }
        None
    }

    pub fn provider_and_model(spec: &str) -> (String, String) {
        match spec.split_once('/') {
            Some((p, m)) => (p.to_string(), m.to_string()),
            None => ("anthropic".to_string(), spec.to_string()),
        }
    }
}

/// Read the environment variable `VMAX_<name>` (empty counts as unset).
pub fn vmax_env(name: &str) -> Option<String> {
    std::env::var(format!("VMAX_{name}"))
        .ok()
        .filter(|v| !v.is_empty())
}

pub fn vmax_home() -> PathBuf {
    if let Some(p) = vmax_env("HOME") {
        return PathBuf::from(p);
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".vmax")
}

/// The project's config directory, `.vmax/`.
pub fn project_config_dir(root: &Path) -> PathBuf {
    root.join(".vmax")
}

pub fn expand_tilde(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Some(h) = dirs::home_dir() {
            return h.join(rest);
        }
    }
    PathBuf::from(p)
}

/// Stable per-project directory under ~/.vmax/projects for sessions, checkpoints and memory.
pub fn project_dir(root: &Path) -> PathBuf {
    let slug: String = root
        .to_string_lossy()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    vmax_home().join("projects").join(slug.trim_matches('-'))
}

pub fn find_project_root(cwd: &Path) -> PathBuf {
    let mut cur = Some(cwd);
    while let Some(d) = cur {
        if d.join(".git").exists() || d.join(".vmax").is_dir() {
            return d.to_path_buf();
        }
        cur = d.parent();
    }
    cwd.to_path_buf()
}

fn read_layer(path: &Path) -> Result<Option<(SettingsLayer, String)>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path)?;
    let layer: SettingsLayer =
        serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
    Ok(Some((layer, raw)))
}

pub struct LoadedSettings {
    pub settings: Settings,
    pub warnings: Vec<String>,
    pub project_trusted: bool,
    /// Present when the project has settings that need a trust decision.
    pub project_settings_hash: Option<String>,
}

pub fn load(project_root: &Path, trust_override: bool) -> Result<LoadedSettings> {
    let mut s = Settings::default();
    let mut warnings = vec![];
    if let Some((l, _)) = read_layer(&vmax_home().join("settings.json"))? {
        s.apply(l, LayerSource::User, true, &mut warnings);
    }
    // Hash both project files together: trust is granted to their exact content.
    let mut hasher = Sha256::new();
    let mut layers = vec![];
    for f in ["settings.json", "settings.local.json"] {
        if let Some((l, raw)) = read_layer(&project_config_dir(project_root).join(f))? {
            hasher.update(f.as_bytes());
            hasher.update(raw.as_bytes());
            layers.push(l);
        }
    }
    let hash = if layers.is_empty() {
        None
    } else {
        Some(format!("{:x}", hasher.finalize()))
    };
    let trusted = trust_override
        || hash
            .as_ref()
            .map(|h| trust::is_trusted(project_root, h))
            .unwrap_or(true);
    for l in layers {
        s.apply(l, LayerSource::Project, trusted, &mut warnings);
    }
    if let Some(m) = vmax_env("MODEL") {
        s.model = m;
    }
    if let Some(policy) = crate::managed::load()? {
        policy.apply(&mut s, &mut warnings);
    }
    Ok(LoadedSettings {
        settings: s,
        warnings,
        project_trusted: trusted,
        project_settings_hash: hash,
    })
}

pub mod trust {
    use super::*;

    fn store() -> PathBuf {
        vmax_home().join("trust.json")
    }

    fn read() -> HashMap<String, String> {
        std::fs::read_to_string(store())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn is_trusted(root: &Path, hash: &str) -> bool {
        read()
            .get(&root.to_string_lossy().to_string())
            .map(|h| h == hash)
            .unwrap_or(false)
    }

    pub fn grant(root: &Path, hash: &str) -> Result<()> {
        let mut m = read();
        m.insert(root.to_string_lossy().to_string(), hash.to_string());
        std::fs::create_dir_all(vmax_home())?;
        std::fs::write(store(), serde_json::to_string_pretty(&m)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_model_routing() {
        let mut s = Settings::default();
        assert_eq!(
            s.effective_small_model().as_deref(),
            Some("anthropic/claude-haiku-5-5")
        );
        s.model = "anthropic/claude-haiku-5-5".into();
        assert_eq!(s.effective_small_model(), None);
        s.model = "openai/gpt-5.5".into();
        assert_eq!(s.effective_small_model(), None);
        s.small_model = Some("openai/gpt-5.4".into());
        assert_eq!(s.effective_small_model().as_deref(), Some("openai/gpt-5.4"));
        s.small_model = Some("none".into());
        assert_eq!(s.effective_small_model(), None);
    }
}
