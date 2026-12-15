//! Managed settings: a machine-wide policy file an administrator deploys (MDM, Ansible, GPO…).
//! It is applied after user and project settings and can only make things stricter: users and
//! repositories cannot loosen it.
//!
//! Location (first that exists):
//! * Linux: `/etc/vmax/managed-settings.json`
//! * macOS: `/Library/Application Support/V-max/managed-settings.json`
//! * Windows: `C:\ProgramData\V-max\managed-settings.json`
//! * `VMAX_MANAGED_SETTINGS` — only when no system file exists (for testing a policy before
//!   rolling it out; it can never replace a deployed one).

use anyhow::{Context, Result};
use globset::Glob;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::config::{ProviderConfig, Settings};
use crate::security::permissions::PermissionMode;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ManagedPermissions {
    /// Rules that always apply (added to everyone's deny list), e.g. "Bash(curl:*)", "WebFetch".
    #[serde(default)]
    pub deny: Vec<String>,
    /// Rules that always ask, even when a user allow-rule matches.
    #[serde(default)]
    pub ask: Vec<String>,
    /// Forbid bypass mode (and --dangerously-skip-sandbox).
    #[serde(default)]
    pub disable_bypass: bool,
    /// Ignore allow-rules from user and project settings (only managed `allow` apply).
    #[serde(default)]
    pub managed_allow_only: bool,
    #[serde(default)]
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AuditSettings {
    #[serde(default)]
    pub enabled: bool,
    /// Directory for audit files (default ~/.vmax/audit). `{user}` is replaced by the user name.
    #[serde(default)]
    pub dir: Option<String>,
    /// Record tool inputs (redacted, truncated). Off: only tool names and subjects.
    #[serde(default = "yes")]
    pub include_inputs: bool,
}

fn yes() -> bool {
    true
}

fn six() -> u32 {
    6
}

/// The local usage log behind `vmax ops`: numbers and names only (model, tokens, cost,
/// timings, tool, decision, error), never commands, paths, prompts or output.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UsageLogSettings {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Directory (default ~/.vmax/usage). `{user}` is replaced by the user name.
    #[serde(default)]
    pub dir: Option<String>,
    /// Monthly files older than this many months are deleted (0 keeps everything).
    #[serde(default = "six")]
    pub retention_months: u32,
}

impl Default for UsageLogSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            dir: None,
            retention_months: 6,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct TelemetrySettings {
    /// OTLP/HTTP endpoint, e.g. "https://otel.example.com:4318" (logs go to /v1/logs, metrics to /v1/metrics).
    #[serde(default)]
    pub otlp_endpoint: Option<String>,
    /// Extra headers (e.g. authorization). Values may use ${ENV_VAR}.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Extra resource attributes, e.g. {"team": "payments"}.
    #[serde(default)]
    pub resource: BTreeMap<String, String>,
    /// Send tool inputs in log records (redacted). Default off.
    #[serde(default)]
    pub include_inputs: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ManagedPolicy {
    /// Shown to users in /status and doctor, e.g. "Managed by ACME IT — #dev-tools".
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub permissions: ManagedPermissions,
    /// Shell commands must run in the OS sandbox.
    #[serde(default)]
    pub require_sandbox: bool,
    /// Never allow network inside the sandbox, whatever users configure.
    #[serde(default)]
    pub forbid_sandbox_network: bool,
    /// Only these providers may be used (empty = any).
    #[serde(default)]
    pub allowed_providers: Vec<String>,
    /// Only models matching these globs, e.g. "anthropic/claude-*" (empty = any).
    #[serde(default)]
    pub allowed_models: Vec<String>,
    /// Provider definitions that override user ones (e.g. a corporate gateway).
    #[serde(default)]
    pub providers: BTreeMap<String, ProviderConfig>,
    /// Default model for everyone (users may still pick another allowed one).
    #[serde(default)]
    pub model: Option<String>,
    /// Features to switch off: "browser", "web" (WebFetch), "mcp", "cloud", "daemon", "hooks",
    /// "eval", "serve", "ops" ("monitor" is still accepted for "ops"), "image_generation".
    #[serde(default)]
    pub disable: Vec<String>,
    /// When MCP is enabled: only these server names may start (empty = any).
    #[serde(default)]
    pub mcp_allowlist: Vec<String>,
    #[serde(default)]
    pub audit: Option<AuditSettings>,
    #[serde(default)]
    pub telemetry: Option<TelemetrySettings>,
    /// Turn off the update check (updates handled by IT).
    #[serde(default)]
    pub disable_update_check: bool,
    /// Refuse `vmax update` entirely (IT ships versions).
    #[serde(default)]
    pub disable_self_update: bool,
    /// `vmax update` must verify the release's GitHub build-provenance attestation (needs `gh`).
    #[serde(default)]
    pub require_attestation: bool,
    /// Where the policy was read from (filled in when loading).
    #[serde(skip)]
    pub source: Option<PathBuf>,
}

pub fn system_path() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/V-max/managed-settings.json")
    } else if cfg!(windows) {
        PathBuf::from(r"C:\ProgramData\V-max\managed-settings.json")
    } else {
        PathBuf::from("/etc/vmax/managed-settings.json")
    }
}

/// The policy in force, if any. A policy that exists but can't be parsed is an error: failing
/// open would silently drop an organisation's restrictions.
pub fn load() -> Result<Option<ManagedPolicy>> {
    let sys = system_path();
    let path = if sys.exists() {
        sys
    } else if let Some(p) = std::env::var_os("VMAX_MANAGED_SETTINGS") {
        PathBuf::from(p)
    } else {
        return Ok(None);
    };
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("reading managed settings {}", path.display()))?;
    let mut p: ManagedPolicy = serde_json::from_str(&text).with_context(|| {
        format!(
            "managed settings {} are invalid; fix them or ask your administrator",
            path.display()
        )
    })?;
    p.source = Some(path);
    Ok(Some(p))
}

impl ManagedPolicy {
    pub fn disabled(&self, feature: &str) -> bool {
        // "monitor" was the name of `vmax ops` before 0.10.1; policies written then keep working.
        self.disable
            .iter()
            .any(|d| d == feature || (feature == "ops" && d == "monitor"))
    }

    /// Is this provider/model allowed? Err explains why not.
    pub fn check_model(&self, spec: &str) -> std::result::Result<(), String> {
        let (p, _) = Settings::provider_and_model(spec);
        if !self.allowed_providers.is_empty() && !self.allowed_providers.iter().any(|x| x == &p) {
            return Err(format!(
                "provider '{p}' is not allowed by your organisation's policy (allowed: {})",
                self.allowed_providers.join(", ")
            ));
        }
        if !self.allowed_models.is_empty() {
            let full = if spec.contains('/') {
                spec.to_string()
            } else {
                format!("{p}/{spec}")
            };
            let ok = self.allowed_models.iter().any(|g| {
                Glob::new(g)
                    .map(|g| g.compile_matcher().is_match(&full))
                    .unwrap_or(false)
            });
            if !ok {
                return Err(format!(
                    "model '{full}' is not allowed by your organisation's policy (allowed: {})",
                    self.allowed_models.join(", ")
                ));
            }
        }
        Ok(())
    }

    /// Apply to merged user/project settings. Only ever tightens.
    pub fn apply(&self, s: &mut Settings, warnings: &mut Vec<String>) {
        let p = &self.permissions;
        s.permissions.deny.extend(p.deny.iter().cloned());
        s.permissions.ask.extend(p.ask.iter().cloned());
        if p.managed_allow_only {
            s.permissions.allow = p.allow.clone();
            s.permissions.additional_directories.clear();
        } else {
            s.permissions.allow.extend(p.allow.iter().cloned());
        }
        if p.disable_bypass && s.permissions.mode == Some(PermissionMode::Bypass) {
            s.permissions.mode = Some(PermissionMode::Default);
            warnings.push("bypass mode is disabled by your organisation's policy".into());
        }
        if self.require_sandbox {
            s.sandbox.mode = crate::config::SandboxMode::Required;
        }
        if self.forbid_sandbox_network {
            s.sandbox.network = false;
        }
        for (k, v) in &self.providers {
            s.providers.insert(k.clone(), v.clone());
        }
        if let Some(m) = &self.model {
            if self.check_model(&s.model).is_err() || s.model == Settings::default().model {
                s.model = m.clone();
            }
        }
        if self.disabled("mcp") {
            s.mcp_servers.clear();
        } else if !self.mcp_allowlist.is_empty() {
            let before = s.mcp_servers.len();
            s.mcp_servers.retain(|k, _| self.mcp_allowlist.contains(k));
            if s.mcp_servers.len() < before {
                warnings.push("some MCP servers are not on your organisation's allow-list and were not started".into());
            }
        }
        if self.disabled("hooks") {
            s.hooks.clear();
        }
        if self.disabled("browser") {
            s.permissions.deny.push("Browser".into());
        }
        if self.disabled("image_generation") {
            s.image_generation.model = None;
        }
        if self.disabled("web") {
            s.permissions.deny.push("WebFetch".into());
            s.permissions.deny.push("WebSearch".into());
        }
        if let Some(a) = &self.audit {
            if a.enabled {
                s.audit = a.clone();
            }
        }
        if let Some(t) = &self.telemetry {
            if t.otlp_endpoint.is_some() {
                s.telemetry = t.clone();
            }
        }
        if self.disable_update_check {
            s.update_check = false;
        }
        s.managed = Some(std::sync::Arc::new(self.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_tightens_settings() {
        let p: ManagedPolicy = serde_json::from_str(
            r#"{"permissions":{"deny":["Bash(curl:*)"],"disable_bypass":true,"managed_allow_only":true,"allow":["Read"]},
                "require_sandbox":true,"allowed_providers":["anthropic"],"allowed_models":["anthropic/claude-*"],
                "disable":["browser","mcp"],"audit":{"enabled":true}}"#,
        )
        .unwrap();
        let mut s = Settings::default();
        s.permissions.allow = vec!["Bash".into()];
        s.permissions.mode = Some(PermissionMode::Bypass);
        let mut w = vec![];
        p.apply(&mut s, &mut w);
        assert_eq!(s.permissions.allow, vec!["Read".to_string()]);
        assert!(s.permissions.deny.contains(&"Bash(curl:*)".to_string()));
        assert!(s.permissions.deny.contains(&"Browser".to_string()));
        assert_eq!(s.permissions.mode, Some(PermissionMode::Default));
        assert_eq!(s.sandbox.mode, crate::config::SandboxMode::Required);
        assert!(s.audit.enabled);
        assert!(p.check_model("anthropic/claude-sonnet-5-5").is_ok());
        assert!(p.check_model("openai/gpt-5.5").is_err());
        assert!(p.check_model("anthropic/other").is_err());
    }
}
