//! Model router: picks a model per prompt from your rules, falls back to other models when the
//! current one keeps failing, and can switch to a cheaper model once a budget warning is reached.
//!
//! ```json
//! "router": {
//!   "rules": [
//!     { "keywords": ["explain", "summarize", "what is"], "model": "small" },
//!     { "images": true, "model": "anthropic/claude-sonnet-5-5" }
//!   ],
//!   "fallbacks": ["openai/gpt-5", "openrouter/qwen/qwen3-coder"],
//!   "on_budget_warning": "small"
//! }
//! ```
//!
//! "small" and "main" stand for `small_model` and `model`. Every routed model still goes through
//! the managed policy's model allow-list (`providers::build`).

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::config::Settings;
use crate::providers::{self, Provider};

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct RouterSettings {
    /// Tried in order when the current model keeps failing (overloaded, rate limited, outage,
    /// network). The switch lasts until the end of that prompt.
    pub fallbacks: Vec<String>,
    /// Per-prompt routing for the main agent; the first matching rule wins, otherwise `model`.
    pub rules: Vec<RouteRule>,
    /// Once a budget warning is reached, use this model for the rest of the session.
    pub on_budget_warning: Option<String>,
}

impl RouterSettings {
    pub fn is_empty(&self) -> bool {
        self.fallbacks.is_empty() && self.rules.is_empty() && self.on_budget_warning.is_none()
    }
}

/// Every condition that is set must hold. A rule with no conditions matches every prompt.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct RouteRule {
    /// Case-insensitive words or phrases; matches when the prompt contains any of them.
    pub keywords: Vec<String>,
    /// Matches prompts with at most this many characters.
    pub max_chars: Option<usize>,
    /// Matches prompts with (true) or without (false) attached images.
    pub images: Option<bool>,
    /// "small", "main", or "provider/model".
    pub model: String,
}

impl RouteRule {
    fn matches(&self, prompt: &str, has_images: bool) -> bool {
        if let Some(n) = self.max_chars {
            if prompt.chars().count() > n {
                return false;
            }
        }
        if let Some(want) = self.images {
            if want != has_images {
                return false;
            }
        }
        if !self.keywords.is_empty() {
            let p = prompt.to_lowercase();
            if !self
                .keywords
                .iter()
                .any(|k| !k.trim().is_empty() && contains_phrase(&p, &k.to_lowercase()))
            {
                return false;
            }
        }
        true
    }
}

/// `needle` occurs in `hay` on word boundaries ("fix" matches "fix the bug", not "prefix").
fn contains_phrase(hay: &str, needle: &str) -> bool {
    let needle = needle.trim();
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    let mut from = 0;
    while let Some(i) = hay[from..].find(needle) {
        let start = from + i;
        let end = start + needle.len();
        let before_ok = hay[..start].chars().next_back().is_none_or(|c| !is_word(c));
        let after_ok = hay[end..].chars().next().is_none_or(|c| !is_word(c));
        if before_ok && after_ok {
            return true;
        }
        from = start + needle.chars().next().map_or(1, |c| c.len_utf8());
    }
    false
}

/// A model the agent can switch to: its provider, the bare model id, and the "provider/model" spec.
#[derive(Clone)]
pub struct Route {
    pub provider: Arc<dyn Provider>,
    pub model: String,
    pub spec: String,
}

type ProviderCache = Mutex<HashMap<String, (Arc<dyn Provider>, String)>>;

pub struct Router {
    settings: Arc<Settings>,
    cache: ProviderCache,
    /// Set once the budget warning switched the session to a cheaper model.
    downshifted: Mutex<Option<String>>,
}

impl Router {
    pub fn new(settings: Arc<Settings>) -> Arc<Self> {
        Arc::new(Self {
            settings,
            cache: Mutex::default(),
            downshifted: Mutex::default(),
        })
    }

    fn cfg(&self) -> &RouterSettings {
        &self.settings.router
    }

    /// "small" / "main" aliases → a concrete "provider/model".
    pub fn expand(&self, spec: &str) -> Option<String> {
        match spec.trim() {
            "" => None,
            "main" => Some(self.settings.model.clone()),
            "small" => self
                .settings
                .effective_small_model()
                .or_else(|| Some(self.settings.model.clone())),
            s => Some(s.to_string()),
        }
    }

    pub fn resolve(&self, spec: &str) -> Result<Route> {
        let spec = self
            .expand(spec)
            .ok_or_else(|| anyhow!("empty model in router settings"))?;
        let mut cache = self.cache.lock().unwrap();
        let (provider, model) = match cache.get(&spec) {
            Some(p) => p.clone(),
            None => {
                let p = providers::build(&self.settings, &spec)?;
                cache.insert(spec.clone(), p.clone());
                p
            }
        };
        Ok(Route {
            provider,
            model,
            spec,
        })
    }

    /// The model this prompt should start on, if the rules or a budget downshift say so.
    /// Returns the expanded spec and why.
    pub fn choose(&self, prompt: &str, has_images: bool) -> Option<(String, String)> {
        if let Some(s) = self.downshifted.lock().unwrap().clone() {
            return Some((s, "budget warning".into()));
        }
        self.cfg()
            .rules
            .iter()
            .enumerate()
            .find(|(_, r)| r.matches(prompt, has_images))
            .and_then(|(i, r)| {
                self.expand(&r.model)
                    .map(|s| (s, format!("rule {}", i + 1)))
            })
    }

    /// Fallback models to try after `failed`, in order, skipping ones already tried.
    pub fn fallbacks_after(&self, tried: &[String]) -> Vec<String> {
        self.cfg()
            .fallbacks
            .iter()
            .filter_map(|f| self.expand(f))
            .filter(|f| !tried.contains(f))
            .fold(Vec::new(), |mut v, f| {
                if !v.contains(&f) {
                    v.push(f);
                }
                v
            })
    }

    /// Called on a budget warning. Returns the model to switch to the first time only.
    pub fn downshift(&self) -> Option<String> {
        let target = self
            .cfg()
            .on_budget_warning
            .as_deref()
            .and_then(|s| self.expand(s))?;
        let mut d = self.downshifted.lock().unwrap();
        if d.is_some() {
            return None;
        }
        *d = Some(target.clone());
        Some(target)
    }

    pub fn downshifted(&self) -> Option<String> {
        self.downshifted.lock().unwrap().clone()
    }

    /// One-line description for `/router`.
    pub fn describe(&self) -> String {
        let c = self.cfg();
        if c.is_empty() {
            return "router: off (add \"router\" to settings.json: rules, fallbacks, on_budget_warning)".into();
        }
        let mut s = String::from("router:");
        for (i, r) in c.rules.iter().enumerate() {
            let mut cond = vec![];
            if !r.keywords.is_empty() {
                cond.push(format!("keywords {}", r.keywords.join("|")));
            }
            if let Some(n) = r.max_chars {
                cond.push(format!("≤{n} chars"));
            }
            if let Some(b) = r.images {
                cond.push(if b { "with images" } else { "no images" }.into());
            }
            if cond.is_empty() {
                cond.push("any prompt".into());
            }
            s.push_str(&format!(
                "\n  rule {}: {} → {}",
                i + 1,
                cond.join(", "),
                self.expand(&r.model).unwrap_or_default()
            ));
        }
        if !c.fallbacks.is_empty() {
            let f: Vec<String> = c.fallbacks.iter().filter_map(|f| self.expand(f)).collect();
            s.push_str(&format!("\n  fallbacks: {}", f.join(" → ")));
        }
        if let Some(b) = &c.on_budget_warning {
            s.push_str(&format!(
                "\n  on budget warning: {}{}",
                self.expand(b).unwrap_or_default(),
                if self.downshifted().is_some() {
                    " (active)"
                } else {
                    ""
                }
            ));
        }
        s
    }
}

/// Whether a failed model call is worth retrying on a different model: outages, overload, rate
/// limits and network trouble. Bad requests, auth and content errors are not (another model would
/// most likely fail the same way, or the user needs to fix their key).
pub fn is_failover_error(e: &anyhow::Error) -> bool {
    let s = format!("{e:#}").to_lowercase();
    if s.contains("interrupted by user") || s == "interrupted" {
        return false;
    }
    if let Some(rest) = s.split("model api error ").nth(1) {
        let code: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(code) = code.parse::<u16>() {
            return matches!(code, 408 | 409 | 429 | 500..=599);
        }
    }
    s.contains("network error")
        || s.contains("overloaded")
        || s.contains("rate_limit")
        || s.contains("rate limit")
        || s.contains("stalled")
        || s.contains("stream interrupted")
        || s.contains("timed out")
        || s.contains("api_error")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(router: RouterSettings) -> Arc<Settings> {
        Arc::new(Settings {
            model: "mock/main".into(),
            small_model: Some("mock/small".into()),
            router,
            ..Default::default()
        })
    }

    #[test]
    fn rules_match_first_and_expand_aliases() {
        let r = Router::new(settings(RouterSettings {
            rules: vec![
                RouteRule {
                    images: Some(true),
                    model: "mock/vision".into(),
                    ..Default::default()
                },
                RouteRule {
                    keywords: vec!["explain".into(), "what is".into()],
                    model: "small".into(),
                    ..Default::default()
                },
                RouteRule {
                    max_chars: Some(10),
                    model: "main".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }));
        assert_eq!(
            r.choose("Explain this function", false),
            Some(("mock/small".into(), "rule 2".into()))
        );
        assert_eq!(
            r.choose("so what is a monad?", false).unwrap().0,
            "mock/small"
        );
        // Word boundaries: "explained" in "unexplained" is not the keyword "explain".
        assert_eq!(r.choose("fix the unexplainedness here please", false), None);
        assert_eq!(r.choose("explain", true).unwrap().0, "mock/vision");
        assert_eq!(r.choose("hi", false).unwrap().1, "rule 3");
        assert_eq!(r.choose("refactor the parser module", false), None);
    }

    #[test]
    fn fallbacks_skip_tried_and_duplicates() {
        let r = Router::new(settings(RouterSettings {
            fallbacks: vec![
                "mock/a".into(),
                "main".into(),
                "mock/a".into(),
                "mock/b".into(),
            ],
            ..Default::default()
        }));
        assert_eq!(
            r.fallbacks_after(&["mock/main".into()]),
            vec!["mock/a".to_string(), "mock/b".into()]
        );
    }

    #[test]
    fn downshift_happens_once_and_wins_over_rules() {
        let r = Router::new(settings(RouterSettings {
            rules: vec![RouteRule {
                model: "mock/big".into(),
                ..Default::default()
            }],
            on_budget_warning: Some("small".into()),
            ..Default::default()
        }));
        assert_eq!(r.choose("anything", false).unwrap().0, "mock/big");
        assert_eq!(r.downshift(), Some("mock/small".into()));
        assert_eq!(r.downshift(), None);
        assert_eq!(
            r.choose("anything", false),
            Some(("mock/small".into(), "budget warning".into()))
        );
    }

    #[test]
    fn failover_classification() {
        let yes = [
            "model API error 529 Overloaded: {}",
            "model API error 503 Service Unavailable: x",
            "model API error 429 Too Many Requests: x",
            "network error calling model API: connection refused",
            "stream interrupted",
        ];
        for m in yes {
            assert!(is_failover_error(&anyhow!(m.to_string())), "{m}");
        }
        let no = [
            "model API error 400 Bad Request: prompt too long",
            "model API error 401 Unauthorized: invalid x-api-key",
            "interrupted",
        ];
        for m in no {
            assert!(!is_failover_error(&anyhow!(m.to_string())), "{m}");
        }
    }
}
