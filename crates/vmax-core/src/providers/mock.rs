//! Scripted provider for tests, CI dry-runs and offline demos.
//!
//! `VMAX_MOCK_SCRIPT` points at a JSON array; element *n* is the response to the *n*-th model
//! call in a conversation (n = number of assistant messages already present). Each element is
//! an array of blocks: `{"text": "..."}`, `{"thinking": "..."}` or `{"tool": "Name", "input": {...}}`.
//! `VMAX_MOCK_RECORD` names a file that gets one JSON line per request (model, reasoning,
//! number of messages), so tests can check what would have been sent. A model id of the form
//! `fail-<status>` (e.g. `mock/fail-529`) fails every request with that HTTP status.

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use serde_json::Value;

use super::{Provider, StreamDelta};
use crate::types::*;

pub struct MockProvider {
    script: Vec<Value>,
}

impl MockProvider {
    pub fn from_env() -> Result<Self> {
        let script = match std::env::var("VMAX_MOCK_SCRIPT") {
            Ok(path) => serde_json::from_str(&std::fs::read_to_string(&path)?)?,
            Err(_) => vec![],
        };
        Ok(Self { script })
    }
    pub fn new(script: Vec<Value>) -> Self {
        Self { script }
    }
}

#[async_trait]
impl Provider for MockProvider {
    fn name(&self) -> &str {
        "mock"
    }

    /// Streams the scripted text word by word (`VMAX_MOCK_STREAM_MS` = pause between words).
    async fn stream(
        &self,
        req: &CompletionRequest,
        on: &(dyn Fn(StreamDelta) + Send + Sync),
    ) -> Result<ModelResponse> {
        let r = self.complete(req).await?;
        let pause = std::env::var("VMAX_MOCK_STREAM_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let th = r.thinking();
        if !th.is_empty() {
            if pause == 0 {
                on(StreamDelta::Thinking(th));
            } else {
                for w in th.split_inclusive(' ') {
                    on(StreamDelta::Thinking(w.to_string()));
                    tokio::time::sleep(std::time::Duration::from_millis(pause)).await;
                }
            }
        }
        for w in r.text().split_inclusive(' ') {
            on(StreamDelta::Text(w.to_string()));
            if pause > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(pause)).await;
            }
        }
        Ok(r)
    }

    async fn complete(&self, req: &CompletionRequest) -> Result<ModelResponse> {
        if let Ok(path) = std::env::var("VMAX_MOCK_RECORD") {
            use std::io::Write;
            let line = serde_json::json!({
                "model": req.model,
                "messages": req.messages.len(),
                "reasoning": req.reasoning.map(|r| serde_json::json!({
                    "effort": r.effort, "thinking": r.thinking, "show": r.show,
                })),
                "thinking_blocks": req.messages.iter().flat_map(|m| &m.content)
                    .filter(|b| b.is_thinking()).count(),
            });
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                let _ = writeln!(f, "{line}");
            }
        }
        // "mock/fail-529" etc. fails like a real API outage (router fallback tests).
        if let Some(code) = req.model.strip_prefix("fail-") {
            return Err(anyhow!(
                "model API error {code} (mock outage): try again later"
            ));
        }
        // Summarisation requests (compaction) get a canned summary.
        if req.tools.is_empty() && req.system.contains("summariz") {
            return Ok(ModelResponse {
                content: vec![ContentBlock::Text {
                    text: "Summary of earlier conversation (mock).".into(),
                }],
                stop_reason: StopReason::EndTurn,
                usage: Usage::default(),
            });
        }
        let n = req
            .messages
            .iter()
            .filter(|m| m.role == Role::Assistant)
            .count();
        // Keyed scripts: [{"match": "substring of first user message", "steps": [...]}, ...]
        let keyed = self
            .script
            .first()
            .map(|v| v.get("match").is_some())
            .unwrap_or(false);
        let steps: Vec<Value> = if keyed {
            let first = req.messages.first().map(|m| m.text()).unwrap_or_default();
            self.script
                .iter()
                .find(|s| first.contains(s["match"].as_str().unwrap_or("\u{0}")))
                .or_else(|| self.script.iter().find(|s| s["match"] == "*"))
                .and_then(|s| s["steps"].as_array().cloned())
                .unwrap_or_default()
        } else {
            self.script.clone()
        };
        let step = steps
            .get(n)
            .cloned()
            .unwrap_or_else(|| serde_json::json!([{"text": "(mock) done."}]));
        let arr = step
            .as_array()
            .ok_or_else(|| anyhow!("mock script step {n} must be an array"))?;
        let mut content = vec![];
        for (i, b) in arr.iter().enumerate() {
            if let Some(t) = b.get("text").and_then(|t| t.as_str()) {
                content.push(ContentBlock::Text { text: t.into() });
            } else if let Some(t) = b.get("thinking").and_then(|t| t.as_str()) {
                content.push(ContentBlock::Thinking {
                    text: t.into(),
                    signature: Some(format!("mock-sig-{n}-{i}")),
                    redacted: None,
                });
            } else if let Some(name) = b.get("tool").and_then(|t| t.as_str()) {
                content.push(ContentBlock::ToolUse {
                    id: format!("mock_{n}_{i}"),
                    name: name.into(),
                    input: b
                        .get("input")
                        .cloned()
                        .unwrap_or(Value::Object(Default::default())),
                });
            }
        }
        let thought = content.iter().any(|b| b.is_thinking());
        let stop_reason = if content
            .iter()
            .any(|b| matches!(b, ContentBlock::ToolUse { .. }))
        {
            StopReason::ToolUse
        } else {
            StopReason::EndTurn
        };
        Ok(ModelResponse {
            content,
            stop_reason,
            usage: Usage {
                input_tokens: 10,
                output_tokens: 5,
                reasoning_tokens: if thought { 3 } else { 0 },
                ..Default::default()
            },
        })
    }
}
