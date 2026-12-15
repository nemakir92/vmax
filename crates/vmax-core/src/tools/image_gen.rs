//! `GenerateImage`: create a picture from a description with an image model and save it in the
//! project (icons, illustrations, placeholder art, mockups). The model sees the result.
//!
//! ```json
//! "image_generation": { "model": "openai/gpt-image-1", "size": "1024x1024", "price_usd": 0.04 }
//! ```
//!
//! Works with OpenAI and OpenAI-compatible servers that implement `POST /images/generations`.
//! The tool exists only when `image_generation.model` is set. Saving the file is an edit, so it
//! asks like any other edit (unless accept-edits or an allow rule says otherwise).

use async_trait::async_trait;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{s, Tool, ToolCtx, ToolOutput};
use crate::config::{ProviderKind, Settings};
use crate::security::permissions::{Subject, ToolKind};
use crate::types::ImageData;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct ImageGenSettings {
    /// "provider/model", e.g. "openai/gpt-image-1". Unset: no GenerateImage tool.
    pub model: Option<String>,
    /// Default size, e.g. "1024x1024", "1536x1024", "1024x1536" or "auto".
    pub size: Option<String>,
    /// What one image costs (USD), counted in /usage and against your budget.
    pub price_usd: Option<f64>,
}

const SIZES: [&str; 4] = ["1024x1024", "1536x1024", "1024x1536", "auto"];

/// A 1×1 transparent PNG, the mock provider's "image".
const MOCK_PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";

pub struct GenerateImageTool;

impl GenerateImageTool {
    async fn generate(&self, prompt: &str, size: &str, ctx: &ToolCtx) -> Result<Vec<u8>, String> {
        let settings: &Settings = &ctx.settings;
        let spec = settings
            .image_generation
            .model
            .clone()
            .ok_or("image generation is not configured (set image_generation.model)")?;
        if let Some(p) = &settings.managed {
            p.check_model(&spec)?;
        }
        let (pname, model) = Settings::provider_and_model(&spec);
        let cfg = settings
            .providers
            .get(&pname)
            .ok_or_else(|| format!("unknown provider '{pname}' in image_generation.model"))?;
        let b64 = match cfg.kind {
            ProviderKind::Mock => MOCK_PNG.to_string(),
            ProviderKind::Anthropic => {
                return Err(format!(
                    "{pname} has no image generation; set image_generation.model to an OpenAI-compatible provider, e.g. \"openai/gpt-image-1\""
                ))
            }
            ProviderKind::Openai => {
                let key = crate::credentials::resolve_cfg(&pname, cfg).map(|(k, _)| k);
                if key.is_none() && crate::providers::key_required(&pname, cfg) {
                    return Err(format!(
                        "no API key for provider '{pname}'. Run `vmax login {pname}`"
                    ));
                }
                let base = cfg
                    .base_url
                    .clone()
                    .unwrap_or_else(|| "https://api.openai.com/v1".into());
                let url = format!("{}/images/generations", base.trim_end_matches('/'));
                let http = crate::providers::http_client().map_err(|e| e.to_string())?;
                let mut body = json!({"model": model, "prompt": prompt, "n": 1});
                if size != "auto" {
                    body["size"] = json!(size);
                }
                // dall-e models answer with a URL unless asked for base64; gpt-image-1 always
                // returns base64 and rejects the parameter.
                if model.starts_with("dall-e") {
                    body["response_format"] = json!("b64_json");
                }
                let v = crate::providers::post_json_with_retry(
                    || {
                        let mut rb = http.post(&url);
                        if let Some(k) = &key {
                            rb = rb.bearer_auth(k);
                        }
                        for (h, val) in &cfg.extra_headers {
                            rb = rb.header(h, val);
                        }
                        rb
                    },
                    &body,
                )
                .await
                .map_err(|e| format!("{e:#}"))?;
                v["data"][0]["b64_json"]
                    .as_str()
                    .ok_or("the image API returned no image (data[0].b64_json)")?
                    .to_string()
            }
        };
        base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|_| "the image API returned invalid base64".to_string())
    }
}

#[async_trait]
impl Tool for GenerateImageTool {
    fn name(&self) -> String {
        "GenerateImage".into()
    }
    fn description(&self) -> String {
        "Create an image from a text description with an image model and save it as a PNG in the project (icons, illustrations, placeholder art, UI mockups). Describe subject, style, colours and composition. You see the result; regenerate with a refined prompt if needed. Each image costs money: don't generate speculatively.".into()
    }
    fn schema(&self) -> Value {
        json!({"type":"object","properties":{
            "prompt":{"type":"string","description":"What the image shows, in detail"},
            "path":{"type":"string","description":"Where to save it, a .png file, e.g. assets/hero.png"},
            "size":{"type":"string","enum": SIZES, "description":"Width x height (default from settings, else 1024x1024)"}},
            "required":["prompt","path"]})
    }
    fn kind(&self) -> ToolKind {
        ToolKind::Edit
    }
    fn subject(&self, input: &Value, ctx: &ToolCtx) -> Subject {
        Subject::Path(ctx.resolve(s(input, "path").unwrap_or("image.png")))
    }
    fn preview(&self, input: &Value, _ctx: &ToolCtx) -> Option<String> {
        Some(format!(
            "generate image → {}\nprompt: {}",
            s(input, "path").unwrap_or(""),
            s(input, "prompt").unwrap_or("")
        ))
    }
    fn summarize(&self, input: &Value) -> String {
        format!(
            "{}: {}",
            s(input, "path").unwrap_or(""),
            s(input, "prompt")
                .unwrap_or("")
                .chars()
                .take(80)
                .collect::<String>()
        )
    }
    async fn call(&self, input: Value, ctx: &ToolCtx) -> ToolOutput {
        let (Some(prompt), Some(p)) = (s(&input, "prompt"), s(&input, "path")) else {
            return ToolOutput::err("prompt and path are required");
        };
        if prompt.trim().is_empty() {
            return ToolOutput::err("prompt is empty");
        }
        let path = ctx.resolve(p);
        if !path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("png"))
        {
            return ToolOutput::err("path must end in .png");
        }
        if let Err(e) = super::fs::check_fresh(ctx, &path) {
            return ToolOutput::err(e);
        }
        let size = s(&input, "size")
            .map(String::from)
            .or_else(|| ctx.settings.image_generation.size.clone())
            .unwrap_or_else(|| "1024x1024".into());
        if !SIZES.contains(&size.as_str()) {
            return ToolOutput::err(format!("size must be one of {}", SIZES.join(", ")));
        }
        if let crate::budget::Verdict::Stop(msg) = ctx.budget.check() {
            return ToolOutput::err(msg);
        }
        let started = std::time::Instant::now();
        let png = tokio::select! {
            r = self.generate(prompt, &size, ctx) => r,
            _ = ctx.cancel.cancelled() => return ToolOutput::err("interrupted by user"),
        };
        let spec = ctx
            .settings
            .image_generation
            .model
            .clone()
            .unwrap_or_default();
        let png = match png {
            Ok(b) => b,
            Err(e) => return ToolOutput::err(format!("image generation failed: {e}")),
        };
        let price = ctx.settings.image_generation.price_usd;
        if let Some(c) = price {
            ctx.budget.add(c);
        }
        if let Some(a) = &ctx.audit {
            let ms = started.elapsed().as_millis() as u64;
            // A model call with no tokens, so /usage and the budget count the image's price.
            a.record(
                "model_call",
                json!({"agent": ctx.agent_name, "model": spec, "input_tokens": 0, "output_tokens": 0,
                       "ms": ms, "cost_usd": price}),
            );
            a.record(
                "image_generation",
                json!({"agent": ctx.agent_name, "model": spec, "size": size, "bytes": png.len(), "ms": ms}),
            );
        }
        ctx.checkpoints.record(&path);
        if let Some(d) = path.parent() {
            if let Err(e) = tokio::fs::create_dir_all(d).await {
                return ToolOutput::err(e.to_string());
            }
        }
        if let Err(e) = tokio::fs::write(&path, &png).await {
            return ToolOutput::err(format!("write failed: {e}"));
        }
        ctx.mark_read(&path);
        let attach = png.len() <= 5 * 1024 * 1024;
        ToolOutput {
            content: format!(
                "Saved {} ({size}, {} KB) with {spec}.{}",
                path.display(),
                png.len() / 1024,
                if attach {
                    " The image is attached."
                } else {
                    " (too large to show)"
                }
            ),
            is_error: false,
            images: if attach {
                vec![ImageData {
                    media_type: "image/png".into(),
                    data: base64::engine::general_purpose::STANDARD.encode(&png),
                }]
            } else {
                vec![]
            },
        }
    }
}
