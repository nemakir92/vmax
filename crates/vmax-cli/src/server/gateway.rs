//! The model gateway. Sandboxes call `http://127.0.0.1:<port>/gw/<provider>/…` with a per-runner
//! token; the gateway checks it, picks the organisation's key or the user's own (as the admin
//! decided), enforces the monthly budget and the model allowlist, adds the real key and streams
//! the provider's answer back. Token counts are read from the answer as it passes, so the spend
//! ledger is written by the server and can't be edited from inside a sandbox.

use axum::body::{Body, Bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Response, StatusCode};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Instant;

use super::db::Call;
use super::{crypto, AppState};
use vmax_core::config::ProviderKind;
use vmax_core::types::Usage;

fn error(code: StatusCode, msg: &str) -> Response<Body> {
    // Anthropic- and OpenAI-shaped at once, so either client shows the message.
    let b = json!({"type": "error", "error": {"type": "vmax_server", "message": msg}}).to_string();
    Response::builder()
        .status(code)
        .header("content-type", "application/json")
        .body(Body::from(b))
        .unwrap()
}

/// Running token counts from a (streamed or plain) provider answer.
#[derive(Default)]
pub struct Sniffer {
    buf: Vec<u8>,
    sse: Option<bool>,
    pub usage: Usage,
    anthropic: bool,
}

impl Sniffer {
    pub fn new(anthropic: bool) -> Sniffer {
        Sniffer {
            anthropic,
            ..Default::default()
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        if self.sse.is_none() {
            let t = String::from_utf8_lossy(&chunk[..chunk.len().min(64)]);
            let t = t.trim_start();
            self.sse =
                Some(t.starts_with("event:") || t.starts_with("data:") || t.starts_with(':'));
        }
        if self.sse == Some(true) {
            self.buf.extend_from_slice(chunk);
            while let Some(i) = self.buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=i).collect();
                let line = String::from_utf8_lossy(&line);
                if let Some(d) = line.trim().strip_prefix("data:") {
                    if let Ok(v) = serde_json::from_str::<Value>(d.trim()) {
                        self.take(&v);
                    }
                }
            }
            if self.buf.len() > 1 << 20 {
                self.buf.clear();
            }
        } else if self.buf.len() < 8 << 20 {
            self.buf.extend_from_slice(chunk);
        }
    }

    pub fn finish(&mut self) {
        if self.sse == Some(false) {
            if let Ok(v) = serde_json::from_slice::<Value>(&self.buf) {
                self.take(&v);
            }
        }
    }

    fn take(&mut self, v: &Value) {
        if self.anthropic {
            // message_start carries input counts; message_delta the running output count.
            let u = if v["type"] == "message_start" {
                &v["message"]["usage"]
            } else {
                &v["usage"]
            };
            if !u.is_object() {
                return;
            }
            let get = |k: &str| u[k].as_u64();
            if let Some(i) = get("input_tokens") {
                let r = get("cache_read_input_tokens").unwrap_or(0);
                let w = get("cache_creation_input_tokens").unwrap_or(0);
                if i + r + w > 0 || self.usage.input_tokens == 0 {
                    self.usage.input_tokens = i + r + w;
                    self.usage.cache_read_tokens = r;
                    self.usage.cache_write_tokens = w;
                }
            }
            if let Some(o) = get("output_tokens") {
                self.usage.output_tokens = self.usage.output_tokens.max(o);
            }
        } else {
            let u = &v["usage"];
            if !u.is_object() {
                return;
            }
            self.usage.input_tokens = u["prompt_tokens"].as_u64().unwrap_or(0);
            self.usage.output_tokens = u["completion_tokens"].as_u64().unwrap_or(0);
            self.usage.cache_read_tokens = u["prompt_tokens_details"]["cached_tokens"]
                .as_u64()
                .unwrap_or(0);
            self.usage.reasoning_tokens = u["completion_tokens_details"]["reasoning_tokens"]
                .as_u64()
                .unwrap_or(0);
        }
    }
}

/// `allowed` entries are prefixes of "provider/model"; an empty list allows everything.
pub fn model_allowed(allowed: &[String], provider: &str, model: &str) -> bool {
    let spec = format!("{provider}/{model}");
    allowed.is_empty()
        || allowed
            .iter()
            .any(|a| !a.trim().is_empty() && spec.starts_with(a.trim()))
}

/// The person behind a gateway token: a sandbox's (runner) token or a terminal's (`vmax login
/// --server`), sent as `x-api-key` or `Authorization: Bearer`.
pub fn token_user(
    st: &AppState,
    headers: &HeaderMap,
) -> Result<super::db::User, (StatusCode, &'static str)> {
    let h = |k: &str| headers.get(k).and_then(|v| v.to_str().ok());
    let presented = h("x-api-key")
        .map(String::from)
        .or_else(|| {
            h("authorization")
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(String::from)
        })
        .unwrap_or_default();
    if presented.is_empty() {
        return Err((StatusCode::UNAUTHORIZED, "unknown or expired gateway token"));
    }
    let th = crypto::token_hash(&presented);
    if let Some((org, user_id)) = st.runners.user_for_token(&th) {
        match st.db.user(&org, user_id) {
            Ok(Some(u)) if u.active => Ok(u),
            _ => Err((StatusCode::FORBIDDEN, "this account is disabled")),
        }
    } else if presented.starts_with("vcli-") {
        st.db.cli_token_user(&th).ok_or((
            StatusCode::UNAUTHORIZED,
            "this terminal's sign-in has expired or was revoked: run `vmax login --server` again",
        ))
    } else {
        Err((StatusCode::UNAUTHORIZED, "unknown or expired gateway token"))
    }
}

pub async fn handle(
    State(st): State<Arc<AppState>>,
    Path((provider, rest)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response<Body> {
    let started = Instant::now();
    let h = |k: &str| headers.get(k).and_then(|v| v.to_str().ok());
    let user = match token_user(&st, &headers) {
        Ok(u) => u,
        Err((code, msg)) => return error(code, msg),
    };
    st.touch();
    let Some(pcfg) = st.cfg.providers.get(&provider).cloned() else {
        return error(
            StatusCode::NOT_FOUND,
            &format!("the server has no provider '{provider}'"),
        );
    };
    let anthropic = pcfg.kind == ProviderKind::Anthropic;
    let path_ok = if anthropic {
        rest == "v1/messages"
    } else {
        rest.ends_with("chat/completions")
    };
    if !path_ok {
        return error(
            StatusCode::FORBIDDEN,
            "only the model completion endpoint is reachable through the gateway",
        );
    }
    let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let model = req["model"].as_str().unwrap_or("").to_string();
    if !user.can_run() {
        return error(StatusCode::FORBIDDEN, "viewers can't call models");
    }
    let rs = st.runtime_settings(&user.org);
    if !model_allowed(&rs.allowed_models, &provider, &model) {
        return error(
            StatusCode::FORBIDDEN,
            &format!("the model {provider}/{model} is not allowed on this server; ask your administrator"),
        );
    }

    // Which key, and is there budget left?
    let key_mode = user.key_mode.clone();
    let owner = if key_mode == "own" { user.id } else { 0 };
    let mut key = match super::keys::load(&*st.db, &st.vault, &user.org, owner, &provider) {
        Ok(k) => k,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    if key.is_none() && owner == 0 {
        // An organisation key may also come from the server's environment.
        if let Some(env) = &pcfg.api_key_env {
            key = std::env::var(env).ok().filter(|k| !k.is_empty());
        }
    }
    if key.is_none() && vmax_core::providers::key_required(&provider, &pcfg) {
        let msg = if owner == 0 {
            format!("the organisation has no API key for {provider} yet; ask your administrator to add one")
        } else {
            format!("your account uses your own API keys: add a key for {provider} in Settings")
        };
        return error(StatusCode::FORBIDDEN, &msg);
    }
    if owner == 0 {
        // The organisation's own monthly limit (set by the server operator).
        if let Some(cap) = st.org_limits(&user.org).budget_usd {
            let spent: f64 = st
                .db
                .spend_by_user(&user.org, super::db::month_start())
                .unwrap_or_default()
                .iter()
                .filter_map(|r| r["org_cost_usd"].as_f64())
                .sum();
            if spent >= cap {
                return error(
                    StatusCode::FORBIDDEN,
                    &format!("your organisation's monthly limit of ${cap:.2} is used up; ask your administrator"),
                );
            }
        }
        if let Some(limit) = user.budget_usd.or(rs.default_budget_usd) {
            let spent = st
                .db
                .org_spend(&user.org, user.id, super::db::month_start());
            if spent >= limit {
                return error(
                    StatusCode::FORBIDDEN,
                    &format!("your monthly budget of ${limit:.2} is used up (spent ${spent:.2}); ask your administrator to raise it"),
                );
            }
        }
    }

    let base = pcfg
        .base_url
        .clone()
        .unwrap_or_default()
        .trim_end_matches('/')
        .to_string();
    let url = if anthropic {
        format!("{base}/v1/messages")
    } else {
        format!("{base}/chat/completions")
    };
    let mut rb = st.client.post(&url).body(body);
    for k in [
        "content-type",
        "accept",
        "anthropic-version",
        "anthropic-beta",
    ] {
        if let Some(v) = h(k) {
            rb = rb.header(k, v);
        }
    }
    if let Some(k) = &key {
        rb = if anthropic {
            rb.header("x-api-key", k)
        } else {
            rb.bearer_auth(k)
        };
    }
    for (k, v) in &pcfg.extra_headers {
        rb = rb.header(k, v);
    }
    let resp = match rb.send().await {
        Ok(r) => r,
        Err(e) => {
            st.db.add_call(
                &user.org,
                &Call {
                    user: user.id,
                    provider: &provider,
                    model: &model,
                    key_mode: &key_mode,
                    status: 502,
                    ms: started.elapsed().as_millis() as u64,
                    usage: &Usage::default(),
                    cost: 0.0,
                },
            );
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                &format!("upstream: {}", vmax_core::net::error_chain(&e)),
            );
        }
    };
    let status = resp.status();
    let mut out = Response::builder().status(status.as_u16());
    for k in ["content-type", "retry-after", "request-id", "x-request-id"] {
        if let Some(v) = resp.headers().get(k) {
            out = out.header(k, v.clone());
        }
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(32);
    let st2 = st.clone();
    tokio::spawn(async move {
        let mut resp = resp;
        let mut sn = Sniffer::new(anthropic);
        loop {
            match resp.chunk().await {
                Ok(Some(c)) => {
                    sn.feed(&c);
                    if tx.send(Ok(c)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                    break;
                }
            }
        }
        sn.finish();
        let spec = format!("{provider}/{model}");
        let cost = vmax_core::pricing::lookup(&st2.price_settings, &spec)
            .map(|p| vmax_core::pricing::cost(&sn.usage, &p))
            .unwrap_or(0.0);
        st2.db.add_call(
            &user.org,
            &Call {
                user: user.id,
                provider: &provider,
                model: &model,
                key_mode: &key_mode,
                status: status.as_u16(),
                ms: started.elapsed().as_millis() as u64,
                usage: &sn.usage,
                cost,
            },
        );
    });
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    out.body(Body::from_stream(stream))
        .unwrap_or_else(|_| error(StatusCode::SERVICE_UNAVAILABLE, "bad upstream response"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_anthropic_stream() {
        let mut s = Sniffer::new(true);
        let a = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":12,\"cache_read_input_tokens\":100,\"output_tokens\":1}}}\n\n";
        let b = "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":40}}\n\n";
        // Split mid-line to check buffering.
        s.feed(&a.as_bytes()[..30]);
        s.feed(&a.as_bytes()[30..]);
        s.feed(b.as_bytes());
        s.finish();
        assert_eq!(s.usage.input_tokens, 112);
        assert_eq!(s.usage.cache_read_tokens, 100);
        assert_eq!(s.usage.output_tokens, 40);
    }

    #[test]
    fn sniffs_openai_plain_and_stream() {
        let mut s = Sniffer::new(false);
        s.feed(br#"{"choices":[],"usage":{"prompt_tokens":50,"completion_tokens":7,"prompt_tokens_details":{"cached_tokens":40}}}"#);
        s.finish();
        assert_eq!(
            (
                s.usage.input_tokens,
                s.usage.output_tokens,
                s.usage.cache_read_tokens
            ),
            (50, 7, 40)
        );
        let mut s = Sniffer::new(false);
        s.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":9}}\n\ndata: [DONE]\n\n");
        s.finish();
        assert_eq!((s.usage.input_tokens, s.usage.output_tokens), (5, 9));
    }

    #[test]
    fn model_allowlist() {
        assert!(model_allowed(&[], "anthropic", "x"));
        let a = vec!["anthropic/claude-sonnet".to_string(), "openai/".to_string()];
        assert!(model_allowed(&a, "anthropic", "claude-sonnet-5-5"));
        assert!(model_allowed(&a, "openai", "gpt-5.5"));
        assert!(!model_allowed(&a, "anthropic", "claude-opus-5-5"));
    }
}
