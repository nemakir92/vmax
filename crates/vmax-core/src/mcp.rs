//! Minimal Model Context Protocol client (JSON-RPC 2.0) over stdio and Streamable HTTP.
//! Supports initialize, tools (list + call), resources (list + read) and prompts (list + get),
//! and OAuth sign-in for HTTP servers (`mcp_oauth.rs`). Tools are exposed to the model as
//! `mcp__<server>__<tool>` and always go through the permission engine (default: ask).

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{oneshot, Mutex};

use crate::config::McpServerConfig;

pub const PROTOCOL_VERSION: &str = "2025-06-18";

#[derive(Debug, Clone)]
pub struct McpPromptArg {
    pub name: String,
    pub description: String,
    pub required: bool,
}

#[derive(Debug, Clone)]
pub struct McpPromptInfo {
    pub name: String,
    pub description: String,
    pub arguments: Vec<McpPromptArg>,
}

/// One item of a resource's contents: text, or base64 data with its MIME type.
#[derive(Debug, Clone)]
pub enum ResourceContent {
    Text {
        uri: String,
        text: String,
    },
    Blob {
        uri: String,
        mime: String,
        data: String,
    },
}

/// OAuth state of an HTTP server: the token in use (refreshed when it expires).
struct HttpAuth {
    server: String,
    cfg: crate::mcp_oauth::McpOAuthSettings,
    token: Mutex<Option<crate::mcp_oauth::StoredToken>>,
}

impl HttpAuth {
    /// The access token to send, refreshing it first if it is about to expire.
    async fn bearer(&self) -> Option<String> {
        let mut t = self.token.lock().await;
        if let Some(cur) = t.as_ref() {
            if cur.stale() && cur.refresh_token.is_some() {
                match crate::mcp_oauth::refresh(&self.server, cur, &self.cfg).await {
                    Ok(n) => *t = Some(n),
                    Err(_) => *t = None,
                }
            }
        }
        t.as_ref().map(|t| t.access_token.clone())
    }

    /// After a 401: try the refresh token once. Returns the new access token.
    async fn refresh_after_401(&self, sent: Option<&str>) -> Option<String> {
        let mut t = self.token.lock().await;
        let cur = t.clone()?;
        // Another request already refreshed it.
        if sent.is_some_and(|s| s != cur.access_token) {
            return Some(cur.access_token);
        }
        cur.refresh_token.as_ref()?;
        match crate::mcp_oauth::refresh(&self.server, &cur, &self.cfg).await {
            Ok(n) => {
                let a = n.access_token.clone();
                *t = Some(n);
                Some(a)
            }
            Err(_) => {
                *t = None;
                None
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct McpToolInfo {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

enum Transport {
    Stdio {
        stdin: Mutex<tokio::process::ChildStdin>,
        pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Value>>>>,
        _child: tokio::process::Child,
    },
    Http {
        url: String,
        headers: Vec<(String, String)>,
        client: reqwest::Client,
        session: Mutex<Option<String>>,
        auth: Option<HttpAuth>,
    },
}

pub struct McpClient {
    pub server: String,
    transport: Transport,
    next_id: AtomicU64,
    capabilities: std::sync::Mutex<Value>,
    /// Prompts the server offers (refreshed at connect), usable as `/mcp__server__prompt`.
    pub prompts: std::sync::Mutex<Vec<McpPromptInfo>>,
    /// Resource URIs the server listed this session: the only ones the model may read.
    listed: std::sync::Mutex<std::collections::HashSet<String>>,
}

impl McpClient {
    pub async fn connect(
        server: &str,
        cfg: &McpServerConfig,
        base_env: &[(String, String)],
    ) -> Result<Arc<Self>> {
        let transport = match cfg {
            McpServerConfig::Stdio { command, args, env } => {
                let mut child = tokio::process::Command::new(command)
                    .args(args)
                    .env_clear()
                    .envs(base_env.iter().cloned())
                    .envs(env.iter().map(|(k, v)| (k.clone(), expand_env(v))))
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .spawn()
                    .with_context(|| format!("starting MCP server '{server}' ({command})"))?;
                let stdout = child.stdout.take().unwrap();
                let stdin = child.stdin.take().unwrap();
                let pending: Arc<Mutex<HashMap<u64, oneshot::Sender<Value>>>> = Arc::default();
                let p2 = pending.clone();
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stdout).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let Ok(v) = serde_json::from_str::<Value>(&line) else {
                            continue;
                        };
                        if let Some(id) = v.get("id").and_then(|i| i.as_u64()) {
                            if v.get("method").is_none() {
                                if let Some(tx) = p2.lock().await.remove(&id) {
                                    let _ = tx.send(v);
                                }
                            }
                        }
                    }
                });
                Transport::Stdio {
                    stdin: Mutex::new(stdin),
                    pending,
                    _child: child,
                }
            }
            McpServerConfig::Http {
                url,
                headers,
                oauth,
            } => {
                let headers: Vec<(String, String)> = headers
                    .iter()
                    .map(|(k, v)| (k.clone(), expand_env(v)))
                    .collect();
                // A configured Authorization header (e.g. a personal access token) wins over OAuth.
                let auth = (!headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("authorization")))
                .then(|| HttpAuth {
                    server: server.into(),
                    cfg: oauth.clone().unwrap_or_default(),
                    token: Mutex::new(crate::mcp_oauth::load(server, url)),
                });
                Transport::Http {
                    url: url.clone(),
                    headers,
                    client: crate::net::client_builder()?
                        .timeout(Duration::from_secs(120))
                        // Don't carry a bearer token to wherever a redirect points.
                        .redirect(reqwest::redirect::Policy::none())
                        .build()?,
                    session: Mutex::new(None),
                    auth,
                }
            }
        };
        let c = Arc::new(Self {
            server: server.into(),
            transport,
            next_id: AtomicU64::new(1),
            capabilities: std::sync::Mutex::new(Value::Null),
            prompts: Default::default(),
            listed: Default::default(),
        });
        let init = c
            .request(
                "initialize",
                json!({"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": {"name": "vmax", "version": env!("CARGO_PKG_VERSION")}}),
            )
            .await?;
        *c.capabilities.lock().unwrap() = init["capabilities"].clone();
        c.notify("notifications/initialized", json!({})).await?;
        if c.supports("prompts") {
            // A server whose prompt list fails still works for tools.
            let _ = c.refresh_prompts().await;
        }
        Ok(c)
    }

    /// Whether the server declared this capability (`tools`, `resources`, `prompts`).
    pub fn supports(&self, cap: &str) -> bool {
        self.capabilities.lock().unwrap().get(cap).is_some()
    }

    /// Whether this server signs in with OAuth and has a token.
    pub fn signed_in(&self) -> Option<bool> {
        match &self.transport {
            Transport::Http { auth: Some(a), .. } => {
                Some(a.token.try_lock().map(|t| t.is_some()).unwrap_or(true))
            }
            _ => None,
        }
    }

    async fn send_raw(&self, msg: &Value, expect: Option<u64>) -> Result<Option<Value>> {
        match &self.transport {
            Transport::Stdio { stdin, pending, .. } => {
                let rx = if let Some(id) = expect {
                    let (tx, rx) = oneshot::channel();
                    pending.lock().await.insert(id, tx);
                    Some(rx)
                } else {
                    None
                };
                {
                    let mut w = stdin.lock().await;
                    w.write_all(format!("{msg}\n").as_bytes()).await?;
                    w.flush().await?;
                }
                match rx {
                    Some(rx) => Ok(Some(
                        tokio::time::timeout(Duration::from_secs(120), rx)
                            .await
                            .map_err(|_| anyhow!("MCP server '{}' timed out", self.server))??,
                    )),
                    None => Ok(None),
                }
            }
            Transport::Http {
                url,
                headers,
                client,
                session,
                auth,
            } => {
                let mut bearer = match auth {
                    Some(a) => a.bearer().await,
                    None => None,
                };
                let mut retried = false;
                let resp = loop {
                    let mut rb = client
                        .post(url)
                        .header("Accept", "application/json, text/event-stream")
                        .json(msg);
                    for (k, v) in headers {
                        rb = rb.header(k, v);
                    }
                    if let Some(b) = &bearer {
                        rb = rb.bearer_auth(b);
                    }
                    if let Some(s) = session.lock().await.as_ref() {
                        rb = rb.header("Mcp-Session-Id", s);
                    }
                    let resp = rb.send().await?;
                    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
                        if let Some(a) = auth {
                            if !retried {
                                retried = true;
                                if let Some(b) = a.refresh_after_401(bearer.as_deref()).await {
                                    bearer = Some(b);
                                    continue;
                                }
                            }
                            bail!("{}", crate::mcp_oauth::needs_login(&self.server));
                        }
                    }
                    break resp;
                };
                if let Some(s) = resp
                    .headers()
                    .get("mcp-session-id")
                    .and_then(|v| v.to_str().ok())
                {
                    *session.lock().await = Some(s.to_string());
                }
                if !resp.status().is_success() {
                    bail!(
                        "MCP HTTP {}: {}",
                        resp.status(),
                        resp.text().await.unwrap_or_default()
                    );
                }
                if expect.is_none() {
                    return Ok(None);
                }
                let ct = resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let body = resp.text().await?;
                if ct.contains("text/event-stream") {
                    for line in body.lines() {
                        if let Some(d) = line.strip_prefix("data:") {
                            if let Ok(v) = serde_json::from_str::<Value>(d.trim()) {
                                if v.get("id").and_then(|i| i.as_u64()) == expect {
                                    return Ok(Some(v));
                                }
                            }
                        }
                    }
                    bail!("no response in MCP event stream");
                }
                Ok(Some(serde_json::from_str(&body)?))
            }
        }
    }

    async fn request(&self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let v = self
            .send_raw(
                &json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}),
                Some(id),
            )
            .await?
            .unwrap();
        if let Some(e) = v.get("error") {
            bail!("MCP error from '{}': {}", self.server, e);
        }
        Ok(v["result"].clone())
    }

    async fn notify(&self, method: &str, params: Value) -> Result<()> {
        self.send_raw(
            &json!({"jsonrpc":"2.0","method":method,"params":params}),
            None,
        )
        .await?;
        Ok(())
    }

    pub async fn list_tools(&self) -> Result<Vec<McpToolInfo>> {
        let mut out = vec![];
        let mut cursor: Option<String> = None;
        loop {
            let params = match &cursor {
                Some(c) => json!({"cursor": c}),
                None => json!({}),
            };
            let r = self.request("tools/list", params).await?;
            for t in r["tools"].as_array().cloned().unwrap_or_default() {
                out.push(McpToolInfo {
                    name: t["name"].as_str().unwrap_or("").into(),
                    description: t["description"].as_str().unwrap_or("").into(),
                    input_schema: if t["inputSchema"].is_object() {
                        t["inputSchema"].clone()
                    } else {
                        json!({"type":"object"})
                    },
                });
            }
            cursor = r["nextCursor"].as_str().map(String::from);
            if cursor.is_none() {
                break;
            }
        }
        Ok(out)
    }

    /// Returns (text, images(base64, mime), is_error)
    pub async fn call_tool(
        &self,
        name: &str,
        args: Value,
    ) -> Result<(String, Vec<(String, String)>, bool)> {
        let r = self
            .request("tools/call", json!({"name": name, "arguments": args}))
            .await?;
        let mut text = vec![];
        let mut images = vec![];
        for c in r["content"].as_array().cloned().unwrap_or_default() {
            match c["type"].as_str() {
                Some("text") => text.push(c["text"].as_str().unwrap_or("").to_string()),
                Some("image") => images.push((
                    c["data"].as_str().unwrap_or("").into(),
                    c["mimeType"].as_str().unwrap_or("image/png").into(),
                )),
                Some("resource") => {
                    text.push(c["resource"]["text"].as_str().unwrap_or("").to_string())
                }
                _ => text.push(c.to_string()),
            }
        }
        if text.is_empty() && r.get("structuredContent").is_some() {
            text.push(r["structuredContent"].to_string());
        }
        Ok((
            text.join("\n"),
            images,
            r["isError"].as_bool().unwrap_or(false),
        ))
    }
}

impl McpClient {
    /// Every resource the server lists (paginated): `{uri, name, description, mimeType}`.
    pub async fn list_resources(&self) -> Result<Vec<Value>> {
        let mut out = vec![];
        let mut cursor: Option<String> = None;
        loop {
            let params = match &cursor {
                Some(c) => json!({"cursor": c}),
                None => json!({}),
            };
            let r = self.request("resources/list", params).await?;
            out.extend(r["resources"].as_array().cloned().unwrap_or_default());
            cursor = r["nextCursor"].as_str().map(String::from);
            if cursor.is_none() || out.len() > 5000 {
                break;
            }
        }
        let mut l = self.listed.lock().unwrap();
        for r in &out {
            if let Some(u) = r["uri"].as_str() {
                l.insert(u.to_string());
            }
        }
        Ok(out)
    }

    /// Whether `uri` came from this server's resource list (or was named by the user).
    pub fn was_listed(&self, uri: &str) -> bool {
        self.listed.lock().unwrap().contains(uri)
    }

    /// Let the model read `uri` (the user named it, e.g. with `@server:uri`).
    pub fn allow_uri(&self, uri: &str) {
        self.listed.lock().unwrap().insert(uri.to_string());
    }

    pub async fn read_resource(&self, uri: &str) -> Result<Vec<ResourceContent>> {
        let r = self.request("resources/read", json!({"uri": uri})).await?;
        Ok(r["contents"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|c| {
                let u = c["uri"].as_str().unwrap_or(uri).to_string();
                match (c["text"].as_str(), c["blob"].as_str()) {
                    (Some(t), _) => ResourceContent::Text {
                        uri: u,
                        text: t.to_string(),
                    },
                    (None, Some(b)) => ResourceContent::Blob {
                        uri: u,
                        mime: c["mimeType"]
                            .as_str()
                            .unwrap_or("application/octet-stream")
                            .into(),
                        data: b.to_string(),
                    },
                    _ => ResourceContent::Text {
                        uri: u,
                        text: String::new(),
                    },
                }
            })
            .collect())
    }

    pub async fn refresh_prompts(&self) -> Result<()> {
        let mut out = vec![];
        let mut cursor: Option<String> = None;
        loop {
            let params = match &cursor {
                Some(c) => json!({"cursor": c}),
                None => json!({}),
            };
            let r = self.request("prompts/list", params).await?;
            for p in r["prompts"].as_array().cloned().unwrap_or_default() {
                out.push(McpPromptInfo {
                    name: p["name"].as_str().unwrap_or("").into(),
                    description: p["description"].as_str().unwrap_or("").into(),
                    arguments: p["arguments"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                        .iter()
                        .map(|a| McpPromptArg {
                            name: a["name"].as_str().unwrap_or("").into(),
                            description: a["description"].as_str().unwrap_or("").into(),
                            required: a["required"].as_bool().unwrap_or(false),
                        })
                        .collect(),
                });
            }
            cursor = r["nextCursor"].as_str().map(String::from);
            if cursor.is_none() {
                break;
            }
        }
        out.retain(|p| !p.name.is_empty());
        *self.prompts.lock().unwrap() = out;
        Ok(())
    }

    /// Render a prompt to the text it asks the model (messages joined by blank lines).
    pub async fn get_prompt(
        &self,
        name: &str,
        args: &serde_json::Map<String, Value>,
    ) -> Result<String> {
        let r = self
            .request("prompts/get", json!({"name": name, "arguments": args}))
            .await?;
        let mut parts = vec![];
        for m in r["messages"].as_array().cloned().unwrap_or_default() {
            let c = &m["content"];
            match c["type"].as_str() {
                Some("text") => parts.push(c["text"].as_str().unwrap_or("").to_string()),
                Some("resource") => {
                    parts.push(c["resource"]["text"].as_str().unwrap_or("").to_string())
                }
                _ => {}
            }
        }
        Ok(parts.join("\n\n"))
    }
}

/// Command name of an MCP prompt: `mcp__<server>__<prompt>`.
pub fn prompt_command(server: &str, prompt: &str) -> String {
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
    format!("mcp__{}__{}", clean(server), clean(prompt))
}

/// Map typed words onto a prompt's arguments: `key=value` pairs by name, the rest in order.
/// Returns the missing required arguments as an error.
pub fn prompt_args(
    p: &McpPromptInfo,
    typed: &str,
) -> std::result::Result<serde_json::Map<String, Value>, String> {
    let mut out = serde_json::Map::new();
    let mut positional = vec![];
    for w in typed.split_whitespace() {
        match w.split_once('=') {
            Some((k, v)) if p.arguments.iter().any(|a| a.name == k) => {
                out.insert(k.to_string(), Value::String(v.to_string()));
            }
            _ => positional.push(w.to_string()),
        }
    }
    let free: Vec<&McpPromptArg> = p
        .arguments
        .iter()
        .filter(|a| !out.contains_key(&a.name))
        .collect();
    for (i, a) in free.iter().enumerate() {
        if i >= positional.len() {
            break;
        }
        // The last free argument takes the rest of the words.
        let v = if i + 1 == free.len() {
            positional[i..].join(" ")
        } else {
            positional[i].clone()
        };
        out.insert(a.name.clone(), Value::String(v));
    }
    let missing: Vec<&str> = p
        .arguments
        .iter()
        .filter(|a| a.required && !out.contains_key(&a.name))
        .map(|a| a.name.as_str())
        .collect();
    if missing.is_empty() {
        Ok(out)
    } else {
        Err(format!("missing: {}", missing.join(", ")))
    }
}

/// `${VAR}` expansion for MCP env/header values so secrets stay in the environment, not in settings.
fn expand_env(v: &str) -> String {
    let re = regex::Regex::new(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}").unwrap();
    re.replace_all(v, |c: &regex::Captures| {
        std::env::var(&c[1]).unwrap_or_default()
    })
    .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn greet() -> McpPromptInfo {
        McpPromptInfo {
            name: "greet".into(),
            description: String::new(),
            arguments: vec![
                McpPromptArg {
                    name: "name".into(),
                    description: String::new(),
                    required: true,
                },
                McpPromptArg {
                    name: "style".into(),
                    description: String::new(),
                    required: false,
                },
            ],
        }
    }

    #[test]
    fn prompt_args_by_name_and_position() {
        let p = greet();
        let a = prompt_args(&p, "style=formal Kiran Nemade").unwrap();
        assert_eq!(a["name"], "Kiran Nemade");
        assert_eq!(a["style"], "formal");
        let a = prompt_args(&p, "Kiran casual words").unwrap();
        assert_eq!(a["name"], "Kiran");
        assert_eq!(a["style"], "casual words");
        assert_eq!(prompt_args(&p, "").unwrap_err(), "missing: name");
        assert_eq!(prompt_args(&p, "style=x").unwrap_err(), "missing: name");
        assert_eq!(prompt_command("my srv", "do.it"), "mcp__my_srv__do_it");
    }
}
