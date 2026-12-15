//! OAuth 2.1 sign-in for HTTP MCP servers, following the MCP authorization spec (2025-06-18):
//! protected-resource metadata (RFC 9728) → authorization-server metadata (RFC 8414 / OIDC) →
//! dynamic client registration (RFC 7591) when no `client_id` is configured → authorization code
//! with PKCE (S256) through the browser and a one-shot listener on 127.0.0.1 → tokens bound to
//! the server's URL with the `resource` parameter (RFC 8707).
//!
//! Tokens are stored like API keys (OS keychain, else `~/.vmax/credentials.json` at mode 0600),
//! never in settings, and the agent can't read them: they only travel in the `Authorization`
//! header of requests to the exact URL they were issued for. Renaming a server, or pointing a
//! name at another URL, does not hand the token to the new URL.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Optional `"oauth"` block of an HTTP MCP server. Without it, servers that answer 401 are
/// signed in to with automatic discovery and registration.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct McpOAuthSettings {
    /// A client you registered with the provider yourself (when it has no dynamic registration).
    pub client_id: Option<String>,
    /// Environment variable holding that client's secret, for confidential clients.
    pub client_secret_env: Option<String>,
    /// Scopes to ask for (default: what the server advertises).
    pub scopes: Vec<String>,
    /// Fixed port for the `http://127.0.0.1:<port>/callback` redirect (default: any free port).
    /// Pre-registered clients usually need a fixed redirect URI.
    pub callback_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StoredToken {
    /// The MCP server URL the token was issued for (canonical form).
    pub resource: String,
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// Unix seconds.
    #[serde(default)]
    pub expires_at: Option<i64>,
    pub token_endpoint: String,
    pub client_id: String,
    #[serde(default)]
    pub scope: Option<String>,
}

impl StoredToken {
    /// Expired, or expiring within a minute.
    pub fn stale(&self) -> bool {
        self.expires_at
            .is_some_and(|e| e - chrono::Utc::now().timestamp() < 60)
    }
}

fn account(server: &str) -> String {
    format!("mcp-oauth:{server}")
}

/// The URL without fragment or trailing slash, scheme and host lower-cased.
pub fn canonical(url: &str) -> String {
    match reqwest::Url::parse(url.trim()) {
        Ok(mut u) => {
            u.set_fragment(None);
            u.to_string().trim_end_matches('/').to_string()
        }
        Err(_) => url.trim().trim_end_matches('/').to_string(),
    }
}

/// The stored token for `server`, only if it was issued for `url`.
pub fn load(server: &str, url: &str) -> Option<StoredToken> {
    let (raw, _) = crate::credentials::stored(&account(server))?;
    let t: StoredToken = serde_json::from_str(&raw).ok()?;
    (t.resource == canonical(url)).then_some(t)
}

pub fn save(server: &str, t: &StoredToken) -> Result<crate::credentials::KeySource> {
    crate::credentials::save(&account(server), &serde_json::to_string(t)?)
}

/// Forget the token. Returns whether one was stored.
pub fn logout(server: &str) -> Result<bool> {
    crate::credentials::delete(&account(server))
}

/// Whether any token is stored for `server` (for whatever URL).
pub fn has_token(server: &str) -> bool {
    crate::credentials::stored(&account(server)).is_some()
}

pub fn needs_login(server: &str) -> String {
    format!("MCP server '{server}' needs you to sign in: run `vmax mcp login {server}`, then restart the session")
}

/// OAuth endpoints must be HTTPS; plain HTTP only on this computer (local test servers).
fn check_endpoint(u: &str) -> Result<()> {
    let url = reqwest::Url::parse(u).with_context(|| format!("bad OAuth URL {u}"))?;
    let loopback = matches!(
        url.host_str(),
        Some("127.0.0.1") | Some("localhost") | Some("[::1]")
    );
    if url.scheme() == "https" || (url.scheme() == "http" && loopback) {
        Ok(())
    } else {
        bail!("refusing to use a non-HTTPS OAuth endpoint: {u}")
    }
}

#[derive(Debug, Clone)]
pub struct AuthMeta {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: Option<String>,
    pub scopes: Vec<String>,
}

/// `resource_metadata="..."` from a `WWW-Authenticate: Bearer` header.
pub fn resource_metadata_url(www_authenticate: &str) -> Option<String> {
    let i = www_authenticate.find("resource_metadata=")?;
    let rest = &www_authenticate[i + "resource_metadata=".len()..];
    let v = if let Some(q) = rest.strip_prefix('"') {
        q.split('"').next()?
    } else {
        rest.split([',', ' ']).next()?
    };
    (!v.is_empty()).then(|| v.to_string())
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

async fn get_json(client: &reqwest::Client, url: &str) -> Result<Value> {
    let r = client
        .get(url)
        .header("Accept", "application/json")
        .send()
        .await?;
    if !r.status().is_success() {
        bail!("{url}: HTTP {}", r.status());
    }
    Ok(r.json().await?)
}

/// Find the authorization server of the MCP server at `mcp_url`.
pub async fn discover(client: &reqwest::Client, mcp_url: &str) -> Result<AuthMeta> {
    let u = reqwest::Url::parse(mcp_url)?;
    let origin = u.origin().ascii_serialization();
    let path = u.path().trim_end_matches('/').to_string();
    let mut candidates = vec![];
    // An unauthenticated request should answer 401 and say where its metadata is.
    let probe = client
        .post(mcp_url)
        .header("Accept", "application/json, text/event-stream")
        .json(
            &json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{
            "protocolVersion": crate::mcp::PROTOCOL_VERSION, "capabilities": {},
            "clientInfo": {"name": "vmax", "version": env!("CARGO_PKG_VERSION")}}}),
        )
        .send()
        .await;
    if let Ok(r) = &probe {
        if let Some(h) = r
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
        {
            if let Some(m) = resource_metadata_url(h) {
                candidates.push(m);
            }
        }
    }
    if !path.is_empty() {
        candidates.push(format!(
            "{origin}/.well-known/oauth-protected-resource{path}"
        ));
    }
    candidates.push(format!("{origin}/.well-known/oauth-protected-resource"));
    let mut issuer = None;
    let mut scopes = vec![];
    for c in &candidates {
        if check_endpoint(c).is_err() {
            continue;
        }
        if let Ok(v) = get_json(client, c).await {
            if let Some(a) = v["authorization_servers"][0].as_str() {
                issuer = Some(a.to_string());
                scopes = strings(&v["scopes_supported"]);
                break;
            }
        }
    }
    // Servers from before resource metadata (2025-03-26) are their own authorization server.
    let issuer = issuer.unwrap_or_else(|| origin.clone());
    check_endpoint(&issuer)?;
    let iu = reqwest::Url::parse(&issuer)?;
    let io = iu.origin().ascii_serialization();
    let ip = iu.path().trim_end_matches('/');
    let metas = if ip.is_empty() {
        vec![
            format!("{io}/.well-known/oauth-authorization-server"),
            format!("{io}/.well-known/openid-configuration"),
        ]
    } else {
        vec![
            format!("{io}/.well-known/oauth-authorization-server{ip}"),
            format!("{io}/.well-known/openid-configuration{ip}"),
            format!("{io}{ip}/.well-known/openid-configuration"),
        ]
    };
    for m in metas {
        let Ok(v) = get_json(client, &m).await else {
            continue;
        };
        let (Some(a), Some(t)) = (
            v["authorization_endpoint"].as_str(),
            v["token_endpoint"].as_str(),
        ) else {
            continue;
        };
        check_endpoint(a)?;
        check_endpoint(t)?;
        let registration_endpoint = v["registration_endpoint"].as_str().map(String::from);
        if let Some(r) = &registration_endpoint {
            check_endpoint(r)?;
        }
        if scopes.is_empty() {
            scopes = strings(&v["scopes_supported"]);
        }
        return Ok(AuthMeta {
            authorization_endpoint: a.into(),
            token_endpoint: t.into(),
            registration_endpoint,
            scopes,
        });
    }
    bail!("couldn't find the OAuth settings of {mcp_url} (no authorization server metadata at {issuer})")
}

fn random_token() -> String {
    let mut b = Vec::with_capacity(32);
    b.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    b.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub fn pkce_challenge(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

async fn register(client: &reqwest::Client, meta: &AuthMeta, redirect: &str) -> Result<String> {
    let Some(reg) = &meta.registration_endpoint else {
        bail!("this server has no automatic client registration: register an OAuth app with it and set \"oauth\": {{\"client_id\": \"...\", \"callback_port\": 8976}} for the server in settings.json")
    };
    let r = client
        .post(reg)
        .json(&json!({
            "client_name": "V-max",
            "redirect_uris": [redirect],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }))
        .send()
        .await?;
    let status = r.status();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    match v["client_id"].as_str() {
        Some(id) if status.is_success() => Ok(id.to_string()),
        _ => bail!(
            "client registration failed (HTTP {status}): {}",
            v["error_description"]
                .as_str()
                .or(v["error"].as_str())
                .unwrap_or("no client_id returned")
        ),
    }
}

async fn token_request(
    client: &reqwest::Client,
    endpoint: &str,
    form: &[(&str, &str)],
) -> Result<Value> {
    let r = client
        .post(endpoint)
        .header("Accept", "application/json")
        .form(form)
        .send()
        .await?;
    let status = r.status();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    if !status.is_success() || v["access_token"].as_str().is_none() {
        // Only the error fields: never echo a response that could hold a token.
        bail!(
            "token request failed (HTTP {status}): {}",
            v["error_description"]
                .as_str()
                .or(v["error"].as_str())
                .unwrap_or("no access token in the response")
        );
    }
    Ok(v)
}

fn token_from(
    v: &Value,
    resource: &str,
    token_endpoint: &str,
    client_id: &str,
    old_refresh: Option<String>,
) -> StoredToken {
    StoredToken {
        resource: resource.into(),
        access_token: v["access_token"].as_str().unwrap_or("").into(),
        refresh_token: v["refresh_token"]
            .as_str()
            .map(String::from)
            .or(old_refresh),
        expires_at: v["expires_in"]
            .as_i64()
            .or_else(|| v["expires_in"].as_str().and_then(|s| s.parse().ok()))
            .map(|s| chrono::Utc::now().timestamp() + s),
        token_endpoint: token_endpoint.into(),
        client_id: client_id.into(),
        scope: v["scope"].as_str().map(String::from),
    }
}

fn http_client() -> Result<reqwest::Client> {
    Ok(crate::net::client_builder()?
        .timeout(Duration::from_secs(30))
        // Never follow redirects with credentials in the request.
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

const DONE_PAGE: &str = "<!doctype html><meta charset=utf-8><title>V-max</title><body style=\"font:16px system-ui;margin:3em\"><h2>Signed in</h2><p>You can close this tab and go back to the terminal.</p>";
const FAIL_PAGE: &str = "<!doctype html><meta charset=utf-8><title>V-max</title><body style=\"font:16px system-ui;margin:3em\"><h2>Sign-in did not complete</h2><p>See the terminal for details.</p>";

async fn respond(s: &mut tokio::net::TcpStream, status: &str, body: &str) {
    let msg = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{body}",
        body.len()
    );
    let _ = s.write_all(msg.as_bytes()).await;
    let _ = s.shutdown().await;
}

/// Wait for the browser to come back to `/callback` with our `state`; returns the code.
async fn wait_for_code(l: &tokio::net::TcpListener, state: &str) -> Result<String> {
    loop {
        let (mut s, _) = l.accept().await?;
        let mut buf = vec![0u8; 8192];
        let n = match tokio::time::timeout(Duration::from_secs(10), s.read(&mut buf)).await {
            Ok(Ok(n)) => n,
            _ => continue,
        };
        let req = String::from_utf8_lossy(&buf[..n]);
        let target = req
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("/");
        let Ok(u) = reqwest::Url::parse(&format!("http://127.0.0.1{target}")) else {
            respond(&mut s, "400 Bad Request", FAIL_PAGE).await;
            continue;
        };
        if u.path() != "/callback" {
            respond(&mut s, "404 Not Found", "").await;
            continue;
        }
        let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
        // A request without our state is not the sign-in we started: ignore it.
        if q.get("state").map(String::as_str) != Some(state) {
            respond(&mut s, "400 Bad Request", FAIL_PAGE).await;
            continue;
        }
        if let Some(e) = q.get("error") {
            respond(&mut s, "200 OK", FAIL_PAGE).await;
            let d = q.get("error_description").cloned().unwrap_or_default();
            bail!("the sign-in was refused: {e} {d}");
        }
        if let Some(c) = q.get("code") {
            respond(&mut s, "200 OK", DONE_PAGE).await;
            return Ok(c.clone());
        }
        respond(&mut s, "400 Bad Request", FAIL_PAGE).await;
    }
}

/// Sign in to the HTTP MCP server `server` at `url`. `show` receives the URL to open (it should
/// open a browser and print it). Saves and returns the token.
pub async fn login(
    server: &str,
    url: &str,
    cfg: &McpOAuthSettings,
    show: &(dyn Fn(&str) + Send + Sync),
) -> Result<StoredToken> {
    check_endpoint(url)?;
    let client = http_client()?;
    let meta = discover(&client, url).await?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", cfg.callback_port.unwrap_or(0)))
        .await
        .context("starting the local sign-in listener")?;
    let redirect = format!(
        "http://127.0.0.1:{}/callback",
        listener.local_addr()?.port()
    );
    let client_id = match &cfg.client_id {
        Some(id) => id.clone(),
        None => register(&client, &meta, &redirect).await?,
    };
    let secret = cfg
        .client_secret_env
        .as_deref()
        .and_then(|v| std::env::var(v).ok());
    let verifier = random_token();
    let state = random_token();
    let resource = canonical(url);
    let scope = if cfg.scopes.is_empty() {
        meta.scopes.join(" ")
    } else {
        cfg.scopes.join(" ")
    };
    let mut au = reqwest::Url::parse(&meta.authorization_endpoint)?;
    {
        let mut q = au.query_pairs_mut();
        q.append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", &redirect)
            .append_pair("code_challenge", &pkce_challenge(&verifier))
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", &state)
            .append_pair("resource", &resource);
        if !scope.is_empty() {
            q.append_pair("scope", &scope);
        }
    }
    show(au.as_str());
    let code = tokio::time::timeout(Duration::from_secs(300), wait_for_code(&listener, &state))
        .await
        .map_err(|_| {
            anyhow!("timed out after 5 minutes waiting for the sign-in in the browser")
        })??;
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", redirect.as_str()),
        ("client_id", client_id.as_str()),
        ("code_verifier", verifier.as_str()),
        ("resource", resource.as_str()),
    ];
    if let Some(s) = &secret {
        form.push(("client_secret", s));
    }
    let v = token_request(&client, &meta.token_endpoint, &form).await?;
    let t = token_from(&v, &resource, &meta.token_endpoint, &client_id, None);
    save(server, &t)?;
    Ok(t)
}

/// Exchange the refresh token for a new access token and save it.
pub async fn refresh(server: &str, t: &StoredToken, cfg: &McpOAuthSettings) -> Result<StoredToken> {
    let rt = t
        .refresh_token
        .as_deref()
        .ok_or_else(|| anyhow!("no refresh token"))?;
    check_endpoint(&t.token_endpoint)?;
    let secret = cfg
        .client_secret_env
        .as_deref()
        .and_then(|v| std::env::var(v).ok());
    let mut form = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", rt),
        ("client_id", t.client_id.as_str()),
        ("resource", t.resource.as_str()),
    ];
    if let Some(s) = &secret {
        form.push(("client_secret", s));
    }
    let v = token_request(&http_client()?, &t.token_endpoint, &form).await?;
    let n = token_from(
        &v,
        &t.resource,
        &t.token_endpoint,
        &t.client_id,
        t.refresh_token.clone(),
    );
    save(server, &n)?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_resource_metadata_header() {
        assert_eq!(
            resource_metadata_url(
                r#"Bearer realm="mcp", resource_metadata="https://x.dev/.well-known/oauth-protected-resource""#
            ),
            Some("https://x.dev/.well-known/oauth-protected-resource".into())
        );
        assert_eq!(
            resource_metadata_url("Bearer resource_metadata=https://a/b, error=x"),
            Some("https://a/b".into())
        );
        assert_eq!(resource_metadata_url("Bearer realm=x"), None);
    }

    #[test]
    fn canonical_and_endpoint_rules() {
        assert_eq!(
            canonical("https://MCP.Example.com/mcp/#x"),
            "https://mcp.example.com/mcp"
        );
        assert_eq!(canonical("https://a.dev/"), "https://a.dev");
        assert!(check_endpoint("https://auth.example.com/token").is_ok());
        assert!(check_endpoint("http://127.0.0.1:9/token").is_ok());
        assert!(check_endpoint("http://auth.example.com/token").is_err());
        assert!(check_endpoint("file:///etc/passwd").is_err());
    }

    #[test]
    fn pkce_matches_rfc7636_example() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn token_expiry_and_refresh_kept() {
        let v = json!({"access_token": "a", "expires_in": 3600});
        let t = token_from(&v, "https://r", "https://t", "c", Some("old".into()));
        assert_eq!(t.refresh_token.as_deref(), Some("old"));
        assert!(!t.stale());
        let v = json!({"access_token": "a", "expires_in": 10});
        assert!(token_from(&v, "r", "t", "c", None).stale());
    }
}
