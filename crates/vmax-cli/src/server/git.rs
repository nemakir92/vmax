//! Git through V-max Server. Each person connects GitHub and/or GitLab with their own token
//! (stored encrypted on the server, like API keys). Inside their sandbox, Git sends
//! `https://github.com/…` (and `git@github.com:…`) to the server's Git proxy instead; the proxy
//! checks the sandbox token, adds that person's token and passes the request on. So the agent has
//! exactly the person's access, pushes are under their name, and the token never enters the
//! sandbox. Every push is written to the admin activity log.

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

use super::{crypto, AppState};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHost {
    /// e.g. "github.com", "gitlab.com", "gitlab.yourcompany.com"
    pub host: String,
    /// "github" or "gitlab"
    pub kind: String,
    /// Where the host is reached, when not https://<host> (e.g. a self-hosted GitLab on another
    /// port).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl GitHost {
    pub fn base(&self) -> String {
        self.url
            .clone()
            .unwrap_or_else(|| format!("https://{}", self.host))
            .trim_end_matches('/')
            .to_string()
    }
}

pub fn default_hosts() -> Vec<GitHost> {
    vec![
        GitHost {
            host: "github.com".into(),
            kind: "github".into(),
            url: None,
        },
        GitHost {
            host: "gitlab.com".into(),
            kind: "gitlab".into(),
            url: None,
        },
    ]
}

pub fn key_name(host: &str) -> String {
    format!("git:{host}")
}

/// The Git configuration file given (read-only) to a sandbox.
pub fn sandbox_gitconfig(
    hosts: &[GitHost],
    gateway_base: &str,
    token: &str,
    name: &str,
    email: Option<&str>,
) -> String {
    let mut s = String::from("# Written by V-max Server. Git traffic to these hosts goes through the server,\n# which adds your own token (Settings → Git). Your ~/.gitconfig still applies on top.\n");
    for h in hosts {
        s.push_str(&format!(
            "[url \"{gateway_base}/git/{host}/\"]\n\tinsteadOf = https://{host}/\n\tinsteadOf = git@{host}:\n\tinsteadOf = ssh://git@{host}/\n",
            host = h.host
        ));
    }
    s.push_str(&format!(
        "[http \"{gateway_base}/git/\"]\n\textraHeader = X-Vmax-Gateway: {token}\n"
    ));
    s.push_str("[credential]\n\thelper =\n");
    let q = |v: &str| v.replace(['"', '\\', '\n'], "");
    if !name.is_empty() || email.is_some() {
        s.push_str("[user]\n");
        if !name.is_empty() {
            s.push_str(&format!("\tname = \"{}\"\n", q(name)));
        }
        if let Some(e) = email {
            s.push_str(&format!("\temail = \"{}\"\n", q(e)));
        }
    }
    s
}

/// Only Git's smart-HTTP endpoints pass through.
pub fn git_path_ok(method: &Method, path: &str, query: &str) -> Option<bool> {
    let push = if path.ends_with("/info/refs") && method == Method::GET {
        match query.split('&').find_map(|kv| kv.strip_prefix("service=")) {
            Some("git-upload-pack") => false,
            Some("git-receive-pack") => true,
            _ => return None,
        }
    } else if path.ends_with("/git-upload-pack") && method == Method::POST {
        false
    } else if path.ends_with("/git-receive-pack") && method == Method::POST {
        true
    } else {
        return None;
    };
    if path.contains("..") || path.starts_with('/') {
        return None;
    }
    Some(push)
}

fn plain(code: StatusCode, msg: &str) -> Response<Body> {
    Response::builder()
        .status(code)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Body::from(format!("{msg}\n")))
        .unwrap()
}

pub async fn proxy(
    State(st): State<Arc<AppState>>,
    Path((host, path)): Path<(String, String)>,
    method: Method,
    Query(_q): Query<HashMap<String, String>>,
    axum::extract::RawQuery(raw): axum::extract::RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    let presented = headers
        .get("x-vmax-gateway")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let Some((org, uid)) = st.runners.user_for_token(&crypto::token_hash(presented)) else {
        return plain(
            StatusCode::UNAUTHORIZED,
            "V-max Server: this Git request didn't come from a running session",
        );
    };
    let Ok(Some(user)) = st.db.user(&org, uid) else {
        return plain(StatusCode::FORBIDDEN, "account disabled");
    };
    if !user.active {
        return plain(StatusCode::FORBIDDEN, "account disabled");
    }
    let Some(gh) = st
        .cfg
        .git_hosts
        .iter()
        .find(|h| h.host.eq_ignore_ascii_case(&host))
        .cloned()
    else {
        return plain(
            StatusCode::FORBIDDEN,
            &format!("V-max Server: {host} is not a Git host this server knows"),
        );
    };
    let query = raw.unwrap_or_default();
    let Some(push) = git_path_ok(&method, &path, &query) else {
        return plain(
            StatusCode::FORBIDDEN,
            "V-max Server: only Git clone, fetch and push go through the Git proxy",
        );
    };
    st.touch();
    let token = match st.db.key(&org, user.id, &key_name(&gh.host)) {
        Ok(Some((n, c))) => st
            .vault
            .open_secret(user.id, &key_name(&gh.host), &n, &c)
            .ok(),
        _ => None,
    };
    let url = format!(
        "{}/{}{}{}",
        gh.base(),
        path,
        if query.is_empty() { "" } else { "?" },
        query
    );
    let mut rb = st.client.request(method.clone(), &url);
    for k in [
        "content-type",
        "accept",
        "content-encoding",
        "git-protocol",
        "user-agent",
        "accept-encoding",
    ] {
        if let Some(v) = headers.get(k) {
            rb = rb.header(k, v.clone());
        }
    }
    if let Some(t) = &token {
        let user_name = if gh.kind == "github" {
            "x-access-token"
        } else {
            "oauth2"
        };
        rb = rb.basic_auth(user_name, Some(t));
    }
    if method == Method::POST {
        rb = rb.body(reqwest::Body::wrap_stream(body.into_data_stream()));
    }
    let resp = match rb.send().await {
        Ok(r) => r,
        Err(e) => {
            return plain(
                StatusCode::SERVICE_UNAVAILABLE,
                &format!("V-max Server: {}", vmax_core::net::error_chain(&e)),
            )
        }
    };
    let status = resp.status();
    if push && path.ends_with("/git-receive-pack") {
        st.db.log(
            &org,
            &user.username,
            "git-push",
            &format!("{}/{}", gh.host, path.trim_end_matches("/git-receive-pack")),
            &status.as_u16().to_string(),
        );
    }
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        let why = if token.is_none() {
            format!(
                "V-max Server: {} needs your token. Add it in V-max → Settings → Git.",
                gh.host
            )
        } else {
            format!("V-max Server: {} refused your token (expired, or no access to this repository). Update it in V-max → Settings → Git.", gh.host)
        };
        // Git shows the body of a 401/403 for smart HTTP; keep the status so it stops cleanly.
        return plain(StatusCode::FORBIDDEN, &why);
    }
    let mut out = Response::builder().status(status.as_u16());
    for k in [
        "content-type",
        "cache-control",
        "content-encoding",
        "expires",
        "pragma",
    ] {
        if let Some(v) = resp.headers().get(k) {
            out = out.header(k, v.clone());
        }
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(16);
    tokio::spawn(async move {
        let mut resp = resp;
        loop {
            match resp.chunk().await {
                Ok(Some(c)) => {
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
    });
    let stream =
        futures::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|i| (i, rx)) });
    out.body(Body::from_stream(stream))
        .unwrap_or_else(|_| plain(StatusCode::SERVICE_UNAVAILABLE, "bad answer"))
}

/// Check a token with the host's API; returns the account name.
pub async fn verify_token(
    client: &reqwest::Client,
    h: &GitHost,
    token: &str,
) -> anyhow::Result<String> {
    let (url, rb) = if h.kind == "github" {
        let api = if h.host == "github.com" && h.url.is_none() {
            "https://api.github.com/user".to_string()
        } else {
            format!("{}/api/v3/user", h.base())
        };
        (
            api.clone(),
            client
                .get(api)
                .bearer_auth(token)
                .header("user-agent", "vmax-server")
                .header("accept", "application/vnd.github+json"),
        )
    } else {
        let api = format!("{}/api/v4/user", h.base());
        (api.clone(), client.get(api).header("PRIVATE-TOKEN", token))
    };
    let r = rb
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("reaching {url}: {}", vmax_core::net::error_chain(&e)))?;
    if !r.status().is_success() {
        anyhow::bail!(
            "{} didn't accept that token ({})",
            h.host,
            r.status().as_u16()
        );
    }
    let v: Value = r.json().await.unwrap_or(json!({}));
    Ok(v["login"]
        .as_str()
        .or_else(|| v["username"].as_str())
        .unwrap_or("")
        .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_smart_http_passes() {
        let g = Method::GET;
        let p = Method::POST;
        assert_eq!(
            git_path_ok(&g, "acme/app.git/info/refs", "service=git-upload-pack"),
            Some(false)
        );
        assert_eq!(
            git_path_ok(&g, "acme/app.git/info/refs", "service=git-receive-pack"),
            Some(true)
        );
        assert_eq!(
            git_path_ok(&p, "acme/app.git/git-receive-pack", ""),
            Some(true)
        );
        assert_eq!(git_path_ok(&g, "api/v4/user", ""), None);
        assert_eq!(
            git_path_ok(&p, "acme/app.git/info/refs", "service=git-upload-pack"),
            None
        );
        assert_eq!(
            git_path_ok(&g, "../x/info/refs", "service=git-upload-pack"),
            None
        );
        let c = sandbox_gitconfig(
            &default_hosts(),
            "http://127.0.0.1:8080",
            "vgw-x",
            "Ana \"A\"",
            Some("ana@acme.com"),
        );
        assert!(c.contains("insteadOf = git@github.com:"));
        assert!(c.contains("X-Vmax-Gateway: vgw-x"));
        assert!(c.contains("name = \"Ana A\""));
    }
}
