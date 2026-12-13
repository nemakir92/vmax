//! Language Server Protocol client: real compiler diagnostics, go-to-definition, references,
//! hover and symbols from rust-analyzer, pyright, typescript-language-server, gopls, clangd...
//!
//! Servers start lazily, one per language, and run inside the same OS sandbox as shell commands
//! (they may execute project code such as build scripts) with a scrubbed environment.

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{oneshot, Notify};

use crate::config::Settings;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LspServerConfig {
    /// Program and arguments, e.g. ["pyright-langserver", "--stdio"].
    pub command: Vec<String>,
    /// File extensions it handles, without the dot.
    pub extensions: Vec<String>,
}

/// Built-in servers, tried in order; the first one installed is used for its language.
fn builtin() -> Vec<(&'static str, Vec<&'static str>, Vec<&'static str>)> {
    vec![
        ("rust", vec!["rust-analyzer"], vec!["rs"]),
        (
            "python",
            vec!["pyright-langserver", "--stdio"],
            vec!["py", "pyi"],
        ),
        (
            "python",
            vec!["basedpyright-langserver", "--stdio"],
            vec!["py", "pyi"],
        ),
        ("python", vec!["pylsp"], vec!["py"]),
        (
            "typescript",
            vec!["typescript-language-server", "--stdio"],
            vec!["ts", "tsx", "js", "jsx", "mjs", "cjs"],
        ),
        ("go", vec!["gopls"], vec!["go"]),
        (
            "c",
            vec!["clangd"],
            vec!["c", "h", "cc", "cpp", "cxx", "hpp", "hh"],
        ),
    ]
}

pub fn language_id(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "rs" => "rust",
        "py" | "pyi" => "python",
        "ts" => "typescript",
        "tsx" => "typescriptreact",
        "js" | "mjs" | "cjs" => "javascript",
        "jsx" => "javascriptreact",
        "go" => "go",
        "c" | "h" => "c",
        "cc" | "cpp" | "cxx" | "hpp" | "hh" => "cpp",
        _ => "plaintext",
    }
}

/// Installed and runnable. rustup ships a `rust-analyzer` proxy even when the component isn't
/// installed, so that one is asked for its version (once).
fn available(bin: &str) -> bool {
    if !on_path(bin) {
        return false;
    }
    if bin == "rust-analyzer" {
        static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        return *OK.get_or_init(|| {
            std::process::Command::new(bin)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        });
    }
    true
}

fn on_path(bin: &str) -> bool {
    if bin.contains('/') {
        return Path::new(bin).is_file();
    }
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(bin).is_file()))
        .unwrap_or(false)
}

pub fn uri(p: &Path) -> String {
    let mut s = String::from("file://");
    for b in p.to_string_lossy().bytes() {
        if b.is_ascii_alphanumeric() || b"/-_.~".contains(&b) {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

pub fn path_of(uri: &str) -> PathBuf {
    let raw = uri.strip_prefix("file://").unwrap_or(uri);
    let mut out = vec![];
    let b = raw.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&raw[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    PathBuf::from(String::from_utf8_lossy(&out).to_string())
}

type Pending = Arc<Mutex<HashMap<i64, oneshot::Sender<Result<Value, String>>>>>;

/// One running language server.
/// uri → (document version the diagnostics are for, diagnostics)
type DiagMap = Arc<Mutex<HashMap<String, (Option<i64>, Vec<Value>)>>>;

pub struct Server {
    pub name: String,
    stdin: tokio::sync::Mutex<tokio::process::ChildStdin>,
    next_id: AtomicI64,
    pending: Pending,
    /// uri → (document version the diagnostics are for, diagnostics)
    diags: DiagMap,
    diag_notify: Arc<Notify>,
    /// uri → version we last sent
    open: Mutex<HashMap<String, i64>>,
    _child: tokio::process::Child,
}

async fn write_msg(w: &mut tokio::process::ChildStdin, v: &Value) -> Result<()> {
    let body = serde_json::to_vec(v)?;
    w.write_all(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes())
        .await?;
    w.write_all(&body).await?;
    w.flush().await?;
    Ok(())
}

impl Server {
    async fn start(
        name: &str,
        command: &[String],
        root: &Path,
        settings: &Settings,
        roots: &[PathBuf],
        no_sandbox: bool,
    ) -> Result<Arc<Self>> {
        let cmdline = command
            .iter()
            .map(|a| crate::security::sandbox::shell_quote(a))
            .collect::<Vec<_>>()
            .join(" ");
        // `exec` replaces the shell with the server, so killing the child kills the server.
        // cmd.exe has no exec; the job object (Windows sandbox) or kill_on_drop covers it.
        let line = if crate::security::sandbox::Shell::detect().is_posix() {
            format!("exec {cmdline}")
        } else {
            command
                .iter()
                .map(|a| crate::security::sandbox::windows_quote(a))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let (argv, _) =
            crate::security::sandbox::wrap(&line, root, roots, &settings.sandbox, no_sandbox)?;
        let mut child = tokio::process::Command::from(crate::security::sandbox::command(&argv))
            .current_dir(root)
            .env_clear()
            .envs(crate::security::secrets::scrubbed_env(
                &settings.env.passthrough,
            ))
            .env("VMAX_AGENT", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| anyhow!("could not start {}: {e}", command[0]))?;
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let pending: Pending = Arc::default();
        let diags: DiagMap = Arc::default();
        let diag_notify = Arc::new(Notify::new());
        let server = Arc::new(Server {
            name: name.into(),
            stdin: tokio::sync::Mutex::new(stdin),
            next_id: AtomicI64::new(1),
            pending: pending.clone(),
            diags: diags.clone(),
            diag_notify: diag_notify.clone(),
            open: Mutex::default(),
            _child: child,
        });
        // Reader: responses → pending, diagnostics → map, server requests → answered by `weak`.
        let weak = Arc::downgrade(&server);
        tokio::spawn(async move {
            let mut rd = BufReader::new(stdout);
            loop {
                let mut len = None;
                loop {
                    let mut line = String::new();
                    match rd.read_line(&mut line).await {
                        Ok(0) | Err(_) => {
                            for (_, tx) in pending.lock().unwrap().drain() {
                                let _ = tx.send(Err("language server exited".into()));
                            }
                            return;
                        }
                        Ok(_) => {}
                    }
                    let l = line.trim();
                    if l.is_empty() {
                        break;
                    }
                    if let Some(v) = l.strip_prefix("Content-Length:") {
                        len = v.trim().parse::<usize>().ok();
                    }
                }
                let Some(n) = len else { continue };
                if n > 64 * 1024 * 1024 {
                    return;
                }
                let mut buf = vec![0u8; n];
                if rd.read_exact(&mut buf).await.is_err() {
                    return;
                }
                let Ok(msg) = serde_json::from_slice::<Value>(&buf) else {
                    continue;
                };
                let method = msg["method"].as_str().unwrap_or("");
                if !method.is_empty() && msg.get("id").is_some() {
                    // A request from the server (configuration, progress, registration): answer
                    // with an empty result so it carries on.
                    let result = if method == "workspace/configuration" {
                        json!(msg["params"]["items"]
                            .as_array()
                            .map(|a| a.iter().map(|_| Value::Null).collect::<Vec<_>>())
                            .unwrap_or_default())
                    } else {
                        Value::Null
                    };
                    if let Some(s) = weak.upgrade() {
                        let mut w = s.stdin.lock().await;
                        let _ = write_msg(
                            &mut w,
                            &json!({"jsonrpc":"2.0","id":msg["id"],"result":result}),
                        )
                        .await;
                    }
                } else if method == "textDocument/publishDiagnostics" {
                    let p = &msg["params"];
                    let u = p["uri"].as_str().unwrap_or("").to_string();
                    let list = p["diagnostics"].as_array().cloned().unwrap_or_default();
                    diags
                        .lock()
                        .unwrap()
                        .insert(u, (p["version"].as_i64(), list));
                    diag_notify.notify_waiters();
                } else if let Some(id) = msg["id"].as_i64() {
                    if let Some(tx) = pending.lock().unwrap().remove(&id) {
                        let r = if let Some(e) = msg.get("error") {
                            Err(e["message"].as_str().unwrap_or("error").to_string())
                        } else {
                            Ok(msg["result"].clone())
                        };
                        let _ = tx.send(r);
                    }
                }
            }
        });
        let init = json!({
            "processId": std::process::id(),
            "rootUri": uri(root),
            "rootPath": root.display().to_string(),
            "workspaceFolders": [{"uri": uri(root), "name": root.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()}],
            "capabilities": {
                "textDocument": {
                    "synchronization": {"didSave": true},
                    "publishDiagnostics": {"versionSupport": true, "relatedInformation": false},
                    "definition": {"linkSupport": true},
                    "references": {},
                    "hover": {"contentFormat": ["markdown", "plaintext"]},
                    "documentSymbol": {"hierarchicalDocumentSymbolSupport": true}
                },
                "workspace": {"symbol": {}, "configuration": true, "workspaceFolders": true},
                "window": {"workDoneProgress": false}
            },
            "initializationOptions": {}
        });
        server
            .request_timeout("initialize", init, Duration::from_secs(45))
            .await?;
        server.notify("initialized", json!({})).await?;
        Ok(server)
    }

    async fn notify(&self, method: &str, params: Value) -> Result<()> {
        let mut w = self.stdin.lock().await;
        write_msg(
            &mut w,
            &json!({"jsonrpc":"2.0","method":method,"params":params}),
        )
        .await
    }

    pub async fn request(&self, method: &str, params: Value) -> Result<Value> {
        self.request_timeout(method, params, Duration::from_secs(20))
            .await
    }

    async fn request_timeout(&self, method: &str, params: Value, t: Duration) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        {
            let mut w = self.stdin.lock().await;
            write_msg(
                &mut w,
                &json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}),
            )
            .await?;
        }
        match tokio::time::timeout(t, rx).await {
            Err(_) => {
                self.pending.lock().unwrap().remove(&id);
                bail!(
                    "{} did not answer {method} within {}s",
                    self.name,
                    t.as_secs()
                )
            }
            Ok(Err(_)) => bail!("{} stopped", self.name),
            Ok(Ok(Err(e))) => bail!("{}: {e}", self.name),
            Ok(Ok(Ok(v))) => Ok(v),
        }
    }

    /// Send the file's current text (open or full change). Returns the version sent.
    pub async fn sync(&self, path: &Path) -> Result<i64> {
        let text = std::fs::read_to_string(path)?;
        let u = uri(path);
        let prev = self.open.lock().unwrap().get(&u).copied();
        let version = prev.map(|v| v + 1).unwrap_or(1);
        self.open.lock().unwrap().insert(u.clone(), version);
        match prev {
            None => {
                self.notify(
                    "textDocument/didOpen",
                    json!({"textDocument": {"uri": u, "languageId": language_id(path), "version": version, "text": text}}),
                )
                .await?
            }
            Some(_) => {
                self.notify(
                    "textDocument/didChange",
                    json!({"textDocument": {"uri": u, "version": version}, "contentChanges": [{"text": text}]}),
                )
                .await?;
                self.notify("textDocument/didSave", json!({"textDocument": {"uri": u}}))
                    .await?
            }
        }
        Ok(version)
    }

    /// Diagnostics for `path` after a sync, waiting up to `wait` for the server to publish them.
    pub async fn diagnostics(&self, path: &Path, version: i64, wait: Duration) -> Vec<Value> {
        let u = uri(path);
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let notified = self.diag_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some((v, d)) = self.diags.lock().unwrap().get(&u) {
                // Servers without version support publish None; accept those.
                if v.map(|v| v >= version).unwrap_or(true) {
                    return d.clone();
                }
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self
                    .diags
                    .lock()
                    .unwrap()
                    .get(&u)
                    .map(|(_, d)| d.clone())
                    .unwrap_or_default();
            }
        }
    }
}

/// Starts and keeps one server per language for a project root.
pub struct LspManager {
    root: PathBuf,
    settings: Arc<Settings>,
    roots: Vec<PathBuf>,
    no_sandbox: bool,
    servers: tokio::sync::Mutex<HashMap<String, Option<Arc<Server>>>>,
}

impl LspManager {
    pub fn new(
        root: PathBuf,
        settings: Arc<Settings>,
        roots: Vec<PathBuf>,
        no_sandbox: bool,
    ) -> Self {
        Self {
            root,
            settings,
            roots,
            no_sandbox,
            servers: tokio::sync::Mutex::default(),
        }
    }

    /// (name, command) of the server for this file, if one is configured or installed.
    pub fn server_for(&self, path: &Path) -> Option<(String, Vec<String>)> {
        if !self.settings.lsp {
            return None;
        }
        let ext = path.extension()?.to_str()?.to_lowercase();
        for (name, c) in &self.settings.lsp_servers {
            if c.extensions
                .iter()
                .any(|e| e.trim_start_matches('.') == ext)
                && !c.command.is_empty()
            {
                return Some((name.clone(), c.command.clone()));
            }
        }
        builtin()
            .into_iter()
            .find(|(_, cmd, exts)| exts.contains(&ext.as_str()) && available(cmd[0]))
            .map(|(n, cmd, _)| (n.to_string(), cmd.iter().map(|s| s.to_string()).collect()))
    }

    /// The running server for `path`, starting it if needed. None if there is none or it failed.
    pub async fn get(&self, path: &Path) -> Result<Arc<Server>> {
        let (name, cmd) = self
            .server_for(path)
            .ok_or_else(|| anyhow!("no language server for {} (install one, e.g. rust-analyzer, pyright, typescript-language-server, gopls or clangd, or configure lsp_servers)", path.display()))?;
        let mut map = self.servers.lock().await;
        if let Some(entry) = map.get(&name) {
            return entry
                .clone()
                .ok_or_else(|| anyhow!("the {name} language server failed to start earlier"));
        }
        match Server::start(
            &name,
            &cmd,
            &self.root,
            &self.settings,
            &self.roots,
            self.no_sandbox,
        )
        .await
        {
            Ok(s) => {
                map.insert(name, Some(s.clone()));
                Ok(s)
            }
            Err(e) => {
                map.insert(name.clone(), None);
                Err(e)
            }
        }
    }

    /// Errors (and warnings if `warnings`) for files just edited, for the agent to see right away.
    pub async fn errors_after_edit(&self, files: &[PathBuf]) -> Option<String> {
        let mut out = vec![];
        for f in files.iter().take(8) {
            if !f.is_file() || self.server_for(f).is_none() {
                continue;
            }
            let Ok(s) = self.get(f).await else { continue };
            let Ok(v) = s.sync(f).await else { continue };
            let wait = Duration::from_millis(self.settings.lsp_wait_ms);
            let d = s.diagnostics(f, v, wait).await;
            for x in d
                .iter()
                .filter(|x| x["severity"].as_i64().unwrap_or(1) == 1)
                .take(20)
            {
                out.push(format_diag(&self.root, f, x));
            }
        }
        (!out.is_empty()).then(|| out.join("\n"))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

pub fn severity(n: i64) -> &'static str {
    match n {
        1 => "error",
        2 => "warning",
        3 => "info",
        _ => "hint",
    }
}

pub fn rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root).unwrap_or(p).display().to_string()
}

pub fn format_diag(root: &Path, file: &Path, d: &Value) -> String {
    let line = d["range"]["start"]["line"].as_i64().unwrap_or(0) + 1;
    let col = d["range"]["start"]["character"].as_i64().unwrap_or(0) + 1;
    let src = d["source"]
        .as_str()
        .map(|s| format!(" [{s}]"))
        .unwrap_or_default();
    let code = match &d["code"] {
        Value::String(s) => format!(" {s}"),
        Value::Number(n) => format!(" {n}"),
        _ => String::new(),
    };
    format!(
        "{}:{line}:{col}: {}{code}: {}{src}",
        rel(root, file),
        severity(d["severity"].as_i64().unwrap_or(1)),
        d["message"]
            .as_str()
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("")
    )
}

pub fn symbol_kind(n: i64) -> &'static str {
    const K: [&str; 27] = [
        "",
        "file",
        "module",
        "namespace",
        "package",
        "class",
        "method",
        "property",
        "field",
        "constructor",
        "enum",
        "interface",
        "function",
        "variable",
        "constant",
        "string",
        "number",
        "boolean",
        "array",
        "object",
        "key",
        "null",
        "enum member",
        "struct",
        "event",
        "operator",
        "type parameter",
    ];
    K.get(n as usize).copied().unwrap_or("symbol")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_roundtrip() {
        let p = Path::new("/tmp/a dir/ü.rs");
        let u = uri(p);
        assert!(u.starts_with("file:///tmp/a%20dir/"));
        assert_eq!(path_of(&u), p);
    }

    #[test]
    fn diag_format() {
        let d = json!({"range":{"start":{"line":4,"character":2}},"severity":1,"code":"E0308","message":"mismatched types\nmore","source":"rustc"});
        assert_eq!(
            format_diag(Path::new("/r"), Path::new("/r/src/a.rs"), &d),
            "src/a.rs:5:3: error E0308: mismatched types [rustc]"
        );
    }
}
