//! `vmax mcp`: list MCP servers, and sign in to / out of HTTP servers that use OAuth.

use anyhow::{anyhow, bail, Result};
use std::collections::BTreeMap;
use std::path::Path;
use vmax_core::config::{self, find_project_root, McpServerConfig};
use vmax_core::mcp_oauth;

#[derive(clap::Subcommand, Debug)]
pub enum McpCmd {
    /// Configured MCP servers, their transport and sign-in state
    List,
    /// Sign in to an HTTP MCP server with OAuth (opens the browser)
    Login {
        server: String,
        /// Print the sign-in URL instead of opening a browser
        #[arg(long)]
        no_browser: bool,
    },
    /// Forget the OAuth token of an MCP server
    Logout { server: String },
}

fn servers(cwd: &Path) -> Result<BTreeMap<String, McpServerConfig>> {
    let root = find_project_root(&std::fs::canonicalize(cwd)?);
    let mut s = config::load(&root, false)?.settings.mcp_servers;
    s.extend(vmax_core::extensions::load(&root).plugin_mcp.clone());
    Ok(s)
}

pub async fn run(cmd: &McpCmd, cwd: &Path) -> Result<i32> {
    let all = servers(cwd)?;
    match cmd {
        McpCmd::List => {
            if all.is_empty() {
                println!(
                    "No MCP servers configured. Add them under \"mcp_servers\" in settings.json."
                );
            }
            for (name, cfg) in &all {
                match cfg {
                    McpServerConfig::Stdio { command, .. } => {
                        println!("  {name:<20} stdio  {command}")
                    }
                    McpServerConfig::Http { url, headers, .. } => {
                        let state = if headers
                            .keys()
                            .any(|k| k.eq_ignore_ascii_case("authorization"))
                        {
                            "Authorization header".to_string()
                        } else if mcp_oauth::load(name, url).is_some() {
                            "signed in (OAuth)".to_string()
                        } else if mcp_oauth::has_token(name) {
                            format!("token is for another URL: run `vmax mcp login {name}`")
                        } else {
                            "not signed in (if it needs it: `vmax mcp login`)".to_string()
                        };
                        println!("  {name:<20} http   {url}  {state}");
                    }
                }
            }
            Ok(0)
        }
        McpCmd::Login { server, no_browser } => {
            let Some(cfg) = all.get(server) else {
                bail!(
                    "no MCP server named '{server}' (configured: {})",
                    all.keys().cloned().collect::<Vec<_>>().join(", ")
                );
            };
            let McpServerConfig::Http { url, oauth, .. } = cfg else {
                bail!("'{server}' is a stdio server; OAuth sign-in is for HTTP servers");
            };
            let no_browser = *no_browser;
            let show = move |u: &str| {
                eprintln!("Sign in in your browser:\n\n  {u}\n");
                if !no_browser {
                    crate::ops::open_browser(u);
                }
                eprintln!("Waiting for the browser (5 minutes)…");
            };
            let t = mcp_oauth::login(server, url, &oauth.clone().unwrap_or_default(), &show)
                .await
                .map_err(|e| anyhow!("sign-in to '{server}' failed: {e:#}"))?;
            println!(
                "✓ signed in to '{server}'{}. The token is stored like your API keys; the agent never sees it.",
                t.scope.as_deref().map(|s| format!(" (scope: {s})")).unwrap_or_default()
            );
            Ok(0)
        }
        McpCmd::Logout { server } => {
            if mcp_oauth::logout(server)? {
                println!("signed out of '{server}'");
            } else {
                println!("no token stored for '{server}'");
            }
            Ok(0)
        }
    }
}
