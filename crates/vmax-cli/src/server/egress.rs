//! The internet allowlist for sandboxes: an HTTPS (CONNECT) proxy on 127.0.0.1 that lets a
//! sandbox reach only the sites an admin allows (Git hosts and package registries by default).
//!
//! * Sandboxes get `HTTPS_PROXY=http://vmax:<sandbox token>@127.0.0.1:<port>`, so every request is
//!   tied to a person; blocked attempts appear in the admin activity log.
//! * Names are resolved here and private, loopback, link-local (including the cloud metadata
//!   service) and other internal addresses are refused even for allowed names.
//! * On a server set up with the provided firewall rules, sandboxes can't reach anything else
//!   directly, so the proxy is the only way out. Without them the list is advisory.

use base64::Engine;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::{crypto, AppState};

pub fn default_allowlist() -> Vec<String> {
    [
        // Git hosting
        "github.com",
        "*.github.com",
        "*.githubusercontent.com",
        "gitlab.com",
        "*.gitlab.com",
        "bitbucket.org",
        // JavaScript
        "registry.npmjs.org",
        "registry.yarnpkg.com",
        "*.yarnpkg.com",
        // Python
        "pypi.org",
        "files.pythonhosted.org",
        // Rust
        "crates.io",
        "static.crates.io",
        "index.crates.io",
        "static.rust-lang.org",
        // Go
        "proxy.golang.org",
        "sum.golang.org",
        "storage.googleapis.com",
        // Java / Kotlin
        "repo.maven.apache.org",
        "repo1.maven.org",
        "plugins.gradle.org",
        "services.gradle.org",
        "downloads.gradle.org",
        // Ruby, .NET, PHP
        "rubygems.org",
        "index.rubygems.org",
        "api.nuget.org",
        "repo.packagist.org",
        // Ubuntu packages (for tools installed in a session)
        "archive.ubuntu.com",
        "security.ubuntu.com",
        "ports.ubuntu.com",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Exact names, or "*.example.com" for any subdomain.
pub fn host_allowed(list: &[String], host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    list.iter().any(|e| {
        let e = e.trim().to_ascii_lowercase();
        match e.strip_prefix("*.") {
            Some(d) => host.ends_with(&format!(".{d}")),
            None => host == e,
        }
    })
}

/// Addresses a sandbox must never reach through the proxy.
pub fn ip_forbidden(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1])) // carrier-grade NAT
                || (o[0] == 198 && (18..20).contains(&o[1])) // benchmarking
                || o[0] >= 240
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link local
                || v.to_ipv4_mapped().map(|m| ip_forbidden(IpAddr::V4(m))).unwrap_or(false)
        }
    }
}

#[derive(Default)]
pub struct Egress {
    /// (user, host) → last time a block was logged, so a retry loop doesn't flood the log.
    logged: Mutex<HashMap<(i64, String), i64>>,
    pub blocked: std::sync::atomic::AtomicU64,
}

pub async fn serve(st: Arc<AppState>, listener: TcpListener) {
    loop {
        let Ok((sock, _)) = listener.accept().await else {
            continue;
        };
        let st = st.clone();
        tokio::spawn(async move {
            let _ = handle(st, sock).await;
        });
    }
}

async fn reply(sock: &mut TcpStream, code: u16, msg: &str) {
    let body = format!("V-max Server: {msg}\n");
    let _ = sock
        .write_all(
            format!(
                "HTTP/1.1 {code} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                match code { 403 => "Forbidden", 407 => "Proxy Authentication Required", 502 => "Bad Gateway", _ => "Bad Request" },
                body.len()
            )
            .as_bytes(),
        )
        .await;
}

async fn handle(st: Arc<AppState>, mut sock: TcpStream) -> anyhow::Result<()> {
    // Read the request head (up to 16 KiB).
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let head_end = loop {
        let n =
            tokio::time::timeout(std::time::Duration::from_secs(10), sock.read(&mut tmp)).await??;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > 16 << 10 {
            reply(&mut sock, 400, "request head too large").await;
            return Ok(());
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let auth = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("proxy-authorization"))
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default();
    let token = auth
        .strip_prefix("Basic ")
        .and_then(|b| {
            base64::engine::general_purpose::STANDARD
                .decode(b.trim())
                .ok()
        })
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| s.split_once(':').map(|(_, p)| p.to_string()))
        .unwrap_or_default();
    let Some((org, uid)) = st.runners.user_for_token(&crypto::token_hash(&token)) else {
        reply(&mut sock, 407, "this proxy is only for V-max sessions").await;
        return Ok(());
    };
    if method != "CONNECT" {
        reply(
            &mut sock,
            403,
            "only https:// addresses can be reached from a V-max session",
        )
        .await;
        return Ok(());
    }
    let Some((host, port)) = target.rsplit_once(':') else {
        reply(&mut sock, 400, "bad CONNECT target").await;
        return Ok(());
    };
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port: u16 = port.parse().unwrap_or(0);
    let rs = st.runtime_settings(&org);
    let allowed = rs.egress_mode == "open" || host_allowed(&rs.egress_allow, &host);
    if port != 443 || !allowed {
        st.egress
            .blocked
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let key = (uid, host.to_ascii_lowercase());
        let log = {
            let mut m = st.egress.logged.lock().unwrap();
            let last = m.get(&key).copied().unwrap_or(0);
            if super::db::now() - last > 600 {
                m.insert(key, super::db::now());
                true
            } else {
                false
            }
        };
        if log {
            let name = st
                .db
                .user(&org, uid)
                .ok()
                .flatten()
                .map(|u| u.username)
                .unwrap_or_default();
            st.db.log(
                &org,
                &name,
                "internet-blocked",
                &format!("{host}:{port}"),
                "not on the allowlist",
            );
        }
        reply(
            &mut sock,
            403,
            &format!("{host} is not on this server's internet allowlist (ask an admin to add it)"),
        )
        .await;
        return Ok(());
    }
    // Resolve here and refuse internal addresses (no reaching the VPC or the metadata service).
    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(a) => a.collect(),
        Err(_) => {
            reply(&mut sock, 502, &format!("can't resolve {host}")).await;
            return Ok(());
        }
    };
    let Some(addr) = addrs.into_iter().find(|a| !ip_forbidden(a.ip())) else {
        reply(
            &mut sock,
            403,
            &format!("{host} resolves to an internal address"),
        )
        .await;
        return Ok(());
    };
    let mut up =
        match tokio::time::timeout(std::time::Duration::from_secs(15), TcpStream::connect(addr))
            .await
        {
            Ok(Ok(s)) => s,
            _ => {
                reply(&mut sock, 502, &format!("can't connect to {host}")).await;
                return Ok(());
            }
        };
    sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    // Anything the client sent after the head goes upstream first.
    if buf.len() > head_end {
        up.write_all(&buf[head_end..]).await?;
    }
    st.touch();
    let _ = tokio::io::copy_bidirectional(&mut sock, &mut up).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_and_addresses() {
        let l = vec![
            "github.com".to_string(),
            "*.githubusercontent.com".to_string(),
        ];
        assert!(host_allowed(&l, "GitHub.com."));
        assert!(host_allowed(&l, "raw.githubusercontent.com"));
        assert!(!host_allowed(&l, "githubusercontent.com.evil.com"));
        assert!(!host_allowed(&l, "evilgithub.com"));
        for bad in [
            "169.254.169.254",
            "10.0.0.5",
            "127.0.0.1",
            "172.16.1.1",
            "192.168.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(ip_forbidden(bad.parse().unwrap()), "{bad}");
        }
        for good in ["140.82.112.3", "2606:50c0:8000::153"] {
            assert!(!ip_forbidden(good.parse().unwrap()), "{good}");
        }
    }
}
