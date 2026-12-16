//! Runner backends: where a person's sandboxed `vmax serve --stdio` runs.
//!
//! A backend does one job: start an isolated `vmax serve --stdio` for one person of one
//! organisation, whose standard input and output carry the JSON-RPC stream, and clean up after
//! it. Everything above that (the relay and its allowlist, approvals, the model gateway, the
//! internet-allowlist proxy, the policy) stays in the server and is shared by all backends.
//!
//! * `bwrap`: bubblewrap on the server's own machine (namespaces, read-only system, cgroup
//!   limits). Shares the machine's network, so the internet allowlist relies on programs using
//!   the proxy.
//! * `docker`: a container per person (Docker or Podman's Docker CLI), all capabilities dropped,
//!   read-only root, no new privileges, memory, CPU and process limits, only the person's two
//!   folders mounted. Containers sit on an internal network with inter-container traffic off: no
//!   route to the internet or the cloud's metadata address, no way to reach another sandbox,
//!   only the server's gateway and proxy at the network's gateway address. The internet
//!   allowlist is therefore enforced, not advisory.
//! * `none`: no isolation, for development on one's own machine.
//!
//! Kubernetes and microVM backends implement the same trait later (Phase 6).

use super::db::OrgScope;
use super::runner::UserDirs;
use super::{DockerCfg, SandboxCfg};
use anyhow::{anyhow, bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

/// What one sandbox needs.
pub struct SandboxSpec<'a> {
    pub org: &'a OrgScope,
    pub user: i64,
    pub username: &'a str,
    pub dirs: &'a UserDirs,
    pub vmax_bin: &'a Path,
    pub policy: &'a Path,
    pub gitconfig: &'a Path,
    /// The sandbox's gateway token (its only secret, useless outside this server).
    pub token: &'a str,
    /// How the sandbox reaches the server, e.g. "http://127.0.0.1:8080".
    pub gateway_base: &'a str,
    /// The internet-allowlist proxy's port, when it is on.
    pub egress_port: Option<u16>,
    /// Names this sandbox among the person's: `u<id>` for their own, `t<task>` for a task run,
    /// `x<random>` for a one-off command.
    pub label: String,
    /// What runs inside, after `vmax`: `serve --stdio` for a session sandbox.
    pub args: Vec<String>,
}

impl SandboxSpec<'_> {
    /// The arguments of a session sandbox.
    pub fn serve() -> Vec<String> {
        vec!["serve".into(), "--stdio".into()]
    }
}

pub trait RunnerBackend: Send + Sync {
    fn name(&self) -> &'static str;
    /// Checks at start-up that sandboxes can run; also removes sandboxes a previous run left.
    fn check(&self) -> Result<()>;
    /// The host address sandboxes use to reach the server, if not the server's own listen
    /// address (the server then also listens there).
    fn server_host(&self) -> Option<String> {
        None
    }
    /// Gets a person's folders and files ready before their sandbox starts (ownership, for one).
    fn prepare(&self, _dirs: &UserDirs, _files: &[&Path]) -> Result<()> {
        Ok(())
    }
    /// Hands a folder the server made in a person's workspace (a new project) to the sandbox
    /// account.
    fn adopt(&self, _path: &Path) {}
    /// The command that starts the sandbox, and a name for it. Its stdin and stdout are the
    /// JSON-RPC stream; ending the command ends the sandbox, then `stop` cleans up.
    fn command(&self, spec: &SandboxSpec) -> Result<(tokio::process::Command, String)>;
    /// Removes what outlives the command (a container).
    fn stop(&self, _name: &str) {}
    /// Whether limits come from the server's own cgroup (bubblewrap) rather than the backend.
    fn host_cgroup(&self) -> bool {
        true
    }
}

/// The backend `sandbox.driver` names.
pub fn backend(cfg: &SandboxCfg, data: &Path) -> Result<Box<dyn RunnerBackend>> {
    Ok(match cfg.driver.as_str() {
        "bwrap" => Box::new(Bwrap(cfg.clone())),
        "docker" => Box::new(Docker::new(cfg.clone(), data)),
        "none" => Box::new(Unsandboxed(cfg.clone())),
        d => bail!("unknown sandbox driver '{d}' (use bwrap or docker)"),
    })
}

/// The environment of `vmax serve` inside a sandbox, and certificate files it must see.
fn sandbox_env(
    sb: &SandboxCfg,
    spec: &SandboxSpec,
    proxy_host: &str,
) -> (Vec<(String, String)>, Vec<String>) {
    let mut envs: Vec<(String, String)> = [
        ("HOME", "/home/vmax".to_string()),
        ("VMAX_HOME", "/home/vmax/.vmax".into()),
        ("USER", spec.username.into()),
        ("LOGNAME", spec.username.into()),
        (
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
        ),
        ("LANG", "C.UTF-8".into()),
        ("TERM", "xterm-256color".into()),
        ("VMAX_SURFACE", "web".into()),
        ("VMAX_GATEWAY_TOKEN", spec.token.into()),
        ("VMAX_GATEWAY", spec.gateway_base.into()),
        ("VMAX_NO_KEYCHAIN", "1".into()),
        ("VMAX_MANAGED_SETTINGS", "/opt/vmax/policy.json".into()),
        ("GIT_CONFIG_SYSTEM", "/opt/vmax/gitconfig".into()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let no_proxy = format!("127.0.0.1,localhost,{proxy_host}");
    if let Some(port) = spec.egress_port {
        // Everything https goes through the allowlist proxy, which knows whose session it is.
        let proxy = format!("http://vmax:{}@{proxy_host}:{port}", spec.token);
        for k in [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            envs.push((k.into(), proxy.clone()));
        }
        for k in ["NO_PROXY", "no_proxy"] {
            envs.push((k.into(), no_proxy.clone()));
        }
    }
    let mut cert_files: Vec<String> = vec![];
    for k in &sb.pass_env {
        if let Ok(v) = std::env::var(k) {
            if v.is_empty() || envs.iter().any(|(e, _)| e == k) {
                continue;
            }
            if matches!(k.as_str(), "VMAX_CA_BUNDLE" | "SSL_CERT_FILE") {
                let p = Path::new(&v);
                if !p.is_absolute() || !p.is_file() {
                    continue;
                }
                if !p.starts_with("/usr") && !p.starts_with("/etc") && !cert_files.contains(&v) {
                    cert_files.push(v.clone());
                }
            }
            envs.push((k.clone(), v));
        }
    }
    // The gateway is this server: never send it through a proxy.
    if envs
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("https_proxy") || k.eq_ignore_ascii_case("http_proxy"))
    {
        for k in ["NO_PROXY", "no_proxy"] {
            match envs.iter_mut().find(|(e, _)| e == k) {
                Some((_, v)) if !v.contains(proxy_host) => {
                    v.push_str(&format!(",{no_proxy}"));
                }
                Some(_) => {}
                None => envs.push((k.into(), no_proxy.clone())),
            }
        }
    }
    (envs, cert_files)
}

fn name_for(spec: &SandboxSpec) -> String {
    spec.label.clone()
}

// ───────────────────────────── bubblewrap ─────────────────────────────

pub struct Bwrap(SandboxCfg);

impl RunnerBackend for Bwrap {
    fn name(&self) -> &'static str {
        "bwrap"
    }

    fn check(&self) -> Result<()> {
        let ok = StdCommand::new("bwrap")
            .args([
                "--ro-bind",
                "/",
                "/",
                "--unshare-pid",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "true",
            ])
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            bail!("bubblewrap doesn't work on this machine (install it with `apt install bubblewrap`; on Ubuntu 24.04 see docs/server.md about user namespaces)");
        }
        Ok(())
    }

    fn command(&self, spec: &SandboxSpec) -> Result<(tokio::process::Command, String)> {
        let sb = &self.0;
        let (envs, cert_files) = sandbox_env(sb, spec, "127.0.0.1");
        let bwrap = ["/usr/bin/bwrap", "/bin/bwrap", "/usr/local/bin/bwrap"]
            .iter()
            .find(|p| Path::new(p).exists())
            .ok_or_else(|| {
                anyhow!("bubblewrap (bwrap) is not installed; install it (apt install bubblewrap)")
            })?;
        let mut a: Vec<String> = vec![
            "--die-with-parent".into(),
            "--new-session".into(),
            "--unshare-user-try".into(),
            "--unshare-pid".into(),
            "--unshare-ipc".into(),
            "--unshare-uts".into(),
            "--unshare-cgroup-try".into(),
            "--hostname".into(),
            "vmax".into(),
            "--cap-drop".into(),
            "ALL".into(),
        ];
        let ro = |a: &mut Vec<String>, src: &str, dst: &str| {
            a.extend(["--ro-bind".into(), src.into(), dst.into()]);
        };
        for d in ["/usr", "/etc"] {
            if Path::new(d).is_dir() {
                ro(&mut a, d, d);
            }
        }
        // Merged-/usr systems have these as links; older ones as directories.
        for d in ["/bin", "/sbin", "/lib", "/lib64", "/lib32"] {
            let p = Path::new(d);
            if let Ok(t) = std::fs::read_link(p) {
                a.extend([
                    "--symlink".into(),
                    t.to_string_lossy().to_string(),
                    d.into(),
                ]);
            } else if p.is_dir() {
                ro(&mut a, d, d);
            }
        }
        for extra in &sb.extra_ro_binds {
            if extra.exists() {
                let s = extra.to_string_lossy().to_string();
                ro(&mut a, &s, &s);
            }
        }
        for f in &cert_files {
            ro(&mut a, f, f);
        }
        ro(&mut a, &spec.vmax_bin.to_string_lossy(), "/opt/vmax/vmax");
        ro(
            &mut a,
            &spec.policy.to_string_lossy(),
            "/opt/vmax/policy.json",
        );
        ro(
            &mut a,
            &spec.gitconfig.to_string_lossy(),
            "/opt/vmax/gitconfig",
        );
        a.extend([
            "--bind".into(),
            spec.dirs.work.to_string_lossy().to_string(),
            "/work".into(),
            "--bind".into(),
            spec.dirs.home.to_string_lossy().to_string(),
            "/home/vmax".into(),
            "--tmpfs".into(),
            "/tmp".into(),
            "--tmpfs".into(),
            "/var/tmp".into(),
            "--dev".into(),
            "/dev".into(),
            "--proc".into(),
            "/proc".into(),
        ]);
        // DNS on systemd-resolved systems lives under /run.
        for f in ["/run/systemd/resolve", "/run/resolvconf"] {
            if Path::new(f).is_dir() {
                ro(&mut a, f, f);
            }
        }
        a.extend([
            "--chdir".into(),
            "/work".into(),
            "--".into(),
            "/opt/vmax/vmax".into(),
        ]);
        a.extend(spec.args.iter().cloned());
        // The environment (with the gateway token) is inherited through bwrap rather than put
        // on its command line, which any local user could read with `ps`.
        let mut c = tokio::process::Command::new(bwrap);
        c.args(a).env_clear().envs(envs);
        Ok((c, name_for(spec)))
    }
}

// ───────────────────────────── no sandbox ─────────────────────────────

pub struct Unsandboxed(SandboxCfg);

impl RunnerBackend for Unsandboxed {
    fn name(&self) -> &'static str {
        "none"
    }

    fn check(&self) -> Result<()> {
        Ok(())
    }

    fn command(&self, spec: &SandboxSpec) -> Result<(tokio::process::Command, String)> {
        // For development only: no isolation. `vmax server start` refuses it unless asked.
        let (envs, _) = sandbox_env(&self.0, spec, "127.0.0.1");
        let mut c = tokio::process::Command::new(spec.vmax_bin);
        c.args(&spec.args).env_clear().current_dir(&spec.dirs.work);
        for (k, v) in envs {
            let v = match k.as_str() {
                "HOME" => spec.dirs.home.to_string_lossy().to_string(),
                "VMAX_HOME" => spec.dirs.home.join(".vmax").to_string_lossy().to_string(),
                "VMAX_MANAGED_SETTINGS" => spec.policy.to_string_lossy().to_string(),
                "GIT_CONFIG_SYSTEM" => spec.gitconfig.to_string_lossy().to_string(),
                _ => v,
            };
            c.env(k, v);
        }
        Ok((c, name_for(spec)))
    }
}

// ───────────────────────────── Docker ─────────────────────────────

/// The server's own account. Windows has none of these; Docker sandboxes there use the
/// image's account.
fn own_ids() -> (u32, u32) {
    #[cfg(unix)]
    {
        // SAFETY: getuid/getgid have no preconditions.
        unsafe { (libc::getuid(), libc::getgid()) }
    }
    #[cfg(not(unix))]
    {
        (1000, 1000)
    }
}

/// Whether the server runs as root (it can then hand folders to the sandbox account).
fn is_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Gives a file or folder to the sandbox account.
fn give(path: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::chown(path, Some(uid), Some(gid))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, uid, gid);
        Ok(())
    }
}

pub struct Docker {
    sb: SandboxCfg,
    cfg: DockerCfg,
    data: PathBuf,
    /// Labels this server's containers, so a restart can remove ones a crash left behind.
    instance: String,
    gateway: std::sync::OnceLock<String>,
}

impl Docker {
    fn new(sb: SandboxCfg, data: &Path) -> Docker {
        let instance = super::crypto::token_hash(&data.to_string_lossy())
            .chars()
            .take(12)
            .collect();
        Docker {
            cfg: sb.docker.clone(),
            sb,
            data: data.to_path_buf(),
            instance,
            gateway: std::sync::OnceLock::new(),
        }
    }

    fn docker(&self) -> StdCommand {
        let mut c = StdCommand::new(&self.cfg.cli);
        c.stdin(std::process::Stdio::null());
        c
    }

    fn run(&self, args: &[&str]) -> Result<String> {
        let o = self
            .docker()
            .args(args)
            .output()
            .with_context(|| format!("running {} (is Docker installed?)", self.cfg.cli))?;
        if !o.status.success() {
            bail!(
                "{} {}: {}",
                self.cfg.cli,
                args.first().unwrap_or(&""),
                String::from_utf8_lossy(&o.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
    }

    /// Where a path in the data folder is for the Docker daemon (the same, unless the server
    /// itself runs in a container that sees the data folder elsewhere).
    fn host_path(&self, p: &Path) -> String {
        match (&self.cfg.host_data, p.strip_prefix(&self.data)) {
            (Some(h), Ok(rest)) => h.join(rest).to_string_lossy().to_string(),
            _ => p.to_string_lossy().to_string(),
        }
    }

    /// The account sandboxes run as: the configured one, else the server's own (or 1000 when
    /// the server runs as root, so sandboxes never do).
    fn user(&self) -> (u32, u32) {
        if let Some(u) = &self.cfg.user {
            let mut it = u.split(':').map(|x| x.parse::<u32>().ok());
            if let (Some(Some(a)), b) = (it.next(), it.next()) {
                return (a, b.flatten().unwrap_or(a));
            }
        }
        let (uid, gid) = own_ids();
        if uid == 0 {
            (1000, 1000)
        } else {
            (uid, gid)
        }
    }

    fn container(&self, name: &str) -> String {
        format!("vmax-{}-{name}", self.instance)
    }
}

/// The checks the start-up applies to the sandbox network: internal (no route out) and with
/// traffic between containers off.
pub fn network_is_safe(internal: &str, icc: &str) -> bool {
    internal.trim() == "true" && icc.trim() == "false"
}

impl RunnerBackend for Docker {
    fn name(&self) -> &'static str {
        "docker"
    }

    fn check(&self) -> Result<()> {
        self.run(&["version", "--format", "{{.Server.Version}}"])
            .context("Docker isn't reachable")?;
        let net = &self.cfg.network;
        let inspect = |what: &str| self.run(&["network", "inspect", "-f", what, net]);
        if inspect("{{.Name}}").is_err() {
            self.run(&[
                "network",
                "create",
                "--internal",
                "-o",
                "com.docker.network.bridge.enable_icc=false",
                "--label",
                "vmax.managed=true",
                net,
            ])
            .context("creating the sandbox network")?;
            eprintln!("vmax server: created the internal sandbox network {net}");
        }
        let internal = inspect("{{.Internal}}")?;
        let icc = inspect("{{index .Options \"com.docker.network.bridge.enable_icc\"}}")?;
        if !network_is_safe(&internal, &icc) {
            bail!(
                "the Docker network {net} lets sandboxes reach the internet or each other. Remove it \
                 (docker network rm {net}) and V-max will create it with --internal and \
                 inter-container traffic off"
            );
        }
        let gw = inspect("{{range .IPAM.Config}}{{.Gateway}}{{end}}")?;
        if gw.parse::<std::net::IpAddr>().is_err() {
            bail!("the Docker network {net} has no gateway address");
        }
        let _ = self.gateway.set(gw);
        if self
            .run(&["image", "inspect", "--format", "{{.Id}}", &self.cfg.image])
            .is_err()
        {
            eprintln!(
                "vmax server: the runner image {} isn't here yet; Docker will pull it on first use",
                self.cfg.image
            );
        }
        // Containers a previous run left (after a crash) still hold workspaces: remove them.
        let left = self.run(&[
            "ps",
            "-aq",
            "--filter",
            &format!("label=vmax.instance={}", self.instance),
        ])?;
        let ids: Vec<&str> = left.split_whitespace().collect();
        if !ids.is_empty() {
            let mut a = vec!["rm", "-f"];
            a.extend(ids.iter());
            let _ = self.run(&a);
            eprintln!(
                "vmax server: removed {} sandbox container(s) left by a previous run",
                ids.len()
            );
        }
        Ok(())
    }

    fn server_host(&self) -> Option<String> {
        self.gateway.get().cloned()
    }

    fn prepare(&self, dirs: &UserDirs, files: &[&Path]) -> Result<()> {
        // The sandbox account must own the person's folders and read its files. The server can
        // hand them over only when it runs as root; otherwise sandboxes run as the server's own
        // account (the default), which owns them already.
        if !is_root() {
            return Ok(());
        }
        let (uid, gid) = self.user();
        let vmax = dirs.home.join(".vmax");
        let mut paths = vec![
            dirs.work.clone(),
            dirs.home.clone(),
            vmax.clone(),
            vmax.join("settings.json"),
        ];
        paths.extend(files.iter().map(|f| f.to_path_buf()));
        // Project folders the server made directly in `work` (one level; never following links).
        if let Ok(rd) = std::fs::read_dir(&dirs.work) {
            for e in rd.flatten() {
                if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    paths.push(e.path());
                }
            }
        }
        for p in paths {
            if p.exists() && !super::runner::is_link(&p) {
                give(&p, uid, gid)
                    .with_context(|| format!("giving {} to the sandbox account", p.display()))?;
            }
        }
        Ok(())
    }

    fn adopt(&self, path: &Path) {
        if is_root() && !super::runner::is_link(path) {
            let (uid, gid) = self.user();
            let _ = give(path, uid, gid);
        }
    }

    fn command(&self, spec: &SandboxSpec) -> Result<(tokio::process::Command, String)> {
        let host = self
            .gateway
            .get()
            .cloned()
            .ok_or_else(|| anyhow!("the Docker backend wasn't checked at start-up"))?;
        let (envs, cert_files) = sandbox_env(&self.sb, spec, &host);
        let name = self.container(&name_for(spec));
        let (uid, gid) = self.user();
        let mount = |src: String, dst: &str, ro: bool| {
            format!(
                "type=bind,src={src},dst={dst}{}",
                if ro { ",readonly" } else { "" }
            )
        };
        let mut a: Vec<String> = vec![
            "run".into(),
            "-i".into(),
            "--rm".into(),
            "--name".into(),
            name.clone(),
            "--hostname".into(),
            "vmax".into(),
            "--label".into(),
            format!("vmax.instance={}", self.instance),
            "--label".into(),
            format!("vmax.org={}", spec.org.id()),
            "--label".into(),
            format!("vmax.user={}", spec.user),
            "--network".into(),
            self.cfg.network.clone(),
            "--cap-drop".into(),
            "ALL".into(),
            "--security-opt".into(),
            "no-new-privileges".into(),
            "--read-only".into(),
            "--tmpfs".into(),
            // Sticky and world-writable, as /tmp always is: the sandbox account must write there.
            format!("/tmp:rw,nosuid,nodev,mode=1777,size={}m", self.cfg.tmp_mb),
            "--tmpfs".into(),
            "/var/tmp:rw,nosuid,nodev,mode=1777,size=64m".into(),
            "--pids-limit".into(),
            self.sb.max_processes.to_string(),
            "--memory".into(),
            format!("{}m", self.sb.memory_mb),
            "--user".into(),
            format!("{uid}:{gid}"),
            "--workdir".into(),
            "/work".into(),
            "--mount".into(),
            mount(self.host_path(&spec.dirs.work), "/work", false),
            "--mount".into(),
            mount(self.host_path(&spec.dirs.home), "/home/vmax", false),
            "--mount".into(),
            mount(self.host_path(spec.policy), "/opt/vmax/policy.json", true),
            "--mount".into(),
            mount(self.host_path(spec.gitconfig), "/opt/vmax/gitconfig", true),
        ];
        // Certificate files the environment names (a company CA bundle), read-only.
        for f in &cert_files {
            a.extend(["--mount".into(), mount(f.clone(), f, true)]);
        }
        if self.sb.cpus > 0.0 {
            a.extend(["--cpus".into(), self.sb.cpus.to_string()]);
        }
        let exe = if self.cfg.mount_binary {
            a.extend([
                "--mount".into(),
                mount(self.host_path(spec.vmax_bin), "/opt/vmax/vmax", true),
            ]);
            "/opt/vmax/vmax"
        } else {
            "vmax"
        };
        // Values come from this command's environment, never its command line (`ps` shows that).
        for (k, _) in &envs {
            a.extend(["-e".into(), k.clone()]);
        }
        a.extend([self.cfg.image.clone(), exe.into()]);
        a.extend(spec.args.iter().cloned());
        let mut c = tokio::process::Command::new(&self.cfg.cli);
        c.args(a).env_clear().envs(envs);
        // The Docker CLI's own settings.
        for k in [
            "DOCKER_HOST",
            "DOCKER_CONFIG",
            "DOCKER_CONTEXT",
            "DOCKER_TLS_VERIFY",
            "DOCKER_CERT_PATH",
        ] {
            if let Ok(v) = std::env::var(k) {
                c.env(k, v);
            }
        }
        Ok((c, name))
    }

    fn stop(&self, name: &str) {
        // `docker run -i` ending doesn't always end the container: remove it explicitly.
        let _ = self
            .docker()
            .args(["rm", "-f", name])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }

    fn host_cgroup(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_checks() {
        assert!(network_is_safe("true", "false"));
        assert!(!network_is_safe("false", "false"));
        assert!(!network_is_safe("true", ""));
        assert!(!network_is_safe("true", "true"));
    }

    #[test]
    fn docker_paths_and_users() {
        let mut sb = SandboxCfg::default();
        sb.docker.host_data = Some(PathBuf::from("/srv/vmax"));
        sb.docker.user = Some("2000:3000".into());
        let d = Docker::new(sb, Path::new("/data"));
        assert_eq!(
            d.host_path(Path::new("/data/users/1/work")),
            "/srv/vmax/users/1/work"
        );
        assert_eq!(d.host_path(Path::new("/elsewhere/x")), "/elsewhere/x");
        assert_eq!(d.user(), (2000, 3000));
        assert!(d.container("u7").starts_with("vmax-") && d.container("u7").ends_with("-u7"));
    }
}
