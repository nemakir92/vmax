//! OS-level sandbox for shell commands.
//!
//! * Linux: bubblewrap (`bwrap`) — read-only root filesystem, writable workspace + caches,
//!   credential directories hidden, private /tmp, optional network namespace isolation.
//! * macOS: Seatbelt (`sandbox-exec`) with a generated profile of the same shape.
//! * Windows: an AppContainer inside a Job Object. `wrap` returns a command line that starts
//!   this same executable as a small helper (`vmax __sandbox-exec <spec>`), which sets up the
//!   container and runs the shell in it (see `sandbox_windows`).
//! * Elsewhere / unavailable: falls back to unsandboxed execution unless `sandbox.mode = required`.

use anyhow::{bail, Result};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::config::{expand_tilde, vmax_home, SandboxMode, SandboxSettings};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxKind {
    Bubblewrap,
    Seatbelt,
    AppContainer,
    None,
}

/// The argument that makes the `vmax` binary act as the Windows sandbox helper. A surface that
/// can run shell commands must hand control to [`helper_main`] when it sees it as the first
/// argument (the CLI does this before anything else).
pub const HELPER_ARG: &str = "__sandbox-exec";

static AVAILABLE: OnceLock<SandboxKind> = OnceLock::new();

fn which(bin: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|d| d.join(bin))
            .find(|p| p.is_file())
    })
}

/// Detect (once) which sandbox actually works on this machine. bwrap can be installed but
/// unusable (e.g. inside containers without user namespaces), so we probe it.
pub fn detect() -> SandboxKind {
    *AVAILABLE.get_or_init(|| {
        if cfg!(target_os = "macos") && Path::new("/usr/bin/sandbox-exec").exists() {
            return SandboxKind::Seatbelt;
        }
        // AppContainers exist on every supported Windows (10 and later); `self_test` catches a
        // machine where setting one up fails.
        if cfg!(windows) && std::env::current_exe().is_ok() {
            return SandboxKind::AppContainer;
        }
        if cfg!(target_os = "linux") {
            if let Some(b) = which("bwrap") {
                let ok = std::process::Command::new(b)
                    .args([
                        "--ro-bind",
                        "/",
                        "/",
                        "--dev",
                        "/dev",
                        "--proc",
                        "/proc",
                        "--unshare-net",
                        "true",
                    ])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if ok {
                    return SandboxKind::Bubblewrap;
                }
            }
        }
        SandboxKind::None
    })
}

const HIDDEN: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".config/gcloud",
    ".azure",
    ".kube",
    ".docker",
    ".config/gh",
    ".netrc",
    ".git-credentials",
    // Home folders of this tool's former names (Ved, Venus Code, Vector Code); they may still
    // hold API keys from before the rename.
    ".ved",
    ".venus",
    ".vector",
];

/// The real paths of everything the sandbox must hide (credential stores and V-max's home).
/// Symlinks are resolved: on WSL, `~/.aws` or `~/.ssh` often link to the Windows profile, and
/// bwrap cannot mount over a symlink. Dangling links have nothing to hide and are skipped.
pub fn hidden_targets(home: Option<&Path>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = vec![];
    let mut add = |p: PathBuf| {
        if let Ok(real) = std::fs::canonicalize(&p) {
            if !out.contains(&real) {
                out.push(real);
            }
        }
    };
    if let Some(h) = home {
        for hid in HIDDEN {
            add(h.join(hid));
        }
    }
    add(vmax_home());
    out
}

/// Build the argv that runs `command` under the sandbox.
pub fn shell_quote(a: &str) -> String {
    if !a.is_empty()
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./=:@+,".contains(&b))
    {
        a.to_string()
    } else {
        format!("'{}'", a.replace('\'', "'\\''"))
    }
}

/// The shell that runs commands: bash where there is one, else `sh`. On Windows it is
/// PowerShell (7 when installed, else the built-in Windows PowerShell). Git for Windows' bash
/// cannot run there: its MSYS runtime needs global named objects that an AppContainer may not
/// create. `VMAX_SHELL` picks another (`cmd.exe`, or a bash for unsandboxed use).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shell {
    Posix(PathBuf),
    PowerShell(PathBuf),
    Cmd(PathBuf),
}

/// Run before every PowerShell command:
/// * start in the process's working folder. PowerShell reads every folder above a location to
///   check it, and inside the sandbox it may not read `C:\Users`, so for a project under the
///   user profile it falls back to `C:\` and `Set-Location` fails. A PowerShell drive rooted at
///   the working folder (`Work:`) needs no access above it;
/// * no progress bars (Windows PowerShell writes them to a redirected stderr as CLIXML), no
///   colour codes in errors (PowerShell 7), UTF-8 output.
const PS_PRELUDE: &str = "try { Set-Location -LiteralPath ([Environment]::CurrentDirectory) -ErrorAction Stop } catch { $null = New-PSDrive -Name Work -PSProvider FileSystem -Root ([Environment]::CurrentDirectory) -Scope Global -ErrorAction Stop; Set-Location Work:\\; $Error.Clear() }; $ProgressPreference='SilentlyContinue'; if ($PSStyle) { $PSStyle.OutputRendering='PlainText' }; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8\n";
/// Run after: PowerShell exits 0 even when the last command failed, unless told otherwise.
const PS_EPILOGUE: &str =
    "\nif (-not $?) { if ($LASTEXITCODE) { exit $LASTEXITCODE } else { exit 1 } }";

impl Shell {
    pub fn detect() -> Shell {
        static SHELL: OnceLock<Shell> = OnceLock::new();
        SHELL.get_or_init(Shell::find).clone()
    }

    fn find() -> Shell {
        if !cfg!(windows) {
            return if Path::new("/bin/bash").exists() {
                Shell::Posix("/bin/bash".into())
            } else {
                Shell::Posix("/bin/sh".into())
            };
        }
        if let Some(b) = std::env::var_os("VMAX_SHELL").map(PathBuf::from) {
            let b = if b.is_file() {
                Some(b)
            } else {
                which(&b.to_string_lossy())
            };
            if let Some(b) = b {
                let name = b
                    .file_stem()
                    .map(|n| n.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                return match name.as_str() {
                    "cmd" => Shell::Cmd(b),
                    "pwsh" | "powershell" => Shell::PowerShell(b),
                    _ => Shell::Posix(b),
                };
            }
        }
        let sys = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        if let Some(p) = which("pwsh.exe") {
            return Shell::PowerShell(p);
        }
        let ps = sys
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if ps.is_file() {
            return Shell::PowerShell(ps);
        }
        Shell::Cmd(sys.join("System32").join("cmd.exe"))
    }

    pub fn path(&self) -> &Path {
        match self {
            Shell::Posix(p) | Shell::PowerShell(p) | Shell::Cmd(p) => p,
        }
    }

    pub fn is_posix(&self) -> bool {
        matches!(self, Shell::Posix(_))
    }

    /// The argv that runs `command`. For `cmd.exe` the command is one raw argument that
    /// [`command`] passes through unquoted, since cmd does not follow the usual quoting rules.
    pub fn argv(&self, command: &str) -> Vec<String> {
        let p = self.path().to_string_lossy().to_string();
        match self {
            Shell::Posix(_) => vec![p, "-c".into(), command.to_string()],
            Shell::PowerShell(_) => vec![
                p,
                "-NoLogo".into(),
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-ExecutionPolicy".into(),
                "Bypass".into(),
                "-Command".into(),
                format!("{PS_PRELUDE}{command}{PS_EPILOGUE}"),
            ],
            Shell::Cmd(_) => vec![p, format!("/D /S /C \"{command}\"")],
        }
    }

    /// A command line that runs `argv` as the shell's last act (used for language servers).
    pub fn exec_line(&self, argv: &[String]) -> String {
        match self {
            Shell::Posix(_) => format!(
                "exec {}",
                argv.iter()
                    .map(|a| shell_quote(a))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            Shell::PowerShell(_) => format!(
                "& {}",
                argv.iter()
                    .map(|a| format!("'{}'", a.replace('\'', "''")))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            Shell::Cmd(_) => argv
                .iter()
                .map(|a| windows_quote(a))
                .collect::<Vec<_>>()
                .join(" "),
        }
    }

    /// A short name for the system prompt.
    pub fn describe(&self) -> &'static str {
        match self {
            Shell::Posix(_) if cfg!(windows) => "bash (Windows)",
            Shell::Posix(_) => "bash",
            Shell::PowerShell(_) => {
                "PowerShell (Windows; write PowerShell, not bash: Get-ChildItem, Select-String, $env:NAME, `;` between commands)"
            }
            Shell::Cmd(_) => "cmd.exe (Windows; use cmd syntax, not bash)",
        }
    }
}

/// A process ready to start from an argv made by [`wrap`] or [`Shell::argv`]. Use this rather
/// than `Command::new(&argv[0]).args(..)`: on Windows, cmd's argument must not be re-quoted.
pub fn command(argv: &[String]) -> std::process::Command {
    let mut c = std::process::Command::new(&argv[0]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if matches!(Shell::detect(), Shell::Cmd(_))
            && argv.len() == 2
            && Path::new(&argv[0]) == Shell::detect().path()
        {
            c.raw_arg(&argv[1]);
            return c;
        }
    }
    c.args(&argv[1..]);
    c
}

/// Run a trivial command through the full sandbox once, to surface setup problems with a clear
/// message.
pub fn self_test(cwd: &Path, cfg: &SandboxSettings) -> std::result::Result<SandboxKind, String> {
    let (argv, kind) =
        wrap("exit 0", cwd, &[cwd.to_path_buf()], cfg, false).map_err(|e| e.to_string())?;
    if kind == SandboxKind::None {
        return Ok(kind);
    }
    let o = command(&argv)
        .current_dir(cwd)
        .output()
        .map_err(|e| e.to_string())?;
    if o.status.success() {
        Ok(kind)
    } else {
        Err(String::from_utf8_lossy(&o.stderr).trim().to_string())
    }
}

pub fn wrap(
    command: &str,
    cwd: &Path,
    roots: &[PathBuf],
    cfg: &SandboxSettings,
    force_off: bool,
) -> Result<(Vec<String>, SandboxKind)> {
    let shell = Shell::detect();
    let plain = shell.argv(command);
    if force_off || cfg.mode == SandboxMode::Off {
        return Ok((plain, SandboxKind::None));
    }
    let kind = detect();
    let home = dirs::home_dir();
    let writable: Vec<PathBuf> = roots
        .iter()
        .cloned()
        .chain(cfg.writable_paths.iter().map(|p| expand_tilde(p)))
        .filter(|p| p.exists())
        .collect();
    match kind {
        SandboxKind::Bubblewrap => {
            let mut a: Vec<String> = vec!["bwrap".into()];
            let mut push = |xs: &[&str]| a.extend(xs.iter().map(|s| s.to_string()));
            push(&[
                "--ro-bind",
                "/",
                "/",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--tmpfs",
                "/tmp",
            ]);
            push(&[
                "--unshare-pid",
                "--unshare-ipc",
                "--unshare-uts",
                "--die-with-parent",
                "--new-session",
            ]);
            if !cfg.network {
                push(&["--unshare-net"]);
            }
            for w in &writable {
                // Bind the real directory: bwrap can't mount onto a symlink.
                let real = std::fs::canonicalize(w).unwrap_or_else(|_| w.clone());
                let s = real.to_string_lossy().to_string();
                // The symlink itself lives in the read-only root and still points here.
                a.extend(["--bind".into(), s.clone(), s]);
            }
            for p in hidden_targets(home.as_deref()) {
                if p.is_dir() {
                    a.extend(["--tmpfs".into(), p.to_string_lossy().to_string()]);
                } else if p.is_file() {
                    a.extend([
                        "--ro-bind".into(),
                        "/dev/null".into(),
                        p.to_string_lossy().to_string(),
                    ]);
                }
            }
            a.extend([
                "--chdir".into(),
                cwd.to_string_lossy().to_string(),
                "--".into(),
            ]);
            a.extend(plain);
            Ok((a, kind))
        }
        SandboxKind::Seatbelt => {
            let q = |p: &Path| {
                format!(
                    "\"{}\"",
                    p.to_string_lossy()
                        .replace('\\', "\\\\")
                        .replace('"', "\\\"")
                )
            };
            let mut prof = String::from(
                "(version 1)\n(allow default)\n(deny file-write*)\n(allow file-write*\n",
            );
            for w in &writable {
                let real = std::fs::canonicalize(w).unwrap_or(w.clone());
                prof += &format!("  (subpath {})\n", q(&real));
            }
            prof += "  (subpath \"/private/tmp\") (subpath \"/private/var/folders\") (literal \"/dev/null\") (literal \"/dev/tty\") (regex #\"^/dev/fd/\"))\n";
            if let Some(h) = &home {
                prof += "(deny file-read* file-write*\n";
                for hid in HIDDEN {
                    prof += &format!("  (subpath {})\n", q(&h.join(hid)));
                }
                for real in hidden_targets(Some(h)) {
                    prof += &format!("  (subpath {})\n", q(&real));
                }
                prof += &format!("  (subpath {}))\n", q(&vmax_home()));
            }
            if !cfg.network {
                prof += "(deny network*)\n(allow network* (remote unix-socket))\n";
            }
            let mut a = vec!["/usr/bin/sandbox-exec".to_string(), "-p".into(), prof];
            a.extend(plain);
            Ok((a, kind))
        }
        SandboxKind::AppContainer => {
            if shell.is_posix() {
                bail!(
                    "{} cannot run inside the Windows sandbox (its MSYS runtime needs global \
                     objects an AppContainer may not create). Unset VMAX_SHELL to use PowerShell.",
                    shell.path().display()
                );
            }
            let spec =
                WinSpec::build(command, &shell, cwd, roots, &writable, cfg, home.as_deref())?;
            let exe = std::env::current_exe()?;
            Ok((
                vec![
                    exe.to_string_lossy().to_string(),
                    HELPER_ARG.into(),
                    spec.encode(),
                ],
                kind,
            ))
        }
        SandboxKind::None => {
            if cfg.mode == SandboxMode::Required {
                bail!("sandbox.mode is 'required' but no working OS sandbox was found (install bubblewrap on Linux)");
            }
            Ok((plain, kind))
        }
    }
}

/// What the Windows helper needs to run one command. Built here, where it can be unit-tested
/// on every OS, and carried to the helper as one base64 argument.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct WinSpec {
    /// AppContainer profile name: one per set of workspace roots, so a container granted access
    /// to one project cannot write to another.
    pub profile: String,
    /// The program to start and its full Windows command line (argv[0] included).
    pub program: PathBuf,
    pub command_line: String,
    pub cwd: PathBuf,
    /// The workspace roots: writable by this project's container only.
    pub workspace: Vec<PathBuf>,
    /// Caches: writable by every V-max container.
    pub writable: Vec<PathBuf>,
    pub readable: Vec<PathBuf>,
    /// Paths the container must not reach even if they sit inside a granted folder.
    pub hidden: Vec<PathBuf>,
    pub network: bool,
}

impl WinSpec {
    pub fn build(
        command: &str,
        shell: &Shell,
        cwd: &Path,
        roots: &[PathBuf],
        writable: &[PathBuf],
        cfg: &SandboxSettings,
        home: Option<&Path>,
    ) -> Result<WinSpec> {
        use sha2::{Digest, Sha256};
        let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let mut keys: Vec<String> = roots
            .iter()
            .map(|r| canon(r).to_string_lossy().to_lowercase())
            .collect();
        keys.sort();
        keys.dedup();
        let digest = Sha256::digest(keys.join("\n").as_bytes());
        let profile = format!(
            "vmax.sandbox.{}",
            digest[..8]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let hidden = hidden_targets(home);
        let home_real = home.map(canon);
        let is_hidden_or_holds_hidden = |p: &Path| {
            home_real.as_deref().is_some_and(|h| h == p)
                || hidden.iter().any(|h| h.starts_with(p) || p.starts_with(h))
        };
        let workspace: Vec<PathBuf> = roots
            .iter()
            .filter(|p| p.exists())
            .map(|p| canon(p))
            .collect();
        // Access granted to a folder reaches everything inside it, and Windows does not let a
        // deny entry take it back from an AppContainer. So a folder that holds a credential
        // folder (or is the home folder) can never be granted.
        if let Some(w) = workspace.iter().find(|w| is_hidden_or_holds_hidden(w)) {
            bail!(
                "the Windows sandbox cannot run commands in {}: it is (or contains) your home \
                 folder, a credential folder such as .ssh, or V-max's own folder. Open a \
                 project folder instead.",
                w.display()
            );
        }
        let writable: Vec<PathBuf> = writable
            .iter()
            .map(|p| canon(p))
            .filter(|p| !workspace.iter().any(|w| p.starts_with(w)))
            .filter(|p| !is_hidden_or_holds_hidden(p))
            .collect();
        // Executables on PATH must be readable to run. Folders that hold (or are) a credential
        // folder or the home folder itself are never granted wholesale.
        let mut readable: Vec<PathBuf> = cfg
            .readable_paths
            .iter()
            .map(|p| expand_tilde(p))
            .chain(
                std::env::var_os("PATH")
                    .map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
                    .unwrap_or_default(),
            )
            .filter(|p| p.exists())
            .map(|p| canon(&p))
            .filter(|p| !is_hidden_or_holds_hidden(p))
            .filter(|p| !writable.iter().chain(&workspace).any(|w| p.starts_with(w)))
            .collect();
        readable.sort();
        readable.dedup();
        let argv = shell.argv(command);
        let command_line = match shell {
            // cmd's argument is passed through as written (see `command`).
            Shell::Cmd(_) => format!("{} {}", windows_quote(&argv[0]), argv[1]),
            _ => argv
                .iter()
                .map(|a| windows_quote(a))
                .collect::<Vec<_>>()
                .join(" "),
        };
        let program = shell.path().to_path_buf();
        Ok(WinSpec {
            profile,
            program,
            command_line,
            // The full, resolved path: a short 8.3 name (C:\Users\RUNNER~1\…) makes programs such
            // as PowerShell list the parent folders to expand it, which the container may not.
            cwd: canon(cwd),
            workspace,
            writable,
            readable,
            hidden,
            network: cfg.network,
        })
    }

    pub fn encode(&self) -> String {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(self).expect("spec serialises"))
    }

    pub fn decode(s: &str) -> Result<WinSpec> {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s)?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

/// Quote one argument for a Windows command line, following the rules the Microsoft C runtime
/// (and so most programs, Git's bash included) use to split it again.
pub fn windows_quote(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '\n', '\x0b', '"']) {
        return a.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in a.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// Entry point of the Windows sandbox helper: `args` are the arguments after [`HELPER_ARG`].
/// Returns the process exit code. On other systems there is nothing to run.
pub fn helper_main(args: &[String]) -> i32 {
    let spec = match args.first().map(|a| WinSpec::decode(a)) {
        Some(Ok(s)) => s,
        Some(Err(e)) => {
            eprintln!("vmax sandbox: bad spec: {e}");
            return 125;
        }
        None => {
            eprintln!("vmax sandbox: missing spec");
            return 125;
        }
    };
    #[cfg(windows)]
    {
        match super::sandbox_windows::run(&spec) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("vmax sandbox: {e:#}");
                125
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = spec;
        eprintln!("vmax sandbox: the AppContainer sandbox exists only on Windows");
        125
    }
}

#[cfg(test)]
mod spec_tests {
    use super::*;

    #[test]
    fn windows_quoting_round_trips_msvc_rules() {
        assert_eq!(windows_quote("plain"), "plain");
        assert_eq!(windows_quote(""), "\"\"");
        assert_eq!(windows_quote("a b"), "\"a b\"");
        assert_eq!(windows_quote(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(
            windows_quote(r"C:\Program Files\"),
            r#""C:\Program Files\\""#
        );
        assert_eq!(windows_quote(r#"a\"b"#), r#""a\\\"b""#);
    }

    #[test]
    fn spec_round_trips_and_profile_is_per_workspace() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a");
        let b = d.path().join("b");
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let cfg = SandboxSettings::default();
        let sh = Shell::Posix("bash".into());
        let sa = WinSpec::build(
            "echo hi",
            &sh,
            &a,
            std::slice::from_ref(&a),
            std::slice::from_ref(&a),
            &cfg,
            None,
        )
        .unwrap();
        let sb = WinSpec::build(
            "echo hi",
            &sh,
            &b,
            std::slice::from_ref(&b),
            std::slice::from_ref(&b),
            &cfg,
            None,
        )
        .unwrap();
        assert_ne!(sa.profile, sb.profile);
        assert!(sa.profile.len() <= 64);
        assert_eq!(WinSpec::decode(&sa.encode()).unwrap(), sa);
        assert_eq!(sa.command_line, r#"bash -c "echo hi""#);
        assert!(!sa.network);
    }

    #[test]
    fn powershell_reports_failure_and_quotes_its_command() {
        let d = tempfile::tempdir().unwrap();
        let cfg = SandboxSettings::default();
        let sh = Shell::PowerShell(r"C:\Program Files\PowerShell\7\pwsh.exe".into());
        let argv = sh.argv("git status");
        assert_eq!(argv[argv.len() - 2], "-Command");
        let script = argv.last().unwrap();
        assert!(script.contains("\ngit status\n"), "{script}");
        assert!(script.contains("exit $LASTEXITCODE"), "{script}");
        let s = WinSpec::build(r#"echo "a b""#, &sh, d.path(), &[], &[], &cfg, None).unwrap();
        assert!(
            s.command_line
                .starts_with(r#""C:\Program Files\PowerShell\7\pwsh.exe" -NoLogo"#),
            "{}",
            s.command_line
        );
        assert!(
            s.command_line.contains(r#"echo \"a b\""#),
            "{}",
            s.command_line
        );
        assert_eq!(
            sh.exec_line(&["C:\\x y\\ls.exe".into(), "it's".into()]),
            r"& 'C:\x y\ls.exe' 'it''s'"
        );
    }

    #[test]
    fn cmd_command_line_is_not_escaped() {
        let d = tempfile::tempdir().unwrap();
        let cfg = SandboxSettings::default();
        let sh = Shell::Cmd(r"C:\Windows\System32\cmd.exe".into());
        let s = WinSpec::build(r#"echo "x" & dir"#, &sh, d.path(), &[], &[], &cfg, None).unwrap();
        assert_eq!(
            s.command_line,
            r#"C:\Windows\System32\cmd.exe /D /S /C "echo "x" & dir""#
        );
    }

    #[test]
    fn a_workspace_holding_credentials_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path().join("home");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        let sh = Shell::Posix("bash".into());
        let cfg = SandboxSettings::default();
        for ws in [home.clone(), home.join(".ssh")] {
            let e = WinSpec::build(
                "x",
                &sh,
                &ws,
                std::slice::from_ref(&ws),
                &[],
                &cfg,
                Some(&home),
            )
            .unwrap_err();
            assert!(e.to_string().contains("Open a project folder"), "{e}");
        }
        // A cache that holds a credential folder is dropped rather than granted.
        let ws = d.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let s = WinSpec::build(
            "x",
            &sh,
            &ws,
            std::slice::from_ref(&ws),
            std::slice::from_ref(&home),
            &cfg,
            Some(&home),
        )
        .unwrap();
        assert!(s.writable.is_empty());
    }

    #[test]
    fn credential_folders_and_home_are_never_granted_readable() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path().join("home");
        let ssh = home.join(".ssh");
        let tools = home.join("tools");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::create_dir_all(&tools).unwrap();
        let ws = d.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let cfg = SandboxSettings {
            readable_paths: vec![
                home.to_string_lossy().into(),
                ssh.to_string_lossy().into(),
                tools.to_string_lossy().into(),
            ],
            ..Default::default()
        };
        let s = WinSpec::build(
            "x",
            &Shell::Posix("bash".into()),
            &ws,
            std::slice::from_ref(&ws),
            std::slice::from_ref(&ws),
            &cfg,
            Some(&home),
        )
        .unwrap();
        let ssh = std::fs::canonicalize(&ssh).unwrap();
        let home = std::fs::canonicalize(&home).unwrap();
        assert!(s.hidden.contains(&ssh));
        assert!(!s.readable.contains(&ssh));
        assert!(!s.readable.contains(&home));
        assert!(s.readable.contains(&std::fs::canonicalize(&tools).unwrap()));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn symlinked_credential_dirs_are_hidden_at_their_target() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("winprofile/.aws");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("credentials"), "secret").unwrap();
        let home = d.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        std::os::unix::fs::symlink(&real, home.join(".aws")).unwrap();
        std::os::unix::fs::symlink("/nonexistent/x", home.join(".ssh")).unwrap();
        let t = hidden_targets(Some(&home));
        assert!(t.contains(&std::fs::canonicalize(&real).unwrap()));
        assert!(!t.iter().any(|p| p.ends_with(".ssh")));
    }
}
