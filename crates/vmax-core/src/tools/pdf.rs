//! PDF reading for the Read tool and `@file.pdf` mentions: text per page with a pure-Rust parser
//! (works with every model and provider), and pages without a text layer (scans) rendered to
//! images with `pdftoppm` when it is installed, inside the sandbox, so the model can see them.

use anyhow::{anyhow, bail, Result};
use base64::Engine;
use std::path::Path;
use std::time::Duration;

use super::{ToolCtx, ToolOutput};
use crate::types::ImageData;

/// Most pages one Read returns; more take the `pages` parameter.
pub const MAX_PAGES: usize = 20;
/// Total text one Read returns.
const MAX_CHARS: usize = 100_000;
/// Scanned pages rendered as images per Read.
const MAX_RENDERED: usize = 4;
const MAX_BYTES: usize = 64 * 1024 * 1024;

pub fn is_pdf(path: &Path, bytes: &[u8]) -> bool {
    bytes.starts_with(b"%PDF-")
        || path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("pdf"))
}

/// Text of every page. Malformed PDFs can make the parser panic: that becomes an error.
pub fn extract_sync(bytes: &[u8]) -> Result<Vec<String>> {
    match std::panic::catch_unwind(|| pdf_extract::extract_text_from_mem_by_pages(bytes)) {
        Ok(Ok(pages)) => Ok(pages),
        Ok(Err(e)) => Err(anyhow!("can't read this PDF: {e}")),
        Err(_) => Err(anyhow!("can't read this PDF (malformed or unsupported)")),
    }
}

async fn extract(bytes: Vec<u8>) -> Result<Vec<String>> {
    let job = tokio::task::spawn_blocking(move || extract_sync(&bytes));
    match tokio::time::timeout(Duration::from_secs(60), job).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => bail!("can't read this PDF (the parser crashed)"),
        Err(_) => bail!("reading this PDF took longer than 60 seconds"),
    }
}

/// "3", "1-5", "2,4,7-9" → 1-based page numbers within `total`.
pub fn parse_pages(spec: &str, total: usize) -> Result<Vec<usize>> {
    let mut out = vec![];
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (a, b) = match part.split_once('-') {
            Some((a, b)) => (a.trim(), b.trim()),
            None => (part, part),
        };
        let a: usize = a
            .parse()
            .map_err(|_| anyhow!("bad page range '{part}' (use e.g. 3, 1-5 or 2,4,7-9)"))?;
        let b: usize = if b.is_empty() {
            total
        } else {
            b.parse()
                .map_err(|_| anyhow!("bad page range '{part}' (use e.g. 3, 1-5 or 2,4,7-9)"))?
        };
        if a == 0 || a > b {
            bail!("bad page range '{part}'");
        }
        if a > total {
            bail!("page {a} is past the end (the PDF has {total} pages)");
        }
        for p in a..=b.min(total) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    if out.is_empty() {
        bail!("no pages selected");
    }
    if out.len() > MAX_PAGES {
        bail!(
            "that is {} pages; read at most {MAX_PAGES} at a time",
            out.len()
        );
    }
    Ok(out)
}

/// A page with (almost) no extractable text is probably a scan or a picture.
fn looks_scanned(text: &str) -> bool {
    text.chars().filter(|c| c.is_alphanumeric()).count() < 8
}

fn pdftoppm_available() -> bool {
    let exe = if cfg!(windows) {
        "pdftoppm.exe"
    } else {
        "pdftoppm"
    };
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(exe).is_file()))
}

/// Render one page to PNG with pdftoppm, sandboxed like a shell command (PDF parsers are a
/// classic attack surface): into a private temporary folder, then streamed back on stdout.
async fn render_page(path: &Path, page: usize, ctx: &ToolCtx) -> Option<Vec<u8>> {
    use crate::security::sandbox;
    if !sandbox::Shell::detect().is_posix() {
        return None;
    }
    let q = sandbox::shell_quote;
    let cmd = format!(
        "d=$(mktemp -d) && pdftoppm -png -r 110 -f {page} -l {page} -singlefile {} \"$d/p\" && cat \"$d/p.png\"; s=$?; rm -rf \"$d\"; exit $s",
        q(&path.display().to_string())
    );
    let (argv, _) = sandbox::wrap(
        &cmd,
        &ctx.cwd,
        &ctx.perms.paths.roots,
        &ctx.settings.sandbox,
        ctx.no_sandbox,
    )
    .ok()?;
    let mut c = tokio::process::Command::from(sandbox::command(&argv));
    c.current_dir(&ctx.cwd)
        .env_clear()
        .envs(crate::security::secrets::scrubbed_env(&[]))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(30), c.output())
        .await
        .ok()?
        .ok()?;
    (out.status.success()
        && out.stdout.starts_with(b"\x89PNG")
        && out.stdout.len() < 5 * 1024 * 1024)
        .then_some(out.stdout)
}

pub async fn read(path: &Path, bytes: Vec<u8>, pages: Option<&str>, ctx: &ToolCtx) -> ToolOutput {
    if bytes.len() > MAX_BYTES {
        return ToolOutput::err(format!(
            "{} is larger than {} MB",
            path.display(),
            MAX_BYTES / 1024 / 1024
        ));
    }
    let texts = match extract(bytes).await {
        Ok(t) => t,
        Err(e) => return ToolOutput::err(format!("{}: {e}", path.display())),
    };
    let total = texts.len();
    if total == 0 {
        return ToolOutput::err(format!("{} has no pages", path.display()));
    }
    let (selected, note) = match pages {
        Some(spec) => match parse_pages(spec, total) {
            Ok(p) => (p, String::new()),
            Err(e) => return ToolOutput::err(e.to_string()),
        },
        None if total <= MAX_PAGES => ((1..=total).collect(), String::new()),
        None => (
            (1..=MAX_PAGES).collect(),
            format!(
                " (showing pages 1-{MAX_PAGES}; read more with pages, e.g. \"{}-{}\")",
                MAX_PAGES + 1,
                (2 * MAX_PAGES).min(total)
            ),
        ),
    };
    ctx.mark_read(&path.to_path_buf());
    let mut out = format!(
        "PDF {}: {total} page{}{note}\n",
        path.display(),
        if total == 1 { "" } else { "s" }
    );
    let per_page = (MAX_CHARS / selected.len()).max(2_000);
    let mut images = vec![];
    let mut scanned = vec![];
    let can_render = pdftoppm_available();
    for p in &selected {
        let t = texts[p - 1].trim();
        out.push_str(&format!("\n--- page {p} ---\n"));
        if looks_scanned(t) {
            scanned.push(*p);
            if !t.is_empty() {
                out.push_str(t);
                out.push('\n');
            }
            if can_render && images.len() < MAX_RENDERED {
                if let Some(png) = render_page(path, *p, ctx).await {
                    images.push(ImageData {
                        media_type: "image/png".into(),
                        data: base64::engine::general_purpose::STANDARD.encode(png),
                    });
                    out.push_str("(no text layer; the page is attached as an image)\n");
                    continue;
                }
            }
            out.push_str("(no text layer: probably a scan or a picture)\n");
            continue;
        }
        if t.len() > per_page {
            out.push_str(&t[..t.floor_char_boundary(per_page)]);
            out.push_str("\n… (page truncated)\n");
        } else {
            out.push_str(t);
            out.push('\n');
        }
    }
    if !scanned.is_empty() && images.is_empty() && !can_render {
        out.push_str("\nSome pages have no text layer. Install poppler-utils (pdftoppm) to see them as images.\n");
    }
    ToolOutput {
        content: out,
        is_error: false,
        images,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_ranges() {
        assert_eq!(parse_pages("3", 10).unwrap(), vec![3]);
        assert_eq!(parse_pages("1-3, 2, 9-", 10).unwrap(), vec![1, 2, 3, 9, 10]);
        assert_eq!(parse_pages("8-20", 10).unwrap(), vec![8, 9, 10]);
        assert!(parse_pages("0", 10).is_err());
        assert!(parse_pages("11", 10).is_err());
        assert!(parse_pages("5-2", 10).is_err());
        assert!(parse_pages("x", 10).is_err());
        assert!(parse_pages("1-30", 40).is_err());
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        assert!(extract_sync(b"%PDF-1.7 this is not really a pdf").is_err());
        assert!(extract_sync(b"").is_err());
    }
}
