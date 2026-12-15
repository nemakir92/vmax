//! File tools: Read, Write, Edit, Glob, Grep.

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use globset::Glob;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

use super::{s, truncate_middle, Tool, ToolCtx, ToolOutput};
use crate::security::permissions::{Subject, ToolKind};
use crate::types::ImageData;

fn path_subject(input: &Value, key: &str, ctx: &ToolCtx) -> Subject {
    match s(input, key) {
        Some(p) => Subject::Path(ctx.resolve(p)),
        None => Subject::Path(ctx.cwd.clone()),
    }
}

fn image_mime(p: &Path) -> Option<&'static str> {
    match p.extension()?.to_str()?.to_lowercase().as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        _ => None,
    }
}

pub struct ReadTool;

#[async_trait]
impl Tool for ReadTool {
    fn name(&self) -> String {
        "Read".into()
    }
    fn description(&self) -> String {
        "Read a file. Returns numbered lines (`  N\\tline`). Use offset/limit for large files. Images (png/jpg/gif/webp) are returned visually. PDFs return their text page by page (`pages` picks pages, e.g. \"1-5\"; at most 20 at a time), with scanned pages shown as images. Always read a file before editing it.".into()
    }
    fn schema(&self) -> Value {
        json!({"type":"object","properties":{
            "file_path":{"type":"string","description":"Absolute or project-relative path"},
            "offset":{"type":"integer","description":"1-based line to start from"},
            "limit":{"type":"integer","description":"Max lines (default 2000)"},
            "pages":{"type":"string","description":"PDF only: pages to read, e.g. \"3\", \"1-5\" or \"2,4,7-9\""}},
            "required":["file_path"]})
    }
    fn kind(&self) -> ToolKind {
        ToolKind::ReadOnly
    }
    fn subject(&self, input: &Value, ctx: &ToolCtx) -> Subject {
        path_subject(input, "file_path", ctx)
    }
    fn summarize(&self, input: &Value) -> String {
        s(input, "file_path").unwrap_or("").into()
    }
    async fn call(&self, input: Value, ctx: &ToolCtx) -> ToolOutput {
        let Some(p) = s(&input, "file_path") else {
            return ToolOutput::err("file_path is required");
        };
        let path = ctx.resolve(p);
        if path.is_dir() {
            return ToolOutput::err(format!(
                "{} is a directory; use Glob or `ls`",
                path.display()
            ));
        }
        let bytes = match tokio::fs::read(&path).await {
            Ok(b) => b,
            Err(e) => return ToolOutput::err(format!("cannot read {}: {e}", path.display())),
        };
        if let Some(mime) = image_mime(&path) {
            if bytes.len() > 5 * 1024 * 1024 {
                return ToolOutput::err("image larger than 5MB");
            }
            ctx.mark_read(&path);
            return ToolOutput {
                content: format!("Image {} ({} bytes)", path.display(), bytes.len()),
                is_error: false,
                images: vec![ImageData {
                    media_type: mime.into(),
                    data: B64.encode(&bytes),
                }],
            };
        }
        if super::pdf::is_pdf(&path, &bytes) {
            return super::pdf::read(&path, bytes, s(&input, "pages"), ctx).await;
        }
        if bytes.iter().take(8000).any(|b| *b == 0) {
            return ToolOutput::err(format!("{} looks like a binary file", path.display()));
        }
        let text = String::from_utf8_lossy(&bytes);
        let offset = input
            .get("offset")
            .and_then(|v| v.as_u64())
            .unwrap_or(1)
            .max(1) as usize;
        let limit = input.get("limit").and_then(|v| v.as_u64()).unwrap_or(2000) as usize;
        let total = text.lines().count();
        let mut out = String::new();
        for (i, line) in text.lines().enumerate().skip(offset - 1).take(limit) {
            let l = if line.len() > 2000 {
                format!("{}…", &line[..line.floor_char_boundary(2000)])
            } else {
                line.to_string()
            };
            out.push_str(&format!("{:>6}\t{}\n", i + 1, l));
        }
        if total == 0 {
            out = "(empty file)".into();
        } else if offset - 1 + limit < total {
            out.push_str(&format!(
                "\n[showing lines {}-{} of {total}; use offset to read more]",
                offset,
                offset - 1 + limit
            ));
        }
        ctx.mark_read(&path);
        ToolOutput::ok(out)
    }
}

/// Guard against clobbering: existing files must be read first and unchanged since.
pub(crate) fn check_fresh(ctx: &ToolCtx, path: &PathBuf) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    let reads = ctx.read_files.lock().unwrap();
    match reads.get(path) {
        None => Err(format!(
            "{} exists but has not been read in this session. Read it first.",
            path.display()
        )),
        Some(t) => {
            let now = std::fs::metadata(path).and_then(|m| m.modified()).ok();
            if t.is_some() && now.is_some() && now != *t {
                Err(format!(
                    "{} changed on disk since you read it. Read it again before editing.",
                    path.display()
                ))
            } else {
                Ok(())
            }
        }
    }
}

fn diff_preview(old: &str, new: &str) -> String {
    let d = similar::TextDiff::from_lines(old, new);
    let u = d.unified_diff().context_radius(2).to_string();
    truncate_middle(&u, 4000)
}

pub struct WriteTool;

#[async_trait]
impl Tool for WriteTool {
    fn name(&self) -> String {
        "Write".into()
    }
    fn description(&self) -> String {
        "Create or overwrite a file with the given content. Prefer Edit for changes to existing files. Existing files must be Read first.".into()
    }
    fn schema(&self) -> Value {
        json!({"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]})
    }
    fn kind(&self) -> ToolKind {
        ToolKind::Edit
    }
    fn subject(&self, input: &Value, ctx: &ToolCtx) -> Subject {
        path_subject(input, "file_path", ctx)
    }
    fn proposed(&self, input: &Value, ctx: &ToolCtx) -> Vec<super::ProposedFile> {
        let (Some(p), Some(content)) = (s(input, "file_path"), s(input, "content")) else {
            return vec![];
        };
        let path = ctx.resolve(p);
        vec![super::ProposedFile {
            original: std::fs::read_to_string(&path).ok(),
            proposed: Some(content.to_string()),
            path,
        }]
    }
    fn preview(&self, input: &Value, ctx: &ToolCtx) -> Option<String> {
        let path = ctx.resolve(s(input, "file_path")?);
        let content = s(input, "content")?;
        Some(match std::fs::read_to_string(&path) {
            Ok(old) => diff_preview(&old, content),
            Err(_) => diff_preview("", content),
        })
    }
    fn summarize(&self, input: &Value) -> String {
        format!(
            "{} ({} lines)",
            s(input, "file_path").unwrap_or(""),
            s(input, "content").map(|c| c.lines().count()).unwrap_or(0)
        )
    }
    async fn call(&self, input: Value, ctx: &ToolCtx) -> ToolOutput {
        let (Some(p), Some(content)) = (s(&input, "file_path"), s(&input, "content")) else {
            return ToolOutput::err("file_path and content are required");
        };
        let path = ctx.resolve(p);
        if let Err(e) = check_fresh(ctx, &path) {
            return ToolOutput::err(e);
        }
        let old = std::fs::read_to_string(&path).ok();
        ctx.checkpoints.record(&path);
        if let Some(d) = path.parent() {
            if let Err(e) = tokio::fs::create_dir_all(d).await {
                return ToolOutput::err(e.to_string());
            }
        }
        if let Err(e) = tokio::fs::write(&path, content).await {
            return ToolOutput::err(format!("write failed: {e}"));
        }
        ctx.mark_read(&path);
        match old {
            Some(o) => ToolOutput::ok(format!(
                "Updated {}\n{}",
                path.display(),
                diff_preview(&o, content)
            )),
            None => ToolOutput::ok(format!(
                "Created {} ({} lines)",
                path.display(),
                content.lines().count()
            )),
        }
    }
}

pub struct EditTool;

#[async_trait]
impl Tool for EditTool {
    fn name(&self) -> String {
        "Edit".into()
    }
    fn description(&self) -> String {
        "Replace an exact string in a file. old_string must match exactly once (including whitespace/indentation) unless replace_all is true. Read the file first. For several changes, call Edit several times.".into()
    }
    fn schema(&self) -> Value {
        json!({"type":"object","properties":{
            "file_path":{"type":"string"},"old_string":{"type":"string"},"new_string":{"type":"string"},
            "replace_all":{"type":"boolean","default":false}},"required":["file_path","old_string","new_string"]})
    }
    fn kind(&self) -> ToolKind {
        ToolKind::Edit
    }
    fn subject(&self, input: &Value, ctx: &ToolCtx) -> Subject {
        path_subject(input, "file_path", ctx)
    }
    fn proposed(&self, input: &Value, ctx: &ToolCtx) -> Vec<super::ProposedFile> {
        let Some(path) = s(input, "file_path").map(|p| ctx.resolve(p)) else {
            return vec![];
        };
        let (Some(old_s), Some(new_s)) = (s(input, "old_string"), s(input, "new_string")) else {
            return vec![];
        };
        let Ok(text) = std::fs::read_to_string(&path) else {
            return vec![];
        };
        if old_s.is_empty() || !text.contains(old_s) {
            return vec![];
        }
        let all = input
            .get("replace_all")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let new_text = if all {
            text.replace(old_s, new_s)
        } else {
            text.replacen(old_s, new_s, 1)
        };
        vec![super::ProposedFile {
            path,
            original: Some(text),
            proposed: Some(new_text),
        }]
    }
    fn preview(&self, input: &Value, ctx: &ToolCtx) -> Option<String> {
        let path = ctx.resolve(s(input, "file_path")?);
        let (old_s, new_s) = (s(input, "old_string")?, s(input, "new_string")?);
        let all = input
            .get("replace_all")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let text = std::fs::read_to_string(&path).ok()?;
        if old_s.is_empty() || !text.contains(old_s) {
            return None;
        }
        let new_text = if all {
            text.replace(old_s, new_s)
        } else {
            text.replacen(old_s, new_s, 1)
        };
        Some(diff_preview(&text, &new_text))
    }
    fn summarize(&self, input: &Value) -> String {
        s(input, "file_path").unwrap_or("").into()
    }
    async fn call(&self, input: Value, ctx: &ToolCtx) -> ToolOutput {
        let (Some(p), Some(old_s), Some(new_s)) = (
            s(&input, "file_path"),
            s(&input, "old_string"),
            s(&input, "new_string"),
        ) else {
            return ToolOutput::err("file_path, old_string and new_string are required");
        };
        let all = input
            .get("replace_all")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let path = ctx.resolve(p);
        if !path.exists() {
            return ToolOutput::err(format!(
                "{} does not exist (use Write to create it)",
                path.display()
            ));
        }
        if let Err(e) = check_fresh(ctx, &path) {
            return ToolOutput::err(e);
        }
        if old_s == new_s {
            return ToolOutput::err("old_string and new_string are identical");
        }
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => return ToolOutput::err(e.to_string()),
        };
        let n = text.matches(old_s).count();
        if n == 0 {
            let hint = if text.contains(old_s.trim()) {
                " (it matches after trimming — check whitespace/indentation)"
            } else {
                ""
            };
            return ToolOutput::err(format!(
                "old_string not found in {}{hint}. Re-read the file and copy the text exactly.",
                path.display()
            ));
        }
        if n > 1 && !all {
            return ToolOutput::err(format!("old_string occurs {n} times; add surrounding context to make it unique, or set replace_all"));
        }
        let new_text = if all {
            text.replace(old_s, new_s)
        } else {
            text.replacen(old_s, new_s, 1)
        };
        ctx.checkpoints.record(&path);
        if let Err(e) = tokio::fs::write(&path, &new_text).await {
            return ToolOutput::err(e.to_string());
        }
        ctx.mark_read(&path);
        ToolOutput::ok(format!(
            "Edited {} ({} replacement{})\n{}",
            path.display(),
            if all { n } else { 1 },
            if n > 1 && all { "s" } else { "" },
            diff_preview(&text, &new_text)
        ))
    }
}

pub struct GlobTool;

#[async_trait]
impl Tool for GlobTool {
    fn name(&self) -> String {
        "Glob".into()
    }
    fn description(&self) -> String {
        "Find files by glob pattern (e.g. `src/**/*.rs`), respecting .gitignore. Results sorted by most recently modified.".into()
    }
    fn schema(&self) -> Value {
        json!({"type":"object","properties":{"pattern":{"type":"string"},"path":{"type":"string","description":"Directory to search (default: project root)"}},"required":["pattern"]})
    }
    fn kind(&self) -> ToolKind {
        ToolKind::ReadOnly
    }
    fn subject(&self, input: &Value, ctx: &ToolCtx) -> Subject {
        path_subject(input, "path", ctx)
    }
    fn summarize(&self, input: &Value) -> String {
        s(input, "pattern").unwrap_or("").into()
    }
    async fn call(&self, input: Value, ctx: &ToolCtx) -> ToolOutput {
        let Some(pat) = s(&input, "pattern") else {
            return ToolOutput::err("pattern is required");
        };
        let base = s(&input, "path")
            .map(|p| ctx.resolve(p))
            .unwrap_or_else(|| ctx.cwd.clone());
        let matcher = match Glob::new(pat) {
            Ok(g) => g.compile_matcher(),
            Err(e) => return ToolOutput::err(format!("bad glob: {e}")),
        };
        let base2 = base.clone();
        let res = tokio::task::spawn_blocking(move || {
            let mut hits = vec![];
            for e in ignore::WalkBuilder::new(&base2)
                .hidden(false)
                .filter_entry(|e| e.file_name() != ".git")
                .build()
                .flatten()
            {
                if !e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    continue;
                }
                let rel = e.path().strip_prefix(&base2).unwrap_or(e.path());
                if matcher.is_match(rel) || matcher.is_match(e.path()) {
                    let m = e.metadata().ok().and_then(|m| m.modified().ok());
                    hits.push((m, e.path().to_path_buf()));
                }
                if hits.len() > 5000 {
                    break;
                }
            }
            hits.sort_by_key(|x| std::cmp::Reverse(x.0));
            hits
        })
        .await
        .unwrap_or_default();
        if res.is_empty() {
            return ToolOutput::ok("No files found");
        }
        let n = res.len();
        let mut out: Vec<String> = res
            .into_iter()
            .take(300)
            .map(|(_, p)| p.display().to_string())
            .collect();
        if n > 300 {
            out.push(format!("[{} more results; narrow the pattern]", n - 300));
        }
        ToolOutput::ok(out.join("\n"))
    }
}

pub struct GrepTool;

#[async_trait]
impl Tool for GrepTool {
    fn name(&self) -> String {
        "Grep".into()
    }
    fn description(&self) -> String {
        "Search file contents with a regex (ripgrep syntax), respecting .gitignore. output_mode: files_with_matches (default), content (with line numbers), count.".into()
    }
    fn schema(&self) -> Value {
        json!({"type":"object","properties":{
            "pattern":{"type":"string"},"path":{"type":"string"},
            "glob":{"type":"string","description":"Filter files, e.g. *.rs"},
            "output_mode":{"type":"string","enum":["files_with_matches","content","count"]},
            "case_insensitive":{"type":"boolean"},"context":{"type":"integer"}},"required":["pattern"]})
    }
    fn kind(&self) -> ToolKind {
        ToolKind::ReadOnly
    }
    fn subject(&self, input: &Value, ctx: &ToolCtx) -> Subject {
        path_subject(input, "path", ctx)
    }
    fn summarize(&self, input: &Value) -> String {
        s(input, "pattern").unwrap_or("").into()
    }
    async fn call(&self, input: Value, ctx: &ToolCtx) -> ToolOutput {
        let Some(pat) = s(&input, "pattern") else {
            return ToolOutput::err("pattern is required");
        };
        let base = s(&input, "path")
            .map(|p| ctx.resolve(p))
            .unwrap_or_else(|| ctx.cwd.clone());
        let mode = s(&input, "output_mode").unwrap_or("files_with_matches");
        let mut cmd = tokio::process::Command::new("rg");
        cmd.arg("--no-config")
            .arg("--hidden")
            .arg("--glob")
            .arg("!.git")
            .arg("--max-columns")
            .arg("400");
        match mode {
            "content" => {
                cmd.arg("-n");
                if let Some(c) = input.get("context").and_then(|v| v.as_u64()) {
                    cmd.arg("-C").arg(c.to_string());
                }
            }
            "count" => {
                cmd.arg("-c");
            }
            _ => {
                cmd.arg("-l");
            }
        }
        if input
            .get("case_insensitive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            cmd.arg("-i");
        }
        if let Some(g) = s(&input, "glob") {
            cmd.arg("--glob").arg(g);
        }
        cmd.arg("--").arg(pat).arg(&base).kill_on_drop(true);
        match cmd.output().await {
            Ok(o) => {
                let out = String::from_utf8_lossy(&o.stdout).to_string();
                if o.status.code() == Some(1) || out.trim().is_empty() {
                    return ToolOutput::ok("No matches");
                }
                if !o.status.success() {
                    return ToolOutput::err(String::from_utf8_lossy(&o.stderr).to_string());
                }
                ToolOutput::ok(truncate_middle(&out, 30_000))
            }
            Err(_) => {
                grep_fallback(
                    pat,
                    &base,
                    mode,
                    input
                        .get("case_insensitive")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                )
                .await
            }
        }
    }
}

/// Pure-Rust fallback when ripgrep is not installed.
async fn grep_fallback(pat: &str, base: &Path, mode: &str, ci: bool) -> ToolOutput {
    let re = match regex::RegexBuilder::new(pat).case_insensitive(ci).build() {
        Ok(r) => r,
        Err(e) => return ToolOutput::err(format!("bad regex: {e}")),
    };
    let base = base.to_path_buf();
    let mode = mode.to_string();
    let out = tokio::task::spawn_blocking(move || {
        let mut out = vec![];
        for e in ignore::WalkBuilder::new(&base).build().flatten() {
            if !e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(e.path()) else {
                continue;
            };
            let hits: Vec<(usize, &str)> = text
                .lines()
                .enumerate()
                .filter(|(_, l)| re.is_match(l))
                .collect();
            if hits.is_empty() {
                continue;
            }
            match mode.as_str() {
                "content" => out.extend(
                    hits.iter()
                        .map(|(n, l)| format!("{}:{}:{}", e.path().display(), n + 1, l)),
                ),
                "count" => out.push(format!("{}:{}", e.path().display(), hits.len())),
                _ => out.push(e.path().display().to_string()),
            }
            if out.len() > 2000 {
                break;
            }
        }
        out.join("\n")
    })
    .await
    .unwrap_or_default();
    ToolOutput::ok(if out.is_empty() {
        "No matches".into()
    } else {
        truncate_middle(&out, 30_000)
    })
}
