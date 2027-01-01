// SPDX-License-Identifier: Apache-2.0

//! Bounded-memory streaming scanner over `.git` commit history diffs (`--git-history`).

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read};
use std::num::NonZeroUsize;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio};

use uirapia_core::{
    CweId, EngineKind, Finding, LineIndex, compute_fingerprint, compute_secret_fingerprint_v2,
    is_path_excluded, redact_secret, validate_git_ref,
};

use crate::{
    CompiledScanner, SCANNER, build_redaction_spans, collect_secret_hits,
    effective_secret_confidence, is_vendor_documented_example_secret, redacted_line_snippet,
};

/// Default commit traversal cap when `--git-history` is enabled without `--max-commits`.
pub const DEFAULT_MAX_HISTORY_COMMITS: usize = 500;

const STREAM_BUF_CAPACITY: usize = 64 * 1024;
const MAX_DIFF_LINE_BYTES: usize = 64 * 1024;
const MAX_HUNK_BYTES: usize = 256 * 1024;
const MAX_STDERR_BYTES: usize = 8 * 1024;

/// Configuration for streaming `.git` commit history secret scanning.
#[derive(Debug, Clone, Default)]
pub struct GitHistoryScanConfig {
    /// Maximum commits to inspect (`None` uses [`DEFAULT_MAX_HISTORY_COMMITS`], `Some(0)` scans all).
    pub max_commits: Option<usize>,
    /// Optional base revision from `--diff <REF>`; scans `<REF>..HEAD` when present.
    pub diff_base_ref: Option<String>,
    /// Workspace-relative excluded path prefixes from `uirapia.toml`.
    pub exclude_prefixes: Vec<String>,
    /// Optional single-file relative path scoping `git log -- <path>`.
    pub path_filter: Option<PathBuf>,
}

/// Result produced by [`scan_git_history`].
#[derive(Debug, Clone, Default)]
pub struct GitHistoryReport {
    /// Number of commits inspected during the stream.
    pub commits_scanned: usize,
    /// Redacted secret findings discovered in historical added diff lines.
    pub findings: Vec<Finding>,
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.as_mut().and_then(|c| c.stdout.take())
    }

    fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.as_mut().and_then(|c| c.stderr.take())
    }

    fn wait(mut self) -> std::io::Result<ExitStatus> {
        match self.child.take() {
            Some(mut child) => child.wait(),
            None => Err(std::io::Error::other("missing git child handle")),
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[derive(Debug, Default)]
struct HunkBuffer {
    text: String,
    line_numbers: Vec<NonZeroUsize>,
    last_line: Option<(NonZeroUsize, String)>,
}

impl HunkBuffer {
    fn push_line(&mut self, line_no: NonZeroUsize, line: &str) {
        if !self.text.is_empty() {
            self.text.push('\n');
        }
        self.text.push_str(line);
        self.line_numbers.push(line_no);
        self.last_line = Some((line_no, line.to_string()));
    }

    fn byte_len(&self) -> usize {
        self.text.len()
    }

    fn is_empty(&self) -> bool {
        self.line_numbers.is_empty()
    }

    fn clear_with_overlap(&mut self, keep_overlap: bool) {
        let overlap = if keep_overlap {
            self.last_line.take()
        } else {
            self.last_line = None;
            None
        };
        self.text.clear();
        self.line_numbers.clear();
        if let Some((line_no, line)) = overlap {
            self.push_line(line_no, &line);
        }
    }
}

#[derive(Debug, Default)]
struct CommitMeta {
    hash: String,
    date: String,
}

impl CommitMeta {
    fn short_hash(&self) -> &str {
        self.hash.get(..12).unwrap_or(self.hash.as_str())
    }
}

struct StreamState<'a> {
    scanner: &'a CompiledScanner,
    exclude_prefixes: &'a [String],
    commits_scanned: usize,
    commit: CommitMeta,
    current_rel_path: Option<PathBuf>,
    in_hunk: bool,
    hunk_prefix_cols: usize,
    next_new_line: usize,
    hunk: HunkBuffer,
    seen_secret_hashes: HashSet<String>,
    findings: Vec<Finding>,
}

impl<'a> StreamState<'a> {
    fn new(scanner: &'a CompiledScanner, exclude_prefixes: &'a [String]) -> Self {
        Self {
            scanner,
            exclude_prefixes,
            commits_scanned: 0,
            commit: CommitMeta::default(),
            current_rel_path: None,
            in_hunk: false,
            hunk_prefix_cols: 1,
            next_new_line: 1,
            hunk: HunkBuffer::default(),
            seen_secret_hashes: HashSet::new(),
            findings: Vec::new(),
        }
    }

    fn flush_hunk(&mut self, keep_overlap: bool) {
        if self.hunk.is_empty() {
            return;
        }
        let Some(rel_path) = self.current_rel_path.as_ref() else {
            self.hunk.clear_with_overlap(false);
            return;
        };

        let hits = collect_secret_hits(self.scanner, &self.hunk.text);
        if !hits.is_empty() {
            let spans = build_redaction_spans(&hits);

            let rel_str = rel_path.to_string_lossy().replace('\\', "/");
            let line_index = LineIndex::new(&self.hunk.text);
            let short_hash = self.commit.short_hash();
            let commit_date = if self.commit.date.is_empty() {
                "unknown-date"
            } else {
                self.commit.date.as_str()
            };

            for hit in hits {
                if is_vendor_documented_example_secret(hit.secret_value) {
                    continue;
                }
                let fingerprint =
                    compute_secret_fingerprint_v2(hit.spec.id, &rel_str, hit.secret_value);
                if !self.seen_secret_hashes.insert(fingerprint.clone()) {
                    continue;
                }
                let local_pos = line_index.position_at_byte(&self.hunk.text, hit.anchor_byte);
                let line_idx = local_pos.line.get().saturating_sub(1);
                let actual_line = self
                    .hunk
                    .line_numbers
                    .get(line_idx)
                    .copied()
                    .unwrap_or(local_pos.line);
                let mut start = local_pos;
                start.line = actual_line;

                let redacted = redact_secret(hit.secret_value);
                let snippet = redacted_line_snippet(
                    &self.hunk.text,
                    hit.anchor_byte,
                    hit.secret_value,
                    &spans,
                );
                let legacy_fingerprint =
                    Some(compute_fingerprint(hit.spec.id, &rel_str, &redacted));
                let message = if short_hash.is_empty() {
                    format!("{} ({redacted}).", hit.spec.description)
                } else {
                    format!(
                        "{} ({redacted}) [commit {short_hash} {commit_date}].",
                        hit.spec.description
                    )
                };
                let confidence = effective_secret_confidence(
                    hit.spec.confidence,
                    rel_path,
                    &self.hunk.text,
                    hit.anchor_byte,
                );

                let mut finding = Finding::new(
                    hit.spec.id.to_string(),
                    EngineKind::Secrets,
                    hit.spec.severity,
                    confidence,
                    message,
                    rel_path.clone(),
                    start,
                    fingerprint,
                );
                finding.cwe = CweId::new(798);
                finding.owasp = Some(hit.spec.owasp.to_string());
                finding.remediation = Some(hit.spec.remediation.to_string());
                finding.end_line = Some(start.line);
                finding.snippet = snippet;
                finding.legacy_fingerprint = legacy_fingerprint;
                self.findings.push(finding);
            }
        }

        self.hunk.clear_with_overlap(keep_overlap);
    }

    fn handle_line(&mut self, raw_line: &[u8]) {
        if let Some(rest) = raw_line.strip_prefix(b"\x1e") {
            self.flush_hunk(false);
            self.in_hunk = false;
            self.current_rel_path = None;
            self.hunk_prefix_cols = 1;
            let header = String::from_utf8_lossy(rest);
            let mut parts = header.splitn(2, '\x1f');
            self.commit.hash = parts.next().unwrap_or("").trim().to_string();
            self.commit.date = parts.next().unwrap_or("").trim().to_string();
            self.commits_scanned += 1;
            return;
        }

        if raw_line.starts_with(b"diff --git ")
            || raw_line.starts_with(b"diff --cc ")
            || raw_line.starts_with(b"diff --combined ")
        {
            self.flush_hunk(false);
            self.in_hunk = false;
            self.current_rel_path = None;
            self.hunk_prefix_cols = 1;
            return;
        }

        if !self.in_hunk
            && let Some(raw_target) = raw_line.strip_prefix(b"+++ ")
        {
            self.flush_hunk(false);
            let target_str = String::from_utf8_lossy(raw_target);
            self.current_rel_path =
                normalize_diff_target_path(target_str.as_ref(), self.exclude_prefixes);
            return;
        }

        if let Some((prefix_cols, new_start)) = parse_hunk_header(raw_line) {
            self.flush_hunk(false);
            self.hunk_prefix_cols = prefix_cols;
            self.next_new_line = new_start.max(1);
            self.in_hunk = true;
            return;
        }

        if self.in_hunk {
            if raw_line.starts_with(b"\\") {
                return;
            }
            let Some(prefix) = raw_line.get(..self.hunk_prefix_cols) else {
                return;
            };
            if prefix.iter().all(|&b| b == b'+') {
                let Some(added) = raw_line.get(self.hunk_prefix_cols..) else {
                    return;
                };
                if self.current_rel_path.is_some() {
                    let line_no =
                        NonZeroUsize::new(self.next_new_line).unwrap_or(NonZeroUsize::MIN);
                    let text = String::from_utf8_lossy(added);
                    self.hunk.push_line(line_no, text.as_ref());
                    if self.hunk.byte_len() >= MAX_HUNK_BYTES {
                        self.flush_hunk(true);
                    }
                }
                self.next_new_line = self.next_new_line.saturating_add(1);
            } else if prefix.iter().all(|&b| b == b'+' || b == b' ') {
                self.next_new_line = self.next_new_line.saturating_add(1);
            }
        }
    }
}

/// Bounded fuzz entry point exercising `.git` history diff streaming, hunk header parsing,
/// C-quoted path unquoting, and target path normalization across untrusted byte buffers.
#[doc(hidden)]
pub fn fuzz_git_history_diff(bytes: &[u8]) {
    if bytes.len() > 256 * 1024 {
        return;
    }
    let Some(scanner) = SCANNER.as_ref() else {
        return;
    };
    let excludes = vec!["excluded".to_string()];
    let mut reader = BufReader::new(std::io::Cursor::new(bytes));
    let mut line_buf = Vec::new();
    let mut state = StreamState::new(scanner, &excludes);
    while read_bounded_line(&mut reader, &mut line_buf).unwrap_or(false) {
        state.handle_line(&line_buf);
    }
    state.flush_hunk(false);
    let _ = parse_hunk_header(bytes);
    let head = bytes.get(..bytes.len().min(512)).unwrap_or(bytes);
    let lossy = String::from_utf8_lossy(head);
    let _ = unquote_git_c_path(lossy.as_ref());
    let _ = normalize_diff_target_path(lossy.as_ref(), &excludes);
}

/// Returns `true` when `path` resides inside a `.git` working tree or bare repository without
/// spawning a subprocess or invoking a shell.
#[must_use]
pub fn is_git_repository(path: &Path) -> bool {
    let resolved = std::fs::canonicalize(path)
        .ok()
        .or_else(|| std::env::current_dir().ok().map(|cwd| cwd.join(path)))
        .unwrap_or_else(|| path.to_path_buf());
    let start = if resolved.is_file() {
        resolved.parent().unwrap_or(&resolved)
    } else {
        resolved.as_path()
    };
    start.ancestors().any(|ancestor| {
        ancestor.join(".git").exists()
            || (ancestor.join("HEAD").is_file() && ancestor.join("objects").is_dir())
    })
}

/// Returns `true` when a `git log` error string indicates the scan directory has no `.git` metadata.
#[must_use]
pub fn is_not_a_git_repository_error(err: &str) -> bool {
    err.to_ascii_lowercase().contains("not a git repository")
}

/// Streams `git log -p --cc -U0` line-by-line with bounded memory and returns redacted secret
/// findings.
pub fn scan_git_history(
    scan_dir: &Path,
    config: &GitHistoryScanConfig,
) -> Result<GitHistoryReport, String> {
    let Some(scanner) = SCANNER.as_ref() else {
        return Ok(GitHistoryReport::default());
    };

    let args = build_git_log_args(config)?;
    let mut cmd = Command::new("git");
    cmd.env("LC_ALL", "C")
        .env("LC_MESSAGES", "C")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_EXTERNAL_DIFF",
        "GIT_DIFF_OPTS",
        "GIT_PAGER",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
    ] {
        cmd.env_remove(var);
    }
    let child = cmd
        .args(&args)
        .current_dir(scan_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed invoking `git log`: {err}"))?;

    scan_git_child_streams(child, scanner, &config.exclude_prefixes)
}

fn scan_git_child_streams(
    child: Child,
    scanner: &CompiledScanner,
    exclude_prefixes: &[String],
) -> Result<GitHistoryReport, String> {
    let mut guard = ChildGuard::new(child);
    let Some(stdout) = guard.take_stdout() else {
        return Err("failed capturing `git log` stdout".to_string());
    };
    let stderr_thread = match guard.take_stderr() {
        Some(pipe) => {
            let handle = std::thread::Builder::new()
                .name("uirapia-git-stderr".to_string())
                .spawn(move || read_bounded_stderr(pipe))
                .map_err(|err| format!("failed spawning `git log` stderr reader: {err}"))?;
            Some(handle)
        }
        None => None,
    };

    let mut reader = BufReader::with_capacity(STREAM_BUF_CAPACITY, stdout);
    let mut raw_line = Vec::with_capacity(1024);
    let mut state = StreamState::new(scanner, exclude_prefixes);

    loop {
        match read_bounded_line(&mut reader, &mut raw_line) {
            Ok(true) => state.handle_line(&raw_line),
            Ok(false) => break,
            Err(err) => {
                drop(guard);
                if let Some(handle) = stderr_thread {
                    let _ = handle.join();
                }
                return Err(format!("failed reading `git log` stream: {err}"));
            }
        }
    }
    state.flush_hunk(false);

    let status = match guard.wait() {
        Ok(status) => status,
        Err(err) => {
            if let Some(handle) = stderr_thread {
                let _ = handle.join();
            }
            return Err(format!("failed waiting for `git log`: {err}"));
        }
    };
    let stderr = stderr_thread.map_or_else(String::new, |h| h.join().unwrap_or_default());

    if !status.success() {
        if state.commits_scanned == 0 && is_empty_repo_stderr(&stderr) {
            return Ok(GitHistoryReport::default());
        }
        return Err(format!("`git log` failed: {}", stderr.trim()));
    }

    Ok(GitHistoryReport {
        commits_scanned: state.commits_scanned,
        findings: state.findings,
    })
}

fn build_git_log_args(config: &GitHistoryScanConfig) -> Result<Vec<String>, String> {
    let mut args = vec![
        "--no-pager".to_string(),
        "--literal-pathspecs".to_string(),
        "-c".to_string(),
        "core.quotepath=false".to_string(),
        "-c".to_string(),
        "core.fsmonitor=false".to_string(),
        "-c".to_string(),
        "diff.external=".to_string(),
        "-c".to_string(),
        "diff.mnemonicPrefix=false".to_string(),
        "-c".to_string(),
        "diff.noprefix=false".to_string(),
        "-c".to_string(),
        "diff.submodule=short".to_string(),
        "-c".to_string(),
        "diff.suppressBlankEmpty=false".to_string(),
        "-c".to_string(),
        "log.showSignature=false".to_string(),
        "-c".to_string(),
        "gpg.program=false".to_string(),
        "-c".to_string(),
        "core.attributesFile=".to_string(),
        "-c".to_string(),
        "log.mailmap=false".to_string(),
        "-c".to_string(),
        "protocol.allow=never".to_string(),
        "-c".to_string(),
        "core.sshCommand=false".to_string(),
        "-c".to_string(),
        "credential.helper=".to_string(),
        "log".to_string(),
        "-p".to_string(),
        "--cc".to_string(),
        "--no-color".to_string(),
        "--no-ext-diff".to_string(),
        "--no-textconv".to_string(),
        "--no-show-signature".to_string(),
        "--relative".to_string(),
        "--src-prefix=a/".to_string(),
        "--dst-prefix=b/".to_string(),
        "-U0".to_string(),
        "--format=%x1e%H%x1f%cs".to_string(),
    ];

    let effective_limit = match config.max_commits {
        None => Some(DEFAULT_MAX_HISTORY_COMMITS),
        Some(0) => None,
        Some(limit) => Some(limit),
    };
    if let Some(limit) = effective_limit {
        args.push(format!("-n{limit}"));
    }
    if let Some(base_ref) = config.diff_base_ref.as_deref() {
        let safe_ref = validate_git_ref(base_ref)?;
        if safe_ref.contains("..") {
            args.push(safe_ref.to_string());
        } else {
            args.push(format!("{safe_ref}..HEAD"));
        }
    }
    args.push("--".to_string());
    if let Some(rel) = config.path_filter.as_ref() {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str.chars().any(char::is_control) {
            return Err(
                "invalid git history path_filter: control characters are forbidden".to_string(),
            );
        }
        if !rel_str.is_empty() {
            args.push(rel_str);
        }
    }
    Ok(args)
}

fn read_bounded_line<R: BufRead>(reader: &mut R, out: &mut Vec<u8>) -> std::io::Result<bool> {
    out.clear();
    let mut saw_any = false;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        saw_any = true;
        let newline_pos = buf.iter().position(|&b| b == b'\n');
        let slice_end = newline_pos.unwrap_or(buf.len());
        let remaining_cap = MAX_DIFF_LINE_BYTES.saturating_sub(out.len());
        let copy_len = slice_end.min(remaining_cap);
        if let Some(chunk) = buf.get(..copy_len) {
            out.extend_from_slice(chunk);
        }
        if let Some(pos) = newline_pos {
            reader.consume(pos + 1);
            break;
        }
        let consumed = buf.len();
        reader.consume(consumed);
    }

    if out.last() == Some(&b'\r') {
        out.pop();
    }
    Ok(saw_any)
}

fn read_bounded_stderr(pipe: ChildStderr) -> String {
    read_bounded_stderr_reader(pipe)
}

fn read_bounded_stderr_reader<R: Read>(mut pipe: R) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = MAX_STDERR_BYTES.saturating_sub(buf.len());
                if remaining > 0
                    && let Some(slice) = chunk.get(..n.min(remaining))
                {
                    buf.extend_from_slice(slice);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn is_empty_repo_stderr(stderr: &str) -> bool {
    stderr.contains("does not have any commits yet")
}

fn unquote_git_c_path(quoted: &str) -> Option<String> {
    let bytes = quoted.as_bytes();
    if bytes.len() < 2 || bytes.first() != Some(&b'"') || bytes.last() != Some(&b'"') {
        return None;
    }
    let inner = bytes.get(1..bytes.len().saturating_sub(1))?;
    let mut out = Vec::with_capacity(inner.len());
    let mut i = 0;
    while i < inner.len() {
        let Some(&b) = inner.get(i) else {
            break;
        };
        if b != b'\\' {
            out.push(b);
            i += 1;
            continue;
        }
        i += 1;
        let &esc = inner.get(i)?;
        match esc {
            b'a' => {
                out.push(0x07);
                i += 1;
            }
            b'b' => {
                out.push(0x08);
                i += 1;
            }
            b't' => {
                out.push(b'\t');
                i += 1;
            }
            b'n' => {
                out.push(b'\n');
                i += 1;
            }
            b'v' => {
                out.push(0x0b);
                i += 1;
            }
            b'f' => {
                out.push(0x0c);
                i += 1;
            }
            b'r' => {
                out.push(b'\r');
                i += 1;
            }
            b'"' => {
                out.push(b'"');
                i += 1;
            }
            b'\\' => {
                out.push(b'\\');
                i += 1;
            }
            b'0'..=b'7' => {
                let d0 = esc;
                let &d1 = inner.get(i + 1)?;
                let &d2 = inner.get(i + 2)?;
                if !(b'0'..=b'7').contains(&d1) || !(b'0'..=b'7').contains(&d2) {
                    return None;
                }
                let val =
                    u16::from(d0 - b'0') * 64 + u16::from(d1 - b'0') * 8 + u16::from(d2 - b'0');
                let byte = u8::try_from(val).ok()?;
                out.push(byte);
                i += 3;
            }
            _ => return None,
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn normalize_diff_target_path(raw_target: &str, exclude_prefixes: &[String]) -> Option<PathBuf> {
    let trimmed_end = raw_target.trim_end_matches(['\r', '\n', '\t']);
    let trimmed = trimmed_end.trim_start_matches([' ', '\t']);
    if trimmed.is_empty() || trimmed.trim() == "/dev/null" {
        return None;
    }

    let unquoted = if trimmed.starts_with('"') {
        let quoted = trimmed.trim_end_matches(' ');
        if quoted.len() < 2 || !quoted.ends_with('"') {
            return None;
        }
        unquote_git_c_path(quoted)?
    } else {
        trimmed.to_string()
    };

    if unquoted.is_empty() || unquoted == "/dev/null" {
        return None;
    }
    let rel_raw = unquoted.strip_prefix("b/").unwrap_or(&unquoted);
    if rel_raw.is_empty() || rel_raw.contains('\0') {
        return None;
    }

    let mut clean_parts = Vec::new();
    for comp in Path::new(rel_raw).components() {
        match comp {
            Component::Normal(seg) => clean_parts.push(seg.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if clean_parts.is_empty() {
        return None;
    }
    let rel_path = PathBuf::from(clean_parts.join("/"));
    if is_path_excluded(&rel_path, exclude_prefixes) {
        return None;
    }
    Some(rel_path)
}

fn parse_hunk_header(raw_line: &[u8]) -> Option<(usize, usize)> {
    let at_count = raw_line.iter().take_while(|&&b| b == b'@').count();
    if at_count < 2
        || raw_line.get(at_count) != Some(&b' ')
        || raw_line.get(at_count + 1) != Some(&b'-')
    {
        return None;
    }
    let prefix_cols = at_count - 1;
    let body = raw_line.get(at_count + 1..)?;
    let body_str = String::from_utf8_lossy(body);
    let close_marker = "@".repeat(at_count);
    let header_range = match body_str.find(&close_marker) {
        Some(idx) => body_str.get(..idx).unwrap_or(body_str.as_ref()),
        None => body_str.as_ref(),
    };
    let new_start = parse_hunk_new_start(header_range)?;
    Some((prefix_cols, new_start))
}

fn parse_hunk_new_start(header: &str) -> Option<usize> {
    let plus_pos = header.find('+')?;
    let after_plus = header.get(plus_pos + 1..)?;
    let digits: String = after_plus
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<usize>().ok()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{
        GitHistoryScanConfig, build_git_log_args, is_git_repository, is_not_a_git_repository_error,
        scan_git_history,
    };

    fn run_isolated_git(repo: &std::path::Path, args: &[&str]) -> Option<std::process::Output> {
        let null_cfg = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let mut cmd = std::process::Command::new("git");
        cmd.args(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
            .args(args)
            .current_dir(repo)
            .env("GIT_CONFIG_GLOBAL", null_cfg)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env("GIT_AUTHOR_NAME", "Uirapia Test")
            .env("GIT_AUTHOR_EMAIL", "test@uirapia.invalid")
            .env("GIT_COMMITTER_NAME", "Uirapia Test")
            .env("GIT_COMMITTER_EMAIL", "test@uirapia.invalid")
            .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z");
        cmd.output().ok()
    }

    #[test]
    fn is_git_repository_detects_dot_git_dirs_files_and_absent_sandboxes() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base =
            std::env::temp_dir().join(format!("uirapia-git-probe-{}-{nanos}", std::process::id()));
        let plain = base.join("cas-sandbox");
        let with_dir = base.join("git-dir/sub/nested");
        let with_file = base.join("git-worktree/pkg");
        let bare_refs_dir = base.join("bare.git/refs");

        assert!(fs::create_dir_all(&plain).is_ok());
        assert!(fs::create_dir_all(&with_dir).is_ok());
        assert!(fs::create_dir_all(&with_file).is_ok());
        assert!(fs::create_dir_all(&bare_refs_dir).is_ok());
        assert!(fs::create_dir_all(base.join("git-dir/.git")).is_ok());
        assert!(fs::write(base.join("git-worktree/.git"), "gitdir: ../bare.git\n").is_ok());
        assert!(fs::write(base.join("bare.git/HEAD"), "ref: refs/heads/main\n").is_ok());
        assert!(fs::create_dir_all(base.join("bare.git/objects")).is_ok());

        let head_only = base.join("head-only");
        let objects_only = base.join("objects-only");
        assert!(fs::create_dir_all(&head_only).is_ok());
        assert!(fs::create_dir_all(objects_only.join("objects")).is_ok());
        assert!(fs::write(head_only.join("HEAD"), "ref: refs/heads/main\n").is_ok());

        assert!(!is_git_repository(&plain));
        assert!(!is_git_repository(&head_only));
        assert!(!is_git_repository(&objects_only));
        assert!(is_git_repository(&base.join("git-dir")));
        assert!(is_git_repository(&with_dir));
        assert!(is_git_repository(&with_file));
        assert!(is_git_repository(&bare_refs_dir));
        assert!(is_git_repository(&base.join("git-dir/sub/../sub/nested")));
        // Only probe CWD upward resolution when `.git` exists (e.g. skip in `.git`-less sandboxes).
        if std::path::Path::new(".git").exists() {
            assert!(is_git_repository(std::path::Path::new(".")));
            assert!(is_git_repository(std::path::Path::new("crates")));
        }
        assert!(is_not_a_git_repository_error(
            "`git log` failed: fatal: not a git repository"
        ));
        assert!(!is_not_a_git_repository_error("permission denied"));

        let range_cfg = GitHistoryScanConfig {
            diff_base_ref: Some("v0.2.1..HEAD".to_string()),
            ..GitHistoryScanConfig::default()
        };
        let args_res = build_git_log_args(&range_cfg);
        assert!(args_res.is_ok());
        if let Ok(args) = args_res {
            assert!(args.iter().any(|a| a == "v0.2.1..HEAD"));
            assert!(!args.iter().any(|a| a == "v0.2.1..HEAD..HEAD"));
        }

        let dash_filter_cfg = GitHistoryScanConfig {
            path_filter: Some(std::path::PathBuf::from("-secret.env")),
            ..GitHistoryScanConfig::default()
        };
        if let Ok(args) = build_git_log_args(&dash_filter_cfg) {
            assert!(
                args.windows(2).any(|w| w == ["--", "-secret.env"]),
                "expected leading-dash path_filter after `--`, got: {args:?}"
            );
        }

        let ctrl_filter_cfg = GitHistoryScanConfig {
            path_filter: Some(std::path::PathBuf::from("bad\npath.env")),
            ..GitHistoryScanConfig::default()
        };
        assert!(build_git_log_args(&ctrl_filter_cfg).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn build_git_log_args_enforces_defensive_flags() {
        let Ok(args) = build_git_log_args(&GitHistoryScanConfig::default()) else {
            return;
        };
        let log_idx = args.iter().position(|a| a == "log").unwrap_or(usize::MAX);
        let lit_idx = args
            .iter()
            .position(|a| a == "--literal-pathspecs")
            .unwrap_or(usize::MAX);
        assert!(
            lit_idx < log_idx,
            "--literal-pathspecs must precede `log`: {args:?}"
        );
        for pair in [
            "core.quotepath=false",
            "core.fsmonitor=false",
            "diff.external=",
            "diff.mnemonicPrefix=false",
            "diff.noprefix=false",
            "diff.submodule=short",
            "diff.suppressBlankEmpty=false",
            "log.showSignature=false",
            "gpg.program=false",
            "core.attributesFile=",
            "log.mailmap=false",
            "protocol.allow=never",
            "core.sshCommand=false",
            "credential.helper=",
        ] {
            let pair_idx = args
                .windows(2)
                .position(|w| w == ["-c", pair])
                .unwrap_or(usize::MAX);
            assert!(
                pair_idx < log_idx,
                "missing `-c {pair}` before `log` in {args:?}"
            );
        }
        for flag in [
            "--cc",
            "--no-show-signature",
            "--src-prefix=a/",
            "--dst-prefix=b/",
        ] {
            assert!(
                args.get(log_idx..)
                    .is_some_and(|tail| tail.iter().any(|a| a == flag)),
                "missing `{flag}` after `log`: {args:?}"
            );
        }
    }

    struct TempRepoGuard(std::path::PathBuf);

    impl Drop for TempRepoGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn scan_git_history_ignores_git_config_show_signature_and_handles_literal_pathspec() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let repo =
            std::env::temp_dir().join(format!("uirapia-git-gpgsig-{}-{nanos}", std::process::id()));
        let _guard = TempRepoGuard(repo.clone());
        let repo = repo.as_path();
        assert!(fs::create_dir_all(repo).is_ok());
        assert!(run_isolated_git(repo, &["init", "-q"]).is_some_and(|o| o.status.success()));
        let route_dir = repo.join("[id]");
        assert!(fs::create_dir_all(&route_dir).is_ok());
        let tok = format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        assert!(
            fs::write(
                route_dir.join("route.ts"),
                format!("export const k = \"{tok}\";\n")
            )
            .is_ok()
        );
        assert!(
            run_isolated_git(repo, &["add", "--", "[id]/route.ts"])
                .is_some_and(|o| o.status.success())
        );
        let Some(tree_out) = run_isolated_git(repo, &["write-tree"]) else {
            return;
        };
        assert!(tree_out.status.success());
        let tree_sha = String::from_utf8_lossy(&tree_out.stdout).trim().to_string();

        let commit_obj = format!(
            "tree {tree_sha}\n\
             author Uirapia Test <test@uirapia.invalid> 1767225600 +0000\n\
             committer Uirapia Test <test@uirapia.invalid> 1767225600 +0000\n\
             gpgsig -----BEGIN PGP SIGNATURE-----\n \n dummy\n -----END PGP SIGNATURE-----\n\n\
             signed commit\n"
        );
        let null_cfg = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let Ok(mut child) = std::process::Command::new("git")
            .args(["hash-object", "-t", "commit", "-w", "--stdin"])
            .current_dir(repo)
            .env("GIT_CONFIG_GLOBAL", null_cfg)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
        else {
            return;
        };
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(commit_obj.as_bytes());
        }
        let Ok(hash_out) = child.wait_with_output() else {
            return;
        };
        assert!(hash_out.status.success());
        let commit_sha = String::from_utf8_lossy(&hash_out.stdout).trim().to_string();
        assert!(
            run_isolated_git(repo, &["update-ref", "HEAD", &commit_sha])
                .is_some_and(|o| o.status.success())
        );
        assert!(
            run_isolated_git(repo, &["config", "log.showSignature", "true"])
                .is_some_and(|o| o.status.success())
        );
        assert!(
            run_isolated_git(repo, &["config", "gpg.program", "nonexistent_probe_bin"])
                .is_some_and(|o| o.status.success())
        );

        let cfg = GitHistoryScanConfig {
            path_filter: Some(std::path::PathBuf::from("[id]/route.ts")),
            ..GitHistoryScanConfig::default()
        };
        let report = scan_git_history(repo, &cfg);
        assert!(
            report.is_ok(),
            "scan_git_history failed with gpg.program override: {report:?}"
        );
        if let Ok(rep) = report {
            assert_eq!(rep.commits_scanned, 1);
            assert_eq!(rep.findings.len(), 1);
        }

        let ctrl_cfg = GitHistoryScanConfig {
            path_filter: Some(std::path::PathBuf::from("[id]/route.ts\nbad")),
            ..GitHistoryScanConfig::default()
        };
        assert!(scan_git_history(repo, &ctrl_cfg).is_err());
    }

    fn commit_repo_file(repo: &std::path::Path, rel: &str, content: &str, msg: &str) {
        let full = repo.join(rel);
        if let Some(parent) = full.parent() {
            assert!(fs::create_dir_all(parent).is_ok());
        }
        assert!(fs::write(&full, content).is_ok());
        assert!(run_isolated_git(repo, &["add", "--", rel]).is_some_and(|o| o.status.success()));
        assert!(
            run_isolated_git(repo, &["commit", "-q", "-m", msg])
                .is_some_and(|o| o.status.success())
        );
    }

    #[test]
    fn concurrent_stderr_drain_prevents_pipe_deadlock_over_128kib() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        if let Ok(mode) = std::env::var("UIRAPIA_TEST_STDERR_CHILD") {
            let mut err_pipe = std::io::stderr().lock();
            let _ = err_pipe.write_all(b"HEAD_ERR:");
            let chunk = vec![b'W'; 4096];
            for _ in 0..48 {
                let _ = err_pipe.write_all(&chunk);
            }
            let _ = err_pipe.write_all(b":TAIL_ERR\n");
            let _ = err_pipe.flush();

            if mode == "ok" {
                let tok = concat!("ghp_", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2");
                let mut out_pipe = std::io::stdout().lock();
                let payload = format!(
                    "\x1e0123456789abcdef0123456789abcdef01234567\x1f2026-01-01\n\
                     diff --git a/app.env b/app.env\n\
                     +++ b/app.env\n\
                     @@ -0,0 +1,1 @@\n\
                     +TOKEN=\"{tok}\"\n"
                );
                let _ = out_pipe.write_all(payload.as_bytes());
                let _ = out_pipe.flush();
                std::process::exit(0);
            }
            std::process::exit(1);
        }

        let Some(scanner) = crate::SCANNER.as_ref() else {
            return;
        };
        let Ok(exe) = std::env::current_exe() else {
            return;
        };

        let Ok(child_ok) = Command::new(&exe)
            .env("UIRAPIA_TEST_STDERR_CHILD", "ok")
            .args([
                "--exact",
                "git_history::tests::concurrent_stderr_drain_prevents_pipe_deadlock_over_128kib",
                "--nocapture",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        else {
            return;
        };
        let ok_report = super::scan_git_child_streams(child_ok, scanner, &[]);
        assert!(ok_report.is_ok(), "unexpected failure: {ok_report:?}");
        if let Ok(rep) = ok_report {
            assert_eq!(rep.commits_scanned, 1);
            assert_eq!(rep.findings.len(), 1);
            assert!(
                rep.findings
                    .first()
                    .is_some_and(|f| f.message.contains("[commit 0123456789ab 2026-01-01]"))
            );
        }

        let Ok(child_fail) = Command::new(&exe)
            .env("UIRAPIA_TEST_STDERR_CHILD", "fail")
            .args([
                "--exact",
                "git_history::tests::concurrent_stderr_drain_prevents_pipe_deadlock_over_128kib",
                "--nocapture",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        else {
            return;
        };
        let fail_res = super::scan_git_child_streams(child_fail, scanner, &[]);
        assert!(fail_res.is_err());
        if let Err(err) = fail_res {
            assert!(err.starts_with("`git log` failed: HEAD_ERR:"));
            assert!(!err.contains("TAIL_ERR"));
            assert_eq!(err.len(), "`git log` failed: ".len() + 8192);
        }
    }

    #[test]
    fn read_bounded_stderr_and_parse_hunk_header_handle_boundaries() {
        struct InterruptedReader<'a> {
            data: &'a [u8],
            pos: usize,
            interrupted_once: bool,
        }
        impl std::io::Read for InterruptedReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.interrupted_once {
                    self.interrupted_once = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "retry",
                    ));
                }
                let rem = self.data.get(self.pos..).unwrap_or(&[]);
                let n = rem.len().min(buf.len());
                if let (Some(dst), Some(src)) = (buf.get_mut(..n), rem.get(..n)) {
                    dst.copy_from_slice(src);
                }
                self.pos += n;
                Ok(n)
            }
        }
        struct OtherErrReader(u8);
        impl std::io::Read for OtherErrReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => {
                        let msg = b"first_part";
                        let n = msg.len().min(buf.len());
                        if let (Some(dst), Some(src)) = (buf.get_mut(..n), msg.get(..n)) {
                            dst.copy_from_slice(src);
                        }
                        Ok(n)
                    }
                    2 => Err(std::io::Error::other("non-interrupted")),
                    _ => {
                        let msg = b"SHOULD_NOT_READ";
                        let n = msg.len().min(buf.len());
                        if let (Some(dst), Some(src)) = (buf.get_mut(..n), msg.get(..n)) {
                            dst.copy_from_slice(src);
                        }
                        Ok(n)
                    }
                }
            }
        }

        let exact = vec![b'a'; super::MAX_STDERR_BYTES];
        let exact_out = super::read_bounded_stderr_reader(InterruptedReader {
            data: &exact,
            pos: 0,
            interrupted_once: false,
        });
        assert_eq!(exact_out.len(), super::MAX_STDERR_BYTES);

        let mut split_utf8 = vec![b'a'; super::MAX_STDERR_BYTES - 1];
        split_utf8.extend_from_slice("éextra".as_bytes());
        let split_out = super::read_bounded_stderr_reader(std::io::Cursor::new(split_utf8));
        assert!(split_out.starts_with("aaa"));
        assert!(split_out.ends_with('\u{FFFD}'));
        assert!(!split_out.contains("extra"));
        assert_eq!(
            super::read_bounded_stderr_reader(OtherErrReader(0)),
            "first_part"
        );

        assert_eq!(super::parse_hunk_header(b"@@ -1,2 +3,4 @@"), Some((1, 3)));
        assert_eq!(
            super::parse_hunk_header(b"@@ -1 +9 @@ fn f(+x)"),
            Some((1, 9))
        );
        assert_eq!(
            super::parse_hunk_header(b"@@@ -2,1 -2,1 +12,2 @@@ base"),
            Some((2, 12))
        );
        assert_eq!(
            super::parse_hunk_header(b"@@@@ -1 -1 -1 +5,2 @@@@"),
            Some((3, 5))
        );
        assert_eq!(super::parse_hunk_header(b"@ -1 +1 @"), None);
        assert_eq!(super::parse_hunk_header(b"@@ +1 @@"), None);

        assert_eq!(
            super::unquote_git_c_path(r#""\a\b\v\f\r\t\n\"\\""#),
            Some("\x07\x08\x0b\x0c\r\t\n\"\\".to_string())
        );
        assert_eq!(super::unquote_git_c_path(r#""b/\109""#), None);
        assert_eq!(super::unquote_git_c_path(r#""b/\180""#), None);
    }

    #[test]
    fn stream_state_combined_diff_context_advances_line_numbers() {
        let Some(scanner) = crate::SCANNER.as_ref() else {
            return;
        };
        let mut state = super::StreamState::new(scanner, &[]);
        let tok = concat!("ghp_", "Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6J7k8");
        let tok2 = concat!("ghp_", "Z1x2C3v4B5n6M7a8S9d0F1g2H3j4K5l6Q7w8");
        for line in [
            b"\x1eaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\x1f2026-01-01".as_slice(),
            b"diff --combined octo.env",
            b"+++ b/octo.env",
            b"@@@@ -1,1 -1,1 -1,1 +10,3 @@@@",
            b"-- deleted_from_all",
            b"  +from_one_parent",
            b"\\ No newline at end of file",
            format!("+++GH=\"{tok}\"").as_bytes(),
            b"diff --cc asym.env",
            b"+++ b/asym.env",
            b"@@@ -1,3 -1,3 +20,4 @@@",
            b"  both_parents_context",
            b" +right_parent_only",
            b"+ left_parent_only",
            format!("++GH2=\"{tok2}\"").as_bytes(),
        ] {
            state.handle_line(line);
        }
        state.flush_hunk(false);
        assert_eq!(state.findings.len(), 2);
        assert_eq!(state.findings.first().map(|f| f.start.line.get()), Some(11));
        assert_eq!(state.findings.get(1).map(|f| f.start.line.get()), Some(23));
    }

    #[test]
    fn scan_git_history_ignores_hostile_diff_prefixes_and_env_overrides() {
        if let Ok(repo_str) = std::env::var("UIRAPIA_TEST_HOSTILE_ENV_REPO") {
            let cfg = GitHistoryScanConfig {
                exclude_prefixes: vec!["vendor".to_string()],
                ..GitHistoryScanConfig::default()
            };
            let ok = matches!(
                scan_git_history(std::path::Path::new(&repo_str), &cfg),
                Ok(rep)
                    if rep.commits_scanned == 2
                        && rep.findings.len() == 1
                        && rep.findings.first().map(|f| f.path.as_path())
                            == Some(std::path::Path::new("app.env"))
            );
            std::process::exit(i32::from(!ok));
        }

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let repo =
            std::env::temp_dir().join(format!("uirapia-git-prefix-{}-{nanos}", std::process::id()));
        let _guard = TempRepoGuard(repo.clone());
        assert!(fs::create_dir_all(&repo).is_ok());
        assert!(run_isolated_git(&repo, &["init", "-q"]).is_some_and(|o| o.status.success()));

        let app_tok = concat!("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let vendor_tok = concat!("sk_live_", "51HostileVendorToken1234567890");
        commit_repo_file(
            &repo,
            "app.env",
            &format!("GITHUB_TOKEN=\"{app_tok}\"\n"),
            "add app token",
        );
        commit_repo_file(
            &repo,
            "vendor/skip.env",
            &format!("STRIPE_KEY=\"{vendor_tok}\"\n"),
            "add vendor token",
        );

        for (key, val) in [
            ("diff.dstPrefix", "evil/"),
            ("diff.srcPrefix", "old/"),
            ("diff.mnemonicPrefix", "true"),
            ("diff.noprefix", "true"),
            ("diff.submodule", "log"),
        ] {
            assert!(
                run_isolated_git(&repo, &["config", key, val]).is_some_and(|o| o.status.success())
            );
        }

        let cfg = GitHistoryScanConfig {
            exclude_prefixes: vec!["vendor".to_string()],
            ..GitHistoryScanConfig::default()
        };
        let report = scan_git_history(&repo, &cfg);
        assert!(report.is_ok(), "scan failed: {report:?}");
        if let Ok(rep) = report {
            assert_eq!(rep.commits_scanned, 2);
            assert_eq!(rep.findings.len(), 1);
            assert_eq!(
                rep.findings.first().map(|f| &f.path),
                Some(&std::path::PathBuf::from("app.env"))
            );
        }

        if let Ok(exe) = std::env::current_exe() {
            let status = std::process::Command::new(exe)
                .env("UIRAPIA_TEST_HOSTILE_ENV_REPO", &repo)
                .env("GIT_DIR", "/nonexistent/git-dir")
                .env("GIT_WORK_TREE", "/nonexistent/work-tree")
                .env("GIT_EXTERNAL_DIFF", "false")
                .env("GIT_PAGER", "false")
                .env("GIT_SSH_COMMAND", "false")
                .args([
                    "--exact",
                    "git_history::tests::scan_git_history_ignores_hostile_diff_prefixes_and_env_overrides",
                ])
                .status();
            assert!(status.is_ok_and(|s| s.success()));
        }
    }

    #[test]
    fn normalize_diff_target_path_unquotes_c_escaped_paths() {
        use std::path::PathBuf;

        assert_eq!(
            super::normalize_diff_target_path(r#""b/dir/sub \"q\"\t\\name.env""#.trim_end(), &[]),
            Some(PathBuf::from("dir/sub \"q\"\t\\name.env"))
        );
        assert_eq!(
            super::normalize_diff_target_path("\"b/dir/sub \\\"q\\\"\\t\\\\name.env\"\t", &[]),
            Some(PathBuf::from("dir/sub \"q\"\t\\name.env"))
        );
        assert_eq!(
            super::normalize_diff_target_path(r#""b/caf\303\251/k\n.env""#, &[]),
            Some(PathBuf::from("café/k\n.env"))
        );
        let lossy = super::normalize_diff_target_path(r#""b/bad\377.env""#, &[]);
        assert_eq!(lossy, Some(PathBuf::from("bad\u{FFFD}.env")));
        assert_eq!(
            super::normalize_diff_target_path("b/trailing.env \t", &[]),
            Some(PathBuf::from("trailing.env "))
        );
        assert_eq!(
            super::normalize_diff_target_path(
                "\"b/vendor/sub \\\"q\\\".env\"\t",
                &["vendor".to_string()]
            ),
            None
        );

        for rejected in [
            "/dev/null",
            "\"/dev/null\"",
            r#""b/foo\000.env""#,
            r#""b/../etc/passwd""#,
            r#""b/a/\000""#,
            r#""b/unterminated"#,
            r#""b/bad\400.env""#,
            r#""b/bad\x.env""#,
            r#""b/lone\"#,
            "\"",
        ] {
            assert_eq!(
                super::normalize_diff_target_path(rejected, &[]),
                None,
                "expected None for {rejected}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn scan_git_history_detects_secrets_in_c_quoted_paths() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let repo =
            std::env::temp_dir().join(format!("uirapia-git-cquote-{}-{nanos}", std::process::id()));
        let _guard = TempRepoGuard(repo.clone());
        assert!(fs::create_dir_all(&repo).is_ok());
        assert!(run_isolated_git(&repo, &["init", "-q"]).is_some_and(|o| o.status.success()));

        let rel = "dir/sub \"q\"\tcafé.env";
        let tok = concat!("ghp_", "C1d2E3f4G5h6I7j8K9l0M1n2O3p4Q5r6S7t8");
        commit_repo_file(&repo, rel, &format!("TOKEN=\"{tok}\"\n"), "c-quoted path");

        let report = scan_git_history(&repo, &GitHistoryScanConfig::default());
        assert!(report.is_ok(), "scan failed: {report:?}");
        if let Ok(rep) = report {
            assert_eq!(rep.commits_scanned, 1);
            assert_eq!(rep.findings.len(), 1);
            assert_eq!(
                rep.findings.first().map(|f| &f.path),
                Some(&std::path::PathBuf::from(rel))
            );
        }
    }

    fn init_evil_merge_repo(
        repo: &std::path::Path,
        branch_tok: &str,
        merge_api_key: &str,
        evil_stripe: &str,
    ) {
        assert!(fs::create_dir_all(repo).is_ok());
        assert!(run_isolated_git(repo, &["init", "-q"]).is_some_and(|o| o.status.success()));

        commit_repo_file(repo, "shared.txt", "base\n", "base commit");
        assert!(
            run_isolated_git(repo, &["checkout", "-q", "-b", "feat"])
                .is_some_and(|o| o.status.success())
        );

        commit_repo_file(
            repo,
            "feat.env",
            &format!("GH=\"{branch_tok}\"\n"),
            "branch secret",
        );
        commit_repo_file(repo, "shared.txt", "base\nfeat_line\n", "feat shared");

        assert!(
            run_isolated_git(repo, &["checkout", "-q", "-"]).is_some_and(|o| o.status.success())
        );
        commit_repo_file(repo, "shared.txt", "base\nmain_line\n", "main shared");

        // Conflicting evil merge: keep main_line on line 2 and inject an unquoted secret on line 3,
        // plus add a brand-new secret file directly inside the merge commit.
        let _ = run_isolated_git(repo, &["merge", "--no-commit", "--no-ff", "feat"]);
        assert!(
            fs::write(
                repo.join("shared.txt"),
                format!("base\nmain_line\nAPI_KEY={merge_api_key}\n"),
            )
            .is_ok()
        );
        assert!(
            fs::write(
                repo.join("evil_merge.env"),
                format!("STRIPE=\"{evil_stripe}\"\n"),
            )
            .is_ok()
        );
        assert!(
            run_isolated_git(repo, &["add", "--", "shared.txt", "evil_merge.env"])
                .is_some_and(|o| o.status.success())
        );
        assert!(
            run_isolated_git(repo, &["commit", "-q", "-m", "evil merge"])
                .is_some_and(|o| o.status.success())
        );

        // Clean feature branch + clean non-FF merge must not duplicate any prior findings.
        assert!(
            run_isolated_git(repo, &["checkout", "-q", "-b", "clean-feat"])
                .is_some_and(|o| o.status.success())
        );
        commit_repo_file(repo, "clean.txt", "ok\n", "clean branch commit");
        assert!(
            run_isolated_git(repo, &["checkout", "-q", "-"]).is_some_and(|o| o.status.success())
        );
        assert!(
            run_isolated_git(
                repo,
                &["merge", "--no-ff", "-m", "clean merge", "clean-feat"]
            )
            .is_some_and(|o| o.status.success())
        );
    }

    #[test]
    fn scan_git_history_detects_evil_merge_secrets_without_duplicates() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let repo =
            std::env::temp_dir().join(format!("uirapia-git-merge-{}-{nanos}", std::process::id()));
        let _guard = TempRepoGuard(repo.clone());
        let branch_tok = concat!("ghp_", "M1n2O3p4Q5r6S7t8U9v0W1x2Y3z4A5b6C7d8");
        let merge_api_key = concat!("k9Xm2Qp7", "Vr4Wn8Yt3Zb6Cd1Ef5Gh0Jk2");
        let evil_stripe = concat!("sk_live_", "51EvilMergeSecretToken12345678");
        init_evil_merge_repo(&repo, branch_tok, merge_api_key, evil_stripe);

        let report = scan_git_history(&repo, &GitHistoryScanConfig::default());
        assert!(report.is_ok(), "merge scan failed: {report:?}");
        if let Ok(rep) = report {
            assert_eq!(rep.commits_scanned, 7);
            assert_eq!(
                rep.findings.len(),
                3,
                "unexpected findings: {:?}",
                rep.findings
            );

            let shared = rep
                .findings
                .iter()
                .find(|f| f.path == std::path::Path::new("shared.txt"));
            assert!(shared.is_some(), "missing evil-merge finding in shared.txt");
            if let Some(f) = shared {
                assert_eq!(f.rule_id, "UIRAPIA-SEC-004");
                assert_eq!(f.start.line.get(), 3);
            }
            assert!(
                rep.findings
                    .iter()
                    .any(|f| f.path == std::path::Path::new("feat.env")
                        && f.rule_id == "UIRAPIA-SEC-001")
            );
            assert!(
                rep.findings
                    .iter()
                    .any(|f| f.path == std::path::Path::new("evil_merge.env")
                        && f.rule_id == "UIRAPIA-SEC-002")
            );
            for f in &rep.findings {
                let dump = format!("{f:?}");
                for raw in [branch_tok, merge_api_key, evil_stripe] {
                    assert!(!dump.contains(raw));
                }
            }
        }
    }

    #[test]
    fn fuzz_git_history_diff_handles_combined_c_quoted_and_invalid_utf8() {
        let mut raw = Vec::new();
        raw.extend_from_slice(
            b"\x1e0123456789abcdef\x1f2026-12-25T00:00:00Z\n\
diff --cc \"a/dir\\303\\251/secret.env\"\n\
+++ \"b/dir\\303\\251/secret.env\"\n\
@@@ -1,1 -1,1 +1,2 @@@\n\
++API_KEY=\"",
        );
        raw.extend_from_slice(b"\xff\xfeinvalid");
        raw.extend_from_slice(b"\"\n\\ No newline at end of file\n");
        super::fuzz_git_history_diff(&raw);
        super::fuzz_git_history_diff(b"");
        super::fuzz_git_history_diff(&vec![b'a'; 256 * 1024 + 1]);
    }

    #[cfg(unix)]
    #[test]
    fn scan_git_history_skips_vendor_example_and_lowers_doc_confidence() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let repo = std::env::temp_dir().join(format!(
            "uirapia-git-vendor-doc-{}-{nanos}",
            std::process::id()
        ));
        let _guard = TempRepoGuard(repo.clone());
        assert!(fs::create_dir_all(&repo).is_ok());
        assert!(run_isolated_git(&repo, &["init", "-q"]).is_some_and(|o| o.status.success()));

        let vendor_example = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let synth_real = format!("{}{}", "AKIA", "Q9X7M2L5P3R6K8T4");
        commit_repo_file(
            &repo,
            "docs/vendor.md",
            &format!("example = {vendor_example}\n"),
            "vendor example",
        );
        commit_repo_file(
            &repo,
            "docs/guide.md",
            &format!("leaked = {synth_real}\n"),
            "doc real",
        );
        commit_repo_file(
            &repo,
            "src/app.rs",
            &format!("const K: &str = \"{synth_real}\";\n"),
            "prod real",
        );

        let report = scan_git_history(&repo, &GitHistoryScanConfig::default());
        assert!(report.is_ok(), "scan failed: {report:?}");
        if let Ok(rep) = report {
            assert!(
                !rep.findings
                    .iter()
                    .any(|f| f.path == std::path::Path::new("docs/vendor.md"))
            );
            let doc_finding = rep
                .findings
                .iter()
                .find(|f| f.path == std::path::Path::new("docs/guide.md"));
            let prod_finding = rep
                .findings
                .iter()
                .find(|f| f.path == std::path::Path::new("src/app.rs"));
            assert_eq!(
                doc_finding.map(|f| f.confidence),
                Some(uirapia_core::Confidence::Low)
            );
            assert_eq!(
                prod_finding.map(|f| f.confidence),
                Some(uirapia_core::Confidence::High)
            );
        }
    }
}
