// SPDX-License-Identifier: Apache-2.0

//! Bounded-memory streaming scanner over `.git` commit history diffs (`--git-history`).

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read};
use std::num::NonZeroUsize;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};

use uirapia_core::{
    CweId, EngineKind, Finding, LineIndex, compute_fingerprint, compute_secret_fingerprint_v2,
    is_path_excluded, redact_secret, validate_git_ref,
};

use crate::{
    CompiledScanner, SCANNER, build_redaction_spans, collect_secret_hits, redacted_line_snippet,
};

/// Default commit traversal cap when `--git-history` is enabled without `--max-commits`.
pub const DEFAULT_MAX_HISTORY_COMMITS: usize = 500;

const STREAM_BUF_CAPACITY: usize = 64 * 1024;
const MAX_DIFF_LINE_BYTES: usize = 64 * 1024;
const MAX_HUNK_BYTES: usize = 256 * 1024;
const MAX_STDERR_BYTES: u64 = 8 * 1024;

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

                self.findings.push(Finding {
                    rule_id: hit.spec.id.to_string(),
                    engine: EngineKind::Secrets,
                    severity: hit.spec.severity,
                    confidence: hit.spec.confidence,
                    cwe: CweId::new(798),
                    owasp: Some(hit.spec.owasp.to_string()),
                    message,
                    remediation: Some(hit.spec.remediation.to_string()),
                    path: rel_path.clone(),
                    start,
                    end_line: Some(start.line),
                    snippet,
                    fingerprint,
                    legacy_fingerprint,
                    reachable: None,
                    epss: None,
                    epss_percentile: None,
                    kev: None,
                    purl: None,
                    vex_status: None,
                });
            }
        }

        self.hunk.clear_with_overlap(keep_overlap);
    }

    fn handle_line(&mut self, raw_line: &[u8]) {
        if let Some(rest) = raw_line.strip_prefix(b"\x1e") {
            self.flush_hunk(false);
            self.in_hunk = false;
            self.current_rel_path = None;
            let header = String::from_utf8_lossy(rest);
            let mut parts = header.splitn(2, '\x1f');
            self.commit.hash = parts.next().unwrap_or("").trim().to_string();
            self.commit.date = parts.next().unwrap_or("").trim().to_string();
            self.commits_scanned += 1;
            return;
        }

        if raw_line.starts_with(b"diff --git ") {
            self.flush_hunk(false);
            self.in_hunk = false;
            self.current_rel_path = None;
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

        if raw_line.starts_with(b"@@ ") {
            self.flush_hunk(false);
            let header = String::from_utf8_lossy(raw_line);
            self.next_new_line = parse_hunk_new_start(header.as_ref()).unwrap_or(1).max(1);
            self.in_hunk = true;
            return;
        }

        if self.in_hunk
            && let Some(added) = raw_line.strip_prefix(b"+")
        {
            if self.current_rel_path.is_some() {
                let line_no = NonZeroUsize::new(self.next_new_line).unwrap_or(NonZeroUsize::MIN);
                let text = String::from_utf8_lossy(added);
                self.hunk.push_line(line_no, text.as_ref());
                if self.hunk.byte_len() >= MAX_HUNK_BYTES {
                    self.flush_hunk(true);
                }
            }
            self.next_new_line = self.next_new_line.saturating_add(1);
        }
    }
}

/// Returns `true` when `path` resides inside a `.git` working tree or bare repository without
/// spawning a subprocess or invoking a shell.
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
pub fn is_not_a_git_repository_error(err: &str) -> bool {
    err.to_ascii_lowercase().contains("not a git repository")
}

/// Streams `git log -p -U0` line-by-line with bounded memory and returns redacted secret findings.
pub fn scan_git_history(
    scan_dir: &Path,
    config: &GitHistoryScanConfig,
) -> Result<GitHistoryReport, String> {
    let Some(scanner) = SCANNER.as_ref() else {
        return Ok(GitHistoryReport::default());
    };

    let args = build_git_log_args(config)?;
    let mut child = Command::new("git")
        .env("LC_ALL", "C")
        .env("LC_MESSAGES", "C")
        .args(&args)
        .current_dir(scan_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed invoking `git log`: {err}"))?;

    let Some(stdout) = child.stdout.take() else {
        return Err("failed capturing `git log` stdout".to_string());
    };
    let stderr_handle = child.stderr.take();
    let guard = ChildGuard::new(child);

    let mut reader = BufReader::with_capacity(STREAM_BUF_CAPACITY, stdout);
    let mut raw_line = Vec::with_capacity(1024);
    let mut state = StreamState::new(scanner, &config.exclude_prefixes);

    while read_bounded_line(&mut reader, &mut raw_line)
        .map_err(|err| format!("failed reading `git log` stream: {err}"))?
    {
        state.handle_line(&raw_line);
    }
    state.flush_hunk(false);

    let status = guard
        .wait()
        .map_err(|err| format!("failed waiting for `git log`: {err}"))?;
    if !status.success() {
        let stderr = read_bounded_stderr(stderr_handle);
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
        "log.showSignature=false".to_string(),
        "-c".to_string(),
        "gpg.program=false".to_string(),
        "-c".to_string(),
        "core.attributesFile=".to_string(),
        "-c".to_string(),
        "log.mailmap=false".to_string(),
        "log".to_string(),
        "-p".to_string(),
        "--no-color".to_string(),
        "--no-ext-diff".to_string(),
        "--no-textconv".to_string(),
        "--no-show-signature".to_string(),
        "--relative".to_string(),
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

fn read_bounded_stderr(stderr: Option<std::process::ChildStderr>) -> String {
    let Some(pipe) = stderr else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = pipe.take(MAX_STDERR_BYTES).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn is_empty_repo_stderr(stderr: &str) -> bool {
    stderr.contains("does not have any commits yet")
}

fn normalize_diff_target_path(raw_target: &str, exclude_prefixes: &[String]) -> Option<PathBuf> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() || trimmed == "/dev/null" {
        return None;
    }
    let rel_raw = trimmed.strip_prefix("b/").unwrap_or(trimmed);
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
        let mut cmd = std::process::Command::new("git");
        cmd.args(args)
            .current_dir(repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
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

        assert!(!is_git_repository(&plain));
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
            "log.showSignature=false",
            "gpg.program=false",
            "core.attributesFile=",
            "log.mailmap=false",
        ] {
            assert!(
                args.windows(2).any(|w| w == ["-c", pair]),
                "missing `-c {pair}` in {args:?}"
            );
        }
        assert!(
            args.get(log_idx..)
                .is_some_and(|tail| tail.iter().any(|a| a == "--no-show-signature")),
            "missing `--no-show-signature` after `log`: {args:?}"
        );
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
        let Ok(mut child) = std::process::Command::new("git")
            .args(["hash-object", "-t", "commit", "-w", "--stdin"])
            .current_dir(repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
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
}
