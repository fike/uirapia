// SPDX-License-Identifier: Apache-2.0

//! Single-pass workspace discovery, path normalization, exclusion filtering, and safe `Git`
//! diff-based changed-file enumeration.

use std::collections::HashSet;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};

const MAX_GIT_DIFF_STDOUT_BYTES: usize = 16_777_216;
const MAX_GIT_STDERR_BYTES: usize = 8_192;

const HARDENED_GIT_ENV_REMOVALS: &[&str] = &[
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
    "GIT_EXEC_PATH",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_TEMPLATE_DIR",
];

const HARDENED_GIT_PREFIX_ARGS: &[&str] = &[
    "--no-pager",
    "--literal-pathspecs",
    "-c",
    "core.quotepath=false",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=",
    "-c",
    "core.attributesFile=",
    "-c",
    "protocol.allow=never",
    "-c",
    "core.sshCommand=false",
    "-c",
    "credential.helper=",
    "-c",
    "diff.external=",
    "-c",
    "gpg.program=false",
];

use ignore::WalkBuilder;
use rayon::prelude::*;

use crate::DEFAULT_MAX_FILE_BYTES;
use crate::error::CoreError;
use crate::fs_safe::{has_symlink_between, read_bounded_regular_file};
use crate::text::{LineIndex, decode_text_owned, is_probably_binary};

/// Pre-loaded text file produced once per scan and shared across all engines.
#[derive(Debug, Clone)]
pub struct ScannedFile {
    pub abs_path: PathBuf,
    pub rel_path: PathBuf,
    pub content: String,
    pub line_index: LineIndex,
}

impl ScannedFile {
    pub fn rel_path_str(&self) -> String {
        self.rel_path.to_string_lossy().replace('\\', "/")
    }

    pub fn abs_path_str(&self) -> String {
        self.abs_path.to_string_lossy().replace('\\', "/")
    }

    pub fn extension_str(&self) -> Option<&str> {
        self.rel_path.extension().and_then(|s| s.to_str())
    }

    pub fn extension_lower(&self) -> Option<String> {
        self.extension_str().map(str::to_ascii_lowercase)
    }

    pub fn file_name_str(&self) -> Option<&str> {
        self.rel_path.file_name().and_then(|s| s.to_str())
    }
}

/// Configuration for [`collect_workspace_files`] and [`discover_workspace_candidates`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct WalkConfig {
    pub max_file_bytes: u64,
    pub git_diff_ref: Option<String>,
    pub exclude_prefixes: Vec<String>,
}

impl WalkConfig {
    /// Creates a [`WalkConfig`] initialized with repository defaults.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            git_diff_ref: None,
            exclude_prefixes: Vec::new(),
        }
    }
}

impl Default for WalkConfig {
    fn default() -> Self {
        Self::new()
    }
}

fn should_skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "target"
            | "node_modules"
            | "vendor"
            | "dist"
            | ".horusec"
            | ".venv"
            | "venv"
            | "__pycache__"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
            | ".next"
            | ".beads"
            | "coverage"
    )
}

fn normalize_exclude_segments(raw: &str) -> String {
    raw.trim()
        .replace('\\', "/")
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// Returns `true` when `rel_path` matches any configured exclude path prefix.
///
/// Both `rel_path` and each entry in `exclude_prefixes` are normalized by replacing Windows `\`
/// separators with `/` and stripping empty or `.` path segments.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use uirapia_core::is_path_excluded;
///
/// let excludes = vec![r"testdata\corpus\".to_string(), "./vendor//sub/".to_string()];
/// assert!(is_path_excluded(Path::new("testdata/corpus/a.py"), &excludes));
/// assert!(is_path_excluded(Path::new(r"vendor\sub\lib.js"), &excludes));
/// assert!(!is_path_excluded(Path::new("vendor/sub2/lib.js"), &excludes));
/// ```
#[must_use]
pub fn is_path_excluded(rel_path: &Path, exclude_prefixes: &[String]) -> bool {
    let rel_str = normalize_exclude_segments(&rel_path.to_string_lossy());
    if rel_str.is_empty() {
        return false;
    }
    exclude_prefixes.iter().any(|prefix| {
        let clean = normalize_exclude_segments(prefix);
        !clean.is_empty()
            && (rel_str == clean
                || rel_str
                    .strip_prefix(&clean)
                    .is_some_and(|rest| rest.starts_with('/')))
    })
}

fn normalize_lexical_components(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push(comp);
                }
            }
            Component::Normal(seg) => {
                out.push(seg);
                if fs::symlink_metadata(&out).is_ok_and(|m| m.file_type().is_symlink())
                    && let Ok(canon) = fs::canonicalize(&out)
                {
                    out = canon;
                }
            }
            other => out.push(other),
        }
    }
    if out.as_os_str().is_empty() && !path.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn absolutize_for_root_discovery(initial: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(initial) {
        return canonical;
    }
    let joined = if initial.as_os_str().is_empty() {
        env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    } else if initial.is_relative() {
        env::current_dir().map_or_else(|_| initial.to_path_buf(), |cwd| cwd.join(initial))
    } else {
        initial.to_path_buf()
    };
    let candidate = normalize_lexical_components(&joined);
    let mut tail: Vec<OsString> = Vec::new();
    let mut cursor = Some(candidate.as_path());
    while let Some(path) = cursor {
        if let Ok(canonical) = fs::canonicalize(path) {
            let mut resolved = canonical;
            for segment in tail.into_iter().rev() {
                resolved.push(segment);
            }
            return resolved;
        }
        let Some(name) = path.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        cursor = path.parent();
    }
    candidate
}

/// Discovers the repository or workspace root starting from `start`.
///
/// Walks upward from the canonical path (resolving non-existent relative tails against CWD)
/// until a directory containing `.git` or `uirapia.toml` is found.
#[must_use]
pub fn discover_workspace_root(start: &Path) -> PathBuf {
    let initial = if start.is_file() {
        start
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    } else {
        start
    };
    let canonical = absolutize_for_root_discovery(initial);
    for ancestor in canonical.ancestors() {
        let cfg_candidate = ancestor.join("uirapia.toml");
        if ancestor.join(".git").exists()
            || !matches!(
                fs::symlink_metadata(&cfg_candidate),
                Err(ref err) if err.kind() == std::io::ErrorKind::NotFound
            )
        {
            return ancestor.to_path_buf();
        }
    }
    canonical
}

/// Normalizes a path relative to `root` using forward slashes, rejecting parent (`..`) escapes.
#[must_use]
pub fn normalize_rel_path(root: &Path, full_path: &Path) -> Option<PathBuf> {
    let stripped = full_path.strip_prefix(root).unwrap_or(full_path);
    let mut parts = Vec::new();
    for comp in stripped.components() {
        match comp {
            Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        return full_path
            .file_name()
            .map(|n| PathBuf::from(n.to_string_lossy().into_owned()));
    }
    Some(PathBuf::from(parts.join("/")))
}

/// Validates a user- or tool-supplied Git revision expression before passing it to `git`.
pub fn validate_git_ref(git_ref: &str) -> Result<&str, CoreError> {
    let trimmed = git_ref.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.chars().any(char::is_control) {
        return Err(CoreError::InvalidInput(format!(
            "invalid git ref `{git_ref}`"
        )));
    }
    Ok(trimmed)
}

fn parse_git_nul_paths(stdout: &[u8], out: &mut HashSet<PathBuf>) {
    for raw in stdout.split(|&b| b == b'\0') {
        if raw.is_empty() {
            continue;
        }
        out.insert(PathBuf::from(String::from_utf8_lossy(raw).into_owned()));
    }
}

fn hardened_git_command(scan_dir: &Path) -> Command {
    let null_cfg = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut cmd = Command::new("git");
    cmd.env("LC_ALL", "C")
        .env("LC_MESSAGES", "C")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null_cfg);
    for var in HARDENED_GIT_ENV_REMOVALS {
        cmd.env_remove(var);
    }
    cmd.current_dir(scan_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn build_git_diff_args(trimmed_ref: &str) -> Vec<&str> {
    let mut args = Vec::with_capacity(HARDENED_GIT_PREFIX_ARGS.len() + 9);
    args.extend_from_slice(HARDENED_GIT_PREFIX_ARGS);
    args.extend_from_slice(&[
        "diff",
        "-z",
        "--name-only",
        "--relative",
        "--no-ext-diff",
        "--no-textconv",
        "--no-color",
        trimmed_ref,
        "--",
    ]);
    args
}

fn build_git_ls_files_args() -> Vec<&'static str> {
    let mut args = Vec::with_capacity(HARDENED_GIT_PREFIX_ARGS.len() + 5);
    args.extend_from_slice(HARDENED_GIT_PREFIX_ARGS);
    args.extend_from_slice(&["ls-files", "-z", "--others", "--exclude-standard", "--"]);
    args
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.0.as_mut().and_then(|c| c.stdout.take())
    }

    fn take_stderr(&mut self) -> Option<std::process::ChildStderr> {
        self.0.as_mut().and_then(|c| c.stderr.take())
    }

    fn wait(&mut self) -> std::io::Result<ExitStatus> {
        match self.0.as_mut() {
            Some(child) => {
                let status = child.wait()?;
                self.0 = None;
                Ok(status)
            }
            None => Err(std::io::Error::other("child process already awaited")),
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn read_bounded_bytes<R: Read>(
    mut reader: R,
    max_bytes: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    reader.by_ref().take(limit).read_to_end(&mut buf)?;
    let exceeded = buf.len() > max_bytes;
    if exceeded {
        buf.truncate(max_bytes);
    }
    Ok((buf, exceeded))
}

fn drain_bounded_stderr<R: Read>(mut reader: R, max_bytes: usize) -> String {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(kept.len());
                let take = n.min(remaining);
                if let Some(slice) = chunk.get(..take) {
                    kept.extend_from_slice(slice);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&kept).into_owned()
}

fn run_hardened_git_bounded(
    scan_dir: &Path,
    label: &str,
    args: &[&str],
    max_stdout_bytes: usize,
) -> Result<Vec<u8>, CoreError> {
    let child = hardened_git_command(scan_dir)
        .args(args)
        .spawn()
        .map_err(|err| CoreError::Io(format!("failed invoking `{label}`: {err}")))?;
    let mut guard = ChildGuard::new(child);
    let Some(stdout_pipe) = guard.take_stdout() else {
        return Err(CoreError::Io(format!("failed capturing `{label}` stdout")));
    };
    let stderr_thread = match guard.take_stderr() {
        Some(pipe) => {
            let handle = std::thread::Builder::new()
                .name("uirapia-git-diff-stderr".to_string())
                .spawn(move || drain_bounded_stderr(pipe, MAX_GIT_STDERR_BYTES))
                .map_err(|err| {
                    CoreError::Io(format!("failed spawning `{label}` stderr reader: {err}"))
                })?;
            Some(handle)
        }
        None => None,
    };

    let (stdout_bytes, exceeded) = match read_bounded_bytes(stdout_pipe, max_stdout_bytes) {
        Ok(res) => res,
        Err(err) => {
            drop(guard);
            if let Some(handle) = stderr_thread {
                let _ = handle.join();
            }
            return Err(CoreError::Io(format!(
                "failed reading `{label}` stdout: {err}"
            )));
        }
    };
    if exceeded {
        drop(guard);
        if let Some(handle) = stderr_thread {
            let _ = handle.join();
        }
        return Err(CoreError::GitCommand(format!(
            "`{label}` output exceeded {max_stdout_bytes} byte safety limit"
        )));
    }

    let status = match guard.wait() {
        Ok(status) => status,
        Err(err) => {
            if let Some(handle) = stderr_thread {
                let _ = handle.join();
            }
            return Err(CoreError::Io(format!(
                "failed waiting for `{label}`: {err}"
            )));
        }
    };
    let stderr = stderr_thread.map_or_else(String::new, |h| h.join().unwrap_or_default());
    if !status.success() {
        return Err(CoreError::GitCommand(format!(
            "`{label}` failed: {}",
            stderr.trim()
        )));
    }
    Ok(stdout_bytes)
}

/// Queries tracked changes (`git diff -z --name-only --relative <git_ref>`) unioned with untracked
/// non-ignored working-tree files (`git ls-files -z --others --exclude-standard`) safely.
pub fn git_changed_rel_paths(
    scan_dir: &Path,
    git_ref: &str,
) -> Result<HashSet<PathBuf>, CoreError> {
    let trimmed_ref = validate_git_ref(git_ref)?;
    let diff_args = build_git_diff_args(trimmed_ref);
    let diff_stdout =
        run_hardened_git_bounded(scan_dir, "git diff", &diff_args, MAX_GIT_DIFF_STDOUT_BYTES)?;
    let mut set = HashSet::new();
    parse_git_nul_paths(&diff_stdout, &mut set);

    let ls_args = build_git_ls_files_args();
    let untracked_stdout = run_hardened_git_bounded(
        scan_dir,
        "git ls-files",
        &ls_args,
        MAX_GIT_DIFF_STDOUT_BYTES,
    )?;
    parse_git_nul_paths(&untracked_stdout, &mut set);
    Ok(set)
}

/// Safely loads a single candidate file into a [`ScannedFile`] if it stays contained inside
/// `canonical_root`, fits within `max_bytes`, and decodes as non-binary text.
#[must_use]
pub fn load_scanned_file(
    canonical_root: &Path,
    abs_path: &Path,
    rel_path: PathBuf,
    max_bytes: u64,
) -> Option<ScannedFile> {
    let real = fs::canonicalize(abs_path).ok()?;
    if !real.starts_with(canonical_root) {
        return None;
    }
    let bytes = read_bounded_regular_file(&real, max_bytes, false).ok()?;
    if is_probably_binary(&bytes) {
        return None;
    }
    let content = decode_text_owned(bytes)?;
    Some(ScannedFile {
        abs_path: real,
        rel_path,
        content,
        line_index: LineIndex::lazy(),
    })
}

/// Discovers sorted `(abs_path, rel_path)` workspace candidates without eagerly reading contents.
pub fn discover_workspace_candidates(
    target: &Path,
    cfg: &WalkConfig,
) -> Result<(PathBuf, Vec<(PathBuf, PathBuf)>), CoreError> {
    if !target.exists() {
        return Err(CoreError::InvalidInput(format!(
            "scan path does not exist: {}",
            target.display()
        )));
    }
    if target.is_file() {
        let ws_root = discover_workspace_root(target);
        let abs_input = if target.is_absolute() {
            target.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| CoreError::Io(format!("failed resolving CWD: {e}")))?
                .join(target)
        };
        if has_symlink_between(&ws_root, &abs_input) {
            return Ok((ws_root, Vec::new()));
        }
        let real = fs::canonicalize(&abs_input).map_err(|err| {
            CoreError::Io(format!("failed canonicalizing {}: {err}", target.display()))
        })?;
        if !real.starts_with(&ws_root) {
            return Ok((ws_root, Vec::new()));
        }
        let Some(rel_to_ws) = normalize_rel_path(&ws_root, &real) else {
            return Ok((ws_root, Vec::new()));
        };
        if let Some(git_ref) = &cfg.git_diff_ref {
            let changed = git_changed_rel_paths(&ws_root, git_ref)?;
            if !changed.contains(&rel_to_ws) {
                return Ok((ws_root, Vec::new()));
            }
        }
        return Ok((ws_root, vec![(real, rel_to_ws)]));
    }

    let canonical_root = fs::canonicalize(target).map_err(|err| {
        CoreError::Io(format!(
            "failed to canonicalize {}: {err}",
            target.display()
        ))
    })?;

    let diff_filter = if let Some(git_ref) = &cfg.git_diff_ref {
        Some(git_changed_rel_paths(&canonical_root, git_ref)?)
    } else {
        None
    };

    let mut candidate_paths = Vec::new();
    let mut builder = WalkBuilder::new(&canonical_root);
    builder
        .follow_links(false)
        .hidden(false)
        .max_filesize(Some(cfg.max_file_bytes))
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            if entry.file_type().is_some_and(|ft| ft.is_dir())
                && let Some(name) = entry.file_name().to_str()
            {
                return !should_skip_dir(name);
            }
            true
        });

    for result in builder.build() {
        let Ok(entry) = result else {
            continue;
        };
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let path = entry.into_path();
        let Some(rel_path) = normalize_rel_path(&canonical_root, &path) else {
            continue;
        };
        if is_path_excluded(&rel_path, &cfg.exclude_prefixes) {
            continue;
        }
        if let Some(allowed) = &diff_filter
            && !allowed.contains(&rel_path)
        {
            continue;
        }
        candidate_paths.push((path, rel_path));
    }

    candidate_paths.sort_by(|a, b| a.1.cmp(&b.1));
    Ok((canonical_root, candidate_paths))
}

/// Walks `target` once, enforcing workspace containment (`follow_links(false)`), size caps,
/// binary filtering, and parallel UTF-8/UTF-16 decoding with lazy [`LineIndex`] construction.
pub fn collect_workspace_files(
    target: &Path,
    cfg: &WalkConfig,
) -> Result<Vec<ScannedFile>, CoreError> {
    let (canonical_root, candidate_paths) = discover_workspace_candidates(target, cfg)?;
    let max_bytes = cfg.max_file_bytes;
    let loaded: Vec<ScannedFile> = candidate_paths
        .into_par_iter()
        .filter_map(|(abs_path, rel_path)| {
            load_scanned_file(&canonical_root, &abs_path, rel_path, max_bytes)
        })
        .collect();

    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_isolated_git(dir: &Path, args: &[&str]) {
        let null_cfg = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let out = Command::new("git")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", null_cfg)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
            .args(args)
            .current_dir(dir)
            .output();
        assert!(
            out.as_ref().is_ok_and(|o| o.status.success()),
            "git {args:?} failed: {out:?}"
        );
    }

    #[test]
    fn git_changed_rel_paths_includes_untracked_files_and_respects_gitignore() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = tmp.path();
        run_isolated_git(root, &["init", "-q"]);
        run_isolated_git(root, &["config", "user.email", "ci@uirapia.dev"]);
        run_isolated_git(root, &["config", "user.name", "Uirapia CI"]);

        assert!(fs::create_dir_all(root.join("apps/api")).is_ok());
        assert!(fs::create_dir_all(root.join("ignored_dir")).is_ok());
        assert!(fs::write(root.join(".gitignore"), "ignored.py\nignored_dir/\n").is_ok());
        assert!(fs::write(root.join("README.md"), "# docs\n").is_ok());
        assert!(fs::write(root.join("apps/api/existing.py"), "x = 1\n").is_ok());
        run_isolated_git(root, &["add", "."]);
        run_isolated_git(root, &["commit", "-q", "-m", "chore: initial commit"]);

        assert!(fs::write(root.join("apps/api/existing.py"), "x = 2\n").is_ok());
        assert!(fs::write(root.join("new_root.py"), "eval(user_input)\n").is_ok());
        assert!(fs::write(root.join("apps/api/new_nested.py"), "eval(user_input)\n").is_ok());
        assert!(fs::write(root.join("ignored.py"), "eval(user_input)\n").is_ok());
        assert!(fs::write(root.join("ignored_dir/secret.py"), "eval(user_input)\n").is_ok());

        let changed = git_changed_rel_paths(root, "HEAD");
        assert!(changed.is_ok(), "git_changed_rel_paths failed: {changed:?}");
        if let Ok(paths) = changed {
            assert!(paths.contains(&PathBuf::from("apps/api/existing.py")));
            assert!(paths.contains(&PathBuf::from("new_root.py")));
            assert!(paths.contains(&PathBuf::from("apps/api/new_nested.py")));
            assert!(!paths.contains(&PathBuf::from("README.md")));
            assert!(!paths.contains(&PathBuf::from("ignored.py")));
            assert!(!paths.contains(&PathBuf::from("ignored_dir/secret.py")));
        }

        let sub = git_changed_rel_paths(&root.join("apps/api"), "HEAD");
        assert!(sub.is_ok(), "sub git_changed_rel_paths failed: {sub:?}");
        if let Ok(paths) = sub {
            assert!(paths.contains(&PathBuf::from("existing.py")));
            assert!(paths.contains(&PathBuf::from("new_nested.py")));
            assert!(!paths.contains(&PathBuf::from("new_root.py")));
        }
    }

    #[test]
    fn is_path_excluded_normalizes_backslashes_and_dot_segments() {
        let excludes = vec![
            r"testdata\corpus\".to_string(),
            "./vendor//sub/".to_string(),
            ".".to_string(),
            "   ".to_string(),
        ];
        assert!(is_path_excluded(
            Path::new("testdata/corpus/python/unsafe.py"),
            &excludes
        ));
        assert!(is_path_excluded(Path::new("testdata/corpus"), &excludes));
        assert!(is_path_excluded(Path::new(r"vendor\sub\lib.js"), &excludes));
        assert!(is_path_excluded(Path::new("./vendor//sub/a.js"), &excludes));
        assert!(!is_path_excluded(
            Path::new("vendor/sub2/lib.js"),
            &excludes
        ));
        assert!(!is_path_excluded(Path::new("src/app.py"), &excludes));
        assert!(!is_path_excluded(Path::new("."), &excludes));
    }

    #[test]
    fn is_path_excluded_covers_exact_files_nested_siblings_empty_and_slashes() {
        let exact_file = vec!["vendor/foo.js".to_string()];
        assert!(is_path_excluded(Path::new("vendor/foo.js"), &exact_file));
        assert!(!is_path_excluded(
            Path::new("vendor/foo.js.bak"),
            &exact_file
        ));
        assert!(!is_path_excluded(Path::new("vendor/bar.js"), &exact_file));

        let vendor = vec!["vendor".to_string()];
        assert!(is_path_excluded(Path::new("vendor/a/b.js"), &vendor));
        assert!(!is_path_excluded(Path::new("vendor2/a.js"), &vendor));
        assert!(is_path_excluded(Path::new(r"vendor\a.js"), &vendor));
        assert!(is_path_excluded(Path::new(r"vendor\a\b.js"), &vendor));
        assert!(!is_path_excluded(Path::new(r"vendor2\a.js"), &vendor));

        let empty_and_slashes = vec![
            String::new(),
            "/".to_string(),
            "///".to_string(),
            "   ".to_string(),
            r"\".to_string(),
        ];
        assert!(!is_path_excluded(
            Path::new("src/app.py"),
            &empty_and_slashes
        ));
        assert!(!is_path_excluded(Path::new(""), &empty_and_slashes));
        assert!(!is_path_excluded(Path::new("/"), &empty_and_slashes));
        assert!(!is_path_excluded(Path::new("src/app.py"), &[]));

        let wrapped_slash = vec!["/vendor/".to_string()];
        assert!(is_path_excluded(Path::new("vendor/a.js"), &wrapped_slash));
        assert!(is_path_excluded(
            Path::new("/vendor/a/b.js"),
            &wrapped_slash
        ));
        assert!(is_path_excluded(Path::new("vendor"), &wrapped_slash));
        assert!(!is_path_excluded(Path::new("vendor2/a.js"), &wrapped_slash));

        let wrapped_backslash = vec![r"\vendor\".to_string()];
        assert!(is_path_excluded(
            Path::new(r"vendor\a.js"),
            &wrapped_backslash
        ));
        assert!(is_path_excluded(
            Path::new(r"vendor\a\b.js"),
            &wrapped_backslash
        ));
        assert!(!is_path_excluded(
            Path::new(r"vendor2\a.js"),
            &wrapped_backslash
        ));
    }

    #[test]
    fn hardened_git_args_and_env_scrubbing_match_security_policy() {
        let diff_args = build_git_diff_args("HEAD");
        for required in [
            "--no-pager",
            "--literal-pathspecs",
            "core.quotepath=false",
            "core.fsmonitor=false",
            "core.hooksPath=",
            "core.attributesFile=",
            "protocol.allow=never",
            "core.sshCommand=false",
            "credential.helper=",
            "diff.external=",
            "gpg.program=false",
            "diff",
            "-z",
            "--name-only",
            "--relative",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "HEAD",
        ] {
            assert!(
                diff_args.contains(&required),
                "missing diff arg `{required}`"
            );
        }
        assert_eq!(diff_args.last().copied(), Some("--"));

        let ls_args = build_git_ls_files_args();
        for required in [
            "--no-pager",
            "--literal-pathspecs",
            "core.hooksPath=",
            "protocol.allow=never",
            "ls-files",
            "-z",
            "--others",
            "--exclude-standard",
        ] {
            assert!(
                ls_args.contains(&required),
                "missing ls-files arg `{required}`"
            );
        }
        assert_eq!(ls_args.last().copied(), Some("--"));

        let cmd = hardened_git_command(Path::new("."));
        let envs: std::collections::HashMap<&std::ffi::OsStr, Option<&std::ffi::OsStr>> =
            cmd.get_envs().collect();
        let null_cfg = if cfg!(windows) { "NUL" } else { "/dev/null" };
        for (k, v) in [
            ("LC_ALL", "C"),
            ("LC_MESSAGES", "C"),
            ("GIT_NO_LAZY_FETCH", "1"),
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_CONFIG_GLOBAL", null_cfg),
        ] {
            assert_eq!(
                envs.get(std::ffi::OsStr::new(k)).copied().flatten(),
                Some(std::ffi::OsStr::new(v)),
                "env `{k}` mismatch"
            );
        }
        for removed in HARDENED_GIT_ENV_REMOVALS {
            assert_eq!(
                envs.get(std::ffi::OsStr::new(removed)).copied(),
                Some(None),
                "env `{removed}` must be explicitly removed"
            );
        }
    }

    #[test]
    fn bounded_stream_readers_and_git_runner_enforce_exact_limits() {
        assert_eq!(
            read_bounded_bytes(std::io::Cursor::new(b"ab"), 2).ok(),
            Some((b"ab".to_vec(), false))
        );
        assert_eq!(
            read_bounded_bytes(std::io::Cursor::new(b"abc"), 2).ok(),
            Some((b"ab".to_vec(), true))
        );
        assert_eq!(
            read_bounded_bytes(std::io::Cursor::new(b"a"), 2).ok(),
            Some((b"a".to_vec(), false))
        );

        let large_err = vec![b'e'; 9_000];
        let drained = drain_bounded_stderr(std::io::Cursor::new(large_err), 16);
        assert_eq!(drained, "e".repeat(16));
        let exact_err = vec![b'x'; 16];
        assert_eq!(
            drain_bounded_stderr(std::io::Cursor::new(exact_err), 16),
            "x".repeat(16)
        );
        assert_eq!(drain_bounded_stderr(std::io::Cursor::new(b"hi"), 16), "hi");

        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = tmp.path();
        run_isolated_git(root, &["init", "-q"]);
        run_isolated_git(root, &["config", "user.email", "ci@uirapia.dev"]);
        run_isolated_git(root, &["config", "user.name", "Uirapia CI"]);
        assert!(fs::write(root.join("long_name.py"), "x = 1\n").is_ok());
        run_isolated_git(root, &["add", "."]);
        run_isolated_git(root, &["commit", "-q", "-m", "init"]);
        assert!(fs::write(root.join("long_name.py"), "x = 2\n").is_ok());

        let diff_args = build_git_diff_args("HEAD");
        let capped = run_hardened_git_bounded(root, "git diff", &diff_args, 2);
        assert!(
            matches!(capped, Err(CoreError::GitCommand(ref msg)) if msg.contains("safety limit")),
            "expected safety-limit error, got {capped:?}"
        );

        let bad_args = build_git_diff_args("nonexistent_ref_xyz");
        let failed = run_hardened_git_bounded(root, "git diff", &bad_args, 1024);
        assert!(
            matches!(
                failed,
                Err(CoreError::GitCommand(ref msg))
                    if msg.contains("failed:")
                        && (msg.contains("bad revision")
                            || msg.contains("unknown revision")
                            || msg.contains("ambiguous argument"))
            ),
            "expected git failure error with stderr, got {failed:?}"
        );
    }

    #[test]
    fn scripted_stderr_handles_interrupted_and_child_guard_drop_kills_child() {
        struct ScriptedReader {
            steps: std::collections::VecDeque<std::io::Result<&'static [u8]>>,
        }
        impl Read for ScriptedReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.steps.pop_front() {
                    Some(Ok(bytes)) => {
                        let n = bytes.len().min(buf.len());
                        if let (Some(dst), Some(src)) = (buf.get_mut(..n), bytes.get(..n)) {
                            dst.copy_from_slice(src);
                        }
                        Ok(n)
                    }
                    Some(Err(err)) => Err(err),
                    None => Ok(0),
                }
            }
        }
        let scripted = ScriptedReader {
            steps: std::collections::VecDeque::from([
                Ok(b"ab".as_slice()),
                Err(std::io::Error::from(std::io::ErrorKind::Interrupted)),
                Ok(b"cd".as_slice()),
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe)),
                Ok(b"ef".as_slice()),
            ]),
        };
        assert_eq!(drain_bounded_stderr(scripted, 16), "abcd");

        #[cfg(unix)]
        if let Ok(child) = Command::new("sleep").arg("30").spawn() {
            let pid = child.id();
            let guard = ChildGuard::new(child);
            drop(guard);
            let alive = Command::new("kill")
                .args(["-0", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if alive {
                let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
            }
            assert!(!alive, "ChildGuard::drop must kill and reap running child");
        }
    }

    #[test]
    fn discover_workspace_root_stops_at_non_regular_or_broken_symlink_config() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let outer = tmp
            .path()
            .canonicalize()
            .unwrap_or_else(|_| tmp.path().to_path_buf());
        assert!(fs::write(outer.join("uirapia.toml"), "[scan]\nfail_on = \"low\"\n").is_ok());

        let dir_case = outer.join("dir_case");
        let dir_src = dir_case.join("src");
        assert!(fs::create_dir_all(&dir_src).is_ok());
        assert!(fs::create_dir(dir_case.join("uirapia.toml")).is_ok());
        let dir_file = dir_src.join("app.py");
        assert!(fs::write(&dir_file, "x = 1\n").is_ok());
        assert_eq!(discover_workspace_root(&dir_file), dir_case);
        assert!(crate::UirapiaConfig::load_from_root(&dir_case).is_err());

        #[cfg(unix)]
        {
            let link_case = outer.join("link_case");
            let link_src = link_case.join("src");
            assert!(fs::create_dir_all(&link_src).is_ok());
            assert!(
                std::os::unix::fs::symlink(
                    "/nonexistent-uirapia-broken-config-target",
                    link_case.join("uirapia.toml")
                )
                .is_ok()
            );
            let link_file = link_src.join("app.py");
            assert!(fs::write(&link_file, "x = 1\n").is_ok());
            assert_eq!(discover_workspace_root(&link_file), link_case);
            assert!(matches!(
                crate::UirapiaConfig::load_from_root(&link_case),
                Err(CoreError::SymlinkRejected(_))
            ));
        }
    }
}
