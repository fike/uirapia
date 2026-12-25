// SPDX-License-Identifier: Apache-2.0

//! Single-pass workspace discovery, path normalization, exclusion filtering, and safe `Git`
//! diff-based changed-file enumeration.

use std::collections::HashSet;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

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
        if ancestor.join(".git").exists() || ancestor.join("uirapia.toml").is_file() {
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

/// Queries tracked changes (`git diff -z --name-only --relative <git_ref>`) unioned with untracked
/// non-ignored working-tree files (`git ls-files -z --others --exclude-standard`) safely.
pub fn git_changed_rel_paths(
    scan_dir: &Path,
    git_ref: &str,
) -> Result<HashSet<PathBuf>, CoreError> {
    let trimmed_ref = validate_git_ref(git_ref)?;
    let diff_out = Command::new("git")
        .env("LC_ALL", "C")
        .args([
            "--no-pager",
            "-c",
            "core.quotepath=false",
            "-c",
            "core.fsmonitor=false",
            "diff",
            "-z",
            "--name-only",
            "--relative",
            trimmed_ref,
            "--",
        ])
        .current_dir(scan_dir)
        .output()
        .map_err(|err| CoreError::Io(format!("failed invoking `git diff`: {err}")))?;
    if !diff_out.status.success() {
        let stderr = String::from_utf8_lossy(&diff_out.stderr);
        return Err(CoreError::GitCommand(format!(
            "`git diff` failed: {}",
            stderr.trim()
        )));
    }
    let mut set = HashSet::new();
    parse_git_nul_paths(&diff_out.stdout, &mut set);

    let untracked_out = Command::new("git")
        .env("LC_ALL", "C")
        .args([
            "--no-pager",
            "-c",
            "core.quotepath=false",
            "-c",
            "core.fsmonitor=false",
            "ls-files",
            "-z",
            "--others",
            "--exclude-standard",
            "--",
        ])
        .current_dir(scan_dir)
        .output()
        .map_err(|err| CoreError::Io(format!("failed invoking `git ls-files`: {err}")))?;
    if !untracked_out.status.success() {
        let stderr = String::from_utf8_lossy(&untracked_out.stderr);
        return Err(CoreError::GitCommand(format!(
            "`git ls-files` failed: {}",
            stderr.trim()
        )));
    }
    parse_git_nul_paths(&untracked_out.stdout, &mut set);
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
}
