// SPDX-License-Identifier: Apache-2.0

//! Shared workspace resolution, configuration loading, rule aggregation, and default root-file
//! lookup helpers shared across CLI subcommands, `LSP`, and `MCP`.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use uirapia_core::{
    DEFAULT_MAX_FILE_BYTES, RuleMetadata, UirapiaConfig, WalkConfig, discover_workspace_candidates,
    discover_workspace_root, normalize_rel_path,
};

pub(crate) const DEFAULT_ADVISORY_CACHE_FILENAME: &str = ".uirapia-advisories.json";
pub(crate) const DEFAULT_BASELINE_FILENAME: &str = ".uirapia-baseline.json";

#[derive(Debug, Clone)]
pub(crate) enum ScanError {
    ConfigOrInput(String),
    Engine(String),
}

/// Aggregates metadata from all four built-in Uirapia engines.
pub(crate) fn all_builtin_rules() -> Vec<RuleMetadata> {
    let mut rules = uirapia_sast::builtin_rules();
    rules.extend(uirapia_secrets::builtin_rules());
    rules.extend(uirapia_sca::builtin_rules());
    rules.extend(uirapia_iac::builtin_rules());
    rules
}

/// Resolves declarative YAML custom SAST rules from workspace `uirapia.toml` (`[rules].dirs`,
/// strictly confined to `ws_root`) and explicit `--rules` operator paths.
pub(crate) fn resolve_custom_rules(
    ws_root: Option<&Path>,
    repo_cfg: Option<&UirapiaConfig>,
    cli_paths: &[PathBuf],
) -> Result<(uirapia_sast::CustomRuleSet, Vec<RuleMetadata>), ScanError> {
    let confined_paths: Vec<PathBuf> = repo_cfg
        .map(|cfg| cfg.rules.dirs.iter().map(PathBuf::from).collect())
        .unwrap_or_default();
    let custom = uirapia_sast::CustomRuleSet::load_combined(ws_root, &confined_paths, cli_paths)
        .map_err(ScanError::ConfigOrInput)?;

    let mut active_rules = all_builtin_rules();
    let builtin_ids: HashSet<String> = active_rules
        .iter()
        .map(|r| r.id.to_ascii_lowercase())
        .collect();
    for meta in custom.metadata() {
        if builtin_ids.contains(&meta.id.to_ascii_lowercase()) {
            return Err(ScanError::ConfigOrInput(format!(
                "custom rule `{}` collides with a built-in Uirapia rule ID",
                meta.id
            )));
        }
        active_rules.push(meta.clone());
    }
    Ok((custom, active_rules))
}

fn resolve_default_root_file(
    anchor: &Path,
    filename: &str,
    explicit: Option<&Path>,
) -> Option<PathBuf> {
    explicit.map(Path::to_path_buf).or_else(|| {
        let parent_root = anchor.parent().map(discover_workspace_root);
        if let Some(root) = parent_root {
            let p = root.join(filename);
            if p.is_file() {
                return Some(p);
            }
        }
        env::current_dir()
            .ok()
            .map(|cwd| cwd.join(filename))
            .filter(|p| p.is_file())
    })
}

pub(crate) fn resolve_default_advisory_db(
    anchor: &Path,
    explicit: Option<&Path>,
) -> Option<PathBuf> {
    resolve_default_root_file(anchor, DEFAULT_ADVISORY_CACHE_FILENAME, explicit)
}

pub(crate) fn resolve_default_baseline(anchor: &Path, explicit: Option<&Path>) -> Option<PathBuf> {
    resolve_default_root_file(anchor, DEFAULT_BASELINE_FILENAME, explicit)
}

pub(crate) fn workspace_display_name(ws_root: &Path, canonical_root: &Path) -> String {
    ws_root
        .file_name()
        .or_else(|| canonical_root.file_name())
        .map_or_else(
            || "workspace".to_string(),
            |n| n.to_string_lossy().into_owned(),
        )
}

pub(crate) struct PreparedTarget {
    pub(crate) ws_root: PathBuf,
    pub(crate) canonical_root: PathBuf,
    pub(crate) candidate_paths: Vec<(PathBuf, PathBuf)>,
    pub(crate) exclude_prefixes: Vec<String>,
    pub(crate) single_file_rel: Option<PathBuf>,
    pub(crate) repo_cfg: UirapiaConfig,
    pub(crate) max_file_bytes: u64,
    pub(crate) resolved_advisory_db: Option<PathBuf>,
    pub(crate) resolved_baseline: Option<PathBuf>,
}

pub(crate) fn prepare_target(
    target: &Path,
    diff_ref: Option<&str>,
    advisory_db_path: Option<&Path>,
    baseline_path: Option<&Path>,
) -> Result<PreparedTarget, ScanError> {
    if !target.exists() {
        return Err(ScanError::ConfigOrInput(format!(
            "scan path does not exist: {}",
            target.display()
        )));
    }
    let ws_root = discover_workspace_root(target);
    let repo_cfg = UirapiaConfig::load_from_root(&ws_root)
        .map_err(|e| ScanError::ConfigOrInput(e.to_string()))?;
    let max_file_bytes = repo_cfg
        .scan
        .max_file_bytes
        .unwrap_or(DEFAULT_MAX_FILE_BYTES);
    let canonical_target = fs::canonicalize(target).ok();
    let scanning_root = canonical_target.as_deref() == Some(ws_root.as_path());
    let single_file_rel = if target.is_file() {
        canonical_target
            .as_deref()
            .and_then(|real| normalize_rel_path(&ws_root, real))
    } else {
        None
    };
    let exclude_prefixes = if scanning_root {
        repo_cfg.scan.exclude.clone()
    } else {
        Vec::new()
    };
    let mut walk_cfg = WalkConfig::new();
    walk_cfg.max_file_bytes = max_file_bytes;
    walk_cfg.git_diff_ref = diff_ref.map(str::to_owned);
    walk_cfg.exclude_prefixes.clone_from(&exclude_prefixes);
    let (canonical_root, candidate_paths) = discover_workspace_candidates(target, &walk_cfg)
        .map_err(|err| {
            if err.is_config_or_input() {
                ScanError::ConfigOrInput(err.to_string())
            } else {
                ScanError::Engine(err.to_string())
            }
        })?;
    let resolved_advisory_db = advisory_db_path.map(Path::to_path_buf).or_else(|| {
        let candidate = ws_root.join(DEFAULT_ADVISORY_CACHE_FILENAME);
        candidate.is_file().then_some(candidate)
    });
    let resolved_baseline = baseline_path.map(Path::to_path_buf).or_else(|| {
        let candidate = ws_root.join(DEFAULT_BASELINE_FILENAME);
        candidate.is_file().then_some(candidate)
    });

    Ok(PreparedTarget {
        ws_root,
        canonical_root,
        candidate_paths,
        exclude_prefixes,
        single_file_rel,
        repo_cfg,
        max_file_bytes,
        resolved_advisory_db,
        resolved_baseline,
    })
}
