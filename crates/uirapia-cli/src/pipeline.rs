// SPDX-License-Identifier: Apache-2.0

//! Single-pass multi-engine scan orchestration, cross-engine secret scrubbing, `uirapia.toml`
//! policy resolution, and confined `MCP`/`LSP` backend glue.

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::SystemTime;

use rayon::prelude::*;
use uirapia_core::{
    Baseline, DEFAULT_MAX_ADVISORY_AGE_HOURS, DEFAULT_MAX_FILE_BYTES, Finding, GitHistoryMode,
    LineIndex, MAX_BASELINE_BYTES, RuleMetadata, SbomReport, ScanAdvisoriesStatus, ScannedFile,
    Severity, UirapiaConfig, WalkConfig, discover_workspace_candidates, discover_workspace_root,
    load_scanned_file, normalize_rel_path, sort_findings_deterministic,
};
use uirapia_mcp::{McpBackend, McpScanOutcome, TriageVexRequest};
use uirapia_sarif::{
    build_cyclonedx_bom_with_baseline, build_openvex_document, to_cyclonedx_json_pretty,
    to_openvex_json_pretty,
};

#[derive(Debug, Clone)]
pub(crate) enum ScanError {
    ConfigOrInput(String),
    Engine(String),
}

/// Options controlling a full workspace or single-file scan.
#[derive(Debug, Clone, Default)]
pub(crate) struct ScanInvocation {
    pub(crate) target: PathBuf,
    pub(crate) fail_on_override: Option<Severity>,
    pub(crate) diff_ref: Option<String>,
    pub(crate) baseline_path: Option<PathBuf>,
    pub(crate) advisory_db_path: Option<PathBuf>,
    pub(crate) collect_sbom: bool,
    pub(crate) git_history: bool,
    pub(crate) git_history_mode: Option<GitHistoryMode>,
    pub(crate) max_commits: Option<usize>,
    pub(crate) custom_rule_paths: Vec<PathBuf>,
    pub(crate) require_fresh_advisories: bool,
    pub(crate) max_advisory_age_hours: Option<u64>,
}

/// Summary returned by [`execute_scan`].
#[derive(Debug)]
pub(crate) struct ScanReport {
    pub(crate) findings: Vec<Finding>,
    pub(crate) files_scanned: usize,
    pub(crate) history_commits_scanned: usize,
    pub(crate) suppressed_count: usize,
    pub(crate) effective_fail_on: Severity,
    pub(crate) workspace_name: String,
    pub(crate) sbom_report: SbomReport,
    pub(crate) loaded_baseline: Option<Baseline>,
    pub(crate) active_rules: Vec<RuleMetadata>,
    pub(crate) advisories_status: Option<ScanAdvisoriesStatus>,
    pub(crate) git_history_ran: bool,
    pub(crate) git_history_skipped_note: Option<String>,
}

/// Output returned by [`generate_workspace_sbom`].
#[derive(Debug)]
pub(crate) struct SbomOutput {
    pub(crate) workspace_name: String,
    pub(crate) report: SbomReport,
    pub(crate) loaded_baseline: Option<Baseline>,
    pub(crate) files_scanned: usize,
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

const MAX_CACHED_LSP_WORKSPACES: usize = 16;
const MAX_WATCHED_RULE_DIR_DEPTH: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryStamp {
    Missing,
    File {
        len: u64,
        modified: Option<SystemTime>,
    },
    Dir {
        modified: Option<SystemTime>,
    },
    Other,
}

impl EntryStamp {
    fn capture(path: &Path) -> Self {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return Self::Missing;
        };
        let modified = meta.modified().ok();
        if meta.file_type().is_symlink() {
            Self::Other
        } else if meta.is_file() {
            Self::File {
                len: meta.len(),
                modified,
            }
        } else if meta.is_dir() {
            Self::Dir { modified }
        } else {
            Self::Other
        }
    }
}

fn is_yaml_rule_file(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
}

fn normalize_lexical_confined(canonical_root: &Path, raw: &str) -> Option<PathBuf> {
    let candidate = Path::new(raw);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        canonical_root.join(candidate)
    };
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            Component::CurDir => {}
            other => normalized.push(other),
        }
    }
    normalized.starts_with(canonical_root).then_some(normalized)
}

fn collect_dir_rule_stamps(
    canonical_root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<(PathBuf, EntryStamp)>,
) {
    if depth > MAX_WATCHED_RULE_DIR_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    children.sort();
    for child in children {
        let stamp = EntryStamp::capture(&child);
        if matches!(stamp, EntryStamp::Other) {
            out.push((child, stamp));
            continue;
        }
        if matches!(stamp, EntryStamp::Dir { .. }) {
            if fs::canonicalize(&child).is_ok_and(|real| real.starts_with(canonical_root)) {
                out.push((child.clone(), stamp));
                collect_dir_rule_stamps(canonical_root, &child, depth + 1, out);
            }
        } else if is_yaml_rule_file(&child) {
            out.push((child, stamp));
        }
    }
}

fn collect_watched_rule_entries(
    ws_root: &Path,
    rule_dirs: &[String],
) -> Vec<(PathBuf, EntryStamp)> {
    let canonical_root = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
    let mut out = Vec::new();
    for raw in rule_dirs {
        let Some(confined) = normalize_lexical_confined(&canonical_root, raw) else {
            continue;
        };
        let stamp = EntryStamp::capture(&confined);
        out.push((confined.clone(), stamp.clone()));
        if matches!(stamp, EntryStamp::Dir { .. })
            && fs::canonicalize(&confined).is_ok_and(|real| real.starts_with(&canonical_root))
        {
            collect_dir_rule_stamps(&canonical_root, &confined, 0, &mut out);
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

const MAX_LSP_ADVISORY_CACHE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone)]
struct LspWorkspaceSnapshot {
    config: Option<UirapiaConfig>,
    custom_rules: Option<uirapia_sast::CustomRuleSet>,
    baseline: Option<Baseline>,
    advisories: std::sync::Arc<[uirapia_sca::AdvisoryEntry]>,
}

#[derive(Debug, Clone)]
struct CachedWorkspaceRules {
    config_path: PathBuf,
    config_stamp: EntryStamp,
    config: Option<UirapiaConfig>,
    custom_rules: Option<uirapia_sast::CustomRuleSet>,
    watched_entries: Vec<(PathBuf, EntryStamp)>,
    baseline_path: PathBuf,
    baseline_stamp: EntryStamp,
    baseline: Option<Baseline>,
    advisories_path: PathBuf,
    advisories_stamp: EntryStamp,
    advisories: std::sync::Arc<[uirapia_sca::AdvisoryEntry]>,
}

impl CachedWorkspaceRules {
    fn load(ws_root: &Path) -> Self {
        let config_path = ws_root.join("uirapia.toml");
        let config_stamp = EntryStamp::capture(&config_path);
        let config = UirapiaConfig::load_from_root(ws_root).ok();
        let watched_entries = config
            .as_ref()
            .map(|cfg| collect_watched_rule_entries(ws_root, &cfg.rules.dirs))
            .unwrap_or_default();
        let custom_rules = config
            .as_ref()
            .and_then(|cfg| resolve_custom_rules(Some(ws_root), Some(cfg), &[]).ok())
            .map(|(set, _)| set);
        let baseline_path = ws_root.join(".uirapia-baseline.json");
        let baseline_stamp = EntryStamp::capture(&baseline_path);
        let baseline = match &baseline_stamp {
            EntryStamp::File { len, .. } if *len <= MAX_BASELINE_BYTES => {
                Baseline::load(&baseline_path).ok()
            }
            _ => None,
        };
        let advisories_path = ws_root.join(crate::advisories_cmd::DEFAULT_ADVISORY_CACHE_FILENAME);
        let advisories_stamp = EntryStamp::capture(&advisories_path);
        let advisories_vec = match &advisories_stamp {
            EntryStamp::File { len, .. } if *len <= MAX_LSP_ADVISORY_CACHE_BYTES => {
                uirapia_sca::load_advisory_entries(Some(&advisories_path))
                    .unwrap_or_else(|_| uirapia_sca::builtin_advisories())
            }
            _ => uirapia_sca::builtin_advisories(),
        };
        let advisories: std::sync::Arc<[uirapia_sca::AdvisoryEntry]> =
            std::sync::Arc::from(advisories_vec);
        Self {
            config_path,
            config_stamp,
            config,
            custom_rules,
            watched_entries,
            baseline_path,
            baseline_stamp,
            baseline,
            advisories_path,
            advisories_stamp,
            advisories,
        }
    }

    fn is_fresh(&self) -> bool {
        if EntryStamp::capture(&self.config_path) != self.config_stamp {
            return false;
        }
        if EntryStamp::capture(&self.baseline_path) != self.baseline_stamp {
            return false;
        }
        if EntryStamp::capture(&self.advisories_path) != self.advisories_stamp {
            return false;
        }
        self.watched_entries
            .iter()
            .all(|(path, expected)| EntryStamp::capture(path) == *expected)
    }

    fn snapshot(&self) -> LspWorkspaceSnapshot {
        LspWorkspaceSnapshot {
            config: self.config.clone(),
            custom_rules: self.custom_rules.clone(),
            baseline: self.baseline.clone(),
            advisories: std::sync::Arc::clone(&self.advisories),
        }
    }
}

#[derive(Debug, Default)]
struct LspRuleCacheState {
    workspaces: HashMap<PathBuf, CachedWorkspaceRules>,
    #[cfg(test)]
    reloads: usize,
    #[cfg(test)]
    hits: usize,
}

/// Stateful document scanner for `uirapia lsp` that caches resolved `UirapiaConfig`, compiled
/// [`uirapia_sast::CustomRuleSet`], `.uirapia-baseline.json`, and `.uirapia-advisories.json`
/// per workspace until configuration, rule, baseline, or advisory files change.
#[derive(Debug, Default)]
pub(crate) struct LspDocumentScanner {
    cache: Mutex<LspRuleCacheState>,
}

impl LspDocumentScanner {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn workspace_snapshot(&self, ws_root: &Path) -> LspWorkspaceSnapshot {
        let cache_key = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
        let mut state = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = state.workspaces.get(&cache_key)
            && entry.is_fresh()
        {
            let cached = entry.snapshot();
            #[cfg(test)]
            {
                state.hits += 1;
            }
            return cached;
        }
        if state.workspaces.len() >= MAX_CACHED_LSP_WORKSPACES
            && !state.workspaces.contains_key(&cache_key)
        {
            state.workspaces.clear();
        }
        let fresh = CachedWorkspaceRules::load(&cache_key);
        let result = fresh.snapshot();
        state.workspaces.insert(cache_key, fresh);
        #[cfg(test)]
        {
            state.reloads += 1;
        }
        result
    }

    #[cfg(test)]
    pub(crate) fn cache_stats(&self) -> (usize, usize) {
        let state = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        (state.reloads, state.hits)
    }

    #[cfg(test)]
    pub(crate) fn cached_config(&self, ws_root: &Path) -> Option<UirapiaConfig> {
        let cache_key = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
        let state = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .workspaces
            .get(&cache_key)
            .and_then(|entry| entry.config.clone())
    }

    pub(crate) fn scan_document(&self, path: &Path, text: &str) -> Vec<Finding> {
        let ws_root = discover_lsp_workspace_root(path);
        let rel_path = resolve_lsp_rel_path(&ws_root, path);
        let snapshot = self.workspace_snapshot(&ws_root);
        let max_file_bytes = snapshot
            .config
            .as_ref()
            .and_then(|cfg| cfg.scan.max_file_bytes)
            .unwrap_or(DEFAULT_MAX_FILE_BYTES);
        if (text.len() as u64) > max_file_bytes {
            return Vec::new();
        }
        if snapshot
            .config
            .as_ref()
            .is_some_and(|cfg| uirapia_core::is_path_excluded(&rel_path, &cfg.scan.exclude))
        {
            return Vec::new();
        }
        let file = ScannedFile {
            abs_path: path.to_path_buf(),
            rel_path,
            content: text.to_string(),
            line_index: LineIndex::new(text),
        };
        let mut out = uirapia_sast::scan_file_with_custom(&file, snapshot.custom_rules.as_ref());
        out.extend(uirapia_secrets::scan_file(&file));
        out.extend(uirapia_iac::scan_file(&file));
        if uirapia_sca::is_sca_lockfile(&file) {
            out.extend(uirapia_sca::scan_lockfile_with_advisories(
                &file,
                &snapshot.advisories,
            ));
        }
        scrub_cross_engine_snippets(&mut out);
        let sorted = dedup_and_sort(out);
        if let Some(baseline) = &snapshot.baseline {
            baseline.filter_findings(sorted).0
        } else {
            sorted
        }
    }
}

fn resolve_lsp_rel_path(ws_root: &Path, path: &Path) -> PathBuf {
    normalize_rel_path(ws_root, path)
        .or_else(|| {
            fs::canonicalize(path)
                .ok()
                .and_then(|canon| normalize_rel_path(ws_root, &canon))
        })
        .or_else(|| {
            let mut tail_rev = Vec::new();
            for anc in path.ancestors() {
                if anc.exists() {
                    let canon_anc = fs::canonicalize(anc).ok()?;
                    let mut rebased = canon_anc;
                    for seg in tail_rev.into_iter().rev() {
                        rebased.push(seg);
                    }
                    return normalize_rel_path(ws_root, &rebased);
                }
                if let Some(name) = anc.file_name() {
                    tail_rev.push(name.to_os_string());
                } else {
                    break;
                }
            }
            None
        })
        .unwrap_or_else(|| PathBuf::from("document"))
}

fn discover_lsp_workspace_root(path: &Path) -> PathBuf {
    let mut cur = if path.exists() {
        discover_workspace_root(path)
    } else if let Some(existing) = path.ancestors().find(|a| a.exists()) {
        discover_workspace_root(existing)
    } else {
        discover_workspace_root(path)
    };
    while cur.join(".git").is_file() && !cur.join("uirapia.toml").is_file() {
        let Some(parent) = cur.parent() else {
            break;
        };
        let next = discover_workspace_root(parent);
        if next == cur || (!next.join("uirapia.toml").is_file() && !next.join(".git").exists()) {
            break;
        }
        cur = next;
    }
    cur
}

/// Scans an in-memory document (used by `uirapia lsp` on `didOpen`/`didChange`/`didSave`).
pub(crate) fn scan_in_memory_document(path: &Path, text: &str) -> Vec<Finding> {
    static GLOBAL_LSP_SCANNER: OnceLock<LspDocumentScanner> = OnceLock::new();
    GLOBAL_LSP_SCANNER
        .get_or_init(LspDocumentScanner::new)
        .scan_document(path, text)
}

pub(crate) fn scrub_cross_engine_snippets(findings: &mut [Finding]) {
    for finding in findings {
        if let Some(snippet) = finding.snippet.take() {
            finding.snippet = Some(uirapia_secrets::scrub_secrets(&snippet));
        }
        finding.message = uirapia_secrets::scrub_secrets(&finding.message);
    }
}

pub(crate) fn dedup_and_sort(findings: Vec<Finding>) -> Vec<Finding> {
    let mut seen = HashSet::new();
    let mut unique: Vec<Finding> = findings
        .into_iter()
        .filter(|f| seen.insert(f.fingerprint.clone()))
        .collect();
    sort_findings_deterministic(&mut unique);
    unique
}

#[derive(Default)]
struct StreamAcc {
    files_scanned: usize,
    findings: Vec<Finding>,
    sbom_report: SbomReport,
}

fn scan_non_sca_engines(
    file: &ScannedFile,
    custom_rules: &uirapia_sast::CustomRuleSet,
) -> Vec<Finding> {
    let mut local = uirapia_sast::scan_file_with_custom(file, Some(custom_rules));
    local.extend(uirapia_secrets::scan_file(file));
    local.extend(uirapia_iac::scan_file(file));
    scrub_cross_engine_snippets(&mut local);
    local
}

fn observe_untouched_workspace_imports(
    canonical_root: &Path,
    reach_cfg: &WalkConfig,
    max_file_bytes: u64,
    seen_source_rels: &HashSet<PathBuf>,
    sca_plan: &uirapia_sca::ScaWatchPlan,
) -> Result<(), ScanError> {
    if !sca_plan.has_active_watches() {
        return Ok(());
    }
    let (_ws_root, all_ws_paths) =
        discover_workspace_candidates(canonical_root, reach_cfg).map_err(ScanError::Engine)?;
    all_ws_paths
        .into_par_iter()
        .for_each(|(abs_path, rel_path)| {
            if !sca_plan.has_active_watches()
                || uirapia_sca::is_lockfile_path(&rel_path)
                || seen_source_rels.contains(&rel_path)
                || !sca_plan.wants_source_path(&rel_path)
            {
                return;
            }
            if let Some(file) =
                load_scanned_file(canonical_root, &abs_path, rel_path, max_file_bytes)
            {
                sca_plan.observe_source_file(&file);
            }
        });
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal pipeline fan-out splits lockfile, source, and diff-reachability inputs."
)]
fn stream_scan_candidates(
    canonical_root: &Path,
    candidate_paths: Vec<(PathBuf, PathBuf)>,
    max_file_bytes: u64,
    advisory_db_path: Option<&Path>,
    preloaded_advisories: Option<Vec<uirapia_sca::AdvisoryEntry>>,
    collect_sbom: bool,
    custom_rules: &uirapia_sast::CustomRuleSet,
    diff_reachability_cfg: Option<&WalkConfig>,
) -> Result<StreamAcc, ScanError> {
    let mut lockfile_paths = Vec::new();
    let mut source_paths = Vec::with_capacity(candidate_paths.len());
    for pair in candidate_paths {
        if uirapia_sca::is_lockfile_path(&pair.1) {
            lockfile_paths.push(pair);
        } else {
            source_paths.push(pair);
        }
    }
    lockfile_paths.sort_by(|a, b| a.1.cmp(&b.1));
    let has_changed_lockfiles = !lockfile_paths.is_empty();
    let seen_source_rels: HashSet<PathBuf> =
        if diff_reachability_cfg.is_some() && has_changed_lockfiles {
            source_paths.iter().map(|(_, rel)| rel.clone()).collect()
        } else {
            HashSet::new()
        };

    let mut sca_builder = if let Some(extra) = preloaded_advisories {
        uirapia_sca::ScaWatchBuilder::from_extra_advisories(extra, collect_sbom)
    } else {
        uirapia_sca::ScaWatchBuilder::new_with_inventory(advisory_db_path, collect_sbom)
            .map_err(ScanError::ConfigOrInput)?
    };
    let mut lockfile_acc = StreamAcc::default();
    for (abs_path, rel_path) in lockfile_paths {
        let Some(file) = load_scanned_file(canonical_root, &abs_path, rel_path, max_file_bytes)
        else {
            continue;
        };
        lockfile_acc.files_scanned += 1;
        lockfile_acc
            .findings
            .extend(scan_non_sca_engines(&file, custom_rules));
        sca_builder.ingest_lockfile(&file);
    }

    let sca_plan = sca_builder.build();
    let mut acc = source_paths
        .into_par_iter()
        .fold(StreamAcc::default, |mut worker, (abs_path, rel_path)| {
            let Some(file) = load_scanned_file(canonical_root, &abs_path, rel_path, max_file_bytes)
            else {
                return worker;
            };
            worker.files_scanned += 1;
            worker
                .findings
                .extend(scan_non_sca_engines(&file, custom_rules));
            sca_plan.observe_source_file(&file);
            worker
        })
        .reduce(StreamAcc::default, |mut left, mut right| {
            left.files_scanned += right.files_scanned;
            left.findings.append(&mut right.findings);
            left
        });

    if let Some(reach_cfg) = diff_reachability_cfg
        && has_changed_lockfiles
    {
        observe_untouched_workspace_imports(
            canonical_root,
            reach_cfg,
            max_file_bytes,
            &seen_source_rels,
            &sca_plan,
        )?;
    }

    acc.files_scanned += lockfile_acc.files_scanned;
    acc.findings.append(&mut lockfile_acc.findings);
    let (mut sca_findings, sbom_report) = sca_plan.finish_with_sbom();
    scrub_cross_engine_snippets(&mut sca_findings);
    acc.findings.extend(sca_findings);
    acc.sbom_report = sbom_report;
    Ok(acc)
}

fn workspace_display_name(ws_root: &Path, canonical_root: &Path) -> String {
    ws_root
        .file_name()
        .or_else(|| canonical_root.file_name())
        .map_or_else(
            || "workspace".to_string(),
            |n| n.to_string_lossy().into_owned(),
        )
}

struct PreparedTarget {
    ws_root: PathBuf,
    canonical_root: PathBuf,
    candidate_paths: Vec<(PathBuf, PathBuf)>,
    exclude_prefixes: Vec<String>,
    single_file_rel: Option<PathBuf>,
    repo_cfg: UirapiaConfig,
    max_file_bytes: u64,
    resolved_advisory_db: Option<PathBuf>,
    resolved_baseline: Option<PathBuf>,
}

fn prepare_target(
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
    let repo_cfg = UirapiaConfig::load_from_root(&ws_root).map_err(ScanError::ConfigOrInput)?;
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
    let walk_cfg = WalkConfig {
        max_file_bytes,
        git_diff_ref: diff_ref.map(str::to_owned),
        exclude_prefixes: exclude_prefixes.clone(),
    };
    let (canonical_root, candidate_paths) = discover_workspace_candidates(target, &walk_cfg)
        .map_err(|err| {
            if err.contains("invalid git ref")
                || err.contains("`git diff` failed")
                || err.contains("`git ls-files` failed")
            {
                ScanError::ConfigOrInput(err)
            } else {
                ScanError::Engine(err)
            }
        })?;
    let resolved_advisory_db = advisory_db_path.map(Path::to_path_buf).or_else(|| {
        let candidate = ws_root.join(crate::advisories_cmd::DEFAULT_ADVISORY_CACHE_FILENAME);
        candidate.is_file().then_some(candidate)
    });
    let resolved_baseline = baseline_path.map(Path::to_path_buf).or_else(|| {
        let candidate = ws_root.join(".uirapia-baseline.json");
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

fn evaluate_scan_advisories_gate(
    inv: &ScanInvocation,
    prep: &PreparedTarget,
) -> Result<
    (
        ScanAdvisoriesStatus,
        Option<Vec<uirapia_sca::AdvisoryEntry>>,
    ),
    ScanError,
> {
    let workspace_lockfiles = prep
        .candidate_paths
        .iter()
        .filter(|(_, rel)| uirapia_sca::is_lockfile_path(rel))
        .count();
    let max_age_hours = inv
        .max_advisory_age_hours
        .or(prep.repo_cfg.advisories.max_age_hours)
        .unwrap_or(DEFAULT_MAX_ADVISORY_AGE_HOURS);
    let require_fresh = inv.require_fresh_advisories || prep.repo_cfg.advisories.require_fresh;
    let status_cache_path = inv.advisory_db_path.clone().unwrap_or_else(|| {
        prep.ws_root
            .join(crate::advisories_cmd::DEFAULT_ADVISORY_CACHE_FILENAME)
    });
    let (advisories_status, adv_cache_err, preloaded_entries) =
        uirapia_sca::evaluate_scan_advisories_status_with_entries(
            &status_cache_path,
            workspace_lockfiles,
            max_age_hours,
        );
    if require_fresh && workspace_lockfiles > 0 && advisories_status.cache_state != "fresh" {
        let detail = match advisories_status.cache_state.as_str() {
            "missing" => format!(
                "stale/missing advisory cache (`--require-fresh-advisories`): {workspace_lockfiles} lockfile(s) present but `{}` is missing; run `uirapia advisories sync .` first",
                status_cache_path.display()
            ),
            "stale" => {
                let age_desc = match advisories_status.cache_age_hours {
                    Some(age) if age > max_age_hours => {
                        format!("is {age}h old (exceeds `max_age_hours = {max_age_hours}`")
                    }
                    Some(_) => {
                        format!("exceeds `max_age_hours = {max_age_hours}` ({max_age_hours}h+ old")
                    }
                    None => format!(
                        "has unverified modification time (limit `max_age_hours = {max_age_hours}`"
                    ),
                };
                format!(
                    "stale advisory cache (`--require-fresh-advisories`): `{}` {age_desc} for {workspace_lockfiles} lockfile(s)); run `uirapia advisories sync .` to refresh",
                    status_cache_path.display()
                )
            }
            _ => {
                let err_detail = adv_cache_err
                    .as_deref()
                    .unwrap_or("unreadable or corrupt JSON");
                format!(
                    "invalid advisory cache (`--require-fresh-advisories`): `{}` ({err_detail}); run `uirapia advisories sync .` to regenerate",
                    status_cache_path.display()
                )
            }
        };
        return Err(ScanError::ConfigOrInput(detail));
    }
    let reusable_entries =
        if prep.resolved_advisory_db.as_deref() == Some(status_cache_path.as_path()) {
            preloaded_entries
        } else {
            None
        };
    Ok((advisories_status, reusable_entries))
}

fn map_git_history_error(err: String) -> ScanError {
    if err.contains("invalid git ref") || err.contains("`git log` failed") {
        ScanError::ConfigOrInput(err)
    } else {
        ScanError::Engine(err)
    }
}

fn run_git_history_step(
    inv: &ScanInvocation,
    canonical_root: &Path,
    repo_cfg: &UirapiaConfig,
    exclude_prefixes: Vec<String>,
    path_filter: Option<PathBuf>,
) -> Result<(usize, Vec<Finding>, bool, Option<String>), ScanError> {
    let effective_mode = inv
        .git_history_mode
        .or(repo_cfg.scan.git_history)
        .unwrap_or(if inv.git_history {
            GitHistoryMode::Always
        } else {
            GitHistoryMode::Never
        });
    let history_cfg = uirapia_secrets::GitHistoryScanConfig {
        max_commits: inv.max_commits.or(repo_cfg.scan.max_history_commits),
        diff_base_ref: inv.diff_ref.clone(),
        exclude_prefixes,
        path_filter,
    };
    match effective_mode {
        GitHistoryMode::Never => Ok((0, Vec::new(), false, None)),
        GitHistoryMode::Always => {
            let history = uirapia_secrets::scan_git_history(canonical_root, &history_cfg)
                .map_err(map_git_history_error)?;
            Ok((history.commits_scanned, history.findings, true, None))
        }
        GitHistoryMode::Auto => {
            if uirapia_secrets::is_git_repository(canonical_root) {
                match uirapia_secrets::scan_git_history(canonical_root, &history_cfg) {
                    Ok(history) => Ok((history.commits_scanned, history.findings, true, None)),
                    Err(err) if uirapia_secrets::is_not_a_git_repository_error(&err) => Ok((
                        0,
                        Vec::new(),
                        false,
                        Some("skipping --git-history: no .git repository in sandbox".to_string()),
                    )),
                    Err(err) => Err(map_git_history_error(err)),
                }
            } else {
                Ok((
                    0,
                    Vec::new(),
                    false,
                    Some("skipping --git-history: no .git repository in sandbox".to_string()),
                ))
            }
        }
    }
}

/// Executes a single-pass parallel scan across SAST, Secrets, Reachable SCA, and `IaC`/`MCP`.
pub(crate) fn execute_scan(inv: &ScanInvocation) -> Result<ScanReport, ScanError> {
    let prep = prepare_target(
        &inv.target,
        inv.diff_ref.as_deref(),
        inv.advisory_db_path.as_deref(),
        inv.baseline_path.as_deref(),
    )?;
    let effective_fail_on = inv
        .fail_on_override
        .or(prep.repo_cfg.scan.fail_on)
        .unwrap_or(Severity::High);
    let (custom_rules, active_rules) = resolve_custom_rules(
        Some(&prep.ws_root),
        Some(&prep.repo_cfg),
        &inv.custom_rule_paths,
    )?;
    let (advisories_status, preloaded_advisories) = evaluate_scan_advisories_gate(inv, &prep)?;

    let diff_reach_cfg = inv.diff_ref.is_some().then(|| WalkConfig {
        max_file_bytes: prep.max_file_bytes,
        git_diff_ref: None,
        exclude_prefixes: prep.repo_cfg.scan.exclude.clone(),
    });

    let acc = stream_scan_candidates(
        &prep.canonical_root,
        prep.candidate_paths,
        prep.max_file_bytes,
        prep.resolved_advisory_db.as_deref(),
        preloaded_advisories,
        inv.collect_sbom,
        &custom_rules,
        diff_reach_cfg.as_ref(),
    )?;
    let files_scanned = acc.files_scanned;
    let mut all_findings = acc.findings;
    let (history_commits_scanned, history_findings, git_history_ran, git_history_skipped_note) =
        run_git_history_step(
            inv,
            &prep.canonical_root,
            &prep.repo_cfg,
            prep.exclude_prefixes,
            prep.single_file_rel,
        )?;
    all_findings.extend(history_findings);
    let sorted = dedup_and_sort(all_findings);

    let loaded_baseline = if let Some(bp) = &prep.resolved_baseline {
        Some(Baseline::load(bp).map_err(ScanError::ConfigOrInput)?)
    } else {
        None
    };
    let (findings, suppressed_count) = if let Some(bl) = &loaded_baseline {
        bl.filter_findings(sorted)
    } else {
        (sorted, 0)
    };

    Ok(ScanReport {
        findings,
        files_scanned,
        history_commits_scanned,
        suppressed_count,
        effective_fail_on,
        workspace_name: workspace_display_name(&prep.ws_root, &prep.canonical_root),
        sbom_report: acc.sbom_report,
        loaded_baseline,
        active_rules,
        advisories_status: Some(advisories_status),
        git_history_ran,
        git_history_skipped_note,
    })
}

/// Generates an `SBOM` / `VEX` inventory for `target`: `O(L)` lockfile-only fast path when
/// `with_vex == false`, or lockfiles + parallel import reachability when `with_vex == true`.
pub(crate) fn generate_workspace_sbom(
    target: &Path,
    with_vex: bool,
    advisory_db_path: Option<&Path>,
    baseline_path: Option<&Path>,
) -> Result<SbomOutput, ScanError> {
    let prep = prepare_target(target, None, advisory_db_path, baseline_path)?;
    let workspace_name = workspace_display_name(&prep.ws_root, &prep.canonical_root);
    let loaded_baseline = if let Some(bp) = &prep.resolved_baseline {
        Some(Baseline::load(bp).map_err(ScanError::ConfigOrInput)?)
    } else {
        None
    };

    let mut lockfile_paths = Vec::new();
    let mut source_paths = Vec::new();
    for pair in prep.candidate_paths {
        if uirapia_sca::is_lockfile_path(&pair.1) {
            lockfile_paths.push(pair);
        } else if with_vex {
            source_paths.push(pair);
        }
    }
    lockfile_paths.sort_by(|a, b| a.1.cmp(&b.1));

    if !with_vex {
        let mut lockfiles = Vec::with_capacity(lockfile_paths.len());
        for (abs_path, rel_path) in lockfile_paths {
            if let Some(f) = load_scanned_file(
                &prep.canonical_root,
                &abs_path,
                rel_path,
                prep.max_file_bytes,
            ) {
                lockfiles.push(f);
            }
        }
        let files_scanned = lockfiles.len();
        let components = uirapia_sca::collect_lockfile_components(&lockfiles);
        return Ok(SbomOutput {
            workspace_name,
            report: SbomReport {
                components,
                vulnerabilities: Vec::new(),
            },
            loaded_baseline,
            files_scanned,
        });
    }

    let mut builder = uirapia_sca::ScaWatchBuilder::new_with_inventory(
        prep.resolved_advisory_db.as_deref(),
        true,
    )
    .map_err(ScanError::ConfigOrInput)?;
    let mut files_scanned = 0usize;
    for (abs_path, rel_path) in lockfile_paths {
        if let Some(f) = load_scanned_file(
            &prep.canonical_root,
            &abs_path,
            rel_path,
            prep.max_file_bytes,
        ) {
            files_scanned += 1;
            builder.ingest_lockfile(&f);
        }
    }
    let plan = builder.build();
    let src_count: usize = source_paths
        .into_par_iter()
        .map(|(abs_path, rel_path)| {
            if let Some(f) = load_scanned_file(
                &prep.canonical_root,
                &abs_path,
                rel_path,
                prep.max_file_bytes,
            ) {
                plan.observe_source_file(&f);
                1usize
            } else {
                0usize
            }
        })
        .sum();
    files_scanned += src_count;
    let (_findings, report) = plan.finish_with_sbom();
    Ok(SbomOutput {
        workspace_name,
        report,
        loaded_baseline,
        files_scanned,
    })
}

/// Concrete [`McpBackend`] implementation confining MCP scans strictly within the workspace root.
#[derive(Debug)]
pub(crate) struct UirapiaMcpEngine {
    allowed_root: PathBuf,
}

impl UirapiaMcpEngine {
    pub(crate) fn from_cwd() -> Result<Self, String> {
        let cwd = env::current_dir().map_err(|e| format!("failed resolving CWD: {e}"))?;
        Ok(Self {
            allowed_root: discover_workspace_root(&cwd),
        })
    }

    fn resolve_confined_path(&self, path: &str) -> Result<PathBuf, String> {
        let candidate = Path::new(path);
        let joined = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            self.allowed_root.join(candidate)
        };
        let canonical = fs::canonicalize(&joined)
            .map_err(|err| format!("invalid scan path `{path}`: {err}"))?;
        if !canonical.starts_with(&self.allowed_root) {
            return Err(format!(
                "path `{path}` escapes allowed MCP workspace root `{}`",
                self.allowed_root.display()
            ));
        }
        Ok(canonical)
    }
}

impl McpBackend for UirapiaMcpEngine {
    fn scan(&self, path: &str, diff_ref: Option<&str>) -> Result<Vec<Finding>, String> {
        self.scan_with_options(path, diff_ref, false, None)
    }

    fn scan_with_options(
        &self,
        path: &str,
        diff_ref: Option<&str>,
        git_history: bool,
        max_commits: Option<usize>,
    ) -> Result<Vec<Finding>, String> {
        self.scan_with_custom_rules(path, diff_ref, git_history, max_commits, None)
    }

    fn scan_with_custom_rules(
        &self,
        path: &str,
        diff_ref: Option<&str>,
        git_history: bool,
        max_commits: Option<usize>,
        rules_dir: Option<&str>,
    ) -> Result<Vec<Finding>, String> {
        let mode = Some(if git_history {
            GitHistoryMode::Always
        } else {
            GitHistoryMode::Never
        });
        self.scan_detailed(path, diff_ref, mode, max_commits, rules_dir)
            .map(|outcome| outcome.findings)
    }

    fn scan_detailed(
        &self,
        path: &str,
        diff_ref: Option<&str>,
        git_history_mode: Option<GitHistoryMode>,
        max_commits: Option<usize>,
        rules_dir: Option<&str>,
    ) -> Result<McpScanOutcome, String> {
        let canonical = self.resolve_confined_path(path)?;
        let custom_rule_paths = rules_dir
            .map(|dir| self.resolve_confined_path(dir))
            .transpose()?
            .into_iter()
            .collect();
        let inv = ScanInvocation {
            target: canonical,
            fail_on_override: None,
            diff_ref: diff_ref.map(str::to_owned),
            baseline_path: None,
            advisory_db_path: None,
            collect_sbom: false,
            git_history: git_history_mode.is_some_and(GitHistoryMode::is_enabled),
            git_history_mode,
            max_commits,
            custom_rule_paths,
            require_fresh_advisories: false,
            max_advisory_age_hours: None,
        };
        execute_scan(&inv)
            .map(|report| McpScanOutcome {
                findings: report.findings,
                advisories_status: report.advisories_status,
                git_history_skipped: report.git_history_skipped_note.is_some(),
                git_history_note: report.git_history_skipped_note,
            })
            .map_err(|err| match err {
                ScanError::ConfigOrInput(m) | ScanError::Engine(m) => m,
            })
    }

    fn sbom(&self, path: &str, format: &str, with_vex: bool) -> Result<String, String> {
        let canonical = self.resolve_confined_path(path)?;
        let fmt = crate::sbom_cmd::SbomFormat::parse(format)?;
        let effective_vex = with_vex || fmt == crate::sbom_cmd::SbomFormat::OpenVex;
        let out = generate_workspace_sbom(&canonical, effective_vex, None, None).map_err(
            |err| match err {
                ScanError::ConfigOrInput(m) | ScanError::Engine(m) => m,
            },
        )?;
        match fmt {
            crate::sbom_cmd::SbomFormat::CycloneDx => {
                let bom = build_cyclonedx_bom_with_baseline(
                    &out.workspace_name,
                    &out.report,
                    effective_vex,
                    out.loaded_baseline.as_ref(),
                    crate::VERSION,
                    None,
                );
                to_cyclonedx_json_pretty(&bom)
            }
            crate::sbom_cmd::SbomFormat::OpenVex => {
                let doc = build_openvex_document(
                    &out.workspace_name,
                    &out.report,
                    out.loaded_baseline.as_ref(),
                    crate::VERSION,
                    None,
                );
                to_openvex_json_pretty(&doc)
            }
        }
    }

    fn scan_image(&self, path: &str) -> Result<Vec<Finding>, String> {
        let canonical = self.resolve_confined_path(path)?;
        let inv = crate::image_cmd::ImageScanInvocation {
            archive: canonical,
            fail_on_override: None,
            baseline_path: None,
            advisory_db_path: None,
        };
        crate::image_cmd::execute_image_scan(&inv)
            .map(|out| out.scan.findings)
            .map_err(|err| match err {
                ScanError::ConfigOrInput(m) | ScanError::Engine(m) => m,
            })
    }

    fn list_plugins(&self) -> Result<String, String> {
        let dir = crate::plugin_cmd::resolve_trusted_plugin_dir(None)?;
        let items = crate::plugin_cmd::list_registered_plugins(&dir)?;
        serde_json::to_string_pretty(&items)
            .map_err(|err| format!("failed serializing plugin list: {err}"))
    }

    fn run_plugin(&self, name: &str, args: &[String]) -> Result<Vec<Finding>, String> {
        let dir = crate::plugin_cmd::resolve_trusted_plugin_dir(None)?;
        crate::plugin_cmd::execute_verified_plugin(&dir, name, &self.allowed_root, args, 120)
            .map(dedup_and_sort)
            .map_err(|err| match err {
                ScanError::ConfigOrInput(m) | ScanError::Engine(m) => m,
            })
    }

    fn triage_vex(&self, req: &TriageVexRequest) -> Result<String, String> {
        crate::triage_vex::record_confined_triage(&self.allowed_root, req)
    }

    fn advisories_status(&self, path: &str, advisory_db: Option<&str>) -> Result<String, String> {
        let canonical = self.resolve_confined_path(path)?;
        let custom_db = advisory_db
            .map(|p| self.resolve_confined_path(p))
            .transpose()?;
        let status = crate::advisories_cmd::compute_workspace_advisory_status(
            &canonical,
            custom_db.as_deref(),
        )?;
        serde_json::to_string_pretty(&status)
            .map_err(|err| format!("failed serializing advisory status: {err}"))
    }

    fn rules(&self) -> Vec<RuleMetadata> {
        UirapiaConfig::load_from_root(&self.allowed_root)
            .ok()
            .and_then(|cfg| resolve_custom_rules(Some(&self.allowed_root), Some(&cfg), &[]).ok())
            .map_or_else(all_builtin_rules, |(_, merged)| merged)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{Duration, SystemTime};

    use tempfile::TempDir;

    use super::*;

    fn write_custom_rule_file(path: &Path, id: &str, fn_name: &str) {
        let yaml = format!(
            "\
# SPDX-License-Identifier: Apache-2.0
id: {id}
license: Apache-2.0
engine: sast
languages: [python]
severity: high
confidence: high
cwe: CWE-327
message: \"Banned `{fn_name}()` call\"
remediation: \"Use sha256 instead.\"
prefilters:
  - {fn_name}
query: |
  (call
    function: (identifier) @finding
    (#eq? @finding \"{fn_name}\"))
"
        );
        assert!(fs::write(path, yaml).is_ok());
    }

    #[test]
    fn lsp_scanner_caches_config_and_custom_rules_and_invalidates_on_changes() {
        let Ok(dir) = TempDir::new() else {
            return;
        };
        let root = dir.path();
        let rules_dir = root.join("rules");
        let sub_dir = rules_dir.join("nested");
        assert!(fs::create_dir_all(&sub_dir).is_ok());

        let toml_path = root.join("uirapia.toml");
        assert!(fs::write(&toml_path, "[rules]\ndirs = [\"rules\"]\n").is_ok());
        let rule_path = rules_dir.join("acme.yaml");
        write_custom_rule_file(&rule_path, "ACME-PY-001", "weak_fn_one");

        let app_py = root.join("app.py");
        let other_py = root.join("other.py");
        assert!(fs::write(&app_py, "weak_fn_one()\n").is_ok());
        assert!(fs::write(&other_py, "weak_fn_two()\n").is_ok());

        let scanner = LspDocumentScanner::new();

        // 1. Initial didOpen -> cache miss (1 reload, 0 hits)
        let f1 = scanner.scan_document(&app_py, "weak_fn_one()\n");
        assert!(f1.iter().any(|f| f.rule_id == "ACME-PY-001"));
        assert_eq!(scanner.cache_stats(), (1, 0));

        // 2. Repeated keystrokes (didChange / didSave) -> cache hit (1 reload, 2 hits)
        let f2 = scanner.scan_document(&app_py, "x = 1\nweak_fn_one()\n");
        assert!(f2.iter().any(|f| f.rule_id == "ACME-PY-001"));
        let f3 = scanner.scan_document(&other_py, "weak_fn_one()\n");
        assert!(f3.iter().any(|f| f.rule_id == "ACME-PY-001"));
        assert_eq!(scanner.cache_stats(), (1, 2));

        // 3. Modify existing custom rule file (both content and explicit mtime bump) -> invalidates
        write_custom_rule_file(&rule_path, "ACME-PY-002", "weak_fn_two_extended");
        if let Ok(file) = fs::OpenOptions::new().write(true).open(&rule_path) {
            let _ = file.set_modified(SystemTime::now() + Duration::from_secs(2));
        }
        let f4 = scanner.scan_document(&other_py, "weak_fn_two_extended()\n");
        assert!(f4.iter().any(|f| f.rule_id == "ACME-PY-002"));
        assert!(!f4.iter().any(|f| f.rule_id == "ACME-PY-001"));
        assert_eq!(scanner.cache_stats().0, 2);

        // 4. Add a new rule file inside nested directory -> dir mtime changes -> invalidates
        let nested_rule = sub_dir.join("extra.yml");
        write_custom_rule_file(&nested_rule, "ACME-PY-003", "weak_fn_three");
        if let Ok(d) = fs::File::open(&sub_dir) {
            let _ = d.set_modified(SystemTime::now() + Duration::from_secs(4));
        }
        let f5 = scanner.scan_document(&app_py, "weak_fn_two_extended()\nweak_fn_three()\n");
        assert!(f5.iter().any(|f| f.rule_id == "ACME-PY-002"));
        assert!(f5.iter().any(|f| f.rule_id == "ACME-PY-003"));
        assert_eq!(scanner.cache_stats().0, 3);

        // 5. Modify uirapia.toml to disable custom rules -> invalidates
        assert!(fs::write(&toml_path, "[scan]\nfail_on = \"medium\"\n").is_ok());
        if let Ok(file) = fs::OpenOptions::new().write(true).open(&toml_path) {
            let _ = file.set_modified(SystemTime::now() + Duration::from_secs(6));
        }
        let f6 = scanner.scan_document(&app_py, "weak_fn_two_extended()\nweak_fn_three()\n");
        assert!(!f6.iter().any(|f| f.rule_id.starts_with("ACME-PY-")));
        assert_eq!(scanner.cache_stats().0, 4);
        assert_eq!(
            scanner.cached_config(root).and_then(|c| c.scan.fail_on),
            Some(Severity::Medium)
        );
    }

    fn write_with_future_mtime(path: &Path, content: &str, secs: u64) {
        assert!(fs::write(path, content).is_ok());
        if let Ok(file) = fs::OpenOptions::new().write(true).open(path) {
            let _ = file.set_modified(SystemTime::now() + Duration::from_secs(secs));
        }
    }

    #[test]
    fn lsp_scanner_enforces_exclude_max_bytes_and_baseline_hot_reload() {
        let Ok(dir) = TempDir::new() else {
            return;
        };
        let root = dir.path();
        assert!(fs::create_dir_all(root.join("vendor")).is_ok());
        assert!(
            fs::write(
                root.join("uirapia.toml"),
                "[scan]\nexclude = [\"vendor\", \"ignored.py\"]\nmax_file_bytes = 256\n"
            )
            .is_ok()
        );

        let app_py = root.join("app.py");
        let app_code = "eval(user_input)\n";
        assert!(fs::write(&app_py, app_code).is_ok());

        let scanner = LspDocumentScanner::new();
        let active = scanner.scan_document(&app_py, app_code);
        assert!(active.iter().any(|f| f.rule_id == "UIRAPIA-PY-003"));
        let Some(app_fp) = active
            .iter()
            .find(|f| f.rule_id == "UIRAPIA-PY-003")
            .map(|f| f.fingerprint.clone())
        else {
            return;
        };
        assert_eq!(scanner.cache_stats(), (1, 0));

        assert_eq!(
            scanner
                .scan_document(&root.join("vendor/lib.py"), app_code)
                .len(),
            0
        );
        assert_eq!(
            scanner
                .scan_document(&root.join("ignored.py"), app_code)
                .len(),
            0
        );
        let oversized = format!("{}eval(user_input)\n", "x = 1\n".repeat(60));
        assert!(oversized.len() > 256);
        assert_eq!(
            scanner
                .scan_document(&root.join("big.py"), &oversized)
                .len(),
            0
        );
        assert_eq!(scanner.cache_stats(), (1, 3));

        let bl_path = root.join(".uirapia-baseline.json");
        let bl_suppressed = serde_json::json!({
            "entries": [{
                "fingerprint": app_fp,
                "rule_id": "UIRAPIA-PY-003",
                "status": "not_affected",
                "justification": "Suppressed via baseline test"
            }]
        });
        write_with_future_mtime(&bl_path, &bl_suppressed.to_string(), 2);
        assert_eq!(scanner.scan_document(&app_py, app_code).len(), 0);
        assert_eq!(scanner.cache_stats().0, 2);

        let bl_investigating = serde_json::json!({
            "entries": [{
                "fingerprint": app_fp,
                "rule_id": "UIRAPIA-PY-003",
                "status": "under_investigation",
                "justification": "Re-opened for review"
            }]
        });
        write_with_future_mtime(&bl_path, &bl_investigating.to_string(), 4);
        let reopened = scanner.scan_document(&app_py, app_code);
        assert_eq!(
            reopened
                .iter()
                .find(|f| f.rule_id == "UIRAPIA-PY-003")
                .and_then(|f| f.vex_status.as_deref()),
            Some("under_investigation")
        );
        assert_eq!(scanner.cache_stats().0, 3);
    }

    #[test]
    fn lsp_scanner_scans_lockfiles_with_cached_advisories_and_corrupt_fallback() {
        let Ok(dir) = TempDir::new() else {
            return;
        };
        let root = dir.path();
        assert!(fs::write(root.join("uirapia.toml"), "[scan]\nfail_on = \"high\"\n").is_ok());

        let scanner = LspDocumentScanner::new();
        let cargo_lock = root.join("Cargo.lock");
        let cargo_text = "[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n";
        let cargo_findings = scanner.scan_document(&cargo_lock, cargo_text);
        assert!(
            cargo_findings
                .iter()
                .any(|f| f.rule_id == uirapia_sca::RULE_SCA_VULNERABLE_DEP
                    && f.message.contains("CVE-2023-2650"))
        );

        let pkg_lock = root.join("package-lock.json");
        let pkg_text = "{\n  \"packages\": {\n    \"node_modules/acme-lsp-pkg\": { \"version\": \"1.0.0\" }\n  }\n}\n";
        assert_eq!(scanner.scan_document(&pkg_lock, pkg_text).len(), 0);
        assert_eq!(scanner.cache_stats(), (1, 1));

        let adv_path = root.join(crate::advisories_cmd::DEFAULT_ADVISORY_CACHE_FILENAME);
        let adv_json = r#"[{
            "package": "acme-lsp-pkg",
            "ecosystem": "npm",
            "fixed_version": "1.2.0",
            "cve": "CVE-2026-8888",
            "severity": "critical",
            "epss": 0.91,
            "kev": true,
            "summary": "Custom LSP advisory hit"
        }]"#;
        write_with_future_mtime(&adv_path, adv_json, 2);
        let custom_sca = scanner.scan_document(&pkg_lock, pkg_text);
        assert!(
            custom_sca
                .iter()
                .any(|f| f.rule_id == uirapia_sca::RULE_SCA_VULNERABLE_DEP
                    && f.message.contains("CVE-2026-8888"))
        );
        assert_eq!(scanner.cache_stats().0, 2);

        write_with_future_mtime(&adv_path, "{not valid json", 4);
        let fallback_sca = scanner.scan_document(&cargo_lock, cargo_text);
        assert!(
            fallback_sca
                .iter()
                .any(|f| f.message.contains("CVE-2023-2650"))
        );
        assert_eq!(scanner.cache_stats().0, 3);
    }

    #[test]
    fn scrub_cross_engine_snippets_masks_sca_snippet_and_message() {
        let tok = concat!("ghp_", "ScaCrossEngineSecretToken12345678901");
        let mut findings = vec![Finding {
            rule_id: uirapia_sca::RULE_SCA_VULNERABLE_DEP.to_string(),
            engine: uirapia_core::EngineKind::Sca,
            severity: Severity::High,
            confidence: uirapia_core::Confidence::High,
            cwe: uirapia_core::CweId::new(1395),
            owasp: None,
            message: format!("Vulnerable dep near {tok}"),
            remediation: None,
            path: PathBuf::from("package-lock.json"),
            start: uirapia_core::SourcePosition::from_1_based(1, 1),
            end_line: Some(uirapia_core::SourcePosition::from_1_based(1, 1).line),
            snippet: Some(format!("\"registry\": \"https://x:{tok}@npm.example\"")),
            fingerprint: "0".repeat(64),
            legacy_fingerprint: None,
            reachable: None,
            epss: None,
            epss_percentile: None,
            kev: None,
            purl: None,
            vex_status: None,
        }];
        scrub_cross_engine_snippets(&mut findings);
        if let Some(f) = findings.first() {
            assert!(!f.message.contains(tok));
            assert!(!f.snippet.as_deref().unwrap_or("").contains(tok));
        }
    }
}
