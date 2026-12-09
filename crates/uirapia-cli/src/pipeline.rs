// SPDX-License-Identifier: Apache-2.0

//! Single-pass multi-engine scan orchestration, cross-engine secret scrubbing, `uirapia.toml`
//! policy resolution, and confined `MCP`/`LSP` backend glue.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use uirapia_core::{
    Baseline, DEFAULT_MAX_FILE_BYTES, Finding, LineIndex, RuleMetadata, ScannedFile, Severity,
    UirapiaConfig, WalkConfig, discover_workspace_candidates, discover_workspace_root,
    load_scanned_file, normalize_rel_path,
};
use uirapia_mcp::McpBackend;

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
}

/// Summary returned by [`execute_scan`].
#[derive(Debug)]
pub(crate) struct ScanReport {
    pub(crate) findings: Vec<Finding>,
    pub(crate) files_scanned: usize,
    pub(crate) suppressed_count: usize,
    pub(crate) effective_fail_on: Severity,
}

/// Aggregates metadata from all four built-in Uirapia engines.
pub(crate) fn all_builtin_rules() -> Vec<RuleMetadata> {
    let mut rules = uirapia_sast::builtin_rules();
    rules.extend(uirapia_secrets::builtin_rules());
    rules.extend(uirapia_sca::builtin_rules());
    rules.extend(uirapia_iac::builtin_rules());
    rules
}

/// Scans an in-memory document (used by `uirapia lsp` on `didOpen`/`didChange`).
pub(crate) fn scan_in_memory_document(path: &Path, text: &str) -> Vec<Finding> {
    let ws_root = discover_workspace_root(path);
    let rel_path = normalize_rel_path(&ws_root, path).unwrap_or_else(|| PathBuf::from("document"));
    let file = ScannedFile {
        abs_path: path.to_path_buf(),
        rel_path,
        content: text.to_string(),
        line_index: LineIndex::new(text),
    };
    let mut out = uirapia_sast::scan_file(&file);
    out.extend(uirapia_secrets::scan_file(&file));
    out.extend(uirapia_iac::scan_file(&file));
    scrub_cross_engine_snippets(&mut out);
    dedup_and_sort(out)
}

fn scrub_cross_engine_snippets(findings: &mut [Finding]) {
    for finding in findings {
        if let Some(snippet) = finding.snippet.take() {
            finding.snippet = Some(uirapia_secrets::scrub_secrets(&snippet));
        }
    }
}

fn dedup_and_sort(findings: Vec<Finding>) -> Vec<Finding> {
    let mut seen = HashSet::new();
    let mut unique: Vec<Finding> = findings
        .into_iter()
        .filter(|f| seen.insert(f.fingerprint.clone()))
        .collect();
    unique.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.start.line.cmp(&b.start.line))
            .then_with(|| a.start.column.cmp(&b.start.column))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    unique
}

#[derive(Default)]
struct StreamAcc {
    files_scanned: usize,
    findings: Vec<Finding>,
}

fn scan_non_sca_engines(file: &ScannedFile) -> Vec<Finding> {
    let mut local = uirapia_sast::scan_file(file);
    local.extend(uirapia_secrets::scan_file(file));
    local.extend(uirapia_iac::scan_file(file));
    scrub_cross_engine_snippets(&mut local);
    local
}

fn stream_scan_candidates(
    canonical_root: &Path,
    candidate_paths: Vec<(PathBuf, PathBuf)>,
    max_file_bytes: u64,
    advisory_db_path: Option<&Path>,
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

    let mut sca_builder =
        uirapia_sca::ScaWatchBuilder::new(advisory_db_path).map_err(ScanError::ConfigOrInput)?;
    let mut lockfile_acc = StreamAcc::default();
    for (abs_path, rel_path) in lockfile_paths {
        let Some(file) = load_scanned_file(canonical_root, &abs_path, rel_path, max_file_bytes)
        else {
            continue;
        };
        lockfile_acc.files_scanned += 1;
        lockfile_acc.findings.extend(scan_non_sca_engines(&file));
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
            worker.findings.extend(scan_non_sca_engines(&file));
            sca_plan.observe_source_file(&file);
            worker
        })
        .reduce(StreamAcc::default, |mut left, mut right| {
            left.files_scanned += right.files_scanned;
            left.findings.append(&mut right.findings);
            left
        });

    acc.files_scanned += lockfile_acc.files_scanned;
    acc.findings.append(&mut lockfile_acc.findings);
    acc.findings.extend(sca_plan.finish());
    Ok(acc)
}

/// Executes a single-pass parallel scan across SAST, Secrets, Reachable SCA, and `IaC`/`MCP`.
pub(crate) fn execute_scan(inv: &ScanInvocation) -> Result<ScanReport, ScanError> {
    if !inv.target.exists() {
        return Err(ScanError::ConfigOrInput(format!(
            "scan path does not exist: {}",
            inv.target.display()
        )));
    }

    let ws_root = discover_workspace_root(&inv.target);
    let repo_cfg = UirapiaConfig::load_from_root(&ws_root).map_err(ScanError::ConfigOrInput)?;
    let effective_fail_on = inv
        .fail_on_override
        .or(repo_cfg.scan.fail_on)
        .unwrap_or(Severity::High);
    let max_file_bytes = repo_cfg
        .scan
        .max_file_bytes
        .unwrap_or(DEFAULT_MAX_FILE_BYTES);

    let canonical_target = fs::canonicalize(&inv.target).ok();
    let scanning_workspace_root = canonical_target.as_deref() == Some(ws_root.as_path());
    let exclude_prefixes = if scanning_workspace_root {
        repo_cfg.scan.exclude
    } else {
        Vec::new()
    };

    let walk_cfg = WalkConfig {
        max_file_bytes,
        git_diff_ref: inv.diff_ref.clone(),
        exclude_prefixes,
    };
    let (canonical_root, candidate_paths) = discover_workspace_candidates(&inv.target, &walk_cfg)
        .map_err(|err| {
        if err.contains("invalid git ref") || err.contains("`git diff` failed") {
            ScanError::ConfigOrInput(err)
        } else {
            ScanError::Engine(err)
        }
    })?;

    let resolved_advisory_db = inv.advisory_db_path.clone().or_else(|| {
        let candidate = ws_root.join(crate::advisories_cmd::DEFAULT_ADVISORY_CACHE_FILENAME);
        candidate.is_file().then_some(candidate)
    });

    let acc = stream_scan_candidates(
        &canonical_root,
        candidate_paths,
        max_file_bytes,
        resolved_advisory_db.as_deref(),
    )?;
    let files_scanned = acc.files_scanned;

    let sorted = dedup_and_sort(acc.findings);

    let resolved_baseline = inv.baseline_path.clone().or_else(|| {
        let candidate = ws_root.join(".uirapia-baseline.json");
        candidate.is_file().then_some(candidate)
    });

    let (findings, suppressed_count) = if let Some(bp) = resolved_baseline {
        let baseline = Baseline::load(&bp).map_err(ScanError::ConfigOrInput)?;
        baseline.filter_findings(sorted)
    } else {
        (sorted, 0)
    };

    Ok(ScanReport {
        findings,
        files_scanned,
        suppressed_count,
        effective_fail_on,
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
}

impl McpBackend for UirapiaMcpEngine {
    fn scan(&self, path: &str, diff_ref: Option<&str>) -> Result<Vec<Finding>, String> {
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

        let inv = ScanInvocation {
            target: canonical,
            fail_on_override: None,
            diff_ref: diff_ref.map(str::to_owned),
            baseline_path: None,
            advisory_db_path: None,
        };
        execute_scan(&inv)
            .map(|report| report.findings)
            .map_err(|err| match err {
                ScanError::ConfigOrInput(m) | ScanError::Engine(m) => m,
            })
    }

    fn rules(&self) -> Vec<RuleMetadata> {
        all_builtin_rules()
    }
}
