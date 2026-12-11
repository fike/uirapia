// SPDX-License-Identifier: Apache-2.0

//! Single-pass multi-engine scan orchestration, cross-engine secret scrubbing, `uirapia.toml`
//! policy resolution, and confined `MCP`/`LSP` backend glue.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use uirapia_core::{
    Baseline, DEFAULT_MAX_FILE_BYTES, Finding, LineIndex, RuleMetadata, SbomReport, ScannedFile,
    Severity, UirapiaConfig, WalkConfig, discover_workspace_candidates, discover_workspace_root,
    load_scanned_file, normalize_rel_path,
};
use uirapia_mcp::{McpBackend, TriageVexRequest};
use uirapia_sarif::{
    build_cyclonedx_bom, build_openvex_document, to_cyclonedx_json_pretty, to_openvex_json_pretty,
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
    pub(crate) max_commits: Option<usize>,
    pub(crate) custom_rule_paths: Vec<PathBuf>,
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

/// Scans an in-memory document (used by `uirapia lsp` on `didOpen`/`didChange`).
pub(crate) fn scan_in_memory_document(path: &Path, text: &str) -> Vec<Finding> {
    let ws_root = discover_workspace_root(path);
    let rel_path = normalize_rel_path(&ws_root, path).unwrap_or_else(|| PathBuf::from("document"));
    let custom_rules = UirapiaConfig::load_from_root(&ws_root)
        .ok()
        .and_then(|cfg| resolve_custom_rules(Some(&ws_root), Some(&cfg), &[]).ok())
        .map(|(set, _)| set);
    let file = ScannedFile {
        abs_path: path.to_path_buf(),
        rel_path,
        content: text.to_string(),
        line_index: LineIndex::new(text),
    };
    let mut out = uirapia_sast::scan_file_with_custom(&file, custom_rules.as_ref());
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

pub(crate) fn dedup_and_sort(findings: Vec<Finding>) -> Vec<Finding> {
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

fn stream_scan_candidates(
    canonical_root: &Path,
    candidate_paths: Vec<(PathBuf, PathBuf)>,
    max_file_bytes: u64,
    advisory_db_path: Option<&Path>,
    collect_sbom: bool,
    custom_rules: &uirapia_sast::CustomRuleSet,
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
        uirapia_sca::ScaWatchBuilder::new_with_inventory(advisory_db_path, collect_sbom)
            .map_err(ScanError::ConfigOrInput)?;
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

    acc.files_scanned += lockfile_acc.files_scanned;
    acc.findings.append(&mut lockfile_acc.findings);
    let (sca_findings, sbom_report) = sca_plan.finish_with_sbom();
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
            if err.contains("invalid git ref") || err.contains("`git diff` failed") {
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

    let acc = stream_scan_candidates(
        &prep.canonical_root,
        prep.candidate_paths,
        prep.max_file_bytes,
        prep.resolved_advisory_db.as_deref(),
        inv.collect_sbom,
        &custom_rules,
    )?;
    let files_scanned = acc.files_scanned;
    let mut all_findings = acc.findings;
    let mut history_commits_scanned = 0usize;
    if inv.git_history {
        let history_cfg = uirapia_secrets::GitHistoryScanConfig {
            max_commits: inv.max_commits.or(prep.repo_cfg.scan.max_history_commits),
            diff_base_ref: inv.diff_ref.clone(),
            exclude_prefixes: prep.exclude_prefixes,
            path_filter: prep.single_file_rel,
        };
        let history = uirapia_secrets::scan_git_history(&prep.canonical_root, &history_cfg)
            .map_err(|err| {
                if err.contains("invalid git ref") || err.contains("`git log` failed") {
                    ScanError::ConfigOrInput(err)
                } else {
                    ScanError::Engine(err)
                }
            })?;
        history_commits_scanned = history.commits_scanned;
        all_findings.extend(history.findings);
    }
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
            git_history,
            max_commits,
            custom_rule_paths,
        };
        execute_scan(&inv)
            .map(|report| report.findings)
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
                let bom = build_cyclonedx_bom(
                    &out.workspace_name,
                    &out.report,
                    effective_vex,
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
