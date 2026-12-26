// SPDX-License-Identifier: Apache-2.0

//! Single-pass multi-engine scan execution, `SBOM` / `VEX` generation, and the unified
//! [`finalize_findings`] post-collection stage shared across `scan`, `image`, `plugin`, and `lsp`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rayon::prelude::*;
use uirapia_core::{
    Baseline, ContextSectionConfig, DEFAULT_MAX_ADVISORY_AGE_HOURS, Finding, GitHistoryMode,
    RuleMetadata, SbomReport, ScanAdvisoriesStatus, ScannedFile, Severity, SsvcDecision,
    SuppressedFinding, UirapiaConfig, VexAuthority, VexPolicy, WalkConfig, apply_ssvc_assessment,
    apply_ssvc_assessments, discover_workspace_candidates, first_line_exceeding_bytes,
    load_scanned_file, sort_findings_deterministic,
};
use uirapia_sarif::{VexTargetScope, discover_vex_files, load_vex_files_into_policy};

use crate::cli_args::{format_invalid_value, format_sync_hint_target};
use crate::workspace_ctx::{
    DEFAULT_ADVISORY_CACHE_FILENAME, PreparedTarget, ScanError, prepare_target,
    rebase_exclude_prefixes, resolve_custom_rules, workspace_display_name,
};

/// Whether upstream vendor and external `VEX` layers (`VendorCsaf`, `ExternalOpenVex`) are applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum VendorVexMode {
    #[default]
    Apply,
    Ignore,
}

impl VendorVexMode {
    pub(crate) const fn from_ignore_flag(ignore: bool) -> Self {
        if ignore { Self::Ignore } else { Self::Apply }
    }

    pub(crate) const fn is_ignored(self) -> bool {
        matches!(self, Self::Ignore)
    }
}

/// Options controlling a full workspace or single-file scan.
#[derive(Debug, Clone, Default)]
pub(crate) struct ScanInvocation {
    pub(crate) target: PathBuf,
    pub(crate) fail_on_override: Option<Severity>,
    pub(crate) fail_on_ssvc: Option<SsvcDecision>,
    pub(crate) diff_ref: Option<String>,
    pub(crate) baseline_path: Option<PathBuf>,
    pub(crate) vex_paths: Vec<PathBuf>,
    pub(crate) vendor_vex_mode: VendorVexMode,
    pub(crate) advisory_db_path: Option<PathBuf>,
    pub(crate) collect_sbom: bool,
    pub(crate) git_history: bool,
    pub(crate) git_history_mode: Option<GitHistoryMode>,
    pub(crate) max_commits: Option<usize>,
    pub(crate) custom_rule_paths: Vec<PathBuf>,
    pub(crate) require_fresh_advisories: bool,
    pub(crate) max_advisory_age_hours: Option<u64>,
    pub(crate) max_line_bytes_override: Option<u64>,
    pub(crate) slow_files_ms: Option<u64>,
}

/// Relative path and offending line byte length for a file skipped by `max_line_bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SkippedLongLineFile {
    pub(crate) rel_path: PathBuf,
    pub(crate) line_bytes: usize,
}

/// Per-file scan duration meeting or exceeding `--slow-files-ms`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SlowFileTiming {
    pub(crate) rel_path: PathBuf,
    pub(crate) elapsed_ms: u64,
}

/// Summary returned by [`execute_scan`].
#[derive(Debug)]
pub(crate) struct ScanReport {
    pub(crate) findings: Vec<Finding>,
    pub(crate) suppressed_findings: Vec<SuppressedFinding>,
    pub(crate) vex_policy: Option<VexPolicy>,
    pub(crate) files_scanned: usize,
    pub(crate) history_commits_scanned: usize,
    pub(crate) suppressed_count: usize,
    pub(crate) effective_fail_on: Severity,
    pub(crate) effective_fail_on_ssvc: Option<SsvcDecision>,
    pub(crate) asset_context: ContextSectionConfig,
    pub(crate) workspace_name: String,
    pub(crate) sbom_report: SbomReport,
    pub(crate) active_rules: Vec<RuleMetadata>,
    pub(crate) advisories_status: Option<ScanAdvisoriesStatus>,
    pub(crate) git_history_ran: bool,
    pub(crate) git_history_skipped_note: Option<String>,
    pub(crate) effective_max_line_bytes: Option<u64>,
    pub(crate) skipped_long_line_files: Vec<SkippedLongLineFile>,
    pub(crate) slow_files: Vec<SlowFileTiming>,
}

/// Output returned by [`generate_workspace_sbom`].
#[derive(Debug)]
pub(crate) struct SbomOutput {
    pub(crate) workspace_name: String,
    pub(crate) report: SbomReport,
    pub(crate) loaded_baseline: Option<Baseline>,
    pub(crate) files_scanned: usize,
}

/// Output format supported by `uirapia sbom` and `MCP` `uirapia_sbom`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SbomFormat {
    CycloneDx,
    OpenVex,
}

impl SbomFormat {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cyclonedx" | "cdx" => Ok(Self::CycloneDx),
            "openvex" | "vex" => Ok(Self::OpenVex),
            _ => Err(format_invalid_value(
                "--format",
                raw,
                &["cyclonedx", "cdx", "openvex", "vex"],
            )),
        }
    }
}

/// Result produced by [`finalize_findings`] and [`finalize_findings_with_policy`].
#[derive(Debug)]
pub(crate) struct FinalizedFindings {
    pub(crate) findings: Vec<Finding>,
    pub(crate) suppressed_findings: Vec<SuppressedFinding>,
    pub(crate) suppressed_count: usize,
}

/// Scrubs cross-engine secrets, deduplicates by canonical fingerprint, sorts deterministically,
/// and applies a multi-source [`VexPolicy`] (annotating `ast_unreachable` even when no policy
/// layers are active).
pub(crate) fn finalize_findings_with_policy(
    mut findings: Vec<Finding>,
    policy: Option<&VexPolicy>,
) -> FinalizedFindings {
    scrub_cross_engine_snippets(&mut findings);
    let sorted = dedup_and_sort(findings);
    let (findings, suppressed_findings) = match policy {
        Some(pol) => pol.filter_findings_detailed(sorted),
        None => VexPolicy::empty().filter_findings_detailed(sorted),
    };
    let suppressed_count = suppressed_findings.len();
    FinalizedFindings {
        findings,
        suppressed_findings,
        suppressed_count,
    }
}

/// Scrubs cross-engine secrets, deduplicates by canonical fingerprint, sorts deterministically,
/// and applies optional baseline / `OpenVEX` suppression and status enrichment in one shared stage.
pub(crate) fn finalize_findings(
    findings: Vec<Finding>,
    baseline: Option<&Baseline>,
) -> FinalizedFindings {
    let policy = baseline
        .cloned()
        .map(|bl| VexPolicy::from_baseline(bl, VexAuthority::Local));
    finalize_findings_with_policy(findings, policy.as_ref())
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
    skipped_long_line_files: Vec<SkippedLongLineFile>,
    slow_files: Vec<SlowFileTiming>,
}

struct StreamScanParams<'a> {
    canonical_root: &'a Path,
    candidate_paths: Vec<(PathBuf, PathBuf)>,
    max_file_bytes: u64,
    max_line_bytes: Option<u64>,
    slow_files_ms: Option<u64>,
    advisory_db_path: Option<&'a Path>,
    preloaded_advisories: Option<Vec<uirapia_sca::AdvisoryEntry>>,
    collect_sbom: bool,
    custom_rules: &'a uirapia_sast::CustomRuleSet,
    diff_reachability_cfg: Option<&'a WalkConfig>,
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

fn record_slow_file(
    started: Option<Instant>,
    threshold_ms: Option<u64>,
    rel_path: &Path,
    out: &mut Vec<SlowFileTiming>,
) {
    if let (Some(start), Some(threshold)) = (started, threshold_ms) {
        let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        if elapsed_ms >= threshold {
            out.push(SlowFileTiming {
                rel_path: rel_path.to_path_buf(),
                elapsed_ms,
            });
        }
    }
}

fn scan_candidate_into(
    params: &StreamScanParams<'_>,
    abs_path: &Path,
    rel_path: PathBuf,
    acc: &mut StreamAcc,
    on_file: impl FnOnce(&ScannedFile),
) {
    let started = params.slow_files_ms.map(|_| Instant::now());
    let Some(file) = load_scanned_file(
        params.canonical_root,
        abs_path,
        rel_path,
        params.max_file_bytes,
    ) else {
        return;
    };
    if let Some(limit) = params.max_line_bytes
        && let Some(line_bytes) = first_line_exceeding_bytes(&file.content, limit)
    {
        acc.skipped_long_line_files.push(SkippedLongLineFile {
            rel_path: file.rel_path,
            line_bytes,
        });
        return;
    }
    acc.files_scanned += 1;
    acc.findings
        .extend(scan_non_sca_engines(&file, params.custom_rules));
    on_file(&file);
    record_slow_file(
        started,
        params.slow_files_ms,
        &file.rel_path,
        &mut acc.slow_files,
    );
}

fn observe_untouched_workspace_imports(
    canonical_root: &Path,
    reach_cfg: &WalkConfig,
    max_file_bytes: u64,
    max_line_bytes: Option<u64>,
    seen_source_rels: &HashSet<PathBuf>,
    sca_plan: &uirapia_sca::ScaWatchPlan,
) -> Result<(), ScanError> {
    if !sca_plan.has_active_watches() {
        return Ok(());
    }
    let (_ws_root, all_ws_paths) = discover_workspace_candidates(canonical_root, reach_cfg)
        .map_err(|e| ScanError::Engine(e.to_string()))?;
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
                if max_line_bytes
                    .is_some_and(|limit| first_line_exceeding_bytes(&file.content, limit).is_some())
                {
                    return;
                }
                sca_plan.observe_source_file(&file);
            }
        });
    Ok(())
}

fn stream_scan_candidates(params: &StreamScanParams<'_>) -> Result<StreamAcc, ScanError> {
    let mut lockfile_paths = Vec::new();
    let mut source_paths = Vec::with_capacity(params.candidate_paths.len());
    for pair in params.candidate_paths.iter().cloned() {
        if uirapia_sca::is_lockfile_path(&pair.1) {
            lockfile_paths.push(pair);
        } else {
            source_paths.push(pair);
        }
    }
    lockfile_paths.sort_by(|a, b| a.1.cmp(&b.1));
    let has_changed_lockfiles = !lockfile_paths.is_empty();
    let seen_source_rels: HashSet<PathBuf> =
        if params.diff_reachability_cfg.is_some() && has_changed_lockfiles {
            source_paths.iter().map(|(_, rel)| rel.clone()).collect()
        } else {
            HashSet::new()
        };

    let mut sca_builder = if let Some(extra) = params.preloaded_advisories.clone() {
        uirapia_sca::ScaWatchBuilder::from_extra_advisories(extra, params.collect_sbom)
    } else {
        uirapia_sca::ScaWatchBuilder::new_with_inventory(
            params.advisory_db_path,
            params.collect_sbom,
        )
        .map_err(ScanError::ConfigOrInput)?
    };
    let mut lockfile_acc = StreamAcc::default();
    for (abs_path, rel_path) in lockfile_paths {
        scan_candidate_into(params, &abs_path, rel_path, &mut lockfile_acc, |file| {
            sca_builder.ingest_lockfile(file);
        });
    }

    let sca_plan = sca_builder.build();
    let mut acc = source_paths
        .into_par_iter()
        .fold(StreamAcc::default, |mut worker, (abs_path, rel_path)| {
            scan_candidate_into(params, &abs_path, rel_path, &mut worker, |file| {
                sca_plan.observe_source_file(file);
            });
            worker
        })
        .reduce(StreamAcc::default, |mut left, mut right| {
            left.files_scanned += right.files_scanned;
            left.findings.append(&mut right.findings);
            left.skipped_long_line_files
                .append(&mut right.skipped_long_line_files);
            left.slow_files.append(&mut right.slow_files);
            left
        });

    if let Some(reach_cfg) = params.diff_reachability_cfg
        && has_changed_lockfiles
    {
        observe_untouched_workspace_imports(
            params.canonical_root,
            reach_cfg,
            params.max_file_bytes,
            params.max_line_bytes,
            &seen_source_rels,
            &sca_plan,
        )?;
    }

    acc.files_scanned += lockfile_acc.files_scanned;
    acc.findings.append(&mut lockfile_acc.findings);
    acc.skipped_long_line_files
        .append(&mut lockfile_acc.skipped_long_line_files);
    acc.slow_files.append(&mut lockfile_acc.slow_files);
    acc.skipped_long_line_files
        .sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    acc.slow_files.sort_by(|a, b| {
        b.elapsed_ms
            .cmp(&a.elapsed_ms)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    let (sca_findings, sbom_report) = sca_plan.finish_with_sbom();
    acc.findings.extend(sca_findings);
    acc.sbom_report = sbom_report;
    Ok(acc)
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
    let status_cache_path = inv
        .advisory_db_path
        .clone()
        .unwrap_or_else(|| prep.ws_root.join(DEFAULT_ADVISORY_CACHE_FILENAME));
    let (advisories_status, adv_cache_err, preloaded_entries) =
        uirapia_sca::evaluate_scan_advisories_status_with_entries(
            &status_cache_path,
            workspace_lockfiles,
            max_age_hours,
        );
    if require_fresh && workspace_lockfiles > 0 && advisories_status.cache_state != "fresh" {
        let sync_hint = format_sync_hint_target(&inv.target);
        let detail = match advisories_status.cache_state.as_str() {
            "missing" => format!(
                "stale/missing advisory cache (`--require-fresh-advisories`): {workspace_lockfiles} lockfile(s) present but `{}` is missing; run `uirapia advisories sync {sync_hint}` first",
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
                    "stale advisory cache (`--require-fresh-advisories`): `{}` {age_desc} for {workspace_lockfiles} lockfile(s)); run `uirapia advisories sync {sync_hint}` to refresh",
                    status_cache_path.display()
                )
            }
            _ => {
                let err_detail = adv_cache_err
                    .as_deref()
                    .unwrap_or("unreadable or corrupt JSON");
                format!(
                    "invalid advisory cache (`--require-fresh-advisories`): `{}` ({err_detail}); run `uirapia advisories sync {sync_hint}` to regenerate",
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

/// Builds a multi-source [`VexPolicy`], runs [`finalize_findings_with_policy`], and applies
/// deterministic `SSVC v2.1` assessments to both active and suppressed findings.
pub(crate) fn finalize_with_vex_and_ssvc(
    all_findings: Vec<Finding>,
    sbom_report: &SbomReport,
    loaded_baseline: Option<&Baseline>,
    vex_files: &[PathBuf],
    vendor_vex_mode: VendorVexMode,
    context: ContextSectionConfig,
) -> Result<(FinalizedFindings, Option<VexPolicy>), ScanError> {
    let mut vex_policy = VexPolicy::empty();
    if let Some(bl) = loaded_baseline {
        vex_policy.add_layer(VexAuthority::Local, bl.clone());
    }
    if !vex_files.is_empty() {
        let scope = VexTargetScope::from_findings_and_sbom(&all_findings, sbom_report);
        load_vex_files_into_policy(
            vex_files,
            Some(&scope),
            vendor_vex_mode.is_ignored(),
            &mut vex_policy,
        )
        .map_err(ScanError::ConfigOrInput)?;
    }
    let mut finalized = finalize_findings_with_policy(all_findings, Some(&vex_policy));
    apply_ssvc_assessments(&mut finalized.findings, context);
    for item in &mut finalized.suppressed_findings {
        let _ = apply_ssvc_assessment(&mut item.finding, context);
    }
    Ok((finalized, (!vex_policy.is_empty()).then_some(vex_policy)))
}

/// Executes a single-pass parallel scan across SAST, Secrets, Reachable SCA, and `IaC`/`MCP`.
pub(crate) fn execute_scan(inv: &ScanInvocation) -> Result<ScanReport, ScanError> {
    let prep = prepare_target(
        &inv.target,
        inv.diff_ref.as_deref(),
        inv.advisory_db_path.as_deref(),
        inv.baseline_path.as_deref(),
    )?;
    let effective_max_line_bytes = inv
        .max_line_bytes_override
        .or(prep.repo_cfg.scan.max_line_bytes);
    if effective_max_line_bytes == Some(0) {
        return Err(ScanError::ConfigOrInput(
            "invalid `max_line_bytes`: must be greater than 0".to_string(),
        ));
    }
    let effective_fail_on = inv
        .fail_on_override
        .or(prep.repo_cfg.scan.fail_on)
        .unwrap_or(Severity::High);
    let loaded_baseline = if let Some(bp) = &prep.resolved_baseline {
        Some(Baseline::load(bp).map_err(|e| ScanError::ConfigOrInput(e.to_string()))?)
    } else {
        None
    };
    let vex_files = discover_vex_files(&inv.vex_paths).map_err(ScanError::ConfigOrInput)?;
    let (custom_rules, active_rules) = resolve_custom_rules(
        Some(&prep.ws_root),
        Some(&prep.repo_cfg),
        &inv.custom_rule_paths,
    )?;
    let (advisories_status, preloaded_advisories) = evaluate_scan_advisories_gate(inv, &prep)?;

    let diff_reach_cfg = inv.diff_ref.is_some().then(|| {
        let mut cfg = WalkConfig::new();
        cfg.max_file_bytes = prep.max_file_bytes;
        cfg.exclude_prefixes = rebase_exclude_prefixes(
            &prep.ws_root,
            &prep.canonical_root,
            &prep.repo_cfg.scan.exclude,
        );
        cfg
    });

    let acc = stream_scan_candidates(&StreamScanParams {
        canonical_root: &prep.canonical_root,
        candidate_paths: prep.candidate_paths,
        max_file_bytes: prep.max_file_bytes,
        max_line_bytes: effective_max_line_bytes,
        slow_files_ms: inv.slow_files_ms,
        advisory_db_path: prep.resolved_advisory_db.as_deref(),
        preloaded_advisories,
        collect_sbom: inv.collect_sbom,
        custom_rules: &custom_rules,
        diff_reachability_cfg: diff_reach_cfg.as_ref(),
    })?;
    let files_scanned = acc.files_scanned;
    let skipped_long_line_files = acc.skipped_long_line_files;
    let slow_files = acc.slow_files;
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

    let (finalized, vex_policy) = finalize_with_vex_and_ssvc(
        all_findings,
        &acc.sbom_report,
        loaded_baseline.as_ref(),
        &vex_files,
        inv.vendor_vex_mode,
        prep.repo_cfg.context,
    )?;

    Ok(ScanReport {
        findings: finalized.findings,
        suppressed_findings: finalized.suppressed_findings,
        vex_policy,
        files_scanned,
        history_commits_scanned,
        suppressed_count: finalized.suppressed_count,
        effective_fail_on,
        effective_fail_on_ssvc: inv.fail_on_ssvc,
        asset_context: prep.repo_cfg.context,
        workspace_name: workspace_display_name(&prep.ws_root, &prep.canonical_root),
        sbom_report: acc.sbom_report,
        active_rules,
        advisories_status: Some(advisories_status),
        git_history_ran,
        git_history_skipped_note,
        effective_max_line_bytes,
        skipped_long_line_files,
        slow_files,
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
        Some(Baseline::load(bp).map_err(|e| ScanError::ConfigOrInput(e.to_string()))?)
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
            report: SbomReport::new(components, Vec::new()),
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

#[cfg(test)]
mod tests {
    use uirapia_core::{BaselineEntry, Confidence, CweId, EngineKind, SourcePosition};

    use super::*;

    #[test]
    fn scrub_cross_engine_snippets_masks_sca_snippet_and_message() {
        let tok = concat!("ghp_", "ScaCrossEngineSecretToken12345678901");
        let mut sample = Finding::new(
            uirapia_sca::RULE_SCA_VULNERABLE_DEP.to_string(),
            EngineKind::Sca,
            Severity::High,
            Confidence::High,
            format!("Vulnerable dep near {tok}"),
            PathBuf::from("package-lock.json"),
            SourcePosition::from_1_based(1, 1),
            "0".repeat(64),
        );
        sample.cwe = CweId::new(1395);
        sample.end_line = Some(SourcePosition::from_1_based(1, 1).line);
        sample.snippet = Some(format!("\"registry\": \"https://x:{tok}@npm.example\""));
        let mut findings = vec![sample];
        scrub_cross_engine_snippets(&mut findings);
        if let Some(f) = findings.first() {
            assert!(!f.message.contains(tok));
            assert!(!f.snippet.as_deref().unwrap_or("").contains(tok));
        }
    }

    #[test]
    fn finalize_findings_scrubs_dedups_sorts_and_applies_baseline() {
        let tok = concat!("ghp_", "FinalizeSecretToken12345678901234567");
        let fp_low = "1".repeat(64);
        let fp_crit = "2".repeat(64);
        let fp_sup = "3".repeat(64);

        let mut low = Finding::new(
            "R-LOW".to_string(),
            EngineKind::Sast,
            Severity::Low,
            Confidence::High,
            format!("Low finding near {tok}"),
            PathBuf::from("z.py"),
            SourcePosition::from_1_based(2, 1),
            fp_low.clone(),
        );
        low.snippet = Some(format!("token={tok}"));
        let low_dup = low.clone();

        let crit = Finding::new(
            "R-CRIT".to_string(),
            EngineKind::Sast,
            Severity::Critical,
            Confidence::High,
            "Critical finding".to_string(),
            PathBuf::from("a.py"),
            SourcePosition::from_1_based(1, 1),
            fp_crit.clone(),
        );
        let suppressed = Finding::new(
            "R-SUP".to_string(),
            EngineKind::Sast,
            Severity::High,
            Confidence::High,
            "Suppressed finding".to_string(),
            PathBuf::from("m.py"),
            SourcePosition::from_1_based(1, 1),
            fp_sup.clone(),
        );

        let mut baseline = Baseline::default();
        baseline.upsert_entry(BaselineEntry::new(
            fp_sup,
            "R-SUP".to_string(),
            "not_affected".to_string(),
            "Verified false positive".to_string(),
        ));
        baseline.upsert_entry(BaselineEntry::new(
            fp_low,
            "R-LOW".to_string(),
            "under_investigation".to_string(),
            "Triage open".to_string(),
        ));

        let finalized = finalize_findings(vec![low, crit, suppressed, low_dup], Some(&baseline));
        assert_eq!(finalized.suppressed_count, 1);
        assert_eq!(finalized.findings.len(), 2);
        assert_eq!(
            finalized.findings.first().map(|f| f.fingerprint.as_str()),
            Some(fp_crit.as_str())
        );
        if let Some(second) = finalized.findings.get(1) {
            assert!(!second.message.contains(tok));
            assert!(!second.snippet.as_deref().unwrap_or("").contains(tok));
            assert_eq!(second.vex_status.as_deref(), Some("under_investigation"));
        }
    }
}
