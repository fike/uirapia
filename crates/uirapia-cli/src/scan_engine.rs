// SPDX-License-Identifier: Apache-2.0

//! Single-pass multi-engine scan execution, `SBOM` / `VEX` generation, and the unified
//! [`finalize_findings`] post-collection stage shared across `scan`, `image`, `plugin`, and `lsp`.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use rayon::prelude::*;
use uirapia_core::{
    AttackChain, Baseline, ChainCorrelationConfig, ChainScopeMode, ContextSectionConfig,
    DEFAULT_MAX_ADVISORY_AGE_HOURS, DEFAULT_MAX_ATTACK_CHAINS, Finding, GitHistoryMode,
    RuleMetadata, RulePolicyAudit, SbomComponent, SbomExternalReference, SbomReport, SbomService,
    ScanAdvisoriesStatus, ScannedFile, Severity, SsvcDecision, SuppressedFinding, UirapiaConfig,
    VexAuthority, VexPolicy, WalkConfig, apply_inline_suppressions, apply_rule_policy,
    apply_ssvc_assessment, apply_ssvc_assessments, correlate_attack_chains,
    discover_workspace_candidates, first_line_exceeding_bytes, load_scanned_file,
    parse_inline_suppressions, sort_findings_deterministic, validate_rule_policy_against_catalog,
};
use uirapia_iac::{
    AibomExtraction, extract_aibom_from_file, extract_aibom_from_weight_file,
    is_aibom_manifest_path, is_binary_model_weight_path,
};
use uirapia_sarif::{VexTargetScope, discover_vex_files, load_vex_files_into_policy};

use crate::cli_args::{format_invalid_value, format_sync_hint_target};
use crate::workspace_ctx::{
    DEFAULT_ADVISORY_CACHE_FILENAME, PreparedTarget, ScanError, prepare_target,
    rebase_exclude_prefixes, resolve_custom_rules, workspace_display_name,
};

/// Whether `AIBOM` components, `MCP` services, and AI/ML SDK tags are included in `SBOM` output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum AibomMode {
    #[default]
    Include,
    Exclude,
}

impl AibomMode {
    pub(crate) const fn from_include_flag(include: bool) -> Self {
        if include {
            Self::Include
        } else {
            Self::Exclude
        }
    }

    pub(crate) const fn is_included(self) -> bool {
        matches!(self, Self::Include)
    }
}

/// Whether deterministic multi-domain attack-chain correlation runs post-VEX.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ChainsMode {
    #[default]
    Auto,
    Disable,
}

impl ChainsMode {
    pub(crate) const fn from_include_flag(include: bool) -> Self {
        if include { Self::Auto } else { Self::Disable }
    }

    pub(crate) const fn is_enabled(self) -> bool {
        matches!(self, Self::Auto)
    }
}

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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum InlineSuppressionMode {
    #[default]
    Honor,
    Ignore,
}

impl InlineSuppressionMode {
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
    pub(crate) chains_mode: ChainsMode,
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
    pub(crate) ignore_inline_suppressions: InlineSuppressionMode,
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
    pub(crate) attack_chains: Vec<AttackChain>,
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
    pub(crate) rule_policy_audit: RulePolicyAudit,
}

impl ScanReport {
    pub(crate) fn inline_suppressed_count(&self) -> usize {
        self.suppressed_findings
            .iter()
            .filter(|s| s.decision.authority == VexAuthority::InlineSource)
            .count()
    }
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
        if let Some(snippet) = finding.snippet.as_mut() {
            let _ = uirapia_secrets::scrub_secrets_in_place(snippet);
        }
        let _ = uirapia_secrets::scrub_secrets_in_place(&mut finding.message);
    }
}

pub(crate) fn dedup_and_sort(mut findings: Vec<Finding>) -> Vec<Finding> {
    let mut seen = HashSet::with_capacity(findings.len());
    findings.retain(|f| seen.insert(f.fingerprint.clone()));
    sort_findings_deterministic(&mut findings);
    findings
}

fn merge_component_entry(target: &mut SbomComponent, incoming: SbomComponent) {
    for manifest in incoming.manifest_paths {
        if !target.manifest_paths.contains(&manifest) {
            target.manifest_paths.push(manifest);
        }
    }
    for hash in incoming.hashes {
        if !target.hashes.contains(&hash) {
            target.hashes.push(hash);
        }
    }
    if target.omnibor_gitoid.is_none() {
        target.omnibor_gitoid = incoming.omnibor_gitoid;
    }
    for ext_ref in incoming.external_references {
        if !target.external_references.iter().any(|existing| {
            existing.kind == ext_ref.kind
                && existing.url == ext_ref.url
                && existing.comment == ext_ref.comment
        }) {
            target.external_references.push(ext_ref);
        }
    }
    for prop in incoming.properties {
        if !target.properties.contains(&prop) {
            target.properties.push(prop);
        }
    }
    if target.model_card.is_none() {
        target.model_card = incoming.model_card;
    }
}

fn sort_external_references(refs: &mut [SbomExternalReference]) {
    for ext_ref in refs.iter_mut() {
        ext_ref
            .hashes
            .sort_by(|a, b| a.alg.cmp(&b.alg).then_with(|| a.content.cmp(&b.content)));
    }
    refs.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.url.cmp(&b.url))
            .then_with(|| a.comment.cmp(&b.comment))
    });
}

fn sort_component_fields(comp: &mut SbomComponent) {
    comp.manifest_paths.sort();
    comp.hashes
        .sort_by(|a, b| a.alg.cmp(&b.alg).then_with(|| a.content.cmp(&b.content)));
    sort_external_references(&mut comp.external_references);
    comp.properties.sort();
}

fn merge_aibom_into_report(
    report: &mut SbomReport,
    mut extractions: Vec<(PathBuf, AibomExtraction)>,
    mut weight_components: Vec<SbomComponent>,
    aibom_mode: AibomMode,
) {
    if !aibom_mode.is_included() {
        return;
    }
    extractions.sort_by(|a, b| a.0.cmp(&b.0));
    weight_components.sort_by(|a, b| {
        a.purl
            .cmp(&b.purl)
            .then_with(|| a.manifest_paths.cmp(&b.manifest_paths))
    });
    let mut comp_map: BTreeMap<String, SbomComponent> = BTreeMap::new();
    for comp in report.components.drain(..) {
        comp_map
            .entry(comp.purl.clone())
            .and_modify(|existing| merge_component_entry(existing, comp.clone()))
            .or_insert(comp);
    }
    let mut svc_map: BTreeMap<String, SbomService> = BTreeMap::new();
    for svc in report.services.drain(..) {
        svc_map.entry(svc.bom_ref.clone()).or_insert(svc);
    }
    let mut root_refs: BTreeMap<(String, String), SbomExternalReference> = BTreeMap::new();
    for ext in report.root_external_references.drain(..) {
        let key = (ext.url.clone(), ext.comment.clone().unwrap_or_default());
        root_refs.entry(key).or_insert(ext);
    }

    for (_rel_path, ext) in extractions {
        for comp in ext.components {
            comp_map
                .entry(comp.purl.clone())
                .and_modify(|existing| merge_component_entry(existing, comp.clone()))
                .or_insert(comp);
        }
        for svc in ext.services {
            svc_map.entry(svc.bom_ref.clone()).or_insert(svc);
        }
        for r in ext.root_external_references {
            let key = (r.url.clone(), r.comment.clone().unwrap_or_default());
            root_refs.entry(key).or_insert(r);
        }
    }
    for comp in weight_components {
        comp_map
            .entry(comp.purl.clone())
            .and_modify(|existing| merge_component_entry(existing, comp.clone()))
            .or_insert(comp);
    }

    let mut merged_components: Vec<SbomComponent> = comp_map.into_values().collect();
    uirapia_sca::annotate_ai_ml_sdk_components(&mut merged_components);
    for comp in &mut merged_components {
        sort_component_fields(comp);
    }
    let mut merged_root_refs: Vec<SbomExternalReference> = root_refs.into_values().collect();
    sort_external_references(&mut merged_root_refs);
    report.components = merged_components;
    report.services = svc_map.into_values().collect();
    report.root_external_references = merged_root_refs;
}

fn scrub_opt_string(opt: &mut Option<String>) {
    if let Some(val) = opt.as_mut() {
        let _ = uirapia_secrets::scrub_secrets_in_place(val);
    }
}

fn scrub_string_vec(values: &mut [String]) {
    for val in values {
        let _ = uirapia_secrets::scrub_secrets_in_place(val);
    }
}

fn scrub_model_card(card: &mut uirapia_core::SbomModelCard) {
    scrub_opt_string(&mut card.architecture_family);
    scrub_opt_string(&mut card.model_architecture);
    scrub_opt_string(&mut card.learning_type);
    scrub_string_vec(&mut card.tasks);
    scrub_string_vec(&mut card.inputs);
    scrub_string_vec(&mut card.outputs);
    scrub_string_vec(&mut card.datasets);
}

pub(crate) fn scrub_sbom_report(report: &mut SbomReport) {
    let scrub_refs = |refs: &mut Vec<SbomExternalReference>| {
        for r in refs {
            if !uirapia_core::is_valid_omnibor_gitoid(&r.url) {
                let _ = uirapia_secrets::scrub_secrets_in_place(&mut r.url);
            }
            scrub_opt_string(&mut r.comment);
        }
    };
    let scrub_props = |props: &mut Vec<uirapia_core::SbomProperty>| {
        for p in props {
            let _ = uirapia_secrets::scrub_secrets_in_place(&mut p.name);
            let _ = uirapia_secrets::scrub_secrets_in_place(&mut p.value);
        }
    };
    for comp in &mut report.components {
        let _ = uirapia_secrets::scrub_secrets_in_place(&mut comp.name);
        scrub_opt_string(&mut comp.group);
        let _ = uirapia_secrets::scrub_secrets_in_place(&mut comp.version);
        let _ = uirapia_secrets::scrub_secrets_in_place(&mut comp.purl);
        scrub_string_vec(&mut comp.manifest_paths);
        if let Some(card) = &mut comp.model_card {
            scrub_model_card(card);
        }
        scrub_props(&mut comp.properties);
        scrub_refs(&mut comp.external_references);
    }
    for vuln in &mut report.vulnerabilities {
        scrub_string_vec(&mut vuln.aliases);
        let _ = uirapia_secrets::scrub_secrets_in_place(&mut vuln.purl);
        let _ = uirapia_secrets::scrub_secrets_in_place(&mut vuln.package_name);
        let _ = uirapia_secrets::scrub_secrets_in_place(&mut vuln.installed_version);
        let _ = uirapia_secrets::scrub_secrets_in_place(&mut vuln.fixed_version);
        let _ = uirapia_secrets::scrub_secrets_in_place(&mut vuln.manifest_path);
        let _ = uirapia_secrets::scrub_secrets_in_place(&mut vuln.summary);
    }
    for edge in &mut report.dependencies {
        let _ = uirapia_secrets::scrub_secrets_in_place(&mut edge.parent_ref);
        scrub_string_vec(&mut edge.depends_on);
    }
    for svc in &mut report.services {
        let _ = uirapia_secrets::scrub_secrets_in_place(&mut svc.name);
        scrub_opt_string(&mut svc.group);
        scrub_opt_string(&mut svc.version);
        scrub_opt_string(&mut svc.description);
        scrub_string_vec(&mut svc.endpoints);
        scrub_props(&mut svc.properties);
        scrub_refs(&mut svc.external_references);
    }
    scrub_refs(&mut report.root_external_references);
    for tool in &mut report.tool_components {
        let _ = uirapia_secrets::scrub_secrets_in_place(&mut tool.name);
        scrub_opt_string(&mut tool.version);
        scrub_opt_string(&mut tool.description);
        scrub_props(&mut tool.properties);
        scrub_refs(&mut tool.external_references);
    }
}

#[derive(Default)]
struct StreamAcc {
    files_scanned: usize,
    findings: Vec<Finding>,
    inline_suppressed: Vec<SuppressedFinding>,
    sbom_report: SbomReport,
    aibom_extractions: Vec<(PathBuf, AibomExtraction)>,
    skipped_long_line_files: Vec<SkippedLongLineFile>,
    slow_files: Vec<SlowFileTiming>,
}

/// Default upper bound on `Rayon` scan worker threads so high-core-count hosts
/// (32–256+ vCPUs) do not multiply per-thread `glibc` arenas and `Tree-sitter` buffers.
/// Users may override explicitly via `RAYON_NUM_THREADS`.
pub(crate) const MAX_DEFAULT_SCAN_THREADS: usize = 20;

pub(crate) fn resolve_scan_thread_count(env_override: Option<&str>, available: usize) -> usize {
    if let Some(raw) = env_override
        && let Ok(parsed) = raw.trim().parse::<usize>()
        && parsed > 0
    {
        return parsed;
    }
    available.clamp(1, MAX_DEFAULT_SCAN_THREADS)
}

pub(crate) fn ensure_bounded_rayon_pool() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let available = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        let env_raw = std::env::var("RAYON_NUM_THREADS").ok();
        let threads = resolve_scan_thread_count(env_raw.as_deref(), available);
        let _ = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build_global();
    });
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
    ignore_inline_suppressions: bool,
}

struct ScanCandidateCtx<'a> {
    canonical_root: &'a Path,
    max_file_bytes: u64,
    max_line_bytes: Option<u64>,
    slow_files_ms: Option<u64>,
    collect_sbom: bool,
    custom_rules: &'a uirapia_sast::CustomRuleSet,
    ignore_inline_suppressions: bool,
}

fn scan_non_sca_engines(
    file: &ScannedFile,
    custom_rules: &uirapia_sast::CustomRuleSet,
) -> Vec<Finding> {
    let mut local = uirapia_sast::scan_file_with_custom(file, Some(custom_rules));
    local.extend(uirapia_secrets::scan_file(file));
    local.extend(uirapia_iac::scan_file(file));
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
    ctx: &ScanCandidateCtx<'_>,
    abs_path: &Path,
    rel_path: PathBuf,
    acc: &mut StreamAcc,
    on_file: impl FnOnce(&ScannedFile),
) {
    let started = ctx.slow_files_ms.map(|_| Instant::now());
    let Some(file) = load_scanned_file(ctx.canonical_root, abs_path, rel_path, ctx.max_file_bytes)
    else {
        return;
    };
    if let Some(limit) = ctx.max_line_bytes
        && let Some(line_bytes) = first_line_exceeding_bytes(&file.content, limit)
    {
        acc.skipped_long_line_files.push(SkippedLongLineFile {
            rel_path: file.rel_path,
            line_bytes,
        });
        return;
    }
    acc.files_scanned += 1;
    let local = scan_non_sca_engines(&file, ctx.custom_rules);
    if ctx.ignore_inline_suppressions || local.is_empty() {
        acc.findings.extend(local);
    } else {
        let directives = parse_inline_suppressions(&file.content);
        let (active, suppressed) = apply_inline_suppressions(local, &directives);
        acc.findings.extend(active);
        acc.inline_suppressed.extend(suppressed);
    }
    if ctx.collect_sbom {
        acc.aibom_extractions
            .push((file.rel_path.clone(), extract_aibom_from_file(&file)));
    }
    on_file(&file);
    record_slow_file(
        started,
        ctx.slow_files_ms,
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
    if all_ws_paths.is_empty() {
        return Ok(());
    }
    if all_ws_paths.len() > 1 {
        ensure_bounded_rayon_pool();
    }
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

fn collect_weight_components(
    canonical_root: &Path,
    mut weight_paths: Vec<(PathBuf, PathBuf)>,
    max_file_bytes: u64,
) -> Vec<SbomComponent> {
    weight_paths.sort_by(|a, b| a.1.cmp(&b.1));
    if weight_paths.len() <= 1 {
        return weight_paths
            .into_iter()
            .filter_map(|(abs_path, rel_path)| {
                extract_aibom_from_weight_file(canonical_root, &abs_path, &rel_path, max_file_bytes)
            })
            .collect();
    }
    ensure_bounded_rayon_pool();
    weight_paths
        .into_par_iter()
        .filter_map(|(abs_path, rel_path)| {
            extract_aibom_from_weight_file(canonical_root, &abs_path, &rel_path, max_file_bytes)
        })
        .collect()
}

fn finalize_sbom_aibom(
    sbom_report: &mut SbomReport,
    extractions: Vec<(PathBuf, AibomExtraction)>,
    weight_components: Vec<SbomComponent>,
    aibom_mode: AibomMode,
) {
    merge_aibom_into_report(sbom_report, extractions, weight_components, aibom_mode);
    scrub_sbom_report(sbom_report);
}

struct FastSbomInputs<'a> {
    canonical_root: &'a Path,
    max_file_bytes: u64,
    workspace_name: String,
    loaded_baseline: Option<Baseline>,
    lockfile_paths: Vec<(PathBuf, PathBuf)>,
    aibom_paths: Vec<(PathBuf, PathBuf)>,
    weight_components: Vec<SbomComponent>,
    aibom_mode: AibomMode,
}

fn generate_fast_workspace_sbom(inputs: FastSbomInputs<'_>) -> SbomOutput {
    let mut lockfiles = Vec::with_capacity(inputs.lockfile_paths.len());
    for (abs_path, rel_path) in inputs.lockfile_paths {
        if let Some(f) = load_scanned_file(
            inputs.canonical_root,
            &abs_path,
            rel_path,
            inputs.max_file_bytes,
        ) {
            lockfiles.push(f);
        }
    }
    let mut aibom_extractions = Vec::new();
    let mut aibom_count = 0usize;
    for (abs_path, rel_path) in inputs.aibom_paths {
        if let Some(f) = load_scanned_file(
            inputs.canonical_root,
            &abs_path,
            rel_path,
            inputs.max_file_bytes,
        ) {
            aibom_count += 1;
            aibom_extractions.push((f.rel_path.clone(), extract_aibom_from_file(&f)));
        }
    }
    let files_scanned = lockfiles.len() + aibom_count + inputs.weight_components.len();
    let mut report = uirapia_sca::collect_lockfile_sbom_report(&lockfiles);
    finalize_sbom_aibom(
        &mut report,
        aibom_extractions,
        inputs.weight_components,
        inputs.aibom_mode,
    );
    SbomOutput {
        workspace_name: inputs.workspace_name,
        report,
        loaded_baseline: inputs.loaded_baseline,
        files_scanned,
    }
}

struct VexSbomInputs<'a> {
    canonical_root: &'a Path,
    max_file_bytes: u64,
    resolved_advisory_db: Option<&'a Path>,
    workspace_name: String,
    loaded_baseline: Option<Baseline>,
    lockfile_paths: Vec<(PathBuf, PathBuf)>,
    source_paths: Vec<(PathBuf, PathBuf)>,
    weight_components: Vec<SbomComponent>,
    aibom_mode: AibomMode,
}

fn generate_vex_workspace_sbom(inputs: VexSbomInputs<'_>) -> Result<SbomOutput, ScanError> {
    let include_aibom = inputs.aibom_mode.is_included();
    let mut builder =
        uirapia_sca::ScaWatchBuilder::new_with_inventory(inputs.resolved_advisory_db, true)
            .map_err(ScanError::ConfigOrInput)?;
    let mut files_scanned = 0usize;
    for (abs_path, rel_path) in inputs.lockfile_paths {
        if let Some(f) = load_scanned_file(
            inputs.canonical_root,
            &abs_path,
            rel_path,
            inputs.max_file_bytes,
        ) {
            files_scanned += 1;
            builder.ingest_lockfile(&f);
        }
    }
    let plan = builder.build();
    let (src_count, aibom_extractions) = if inputs.source_paths.len() <= 1 {
        let mut count = 0usize;
        let mut exts = Vec::new();
        for (abs_path, rel_path) in inputs.source_paths {
            if let Some(f) = load_scanned_file(
                inputs.canonical_root,
                &abs_path,
                rel_path,
                inputs.max_file_bytes,
            ) {
                count += 1;
                if include_aibom {
                    exts.push((f.rel_path.clone(), extract_aibom_from_file(&f)));
                }
                plan.observe_source_file(&f);
            }
        }
        (count, exts)
    } else {
        ensure_bounded_rayon_pool();
        inputs
            .source_paths
            .into_par_iter()
            .fold(
                || (0usize, Vec::new()),
                |(mut count, mut exts), (abs_path, rel_path)| {
                    if let Some(f) = load_scanned_file(
                        inputs.canonical_root,
                        &abs_path,
                        rel_path,
                        inputs.max_file_bytes,
                    ) {
                        count += 1;
                        if include_aibom {
                            exts.push((f.rel_path.clone(), extract_aibom_from_file(&f)));
                        }
                        plan.observe_source_file(&f);
                    }
                    (count, exts)
                },
            )
            .reduce(
                || (0usize, Vec::new()),
                |(lc, mut le), (rc, mut re)| {
                    le.append(&mut re);
                    (lc + rc, le)
                },
            )
    };
    files_scanned += src_count + inputs.weight_components.len();
    let (_findings, mut report) = plan.finish_with_sbom();
    finalize_sbom_aibom(
        &mut report,
        aibom_extractions,
        inputs.weight_components,
        inputs.aibom_mode,
    );
    Ok(SbomOutput {
        workspace_name: inputs.workspace_name,
        report,
        loaded_baseline: inputs.loaded_baseline,
        files_scanned,
    })
}

fn scan_source_paths(
    ctx: &ScanCandidateCtx<'_>,
    source_paths: Vec<(PathBuf, PathBuf)>,
    sca_plan: &uirapia_sca::ScaWatchPlan,
) -> StreamAcc {
    if source_paths.len() <= 1 {
        let mut worker = StreamAcc::default();
        for (abs_path, rel_path) in source_paths {
            scan_candidate_into(ctx, &abs_path, rel_path, &mut worker, |file| {
                sca_plan.observe_source_file(file);
            });
        }
        return worker;
    }
    ensure_bounded_rayon_pool();
    uirapia_secrets::warm_up();
    source_paths
        .into_par_iter()
        .fold(StreamAcc::default, |mut worker, (abs_path, rel_path)| {
            scan_candidate_into(ctx, &abs_path, rel_path, &mut worker, |file| {
                sca_plan.observe_source_file(file);
            });
            worker
        })
        .reduce(StreamAcc::default, |mut left, mut right| {
            left.files_scanned += right.files_scanned;
            left.findings.append(&mut right.findings);
            left.inline_suppressed.append(&mut right.inline_suppressed);
            left.aibom_extractions.append(&mut right.aibom_extractions);
            left.skipped_long_line_files
                .append(&mut right.skipped_long_line_files);
            left.slow_files.append(&mut right.slow_files);
            left
        })
}

fn stream_scan_candidates(params: StreamScanParams<'_>) -> Result<StreamAcc, ScanError> {
    let ctx = ScanCandidateCtx {
        canonical_root: params.canonical_root,
        max_file_bytes: params.max_file_bytes,
        max_line_bytes: params.max_line_bytes,
        slow_files_ms: params.slow_files_ms,
        collect_sbom: params.collect_sbom,
        custom_rules: params.custom_rules,
        ignore_inline_suppressions: params.ignore_inline_suppressions,
    };
    let mut lockfile_paths = Vec::new();
    let mut source_paths = Vec::with_capacity(params.candidate_paths.len());
    for pair in params.candidate_paths {
        if uirapia_sca::is_lockfile_path(&pair.1) {
            lockfile_paths.push(pair);
        } else {
            source_paths.push(pair);
        }
    }
    let weight_paths = if ctx.collect_sbom {
        source_paths
            .iter()
            .filter(|(_, rel)| is_binary_model_weight_path(rel))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    lockfile_paths.sort_by(|a, b| a.1.cmp(&b.1));
    let has_changed_lockfiles = !lockfile_paths.is_empty();
    let seen_source_rels: HashSet<PathBuf> =
        if params.diff_reachability_cfg.is_some() && has_changed_lockfiles {
            source_paths.iter().map(|(_, rel)| rel.clone()).collect()
        } else {
            HashSet::new()
        };

    let mut sca_builder = if let Some(extra) = params.preloaded_advisories {
        uirapia_sca::ScaWatchBuilder::from_extra_advisories(extra, ctx.collect_sbom)
    } else {
        uirapia_sca::ScaWatchBuilder::new_with_inventory(params.advisory_db_path, ctx.collect_sbom)
            .map_err(ScanError::ConfigOrInput)?
    };
    let mut lockfile_acc = StreamAcc::default();
    for (abs_path, rel_path) in lockfile_paths {
        scan_candidate_into(&ctx, &abs_path, rel_path, &mut lockfile_acc, |file| {
            sca_builder.ingest_lockfile(file);
        });
    }

    let sca_plan = sca_builder.build();
    let mut acc = scan_source_paths(&ctx, source_paths, &sca_plan);

    if let Some(reach_cfg) = params.diff_reachability_cfg
        && has_changed_lockfiles
    {
        observe_untouched_workspace_imports(
            ctx.canonical_root,
            reach_cfg,
            ctx.max_file_bytes,
            ctx.max_line_bytes,
            &seen_source_rels,
            &sca_plan,
        )?;
    }

    acc.files_scanned += lockfile_acc.files_scanned;
    acc.findings.append(&mut lockfile_acc.findings);
    acc.inline_suppressed
        .append(&mut lockfile_acc.inline_suppressed);
    acc.aibom_extractions
        .append(&mut lockfile_acc.aibom_extractions);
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
    let (sca_findings, mut sbom_report) = sca_plan.finish_with_sbom();
    if params.collect_sbom {
        let weight_components =
            collect_weight_components(params.canonical_root, weight_paths, params.max_file_bytes);
        finalize_sbom_aibom(
            &mut sbom_report,
            acc.aibom_extractions,
            weight_components,
            AibomMode::Include,
        );
        acc.aibom_extractions = Vec::new();
    }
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

fn correlate_scan_chains(
    findings: &mut [Finding],
    chains_mode: ChainsMode,
    repo_cfg: &UirapiaConfig,
) -> Vec<AttackChain> {
    let enabled = chains_mode.is_enabled() && repo_cfg.chains.enabled;
    let max_chains = repo_cfg
        .chains
        .max_chains
        .unwrap_or(DEFAULT_MAX_ATTACK_CHAINS);
    correlate_attack_chains(
        findings,
        ChainCorrelationConfig::new(enabled, max_chains, repo_cfg.context.internet_exposed)
            .with_scope_mode(ChainScopeMode::WorkspaceBuckets),
    )
}

fn build_diff_reachability_cfg(inv: &ScanInvocation, prep: &PreparedTarget) -> Option<WalkConfig> {
    inv.diff_ref.is_some().then(|| {
        let mut cfg = WalkConfig::new();
        cfg.max_file_bytes = prep.max_file_bytes;
        cfg.exclude_prefixes = rebase_exclude_prefixes(
            &prep.ws_root,
            &prep.canonical_root,
            &prep.repo_cfg.scan.exclude,
        );
        cfg
    })
}

fn merge_inline_suppressions(
    raw_inline_suppressed: Vec<SuppressedFinding>,
    rules_cfg: &uirapia_core::RulesSectionConfig,
    context: ContextSectionConfig,
    finalized: &mut FinalizedFindings,
) {
    if raw_inline_suppressed.is_empty() {
        return;
    }
    let mut seen_fps: HashSet<String> = finalized
        .suppressed_findings
        .iter()
        .map(|s| s.finding.fingerprint.clone())
        .collect();
    let mut cleaned_inline = Vec::new();
    for mut item in raw_inline_suppressed {
        let (kept, _audit) = apply_rule_policy(vec![item.finding], rules_cfg);
        let Some(mut finding) = kept.into_iter().next() else {
            continue;
        };
        if let Some(snippet) = finding.snippet.as_mut() {
            let _ = uirapia_secrets::scrub_secrets_in_place(snippet);
        }
        let _ = uirapia_secrets::scrub_secrets_in_place(&mut finding.message);
        let _ = uirapia_secrets::scrub_secrets_in_place(&mut item.decision.note);
        if seen_fps.insert(finding.fingerprint.clone()) {
            let _ = apply_ssvc_assessment(&mut finding, context);
            item.finding = finding;
            cleaned_inline.push(item);
        }
    }
    cleaned_inline.sort_by(|a, b| {
        a.finding
            .path
            .cmp(&b.finding.path)
            .then_with(|| a.finding.start.line.cmp(&b.finding.start.line))
            .then_with(|| a.finding.start.column.cmp(&b.finding.start.column))
            .then_with(|| a.finding.rule_id.cmp(&b.finding.rule_id))
    });
    finalized.suppressed_count += cleaned_inline.len();
    finalized.suppressed_findings.extend(cleaned_inline);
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
    validate_rule_policy_against_catalog(&prep.repo_cfg.rules, &active_rules)
        .map_err(|e| ScanError::ConfigOrInput(e.to_string()))?;
    let (advisories_status, preloaded_advisories) = evaluate_scan_advisories_gate(inv, &prep)?;

    let diff_reach_cfg = build_diff_reachability_cfg(inv, &prep);

    let acc = stream_scan_candidates(StreamScanParams {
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
        ignore_inline_suppressions: inv.ignore_inline_suppressions.is_ignored(),
    })?;
    let files_scanned = acc.files_scanned;
    let skipped_long_line_files = acc.skipped_long_line_files;
    let slow_files = acc.slow_files;
    let mut all_findings = acc.findings;
    let raw_inline_suppressed = acc.inline_suppressed;
    let (history_commits_scanned, history_findings, git_history_ran, git_history_skipped_note) =
        run_git_history_step(
            inv,
            &prep.canonical_root,
            &prep.repo_cfg,
            prep.exclude_prefixes,
            prep.single_file_rel,
        )?;
    all_findings.extend(history_findings);
    let (all_findings, rule_policy_audit) = apply_rule_policy(all_findings, &prep.repo_cfg.rules);

    let (mut finalized, vex_policy) = finalize_with_vex_and_ssvc(
        all_findings,
        &acc.sbom_report,
        loaded_baseline.as_ref(),
        &vex_files,
        inv.vendor_vex_mode,
        prep.repo_cfg.context,
    )?;
    merge_inline_suppressions(
        raw_inline_suppressed,
        &prep.repo_cfg.rules,
        prep.repo_cfg.context,
        &mut finalized,
    );
    let attack_chains =
        correlate_scan_chains(&mut finalized.findings, inv.chains_mode, &prep.repo_cfg);

    Ok(ScanReport {
        findings: finalized.findings,
        attack_chains,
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
        rule_policy_audit,
    })
}

/// Generates an `SBOM` / `AIBOM` / `VEX` inventory for `target`: `O(L + A)` fast path when
/// `with_vex == false`, or lockfiles + parallel import reachability when `with_vex == true`.
pub(crate) fn generate_workspace_sbom(
    target: &Path,
    with_vex: bool,
    aibom_mode: AibomMode,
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

    let include_aibom = aibom_mode.is_included();
    let mut lockfile_paths = Vec::new();
    let mut aibom_paths = Vec::new();
    let mut weight_paths = Vec::new();
    let mut source_paths = Vec::new();
    for pair in prep.candidate_paths {
        if uirapia_sca::is_lockfile_path(&pair.1) {
            lockfile_paths.push(pair);
        } else {
            if include_aibom {
                if is_aibom_manifest_path(&pair.1) {
                    aibom_paths.push(pair.clone());
                }
                if is_binary_model_weight_path(&pair.1) {
                    weight_paths.push(pair.clone());
                }
            }
            if with_vex {
                source_paths.push(pair);
            }
        }
    }
    lockfile_paths.sort_by(|a, b| a.1.cmp(&b.1));
    aibom_paths.sort_by(|a, b| a.1.cmp(&b.1));
    weight_paths.sort_by(|a, b| a.1.cmp(&b.1));

    let weight_components = if include_aibom {
        collect_weight_components(&prep.canonical_root, weight_paths, prep.max_file_bytes)
    } else {
        Vec::new()
    };

    if !with_vex {
        return Ok(generate_fast_workspace_sbom(FastSbomInputs {
            canonical_root: &prep.canonical_root,
            max_file_bytes: prep.max_file_bytes,
            workspace_name,
            loaded_baseline,
            lockfile_paths,
            aibom_paths,
            weight_components,
            aibom_mode,
        }));
    }

    generate_vex_workspace_sbom(VexSbomInputs {
        canonical_root: &prep.canonical_root,
        max_file_bytes: prep.max_file_bytes,
        resolved_advisory_db: prep.resolved_advisory_db.as_deref(),
        workspace_name,
        loaded_baseline,
        lockfile_paths,
        source_paths,
        weight_components,
        aibom_mode,
    })
}

#[cfg(test)]
mod tests {
    use uirapia_core::{BaselineEntry, Confidence, CweId, EngineKind, SourcePosition};

    use super::*;

    #[test]
    fn resolve_scan_thread_count_clamps_default_and_honors_valid_env_override() {
        assert_eq!(resolve_scan_thread_count(None, 0), 1);
        assert_eq!(resolve_scan_thread_count(None, 1), 1);
        assert_eq!(resolve_scan_thread_count(None, 4), 4);
        assert_eq!(resolve_scan_thread_count(None, 8), 8);
        assert_eq!(resolve_scan_thread_count(None, 16), 16);
        assert_eq!(
            resolve_scan_thread_count(None, 32),
            MAX_DEFAULT_SCAN_THREADS
        );
        assert_eq!(
            resolve_scan_thread_count(None, 64),
            MAX_DEFAULT_SCAN_THREADS
        );
        assert_eq!(
            resolve_scan_thread_count(None, 128),
            MAX_DEFAULT_SCAN_THREADS
        );
        assert_eq!(resolve_scan_thread_count(Some("4"), 32), 4);
        assert_eq!(resolve_scan_thread_count(Some(" 32 "), 32), 32);
        assert_eq!(
            resolve_scan_thread_count(Some(""), 32),
            MAX_DEFAULT_SCAN_THREADS
        );
        assert_eq!(
            resolve_scan_thread_count(Some("0"), 32),
            MAX_DEFAULT_SCAN_THREADS
        );
        assert_eq!(
            resolve_scan_thread_count(Some("abc"), 32),
            MAX_DEFAULT_SCAN_THREADS
        );
    }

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

    #[test]
    fn merge_component_entry_deduplicates_and_merges_distinct_metadata() {
        let mut target = SbomComponent::new(
            "demo".to_string(),
            "1.0.0".to_string(),
            "cargo".to_string(),
            "pkg:cargo/demo@1.0.0".to_string(),
            vec!["a.lock".to_string()],
        );
        let h1 = uirapia_core::SbomHash::new("SHA-256".to_string(), "1".repeat(64));
        let h2 = uirapia_core::SbomHash::new("SHA-256".to_string(), "2".repeat(64));
        target.hashes.push(h1.clone());
        let mut er1 = SbomExternalReference::new("build-meta".to_string(), "u1".to_string());
        er1.comment = Some("c1".to_string());
        target.external_references.push(er1.clone());
        let p1 = uirapia_core::SbomProperty::new("k1".to_string(), "v1".to_string());
        let p2 = uirapia_core::SbomProperty::new("k2".to_string(), "v2".to_string());
        target.properties.push(p1.clone());

        let mut incoming = target.clone();
        incoming.manifest_paths.push("b.lock".to_string());
        incoming.hashes.push(h2.clone());
        incoming.omnibor_gitoid = Some(format!("gitoid:blob:sha256:{}", "a".repeat(64)));
        let mut er_kind = er1.clone();
        er_kind.kind = "evidence".to_string();
        let mut er_url = er1.clone();
        er_url.url = "u2".to_string();
        let mut er_comment = er1.clone();
        er_comment.comment = Some("c2".to_string());
        incoming
            .external_references
            .extend([er_kind.clone(), er_url.clone(), er_comment.clone()]);
        incoming.properties.push(p2.clone());
        let mut card = uirapia_core::SbomModelCard::default();
        card.architecture_family = Some("llama".to_string());
        incoming.model_card = Some(card);

        merge_component_entry(&mut target, incoming);
        assert_eq!(target.manifest_paths, vec!["a.lock", "b.lock"]);
        assert_eq!(target.hashes, vec![h1, h2]);
        assert!(target.omnibor_gitoid.is_some());
        assert_eq!(
            target.external_references,
            vec![er1, er_kind, er_url, er_comment]
        );
        assert_eq!(target.properties, vec![p1, p2]);
        assert!(target.model_card.is_some());

        let saved_gitoid = target.omnibor_gitoid.clone();
        let saved_card = target.model_card.clone();
        let mut overwrite = SbomComponent::new(
            "demo".to_string(),
            "1.0.0".to_string(),
            "cargo".to_string(),
            "pkg:cargo/demo@1.0.0".to_string(),
            Vec::new(),
        );
        overwrite.omnibor_gitoid = Some(format!("gitoid:blob:sha256:{}", "b".repeat(64)));
        let mut card2 = uirapia_core::SbomModelCard::default();
        card2.architecture_family = Some("qwen".to_string());
        overwrite.model_card = Some(card2);
        merge_component_entry(&mut target, overwrite);
        assert_eq!(target.omnibor_gitoid, saved_gitoid);
        assert_eq!(target.model_card, saved_card);
    }

    #[test]
    fn scrub_sbom_report_redacts_secrets_and_preserves_omnibor_gitoids() {
        let tok = concat!("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let valid_gitoid = format!("gitoid:blob:sha256:{}", "f".repeat(64));
        let mut report = SbomReport::default();
        let mut comp = SbomComponent::new(
            format!("pkg-{tok}"),
            "1.0.0".to_string(),
            "cargo".to_string(),
            "pkg:cargo/demo@1.0.0".to_string(),
            Vec::new(),
        );
        comp.external_references.push(SbomExternalReference::new(
            "build-meta".to_string(),
            valid_gitoid.clone(),
        ));
        comp.external_references.push(SbomExternalReference::new(
            "vcs".to_string(),
            format!("https://example.org/{tok}"),
        ));
        report.components.push(comp);
        let mut svc = SbomService::new("urn:svc:1".to_string(), "srv".to_string());
        svc.endpoints.push(format!("https://example.org/{tok}"));
        report.services.push(svc);
        let mut tool = uirapia_core::SbomToolComponent::new("tool".to_string());
        tool.description = Some(format!("uses {tok}"));
        report.tool_components.push(tool);

        scrub_sbom_report(&mut report);
        let serialized = format!("{report:?}");
        assert!(!serialized.contains(tok));
        assert!(
            report
                .components
                .first()
                .is_some_and(|c| c.external_references.iter().any(|r| r.url == valid_gitoid))
        );
    }

    fn assert_model_card_scrubbed(card: &uirapia_core::SbomModelCard, tok: &str) {
        assert!(
            card.architecture_family
                .as_deref()
                .is_some_and(|v| !v.contains(tok)),
            "model_card.architecture_family not scrubbed"
        );
        assert!(
            card.model_architecture
                .as_deref()
                .is_some_and(|v| !v.contains(tok)),
            "model_card.model_architecture not scrubbed"
        );
        assert!(
            card.learning_type
                .as_deref()
                .is_some_and(|v| !v.contains(tok)),
            "model_card.learning_type not scrubbed"
        );
        assert!(
            card.tasks.iter().all(|v| !v.contains(tok)),
            "model_card.tasks not scrubbed"
        );
        assert!(
            card.inputs.iter().all(|v| !v.contains(tok)),
            "model_card.inputs not scrubbed"
        );
        assert!(
            card.outputs.iter().all(|v| !v.contains(tok)),
            "model_card.outputs not scrubbed"
        );
        assert!(
            card.datasets.iter().all(|v| !v.contains(tok)),
            "model_card.datasets not scrubbed"
        );
    }

    #[test]
    fn scrub_sbom_report_redacts_component_model_card_and_preserves_clean_digests() {
        let tok = concat!("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let valid_gitoid = format!("gitoid:blob:sha256:{}", "a".repeat(64));
        let oci_digest = format!("sha256:{}", "b".repeat(64));
        let oci_purl = format!("pkg:oci/app@{oci_digest}");
        let mut report = SbomReport::default();

        let mut comp = SbomComponent::new(
            "model-pkg".to_string(),
            format!("1.0.0-{tok}"),
            "cargo".to_string(),
            format!("pkg:cargo/model-pkg@1.0.0-{tok}"),
            vec![format!("models/{tok}/config.json")],
        );
        let mut card = uirapia_core::SbomModelCard::default();
        card.architecture_family = Some(format!("arch-{tok}"));
        card.model_architecture = Some(format!("model-{tok}"));
        card.learning_type = Some(format!("supervised-{tok}"));
        card.tasks = vec![format!("task-{tok}")];
        card.inputs = vec![format!("input-{tok}")];
        card.outputs = vec![format!("output-{tok}")];
        card.datasets = vec![format!("dataset-{tok}")];
        comp.model_card = Some(card);
        report.components.push(comp);

        let mut clean = SbomComponent::new(
            "app".to_string(),
            oci_digest.clone(),
            "oci".to_string(),
            oci_purl.clone(),
            vec!["manifest.json".to_string()],
        );
        clean.omnibor_gitoid = Some(valid_gitoid.clone());
        clean.external_references.push(SbomExternalReference::new(
            "build-meta".to_string(),
            valid_gitoid.clone(),
        ));
        report.components.push(clean);

        scrub_sbom_report(&mut report);

        let first = report.components.first();
        assert!(first.is_some(), "expected first component");
        if let Some(c) = first {
            assert!(!c.version.contains(tok), "component version not scrubbed");
            assert!(!c.purl.contains(tok), "component purl not scrubbed");
            assert!(
                c.manifest_paths.iter().all(|p| !p.contains(tok)),
                "component manifest_paths not scrubbed"
            );
            assert!(c.model_card.is_some(), "expected model_card");
            if let Some(mc) = &c.model_card {
                assert_model_card_scrubbed(mc, tok);
            }
        }
        let second = report.components.get(1);
        assert!(second.is_some_and(|c| {
            c.version == oci_digest
                && c.purl == oci_purl
                && c.omnibor_gitoid.as_deref() == Some(valid_gitoid.as_str())
                && c.external_references.iter().any(|r| r.url == valid_gitoid)
        }));
        let serialized = format!("{report:?}");
        assert!(!serialized.contains(tok), "scrubbed report leaked fixture");
    }

    #[test]
    fn scrub_sbom_report_redacts_vulnerability_dependency_and_version_fields() {
        let tok = concat!("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let mut report = SbomReport::default();

        let mut vuln = uirapia_core::SbomVulnerability::new(
            "CVE-2026-0001".to_string(),
            format!("pkg:cargo/model-pkg@1.0.0-{tok}"),
            format!("model-{tok}"),
            format!("1.0.0-{tok}"),
            format!("1.0.1-{tok}"),
            "cargo".to_string(),
            format!("Cargo.lock-{tok}"),
            uirapia_core::Severity::High,
            format!("summary leaks {tok}"),
            false,
            0.1,
            false,
            "0".repeat(64),
        );
        vuln.aliases = vec![format!("GHSA-{tok}")];
        report.vulnerabilities.push(vuln);
        report
            .dependencies
            .push(uirapia_core::SbomDependencyEdge::new(
                format!("pkg:cargo/parent@{tok}"),
                vec![format!("pkg:cargo/child@{tok}")],
            ));
        let mut svc = SbomService::new("urn:svc:2".to_string(), "mcp-srv".to_string());
        svc.version = Some(format!("2.0.0-{tok}"));
        report.services.push(svc);
        let mut tool = uirapia_core::SbomToolComponent::new("plugin".to_string());
        tool.version = Some(format!("3.0.0-{tok}"));
        report.tool_components.push(tool);

        scrub_sbom_report(&mut report);

        let vuln = report.vulnerabilities.first();
        assert!(vuln.is_some(), "expected vulnerability");
        if let Some(v) = vuln {
            assert!(!v.purl.contains(tok), "vuln.purl not scrubbed");
            assert!(
                !v.package_name.contains(tok),
                "vuln.package_name not scrubbed"
            );
            assert!(
                !v.installed_version.contains(tok),
                "vuln.installed_version not scrubbed"
            );
            assert!(
                !v.fixed_version.contains(tok),
                "vuln.fixed_version not scrubbed"
            );
            assert!(
                !v.manifest_path.contains(tok),
                "vuln.manifest_path not scrubbed"
            );
            assert!(
                !v.aliases.iter().any(|a| a.contains(tok)),
                "vuln.aliases not scrubbed"
            );
            assert!(!v.summary.contains(tok), "vuln.summary not scrubbed");
        }
        let edge = report.dependencies.first();
        assert!(edge.is_some(), "expected dependency edge");
        if let Some(e) = edge {
            assert!(!e.parent_ref.contains(tok), "edge.parent_ref not scrubbed");
            assert!(
                e.depends_on.iter().all(|d| !d.contains(tok)),
                "edge.depends_on not scrubbed"
            );
        }
        assert!(
            report
                .services
                .first()
                .and_then(|s| s.version.as_deref())
                .is_some_and(|v| !v.contains(tok)),
            "service.version not scrubbed"
        );
        assert!(
            report
                .tool_components
                .first()
                .and_then(|t| t.version.as_deref())
                .is_some_and(|v| !v.contains(tok)),
            "tool.version not scrubbed"
        );
        let serialized = format!("{report:?}");
        assert!(!serialized.contains(tok), "scrubbed report leaked fixture");
    }

    #[test]
    fn generate_workspace_sbom_tracks_exact_files_scanned_for_fast_and_vex() {
        let Ok(tmp) = tempfile::TempDir::new() else {
            return;
        };
        let root = tmp.path();
        assert!(std::fs::create_dir_all(root.join("a")).is_ok());
        assert!(std::fs::create_dir_all(root.join("b")).is_ok());
        assert!(std::fs::create_dir_all(root.join("src")).is_ok());
        let lock = "version = 3\n\n[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n";
        assert!(std::fs::write(root.join("a/Cargo.lock"), lock).is_ok());
        assert!(std::fs::write(root.join("b/Cargo.lock"), lock).is_ok());
        assert!(
            std::fs::write(
                root.join(".mcp.json"),
                r#"{"mcpServers":{"srv":{"command":"npx","args":["pkg@1.0.0"]}}}"#,
            )
            .is_ok()
        );
        assert!(std::fs::write(root.join("Modelfile"), "FROM llama3.2:latest\n").is_ok());
        assert!(std::fs::write(root.join("AGENTS.md"), "# Agents\n").is_ok());
        assert!(std::fs::write(root.join("m1.onnx"), vec![0xffu8; 8]).is_ok());
        assert!(std::fs::write(root.join("m2.gguf"), vec![0xfeu8; 8]).is_ok());
        assert!(std::fs::write(root.join("m3.safetensors"), vec![0xfdu8; 8]).is_ok());
        assert!(std::fs::write(root.join("src/lib.rs"), "pub fn ok() {}\n").is_ok());
        assert!(std::fs::write(root.join("src/extra.rs"), "pub fn extra() {}\n").is_ok());

        let fast_inc = generate_workspace_sbom(root, false, AibomMode::Include, None, None);
        assert!(fast_inc.is_ok(), "fast inc failed: {fast_inc:?}");
        if let Ok(out) = fast_inc {
            assert_eq!(out.files_scanned, 8);
            assert_ne!(out.report.services.len(), 0);
        }

        let fast_exc = generate_workspace_sbom(root, false, AibomMode::Exclude, None, None);
        assert!(fast_exc.is_ok(), "fast exc failed: {fast_exc:?}");
        if let Ok(out) = fast_exc {
            assert_eq!(out.files_scanned, 2);
            assert_eq!(out.report.services.len(), 0);
            assert!(
                !out.report
                    .components
                    .iter()
                    .any(|c| c.ecosystem == "onnx" || c.ecosystem == "gguf")
            );
        }

        let vex_inc = generate_workspace_sbom(root, true, AibomMode::Include, None, None);
        assert!(vex_inc.is_ok(), "vex inc failed: {vex_inc:?}");
        if let Ok(out) = vex_inc {
            assert_eq!(out.files_scanned, 10);
            assert_ne!(out.report.services.len(), 0);
        }

        let vex_exc = generate_workspace_sbom(root, true, AibomMode::Exclude, None, None);
        assert!(vex_exc.is_ok(), "vex exc failed: {vex_exc:?}");
        if let Ok(out) = vex_exc {
            assert_eq!(out.files_scanned, 7);
            assert_eq!(out.report.services.len(), 0);
            assert!(
                !out.report
                    .components
                    .iter()
                    .any(|c| c.ecosystem == "onnx" || c.ecosystem == "gguf")
            );
        }
    }

    #[test]
    fn execute_scan_scans_plaintext_files_starting_with_mz() {
        let Ok(tmp) = tempfile::TempDir::new() else {
            return;
        };
        let root = tmp.path();
        let tok = concat!("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        assert!(std::fs::write(root.join(".env"), format!("MZ_API_KEY={tok}\n")).is_ok());
        assert!(
            std::fs::write(
                root.join("mz_app.py"),
                "MZ = 1\nimport os\ndef run(cmd):\n    os.system(cmd)\n"
            )
            .is_ok()
        );
        let mut pe = Vec::with_capacity(68);
        pe.extend_from_slice(b"MZ");
        pe.resize(60, 0);
        pe.extend_from_slice(&64u32.to_le_bytes());
        pe.extend_from_slice(b"PE\0\0");
        assert!(std::fs::write(root.join("real.exe"), pe).is_ok());

        let report = execute_scan(&ScanInvocation {
            target: root.to_path_buf(),
            chains_mode: ChainsMode::Disable,
            vendor_vex_mode: VendorVexMode::Apply,
            ..ScanInvocation::default()
        });
        assert!(report.is_ok(), "scan failed");
        if let Ok(scan) = report {
            assert_eq!(scan.files_scanned, 2, "expected .env and mz_app.py scanned");
            assert!(
                scan.findings.iter().any(|f| {
                    f.engine == uirapia_core::EngineKind::Secrets && f.path == Path::new(".env")
                }),
                "expected secret finding in .env starting with MZ"
            );
            assert!(
                scan.findings.iter().any(|f| {
                    f.engine == uirapia_core::EngineKind::Sast && f.path == Path::new("mz_app.py")
                }),
                "expected SAST finding in mz_app.py starting with MZ"
            );
        }
    }

    fn mk_ext_ref(kind: &str, url: &str, comment: &str) -> SbomExternalReference {
        let mut r = SbomExternalReference::new(kind.to_string(), url.to_string());
        r.comment = Some(comment.to_string());
        r.hashes = vec![
            uirapia_core::SbomHash::new("SHA-256".to_string(), "ff".to_string()),
            uirapia_core::SbomHash::new("SHA-1".to_string(), "cc".to_string()),
            uirapia_core::SbomHash::new("SHA-256".to_string(), "aa".to_string()),
        ];
        r
    }

    fn mk_test_extraction(tag: &str, manifest: &str, arch: &str) -> (PathBuf, AibomExtraction) {
        let mut comp = SbomComponent::new(
            "demo-model".to_string(),
            "1.0".to_string(),
            "hf".to_string(),
            "pkg:generic/demo-model@1.0".to_string(),
            vec![manifest.to_string()],
        );
        comp.omnibor_gitoid = Some(format!("gitoid:blob:sha256:{tag}"));
        let mut card = uirapia_core::SbomModelCard::default();
        card.architecture_family = Some(arch.to_string());
        comp.model_card = Some(card);
        comp.hashes = vec![
            uirapia_core::SbomHash::new("SHA-256".to_string(), format!("{tag}2")),
            uirapia_core::SbomHash::new("SHA-1".to_string(), format!("{tag}9")),
            uirapia_core::SbomHash::new("SHA-256".to_string(), format!("{tag}1")),
        ];
        comp.properties = vec![
            uirapia_core::SbomProperty::new("z:prop".to_string(), tag.to_string()),
            uirapia_core::SbomProperty::new("a:prop".to_string(), tag.to_string()),
        ];
        comp.external_references = vec![
            mk_ext_ref("evidence", "https://example.test/b", "c2"),
            mk_ext_ref("build-meta", "https://example.test/b", "c1"),
            mk_ext_ref("build-meta", "https://example.test/a", "c2"),
            mk_ext_ref("build-meta", "https://example.test/a", "c1"),
        ];
        let svc = SbomService::new("urn:mcp:shared".to_string(), format!("svc-{tag}"));
        let mut ext = AibomExtraction::default();
        ext.components.push(comp);
        ext.services.push(svc);
        ext.root_external_references = vec![
            mk_ext_ref("evidence", "https://example.test/r2", "c1"),
            mk_ext_ref("build-meta", "https://example.test/r1", "c2"),
            mk_ext_ref("build-meta", "https://example.test/r1", "c1"),
        ];
        (PathBuf::from(format!("{tag}/aibom.json")), ext)
    }

    fn mk_weight(purl: &str, manifest: &str, oid: &str) -> SbomComponent {
        let mut w = SbomComponent::new(
            "w".to_string(),
            "1.0".to_string(),
            "gguf".to_string(),
            purl.to_string(),
            vec![manifest.to_string()],
        );
        w.omnibor_gitoid = Some(oid.to_string());
        w
    }

    #[test]
    fn merge_aibom_into_report_is_order_independent_and_sorts_merged_fields() {
        let ext_a = mk_test_extraction("a", "a/model.json", "llama");
        let ext_z = mk_test_extraction("z", "z/model.json", "qwen");
        let weight_first = mk_weight("pkg:generic/w-shared", "a/w.gguf", "oid-a");
        let weight_last = mk_weight("pkg:generic/w-shared", "z/w.gguf", "oid-z");
        let weight_other = mk_weight("pkg:generic/w-alpha", "m/alpha.gguf", "oid-alpha");

        let mut report_rev = SbomReport::default();
        merge_aibom_into_report(
            &mut report_rev,
            vec![ext_z.clone(), ext_a.clone()],
            vec![
                weight_last.clone(),
                weight_other.clone(),
                weight_first.clone(),
            ],
            AibomMode::Include,
        );
        let mut report_fwd = SbomReport::default();
        merge_aibom_into_report(
            &mut report_fwd,
            vec![ext_a, ext_z],
            vec![weight_other, weight_first, weight_last],
            AibomMode::Include,
        );
        assert_eq!(report_rev, report_fwd);

        let model = report_rev
            .components
            .iter()
            .find(|c| c.purl == "pkg:generic/demo-model@1.0");
        assert_eq!(
            model.and_then(|c| c.omnibor_gitoid.as_deref()),
            Some("gitoid:blob:sha256:a")
        );
        assert_eq!(
            model
                .and_then(|c| c.model_card.as_ref())
                .and_then(|m| m.architecture_family.as_deref()),
            Some("llama")
        );
        assert_eq!(
            model.map(|c| c.manifest_paths.as_slice()),
            Some(["a/model.json".to_string(), "z/model.json".to_string()].as_slice())
        );
        if let Some(c) = model {
            assert!(c.hashes.is_sorted_by_key(|h| (&h.alg, &h.content)));
            assert!(c.properties.is_sorted());
            assert!(
                c.external_references
                    .is_sorted_by_key(|r| (&r.kind, &r.url, &r.comment))
            );
            for ext_ref in &c.external_references {
                assert!(ext_ref.hashes.is_sorted_by_key(|h| (&h.alg, &h.content)));
            }
        }
        assert_eq!(
            report_rev
                .components
                .iter()
                .find(|c| c.purl == "pkg:generic/w-shared")
                .and_then(|c| c.omnibor_gitoid.as_deref()),
            Some("oid-a")
        );
        assert_eq!(
            report_rev.services.first().map(|s| s.name.as_str()),
            Some("svc-a")
        );
        assert!(
            report_rev
                .root_external_references
                .is_sorted_by_key(|r| (&r.kind, &r.url, &r.comment))
        );
        for ext_ref in &report_rev.root_external_references {
            assert!(ext_ref.hashes.is_sorted_by_key(|h| (&h.alg, &h.content)));
        }

        let ts = Some("2026-12-27T00:00:00Z");
        let bom_rev = uirapia_sarif::build_cyclonedx_bom("demo", &report_rev, false, "0.3.0", ts);
        let bom_fwd = uirapia_sarif::build_cyclonedx_bom("demo", &report_fwd, false, "0.3.0", ts);
        assert_eq!(bom_rev.serial_number, bom_fwd.serial_number);
        assert_eq!(
            uirapia_sarif::to_cyclonedx_json_pretty(&bom_rev),
            uirapia_sarif::to_cyclonedx_json_pretty(&bom_fwd)
        );
    }

    #[test]
    fn parallel_scan_and_vex_sbom_produce_identical_cyclonedx_across_runs() {
        let Ok(tmp) = tempfile::TempDir::new() else {
            return;
        };
        let root = tmp.path();
        assert!(
            std::fs::write(
                root.join("Cargo.lock"),
                "version = 3\n\n[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n",
            )
            .is_ok()
        );
        for sub in ["a", "b", "c", "m", "z"] {
            let dir = root.join(sub);
            assert!(std::fs::create_dir_all(&dir).is_ok());
            assert!(std::fs::write(dir.join("Modelfile"), "FROM llama3.2:latest\n").is_ok());
            assert!(
                std::fs::write(
                    dir.join(".mcp.json"),
                    r#"{"mcpServers":{"shared":{"command":"npx","args":["demo-mcp@1.0.0"]}}}"#,
                )
                .is_ok()
            );
            assert!(
                std::fs::write(
                    dir.join("config.json"),
                    r#"{"model_type":"llama","architectures":["LlamaForCausalLM"]}"#,
                )
                .is_ok()
            );
            assert!(std::fs::write(dir.join("model.gguf"), vec![0xfeu8; 8]).is_ok());
            assert!(std::fs::write(dir.join("model.onnx"), vec![0xffu8; 8]).is_ok());
        }
        let src_dir = root.join("src");
        assert!(std::fs::create_dir_all(&src_dir).is_ok());
        for idx in 0..24 {
            assert!(
                std::fs::write(
                    src_dir.join(format!("mod_{idx:02}.rs")),
                    format!("pub fn f{idx}() -> usize {{ {idx} }}\n"),
                )
                .is_ok()
            );
        }

        let ts = Some("2026-12-27T00:00:00Z");
        let mut vex_ref: Option<(String, String)> = None;
        let mut scan_ref: Option<(String, String)> = None;
        for _ in 0..5 {
            let sbom_out = generate_workspace_sbom(root, true, AibomMode::Include, None, None);
            assert!(sbom_out.is_ok(), "vex sbom failed: {sbom_out:?}");
            if let Ok(out) = sbom_out {
                let bom =
                    uirapia_sarif::build_cyclonedx_bom("demo", &out.report, true, "0.3.0", ts);
                let json = uirapia_sarif::to_cyclonedx_json_pretty(&bom).unwrap_or_default();
                if let Some((ref sn, ref body)) = vex_ref {
                    assert_eq!(&bom.serial_number, sn);
                    assert_eq!(&json, body);
                } else {
                    vex_ref = Some((bom.serial_number, json));
                }
            }
            let scan_out = execute_scan(&ScanInvocation {
                target: root.to_path_buf(),
                collect_sbom: true,
                chains_mode: ChainsMode::Disable,
                vendor_vex_mode: VendorVexMode::Apply,
                ..ScanInvocation::default()
            });
            assert!(scan_out.is_ok(), "scan failed: {scan_out:?}");
            if let Ok(scan) = scan_out {
                let bom = uirapia_sarif::build_cyclonedx_bom(
                    "demo",
                    &scan.sbom_report,
                    true,
                    "0.3.0",
                    ts,
                );
                let json = uirapia_sarif::to_cyclonedx_json_pretty(&bom).unwrap_or_default();
                if let Some((ref sn, ref body)) = scan_ref {
                    assert_eq!(&bom.serial_number, sn);
                    assert_eq!(&json, body);
                } else {
                    scan_ref = Some((bom.serial_number, json));
                }
            }
        }
    }

    #[test]
    fn generate_vex_workspace_sbom_counts_single_source_file_accurately() {
        let Ok(tmp_src) = tempfile::TempDir::new() else {
            return;
        };
        let root_src = tmp_src.path();
        let lock = "version = 3\n\n[[package]]\nname = \"demo\"\nversion = \"1.0.0\"\n";
        assert!(std::fs::create_dir_all(root_src.join("src")).is_ok());
        assert!(std::fs::write(root_src.join("Cargo.lock"), lock).is_ok());
        assert!(std::fs::write(root_src.join("src/lib.rs"), "pub fn ok() {}\n").is_ok());
        let src_out = generate_workspace_sbom(root_src, true, AibomMode::Exclude, None, None);
        assert!(
            src_out.is_ok(),
            "single-source vex sbom failed: {src_out:?}"
        );
        if let Ok(out) = src_out {
            assert_eq!(out.files_scanned, 2);
        }

        let Ok(tmp_ai) = tempfile::TempDir::new() else {
            return;
        };
        let root_ai = tmp_ai.path();
        assert!(std::fs::write(root_ai.join("Cargo.lock"), lock).is_ok());
        assert!(std::fs::write(root_ai.join("Modelfile"), "FROM llama3.2:latest\n").is_ok());
        let ai_out = generate_workspace_sbom(root_ai, true, AibomMode::Include, None, None);
        assert!(ai_out.is_ok(), "single-aibom vex sbom failed: {ai_out:?}");
        if let Ok(out) = ai_out {
            assert_eq!(out.files_scanned, 2);
            assert!(out.report.components.len() >= 2);
        }
    }

    #[test]
    fn ensure_bounded_rayon_pool_caps_global_threads_at_default_limit() {
        ensure_bounded_rayon_pool();
        let available = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        let env_raw = std::env::var("RAYON_NUM_THREADS").ok();
        let expected = resolve_scan_thread_count(env_raw.as_deref(), available);
        assert_eq!(rayon::current_num_threads(), expected);
    }
}
