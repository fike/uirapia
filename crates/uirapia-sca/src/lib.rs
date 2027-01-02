// SPDX-License-Identifier: Apache-2.0

//! Lockfile parser (`Cargo.lock`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`,
//! `bun.lock`, `requirements.txt`, `go.mod`, ...), `OSV`/`EPSS`/`CISA` `KEV` enrichment, and
//! workspace source reachability analyzer.

mod advisories;
mod cvss;
mod epss_kev_sync;
mod js_lockfiles;
mod lockfiles;
mod oci_image;
mod origin_classifiers;
mod osv_sync;
mod python_lockfiles;
mod reachability;
mod tar_stream;
mod vulnrichment_sync;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub use uirapia_core::{
    Bod2604Sla, ContextSectionConfig, DependencyScope, MissionImpact, ReachabilityProvenance,
    SsvcAssessment, SsvcAutomatable, SsvcDecision, SsvcExploitation, SsvcSignals,
    SsvcTechnicalImpact, evaluate_cisa_ssvc_table, evaluate_finding_ssvc,
};
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, RuleMetadata, SbomComponent, SbomExternalReference,
    SbomHash, SbomProperty, SbomReport, SbomVulnerability, ScannedFile, Severity, build_purl,
    compute_artifact_digests_bytes, compute_fingerprint,
};

#[doc(hidden)]
pub use advisories::fuzz_advisory_entries_json;
pub use advisories::{
    AdvisoryDbStatus, AdvisoryEntry, AdvisoryVersionRange, DEFAULT_STALE_CACHE_THRESHOLD_SECS,
    builtin_advisories, compare_ecosystem_versions, evaluate_scan_advisories_status,
    evaluate_scan_advisories_status_with_entries, inspect_advisory_cache,
    inspect_advisory_cache_with_max_age, is_ecosystem_version_vulnerable, is_version_vulnerable,
    parse_semver_tuple,
};
pub use cvss::parse_cvss_base_score;
pub use epss_kev_sync::{
    AdvisorySyncOptions, DEFAULT_EPSS_API_URL, DEFAULT_KEV_FEED_URL, EnrichmentFeedStatus,
};
pub use lockfiles::is_lockfile_path;
#[doc(hidden)]
pub use oci_image::fuzz_oci_provenance_inputs;
pub use oci_image::{
    ImageScanReport, scan_oci_image_archive_parallel_with_visitor_checked,
    scan_oci_image_archive_with_visitor, scan_oci_image_archive_with_visitor_checked,
};
#[doc(hidden)]
pub use osv_sync::fuzz_osv_vuln_json;
pub use osv_sync::{
    DEFAULT_OSV_API_URL, OsvPlannedQuery, OsvQueryPlan, OsvQueryProvenance, OsvSkippedReasons,
    OsvSyncReport, plan_image_osv_sync, plan_osv_sync, sync_image_osv_advisories,
    sync_image_osv_advisories_with_options, sync_osv_advisories, sync_osv_advisories_with_options,
    validate_advisory_sync_urls,
};
#[doc(hidden)]
pub use reachability::fuzz_js_ts_imports;
pub use reachability::record_file_imports;
#[doc(hidden)]
pub use tar_stream::fuzz_tar_stream_bytes;
pub use vulnrichment_sync::DEFAULT_VULNRICHMENT_URL;
#[doc(hidden)]
pub use vulnrichment_sync::fuzz_vulnrichment_payload;

use advisories::{AdvisoryIndex, load_advisories};
use lockfiles::{
    ParsedDependency, build_reverse_adjacency, is_lockfile, parse_lockfile, parse_lockfile_graph,
    resolve_direct_ancestors,
};
use reachability::{
    collect_scoped_imported_packages, dependency_watch_key, ecosystem_mask_bit,
    is_dependency_reachable, is_package_reachable, path_ecosystem_bit, visit_file_imports_scoped,
    watch_key_for_name,
};

/// Returns `true` when `file` is a supported lockfile or dependency manifest.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{LineIndex, ScannedFile};
/// use uirapia_sca::is_sca_lockfile;
///
/// let lock = ScannedFile {
///     abs_path: PathBuf::from("Cargo.lock"),
///     rel_path: PathBuf::from("Cargo.lock"),
///     line_index: LineIndex::new("version = 3\n"),
///     content: "version = 3\n".to_string(),
/// };
/// let src = ScannedFile {
///     abs_path: PathBuf::from("src/lib.rs"),
///     rel_path: PathBuf::from("src/lib.rs"),
///     line_index: LineIndex::new("pub fn ok() {}\n"),
///     content: "pub fn ok() {}\n".to_string(),
/// };
/// assert!(is_sca_lockfile(&lock));
/// assert!(!is_sca_lockfile(&src));
/// ```
pub fn is_sca_lockfile(file: &ScannedFile) -> bool {
    is_lockfile(file)
}

/// Rule identifier for vulnerable third-party dependencies.
pub const RULE_SCA_VULNERABLE_DEP: &str = "UIRAPIA-SCA-001";

/// Returns the canonical identifier of the `sca` subsystem.
#[must_use]
pub const fn subsystem_name() -> &'static str {
    "uirapia-sca"
}

/// Returns built-in `SCA` rule metadata descriptors (`UIRAPIA-SCA-001`, `CWE-1395`).
#[must_use]
pub fn builtin_rules() -> Vec<RuleMetadata> {
    vec![RuleMetadata {
        id: RULE_SCA_VULNERABLE_DEP.to_string(),
        engine: EngineKind::Sca,
        languages: vec![
            "rust".to_string(),
            "javascript".to_string(),
            "typescript".to_string(),
            "python".to_string(),
            "go".to_string(),
            "java".to_string(),
            "php".to_string(),
            "c".to_string(),
            "cpp".to_string(),
            "ruby".to_string(),
        ],
        severity: Severity::High,
        confidence: Confidence::High,
        cwe: CweId::new(1395),
        owasp: Some("A06:2021".to_string()),
        message: "Dependency version matches a known security advisory (`CWE-1395`).".to_string(),
        remediation:
            "Upgrade the dependency in your manifest/lockfile to at least the patched version."
                .to_string(),
        references: vec![
            "https://cwe.mitre.org/data/definitions/1395.html".to_string(),
            "https://osv.dev/".to_string(),
        ],
    }]
}

fn sca_reachability_details(
    reachability: ReachabilityProvenance,
    via_parent: Option<&str>,
) -> (Confidence, Option<bool>, String) {
    match reachability {
        ReachabilityProvenance::DirectImport => (
            Confidence::High,
            Some(true),
            "reachable: directly imported in workspace sources".to_string(),
        ),
        ReachabilityProvenance::TransitiveImport => (
            Confidence::Medium,
            None,
            match via_parent {
                Some(parent) => {
                    format!("not directly imported; transitive via `{parent}`, which is imported")
                }
                None => "not directly imported; transitive via an imported package".to_string(),
            },
        ),
        ReachabilityProvenance::NotImported => (
            Confidence::Low,
            Some(false),
            match via_parent {
                Some(parent) => format!(
                    "not directly imported; transitive via `{parent}`, which is not directly imported"
                ),
                None => "not directly imported: no direct imports found in workspace sources"
                    .to_string(),
            },
        ),
        _ => (
            Confidence::Medium,
            None,
            "reachability unknown: source reachability not analyzed".to_string(),
        ),
    }
}

pub(crate) fn build_sca_finding_from_parts(
    rel_path: &Path,
    rel_path_str: &str,
    snippet: Option<String>,
    dep: &ParsedDependency,
    adv: &AdvisoryEntry,
    reachability: ReachabilityProvenance,
    via_parent: Option<&str>,
) -> Finding {
    let (confidence, reachable_opt, reach_note) =
        sca_reachability_details(reachability, via_parent);
    let kev_tag = if adv.kev == Some(true) {
        " [CISA KEV]"
    } else {
        ""
    };
    let detail = if adv.summary.is_empty() {
        "known vulnerability"
    } else {
        adv.summary.as_str()
    };
    let raw_eco = adv.ecosystem.as_deref().unwrap_or(dep.ecosystem);
    let effective_eco =
        if matches!(dep.ecosystem, "apk" | "deb") && !crate::advisories::is_os_ecosystem(raw_eco) {
            dep.ecosystem
        } else {
            raw_eco
        };
    let fixed_opt = adv.effective_fixed_version(effective_eco, &dep.version);
    let (fix_clause, remediation) = match fixed_opt {
        Some(fixed_ver) => (
            format!("upgrade to >= `{fixed_ver}`"),
            Some(format!(
                "Upgrade `{}` from `{}` to `{fixed_ver}` or newer to remediate {}.",
                dep.name, dep.version, adv.cve
            )),
        ),
        None => (
            "no upstream fix available".to_string(),
            Some(format!(
                "No upstream fix available yet for `{}` ({}); monitor {} for patched releases or apply compensating controls.",
                dep.name, dep.version, adv.cve
            )),
        ),
    };
    let message = format!(
        "Vulnerable dependency `{}@{}` ({}{kev_tag}: {detail}; {fix_clause}; {reach_note})",
        dep.name, dep.version, adv.cve
    );
    let token = format!("{}@{}@{}", dep.name, dep.version, adv.cve);
    let (_, _, purl) = build_purl(
        dep.ecosystem,
        &dep.name,
        dep.osv_package.as_deref(),
        &dep.version,
        rel_path_str,
    );

    let mut finding = Finding::new(
        RULE_SCA_VULNERABLE_DEP.to_string(),
        EngineKind::Sca,
        adv.severity,
        confidence,
        message,
        rel_path.to_path_buf(),
        dep.pos,
        compute_fingerprint(RULE_SCA_VULNERABLE_DEP, rel_path_str, &token),
    );
    finding.cwe = adv.cwe.or_else(|| CweId::new(1395));
    finding.owasp = Some("A06:2021".to_string());
    finding.remediation = remediation;
    finding.end_line = Some(dep.pos.line);
    finding.snippet = snippet;
    finding.reachable = reachable_opt;
    finding.epss = adv.epss;
    finding.epss_percentile = adv.epss_percentile;
    finding.kev = adv.kev;
    finding.purl = Some(purl);
    finding.vuln_id = Some(adv.cve.clone());
    finding.aliases.clone_from(&adv.aliases);
    finding.ssvc = adv.ssvc;
    finding.dependency_scope = dep.dependency_scope;
    finding
}

fn build_sca_finding(
    file: &ScannedFile,
    dep: &ParsedDependency,
    adv: &AdvisoryEntry,
    reachability: ReachabilityProvenance,
    via_parent: Option<&str>,
) -> Finding {
    let rel = file.rel_path_str();
    let snippet = file.line_index.sanitized_line(&file.content, dep.pos.line);
    build_sca_finding_from_parts(
        &file.rel_path,
        &rel,
        snippet,
        dep,
        adv,
        reachability,
        via_parent,
    )
}

#[derive(Debug)]
struct PendingScaHit {
    rel_path: PathBuf,
    rel_path_str: String,
    snippet: Option<String>,
    dep: ParsedDependency,
    adv: AdvisoryEntry,
    slot_idx: usize,
    ancestor_slots: Vec<(String, usize)>,
}

/// Incrementally builds a lockfile-first reachability watch plan before streaming workspace
/// source files, avoiding per-worker `BTreeSet` import collection and retained lockfile buffers.
#[derive(Debug)]
pub struct ScaWatchBuilder {
    advisory_index: AdvisoryIndex,
    slot_by_pkg: HashMap<(u8, String), usize>,
    watch_ident_to_slots: [HashMap<String, Vec<usize>>; 8],
    active_ecosystems_mask: u8,
    pending_hits: Vec<PendingScaHit>,
    sbom_components: Option<BTreeMap<String, SbomComponent>>,
    sbom_root_ext_refs: Option<BTreeMap<(String, String), SbomExternalReference>>,
}

impl ScaWatchBuilder {
    /// Initializes an incremental `SCA` watch builder without retaining non-vulnerable inventory.
    pub fn new(advisory_db_path: Option<&Path>) -> Result<Self, String> {
        Self::new_with_inventory(advisory_db_path, false)
    }

    /// Initializes an incremental `SCA` watch builder, optionally collecting full `SBOM` component
    /// inventory alongside vulnerability reachability watches.
    pub fn new_with_inventory(
        advisory_db_path: Option<&Path>,
        collect_inventory: bool,
    ) -> Result<Self, String> {
        Ok(Self {
            advisory_index: AdvisoryIndex::from_advisories(load_advisories(advisory_db_path)?),
            slot_by_pkg: HashMap::new(),
            watch_ident_to_slots: Default::default(),
            active_ecosystems_mask: 0,
            pending_hits: Vec::new(),
            sbom_components: collect_inventory.then(BTreeMap::new),
            sbom_root_ext_refs: collect_inventory.then(BTreeMap::new),
        })
    }

    /// Initializes an incremental `SCA` watch builder from preloaded custom cache entries
    /// combined with built-in advisories, avoiding a redundant cache disk read.
    pub fn from_extra_advisories(extra: Vec<AdvisoryEntry>, collect_inventory: bool) -> Self {
        let mut advisories = extra;
        advisories.extend(builtin_advisories());
        Self {
            advisory_index: AdvisoryIndex::from_advisories(advisories),
            slot_by_pkg: HashMap::new(),
            watch_ident_to_slots: Default::default(),
            active_ecosystems_mask: 0,
            pending_hits: Vec::new(),
            sbom_components: collect_inventory.then(BTreeMap::new),
            sbom_root_ext_refs: collect_inventory.then(BTreeMap::new),
        }
    }

    fn ensure_watch_slot_for_key(&mut self, bit: u8, norm: String) -> usize {
        if let Some(&slot) = self.slot_by_pkg.get(&(bit, norm.clone())) {
            return slot;
        }
        let slot_idx = self.slot_by_pkg.len();
        self.slot_by_pkg.insert((bit, norm.clone()), slot_idx);
        let bucket_idx = bit.trailing_zeros() as usize;
        if let Some(table) = self.watch_ident_to_slots.get_mut(bucket_idx) {
            let slots = table.entry(norm).or_default();
            if !slots.contains(&slot_idx) {
                slots.push(slot_idx);
            }
        }
        slot_idx
    }

    fn ensure_watch_slot(&mut self, dep: &ParsedDependency) -> usize {
        let (bit, norm) = dependency_watch_key(dep);
        self.ensure_watch_slot_for_key(bit, norm)
    }

    /// Parses a single lockfile, records matching vulnerable dependencies, and pre-extracts their
    /// source snippets so the caller can drop `file` immediately afterwards.
    pub fn ingest_lockfile(&mut self, file: &ScannedFile) {
        if !is_lockfile(file) {
            return;
        }
        let graph = parse_lockfile_graph(file);
        if graph.deps.is_empty() {
            return;
        }
        let rel_str = file.rel_path_str();
        if let Some(inventory) = &mut self.sbom_components {
            let ext_ref = lockfile_external_reference(&rel_str, file.content.as_bytes());
            for dep in &graph.deps {
                record_component_entry_with_ref(inventory, dep, &rel_str, Some(&ext_ref));
            }
            if let Some(root_refs) = &mut self.sbom_root_ext_refs {
                insert_root_ext_ref(root_refs, ext_ref);
            }
        }
        let mut matched: Vec<(ParsedDependency, AdvisoryEntry)> = Vec::new();
        for dep in graph.deps {
            for adv in self.advisory_index.matching_for_dep(&dep, None) {
                if adv.matches_version(
                    adv.ecosystem.as_deref().unwrap_or(dep.ecosystem),
                    &dep.version,
                ) {
                    matched.push((dep.clone(), adv.clone()));
                }
            }
        }
        let reverse_adj = build_reverse_adjacency(&graph.edges);
        for (dep, adv) in matched {
            self.active_ecosystems_mask |= ecosystem_mask_bit(dep.ecosystem);
            let slot_idx = self.ensure_watch_slot(&dep);
            let ancestor_slots: Vec<(String, usize)> =
                resolve_direct_ancestors(&dep.name, &graph.direct_roots, &reverse_adj)
                    .into_iter()
                    .map(|anc| {
                        let (bit, norm) = watch_key_for_name(dep.ecosystem, &anc);
                        let anc_slot = self.ensure_watch_slot_for_key(bit, norm);
                        (anc, anc_slot)
                    })
                    .collect();
            let snippet = file.line_index.sanitized_line(&file.content, dep.pos.line);
            self.pending_hits.push(PendingScaHit {
                rel_path: file.rel_path.clone(),
                rel_path_str: rel_str.clone(),
                snippet,
                dep,
                adv,
                slot_idx,
                ancestor_slots,
            });
        }
    }

    /// Freezes the collected watch targets into a thread-safe lock-free [`ScaWatchPlan`].
    #[must_use]
    pub fn build(self) -> ScaWatchPlan {
        let slot_count = self.slot_by_pkg.len();
        let reachable_flags: Vec<AtomicBool> =
            (0..slot_count).map(|_| AtomicBool::new(false)).collect();
        let sbom_components = self
            .sbom_components
            .map(|map| map.into_values().collect::<Vec<_>>());
        let sbom_root_ext_refs = self
            .sbom_root_ext_refs
            .map(|map| map.into_values().collect::<Vec<_>>());
        ScaWatchPlan {
            watch_ident_to_slots: self.watch_ident_to_slots,
            active_ecosystems_mask: self.active_ecosystems_mask,
            reachable_flags: reachable_flags.into_boxed_slice(),
            remaining_slots: AtomicUsize::new(slot_count),
            pending_hits: self.pending_hits,
            sbom_components,
            sbom_root_ext_refs,
        }
    }
}

pub(crate) fn lockfile_external_reference(rel_path: &str, bytes: &[u8]) -> SbomExternalReference {
    let digests = compute_artifact_digests_bytes(bytes);
    let mut ext_ref = SbomExternalReference::new("build-meta".to_string(), digests.omnibor_gitoid);
    ext_ref.comment = Some(format!("Source lockfile: {rel_path}"));
    ext_ref
        .hashes
        .push(SbomHash::new("SHA-256".to_string(), digests.sha256));
    ext_ref
}

fn insert_root_ext_ref(
    root_refs: &mut BTreeMap<(String, String), SbomExternalReference>,
    ext_ref: SbomExternalReference,
) {
    let key = (
        ext_ref.url.clone(),
        ext_ref.comment.clone().unwrap_or_default(),
    );
    root_refs.entry(key).or_insert(ext_ref);
}

fn push_unique_ext_ref(target: &mut Vec<SbomExternalReference>, ext_ref: &SbomExternalReference) {
    if !target.iter().any(|existing| {
        existing.kind == ext_ref.kind
            && existing.url == ext_ref.url
            && existing.comment == ext_ref.comment
    }) {
        target.push(ext_ref.clone());
    }
}

fn record_component_entry_with_ref(
    inventory: &mut BTreeMap<String, SbomComponent>,
    dep: &ParsedDependency,
    rel_path: &str,
    ext_ref: Option<&SbomExternalReference>,
) {
    let (group, comp_name, purl) = build_purl(
        dep.ecosystem,
        &dep.name,
        dep.osv_package.as_deref(),
        &dep.version,
        rel_path,
    );
    let entry = inventory.entry(purl.clone()).or_insert_with(|| {
        let mut comp = SbomComponent::new(
            comp_name,
            dep.version.clone(),
            dep.ecosystem.to_string(),
            purl,
            Vec::new(),
        );
        comp.group = group;
        comp
    });
    if !entry.manifest_paths.iter().any(|p| p == rel_path) {
        entry.manifest_paths.push(rel_path.to_string());
    }
    entry.dependency_scope =
        DependencyScope::merge_opt(entry.dependency_scope, dep.dependency_scope);
    if let Some(r) = ext_ref {
        push_unique_ext_ref(&mut entry.external_references, r);
    }
}

/// Parses `lockfiles` in one `O(L)` pass without loading advisories or scanning source files,
/// returning a deterministic [`SbomReport`] containing components and lockfile `OmniBOR`
/// `external_references`.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{LineIndex, ScannedFile, is_valid_omnibor_gitoid};
/// use uirapia_sca::collect_lockfile_sbom_report;
///
/// let raw = "version = 3\n\n[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n";
/// let lock = ScannedFile {
///     abs_path: PathBuf::from("Cargo.lock"),
///     rel_path: PathBuf::from("Cargo.lock"),
///     line_index: LineIndex::new(raw),
///     content: raw.to_string(),
/// };
/// let report = collect_lockfile_sbom_report(&[lock]);
/// assert_eq!(report.components.len(), 1);
/// assert!(report.root_external_references.iter().any(|r| is_valid_omnibor_gitoid(&r.url)));
/// ```
#[must_use]
pub fn collect_lockfile_sbom_report(lockfiles: &[ScannedFile]) -> SbomReport {
    let mut inventory = BTreeMap::new();
    let mut root_refs = BTreeMap::new();
    for file in lockfiles {
        if !is_lockfile(file) {
            continue;
        }
        let deps = parse_lockfile(file);
        if deps.is_empty() {
            continue;
        }
        let rel_str = file.rel_path_str();
        let ext_ref = lockfile_external_reference(&rel_str, file.content.as_bytes());
        for dep in &deps {
            record_component_entry_with_ref(&mut inventory, dep, &rel_str, Some(&ext_ref));
        }
        insert_root_ext_ref(&mut root_refs, ext_ref);
    }
    let mut report = SbomReport::new(inventory.into_values().collect(), Vec::new());
    report.root_external_references = root_refs.into_values().collect();
    report
}

/// Parses `lockfiles` in one `O(L)` pass without loading advisories or scanning source files,
/// returning deterministic `purl`-ordered [`SbomComponent`] entries.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{LineIndex, ScannedFile};
/// use uirapia_sca::collect_lockfile_components;
///
/// let raw = "version = 3\n\n[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n";
/// let lock = ScannedFile {
///     abs_path: PathBuf::from("Cargo.lock"),
///     rel_path: PathBuf::from("Cargo.lock"),
///     line_index: LineIndex::new(raw),
///     content: raw.to_string(),
/// };
/// let components = collect_lockfile_components(&[lock]);
/// assert_eq!(components.len(), 1);
/// assert_eq!(components.first().map(|c| c.name.as_str()), Some("openssl"));
/// assert_eq!(components.first().map(|c| c.version.as_str()), Some("0.10.50"));
/// ```
pub fn collect_lockfile_components(lockfiles: &[ScannedFile]) -> Vec<SbomComponent> {
    collect_lockfile_sbom_report(lockfiles).components
}

/// Classifies known AI/ML, LLM, inference, agent, and `MCP` SDK packages into `AIBOM` categories.
///
/// Scopes ambiguous package name `"ai"` strictly to `ecosystem == "npm"`.
///
/// # Examples
///
/// ```
/// use uirapia_sca::classify_ai_ml_sdk;
///
/// assert_eq!(classify_ai_ml_sdk("pypi", "openai"), Some("llm-sdk"));
/// assert_eq!(classify_ai_ml_sdk("npm", "@modelcontextprotocol/sdk"), Some("mcp-sdk"));
/// assert_eq!(classify_ai_ml_sdk("npm", "ai"), Some("llm-sdk"));
/// assert_eq!(classify_ai_ml_sdk("pypi", "ai"), None);
/// ```
#[must_use]
pub fn classify_ai_ml_sdk(ecosystem: &str, name: &str) -> Option<&'static str> {
    let eco = ecosystem.trim().to_ascii_lowercase();
    let mut norm = name.trim().to_ascii_lowercase();
    if eco == "pypi" {
        norm = norm.replace('_', "-");
    }
    if norm == "ai" {
        return (eco == "npm").then_some("llm-sdk");
    }
    if norm == "@modelcontextprotocol/sdk"
        || norm == "mcp"
        || norm == "fastmcp"
        || norm == "rmcp"
        || norm == "modelcontextprotocol"
    {
        return Some("mcp-sdk");
    }
    if matches!(
        norm.as_str(),
        "openai"
            | "anthropic"
            | "google-genai"
            | "google-generativeai"
            | "cohere"
            | "mistralai"
            | "groq"
            | "litellm"
            | "tiktoken"
            | "tokenizers"
            | "@anthropic-ai/sdk"
            | "@google/genai"
            | "@google/generative-ai"
            | "async-openai"
    ) {
        return Some("llm-sdk");
    }
    if matches!(
        norm.as_str(),
        "transformers"
            | "torch"
            | "pytorch"
            | "tensorflow"
            | "jax"
            | "diffusers"
            | "accelerate"
            | "peft"
            | "safetensors"
            | "onnxruntime"
            | "onnx"
            | "sentence-transformers"
            | "candle-core"
            | "burn"
            | "ort"
    ) {
        return Some("ml-framework");
    }
    if matches!(
        norm.as_str(),
        "vllm"
            | "llama-cpp-python"
            | "ctranslate2"
            | "tgi"
            | "ollama"
            | "tensorrt-llm"
            | "sglang"
            | "mlx-lm"
    ) {
        return Some("inference-runtime");
    }
    if matches!(
        norm.as_str(),
        "langchain"
            | "langchain-core"
            | "langchain-openai"
            | "langchain-anthropic"
            | "langgraph"
            | "llama-index"
            | "llamaindex"
            | "crewai"
            | "autogen"
            | "pyautogen"
            | "smolagents"
            | "pydantic-ai"
            | "@langchain/core"
            | "@langchain/openai"
    ) {
        return Some("agent-framework");
    }
    None
}

fn push_unique_sbom_prop(props: &mut Vec<SbomProperty>, name: &str, value: &str) {
    if !props.iter().any(|p| p.name == name && p.value == value) {
        props.push(SbomProperty::new(name.to_string(), value.to_string()));
    }
}

/// Annotates recognized AI/ML, LLM, inference, agent, and `MCP` SDK components with
/// `uirapia:aibom_kind` and `uirapia:ai_category` metadata properties (idempotent).
pub fn annotate_ai_ml_sdk_components(components: &mut [SbomComponent]) {
    for comp in components {
        let lookup = comp.group.as_deref().map_or_else(
            || comp.name.clone(),
            |grp| {
                if grp.starts_with('@') {
                    format!("{grp}/{}", comp.name)
                } else {
                    comp.name.clone()
                }
            },
        );
        if let Some(category) = classify_ai_ml_sdk(&comp.ecosystem, &lookup) {
            push_unique_sbom_prop(&mut comp.properties, "uirapia:aibom_kind", "ai-sdk");
            push_unique_sbom_prop(&mut comp.properties, "uirapia:ai_category", category);
        }
    }
}

/// Thread-safe, zero-allocation reachability watch plan shared across streaming source workers.
#[derive(Debug)]
pub struct ScaWatchPlan {
    watch_ident_to_slots: [HashMap<String, Vec<usize>>; 8],
    active_ecosystems_mask: u8,
    reachable_flags: Box<[AtomicBool]>,
    remaining_slots: AtomicUsize,
    pending_hits: Vec<PendingScaHit>,
    sbom_components: Option<Vec<SbomComponent>>,
    sbom_root_ext_refs: Option<Vec<SbomExternalReference>>,
}

impl ScaWatchPlan {
    /// Returns `true` when at least one watched dependency has not yet been observed as reachable.
    pub fn has_active_watches(&self) -> bool {
        self.active_ecosystems_mask != 0 && self.remaining_slots.load(Ordering::Relaxed) > 0
    }

    /// Returns `true` when `rel_path` belongs to an ecosystem with an active reachability watch.
    pub fn wants_source_path(&self, rel_path: &Path) -> bool {
        let bit = path_ecosystem_bit(rel_path);
        bit != 0 && (self.active_ecosystems_mask & bit) != 0
    }

    /// Inspects imports of a single non-lockfile source file only when its ecosystem has
    /// remaining unwatched vulnerable packages, flipping atomic flags in place.
    pub fn observe_source_file(&self, file: &ScannedFile) {
        if !self.has_active_watches() {
            return;
        }
        visit_file_imports_scoped(file, self.active_ecosystems_mask, &mut |bit, ident| {
            let bucket_idx = bit.trailing_zeros() as usize;
            if let Some(table) = self.watch_ident_to_slots.get(bucket_idx)
                && let Some(slots) = table.get(ident)
            {
                for &slot in slots {
                    if let Some(flag) = self.reachable_flags.get(slot)
                        && !flag.swap(true, Ordering::Relaxed)
                    {
                        self.remaining_slots.fetch_sub(1, Ordering::Relaxed);
                    }
                }
            }
        });
    }

    /// Materializes final deduplicated `SCA` [`Finding`] values using observed reachability flags.
    pub fn finish(self) -> Vec<Finding> {
        self.finish_with_sbom().0
    }

    /// Materializes final deduplicated `SCA` [`Finding`] values alongside the [`SbomReport`]
    /// collected when `ScaWatchBuilder::new_with_inventory(..., true)` was used.
    pub fn finish_with_sbom(self) -> (Vec<Finding>, SbomReport) {
        let collect_vulns = self.sbom_components.is_some();
        let mut seen = HashSet::new();
        let mut findings = Vec::with_capacity(self.pending_hits.len());
        let mut vulns = if collect_vulns {
            Vec::with_capacity(self.pending_hits.len())
        } else {
            Vec::new()
        };

        for hit in &self.pending_hits {
            let reachable = self
                .reachable_flags
                .get(hit.slot_idx)
                .is_some_and(|flag| flag.load(Ordering::Relaxed));
            let (prov, via_parent) = if reachable {
                (ReachabilityProvenance::DirectImport, None)
            } else if let Some((parent, _)) = hit.ancestor_slots.iter().find(|(_, slot)| {
                self.reachable_flags
                    .get(*slot)
                    .is_some_and(|flag| flag.load(Ordering::Relaxed))
            }) {
                (
                    ReachabilityProvenance::TransitiveImport,
                    Some(parent.as_str()),
                )
            } else {
                (
                    ReachabilityProvenance::NotImported,
                    hit.ancestor_slots.first().map(|(p, _)| p.as_str()),
                )
            };
            let finding = build_sca_finding_from_parts(
                &hit.rel_path,
                &hit.rel_path_str,
                hit.snippet.clone(),
                &hit.dep,
                &hit.adv,
                prov,
                via_parent,
            );
            if seen.insert(finding.fingerprint.clone()) {
                if collect_vulns {
                    let (_, _, purl) = build_purl(
                        hit.dep.ecosystem,
                        &hit.dep.name,
                        hit.dep.osv_package.as_deref(),
                        &hit.dep.version,
                        &hit.rel_path_str,
                    );
                    let effective_eco = hit.adv.ecosystem.as_deref().unwrap_or(hit.dep.ecosystem);
                    let mut vuln = SbomVulnerability::new(
                        hit.adv.cve.clone(),
                        purl,
                        hit.dep.name.clone(),
                        hit.dep.version.clone(),
                        hit.adv
                            .effective_fixed_version(effective_eco, &hit.dep.version)
                            .unwrap_or("")
                            .to_string(),
                        hit.dep.ecosystem.to_string(),
                        hit.rel_path_str.clone(),
                        hit.adv.severity,
                        hit.adv.summary.clone(),
                        reachable,
                        hit.adv.epss.unwrap_or(0.0),
                        hit.adv.kev.unwrap_or(false),
                        finding.fingerprint.clone(),
                    );
                    vuln.aliases.clone_from(&hit.adv.aliases);
                    vuln.cwe = hit.adv.cwe.or_else(|| CweId::new(1395));
                    vuln.reachability_provenance = Some(prov);
                    vuln.epss_percentile = hit.adv.epss_percentile;
                    vulns.push(vuln);
                }
                findings.push(finding);
            }
        }
        let mut report = SbomReport::new(self.sbom_components.unwrap_or_default(), vulns);
        report.root_external_references = self.sbom_root_ext_refs.unwrap_or_default();
        (findings, report)
    }
}

/// Loads built-in advisories merged with an optional custom advisory JSON file.
pub fn load_advisory_entries(
    advisory_db_path: Option<&Path>,
) -> Result<Vec<AdvisoryEntry>, String> {
    load_advisories(advisory_db_path)
}

fn scan_lockfile_into_with_reachability<F>(
    file: &ScannedFile,
    advisory_index: &AdvisoryIndex,
    is_direct_reachable: F,
    seen: &mut HashSet<String>,
    findings: &mut Vec<Finding>,
) where
    F: Fn(&str, &str, Option<&ParsedDependency>) -> bool,
{
    if !is_lockfile(file) {
        return;
    }
    let graph = parse_lockfile_graph(file);
    let reverse_adj = build_reverse_adjacency(&graph.edges);
    for dep in &graph.deps {
        for adv in advisory_index.matching_for_dep(dep, None) {
            if adv.matches_version(
                adv.ecosystem.as_deref().unwrap_or(dep.ecosystem),
                &dep.version,
            ) {
                let (prov, via_parent) = if is_direct_reachable(dep.ecosystem, &dep.name, Some(dep))
                {
                    (ReachabilityProvenance::DirectImport, None)
                } else {
                    let ancestors =
                        resolve_direct_ancestors(&dep.name, &graph.direct_roots, &reverse_adj);
                    if let Some(imported_parent) = ancestors
                        .iter()
                        .find(|anc| is_direct_reachable(dep.ecosystem, anc, None))
                    {
                        (
                            ReachabilityProvenance::TransitiveImport,
                            Some(imported_parent.clone()),
                        )
                    } else {
                        (
                            ReachabilityProvenance::NotImported,
                            ancestors.into_iter().next(),
                        )
                    }
                };
                let finding = build_sca_finding(file, dep, adv, prov, via_parent.as_deref());
                if seen.insert(finding.fingerprint.clone()) {
                    findings.push(finding);
                }
            }
        }
    }
}

/// Scans a single lockfile against preloaded `advisories` (`reachable = false` without workspace
/// source import context), deduplicating findings by fingerprint.
pub fn scan_lockfile_with_advisories(
    file: &ScannedFile,
    advisories: &[AdvisoryEntry],
) -> Vec<Finding> {
    let index = AdvisoryIndex::from_advisories(advisories.to_vec());
    let mut seen = HashSet::new();
    let mut findings = Vec::new();
    scan_lockfile_into_with_reachability(file, &index, |_, _, _| false, &mut seen, &mut findings);
    findings
}

/// Scans `lockfiles` against built-in and optional custom JSON advisories using pre-collected
/// `imported` workspace identifiers (enabling streaming single-pass workspace scans without
/// retaining source file buffers in memory).
pub fn scan_lockfiles_with_imports(
    lockfiles: &[ScannedFile],
    imported: &BTreeSet<String>,
    advisory_db_path: Option<&Path>,
) -> Result<Vec<Finding>, String> {
    let index = AdvisoryIndex::from_advisories(load_advisories(advisory_db_path)?);
    let mut seen = HashSet::new();
    let mut findings = Vec::new();

    for file in lockfiles {
        scan_lockfile_into_with_reachability(
            file,
            &index,
            |eco, name, dep_opt| {
                if let Some(dep) = dep_opt {
                    is_package_reachable(dep, imported)
                } else {
                    let (_, norm) = watch_key_for_name(eco, name);
                    imported.contains(&norm)
                }
            },
            &mut seen,
            &mut findings,
        );
    }
    Ok(findings)
}

/// Scans workspace lockfiles against built-in and optional custom JSON advisories,
/// enriching findings with `EPSS`, `CISA` `KEV`, and ecosystem-scoped source import reachability.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{LineIndex, ScannedFile};
/// use uirapia_sca::scan_workspace;
///
/// let lock_raw = "version = 3\n\n[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n";
/// let src_raw = "use openssl::ssl::SslConnector;\n";
/// let files = vec![
///     ScannedFile {
///         abs_path: PathBuf::from("Cargo.lock"),
///         rel_path: PathBuf::from("Cargo.lock"),
///         line_index: LineIndex::new(lock_raw),
///         content: lock_raw.to_string(),
///     },
///     ScannedFile {
///         abs_path: PathBuf::from("src/lib.rs"),
///         rel_path: PathBuf::from("src/lib.rs"),
///         line_index: LineIndex::new(src_raw),
///         content: src_raw.to_string(),
///     },
/// ];
/// let findings = scan_workspace(&files, None).expect("scan workspace");
/// assert!(findings.iter().any(|f| f.rule_id == "UIRAPIA-SCA-001" && f.reachable == Some(true)));
/// ```
pub fn scan_workspace(
    files: &[ScannedFile],
    advisory_db_path: Option<&Path>,
) -> Result<Vec<Finding>, String> {
    let imported = collect_scoped_imported_packages(files);
    let index = AdvisoryIndex::from_advisories(load_advisories(advisory_db_path)?);
    let mut seen = HashSet::new();
    let mut findings = Vec::new();
    for file in files {
        scan_lockfile_into_with_reachability(
            file,
            &index,
            |eco, name, dep_opt| {
                if let Some(dep) = dep_opt {
                    is_dependency_reachable(dep, &imported)
                } else {
                    imported.contains(&watch_key_for_name(eco, name))
                }
            },
            &mut seen,
            &mut findings,
        );
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::PathBuf;

    use tempfile::NamedTempFile;
    use uirapia_core::LineIndex;

    use super::*;

    fn mem_file(rel: &str, content: &str) -> ScannedFile {
        ScannedFile {
            abs_path: PathBuf::from(rel),
            rel_path: PathBuf::from(rel),
            content: content.to_string(),
            line_index: LineIndex::new(content),
        }
    }

    #[test]
    fn semver_tuple_comparison_handles_two_part_and_prerelease_versions() {
        assert_eq!(parse_semver_tuple("4.17.21"), Some((4, 17, 21)));
        assert_eq!(parse_semver_tuple("5.4"), Some((5, 4, 0)));
        assert_eq!(parse_semver_tuple("v3.2.0+incompatible"), Some((3, 2, 0)));
        assert!(is_version_vulnerable("4.17.20", "4.17.21"));
        assert!(!is_version_vulnerable("4.17.21", "4.17.21"));
        assert!(is_version_vulnerable("5.3.1", "5.4"));
        assert!(!is_version_vulnerable("5.4.0", "5.4"));
        assert!(is_version_vulnerable("4.0.0-rc.1", "4.0.0"));
    }

    #[test]
    fn cargo_lock_detects_reachable_openssl_with_exact_line() {
        let lock = "\
# This file is automatically @generated by Cargo.
[[package]]
name = \"serde\"
version = \"1.0.210\"

[[package]]
name = \"openssl\"
version = \"0.10.50\"
";
        let rust_src = "use openssl::ssl::SslConnector;\nfn connect() {}\n";
        let files = vec![
            mem_file("Cargo.lock", lock),
            mem_file("src/tls.rs", rust_src),
        ];
        let res = scan_workspace(&files, None);
        assert!(res.is_ok());
        let findings = res.unwrap_or_default();
        assert_eq!(findings.len(), 1);
        if let Some(f) = findings.first() {
            assert_eq!(f.rule_id, RULE_SCA_VULNERABLE_DEP);
            assert_eq!(f.start.line.get(), 8);
            assert_eq!(f.reachable, Some(true));
            assert_eq!(f.confidence, Confidence::High);
            assert!(f.message.contains("CVE-2023-2650"));
        }
    }

    #[test]
    fn package_lock_marks_unimported_dependency_as_unreachable() {
        let pkg_lock = "{\n\
  \"name\": \"demo\",\n\
  \"packages\": {\n\
    \"\": { \"name\": \"demo\", \"version\": \"1.0.0\" },\n\
    \"node_modules/lodash\": {\n\
      \"version\": \"4.17.20\"\n\
    },\n\
    \"node_modules/axios\": {\n\
      \"version\": \"0.29.0\"\n\
    }\n\
  }\n\
}\n";
        let app_js = "import axios from 'axios';\nexport const client = axios;\n";
        let files = vec![
            mem_file("package-lock.json", pkg_lock),
            mem_file("src/index.ts", app_js),
        ];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 1);
        if let Some(f) = findings.first() {
            assert_eq!(f.start.line.get(), 6);
            assert_eq!(f.reachable, Some(false));
            assert_eq!(f.confidence, Confidence::Low);
            assert!(f.message.contains("not directly imported"));
            assert!(!f.message.contains("unreachable"));
        }
    }

    #[test]
    fn transitive_dependency_of_imported_package_is_not_labeled_unreachable() {
        let pkg_lock = r#"{
  "name": "demo",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "demo", "version": "1.0.0", "dependencies": { "demo-server": "1.0.0" } },
    "node_modules/demo-server": { "version": "1.0.0", "dependencies": { "ws": "^8.0.0" } },
    "node_modules/ws": { "version": "8.23.0" }
  }
}"#;
        let adv_json = r#"[{
  "package": "ws",
  "ecosystem": "npm",
  "fixed_version": "8.24.0",
  "cve": "CVE-2099-8230",
  "severity": "high",
  "epss": 0.2,
  "kev": false,
  "summary": "Demo ws advisory"
}]"#;
        let dir = std::env::temp_dir().join(format!("uirapia-485-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let adv_path = dir.join("adv.json");
        assert!(std::fs::write(&adv_path, adv_json).is_ok());

        let files_imported = vec![
            mem_file("package-lock.json", pkg_lock),
            mem_file(
                "src/index.js",
                "import { serve } from 'demo-server';\nserve();\n",
            ),
        ];
        let findings = scan_workspace(&files_imported, Some(&adv_path)).unwrap_or_default();
        assert_eq!(findings.len(), 1);
        if let Some(f) = findings.first() {
            assert_eq!(f.reachable, None);
            assert_eq!(f.confidence, Confidence::Medium);
            assert!(
                f.message.contains(
                    "not directly imported; transitive via `demo-server`, which is imported"
                ),
                "{}",
                f.message
            );
            assert!(!f.message.contains("unreachable"));
        }

        let Ok(mut builder) = ScaWatchBuilder::new_with_inventory(Some(&adv_path), true) else {
            return;
        };
        if let (Some(lock_f), Some(js_f)) = (files_imported.first(), files_imported.get(1)) {
            builder.ingest_lockfile(lock_f);
            let plan = builder.build();
            plan.observe_source_file(js_f);
            let (plan_findings, sbom) = plan.finish_with_sbom();
            assert_eq!(plan_findings.len(), 1);
            assert_eq!(
                sbom.vulnerabilities
                    .first()
                    .and_then(|v| v.reachability_provenance),
                Some(ReachabilityProvenance::TransitiveImport)
            );
        }

        let files_unimported = vec![
            mem_file("package-lock.json", pkg_lock),
            mem_file("src/index.js", "console.log('hello');\n"),
        ];
        let unimp = scan_workspace(&files_unimported, Some(&adv_path)).unwrap_or_default();
        assert_eq!(unimp.len(), 1);
        if let Some(f) = unimp.first() {
            assert_eq!(f.reachable, Some(false));
            assert_eq!(f.confidence, Confidence::Low);
            assert!(
                f.message.contains(
                    "not directly imported; transitive via `demo-server`, which is not directly imported"
                ),
                "{}",
                f.message
            );
        }

        // Cyclic lockfile graph must terminate cleanly.
        let cyclic_cargo = "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = [\"b\"]\n[[package]]\nname = \"b\"\nversion = \"1.0.0\"\ndependencies = [\"a\"]\n";
        let cyc_graph = lockfiles::parse_lockfile_graph(&mem_file("Cargo.lock", cyclic_cargo));
        let cyc_rev = lockfiles::build_reverse_adjacency(&cyc_graph.edges);
        let anc = lockfiles::resolve_direct_ancestors("a", &cyc_graph.direct_roots, &cyc_rev);
        assert_eq!(anc, vec!["b"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn requirements_txt_ignores_comments_and_detects_reachable_pyyaml() {
        let reqs = "\
# Production Python pins
# PyYAML==3.10
PyYAML==5.3.1 # inline comment
requests==2.32.0
urllib3==2.0.5
";
        let py_src = "import yaml\ndata = yaml.safe_load('{}')\n";
        let files = vec![
            mem_file("requirements.txt", reqs),
            mem_file("app/loader.py", py_src),
        ];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 2);
        let pyyaml = findings.iter().find(|f| f.message.contains("PyYAML"));
        let urllib3 = findings.iter().find(|f| f.message.contains("urllib3"));
        assert!(pyyaml.is_some());
        assert!(urllib3.is_some());
        if let Some(f) = pyyaml {
            assert_eq!(f.start.line.get(), 3);
            assert_eq!(f.reachable, Some(true));
            assert_eq!(f.severity, Severity::Critical);
        }
        if let Some(f) = urllib3 {
            assert_eq!(f.start.line.get(), 5);
            assert_eq!(f.reachable, Some(false));
        }
    }

    #[test]
    fn custom_advisory_json_loads_and_propagates_kev_and_epss() {
        let custom_json = r#"[
          {
            "package": "acme-crypto",
            "ecosystem": "cargo",
            "fixed_version": "2.1.0",
            "cve": "CVE-2026-9999",
            "cwe": "CWE-327",
            "severity": "critical",
            "epss": 0.875,
            "epss_percentile": 0.9642,
            "kev": true,
            "summary": "Broken MAC verification"
          }
        ]"#;
        let Ok(mut tmp) = NamedTempFile::new() else {
            return;
        };
        assert!(tmp.write_all(custom_json.as_bytes()).is_ok());
        let lock = "[[package]]\nname = \"acme-crypto\"\nversion = \"2.0.4\"\n";
        let src = "use acme_crypto::verify;\n";
        let files = vec![mem_file("Cargo.lock", lock), mem_file("src/lib.rs", src)];
        let findings = scan_workspace(&files, Some(tmp.path())).unwrap_or_default();
        assert_eq!(findings.len(), 1);
        if let Some(f) = findings.first() {
            assert_eq!(f.kev, Some(true));
            assert_eq!(f.epss, Some(0.875));
            assert_eq!(f.epss_percentile, Some(0.9642));
            assert_eq!(f.reachable, Some(true));
            assert_eq!(f.cwe, CweId::new(327));
        }
    }

    #[test]
    fn maven_pom_and_gradle_detect_log4shell_with_java_import_reachability() {
        let pom = "\
<project>
  <properties>
    <log4j.version>2.14.1</log4j.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>${log4j.version}</version>
    </dependency>
    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>1.33</version>
    </dependency>
  </dependencies>
</project>
";
        let gradle = "dependencies {\n  runtimeOnly 'org.apache.commons:commons-text:1.9'\n}\n";
        let java_src =
            "package app;\nimport org.apache.logging.log4j.LogManager;\npublic class App {}\n";
        let files = vec![
            mem_file("pom.xml", pom),
            mem_file("sub/build.gradle", gradle),
            mem_file("src/main/java/app/App.java", java_src),
        ];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 3);
        let log4j = findings.iter().find(|f| f.message.contains("log4j-core"));
        let snake = findings.iter().find(|f| f.message.contains("snakeyaml"));
        assert!(log4j.is_some());
        assert!(snake.is_some());
        if let Some(f) = log4j {
            assert_eq!(f.start.line.get(), 9);
            assert_eq!(f.reachable, Some(true));
            assert_eq!(f.kev, Some(true));
            assert_eq!(f.severity, Severity::Critical);
        }
        if let Some(f) = snake {
            assert_eq!(f.reachable, Some(false));
        }
    }

    #[test]
    fn composer_lock_detects_kev_ignition_and_guzzle_with_php_use_reachability() {
        let composer = "{\n\
  \"packages\": [\n\
    {\n\
      \"name\": \"guzzlehttp/guzzle\",\n\
      \"version\": \"v7.4.1\"\n\
    }\n\
  ],\n\
  \"packages-dev\": [\n\
    {\n\
      \"name\": \"facade/ignition\",\n\
      \"version\": \"2.5.0\"\n\
    }\n\
  ]\n\
}\n";
        let php_src = "<?php\nnamespace App;\nuse GuzzleHttp\\Client;\n";
        let files = vec![
            mem_file("composer.lock", composer),
            mem_file("src/Http.php", php_src),
        ];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 2);
        let guzzle = findings
            .iter()
            .find(|f| f.message.contains("guzzlehttp/guzzle"));
        let ignition = findings
            .iter()
            .find(|f| f.message.contains("facade/ignition"));
        assert!(guzzle.is_some());
        assert!(ignition.is_some());
        if let Some(f) = guzzle {
            assert_eq!(f.start.line.get(), 5);
            assert_eq!(f.reachable, Some(true));
        }
        if let Some(f) = ignition {
            assert_eq!(f.start.line.get(), 11);
            assert_eq!(f.kev, Some(true));
            assert_eq!(f.reachable, Some(false));
        }
    }

    #[test]
    fn conan_and_vcpkg_detect_cpp_advisories_with_header_include_reachability() {
        let conan = "[requires]\nlibwebp/1.3.1\n";
        let vcpkg = "{\n  \"dependencies\": [\n    { \"name\": \"zlib\", \"version>=\": \"1.2.11\" }\n  ]\n}\n";
        let cpp_src = "#include <webp/decode.h>\nint main() { return 0; }\n";
        let files = vec![
            mem_file("conanfile.txt", conan),
            mem_file("vcpkg.json", vcpkg),
            mem_file("src/main.cpp", cpp_src),
        ];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 2);
        let webp = findings.iter().find(|f| f.message.contains("libwebp"));
        let zlib = findings.iter().find(|f| f.message.contains("zlib"));
        assert!(webp.is_some());
        assert!(zlib.is_some());
        if let Some(f) = webp {
            assert_eq!(f.kev, Some(true));
            assert_eq!(f.reachable, Some(true));
        }
        if let Some(f) = zlib {
            assert_eq!(f.reachable, Some(false));
        }
    }

    #[test]
    fn gemfile_lock_detects_rails_advisories_with_ruby_reachability() {
        let gemfile_lock = "\
GEM
  remote: https://rubygems.org/
  specs:
    actionpack (6.0.0)
      rack (~> 2.0)
    nokogiri (1.10.4-x86_64-linux)
    nokogiri (1.10.4-arm64-darwin)
    rack (2.2.3.1)
    rubyzip (1.2.3)

PLATFORMS
  ruby
";
        let controller_rb = "\
require 'nokogiri'

class ApplicationController < ActionController::Base
end
";
        let files = vec![
            mem_file("Gemfile.lock", gemfile_lock),
            mem_file("app/controllers/application_controller.rb", controller_rb),
        ];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 3);
        let actionpack = findings.iter().find(|f| f.message.contains("actionpack"));
        let nokogiri = findings.iter().find(|f| f.message.contains("nokogiri"));
        let rubyzip = findings.iter().find(|f| f.message.contains("rubyzip"));
        assert!(actionpack.is_some());
        assert!(nokogiri.is_some());
        assert!(rubyzip.is_some());
        if let Some(f) = actionpack {
            assert_eq!(f.start.line.get(), 4);
            assert_eq!(f.reachable, Some(true));
        }
        if let Some(f) = nokogiri {
            assert_eq!(f.start.line.get(), 6);
            assert_eq!(f.reachable, Some(true));
        }
        if let Some(f) = rubyzip {
            assert_eq!(f.start.line.get(), 9);
            assert_eq!(f.reachable, Some(false));
        }
    }

    #[test]
    fn watch_plan_matches_scan_workspace_across_ecosystems() {
        let pkg_lock = "{\n\
  \"name\": \"demo\",\n\
  \"packages\": {\n\
    \"\": { \"name\": \"demo\", \"version\": \"1.0.0\" },\n\
    \"node_modules/@grpc/grpc-js\": { \"version\": \"1.14.0\" },\n\
    \"node_modules/lodash\": { \"version\": \"4.17.20\" }\n\
  }\n\
}\n";
        let cargo_lock = "[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n";
        let ts_src = "import * as grpc from '@grpc/grpc-js';\n";
        let files = vec![
            mem_file("Cargo.lock", cargo_lock),
            mem_file("package-lock.json", pkg_lock),
            mem_file("src/client.ts", ts_src),
        ];
        let expected = scan_workspace(&files, None).unwrap_or_default();
        let builder_res = ScaWatchBuilder::new(None);
        assert!(builder_res.is_ok());
        if let Ok(mut builder) = builder_res {
            for f in &files {
                builder.ingest_lockfile(f);
            }
            let plan = builder.build();
            for f in &files {
                plan.observe_source_file(f);
            }
            let actual = plan.finish();
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn watch_plan_with_inventory_and_fast_collect_components_match_purls() {
        let pkg_lock = "{\n\
  \"name\": \"demo\",\n\
  \"packages\": {\n\
    \"\": { \"name\": \"demo\", \"version\": \"1.0.0\" },\n\
    \"node_modules/@grpc/grpc-js\": { \"version\": \"1.14.0\" },\n\
    \"node_modules/lodash\": { \"version\": \"4.17.20\" }\n\
  }\n\
}\n";
        let cargo_lock = "[[package]]\nname = \"serde\"\nversion = \"1.0.210\"\n\n[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n";
        let rs_src = "use openssl::ssl::SslConnector;\n";
        let files = vec![
            mem_file("Cargo.lock", cargo_lock),
            mem_file("package-lock.json", pkg_lock),
            mem_file("src/tls.rs", rs_src),
        ];

        let fast = collect_lockfile_components(&files);
        assert_eq!(fast.len(), 4);
        assert!(fast.iter().any(|c| c.purl == "pkg:cargo/openssl@0.10.50"));
        assert!(fast.iter().any(|c| c.purl == "pkg:cargo/serde@1.0.210"));
        assert!(
            fast.iter()
                .any(|c| c.purl == "pkg:npm/%40grpc/grpc-js@1.14.0")
        );
        assert!(fast.iter().any(|c| c.purl == "pkg:npm/lodash@4.17.20"));

        let builder_res = ScaWatchBuilder::new_with_inventory(None, true);
        assert!(builder_res.is_ok());
        if let Ok(mut builder) = builder_res {
            for f in &files {
                builder.ingest_lockfile(f);
            }
            let plan = builder.build();
            for f in &files {
                plan.observe_source_file(f);
            }
            let (findings, sbom) = plan.finish_with_sbom();
            assert_eq!(sbom.components, fast);
            assert_eq!(sbom.vulnerabilities.len(), findings.len());
            assert!(
                sbom.vulnerabilities
                    .iter()
                    .any(|v| v.purl == "pkg:cargo/openssl@0.10.50" && v.reachable)
            );
            assert!(
                sbom.vulnerabilities
                    .iter()
                    .any(|v| v.purl == "pkg:npm/lodash@4.17.20" && !v.reachable)
            );
        }
    }

    fn write_ustar_entry(
        archive: &mut Vec<u8>,
        path: &str,
        typeflag: u8,
        data: &[u8],
        linkname: &str,
    ) {
        let mut hdr = [0u8; 512];
        let name_bytes = path.as_bytes();
        let copy_len = name_bytes.len().min(100);
        if let (Some(dst), Some(src)) = (hdr.get_mut(..copy_len), name_bytes.get(..copy_len)) {
            dst.copy_from_slice(src);
        }
        if let Some(mode) = hdr.get_mut(100..108) {
            mode.copy_from_slice(b"0000644\0");
        }
        if let Some(uid) = hdr.get_mut(108..116) {
            uid.copy_from_slice(b"0000000\0");
        }
        if let Some(gid) = hdr.get_mut(116..124) {
            gid.copy_from_slice(b"0000000\0");
        }
        let size_oct = format!("{:011o}\0", data.len());
        if let Some(sz) = hdr.get_mut(124..136) {
            sz.copy_from_slice(size_oct.as_bytes());
        }
        if let Some(mtime) = hdr.get_mut(136..148) {
            mtime.copy_from_slice(b"00000000000\0");
        }
        if let Some(ck) = hdr.get_mut(148..156) {
            ck.fill(b' ');
        }
        if let Some(tf) = hdr.get_mut(156) {
            *tf = typeflag;
        }
        let link_bytes = linkname.as_bytes();
        let l_len = link_bytes.len().min(100);
        if let (Some(dst), Some(src)) = (hdr.get_mut(157..157 + l_len), link_bytes.get(..l_len)) {
            dst.copy_from_slice(src);
        }
        if let Some(magic) = hdr.get_mut(257..263) {
            magic.copy_from_slice(b"ustar\0");
        }
        if let Some(ver) = hdr.get_mut(263..265) {
            ver.copy_from_slice(b"00");
        }

        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let sum_str = format!("{sum:06o}\0 ");
        if let Some(ck) = hdr.get_mut(148..156) {
            ck.copy_from_slice(sum_str.as_bytes());
        }
        archive.extend_from_slice(&hdr);
        if !data.is_empty() {
            archive.extend_from_slice(data);
            let pad = (512 - (data.len() % 512)) % 512;
            archive.resize(archive.len() + pad, 0);
        }
    }

    pub(crate) fn build_tar_bytes(entries: &[(&str, u8, &[u8], &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (path, tf, data, link) in entries {
            write_ustar_entry(&mut out, path, *tf, data, link);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    #[test]
    fn os_version_comparator_handles_epochs_tildes_and_alpine_revisions() {
        assert!(is_ecosystem_version_vulnerable(
            "apk",
            "1.36.1-r2",
            "1.36.1-r10"
        ));
        assert!(!is_ecosystem_version_vulnerable(
            "apk",
            "1.36.1-r10",
            "1.36.1-r2"
        ));
        assert!(is_ecosystem_version_vulnerable(
            "apk",
            "1.0_rc1-r0",
            "1.0-r0"
        ));
        assert!(!is_ecosystem_version_vulnerable(
            "apk",
            "1.0_p1-r0",
            "1.0-r0"
        ));
        assert!(!is_ecosystem_version_vulnerable(
            "apk",
            "1.0_git20250101-r0",
            "1.0-r0"
        ));
        assert!(is_ecosystem_version_vulnerable(
            "apk",
            "1.0-r0",
            "1.0_git20250101-r0"
        ));
        assert!(!is_ecosystem_version_vulnerable(
            "apk",
            "1.0_cvs20250101-r0",
            "1.0-r0"
        ));
        assert!(is_ecosystem_version_vulnerable(
            "apk",
            "1.0_beta1-r0",
            "1.0-r0"
        ));
        assert!(is_ecosystem_version_vulnerable(
            "deb",
            "1.0_git20250101-1",
            "1.0_git20250201-1"
        ));
        assert!(is_ecosystem_version_vulnerable(
            "deb",
            "1.0-1",
            "1.0_git20250101-1"
        ));

        assert!(is_ecosystem_version_vulnerable(
            "deb",
            "3.0.13-1~deb12u1",
            "3.0.13-1"
        ));
        assert!(is_ecosystem_version_vulnerable(
            "deb",
            "1.2.13-1",
            "1:1.2.11-1"
        ));
        assert!(!is_ecosystem_version_vulnerable(
            "deb",
            "5.4.1-0.2",
            "5.4.1-0.2"
        ));
    }

    #[test]
    fn oci_image_scanner_streams_zstd_and_gzip_with_whiteouts_and_os_packages() {
        use std::io::Write as _;

        let layer1_tar = build_tar_bytes(&[
            (
                "etc/os-release",
                b'0',
                b"ID=alpine\nVERSION_ID=3.17.9\n",
                "",
            ),
            (
                "lib/apk/db/installed",
                b'0',
                b"P:busybox\nV:1.34.1-r0\n\nP:musl\nV:1.2.3-r5\n\n",
                "",
            ),
            (
                "usr/lib/python3/site-packages/urllib3-1.26.4.dist-info/METADATA",
                b'0',
                b"Metadata-Version: 2.1\nName: urllib3\nVersion: 1.26.4\n\nBody\n",
                "",
            ),
            (
                "app/package-lock.json",
                b'0',
                br#"{"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#,
                "",
            ),
            ("tmp/creds.env", b'0', b"SECRET=placeholder\n", ""),
        ]);
        let mut layer1_gz = Vec::new();
        {
            let mut enc =
                flate2::write::GzEncoder::new(&mut layer1_gz, flate2::Compression::fast());
            assert!(enc.write_all(&layer1_tar).is_ok());
            assert!(enc.finish().is_ok());
        }

        let layer2_tar = build_tar_bytes(&[
            ("app/.wh.package-lock.json", b'0', b"", ""),
            ("tmp/.wh.creds.env", b'0', b"", ""),
        ]);
        let layer2_zst = ruzstd::encoding::compress_to_vec(
            &layer2_tar[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );

        let config_json =
            br#"{"architecture":"amd64","os":"linux","config":{"User":"app","Cmd":["/bin/sh"]}}"#;
        let oci_manifest = br#"{
          "schemaVersion": 2,
          "config": {"digest": "sha256:cfg001"},
          "layers": [
            {"digest": "sha256:lay001"},
            {"digest": "sha256:lay002"}
          ]
        }"#;
        let oci_index = br#"{
          "schemaVersion": 2,
          "manifests": [
            {"digest": "sha256:man001", "platform": {"os": "linux", "architecture": "amd64"}, "annotations": {"org.opencontainers.image.ref.name": "demo:v1"}}
          ]
        }"#;

        let outer_tar = build_tar_bytes(&[
            ("blobs/sha256/lay001", b'0', &layer1_gz, ""),
            ("blobs/sha256/lay002", b'0', &layer2_zst, ""),
            ("blobs/sha256/cfg001", b'0', config_json, ""),
            ("blobs/sha256/man001", b'0', oci_manifest, ""),
            ("index.json", b'0', oci_index, ""),
        ]);
        let outer_zst = ruzstd::encoding::compress_to_vec(
            &outer_tar[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );

        let Ok(tmp) = tempfile::NamedTempFile::new() else {
            return;
        };
        assert!(std::fs::write(tmp.path(), outer_zst).is_ok());

        let mut visited_files = Vec::new();
        let res = scan_oci_image_archive_with_visitor(tmp.path(), None, |layer_id, rel, _txt| {
            visited_files.push(format!("{layer_id}:{}", rel.display()));
            Vec::new()
        });
        assert!(res.is_ok(), "scan failed: {res:?}");
        let Ok(report) = res else { return };
        assert_eq!(report.image_name, "demo:v1");
        assert_eq!(report.os_distro.as_deref(), Some("Alpine:v3.17"));
        assert_eq!(report.layers_scanned, 2);
        assert!(visited_files.iter().any(|p| p.ends_with("tmp/creds.env")));

        let purls: Vec<&str> = report
            .sbom_report
            .components
            .iter()
            .map(|c| c.purl.as_str())
            .collect();
        assert!(purls.contains(&"pkg:apk/alpine/busybox@1.34.1-r0"));
        assert!(purls.contains(&"pkg:pypi/urllib3@1.26.4"));
        // Whiteout-deleted package-lock.json must be excluded from final SBOM!
        assert!(!purls.contains(&"pkg:npm/lodash@4.17.20"));
        // Vulnerable busybox 1.34.1-r0 matches built-in OS advisory CVE-2022-28391!
        assert!(
            report
                .sca_findings
                .iter()
                .any(|f| f.message.contains("CVE-2022-28391"))
        );
    }

    #[test]
    fn oci_image_scanner_parses_bun_lock_in_layer() {
        let layer_tar = build_tar_bytes(&[(
            "app/bun.lock",
            b'0',
            br#"{"lockfileVersion":1,"packages":{"@grpc/grpc-js":["@grpc/grpc-js@1.14.0","",{},""]}}"#,
            "",
        )]);
        let docker_manifest =
            br#"[{"Config":"cfg.json","RepoTags":["bun-app:v1"],"Layers":["layer1.tar"]}]"#;
        let cfg = br#"{"config":{"User":"app","Cmd":["bun","run","index.ts"]}}"#;
        let outer_tar = build_tar_bytes(&[
            ("layer1.tar", b'0', &layer_tar, ""),
            ("cfg.json", b'0', cfg, ""),
            ("manifest.json", b'0', docker_manifest, ""),
        ]);
        let Ok(tmp) = tempfile::NamedTempFile::new() else {
            return;
        };
        assert!(std::fs::write(tmp.path(), outer_tar).is_ok());

        let res = scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new());
        assert!(res.is_ok(), "bun.lock oci scan failed: {res:?}");
        if let Ok(report) = res {
            assert!(
                report
                    .sbom_report
                    .components
                    .iter()
                    .any(|c| c.purl == "pkg:npm/%40grpc/grpc-js@1.14.0")
            );
            assert!(
                report
                    .sca_findings
                    .iter()
                    .any(|f| f.message.contains("CVE-2026-48068"))
            );
        }
    }

    #[test]
    fn oci_image_scanner_handles_docker_symlinks_distroless_dpkg_and_traversal() {
        let layer_tar = build_tar_bytes(&[
            (
                "../../etc/passwd",
                b'0',
                b"root:x:0:0:root:/root:/bin/sh\n",
                "",
            ),
            (
                "etc/os-release",
                b'0',
                b"ID=debian\nVERSION_ID=\"12\"\n",
                "",
            ),
            (
                "var/lib/dpkg/status.d/expat",
                b'0',
                b"Package: libexpat1\nVersion: 2.4.1-2\nStatus: install ok installed\n\n",
                "",
            ),
        ]);
        let docker_manifest = br#"[{"Config":"blobs/sha256/cfg","RepoTags":["distroless:test"],"Layers":["l1/layer.tar"]}]"#;
        let cfg = br#"{"config":{"User":"65532","Cmd":["/app"]}}"#;

        let outer_tar = build_tar_bytes(&[
            ("blobs/sha256/real_layer", b'0', &layer_tar, ""),
            ("l1/layer.tar", b'2', b"", "../blobs/sha256/real_layer"),
            ("blobs/sha256/cfg", b'0', cfg, ""),
            ("manifest.json", b'0', docker_manifest, ""),
        ]);

        let Ok(tmp) = tempfile::NamedTempFile::new() else {
            return;
        };
        assert!(std::fs::write(tmp.path(), outer_tar).is_ok());

        let res = scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new());
        assert!(res.is_ok(), "docker save symlink scan failed: {res:?}");
        let Ok(report) = res else { return };
        assert_eq!(report.image_name, "distroless:test");
        assert_eq!(report.os_distro.as_deref(), Some("Debian:12"));
        assert!(
            report
                .sbom_report
                .components
                .iter()
                .any(|c| c.purl == "pkg:deb/debian/libexpat1@2.4.1-2")
        );
        assert!(
            report
                .sca_findings
                .iter()
                .any(|f| f.message.contains("CVE-2022-25235"))
        );
    }

    #[test]
    fn ecosystem_version_comparison_handles_ordering_and_watch_builder() {
        assert_eq!(
            compare_ecosystem_versions("deb", "1:1.2.11.dfsg-4", "1:1.2.11.dfsg-10"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_ecosystem_versions("Debian:12", "3.0.13-1~deb12u1", "3.0.13-1"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_ecosystem_versions("apk", "1.3.1-r5", "1.3.1-r10"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_ecosystem_versions("npm", "2.0.0-alpha.1", "2.0.0"),
            std::cmp::Ordering::Less
        );

        let custom_json = r#"[{
            "package": "openssl",
            "ecosystem": "Debian:12",
            "fixed_version": "1:3.0.13-1~deb12u2",
            "cve": "CVE-2026-9001",
            "severity": "critical",
            "epss": 0.9,
            "kev": true,
            "summary": "Epoch/tilde fix"
        }]"#;
        let Ok(tmp) = NamedTempFile::new() else {
            return;
        };
        assert!(std::fs::write(tmp.path(), custom_json).is_ok());

        let lock = "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n";
        let files = vec![mem_file("Cargo.lock", lock)];
        assert!(scan_lockfiles_with_imports(&files, &BTreeSet::new(), Some(tmp.path())).is_ok());
        assert!(ScaWatchBuilder::new(Some(tmp.path())).is_ok());
    }

    #[test]
    fn monorepo_ranges_report_per_branch_fixes_in_watch_plan_and_sbom() {
        let custom_json = r#"[{
            "package": "axios",
            "ecosystem": "npm",
            "fixed_version": "1.16.0",
            "ranges": [
                {"introduced": "0.1.0", "fixed": "0.31.1"},
                {"introduced": "1.0.0", "fixed": "1.16.0"}
            ],
            "cve": "CVE-2026-44494",
            "severity": "high",
            "epss": 0.25,
            "kev": false,
            "summary": "Branch-specific fix reporting"
        }]"#;
        let Ok(tmp) = NamedTempFile::new() else {
            return;
        };
        assert!(std::fs::write(tmp.path(), custom_json).is_ok());

        let files = vec![
            mem_file(
                "apps/patched/package-lock.json",
                "{\n  \"packages\": {\n    \"node_modules/axios\": { \"version\": \"0.31.2\" }\n  }\n}\n",
            ),
            mem_file(
                "apps/v0/package-lock.json",
                "{\n  \"packages\": {\n    \"node_modules/axios\": { \"version\": \"0.30.0\" }\n  }\n}\n",
            ),
            mem_file(
                "apps/v1/package-lock.json",
                "{\n  \"packages\": {\n    \"node_modules/axios\": { \"version\": \"1.15.0\" }\n  }\n}\n",
            ),
            mem_file("apps/v0/index.js", "import axios from 'axios';\n"),
        ];

        let builder_res = ScaWatchBuilder::new_with_inventory(Some(tmp.path()), true);
        assert!(builder_res.is_ok());
        let Ok(mut builder) = builder_res else {
            return;
        };
        for file in &files {
            builder.ingest_lockfile(file);
        }
        let plan = builder.build();
        for file in &files {
            if !is_lockfile(file) {
                plan.observe_source_file(file);
            }
        }
        let (findings, sbom) = plan.finish_with_sbom();
        assert_eq!(findings.len(), 2);
        assert_eq!(sbom.vulnerabilities.len(), 2);
        assert!(
            sbom.vulnerabilities
                .iter()
                .any(|v| { v.installed_version == "0.30.0" && v.fixed_version == "0.31.1" })
        );
        assert!(
            sbom.vulnerabilities
                .iter()
                .any(|v| { v.installed_version == "1.15.0" && v.fixed_version == "1.16.0" })
        );
        assert!(!findings.iter().any(|f| f.message.contains("0.31.2")));
    }

    #[test]
    fn watch_plan_wants_source_path_filters_to_active_ecosystems() {
        let builder_res = ScaWatchBuilder::new(None);
        assert!(builder_res.is_ok());
        let Ok(mut builder) = builder_res else {
            return;
        };
        let lock = "[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n";
        builder.ingest_lockfile(&mem_file("Cargo.lock", lock));
        let plan = builder.build();
        assert!(plan.has_active_watches());
        assert!(plan.wants_source_path(Path::new("src/tls.rs")));
        assert!(!plan.wants_source_path(Path::new("src/app.py")));
        assert!(!plan.wants_source_path(Path::new("src/client.ts")));
        assert!(!plan.wants_source_path(Path::new("README.md")));
    }

    #[test]
    fn single_lockfile_scan_with_preloaded_advisories_matches_single_file_semantics() {
        let lock = "[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n";
        let lock_file = mem_file("Cargo.lock", lock);
        let non_lock = mem_file("src/lib.rs", "fn main() {}\n");

        let advisories = load_advisory_entries(None).unwrap_or_default();
        assert_ne!(advisories.len(), 0);

        let non_lock_findings = scan_lockfile_with_advisories(&non_lock, &advisories);
        assert_eq!(non_lock_findings.len(), 0);

        let direct = scan_lockfile_with_advisories(&lock_file, &advisories);
        let expected =
            scan_lockfiles_with_imports(&[lock_file], &BTreeSet::new(), None).unwrap_or_default();
        assert_eq!(direct, expected);
        assert_eq!(direct.len(), 1);
        if let Some(f) = direct.first() {
            assert_eq!(f.rule_id, RULE_SCA_VULNERABLE_DEP);
            assert_eq!(f.reachable, Some(false));
        }
    }

    #[test]
    fn evaluate_scan_advisories_status_with_entries_reuses_cache_for_builder() {
        let Ok(dir) = tempfile::tempdir() else {
            return;
        };
        let cache = dir.path().join(".uirapia-advisories.json");
        let body = r#"[{"package":"demo-pkg","ecosystem":"npm","fixed_version":"2.0.0","cve":"GHSA-1111-2222-3333","severity":"high","epss":0.5,"kev":false,"summary":"Test"}]"#;
        assert!(std::fs::write(&cache, body).is_ok());

        let (status, err, extra_opt) = evaluate_scan_advisories_status_with_entries(&cache, 1, 24);
        assert_eq!(status.cache_state, "fresh");
        assert!(err.is_none());
        assert!(extra_opt.is_some());
        let Some(extra) = extra_opt else {
            return;
        };
        assert_eq!(extra.len(), 1);

        let lock = mem_file(
            "package-lock.json",
            r#"{"name":"app","lockfileVersion":3,"packages":{"node_modules/demo-pkg":{"version":"1.0.0"}}}"#,
        );
        let Ok(mut b1) = ScaWatchBuilder::new_with_inventory(Some(&cache), true) else {
            return;
        };
        let mut b2 = ScaWatchBuilder::from_extra_advisories(extra, true);
        b1.ingest_lockfile(&lock);
        b2.ingest_lockfile(&lock);
        let (f1, s1) = b1.build().finish_with_sbom();
        let (f2, s2) = b2.build().finish_with_sbom();
        assert_eq!(f1, f2);
        assert_eq!(s1, s2);
    }

    #[test]
    fn finish_with_sbom_populates_aliases_from_advisory_entries() {
        let custom_json = r#"[
          {
            "package": "alias-demo",
            "ecosystem": "cargo",
            "fixed_version": "2.0.0",
            "cve": "CVE-2026-5555",
            "aliases": ["GHSA-ws-alias-1234"],
            "severity": "high",
            "epss": 0.2,
            "kev": false,
            "summary": "Alias propagation test"
          }
        ]"#;
        let Ok(mut tmp) = NamedTempFile::new() else {
            return;
        };
        assert!(tmp.write_all(custom_json.as_bytes()).is_ok());
        let lock = mem_file(
            "Cargo.lock",
            "[[package]]\nname = \"alias-demo\"\nversion = \"1.0.0\"\n",
        );
        let Ok(mut builder) = ScaWatchBuilder::new_with_inventory(Some(tmp.path()), true) else {
            return;
        };
        builder.ingest_lockfile(&lock);
        let (_findings, sbom) = builder.build().finish_with_sbom();
        assert_eq!(sbom.vulnerabilities.len(), 1);
        assert_eq!(
            sbom.vulnerabilities.first().map(|v| v.aliases.as_slice()),
            Some(["GHSA-ws-alias-1234".to_string()].as_slice())
        );
    }

    #[test]
    fn workspace_guards_against_go_and_maven_short_name_collisions() {
        let files = vec![
            mem_file(
                "go.mod",
                "module app\nrequire mycorp.internal/grpc v0.1.0\n",
            ),
            mem_file(
                "pom.xml",
                "<project><dependencies><dependency><groupId>com.other</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>",
            ),
            mem_file(
                "Cargo.lock",
                "[[package]]\nname = \"serde-json\"\nversion = \"1.0.0\"\n",
            ),
        ];
        let custom = r#"[{
            "package": "serde_json",
            "ecosystem": "cargo",
            "fixed_version": "1.0.50",
            "cve": "CVE-2099-5555",
            "severity": "medium",
            "epss": 0.0,
            "kev": false,
            "summary": "Cargo underscore match"
        }]"#;
        let Ok(tmp) = NamedTempFile::new() else {
            return;
        };
        assert!(std::fs::write(tmp.path(), custom).is_ok());
        let findings = scan_workspace(&files, Some(tmp.path())).unwrap_or_default();
        assert_eq!(findings.len(), 1, "unexpected collisions: {findings:?}");
        assert!(
            findings
                .first()
                .is_some_and(|f| f.vuln_id.as_deref() == Some("CVE-2099-5555"))
        );
    }

    #[test]
    fn sca_corpus_manifest_matches_exactly() {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/corpus/sca/vulnerable-lockfiles");
        let raw = std::fs::read_to_string(base.join("expected.findings.json")).unwrap_or_default();
        let parsed: Result<serde_json::Value, _> = serde_json::from_str(&raw);
        assert!(parsed.is_ok(), "invalid SCA corpus manifest");
        let Ok(manifest) = parsed else { return };
        assert_eq!(
            manifest
                .get("scan_mode")
                .and_then(serde_json::Value::as_str),
            Some("assembled_lockfile")
        );
        for clean in manifest
            .get("must_be_clean_files")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
        {
            assert!(base.join(clean).is_file(), "missing clean fixture {clean}");
        }
        let mut files = Vec::new();
        for (disk_rel, virtual_rel) in [
            ("unsafe/Cargo.lock.tmpl", "unsafe/Cargo.lock"),
            ("unsafe/src/lib.rs", "unsafe/src/lib.rs"),
            ("safe/Cargo.lock.tmpl", "safe/Cargo.lock"),
            ("safe/src/lib.rs", "safe/src/lib.rs"),
        ] {
            let content = std::fs::read_to_string(base.join(disk_rel)).unwrap_or_default();
            assert_ne!(content.len(), 0, "missing {disk_rel}");
            files.push(mem_file(virtual_rel, &content));
        }
        let mut got: Vec<(String, String, usize, usize, String, String)> =
            scan_workspace(&files, None)
                .unwrap_or_default()
                .into_iter()
                .map(|f| {
                    (
                        f.path.to_string_lossy().replace('\\', "/"),
                        f.rule_id,
                        f.start.line.get(),
                        f.start.column.get(),
                        f.cwe.map(|c| c.to_string()).unwrap_or_default(),
                        f.severity.as_str().to_string(),
                    )
                })
                .collect();
        let mut want: Vec<(String, String, usize, usize, String, String)> = manifest
            .get("expected_findings")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .map(|item| {
                let file = item
                    .get("file")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let virtual_file = file.strip_suffix(".tmpl").unwrap_or(file).to_string();
                (
                    virtual_file,
                    item.get("rule_id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    usize::try_from(
                        item.get("line")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0),
                    )
                    .unwrap_or(0),
                    usize::try_from(
                        item.get("column")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0),
                    )
                    .unwrap_or(0),
                    item.get("cwe")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    item.get("severity")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                )
            })
            .collect();
        got.sort();
        want.sort();
        assert_eq!(got, want);
    }

    #[test]
    fn aibom_sdk_classification_and_dedup_helpers() {
        let mut er = SbomExternalReference::new("build-meta".to_string(), "u1".to_string());
        er.comment = Some("c1".to_string());
        let mut refs = Vec::new();
        push_unique_ext_ref(&mut refs, &er);
        push_unique_ext_ref(&mut refs, &er);
        let mut diff_kind = er.clone();
        diff_kind.kind = "evidence".to_string();
        let mut diff_url = er.clone();
        diff_url.url = "u2".to_string();
        let mut diff_comment = er.clone();
        diff_comment.comment = Some("c2".to_string());
        push_unique_ext_ref(&mut refs, &diff_kind);
        push_unique_ext_ref(&mut refs, &diff_url);
        push_unique_ext_ref(&mut refs, &diff_comment);
        assert_eq!(refs, vec![er, diff_kind, diff_url, diff_comment]);

        assert_eq!(
            classify_ai_ml_sdk("pypi", "llama_cpp_python"),
            Some("inference-runtime")
        );
        assert_eq!(classify_ai_ml_sdk("npm", "llama_cpp_python"), None);
        for mcp_pkg in [
            "@modelcontextprotocol/sdk",
            "mcp",
            "fastmcp",
            "rmcp",
            "modelcontextprotocol",
        ] {
            assert_eq!(classify_ai_ml_sdk("npm", mcp_pkg), Some("mcp-sdk"));
        }

        let mut props = Vec::new();
        push_unique_sbom_prop(&mut props, "k1", "v1");
        push_unique_sbom_prop(&mut props, "k1", "v1");
        push_unique_sbom_prop(&mut props, "k1", "v2");
        push_unique_sbom_prop(&mut props, "k2", "v1");
        assert_eq!(props.len(), 3);

        let mut mcp_comp = SbomComponent::new(
            "sdk".to_string(),
            "1.0.0".to_string(),
            "npm".to_string(),
            "pkg:npm/%40modelcontextprotocol/sdk@1.0.0".to_string(),
            Vec::new(),
        );
        mcp_comp.group = Some("@modelcontextprotocol".to_string());
        let openai_comp = SbomComponent::new(
            "openai".to_string(),
            "1.0.0".to_string(),
            "pypi".to_string(),
            "pkg:pypi/openai@1.0.0".to_string(),
            Vec::new(),
        );
        let serde_comp = SbomComponent::new(
            "serde".to_string(),
            "1.0.0".to_string(),
            "cargo".to_string(),
            "pkg:cargo/serde@1.0.0".to_string(),
            Vec::new(),
        );
        let mut comps = vec![mcp_comp, openai_comp, serde_comp];
        annotate_ai_ml_sdk_components(&mut comps);
        annotate_ai_ml_sdk_components(&mut comps);
        assert_eq!(comps.first().map(|c| c.properties.len()), Some(2));
        assert!(comps.first().is_some_and(|c| {
            c.properties
                .iter()
                .any(|p| p.name == "uirapia:ai_category" && p.value == "mcp-sdk")
        }));
        assert_eq!(comps.get(1).map(|c| c.properties.len()), Some(2));
        assert!(comps.get(1).is_some_and(|c| {
            c.properties
                .iter()
                .any(|p| p.name == "uirapia:ai_category" && p.value == "llm-sdk")
        }));
        assert_eq!(comps.get(2).map(|c| c.properties.len()), Some(0));
    }

    #[test]
    fn build_sca_finding_from_parts_tags_kev_only_when_some_true() {
        let dep = ParsedDependency {
            name: "lodash".to_string(),
            osv_package: None,
            version: "4.17.20".to_string(),
            ecosystem: "npm",
            pos: uirapia_core::SourcePosition::from_1_based(1, 1),
            osv_eligibility: crate::lockfiles::OsvQueryEligibility::VerifiedPublic,
            registry_url: None,
            extra_registry_urls: Vec::new(),
            dependency_scope: Some(DependencyScope::Dev),
        };
        let mk_adv = |kev: Option<bool>| AdvisoryEntry {
            package: "lodash".to_string(),
            ecosystem: Some("npm".to_string()),
            fixed_version: Some("4.17.21".to_string()),
            ranges: Vec::new(),
            cve: "CVE-2021-23337".to_string(),
            aliases: Vec::new(),
            cwe: CweId::new(1321),
            severity: Severity::High,
            cvss_vector: None,
            cvss_score: None,
            epss: None,
            epss_percentile: None,
            kev,
            kev_date_added: None,
            kev_due_date: None,
            kev_ransomware_use: None,
            ssvc: None,
            summary: "prototype pollution".to_string(),
        };
        let f_true = build_sca_finding_from_parts(
            Path::new("package-lock.json"),
            "package-lock.json",
            None,
            &dep,
            &mk_adv(Some(true)),
            ReachabilityProvenance::Unknown,
            None,
        );
        let f_false = build_sca_finding_from_parts(
            Path::new("package-lock.json"),
            "package-lock.json",
            None,
            &dep,
            &mk_adv(Some(false)),
            ReachabilityProvenance::Unknown,
            None,
        );
        let f_none = build_sca_finding_from_parts(
            Path::new("package-lock.json"),
            "package-lock.json",
            None,
            &dep,
            &mk_adv(None),
            ReachabilityProvenance::Unknown,
            None,
        );
        assert!(f_true.message.contains("[CISA KEV]"));
        assert!(!f_false.message.contains("[CISA KEV]"));
        assert!(!f_none.message.contains("[CISA KEV]"));
        assert_eq!(f_true.dependency_scope, Some(DependencyScope::Dev));
        assert_eq!(f_true.severity, Severity::High);
    }

    fn scope_of(lock: &str, content: &str, pkg: &str) -> Option<DependencyScope> {
        let file = ScannedFile {
            abs_path: PathBuf::from(lock),
            rel_path: PathBuf::from(lock),
            line_index: uirapia_core::LineIndex::new(content),
            content: content.to_string(),
        };
        let graph = parse_lockfile_graph(&file);
        graph
            .deps
            .iter()
            .find(|d| d.name == pkg)
            .and_then(|d| d.dependency_scope)
    }

    #[test]
    fn dependency_scopes_across_lockfiles_and_duplicate_precedence() {
        let composer = r#"{"packages":[{"name":"acme/both","version":"1.0.0"},{"name":"acme/prod","version":"1.0.0"}],"packages-dev":[{"name":"acme/both","version":"1.0.0"},{"name":"acme/dev","version":"2.0.0"}]}"#;
        assert_eq!(
            scope_of("composer.lock", composer, "acme/both"),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            scope_of("composer.lock", composer, "acme/prod"),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            scope_of("composer.lock", composer, "acme/dev"),
            Some(DependencyScope::Dev)
        );

        let pkg_v2 = r#"{"packages":{"node_modules/p":{"version":"1.0.0"},"node_modules/d":{"version":"1.0.0","dev":true},"node_modules/do":{"version":"1.0.0","devOptional":true},"node_modules/o":{"version":"1.0.0","optional":true}}}"#;
        assert_eq!(
            scope_of("package-lock.json", pkg_v2, "p"),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            scope_of("package-lock.json", pkg_v2, "d"),
            Some(DependencyScope::Dev)
        );
        assert_eq!(
            scope_of("package-lock.json", pkg_v2, "do"),
            Some(DependencyScope::Dev)
        );
        assert_eq!(
            scope_of("package-lock.json", pkg_v2, "o"),
            Some(DependencyScope::Optional)
        );

        let pkg_v1 = r#"{"dependencies":{"vp":{"version":"1.0.0"},"vd":{"version":"1.0.0","dev":true},"vo":{"version":"1.0.0","optional":true}}}"#;
        assert_eq!(
            scope_of("package-lock.json", pkg_v1, "vp"),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            scope_of("package-lock.json", pkg_v1, "vd"),
            Some(DependencyScope::Dev)
        );
        assert_eq!(
            scope_of("package-lock.json", pkg_v1, "vo"),
            Some(DependencyScope::Optional)
        );
    }

    #[test]
    fn dependency_scopes_python_jvm_cpp_and_cargo_none() {
        let poetry = concat!(
            "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ngroups = [\"main\", \"dev\"]\noptional = false\n",
            "[[package]]\nname = \"b\"\nversion = \"1.0.0\"\ngroups = [\"test\"]\n",
            "[[package]]\nname = \"c\"\nversion = \"1.0.0\"\ncategory = \"dev\"\ncategory = \"\"\n",
            "[[package]]\nname = \"d\"\nversion = \"1.0.0\"\ncategory = \"main\"\noptional = true\n",
            "[[package]]\nname = \"e\"\nversion = \"1.0.0\"\ngroups = [\"custom\"]\n",
        );
        assert_eq!(
            scope_of("poetry.lock", poetry, "a"),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            scope_of("poetry.lock", poetry, "b"),
            Some(DependencyScope::Test)
        );
        assert_eq!(
            scope_of("poetry.lock", poetry, "c"),
            Some(DependencyScope::Dev)
        );
        assert_eq!(
            scope_of("poetry.lock", poetry, "d"),
            Some(DependencyScope::Optional)
        );
        assert_eq!(scope_of("poetry.lock", poetry, "e"), None);

        assert_eq!(
            scope_of("requirements.txt", "flask==3.0.0\n", "flask"),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            scope_of("requirements-dev.txt", "ruff==0.5.0\n", "ruff"),
            Some(DependencyScope::Dev)
        );
        assert_eq!(
            scope_of("requirements-test.txt", "pytest==8.0.0\n", "pytest"),
            Some(DependencyScope::Test)
        );

        let pom = concat!(
            "<project><dependencies>",
            "<dependency><groupId>g</groupId><artifactId>prod-a</artifactId><version>1.0</version></dependency>",
            "<dependency><groupId>g</groupId><artifactId>test-a</artifactId><version>1.0</version><scope>test</scope></dependency>",
            "<dependency><groupId>g</groupId><artifactId>opt-a</artifactId><version>1.0</version><optional>true</optional></dependency>",
            "</dependencies></project>",
        );
        assert_eq!(
            scope_of("pom.xml", pom, "prod-a"),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            scope_of("pom.xml", pom, "test-a"),
            Some(DependencyScope::Test)
        );
        assert_eq!(
            scope_of("pom.xml", pom, "opt-a"),
            Some(DependencyScope::Optional)
        );

        let gradle = concat!(
            "implementation(\"org.a:impl-lib:1.0.0\")\n",
            "testImplementation(\"org.a:test-lib:1.0.0\")\n",
            "customCfg(\"org.a:other-lib:1.0.0\")\n",
        );
        assert_eq!(
            scope_of("build.gradle.kts", gradle, "impl-lib"),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            scope_of("build.gradle.kts", gradle, "test-lib"),
            Some(DependencyScope::Test)
        );
        assert_eq!(scope_of("build.gradle.kts", gradle, "other-lib"), None);

        let conan = "[requires]\nzlib/1.3.1\n[unclosed/1.0\n[tool_requires]\ncmake/3.29.0\n[test_requires]\ngtest/1.14.0\n[generators]\nCMakeDeps\n";
        assert_eq!(
            scope_of("conanfile.txt", conan, "zlib"),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            scope_of("conanfile.txt", conan, "[unclosed"),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            scope_of("conanfile.txt", conan, "cmake"),
            Some(DependencyScope::Dev)
        );
        assert_eq!(
            scope_of("conanfile.txt", conan, "gtest"),
            Some(DependencyScope::Test)
        );

        let cargo = "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n";
        assert_eq!(scope_of("Cargo.lock", cargo, "serde"), None);
    }

    #[test]
    fn dependency_scopes_propagate_transitively_and_merge_in_sbom() {
        let pnpm = concat!(
            "importers:\n",
            "  .:\n",
            "    dependencies:\n",
            "      prod-pkg:\n",
            "        version: 1.0.0\n",
            "    devDependencies:\n",
            "      dev-pkg:\n",
            "        version: 1.0.0\n",
            "    optionalDependencies:\n",
            "      opt-pkg:\n",
            "        version: 1.0.0\n",
            "packages:\n",
            "  /prod-pkg@1.0.0:\n",
            "    dependencies:\n",
            "      shared: 1.0.0\n",
            "  /dev-pkg@1.0.0:\n",
            "    dev: true\n",
            "    dependencies:\n",
            "      dev-child: 1.0.0\n",
            "      shared: 1.0.0\n",
            "  /dev-child@1.0.0: {}\n",
            "  /opt-pkg@1.0.0:\n",
            "    optional: true\n",
            "  /shared@1.0.0: {}\n",
        );
        assert_eq!(
            scope_of("pnpm-lock.yaml", pnpm, "prod-pkg"),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            scope_of("pnpm-lock.yaml", pnpm, "dev-pkg"),
            Some(DependencyScope::Dev)
        );
        assert_eq!(
            scope_of("pnpm-lock.yaml", pnpm, "dev-child"),
            Some(DependencyScope::Dev)
        );
        assert_eq!(
            scope_of("pnpm-lock.yaml", pnpm, "opt-pkg"),
            Some(DependencyScope::Optional)
        );
        assert_eq!(
            scope_of("pnpm-lock.yaml", pnpm, "shared"),
            Some(DependencyScope::Prod)
        );

        let pnpm_flags = concat!(
            "packages:\n",
            "  /only-opt@1.0.0:\n",
            "    optional: true\n",
            "  /both-dev-opt@1.0.0:\n",
            "    dev: true\n",
            "    optional: true\n",
            "  /false-flags@1.0.0:\n",
            "    dev: false\n",
            "    optional: false\n",
        );
        assert_eq!(
            scope_of("pnpm-lock.yaml", pnpm_flags, "only-opt"),
            Some(DependencyScope::Optional)
        );
        assert_eq!(
            scope_of("pnpm-lock.yaml", pnpm_flags, "both-dev-opt"),
            Some(DependencyScope::Dev)
        );
        assert_eq!(scope_of("pnpm-lock.yaml", pnpm_flags, "false-flags"), None);

        let pnpm_quoted = concat!(
            "importers:\n",
            "  '.':\n",
            "    optionalDependencies:\n",
            "      q-opt:\n",
            "        version: 1.0.0\n",
            "packages:\n",
            "  /q-opt@1.0.0: {}\n",
        );
        assert_eq!(
            scope_of("pnpm-lock.yaml", pnpm_quoted, "q-opt"),
            Some(DependencyScope::Optional)
        );

        let pnpm_dquote = concat!(
            "importers:\n",
            "  \".\":\n",
            "    dependencies:\n",
            "      dq-prod:\n",
            "        version: 1.0.0\n",
            "packages:\n",
            "  /dq-prod@1.0.0: {}\n",
        );
        assert_eq!(
            scope_of("pnpm-lock.yaml", pnpm_dquote, "dq-prod"),
            Some(DependencyScope::Prod)
        );
    }

    #[test]
    fn bun_lock_scopes_and_dev_edge_isolation() {
        let bun = r#"{"workspaces":{"":{"dependencies":{"bp":"1.0.0"},"devDependencies":{"bd":"1.0.0"},"optionalDependencies":{"bo":"1.0.0"}}},"packages":{"bp":["bp@1.0.0","",{"dependencies":{"bc":"1.0.0"},"devDependencies":{"should-not-edge":"1.0.0"}}],"bc":["bc@1.0.0",""],"bd":["bd@1.0.0",""],"bo":["bo@1.0.0",""],"should-not-edge":["should-not-edge@1.0.0",""]}}"#;
        let bun_file = ScannedFile {
            abs_path: PathBuf::from("bun.lock"),
            rel_path: PathBuf::from("bun.lock"),
            line_index: uirapia_core::LineIndex::new(bun),
            content: bun.to_string(),
        };
        let bun_graph = parse_lockfile_graph(&bun_file);
        assert!(
            !bun_graph
                .edges
                .iter()
                .any(|(p, c)| p == "bp" && c == "should-not-edge")
        );
        assert_eq!(scope_of("bun.lock", bun, "should-not-edge"), None);
        assert_eq!(scope_of("bun.lock", bun, "bp"), Some(DependencyScope::Prod));
        assert_eq!(scope_of("bun.lock", bun, "bc"), Some(DependencyScope::Prod));
        assert_eq!(scope_of("bun.lock", bun, "bd"), Some(DependencyScope::Dev));
        assert_eq!(
            scope_of("bun.lock", bun, "bo"),
            Some(DependencyScope::Optional)
        );
    }

    #[test]
    fn propagate_graph_dependency_scopes_enforces_exact_caps() {
        let mk_graph = || {
            let mk_dep = |name: &str| lockfiles::ParsedDependency {
                name: name.to_string(),
                osv_package: None,
                version: "1.0.0".to_string(),
                ecosystem: "npm",
                pos: uirapia_core::SourcePosition::one(),
                osv_eligibility: lockfiles::OsvQueryEligibility::UnknownOrigin,
                registry_url: None,
                extra_registry_urls: Vec::new(),
                dependency_scope: None,
            };
            lockfiles::ParsedLockfile {
                deps: vec![mk_dep("a"), mk_dep("b"), mk_dep("c")],
                direct_roots: BTreeSet::new(),
                edges: vec![
                    ("a".to_string(), "b".to_string()),
                    ("b".to_string(), "c".to_string()),
                ],
            }
        };
        let roots = vec![(DependencyScope::Prod, vec!["a".to_string()])];

        let mut step_capped = mk_graph();
        lockfiles::propagate_graph_dependency_scopes_with_caps(&mut step_capped, &roots, 10, 1);
        assert_eq!(
            step_capped.deps.first().and_then(|d| d.dependency_scope),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            step_capped.deps.get(1).and_then(|d| d.dependency_scope),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            step_capped.deps.get(2).and_then(|d| d.dependency_scope),
            None
        );

        let mut node_capped = mk_graph();
        lockfiles::propagate_graph_dependency_scopes_with_caps(&mut node_capped, &roots, 2, 10);
        assert_eq!(
            node_capped.deps.first().and_then(|d| d.dependency_scope),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            node_capped.deps.get(1).and_then(|d| d.dependency_scope),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            node_capped.deps.get(2).and_then(|d| d.dependency_scope),
            None
        );
    }

    #[test]
    fn dependency_scopes_uv_propagation_and_sbom_merge() {
        let uv = concat!(
            "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n",
            "dependencies = [{ name = \"flask\" }]\n\n",
            "[package.optional-dependencies]\nextra = [{ name = \"optlib\" }]\n\n",
            "[package.dev-dependencies]\nlint = [{ name = \"ruff\" }]\ntest = [{ name = \"pytest\" }]\n\n",
            "[[package]]\nname = \"flask\"\nversion = \"3.0.0\"\n",
            "dependencies = [{ name = \"shared\" }]\n\n",
            "[[package]]\nname = \"optlib\"\nversion = \"1.0.0\"\n\n",
            "[[package]]\nname = \"ruff\"\nversion = \"0.5.0\"\n\n",
            "[[package]]\nname = \"pytest\"\nversion = \"8.0.0\"\n",
            "dependencies = [{ name = \"shared\" }]\n\n",
            "[[package]]\nname = \"shared\"\nversion = \"1.0.0\"\n",
        );
        assert_eq!(
            scope_of("uv.lock", uv, "flask"),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            scope_of("uv.lock", uv, "optlib"),
            Some(DependencyScope::Optional)
        );
        assert_eq!(scope_of("uv.lock", uv, "ruff"), Some(DependencyScope::Dev));
        assert_eq!(
            scope_of("uv.lock", uv, "pytest"),
            Some(DependencyScope::Test)
        );
        assert_eq!(
            scope_of("uv.lock", uv, "shared"),
            Some(DependencyScope::Prod)
        );

        let comp_file = ScannedFile {
            abs_path: PathBuf::from("composer.lock"),
            rel_path: PathBuf::from("composer.lock"),
            line_index: uirapia_core::LineIndex::new(
                r#"{"packages":[{"name":"acme/x","version":"1.0.0"}],"packages-dev":[{"name":"acme/y","version":"1.0.0"}]}"#,
            ),
            content: r#"{"packages":[{"name":"acme/x","version":"1.0.0"}],"packages-dev":[{"name":"acme/y","version":"1.0.0"}]}"#.to_string(),
        };
        let report = collect_lockfile_sbom_report(&[comp_file]);
        assert_eq!(
            report
                .components
                .iter()
                .find(|c| c.name == "x")
                .and_then(|c| c.dependency_scope),
            Some(DependencyScope::Prod)
        );
        assert_eq!(
            report
                .components
                .iter()
                .find(|c| c.name == "y")
                .and_then(|c| c.dependency_scope),
            Some(DependencyScope::Dev)
        );
    }
}
