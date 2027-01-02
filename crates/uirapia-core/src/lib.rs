// SPDX-License-Identifier: Apache-2.0

//! Core domain model, single-pass workspace walker, UTF-8/UTF-16 `LineIndex`, `uirapia.toml`
//! configuration loader, bounded no-symlink filesystem helpers, secret redaction, snippet
//! sanitization, extensible `SBOM`/`PURL` types, and unified `VEX` policy resolution.

mod chains;
mod config;
mod error;
mod fingerprint;
mod fs_safe;
mod model;
mod omnibor;
mod privacy;
mod purl;
mod sanitize;
mod sbom;
mod ssvc;
mod suppression;
mod text;
pub mod vex;
mod walker;

/// Default maximum file size read into memory during a scan (`4 MiB`).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum baseline or `OpenVEX` file size accepted across core, CLI, LSP, and MCP (`32 MiB`).
pub const MAX_BASELINE_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum individual `SARIF` input file size accepted by `uirapia merge` (`64 MiB`).
pub const MAX_SARIF_INPUT_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum age in hours before `.uirapia-advisories.json` is considered stale (`7 days`).
pub const DEFAULT_MAX_ADVISORY_AGE_HOURS: u64 = 168;

pub use chains::{
    AttackChain, AttackChainRole, AttackChainStep, ChainCorrelationConfig, ChainScopeMode,
    DEFAULT_MAX_ATTACK_CHAINS, FindingChainSummary, MAX_ATTACK_CHAINS_CAP, MAX_BUCKETS,
    MAX_CHAIN_STEPS, MAX_CORRELATION_INPUT_FINDINGS, MAX_RELATED_LOCATIONS_PER_RESULT,
    builtin_attack_chain_rules, correlate_attack_chains, derive_workload_scope,
};
pub use config::{
    AdvisoriesSectionConfig, ChainsSectionConfig, ContextSectionConfig, GitHistoryMode,
    MAX_OVERRIDE_PATHS, MAX_RULE_OVERRIDES, MAX_RULE_POLICY_ENTRIES, MissionImpact,
    RulePathOverrideConfig, RulePolicyAudit, RulesSectionConfig, ScanSectionConfig, UirapiaConfig,
    apply_rule_policy, parse_uirapia_config_toml, rule_override_path_matches,
    validate_rule_policy_against_catalog,
};
pub use error::CoreError;
pub use fingerprint::{
    compute_fingerprint, compute_fingerprint_v2, compute_secret_fingerprint_v2,
    disambiguate_v2_fingerprints, normalize_structural_token, validate_finding_fingerprint,
};
pub use fs_safe::{
    compute_file_artifact_digests, create_dir_all_no_symlink, ensure_no_symlink_between,
    has_symlink_between, open_regular_file_for_read, read_bounded_regular_file,
    safe_write_file_atomic_no_symlink, safe_write_file_atomic_no_symlink_with_mode,
    safe_write_file_atomic_no_symlink_with_writer, sha256_file_hex,
};
pub use model::{
    Confidence, CweId, EngineKind, Finding, RuleMetadata, ScanAdvisoriesStatus, Severity,
    SourcePosition, SsvcAutomatable, SsvcExploitation, SsvcSignals, SsvcTechnicalImpact,
    sort_findings_deterministic,
};
pub use omnibor::{
    ArtifactDigests, OMNIBOR_GITOID_SHA256_PREFIX, StreamingArtifactHasher,
    compute_artifact_digests_bytes, compute_omnibor_gitoid_bytes, compute_sha256_hex_bytes,
    is_valid_omnibor_gitoid,
};
pub use privacy::{
    MAX_EXCLUDE_PATTERNS, MAX_PATTERN_BYTES, MAX_PUBLIC_REGISTRIES, MAX_WILDCARDS_PER_PATTERN,
    OsvPrivacyPolicy, PackageExcludeRule, PrivacyEcosystem, PublicRegistryPrefix,
    match_package_glob, parse_goprivate_patterns, parse_https_url_host_port_path,
};
pub use purl::{ParsedCpe, ParsedPurl, build_purl, parse_cpe23, parse_purl};
pub use sanitize::{
    is_bidi_override, levenshtein_distance_ascii_ci, redact_secret, sanitize_metadata_field,
    sanitize_snippet, sanitize_terminal_text, sanitize_text_with_limit, suggest_closest_by,
    validate_plugin_name,
};
pub use sbom::{
    DependencyScope, ReachabilityProvenance, SbomComponent, SbomComponentType, SbomDependencyEdge,
    SbomExternalReference, SbomHash, SbomModelCard, SbomProperty, SbomReport, SbomService,
    SbomToolComponent, SbomVulnerability, current_utc_rfc3339, format_unix_utc_rfc3339,
};
pub use ssvc::{
    Bod2604Sla, SsvcAssessment, SsvcDecision, apply_ssvc_assessment, apply_ssvc_assessments,
    evaluate_cisa_ssvc_table, evaluate_finding_ssvc,
};
pub use suppression::{
    InlineSuppression, MAX_INLINE_REASON_CHARS, MAX_INLINE_RULE_IDS_PER_COMMENT,
    MIN_INLINE_REASON_CHARS, apply_inline_suppressions, parse_inline_suppressions,
};
pub use text::{
    LineIndex, apply_lsp_utf16_change, decode_text_bytes, first_line_exceeding_bytes,
    is_probably_binary,
};
pub use vex::{
    Baseline, BaselineAuditResult, BaselineEntry, OpenVexRule, SuppressedFinding, VexAuthority,
    VexDecision, VexJustification, VexPolicy, VexResolver, VexStatus, extract_uirapia_fingerprint,
};
pub use walker::{
    ScannedFile, WalkConfig, collect_workspace_files, discover_workspace_candidates,
    discover_workspace_root, git_changed_rel_paths, is_path_excluded, load_scanned_file,
    normalize_rel_path, validate_git_ref,
};
