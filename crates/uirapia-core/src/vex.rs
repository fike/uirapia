// SPDX-License-Identifier: Apache-2.0

//! Unified `VEX` intermediate representation (`Baseline`, `OpenVEX` v0.2.0, and authority-tiered
//! [`VexPolicy`] / [`VexResolver`]).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::MAX_BASELINE_BYTES;
use crate::error::CoreError;
use crate::fs_safe::read_bounded_regular_file;
use crate::model::{EngineKind, Finding};
use crate::purl::{ParsedPurl, parse_purl};
use crate::sbom::SbomVulnerability;

/// Canonical triage status shared across `Baseline`, `OpenVEX` v0.2.0, and `CycloneDX` 1.6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum VexStatus {
    NotAffected,
    FalsePositive,
    Fixed,
    ResolvedWithPedigree,
    UnderInvestigation,
    Affected,
}

impl VexStatus {
    /// Parses native, `OpenVEX`, and `CycloneDX` status labels into a canonical [`VexStatus`].
    ///
    /// Returns `None` for unrecognized statuses so suppression gates fail safe.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "not_affected" | "suppressed" | "risk_accepted" => Some(Self::NotAffected),
            "false_positive" => Some(Self::FalsePositive),
            "fixed" | "resolved" => Some(Self::Fixed),
            "resolved_with_pedigree" => Some(Self::ResolvedWithPedigree),
            "under_investigation" | "in_triage" => Some(Self::UnderInvestigation),
            "affected" | "exploitable" => Some(Self::Affected),
            _ => None,
        }
    }

    /// Parses `raw` into [`VexStatus`], defaulting unrecognized values to [`Self::Affected`].
    #[must_use]
    pub fn parse_or_affected(raw: &str) -> Self {
        Self::parse(raw).unwrap_or(Self::Affected)
    }

    /// Returns `true` when this status suppresses a matching finding under `--baseline`.
    #[must_use]
    pub const fn is_suppressing(self) -> bool {
        matches!(
            self,
            Self::NotAffected | Self::FalsePositive | Self::Fixed | Self::ResolvedWithPedigree
        )
    }

    /// Maps active (non-suppressing) statuses to the canonical `Finding::vex_status` annotation.
    #[must_use]
    pub const fn as_active_finding_status(self) -> Option<&'static str> {
        match self {
            Self::UnderInvestigation => Some("under_investigation"),
            Self::Affected => Some("affected"),
            _ => None,
        }
    }

    /// Maps this status to an `OpenVEX` v0.2.0 statement status string.
    #[must_use]
    pub const fn as_openvex_str(self) -> &'static str {
        match self {
            Self::NotAffected | Self::FalsePositive => "not_affected",
            Self::Fixed | Self::ResolvedWithPedigree => "fixed",
            Self::UnderInvestigation => "under_investigation",
            Self::Affected => "affected",
        }
    }

    /// Maps this status to a `CycloneDX` 1.6 `analysis.state` string.
    #[must_use]
    pub const fn as_cyclonedx_state(self) -> &'static str {
        match self {
            Self::NotAffected => "not_affected",
            Self::FalsePositive => "false_positive",
            Self::Fixed => "resolved",
            Self::ResolvedWithPedigree => "resolved_with_pedigree",
            Self::UnderInvestigation => "in_triage",
            Self::Affected => "exploitable",
        }
    }
}

/// Canonical `VEX` justification code unifying `OpenVEX` v0.2.0 and `CycloneDX` 1.6 vocabularies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum VexJustification {
    ComponentNotPresent,
    VulnerableCodeNotPresent,
    VulnerableCodeNotInExecutePath,
    VulnerableCodeCannotBeControlledByAdversary,
    InlineMitigationsAlreadyExist,
    RequiresDependency,
    RequiresEnvironment,
    ProtectedByCompiler,
    ProtectedAtRuntime,
    ProtectedAtPerimeter,
}

const JUSTIFICATION_NEEDLES: &[(&str, VexJustification)] = &[
    (
        "component_not_present",
        VexJustification::ComponentNotPresent,
    ),
    (
        "vulnerable_code_not_present",
        VexJustification::VulnerableCodeNotPresent,
    ),
    (
        "code_not_present",
        VexJustification::VulnerableCodeNotPresent,
    ),
    (
        "vulnerable_code_not_in_execute_path",
        VexJustification::VulnerableCodeNotInExecutePath,
    ),
    (
        "code_not_reachable",
        VexJustification::VulnerableCodeNotInExecutePath,
    ),
    (
        "vulnerable_code_cannot_be_controlled_by_adversary",
        VexJustification::VulnerableCodeCannotBeControlledByAdversary,
    ),
    (
        "requires_configuration",
        VexJustification::VulnerableCodeCannotBeControlledByAdversary,
    ),
    ("requires_dependency", VexJustification::RequiresDependency),
    (
        "requires_environment",
        VexJustification::RequiresEnvironment,
    ),
    (
        "protected_by_compiler",
        VexJustification::ProtectedByCompiler,
    ),
    ("protected_at_runtime", VexJustification::ProtectedAtRuntime),
    (
        "protected_at_perimeter",
        VexJustification::ProtectedAtPerimeter,
    ),
    (
        "inline_mitigations_already_exist",
        VexJustification::InlineMitigationsAlreadyExist,
    ),
    (
        "protected_by_mitigating_control",
        VexJustification::InlineMitigationsAlreadyExist,
    ),
];

impl VexJustification {
    /// Parses a justification token or compound `"code | notes"` string, checking the leading
    /// segment first before falling back to substring matching.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        let leading = lower
            .split(" | ")
            .next()
            .unwrap_or(&lower)
            .split(": ")
            .next()
            .unwrap_or(&lower)
            .trim();
        if let Some(exact) = JUSTIFICATION_NEEDLES
            .iter()
            .find_map(|&(needle, mapped)| (leading == needle).then_some(mapped))
        {
            return Some(exact);
        }
        JUSTIFICATION_NEEDLES
            .iter()
            .find_map(|&(needle, mapped)| lower.contains(needle).then_some(mapped))
    }

    /// Returns the `OpenVEX` v0.2.0 justification label when representable in `OpenVEX`.
    #[must_use]
    pub const fn as_openvex_str(self) -> Option<&'static str> {
        match self {
            Self::ComponentNotPresent => Some("component_not_present"),
            Self::VulnerableCodeNotPresent => Some("vulnerable_code_not_present"),
            Self::VulnerableCodeNotInExecutePath => Some("vulnerable_code_not_in_execute_path"),
            Self::VulnerableCodeCannotBeControlledByAdversary => {
                Some("vulnerable_code_cannot_be_controlled_by_adversary")
            }
            Self::InlineMitigationsAlreadyExist => Some("inline_mitigations_already_exist"),
            Self::RequiresDependency
            | Self::RequiresEnvironment
            | Self::ProtectedByCompiler
            | Self::ProtectedAtRuntime
            | Self::ProtectedAtPerimeter => None,
        }
    }

    /// Returns the canonical `CycloneDX` 1.6 `analysis.justification` label.
    #[must_use]
    pub const fn as_cyclonedx_str(self) -> &'static str {
        match self {
            Self::ComponentNotPresent | Self::VulnerableCodeNotPresent => "code_not_present",
            Self::VulnerableCodeNotInExecutePath => "code_not_reachable",
            Self::VulnerableCodeCannotBeControlledByAdversary => "requires_configuration",
            Self::RequiresDependency => "requires_dependency",
            Self::RequiresEnvironment => "requires_environment",
            Self::ProtectedByCompiler => "protected_by_compiler",
            Self::ProtectedAtRuntime => "protected_at_runtime",
            Self::ProtectedAtPerimeter => "protected_at_perimeter",
            Self::InlineMitigationsAlreadyExist => "protected_by_mitigating_control",
        }
    }
}

/// Authority precedence tier ordered from lowest (`AstUnreachable`) to highest (`Local`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum VexAuthority {
    AstUnreachable,
    ExternalOpenVex,
    VendorCsaf,
    Local,
    InlineSource,
}

impl VexAuthority {
    /// Returns the canonical lowercase label for this authority tier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AstUnreachable => "ast_unreachable",
            Self::ExternalOpenVex => "external_openvex",
            Self::VendorCsaf => "vendor_csaf",
            Self::Local => "local",
            Self::InlineSource => "inline_source",
        }
    }

    /// Returns the audit provenance label emitted in findings, `SARIF`, and `MCP` payloads.
    #[must_use]
    pub const fn provenance_label(self) -> &'static str {
        match self {
            Self::AstUnreachable => "ast_unreachable",
            Self::ExternalOpenVex => "external_openvex",
            Self::VendorCsaf => "vendor_csaf",
            Self::Local => "local_openvex",
            Self::InlineSource => "in_source",
        }
    }

    /// Returns `true` for upstream vendor or external `VEX` layers skipped by `--ignore-vendor-vex`.
    #[must_use]
    pub const fn is_external_vendor(self) -> bool {
        matches!(self, Self::VendorCsaf | Self::ExternalOpenVex)
    }
}

/// Finding suppressed by a [`VexPolicy`] together with the winning [`VexDecision`].
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct SuppressedFinding {
    pub finding: Finding,
    pub decision: VexDecision,
}

/// Resolved `VEX` decision combining normalized status, justification, note, authority, and order.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VexDecision {
    pub status: VexStatus,
    pub raw_status: String,
    pub justification: Option<VexJustification>,
    pub note: String,
    pub authority: VexAuthority,
    pub statement_ordinal: Option<usize>,
}

impl VexDecision {
    /// Returns the strictly parsed [`VexStatus`] of `raw_status` (`None` if unrecognized).
    #[must_use]
    pub fn parsed_status(&self) -> Option<VexStatus> {
        VexStatus::parse(&self.raw_status)
    }
}

/// Parsed `OpenVEX` statement rule used to suppress or annotate matching `SCA` findings.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OpenVexRule {
    pub vuln_id: String,
    pub purl_type: Option<String>,
    pub pkg_namespace: Option<String>,
    pub pkg_name: Option<String>,
    pub pkg_version: Option<String>,
    pub cpe_vendor: Option<String>,
    pub qualifiers: Vec<(String, String)>,
    pub status: String,
    pub justification: String,
    pub statement_ordinal: Option<usize>,
}

fn cpe_vendor_matches_purl(vendor: &str, cand: &ParsedPurl) -> bool {
    let v = vendor.trim().to_ascii_lowercase();
    let ns = cand.namespace.as_deref().unwrap_or("").to_ascii_lowercase();
    match v.as_str() {
        "debian" => cand.purl_type == "deb" && ns == "debian",
        "ubuntu" | "canonical" => cand.purl_type == "deb" && ns == "ubuntu",
        "alpine" => cand.purl_type == "apk" && ns == "alpine",
        "redhat" | "red_hat" => {
            cand.purl_type == "rpm" && matches!(ns.as_str(), "redhat" | "rhel" | "red_hat")
        }
        "suse" | "opensuse" => {
            cand.purl_type == "rpm"
                && matches!(
                    ns.as_str(),
                    "suse" | "opensuse" | "opensuse-leap" | "opensuse-tumbleweed" | "sles" | "sled"
                )
        }
        _ => false,
    }
}

impl OpenVexRule {
    /// Constructs an [`OpenVexRule`] with empty qualifiers, no CPE vendor, and no statement ordinal.
    #[must_use]
    pub const fn new(
        vuln_id: String,
        purl_type: Option<String>,
        pkg_namespace: Option<String>,
        pkg_name: Option<String>,
        pkg_version: Option<String>,
        status: String,
        justification: String,
    ) -> Self {
        Self {
            vuln_id,
            purl_type,
            pkg_namespace,
            pkg_name,
            pkg_version,
            cpe_vendor: None,
            qualifiers: Vec::new(),
            status,
            justification,
            statement_ordinal: None,
        }
    }

    /// Constructs a distro-scoped `CPE 2.3` rule extracted from an upstream `CSAF 2.0` feed.
    #[must_use]
    pub const fn from_cpe(
        vuln_id: String,
        cpe_vendor: String,
        pkg_name: String,
        pkg_version: String,
        status: String,
        justification: String,
    ) -> Self {
        Self {
            vuln_id,
            purl_type: None,
            pkg_namespace: None,
            pkg_name: Some(pkg_name),
            pkg_version: Some(pkg_version),
            cpe_vendor: Some(cpe_vendor),
            qualifiers: Vec::new(),
            status,
            justification,
            statement_ordinal: None,
        }
    }

    /// Returns `true` when this rule applies to a pre-parsed `PURL` candidate.
    #[must_use]
    pub fn matches_parsed_purl(&self, candidate: Option<&ParsedPurl>) -> bool {
        if self.purl_type.is_none()
            && self.pkg_namespace.is_none()
            && self.pkg_name.is_none()
            && self.cpe_vendor.is_none()
        {
            return true;
        }
        let Some(cand) = candidate else {
            return false;
        };
        if self.purl_type.is_none()
            && let Some(vendor) = &self.cpe_vendor
        {
            let (Some(exp_name), Some(exp_ver)) = (&self.pkg_name, &self.pkg_version) else {
                return false;
            };
            if !cpe_vendor_matches_purl(vendor, cand)
                || normalize_cmp_pkg(&cand.name) != normalize_cmp_pkg(exp_name)
            {
                return false;
            }
            let Some(actual_ver) = &cand.version else {
                return false;
            };
            let clean_actual = actual_ver.trim_start_matches(['v', 'V']);
            let clean_exp = exp_ver.trim_start_matches(['v', 'V']);
            return actual_ver == exp_ver || clean_actual == clean_exp;
        }
        let (Some(purl_type), Some(name)) = (&self.purl_type, &self.pkg_name) else {
            return false;
        };
        let mut rule_purl = ParsedPurl::new(
            purl_type.clone(),
            self.pkg_namespace.clone(),
            name.clone(),
            self.pkg_version.clone(),
        );
        rule_purl.qualifiers.clone_from(&self.qualifiers);
        rule_purl.matches(cand)
    }

    /// Returns `true` when this rule applies to `target_purl` (matching `(type, namespace, name, version, qualifiers)`).
    #[must_use]
    pub fn matches_purl(&self, target_purl: &str) -> bool {
        if self.purl_type.is_none()
            && self.pkg_namespace.is_none()
            && self.pkg_name.is_none()
            && self.cpe_vendor.is_none()
        {
            return true;
        }
        self.matches_parsed_purl(parse_purl(target_purl).as_ref())
    }
}

/// Result of auditing a [`Baseline`] or `OpenVEX` policy against live scan findings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BaselineAuditResult {
    pub matched_entry_indices: Vec<usize>,
    pub orphaned_entry_indices: Vec<usize>,
    pub matched_rule_indices: Vec<usize>,
    pub orphaned_rule_indices: Vec<usize>,
    pub matched_statement_ordinals: BTreeSet<usize>,
}

impl BaselineAuditResult {
    /// Returns `true` if any native entry or `OpenVEX` product rule originating from
    /// `statement_ordinal` matched at least one live finding.
    #[must_use]
    pub fn is_statement_matched(&self, statement_ordinal: usize) -> bool {
        self.matched_statement_ordinals.contains(&statement_ordinal)
    }
}

/// Audit/triage baseline (`.uirapia-baseline.json` or standard `OpenVEX` v0.2.0 `JSON-LD`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Baseline {
    #[serde(default)]
    pub entries: Vec<BaselineEntry>,
    #[serde(skip)]
    pub vex_rules: Vec<OpenVexRule>,
}

/// Single fingerprint-bound triage entry stored in `.uirapia-baseline.json` or extracted from `OpenVEX`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct BaselineEntry {
    pub fingerprint: String,
    pub rule_id: String,
    pub status: String,
    pub justification: String,
    #[serde(skip)]
    pub statement_ordinal: Option<usize>,
}

impl BaselineEntry {
    /// Constructs a [`BaselineEntry`] without an `OpenVEX` statement ordinal.
    #[must_use]
    pub const fn new(
        fingerprint: String,
        rule_id: String,
        status: String,
        justification: String,
    ) -> Self {
        Self {
            fingerprint,
            rule_id,
            status,
            justification,
            statement_ordinal: None,
        }
    }
}

fn prefer_entry_over_rule(entry_ord: Option<usize>, rule_ord: Option<usize>) -> bool {
    match (entry_ord, rule_ord) {
        (Some(e), Some(r)) => e >= r,
        _ => true,
    }
}

fn decision_from_pair(
    raw_status: &str,
    note: &str,
    authority: VexAuthority,
    statement_ordinal: Option<usize>,
) -> VexDecision {
    VexDecision {
        status: VexStatus::parse_or_affected(raw_status),
        raw_status: raw_status.to_string(),
        justification: VexJustification::parse(note),
        note: note.to_string(),
        authority,
        statement_ordinal,
    }
}

fn resolve_pair<'a>(
    matched_entry: Option<&'a BaselineEntry>,
    matched_rule: Option<&'a OpenVexRule>,
    authority: VexAuthority,
) -> Option<VexDecision> {
    match (matched_entry, matched_rule) {
        (Some(entry), Some(rule)) => {
            if prefer_entry_over_rule(entry.statement_ordinal, rule.statement_ordinal) {
                Some(decision_from_pair(
                    &entry.status,
                    &entry.justification,
                    authority,
                    entry.statement_ordinal,
                ))
            } else {
                Some(decision_from_pair(
                    &rule.status,
                    &rule.justification,
                    authority,
                    rule.statement_ordinal,
                ))
            }
        }
        (Some(entry), None) => Some(decision_from_pair(
            &entry.status,
            &entry.justification,
            authority,
            entry.statement_ordinal,
        )),
        (None, Some(rule)) => Some(decision_from_pair(
            &rule.status,
            &rule.justification,
            authority,
            rule.statement_ordinal,
        )),
        (None, None) => None,
    }
}

/// Returns `true` when `candidate` from a strictly later policy layer should replace `current`.
///
/// Higher [`VexAuthority`] always wins; for equal authority, the later layer wins
/// unconditionally because intra-layer `statement_ordinal` tie-breaking is already resolved
/// inside [`resolve_pair`].
fn prefer_candidate_decision(current: Option<&VexDecision>, candidate: &VexDecision) -> bool {
    match current {
        None => true,
        Some(cur) => candidate.authority >= cur.authority,
    }
}

/// Multi-layer `VEX` policy ordered by [`VexAuthority`] (`Local > VendorCsaf > ExternalOpenVex > AstUnreachable`).
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{
///     Baseline, BaselineEntry, Confidence, EngineKind, Finding, Severity, SourcePosition,
///     VexAuthority, VexPolicy, VexStatus,
/// };
///
/// let fp = "a".repeat(64);
/// let mut vendor = Baseline::default();
/// vendor.upsert_entry(BaselineEntry::new(
///     fp.clone(),
///     "CVE-2025-0001".to_string(),
///     "not_affected".to_string(),
///     "Vendor advisory marks unreachable".to_string(),
/// ));
/// let mut local = Baseline::default();
/// local.upsert_entry(BaselineEntry::new(
///     fp.clone(),
///     "CVE-2025-0001".to_string(),
///     "affected".to_string(),
///     "Local audit confirmed reachable".to_string(),
/// ));
///
/// let mut policy = VexPolicy::empty();
/// policy.add_layer(VexAuthority::VendorCsaf, vendor);
/// policy.add_layer(VexAuthority::Local, local);
///
/// let finding = Finding::new(
///     "UIRAPIA-SCA-001".to_string(),
///     EngineKind::Sca,
///     Severity::High,
///     Confidence::High,
///     "Vulnerable dependency `pkg@1.0.0` (CVE-2025-0001: issue)".to_string(),
///     PathBuf::from("Cargo.lock"),
///     SourcePosition::one(),
///     fp,
/// );
/// let decision = policy.resolver().resolve_finding(&finding);
/// assert_eq!(decision.as_ref().map(|d| d.status), Some(VexStatus::Affected));
/// assert_eq!(decision.as_ref().map(|d| d.authority), Some(VexAuthority::Local));
/// ```
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct VexPolicy {
    layers: Vec<(VexAuthority, Baseline)>,
}

impl VexPolicy {
    /// Creates an empty [`VexPolicy`].
    #[must_use]
    pub const fn empty() -> Self {
        Self { layers: Vec::new() }
    }

    /// Creates a single-layer [`VexPolicy`] from `baseline` at `authority`.
    #[must_use]
    pub fn from_baseline(baseline: Baseline, authority: VexAuthority) -> Self {
        Self {
            layers: vec![(authority, baseline)],
        }
    }

    /// Appends a `baseline` layer associated with `authority`.
    pub fn add_layer(&mut self, authority: VexAuthority, baseline: Baseline) {
        self.layers.push((authority, baseline));
    }

    /// Returns `true` when no `VEX` layers have been loaded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.layers.is_empty()
    }

    /// Returns the number of authority layers stored in this policy.
    #[must_use]
    pub const fn layer_count(&self) -> usize {
        self.layers.len()
    }

    /// Returns a derived [`VexPolicy`] excluding upstream vendor and external `VEX` layers.
    #[must_use]
    pub fn without_vendor_vex(&self) -> Self {
        let layers = self
            .layers
            .iter()
            .filter(|(auth, _)| !auth.is_external_vendor())
            .cloned()
            .collect();
        Self { layers }
    }

    /// Returns all entries contributed by [`VexAuthority::Local`] layers in insertion order.
    #[must_use]
    pub fn local_entries(&self) -> Vec<&BaselineEntry> {
        let mut out = Vec::new();
        for (auth, bl) in &self.layers {
            if *auth == VexAuthority::Local {
                out.extend(bl.entries.iter());
            }
        }
        out
    }

    /// Evaluates every finding against this policy, returning `(active, suppressed_with_decisions)`.
    ///
    /// Active findings with `reachable == Some(false)` and no winning `VEX` decision are annotated
    /// with `vex_provenance = Some("ast_unreachable")` without being suppressed.
    #[must_use]
    pub fn filter_findings_detailed(
        &self,
        mut findings: Vec<Finding>,
    ) -> (Vec<Finding>, Vec<SuppressedFinding>) {
        if self.is_empty() {
            for f in &mut findings {
                if f.reachable == Some(false) && f.vex_provenance.is_none() {
                    f.vex_provenance =
                        Some(VexAuthority::AstUnreachable.provenance_label().to_string());
                }
            }
            return (findings, Vec::new());
        }
        let resolver = self.resolver();
        let mut active = Vec::with_capacity(findings.len());
        let mut suppressed = Vec::new();
        for mut f in findings {
            if let Some(decision) = resolver.resolve_finding(&f)
                && let Some(parsed) = decision.parsed_status()
            {
                let prov = decision.authority.provenance_label().to_string();
                if parsed.is_suppressing() {
                    f.vex_status = Some(parsed.as_openvex_str().to_string());
                    f.vex_provenance = Some(prov);
                    suppressed.push(SuppressedFinding {
                        finding: f,
                        decision,
                    });
                    continue;
                }
                if let Some(status) = parsed.as_active_finding_status() {
                    f.vex_status = Some(status.to_string());
                }
                f.vex_provenance = Some(prov);
                active.push(f);
                continue;
            }
            if f.reachable == Some(false) && f.vex_provenance.is_none() {
                f.vex_provenance =
                    Some(VexAuthority::AstUnreachable.provenance_label().to_string());
            }
            active.push(f);
        }
        (active, suppressed)
    }

    /// Filters findings using this policy, returning `(active_findings, suppressed_count)`.
    #[must_use]
    pub fn filter_findings(&self, findings: Vec<Finding>) -> (Vec<Finding>, usize) {
        let (active, suppressed) = self.filter_findings_detailed(findings);
        (active, suppressed.len())
    }

    /// Builds a read-only [`VexResolver`] with pre-indexed fingerprint tables for fast resolution.
    #[must_use]
    pub fn resolver(&self) -> VexResolver<'_> {
        let indexed = self
            .layers
            .iter()
            .map(|(authority, baseline)| {
                let mut entry_by_fp: HashMap<&str, &BaselineEntry> =
                    HashMap::with_capacity(baseline.entries.len());
                for entry in &baseline.entries {
                    entry_by_fp.insert(entry.fingerprint.as_str(), entry);
                }
                IndexedVexLayer {
                    authority: *authority,
                    baseline,
                    entry_by_fp,
                }
            })
            .collect();
        VexResolver { layers: indexed }
    }
}

struct IndexedVexLayer<'a> {
    authority: VexAuthority,
    baseline: &'a Baseline,
    entry_by_fp: HashMap<&'a str, &'a BaselineEntry>,
}

/// Pre-indexed resolver evaluating [`VexPolicy`] layers by authority tier and last-wins order.
#[derive(Debug)]
pub struct VexResolver<'a> {
    layers: Vec<IndexedVexLayer<'a>>,
}

impl std::fmt::Debug for IndexedVexLayer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IndexedVexLayer")
            .field("authority", &self.authority)
            .field("entries", &self.baseline.entries.len())
            .field("vex_rules", &self.baseline.vex_rules.len())
            .finish()
    }
}

impl VexResolver<'_> {
    /// Resolves the highest-precedence [`VexDecision`] applicable to `finding`.
    #[must_use]
    pub fn resolve_finding(&self, finding: &Finding) -> Option<VexDecision> {
        let mut best: Option<VexDecision> = None;
        for layer in &self.layers {
            let matched_entry = layer
                .entry_by_fp
                .get(finding.fingerprint.as_str())
                .copied()
                .or_else(|| {
                    finding
                        .legacy_fingerprint
                        .as_deref()
                        .and_then(|legacy| layer.entry_by_fp.get(legacy).copied())
                });
            let matched_rule = layer
                .baseline
                .vex_rules
                .iter()
                .rev()
                .find(|rule| sca_finding_matches_vex_rule(finding, rule));
            if let Some(candidate) = resolve_pair(matched_entry, matched_rule, layer.authority)
                && prefer_candidate_decision(best.as_ref(), &candidate)
            {
                best = Some(candidate);
            }
        }
        best
    }

    /// Resolves the highest-precedence [`VexDecision`] applicable to `vuln` (checking primary and
    /// legacy fingerprints as well as `PURL`-scoped `OpenVEX` rules).
    #[must_use]
    pub fn resolve_sbom_vulnerability(&self, vuln: &SbomVulnerability) -> Option<VexDecision> {
        let parsed_purl = parse_purl(&vuln.purl);
        let mut best: Option<VexDecision> = None;
        for layer in &self.layers {
            let matched_entry = layer
                .entry_by_fp
                .get(vuln.fingerprint.as_str())
                .copied()
                .or_else(|| {
                    vuln.legacy_fingerprint
                        .as_deref()
                        .and_then(|legacy| layer.entry_by_fp.get(legacy).copied())
                });
            let matched_rule = layer
                .baseline
                .vex_rules
                .iter()
                .rev()
                .find(|rule| sbom_vuln_matches_vex_rule(vuln, parsed_purl.as_ref(), rule));
            if let Some(candidate) = resolve_pair(matched_entry, matched_rule, layer.authority)
                && prefer_candidate_decision(best.as_ref(), &candidate)
            {
                best = Some(candidate);
            }
        }
        best
    }
}

impl Baseline {
    /// Constructs a [`Baseline`] from native entries and parsed `OpenVEX` product rules.
    #[must_use]
    pub const fn new(entries: Vec<BaselineEntry>, vex_rules: Vec<OpenVexRule>) -> Self {
        Self { entries, vex_rules }
    }

    /// Parses either Uirapia's native `.uirapia-baseline.json` or a standard `OpenVEX` v0.2.0
    /// document from an already-parsed JSON [`Value`], avoiding double parsing on auto-detection.
    pub fn from_json_value(root: Value) -> Result<Self, CoreError> {
        if let Some(statements) = root.get("statements").and_then(Value::as_array) {
            let (entries, vex_rules) = parse_openvex_statements(statements)?;
            return Ok(Self { entries, vex_rules });
        }
        serde_json::from_value(root)
            .map_err(|err| CoreError::InvalidInput(format!("invalid baseline JSON: {err}")))
    }

    /// Parses either Uirapia's native `.uirapia-baseline.json` or a standard `OpenVEX` v0.2.0
    /// document from JSON text.
    pub fn from_json_str(raw: &str) -> Result<Self, CoreError> {
        let root: Value = serde_json::from_str(raw)
            .map_err(|err| CoreError::InvalidInput(format!("invalid baseline JSON: {err}")))?;
        Self::from_json_value(root)
    }

    /// Loads a bounded, non-symlinked baseline or `OpenVEX` document from `path`.
    pub fn load(path: &Path) -> Result<Self, CoreError> {
        let buf =
            read_bounded_regular_file(path, MAX_BASELINE_BYTES, true).map_err(|err| match err {
                CoreError::SymlinkRejected(_) => CoreError::SymlinkRejected(format!(
                    "refusing symlinked baseline file `{}`",
                    path.display()
                )),
                other => other,
            })?;
        let raw = String::from_utf8(buf).map_err(|err| {
            CoreError::InvalidInput(format!("failed reading baseline {}: {err}", path.display()))
        })?;
        Self::from_json_str(&raw).map_err(|err| {
            CoreError::InvalidInput(format!("invalid baseline JSON {}: {err}", path.display()))
        })
    }

    /// Resolves the winning [`VexDecision`] from this baseline for `finding` at [`VexAuthority::Local`].
    #[must_use]
    pub fn resolve_finding(&self, finding: &Finding) -> Option<VexDecision> {
        let policy = VexPolicy::from_baseline(self.clone(), VexAuthority::Local);
        policy.resolver().resolve_finding(finding)
    }

    /// Resolves the winning [`VexDecision`] from this baseline for `vuln` at [`VexAuthority::Local`].
    #[must_use]
    pub fn resolve_sbom_vulnerability(&self, vuln: &SbomVulnerability) -> Option<VexDecision> {
        let policy = VexPolicy::from_baseline(self.clone(), VexAuthority::Local);
        policy.resolver().resolve_sbom_vulnerability(vuln)
    }

    /// Filters findings using this baseline's entries and `OpenVEX` rules, returning active
    /// findings and the suppressed count.
    #[must_use]
    pub fn filter_findings(&self, findings: Vec<Finding>) -> (Vec<Finding>, usize) {
        VexPolicy::from_baseline(self.clone(), VexAuthority::Local).filter_findings(findings)
    }

    /// Inserts or updates a [`BaselineEntry`] matched by `fingerprint`, returning `"inserted"` or
    /// `"updated"`.
    pub fn upsert_entry(&mut self, entry: BaselineEntry) -> &'static str {
        let before = self.entries.len();
        self.entries.retain(|e| e.fingerprint != entry.fingerprint);
        let existed = self.entries.len() < before;
        self.entries.push(entry);
        if existed { "updated" } else { "inserted" }
    }

    /// Compares every entry and `OpenVEX` product rule against `findings` using the same
    /// primary/legacy fingerprint and `PURL` matching rules as [`VexResolver`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use uirapia_core::{
    ///     Baseline, BaselineEntry, Confidence, EngineKind, Finding, Severity, SourcePosition,
    /// };
    ///
    /// let live_fp = "a".repeat(64);
    /// let stale_fp = "b".repeat(64);
    /// let mut baseline = Baseline::default();
    /// baseline.upsert_entry(BaselineEntry::new(
    ///     live_fp.clone(),
    ///     "UIRAPIA-PY-001".to_string(),
    ///     "not_affected".to_string(),
    ///     "Verified constant command".to_string(),
    /// ));
    /// baseline.upsert_entry(BaselineEntry::new(
    ///     stale_fp,
    ///     "UIRAPIA-JS-001".to_string(),
    ///     "fixed".to_string(),
    ///     "Removed eval call".to_string(),
    /// ));
    ///
    /// let live = Finding::new(
    ///     "UIRAPIA-PY-001".to_string(),
    ///     EngineKind::Sast,
    ///     Severity::High,
    ///     Confidence::High,
    ///     "shell=True".to_string(),
    ///     PathBuf::from("app.py"),
    ///     SourcePosition::one(),
    ///     live_fp,
    /// );
    /// let audit = baseline.audit_against_findings(&[live]);
    /// assert_eq!(audit.matched_entry_indices, vec![0]);
    /// assert_eq!(audit.orphaned_entry_indices, vec![1]);
    /// ```
    #[must_use]
    pub fn audit_against_findings(&self, findings: &[Finding]) -> BaselineAuditResult {
        let mut live_fps: HashSet<&str> = HashSet::with_capacity(findings.len() * 2);
        for f in findings {
            live_fps.insert(f.fingerprint.as_str());
            if let Some(legacy) = f.legacy_fingerprint.as_deref() {
                live_fps.insert(legacy);
            }
        }

        let mut result = BaselineAuditResult::default();
        for (idx, entry) in self.entries.iter().enumerate() {
            if live_fps.contains(entry.fingerprint.as_str()) {
                result.matched_entry_indices.push(idx);
                if let Some(ord) = entry.statement_ordinal {
                    result.matched_statement_ordinals.insert(ord);
                }
            } else {
                result.orphaned_entry_indices.push(idx);
            }
        }

        for (idx, rule) in self.vex_rules.iter().enumerate() {
            if findings
                .iter()
                .any(|f| sca_finding_matches_vex_rule(f, rule))
            {
                result.matched_rule_indices.push(idx);
                if let Some(ord) = rule.statement_ordinal {
                    result.matched_statement_ordinals.insert(ord);
                }
            } else {
                result.orphaned_rule_indices.push(idx);
            }
        }
        result
    }
}

/// Extracts the last valid 64-character hexadecimal `uirapia fingerprint: <hex>` marker from
/// untrusted `OpenVEX` note text, matching the label and hex digits case-insensitively and
/// normalizing the returned digest to lowercase.
pub fn extract_uirapia_fingerprint(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let needle = "fingerprint:";
    let mut search_end = lower.len();
    while let Some(fp_idx) = lower.get(..search_end)?.rfind(needle) {
        search_end = fp_idx;
        let before_raw = lower.get(..fp_idx)?;
        let before_trimmed = before_raw.trim_end();
        if before_trimmed.len() == before_raw.len() {
            continue;
        }
        let Some(prefix_before_uirapia) = before_trimmed.strip_suffix("uirapia") else {
            continue;
        };
        if prefix_before_uirapia
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            continue;
        }
        let after = lower.get(fp_idx + needle.len()..)?.trim_start();
        let hex_len = after.bytes().take_while(u8::is_ascii_hexdigit).count();
        if hex_len == 64 {
            return after.get(..64).map(str::to_owned);
        }
    }
    None
}

fn normalize_pkg_purl_candidate(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("pkg:"))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn push_unique_purl(
    purls: &mut Vec<String>,
    seen: &mut std::collections::HashSet<String>,
    raw: &str,
) {
    if let Some(purl) = normalize_pkg_purl_candidate(raw)
        && seen.insert(purl.clone())
    {
        purls.push(purl);
    }
}

fn collect_statement_purls(stmt: &Value) -> Vec<String> {
    let mut purls = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let Some(products) = stmt.get("products").and_then(Value::as_array) else {
        return purls;
    };
    for prod in products {
        if let Some(id_str) = prod.get("@id").and_then(Value::as_str) {
            push_unique_purl(&mut purls, &mut seen, id_str);
        }
        if let Some(purl_str) = prod.pointer("/identifiers/purl").and_then(Value::as_str) {
            push_unique_purl(&mut purls, &mut seen, purl_str);
        }
        if let Some(subcomps) = prod.get("subcomponents").and_then(Value::as_array) {
            for sub in subcomps {
                if let Some(id_str) = sub.get("@id").and_then(Value::as_str) {
                    push_unique_purl(&mut purls, &mut seen, id_str);
                }
                if let Some(purl_str) = sub.pointer("/identifiers/purl").and_then(Value::as_str) {
                    push_unique_purl(&mut purls, &mut seen, purl_str);
                }
            }
        }
    }
    purls
}

pub(crate) fn parse_openvex_statements(
    statements: &[Value],
) -> Result<(Vec<BaselineEntry>, Vec<OpenVexRule>), CoreError> {
    let mut entries = Vec::new();
    let mut vex_rules = Vec::new();

    for (stmt_idx, stmt) in statements.iter().enumerate() {
        let status = stmt
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                CoreError::InvalidInput("OpenVEX statement missing `status`".to_string())
            })?
            .to_string();
        let vuln_id = stmt
            .pointer("/vulnerability/name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let justification = [
            "justification",
            "impact_statement",
            "status_notes",
            "action_statement",
        ]
        .into_iter()
        .filter_map(|k| stmt.get(k).and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join(" | ");

        let fp_opt = extract_uirapia_fingerprint(&justification);
        let has_fp = fp_opt.is_some();
        if let Some(fp) = fp_opt {
            entries.push(BaselineEntry {
                fingerprint: fp,
                rule_id: if vuln_id.is_empty() {
                    "UIRAPIA-OPENVEX".to_string()
                } else {
                    vuln_id.clone()
                },
                status: status.clone(),
                justification: justification.clone(),
                statement_ordinal: Some(stmt_idx),
            });
        }

        if !has_fp && !vuln_id.is_empty() {
            let has_products = stmt
                .get("products")
                .and_then(Value::as_array)
                .is_some_and(|arr| !arr.is_empty());
            let purls = collect_statement_purls(stmt);
            if purls.is_empty() {
                // Only emit a vulnerability-wide wildcard rule when no product coordinates were
                // supplied; non-PURL product entries (e.g. CPE/HTTPS URIs) must fail closed.
                if !has_products {
                    vex_rules.push(OpenVexRule {
                        vuln_id,
                        purl_type: None,
                        pkg_namespace: None,
                        pkg_name: None,
                        pkg_version: None,
                        cpe_vendor: None,
                        qualifiers: Vec::new(),
                        status,
                        justification,
                        statement_ordinal: Some(stmt_idx),
                    });
                }
            } else {
                for purl in purls {
                    let Some(parsed) = parse_purl(&purl) else {
                        continue;
                    };
                    vex_rules.push(OpenVexRule {
                        vuln_id: vuln_id.clone(),
                        purl_type: Some(parsed.purl_type),
                        pkg_namespace: parsed.namespace,
                        pkg_name: Some(parsed.name),
                        pkg_version: parsed.version,
                        cpe_vendor: None,
                        qualifiers: parsed.qualifiers,
                        status: status.clone(),
                        justification: justification.clone(),
                        statement_ordinal: Some(stmt_idx),
                    });
                }
            }
        }
    }
    Ok((entries, vex_rules))
}

fn normalize_cmp_pkg(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_sep = false;
    for c in s.trim().chars() {
        if matches!(c, '-' | '_' | '.') {
            if !prev_sep {
                out.push('-');
                prev_sep = true;
            }
        } else {
            out.push(c.to_ascii_lowercase());
            prev_sep = false;
        }
    }
    out
}

fn extract_sca_message_vuln_id(message: &str) -> Option<&str> {
    let open_idx = message.find('(')?;
    let inside = message.get(open_idx + 1..)?;
    let tok = inside
        .split(|c: char| matches!(c, ':' | ',' | ')') || c.is_whitespace())
        .next()?
        .trim();
    (!tok.is_empty()).then_some(tok)
}

fn finding_matches_vuln_id(finding: &Finding, rule_id: &str) -> bool {
    if finding.vuln_id.is_some() || !finding.aliases.is_empty() {
        return finding
            .vuln_id
            .as_deref()
            .is_some_and(|id| id.eq_ignore_ascii_case(rule_id))
            || finding
                .aliases
                .iter()
                .any(|alias| alias.eq_ignore_ascii_case(rule_id));
    }
    extract_sca_message_vuln_id(&finding.message).is_some_and(|id| id.eq_ignore_ascii_case(rule_id))
}

fn sbom_vuln_matches_vuln_id(vuln: &SbomVulnerability, rule_id: &str) -> bool {
    vuln.id.eq_ignore_ascii_case(rule_id)
        || vuln
            .aliases
            .iter()
            .any(|alias| alias.eq_ignore_ascii_case(rule_id))
}

fn sbom_vuln_matches_vex_rule(
    vuln: &SbomVulnerability,
    parsed_purl: Option<&ParsedPurl>,
    rule: &OpenVexRule,
) -> bool {
    let rule_id = rule.vuln_id.trim();
    !rule_id.is_empty()
        && sbom_vuln_matches_vuln_id(vuln, rule_id)
        && rule.matches_parsed_purl(parsed_purl)
}

pub(crate) fn sca_finding_matches_vex_rule(finding: &Finding, rule: &OpenVexRule) -> bool {
    let rule_id = rule.vuln_id.trim();
    if finding.engine != EngineKind::Sca
        || rule_id.is_empty()
        || !finding_matches_vuln_id(finding, rule_id)
    {
        return false;
    }
    if rule.purl_type.is_none()
        && rule.pkg_namespace.is_none()
        && rule.pkg_name.is_none()
        && rule.cpe_vendor.is_none()
    {
        return true;
    }
    if let Some(finding_purl) = finding.purl.as_deref() {
        return rule.matches_purl(finding_purl);
    }
    // Fail closed for typed, namespaced, or CPE-scoped rules when an external finding lacks `purl`.
    if rule.purl_type.is_some() || rule.pkg_namespace.is_some() || rule.cpe_vendor.is_some() {
        return false;
    }
    let Some(expected_pkg) = &rule.pkg_name else {
        return false;
    };
    let Some(rest) = finding.message.strip_prefix("Vulnerable dependency `") else {
        return false;
    };
    let Some((coord, _)) = rest.split_once('`') else {
        return false;
    };
    let Some((actual_pkg, actual_ver)) = coord.rsplit_once('@') else {
        return false;
    };

    let actual_norm = normalize_cmp_pkg(actual_pkg);
    let expected_norm = normalize_cmp_pkg(expected_pkg);
    let actual_tail = actual_pkg.rsplit_once('/').map_or(actual_pkg, |(_, t)| t);
    let pkg_matches =
        actual_norm == expected_norm || normalize_cmp_pkg(actual_tail) == expected_norm;
    if !pkg_matches {
        return false;
    }
    match &rule.pkg_version {
        Some(expected_ver) => {
            let clean_actual = actual_ver.trim_start_matches(['v', 'V']);
            let clean_exp = expected_ver.trim_start_matches(['v', 'V']);
            actual_ver == expected_ver || clean_actual == clean_exp
        }
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;
    use crate::fingerprint::{compute_fingerprint, compute_fingerprint_v2};
    use crate::model::{Confidence, CweId, Severity, SourcePosition};

    fn make_test_finding(
        rule_id: &str,
        msg: &str,
        path: &str,
        fp: String,
        purl: Option<&str>,
    ) -> Finding {
        let mut f = Finding::new(
            rule_id.to_string(),
            if purl.is_some() {
                EngineKind::Sca
            } else {
                EngineKind::Sast
            },
            Severity::High,
            Confidence::High,
            msg.to_string(),
            PathBuf::from(path),
            SourcePosition::one(),
            fp,
        );
        f.cwe = CweId::new(1395);
        f.reachable = Some(true);
        f.purl = purl.map(str::to_owned);
        f
    }

    #[test]
    fn openvex_baseline_suppresses_not_affected_and_fixed_but_keeps_affected() {
        let openvex = r#"{
          "@context": "https://openvex.dev/ns/v0.2.0",
          "statements": [
            {
              "vulnerability": { "name": "CVE-2021-23337" },
              "products": [{ "@id": "pkg:npm/lodash@4.17.20" }],
              "status": "not_affected",
              "justification": "vulnerable_code_not_in_execute_path"
            },
            {
              "vulnerability": { "name": "CVE-2023-2650" },
              "products": [{ "@id": "pkg:cargo/openssl@0.10.50" }],
              "status": "affected",
              "action_statement": "Upgrade openssl"
            }
          ]
        }"#;
        let Ok(bl) = Baseline::from_json_str(openvex) else {
            return;
        };

        let mut lodash = make_test_finding(
            "UIRAPIA-SCA-001",
            "Vulnerable dependency `lodash@4.17.20` (CVE-2021-23337: ...; unreachable)",
            "package-lock.json",
            compute_fingerprint("UIRAPIA-SCA-001", "package-lock.json", "lodash"),
            Some("pkg:npm/lodash@4.17.20"),
        );
        lodash.confidence = Confidence::Low;
        lodash.reachable = Some(false);
        lodash.epss = Some(0.1);
        lodash.kev = Some(false);

        let mut openssl = make_test_finding(
            "UIRAPIA-SCA-001",
            "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ...; reachable)",
            "Cargo.lock",
            compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "openssl"),
            Some("pkg:cargo/openssl@0.10.50"),
        );
        openssl.epss = Some(0.1);
        openssl.kev = Some(false);

        let (kept, suppressed) = bl.filter_findings(vec![lodash, openssl]);
        assert_eq!(suppressed, 1);
        assert_eq!(kept.len(), 1);
        assert!(kept.first().is_some_and(|f| f.message.contains("openssl")));
        assert_eq!(
            kept.first().and_then(|f| f.vex_status.as_deref()),
            Some("affected")
        );
    }

    #[test]
    fn baseline_entries_do_not_suppress_under_investigation_and_annotate_status() {
        let fp_inv = compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "openssl");
        let fp_triage = compute_fingerprint("UIRAPIA-PY-001", "app.py", "1");
        let fp_fixed = compute_fingerprint("UIRAPIA-PY-001", "app.py", "2");
        let fp_resolved = compute_fingerprint("UIRAPIA-PY-001", "app.py", "3");

        let baseline = Baseline::new(
            vec![
                BaselineEntry::new(
                    fp_inv.clone(),
                    "UIRAPIA-SCA-001".to_string(),
                    "under_investigation".to_string(),
                    "Investigating ASN.1 parser call graph".to_string(),
                ),
                BaselineEntry::new(
                    fp_triage.clone(),
                    "UIRAPIA-PY-001".to_string(),
                    "in_triage".to_string(),
                    "Queued for triage".to_string(),
                ),
                BaselineEntry::new(
                    fp_fixed.clone(),
                    "UIRAPIA-PY-001".to_string(),
                    "fixed".to_string(),
                    "Patched".to_string(),
                ),
                BaselineEntry::new(
                    fp_resolved.clone(),
                    "UIRAPIA-PY-001".to_string(),
                    "resolved".to_string(),
                    "Resolved upstream".to_string(),
                ),
            ],
            vec![OpenVexRule::new(
                "CVE-2023-2650".to_string(),
                Some("cargo".to_string()),
                None,
                Some("openssl".to_string()),
                Some("0.10.50".to_string()),
                "not_affected".to_string(),
                "Stale product rule".to_string(),
            )],
        );

        let findings = vec![
            make_test_finding(
                "UIRAPIA-SCA-001",
                "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ...)",
                "Cargo.lock",
                fp_inv,
                Some("pkg:cargo/openssl@0.10.50"),
            ),
            make_test_finding("UIRAPIA-PY-001", "shell=True", "app.py", fp_triage, None),
            make_test_finding("UIRAPIA-PY-001", "shell=True", "app.py", fp_fixed, None),
            make_test_finding("UIRAPIA-PY-001", "shell=True", "app.py", fp_resolved, None),
        ];
        let (kept, suppressed) = baseline.filter_findings(findings);
        assert_eq!(suppressed, 2);
        assert_eq!(kept.len(), 2);
        assert!(
            kept.iter()
                .all(|f| f.vex_status.as_deref() == Some("under_investigation"))
        );
    }

    #[test]
    fn openvex_product_under_investigation_stays_active_and_annotated() {
        let openvex_raw = r#"{
          "@context": "https://openvex.dev/ns/v0.2.0",
          "statements": [
            {
              "vulnerability": { "name": "CVE-2023-2650" },
              "products": [{ "@id": "pkg:cargo/openssl@0.10.50" }],
              "status": "under_investigation",
              "status_notes": "Analyzing exploit path"
            }
          ]
        }"#;
        let Ok(bl) = Baseline::from_json_str(openvex_raw) else {
            return;
        };
        let fp = compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "openssl");
        let f = make_test_finding(
            "UIRAPIA-SCA-001",
            "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ...)",
            "Cargo.lock",
            fp,
            Some("pkg:cargo/openssl@0.10.50"),
        );
        let (kept, suppressed) = bl.filter_findings(vec![f]);
        assert_eq!(suppressed, 0);
        assert_eq!(kept.len(), 1);
        assert_eq!(
            kept.first().and_then(|item| item.vex_status.as_deref()),
            Some("under_investigation")
        );
    }

    #[test]
    fn baseline_audit_matches_v2_v1_and_openvex_statements_and_reports_orphans() {
        let fp_v2 = compute_fingerprint_v2("UIRAPIA-PY-001", "app.py", "fn", "shell=True", 0);
        let fp_v1 = compute_fingerprint("UIRAPIA-PY-001", "app.py", "legacy");
        let fp_orphan = "c".repeat(64);
        let mut live_sast = make_test_finding(
            "UIRAPIA-PY-001",
            "shell=True",
            "app.py",
            fp_v2.clone(),
            None,
        );
        live_sast.legacy_fingerprint = Some(fp_v1.clone());

        let live_sca = make_test_finding(
            "UIRAPIA-SCA-001",
            "Vulnerable dependency `lodash@4.17.20` (CVE-2021-23337: proto)",
            "package-lock.json",
            "d".repeat(64),
            Some("pkg:npm/lodash@4.17.20"),
        );

        let openvex_raw = format!(
            r#"{{
              "@context": "https://openvex.dev/ns/v0.2.0",
              "statements": [
                {{
                  "vulnerability": {{ "name": "UIRAPIA-PY-001" }},
                  "status": "not_affected",
                  "status_notes": "Legacy match (uirapia fingerprint: {fp_v1})"
                }},
                {{
                  "vulnerability": {{ "name": "CVE-2021-23337" }},
                  "products": [
                    {{ "@id": "pkg:npm/lodash@4.17.20" }},
                    {{ "@id": "pkg:npm/other@1.0.0" }}
                  ],
                  "status": "not_affected",
                  "justification": "vulnerable_code_not_in_execute_path"
                }},
                {{
                  "vulnerability": {{ "name": "CVE-2099-0001" }},
                  "products": [{{ "@id": "pkg:npm/gone@1.0.0" }}],
                  "status": "fixed"
                }},
                {{
                  "vulnerability": {{ "name": "UIRAPIA-JS-001" }},
                  "status": "fixed",
                  "status_notes": "Stale fp (uirapia fingerprint: {fp_orphan})"
                }},
                {{
                  "vulnerability": {{ "name": "CVE-2099-0002" }},
                  "products": [{{ "@id": "https://example.org/non-purl-product" }}],
                  "status": "not_affected"
                }}
              ]
            }}"#
        );
        let Ok(bl) = Baseline::from_json_str(&openvex_raw) else {
            return;
        };
        let findings = vec![live_sast, live_sca];
        let audit = bl.audit_against_findings(&findings);
        assert_eq!(audit.matched_entry_indices, vec![0]);
        assert_eq!(audit.orphaned_entry_indices, vec![1]);
        assert_eq!(audit.matched_rule_indices, vec![0]);
        assert_eq!(audit.orphaned_rule_indices, vec![1, 2]);
        assert!(audit.is_statement_matched(0));
        assert!(audit.is_statement_matched(1));
        assert!(!audit.is_statement_matched(2));
        assert!(!audit.is_statement_matched(3));
        assert!(!audit.is_statement_matched(4));

        // Also cover native entries without statement_ordinal.
        let mut native = Baseline::default();
        native.upsert_entry(BaselineEntry::new(
            fp_v2,
            "UIRAPIA-PY-001".to_string(),
            "not_affected".to_string(),
            "still live".to_string(),
        ));
        native.upsert_entry(BaselineEntry::new(
            fp_orphan,
            "UIRAPIA-JS-001".to_string(),
            "fixed".to_string(),
            "gone".to_string(),
        ));
        let native_audit = native.audit_against_findings(&findings);
        assert_eq!(native_audit.matched_entry_indices, vec![0]);
        assert_eq!(native_audit.orphaned_entry_indices, vec![1]);
    }

    #[test]
    fn openvex_purl_matching_isolates_ecosystems_namespaces_and_malformed_purls() {
        let openvex_raw = r#"{
          "@context": "https://openvex.dev/ns/v0.2.0",
          "statements": [
            { "vulnerability": { "name": "CVE-2023-2650" }, "products": [{ "@id": "pkg:cargo/openssl@0.10.50" }], "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path" },
            { "vulnerability": { "name": "CVE-2024-1111" }, "products": [{ "@id": "pkg:golang/org-a/pkg@v1.0.0" }], "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path" },
            { "vulnerability": { "name": "CVE-2024-2222" }, "products": [{ "@id": "pkg:npm/%40scope/pkg" }], "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path" },
            { "vulnerability": { "name": "CVE-2024-3333" }, "products": [{ "@id": "pkg:cargo/" }, { "@id": "pkg:" }], "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path" }
          ]
        }"#;
        let Ok(bl) = Baseline::from_json_str(openvex_raw) else {
            return;
        };

        let cases = [
            (
                "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ...)",
                Some("pkg:cargo/openssl@0.10.50"),
            ),
            (
                "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ...)",
                Some("pkg:deb/debian/openssl@0.10.50"),
            ),
            (
                "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ...)",
                Some("pkg:apk/alpine/openssl@0.10.50"),
            ),
            (
                "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ...)",
                None,
            ),
            (
                "Vulnerable dependency `org-a/pkg@v1.0.0` (CVE-2024-1111: ...)",
                Some("pkg:golang/org-a/pkg@v1.0.0"),
            ),
            (
                "Vulnerable dependency `org-b/pkg@v1.0.0` (CVE-2024-1111: ...)",
                Some("pkg:golang/org-b/pkg@v1.0.0"),
            ),
            (
                "Vulnerable dependency `@scope/pkg@1.0.0` (CVE-2024-2222: ...)",
                Some("pkg:npm/@scope/pkg@1.0.0"),
            ),
            (
                "Vulnerable dependency `pkg@1.0.0` (CVE-2024-2222: ...)",
                Some("pkg:npm/pkg@1.0.0"),
            ),
            (
                "Vulnerable dependency `@other/pkg@1.0.0` (CVE-2024-2222: ...)",
                Some("pkg:npm/%40other/pkg@1.0.0"),
            ),
            (
                "Vulnerable dependency `serde@1.0.0` (CVE-2024-3333: ...)",
                Some("pkg:cargo/serde@1.0.0"),
            ),
        ];
        let findings: Vec<Finding> = cases
            .into_iter()
            .map(|(msg, purl)| {
                let fp = compute_fingerprint("UIRAPIA-SCA-001", msg, purl.unwrap_or("none"));
                make_test_finding("UIRAPIA-SCA-001", msg, "lock", fp, purl)
            })
            .collect();

        let (kept, suppressed) = bl.filter_findings(findings);
        assert_eq!(suppressed, 3);
        let kept_purls: Vec<Option<&str>> = kept.iter().map(|f| f.purl.as_deref()).collect();
        assert_eq!(
            kept_purls,
            vec![
                Some("pkg:deb/debian/openssl@0.10.50"),
                Some("pkg:apk/alpine/openssl@0.10.50"),
                None,
                Some("pkg:golang/org-b/pkg@v1.0.0"),
                Some("pkg:npm/pkg@1.0.0"),
                Some("pkg:npm/%40other/pkg@1.0.0"),
                Some("pkg:cargo/serde@1.0.0"),
            ]
        );
    }

    #[test]
    fn baseline_upsert_deduplicates_entries() {
        let mut bl = Baseline::default();
        let first = bl.upsert_entry(BaselineEntry::new(
            "a".repeat(64),
            "UIRAPIA-PY-001".to_string(),
            "under_investigation".to_string(),
            "Initial triage queued".to_string(),
        ));
        assert_eq!(first, "inserted");
        let second = bl.upsert_entry(BaselineEntry::new(
            "a".repeat(64),
            "UIRAPIA-PY-001".to_string(),
            "not_affected".to_string(),
            "Confirmed unreachable via unit test".to_string(),
        ));
        assert_eq!(second, "updated");
        assert_eq!(bl.entries.len(), 1);
        assert_eq!(
            bl.entries.first().map(|e| e.status.as_str()),
            Some("not_affected")
        );
    }

    #[test]
    fn baseline_v2_primary_and_v1_legacy_fallback_work_across_json_and_openvex() {
        let v2_suppressed =
            compute_fingerprint_v2("UIRAPIA-PY-003", "app.py", "fn_a", "eval(x)", 0);
        let v1_suppressed = compute_fingerprint("UIRAPIA-PY-003", "app.py", "5:eval(x)");
        let v2_prec = compute_fingerprint_v2("UIRAPIA-PY-003", "app.py", "fn_b", "eval(y)", 0);
        let v1_prec = compute_fingerprint("UIRAPIA-PY-003", "app.py", "12:eval(y)");

        let json_bl = Baseline::new(
            vec![
                BaselineEntry::new(
                    v1_suppressed.clone(),
                    "UIRAPIA-PY-003".to_string(),
                    "not_affected".to_string(),
                    "Legacy v1 entry".to_string(),
                ),
                BaselineEntry::new(
                    v1_prec.clone(),
                    "UIRAPIA-PY-003".to_string(),
                    "not_affected".to_string(),
                    "Stale v1 suppression".to_string(),
                ),
                BaselineEntry::new(
                    v2_prec.clone(),
                    "UIRAPIA-PY-003".to_string(),
                    "under_investigation".to_string(),
                    "Re-opened under v2".to_string(),
                ),
            ],
            Vec::new(),
        );

        let mut f_legacy_hit =
            make_test_finding("UIRAPIA-PY-003", "a", "app.py", v2_suppressed.clone(), None);
        f_legacy_hit.legacy_fingerprint = Some(v1_suppressed.clone());

        let mut f_precedence = make_test_finding("UIRAPIA-PY-003", "b", "app.py", v2_prec, None);
        f_precedence.legacy_fingerprint = Some(v1_prec);

        let (kept, suppressed) = json_bl.filter_findings(vec![f_legacy_hit.clone(), f_precedence]);
        assert_eq!(suppressed, 1);
        assert_eq!(kept.len(), 1);
        assert_eq!(
            kept.first().and_then(|f| f.vex_status.as_deref()),
            Some("under_investigation")
        );

        let vex_doc = serde_json::json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [{
                "vulnerability": { "name": "UIRAPIA-PY-003" },
                "status": "fixed",
                "status_notes": format!("Legacy remediation (uirapia fingerprint: {v1_suppressed})")
            }]
        });
        let vex_bl = Baseline::from_json_str(&vex_doc.to_string());
        assert!(vex_bl.is_ok());
        if let Ok(bl) = vex_bl {
            let (vex_kept, vex_suppressed) = bl.filter_findings(vec![f_legacy_hit]);
            assert_eq!(vex_suppressed, 1);
            assert_eq!(vex_kept.len(), 0);
        }
    }

    #[test]
    fn baseline_load_rejects_symlinks_non_regular_files_and_oversized_inputs() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = tmp.path();
        assert!(Baseline::load(root).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real_bl = root.join("real.json");
            assert!(fs::write(&real_bl, r#"{"entries":[]}"#).is_ok());
            let link = root.join("link.json");
            assert!(symlink(&real_bl, &link).is_ok());
            let res = Baseline::load(&link);
            assert!(matches!(res, Err(CoreError::SymlinkRejected(_))));
            assert!(
                res.err()
                    .is_some_and(|e| e.to_string().contains("refusing symlinked baseline file"))
            );
        }
    }

    #[test]
    fn baseline_deserialization_rejects_unknown_fields_on_root_and_entries() {
        let valid = r#"{
          "entries": [
            {
              "fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "rule_id": "UIRAPIA-PY-001",
              "status": "not_affected",
              "justification": "Validated sanitizer blocks shell input"
            }
          ]
        }"#;
        let ok = Baseline::from_json_str(valid);
        assert!(ok.is_ok());
        if let Ok(bl) = ok {
            assert_eq!(bl.entries.len(), 1);
        }

        let extra_root = r#"{"entries":[],"extra":1}"#;
        assert!(Baseline::from_json_str(extra_root).is_err());

        let package_json = r#"{"name":"app","version":"1.0.0"}"#;
        assert!(Baseline::from_json_str(package_json).is_err());

        let skipped_root = r#"{"entries":[],"vex_rules":[]}"#;
        assert!(Baseline::from_json_str(skipped_root).is_err());

        let extra_entry = r#"{
          "entries": [
            {
              "fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "rule_id": "UIRAPIA-PY-001",
              "status": "not_affected",
              "justification": "Validated sanitizer blocks shell input",
              "unexpected": true
            }
          ]
        }"#;
        assert!(Baseline::from_json_str(extra_entry).is_err());

        let skipped_entry = r#"{
          "entries": [
            {
              "fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "rule_id": "UIRAPIA-PY-001",
              "status": "not_affected",
              "justification": "Validated sanitizer blocks shell input",
              "statement_ordinal": 0
            }
          ]
        }"#;
        assert!(Baseline::from_json_str(skipped_entry).is_err());
    }

    #[test]
    fn openvex_non_purl_products_fail_closed_uppercase_purls_and_last_wins() {
        let doc = serde_json::json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [
                {
                    "vulnerability": { "name": "CVE-2023-2650" },
                    "products": [{
                        "@id": "https://example.com/other-app",
                        "identifiers": { "cpe23": "cpe:2.3:a:other:app:1.0:*:*:*:*:*:*:*" }
                    }],
                    "status": "not_affected",
                    "justification": "vulnerable_code_not_present"
                },
                {
                    "vulnerability": { "name": "CVE-2024-5555" },
                    "products": [{ "@id": "  PKG:cargo/serde@1.0.0  " }],
                    "status": "false_positive",
                    "impact_statement": "False alarm"
                },
                {
                    "vulnerability": { "name": "CVE-2024-6666" },
                    "products": [{ "@id": "pkg:npm/lodash@4.17.20" }],
                    "status": "not_affected",
                    "justification": "vulnerable_code_not_in_execute_path"
                },
                {
                    "vulnerability": { "name": "CVE-2024-6666" },
                    "products": [{ "@id": "pkg:npm/lodash@4.17.20" }],
                    "status": "affected",
                    "action_statement": "Re-opened after template sink discovered"
                },
                {
                    "vulnerability": { "name": "CVE-2024-7777" },
                    "products": [{ "@id": "pkg:cargo/ring@0.17.0" }],
                    "status": "resolved_with_pedigree",
                    "status_notes": "Patched fork"
                }
            ]
        });
        let Ok(bl) = Baseline::from_json_str(&doc.to_string()) else {
            return;
        };

        let findings = vec![
            make_test_finding(
                "UIRAPIA-SCA-001",
                "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ...)",
                "Cargo.lock",
                compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "openssl"),
                Some("pkg:cargo/openssl@0.10.50"),
            ),
            make_test_finding(
                "UIRAPIA-SCA-001",
                "Vulnerable dependency `serde@1.0.0` (CVE-2024-5555: ...)",
                "Cargo.lock",
                compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "serde"),
                Some("pkg:cargo/serde@1.0.0"),
            ),
            make_test_finding(
                "UIRAPIA-SCA-001",
                "Vulnerable dependency `lodash@4.17.20` (CVE-2024-6666: ...)",
                "package-lock.json",
                compute_fingerprint("UIRAPIA-SCA-001", "package-lock.json", "lodash"),
                Some("pkg:npm/lodash@4.17.20"),
            ),
            make_test_finding(
                "UIRAPIA-SCA-001",
                "Vulnerable dependency `ring@0.17.0` (CVE-2024-7777: ...)",
                "Cargo.lock",
                compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "ring"),
                Some("pkg:cargo/ring@0.17.0"),
            ),
        ];

        let (kept, suppressed) = bl.filter_findings(findings);
        assert_eq!(suppressed, 2);
        assert_eq!(kept.len(), 2);
        assert_eq!(
            kept.first().and_then(|f| f.purl.as_deref()),
            Some("pkg:cargo/openssl@0.10.50")
        );
        assert_eq!(
            kept.get(1).and_then(|f| f.purl.as_deref()),
            Some("pkg:npm/lodash@4.17.20")
        );
        assert_eq!(
            kept.get(1).and_then(|f| f.vex_status.as_deref()),
            Some("affected")
        );
    }

    #[test]
    fn exact_vuln_id_prevents_cve_prefix_suppression() {
        let doc = serde_json::json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [
                {
                    "vulnerability": { "name": "CVE-2024-1234" },
                    "products": [{ "@id": "pkg:npm/lodash@4.17.20" }],
                    "status": "not_affected",
                    "justification": "vulnerable_code_not_in_execute_path"
                },
                {
                    "vulnerability": { "name": "CVE-2024" },
                    "status": "not_affected",
                    "justification": "component_not_present"
                }
            ]
        });
        let Ok(bl) = Baseline::from_json_str(&doc.to_string()) else {
            return;
        };
        let findings = vec![
            make_test_finding(
                "UIRAPIA-SCA-001",
                "Vulnerable dependency `lodash@4.17.20` (CVE-2024-12345, KEV: prefix bypass)",
                "package-lock.json",
                compute_fingerprint("UIRAPIA-SCA-001", "package-lock.json", "lodash-12345"),
                Some("pkg:npm/lodash@4.17.20"),
            ),
            make_test_finding(
                "UIRAPIA-SCA-001",
                "Vulnerable dependency `lodash@4.17.20` (cve-2024-1234: exact case-insensitive)",
                "package-lock.json",
                compute_fingerprint("UIRAPIA-SCA-001", "package-lock.json", "lodash-1234"),
                Some("pkg:npm/lodash@4.17.20"),
            ),
        ];
        let (kept, suppressed) = bl.filter_findings(findings);
        assert_eq!(suppressed, 1);
        assert_eq!(kept.len(), 1);
        assert!(
            kept.first()
                .is_some_and(|f| f.message.contains("CVE-2024-12345"))
        );
    }

    #[test]
    fn vex_policy_authority_legacy_sbom_fp_and_structured_vuln_id_work() {
        let mut ast_layer = Baseline::default();
        ast_layer.upsert_entry(BaselineEntry::new(
            "1".repeat(64),
            "CVE-2025-1111".to_string(),
            "not_affected".to_string(),
            "code_not_reachable".to_string(),
        ));
        let mut external_layer = Baseline::default();
        external_layer.upsert_entry(BaselineEntry::new(
            "1".repeat(64),
            "CVE-2025-1111".to_string(),
            "under_investigation".to_string(),
            "external vex".to_string(),
        ));
        let mut vendor_layer = Baseline::default();
        vendor_layer.upsert_entry(BaselineEntry::new(
            "1".repeat(64),
            "CVE-2025-1111".to_string(),
            "fixed".to_string(),
            "vendor csaf".to_string(),
        ));
        let mut local_layer = Baseline::default();
        local_layer.upsert_entry(BaselineEntry::new(
            "1".repeat(64),
            "CVE-2025-1111".to_string(),
            "affected".to_string(),
            "local override".to_string(),
        ));

        let mut policy = VexPolicy::empty();
        policy.add_layer(VexAuthority::Local, local_layer);
        policy.add_layer(VexAuthority::AstUnreachable, ast_layer);
        policy.add_layer(VexAuthority::ExternalOpenVex, external_layer);
        policy.add_layer(VexAuthority::VendorCsaf, vendor_layer);

        let mut f = make_test_finding(
            "UIRAPIA-SCA-001",
            "arbitrary prose without CVE parenthesis",
            "Cargo.lock",
            "1".repeat(64),
            Some("pkg:cargo/demo@1.0.0"),
        );
        f.vuln_id = Some("GHSA-aaaa-bbbb-cccc".to_string());
        f.aliases = vec!["CVE-2025-1111".to_string()];

        let decision = policy.resolver().resolve_finding(&f);
        assert_eq!(
            decision.as_ref().map(|d| d.status),
            Some(VexStatus::Affected)
        );
        assert_eq!(
            decision.as_ref().map(|d| d.authority),
            Some(VexAuthority::Local)
        );
        assert!(VexAuthority::Local > VexAuthority::VendorCsaf);
        assert!(VexAuthority::VendorCsaf > VexAuthority::ExternalOpenVex);
        assert!(VexAuthority::ExternalOpenVex > VexAuthority::AstUnreachable);
    }

    #[test]
    fn alias_matching_and_legacy_sbom_fingerprint_resolution_work() {
        let mut f = make_test_finding(
            "UIRAPIA-SCA-001",
            "arbitrary prose without CVE parenthesis",
            "Cargo.lock",
            "1".repeat(64),
            Some("pkg:cargo/demo@1.0.0"),
        );
        f.vuln_id = Some("GHSA-aaaa-bbbb-cccc".to_string());
        f.aliases = vec!["CVE-2025-1111".to_string()];

        let mut alias_bl = Baseline::default();
        alias_bl.vex_rules.push(OpenVexRule::new(
            "CVE-2025-1111".to_string(),
            Some("cargo".to_string()),
            None,
            Some("demo".to_string()),
            Some("1.0.0".to_string()),
            "not_affected".to_string(),
            "vulnerable_code_not_in_execute_path".to_string(),
        ));
        let alias_dec = alias_bl.resolve_finding(&f);
        assert_eq!(
            alias_dec.as_ref().map(|d| d.status),
            Some(VexStatus::NotAffected)
        );

        let mut legacy_bl = Baseline::default();
        legacy_bl.upsert_entry(BaselineEntry::new(
            "2".repeat(64),
            "CVE-2025-2222".to_string(),
            "false_positive".to_string(),
            "inline_mitigations_already_exist".to_string(),
        ));
        let mut sbom_vuln = SbomVulnerability::new(
            "CVE-2025-2222".to_string(),
            "pkg:cargo/demo@1.0.0".to_string(),
            "demo".to_string(),
            "1.0.0".to_string(),
            "1.0.1".to_string(),
            "cargo".to_string(),
            "Cargo.lock".to_string(),
            Severity::High,
            "summary".to_string(),
            true,
            0.2,
            false,
            "3".repeat(64),
        );
        sbom_vuln.legacy_fingerprint = Some("2".repeat(64));
        let resolved_vuln = legacy_bl.resolve_sbom_vulnerability(&sbom_vuln);
        assert_eq!(
            resolved_vuln.as_ref().map(|d| d.status),
            Some(VexStatus::FalsePositive)
        );
        assert_eq!(
            resolved_vuln
                .as_ref()
                .and_then(|d| d.justification)
                .map(VexJustification::as_cyclonedx_str),
            Some("protected_by_mitigating_control")
        );
        assert_eq!(
            resolved_vuln
                .as_ref()
                .and_then(|d| d.justification)
                .and_then(VexJustification::as_openvex_str),
            Some("inline_mitigations_already_exist")
        );
    }

    #[test]
    fn openvex_subcomponents_identifiers_purl_matches_sca_finding() {
        let doc = serde_json::json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [{
                "vulnerability": { "name": "CVE-2023-2650" },
                "products": [{
                    "@id": "urn:product:app",
                    "subcomponents": [{
                        "@id": "urn:sub:dep",
                        "identifiers": { "purl": "pkg:cargo/openssl@0.10.50" }
                    }]
                }],
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path"
            }]
        });
        let bl = Baseline::from_json_str(&doc.to_string()).unwrap_or_default();

        let matching = make_test_finding(
            "UIRAPIA-SCA-001",
            "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ASN.1 DoS)",
            "Cargo.lock",
            "a".repeat(64),
            Some("pkg:cargo/openssl@0.10.50"),
        );
        let wrong_ver = make_test_finding(
            "UIRAPIA-SCA-001",
            "Vulnerable dependency `openssl@0.10.51` (CVE-2023-2650: ASN.1 DoS)",
            "Cargo.lock",
            "b".repeat(64),
            Some("pkg:cargo/openssl@0.10.51"),
        );
        let wrong_eco = make_test_finding(
            "UIRAPIA-SCA-001",
            "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ASN.1 DoS)",
            "var/lib/dpkg/status",
            "c".repeat(64),
            Some("pkg:deb/debian/openssl@0.10.50"),
        );

        let (kept, suppressed) = bl.filter_findings(vec![matching, wrong_ver, wrong_eco]);
        assert_eq!(suppressed, 1);
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn extract_uirapia_fingerprint_scans_right_to_left_case_insensitively() {
        let lower_fp = "0123456789abcdef".repeat(4);
        let upper_fp = lower_fp.to_ascii_uppercase();
        assert_eq!(
            extract_uirapia_fingerprint(&format!(
                "note (uirapia fingerprint: deadbeef... (uirapia fingerprint: {lower_fp})"
            )),
            Some(lower_fp.clone())
        );
        assert_eq!(
            extract_uirapia_fingerprint(&format!("Note (UIRAPIA   FINGERPRINT:   {upper_fp})")),
            Some(lower_fp.clone())
        );
        assert_eq!(
            extract_uirapia_fingerprint(&format!(
                "Note (uirapia fingerprint: {lower_fp}) mentioning uirapia fingerprint: not_hex"
            )),
            Some(lower_fp.clone())
        );
        let short_63 = &lower_fp[..63];
        let long_65 = format!("{lower_fp}a");
        assert_eq!(
            extract_uirapia_fingerprint(&format!("(uirapia fingerprint: {short_63})")),
            None
        );
        assert_eq!(
            extract_uirapia_fingerprint(&format!("(uirapia fingerprint: {long_65})")),
            None
        );
        assert_eq!(
            extract_uirapia_fingerprint(&format!("(notuirapia fingerprint: {lower_fp})")),
            None
        );
    }

    #[test]
    fn vex_authority_labels_and_external_vendor_predicates_match_adr_0016() {
        assert_eq!(VexAuthority::Local.provenance_label(), "local_openvex");
        assert_eq!(VexAuthority::InlineSource.as_str(), "inline_source");
        assert_eq!(VexAuthority::InlineSource.provenance_label(), "in_source");
        assert!(!VexAuthority::InlineSource.is_external_vendor());
        assert_eq!(VexAuthority::VendorCsaf.provenance_label(), "vendor_csaf");
        assert_eq!(
            VexAuthority::ExternalOpenVex.provenance_label(),
            "external_openvex"
        );
        assert_eq!(
            VexAuthority::AstUnreachable.provenance_label(),
            "ast_unreachable"
        );
        assert!(!VexAuthority::Local.is_external_vendor());
        assert!(!VexAuthority::AstUnreachable.is_external_vendor());
        assert!(VexAuthority::VendorCsaf.is_external_vendor());
        assert!(VexAuthority::ExternalOpenVex.is_external_vendor());
    }

    #[test]
    fn vex_policy_provenance_without_vendor_vex_and_cpe_distro_isolation() {
        let mut vendor_bl = Baseline::default();
        for (cve, vendor) in [("CVE-2025-3333", "debian"), ("CVE-2025-4444", "other")] {
            vendor_bl.vex_rules.push(OpenVexRule::from_cpe(
                cve.to_string(),
                vendor.to_string(),
                "openssl".to_string(),
                "3.0.13-1".to_string(),
                "not_affected".to_string(),
                "vulnerable_code_not_present".to_string(),
            ));
        }
        let mut local_bl = Baseline::default();
        local_bl.upsert_entry(BaselineEntry::new(
            "b".repeat(64),
            "CVE-2025-5555".to_string(),
            "fixed".to_string(),
            "patched locally".to_string(),
        ));

        let mut policy = VexPolicy::empty();
        assert!(policy.is_empty());
        policy.add_layer(VexAuthority::VendorCsaf, vendor_bl);
        policy.add_layer(VexAuthority::ExternalOpenVex, Baseline::default());
        policy.add_layer(VexAuthority::Local, local_bl);
        assert!(!policy.is_empty());
        assert_eq!(policy.layer_count(), 3);
        assert_eq!(policy.local_entries().len(), 1);

        let mk = |cve: &str, path: &str, fp: &str, purl: Option<&str>| {
            make_test_finding(
                "UIRAPIA-SCA-001",
                &format!("Vulnerable dependency `openssl@3.0.13-1` ({cve}: test)"),
                path,
                fp.repeat(64),
                purl,
            )
        };
        let deb_hit = mk(
            "CVE-2025-3333",
            "var/lib/dpkg/status",
            "a",
            Some("pkg:deb/debian/openssl@3.0.13-1"),
        );
        let cargo_miss = mk(
            "CVE-2025-3333",
            "Cargo.lock",
            "c",
            Some("pkg:cargo/openssl@3.0.13-1"),
        );
        let unknown_vendor_miss = mk(
            "CVE-2025-4444",
            "var/lib/dpkg/status",
            "d",
            Some("pkg:deb/debian/openssl@3.0.13-1"),
        );
        let no_purl_miss = mk("CVE-2025-3333", "var/lib/dpkg/status", "e", None);
        let mut unreach = mk(
            "CVE-2021-23337",
            "package-lock.json",
            "f",
            Some("pkg:npm/lodash@4.17.20"),
        );
        unreach.reachable = Some(false);
        let local_hit = mk(
            "CVE-2025-5555",
            "Cargo.lock",
            "b",
            Some("pkg:cargo/serde@1.0.0"),
        );

        let (active, suppressed) = policy.filter_findings_detailed(vec![
            deb_hit.clone(),
            cargo_miss,
            unknown_vendor_miss,
            no_purl_miss,
            unreach,
            local_hit.clone(),
        ]);
        assert_eq!(suppressed.len(), 2);
        assert_eq!(active.len(), 4);
        assert_eq!(
            suppressed
                .first()
                .and_then(|s| s.finding.vex_provenance.as_deref()),
            Some("vendor_csaf")
        );
        assert_eq!(
            suppressed
                .get(1)
                .and_then(|s| s.finding.vex_provenance.as_deref()),
            Some("local_openvex")
        );
        assert!(active.iter().any(|f| {
            f.fingerprint == "f".repeat(64)
                && f.vex_provenance.as_deref() == Some("ast_unreachable")
        }));

        let strict = policy.without_vendor_vex();
        assert_eq!(strict.layer_count(), 1);
        let (strict_active, strict_suppressed) =
            strict.filter_findings_detailed(vec![deb_hit, local_hit]);
        assert_eq!(strict_active.len(), 1);
        assert_eq!(strict_suppressed.len(), 1);
    }

    #[test]
    fn cpe_vendor_matches_all_supported_distros_and_unreach_preset_and_untyped_rule() {
        let cases = [
            ("debian", "pkg:deb/debian/openssl@1.0.0", true),
            ("debian", "pkg:deb/ubuntu/openssl@1.0.0", false),
            ("debian", "pkg:deb/other/openssl@1.0.0", false),
            ("debian", "pkg:deb/openssl@1.0.0", false),
            ("debian", "pkg:npm/debian/openssl@1.0.0", false),
            ("debian", "pkg:generic/debian/openssl@1.0.0", false),
            ("debian", "pkg:apk/alpine/openssl@1.0.0", false),
            ("ubuntu", "pkg:deb/ubuntu/openssl@1.0.0", true),
            ("canonical", "pkg:deb/ubuntu/openssl@1.0.0", true),
            ("ubuntu", "pkg:deb/debian/openssl@1.0.0", false),
            ("ubuntu", "pkg:npm/ubuntu/openssl@1.0.0", false),
            ("ubuntu", "pkg:deb/openssl@1.0.0", false),
            ("alpine", "pkg:apk/alpine/openssl@1.0.0", true),
            ("alpine", "pkg:apk/wolfi/openssl@1.0.0", false),
            ("alpine", "pkg:apk/chainguard/openssl@1.0.0", false),
            ("alpine", "pkg:npm/alpine/openssl@1.0.0", false),
            ("alpine", "pkg:generic/alpine/openssl@1.0.0", false),
            ("alpine", "pkg:deb/debian/openssl@1.0.0", false),
            ("redhat", "pkg:rpm/redhat/openssl@1.0.0", true),
            ("redhat", "pkg:rpm/rhel/openssl@1.0.0", true),
            ("red_hat", "pkg:rpm/red_hat/openssl@1.0.0", true),
            ("redhat", "pkg:rpm/opensuse/openssl@1.0.0", false),
            ("redhat", "pkg:rpm/amzn/openssl@1.0.0", false),
            ("redhat", "pkg:rpm/fedora/openssl@1.0.0", false),
            ("redhat", "pkg:maven/redhat/openssl@1.0.0", false),
            ("red_hat", "pkg:generic/redhat/openssl@1.0.0", false),
            ("redhat", "pkg:deb/debian/openssl@1.0.0", false),
            ("suse", "pkg:rpm/suse/openssl@1.0.0", true),
            ("opensuse", "pkg:rpm/opensuse/openssl@1.0.0", true),
            ("opensuse", "pkg:rpm/opensuse-leap/openssl@1.0.0", true),
            (
                "opensuse",
                "pkg:rpm/opensuse-tumbleweed/openssl@1.0.0",
                true,
            ),
            ("suse", "pkg:rpm/sles/openssl@1.0.0", true),
            ("suse", "pkg:rpm/sled/openssl@1.0.0", true),
            ("suse", "pkg:rpm/redhat/openssl@1.0.0", false),
            ("suse", "pkg:rpm/misuse/openssl@1.0.0", false),
            ("suse", "pkg:npm/suse/openssl@1.0.0", false),
            ("opensuse", "pkg:generic/opensuse-leap/openssl@1.0.0", false),
            ("suse", "pkg:deb/debian/openssl@1.0.0", false),
            ("fedora", "pkg:rpm/fedora/openssl@1.0.0", false),
        ];
        for (vendor, purl, expected) in cases {
            let rule = OpenVexRule::from_cpe(
                "CVE-2025-1".to_string(),
                vendor.to_string(),
                "openssl".to_string(),
                "1.0.0".to_string(),
                "not_affected".to_string(),
                String::new(),
            );
            assert_eq!(rule.matches_purl(purl), expected, "{vendor} vs {purl}");
        }
        // Version exact match vs v-prefix stripped match vs mismatch.
        let v_rule = OpenVexRule::from_cpe(
            "CVE-2025-1".to_string(),
            "debian".to_string(),
            "openssl".to_string(),
            "v1.0.0".to_string(),
            "not_affected".to_string(),
            String::new(),
        );
        assert!(v_rule.matches_purl("pkg:deb/debian/openssl@1.0.0"));
        assert!(v_rule.matches_purl("pkg:deb/debian/openssl@v1.0.0"));
        assert!(!v_rule.matches_purl("pkg:deb/debian/openssl@2.0.0"));

        // Preset provenance on unreachable finding is preserved (kills `&& -> ||`).
        let mut preset = make_test_finding(
            "UIRAPIA-SCA-001",
            "Vulnerable dependency `openssl@1.0.0` (CVE-2025-2: x)",
            "Cargo.lock",
            "9".repeat(64),
            Some("pkg:cargo/openssl@1.0.0"),
        );
        preset.reachable = Some(false);
        preset.vex_provenance = Some("preset".to_string());
        let (active, suppressed) = VexPolicy::empty().filter_findings_detailed(vec![preset]);
        assert_eq!(suppressed.len(), 0);
        assert_eq!(
            active.first().and_then(|f| f.vex_provenance.as_deref()),
            Some("preset")
        );
    }

    #[test]
    fn sca_finding_matches_vex_rule_fails_closed_for_typed_ns_or_cpe_without_purl() {
        let untyped = OpenVexRule::new(
            "CVE-2025-3".to_string(),
            None,
            None,
            Some("openssl".to_string()),
            Some("1.0.0".to_string()),
            "not_affected".to_string(),
            String::new(),
        );
        let no_purl = make_test_finding(
            "UIRAPIA-SCA-001",
            "Vulnerable dependency `openssl@1.0.0` (CVE-2025-3: x)",
            "Cargo.lock",
            "8".repeat(64),
            None,
        );
        let mut no_purl_sca = no_purl;
        no_purl_sca.engine = EngineKind::Sca;
        assert!(sca_finding_matches_vex_rule(&no_purl_sca, &untyped));

        // Typed, namespaced, and CPE-scoped rules must each fail closed when `finding.purl` is None.
        let typed_only = OpenVexRule::new(
            "CVE-2025-3".to_string(),
            Some("cargo".to_string()),
            None,
            Some("openssl".to_string()),
            Some("1.0.0".to_string()),
            "not_affected".to_string(),
            String::new(),
        );
        let ns_only = OpenVexRule::new(
            "CVE-2025-3".to_string(),
            None,
            Some("debian".to_string()),
            Some("openssl".to_string()),
            Some("1.0.0".to_string()),
            "not_affected".to_string(),
            String::new(),
        );
        let cpe_only = OpenVexRule::from_cpe(
            "CVE-2025-3".to_string(),
            "debian".to_string(),
            "openssl".to_string(),
            "1.0.0".to_string(),
            "not_affected".to_string(),
            String::new(),
        );
        assert!(!sca_finding_matches_vex_rule(&no_purl_sca, &typed_only));
        assert!(!sca_finding_matches_vex_rule(&no_purl_sca, &ns_only));
        assert!(!sca_finding_matches_vex_rule(&no_purl_sca, &cpe_only));
    }

    #[test]
    fn equal_authority_later_layer_overrides_higher_ordinal_in_earlier_layer() {
        let fp = "a".repeat(64);
        let purl = "pkg:deb/debian/openssl@3.0.13";
        let finding = make_test_finding(
            "UIRAPIA-SCA-001",
            "Vulnerable dependency `openssl@3.0.13` (CVE-2025-1111: x)",
            "image.tar",
            fp.clone(),
            Some(purl),
        );
        let vuln = SbomVulnerability::new(
            "CVE-2025-1111".to_string(),
            purl.to_string(),
            "openssl".to_string(),
            "3.0.13".to_string(),
            "3.0.14".to_string(),
            "deb".to_string(),
            "var/lib/dpkg/status".to_string(),
            Severity::High,
            "summary".to_string(),
            true,
            0.2,
            false,
            fp,
        );
        let mk_layer = |status: &str, ordinal: usize| {
            let mut rule = OpenVexRule::new(
                "CVE-2025-1111".to_string(),
                Some("deb".to_string()),
                Some("debian".to_string()),
                Some("openssl".to_string()),
                Some("3.0.13".to_string()),
                status.to_string(),
                status.to_string(),
            );
            rule.statement_ordinal = Some(ordinal);
            Baseline::new(Vec::new(), vec![rule])
        };

        // 1. VendorCsaf later layer (ordinal 0, affected) overrides earlier (ordinal 100, not_affected).
        let mut csaf_policy = VexPolicy::empty();
        csaf_policy.add_layer(VexAuthority::VendorCsaf, mk_layer("not_affected", 100));
        csaf_policy.add_layer(VexAuthority::VendorCsaf, mk_layer("affected", 0));
        let res = csaf_policy.resolver();
        assert_eq!(
            res.resolve_finding(&finding)
                .map(|d| (d.status, d.authority)),
            Some((VexStatus::Affected, VexAuthority::VendorCsaf))
        );
        assert_eq!(
            res.resolve_sbom_vulnerability(&vuln)
                .map(|d| (d.status, d.authority)),
            Some((VexStatus::Affected, VexAuthority::VendorCsaf))
        );
        let (active, suppressed) = csaf_policy.filter_findings_detailed(vec![finding.clone()]);
        assert_eq!((active.len(), suppressed.len()), (1, 0));

        // 2. ExternalOpenVex later layer (ordinal 0, under_investigation) overrides earlier (ordinal 50, not_affected).
        let mut ext_policy = VexPolicy::empty();
        ext_policy.add_layer(VexAuthority::ExternalOpenVex, mk_layer("not_affected", 50));
        ext_policy.add_layer(
            VexAuthority::ExternalOpenVex,
            mk_layer("under_investigation", 0),
        );
        let ext_res = ext_policy.resolver();
        assert_eq!(
            ext_res
                .resolve_finding(&finding)
                .map(|d| (d.status, d.authority)),
            Some((VexStatus::UnderInvestigation, VexAuthority::ExternalOpenVex))
        );
        assert_eq!(
            ext_res
                .resolve_sbom_vulnerability(&vuln)
                .map(|d| (d.status, d.authority)),
            Some((VexStatus::UnderInvestigation, VexAuthority::ExternalOpenVex))
        );

        // 3. Lower-authority later layer cannot override higher-authority earlier Local layer.
        let mut local_first = VexPolicy::empty();
        local_first.add_layer(VexAuthority::Local, mk_layer("affected", 0));
        local_first.add_layer(VexAuthority::VendorCsaf, mk_layer("not_affected", 100));
        assert_eq!(
            local_first
                .resolver()
                .resolve_finding(&finding)
                .map(|d| (d.status, d.authority)),
            Some((VexStatus::Affected, VexAuthority::Local))
        );

        // 4. Higher-authority later Local layer (ordinal 0) overrides earlier VendorCsaf (ordinal 100).
        let mut local_second = VexPolicy::empty();
        local_second.add_layer(VexAuthority::VendorCsaf, mk_layer("not_affected", 100));
        local_second.add_layer(VexAuthority::Local, mk_layer("affected", 0));
        assert_eq!(
            local_second
                .resolver()
                .resolve_finding(&finding)
                .map(|d| (d.status, d.authority)),
            Some((VexStatus::Affected, VexAuthority::Local))
        );
    }

    #[test]
    fn baseline_from_json_value_and_push_unique_purl_dedup_in_order() {
        let mut purls = Vec::new();
        let mut seen = std::collections::HashSet::new();
        push_unique_purl(&mut purls, &mut seen, "pkg:npm/a@1.0.0");
        push_unique_purl(&mut purls, &mut seen, "pkg:npm/b@1.0.0");
        push_unique_purl(&mut purls, &mut seen, "pkg:npm/a@1.0.0");
        push_unique_purl(&mut purls, &mut seen, "https://example.test/not-a-purl");
        assert_eq!(purls, vec!["pkg:npm/a@1.0.0", "pkg:npm/b@1.0.0"]);

        let openvex_val = serde_json::json!({
            "statements": [{
                "vulnerability": { "name": "CVE-2025-9999" },
                "products": [
                    { "@id": "pkg:npm/a@1.0.0" },
                    { "@id": "pkg:npm/b@1.0.0" },
                    { "@id": "pkg:npm/a@1.0.0" }
                ],
                "status": "not_affected"
            }]
        });
        let parsed = Baseline::from_json_value(openvex_val);
        assert!(parsed.is_ok_and(|bl| bl.vex_rules.len() == 2));

        let native_val = serde_json::json!({ "entries": [] });
        assert!(Baseline::from_json_value(native_val).is_ok_and(|bl| bl.entries.is_empty()));
    }

    #[test]
    fn resolve_sbom_vulnerability_matches_aliases_case_insensitively_with_purl_isolation() {
        let mut vuln = SbomVulnerability::new(
            "CVE-2026-8888".to_string(),
            "pkg:cargo/demo@1.0.0".to_string(),
            "demo".to_string(),
            "1.0.0".to_string(),
            "1.0.1".to_string(),
            "cargo".to_string(),
            "Cargo.lock".to_string(),
            Severity::High,
            "alias test".to_string(),
            true,
            0.2,
            false,
            "b".repeat(64),
        );
        vuln.aliases = vec!["GHSA-8888-aaaa-bbbb".to_string()];

        let mk_policy = |rule_id: &str, purl: &str| {
            let parsed = parse_purl(purl);
            let rule = OpenVexRule::new(
                rule_id.to_string(),
                parsed.as_ref().map(|p| p.purl_type.clone()),
                parsed.as_ref().and_then(|p| p.namespace.clone()),
                parsed.as_ref().map(|p| p.name.clone()),
                parsed.as_ref().and_then(|p| p.version.clone()),
                "not_affected".to_string(),
                "mitigated".to_string(),
            );
            let bl = Baseline::new(Vec::new(), vec![rule]);
            (
                bl.clone(),
                VexPolicy::from_baseline(bl, VexAuthority::ExternalOpenVex),
            )
        };

        // 1. Primary ID match without alias hit.
        let (bl_id, pol_id) = mk_policy("cve-2026-8888", "pkg:cargo/demo@1.0.0");
        assert_eq!(
            pol_id
                .resolver()
                .resolve_sbom_vulnerability(&vuln)
                .map(|d| d.status),
            Some(VexStatus::NotAffected)
        );
        assert_eq!(
            bl_id.resolve_sbom_vulnerability(&vuln).map(|d| d.status),
            Some(VexStatus::NotAffected)
        );

        // 2. Alias match (case-insensitive + trimmed rule_id) via both VexPolicy and Baseline.
        let (bl_alias, pol_alias) = mk_policy("  GHSA-8888-AAAA-BBBB  ", "pkg:cargo/demo@1.0.0");
        assert_eq!(
            pol_alias
                .resolver()
                .resolve_sbom_vulnerability(&vuln)
                .map(|d| d.status),
            Some(VexStatus::NotAffected)
        );
        assert_eq!(
            bl_alias.resolve_sbom_vulnerability(&vuln).map(|d| d.status),
            Some(VexStatus::NotAffected)
        );

        // 3. Non-matching ID + non-matching alias -> None.
        let (_, pol_miss) = mk_policy("GHSA-0000-0000-0000", "pkg:cargo/demo@1.0.0");
        assert!(
            pol_miss
                .resolver()
                .resolve_sbom_vulnerability(&vuln)
                .is_none()
        );

        // 4. Matching alias + non-matching PURL -> None (wrong version and wrong ecosystem).
        for wrong_purl in ["pkg:cargo/demo@2.0.0", "pkg:npm/demo@1.0.0"] {
            let (_, pol_wrong_purl) = mk_policy("GHSA-8888-aaaa-bbbb", wrong_purl);
            assert!(
                pol_wrong_purl
                    .resolver()
                    .resolve_sbom_vulnerability(&vuln)
                    .is_none()
            );
        }

        // 5. Empty/whitespace rule_id against empty vuln.id -> None.
        let mut empty_id_vuln = vuln;
        empty_id_vuln.id = String::new();
        empty_id_vuln.aliases.clear();
        let (_, pol_empty) = mk_policy("   ", "pkg:cargo/demo@1.0.0");
        assert!(
            pol_empty
                .resolver()
                .resolve_sbom_vulnerability(&empty_id_vuln)
                .is_none()
        );
    }

    #[test]
    fn empty_vex_policy_annotates_unreachable_findings_in_place() {
        let mut unreachable = Finding::new(
            "UIRAPIA-SCA-001".to_string(),
            EngineKind::Sca,
            Severity::High,
            Confidence::High,
            "unreachable dep".to_string(),
            PathBuf::from("Cargo.lock"),
            SourcePosition::one(),
            "a".repeat(64),
        );
        unreachable.reachable = Some(false);

        let mut preserved = Finding::new(
            "UIRAPIA-SCA-001".to_string(),
            EngineKind::Sca,
            Severity::High,
            Confidence::High,
            "already annotated".to_string(),
            PathBuf::from("Cargo.lock"),
            SourcePosition::one(),
            "b".repeat(64),
        );
        preserved.reachable = Some(false);
        preserved.vex_provenance = Some("local".to_string());

        let reachable = Finding::new(
            "UIRAPIA-SAST-001".to_string(),
            EngineKind::Sast,
            Severity::High,
            Confidence::High,
            "reachable finding".to_string(),
            PathBuf::from("src/lib.rs"),
            SourcePosition::one(),
            "c".repeat(64),
        );

        let (active, suppressed) =
            VexPolicy::empty().filter_findings_detailed(vec![unreachable, preserved, reachable]);
        assert_eq!(suppressed.len(), 0);
        assert_eq!(active.len(), 3);
        assert_eq!(
            active.first().and_then(|f| f.vex_provenance.as_deref()),
            Some("ast_unreachable")
        );
        assert_eq!(
            active.get(1).and_then(|f| f.vex_provenance.as_deref()),
            Some("local")
        );
        assert_eq!(
            active.get(2).and_then(|f| f.vex_provenance.as_deref()),
            None
        );
    }
}
