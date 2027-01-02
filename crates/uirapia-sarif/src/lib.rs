// SPDX-License-Identifier: Apache-2.0

//! OASIS SARIF 2.1.0, `CycloneDX` 1.6 `SBOM`, and `OpenVEX` v0.2.0 serialization, parsing,
//! and cross-tool deduplication (`uirapia merge`).

mod csaf;
mod cyclonedx;
mod openvex;
mod vex_loader;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uirapia_core::{
    AttackChain, Confidence, CweId, EngineKind, Finding, MAX_RELATED_LOCATIONS_PER_RESULT,
    RuleMetadata, Severity, SourcePosition, SuppressedFinding, compute_fingerprint,
    sanitize_snippet, sanitize_text_with_limit,
};

pub use csaf::{
    CsafVexDocument, MAX_CSAF_BRANCH_DEPTH, MAX_CSAF_IDS_PER_PRODUCT,
    MAX_CSAF_NOTE_BYTES_PER_PRODUCT, MAX_CSAF_NOTE_UPDATES_PER_VULN, MAX_CSAF_PRODUCT_NODES,
    MAX_CSAF_RELATIONSHIP_HOPS, MAX_CSAF_RELATIONSHIP_VISITS, MAX_CSAF_RELATIONSHIPS,
    MAX_CSAF_RULES, MAX_CSAF_TOTAL_RESOLVED_IDS, MAX_VEX_JSON_DEPTH, VexTargetScope,
    check_json_nesting_depth, parse_csaf_vex_json, parse_csaf_vex_json_scoped,
};
pub use cyclonedx::{
    CYCLONEDX_SCHEMA_URL, CYCLONEDX_SPEC_VERSION, CdxAffect, CdxAnalysis, CdxComponent,
    CdxDependency, CdxExternalReference, CdxHash, CdxMetadata, CdxModelApproach, CdxModelCard,
    CdxModelDataset, CdxModelIoFormat, CdxModelParameters, CdxProperty, CdxRating,
    CdxRootComponent, CdxService, CdxToolComponent, CdxTools, CdxVulnSource, CdxVulnerability,
    CycloneDxBom, build_cyclonedx_bom, build_cyclonedx_bom_with_baseline,
    build_cyclonedx_bom_with_policy, parse_cyclonedx_json, to_cyclonedx_json_pretty,
};
pub use openvex::{
    OPENVEX_CONTEXT_URL, OpenVexDocument, OpenVexIdentifiers, OpenVexProduct, OpenVexStatement,
    OpenVexVulnerability, VexTriageInput, build_openvex_document,
    build_openvex_document_with_policy, parse_openvex_json, to_openvex_json_pretty,
    upsert_openvex_triage, validate_openvex_justification, validate_openvex_status,
};
pub use vex_loader::{
    DetectedVexFormat, MAX_VEX_DIR_DEPTH, MAX_VEX_DIR_ENTRIES, MAX_VEX_FILES, discover_vex_files,
    load_vex_files_into_policy, parse_cyclonedx_vex_json_scoped, parse_vex_document_auto,
};

pub const SARIF_SCHEMA_URL: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";

const SARIF_NOTE_MAX_CHARS: usize = 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifLog {
    #[serde(rename = "$schema", default = "default_schema")]
    pub schema: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub runs: Vec<SarifRun>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

fn default_schema() -> String {
    SARIF_SCHEMA_URL.to_string()
}

fn default_version() -> String {
    SARIF_VERSION.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRun {
    pub tool: SarifTool,
    #[serde(default)]
    pub results: Vec<SarifResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub invocations: Vec<serde_json::Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifTool {
    pub driver: SarifDriver,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifDriver {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub information_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<SarifReportingDescriptor>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifReportingDescriptor {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_description: Option<SarifMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<SarifMessage>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, serde_json::Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub markdown: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl SarifMessage {
    /// Constructs a plain-text [`SarifMessage`].
    pub fn from_text(text: impl Into<String>) -> Self {
        Self {
            text: Some(text.into()),
            ..Self::default()
        }
    }

    /// Returns the best non-empty message body (`text`, falling back to `markdown`, then `id`).
    #[must_use]
    pub fn best_text(&self) -> Option<&str> {
        self.text
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| self.markdown.as_deref().filter(|s| !s.is_empty()))
            .or_else(|| self.id.as_deref().filter(|s| !s.is_empty()))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifCodeFlow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<SarifMessage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub thread_flows: Vec<SarifThreadFlow>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifThreadFlow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<SarifMessage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<SarifThreadFlowLocation>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifThreadFlowLocation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<SarifLocation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub importance: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    #[serde(default)]
    pub message: SarifMessage,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<SarifLocation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub code_flows: Vec<SarifCodeFlow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_locations: Vec<SarifLocation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressions: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub partial_fingerprints: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, serde_json::Value>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLocation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical_location: Option<SarifPhysicalLocation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<SarifMessage>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifPhysicalLocation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_location: Option<SarifArtifactLocation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<SarifRegion>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifArtifactLocation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri_base_id: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRegion {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_column: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_column: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<SarifMessage>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn encode_sarif_uri(path: &Path) -> String {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let mut out = String::with_capacity(normalized.len());
    for byte in normalized.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn decode_percent_uri(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
        if b == b'%'
            && let (Some(&hi), Some(&lo)) = (bytes.get(idx + 1), bytes.get(idx + 2))
            && let (Some(h), Some(l)) = (hex_nibble(hi), hex_nibble(lo))
        {
            out.push((h << 4) | l);
            idx += 3;
            continue;
        }
        out.push(b);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn strip_file_scheme(uri: &str) -> &str {
    let Some(prefix) = uri.get(..7) else {
        return uri;
    };
    if !prefix.eq_ignore_ascii_case("file://") {
        return uri;
    }
    let rest = uri.get(7..).unwrap_or(uri);
    if let Some(after_slash) = rest.strip_prefix('/') {
        let bytes = after_slash.as_bytes();
        if bytes.first().is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(1) == Some(&b':')
            && bytes.get(2) == Some(&b'/')
        {
            return after_slash;
        }
    }
    rest
}

fn decode_sarif_uri_to_path_str(raw: &str) -> String {
    let slash_norm = raw.trim().replace('\\', "/");
    let without_scheme = strip_file_scheme(&slash_norm);
    let decoded = decode_percent_uri(without_scheme);
    sanitize_text_with_limit(&decoded, SARIF_NOTE_MAX_CHARS)
}

fn normalize_sarif_uri_for_key(raw: &str) -> String {
    let decoded = decode_percent_uri(raw.trim()).replace('\\', "/");
    let without_scheme = strip_file_scheme(&decoded);
    let is_abs = without_scheme.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in without_scheme.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    let joined = parts.join("/");
    if is_abs && !joined.is_empty() {
        format!("/{joined}")
    } else if is_abs {
        "/".to_string()
    } else {
        joined
    }
}

fn build_related_locations(
    finding: &Finding,
    chains_by_id: &HashMap<&str, &AttackChain>,
) -> Vec<SarifLocation> {
    if finding.attack_chains.is_empty() {
        return Vec::new();
    }
    let mut seen_peers: HashSet<(&str, &str)> = HashSet::new();
    let mut related = Vec::new();
    for summary in &finding.attack_chains {
        let Some(chain) = chains_by_id.get(summary.attack_chain_id.as_str()) else {
            continue;
        };
        for step in &chain.steps {
            if step.fingerprint == finding.fingerprint {
                continue;
            }
            if !seen_peers.insert((chain.attack_chain_id.as_str(), step.fingerprint.as_str())) {
                continue;
            }
            if related.len() >= MAX_RELATED_LOCATIONS_PER_RESULT {
                return related;
            }
            let msg = sanitize_text_with_limit(
                &format!(
                    "{} step {} ({}): {} ({})",
                    chain.attack_chain_id,
                    step.step_index,
                    step.role.as_str(),
                    step.rule_id,
                    step.severity
                ),
                SARIF_NOTE_MAX_CHARS,
            );
            related.push(SarifLocation {
                id: Some(related.len() + 1),
                physical_location: Some(SarifPhysicalLocation {
                    artifact_location: Some(SarifArtifactLocation {
                        uri: Some(encode_sarif_uri(&step.path)),
                        ..SarifArtifactLocation::default()
                    }),
                    region: Some(SarifRegion {
                        start_line: Some(step.start.line.get()),
                        start_column: Some(step.start.column.get()),
                        ..SarifRegion::default()
                    }),
                    ..SarifPhysicalLocation::default()
                }),
                message: Some(SarifMessage::from_text(msg)),
                ..SarifLocation::default()
            });
        }
    }
    related
}

fn finding_to_sarif_result_with_chains(
    f: &Finding,
    chains_by_id: &HashMap<&str, &AttackChain>,
) -> SarifResult {
    let mut fingerprints = BTreeMap::new();
    fingerprints.insert("uirapia/v2".to_string(), f.fingerprint.clone());
    let v1_fp = f.legacy_fingerprint.as_ref().unwrap_or(&f.fingerprint);
    fingerprints.insert("uirapia/v1".to_string(), v1_fp.clone());

    let mut props = BTreeMap::new();
    props.insert("engine".to_string(), serde_json::json!(f.engine));
    props.insert("severity".to_string(), serde_json::json!(f.severity));
    props.insert("confidence".to_string(), serde_json::json!(f.confidence));
    if let Some(cwe) = f.cwe {
        props.insert("cwe".to_string(), serde_json::json!(cwe.to_string()));
    }
    if let Some(owasp) = &f.owasp {
        props.insert("owasp".to_string(), serde_json::json!(owasp));
    }
    if let Some(remediation) = &f.remediation {
        props.insert("remediation".to_string(), serde_json::json!(remediation));
    }
    if let Some(reachable) = f.reachable {
        props.insert("reachable".to_string(), serde_json::json!(reachable));
    }
    if let Some(epss) = f.epss {
        props.insert("epss".to_string(), serde_json::json!(epss));
    }
    if let Some(epss_percentile) = f.epss_percentile {
        props.insert(
            "epss_percentile".to_string(),
            serde_json::json!(epss_percentile),
        );
    }
    if let Some(kev) = f.kev {
        props.insert("kev".to_string(), serde_json::json!(kev));
    }
    if let Some(purl) = &f.purl {
        props.insert("purl".to_string(), serde_json::json!(purl));
    }
    if let Some(vex_status) = &f.vex_status {
        props.insert("vex_status".to_string(), serde_json::json!(vex_status));
    }
    if let Some(vex_provenance) = &f.vex_provenance {
        props.insert(
            "vex_provenance".to_string(),
            serde_json::json!(vex_provenance),
        );
    }
    if let Some(dep_scope) = f.dependency_scope {
        props.insert("dependency_scope".to_string(), serde_json::json!(dep_scope));
    }
    if let Some(ssvc) = f.ssvc {
        props.insert("ssvc".to_string(), serde_json::json!(ssvc));
    }
    if let Some(ssvc_decision) = f.ssvc_decision {
        props.insert(
            "ssvc_decision".to_string(),
            serde_json::json!(ssvc_decision),
        );
    }
    if let Some(bod_sla) = f.bod_26_04_sla {
        props.insert("bod_26_04_sla".to_string(), serde_json::json!(bod_sla));
    }
    if !f.attack_chains.is_empty() {
        props.insert(
            "attack_chains".to_string(),
            serde_json::json!(f.attack_chains),
        );
    }
    let related_locations = build_related_locations(f, chains_by_id);

    SarifResult {
        rule_id: Some(f.rule_id.clone()),
        level: Some(f.severity.as_sarif_level().to_string()),
        message: SarifMessage::from_text(f.message.clone()),
        locations: vec![SarifLocation {
            physical_location: Some(SarifPhysicalLocation {
                artifact_location: Some(SarifArtifactLocation {
                    uri: Some(encode_sarif_uri(&f.path)),
                    ..SarifArtifactLocation::default()
                }),
                region: Some(SarifRegion {
                    start_line: Some(f.start.line.get()),
                    start_column: Some(f.start.column.get()),
                    end_line: f.end_line.map(std::num::NonZeroUsize::get),
                    snippet: f
                        .snippet
                        .as_ref()
                        .map(|s| SarifMessage::from_text(s.clone())),
                    ..SarifRegion::default()
                }),
                ..SarifPhysicalLocation::default()
            }),
            ..SarifLocation::default()
        }],
        related_locations,
        partial_fingerprints: fingerprints,
        properties: props,
        ..SarifResult::default()
    }
}

fn suppressed_to_sarif_result(item: &SuppressedFinding) -> SarifResult {
    let mut res = finding_to_sarif_result_with_chains(&item.finding, &HashMap::new());
    let clean_just = sanitize_text_with_limit(&item.decision.note, SARIF_NOTE_MAX_CHARS);
    if item.decision.authority == uirapia_core::VexAuthority::InlineSource {
        let mut supp_props = serde_json::Map::new();
        supp_props.insert(
            "suppression_source".to_string(),
            serde_json::json!("inline_comment"),
        );
        supp_props.insert(
            "vex_provenance".to_string(),
            serde_json::json!(item.decision.authority.provenance_label()),
        );
        if let Some(comment_line) = item.decision.statement_ordinal {
            supp_props.insert("comment_line".to_string(), serde_json::json!(comment_line));
        }
        res.suppressions.push(serde_json::json!({
            "kind": "inSource",
            "status": "accepted",
            "justification": clean_just,
            "properties": supp_props
        }));
        return res;
    }
    let vex_status = item
        .finding
        .vex_status
        .as_deref()
        .unwrap_or(item.decision.status.as_openvex_str());
    let vex_provenance = item.decision.authority.provenance_label();
    let mut supp_props = serde_json::Map::new();
    supp_props.insert("vex_status".to_string(), serde_json::json!(vex_status));
    supp_props.insert(
        "vex_provenance".to_string(),
        serde_json::json!(vex_provenance),
    );
    if let Some(vj) = item
        .decision
        .justification
        .and_then(uirapia_core::VexJustification::as_openvex_str)
    {
        supp_props.insert("vex_justification".to_string(), serde_json::json!(vj));
    }
    res.suppressions.push(serde_json::json!({
        "kind": "external",
        "status": "accepted",
        "justification": clean_just,
        "properties": supp_props
    }));
    res
}

/// Converts active [`Finding`]s, `VEX`-suppressed [`SuppressedFinding`]s, correlated
/// [`AttackChain`]s (as OASIS SARIF 2.1.0 `relatedLocations[]` + `properties.attack_chains`),
/// and active [`RuleMetadata`] into a SARIF 2.1.0 document.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{
///     ChainCorrelationConfig, Confidence, CweId, EngineKind, Finding, Severity, SourcePosition,
///     correlate_attack_chains,
/// };
/// use uirapia_sarif::{findings_to_sarif_with_chains, to_sarif_json_pretty};
///
/// let mut infra = Finding::new(
///     "UIRAPIA-K8S-003".to_string(),
///     EngineKind::Iac,
///     Severity::Medium,
///     Confidence::High,
///     "Runs as root".to_string(),
///     PathBuf::from("k8s/deploy.yaml"),
///     SourcePosition::one(),
///     "1".repeat(64),
/// );
/// infra.cwe = CweId::new(250);
/// let mut sink = Finding::new(
///     "UIRAPIA-RB-004".to_string(),
///     EngineKind::Sast,
///     Severity::Medium,
///     Confidence::Medium,
///     "Unescaped HTML".to_string(),
///     PathBuf::from("app.rb"),
///     SourcePosition::one(),
///     "2".repeat(64),
/// );
/// sink.cwe = CweId::new(79);
/// let mut findings = vec![infra, sink];
/// let chains = correlate_attack_chains(&mut findings, ChainCorrelationConfig::default());
/// let log = findings_to_sarif_with_chains(&findings, &[], &chains, &[], "0.3.0");
/// let json = to_sarif_json_pretty(&log).expect("serialize SARIF");
/// assert!(json.contains("\"relatedLocations\""));
/// assert!(json.contains("UIRAPIA-CHAIN-001"));
/// ```
#[must_use]
pub fn findings_to_sarif_with_chains(
    findings: &[Finding],
    suppressed: &[SuppressedFinding],
    attack_chains: &[AttackChain],
    rules: &[RuleMetadata],
    tool_version: &str,
) -> SarifLog {
    let descriptors: Vec<SarifReportingDescriptor> = rules
        .iter()
        .map(|r| {
            let mut props = BTreeMap::new();
            if let Some(cwe) = r.cwe {
                props.insert(
                    "tags".to_string(),
                    serde_json::json!(["security", cwe.to_string()]),
                );
            }
            props.insert(
                "precision".to_string(),
                serde_json::json!(format!("{:?}", r.confidence).to_ascii_lowercase()),
            );
            SarifReportingDescriptor {
                id: r.id.clone(),
                short_description: Some(SarifMessage::from_text(r.message.clone())),
                help: Some(SarifMessage::from_text(r.remediation.clone())),
                properties: props,
                ..SarifReportingDescriptor::default()
            }
        })
        .collect();

    let chains_by_id: HashMap<&str, &AttackChain> = attack_chains
        .iter()
        .map(|c| (c.attack_chain_id.as_str(), c))
        .collect();
    let mut results: Vec<SarifResult> = Vec::with_capacity(findings.len() + suppressed.len());
    results.extend(
        findings
            .iter()
            .map(|f| finding_to_sarif_result_with_chains(f, &chains_by_id)),
    );
    results.extend(suppressed.iter().map(suppressed_to_sarif_result));

    let mut run_extra = BTreeMap::new();
    if !attack_chains.is_empty() {
        run_extra.insert(
            "properties".to_string(),
            serde_json::json!({ "attack_chains": attack_chains }),
        );
    }

    SarifLog {
        schema: SARIF_SCHEMA_URL.to_string(),
        version: SARIF_VERSION.to_string(),
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "Uirapia".to_string(),
                    version: Some(tool_version.to_string()),
                    information_uri: Some("https://github.com/fike/uirapia".to_string()),
                    rules: descriptors,
                    extra: BTreeMap::new(),
                },
                extra: BTreeMap::new(),
            },
            results,
            invocations: Vec::new(),
            extra: run_extra,
        }],
        extra: BTreeMap::new(),
    }
}

/// Converts active [`Finding`]s, `VEX`-suppressed [`SuppressedFinding`]s (as OASIS SARIF 2.1.0
/// `suppressions[]`), and active [`RuleMetadata`] into a SARIF 2.1.0 document.
#[must_use]
pub fn findings_to_sarif_with_suppressions(
    findings: &[Finding],
    suppressed: &[SuppressedFinding],
    rules: &[RuleMetadata],
    tool_version: &str,
) -> SarifLog {
    findings_to_sarif_with_chains(findings, suppressed, &[], rules, tool_version)
}

/// Converts Uirapia [`Finding`]s and active [`RuleMetadata`] into a valid SARIF 2.1.0 document.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{Confidence, CweId, EngineKind, Finding, RuleMetadata, Severity, SourcePosition};
/// use uirapia_sarif::{findings_to_sarif, to_sarif_json_pretty};
///
/// let finding = Finding::new(
///     "UIRAPIA-PY-001".to_string(),
///     EngineKind::Sast,
///     Severity::High,
///     Confidence::High,
///     "Unsafe shell call".to_string(),
///     PathBuf::from("app.py"),
///     SourcePosition::one(),
///     "0".repeat(64),
/// );
/// let rule = RuleMetadata {
///     id: "UIRAPIA-PY-001".to_string(),
///     engine: EngineKind::Sast,
///     languages: vec!["python".to_string()],
///     severity: Severity::High,
///     confidence: Confidence::High,
///     cwe: CweId::parse("CWE-78"),
///     owasp: Some("A03:2021".to_string()),
///     message: "Unsafe shell call".to_string(),
///     remediation: "Pass an argument list with shell=False.".to_string(),
///     references: Vec::new(),
/// };
/// let log = findings_to_sarif(&[finding], &[rule], "0.3.0");
/// let json = to_sarif_json_pretty(&log).expect("serialize SARIF");
/// assert!(json.contains("\"version\": \"2.1.0\""));
/// assert!(json.contains("UIRAPIA-PY-001"));
/// ```
#[must_use]
pub fn findings_to_sarif(
    findings: &[Finding],
    rules: &[RuleMetadata],
    tool_version: &str,
) -> SarifLog {
    findings_to_sarif_with_suppressions(findings, &[], rules, tool_version)
}

pub fn to_sarif_json_pretty(log: &SarifLog) -> Result<String, String> {
    serde_json::to_string_pretty(log).map_err(|err| format!("SARIF serialization error: {err}"))
}

/// Parses a `SARIF 2.1.0` JSON string into a [`SarifLog`].
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{Confidence, EngineKind, Finding, Severity, SourcePosition};
/// use uirapia_sarif::{findings_to_sarif, parse_sarif_json, sarif_to_findings, to_sarif_json_pretty};
///
/// let finding = Finding::new(
///     "UIRAPIA-JS-001".to_string(),
///     EngineKind::Sast,
///     Severity::High,
///     Confidence::High,
///     "Unsafe eval".to_string(),
///     PathBuf::from("app.js"),
///     SourcePosition::one(),
///     "1".repeat(64),
/// );
/// let json = to_sarif_json_pretty(&findings_to_sarif(&[finding], &[], "0.3.0")).expect("serialize");
/// let parsed = parse_sarif_json(&json).expect("parse");
/// let roundtrip = sarif_to_findings(&parsed);
/// assert_eq!(roundtrip.first().map(|f| f.rule_id.as_str()), Some("UIRAPIA-JS-001"));
/// ```
pub fn parse_sarif_json(raw: &str) -> Result<SarifLog, String> {
    serde_json::from_str(raw).map_err(|err| format!("invalid SARIF JSON: {err}"))
}

struct RunRuleContext<'a> {
    rules: &'a [SarifReportingDescriptor],
    rule_cwe_map: HashMap<&'a str, Option<CweId>>,
    rule_help_map: HashMap<&'a str, &'a str>,
    rule_level_map: HashMap<&'a str, &'a str>,
}

impl<'a> RunRuleContext<'a> {
    fn from_rules(rules: &'a [SarifReportingDescriptor]) -> Self {
        let mut rule_cwe_map = HashMap::new();
        let mut rule_help_map = HashMap::new();
        let mut rule_level_map = HashMap::new();
        for rule in rules {
            let cwe_from_tags = rule
                .properties
                .get("tags")
                .and_then(serde_json::Value::as_array)
                .and_then(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .find_map(CweId::parse)
                });
            rule_cwe_map.insert(rule.id.as_str(), cwe_from_tags);
            if let Some(help) = rule.help.as_ref().and_then(SarifMessage::best_text) {
                rule_help_map.insert(rule.id.as_str(), help);
            }
            if let Some(level) = rule
                .extra
                .get("defaultConfiguration")
                .and_then(|v| v.get("level"))
                .and_then(serde_json::Value::as_str)
            {
                rule_level_map.insert(rule.id.as_str(), level);
            }
        }
        Self {
            rules,
            rule_cwe_map,
            rule_help_map,
            rule_level_map,
        }
    }
}

fn resolve_result_rule_id<'a>(
    res: &'a SarifResult,
    rules: &'a [SarifReportingDescriptor],
) -> &'a str {
    res.rule_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            res.rule_index
                .and_then(|idx| rules.get(idx))
                .map(|r| r.id.as_str())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("unknown-rule")
}

fn default_oasis_level(res: &SarifResult) -> &'static str {
    let kind = res
        .extra
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());
    match kind.as_deref() {
        None | Some("" | "fail") => "warning",
        Some(_) => "none",
    }
}

fn severity_from_sarif_result(
    res: &SarifResult,
    rule_id: &str,
    rule_level_map: &HashMap<&str, &str>,
) -> Severity {
    if let Some(prop) = res
        .properties
        .get("severity")
        .and_then(serde_json::Value::as_str)
        && let Some(parsed) = Severity::parse(prop)
    {
        return parsed;
    }
    let raw_level = res
        .level
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| rule_level_map.get(rule_id).copied())
        .unwrap_or_else(|| default_oasis_level(res));
    match raw_level.trim().to_ascii_lowercase().as_str() {
        "error" => Severity::High,
        "note" => Severity::Low,
        "none" => Severity::Info,
        _ => Severity::Medium,
    }
}

fn confidence_from_sarif_result(res: &SarifResult) -> Confidence {
    let Some(raw) = res
        .properties
        .get("confidence")
        .and_then(serde_json::Value::as_str)
    else {
        return Confidence::High;
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "low" => Confidence::Low,
        "medium" => Confidence::Medium,
        _ => Confidence::High,
    }
}

fn cwe_from_sarif_result(
    res: &SarifResult,
    rule_id: &str,
    rule_cwe_map: &HashMap<&str, Option<CweId>>,
) -> Option<CweId> {
    if let Some(raw) = res
        .properties
        .get("cwe")
        .and_then(serde_json::Value::as_str)
        && let Some(parsed) = CweId::parse(raw)
    {
        return Some(parsed);
    }
    rule_cwe_map.get(rule_id).copied().flatten()
}

fn sarif_prop_str(res: &SarifResult, key: &str) -> Option<String> {
    res.properties
        .get(key)
        .and_then(serde_json::Value::as_str)
        .map(sanitize_snippet)
        .filter(|s| !s.is_empty())
}

fn sanitized_fingerprint(res: &SarifResult, key: &str) -> Option<String> {
    res.partial_fingerprints
        .get(key)
        .map(|s| sanitize_snippet(s))
        .filter(|s| !s.is_empty())
}

fn canonical_sarif_fingerprint(res: &SarifResult) -> Option<String> {
    for key in ["uirapia/v2", "uirapia/v1", "primaryLocationLineHash"] {
        if let Some(fp) = sanitized_fingerprint(res, key) {
            return Some(fp);
        }
    }
    res.partial_fingerprints.values().find_map(|s| {
        let clean = sanitize_snippet(s);
        (!clean.is_empty()).then_some(clean)
    })
}

fn sarif_result_to_finding(res: &SarifResult, ctx: &RunRuleContext<'_>) -> Finding {
    let rule_id = resolve_result_rule_id(res, ctx.rules);
    let phys = res
        .locations
        .iter()
        .find_map(|loc| loc.physical_location.as_ref());
    let decoded_uri = phys
        .and_then(|p| p.artifact_location.as_ref())
        .and_then(|a| a.uri.as_deref())
        .map(decode_sarif_uri_to_path_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "plugin-target".to_string());
    let region = phys.and_then(|p| p.region.as_ref());
    let start_line = region.and_then(|r| r.start_line).map_or(1, |l| l.max(1));
    let start_col = region.and_then(|r| r.start_column).map_or(1, |c| c.max(1));
    let end_line = region.and_then(|r| r.end_line).and_then(NonZeroUsize::new);
    let snippet = region
        .and_then(|r| r.snippet.as_ref())
        .and_then(SarifMessage::best_text)
        .map(sanitize_snippet)
        .filter(|s| !s.is_empty());

    let clean_msg = sanitize_snippet(res.message.best_text().unwrap_or(""));
    let engine = res
        .properties
        .get("engine")
        .and_then(serde_json::Value::as_str)
        .and_then(EngineKind::parse)
        .unwrap_or(EngineKind::Iac);
    let remediation = sarif_prop_str(res, "remediation").or_else(|| {
        ctx.rule_help_map
            .get(rule_id)
            .map(|h| sanitize_snippet(h))
            .filter(|s| !s.is_empty())
    });
    let v2_fp = sanitized_fingerprint(res, "uirapia/v2");
    let v1_fp = sanitized_fingerprint(res, "uirapia/v1");
    let fingerprint = canonical_sarif_fingerprint(res).unwrap_or_else(|| {
        compute_fingerprint(
            rule_id,
            &decoded_uri,
            &format!("{start_line}:{start_col}:{clean_msg}"),
        )
    });
    let legacy_fingerprint = if v2_fp.is_some() {
        v1_fp.filter(|v1| v1 != &fingerprint)
    } else {
        None
    };

    let mut finding = Finding::new(
        rule_id.to_string(),
        engine,
        severity_from_sarif_result(res, rule_id, &ctx.rule_level_map),
        confidence_from_sarif_result(res),
        clean_msg,
        PathBuf::from(decoded_uri),
        SourcePosition::from_1_based(start_line, start_col),
        fingerprint,
    );
    finding.cwe = cwe_from_sarif_result(res, rule_id, &ctx.rule_cwe_map);
    finding.owasp = sarif_prop_str(res, "owasp");
    finding.remediation = remediation;
    finding.end_line = end_line;
    finding.snippet = snippet;
    finding.legacy_fingerprint = legacy_fingerprint;
    finding.reachable = res
        .properties
        .get("reachable")
        .and_then(serde_json::Value::as_bool);
    finding.epss = res
        .properties
        .get("epss")
        .and_then(serde_json::Value::as_f64);
    finding.epss_percentile = res
        .properties
        .get("epss_percentile")
        .and_then(serde_json::Value::as_f64);
    finding.kev = res
        .properties
        .get("kev")
        .and_then(serde_json::Value::as_bool);
    finding.purl = sarif_prop_str(res, "purl");
    finding.vex_status = sarif_prop_str(res, "vex_status");
    finding.vex_provenance = sarif_prop_str(res, "vex_provenance");
    finding.ssvc = res
        .properties
        .get("ssvc")
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    finding.ssvc_decision = res
        .properties
        .get("ssvc_decision")
        .and_then(serde_json::Value::as_str)
        .and_then(uirapia_core::SsvcDecision::parse);
    finding.bod_26_04_sla = res
        .properties
        .get("bod_26_04_sla")
        .and_then(serde_json::Value::as_str)
        .and_then(uirapia_core::Bod2604Sla::parse);
    finding
}

/// Converts a parsed OASIS [`SarifLog`] into normalized Uirapia [`Finding`] records.
#[must_use]
pub fn sarif_to_findings(log: &SarifLog) -> Vec<Finding> {
    let mut out = Vec::new();
    for run in &log.runs {
        let ctx = RunRuleContext::from_rules(&run.tool.driver.rules);
        for res in &run.results {
            out.push(sarif_result_to_finding(res, &ctx));
        }
    }
    out
}

fn append_unique_attack_chains(
    dst: &mut Vec<serde_json::Value>,
    incoming: &[serde_json::Value],
    seen_ids: &mut HashSet<String>,
) {
    for chain in incoming {
        let chain_id = chain
            .get("attack_chain_id")
            .and_then(serde_json::Value::as_str)
            .filter(|id| !id.is_empty());
        let should_push = match chain_id {
            Some(id) => seen_ids.insert(id.to_string()),
            None => !dst.contains(chain),
        };
        if should_push {
            dst.push(chain.clone());
        }
    }
}

fn merge_run_properties(
    dst_val: &mut serde_json::Value,
    incoming: &serde_json::Value,
    seen_chain_ids: &mut HashSet<String>,
) {
    let Some(src) = incoming.as_object() else {
        return;
    };
    if !dst_val.is_object() {
        *dst_val = serde_json::Value::Object(serde_json::Map::new());
    }
    let Some(dst) = dst_val.as_object_mut() else {
        return;
    };
    for (prop_key, prop_val) in src {
        if prop_key == "attack_chains"
            && let Some(incoming_chains) = prop_val.as_array()
        {
            if !dst
                .get("attack_chains")
                .is_some_and(serde_json::Value::is_array)
            {
                dst.insert(
                    "attack_chains".to_string(),
                    serde_json::Value::Array(Vec::new()),
                );
            }
            if let Some(dst_chains) = dst
                .get_mut("attack_chains")
                .and_then(serde_json::Value::as_array_mut)
            {
                append_unique_attack_chains(dst_chains, incoming_chains, seen_chain_ids);
            }
        } else {
            dst.entry(prop_key.clone())
                .or_insert_with(|| prop_val.clone());
        }
    }
}

#[derive(Debug)]
struct MergedDriverRun {
    driver: SarifDriver,
    tool_extra: BTreeMap<String, serde_json::Value>,
    run_extra: BTreeMap<String, serde_json::Value>,
    seen_attack_chain_ids: HashSet<String>,
    invocations: Vec<serde_json::Value>,
    rule_index_by_id: HashMap<String, usize>,
    seen_results: HashSet<(String, String, String)>,
    results: Vec<SarifResult>,
}

impl MergedDriverRun {
    fn new(driver_name: &str, src_run: &SarifRun) -> Self {
        Self {
            driver: SarifDriver {
                name: driver_name.to_string(),
                version: src_run.tool.driver.version.clone(),
                information_uri: src_run.tool.driver.information_uri.clone(),
                rules: Vec::new(),
                extra: src_run.tool.driver.extra.clone(),
            },
            tool_extra: src_run.tool.extra.clone(),
            run_extra: BTreeMap::new(),
            seen_attack_chain_ids: HashSet::new(),
            invocations: Vec::new(),
            rule_index_by_id: HashMap::new(),
            seen_results: HashSet::new(),
            results: Vec::new(),
        }
    }

    fn ingest_run(&mut self, run: &SarifRun, driver_name: &str) {
        if self.driver.version.is_none() {
            self.driver.version.clone_from(&run.tool.driver.version);
        }
        if self.driver.information_uri.is_none() {
            self.driver
                .information_uri
                .clone_from(&run.tool.driver.information_uri);
        }
        for (k, v) in &run.tool.driver.extra {
            self.driver
                .extra
                .entry(k.clone())
                .or_insert_with(|| v.clone());
        }
        for (k, v) in &run.tool.extra {
            self.tool_extra
                .entry(k.clone())
                .or_insert_with(|| v.clone());
        }
        for (k, v) in &run.extra {
            if k == "properties" {
                match self.run_extra.entry(k.clone()) {
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        if v.is_object() {
                            let mut merged = serde_json::Value::Object(serde_json::Map::new());
                            merge_run_properties(&mut merged, v, &mut self.seen_attack_chain_ids);
                            slot.insert(merged);
                        } else {
                            slot.insert(v.clone());
                        }
                    }
                    std::collections::btree_map::Entry::Occupied(mut slot) => {
                        merge_run_properties(slot.get_mut(), v, &mut self.seen_attack_chain_ids);
                    }
                }
            } else {
                self.run_extra.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
        self.invocations.extend(run.invocations.iter().cloned());

        for rule in &run.tool.driver.rules {
            if !self.rule_index_by_id.contains_key(&rule.id) {
                let idx = self.driver.rules.len();
                self.rule_index_by_id.insert(rule.id.clone(), idx);
                self.driver.rules.push(rule.clone());
            }
        }
        for res in &run.results {
            let effective_rule_id = resolve_result_rule_id(res, &run.tool.driver.rules).to_string();
            let loc_key = result_location_key(res);
            let identity_key = canonical_sarif_fingerprint(res).map_or_else(
                || {
                    let msg = sanitize_text_with_limit(
                        res.message.best_text().unwrap_or(""),
                        SARIF_NOTE_MAX_CHARS,
                    );
                    let norm_msg = msg.split_whitespace().collect::<Vec<_>>().join(" ");
                    format!("msg:{norm_msg}")
                },
                |fp| format!("fp:{fp}"),
            );
            let dedup_key = (effective_rule_id.clone(), loc_key, identity_key);
            if self.seen_results.insert(dedup_key) {
                let mut cloned = res.clone();
                if cloned
                    .rule_id
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
                    && effective_rule_id != "unknown-rule"
                {
                    cloned.rule_id = Some(effective_rule_id.clone());
                }
                if cloned.rule_index.is_some() {
                    cloned.rule_index = self.rule_index_by_id.get(&effective_rule_id).copied();
                }
                cloned
                    .properties
                    .entry("sourceDriver".to_string())
                    .or_insert_with(|| serde_json::json!(driver_name));
                self.results.push(cloned);
            }
        }
    }

    fn into_sarif_run(self) -> SarifRun {
        SarifRun {
            tool: SarifTool {
                driver: self.driver,
                extra: self.tool_extra,
            },
            results: self.results,
            invocations: self.invocations,
            extra: self.run_extra,
        }
    }
}

fn result_location_key(res: &SarifResult) -> String {
    if let Some(phys) = res
        .locations
        .iter()
        .find_map(|loc| loc.physical_location.as_ref())
    {
        let uri = phys
            .artifact_location
            .as_ref()
            .and_then(|a| a.uri.as_deref())
            .map(normalize_sarif_uri_for_key)
            .unwrap_or_default();
        let (line, col) = phys.region.as_ref().map_or((0, 0), |r| {
            (r.start_line.unwrap_or(0), r.start_column.unwrap_or(0))
        });
        return format!("{uri}:{line}:{col}");
    }
    res.locations
        .first()
        .and_then(|loc| loc.extra.get("logicalLocations"))
        .and_then(serde_json::Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|entry| {
            entry
                .get("fullyQualifiedName")
                .or_else(|| entry.get("name"))
                .and_then(serde_json::Value::as_str)
        })
        .map_or_else(String::new, |name| format!("logical:{name}"))
}

fn normalized_driver_identity(raw_name: &str) -> (String, String) {
    let trimmed = raw_name.trim();
    if trimmed.is_empty() {
        ("unknown-tool".to_string(), "unknown-tool".to_string())
    } else {
        (trimmed.to_ascii_lowercase(), trimmed.to_string())
    }
}

/// Result of comparing two OASIS SARIF 2.1.0 snapshots via [`diff_sarif_logs`].
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct SarifDiffReport {
    /// Active findings present in `new` whose identity keys did not match any active finding in `old`.
    pub new_findings: Vec<Finding>,
    /// Active findings present in `old` whose identity keys did not match any active finding in `new`.
    pub resolved_findings: Vec<Finding>,
    /// Count of active findings in `new` matching at least one identity key from `old`.
    pub unchanged_count: usize,
    /// Filtered SARIF 2.1.0 log containing only newly introduced active findings from `new`.
    pub new_log: SarifLog,
}

fn extract_result_identity_keys(
    res: &SarifResult,
    rules: &[SarifReportingDescriptor],
) -> Vec<String> {
    let mut keys = Vec::new();
    for raw in res.partial_fingerprints.values() {
        let clean = sanitize_snippet(raw);
        let trimmed = clean.trim();
        if !trimmed.is_empty() {
            let key = format!("fp:{trimmed}");
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    if keys.is_empty() {
        let effective_rule_id = resolve_result_rule_id(res, rules);
        let loc_key = result_location_key(res);
        let msg =
            sanitize_text_with_limit(res.message.best_text().unwrap_or(""), SARIF_NOTE_MAX_CHARS);
        let norm_msg = msg.split_whitespace().collect::<Vec<_>>().join(" ");
        keys.push(format!("unfp:{effective_rule_id}|{loc_key}|{norm_msg}"));
    }
    keys
}

fn collect_active_identity_keys(log: &SarifLog) -> HashSet<String> {
    let mut keys = HashSet::new();
    for run in &log.runs {
        for res in &run.results {
            if !res.suppressions.is_empty() {
                continue;
            }
            keys.extend(extract_result_identity_keys(res, &run.tool.driver.rules));
        }
    }
    keys
}

/// Compares two OASIS SARIF 2.1.0 snapshots offline, identifying newly introduced and resolved
/// active findings using all non-empty `partialFingerprints` (`uirapia/v2`, `uirapia/v1` fallback,
/// and third-party fingerprints) with an unfingerprinted `(rule_id, location, message)` fallback.
///
/// Results carrying non-empty `suppressions[]` are treated as inactive on both sides, so
/// unsuppressing an existing finding flags it as new and newly suppressing one marks it resolved.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{Confidence, EngineKind, Finding, Severity, SourcePosition};
/// use uirapia_sarif::{diff_sarif_logs, findings_to_sarif};
///
/// let f1 = Finding::new(
///     "UIRAPIA-PY-001".to_string(),
///     EngineKind::Sast,
///     Severity::High,
///     Confidence::High,
///     "Unsafe shell call".to_string(),
///     PathBuf::from("app.py"),
///     SourcePosition::one(),
///     "1".repeat(64),
/// );
/// let f2 = Finding::new(
///     "UIRAPIA-JS-001".to_string(),
///     EngineKind::Sast,
///     Severity::High,
///     Confidence::High,
///     "Unsafe eval".to_string(),
///     PathBuf::from("app.js"),
///     SourcePosition::one(),
///     "2".repeat(64),
/// );
/// let old = findings_to_sarif(&[f1.clone()], &[], "0.4.0");
/// let new = findings_to_sarif(&[f1, f2], &[], "0.4.0");
/// let diff = diff_sarif_logs(&old, &new, "0.4.0");
/// assert_eq!(diff.unchanged_count, 1);
/// assert_eq!(diff.new_findings.len(), 1);
/// assert_eq!(diff.resolved_findings.len(), 0);
/// ```
#[must_use]
pub fn diff_sarif_logs(old: &SarifLog, new: &SarifLog, tool_version: &str) -> SarifDiffReport {
    let old_keys = collect_active_identity_keys(old);

    let mut new_keys: HashSet<String> = HashSet::new();
    let mut new_findings = Vec::new();
    let mut unchanged_count = 0usize;
    let mut new_runs = Vec::with_capacity(new.runs.len());

    for run in &new.runs {
        let ctx = RunRuleContext::from_rules(&run.tool.driver.rules);
        let mut rule_index_by_id: HashMap<&str, usize> = HashMap::new();
        for (idx, rule) in run.tool.driver.rules.iter().enumerate() {
            rule_index_by_id.entry(rule.id.as_str()).or_insert(idx);
        }
        let mut kept_results = Vec::new();

        for res in &run.results {
            if !res.suppressions.is_empty() {
                continue;
            }
            let keys = extract_result_identity_keys(res, &run.tool.driver.rules);
            let matched_old = keys.iter().any(|k| old_keys.contains(k));
            new_keys.extend(keys);
            if matched_old {
                unchanged_count += 1;
            } else {
                new_findings.push(sarif_result_to_finding(res, &ctx));
                let mut cloned = res.clone();
                let effective_rule_id =
                    resolve_result_rule_id(res, &run.tool.driver.rules).to_string();
                if cloned
                    .rule_id
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
                    && effective_rule_id != "unknown-rule"
                {
                    cloned.rule_id = Some(effective_rule_id.clone());
                }
                if cloned.rule_index.is_some() {
                    cloned.rule_index = rule_index_by_id.get(effective_rule_id.as_str()).copied();
                }
                kept_results.push(cloned);
            }
        }

        new_runs.push(SarifRun {
            tool: run.tool.clone(),
            results: kept_results,
            invocations: run.invocations.clone(),
            extra: run.extra.clone(),
        });
    }

    let mut resolved_findings = Vec::new();
    for run in &old.runs {
        let ctx = RunRuleContext::from_rules(&run.tool.driver.rules);
        for res in &run.results {
            if !res.suppressions.is_empty() {
                continue;
            }
            let keys = extract_result_identity_keys(res, &run.tool.driver.rules);
            if !keys.iter().any(|k| new_keys.contains(k)) {
                resolved_findings.push(sarif_result_to_finding(res, &ctx));
            }
        }
    }

    uirapia_core::sort_findings_deterministic(&mut new_findings);
    uirapia_core::sort_findings_deterministic(&mut resolved_findings);

    if new_runs.is_empty() {
        new_runs.push(SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "Uirapia SARIF Diff".to_string(),
                    version: Some(tool_version.to_string()),
                    information_uri: Some("https://github.com/fike/uirapia".to_string()),
                    rules: Vec::new(),
                    extra: BTreeMap::new(),
                },
                extra: BTreeMap::new(),
            },
            results: Vec::new(),
            invocations: Vec::new(),
            extra: BTreeMap::new(),
        });
    }

    let new_log = SarifLog {
        schema: SARIF_SCHEMA_URL.to_string(),
        version: SARIF_VERSION.to_string(),
        runs: new_runs,
        extra: new.extra.clone(),
    };

    SarifDiffReport {
        new_findings,
        resolved_findings,
        unchanged_count,
        new_log,
    }
}

/// Deduplicates and merges multiple SARIF 2.1.0 logs while preserving per-driver rule namespaces
/// and deep-merging `run.properties` (deduplicating `attack_chains` by `attack_chain_id`).
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{Confidence, EngineKind, Finding, Severity, SourcePosition};
/// use uirapia_sarif::{findings_to_sarif, merge_sarif_logs};
///
/// let finding = Finding::new(
///     "UIRAPIA-PY-001".to_string(),
///     EngineKind::Sast,
///     Severity::High,
///     Confidence::High,
///     "Unsafe shell call".to_string(),
///     PathBuf::from("app.py"),
///     SourcePosition::one(),
///     "2".repeat(64),
/// );
/// let log = findings_to_sarif(&[finding], &[], "0.3.0");
/// let merged = merge_sarif_logs(&[log.clone(), log], "0.3.0");
/// assert_eq!(merged.runs.first().map(|r| r.results.len()), Some(1));
/// ```
pub fn merge_sarif_logs(logs: &[SarifLog], tool_version: &str) -> SarifLog {
    let mut bucket_index: HashMap<String, usize> = HashMap::new();
    let mut buckets: Vec<MergedDriverRun> = Vec::new();

    for log in logs {
        for run in &log.runs {
            let (driver_key, driver_name) = normalized_driver_identity(&run.tool.driver.name);
            let idx = if let Some(&existing) = bucket_index.get(&driver_key) {
                existing
            } else {
                let next_idx = buckets.len();
                buckets.push(MergedDriverRun::new(&driver_name, run));
                bucket_index.insert(driver_key, next_idx);
                next_idx
            };
            if let Some(bucket) = buckets.get_mut(idx) {
                bucket.ingest_run(run, &driver_name);
            }
        }
    }

    let runs = if buckets.is_empty() {
        vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "Uirapia SARIF Merger".to_string(),
                    version: Some(tool_version.to_string()),
                    information_uri: Some("https://github.com/fike/uirapia".to_string()),
                    rules: Vec::new(),
                    extra: BTreeMap::new(),
                },
                extra: BTreeMap::new(),
            },
            results: Vec::new(),
            invocations: Vec::new(),
            extra: BTreeMap::new(),
        }]
    } else {
        buckets
            .into_iter()
            .map(MergedDriverRun::into_sarif_run)
            .collect()
    };

    SarifLog {
        schema: SARIF_SCHEMA_URL.to_string(),
        version: SARIF_VERSION.to_string(),
        runs,
        extra: BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use uirapia_core::{
        Confidence, CweId, EngineKind, Finding, Severity, SourcePosition, compute_fingerprint,
    };

    use super::*;

    #[test]
    fn sarif_roundtrip_and_merge_deduplicates_identical_findings() {
        let mut finding = Finding::new(
            "UIRAPIA-PY-001".to_string(),
            EngineKind::Sast,
            Severity::High,
            Confidence::High,
            "Subprocess invoked with shell=True".to_string(),
            PathBuf::from("app.py"),
            SourcePosition::from_1_based(7, 12),
            compute_fingerprint("UIRAPIA-PY-001", "app.py", "line7"),
        );
        finding.cwe = CweId::new(78);
        finding.owasp = Some("A03:2021".to_string());
        finding.remediation = Some("Pass argument list with shell=False".to_string());
        finding.snippet = Some("subprocess.check_output(cmd, shell=True)".to_string());
        finding.reachable = Some(true);
        finding.epss = Some(0.12);
        finding.epss_percentile = Some(0.95);
        finding.ssvc = uirapia_core::SsvcSignals::new(
            Some(uirapia_core::SsvcExploitation::Active),
            Some(uirapia_core::SsvcAutomatable::Yes),
            Some(uirapia_core::SsvcTechnicalImpact::Total),
        );
        finding.ssvc_decision = Some(uirapia_core::SsvcDecision::Act);
        finding.bod_26_04_sla = Some(uirapia_core::Bod2604Sla::Days3ForensicTriage);
        let log1 = findings_to_sarif(std::slice::from_ref(&finding), &[], "0.1.0");
        let json = to_sarif_json_pretty(&log1).unwrap_or_default();
        assert!(json.contains(r#""ssvc_decision": "act""#));
        assert!(json.contains(r#""bod_26_04_sla": "3 days & forensic triage""#));
        let parsed = parse_sarif_json(&json);
        assert!(parsed.is_ok());
        if let Ok(log2) = parsed {
            let rt = sarif_to_findings(&log2);
            assert_eq!(rt.first().and_then(|f| f.epss_percentile), Some(0.95));
            assert_eq!(rt.first().and_then(|f| f.ssvc), finding.ssvc);
            assert_eq!(
                rt.first().and_then(|f| f.ssvc_decision),
                Some(uirapia_core::SsvcDecision::Act)
            );
            assert_eq!(
                rt.first().and_then(|f| f.bod_26_04_sla),
                Some(uirapia_core::Bod2604Sla::Days3ForensicTriage)
            );
            let merged = merge_sarif_logs(&[log1, log2], "0.1.0");
            assert_eq!(merged.runs.len(), 1);
            assert_eq!(merged.runs.first().map_or(0, |r| r.results.len()), 1);
        }
    }

    #[test]
    fn sarif_roundtrip_preserves_purl_and_vex_status() {
        let mut finding = Finding::new(
            "UIRAPIA-SCA-001".to_string(),
            EngineKind::Sca,
            Severity::High,
            Confidence::High,
            "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650)".to_string(),
            PathBuf::from("Cargo.lock"),
            SourcePosition::from_1_based(4, 1),
            compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "openssl"),
        );
        finding.cwe = CweId::new(1395);
        finding.owasp = Some("A06:2021".to_string());
        finding.remediation = Some("Upgrade openssl".to_string());
        finding.reachable = Some(true);
        finding.epss = Some(0.01);
        finding.kev = Some(false);
        finding.purl = Some("pkg:cargo/openssl@0.10.50".to_string());
        finding.vex_status = Some("under_investigation".to_string());
        finding.vex_provenance = Some("vendor_csaf".to_string());
        let log = findings_to_sarif(std::slice::from_ref(&finding), &[], "0.3.0");
        let rt = sarif_to_findings(&log);
        assert_eq!(rt.len(), 1);
        assert_eq!(
            rt.first().and_then(|f| f.purl.as_deref()),
            Some("pkg:cargo/openssl@0.10.50")
        );
        assert_eq!(
            rt.first().and_then(|f| f.vex_status.as_deref()),
            Some("under_investigation")
        );
        assert_eq!(
            rt.first().and_then(|f| f.vex_provenance.as_deref()),
            Some("vendor_csaf")
        );

        let mut bl = uirapia_core::Baseline::default();
        bl.upsert_entry(uirapia_core::BaselineEntry::new(
            finding.fingerprint.clone(),
            "CVE-2023-2650".to_string(),
            "not_affected".to_string(),
            "vulnerable_code_not_in_execute_path | vendor verified".to_string(),
        ));
        let mut policy = uirapia_core::VexPolicy::empty();
        policy.add_layer(uirapia_core::VexAuthority::VendorCsaf, bl);
        let (active, suppressed) = policy.filter_findings_detailed(vec![finding]);
        assert_eq!(active, [] as [uirapia_core::Finding; 0]);
        assert_eq!(suppressed.len(), 1);
        let supp_log = findings_to_sarif_with_suppressions(&active, &suppressed, &[], "0.3.0");
        let json_val = serde_json::to_value(&supp_log).unwrap_or(serde_json::Value::Null);
        assert_eq!(
            json_val
                .pointer("/runs/0/results/0/suppressions/0/kind")
                .and_then(serde_json::Value::as_str),
            Some("external")
        );
        assert_eq!(
            json_val
                .pointer("/runs/0/results/0/suppressions/0/status")
                .and_then(serde_json::Value::as_str),
            Some("accepted")
        );
        assert_eq!(
            json_val
                .pointer("/runs/0/results/0/suppressions/0/properties/vex_provenance")
                .and_then(serde_json::Value::as_str),
            Some("vendor_csaf")
        );
        assert_eq!(
            json_val
                .pointer("/runs/0/results/0/suppressions/0/properties/vex_justification")
                .and_then(serde_json::Value::as_str),
            Some("vulnerable_code_not_in_execute_path")
        );
    }

    #[test]
    fn sarif_exports_inline_suppressions_as_insource_and_sanitizes_note() {
        let inline_finding = Finding::new(
            "UIRAPIA-JS-001".to_string(),
            EngineKind::Sast,
            Severity::High,
            Confidence::High,
            "Dynamic eval".to_string(),
            PathBuf::from("app.js"),
            SourcePosition::from_1_based(2, 1),
            "9".repeat(64),
        );
        let dirs = uirapia_core::parse_inline_suppressions(
            "// uirapia:ignore UIRAPIA-JS-001 -- \x1b[31maudited sandbox\x1b[0m\neval(x);\n",
        );
        let (inline_active, inline_supp) =
            uirapia_core::apply_inline_suppressions(vec![inline_finding], &dirs);
        assert_eq!(inline_active.len(), 0);
        let inline_log =
            findings_to_sarif_with_suppressions(&inline_active, &inline_supp, &[], "0.5.0");
        let inline_json = serde_json::to_value(&inline_log).unwrap_or(serde_json::Value::Null);
        assert_eq!(
            inline_json
                .pointer("/runs/0/results/0/suppressions/0/kind")
                .and_then(serde_json::Value::as_str),
            Some("inSource")
        );
        assert_eq!(
            inline_json
                .pointer("/runs/0/results/0/suppressions/0/status")
                .and_then(serde_json::Value::as_str),
            Some("accepted")
        );
        assert_eq!(
            inline_json
                .pointer("/runs/0/results/0/suppressions/0/justification")
                .and_then(serde_json::Value::as_str),
            Some("audited sandbox")
        );
        assert_eq!(
            inline_json
                .pointer("/runs/0/results/0/suppressions/0/properties/suppression_source")
                .and_then(serde_json::Value::as_str),
            Some("inline_comment")
        );
        assert_eq!(
            inline_json
                .pointer("/runs/0/results/0/suppressions/0/properties/vex_provenance")
                .and_then(serde_json::Value::as_str),
            Some("in_source")
        );
        assert_eq!(
            inline_json
                .pointer("/runs/0/results/0/suppressions/0/properties/comment_line")
                .and_then(serde_json::Value::as_u64),
            Some(1)
        );
    }

    #[test]
    fn cyclonedx_16_and_openvex_020_serialize_reachability_and_roundtrip_baseline() {
        use uirapia_core::{Baseline, SbomComponent, SbomReport, SbomVulnerability};

        let mut v_lodash = SbomVulnerability::new(
            "CVE-2021-23337".to_string(),
            "pkg:npm/lodash@4.17.20".to_string(),
            "lodash".to_string(),
            "4.17.20".to_string(),
            "4.17.21".to_string(),
            "npm".to_string(),
            "package-lock.json".to_string(),
            Severity::High,
            "Command injection in lodash template".to_string(),
            false,
            0.052,
            false,
            compute_fingerprint("UIRAPIA-SCA-001", "package-lock.json", "l"),
        );
        v_lodash.cwe = CweId::new(94);
        v_lodash.epss_percentile = Some(0.9125);
        let mut v_openssl = SbomVulnerability::new(
            "CVE-2023-2650".to_string(),
            "pkg:cargo/openssl@0.10.50".to_string(),
            "openssl".to_string(),
            "0.10.50".to_string(),
            "0.10.55".to_string(),
            "cargo".to_string(),
            "Cargo.lock".to_string(),
            Severity::High,
            "ASN.1 OBJ_obj2txt DoS".to_string(),
            true,
            0.011,
            false,
            compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "o"),
        );
        v_openssl.cwe = CweId::new(400);
        let report = SbomReport::new(
            vec![
                SbomComponent::new(
                    "lodash".to_string(),
                    "4.17.20".to_string(),
                    "npm".to_string(),
                    "pkg:npm/lodash@4.17.20".to_string(),
                    vec!["package-lock.json".to_string()],
                ),
                SbomComponent::new(
                    "openssl".to_string(),
                    "0.10.50".to_string(),
                    "cargo".to_string(),
                    "pkg:cargo/openssl@0.10.50".to_string(),
                    vec!["Cargo.lock".to_string()],
                ),
            ],
            vec![v_lodash, v_openssl],
        );

        let bom = build_cyclonedx_bom(
            "demo-app",
            &report,
            true,
            "0.1.0",
            Some("2026-12-09T12:00:00Z"),
        );
        assert_eq!(bom.bom_format, "CycloneDX");
        assert_eq!(bom.spec_version, "1.6");
        assert!(bom.serial_number.starts_with("urn:uuid:"));
        assert_eq!(bom.serial_number.len(), 45);
        assert_eq!(bom.components.len(), 2);
        let cdx_json = to_cyclonedx_json_pretty(&bom).unwrap_or_default();
        let cdx_parsed = parse_cyclonedx_json(&cdx_json);
        assert!(cdx_parsed.is_ok());
        let vulns = bom.vulnerabilities.unwrap_or_default();
        assert_eq!(vulns.len(), 2);
        assert!(vulns.iter().any(|v| {
            v.id == "CVE-2021-23337"
                && v.analysis.state == "not_affected"
                && v.analysis.justification.as_deref() == Some("code_not_reachable")
        }));
        assert!(
            vulns
                .iter()
                .any(|v| v.id == "CVE-2023-2650" && v.analysis.state == "in_triage")
        );

        let vex = build_openvex_document(
            "demo-app",
            &report,
            None,
            "0.1.0",
            Some("2026-12-09T12:00:00Z"),
        );
        assert_eq!(vex.context, OPENVEX_CONTEXT_URL);
        assert_eq!(vex.statements.len(), 2);
        let vex_json = to_openvex_json_pretty(&vex).unwrap_or_default();
        assert!(parse_openvex_json(&vex_json).is_ok());

        // Generated OpenVEX document parses directly as a `Baseline`!
        let roundtrip_bl = Baseline::from_json_str(&vex_json);
        assert!(roundtrip_bl.is_ok());
    }

    #[test]
    fn sarif_to_findings_roundtrips_location_severity_cwe_and_sanitization() {
        let log = parse_sarif_json(
            r#"{
              "version": "2.1.0",
              "runs": [{
                "tool": {
                  "driver": {
                    "name": "uirapia-aws-plugin",
                    "rules": [{
                      "id": "AWS-S3-001",
                      "shortDescription": { "text": "Public S3 bucket" },
                      "help": { "text": "Enable block public access" },
                      "properties": { "tags": ["security", "CWE-732"] }
                    }]
                  }
                },
                "results": [{
                  "ruleId": "AWS-S3-001",
                  "level": "error",
                  "message": { "text": "Public bucket\u001b[31m exposed" },
                  "locations": [{
                    "physicalLocation": {
                      "artifactLocation": { "uri": "file://arn:aws:s3:::prod-logs" },
                      "region": {
                        "startLine": 4,
                        "startColumn": 2,
                        "snippet": { "text": "acl = public-read\u202E" }
                      }
                    }
                  }]
                }]
              }]
            }"#,
        );
        assert!(log.is_ok());
        let Ok(parsed_log) = log else { return };
        let converted = sarif_to_findings(&parsed_log);
        assert_eq!(converted.len(), 1);
        if let Some(f) = converted.first() {
            assert_eq!(f.rule_id, "AWS-S3-001");
            assert_eq!(f.severity, Severity::High);
            assert_eq!(f.cwe, CweId::new(732));
            assert_eq!(f.path, PathBuf::from("arn:aws:s3:::prod-logs"));
            assert_eq!(f.start, SourcePosition::from_1_based(4, 2));
            assert_eq!(f.message, "Public bucket exposed");
            assert_eq!(f.snippet.as_deref(), Some("acl = public-read"));
            assert_eq!(f.remediation.as_deref(), Some("Enable block public access"));
        }
    }

    #[test]
    fn sarif_dual_v2_and_v1_fingerprints_roundtrip_and_deduplicate() {
        let v2_fp = uirapia_core::compute_fingerprint_v2(
            "UIRAPIA-PY-003",
            "app.py",
            "handle",
            "eval(x)",
            0,
        );
        let v1_fp = compute_fingerprint("UIRAPIA-PY-003", "app.py", "7:eval(x)");
        let mut f_dual = Finding::new(
            "UIRAPIA-PY-003".to_string(),
            EngineKind::Sast,
            Severity::High,
            Confidence::High,
            "Dynamic eval".to_string(),
            PathBuf::from("app.py"),
            SourcePosition::from_1_based(7, 5),
            v2_fp.clone(),
        );
        f_dual.cwe = CweId::new(95);
        f_dual.owasp = Some("A03:2021".to_string());
        f_dual.snippet = Some("eval(x)".to_string());
        f_dual.legacy_fingerprint = Some(v1_fp.clone());
        f_dual.reachable = Some(true);
        let log_a = findings_to_sarif(std::slice::from_ref(&f_dual), &[], "0.3.0");
        let fps = log_a
            .runs
            .first()
            .and_then(|r| r.results.first())
            .map(|res| &res.partial_fingerprints);
        assert_eq!(
            fps.and_then(|m| m.get("uirapia/v2")).map(String::as_str),
            Some(v2_fp.as_str())
        );
        assert_eq!(
            fps.and_then(|m| m.get("uirapia/v1")).map(String::as_str),
            Some(v1_fp.as_str())
        );

        let rt = sarif_to_findings(&log_a);
        assert_eq!(
            rt.first().map(|f| f.fingerprint.as_str()),
            Some(v2_fp.as_str())
        );
        assert_eq!(
            rt.first().and_then(|f| f.legacy_fingerprint.as_deref()),
            Some(v1_fp.as_str())
        );

        // Legacy v0.2.x SARIF lacking `uirapia/v2` falls back cleanly to `uirapia/v1`.
        let legacy_sarif = parse_sarif_json(&format!(
            r#"{{
              "version": "2.1.0",
              "runs": [{{
                "tool": {{ "driver": {{ "name": "Uirapia", "rules": [] }} }},
                "results": [{{
                  "ruleId": "UIRAPIA-PY-003",
                  "level": "error",
                  "message": {{ "text": "Dynamic eval" }},
                  "locations": [{{
                    "physicalLocation": {{
                      "artifactLocation": {{ "uri": "app.py" }},
                      "region": {{ "startLine": 7, "startColumn": 5 }}
                    }}
                  }}],
                  "partialFingerprints": {{ "uirapia/v1": "{v1_fp}" }}
                }}]
              }}]
            }}"#
        ));
        assert!(legacy_sarif.is_ok());
        if let Ok(parsed_legacy) = legacy_sarif {
            let legacy_findings = sarif_to_findings(&parsed_legacy);
            assert_eq!(
                legacy_findings.first().map(|f| f.fingerprint.as_str()),
                Some(v1_fp.as_str())
            );
            assert_eq!(
                legacy_findings
                    .first()
                    .and_then(|f| f.legacy_fingerprint.as_deref()),
                None
            );
        }

        // Duplicate results sharing `uirapia/v2` deduplicate cleanly during merge even when `v1` differs.
        let mut f_same_v2_diff_v1 = f_dual;
        f_same_v2_diff_v1.legacy_fingerprint = Some(compute_fingerprint(
            "UIRAPIA-PY-003",
            "app.py",
            "99:eval(x)",
        ));
        let log_b = findings_to_sarif(&[f_same_v2_diff_v1], &[], "0.3.0");
        let merged = merge_sarif_logs(&[log_a, log_b], "0.3.0");
        assert_eq!(merged.runs.first().map_or(0, |r| r.results.len()), 1);
    }

    fn test_rule(id: &str, desc: &str, help: &str, cwe: &str) -> SarifReportingDescriptor {
        let mut properties = BTreeMap::new();
        properties.insert("tags".to_string(), serde_json::json!(["security", cwe]));
        SarifReportingDescriptor {
            id: id.to_string(),
            short_description: Some(SarifMessage::from_text(desc)),
            help: Some(SarifMessage::from_text(help)),
            properties,
            ..SarifReportingDescriptor::default()
        }
    }

    fn test_result(
        rule_id: &str,
        level: &str,
        line: usize,
        fps: &[(&str, &str)],
        properties: BTreeMap<String, serde_json::Value>,
    ) -> SarifResult {
        SarifResult {
            rule_id: Some(rule_id.to_string()),
            level: Some(level.to_string()),
            message: SarifMessage::from_text("Diagnostic signal"),
            locations: vec![SarifLocation {
                physical_location: Some(SarifPhysicalLocation {
                    artifact_location: Some(SarifArtifactLocation {
                        uri: Some("src/db.py".to_string()),
                        ..SarifArtifactLocation::default()
                    }),
                    region: Some(SarifRegion {
                        start_line: Some(line),
                        start_column: Some(5),
                        ..SarifRegion::default()
                    }),
                    ..SarifPhysicalLocation::default()
                }),
                ..SarifLocation::default()
            }],
            partial_fingerprints: fps
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            properties,
            ..SarifResult::default()
        }
    }

    fn test_log(
        driver_name: &str,
        version: Option<&str>,
        info_uri: Option<&str>,
        rules: Vec<SarifReportingDescriptor>,
        results: Vec<SarifResult>,
    ) -> SarifLog {
        SarifLog {
            schema: SARIF_SCHEMA_URL.to_string(),
            version: SARIF_VERSION.to_string(),
            runs: vec![SarifRun {
                tool: SarifTool {
                    driver: SarifDriver {
                        name: driver_name.to_string(),
                        version: version.map(str::to_string),
                        information_uri: info_uri.map(str::to_string),
                        rules,
                        extra: BTreeMap::new(),
                    },
                    extra: BTreeMap::new(),
                },
                results,
                invocations: Vec::new(),
                extra: BTreeMap::new(),
            }],
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn sarif_level_none_maps_to_info_and_note_to_low() {
        let cases = [
            ("none", None, Severity::Info),
            (" None ", None, Severity::Info),
            ("note", None, Severity::Low),
            ("warning", None, Severity::Medium),
            ("error", None, Severity::High),
            ("none", Some("medium"), Severity::Medium),
            ("error", Some("info"), Severity::Info),
        ];

        for (level, prop_sev, expected) in cases {
            let mut props = BTreeMap::new();
            if let Some(sev) = prop_sev {
                props.insert("severity".to_string(), serde_json::json!(sev));
            }
            let log = test_log(
                "plugin-tool",
                Some("1.0.0"),
                None,
                Vec::new(),
                vec![test_result("EXT-001", level, 3, &[], props)],
            );
            let findings = sarif_to_findings(&log);
            assert_eq!(findings.len(), 1);
            assert_eq!(findings.first().map(|f| f.severity), Some(expected));
        }
    }

    fn sample_uirapia_logs() -> (SarifLog, SarifLog) {
        let rule = test_rule(
            "SQL-001",
            "Uirapia SQL injection",
            "Use parameterized queries",
            "CWE-89",
        );
        let u1 = test_log(
            "Uirapia",
            Some("0.3.0"),
            Some("https://github.com/fike/uirapia"),
            vec![rule],
            vec![test_result(
                "SQL-001",
                "error",
                10,
                &[
                    ("uirapia/v2", "v2-u"),
                    ("uirapia/v1", "v1-u-a"),
                    ("primaryLocationLineHash", "h-u-a"),
                    ("aaa", "lex-a"),
                ],
                BTreeMap::new(),
            )],
        );
        let u2 = test_log(
            "Uirapia",
            Some("0.3.0"),
            None,
            Vec::new(),
            vec![test_result(
                "SQL-001",
                "error",
                10,
                &[
                    ("uirapia/v2", "v2-u"),
                    ("uirapia/v1", "v1-u-b"),
                    ("primaryLocationLineHash", "h-u-b"),
                    ("aaa", "lex-b"),
                ],
                BTreeMap::new(),
            )],
        );
        (u1, u2)
    }

    fn sample_external_logs() -> (SarifLog, SarifLog) {
        let rule = test_rule(
            "SQL-001",
            "ExternalTool SQL rule",
            "Sanitize SQL input",
            "CWE-564",
        );
        let e1 = test_log(
            "ExternalTool",
            Some("2.4.1"),
            Some("https://example.com/ext"),
            vec![rule],
            vec![
                test_result(
                    "SQL-001",
                    "warning",
                    10,
                    &[
                        ("primaryLocationLineHash", "ext-line-hash"),
                        ("aaa", "ext-lex-1"),
                    ],
                    BTreeMap::new(),
                ),
                test_result(
                    "SQL-001",
                    "note",
                    20,
                    &[
                        ("uirapia/v1", "ext-v1-shared"),
                        ("primaryLocationLineHash", "ext-line-2a"),
                        ("aaa", "ext-lex-2a"),
                    ],
                    BTreeMap::new(),
                ),
            ],
        );
        let e2 = test_log(
            "ExternalTool",
            Some("2.4.1"),
            Some("https://example.com/ext"),
            Vec::new(),
            vec![
                test_result(
                    "SQL-001",
                    "warning",
                    10,
                    &[
                        ("primaryLocationLineHash", "ext-line-hash"),
                        ("aaa", "ext-lex-99"),
                    ],
                    BTreeMap::new(),
                ),
                test_result(
                    "SQL-001",
                    "note",
                    20,
                    &[
                        ("uirapia/v1", "ext-v1-shared"),
                        ("primaryLocationLineHash", "ext-line-2b"),
                        ("aaa", "ext-lex-2b"),
                    ],
                    BTreeMap::new(),
                ),
            ],
        );
        (e1, e2)
    }

    #[test]
    fn merge_sarif_logs_preserves_multi_tool_drivers_rules_and_fingerprint_priority() {
        let (u1, u2) = sample_uirapia_logs();
        let (e1, e2) = sample_external_logs();
        let merged = merge_sarif_logs(&[u1, e1, u2, e2], "0.3.0");
        assert_eq!(merged.runs.len(), 2);
        let run_u = merged.runs.first();
        assert_eq!(run_u.map(|r| r.tool.driver.name.as_str()), Some("Uirapia"));
        assert_eq!(
            run_u
                .and_then(|r| r.tool.driver.rules.first())
                .and_then(|d| d.short_description.as_ref())
                .and_then(|m| m.text.as_deref()),
            Some("Uirapia SQL injection")
        );
        assert_eq!(run_u.map_or(0, |r| r.results.len()), 1);
        assert_eq!(
            run_u
                .and_then(|r| r.results.first())
                .and_then(|res| res.properties.get("sourceDriver")),
            Some(&serde_json::json!("Uirapia"))
        );

        let run_ext = merged.runs.get(1);
        assert_eq!(
            run_ext.map(|r| r.tool.driver.name.as_str()),
            Some("ExternalTool")
        );
        assert_eq!(
            run_ext.and_then(|r| r.tool.driver.version.as_deref()),
            Some("2.4.1")
        );
        assert_eq!(
            run_ext.and_then(|r| r.tool.driver.information_uri.as_deref()),
            Some("https://example.com/ext")
        );
        assert_eq!(
            run_ext
                .and_then(|r| r.tool.driver.rules.first())
                .and_then(|d| d.short_description.as_ref())
                .and_then(|m| m.text.as_deref()),
            Some("ExternalTool SQL rule")
        );
        assert_eq!(run_ext.map_or(0, |r| r.results.len()), 2);
        assert!(run_ext.is_some_and(|r| {
            r.results.iter().all(|res| {
                res.properties.get("sourceDriver") == Some(&serde_json::json!("ExternalTool"))
            })
        }));

        let findings = sarif_to_findings(&merged);
        assert_eq!(findings.len(), 3);
        assert_eq!(findings.first().and_then(|f| f.cwe), CweId::new(89));
        assert_eq!(
            findings.first().and_then(|f| f.remediation.as_deref()),
            Some("Use parameterized queries")
        );
        assert_eq!(findings.get(1).and_then(|f| f.cwe), CweId::new(564));
        assert_eq!(
            findings.get(1).and_then(|f| f.remediation.as_deref()),
            Some("Sanitize SQL input")
        );
        assert_eq!(
            findings.get(1).map(|f| f.fingerprint.as_str()),
            Some("ext-line-hash")
        );
        assert_eq!(
            findings.get(2).map(|f| f.fingerprint.as_str()),
            Some("ext-v1-shared")
        );
    }

    #[test]
    fn merge_sarif_logs_empty_and_unknown_driver_defaults() {
        let empty = merge_sarif_logs(&[], "0.3.0");
        assert_eq!(empty.runs.len(), 1);
        assert_eq!(
            empty.runs.first().map(|r| r.tool.driver.name.as_str()),
            Some("Uirapia SARIF Merger")
        );
        assert_eq!(
            empty
                .runs
                .first()
                .and_then(|r| r.tool.driver.version.as_deref()),
            Some("0.3.0")
        );

        let mut existing_props = BTreeMap::new();
        existing_props.insert(
            "sourceDriver".to_string(),
            serde_json::json!("PreservedTool"),
        );
        let log_empty_driver = test_log(
            "   ",
            None,
            None,
            Vec::new(),
            vec![test_result(
                "R-1",
                "none",
                5,
                &[("zeta", "fp-z"), ("alpha", "fp-a")],
                existing_props,
            )],
        );
        let merged = merge_sarif_logs(&[log_empty_driver], "0.3.0");
        assert_eq!(merged.runs.len(), 1);
        assert_eq!(
            merged.runs.first().map(|r| r.tool.driver.name.as_str()),
            Some("unknown-tool")
        );
        assert_eq!(
            merged
                .runs
                .first()
                .and_then(|r| r.results.first())
                .and_then(|res| res.properties.get("sourceDriver")),
            Some(&serde_json::json!("PreservedTool"))
        );
        let findings = sarif_to_findings(&merged);
        assert_eq!(findings.first().map(|f| f.severity), Some(Severity::Info));
        assert_eq!(
            findings.first().map(|f| f.fingerprint.as_str()),
            Some("fp-a")
        );
    }

    const CDX_VALID_STATES: &[&str] = &[
        "resolved",
        "resolved_with_pedigree",
        "exploitable",
        "in_triage",
        "false_positive",
        "not_affected",
    ];

    const CDX_VALID_JUSTIFICATIONS: &[&str] = &[
        "code_not_present",
        "code_not_reachable",
        "requires_configuration",
        "requires_dependency",
        "requires_environment",
        "protected_by_compiler",
        "protected_at_runtime",
        "protected_at_perimeter",
        "protected_by_mitigating_control",
    ];

    fn sample_sbom_vuln(
        id: &str,
        purl: &str,
        pkg: &str,
        eco: &str,
        manifest: &str,
        reachable: bool,
        fp: &str,
    ) -> uirapia_core::SbomVulnerability {
        let mut vuln = uirapia_core::SbomVulnerability::new(
            id.to_string(),
            purl.to_string(),
            pkg.to_string(),
            "1.0.0".to_string(),
            "1.2.0".to_string(),
            eco.to_string(),
            manifest.to_string(),
            Severity::High,
            format!("Advisory {id}"),
            reachable,
            0.05,
            false,
            fp.to_string(),
        );
        vuln.cwe = CweId::new(1395);
        vuln.epss_percentile = Some(0.8);
        vuln
    }

    #[test]
    fn cyclonedx_baseline_maps_all_analysis_states() {
        use uirapia_core::{Baseline, BaselineEntry, SbomReport};

        let status_cases = [
            ("not_affected", "not_affected"),
            (" suppressed ", "not_affected"),
            ("RISK_ACCEPTED", "not_affected"),
            ("fixed", "resolved"),
            ("resolved", "resolved"),
            ("resolved_with_pedigree", "resolved_with_pedigree"),
            ("false_positive", "false_positive"),
            ("under_investigation", "in_triage"),
            ("in_triage", "in_triage"),
            ("affected", "exploitable"),
            ("exploitable", "exploitable"),
            ("unrecognized_custom", "exploitable"),
        ];

        for (raw_status, expected_state) in status_cases {
            let fp = "a".repeat(64);
            let report = SbomReport::new(
                Vec::new(),
                vec![sample_sbom_vuln(
                    "CVE-2024-0001",
                    "pkg:cargo/demo@1.0.0",
                    "demo",
                    "cargo",
                    "Cargo.lock",
                    true,
                    &fp,
                )],
            );
            let bl = Baseline::new(
                vec![BaselineEntry::new(
                    fp,
                    "UIRAPIA-SCA-001".to_string(),
                    raw_status.to_string(),
                    "vulnerable_code_not_in_execute_path: Reachability checked".to_string(),
                )],
                Vec::new(),
            );
            let bom = build_cyclonedx_bom_with_baseline(
                "repo",
                &report,
                true,
                Some(&bl),
                "0.3.0",
                Some("2026-12-14T00:00:00Z"),
            );
            let vulns = bom.vulnerabilities.unwrap_or_default();
            assert_eq!(vulns.len(), 1);
            let analysis = vulns.first().map(|v| &v.analysis);
            assert_eq!(
                analysis.map(|a| a.state.as_str()),
                Some(expected_state),
                "failed state mapping for raw status `{raw_status}`"
            );
            assert!(
                analysis.is_some_and(|a| CDX_VALID_STATES.contains(&a.state.as_str())),
                "invalid CycloneDX state for `{raw_status}`"
            );
            if expected_state == "not_affected" {
                assert_eq!(
                    analysis.and_then(|a| a.justification.as_deref()),
                    Some("code_not_reachable")
                );
            } else {
                assert_eq!(
                    analysis.and_then(|a| a.justification.as_deref()),
                    None,
                    "justification must be None when state != not_affected (`{expected_state}`)"
                );
            }
        }
    }

    #[test]
    fn cyclonedx_baseline_maps_all_justifications_and_sanitizes_detail() {
        use uirapia_core::{Baseline, BaselineEntry, SbomReport};

        let justification_cases = [
            ("component_not_present", Some("code_not_present")),
            ("vulnerable_code_not_present", Some("code_not_present")),
            ("code_not_present", Some("code_not_present")),
            (
                "vulnerable_code_not_in_execute_path: unused route",
                Some("code_not_reachable"),
            ),
            ("code_not_reachable", Some("code_not_reachable")),
            (
                "vulnerable_code_cannot_be_controlled_by_adversary | static arg",
                Some("requires_configuration"),
            ),
            ("requires_configuration", Some("requires_configuration")),
            ("requires_dependency", Some("requires_dependency")),
            ("requires_environment", Some("requires_environment")),
            ("protected_by_compiler", Some("protected_by_compiler")),
            ("protected_at_runtime", Some("protected_at_runtime")),
            ("protected_at_perimeter", Some("protected_at_perimeter")),
            (
                "inline_mitigations_already_exist: sanitized before sink",
                Some("protected_by_mitigating_control"),
            ),
            (
                "protected_by_mitigating_control",
                Some("protected_by_mitigating_control"),
            ),
            ("internal dev-only fixture without token", None),
        ];

        for (raw_just, expected_just) in justification_cases {
            let fp = "b".repeat(64);
            let report = SbomReport::new(
                Vec::new(),
                vec![sample_sbom_vuln(
                    "CVE-2024-0002",
                    "pkg:npm/lodash@4.17.20",
                    "lodash",
                    "npm",
                    "package-lock.json",
                    true,
                    &fp,
                )],
            );
            let bl = Baseline::new(
                vec![BaselineEntry::new(
                    fp,
                    "UIRAPIA-SCA-001".to_string(),
                    "not_affected".to_string(),
                    raw_just.to_string(),
                )],
                Vec::new(),
            );
            let bom = build_cyclonedx_bom_with_baseline(
                "repo",
                &report,
                true,
                Some(&bl),
                "0.3.0",
                Some("2026-12-14T00:00:00Z"),
            );
            let vulns = bom.vulnerabilities.unwrap_or_default();
            let actual_just = vulns
                .first()
                .and_then(|v| v.analysis.justification.as_deref());
            assert_eq!(
                actual_just, expected_just,
                "failed justification mapping for `{raw_just}`"
            );
            if let Some(j) = actual_just {
                assert!(CDX_VALID_JUSTIFICATIONS.contains(&j));
            }
        }
    }

    #[test]
    fn cyclonedx_baseline_sanitizes_detail_and_uses_fallback() {
        use uirapia_core::{Baseline, BaselineEntry, SbomReport};

        let fp_ansi = "c".repeat(64);
        let fp_empty = "d".repeat(64);
        let report_detail = SbomReport::new(
            Vec::new(),
            vec![
                sample_sbom_vuln(
                    "CVE-2024-0003",
                    "pkg:pypi/requests@2.30.0",
                    "requests",
                    "pypi",
                    "requirements.txt",
                    true,
                    &fp_ansi,
                ),
                sample_sbom_vuln(
                    "CVE-2024-0004",
                    "pkg:pypi/pyyaml@5.3.1",
                    "PyYAML",
                    "pypi",
                    "requirements.txt",
                    true,
                    &fp_empty,
                ),
            ],
        );
        let bl_detail = Baseline::new(
            vec![
                BaselineEntry::new(
                    fp_ansi,
                    "UIRAPIA-SCA-001".to_string(),
                    "fixed".to_string(),
                    "\x1b[31mPatched\u{202E}\x1b[0m downstream".to_string(),
                ),
                BaselineEntry::new(
                    fp_empty,
                    "UIRAPIA-SCA-001".to_string(),
                    "false_positive".to_string(),
                    "\x1b[31m\x1b[0m   \t".to_string(),
                ),
            ],
            Vec::new(),
        );
        let bom_detail = build_cyclonedx_bom_with_baseline(
            "repo",
            &report_detail,
            true,
            Some(&bl_detail),
            "0.3.0",
            Some("2026-12-14T00:00:00Z"),
        );
        let vulns_detail = bom_detail.vulnerabilities.unwrap_or_default();
        assert_eq!(
            vulns_detail
                .first()
                .and_then(|v| v.analysis.detail.as_deref()),
            Some("Patched downstream")
        );
        assert!(
            vulns_detail
                .get(1)
                .and_then(|v| v.analysis.detail.as_deref())
                .is_some_and(|d| !d.trim().is_empty())
        );
    }

    fn build_precedence_baseline() -> uirapia_core::Baseline {
        use uirapia_core::{Baseline, BaselineEntry};

        let fp_exact = "1".repeat(64);
        let fp_cargo_openssl = "2".repeat(64);
        let fp_unreachable_override = "7".repeat(64);

        let openvex_json = format!(
            r#"{{
              "@context": "https://openvex.dev/ns/v0.2.0",
              "statements": [
                {{
                  "vulnerability": {{ "name": "CVE-2023-2650" }},
                  "products": [{{ "@id": "pkg:cargo/openssl@0.10.50" }}],
                  "status": "affected",
                  "action_statement": "Conflicting PURL rule that must lose to fingerprint entry"
                }},
                {{
                  "vulnerability": {{ "name": "CVE-2023-2650" }},
                  "products": [{{ "@id": "pkg:cargo/openssl@0.10.50" }}],
                  "status": "fixed",
                  "status_notes": "Backported patch applied (uirapia fingerprint: {fp_exact})"
                }},
                {{
                  "vulnerability": {{ "name": "CVE-2023-2650" }},
                  "products": [{{ "@id": "pkg:cargo/openssl@0.10.50" }}],
                  "status": "not_affected",
                  "justification": "vulnerable_code_not_in_execute_path",
                  "impact_statement": "Cargo openssl ASN.1 parser disabled (uirapia fingerprint: {fp_cargo_openssl})"
                }},
                {{
                  "vulnerability": {{ "name": "CVE-2024-9999" }},
                  "products": [{{ "@id": "pkg:golang/org-a/auth" }}],
                  "status": "not_affected",
                  "justification": "component_not_present"
                }}
              ]
            }}"#
        );

        let mut bl = Baseline::from_json_str(&openvex_json).unwrap_or_default();
        bl.entries.push(BaselineEntry::new(
            fp_unreachable_override,
            "UIRAPIA-SCA-001".to_string(),
            "affected".to_string(),
            "Loaded dynamically via reflection".to_string(),
        ));
        bl
    }

    fn build_precedence_report() -> uirapia_core::SbomReport {
        use uirapia_core::SbomReport;

        let specs = [
            (
                "CVE-2023-2650",
                "pkg:cargo/openssl@0.10.50",
                "openssl",
                "cargo",
                "Cargo.lock",
                true,
                "1".repeat(64),
            ),
            (
                "CVE-2023-2650",
                "pkg:cargo/openssl@0.10.50",
                "openssl",
                "cargo",
                "alt/Cargo.lock",
                true,
                "2".repeat(64),
            ),
            (
                "CVE-2023-2650",
                "pkg:deb/debian/openssl@0.10.50",
                "openssl",
                "deb",
                "var/lib/dpkg/status",
                true,
                "3".repeat(64),
            ),
            (
                "CVE-2024-9999",
                "pkg:golang/org-b/auth@v1.0.0",
                "org-b/auth",
                "go",
                "go.mod",
                true,
                "4".repeat(64),
            ),
            (
                "CVE-2021-23337",
                "pkg:npm/lodash@4.17.20",
                "lodash",
                "npm",
                "package-lock.json",
                false,
                "5".repeat(64),
            ),
            (
                "CVE-2023-32681",
                "pkg:pypi/requests@2.30.0",
                "requests",
                "pypi",
                "requirements.txt",
                true,
                "6".repeat(64),
            ),
            (
                "CVE-2023-45857",
                "pkg:npm/axios@0.27.2",
                "axios",
                "npm",
                "package-lock.json",
                false,
                "7".repeat(64),
            ),
        ];

        SbomReport::new(
            Vec::new(),
            specs
                .into_iter()
                .map(|(id, purl, pkg, eco, manifest, reachable, fp)| {
                    sample_sbom_vuln(id, purl, pkg, eco, manifest, reachable, &fp)
                })
                .collect(),
        )
    }

    fn build_precedence_fixture() -> (uirapia_core::Baseline, uirapia_core::SbomReport) {
        (build_precedence_baseline(), build_precedence_report())
    }

    #[test]
    fn cyclonedx_baseline_precedence_and_purl_isolation() {
        let (bl, report) = build_precedence_fixture();
        assert_eq!(bl.entries.len(), 3);
        let bom = build_cyclonedx_bom_with_baseline(
            "demo-app",
            &report,
            true,
            Some(&bl),
            "0.3.0",
            Some("2026-12-14T00:00:00Z"),
        );
        let vulns = bom.vulnerabilities.unwrap_or_default();
        assert_eq!(vulns.len(), 7);

        let expected = [
            ("resolved", None),
            ("not_affected", Some("code_not_reachable")),
            ("in_triage", None),
            ("in_triage", None),
            ("not_affected", Some("code_not_reachable")),
            ("in_triage", None),
            ("exploitable", None),
        ];
        for (idx, (exp_state, exp_just)) in expected.iter().enumerate() {
            let actual = vulns.get(idx).map(|v| &v.analysis);
            assert_eq!(
                actual.map(|a| a.state.as_str()),
                Some(*exp_state),
                "unexpected state at index {idx}"
            );
            assert_eq!(
                actual.and_then(|a| a.justification.as_deref()),
                *exp_just,
                "unexpected justification at index {idx}"
            );
        }
    }

    #[test]
    fn cyclonedx_and_openvex_with_vex_roundtrip_parity() {
        use uirapia_core::Baseline;

        let (bl, report) = build_precedence_fixture();
        let ov_doc = build_openvex_document(
            "demo-app",
            &report,
            Some(&bl),
            "0.3.0",
            Some("2026-12-14T00:00:00Z"),
        );
        let ov_json = to_openvex_json_pretty(&ov_doc).unwrap_or_default();
        let rt_bl = Baseline::from_json_str(&ov_json);
        assert!(rt_bl.is_ok());
        let Ok(roundtrip_bl) = rt_bl else { return };

        let cdx_from_ov = build_cyclonedx_bom_with_baseline(
            "demo-app",
            &report,
            true,
            Some(&roundtrip_bl),
            "0.3.0",
            Some("2026-12-14T00:00:00Z"),
        );
        let cdx_vulns = cdx_from_ov.vulnerabilities.unwrap_or_default();
        assert_eq!(cdx_vulns.len(), report.vulnerabilities.len());
        for (ov_stmt, cdx_vuln) in ov_doc.statements.iter().zip(cdx_vulns.iter()) {
            let expected_cdx_state = match ov_stmt.status.as_str() {
                "not_affected" => "not_affected",
                "fixed" => "resolved",
                "under_investigation" => "in_triage",
                _ => "exploitable",
            };
            assert_eq!(cdx_vuln.analysis.state, expected_cdx_state);
            assert!(CDX_VALID_STATES.contains(&cdx_vuln.analysis.state.as_str()));
            if let Some(j) = cdx_vuln.analysis.justification.as_deref() {
                assert_eq!(cdx_vuln.analysis.state, "not_affected");
                assert!(CDX_VALID_JUSTIFICATIONS.contains(&j));
            }
        }
    }

    #[test]
    fn parse_sarif_accepts_oasis_optional_fields_and_spec_defaults() {
        let external_sarif = r#"{
          "version": "2.1.0",
          "runs": [{
            "tool": {
              "driver": {
                "name": "ExternalScanner",
                "rules": [{
                  "id": "EXT-RULE-1",
                  "help": { "text": "Fix EXT-RULE-1" }
                }]
              }
            },
            "results": [
              {
                "ruleIndex": 0,
                "message": { "markdown": "**Markdown** alert body" },
                "locations": [{
                  "logicalLocations": [{ "fullyQualifiedName": "pkg::fn" }]
                }]
              },
              {
                "kind": "informational",
                "message": { "text": "Info without ruleId or startLine" },
                "locations": [{
                  "physicalLocation": {
                    "artifactLocation": { "uri": "src/info.rs" },
                    "region": { "startColumn": 3 }
                  }
                }]
              }
            ]
          }]
        }"#;
        let parsed = parse_sarif_json(external_sarif);
        assert!(
            parsed.is_ok(),
            "expected optional OASIS SARIF fields to parse: {parsed:?}"
        );
        let Ok(log) = parsed else { return };
        let findings = sarif_to_findings(&log);
        assert_eq!(findings.len(), 2);
        if let Some(first) = findings.first() {
            assert_eq!(first.rule_id, "EXT-RULE-1");
            assert_eq!(first.severity, Severity::Medium);
            assert_eq!(first.message, "**Markdown** alert body");
            assert_eq!(first.remediation.as_deref(), Some("Fix EXT-RULE-1"));
        }
        if let Some(second) = findings.get(1) {
            assert_eq!(second.rule_id, "unknown-rule");
            assert_eq!(second.severity, Severity::Info);
            assert_eq!(second.path, PathBuf::from("src/info.rs"));
            assert_eq!(second.start, SourcePosition::from_1_based(1, 3));
        }
    }

    const SAMPLE_RICH_MERGE_LOG_A: &str = r#"{
              "version": "2.1.0",
              "runs": [{
                "tool": {
                  "driver": {
                    "name": "ExtMerge",
                    "rules": [{ "id": "R-A", "shortDescription": { "text": "Rule A" } }]
                  }
                },
                "invocations": [{ "executionSuccessful": true }],
                "automationDetails": { "id": "nightly/1" },
                "results": [
                  {
                    "ruleId": "R-1",
                    "level": "warning",
                    "rank": 7.5,
                    "message": { "text": "First distinct issue" },
                    "locations": [{
                      "physicalLocation": {
                        "artifactLocation": { "uri": "src\\app.rs" },
                        "region": { "startLine": 10, "startColumn": 2 }
                      }
                    }],
                    "codeFlows": [{
                      "threadFlows": [{
                        "locations": [{
                          "location": {
                            "physicalLocation": {
                              "artifactLocation": { "uri": "src/source.rs" },
                              "region": { "startLine": 1 }
                            }
                          }
                        }]
                      }]
                    }],
                    "relatedLocations": [{
                      "id": 1,
                      "message": { "text": "Related sink" },
                      "physicalLocation": {
                        "artifactLocation": { "uri": "src/sink.rs" },
                        "region": { "startLine": 25 }
                      }
                    }],
                    "suppressions": [{ "kind": "inSource" }]
                  },
                  {
                    "ruleId": "R-1",
                    "level": "warning",
                    "message": { "text": "Second distinct issue" },
                    "locations": [{
                      "physicalLocation": {
                        "artifactLocation": { "uri": "src/app.rs" },
                        "region": { "startLine": 10, "startColumn": 2 }
                      }
                    }]
                  },
                  {
                    "ruleId": "R-1",
                    "level": "warning",
                    "message": { "text": "First distinct issue" },
                    "locations": [{
                      "physicalLocation": {
                        "artifactLocation": { "uri": "./src/app.rs" },
                        "region": { "startLine": 10, "startColumn": 2 }
                      }
                    }]
                  }
                ]
              }]
            }"#;

    const SAMPLE_RICH_MERGE_LOG_B: &str = r#"{
              "version": "2.1.0",
              "runs": [{
                "tool": {
                  "driver": {
                    "name": "ExtMerge",
                    "rules": [{ "id": "R-B", "shortDescription": { "text": "Rule B" } }]
                  }
                },
                "invocations": [{ "executionSuccessful": false }],
                "results": [
                  {
                    "ruleId": "R-1",
                    "level": "warning",
                    "message": { "text": "First distinct issue" },
                    "locations": [{
                      "physicalLocation": {
                        "artifactLocation": { "uri": "file://src/app.rs" },
                        "region": { "startLine": 10, "startColumn": 2 }
                      }
                    }]
                  },
                  {
                    "ruleIndex": 0,
                    "level": "error",
                    "message": { "text": "Rule index remapped" },
                    "locations": [{
                      "physicalLocation": {
                        "artifactLocation": { "uri": "src/b.rs" },
                        "region": { "startLine": 4 }
                      }
                    }]
                  }
                ]
              }]
            }"#;

    #[test]
    fn merge_sarif_preserves_unfingerprinted_distinct_findings_cross_os_uris_and_rich_fields() {
        let (log_a, log_b) = (
            parse_sarif_json(SAMPLE_RICH_MERGE_LOG_A),
            parse_sarif_json(SAMPLE_RICH_MERGE_LOG_B),
        );
        assert!(log_a.is_ok() && log_b.is_ok());
        let (Ok(a), Ok(b)) = (log_a, log_b) else {
            return;
        };
        let merged = merge_sarif_logs(&[a, b], "0.3.0");
        let val: serde_json::Value = serde_json::to_value(&merged).unwrap_or_default();
        let results = val
            .pointer("/runs/0/results")
            .and_then(serde_json::Value::as_array);
        assert_eq!(results.map_or(0, Vec::len), 3);
        assert_eq!(
            val.pointer("/runs/0/invocations")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len),
            2
        );
        assert_eq!(
            val.pointer("/runs/0/automationDetails/id")
                .and_then(serde_json::Value::as_str),
            Some("nightly/1")
        );
        assert_eq!(
            val.pointer("/runs/0/results/0/rank")
                .and_then(serde_json::Value::as_f64),
            Some(7.5)
        );
        assert_eq!(
            val.pointer("/runs/0/results/0/codeFlows/0/threadFlows/0/locations/0/location/physicalLocation/artifactLocation/uri")
                .and_then(serde_json::Value::as_str),
            Some("src/source.rs")
        );
        assert_eq!(
            val.pointer("/runs/0/results/0/relatedLocations/0/id")
                .and_then(serde_json::Value::as_u64),
            Some(1)
        );
        assert_eq!(
            val.pointer("/runs/0/results/0/suppressions/0/kind")
                .and_then(serde_json::Value::as_str),
            Some("inSource")
        );
        assert_eq!(
            val.pointer("/runs/0/results/2/ruleIndex")
                .and_then(serde_json::Value::as_u64),
            Some(1)
        );
        assert_eq!(
            val.pointer("/runs/0/results/2/ruleId")
                .and_then(serde_json::Value::as_str),
            Some("R-B")
        );
    }

    #[test]
    fn findings_to_sarif_percent_encodes_uris_and_roundtrips_owasp_and_remediation() {
        let mut f = Finding::new(
            "UIRAPIA-PY-002".to_string(),
            EngineKind::Sast,
            Severity::High,
            Confidence::High,
            "SQL injection".to_string(),
            PathBuf::from("dir with spaces/file#1?v=2%a/café.py"),
            SourcePosition::from_1_based(12, 4),
            compute_fingerprint(
                "UIRAPIA-PY-002",
                "dir with spaces/file#1?v=2%a/café.py",
                "q",
            ),
        );
        f.owasp = Some("A03:2021".to_string());
        f.remediation = Some("Use parameterized queries".to_string());

        let log = findings_to_sarif(std::slice::from_ref(&f), &[], "0.3.0");
        let val: serde_json::Value = serde_json::to_value(&log).unwrap_or_default();
        assert_eq!(
            val.pointer("/runs/0/results/0/locations/0/physicalLocation/artifactLocation/uri")
                .and_then(serde_json::Value::as_str),
            Some("dir%20with%20spaces/file%231%3Fv%3D2%25a/caf%C3%A9.py")
        );
        assert_eq!(
            val.pointer("/runs/0/results/0/properties/owasp")
                .and_then(serde_json::Value::as_str),
            Some("A03:2021")
        );
        assert_eq!(
            val.pointer("/runs/0/results/0/properties/remediation")
                .and_then(serde_json::Value::as_str),
            Some("Use parameterized queries")
        );

        let rt = sarif_to_findings(&log);
        assert_eq!(rt.len(), 1);
        if let Some(got) = rt.first() {
            assert_eq!(
                got.path,
                PathBuf::from("dir with spaces/file#1?v=2%a/café.py")
            );
            assert_eq!(got.owasp.as_deref(), Some("A03:2021"));
            assert_eq!(
                got.remediation.as_deref(),
                Some("Use parameterized queries")
            );
        }
    }

    #[test]
    fn sarif_with_chains_emits_related_locations_properties_and_survives_merge() {
        let mut infra = Finding::new(
            "UIRAPIA-K8S-003".to_string(),
            EngineKind::Iac,
            Severity::Medium,
            Confidence::High,
            "Runs as root".to_string(),
            PathBuf::from("k8s/deploy.yaml"),
            SourcePosition::from_1_based(12, 3),
            "1".repeat(64),
        );
        infra.cwe = CweId::new(250);
        let mut sink = Finding::new(
            "UIRAPIA-RB-004".to_string(),
            EngineKind::Sast,
            Severity::Medium,
            Confidence::Medium,
            "Unescaped HTML".to_string(),
            PathBuf::from("app.rb"),
            SourcePosition::from_1_based(4, 5),
            "2".repeat(64),
        );
        sink.cwe = CweId::new(79);
        let isolated = Finding::new(
            "UIRAPIA-GO-003".to_string(),
            EngineKind::Sast,
            Severity::Medium,
            Confidence::Low,
            "Weak hash".to_string(),
            PathBuf::from("services/other/hash.go"),
            SourcePosition::one(),
            "3".repeat(64),
        );

        let mut findings = vec![infra, sink, isolated];
        let chains = uirapia_core::correlate_attack_chains(
            &mut findings,
            uirapia_core::ChainCorrelationConfig::default(),
        );
        assert_eq!(chains.len(), 1);

        let log = findings_to_sarif_with_chains(&findings, &[], &chains, &[], "0.3.0");
        let val: serde_json::Value = serde_json::to_value(&log).unwrap_or_default();
        let rel = "/runs/0/results/0/relatedLocations/0";
        assert_eq!(
            val.pointer("/runs/0/properties/attack_chains")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(1)
        );
        assert_eq!(
            val.pointer(&format!("{rel}/id"))
                .and_then(serde_json::Value::as_u64),
            Some(1)
        );
        assert_eq!(
            val.pointer(&format!("{rel}/physicalLocation/artifactLocation/uri"))
                .and_then(serde_json::Value::as_str),
            Some("app.rb")
        );
        assert_eq!(
            val.pointer(&format!("{rel}/physicalLocation/region/startLine"))
                .and_then(serde_json::Value::as_u64),
            Some(4)
        );
        assert_eq!(
            val.pointer(&format!("{rel}/physicalLocation/region/startColumn"))
                .and_then(serde_json::Value::as_u64),
            Some(5)
        );
        assert!(
            val.pointer(&format!("{rel}/message/text"))
                .and_then(serde_json::Value::as_str)
                .is_some_and(|msg| msg.contains("UIRAPIA-RB-004"))
        );
        assert_eq!(
            val.pointer("/runs/0/results/0/properties/attack_chains")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(1)
        );
        assert!(val.pointer("/runs/0/results/2/relatedLocations").is_none());
        assert!(
            val.pointer("/runs/0/results/2/properties/attack_chains")
                .is_none()
        );

        let merged = merge_sarif_logs(&[log], "0.3.0");
        let merged_val: serde_json::Value = serde_json::to_value(&merged).unwrap_or_default();
        assert_eq!(
            merged_val
                .pointer("/runs/0/results/0/relatedLocations")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(1)
        );
        assert_eq!(
            merged_val
                .pointer("/runs/0/properties/attack_chains")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(1)
        );
    }

    #[test]
    fn sarif_without_chains_omits_run_properties() {
        let f = Finding::new(
            "UIRAPIA-GO-003".to_string(),
            EngineKind::Sast,
            Severity::Medium,
            Confidence::Low,
            "Weak hash".to_string(),
            PathBuf::from("hash.go"),
            SourcePosition::one(),
            "4".repeat(64),
        );
        let log = findings_to_sarif_with_chains(&[f], &[], &[], &[], "0.3.0");
        let val: serde_json::Value = serde_json::to_value(&log).unwrap_or_default();
        assert!(val.pointer("/runs/0/properties").is_none());
    }

    fn mk_log_with_run_extra(extra: &[(&str, serde_json::Value)]) -> SarifLog {
        let mut log = findings_to_sarif(&[], &[], "0.3.0");
        if let Some(run) = log.runs.first_mut() {
            for (k, v) in extra {
                run.extra.insert((*k).to_string(), v.clone());
            }
        }
        log
    }

    #[test]
    fn merge_sarif_logs_merges_and_deduplicates_run_properties_and_attack_chains() {
        let c1 = serde_json::json!({ "attack_chain_id": "CHAIN-1", "title": "one" });
        let c_shared = serde_json::json!({ "attack_chain_id": "CHAIN-S", "title": "shared" });
        let c_shared_dup = serde_json::json!({ "attack_chain_id": "CHAIN-S", "title": "dup" });
        let c2 = serde_json::json!({ "attack_chain_id": "CHAIN-2", "title": "two" });
        let c_no_id = serde_json::json!({ "title": "no-id" });
        let c_empty_id = serde_json::json!({ "attack_chain_id": "", "title": "empty-id" });

        let log_a = mk_log_with_run_extra(&[
            ("automationDetails", serde_json::json!({ "id": "run-a" })),
            (
                "properties",
                serde_json::json!({
                    "attack_chains": [c1, c_shared, c_no_id, c_empty_id],
                    "team": "alpha"
                }),
            ),
        ]);
        let log_b = mk_log_with_run_extra(&[
            ("automationDetails", serde_json::json!({ "id": "run-b" })),
            (
                "properties",
                serde_json::json!({
                    "attack_chains": [c_shared_dup, c2, c_no_id, c_empty_id],
                    "team": "beta",
                    "region": "us-east"
                }),
            ),
        ]);
        let merged = merge_sarif_logs(&[log_a, log_b], "0.3.0");
        let run0 = merged.runs.first();
        assert_eq!(
            run0.and_then(|r| r.extra.get("automationDetails")),
            Some(&serde_json::json!({ "id": "run-a" }))
        );
        let props = run0.and_then(|r| r.extra.get("properties"));
        assert_eq!(
            props.and_then(|p| p.get("team")),
            Some(&serde_json::json!("alpha"))
        );
        assert_eq!(
            props.and_then(|p| p.get("region")),
            Some(&serde_json::json!("us-east"))
        );
        let merged_chains = props
            .and_then(|p| p.get("attack_chains"))
            .and_then(serde_json::Value::as_array);
        assert_eq!(
            merged_chains.map(Vec::as_slice),
            Some([c1, c_shared, c_no_id, c_empty_id, c2].as_slice())
        );
    }

    #[test]
    fn merge_sarif_logs_handles_absent_and_non_object_run_properties() {
        let c1 = serde_json::json!({ "attack_chain_id": "CHAIN-1", "title": "one" });
        let chain_len = |log: &SarifLog| {
            log.runs
                .first()
                .and_then(|r| r.extra.get("properties"))
                .and_then(|p| p.get("attack_chains"))
                .and_then(serde_json::Value::as_array)
                .map(Vec::len)
        };
        let log_no_props = mk_log_with_run_extra(&[]);
        let log_with_chains =
            mk_log_with_run_extra(&[("properties", serde_json::json!({ "attack_chains": [c1] }))]);
        assert_eq!(
            chain_len(&merge_sarif_logs(
                &[log_no_props, log_with_chains.clone()],
                "0.3.0"
            )),
            Some(1)
        );

        let log_team_only =
            mk_log_with_run_extra(&[("properties", serde_json::json!({ "team": "only" }))]);
        let merged_team = merge_sarif_logs(&[log_team_only, log_with_chains.clone()], "0.3.0");
        assert_eq!(
            merged_team
                .runs
                .first()
                .and_then(|r| r.extra.get("properties"))
                .and_then(|p| p.get("team")),
            Some(&serde_json::json!("only"))
        );
        assert_eq!(chain_len(&merged_team), Some(1));

        let log_null = mk_log_with_run_extra(&[("properties", serde_json::Value::Null)]);
        assert_eq!(
            chain_len(&merge_sarif_logs(
                &[log_null.clone(), log_with_chains.clone()],
                "0.3.0"
            )),
            Some(1)
        );
        assert_eq!(
            chain_len(&merge_sarif_logs(&[log_with_chains, log_null], "0.3.0")),
            Some(1)
        );
        let log_scalar = mk_log_with_run_extra(&[("properties", serde_json::json!("raw"))]);
        assert_eq!(
            merge_sarif_logs(&[log_scalar], "0.3.0")
                .runs
                .first()
                .and_then(|r| r.extra.get("properties")),
            Some(&serde_json::json!("raw"))
        );
    }

    #[test]
    fn sarif_emits_dependency_scope_property_when_present() {
        let mut f = Finding::new(
            "UIRAPIA-SCA-001".to_string(),
            EngineKind::Sca,
            Severity::High,
            Confidence::High,
            "vuln".to_string(),
            PathBuf::from("composer.lock"),
            SourcePosition::from_1_based(1, 1),
            "b".repeat(64),
        );
        f.dependency_scope = Some(uirapia_core::DependencyScope::Dev);
        let res = finding_to_sarif_result_with_chains(&f, &HashMap::new());
        assert_eq!(
            res.properties.get("dependency_scope"),
            Some(&serde_json::json!("dev"))
        );
        f.dependency_scope = None;
        let res_none = finding_to_sarif_result_with_chains(&f, &HashMap::new());
        assert!(!res_none.properties.contains_key("dependency_scope"));
    }

    fn mk_sarif_result(
        rule_id: Option<&str>,
        rule_index: Option<usize>,
        uri: &str,
        line: usize,
        msg: &str,
        fps: &[(&str, &str)],
        suppressed: bool,
    ) -> SarifResult {
        let mut partial_fingerprints = BTreeMap::new();
        for (k, v) in fps {
            partial_fingerprints.insert((*k).to_string(), (*v).to_string());
        }
        SarifResult {
            rule_id: rule_id.map(str::to_string),
            rule_index,
            level: Some("error".to_string()),
            message: SarifMessage::from_text(msg),
            locations: vec![SarifLocation {
                physical_location: Some(SarifPhysicalLocation {
                    artifact_location: Some(SarifArtifactLocation {
                        uri: Some(uri.to_string()),
                        ..SarifArtifactLocation::default()
                    }),
                    region: Some(SarifRegion {
                        start_line: Some(line),
                        start_column: Some(1),
                        ..SarifRegion::default()
                    }),
                    ..SarifPhysicalLocation::default()
                }),
                ..SarifLocation::default()
            }],
            suppressions: if suppressed {
                vec![serde_json::json!({"kind": "external"})]
            } else {
                Vec::new()
            },
            partial_fingerprints,
            ..SarifResult::default()
        }
    }

    fn mk_sarif_log(rules: Vec<&str>, results: Vec<SarifResult>) -> SarifLog {
        SarifLog {
            schema: SARIF_SCHEMA_URL.to_string(),
            version: SARIF_VERSION.to_string(),
            runs: vec![SarifRun {
                tool: SarifTool {
                    driver: SarifDriver {
                        name: "TestTool".to_string(),
                        version: Some("1.0.0".to_string()),
                        information_uri: None,
                        rules: rules
                            .into_iter()
                            .map(|id| SarifReportingDescriptor {
                                id: id.to_string(),
                                ..SarifReportingDescriptor::default()
                            })
                            .collect(),
                        extra: BTreeMap::new(),
                    },
                    extra: BTreeMap::new(),
                },
                results,
                invocations: Vec::new(),
                extra: BTreeMap::new(),
            }],
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn diff_sarif_logs_handles_v2_line_shift_v1_fallback_and_unchanged() {
        let v2 = "a".repeat(64);
        let v1 = "b".repeat(64);
        let old_v2 = mk_sarif_log(
            vec!["UIRAPIA-PY-001"],
            vec![mk_sarif_result(
                Some("UIRAPIA-PY-001"),
                None,
                "app.py",
                10,
                "shell",
                &[("uirapia/v2", &v2)],
                false,
            )],
        );
        let new_shifted = mk_sarif_log(
            vec!["UIRAPIA-PY-001"],
            vec![mk_sarif_result(
                Some("UIRAPIA-PY-001"),
                None,
                "app.py",
                42,
                "shell",
                &[("uirapia/v2", &v2)],
                false,
            )],
        );
        let d_shift = diff_sarif_logs(&old_v2, &new_shifted, "0.4.0");
        assert_eq!(d_shift.unchanged_count, 1);
        assert_eq!(d_shift.new_findings.len(), 0);
        assert_eq!(d_shift.resolved_findings.len(), 0);

        let old_v1 = mk_sarif_log(
            vec!["UIRAPIA-PY-001"],
            vec![mk_sarif_result(
                Some("UIRAPIA-PY-001"),
                None,
                "app.py",
                10,
                "shell",
                &[("uirapia/v1", &v1)],
                false,
            )],
        );
        let new_v2_v1 = mk_sarif_log(
            vec!["UIRAPIA-PY-001"],
            vec![mk_sarif_result(
                Some("UIRAPIA-PY-001"),
                None,
                "app.py",
                20,
                "shell",
                &[("uirapia/v2", &v2), ("uirapia/v1", &v1)],
                false,
            )],
        );
        let d_fwd = diff_sarif_logs(&old_v1, &new_v2_v1, "0.4.0");
        assert_eq!(d_fwd.unchanged_count, 1);
        assert_eq!(d_fwd.new_findings.len(), 0);
        assert_eq!(d_fwd.resolved_findings.len(), 0);

        let d_rev = diff_sarif_logs(&new_v2_v1, &old_v1, "0.4.0");
        assert_eq!(d_rev.unchanged_count, 1);
        assert_eq!(d_rev.new_findings.len(), 0);
        assert_eq!(d_rev.resolved_findings.len(), 0);
    }

    #[test]
    fn diff_sarif_logs_handles_unfingerprinted_suppressions_rule_index_and_empty_runs() {
        let old = mk_sarif_log(
            vec!["R-OLD", "R-SUP"],
            vec![
                mk_sarif_result(
                    Some("R-OLD"),
                    None,
                    "a.py",
                    1,
                    "alpha   beta",
                    &[("uirapia/v2", "   ")],
                    false,
                ),
                mk_sarif_result(
                    Some("R-SUP"),
                    None,
                    "b.py",
                    2,
                    "was suppressed",
                    &[("uirapia/v2", &"c".repeat(64))],
                    true,
                ),
                mk_sarif_result(
                    Some("R-OLD"),
                    None,
                    "gone.py",
                    5,
                    "resolved",
                    &[("uirapia/v2", &"d".repeat(64))],
                    false,
                ),
            ],
        );
        let new = mk_sarif_log(
            vec!["R-OLD", "R-SUP"],
            vec![
                mk_sarif_result(Some("R-OLD"), None, "a.py", 1, "alpha beta", &[], false),
                mk_sarif_result(
                    None,
                    Some(1),
                    "b.py",
                    2,
                    "was suppressed",
                    &[("uirapia/v2", &"c".repeat(64))],
                    false,
                ),
                mk_sarif_result(
                    Some("R-OLD"),
                    None,
                    "c.py",
                    3,
                    "newly suppressed",
                    &[("uirapia/v2", &"e".repeat(64))],
                    true,
                ),
            ],
        );
        let d = diff_sarif_logs(&old, &new, "0.4.0");
        assert_eq!(d.unchanged_count, 1);
        assert_eq!(d.new_findings.len(), 1);
        assert_eq!(
            d.new_findings.first().map(|f| f.rule_id.as_str()),
            Some("R-SUP")
        );
        assert_eq!(d.resolved_findings.len(), 1);
        assert_eq!(
            d.resolved_findings.first().map(|f| f.rule_id.as_str()),
            Some("R-OLD")
        );
        let kept = d.new_log.runs.first().and_then(|r| r.results.first());
        assert_eq!(kept.and_then(|r| r.rule_id.as_deref()), Some("R-SUP"));
        assert_eq!(kept.and_then(|r| r.rule_index), Some(1));
    }

    #[test]
    fn diff_sarif_logs_handles_dup_fps_whitespace_rule_id_and_empty_runs() {
        let old = mk_sarif_log(
            vec!["R-OLD"],
            vec![mk_sarif_result(
                Some("R-OLD"),
                None,
                "gone.py",
                5,
                "resolved",
                &[("uirapia/v2", &"d".repeat(64))],
                false,
            )],
        );
        // Duplicate fingerprint key in `partial_fingerprints` must still yield 1 match cleanly.
        let dup_fp_res = mk_sarif_result(
            Some("R-OLD"),
            None,
            "x.py",
            1,
            "dup",
            &[
                ("uirapia/v2", &"f".repeat(64)),
                ("primaryLocationLineHash", &"f".repeat(64)),
            ],
            false,
        );
        assert_eq!(extract_result_identity_keys(&dup_fp_res, &[]).len(), 1);

        // `rule_id` whitespace-only resolves from `rule_index`; empty `runs` builds fallback driver.
        let ws_rule_new = mk_sarif_log(
            vec!["R-IDX"],
            vec![
                mk_sarif_result(Some("   "), Some(0), "z.py", 9, "idx", &[], false),
                mk_sarif_result(None, None, "u.py", 1, "unknown", &[], false),
            ],
        );
        let empty = SarifLog {
            schema: SARIF_SCHEMA_URL.to_string(),
            version: SARIF_VERSION.to_string(),
            runs: Vec::new(),
            extra: BTreeMap::new(),
        };
        let d_ws = diff_sarif_logs(&empty, &ws_rule_new, "0.4.0");
        assert_eq!(
            d_ws.new_log
                .runs
                .first()
                .and_then(|r| r.results.first())
                .and_then(|r| r.rule_id.as_deref()),
            Some("R-IDX")
        );
        assert_eq!(
            d_ws.new_log
                .runs
                .first()
                .and_then(|r| r.results.get(1))
                .and_then(|r| r.rule_id.as_deref()),
            None
        );
        let d_empty = diff_sarif_logs(&old, &empty, "0.4.0");
        assert_eq!(
            d_empty
                .new_log
                .runs
                .first()
                .map(|r| r.tool.driver.name.as_str()),
            Some("Uirapia SARIF Diff")
        );
        assert_eq!(
            d_empty
                .new_log
                .runs
                .first()
                .and_then(|r| r.tool.driver.version.as_deref()),
            Some("0.4.0")
        );
        assert_eq!(d_empty.new_findings.len(), 0);
        assert_eq!(d_empty.resolved_findings.len(), 1);
    }
}
