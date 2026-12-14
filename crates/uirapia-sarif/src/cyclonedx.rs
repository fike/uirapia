// SPDX-License-Identifier: Apache-2.0

//! Native `CycloneDX` 1.6 `JSON` `SBOM` and embedded `VEX` vulnerability serializer.

use serde::{Deserialize, Serialize};
use uirapia_core::{
    Baseline, CweId, SbomComponent, SbomReport, SbomVulnerability, compute_fingerprint,
    current_utc_rfc3339, sanitize_snippet,
};

use crate::openvex::find_baseline_override;

pub const CYCLONEDX_SCHEMA_URL: &str = "http://cyclonedx.org/schema/bom-1.6.schema.json";
pub const CYCLONEDX_SPEC_VERSION: &str = "1.6";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycloneDxBom {
    #[serde(rename = "$schema", default = "default_cdx_schema")]
    pub schema: String,
    pub bom_format: String,
    pub spec_version: String,
    pub serial_number: String,
    pub version: u32,
    pub metadata: CdxMetadata,
    #[serde(default)]
    pub components: Vec<CdxComponent>,
    #[serde(default)]
    pub dependencies: Vec<CdxDependency>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vulnerabilities: Option<Vec<CdxVulnerability>>,
}

fn default_cdx_schema() -> String {
    CYCLONEDX_SCHEMA_URL.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxMetadata {
    pub timestamp: String,
    pub tools: CdxTools,
    pub component: CdxRootComponent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxTools {
    pub components: Vec<CdxToolComponent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxToolComponent {
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxRootComponent {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxComponent {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub name: String,
    pub version: String,
    pub purl: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<CdxProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxProperty {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxDependency {
    #[serde(rename = "ref")]
    pub bom_ref: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxVulnerability {
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    pub id: String,
    pub source: CdxVulnSource,
    pub ratings: Vec<CdxRating>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cwes: Vec<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommendation: Option<String>,
    pub analysis: CdxAnalysis,
    pub affects: Vec<CdxAffect>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<CdxProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxVulnSource {
    pub name: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxRating {
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxAnalysis {
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub justification: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxAffect {
    #[serde(rename = "ref")]
    pub bom_ref: String,
}

pub(crate) fn clean_workspace_slug(workspace_name: &str) -> String {
    let cleaned = sanitize_snippet(workspace_name.trim());
    let slug: String = cleaned
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "workspace".to_string()
    } else {
        trimmed.to_string()
    }
}

fn deterministic_urn_uuid(workspace_slug: &str, report: &SbomReport) -> String {
    let mut seed = String::new();
    for comp in &report.components {
        seed.push_str(&comp.purl);
        seed.push(';');
    }
    for vuln in &report.vulnerabilities {
        seed.push_str(&vuln.fingerprint);
        seed.push(';');
    }
    let hex = compute_fingerprint("cyclonedx-1.6", workspace_slug, &seed);
    let p1 = hex.get(0..8).unwrap_or("00000000");
    let p2 = hex.get(8..12).unwrap_or("0000");
    let p3 = hex.get(13..16).unwrap_or("000");
    let variant = match hex.as_bytes().get(16).map(|b| b % 4) {
        Some(0) => '8',
        Some(1) => '9',
        Some(2) => 'a',
        _ => 'b',
    };
    let p4 = hex.get(17..20).unwrap_or("000");
    let p5 = hex.get(20..32).unwrap_or("000000000000");
    format!("urn:uuid:{p1}-{p2}-4{p3}-{variant}{p4}-{p5}")
}

fn map_cdx_component(comp: &SbomComponent) -> CdxComponent {
    let mut props = vec![CdxProperty {
        name: "uirapia:ecosystem".to_string(),
        value: sanitize_snippet(&comp.ecosystem),
    }];
    for manifest in &comp.manifest_paths {
        props.push(CdxProperty {
            name: "uirapia:manifest".to_string(),
            value: sanitize_snippet(manifest),
        });
    }
    CdxComponent {
        kind: "library".to_string(),
        bom_ref: comp.purl.clone(),
        group: comp.group.as_deref().map(sanitize_snippet),
        name: sanitize_snippet(&comp.name),
        version: sanitize_snippet(&comp.version),
        purl: comp.purl.clone(),
        properties: props,
    }
}

const CDX_JUSTIFICATION_MAPPINGS: &[(&str, &str)] = &[
    ("component_not_present", "code_not_present"),
    ("vulnerable_code_not_present", "code_not_present"),
    ("code_not_present", "code_not_present"),
    ("vulnerable_code_not_in_execute_path", "code_not_reachable"),
    ("code_not_reachable", "code_not_reachable"),
    (
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "requires_configuration",
    ),
    ("requires_configuration", "requires_configuration"),
    ("requires_dependency", "requires_dependency"),
    ("requires_environment", "requires_environment"),
    ("protected_by_compiler", "protected_by_compiler"),
    ("protected_at_runtime", "protected_at_runtime"),
    ("protected_at_perimeter", "protected_at_perimeter"),
    (
        "inline_mitigations_already_exist",
        "protected_by_mitigating_control",
    ),
    (
        "protected_by_mitigating_control",
        "protected_by_mitigating_control",
    ),
];

fn map_cdx_analysis_state(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "not_affected" | "suppressed" | "risk_accepted" => "not_affected",
        "fixed" | "resolved" => "resolved",
        "resolved_with_pedigree" => "resolved_with_pedigree",
        "false_positive" => "false_positive",
        "under_investigation" | "in_triage" => "in_triage",
        _ => "exploitable",
    }
}

fn map_cdx_justification(raw: &str) -> Option<&'static str> {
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
    if let Some(exact) = CDX_JUSTIFICATION_MAPPINGS
        .iter()
        .find_map(|&(needle, mapped)| (leading == needle).then_some(mapped))
    {
        return Some(exact);
    }
    CDX_JUSTIFICATION_MAPPINGS
        .iter()
        .find_map(|&(needle, mapped)| lower.contains(needle).then_some(mapped))
}

fn build_cdx_analysis(vuln: &SbomVulnerability, baseline: Option<&Baseline>) -> CdxAnalysis {
    if let Some((raw_status, raw_note)) = find_baseline_override(vuln, baseline) {
        let state = map_cdx_analysis_state(raw_status);
        let justification = (state == "not_affected")
            .then(|| map_cdx_justification(raw_note))
            .flatten()
            .map(str::to_owned);
        let clean_note = sanitize_snippet(raw_note);
        let trimmed_note = clean_note.trim();
        let detail = if trimmed_note.is_empty() {
            format!("Triage override applied from baseline/OpenVEX (`{state}`).")
        } else {
            trimmed_note.to_string()
        };
        return CdxAnalysis {
            state: state.to_string(),
            justification,
            detail: Some(detail),
        };
    }

    if vuln.reachable {
        CdxAnalysis {
            state: "in_triage".to_string(),
            justification: None,
            detail: Some(
                "Package is imported in workspace source files (Uirapia import reachability)."
                    .to_string(),
            ),
        }
    } else {
        CdxAnalysis {
            state: "not_affected".to_string(),
            justification: Some("code_not_reachable".to_string()),
            detail: Some(
                "Package is locked in manifest but not imported in workspace source files."
                    .to_string(),
            ),
        }
    }
}

fn map_cdx_vulnerability(
    vuln: &SbomVulnerability,
    baseline: Option<&Baseline>,
) -> CdxVulnerability {
    let analysis = build_cdx_analysis(vuln, baseline);
    let cwes = vuln.cwe.map(CweId::number).into_iter().collect();
    let mut props = vec![
        CdxProperty {
            name: "uirapia:reachable".to_string(),
            value: vuln.reachable.to_string(),
        },
        CdxProperty {
            name: "uirapia:epss".to_string(),
            value: format!("{:.4}", vuln.epss),
        },
    ];
    if let Some(pct) = vuln.epss_percentile {
        props.push(CdxProperty {
            name: "uirapia:epss_percentile".to_string(),
            value: format!("{pct:.4}"),
        });
    }
    props.push(CdxProperty {
        name: "uirapia:kev".to_string(),
        value: vuln.kev.to_string(),
    });
    props.push(CdxProperty {
        name: "uirapia:fingerprint".to_string(),
        value: vuln.fingerprint.clone(),
    });
    let clean_id = sanitize_snippet(&vuln.id);
    let fp12 = vuln.fingerprint.get(..12).unwrap_or(&vuln.fingerprint);
    CdxVulnerability {
        bom_ref: format!("vuln:{clean_id}:{}:{fp12}", vuln.purl),
        id: clean_id.clone(),
        source: CdxVulnSource {
            name: "OSV".to_string(),
            url: "https://osv.dev/".to_string(),
        },
        ratings: vec![CdxRating {
            severity: vuln.severity.as_str().to_string(),
        }],
        cwes,
        description: (!vuln.summary.is_empty()).then(|| sanitize_snippet(&vuln.summary)),
        recommendation: Some(format!(
            "Upgrade `{}` from `{}` to `{}` or newer to remediate {clean_id}.",
            sanitize_snippet(&vuln.package_name),
            sanitize_snippet(&vuln.installed_version),
            sanitize_snippet(&vuln.fixed_version)
        )),
        analysis,
        affects: vec![CdxAffect {
            bom_ref: vuln.purl.clone(),
        }],
        properties: props,
    }
}

/// Builds a `CycloneDX` 1.6 `JSON` document from a workspace [`SbomReport`], applying optional
/// [`Baseline`] / `OpenVEX` triage overrides to embedded `VEX` analysis entries when
/// `include_vulns == true`.
pub fn build_cyclonedx_bom_with_baseline(
    workspace_name: &str,
    report: &SbomReport,
    include_vulns: bool,
    baseline: Option<&Baseline>,
    tool_version: &str,
    timestamp_override: Option<&str>,
) -> CycloneDxBom {
    let slug = clean_workspace_slug(workspace_name);
    let root_ref = format!("pkg:generic/{slug}");
    let timestamp = timestamp_override.map_or_else(current_utc_rfc3339, str::to_owned);
    let serial_number = deterministic_urn_uuid(&slug, report);

    let components: Vec<CdxComponent> = report.components.iter().map(map_cdx_component).collect();
    let root_deps: Vec<String> = components.iter().map(|c| c.bom_ref.clone()).collect();
    let mut dependencies = Vec::with_capacity(components.len() + 1);
    dependencies.push(CdxDependency {
        bom_ref: root_ref.clone(),
        depends_on: root_deps,
    });
    for comp in &components {
        dependencies.push(CdxDependency {
            bom_ref: comp.bom_ref.clone(),
            depends_on: Vec::new(),
        });
    }

    let vulnerabilities = include_vulns.then(|| {
        report
            .vulnerabilities
            .iter()
            .map(|vuln| map_cdx_vulnerability(vuln, baseline))
            .collect()
    });

    CycloneDxBom {
        schema: CYCLONEDX_SCHEMA_URL.to_string(),
        bom_format: "CycloneDX".to_string(),
        spec_version: CYCLONEDX_SPEC_VERSION.to_string(),
        serial_number,
        version: 1,
        metadata: CdxMetadata {
            timestamp,
            tools: CdxTools {
                components: vec![CdxToolComponent {
                    kind: "application".to_string(),
                    name: "uirapia".to_string(),
                    version: tool_version.to_string(),
                }],
            },
            component: CdxRootComponent {
                kind: "application".to_string(),
                bom_ref: root_ref,
                name: slug,
            },
        },
        components,
        dependencies,
        vulnerabilities,
    }
}

/// Builds a `CycloneDX` 1.6 `JSON` document from a workspace [`SbomReport`] without baseline
/// overrides.
pub fn build_cyclonedx_bom(
    workspace_name: &str,
    report: &SbomReport,
    include_vulns: bool,
    tool_version: &str,
    timestamp_override: Option<&str>,
) -> CycloneDxBom {
    build_cyclonedx_bom_with_baseline(
        workspace_name,
        report,
        include_vulns,
        None,
        tool_version,
        timestamp_override,
    )
}

pub fn to_cyclonedx_json_pretty(bom: &CycloneDxBom) -> Result<String, String> {
    serde_json::to_string_pretty(bom).map_err(|err| format!("CycloneDX serialization error: {err}"))
}

pub fn parse_cyclonedx_json(raw: &str) -> Result<CycloneDxBom, String> {
    serde_json::from_str(raw).map_err(|err| format!("invalid CycloneDX JSON: {err}"))
}
