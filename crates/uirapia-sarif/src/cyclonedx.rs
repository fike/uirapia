// SPDX-License-Identifier: Apache-2.0

//! Native `CycloneDX` 1.6 `JSON` `SBOM` and embedded `VEX` vulnerability serializer.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use uirapia_core::{
    Baseline, CweId, ReachabilityProvenance, SbomComponent, SbomExternalReference, SbomHash,
    SbomModelCard, SbomProperty, SbomReport, SbomService, SbomToolComponent, SbomVulnerability,
    VexAuthority, VexPolicy, compute_fingerprint, current_utc_rfc3339, is_valid_omnibor_gitoid,
    sanitize_snippet,
};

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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<CdxService>,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdxHash {
    pub alg: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdxExternalReference {
    #[serde(rename = "type")]
    pub kind: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<CdxHash>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdxModelApproach {
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdxModelDataset {
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdxModelIoFormat {
    pub format: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxModelParameters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approach: Option<CdxModelApproach>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture_family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub datasets: Vec<CdxModelDataset>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<CdxModelIoFormat>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outputs: Vec<CdxModelIoFormat>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxModelCard {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_parameters: Option<CdxModelParameters>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxService {
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticated: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_references: Vec<CdxExternalReference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<CdxProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxToolComponent {
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<CdxHash>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omnibor_id: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_references: Vec<CdxExternalReference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<CdxProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdxRootComponent {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "bom-ref")]
    pub bom_ref: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_references: Vec<CdxExternalReference>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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
    pub hashes: Vec<CdxHash>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omnibor_id: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_references: Vec<CdxExternalReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_card: Option<CdxModelCard>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<CdxProperty>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

fn push_hash_seed(seed: &mut String, hashes: &[SbomHash]) {
    for hash in hashes {
        seed.push_str(&hash.alg);
        seed.push(':');
        seed.push_str(&hash.content);
        seed.push(';');
    }
}

fn push_ext_ref_seed(seed: &mut String, refs: &[SbomExternalReference]) {
    for ext in refs {
        seed.push_str(&ext.kind);
        seed.push(':');
        seed.push_str(&ext.url);
        seed.push(';');
        push_hash_seed(seed, &ext.hashes);
    }
}

fn deterministic_urn_uuid(workspace_slug: &str, report: &SbomReport) -> String {
    let mut seed = String::new();
    for comp in &report.components {
        seed.push_str(&comp.purl);
        seed.push(';');
        if let Some(gitoid) = &comp.omnibor_gitoid {
            seed.push_str(gitoid);
            seed.push(';');
        }
        push_hash_seed(&mut seed, &comp.hashes);
        push_ext_ref_seed(&mut seed, &comp.external_references);
    }
    for svc in &report.services {
        seed.push_str(&svc.bom_ref);
        seed.push(';');
        push_ext_ref_seed(&mut seed, &svc.external_references);
    }
    push_ext_ref_seed(&mut seed, &report.root_external_references);
    for tool in &report.tool_components {
        seed.push_str(&tool.name);
        seed.push(';');
        if let Some(gitoid) = &tool.omnibor_gitoid {
            seed.push_str(gitoid);
            seed.push(';');
        }
        push_hash_seed(&mut seed, &tool.hashes);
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

fn map_cdx_hashes(hashes: &[SbomHash]) -> Vec<CdxHash> {
    hashes
        .iter()
        .filter_map(|h| {
            let alg = sanitize_snippet(h.alg.trim());
            let content = sanitize_snippet(h.content.trim());
            (!alg.is_empty() && !content.is_empty()).then_some(CdxHash { alg, content })
        })
        .collect()
}

fn map_cdx_omnibor_ids(gitoid: Option<&str>) -> Vec<String> {
    gitoid
        .map(str::trim)
        .filter(|g| is_valid_omnibor_gitoid(g))
        .map(|g| vec![g.to_string()])
        .unwrap_or_default()
}

fn map_cdx_external_refs(refs: &[SbomExternalReference]) -> Vec<CdxExternalReference> {
    refs.iter()
        .filter_map(|r| {
            let kind = sanitize_snippet(r.kind.trim());
            let url = sanitize_snippet(r.url.trim());
            if kind.is_empty() || url.is_empty() {
                return None;
            }
            let comment = r
                .comment
                .as_deref()
                .map(str::trim)
                .map(sanitize_snippet)
                .filter(|s| !s.is_empty());
            Some(CdxExternalReference {
                kind,
                url,
                comment,
                hashes: map_cdx_hashes(&r.hashes),
            })
        })
        .collect()
}

fn map_cdx_model_card(card: &SbomModelCard) -> Option<CdxModelCard> {
    if card.is_empty() {
        return None;
    }
    let clean_opt = |opt: Option<&str>| {
        opt.map(str::trim)
            .map(sanitize_snippet)
            .filter(|s| !s.is_empty())
    };
    let approach = clean_opt(card.learning_type.as_deref()).map(|kind| CdxModelApproach { kind });
    let task = card
        .tasks
        .iter()
        .map(|t| sanitize_snippet(t.trim()))
        .find(|t| !t.is_empty());
    let architecture_family = clean_opt(card.architecture_family.as_deref());
    let model_architecture = clean_opt(card.model_architecture.as_deref());
    let datasets: Vec<CdxModelDataset> = card
        .datasets
        .iter()
        .map(|d| sanitize_snippet(d.trim()))
        .filter(|d| !d.is_empty())
        .map(|name| CdxModelDataset {
            kind: "dataset".to_string(),
            name,
        })
        .collect();
    let inputs: Vec<CdxModelIoFormat> = card
        .inputs
        .iter()
        .map(|i| sanitize_snippet(i.trim()))
        .filter(|i| !i.is_empty())
        .map(|format| CdxModelIoFormat { format })
        .collect();
    let outputs: Vec<CdxModelIoFormat> = card
        .outputs
        .iter()
        .map(|o| sanitize_snippet(o.trim()))
        .filter(|o| !o.is_empty())
        .map(|format| CdxModelIoFormat { format })
        .collect();

    if approach.is_none()
        && task.is_none()
        && architecture_family.is_none()
        && model_architecture.is_none()
        && datasets.is_empty()
        && inputs.is_empty()
        && outputs.is_empty()
    {
        return None;
    }

    Some(CdxModelCard {
        model_parameters: Some(CdxModelParameters {
            approach,
            task,
            architecture_family,
            model_architecture,
            datasets,
            inputs,
            outputs,
        }),
    })
}

fn append_dedup_properties(
    props: &mut Vec<CdxProperty>,
    seen: &mut BTreeSet<(String, String)>,
    extra: &[SbomProperty],
) {
    for prop in extra {
        let name = sanitize_snippet(prop.name.trim());
        let value = sanitize_snippet(prop.value.trim());
        if !name.is_empty() && !value.is_empty() && seen.insert((name.clone(), value.clone())) {
            props.push(CdxProperty { name, value });
        }
    }
}

fn map_cdx_component(comp: &SbomComponent) -> CdxComponent {
    let eco = sanitize_snippet(&comp.ecosystem);
    let mut seen = BTreeSet::new();
    let mut props = Vec::new();
    if seen.insert(("uirapia:ecosystem".to_string(), eco.clone())) {
        props.push(CdxProperty {
            name: "uirapia:ecosystem".to_string(),
            value: eco,
        });
    }
    if let Some(dep_scope) = comp.dependency_scope {
        let scope_val = dep_scope.as_str().to_string();
        if seen.insert(("uirapia:dependency_scope".to_string(), scope_val.clone())) {
            props.push(CdxProperty {
                name: "uirapia:dependency_scope".to_string(),
                value: scope_val,
            });
        }
    }
    for manifest in &comp.manifest_paths {
        let clean = sanitize_snippet(manifest);
        if seen.insert(("uirapia:manifest".to_string(), clean.clone())) {
            props.push(CdxProperty {
                name: "uirapia:manifest".to_string(),
                value: clean,
            });
        }
    }
    append_dedup_properties(&mut props, &mut seen, &comp.properties);

    CdxComponent {
        kind: comp.component_type.as_cdx_str().to_string(),
        bom_ref: comp.purl.clone(),
        group: comp.group.as_deref().map(sanitize_snippet),
        name: sanitize_snippet(&comp.name),
        version: sanitize_snippet(&comp.version),
        purl: comp.purl.clone(),
        hashes: map_cdx_hashes(&comp.hashes),
        omnibor_id: map_cdx_omnibor_ids(comp.omnibor_gitoid.as_deref()),
        external_references: map_cdx_external_refs(&comp.external_references),
        model_card: comp.model_card.as_ref().and_then(map_cdx_model_card),
        properties: props,
    }
}

fn map_cdx_service(svc: &SbomService) -> CdxService {
    let mut seen = BTreeSet::new();
    let mut props = Vec::new();
    append_dedup_properties(&mut props, &mut seen, &svc.properties);
    let endpoints: Vec<String> = svc
        .endpoints
        .iter()
        .map(|ep| sanitize_snippet(ep.trim()))
        .filter(|ep| !ep.is_empty())
        .collect();
    CdxService {
        bom_ref: sanitize_snippet(&svc.bom_ref),
        group: svc
            .group
            .as_deref()
            .map(sanitize_snippet)
            .filter(|s| !s.is_empty()),
        name: sanitize_snippet(&svc.name),
        version: svc
            .version
            .as_deref()
            .map(sanitize_snippet)
            .filter(|s| !s.is_empty()),
        description: svc
            .description
            .as_deref()
            .map(sanitize_snippet)
            .filter(|s| !s.is_empty()),
        endpoints,
        authenticated: svc.authenticated,
        external_references: map_cdx_external_refs(&svc.external_references),
        properties: props,
    }
}

fn map_cdx_tool_component(tool: &SbomToolComponent) -> CdxToolComponent {
    let mut seen = BTreeSet::new();
    let mut props = Vec::new();
    append_dedup_properties(&mut props, &mut seen, &tool.properties);
    CdxToolComponent {
        kind: "application".to_string(),
        name: sanitize_snippet(&tool.name),
        version: tool
            .version
            .as_deref()
            .map(sanitize_snippet)
            .unwrap_or_default(),
        description: tool
            .description
            .as_deref()
            .map(sanitize_snippet)
            .filter(|s| !s.is_empty()),
        hashes: map_cdx_hashes(&tool.hashes),
        omnibor_id: map_cdx_omnibor_ids(tool.omnibor_gitoid.as_deref()),
        external_references: map_cdx_external_refs(&tool.external_references),
        properties: props,
    }
}

fn build_cdx_analysis(vuln: &SbomVulnerability, policy: Option<&VexPolicy>) -> CdxAnalysis {
    if let Some(decision) = policy.and_then(|p| p.resolver().resolve_sbom_vulnerability(vuln)) {
        let state = decision.status.as_cyclonedx_state();
        let justification = (state == "not_affected")
            .then_some(decision.justification)
            .flatten()
            .map(|j| j.as_cyclonedx_str().to_string());
        let clean_note = sanitize_snippet(&decision.note);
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

    match vuln.effective_reachability() {
        ReachabilityProvenance::DirectImport => CdxAnalysis {
            state: "in_triage".to_string(),
            justification: None,
            detail: Some(
                "Package is directly imported in workspace source files (Uirapia import reachability)."
                    .to_string(),
            ),
        },
        ReachabilityProvenance::TransitiveImport => CdxAnalysis {
            state: "in_triage".to_string(),
            justification: None,
            detail: Some(
                "Package is not directly imported, but is a transitive dependency of an imported package (Uirapia import reachability)."
                    .to_string(),
            ),
        },
        ReachabilityProvenance::NotImported => CdxAnalysis {
            state: "not_affected".to_string(),
            justification: Some("code_not_reachable".to_string()),
            detail: Some(
                "Package is locked in manifest and not directly imported in workspace source files."
                    .to_string(),
            ),
        },
        _ => CdxAnalysis {
            state: "in_triage".to_string(),
            justification: None,
            detail: Some(
                "Package is present in artifact/image; source reachability was not analyzed."
                    .to_string(),
            ),
        },
    }
}

fn map_cdx_vulnerability(vuln: &SbomVulnerability, policy: Option<&VexPolicy>) -> CdxVulnerability {
    let analysis = build_cdx_analysis(vuln, policy);
    let cwes = vuln.cwe.map(CweId::number).into_iter().collect();
    let reachable_str = match vuln.effective_reachability() {
        ReachabilityProvenance::DirectImport => "true",
        ReachabilityProvenance::TransitiveImport => "transitive",
        ReachabilityProvenance::NotImported => "false",
        _ => "unknown",
    };
    let mut props = vec![
        CdxProperty {
            name: "uirapia:reachable".to_string(),
            value: reachable_str.to_string(),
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
    let clean_fixed = sanitize_snippet(&vuln.fixed_version);
    let recommendation = if clean_fixed.is_empty() || clean_fixed == "999999.0.0" {
        format!(
            "No upstream fix available yet for `{}` (`{}`) ({clean_id}).",
            sanitize_snippet(&vuln.package_name),
            sanitize_snippet(&vuln.installed_version),
        )
    } else {
        format!(
            "Upgrade `{}` from `{}` to `{clean_fixed}` or newer to remediate {clean_id}.",
            sanitize_snippet(&vuln.package_name),
            sanitize_snippet(&vuln.installed_version),
        )
    };
    let fp12 = vuln.fingerprint.get(..12).unwrap_or(&vuln.fingerprint);
    CdxVulnerability {
        bom_ref: format!("vuln:{clean_id}:{}:{fp12}", vuln.purl),
        id: clean_id,
        source: CdxVulnSource {
            name: "OSV".to_string(),
            url: "https://osv.dev/".to_string(),
        },
        ratings: vec![CdxRating {
            severity: vuln.severity.as_str().to_string(),
        }],
        cwes,
        description: (!vuln.summary.is_empty()).then(|| sanitize_snippet(&vuln.summary)),
        recommendation: Some(recommendation),
        analysis,
        affects: vec![CdxAffect {
            bom_ref: vuln.purl.clone(),
        }],
        properties: props,
    }
}

/// Builds a `CycloneDX` 1.6 `JSON` document from a workspace [`SbomReport`], applying an optional
/// multi-source [`VexPolicy`] to embedded `VEX` analysis entries when `include_vulns == true`.
#[must_use]
pub fn build_cyclonedx_bom_with_policy(
    workspace_name: &str,
    report: &SbomReport,
    include_vulns: bool,
    policy: Option<&VexPolicy>,
    tool_version: &str,
    timestamp_override: Option<&str>,
) -> CycloneDxBom {
    let slug = clean_workspace_slug(workspace_name);
    let root_ref = format!("pkg:generic/{slug}");
    let timestamp = timestamp_override.map_or_else(current_utc_rfc3339, str::to_owned);
    let serial_number = deterministic_urn_uuid(&slug, report);

    let components: Vec<CdxComponent> = report.components.iter().map(map_cdx_component).collect();
    let services: Vec<CdxService> = report.services.iter().map(map_cdx_service).collect();
    let mut root_deps: Vec<String> = components.iter().map(|c| c.bom_ref.clone()).collect();
    root_deps.extend(services.iter().map(|s| s.bom_ref.clone()));

    let mut explicit_deps = std::collections::BTreeMap::new();
    for edge in &report.dependencies {
        let mut sorted = edge.depends_on.clone();
        sorted.sort();
        sorted.dedup();
        explicit_deps.insert(edge.parent_ref.as_str(), sorted);
    }

    let mut dependencies = Vec::with_capacity(components.len() + services.len() + 1);
    dependencies.push(CdxDependency {
        bom_ref: root_ref.clone(),
        depends_on: root_deps,
    });
    for comp in &components {
        dependencies.push(CdxDependency {
            bom_ref: comp.bom_ref.clone(),
            depends_on: explicit_deps
                .remove(comp.bom_ref.as_str())
                .unwrap_or_default(),
        });
    }
    for svc in &services {
        dependencies.push(CdxDependency {
            bom_ref: svc.bom_ref.clone(),
            depends_on: explicit_deps
                .remove(svc.bom_ref.as_str())
                .unwrap_or_default(),
        });
    }

    let mut tool_components = Vec::with_capacity(report.tool_components.len() + 1);
    tool_components.push(CdxToolComponent {
        kind: "application".to_string(),
        name: "uirapia".to_string(),
        version: tool_version.to_string(),
        description: None,
        hashes: Vec::new(),
        omnibor_id: Vec::new(),
        external_references: Vec::new(),
        properties: Vec::new(),
    });
    for tool in &report.tool_components {
        tool_components.push(map_cdx_tool_component(tool));
    }

    let vulnerabilities = include_vulns.then(|| {
        report
            .vulnerabilities
            .iter()
            .map(|vuln| map_cdx_vulnerability(vuln, policy))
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
                components: tool_components,
            },
            component: CdxRootComponent {
                kind: "application".to_string(),
                bom_ref: root_ref,
                name: slug,
                external_references: map_cdx_external_refs(&report.root_external_references),
            },
        },
        components,
        services,
        dependencies,
        vulnerabilities,
    }
}

/// Builds a `CycloneDX` 1.6 `JSON` document from a workspace [`SbomReport`], applying optional
/// [`Baseline`] / `OpenVEX` triage overrides to embedded `VEX` analysis entries when
/// `include_vulns == true`.
#[must_use]
pub fn build_cyclonedx_bom_with_baseline(
    workspace_name: &str,
    report: &SbomReport,
    include_vulns: bool,
    baseline: Option<&Baseline>,
    tool_version: &str,
    timestamp_override: Option<&str>,
) -> CycloneDxBom {
    let policy = baseline
        .cloned()
        .map(|bl| VexPolicy::from_baseline(bl, VexAuthority::Local));
    build_cyclonedx_bom_with_policy(
        workspace_name,
        report,
        include_vulns,
        policy.as_ref(),
        tool_version,
        timestamp_override,
    )
}

/// Builds a `CycloneDX` 1.6 `JSON` document from a workspace [`SbomReport`] without baseline
/// overrides.
#[must_use]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_number_and_field_mappers_handle_all_branches() {
        let mut r1 = SbomReport::default();
        let mut c1 = SbomComponent::new(
            "demo".to_string(),
            "1.0.0".to_string(),
            "cargo".to_string(),
            "pkg:cargo/demo@1.0.0".to_string(),
            vec!["Cargo.lock".to_string()],
        );
        c1.hashes
            .push(SbomHash::new("SHA-256".to_string(), "a".repeat(64)));
        r1.components.push(c1);
        let mut r2 = r1.clone();
        if let Some(h) = r2.components.first_mut().and_then(|c| c.hashes.first_mut()) {
            h.content = "b".repeat(64);
        }
        assert_ne!(
            deterministic_urn_uuid("ws", &r1),
            deterministic_urn_uuid("ws", &r2)
        );

        let mut r3 = r1.clone();
        r1.root_external_references.push(SbomExternalReference::new(
            "build-meta".to_string(),
            format!("gitoid:blob:sha256:{}", "c".repeat(64)),
        ));
        r3.root_external_references.push(SbomExternalReference::new(
            "build-meta".to_string(),
            format!("gitoid:blob:sha256:{}", "d".repeat(64)),
        ));
        assert_ne!(
            deterministic_urn_uuid("ws", &r1),
            deterministic_urn_uuid("ws", &r3)
        );

        let hashes = map_cdx_hashes(&[
            SbomHash::new("SHA-256".to_string(), "abcd".to_string()),
            SbomHash::new("  ".to_string(), "abcd".to_string()),
            SbomHash::new("SHA-256".to_string(), "  ".to_string()),
        ]);
        assert_eq!(hashes.len(), 1);
        assert_eq!(
            hashes.first().map(|h| (h.alg.as_str(), h.content.as_str())),
            Some(("SHA-256", "abcd"))
        );

        let mut er_note =
            SbomExternalReference::new("build-meta".to_string(), "https://e.org/1".to_string());
        er_note.comment = Some(" note ".to_string());
        let mut er_blank =
            SbomExternalReference::new("build-meta".to_string(), "https://e.org/2".to_string());
        er_blank.comment = Some("   ".to_string());
        let refs = map_cdx_external_refs(&[
            er_note,
            er_blank,
            SbomExternalReference::new("  ".to_string(), "https://e.org/3".to_string()),
            SbomExternalReference::new("build-meta".to_string(), "  ".to_string()),
        ]);
        assert_eq!(refs.len(), 2);
        assert_eq!(
            refs.first().and_then(|r| r.comment.as_deref()),
            Some("note")
        );
        assert_eq!(refs.get(1).and_then(|r| r.comment.as_deref()), None);
    }

    #[test]
    fn model_card_service_and_tool_mappers_handle_empty_fields() {
        let mut ws_card = SbomModelCard::default();
        ws_card.architecture_family = Some("   ".to_string());
        ws_card.model_architecture = Some("   ".to_string());
        ws_card.learning_type = Some("   ".to_string());
        ws_card.tasks.push("   ".to_string());
        ws_card.inputs.push("   ".to_string());
        ws_card.outputs.push("   ".to_string());
        ws_card.datasets.push("   ".to_string());
        assert!(map_cdx_model_card(&ws_card).is_none());

        let single_cards = [
            {
                let mut c = SbomModelCard::default();
                c.learning_type = Some("supervised".to_string());
                c
            },
            {
                let mut c = SbomModelCard::default();
                c.tasks = vec!["  ".to_string(), "qa".to_string()];
                c
            },
            {
                let mut c = SbomModelCard::default();
                c.architecture_family = Some("llama".to_string());
                c
            },
            {
                let mut c = SbomModelCard::default();
                c.model_architecture = Some("Llama".to_string());
                c
            },
            {
                let mut c = SbomModelCard::default();
                c.datasets = vec!["  ".to_string(), "ds".to_string()];
                c
            },
            {
                let mut c = SbomModelCard::default();
                c.inputs = vec!["  ".to_string(), "text".to_string()];
                c
            },
            {
                let mut c = SbomModelCard::default();
                c.outputs = vec!["  ".to_string(), "json".to_string()];
                c
            },
        ];
        for card in single_cards {
            assert!(map_cdx_model_card(&card).is_some());
        }

        let mut svc_full = SbomService::new("urn:svc:1".to_string(), "s1".to_string());
        svc_full.group = Some("mcp".to_string());
        svc_full.version = Some("1.0".to_string());
        svc_full.description = Some("desc".to_string());
        let mapped_full = map_cdx_service(&svc_full);
        assert_eq!(mapped_full.group.as_deref(), Some("mcp"));
        assert_eq!(mapped_full.version.as_deref(), Some("1.0"));
        assert_eq!(mapped_full.description.as_deref(), Some("desc"));

        let mut svc_empty = SbomService::new("urn:svc:2".to_string(), "s2".to_string());
        svc_empty.group = Some(String::new());
        svc_empty.version = Some(String::new());
        svc_empty.description = Some(String::new());
        let mapped_empty = map_cdx_service(&svc_empty);
        assert_eq!(mapped_empty.group, None);
        assert_eq!(mapped_empty.version, None);
        assert_eq!(mapped_empty.description, None);

        let mut tool_full = SbomToolComponent::new("t1".to_string());
        tool_full.description = Some("plugin".to_string());
        assert_eq!(
            map_cdx_tool_component(&tool_full).description.as_deref(),
            Some("plugin")
        );
        let mut tool_empty = SbomToolComponent::new("t2".to_string());
        tool_empty.description = Some(String::new());
        assert_eq!(map_cdx_tool_component(&tool_empty).description, None);
    }

    #[test]
    fn cdx_reachability_maps_direct_and_transitive_imports() {
        let mk_vuln = |prov: ReachabilityProvenance, reachable: bool| {
            let mut v = SbomVulnerability::new(
                "CVE-2026-1000".to_string(),
                "pkg:npm/lodash@4.17.20".to_string(),
                "lodash".to_string(),
                "4.17.20".to_string(),
                "4.17.21".to_string(),
                "npm".to_string(),
                "package-lock.json".to_string(),
                uirapia_core::Severity::High,
                "test".to_string(),
                reachable,
                0.1,
                false,
                "a".repeat(64),
            );
            v.reachability_provenance = Some(prov);
            v
        };

        let direct =
            map_cdx_vulnerability(&mk_vuln(ReachabilityProvenance::DirectImport, true), None);
        assert!(
            direct
                .analysis
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("directly imported"))
        );
        assert!(
            direct
                .properties
                .iter()
                .any(|p| p.name == "uirapia:reachable" && p.value == "true")
        );

        let transitive = map_cdx_vulnerability(
            &mk_vuln(ReachabilityProvenance::TransitiveImport, false),
            None,
        );
        assert!(
            transitive
                .analysis
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("transitive dependency"))
        );
        assert!(
            transitive
                .properties
                .iter()
                .any(|p| p.name == "uirapia:reachable" && p.value == "transitive")
        );
    }

    #[test]
    fn cyclonedx_emits_dependency_scope_property_when_present() {
        let mut comp = SbomComponent::new(
            "demo".to_string(),
            "1.0.0".to_string(),
            "packagist".to_string(),
            "pkg:composer/acme/demo@1.0.0".to_string(),
            vec!["composer.lock".to_string()],
        );
        assert!(
            !map_cdx_component(&comp)
                .properties
                .iter()
                .any(|p| p.name == "uirapia:dependency_scope")
        );
        comp.dependency_scope = Some(uirapia_core::DependencyScope::Test);
        assert!(
            map_cdx_component(&comp)
                .properties
                .iter()
                .any(|p| p.name == "uirapia:dependency_scope" && p.value == "test")
        );
    }
}
