// SPDX-License-Identifier: Apache-2.0

//! OASIS SARIF 2.1.0, `CycloneDX` 1.6 `SBOM`, and `OpenVEX` v0.2.0 serialization, parsing,
//! and cross-tool deduplication (`uirapia merge`).

mod cyclonedx;
mod openvex;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::num::NonZeroUsize;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, RuleMetadata, Severity, SourcePosition,
    compute_fingerprint, sanitize_snippet,
};

pub use cyclonedx::{
    CYCLONEDX_SCHEMA_URL, CYCLONEDX_SPEC_VERSION, CdxAffect, CdxAnalysis, CdxComponent,
    CdxDependency, CdxMetadata, CdxProperty, CdxRating, CdxRootComponent, CdxToolComponent,
    CdxTools, CdxVulnSource, CdxVulnerability, CycloneDxBom, build_cyclonedx_bom,
    build_cyclonedx_bom_with_baseline, parse_cyclonedx_json, to_cyclonedx_json_pretty,
};
pub use openvex::{
    OPENVEX_CONTEXT_URL, OpenVexDocument, OpenVexIdentifiers, OpenVexProduct, OpenVexStatement,
    OpenVexVulnerability, VexTriageInput, build_openvex_document, parse_openvex_json,
    to_openvex_json_pretty, upsert_openvex_triage, validate_openvex_justification,
    validate_openvex_status,
};

pub const SARIF_SCHEMA_URL: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifLog {
    #[serde(rename = "$schema", default = "default_schema")]
    pub schema: String,
    pub version: String,
    pub runs: Vec<SarifRun>,
}

fn default_schema() -> String {
    SARIF_SCHEMA_URL.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifRun {
    pub tool: SarifTool,
    #[serde(default)]
    pub results: Vec<SarifResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifTool {
    pub driver: SarifDriver,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifDriver {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub information_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<SarifReportingDescriptor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifReportingDescriptor {
    pub id: String,
    pub short_description: SarifMessage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help: Option<SarifMessage>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifMessage {
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifResult {
    pub rule_id: String,
    pub level: String,
    pub message: SarifMessage,
    #[serde(default)]
    pub locations: Vec<SarifLocation>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub partial_fingerprints: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub properties: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifLocation {
    pub physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifPhysicalLocation {
    pub artifact_location: SarifArtifactLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<SarifRegion>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifArtifactLocation {
    pub uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SarifRegion {
    pub start_line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_column: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<SarifMessage>,
}

/// Converts Uirapia [`Finding`]s and active [`RuleMetadata`] into a valid SARIF 2.1.0 document.
pub fn findings_to_sarif(
    findings: &[Finding],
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
                short_description: SarifMessage {
                    text: r.message.clone(),
                },
                help: Some(SarifMessage {
                    text: r.remediation.clone(),
                }),
                properties: props,
            }
        })
        .collect();

    let results: Vec<SarifResult> = findings
        .iter()
        .map(|f| {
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

            SarifResult {
                rule_id: f.rule_id.clone(),
                level: f.severity.as_sarif_level().to_string(),
                message: SarifMessage {
                    text: f.message.clone(),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: f.path.to_string_lossy().replace('\\', "/"),
                        },
                        region: Some(SarifRegion {
                            start_line: f.start.line.get(),
                            start_column: Some(f.start.column.get()),
                            end_line: f.end_line.map(std::num::NonZeroUsize::get),
                            snippet: f.snippet.as_ref().map(|s| SarifMessage { text: s.clone() }),
                        }),
                    },
                }],
                partial_fingerprints: fingerprints,
                properties: props,
            }
        })
        .collect();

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
                },
            },
            results,
        }],
    }
}

pub fn to_sarif_json_pretty(log: &SarifLog) -> Result<String, String> {
    serde_json::to_string_pretty(log).map_err(|err| format!("SARIF serialization error: {err}"))
}

pub fn parse_sarif_json(raw: &str) -> Result<SarifLog, String> {
    serde_json::from_str(raw).map_err(|err| format!("invalid SARIF JSON: {err}"))
}

fn severity_from_sarif_result(res: &SarifResult) -> Severity {
    if let Some(prop) = res
        .properties
        .get("severity")
        .and_then(serde_json::Value::as_str)
        && let Some(parsed) = Severity::parse(prop)
    {
        return parsed;
    }
    match res.level.trim().to_ascii_lowercase().as_str() {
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
    rule_cwe_map.get(res.rule_id.as_str()).copied().flatten()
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

fn sarif_result_to_finding(
    res: &SarifResult,
    rule_cwe_map: &HashMap<&str, Option<CweId>>,
    rule_help_map: &HashMap<&str, &str>,
) -> Finding {
    let clean_uri = res
        .locations
        .first()
        .map(|loc| {
            let raw_uri = loc.physical_location.artifact_location.uri.trim();
            raw_uri.strip_prefix("file://").unwrap_or(raw_uri)
        })
        .filter(|s| !s.is_empty())
        .unwrap_or("plugin-target");
    let region = res
        .locations
        .first()
        .and_then(|loc| loc.physical_location.region.as_ref());
    let start_line = region.map_or(1, |r| r.start_line.max(1));
    let start_col = region.and_then(|r| r.start_column).map_or(1, |c| c.max(1));
    let end_line = region.and_then(|r| r.end_line).and_then(NonZeroUsize::new);
    let snippet = region
        .and_then(|r| r.snippet.as_ref())
        .map(|s| sanitize_snippet(&s.text))
        .filter(|s| !s.is_empty());

    let clean_msg = sanitize_snippet(&res.message.text);
    let engine = res
        .properties
        .get("engine")
        .and_then(serde_json::Value::as_str)
        .and_then(EngineKind::parse)
        .unwrap_or(EngineKind::Iac);
    let remediation = rule_help_map
        .get(res.rule_id.as_str())
        .map(|h| sanitize_snippet(h))
        .filter(|s| !s.is_empty());
    let v2_fp = sanitized_fingerprint(res, "uirapia/v2");
    let v1_fp = sanitized_fingerprint(res, "uirapia/v1");
    let fingerprint = canonical_sarif_fingerprint(res).unwrap_or_else(|| {
        compute_fingerprint(
            &res.rule_id,
            clean_uri,
            &format!("{start_line}:{start_col}:{clean_msg}"),
        )
    });
    let legacy_fingerprint = if v2_fp.is_some() {
        v1_fp.filter(|v1| v1 != &fingerprint)
    } else {
        None
    };

    Finding {
        rule_id: res.rule_id.clone(),
        engine,
        severity: severity_from_sarif_result(res),
        confidence: confidence_from_sarif_result(res),
        cwe: cwe_from_sarif_result(res, rule_cwe_map),
        owasp: None,
        message: clean_msg,
        remediation,
        path: PathBuf::from(clean_uri),
        start: SourcePosition::from_1_based(start_line, start_col),
        end_line,
        snippet,
        fingerprint,
        legacy_fingerprint,
        reachable: res
            .properties
            .get("reachable")
            .and_then(serde_json::Value::as_bool),
        epss: res
            .properties
            .get("epss")
            .and_then(serde_json::Value::as_f64),
        epss_percentile: res
            .properties
            .get("epss_percentile")
            .and_then(serde_json::Value::as_f64),
        kev: res
            .properties
            .get("kev")
            .and_then(serde_json::Value::as_bool),
        purl: sarif_prop_str(res, "purl"),
        vex_status: sarif_prop_str(res, "vex_status"),
    }
}

/// Converts a parsed OASIS [`SarifLog`] into normalized Uirapia [`Finding`] records.
pub fn sarif_to_findings(log: &SarifLog) -> Vec<Finding> {
    let mut out = Vec::new();
    for run in &log.runs {
        let mut rule_cwe_map: HashMap<&str, Option<CweId>> = HashMap::new();
        let mut rule_help_map: HashMap<&str, &str> = HashMap::new();
        for rule in &run.tool.driver.rules {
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
            if let Some(help) = &rule.help {
                rule_help_map.insert(rule.id.as_str(), help.text.as_str());
            }
        }

        for res in &run.results {
            out.push(sarif_result_to_finding(res, &rule_cwe_map, &rule_help_map));
        }
    }
    out
}

#[derive(Debug)]
struct MergedDriverRun {
    driver: SarifDriver,
    seen_rules: HashSet<String>,
    seen_results: HashSet<(String, String, String)>,
    results: Vec<SarifResult>,
}

impl MergedDriverRun {
    fn new(driver_name: &str, src_driver: &SarifDriver) -> Self {
        Self {
            driver: SarifDriver {
                name: driver_name.to_string(),
                version: src_driver.version.clone(),
                information_uri: src_driver.information_uri.clone(),
                rules: Vec::new(),
            },
            seen_rules: HashSet::new(),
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
        for rule in &run.tool.driver.rules {
            if self.seen_rules.insert(rule.id.clone()) {
                self.driver.rules.push(rule.clone());
            }
        }
        for res in &run.results {
            let loc_key = result_location_key(res);
            let canonical_fp = canonical_sarif_fingerprint(res).unwrap_or_default();
            let dedup_key = (res.rule_id.clone(), loc_key, canonical_fp);
            if self.seen_results.insert(dedup_key) {
                let mut cloned = res.clone();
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
            },
            results: self.results,
        }
    }
}

fn result_location_key(res: &SarifResult) -> String {
    res.locations.first().map_or_else(String::new, |loc| {
        let uri = &loc.physical_location.artifact_location.uri;
        let (line, col) = loc
            .physical_location
            .region
            .as_ref()
            .map_or((0, 0), |r| (r.start_line, r.start_column.unwrap_or(0)));
        format!("{uri}:{line}:{col}")
    })
}

fn normalized_driver_identity(raw_name: &str) -> (String, String) {
    let trimmed = raw_name.trim();
    if trimmed.is_empty() {
        ("unknown-tool".to_string(), "unknown-tool".to_string())
    } else {
        (trimmed.to_ascii_lowercase(), trimmed.to_string())
    }
}

/// Deduplicates and merges multiple SARIF 2.1.0 logs while preserving per-driver rule namespaces.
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
                buckets.push(MergedDriverRun::new(&driver_name, &run.tool.driver));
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
                },
            },
            results: Vec::new(),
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
        let finding = Finding {
            rule_id: "UIRAPIA-PY-001".to_string(),
            engine: EngineKind::Sast,
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: CweId::new(78),
            owasp: Some("A03:2021".to_string()),
            message: "Subprocess invoked with shell=True".to_string(),
            remediation: Some("Pass argument list with shell=False".to_string()),
            path: PathBuf::from("app.py"),
            start: SourcePosition::from_1_based(7, 12),
            end_line: None,
            snippet: Some("subprocess.check_output(cmd, shell=True)".to_string()),
            fingerprint: compute_fingerprint("UIRAPIA-PY-001", "app.py", "line7"),
            legacy_fingerprint: None,
            reachable: Some(true),
            epss: Some(0.12),
            epss_percentile: Some(0.95),
            kev: None,
            purl: None,
            vex_status: None,
        };
        let log1 = findings_to_sarif(std::slice::from_ref(&finding), &[], "0.1.0");
        let json = to_sarif_json_pretty(&log1).unwrap_or_default();
        let parsed = parse_sarif_json(&json);
        assert!(parsed.is_ok());
        if let Ok(log2) = parsed {
            let rt = sarif_to_findings(&log2);
            assert_eq!(rt.first().and_then(|f| f.epss_percentile), Some(0.95));
            let merged = merge_sarif_logs(&[log1, log2], "0.1.0");
            assert_eq!(merged.runs.len(), 1);
            assert_eq!(merged.runs.first().map_or(0, |r| r.results.len()), 1);
        }
    }

    #[test]
    fn sarif_roundtrip_preserves_purl_and_vex_status() {
        let finding = Finding {
            rule_id: "UIRAPIA-SCA-001".to_string(),
            engine: EngineKind::Sca,
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: CweId::new(1395),
            owasp: Some("A06:2021".to_string()),
            message: "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650)".to_string(),
            remediation: Some("Upgrade openssl".to_string()),
            path: PathBuf::from("Cargo.lock"),
            start: SourcePosition::from_1_based(4, 1),
            end_line: None,
            snippet: None,
            fingerprint: compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "openssl"),
            legacy_fingerprint: None,
            reachable: Some(true),
            epss: Some(0.01),
            epss_percentile: None,
            kev: Some(false),
            purl: Some("pkg:cargo/openssl@0.10.50".to_string()),
            vex_status: Some("under_investigation".to_string()),
        };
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
    }

    #[test]
    fn cyclonedx_16_and_openvex_020_serialize_reachability_and_roundtrip_baseline() {
        use uirapia_core::{Baseline, SbomComponent, SbomReport, SbomVulnerability};

        let report = SbomReport {
            components: vec![
                SbomComponent {
                    name: "lodash".to_string(),
                    group: None,
                    version: "4.17.20".to_string(),
                    ecosystem: "npm".to_string(),
                    purl: "pkg:npm/lodash@4.17.20".to_string(),
                    manifest_paths: vec!["package-lock.json".to_string()],
                },
                SbomComponent {
                    name: "openssl".to_string(),
                    group: None,
                    version: "0.10.50".to_string(),
                    ecosystem: "cargo".to_string(),
                    purl: "pkg:cargo/openssl@0.10.50".to_string(),
                    manifest_paths: vec!["Cargo.lock".to_string()],
                },
            ],
            vulnerabilities: vec![
                SbomVulnerability {
                    id: "CVE-2021-23337".to_string(),
                    purl: "pkg:npm/lodash@4.17.20".to_string(),
                    package_name: "lodash".to_string(),
                    installed_version: "4.17.20".to_string(),
                    fixed_version: "4.17.21".to_string(),
                    ecosystem: "npm".to_string(),
                    manifest_path: "package-lock.json".to_string(),
                    severity: Severity::High,
                    cwe: CweId::new(94),
                    summary: "Command injection in lodash template".to_string(),
                    reachable: false,
                    epss: 0.052,
                    epss_percentile: Some(0.9125),
                    kev: false,
                    fingerprint: compute_fingerprint("UIRAPIA-SCA-001", "package-lock.json", "l"),
                },
                SbomVulnerability {
                    id: "CVE-2023-2650".to_string(),
                    purl: "pkg:cargo/openssl@0.10.50".to_string(),
                    package_name: "openssl".to_string(),
                    installed_version: "0.10.50".to_string(),
                    fixed_version: "0.10.55".to_string(),
                    ecosystem: "cargo".to_string(),
                    manifest_path: "Cargo.lock".to_string(),
                    severity: Severity::High,
                    cwe: CweId::new(400),
                    summary: "ASN.1 OBJ_obj2txt DoS".to_string(),
                    reachable: true,
                    epss: 0.011,
                    epss_percentile: None,
                    kev: false,
                    fingerprint: compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "o"),
                },
            ],
        };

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
        let f_dual = Finding {
            rule_id: "UIRAPIA-PY-003".to_string(),
            engine: EngineKind::Sast,
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: CweId::new(95),
            owasp: Some("A03:2021".to_string()),
            message: "Dynamic eval".to_string(),
            remediation: None,
            path: PathBuf::from("app.py"),
            start: SourcePosition::from_1_based(7, 5),
            end_line: None,
            snippet: Some("eval(x)".to_string()),
            fingerprint: v2_fp.clone(),
            legacy_fingerprint: Some(v1_fp.clone()),
            reachable: Some(true),
            epss: None,
            epss_percentile: None,
            kev: None,
            purl: None,
            vex_status: None,
        };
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
            short_description: SarifMessage {
                text: desc.to_string(),
            },
            help: Some(SarifMessage {
                text: help.to_string(),
            }),
            properties,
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
            rule_id: rule_id.to_string(),
            level: level.to_string(),
            message: SarifMessage {
                text: "Diagnostic signal".to_string(),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation {
                        uri: "src/db.py".to_string(),
                    },
                    region: Some(SarifRegion {
                        start_line: line,
                        start_column: Some(5),
                        end_line: None,
                        snippet: None,
                    }),
                },
            }],
            partial_fingerprints: fps
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            properties,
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
                    },
                },
                results,
            }],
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
                .map(|d| d.short_description.text.as_str()),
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
                .map(|d| d.short_description.text.as_str()),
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
        uirapia_core::SbomVulnerability {
            id: id.to_string(),
            purl: purl.to_string(),
            package_name: pkg.to_string(),
            installed_version: "1.0.0".to_string(),
            fixed_version: "1.2.0".to_string(),
            ecosystem: eco.to_string(),
            manifest_path: manifest.to_string(),
            severity: Severity::High,
            cwe: CweId::new(1395),
            summary: format!("Advisory {id}"),
            reachable,
            epss: 0.05,
            epss_percentile: Some(0.8),
            kev: false,
            fingerprint: fp.to_string(),
        }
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
            let report = SbomReport {
                components: Vec::new(),
                vulnerabilities: vec![sample_sbom_vuln(
                    "CVE-2024-0001",
                    "pkg:cargo/demo@1.0.0",
                    "demo",
                    "cargo",
                    "Cargo.lock",
                    true,
                    &fp,
                )],
            };
            let bl = Baseline {
                entries: vec![BaselineEntry {
                    fingerprint: fp,
                    rule_id: "UIRAPIA-SCA-001".to_string(),
                    status: raw_status.to_string(),
                    justification: "vulnerable_code_not_in_execute_path: Reachability checked"
                        .to_string(),
                    statement_ordinal: None,
                }],
                vex_rules: Vec::new(),
            };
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
            let report = SbomReport {
                components: Vec::new(),
                vulnerabilities: vec![sample_sbom_vuln(
                    "CVE-2024-0002",
                    "pkg:npm/lodash@4.17.20",
                    "lodash",
                    "npm",
                    "package-lock.json",
                    true,
                    &fp,
                )],
            };
            let bl = Baseline {
                entries: vec![BaselineEntry {
                    fingerprint: fp,
                    rule_id: "UIRAPIA-SCA-001".to_string(),
                    status: "not_affected".to_string(),
                    justification: raw_just.to_string(),
                    statement_ordinal: None,
                }],
                vex_rules: Vec::new(),
            };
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
        let report_detail = SbomReport {
            components: Vec::new(),
            vulnerabilities: vec![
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
        };
        let bl_detail = Baseline {
            entries: vec![
                BaselineEntry {
                    fingerprint: fp_ansi,
                    rule_id: "UIRAPIA-SCA-001".to_string(),
                    status: "fixed".to_string(),
                    justification: "\x1b[31mPatched\u{202E}\x1b[0m downstream".to_string(),
                    statement_ordinal: None,
                },
                BaselineEntry {
                    fingerprint: fp_empty,
                    rule_id: "UIRAPIA-SCA-001".to_string(),
                    status: "false_positive".to_string(),
                    justification: "\x1b[31m\x1b[0m   \t".to_string(),
                    statement_ordinal: None,
                },
            ],
            vex_rules: Vec::new(),
        };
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
        bl.entries.push(BaselineEntry {
            fingerprint: fp_unreachable_override,
            rule_id: "UIRAPIA-SCA-001".to_string(),
            status: "affected".to_string(),
            justification: "Loaded dynamically via reflection".to_string(),
            statement_ordinal: None,
        });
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

        SbomReport {
            components: Vec::new(),
            vulnerabilities: specs
                .into_iter()
                .map(|(id, purl, pkg, eco, manifest, reachable, fp)| {
                    sample_sbom_vuln(id, purl, pkg, eco, manifest, reachable, &fp)
                })
                .collect(),
        }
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
}
