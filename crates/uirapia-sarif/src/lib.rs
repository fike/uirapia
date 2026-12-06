// SPDX-License-Identifier: Apache-2.0

//! OASIS SARIF 2.1.0 serialization, parsing, and cross-tool deduplication (`uirapia merge`).

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use uirapia_core::{Finding, RuleMetadata};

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
            fingerprints.insert("uirapia/v1".to_string(), f.fingerprint.clone());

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
            if let Some(kev) = f.kev {
                props.insert("kev".to_string(), serde_json::json!(kev));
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

/// Deduplicates and merges multiple SARIF 2.1.0 logs into a single consolidated run.
pub fn merge_sarif_logs(logs: &[SarifLog], tool_version: &str) -> SarifLog {
    let mut seen_rules = HashSet::new();
    let mut merged_rules = Vec::new();
    let mut seen_results = HashSet::new();
    let mut merged_results = Vec::new();

    for log in logs {
        for run in &log.runs {
            for rule in &run.tool.driver.rules {
                if seen_rules.insert(rule.id.clone()) {
                    merged_rules.push(rule.clone());
                }
            }
            for res in &run.results {
                let loc_key = res.locations.first().map_or_else(String::new, |loc| {
                    let uri = &loc.physical_location.artifact_location.uri;
                    let (line, col) = loc
                        .physical_location
                        .region
                        .as_ref()
                        .map_or((0, 0), |r| (r.start_line, r.start_column.unwrap_or(0)));
                    format!("{uri}:{line}:{col}")
                });
                let fp = res
                    .partial_fingerprints
                    .values()
                    .next()
                    .cloned()
                    .unwrap_or_default();
                let dedup_key = format!("{}|{loc_key}|{fp}", res.rule_id);
                if seen_results.insert(dedup_key) {
                    merged_results.push(res.clone());
                }
            }
        }
    }

    SarifLog {
        schema: SARIF_SCHEMA_URL.to_string(),
        version: SARIF_VERSION.to_string(),
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "Uirapia SARIF Merger".to_string(),
                    version: Some(tool_version.to_string()),
                    information_uri: Some("https://github.com/fike/uirapia".to_string()),
                    rules: merged_rules,
                },
            },
            results: merged_results,
        }],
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
            reachable: Some(true),
            epss: None,
            kev: None,
        };
        let log1 = findings_to_sarif(std::slice::from_ref(&finding), &[], "0.1.0");
        let json = to_sarif_json_pretty(&log1).unwrap_or_default();
        let parsed = parse_sarif_json(&json);
        assert!(parsed.is_ok());
        if let Ok(log2) = parsed {
            let merged = merge_sarif_logs(&[log1, log2], "0.1.0");
            assert_eq!(merged.runs.len(), 1);
            assert_eq!(merged.runs.first().map_or(0, |r| r.results.len()), 1);
        }
    }
}
