// SPDX-License-Identifier: Apache-2.0

//! Native `OpenVEX` v0.2.0 `JSON-LD` serializer and triage statement mapper.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use uirapia_core::{
    Baseline, BaselineEntry, ReachabilityProvenance, SbomReport, SbomVulnerability,
    VexJustification, VexStatus, compute_fingerprint, current_utc_rfc3339, sanitize_snippet,
};

use crate::cyclonedx::clean_workspace_slug;

pub const OPENVEX_CONTEXT_URL: &str = "https://openvex.dev/ns/v0.2.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenVexDocument {
    #[serde(rename = "@context")]
    pub context: String,
    #[serde(rename = "@id")]
    pub id: String,
    pub author: String,
    pub role: String,
    pub timestamp: String,
    pub version: u32,
    pub tooling: String,
    pub statements: Vec<OpenVexStatement>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenVexStatement {
    pub vulnerability: OpenVexVulnerability,
    pub timestamp: String,
    pub products: Vec<OpenVexProduct>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub justification: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impact_statement: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_statement: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenVexVulnerability {
    #[serde(rename = "@id", skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenVexProduct {
    #[serde(rename = "@id")]
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifiers: Option<OpenVexIdentifiers>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenVexIdentifiers {
    pub purl: String,
}

fn osv_vuln_iri(vuln_name: &str) -> Option<String> {
    let upper = vuln_name.to_ascii_uppercase();
    if upper.starts_with("CVE-")
        || upper.starts_with("GHSA-")
        || upper.starts_with("RUSTSEC-")
        || upper.starts_with("PYSEC-")
        || upper.starts_with("GO-")
    {
        Some(format!("https://osv.dev/vulnerability/{vuln_name}"))
    } else {
        None
    }
}

fn build_statement_for_vuln(
    vuln: &SbomVulnerability,
    baseline: Option<&Baseline>,
    timestamp: &str,
) -> OpenVexStatement {
    let clean_id = sanitize_snippet(&vuln.id);
    let clean_summary = (!vuln.summary.is_empty()).then(|| sanitize_snippet(&vuln.summary));
    let product = OpenVexProduct {
        id: vuln.purl.clone(),
        identifiers: Some(OpenVexIdentifiers {
            purl: vuln.purl.clone(),
        }),
    };

    let (status, status_notes, justification, impact_statement, action_statement) = if let Some(
        decision,
    ) =
        baseline.and_then(|bl| bl.resolve_sbom_vulnerability(vuln))
    {
        let ov_status = decision.status.as_openvex_str();
        let clean_note = sanitize_snippet(&decision.note);
        let fp_marker = format!("uirapia fingerprint: {}", vuln.fingerprint);
        let with_fp = if clean_note.contains(&fp_marker) {
            clean_note
        } else {
            format!("{clean_note} ({fp_marker})")
        };
        match ov_status {
            "not_affected" => (
                "not_affected".to_string(),
                None,
                decision
                    .justification
                    .and_then(VexJustification::as_openvex_str)
                    .map(str::to_owned),
                Some(with_fp),
                None,
            ),
            "affected" => ("affected".to_string(), None, None, None, Some(with_fp)),
            other => (other.to_string(), Some(with_fp), None, None, None),
        }
    } else {
        match vuln.effective_reachability() {
            ReachabilityProvenance::NotImported => (
                "not_affected".to_string(),
                None,
                Some("vulnerable_code_not_in_execute_path".to_string()),
                Some(format!(
                    "Dependency `{}` is locked in `{}` but no workspace source imports reference this package (uirapia fingerprint: {}).",
                    sanitize_snippet(&vuln.package_name),
                    sanitize_snippet(&vuln.manifest_path),
                    vuln.fingerprint
                )),
                None,
            ),
            ReachabilityProvenance::DirectImport => {
                let clean_fixed = sanitize_snippet(&vuln.fixed_version);
                let action = if clean_fixed.is_empty() || clean_fixed == "999999.0.0" {
                    format!(
                        "No upstream fix available yet for `{}` (`{}`) (uirapia fingerprint: {}).",
                        sanitize_snippet(&vuln.package_name),
                        sanitize_snippet(&vuln.installed_version),
                        vuln.fingerprint
                    )
                } else {
                    format!(
                        "Upgrade `{}` from `{}` to >= `{clean_fixed}` (uirapia fingerprint: {}).",
                        sanitize_snippet(&vuln.package_name),
                        sanitize_snippet(&vuln.installed_version),
                        vuln.fingerprint
                    )
                };
                ("affected".to_string(), None, None, None, Some(action))
            }
            _ => (
                "under_investigation".to_string(),
                Some(format!(
                    "Package is present in artifact/image; source reachability was not analyzed (uirapia fingerprint: {}).",
                    vuln.fingerprint
                )),
                None,
                None,
                None,
            ),
        }
    };

    OpenVexStatement {
        vulnerability: OpenVexVulnerability {
            id: osv_vuln_iri(&clean_id),
            name: clean_id,
            description: clean_summary,
        },
        timestamp: timestamp.to_string(),
        products: vec![product],
        status,
        status_notes,
        justification,
        impact_statement,
        action_statement,
    }
}

fn build_statement_for_extra_baseline(
    entry: &BaselineEntry,
    root_product_id: &str,
    timestamp: &str,
) -> OpenVexStatement {
    let status = VexStatus::parse_or_affected(&entry.status).as_openvex_str();
    let clean_rule = sanitize_snippet(&entry.rule_id);
    let clean_just = sanitize_snippet(&entry.justification);
    let fp_marker = format!("uirapia fingerprint: {}", entry.fingerprint);
    let note_with_fp = if clean_just.contains(&fp_marker) {
        clean_just
    } else {
        format!("{clean_just} ({fp_marker})")
    };
    let (status_notes, justification, impact_statement, action_statement) = match status {
        "not_affected" => (
            None,
            VexJustification::parse(&entry.justification)
                .and_then(VexJustification::as_openvex_str)
                .map(str::to_owned),
            Some(note_with_fp),
            None,
        ),
        "affected" => (None, None, None, Some(note_with_fp)),
        _ => (Some(note_with_fp), None, None, None),
    };

    OpenVexStatement {
        vulnerability: OpenVexVulnerability {
            id: osv_vuln_iri(&clean_rule),
            name: clean_rule,
            description: None,
        },
        timestamp: timestamp.to_string(),
        products: vec![OpenVexProduct {
            id: root_product_id.to_string(),
            identifiers: None,
        }],
        status: status.to_string(),
        status_notes,
        justification,
        impact_statement,
        action_statement,
    }
}

/// Builds a standard `OpenVEX` v0.2.0 `JSON-LD` document from an [`SbomReport`] and optional [`Baseline`].
pub fn build_openvex_document(
    workspace_name: &str,
    report: &SbomReport,
    baseline: Option<&Baseline>,
    tool_version: &str,
    timestamp_override: Option<&str>,
) -> OpenVexDocument {
    let slug = clean_workspace_slug(workspace_name);
    let root_product_id = format!("pkg:generic/{slug}");
    let timestamp = timestamp_override.map_or_else(current_utc_rfc3339, str::to_owned);

    let mut covered_fps = HashSet::new();
    let mut statements = Vec::with_capacity(report.vulnerabilities.len());
    for vuln in &report.vulnerabilities {
        covered_fps.insert(vuln.fingerprint.as_str());
        statements.push(build_statement_for_vuln(vuln, baseline, &timestamp));
    }

    if let Some(bl) = baseline {
        let mut extra = Vec::new();
        for entry in bl.entries.iter().rev() {
            if covered_fps.insert(entry.fingerprint.as_str()) {
                extra.push(build_statement_for_extra_baseline(
                    entry,
                    &root_product_id,
                    &timestamp,
                ));
            }
        }
        extra.reverse();
        statements.extend(extra);
    }

    let seed: String = statements
        .iter()
        .map(|s| format!("{}:{}:{}", s.vulnerability.name, s.status, s.products.len()))
        .collect::<Vec<_>>()
        .join("|");
    let digest = compute_fingerprint("openvex-0.2.0", &slug, &seed);
    let short_digest = digest.get(..32).unwrap_or(&digest);

    OpenVexDocument {
        context: OPENVEX_CONTEXT_URL.to_string(),
        id: format!("https://github.com/fike/uirapia/openvex/{short_digest}"),
        author: "Uirapia AppSec Engine".to_string(),
        role: "Automated Reachable SCA & Triage Scanner".to_string(),
        timestamp,
        version: 1,
        tooling: format!("uirapia/{tool_version}"),
        statements,
    }
}

pub fn to_openvex_json_pretty(doc: &OpenVexDocument) -> Result<String, String> {
    serde_json::to_string_pretty(doc).map_err(|err| format!("OpenVEX serialization error: {err}"))
}

pub fn parse_openvex_json(raw: &str) -> Result<OpenVexDocument, String> {
    serde_json::from_str(raw).map_err(|err| format!("invalid OpenVEX JSON: {err}"))
}

/// Canonical `OpenVEX` v0.2.0 statement statuses accepted for persisted triage.
pub fn validate_openvex_status(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "not_affected" => Ok("not_affected"),
        "under_investigation" => Ok("under_investigation"),
        "fixed" => Ok("fixed"),
        "affected" => Ok("affected"),
        _ => Err(format!(
            "invalid OpenVEX status `{raw}` (expected `not_affected`, `under_investigation`, `fixed`, or `affected`)"
        )),
    }
}

/// Canonical `OpenVEX` v0.2.0 `not_affected` justification values.
pub fn validate_openvex_justification(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "component_not_present" => Ok("component_not_present"),
        "vulnerable_code_not_present" => Ok("vulnerable_code_not_present"),
        "vulnerable_code_not_in_execute_path" => Ok("vulnerable_code_not_in_execute_path"),
        "vulnerable_code_cannot_be_controlled_by_adversary" => {
            Ok("vulnerable_code_cannot_be_controlled_by_adversary")
        }
        "inline_mitigations_already_exist" => Ok("inline_mitigations_already_exist"),
        _ => Err(format!(
            "invalid OpenVEX justification `{raw}` (expected one of `component_not_present`, `vulnerable_code_not_present`, `vulnerable_code_not_in_execute_path`, `vulnerable_code_cannot_be_controlled_by_adversary`, `inline_mitigations_already_exist`)"
        )),
    }
}

/// Parameters for creating or updating an `OpenVEX` v0.2.0 triage statement.
#[derive(Debug, Clone, Copy)]
pub struct VexTriageInput<'a> {
    pub fingerprint: &'a str,
    pub rule_id: &'a str,
    pub status: &'a str,
    pub vex_justification: Option<&'a str>,
    pub justification: &'a str,
    pub purl: Option<&'a str>,
    pub workspace_name: &'a str,
    pub tool_version: &'a str,
}

fn statement_matches_fingerprint(stmt: &OpenVexStatement, marker: &str) -> bool {
    [
        stmt.impact_statement.as_deref(),
        stmt.status_notes.as_deref(),
        stmt.action_statement.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(|field| field.contains(marker))
}

fn build_triage_statement(input: &VexTriageInput<'_>, timestamp: &str) -> OpenVexStatement {
    let clean_rule = sanitize_snippet(input.rule_id);
    let clean_note = sanitize_snippet(input.justification);
    let marker = format!("uirapia fingerprint: {}", input.fingerprint);
    let note_with_fp = if clean_note.contains(&marker) {
        clean_note
    } else {
        format!("{clean_note} ({marker})")
    };

    let product = if let Some(purl) = input.purl {
        OpenVexProduct {
            id: purl.to_string(),
            identifiers: Some(OpenVexIdentifiers {
                purl: purl.to_string(),
            }),
        }
    } else {
        let slug = clean_workspace_slug(input.workspace_name);
        OpenVexProduct {
            id: format!("pkg:generic/{slug}"),
            identifiers: None,
        }
    };

    let (status_notes, justification, impact_statement, action_statement) = match input.status {
        "not_affected" => (
            None,
            input.vex_justification.map(str::to_owned).or_else(|| {
                VexJustification::parse(&note_with_fp)
                    .and_then(VexJustification::as_openvex_str)
                    .map(str::to_owned)
            }),
            Some(note_with_fp),
            None,
        ),
        "affected" => (None, None, None, Some(note_with_fp)),
        _ => (Some(note_with_fp), None, None, None),
    };

    OpenVexStatement {
        vulnerability: OpenVexVulnerability {
            id: osv_vuln_iri(&clean_rule),
            name: clean_rule,
            description: None,
        },
        timestamp: timestamp.to_string(),
        products: vec![product],
        status: input.status.to_string(),
        status_notes,
        justification,
        impact_statement,
        action_statement,
    }
}

/// Inserts or updates a finding-bound triage statement in an [`OpenVexDocument`], returning the
/// updated document and `"inserted"` or `"updated"`.
pub fn upsert_openvex_triage(
    existing_doc: Option<OpenVexDocument>,
    input: &VexTriageInput<'_>,
) -> (OpenVexDocument, &'static str) {
    let timestamp = current_utc_rfc3339();
    let slug = clean_workspace_slug(input.workspace_name);
    let stmt = build_triage_statement(input, &timestamp);
    let marker = format!("uirapia fingerprint: {}", input.fingerprint);

    let (mut doc, action) = match existing_doc {
        Some(mut doc) => {
            let before = doc.statements.len();
            doc.statements
                .retain(|s| !statement_matches_fingerprint(s, &marker));
            let action = if doc.statements.len() < before {
                "updated"
            } else {
                "inserted"
            };
            doc.statements.push(stmt);
            doc.timestamp = timestamp;
            doc.version = doc.version.saturating_add(1);
            doc.tooling = format!("uirapia/{}", input.tool_version);
            (doc, action)
        }
        None => (
            OpenVexDocument {
                context: OPENVEX_CONTEXT_URL.to_string(),
                id: String::new(),
                author: "Uirapia AppSec Engine".to_string(),
                role: "Automated Reachable SCA & Triage Scanner".to_string(),
                timestamp,
                version: 1,
                tooling: format!("uirapia/{}", input.tool_version),
                statements: vec![stmt],
            },
            "inserted",
        ),
    };

    let seed: String = doc
        .statements
        .iter()
        .map(|s| format!("{}:{}:{}", s.vulnerability.name, s.status, s.products.len()))
        .collect::<Vec<_>>()
        .join("|");
    let digest = compute_fingerprint("openvex-0.2.0", &slug, &seed);
    let short_digest = digest.get(..32).unwrap_or(&digest);
    doc.id = format!("https://github.com/fike/uirapia/openvex/{short_digest}");
    (doc, action)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upsert_openvex_triage_inserts_updates_and_preserves_fingerprint() {
        let fp = "b".repeat(64);
        let first_in = VexTriageInput {
            fingerprint: &fp,
            rule_id: "CVE-2023-2650",
            status: "under_investigation",
            vex_justification: None,
            justification: "Checking whether ASN.1 object parser receives untrusted certs",
            purl: Some("pkg:cargo/openssl@0.10.50"),
            workspace_name: "demo-repo",
            tool_version: "0.1.0",
        };
        let (doc1, act1) = upsert_openvex_triage(None, &first_in);
        assert_eq!(act1, "inserted");
        assert_eq!(doc1.version, 1);
        assert_eq!(doc1.statements.len(), 1);

        let second_in = VexTriageInput {
            fingerprint: &fp,
            rule_id: "CVE-2023-2650",
            status: "not_affected",
            vex_justification: Some("vulnerable_code_not_in_execute_path"),
            justification: "Reachability confirms TLS ASN.1 parser is never invoked",
            purl: Some("pkg:cargo/openssl@0.10.50"),
            workspace_name: "demo-repo",
            tool_version: "0.1.0",
        };
        let (doc2, act2) = upsert_openvex_triage(Some(doc1), &second_in);
        assert_eq!(act2, "updated");
        assert_eq!(doc2.version, 2);
        assert_eq!(doc2.statements.len(), 1);
        assert_eq!(
            doc2.statements.first().map(|s| s.status.as_str()),
            Some("not_affected")
        );
        assert_eq!(
            doc2.statements
                .first()
                .and_then(|s| s.justification.as_deref()),
            Some("vulnerable_code_not_in_execute_path")
        );

        let json_str = to_openvex_json_pretty(&doc2);
        assert!(json_str.is_ok());
        let parsed = Baseline::from_json_str(&json_str.unwrap_or_default());
        assert!(parsed.is_ok());
        if let Ok(bl) = parsed {
            assert_eq!(bl.entries.len(), 1);
            assert_eq!(
                bl.entries.first().map(|e| e.fingerprint.as_str()),
                Some(fp.as_str())
            );
        }
    }

    #[test]
    fn build_openvex_document_isolates_baseline_overrides_by_full_purl() {
        let openvex_override = r#"{
          "@context": "https://openvex.dev/ns/v0.2.0",
          "statements": [
            {
              "vulnerability": { "name": "CVE-2023-2650" },
              "products": [{ "@id": "pkg:cargo/openssl@0.10.50" }],
              "status": "not_affected",
              "justification": "vulnerable_code_not_in_execute_path"
            },
            {
              "vulnerability": { "name": "CVE-2024-9999" },
              "products": [{ "@id": "pkg:golang/org-a/auth" }],
              "status": "not_affected",
              "justification": "vulnerable_code_not_in_execute_path"
            }
          ]
        }"#;
        let parsed = Baseline::from_json_str(openvex_override);
        assert!(parsed.is_ok());
        let Ok(bl) = parsed else { return };

        let report = SbomReport::new(
            Vec::new(),
            vec![
                SbomVulnerability::new(
                    "CVE-2023-2650".to_string(),
                    "pkg:deb/debian/openssl@0.10.50".to_string(),
                    "openssl".to_string(),
                    "0.10.50".to_string(),
                    "0.10.55".to_string(),
                    "deb".to_string(),
                    "var/lib/dpkg/status".to_string(),
                    uirapia_core::Severity::High,
                    "Debian openssl".to_string(),
                    true,
                    0.1,
                    false,
                    "1".repeat(64),
                ),
                SbomVulnerability::new(
                    "CVE-2024-9999".to_string(),
                    "pkg:golang/org-b/auth@v1.0.0".to_string(),
                    "org-b/auth".to_string(),
                    "v1.0.0".to_string(),
                    "v1.2.0".to_string(),
                    "go".to_string(),
                    "go.mod".to_string(),
                    uirapia_core::Severity::High,
                    "Other namespace auth".to_string(),
                    true,
                    0.1,
                    false,
                    "2".repeat(64),
                ),
            ],
        );

        let doc = build_openvex_document(
            "repo",
            &report,
            Some(&bl),
            "0.3.0",
            Some("2026-12-14T00:00:00Z"),
        );
        assert_eq!(doc.statements.len(), 2);
        assert!(
            doc.statements.iter().all(|s| s.status == "affected"),
            "cross-ecosystem/namespace rules must not override reachable vulns: {:?}",
            doc.statements
        );
    }

    #[test]
    fn build_openvex_document_supports_false_positive_and_resolved_with_pedigree() {
        let report = SbomReport::new(
            Vec::new(),
            vec![
                SbomVulnerability::new(
                    "CVE-2023-2650".to_string(),
                    "pkg:deb/debian/openssl@0.10.50".to_string(),
                    "openssl".to_string(),
                    "0.10.50".to_string(),
                    "0.10.55".to_string(),
                    "deb".to_string(),
                    "var/lib/dpkg/status".to_string(),
                    uirapia_core::Severity::High,
                    "Debian openssl".to_string(),
                    true,
                    0.1,
                    false,
                    "1".repeat(64),
                ),
                SbomVulnerability::new(
                    "CVE-2024-9999".to_string(),
                    "pkg:golang/org-b/auth@v1.0.0".to_string(),
                    "org-b/auth".to_string(),
                    "v1.0.0".to_string(),
                    "v1.2.0".to_string(),
                    "go".to_string(),
                    "go.mod".to_string(),
                    uirapia_core::Severity::High,
                    "Other namespace auth".to_string(),
                    true,
                    0.1,
                    false,
                    "2".repeat(64),
                ),
            ],
        );
        let extra_statuses = serde_json::json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [
                {
                    "vulnerability": { "name": "CVE-2023-2650" },
                    "products": [{ "@id": "pkg:deb/debian/openssl@0.10.50" }],
                    "status": "false_positive",
                    "impact_statement": "Verified false positive"
                },
                {
                    "vulnerability": { "name": "CVE-2024-9999" },
                    "products": [{ "@id": "pkg:golang/org-b/auth@v1.0.0" }],
                    "status": "resolved_with_pedigree",
                    "status_notes": "Vendor patched fork"
                }
            ]
        });
        let parsed_extra = Baseline::from_json_str(&extra_statuses.to_string());
        assert!(parsed_extra.is_ok());
        if let Ok(extra_bl) = parsed_extra {
            let doc_extra = build_openvex_document(
                "repo",
                &report,
                Some(&extra_bl),
                "0.3.0",
                Some("2026-12-14T00:00:00Z"),
            );
            assert_eq!(
                doc_extra.statements.first().map(|s| s.status.as_str()),
                Some("not_affected")
            );
            assert_eq!(
                doc_extra.statements.get(1).map(|s| s.status.as_str()),
                Some("fixed")
            );
        }
    }

    #[test]
    fn find_baseline_override_obeys_last_wins_in_openvex_and_cyclonedx() {
        let report = SbomReport::new(
            Vec::new(),
            vec![SbomVulnerability::new(
                "CVE-2024-6666".to_string(),
                "pkg:npm/lodash@4.17.20".to_string(),
                "lodash".to_string(),
                "4.17.20".to_string(),
                "4.17.21".to_string(),
                "npm".to_string(),
                "package-lock.json".to_string(),
                uirapia_core::Severity::High,
                "Prototype pollution".to_string(),
                true,
                0.4,
                false,
                "a".repeat(64),
            )],
        );

        let cases = [
            (
                serde_json::json!({
                    "@context": "https://openvex.dev/ns/v0.2.0",
                    "statements": [
                        {
                            "vulnerability": { "name": "CVE-2024-6666" },
                            "products": [{ "@id": "pkg:npm/lodash@4.17.20" }],
                            "status": "not_affected",
                            "justification": "component_not_present"
                        },
                        {
                            "vulnerability": { "name": "CVE-2024-6666" },
                            "products": [{ "@id": "pkg:npm/lodash@4.17.20" }],
                            "status": "affected",
                            "action_statement": "Confirmed reachable in production"
                        }
                    ]
                }),
                "affected",
                "exploitable",
            ),
            (
                serde_json::json!({
                    "@context": "https://openvex.dev/ns/v0.2.0",
                    "statements": [
                        {
                            "vulnerability": { "name": "CVE-2024-6666" },
                            "products": [{ "@id": "pkg:npm/lodash@4.17.20" }],
                            "status": "affected"
                        },
                        {
                            "vulnerability": { "name": "CVE-2024-6666" },
                            "products": [{ "@id": "pkg:npm/lodash@4.17.20" }],
                            "status": "not_affected",
                            "justification": "vulnerable_code_not_in_execute_path"
                        }
                    ]
                }),
                "not_affected",
                "not_affected",
            ),
        ];

        for (doc_json, expected_vex, expected_cdx) in cases {
            let parsed = Baseline::from_json_str(&doc_json.to_string());
            assert!(parsed.is_ok());
            if let Ok(bl) = parsed {
                let vex = build_openvex_document(
                    "repo",
                    &report,
                    Some(&bl),
                    "0.3.0",
                    Some("2026-12-15T00:00:00Z"),
                );
                assert_eq!(
                    vex.statements.first().map(|s| s.status.as_str()),
                    Some(expected_vex)
                );
                let cdx = crate::build_cyclonedx_bom_with_baseline(
                    "repo",
                    &report,
                    true,
                    Some(&bl),
                    "0.3.0",
                    Some("2026-12-15T00:00:00Z"),
                );
                assert_eq!(
                    cdx.vulnerabilities
                        .as_deref()
                        .and_then(|vs| vs.first())
                        .map(|v| v.analysis.state.as_str()),
                    Some(expected_cdx)
                );
            }
        }
    }

    #[test]
    fn unknown_reachability_and_unpatched_render_cleanly_in_cyclonedx_and_openvex() {
        let mut vuln = SbomVulnerability::new(
            "CVE-2026-8888".to_string(),
            "pkg:apk/alpine/busybox@1.34.1-r0".to_string(),
            "busybox".to_string(),
            "1.34.1-r0".to_string(),
            String::new(),
            "apk".to_string(),
            "lib/apk/db/installed".to_string(),
            uirapia_core::Severity::High,
            "Unpatched image finding".to_string(),
            false,
            0.1,
            false,
            "b".repeat(64),
        );
        vuln.reachability_provenance = Some(ReachabilityProvenance::Unknown);
        let report = SbomReport::new(Vec::new(), vec![vuln]);

        let cdx =
            crate::build_cyclonedx_bom("img", &report, true, "0.3.0", Some("2026-12-24T00:00:00Z"));
        let cdx_v = cdx.vulnerabilities.as_deref().and_then(|vs| vs.first());
        assert_eq!(cdx_v.map(|v| v.analysis.state.as_str()), Some("in_triage"));
        assert!(
            cdx_v
                .and_then(|v| v.recommendation.as_deref())
                .is_some_and(|r| r.contains("No upstream fix available"))
        );
        assert_eq!(
            cdx_v.and_then(|v| v
                .properties
                .iter()
                .find(|p| p.name == "uirapia:reachable")
                .map(|p| p.value.as_str())),
            Some("unknown")
        );

        let vex =
            build_openvex_document("img", &report, None, "0.3.0", Some("2026-12-24T00:00:00Z"));
        assert_eq!(
            vex.statements.first().map(|s| s.status.as_str()),
            Some("under_investigation")
        );
        assert!(
            vex.statements
                .first()
                .and_then(|s| s.status_notes.as_deref())
                .is_some_and(|n| n.contains("reachability was not analyzed"))
        );
    }
}
