// SPDX-License-Identifier: Apache-2.0

//! Native `OpenVEX` v0.2.0 `JSON-LD` serializer and triage statement mapper.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use uirapia_core::{
    Baseline, BaselineEntry, ReachabilityProvenance, SbomReport, SbomVulnerability, VexAuthority,
    VexJustification, VexPolicy, VexStatus, compute_fingerprint, current_utc_rfc3339,
    extract_uirapia_fingerprint, sanitize_snippet, sanitize_text_with_limit,
};

use crate::cyclonedx::clean_workspace_slug;

pub const OPENVEX_CONTEXT_URL: &str = "https://openvex.dev/ns/v0.2.0";
const OPENVEX_PROSE_MAX_CHARS: usize = 1024;

fn find_uirapia_marker_start(lower: &str, fp_idx: usize) -> Option<usize> {
    let before_raw = lower.get(..fp_idx)?;
    let before_trimmed = before_raw.trim_end();
    if before_trimmed.len() == before_raw.len() {
        return None;
    }
    let prefix_before_uirapia = before_trimmed.strip_suffix("uirapia")?;
    if prefix_before_uirapia
        .chars()
        .next_back()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    Some(prefix_before_uirapia.len())
}

fn marker_span_end(
    lower: &str,
    value_start: usize,
    value_slice: &str,
    wrapped_open: bool,
) -> Option<usize> {
    let hex_len = value_slice
        .bytes()
        .take_while(u8::is_ascii_hexdigit)
        .count();
    if !wrapped_open {
        return (hex_len == 64).then_some(value_start + 64);
    }
    let after_hex = value_slice.get(hex_len..)?;
    if let Some(close_rel) = after_hex.find(')') {
        let between = after_hex.get(..close_rel)?;
        return between
            .chars()
            .all(|c| c == '.' || c.is_whitespace())
            .then_some(value_start + hex_len + close_rel + 1);
    }
    after_hex
        .chars()
        .all(|c| c == '.' || c.is_whitespace())
        .then_some(lower.len())
}

fn strip_fingerprint_markers(raw: &str) -> String {
    let needle = "fingerprint:";
    let mut out = raw.to_string();
    loop {
        let lower = out.to_ascii_lowercase();
        let mut removed = false;
        let mut search_end = lower.len();
        while let Some(fp_idx) = lower.get(..search_end).and_then(|s| s.rfind(needle)) {
            search_end = fp_idx;
            let Some(uirapia_start) = find_uirapia_marker_start(&lower, fp_idx) else {
                continue;
            };
            let after_start = fp_idx + needle.len();
            let Some(after_raw) = lower.get(after_start..) else {
                continue;
            };
            let ws_len = after_raw.len() - after_raw.trim_start().len();
            let value_start = after_start + ws_len;
            let Some(value_slice) = lower.get(value_start..) else {
                continue;
            };
            let wrapped_open = lower.get(..uirapia_start).is_some_and(|s| s.ends_with('('));
            let span_start = if wrapped_open {
                uirapia_start - 1
            } else {
                uirapia_start
            };
            if let Some(end_idx) = marker_span_end(&lower, value_start, value_slice, wrapped_open) {
                let prefix = out.get(..span_start).unwrap_or("").trim_end();
                let suffix = out.get(end_idx..).unwrap_or("").trim_start();
                out = if prefix.is_empty() {
                    suffix.to_string()
                } else if suffix.is_empty() {
                    prefix.to_string()
                } else {
                    format!("{prefix} {suffix}")
                };
                removed = true;
                break;
            }
        }
        if !removed {
            break;
        }
    }
    out
}

fn format_note_with_fingerprint(
    raw_note: &str,
    fp: &str,
    leading_justification: Option<&str>,
) -> String {
    let mut prose = strip_fingerprint_markers(raw_note);
    if let Some(vj) = leading_justification {
        let prefix = format!("{vj} | ");
        while prose
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(&prefix))
        {
            prose = prose.get(prefix.len()..).unwrap_or("").to_string();
        }
    }
    let clean_prose = sanitize_text_with_limit(&prose, OPENVEX_PROSE_MAX_CHARS);
    let trimmed_prose = clean_prose.trim();
    let fp_lower = fp.trim().to_ascii_lowercase();
    if trimmed_prose.is_empty() {
        format!("(uirapia fingerprint: {fp_lower})")
    } else {
        format!("{trimmed_prose} (uirapia fingerprint: {fp_lower})")
    }
}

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

type OpenVexOutcome = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn reachability_openvex_fields(vuln: &SbomVulnerability) -> OpenVexOutcome {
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
        ReachabilityProvenance::TransitiveImport => (
            "under_investigation".to_string(),
            Some(format!(
                "Dependency `{}` in `{}` is not directly imported, but is pulled in transitively by a directly imported package (uirapia fingerprint: {}).",
                sanitize_snippet(&vuln.package_name),
                sanitize_snippet(&vuln.manifest_path),
                vuln.fingerprint
            )),
            None,
            None,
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
}

fn build_statement_for_vuln(
    vuln: &SbomVulnerability,
    policy: Option<&VexPolicy>,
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
        policy.and_then(|p| p.resolver().resolve_sbom_vulnerability(vuln))
    {
        let ov_status = decision.status.as_openvex_str();
        let ov_just = if ov_status == "not_affected" {
            decision
                .justification
                .and_then(VexJustification::as_openvex_str)
        } else {
            None
        };
        let with_fp = format_note_with_fingerprint(&decision.note, &vuln.fingerprint, ov_just);
        match ov_status {
            "not_affected" => (
                "not_affected".to_string(),
                None,
                ov_just.map(str::to_owned),
                Some(with_fp),
                None,
            ),
            "affected" => ("affected".to_string(), None, None, None, Some(with_fp)),
            other => (other.to_string(), Some(with_fp), None, None, None),
        }
    } else {
        reachability_openvex_fields(vuln)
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
    let ov_just = if status == "not_affected" {
        VexJustification::parse(&entry.justification).and_then(VexJustification::as_openvex_str)
    } else {
        None
    };
    let note_with_fp =
        format_note_with_fingerprint(&entry.justification, &entry.fingerprint, ov_just);
    let (status_notes, justification, impact_statement, action_statement) = match status {
        "not_affected" => (None, ov_just.map(str::to_owned), Some(note_with_fp), None),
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

/// Builds a standard `OpenVEX` v0.2.0 `JSON-LD` document from an [`SbomReport`] and optional
/// multi-source [`VexPolicy`].
#[must_use]
pub fn build_openvex_document_with_policy(
    workspace_name: &str,
    report: &SbomReport,
    policy: Option<&VexPolicy>,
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
        statements.push(build_statement_for_vuln(vuln, policy, &timestamp));
    }

    if let Some(pol) = policy {
        let mut extra = Vec::new();
        for entry in pol.local_entries().into_iter().rev() {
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

/// Builds a standard `OpenVEX` v0.2.0 `JSON-LD` document from an [`SbomReport`] and optional [`Baseline`].
#[must_use]
pub fn build_openvex_document(
    workspace_name: &str,
    report: &SbomReport,
    baseline: Option<&Baseline>,
    tool_version: &str,
    timestamp_override: Option<&str>,
) -> OpenVexDocument {
    let policy = baseline
        .cloned()
        .map(|bl| VexPolicy::from_baseline(bl, VexAuthority::Local));
    build_openvex_document_with_policy(
        workspace_name,
        report,
        policy.as_ref(),
        tool_version,
        timestamp_override,
    )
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

fn statement_matches_fingerprint(stmt: &OpenVexStatement, expected_fp_lower: &str) -> bool {
    [
        stmt.impact_statement.as_deref(),
        stmt.status_notes.as_deref(),
        stmt.action_statement.as_deref(),
    ]
    .into_iter()
    .flatten()
    .filter_map(extract_uirapia_fingerprint)
    .any(|fp| fp == expected_fp_lower)
}

fn build_triage_statement(input: &VexTriageInput<'_>, timestamp: &str) -> OpenVexStatement {
    let clean_rule = sanitize_snippet(input.rule_id);
    let resolved_just = if input.status == "not_affected" {
        input.vex_justification.map(str::to_owned).or_else(|| {
            VexJustification::parse(input.justification)
                .and_then(VexJustification::as_openvex_str)
                .map(str::to_owned)
        })
    } else {
        None
    };
    let note_with_fp = format_note_with_fingerprint(
        input.justification,
        input.fingerprint,
        resolved_just.as_deref(),
    );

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
        "not_affected" => (None, resolved_just, Some(note_with_fp), None),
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
#[must_use]
pub fn upsert_openvex_triage(
    existing_doc: Option<OpenVexDocument>,
    input: &VexTriageInput<'_>,
) -> (OpenVexDocument, &'static str) {
    let timestamp = current_utc_rfc3339();
    let slug = clean_workspace_slug(input.workspace_name);
    let stmt = build_triage_statement(input, &timestamp);
    let expected_fp = input.fingerprint.trim().to_ascii_lowercase();

    let (mut doc, action) = match existing_doc {
        Some(mut doc) => {
            let before = doc.statements.len();
            doc.statements
                .retain(|s| !statement_matches_fingerprint(s, &expected_fp));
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

    #[test]
    fn upsert_openvex_triage_matches_uppercase_and_whitespace_fingerprint_variants() {
        let lower_fp = "a1b2c3d4e5f60718".repeat(4);
        let upper_fp = lower_fp.to_ascii_uppercase();
        let existing_json = serde_json::json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://github.com/fike/uirapia/openvex/test",
            "author": "Uirapia AppSec Engine",
            "role": "Automated Reachable SCA & Triage Scanner",
            "timestamp": "2026-12-24T00:00:00Z",
            "version": 1,
            "tooling": "uirapia/0.3.0",
            "statements": [{
                "vulnerability": { "name": "CVE-2023-2650" },
                "timestamp": "2026-12-24T00:00:00Z",
                "products": [{ "@id": "pkg:cargo/openssl@0.10.50" }],
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "impact_statement": format!("Old note (UIRAPIA   FINGERPRINT:   {upper_fp})")
            }]
        });
        let existing = parse_openvex_json(&existing_json.to_string()).ok();
        let input = VexTriageInput {
            fingerprint: &lower_fp,
            rule_id: "CVE-2023-2650",
            status: "not_affected",
            vex_justification: Some("vulnerable_code_not_in_execute_path"),
            justification: "Updated rationale confirming parser is unreachable",
            purl: Some("pkg:cargo/openssl@0.10.50"),
            workspace_name: "demo-repo",
            tool_version: "0.3.0",
        };
        let (doc, action) = upsert_openvex_triage(existing, &input);
        assert_eq!(action, "updated");
        assert_eq!(doc.statements.len(), 1);
        let impact = doc
            .statements
            .first()
            .and_then(|s| s.impact_statement.as_deref())
            .unwrap_or("");
        assert_eq!(impact.matches("uirapia fingerprint:").count(), 1);
        assert!(impact.ends_with(&format!("(uirapia fingerprint: {lower_fp})")));
    }

    #[test]
    fn validate_openvex_status_and_justification_cover_all_arms_and_reject_invalid() {
        for (raw, expected) in [
            ("not_affected", "not_affected"),
            ("  NOT_AFFECTED ", "not_affected"),
            ("under_investigation", "under_investigation"),
            ("fixed", "fixed"),
            ("affected", "affected"),
        ] {
            assert_eq!(validate_openvex_status(raw), Ok(expected));
        }
        for invalid in ["", "xyzzy", "false_positive", "unknown"] {
            assert!(
                validate_openvex_status(invalid).is_err(),
                "expected invalid status rejected: {invalid}"
            );
        }

        for (raw, expected) in [
            ("component_not_present", "component_not_present"),
            (" COMPONENT_NOT_PRESENT ", "component_not_present"),
            ("vulnerable_code_not_present", "vulnerable_code_not_present"),
            (
                "vulnerable_code_not_in_execute_path",
                "vulnerable_code_not_in_execute_path",
            ),
            (
                "vulnerable_code_cannot_be_controlled_by_adversary",
                "vulnerable_code_cannot_be_controlled_by_adversary",
            ),
            (
                "inline_mitigations_already_exist",
                "inline_mitigations_already_exist",
            ),
        ] {
            assert_eq!(validate_openvex_justification(raw), Ok(expected));
        }
        for invalid in ["", "xyzzy", "invalid_justification"] {
            assert!(
                validate_openvex_justification(invalid).is_err(),
                "expected invalid justification rejected: {invalid}"
            );
        }
    }

    #[test]
    fn osv_vuln_iri_and_fingerprint_marker_stripping_kill_all_mutants() {
        for id in [
            "CVE-2023-2650",
            "GHSA-1234-abcd-5678",
            "RUSTSEC-2023-0044",
            "PYSEC-2024-0001",
            "GO-2024-0001",
            "cve-2023-2650",
        ] {
            assert_eq!(
                osv_vuln_iri(id),
                Some(format!("https://osv.dev/vulnerability/{id}"))
            );
        }
        assert_eq!(osv_vuln_iri("UIRAPIA-PY-001"), None);

        assert_eq!(
            find_uirapia_marker_start("myuirapia fingerprint:", 10),
            None
        );
        assert_eq!(
            find_uirapia_marker_start("my_uirapia fingerprint:", 11),
            None
        );
        assert_eq!(find_uirapia_marker_start("uirapiafingerprint:", 7), None);
        assert_eq!(
            find_uirapia_marker_start("(uirapia fingerprint:", 9),
            Some(1)
        );
        assert_eq!(
            find_uirapia_marker_start("uirapia fingerprint:", 8),
            Some(0)
        );

        let fp = "a1b2c3d4e5f60718".repeat(4);
        let unwrapped = format!("prefix uirapia fingerprint: {fp} suffix");
        assert_eq!(
            marker_span_end(&unwrapped, 28, unwrapped.get(28..).unwrap_or(""), false),
            Some(28 + 64)
        );
        let short_fp = fp.get(..63).unwrap_or("");
        assert_eq!(marker_span_end(short_fp, 0, short_fp, false), None);
        assert_eq!(strip_fingerprint_markers(&unwrapped), "prefix suffix");

        let dots = "abc (uirapia fingerprint: abcd...) tail";
        assert_eq!(
            marker_span_end(dots, 26, dots.get(26..).unwrap_or(""), true),
            Some(34)
        );
        assert_eq!(strip_fingerprint_markers(dots), "abc tail");

        let spaces = "abc (uirapia fingerprint: abcd   ) tail";
        assert_eq!(
            marker_span_end(spaces, 26, spaces.get(26..).unwrap_or(""), true),
            Some(34)
        );
        assert_eq!(strip_fingerprint_markers(spaces), "abc tail");

        let bad_between = "abc (uirapia fingerprint: abcdxyz) tail";
        assert_eq!(
            marker_span_end(bad_between, 26, bad_between.get(26..).unwrap_or(""), true),
            None
        );

        assert_eq!(
            strip_fingerprint_markers(&format!("note (uirapia fingerprint:{fp})")),
            "note"
        );
        assert_eq!(
            strip_fingerprint_markers(&format!("note (uirapia fingerprint:   {fp})")),
            "note"
        );
    }

    #[test]
    fn build_statement_for_vuln_covers_summary_fix_and_reachability() {
        let make_vuln = |summary: &str, fixed: &str, reachable: bool, fp_ch: &str| {
            SbomVulnerability::new(
                "CVE-2023-2650".to_string(),
                "pkg:cargo/openssl@0.10.50".to_string(),
                "openssl".to_string(),
                "0.10.50".to_string(),
                fixed.to_string(),
                "cargo".to_string(),
                "Cargo.lock".to_string(),
                uirapia_core::Severity::High,
                summary.to_string(),
                reachable,
                0.1,
                false,
                fp_ch.repeat(64),
            )
        };

        let with_summary = build_statement_for_vuln(
            &make_vuln("Buffer overflow", "0.10.55", true, "a"),
            None,
            "2026-12-25T00:00:00Z",
        );
        assert_eq!(
            with_summary.vulnerability.description.as_deref(),
            Some("Buffer overflow")
        );
        assert_eq!(with_summary.status, "affected");
        assert!(
            with_summary
                .action_statement
                .as_deref()
                .is_some_and(|a| a.contains("Upgrade `openssl` from `0.10.50` to >= `0.10.55`"))
        );

        let no_summary_empty_fix =
            build_statement_for_vuln(&make_vuln("", "", true, "b"), None, "2026-12-25T00:00:00Z");
        assert!(no_summary_empty_fix.vulnerability.description.is_none());
        assert!(
            no_summary_empty_fix
                .action_statement
                .as_deref()
                .is_some_and(|a| a.contains("No upstream fix available yet"))
        );

        let sentinel_fix = build_statement_for_vuln(
            &make_vuln("Unpatched", "999999.0.0", true, "c"),
            None,
            "2026-12-25T00:00:00Z",
        );
        assert!(
            sentinel_fix
                .action_statement
                .as_deref()
                .is_some_and(|a| a.contains("No upstream fix available yet"))
        );

        let not_imported = build_statement_for_vuln(
            &make_vuln("Unused dep", "0.10.55", false, "d"),
            None,
            "2026-12-25T00:00:00Z",
        );
        assert_eq!(not_imported.status, "not_affected");
        assert_eq!(
            not_imported.justification.as_deref(),
            Some("vulnerable_code_not_in_execute_path")
        );
        assert!(
            not_imported
                .impact_statement
                .as_deref()
                .is_some_and(|i| i.contains("no workspace source imports"))
        );
    }

    #[test]
    fn build_statement_for_vuln_respects_baseline_overrides() {
        let make_vuln = |summary: &str, fixed: &str, reachable: bool, fp_ch: &str| {
            SbomVulnerability::new(
                "CVE-2023-2650".to_string(),
                "pkg:cargo/openssl@0.10.50".to_string(),
                "openssl".to_string(),
                "0.10.50".to_string(),
                fixed.to_string(),
                "cargo".to_string(),
                "Cargo.lock".to_string(),
                uirapia_core::Severity::High,
                summary.to_string(),
                reachable,
                0.1,
                false,
                fp_ch.repeat(64),
            )
        };
        let fp_na = "e".repeat(64);
        let fp_aff = "f".repeat(64);
        let mut bl = Baseline::default();
        bl.entries.extend([
            BaselineEntry::new(
                fp_na,
                "CVE-2023-2650".to_string(),
                "not_affected".to_string(),
                "component_not_present | Not bundled".to_string(),
            ),
            BaselineEntry::new(
                fp_aff,
                "CVE-2023-2650".to_string(),
                "affected".to_string(),
                "component_not_present | Exploitable in prod".to_string(),
            ),
        ]);
        let policy = VexPolicy::from_baseline(bl, VexAuthority::Local);
        let overridden_na = build_statement_for_vuln(
            &make_vuln("Overridden NA", "0.10.55", true, "e"),
            Some(&policy),
            "2026-12-25T00:00:00Z",
        );
        assert_eq!(overridden_na.status, "not_affected");
        assert_eq!(
            overridden_na.justification.as_deref(),
            Some("component_not_present")
        );
        assert!(overridden_na.impact_statement.is_some());

        let overridden_aff = build_statement_for_vuln(
            &make_vuln("Overridden AFF", "0.10.55", false, "f"),
            Some(&policy),
            "2026-12-25T00:00:00Z",
        );
        assert_eq!(overridden_aff.status, "affected");
        assert!(overridden_aff.justification.is_none());
        assert!(overridden_aff.action_statement.is_some());
    }

    #[test]
    fn build_statement_for_extra_baseline_covers_all_statuses() {
        let mut extra_bl = Baseline::default();
        extra_bl.entries.extend([
            BaselineEntry::new(
                "1".repeat(64),
                "UIRAPIA-PY-001".to_string(),
                "not_affected".to_string(),
                "component_not_present | Not bundled".to_string(),
            ),
            BaselineEntry::new(
                "2".repeat(64),
                "UIRAPIA-JS-001".to_string(),
                "affected".to_string(),
                "component_not_present | Exploitable in prod".to_string(),
            ),
            BaselineEntry::new(
                "3".repeat(64),
                "UIRAPIA-GO-001".to_string(),
                "under_investigation".to_string(),
                "Checking call graph".to_string(),
            ),
        ]);
        let extra_doc = build_openvex_document(
            "demo",
            &SbomReport::new(Vec::new(), Vec::new()),
            Some(&extra_bl),
            "0.3.0",
            Some("2026-12-25T00:00:00Z"),
        );
        assert_eq!(extra_doc.statements.len(), 3);
        let s0 = extra_doc.statements.first();
        assert_eq!(s0.map(|s| s.status.as_str()), Some("not_affected"));
        assert_eq!(
            s0.and_then(|s| s.justification.as_deref()),
            Some("component_not_present")
        );
        assert!(
            s0.and_then(|s| s.impact_statement.as_deref())
                .is_some_and(|i| i.starts_with("Not bundled ("))
        );

        let s1 = extra_doc.statements.get(1);
        assert_eq!(s1.map(|s| s.status.as_str()), Some("affected"));
        assert!(s1.and_then(|s| s.action_statement.as_deref()).is_some());
        assert!(s1.and_then(|s| s.status_notes.as_deref()).is_none());
        assert!(s1.and_then(|s| s.justification.as_deref()).is_none());

        let s2 = extra_doc.statements.get(2);
        assert_eq!(s2.map(|s| s.status.as_str()), Some("under_investigation"));
        assert!(s2.and_then(|s| s.status_notes.as_deref()).is_some());
        assert!(s2.and_then(|s| s.action_statement.as_deref()).is_none());
        assert!(s2.and_then(|s| s.impact_statement.as_deref()).is_none());
    }

    #[test]
    fn upsert_openvex_triage_preserves_other_statements_distinguishes_insert_vs_update_and_handles_affected()
     {
        let fp1 = "1".repeat(64);
        let fp2 = "2".repeat(64);
        let in1 = VexTriageInput {
            fingerprint: &fp1,
            rule_id: "UIRAPIA-PY-001",
            status: "affected",
            vex_justification: None,
            justification: "Confirmed reachable sink",
            purl: None,
            workspace_name: "demo-repo",
            tool_version: "0.3.0",
        };
        let (doc1, act1) = upsert_openvex_triage(None, &in1);
        assert_eq!(act1, "inserted");
        assert_eq!(doc1.statements.len(), 1);
        let st0 = doc1.statements.first();
        assert_eq!(st0.map(|s| s.status.as_str()), Some("affected"));
        assert!(st0.and_then(|s| s.action_statement.as_deref()).is_some());
        assert!(st0.and_then(|s| s.status_notes.as_deref()).is_none());
        assert!(st0.and_then(|s| s.impact_statement.as_deref()).is_none());
        assert!(st0.is_some_and(|s| statement_matches_fingerprint(s, &fp1)));
        assert!(st0.is_some_and(|s| !statement_matches_fingerprint(s, &fp2)));

        let in2 = VexTriageInput {
            fingerprint: &fp2,
            rule_id: "CVE-2023-2650",
            status: "not_affected",
            vex_justification: Some("inline_mitigations_already_exist"),
            justification: "Mitigated by strict TLS profile",
            purl: Some("pkg:cargo/openssl@0.10.50"),
            workspace_name: "demo-repo",
            tool_version: "0.3.0",
        };
        let (doc2, act2) = upsert_openvex_triage(Some(doc1), &in2);
        assert_eq!(act2, "inserted");
        assert_eq!(doc2.statements.len(), 2);

        let in1_update = VexTriageInput {
            fingerprint: &fp1,
            rule_id: "UIRAPIA-PY-001",
            status: "fixed",
            vex_justification: None,
            justification: "Replaced shell=True with argument array",
            purl: None,
            workspace_name: "demo-repo",
            tool_version: "0.3.0",
        };
        let (doc3, act3) = upsert_openvex_triage(Some(doc2), &in1_update);
        assert_eq!(act3, "updated");
        assert_eq!(doc3.statements.len(), 2);
        assert_eq!(doc3.version, 3);
        assert!(
            doc3.statements
                .iter()
                .any(|s| statement_matches_fingerprint(s, &fp2))
        );
        let updated = doc3
            .statements
            .iter()
            .find(|s| statement_matches_fingerprint(s, &fp1));
        assert_eq!(updated.map(|s| s.status.as_str()), Some("fixed"));
        assert!(updated.and_then(|s| s.status_notes.as_deref()).is_some());
    }

    #[test]
    fn reachability_openvex_fields_maps_transitive_import_to_under_investigation() {
        let mut vuln = SbomVulnerability::new(
            "CVE-2026-1000".to_string(),
            "pkg:npm/lodash@4.17.20".to_string(),
            "lodash".to_string(),
            "4.17.20".to_string(),
            "4.17.21".to_string(),
            "npm".to_string(),
            "package-lock.json".to_string(),
            uirapia_core::Severity::High,
            "test".to_string(),
            false,
            0.1,
            false,
            "b".repeat(64),
        );
        vuln.reachability_provenance = Some(ReachabilityProvenance::TransitiveImport);
        let (status, notes, justification, impact, action) = reachability_openvex_fields(&vuln);
        assert_eq!(status, "under_investigation");
        assert!(notes.is_some_and(|n| n.contains("transitively")));
        assert!(justification.is_none());
        assert!(impact.is_none());
        assert!(action.is_none());
    }
}
