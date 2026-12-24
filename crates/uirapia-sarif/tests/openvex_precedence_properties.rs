// SPDX-License-Identifier: Apache-2.0

//! Property-based and adversarial regression tests for `OpenVEX` / `Baseline` last-wins
//! precedence, exact `vuln_id` matching, duplicate upsert deduplication, and full-fingerprint
//! note markers (`#198`).

use std::path::PathBuf;

use uirapia_core::{
    Baseline, BaselineEntry, Confidence, CweId, EngineKind, Finding, SbomReport, SbomVulnerability,
    Severity, SourcePosition, compute_fingerprint,
};
use uirapia_sarif::{
    VexTriageInput, build_cyclonedx_bom_with_baseline, build_openvex_document, parse_openvex_json,
    to_openvex_json_pretty, upsert_openvex_triage,
};

fn sca_finding(cve: &str, purl: &str, fp: &str) -> Finding {
    let mut finding = Finding::new(
        "UIRAPIA-SCA-001".to_string(),
        EngineKind::Sca,
        Severity::High,
        Confidence::High,
        format!("Vulnerable dependency `pkg@1.0.0` ({cve}: issue; reachable)"),
        PathBuf::from("package-lock.json"),
        SourcePosition::one(),
        fp.to_string(),
    );
    finding.cwe = CweId::new(1395);
    finding.reachable = Some(true);
    finding.purl = Some(purl.to_string());
    finding
}

fn sbom_vuln(cve: &str, purl: &str, fp: &str) -> SbomVulnerability {
    SbomVulnerability::new(
        cve.to_string(),
        purl.to_string(),
        "pkg".to_string(),
        "1.0.0".to_string(),
        "1.0.1".to_string(),
        "npm".to_string(),
        "package-lock.json".to_string(),
        Severity::High,
        "Test advisory".to_string(),
        true,
        0.2,
        false,
        fp.to_string(),
    )
}

#[test]
fn cross_tier_last_wins_precedence_holds_everywhere() {
    let fp = compute_fingerprint("UIRAPIA-SCA-001", "package-lock.json", "pkg-1");
    let purl = "pkg:npm/pkg@1.0.0";
    let report = SbomReport::new(Vec::new(), vec![sbom_vuln("CVE-2024-12345", purl, &fp)]);

    // Case 1: Earlier fp not_affected overridden by later PURL affected.
    let fp_then_purl = serde_json::json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [
            {
                "vulnerability": { "name": "CVE-2024-12345" },
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path",
                "impact_statement": format!("Suppressed earlier (uirapia fingerprint: {fp})")
            },
            {
                "vulnerability": { "name": "CVE-2024-12345" },
                "products": [{ "@id": purl }],
                "status": "affected",
                "action_statement": "Re-opened later by PURL rule"
            }
        ]
    });
    let Ok(bl1) = Baseline::from_json_str(&fp_then_purl.to_string()) else {
        return;
    };
    let (kept1, sup1) = bl1.filter_findings(vec![sca_finding("CVE-2024-12345", purl, &fp)]);
    assert_eq!(sup1, 0);
    assert_eq!(kept1.len(), 1);
    assert_eq!(
        kept1.first().and_then(|f| f.vex_status.as_deref()),
        Some("affected")
    );
    let vex1 = build_openvex_document(
        "repo",
        &report,
        Some(&bl1),
        "0.3.0",
        Some("2026-12-16T00:00:00Z"),
    );
    assert_eq!(
        vex1.statements.first().map(|s| s.status.as_str()),
        Some("affected")
    );
    let cdx1 = build_cyclonedx_bom_with_baseline(
        "repo",
        &report,
        true,
        Some(&bl1),
        "0.3.0",
        Some("2026-12-16T00:00:00Z"),
    );
    assert_eq!(
        cdx1.vulnerabilities
            .as_deref()
            .and_then(|v| v.first())
            .map(|v| v.analysis.state.as_str()),
        Some("exploitable")
    );

    // Case 2: Earlier PURL not_affected overridden by later fp affected.
    let purl_then_fp = serde_json::json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [
            {
                "vulnerability": { "name": "CVE-2024-12345" },
                "products": [{ "@id": purl }],
                "status": "not_affected",
                "justification": "component_not_present"
            },
            {
                "vulnerability": { "name": "CVE-2024-12345" },
                "status": "affected",
                "action_statement": format!("Confirmed present (uirapia fingerprint: {fp})")
            }
        ]
    });
    let Ok(bl2) = Baseline::from_json_str(&purl_then_fp.to_string()) else {
        return;
    };
    let (kept2, sup2) = bl2.filter_findings(vec![sca_finding("CVE-2024-12345", purl, &fp)]);
    assert_eq!(sup2, 0);
    assert_eq!(
        kept2.first().and_then(|f| f.vex_status.as_deref()),
        Some("affected")
    );
}

#[test]
fn duplicate_upsert_and_long_note_fingerprint_marker_preserve_state() {
    let fp = compute_fingerprint("UIRAPIA-SCA-001", "package-lock.json", "pkg-1");
    let purl = "pkg:npm/pkg@1.0.0";
    let report = SbomReport::new(Vec::new(), vec![sbom_vuln("CVE-2024-12345", purl, &fp)]);

    // Duplicate entries in Baseline deduplicate last-wins in upsert_entry and build_openvex_document.
    let fp_extra = "b".repeat(64);
    let mut dup_bl = Baseline::new(
        vec![
            BaselineEntry::new(
                fp_extra.clone(),
                "UIRAPIA-PY-001".to_string(),
                "under_investigation".to_string(),
                "First".to_string(),
            ),
            BaselineEntry::new(
                fp_extra.clone(),
                "UIRAPIA-PY-001".to_string(),
                "fixed".to_string(),
                "Second wins".to_string(),
            ),
        ],
        Vec::new(),
    );
    let vex_dedup = build_openvex_document(
        "repo",
        &report,
        Some(&dup_bl),
        "0.3.0",
        Some("2026-12-16T00:00:00Z"),
    );
    let extra_stmts: Vec<_> = vex_dedup
        .statements
        .iter()
        .filter(|s| s.vulnerability.name == "UIRAPIA-PY-001")
        .collect();
    assert_eq!(extra_stmts.len(), 1);
    assert_eq!(
        extra_stmts.first().map(|s| s.status.as_str()),
        Some("fixed")
    );

    assert_eq!(
        dup_bl.upsert_entry(BaselineEntry::new(
            fp_extra.clone(),
            "UIRAPIA-PY-001".to_string(),
            "not_affected".to_string(),
            "Final upsert".to_string(),
        )),
        "updated"
    );
    assert_eq!(dup_bl.entries.len(), 1);
    assert_eq!(
        dup_bl.entries.first().map(|e| e.status.as_str()),
        Some("not_affected")
    );
}

#[test]
fn long_note_and_upsert_openvex_triage_dedup_and_preserve_marker() {
    let fp = compute_fingerprint("UIRAPIA-SCA-001", "package-lock.json", "pkg-1");
    let purl = "pkg:npm/pkg@1.0.0";
    let report = SbomReport::new(Vec::new(), vec![sbom_vuln("CVE-2024-12345", purl, &fp)]);
    let long_prefix = "x".repeat(220);
    let marker_note = format!("{long_prefix} uirapia fingerprint: not_this_fp");
    let dup_raw = serde_json::json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://github.com/fike/uirapia/openvex/test",
        "author": "Uirapia AppSec Engine",
        "role": "Automated Reachable SCA & Triage Scanner",
        "timestamp": "2026-12-16T00:00:00Z",
        "version": 1,
        "tooling": "uirapia/0.3.0",
        "statements": [
            {
                "vulnerability": { "name": "CVE-2024-12345" },
                "timestamp": "2026-12-16T00:00:00Z",
                "products": [{ "@id": purl }],
                "status": "affected",
                "action_statement": format!("Dup1 (uirapia fingerprint: {fp})")
            },
            {
                "vulnerability": { "name": "CVE-2024-12345" },
                "timestamp": "2026-12-16T00:00:00Z",
                "products": [{ "@id": purl }],
                "status": "under_investigation",
                "status_notes": format!("Dup2 (uirapia fingerprint: {fp})")
            }
        ]
    });
    let parsed_existing = parse_openvex_json(&dup_raw.to_string());
    assert!(
        parsed_existing.is_ok(),
        "invalid test fixture: {parsed_existing:?}"
    );
    let existing = parsed_existing.ok();
    let (up_doc, action) = upsert_openvex_triage(
        existing,
        &VexTriageInput {
            fingerprint: &fp,
            rule_id: "UIRAPIA-SCA-001",
            purl: Some(purl),
            status: "not_affected",
            vex_justification: Some("vulnerable_code_not_in_execute_path"),
            justification: &marker_note,
            workspace_name: "repo",
            tool_version: "0.3.0",
        },
    );
    assert_eq!(action, "updated");
    assert_eq!(up_doc.statements.len(), 1);
    let Ok(up_json) = to_openvex_json_pretty(&up_doc) else {
        return;
    };
    let Ok(re_bl) = Baseline::from_json_str(&up_json) else {
        return;
    };
    assert_eq!(re_bl.entries.len(), 1);
    let doc2 = build_openvex_document(
        "repo",
        &report,
        Some(&re_bl),
        "0.3.0",
        Some("2026-12-16T00:00:00Z"),
    );
    assert_eq!(doc2.statements.len(), 1);
    assert!(
        doc2.statements
            .first()
            .and_then(|s| s.impact_statement.as_deref())
            .is_some_and(|imp| imp.contains(&fp)),
        "expected full 64-hex fingerprint marker preserved even after >=210-char note"
    );
}

#[test]
fn prefix_cve_id_never_suppresses_extended_cve_id_across_suffixes() {
    for suffix in 0u32..100 {
        let base_cve = format!("CVE-2024-{:04}", 1000 + suffix);
        let extended_cve = format!("{base_cve}9");
        let fp = "c".repeat(64);
        let purl = "pkg:npm/pkg@1.0.0";
        let doc = serde_json::json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [
                {
                    "vulnerability": { "name": base_cve },
                    "products": [{ "@id": purl }],
                    "status": "not_affected",
                    "justification": "component_not_present"
                },
                {
                    "vulnerability": { "name": "CVE-2024" },
                    "status": "not_affected",
                    "justification": "component_not_present"
                }
            ]
        });
        let Ok(bl) = Baseline::from_json_str(&doc.to_string()) else {
            continue;
        };
        let (kept, suppressed) = bl.filter_findings(vec![sca_finding(&extended_cve, purl, &fp)]);
        assert_eq!(suppressed, 0);
        assert_eq!(kept.len(), 1);
    }

    // All pairs of suppressing vs active statuses obey document order across fp and PURL tiers.
    let statuses = ["not_affected", "fixed", "affected", "under_investigation"];
    for &first_s in &statuses {
        for &second_s in &statuses {
            let fp = "d".repeat(64);
            let purl = "pkg:npm/pkg@1.0.0";
            let fp_then_purl = serde_json::json!({
                "@context": "https://openvex.dev/ns/v0.2.0",
                "statements": [
                    {
                        "vulnerability": { "name": "CVE-2024-9000" },
                        "status": first_s,
                        "justification": "component_not_present",
                        "status_notes": format!("first (uirapia fingerprint: {fp})"),
                        "action_statement": "Investigate"
                    },
                    {
                        "vulnerability": { "name": "CVE-2024-9000" },
                        "products": [{ "@id": purl }],
                        "status": second_s,
                        "justification": "component_not_present",
                        "action_statement": "Override"
                    }
                ]
            });
            if let Ok(bl) = Baseline::from_json_str(&fp_then_purl.to_string()) {
                let (kept, suppressed) =
                    bl.filter_findings(vec![sca_finding("CVE-2024-9000", purl, &fp)]);
                let expected_sup = usize::from(matches!(second_s, "not_affected" | "fixed"));
                assert_eq!(suppressed, expected_sup, "{first_s} -> {second_s}");
                assert_eq!(kept.len(), 1 - expected_sup);
            }
        }
    }
}

#[test]
fn openvex_long_note_multi_cycle_roundtrip_preserves_fingerprint_without_duplication() {
    let sca_fp = compute_fingerprint("UIRAPIA-SCA-001", "package-lock.json", "long-note-sca");
    let extra_fp = compute_fingerprint("UIRAPIA-PY-001", "app.py", "long-note-extra");
    let purl = "pkg:npm/pkg@1.0.0";
    let report = SbomReport::new(Vec::new(), vec![sbom_vuln("CVE-2024-12345", purl, &sca_fp)]);
    let long_prose = format!(
        "Verified across production routes and telemetry that this code path cannot be reached: {}",
        "audited-call-graph-edge ".repeat(12)
    );
    assert!(long_prose.chars().count() > 300);

    let mut bl = Baseline::new(
        vec![
            BaselineEntry::new(
                sca_fp.clone(),
                "CVE-2024-12345".to_string(),
                "not_affected".to_string(),
                format!("vulnerable_code_not_in_execute_path | {long_prose}"),
            ),
            BaselineEntry::new(
                extra_fp.clone(),
                "UIRAPIA-PY-001".to_string(),
                "not_affected".to_string(),
                format!("inline_mitigations_already_exist | {long_prose}"),
            ),
        ],
        Vec::new(),
    );

    let mut cycle_lengths: Vec<(usize, usize)> = Vec::new();
    for cycle in 0..5 {
        let doc = build_openvex_document(
            "repo",
            &report,
            Some(&bl),
            "0.3.0",
            Some("2026-12-24T00:00:00Z"),
        );
        assert_eq!(doc.statements.len(), 2, "cycle {cycle}");
        let sca_imp = doc
            .statements
            .first()
            .and_then(|s| s.impact_statement.as_deref())
            .unwrap_or("");
        let extra_imp = doc
            .statements
            .get(1)
            .and_then(|s| s.impact_statement.as_deref())
            .unwrap_or("");
        assert_eq!(
            sca_imp.matches("uirapia fingerprint:").count(),
            1,
            "cycle {cycle} sca impact: {sca_imp}"
        );
        assert_eq!(
            extra_imp.matches("uirapia fingerprint:").count(),
            1,
            "cycle {cycle} extra impact: {extra_imp}"
        );
        assert!(
            sca_imp.chars().count() > 240 + 64,
            "cycle {cycle} truncated prose too aggressively: {sca_imp}"
        );
        assert!(
            sca_imp.ends_with(&format!("(uirapia fingerprint: {sca_fp})")),
            "cycle {cycle} sca impact missing trailing marker: {sca_imp}"
        );
        assert!(
            extra_imp.ends_with(&format!("(uirapia fingerprint: {extra_fp})")),
            "cycle {cycle} extra impact missing trailing marker: {extra_imp}"
        );
        cycle_lengths.push((sca_imp.len(), extra_imp.len()));

        let json = to_openvex_json_pretty(&doc).unwrap_or_default();
        let parsed = Baseline::from_json_str(&json);
        assert!(parsed.is_ok(), "cycle {cycle} failed re-parse: {parsed:?}");
        if let Ok(next_bl) = parsed {
            assert_eq!(next_bl.entries.len(), 2, "cycle {cycle} lost entries");
            let (_, suppressed) =
                next_bl.filter_findings(vec![sca_finding("CVE-2024-12345", purl, &sca_fp)]);
            assert_eq!(suppressed, 1, "cycle {cycle} lost SCA suppression");
            bl = next_bl;
        }
    }

    assert_eq!(cycle_lengths.get(2), cycle_lengths.get(3));
    assert_eq!(cycle_lengths.get(3), cycle_lengths.get(4));
}

#[test]
fn openvex_straddling_240_char_truncated_marker_recovers_suppression() {
    let sca_fp = compute_fingerprint("UIRAPIA-SCA-001", "package-lock.json", "long-note-sca");
    let purl = "pkg:npm/pkg@1.0.0";
    let report = SbomReport::new(Vec::new(), vec![sbom_vuln("CVE-2024-12345", purl, &sca_fp)]);
    let straddle_prose = "a".repeat(185);
    let straddle_bl = Baseline::new(
        vec![BaselineEntry::new(
            sca_fp.clone(),
            "CVE-2024-12345".to_string(),
            "not_affected".to_string(),
            format!(
                "vulnerable_code_not_in_execute_path | {straddle_prose} (uirapia fingerprint: deadbeef... (uirapia fingerprint: {sca_fp})"
            ),
        )],
        Vec::new(),
    );
    let straddle_doc = build_openvex_document(
        "repo",
        &report,
        Some(&straddle_bl),
        "0.3.0",
        Some("2026-12-24T00:00:00Z"),
    );
    let straddle_imp = straddle_doc
        .statements
        .first()
        .and_then(|s| s.impact_statement.as_deref())
        .unwrap_or("");
    assert_eq!(straddle_imp.matches("uirapia fingerprint:").count(), 1);
    assert!(straddle_imp.ends_with(&format!("(uirapia fingerprint: {sca_fp})")));
    let straddle_json = to_openvex_json_pretty(&straddle_doc).unwrap_or_default();
    let re_straddle = Baseline::from_json_str(&straddle_json);
    assert!(re_straddle.is_ok());
    if let Ok(next_bl) = re_straddle {
        let (_, suppressed) =
            next_bl.filter_findings(vec![sca_finding("CVE-2024-12345", purl, &sca_fp)]);
        assert_eq!(suppressed, 1);
    }
}
