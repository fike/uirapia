// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::path::PathBuf;

use libfuzzer_sys::fuzz_target;
use uirapia_core::{
    Baseline, Confidence, CweId, EngineKind, Finding, SbomComponent, SbomReport, SbomVulnerability,
    Severity, SourcePosition, compute_fingerprint, compute_fingerprint_v2,
    normalize_structural_token, parse_purl,
};
use uirapia_sarif::{
    build_cyclonedx_bom_with_baseline, build_openvex_document, merge_sarif_logs,
    parse_cyclonedx_json, parse_openvex_json, parse_sarif_json, sarif_to_findings,
    to_cyclonedx_json_pretty,
};

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    if let Ok(log) = parse_sarif_json(raw) {
        let _ = sarif_to_findings(&log);
        let _ = merge_sarif_logs(&[log.clone(), log], "0.3.0");
    }
    let _ = parse_cyclonedx_json(raw);
    let _ = parse_openvex_json(raw);
    let _ = parse_purl(raw);
    let _ = normalize_structural_token(raw);
    let _ = compute_fingerprint_v2("UIRAPIA-PY-001", "app.py", raw, raw, 0);

    if let Ok(baseline) = Baseline::from_json_str(raw) {
        for rule in &baseline.vex_rules {
            for probe in [
                "pkg:cargo/openssl@0.10.50",
                "pkg:deb/debian/openssl@0.10.50",
                "pkg:golang/org-a/auth@v1.0.0",
                "pkg:npm/%40scope/pkg@1.0.0",
            ] {
                let _ = rule.matches_purl(probe);
            }
        }
        let sample = Finding {
            rule_id: "UIRAPIA-SCA-001".to_string(),
            engine: EngineKind::Sca,
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: CweId::new(1395),
            owasp: None,
            message: "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: test)".to_string(),
            remediation: None,
            path: PathBuf::from("Cargo.lock"),
            start: SourcePosition::one(),
            end_line: None,
            snippet: None,
            fingerprint: compute_fingerprint_v2(
                "UIRAPIA-SCA-001",
                "Cargo.lock",
                "Cargo.lock",
                "openssl",
                0,
            ),
            legacy_fingerprint: Some(compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "openssl")),
            reachable: Some(true),
            epss: None,
            epss_percentile: None,
            kev: None,
            purl: Some("pkg:cargo/openssl@0.10.50".to_string()),
            vex_status: None,
        };
        let sample_fp = sample.fingerprint.clone();
        let _ = baseline.filter_findings(vec![sample]);

        let report = SbomReport {
            components: vec![
                SbomComponent {
                    name: "openssl".to_string(),
                    group: None,
                    version: "0.10.50".to_string(),
                    ecosystem: "cargo".to_string(),
                    purl: "pkg:cargo/openssl@0.10.50".to_string(),
                    manifest_paths: vec!["Cargo.lock".to_string()],
                },
                SbomComponent {
                    name: "auth".to_string(),
                    group: Some("org-a".to_string()),
                    version: "v1.0.0".to_string(),
                    ecosystem: "go".to_string(),
                    purl: "pkg:golang/org-a/auth@v1.0.0".to_string(),
                    manifest_paths: vec!["go.mod".to_string()],
                },
            ],
            vulnerabilities: vec![
                SbomVulnerability {
                    id: "CVE-2023-2650".to_string(),
                    purl: "pkg:cargo/openssl@0.10.50".to_string(),
                    package_name: "openssl".to_string(),
                    installed_version: "0.10.50".to_string(),
                    fixed_version: "0.10.55".to_string(),
                    ecosystem: "cargo".to_string(),
                    manifest_path: "Cargo.lock".to_string(),
                    severity: Severity::High,
                    cwe: CweId::new(1395),
                    summary: "test".to_string(),
                    reachable: true,
                    epss: 0.05,
                    epss_percentile: Some(0.8),
                    kev: false,
                    fingerprint: sample_fp,
                },
                SbomVulnerability {
                    id: "CVE-2024-9999".to_string(),
                    purl: "pkg:golang/org-a/auth@v1.0.0".to_string(),
                    package_name: "org-a/auth".to_string(),
                    installed_version: "v1.0.0".to_string(),
                    fixed_version: "v1.2.0".to_string(),
                    ecosystem: "go".to_string(),
                    manifest_path: "go.mod".to_string(),
                    severity: Severity::Medium,
                    cwe: CweId::new(1395),
                    summary: "unreachable probe".to_string(),
                    reachable: false,
                    epss: 0.02,
                    epss_percentile: None,
                    kev: false,
                    fingerprint: compute_fingerprint("UIRAPIA-SCA-001", "go.mod", "auth"),
                },
            ],
        };
        let bom = build_cyclonedx_bom_with_baseline(
            "fuzz",
            &report,
            true,
            Some(&baseline),
            "0.3.0",
            Some("2026-12-14T00:00:00Z"),
        );
        let _ = to_cyclonedx_json_pretty(&bom);
        let _ = build_openvex_document(
            "fuzz",
            &report,
            Some(&baseline),
            "0.3.0",
            Some("2026-12-14T00:00:00Z"),
        );
    }
});
