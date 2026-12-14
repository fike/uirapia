// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::path::PathBuf;

use libfuzzer_sys::fuzz_target;
use uirapia_core::{
    Baseline, Confidence, CweId, EngineKind, Finding, Severity, SourcePosition, compute_fingerprint,
    compute_fingerprint_v2, normalize_structural_token, parse_purl,
};
use uirapia_sarif::{
    merge_sarif_logs, parse_cyclonedx_json, parse_openvex_json, parse_sarif_json, sarif_to_findings,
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
        let _ = baseline.filter_findings(vec![sample]);
    }
});
