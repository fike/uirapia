// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::path::PathBuf;

use libfuzzer_sys::fuzz_target;
use uirapia_core::{
    Baseline, ChainCorrelationConfig, Confidence, CweId, EngineKind, Finding, SbomComponent,
    SbomComponentType, SbomExternalReference, SbomHash, SbomModelCard, SbomProperty, SbomReport,
    SbomService, SbomToolComponent, SbomVulnerability, Severity, SourcePosition,
    compute_artifact_digests_bytes, compute_fingerprint, compute_fingerprint_v2,
    correlate_attack_chains, derive_workload_scope, is_valid_omnibor_gitoid,
    normalize_structural_token, parse_cpe23, parse_purl,
};
use uirapia_sarif::{
    build_cyclonedx_bom_with_baseline, build_openvex_document, findings_to_sarif_with_chains,
    merge_sarif_logs, parse_csaf_vex_json, parse_cyclonedx_json, parse_cyclonedx_vex_json_scoped,
    parse_openvex_json, parse_sarif_json, parse_vex_document_auto, sarif_to_findings,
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
    let _ = parse_cyclonedx_vex_json_scoped(raw, None);
    let _ = parse_csaf_vex_json(raw);
    let _ = parse_vex_document_auto(raw, None);
    let _ = parse_openvex_json(raw);
    let _ = parse_purl(raw);
    let _ = parse_cpe23(raw);
    let digests = compute_artifact_digests_bytes(data);
    let _ = is_valid_omnibor_gitoid(&digests.omnibor_gitoid);
    let _ = is_valid_omnibor_gitoid(raw);
    let _ = normalize_structural_token(raw);
    let _ = derive_workload_scope(std::path::Path::new(raw));
    let _ = compute_fingerprint_v2("UIRAPIA-PY-001", "app.py", raw, raw, 0);
    if let Ok(log) = parse_sarif_json(raw) {
        let mut parsed_findings = sarif_to_findings(&log);
        let chains =
            correlate_attack_chains(&mut parsed_findings, ChainCorrelationConfig::default());
        let _ = findings_to_sarif_with_chains(&parsed_findings, &[], &chains, &[], "0.3.0");
    }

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
        let mut sample = Finding::new(
            "UIRAPIA-SCA-001".to_string(),
            EngineKind::Sca,
            Severity::High,
            Confidence::High,
            "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: test)".to_string(),
            PathBuf::from("Cargo.lock"),
            SourcePosition::one(),
            compute_fingerprint_v2(
                "UIRAPIA-SCA-001",
                "Cargo.lock",
                "Cargo.lock",
                "openssl",
                0,
            ),
        );
        sample.cwe = CweId::new(1395);
        sample.legacy_fingerprint =
            Some(compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "openssl"));
        sample.reachable = Some(true);
        sample.purl = Some("pkg:cargo/openssl@0.10.50".to_string());
        let sample_fp = sample.fingerprint.clone();
        let _ = baseline.filter_findings(vec![sample]);

        let mut comp_auth = SbomComponent::new(
            "auth".to_string(),
            "v1.0.0".to_string(),
            "go".to_string(),
            "pkg:golang/org-a/auth@v1.0.0".to_string(),
            vec!["go.mod".to_string()],
        );
        comp_auth.group = Some("org-a".to_string());

        let mut vuln_openssl = SbomVulnerability::new(
            "CVE-2023-2650".to_string(),
            "pkg:cargo/openssl@0.10.50".to_string(),
            "openssl".to_string(),
            "0.10.50".to_string(),
            "0.10.55".to_string(),
            "cargo".to_string(),
            "Cargo.lock".to_string(),
            Severity::High,
            "test".to_string(),
            true,
            0.05,
            false,
            sample_fp,
        );
        vuln_openssl.cwe = CweId::new(1395);
        vuln_openssl.epss_percentile = Some(0.8);

        let mut vuln_auth = SbomVulnerability::new(
            "CVE-2024-9999".to_string(),
            "pkg:golang/org-a/auth@v1.0.0".to_string(),
            "org-a/auth".to_string(),
            "v1.0.0".to_string(),
            "v1.2.0".to_string(),
            "go".to_string(),
            "go.mod".to_string(),
            Severity::Medium,
            "unreachable probe".to_string(),
            false,
            0.02,
            false,
            compute_fingerprint("UIRAPIA-SCA-001", "go.mod", "auth"),
        );
        vuln_auth.cwe = CweId::new(1395);

        let mut report = SbomReport::new(
            vec![
                SbomComponent::new(
                    "openssl".to_string(),
                    "0.10.50".to_string(),
                    "cargo".to_string(),
                    "pkg:cargo/openssl@0.10.50".to_string(),
                    vec!["Cargo.lock".to_string()],
                ),
                comp_auth,
            ],
            vec![vuln_openssl, vuln_auth],
        );
        let mut model = SbomComponent::new(
            "demo-model".to_string(),
            "sha256:000000000000".to_string(),
            "huggingface".to_string(),
            "pkg:generic/huggingface/demo-model".to_string(),
            vec!["models/config.json".to_string()],
        );
        model.component_type = SbomComponentType::MachineLearningModel;
        model
            .hashes
            .push(SbomHash::new("SHA-256".to_string(), digests.sha256.clone()));
        model.omnibor_gitoid = Some(digests.omnibor_gitoid.clone());
        let mut card = SbomModelCard::default();
        card.architecture_family = Some("llama".to_string());
        model.model_card = Some(card);
        model.properties.push(SbomProperty::new(
            "uirapia:aibom_kind".to_string(),
            "model-config".to_string(),
        ));
        let mut ext_ref =
            SbomExternalReference::new("build-meta".to_string(), digests.omnibor_gitoid.clone());
        ext_ref
            .hashes
            .push(SbomHash::new("SHA-256".to_string(), digests.sha256));
        model.external_references.push(ext_ref.clone());
        report.components.push(model);
        let mut svc = SbomService::new(
            "urn:uirapia:mcp-service:mcp:demo:01020304".to_string(),
            "demo".to_string(),
        );
        svc.external_references.push(ext_ref.clone());
        report.services.push(svc);
        report.root_external_references.push(ext_ref);
        let mut tool = SbomToolComponent::new("demo-plugin".to_string());
        tool.omnibor_gitoid = Some(digests.omnibor_gitoid);
        report.tool_components.push(tool);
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
