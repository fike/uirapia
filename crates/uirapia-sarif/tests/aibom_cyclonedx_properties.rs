// SPDX-License-Identifier: Apache-2.0

//! Property-based and unit tests for `CycloneDX` 1.6 `AIBOM` and `OmniBOR` serialization.

use proptest::prelude::*;
use uirapia_core::{
    SbomComponent, SbomComponentType, SbomDependencyEdge, SbomExternalReference, SbomHash,
    SbomModelCard, SbomProperty, SbomReport, SbomService, SbomToolComponent,
    compute_artifact_digests_bytes, is_valid_omnibor_gitoid,
};
use uirapia_sarif::{build_cyclonedx_bom, parse_cyclonedx_json, to_cyclonedx_json_pretty};

fn build_sample_aibom_report() -> (SbomReport, uirapia_core::ArtifactDigests) {
    let lock_digests = compute_artifact_digests_bytes(b"lock-bytes");
    let model_digests = compute_artifact_digests_bytes(b"model-bytes");
    let plugin_digests = compute_artifact_digests_bytes(b"plugin-bytes");
    let mut lock_ref =
        SbomExternalReference::new("build-meta".to_string(), lock_digests.omnibor_gitoid);
    lock_ref.comment = Some("Source lockfile: Cargo.lock".to_string());
    lock_ref
        .hashes
        .push(SbomHash::new("SHA-256".to_string(), lock_digests.sha256));

    let mut model = SbomComponent::new(
        "llama-demo\x1b[31m".to_string(),
        "sha256:abc".to_string(),
        "huggingface".to_string(),
        "pkg:generic/huggingface/llama-demo".to_string(),
        vec!["models/config.json".to_string()],
    );
    model.component_type = SbomComponentType::MachineLearningModel;
    model.hashes.push(SbomHash::new(
        "SHA-256".to_string(),
        model_digests.sha256.clone(),
    ));
    model.omnibor_gitoid = Some(model_digests.omnibor_gitoid.clone());
    model.external_references.push(lock_ref.clone());
    model.properties.push(SbomProperty::new(
        "uirapia:aibom_kind".to_string(),
        "model-config".to_string(),
    ));
    model.properties.push(SbomProperty::new(
        "uirapia:aibom_kind".to_string(),
        "model-config".to_string(),
    ));
    model.properties.push(SbomProperty::new(
        "uirapia:ecosystem".to_string(),
        "huggingface".to_string(),
    ));
    let mut card = SbomModelCard::default();
    card.architecture_family = Some("llama".to_string());
    card.model_architecture = Some("LlamaForCausalLM".to_string());
    card.learning_type = Some("supervised".to_string());
    card.tasks.push("text-generation".to_string());
    card.datasets.push("public-ds".to_string());
    card.inputs.push("text".to_string());
    card.outputs.push("text".to_string());
    model.model_card = Some(card);

    let mut invalid_gitoid = SbomComponent::new(
        "bad-id".to_string(),
        "1.0.0".to_string(),
        "npm".to_string(),
        "pkg:npm/bad-id@1.0.0".to_string(),
        vec!["package-lock.json".to_string()],
    );
    invalid_gitoid.omnibor_gitoid = Some("gitoid:blob:sha1:not-valid".to_string());
    invalid_gitoid.model_card = Some(SbomModelCard::default());

    let mut svc = SbomService::new(
        "urn:uirapia:mcp-service:mcp:demo:11223344".to_string(),
        "demo\u{202E}srv".to_string(),
    );
    svc.group = Some("mcp".to_string());
    svc.version = Some("1.0".to_string());
    svc.description = Some("MCP stdio server".to_string());
    svc.endpoints.push("https://example.org/mcp".to_string());
    svc.endpoints.push("   ".to_string());
    svc.authenticated = Some(true);
    svc.external_references.push(lock_ref.clone());
    svc.properties.push(SbomProperty::new(
        "uirapia:mcp_transport".to_string(),
        "http".to_string(),
    ));

    let mut tool = SbomToolComponent::new("aws-cspm".to_string());
    tool.version = Some("0.5.0".to_string());
    tool.description = Some("Verified plugin".to_string());
    tool.hashes
        .push(SbomHash::new("SHA-256".to_string(), plugin_digests.sha256));
    tool.omnibor_gitoid = Some(plugin_digests.omnibor_gitoid);
    tool.external_references.push(lock_ref.clone());
    tool.properties.push(SbomProperty::new(
        "uirapia:plugin_verified".to_string(),
        "true".to_string(),
    ));

    let mut report = SbomReport::new(vec![model, invalid_gitoid], Vec::new());
    report.services.push(svc);
    report.root_external_references.push(lock_ref);
    report.tool_components.push(tool);
    report.dependencies.push(SbomDependencyEdge::new(
        "pkg:generic/huggingface/llama-demo".to_string(),
        vec!["pkg:npm/bad-id@1.0.0".to_string()],
    ));
    (report, model_digests)
}

#[test]
fn cyclonedx_16_serializes_aibom_omnibor_services_tools_and_sanitizes() {
    let (report, model_digests) = build_sample_aibom_report();

    let bom_a = build_cyclonedx_bom(
        "demo-ai",
        &report,
        false,
        "0.3.0",
        Some("2026-12-26T00:00:00Z"),
    );
    let json = to_cyclonedx_json_pretty(&bom_a);
    assert!(json.is_ok());
    let Ok(raw) = json else {
        return;
    };
    let parsed = parse_cyclonedx_json(&raw);
    assert!(parsed.is_ok());
    let Ok(bom) = parsed else {
        return;
    };

    assert_eq!(bom.metadata.tools.components.len(), 2);
    assert_eq!(bom.metadata.component.external_references.len(), 1);
    assert_eq!(bom.services.len(), 1);
    assert!(
        bom.services
            .first()
            .is_some_and(|s| s.authenticated == Some(true)
                && s.endpoints == vec!["https://example.org/mcp"]
                && !s.name.contains('\u{202E}'))
    );
    if let Some(m) = bom.components.first() {
        assert_eq!(m.kind, "machine-learning-model");
        assert!(!m.name.contains('\x1b'));
        assert_eq!(m.omnibor_id, vec![model_digests.omnibor_gitoid]);
        assert!(m.model_card.is_some());
        assert_eq!(
            m.properties
                .iter()
                .filter(|p| p.name == "uirapia:aibom_kind")
                .count(),
            1
        );
        assert_eq!(
            m.properties
                .iter()
                .filter(|p| p.name == "uirapia:ecosystem")
                .count(),
            1
        );
    }
    if let Some(bad) = bom.components.get(1) {
        assert_eq!(bad.omnibor_id, [] as [String; 0]);
        assert!(bad.model_card.is_none());
    }
    assert!(
        bom.dependencies
            .first()
            .is_some_and(|d| d.depends_on.len() == 3)
    );
    assert!(bom.dependencies.iter().any(|d| {
        d.bom_ref == "pkg:generic/huggingface/llama-demo"
            && d.depends_on == vec!["pkg:npm/bad-id@1.0.0"]
    }));

    // Mutating service or tool hashes deterministically changes serialNumber.
    let mut mutated = report;
    mutated.tool_components.clear();
    let bom_b = build_cyclonedx_bom(
        "demo-ai",
        &mutated,
        false,
        "0.3.0",
        Some("2026-12-26T00:00:00Z"),
    );
    assert_ne!(bom_a.serial_number, bom_b.serial_number);
}

proptest! {
    #[test]
    fn cyclonedx_roundtrip_emits_only_valid_omnibor_and_strips_controls(
        payload in proptest::collection::vec(any::<u8>(), 0..512),
        name_suffix in "[ -~\\x1b\\u{202E}]{0,24}",
    ) {
        let digests = compute_artifact_digests_bytes(&payload);
        let mut comp = SbomComponent::new(
            format!("pkg-{name_suffix}"),
            "1.0.0".to_string(),
            "cargo".to_string(),
            "pkg:cargo/demo@1.0.0".to_string(),
            vec!["Cargo.lock".to_string()],
        );
        comp.hashes.push(SbomHash::new("SHA-256".to_string(), digests.sha256));
        comp.omnibor_gitoid = Some(digests.omnibor_gitoid);
        let report = SbomReport::new(vec![comp], Vec::new());
        let bom = build_cyclonedx_bom("prop-ws", &report, false, "0.3.0", Some("2026-12-26T00:00:00Z"));
        let json = to_cyclonedx_json_pretty(&bom).map_err(TestCaseError::fail)?;
        let decoded = parse_cyclonedx_json(&json).map_err(TestCaseError::fail)?;
        if let Some(c) = decoded.components.first() {
            let esc = '\x1b';
            let bidi = '\u{202E}';
            prop_assert!(!c.name.contains(esc), "ANSI escape leaked into name");
            prop_assert!(!c.name.contains(bidi), "BiDi override leaked into name");
            prop_assert_eq!(c.omnibor_id.len(), 1);
            if let Some(id) = c.omnibor_id.first() {
                prop_assert!(is_valid_omnibor_gitoid(id));
            }
        }
    }
}
