// SPDX-License-Identifier: Apache-2.0

//! Property-based tests, positive/negative pattern checks, and dense worst-case linear scaling
//! test for deterministic multi-domain attack-chain correlation (`ADR 0018`).

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::time::Instant;

use proptest::prelude::*;
use uirapia_core::{
    ChainCorrelationConfig, ChainScopeMode, Confidence, CweId, EngineKind, Finding,
    MAX_ATTACK_CHAINS_CAP, MAX_CHAIN_STEPS, MAX_RELATED_LOCATIONS_PER_RESULT, Severity,
    SourcePosition, SsvcDecision, correlate_attack_chains, derive_workload_scope,
};

fn mk_finding(
    rule_id: &str,
    engine: EngineKind,
    severity: Severity,
    cwe: Option<u32>,
    path: &str,
    fp_seed: u64,
) -> Finding {
    let mut f = Finding::new(
        rule_id.to_string(),
        engine,
        severity,
        Confidence::Medium,
        format!("test {rule_id}"),
        PathBuf::from(path),
        SourcePosition::from_1_based((usize::try_from(fp_seed % 1000).unwrap_or(0)) + 1, 1),
        format!("{fp_seed:064x}"),
    );
    f.cwe = cwe.and_then(CweId::new);
    f
}

#[test]
fn scope_bucketing_isolates_monorepo_workloads_and_workflows() {
    assert_eq!(
        derive_workload_scope(Path::new("services/api/app.py")),
        "services/api"
    );
    assert_eq!(
        derive_workload_scope(Path::new("APPS\\web\\index.ts")),
        "apps/web"
    );
    assert_eq!(
        derive_workload_scope(Path::new(".github/workflows/release.yml")),
        ".github/workflows/release.yml"
    );
    assert_eq!(
        derive_workload_scope(Path::new(".sumex/pipeline.ts")),
        ".sumex"
    );
    assert_eq!(derive_workload_scope(Path::new("k8s/deploy.yaml")), ".");
    assert_eq!(derive_workload_scope(Path::new("src/main.rs")), ".");
    assert_eq!(derive_workload_scope(Path::new("app.rb")), ".");
    assert_eq!(
        derive_workload_scope(Path::new("backend/server.go")),
        "backend"
    );
}

#[test]
fn all_five_patterns_correlate_with_expected_priority_and_immutable_findings() {
    // Pattern 001: 2-step (High/Attend) -> internet_exposed (Critical/Act) -> 3-step (Critical/Act).
    let mut p1 = vec![
        mk_finding(
            "UIRAPIA-K8S-003",
            EngineKind::Iac,
            Severity::Medium,
            Some(250),
            "k8s/d.yaml",
            1,
        ),
        mk_finding(
            "UIRAPIA-RB-004",
            EngineKind::Sast,
            Severity::Medium,
            Some(79),
            "app.rb",
            2,
        ),
    ];
    let c1 = correlate_attack_chains(&mut p1, ChainCorrelationConfig::default());
    assert_eq!(c1.len(), 1);
    assert_eq!(
        c1.first().map(|c| c.pattern_id.as_str()),
        Some("UIRAPIA-CHAIN-001")
    );
    assert_eq!(
        c1.first().map(|c| c.effective_priority),
        Some(Severity::High)
    );
    assert_eq!(
        c1.first().map(|c| c.ssvc_boost_hint),
        Some(SsvcDecision::Attend)
    );
    assert_eq!(p1.first().map(|f| f.severity), Some(Severity::Medium));
    assert_eq!(
        p1.first().map(|f| f.fingerprint.as_str()),
        Some(format!("{:064x}", 1).as_str())
    );

    let mut p1_exp = vec![
        mk_finding(
            "UIRAPIA-K8S-003",
            EngineKind::Iac,
            Severity::Medium,
            Some(250),
            "k8s/d.yaml",
            1,
        ),
        mk_finding(
            "UIRAPIA-RB-004",
            EngineKind::Sast,
            Severity::Medium,
            Some(79),
            "app.rb",
            2,
        ),
    ];
    let c1_exp = correlate_attack_chains(&mut p1_exp, ChainCorrelationConfig::new(true, 64, true));
    assert_eq!(
        c1_exp.first().map(|c| c.effective_priority),
        Some(Severity::Critical)
    );
    assert_eq!(
        c1_exp.first().map(|c| c.ssvc_boost_hint),
        Some(SsvcDecision::Act)
    );

    let mut p1_3 = vec![
        mk_finding(
            "UIRAPIA-K8S-005",
            EngineKind::Iac,
            Severity::Medium,
            Some(829),
            "k8s/d.yaml",
            10,
        ),
        mk_finding(
            "UIRAPIA-K8S-003",
            EngineKind::Iac,
            Severity::Medium,
            Some(250),
            "k8s/d.yaml",
            11,
        ),
        mk_finding(
            "UIRAPIA-RB-004",
            EngineKind::Sast,
            Severity::Medium,
            Some(79),
            "app.rb",
            12,
        ),
    ];
    let c1_3 = correlate_attack_chains(&mut p1_3, ChainCorrelationConfig::default());
    assert!(c1_3.iter().any(|c| c.pattern_id == "UIRAPIA-CHAIN-001"
        && c.steps.len() == 3
        && c.effective_priority == Severity::Critical));
    assert!(
        c1_3.iter()
            .any(|c| c.pattern_id == "UIRAPIA-CHAIN-005" && c.effective_priority == Severity::High)
    );
}

#[test]
fn chains_002_and_003_correlate_with_expected_guards() {
    // Pattern 002: root `.mcp.json` joins workload-scoped sink and upgrades with MCP-003 + credential.
    let mut p2 = vec![
        mk_finding(
            "UIRAPIA-MCP-003",
            EngineKind::Iac,
            Severity::High,
            Some(74),
            ".agents/skills/x/SKILL.md",
            20,
        ),
        mk_finding(
            "UIRAPIA-SEC-001",
            EngineKind::Secrets,
            Severity::Critical,
            Some(798),
            "services/api/cfg.py",
            21,
        ),
    ];
    let c2 = correlate_attack_chains(&mut p2, ChainCorrelationConfig::default());
    assert!(c2.iter().any(|c| c.pattern_id == "UIRAPIA-CHAIN-002"
        && c.effective_priority == Severity::Critical
        && c.ssvc_boost_hint == SsvcDecision::Act));

    // Pattern 003: distinct engine required; weak hash (CWE-327) yields High, CWE-798 yields Critical.
    let mut p3_same_engine = vec![
        mk_finding(
            "UIRAPIA-GO-003",
            EngineKind::Sast,
            Severity::Medium,
            Some(327),
            "a.go",
            30,
        ),
        mk_finding(
            "UIRAPIA-RB-004",
            EngineKind::Sast,
            Severity::Medium,
            Some(79),
            "b.rb",
            31,
        ),
    ];
    assert_eq!(
        correlate_attack_chains(&mut p3_same_engine, ChainCorrelationConfig::default()).len(),
        0
    );

    let mut p3_cross = vec![
        mk_finding(
            "UIRAPIA-GO-003",
            EngineKind::Sast,
            Severity::Medium,
            Some(327),
            "a.go",
            32,
        ),
        mk_finding(
            "UIRAPIA-DOCKER-001",
            EngineKind::Iac,
            Severity::High,
            Some(295),
            "Dockerfile",
            33,
        ),
    ];
    let c3 = correlate_attack_chains(&mut p3_cross, ChainCorrelationConfig::default());
    assert!(
        c3.iter()
            .any(|c| c.pattern_id == "UIRAPIA-CHAIN-003" && c.effective_priority == Severity::High)
    );
}

#[test]
fn chains_004_and_005_correlate_with_expected_priority() {
    // Pattern 004: CI supply-chain drift + untrusted execution in same workflow.
    let mut p4 = vec![
        mk_finding(
            "UIRAPIA-GHA-001",
            EngineKind::Iac,
            Severity::Medium,
            Some(829),
            ".github/workflows/ci.yml",
            40,
        ),
        mk_finding(
            "UIRAPIA-GHA-002",
            EngineKind::Iac,
            Severity::High,
            Some(78),
            ".github/workflows/ci.yml",
            41,
        ),
    ];
    let c4 = correlate_attack_chains(&mut p4, ChainCorrelationConfig::default());
    assert_eq!(c4.len(), 1);
    assert_eq!(
        c4.first().map(|c| c.pattern_id.as_str()),
        Some("UIRAPIA-CHAIN-004")
    );
    assert_eq!(
        c4.first().map(|c| c.effective_priority),
        Some(Severity::Critical)
    );

    // Pattern 005: high-risk TF/K8S pair upgrades to Critical.
    let mut p5 = vec![
        mk_finding(
            "UIRAPIA-TF-001",
            EngineKind::Iac,
            Severity::High,
            Some(284),
            "infra/main.tf",
            50,
        ),
        mk_finding(
            "UIRAPIA-TF-004",
            EngineKind::Iac,
            Severity::High,
            Some(269),
            "infra/iam.tf",
            51,
        ),
    ];
    let c5 = correlate_attack_chains(&mut p5, ChainCorrelationConfig::default());
    assert_eq!(c5.len(), 1);
    assert_eq!(
        c5.first().map(|c| c.pattern_id.as_str()),
        Some("UIRAPIA-CHAIN-005")
    );
    assert_eq!(
        c5.first().map(|c| c.effective_priority),
        Some(Severity::Critical)
    );
}

#[test]
fn isolated_low_medium_cross_service_and_unreachable_sca_do_not_chain() {
    let mut unreachable_sca = mk_finding(
        "UIRAPIA-SCA-001",
        EngineKind::Sca,
        Severity::High,
        Some(1395),
        "Cargo.lock",
        60,
    );
    unreachable_sca.reachable = Some(false);
    let mut findings = vec![
        mk_finding(
            "UIRAPIA-K8S-003",
            EngineKind::Iac,
            Severity::Medium,
            Some(250),
            "services/a/k8s.yaml",
            61,
        ),
        mk_finding(
            "UIRAPIA-RB-004",
            EngineKind::Sast,
            Severity::Medium,
            Some(79),
            "services/b/app.rb",
            62,
        ),
        mk_finding(
            "UIRAPIA-GO-003",
            EngineKind::Sast,
            Severity::Low,
            Some(327),
            "services/c/hash.go",
            63,
        ),
        unreachable_sca,
    ];
    let chains = correlate_attack_chains(&mut findings, ChainCorrelationConfig::default());
    assert_eq!(chains.len(), 0);
    for f in &findings {
        assert_eq!(f.attack_chains.len(), 0);
    }

    // Same findings under SingleWorkload correlate cleanly (e.g., OCI container image).
    let single_chains = correlate_attack_chains(
        &mut findings,
        ChainCorrelationConfig::new(true, 64, false)
            .with_scope_mode(ChainScopeMode::SingleWorkload),
    );
    assert_ne!(single_chains.len(), 0);
}

#[test]
fn worst_case_dense_findings_correlate_in_linear_time_and_bounded_memory() {
    fn build_dense(total: usize) -> Vec<Finding> {
        let mut out = Vec::with_capacity(total);
        for i in 0..total {
            let bucket = i % 400; // exceeds MAX_BUCKETS (256)
            let path = format!("services/svc-{bucket:03}/f-{i}.yaml");
            let (rule, eng, sev, cwe) = match i % 5 {
                0 => (
                    "UIRAPIA-K8S-003",
                    EngineKind::Iac,
                    Severity::Medium,
                    Some(250),
                ),
                1 => ("UIRAPIA-K8S-005", EngineKind::Iac, Severity::Low, Some(829)),
                2 => (
                    "UIRAPIA-RB-004",
                    EngineKind::Sast,
                    Severity::Medium,
                    Some(79),
                ),
                3 => (
                    "UIRAPIA-MCP-001",
                    EngineKind::Iac,
                    Severity::High,
                    Some(829),
                ),
                _ => ("UIRAPIA-GO-003", EngineKind::Sast, Severity::Low, Some(327)),
            };
            out.push(mk_finding(rule, eng, sev, cwe, &path, i as u64 + 100));
        }
        out
    }

    let mut small = build_dense(2_000);
    let t0 = Instant::now();
    let small_chains = correlate_attack_chains(&mut small, ChainCorrelationConfig::default());
    let d_small = t0.elapsed();

    let mut large = build_dense(20_000);
    let saved_fps: Vec<String> = large.iter().map(|f| f.fingerprint.clone()).collect();
    let saved_sevs: Vec<Severity> = large.iter().map(|f| f.severity).collect();
    let t1 = Instant::now();
    let large_chains = correlate_attack_chains(&mut large, ChainCorrelationConfig::default());
    let d_large = t1.elapsed();

    assert!(small_chains.len() <= 64);
    assert!(large_chains.len() <= 64);
    assert!(
        d_large.as_secs_f64() < 2.0,
        "dense correlation too slow: {d_large:?}"
    );
    // Allow generous scheduling slack while still failing any quadratic (100x) blowup.
    let small_us = d_small.as_micros().max(1_000);
    assert!(
        d_large.as_micros() <= small_us * 40,
        "super-linear growth detected: 2k={d_small:?}, 20k={d_large:?}"
    );
    for (idx, f) in large.iter().enumerate() {
        assert_eq!(Some(&f.fingerprint), saved_fps.get(idx));
        assert_eq!(Some(&f.severity), saved_sevs.get(idx));
        assert!(f.attack_chains.len() <= MAX_RELATED_LOCATIONS_PER_RESULT);
    }
}

proptest! {
    #[test]
    fn prop_correlation_is_deterministic_immutable_and_strictly_bounded(
        entries in prop::collection::vec((0u8..12, 0u8..10, 0u8..4), 0..80),
        max_chains in 0usize..300,
        internet_exposed in any::<bool>(),
    ) {
        let mut a = Vec::with_capacity(entries.len());
        for (idx, (kind, scope_id, sev_id)) in entries.iter().enumerate() {
            let sev = match sev_id {
                0 => Severity::Info,
                1 => Severity::Low,
                2 => Severity::Medium,
                _ => Severity::High,
            };
            let path = format!("services/s{scope_id}/file_{idx}.ext");
            let (rule, eng, cwe) = match kind {
                0 => ("UIRAPIA-TF-001", EngineKind::Iac, Some(284)),
                1 => ("UIRAPIA-TF-003", EngineKind::Iac, Some(311)),
                2 => ("UIRAPIA-K8S-001", EngineKind::Iac, Some(250)),
                3 => ("UIRAPIA-K8S-003", EngineKind::Iac, Some(250)),
                4 => ("UIRAPIA-RB-004", EngineKind::Sast, Some(79)),
                5 => ("UIRAPIA-PY-001", EngineKind::Sast, Some(78)),
                6 => ("UIRAPIA-SEC-001", EngineKind::Secrets, Some(798)),
                7 => ("UIRAPIA-MCP-001", EngineKind::Iac, Some(829)),
                8 => ("UIRAPIA-GHA-001", EngineKind::Iac, Some(829)),
                9 => ("UIRAPIA-GHA-002", EngineKind::Iac, Some(78)),
                10 => ("UIRAPIA-GO-003", EngineKind::Sast, Some(327)),
                _ => ("UIRAPIA-SCA-001", EngineKind::Sca, Some(1395)),
            };
            let mut f = mk_finding(rule, eng, sev, cwe, &path, idx as u64 + 1);
            f.ssvc_decision = Some(SsvcDecision::Track);
            a.push(f);
        }
        let orig_fps: Vec<String> = a.iter().map(|f| f.fingerprint.clone()).collect();
        let orig_sevs: Vec<Severity> = a.iter().map(|f| f.severity).collect();
        let mut b = a.clone();
        let cfg = ChainCorrelationConfig::new(true, max_chains, internet_exposed);
        let ca = correlate_attack_chains(&mut a, cfg);
        let cb = correlate_attack_chains(&mut b, cfg);

        prop_assert_eq!(&ca, &cb);
        prop_assert!(ca.len() <= max_chains.min(MAX_ATTACK_CHAINS_CAP));
        for ch in &ca {
            prop_assert!(ch.steps.len() >= 2 && ch.steps.len() <= MAX_CHAIN_STEPS);
        }
        for (idx, f) in a.iter().enumerate() {
            prop_assert_eq!(Some(&f.fingerprint), orig_fps.get(idx));
            prop_assert_eq!(Some(&f.severity), orig_sevs.get(idx));
            prop_assert_eq!(f.ssvc_decision, Some(SsvcDecision::Track));
            prop_assert!(f.attack_chains.len() <= MAX_RELATED_LOCATIONS_PER_RESULT);
        }
    }
}
