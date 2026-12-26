// SPDX-License-Identifier: Apache-2.0

//! Property-based invariants for `CISA SSVC v2.1` decision monotonicity and parser panic-freedom
//! (`ADR 0015`).

use std::path::PathBuf;

use proptest::prelude::*;
use uirapia_core::{
    Bod2604Sla, Confidence, ContextSectionConfig, EngineKind, Finding, MissionImpact, Severity,
    SourcePosition, SsvcAutomatable, SsvcDecision, SsvcExploitation, SsvcSignals,
    SsvcTechnicalImpact, evaluate_cisa_ssvc_table, evaluate_finding_ssvc,
    parse_uirapia_config_toml,
};

fn arb_exp() -> impl Strategy<Value = SsvcExploitation> {
    prop_oneof![
        Just(SsvcExploitation::None),
        Just(SsvcExploitation::Poc),
        Just(SsvcExploitation::Active),
    ]
}

fn arb_auto() -> impl Strategy<Value = SsvcAutomatable> {
    prop_oneof![Just(SsvcAutomatable::No), Just(SsvcAutomatable::Yes)]
}

fn arb_impact() -> impl Strategy<Value = SsvcTechnicalImpact> {
    prop_oneof![
        Just(SsvcTechnicalImpact::Partial),
        Just(SsvcTechnicalImpact::Total),
    ]
}

fn arb_mission() -> impl Strategy<Value = MissionImpact> {
    prop_oneof![
        Just(MissionImpact::Low),
        Just(MissionImpact::Medium),
        Just(MissionImpact::High),
    ]
}

fn arb_engine() -> impl Strategy<Value = EngineKind> {
    prop_oneof![
        Just(EngineKind::Sast),
        Just(EngineKind::Secrets),
        Just(EngineKind::Sca),
        Just(EngineKind::Iac),
    ]
}

fn arb_severity() -> impl Strategy<Value = Severity> {
    prop_oneof![
        Just(Severity::Info),
        Just(Severity::Low),
        Just(Severity::Medium),
        Just(Severity::High),
        Just(Severity::Critical),
    ]
}

fn arb_confidence() -> impl Strategy<Value = Confidence> {
    prop_oneof![
        Just(Confidence::Low),
        Just(Confidence::Medium),
        Just(Confidence::High),
    ]
}

fn arb_finding(
    engine: EngineKind,
    severity: Severity,
    confidence: Confidence,
    reachable: Option<bool>,
    kev: Option<bool>,
    ssvc: Option<SsvcSignals>,
) -> Finding {
    let mut f = Finding::new(
        "UIRAPIA-PROP-001".to_string(),
        engine,
        severity,
        confidence,
        "Property test finding".to_string(),
        PathBuf::from("Cargo.lock"),
        SourcePosition::one(),
        "0".repeat(64),
    );
    f.reachable = reachable;
    f.kev = kev;
    f.ssvc = ssvc;
    f
}

proptest! {
    #[test]
    fn prop_ssvc_table_monotonic_under_component_escalation(
        e1 in arb_exp(),
        a1 in arb_auto(),
        t1 in arb_impact(),
        m1 in arb_mission(),
        e2 in arb_exp(),
        a2 in arb_auto(),
        t2 in arb_impact(),
        m2 in arb_mission(),
    ) {
        let d1 = evaluate_cisa_ssvc_table(e1, a1, t1, m1);
        let d2 = evaluate_cisa_ssvc_table(e2, a2, t2, m2);
        if e1 <= e2 && a1 <= a2 && t1 <= t2 && m1 <= m2 {
            prop_assert!(d1 <= d2);
            prop_assert!(d1.bod_26_04_sla() <= d2.bod_26_04_sla());
        }
    }

    #[test]
    fn prop_finding_ssvc_monotonic_in_exposure_mission_kev_and_reachability(
        engine in arb_engine(),
        severity in arb_severity(),
        confidence in arb_confidence(),
        mission in arb_mission(),
        exp_opt in proptest::option::of(arb_exp()),
        auto_opt in proptest::option::of(arb_auto()),
        impact_opt in proptest::option::of(arb_impact()),
    ) {
        let ssvc = SsvcSignals::new(exp_opt, auto_opt, impact_opt);
        let internal = ContextSectionConfig {
            internet_exposed: false,
            mission_impact: mission,
        };
        let exposed = ContextSectionConfig {
            internet_exposed: true,
            mission_impact: mission,
        };
        let f_reach_no_kev = arb_finding(engine, severity, confidence, Some(true), Some(false), ssvc);
        let f_reach_kev = arb_finding(engine, severity, confidence, Some(true), Some(true), ssvc);
        let f_unreach_kev = arb_finding(engine, severity, confidence, Some(false), Some(true), ssvc);

        prop_assert!(
            evaluate_finding_ssvc(&f_reach_no_kev, internal).decision
                <= evaluate_finding_ssvc(&f_reach_no_kev, exposed).decision
        );
        prop_assert!(
            evaluate_finding_ssvc(&f_reach_no_kev, exposed).decision
                <= evaluate_finding_ssvc(&f_reach_kev, exposed).decision
        );
        prop_assert!(
            evaluate_finding_ssvc(&f_unreach_kev, exposed).decision
                <= evaluate_finding_ssvc(&f_reach_kev, exposed).decision
        );
        prop_assert!(
            evaluate_finding_ssvc(&f_unreach_kev, internal).decision >= SsvcDecision::TrackStar
        );
    }

    #[test]
    fn prop_ssvc_and_context_parsers_never_panic(raw in ".*") {
        let _ = SsvcDecision::parse(&raw);
        let _ = SsvcDecision::parse_fail_on_threshold(&raw);
        let _ = Bod2604Sla::parse(&raw);
        let _ = MissionImpact::parse(&raw);
        let _ = parse_uirapia_config_toml(&raw);
    }
}
