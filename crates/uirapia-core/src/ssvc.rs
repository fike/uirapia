// SPDX-License-Identifier: Apache-2.0

//! Deterministic `O(1)` `CISA SSVC v2.1` decision table and `CISA BOD 26-04` SLA evaluator
//! (`ADR 0015`).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::config::{ContextSectionConfig, MissionImpact};
use crate::model::{
    Confidence, EngineKind, Finding, Severity, SsvcAutomatable, SsvcExploitation, SsvcSignals,
    SsvcTechnicalImpact,
};

/// `CISA SSVC v2.1` triage decision ordered from lowest to highest operational urgency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SsvcDecision {
    #[serde(rename = "track")]
    Track,
    #[serde(rename = "track*")]
    TrackStar,
    #[serde(rename = "attend")]
    Attend,
    #[serde(rename = "act")]
    Act,
}

impl SsvcDecision {
    /// Lowercase canonical identifier emitted in JSON, SARIF, and MCP payloads.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Track => "track",
            Self::TrackStar => "track*",
            Self::Attend => "attend",
            Self::Act => "act",
        }
    }

    /// Title-cased label rendered in CLI text badges (for example, `[ssvc: Act]`).
    #[must_use]
    pub const fn as_cli_label(self) -> &'static str {
        match self {
            Self::Track => "Track",
            Self::TrackStar => "Track*",
            Self::Attend => "Attend",
            Self::Act => "Act",
        }
    }

    /// Parses `"track"`, `"track*"` / `"track-star"` / `"track_star"`, `"attend"`, or `"act"`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "track" => Some(Self::Track),
            "track*" | "track-star" | "track_star" => Some(Self::TrackStar),
            "attend" => Some(Self::Attend),
            "act" => Some(Self::Act),
            _ => None,
        }
    }

    /// Parses a `--fail-on-ssvc` CI gate threshold (`act`, `attend`, or `track-star`/`track*`).
    ///
    /// Rejects `track` because failing on `track` would unconditionally fail on every finding.
    #[must_use]
    pub fn parse_fail_on_threshold(raw: &str) -> Option<Self> {
        match Self::parse(raw) {
            Some(Self::Track) | None => None,
            Some(decision) => Some(decision),
        }
    }

    /// Maps an `SSVC v2.1` decision onto its corresponding `CISA BOD 26-04` remediation SLA.
    #[must_use]
    pub const fn bod_26_04_sla(self) -> Bod2604Sla {
        match self {
            Self::Track => Bod2604Sla::ScheduledUpgrade,
            Self::TrackStar => Bod2604Sla::Days60,
            Self::Attend => Bod2604Sla::Days14,
            Self::Act => Bod2604Sla::Days3ForensicTriage,
        }
    }
}

impl fmt::Display for SsvcDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `CISA BOD 26-04` remediation timeline tier ordered from longest to most urgent SLA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Bod2604Sla {
    #[serde(rename = "fix on scheduled upgrade")]
    ScheduledUpgrade,
    #[serde(rename = "60 days")]
    Days60,
    #[serde(rename = "14 days")]
    Days14,
    #[serde(rename = "3 days & forensic triage")]
    Days3ForensicTriage,
}

impl Bod2604Sla {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScheduledUpgrade => "fix on scheduled upgrade",
            Self::Days60 => "60 days",
            Self::Days14 => "14 days",
            Self::Days3ForensicTriage => "3 days & forensic triage",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fix on scheduled upgrade" => Some(Self::ScheduledUpgrade),
            "60 days" => Some(Self::Days60),
            "14 days" => Some(Self::Days14),
            "3 days & forensic triage" => Some(Self::Days3ForensicTriage),
            _ => None,
        }
    }
}

impl fmt::Display for Bod2604Sla {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Complete deterministic result of evaluating a [`Finding`] under [`ContextSectionConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SsvcAssessment {
    pub decision: SsvcDecision,
    pub bod_26_04_sla: Bod2604Sla,
    pub effective_exploitation: SsvcExploitation,
    pub effective_automatable: SsvcAutomatable,
    pub effective_technical_impact: SsvcTechnicalImpact,
    pub effective_mission_impact: MissionImpact,
}

/// Evaluates the canonical 36-row `CISA SSVC v2.1` deployer decision table in `O(1)` time.
///
/// # Examples
///
/// ```
/// use uirapia_core::{
///     Bod2604Sla, MissionImpact, SsvcAutomatable, SsvcDecision, SsvcExploitation,
///     SsvcTechnicalImpact, evaluate_cisa_ssvc_table,
/// };
///
/// let act = evaluate_cisa_ssvc_table(
///     SsvcExploitation::Active,
///     SsvcAutomatable::Yes,
///     SsvcTechnicalImpact::Total,
///     MissionImpact::High,
/// );
/// assert_eq!(act, SsvcDecision::Act);
/// assert_eq!(act.bod_26_04_sla(), Bod2604Sla::Days3ForensicTriage);
///
/// let track = evaluate_cisa_ssvc_table(
///     SsvcExploitation::None,
///     SsvcAutomatable::No,
///     SsvcTechnicalImpact::Partial,
///     MissionImpact::Low,
/// );
/// assert_eq!(track, SsvcDecision::Track);
/// assert_eq!(track.bod_26_04_sla(), Bod2604Sla::ScheduledUpgrade);
/// ```
#[must_use]
pub const fn evaluate_cisa_ssvc_table(
    exploitation: SsvcExploitation,
    automatable: SsvcAutomatable,
    technical_impact: SsvcTechnicalImpact,
    mission_impact: MissionImpact,
) -> SsvcDecision {
    use MissionImpact as M;
    use SsvcAutomatable as A;
    use SsvcDecision as D;
    use SsvcExploitation as E;
    use SsvcTechnicalImpact as T;

    let (low, med, high) = match (exploitation, automatable, technical_impact) {
        (E::None, A::No, T::Partial) => (D::Track, D::Track, D::Track),
        (E::None, A::No, T::Total) | (E::Poc, A::No, T::Partial) => {
            (D::Track, D::Track, D::TrackStar)
        }
        (E::None, A::Yes, _) | (E::Poc, A::Yes, T::Partial) | (E::Active, A::No, T::Partial) => {
            (D::Track, D::Track, D::Attend)
        }
        (E::Poc, A::No, T::Total) => (D::Track, D::TrackStar, D::Attend),
        (E::Poc, A::Yes, T::Total) => (D::Track, D::Attend, D::Attend),
        (E::Active, A::No, T::Total) => (D::Track, D::Attend, D::Act),
        (E::Active, A::Yes, T::Partial) => (D::Attend, D::Attend, D::Act),
        (E::Active, A::Yes, T::Total) => (D::Attend, D::Act, D::Act),
    };
    match mission_impact {
        M::Low => low,
        M::Medium => med,
        M::High => high,
    }
}

const fn uplift_mission_for_exposure(
    impact: MissionImpact,
    internet_exposed: bool,
) -> MissionImpact {
    if !internet_exposed {
        return impact;
    }
    match impact {
        MissionImpact::Low => MissionImpact::Medium,
        MissionImpact::Medium | MissionImpact::High => MissionImpact::High,
    }
}

fn synthesize_exploitation(finding: &Finding) -> SsvcExploitation {
    if finding.kev == Some(true) {
        return SsvcExploitation::Active;
    }
    let explicit = finding.ssvc.and_then(SsvcSignals::exploitation);
    if matches!(
        explicit,
        Some(SsvcExploitation::Poc | SsvcExploitation::Active)
    ) {
        return explicit.unwrap_or(SsvcExploitation::Poc);
    }
    let high_epss = finding.epss.is_some_and(|e| e.is_finite() && e >= 0.10);
    let high_percentile = finding
        .epss_percentile
        .is_some_and(|p| p.is_finite() && p >= 0.95);
    if high_epss
        || high_percentile
        || (finding.engine == EngineKind::Secrets && finding.confidence == Confidence::High)
    {
        SsvcExploitation::Poc
    } else {
        SsvcExploitation::None
    }
}

fn synthesize_automatable(
    finding: &Finding,
    context: ContextSectionConfig,
    raw_exploitation: SsvcExploitation,
) -> SsvcAutomatable {
    if let Some(explicit) = finding.ssvc.and_then(SsvcSignals::automatable) {
        return explicit;
    }
    let exposed_high_risk = context.internet_exposed
        && (finding.severity >= Severity::High
            || (finding.engine == EngineKind::Secrets && finding.confidence >= Confidence::Medium)
            || raw_exploitation == SsvcExploitation::Active);
    let critical_kev_sca = finding.engine == EngineKind::Sca
        && finding.kev == Some(true)
        && finding.severity == Severity::Critical;
    if exposed_high_risk || critical_kev_sca {
        SsvcAutomatable::Yes
    } else {
        SsvcAutomatable::No
    }
}

fn synthesize_technical_impact(finding: &Finding) -> SsvcTechnicalImpact {
    if let Some(explicit) = finding.ssvc.and_then(SsvcSignals::technical_impact) {
        return explicit;
    }
    if finding.severity == Severity::Critical
        || (finding.engine == EngineKind::Secrets && finding.confidence == Confidence::High)
    {
        SsvcTechnicalImpact::Total
    } else {
        SsvcTechnicalImpact::Partial
    }
}

/// Evaluates a [`Finding`] against workspace [`ContextSectionConfig`] using `CISA SSVC v2.1`
/// and `CISA BOD 26-04` (`ADR 0015`) without heap allocations or I/O.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{
///     Bod2604Sla, Confidence, ContextSectionConfig, EngineKind, Finding, MissionImpact,
///     Severity, SourcePosition, SsvcDecision, evaluate_finding_ssvc,
/// };
///
/// let mut finding = Finding::new(
///     "UIRAPIA-SCA-001".to_string(),
///     EngineKind::Sca,
///     Severity::Critical,
///     Confidence::High,
///     "Known exploited CVE".to_string(),
///     PathBuf::from("Cargo.lock"),
///     SourcePosition::one(),
///     "0".repeat(64),
/// );
/// finding.reachable = Some(true);
/// finding.kev = Some(true);
///
/// let ctx = ContextSectionConfig {
///     internet_exposed: true,
///     mission_impact: MissionImpact::High,
/// };
/// let assessment = evaluate_finding_ssvc(&finding, ctx);
/// assert_eq!(assessment.decision, SsvcDecision::Act);
/// assert_eq!(assessment.bod_26_04_sla, Bod2604Sla::Days3ForensicTriage);
/// ```
#[must_use]
pub fn evaluate_finding_ssvc(finding: &Finding, context: ContextSectionConfig) -> SsvcAssessment {
    let raw_exploitation = synthesize_exploitation(finding);
    let raw_automatable = synthesize_automatable(finding, context, raw_exploitation);
    let raw_technical_impact = synthesize_technical_impact(finding);

    let is_active_threat =
        finding.kev == Some(true) || raw_exploitation == SsvcExploitation::Active;
    let (
        effective_exploitation,
        effective_automatable,
        effective_technical_impact,
        effective_mission_impact,
    ) = if finding.reachable == Some(false) {
        let eff_exp = if is_active_threat {
            SsvcExploitation::Poc
        } else {
            SsvcExploitation::None
        };
        (
            eff_exp,
            SsvcAutomatable::No,
            SsvcTechnicalImpact::Partial,
            context.mission_impact,
        )
    } else {
        (
            raw_exploitation,
            raw_automatable,
            raw_technical_impact,
            uplift_mission_for_exposure(context.mission_impact, context.internet_exposed),
        )
    };
    let base_decision = evaluate_cisa_ssvc_table(
        effective_exploitation,
        effective_automatable,
        effective_technical_impact,
        effective_mission_impact,
    );
    let decision = if is_active_threat {
        base_decision.max(SsvcDecision::TrackStar)
    } else {
        base_decision
    };
    SsvcAssessment {
        decision,
        bod_26_04_sla: decision.bod_26_04_sla(),
        effective_exploitation,
        effective_automatable,
        effective_technical_impact,
        effective_mission_impact,
    }
}

/// Evaluates `finding` under `context`, populates `ssvc_decision` and `bod_26_04_sla`, and
/// returns the full [`SsvcAssessment`].
pub fn apply_ssvc_assessment(
    finding: &mut Finding,
    context: ContextSectionConfig,
) -> SsvcAssessment {
    let assessment = evaluate_finding_ssvc(finding, context);
    finding.ssvc_decision = Some(assessment.decision);
    finding.bod_26_04_sla = Some(assessment.bod_26_04_sla);
    assessment
}

/// Applies [`apply_ssvc_assessment`] across every finding in `findings`.
pub fn apply_ssvc_assessments(findings: &mut [Finding], context: ContextSectionConfig) {
    for finding in findings {
        let _ = apply_ssvc_assessment(finding, context);
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::model::SourcePosition;

    fn sample_finding(engine: EngineKind, severity: Severity, confidence: Confidence) -> Finding {
        Finding::new(
            "UIRAPIA-TEST-001".to_string(),
            engine,
            severity,
            confidence,
            "Sample finding".to_string(),
            PathBuf::from("src/app.rs"),
            SourcePosition::one(),
            "a".repeat(64),
        )
    }

    #[test]
    fn all_36_cisa_ssvc_table_rows_match_adr_0015_and_are_monotonic() {
        let exps = [
            SsvcExploitation::None,
            SsvcExploitation::Poc,
            SsvcExploitation::Active,
        ];
        let autos = [SsvcAutomatable::No, SsvcAutomatable::Yes];
        let impacts = [SsvcTechnicalImpact::Partial, SsvcTechnicalImpact::Total];
        let missions = [
            MissionImpact::Low,
            MissionImpact::Medium,
            MissionImpact::High,
        ];

        let expected = [
            // None, No, Partial
            SsvcDecision::Track,
            SsvcDecision::Track,
            SsvcDecision::Track,
            // None, No, Total
            SsvcDecision::Track,
            SsvcDecision::Track,
            SsvcDecision::TrackStar,
            // None, Yes, Partial
            SsvcDecision::Track,
            SsvcDecision::Track,
            SsvcDecision::Attend,
            // None, Yes, Total
            SsvcDecision::Track,
            SsvcDecision::Track,
            SsvcDecision::Attend,
            // Poc, No, Partial
            SsvcDecision::Track,
            SsvcDecision::Track,
            SsvcDecision::TrackStar,
            // Poc, No, Total
            SsvcDecision::Track,
            SsvcDecision::TrackStar,
            SsvcDecision::Attend,
            // Poc, Yes, Partial
            SsvcDecision::Track,
            SsvcDecision::Track,
            SsvcDecision::Attend,
            // Poc, Yes, Total
            SsvcDecision::Track,
            SsvcDecision::Attend,
            SsvcDecision::Attend,
            // Active, No, Partial
            SsvcDecision::Track,
            SsvcDecision::Track,
            SsvcDecision::Attend,
            // Active, No, Total
            SsvcDecision::Track,
            SsvcDecision::Attend,
            SsvcDecision::Act,
            // Active, Yes, Partial
            SsvcDecision::Attend,
            SsvcDecision::Attend,
            SsvcDecision::Act,
            // Active, Yes, Total
            SsvcDecision::Attend,
            SsvcDecision::Act,
            SsvcDecision::Act,
        ];

        let mut rows = Vec::with_capacity(36);
        let mut idx = 0usize;
        for e in exps {
            for a in autos {
                for t in impacts {
                    for m in missions {
                        let got = evaluate_cisa_ssvc_table(e, a, t, m);
                        assert_eq!(
                            Some(&got),
                            expected.get(idx),
                            "mismatch at row {idx}: ({e:?}, {a:?}, {t:?}, {m:?})"
                        );
                        rows.push((e, a, t, m, got));
                        idx += 1;
                    }
                }
            }
        }
        assert_eq!(rows.len(), 36);

        // Exhaustive 36 x 36 monotonicity check.
        for &(e1, a1, t1, m1, d1) in &rows {
            for &(e2, a2, t2, m2, d2) in &rows {
                if e1 <= e2 && a1 <= a2 && t1 <= t2 && m1 <= m2 {
                    assert!(
                        d1 <= d2,
                        "monotonicity violated: ({e1:?},{a1:?},{t1:?},{m1:?})={d1:?} > ({e2:?},{a2:?},{t2:?},{m2:?})={d2:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn decision_and_sla_parsers_labels_and_serde_roundtrip() {
        for (dec, sla, label) in [
            (SsvcDecision::Track, Bod2604Sla::ScheduledUpgrade, "Track"),
            (SsvcDecision::TrackStar, Bod2604Sla::Days60, "Track*"),
            (SsvcDecision::Attend, Bod2604Sla::Days14, "Attend"),
            (SsvcDecision::Act, Bod2604Sla::Days3ForensicTriage, "Act"),
        ] {
            assert_eq!(dec.bod_26_04_sla(), sla);
            assert_eq!(dec.as_cli_label(), label);
            assert_eq!(SsvcDecision::parse(dec.as_str()), Some(dec));
            assert_eq!(
                SsvcDecision::parse(&dec.to_string().to_uppercase()),
                Some(dec)
            );
            assert_eq!(Bod2604Sla::parse(sla.as_str()), Some(sla));
            assert_eq!(
                Bod2604Sla::parse(&sla.to_string().to_uppercase()),
                Some(sla)
            );

            let dec_json = serde_json::to_string(&dec).unwrap_or_default();
            assert_eq!(
                serde_json::from_str::<SsvcDecision>(&dec_json).ok(),
                Some(dec)
            );
            let sla_json = serde_json::to_string(&sla).unwrap_or_default();
            assert_eq!(
                serde_json::from_str::<Bod2604Sla>(&sla_json).ok(),
                Some(sla)
            );
        }
        assert_eq!(
            SsvcDecision::parse("track-star"),
            Some(SsvcDecision::TrackStar)
        );
        assert_eq!(
            SsvcDecision::parse("track_star"),
            Some(SsvcDecision::TrackStar)
        );
        assert_eq!(
            SsvcDecision::parse_fail_on_threshold("act"),
            Some(SsvcDecision::Act)
        );
        assert_eq!(
            SsvcDecision::parse_fail_on_threshold("attend"),
            Some(SsvcDecision::Attend)
        );
        assert_eq!(
            SsvcDecision::parse_fail_on_threshold("track-star"),
            Some(SsvcDecision::TrackStar)
        );
        assert_eq!(
            SsvcDecision::parse_fail_on_threshold("track*"),
            Some(SsvcDecision::TrackStar)
        );
        assert_eq!(SsvcDecision::parse_fail_on_threshold("track"), None);
        assert_eq!(SsvcDecision::parse_fail_on_threshold("bogus"), None);
        assert_eq!(SsvcDecision::parse("bogus"), None);
        assert_eq!(Bod2604Sla::parse("90 days"), None);
    }

    #[test]
    fn evaluate_finding_ssvc_covers_reachability_exposure_vulnrichment_and_nan_epss() {
        let internal_med = ContextSectionConfig::default();
        let exposed_high = ContextSectionConfig {
            internet_exposed: true,
            mission_impact: MissionImpact::High,
        };
        let exposed_low = ContextSectionConfig {
            internet_exposed: true,
            mission_impact: MissionImpact::Low,
        };

        // 1. Reachable KEV Critical SCA -> Act / 3 days & forensic triage (even default context!).
        let mut kev_crit = sample_finding(EngineKind::Sca, Severity::Critical, Confidence::High);
        kev_crit.reachable = Some(true);
        kev_crit.kev = Some(true);
        let a_kev = evaluate_finding_ssvc(&kev_crit, internal_med);
        assert_eq!(a_kev.decision, SsvcDecision::Act);
        assert_eq!(a_kev.bod_26_04_sla, Bod2604Sla::Days3ForensicTriage);

        // 2. Unreachable KEV keeps Track* watch-list floor / 60 days (never bare Track).
        let mut kev_unreach = kev_crit.clone();
        kev_unreach.reachable = Some(false);
        let a_unreach = evaluate_finding_ssvc(&kev_unreach, internal_med);
        assert_eq!(a_unreach.decision, SsvcDecision::TrackStar);
        assert_eq!(a_unreach.bod_26_04_sla, Bod2604Sla::Days60);
        assert_eq!(a_unreach.effective_exploitation, SsvcExploitation::Poc);
        assert_eq!(a_unreach.effective_automatable, SsvcAutomatable::No);
        assert_eq!(
            a_unreach.effective_technical_impact,
            SsvcTechnicalImpact::Partial
        );

        // 3. Unreachable non-KEV active Vulnrichment also keeps Track* watch-list floor.
        let mut active_unreach = sample_finding(EngineKind::Sca, Severity::High, Confidence::Low);
        active_unreach.reachable = Some(false);
        active_unreach.ssvc = SsvcSignals::new(Some(SsvcExploitation::Active), None, None);
        assert_eq!(
            evaluate_finding_ssvc(&active_unreach, internal_med).decision,
            SsvcDecision::TrackStar
        );

        // 3b. Reachable low-severity KEV with explicit automatable=No still enforces the
        // active-threat Track* watch-list floor (keeping unreachable <= reachable monotonic).
        let mut kev_info_reach = sample_finding(EngineKind::Sast, Severity::Info, Confidence::Low);
        kev_info_reach.reachable = Some(true);
        kev_info_reach.kev = Some(true);
        kev_info_reach.ssvc = SsvcSignals::new(None, Some(SsvcAutomatable::No), None);
        let a_kev_info_reach = evaluate_finding_ssvc(&kev_info_reach, exposed_low);
        assert_eq!(a_kev_info_reach.decision, SsvcDecision::TrackStar);
        assert_eq!(a_kev_info_reach.bod_26_04_sla, Bod2604Sla::Days60);

        // 4. Unreachable non-KEV non-active -> Track / scheduled upgrade.
        let mut std_unreach = sample_finding(EngineKind::Sca, Severity::High, Confidence::Low);
        std_unreach.reachable = Some(false);
        std_unreach.epss = Some(0.5);
        let a_std_unreach = evaluate_finding_ssvc(&std_unreach, exposed_high);
        assert_eq!(a_std_unreach.decision, SsvcDecision::Track);
        assert_eq!(a_std_unreach.bod_26_04_sla, Bod2604Sla::ScheduledUpgrade);

        // 5. Explicit Vulnrichment signals override synthesized defaults; internet exposure uplifts Low -> Medium.
        let mut vuln_poc = sample_finding(EngineKind::Sca, Severity::Medium, Confidence::High);
        vuln_poc.reachable = Some(true);
        vuln_poc.ssvc = SsvcSignals::new(
            Some(SsvcExploitation::Poc),
            Some(SsvcAutomatable::Yes),
            Some(SsvcTechnicalImpact::Total),
        );
        let a_poc_low = evaluate_finding_ssvc(&vuln_poc, exposed_low);
        assert_eq!(a_poc_low.effective_mission_impact, MissionImpact::Medium);
        assert_eq!(a_poc_low.decision, SsvcDecision::Attend);

        // 6. High EPSS / percentile exact thresholds and NaN/infinite safety.
        let mut epss_exact = sample_finding(EngineKind::Sca, Severity::Critical, Confidence::High);
        epss_exact.epss = Some(0.10);
        assert_eq!(
            evaluate_finding_ssvc(&epss_exact, internal_med).effective_exploitation,
            SsvcExploitation::Poc
        );
        let mut pct_exact = sample_finding(EngineKind::Sca, Severity::Medium, Confidence::High);
        pct_exact.epss_percentile = Some(0.95);
        assert_eq!(
            evaluate_finding_ssvc(&pct_exact, internal_med).effective_exploitation,
            SsvcExploitation::Poc
        );
        let mut nan_epss = sample_finding(EngineKind::Sca, Severity::Medium, Confidence::High);
        nan_epss.epss = Some(f64::NAN);
        nan_epss.epss_percentile = Some(f64::INFINITY);
        assert_eq!(
            evaluate_finding_ssvc(&nan_epss, internal_med).effective_exploitation,
            SsvcExploitation::None
        );

        // 7. High-confidence Secret on exposed high-mission asset -> Attend.
        let secret = sample_finding(EngineKind::Secrets, Severity::High, Confidence::High);
        let mut secret_copy = secret.clone();
        let a_sec = apply_ssvc_assessment(&mut secret_copy, exposed_high);
        assert_eq!(a_sec.effective_exploitation, SsvcExploitation::Poc);
        assert_eq!(a_sec.effective_automatable, SsvcAutomatable::Yes);
        assert_eq!(a_sec.effective_technical_impact, SsvcTechnicalImpact::Total);
        assert_eq!(a_sec.decision, SsvcDecision::Attend);
        assert_eq!(secret_copy.ssvc_decision, Some(SsvcDecision::Attend));
        assert_eq!(secret_copy.bod_26_04_sla, Some(Bod2604Sla::Days14));

        // 8. Medium SAST on internal default context -> Track.
        let mut batch = vec![sample_finding(
            EngineKind::Sast,
            Severity::Medium,
            Confidence::Medium,
        )];
        apply_ssvc_assessments(&mut batch, internal_med);
        assert_eq!(
            batch.first().and_then(|f| f.ssvc_decision),
            Some(SsvcDecision::Track)
        );
        assert_eq!(
            batch.first().and_then(|f| f.bod_26_04_sla),
            Some(Bod2604Sla::ScheduledUpgrade)
        );
    }

    #[test]
    fn synthesize_ssvc_signal_boundaries_cover_all_predicates() {
        let internal_med = ContextSectionConfig::default();
        let exposed_med = ContextSectionConfig {
            internet_exposed: true,
            mission_impact: MissionImpact::Medium,
        };

        // Exploitation & technical impact predicates require both Secrets AND High confidence.
        let sec_high_med_conf =
            sample_finding(EngineKind::Secrets, Severity::High, Confidence::Medium);
        let a_sec_med = evaluate_finding_ssvc(&sec_high_med_conf, internal_med);
        assert_eq!(a_sec_med.effective_exploitation, SsvcExploitation::None);
        assert_eq!(
            a_sec_med.effective_technical_impact,
            SsvcTechnicalImpact::Partial
        );

        let sast_high_high_conf =
            sample_finding(EngineKind::Sast, Severity::High, Confidence::High);
        let a_sast_high = evaluate_finding_ssvc(&sast_high_high_conf, internal_med);
        assert_eq!(a_sast_high.effective_exploitation, SsvcExploitation::None);
        assert_eq!(
            a_sast_high.effective_technical_impact,
            SsvcTechnicalImpact::Partial
        );

        // Exposed automatable predicates: negative baseline plus each disjunction arm isolated.
        let sast_med_low = sample_finding(EngineKind::Sast, Severity::Medium, Confidence::Low);
        assert_eq!(
            evaluate_finding_ssvc(&sast_med_low, exposed_med).effective_automatable,
            SsvcAutomatable::No
        );
        let sast_high_low = sample_finding(EngineKind::Sast, Severity::High, Confidence::Low);
        assert_eq!(
            evaluate_finding_ssvc(&sast_high_low, exposed_med).effective_automatable,
            SsvcAutomatable::Yes
        );
        let sec_low_low = sample_finding(EngineKind::Secrets, Severity::Low, Confidence::Low);
        assert_eq!(
            evaluate_finding_ssvc(&sec_low_low, exposed_med).effective_automatable,
            SsvcAutomatable::No
        );
        let sec_low_med = sample_finding(EngineKind::Secrets, Severity::Low, Confidence::Medium);
        assert_eq!(
            evaluate_finding_ssvc(&sec_low_med, exposed_med).effective_automatable,
            SsvcAutomatable::Yes
        );
        let mut sast_low_kev = sample_finding(EngineKind::Sast, Severity::Low, Confidence::Low);
        sast_low_kev.kev = Some(true);
        assert_eq!(
            evaluate_finding_ssvc(&sast_low_kev, exposed_med).effective_automatable,
            SsvcAutomatable::Yes
        );

        // Internal critical_kev_sca predicates: positive plus each conjunction arm negated.
        let mut sca_crit_kev =
            sample_finding(EngineKind::Sca, Severity::Critical, Confidence::High);
        sca_crit_kev.kev = Some(true);
        assert_eq!(
            evaluate_finding_ssvc(&sca_crit_kev, internal_med).effective_automatable,
            SsvcAutomatable::Yes
        );
        let mut sca_crit_no_kev = sca_crit_kev.clone();
        sca_crit_no_kev.kev = Some(false);
        assert_eq!(
            evaluate_finding_ssvc(&sca_crit_no_kev, internal_med).effective_automatable,
            SsvcAutomatable::No
        );
        let mut sast_crit_kev =
            sample_finding(EngineKind::Sast, Severity::Critical, Confidence::High);
        sast_crit_kev.kev = Some(true);
        assert_eq!(
            evaluate_finding_ssvc(&sast_crit_kev, internal_med).effective_automatable,
            SsvcAutomatable::No
        );
        let mut sca_high_kev = sample_finding(EngineKind::Sca, Severity::High, Confidence::High);
        sca_high_kev.kev = Some(true);
        assert_eq!(
            evaluate_finding_ssvc(&sca_high_kev, internal_med).effective_automatable,
            SsvcAutomatable::No
        );

        // Non-finite EPSS infinity / percentile NaN must remain None (kills `is_finite() && -> ||`).
        let mut inf_epss = sample_finding(EngineKind::Sca, Severity::Medium, Confidence::High);
        inf_epss.epss = Some(f64::INFINITY);
        inf_epss.epss_percentile = Some(f64::NAN);
        assert_eq!(
            evaluate_finding_ssvc(&inf_epss, internal_med).effective_exploitation,
            SsvcExploitation::None
        );
    }
}
