// SPDX-License-Identifier: Apache-2.0

//! Core domain model types shared across all Uirapia engines and protocol servers.

use std::fmt;
use std::num::{NonZeroU8, NonZeroUsize};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

const ONE: NonZeroUsize = NonZeroUsize::MIN;

/// Normalized vulnerability severity aligned with CVSS and SARIF 2.1.0 levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    #[must_use]
    pub const fn as_sarif_level(self) -> &'static str {
        match self {
            Self::Info | Self::Low => "note",
            Self::Medium => "warning",
            Self::High | Self::Critical => "error",
        }
    }

    /// Maps severity to LSP 3.17 `DiagnosticSeverity` (`1` Error, `2` Warning, `3` Information,
    /// `4` Hint).
    ///
    /// # Examples
    ///
    /// ```
    /// use uirapia_core::Severity;
    ///
    /// assert_eq!(Severity::Critical.as_lsp_severity(), 1);
    /// assert_eq!(Severity::High.as_lsp_severity(), 1);
    /// assert_eq!(Severity::Medium.as_lsp_severity(), 2);
    /// assert_eq!(Severity::Low.as_lsp_severity(), 3);
    /// assert_eq!(Severity::Info.as_lsp_severity(), 4);
    /// ```
    #[must_use]
    pub const fn as_lsp_severity(self) -> u8 {
        match self {
            Self::Critical | Self::High => 1,
            Self::Medium => 2,
            Self::Low => 3,
            Self::Info => 4,
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Detection confidence used alongside reachability, EPSS, and KEV for triage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }
}

/// Validated Common Weakness Enumeration identifier (e.g., `CWE-89`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CweId(u32);

impl CweId {
    #[must_use]
    pub const fn new(number: u32) -> Option<Self> {
        if number == 0 {
            None
        } else {
            Some(Self(number))
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let digits = trimmed
            .strip_prefix("CWE-")
            .or_else(|| trimmed.strip_prefix("cwe-"))
            .unwrap_or(trimmed);
        digits.parse::<u32>().ok().and_then(Self::new)
    }

    #[must_use]
    pub const fn number(self) -> u32 {
        self.0
    }
}

impl fmt::Display for CweId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CWE-{}", self.0)
    }
}

impl Serialize for CweId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for CweId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid CWE identifier: {raw}")))
    }
}

/// 1-based UTF-8 source location.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SourcePosition {
    pub line: NonZeroUsize,
    pub column: NonZeroUsize,
}

impl SourcePosition {
    #[must_use]
    pub const fn new(line: NonZeroUsize, column: NonZeroUsize) -> Self {
        Self { line, column }
    }

    #[must_use]
    pub const fn one() -> Self {
        Self {
            line: ONE,
            column: ONE,
        }
    }

    #[must_use]
    pub fn from_1_based(line: usize, column: usize) -> Self {
        Self {
            line: NonZeroUsize::new(line).unwrap_or(ONE),
            column: NonZeroUsize::new(column).unwrap_or(ONE),
        }
    }
}

/// Engine category that produced a [`Finding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngineKind {
    Sast,
    Secrets,
    Sca,
    Iac,
}

impl EngineKind {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sast" => Some(Self::Sast),
            "secrets" => Some(Self::Secrets),
            "sca" => Some(Self::Sca),
            "iac" => Some(Self::Iac),
            _ => None,
        }
    }
}

/// Rule descriptor exported to CLI listings, MCP explanations, and SARIF `driver.rules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMetadata {
    pub id: String,
    pub engine: EngineKind,
    pub languages: Vec<String>,
    pub severity: Severity,
    pub confidence: Confidence,
    pub cwe: Option<CweId>,
    pub owasp: Option<String>,
    pub message: String,
    pub remediation: String,
    pub references: Vec<String>,
}

/// Offline `SCA` advisory cache freshness telemetry surfaced alongside scan results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanAdvisoriesStatus {
    /// `"missing"`, `"stale"`, `"fresh"`, or `"invalid"`.
    pub cache_state: String,
    pub effective_advisories: usize,
    pub workspace_lockfiles: usize,
    pub sync_recommended: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_age_hours: Option<u64>,
    pub max_age_hours: u64,
}

/// `CISA Vulnrichment` SSVC `Exploitation` decision point ordered from lowest to highest risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SsvcExploitation {
    None,
    Poc,
    Active,
}

impl SsvcExploitation {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Poc => "poc",
            Self::Active => "active",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "none" => Some(Self::None),
            "poc" => Some(Self::Poc),
            "active" => Some(Self::Active),
            _ => None,
        }
    }

    const fn to_bits(self) -> u8 {
        match self {
            Self::None => 1,
            Self::Poc => 2,
            Self::Active => 3,
        }
    }

    const fn from_bits(bits: u8) -> Option<Self> {
        match bits {
            1 => Some(Self::None),
            2 => Some(Self::Poc),
            3 => Some(Self::Active),
            _ => None,
        }
    }
}

impl fmt::Display for SsvcExploitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `CISA Vulnrichment` SSVC `Automatable` decision point ordered from lowest to highest risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SsvcAutomatable {
    No,
    Yes,
}

impl SsvcAutomatable {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::Yes => "yes",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "no" => Some(Self::No),
            "yes" => Some(Self::Yes),
            _ => None,
        }
    }

    const fn to_bits(self) -> u8 {
        match self {
            Self::No => 1,
            Self::Yes => 2,
        }
    }

    const fn from_bits(bits: u8) -> Option<Self> {
        match bits {
            1 => Some(Self::No),
            2 => Some(Self::Yes),
            _ => None,
        }
    }
}

impl fmt::Display for SsvcAutomatable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `CISA Vulnrichment` SSVC `Technical Impact` decision point ordered from lowest to highest risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SsvcTechnicalImpact {
    Partial,
    Total,
}

impl SsvcTechnicalImpact {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Partial => "partial",
            Self::Total => "total",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "partial" => Some(Self::Partial),
            "total" => Some(Self::Total),
            _ => None,
        }
    }

    const fn to_bits(self) -> u8 {
        match self {
            Self::Partial => 1,
            Self::Total => 2,
        }
    }

    const fn from_bits(bits: u8) -> Option<Self> {
        match bits {
            1 => Some(Self::Partial),
            2 => Some(Self::Total),
            _ => None,
        }
    }
}

impl fmt::Display for SsvcTechnicalImpact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bit-packed 1-byte representation of `CISA Vulnrichment` SSVC decision inputs
/// (`exploitation`, `automatable`, `technical_impact`).
///
/// Uses [`NonZeroU8`] niche optimization so `Option<SsvcSignals>` also occupies exactly `1 byte`.
///
/// # Examples
///
/// ```
/// use uirapia_core::{SsvcAutomatable, SsvcExploitation, SsvcSignals, SsvcTechnicalImpact};
///
/// assert_eq!(std::mem::size_of::<SsvcSignals>(), 1);
/// assert_eq!(std::mem::size_of::<Option<SsvcSignals>>(), 1);
///
/// let partial = SsvcSignals::new(Some(SsvcExploitation::Poc), None, None).expect("non-empty");
/// assert!(!partial.is_complete());
///
/// let extra = SsvcSignals::new(
///     Some(SsvcExploitation::Active),
///     Some(SsvcAutomatable::Yes),
///     Some(SsvcTechnicalImpact::Total),
/// )
/// .expect("non-empty");
/// let merged = partial.merged_with(extra);
/// assert!(merged.is_complete());
/// assert_eq!(merged.exploitation(), Some(SsvcExploitation::Active));
/// assert_eq!(merged.automatable(), Some(SsvcAutomatable::Yes));
/// assert_eq!(merged.technical_impact(), Some(SsvcTechnicalImpact::Total));
///
/// let json = serde_json::to_string(&merged).expect("serialize");
/// let back: SsvcSignals = serde_json::from_str(&json).expect("deserialize");
/// assert_eq!(back, merged);
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct SsvcSignals(NonZeroU8);

const SSVC_EXPLOITATION_MASK: u8 = 0b00_00_00_11;
const SSVC_AUTOMATABLE_SHIFT: u8 = 2;
const SSVC_AUTOMATABLE_MASK: u8 = 0b00_00_11_00;
const SSVC_TECH_IMPACT_SHIFT: u8 = 4;
const SSVC_TECH_IMPACT_MASK: u8 = 0b00_11_00_00;

const _: () = {
    assert!(std::mem::size_of::<SsvcSignals>() == 1);
    assert!(std::mem::size_of::<Option<SsvcSignals>>() == 1);
    assert!(std::mem::size_of::<Option<SsvcSignals>>() <= 4);
};

const fn max_u8(a: u8, b: u8) -> u8 {
    if a >= b { a } else { b }
}

const fn pack_ssvc_bits(exp_bits: u8, auto_bits: u8, impact_bits: u8) -> u8 {
    exp_bits + (auto_bits << SSVC_AUTOMATABLE_SHIFT) + (impact_bits << SSVC_TECH_IMPACT_SHIFT)
}

impl SsvcSignals {
    /// Packs up to three optional SSVC decision points into 1 byte.
    ///
    /// Returns `None` when all three inputs are `None`.
    #[must_use]
    pub const fn new(
        exploitation: Option<SsvcExploitation>,
        automatable: Option<SsvcAutomatable>,
        technical_impact: Option<SsvcTechnicalImpact>,
    ) -> Option<Self> {
        let exp_bits = match exploitation {
            Some(v) => v.to_bits(),
            None => 0,
        };
        let auto_bits = match automatable {
            Some(v) => v.to_bits(),
            None => 0,
        };
        let impact_bits = match technical_impact {
            Some(v) => v.to_bits(),
            None => 0,
        };
        match NonZeroU8::new(pack_ssvc_bits(exp_bits, auto_bits, impact_bits)) {
            Some(bits) => Some(Self(bits)),
            None => None,
        }
    }

    #[must_use]
    pub const fn exploitation(self) -> Option<SsvcExploitation> {
        SsvcExploitation::from_bits(self.0.get() & SSVC_EXPLOITATION_MASK)
    }

    #[must_use]
    pub const fn automatable(self) -> Option<SsvcAutomatable> {
        SsvcAutomatable::from_bits((self.0.get() & SSVC_AUTOMATABLE_MASK) >> SSVC_AUTOMATABLE_SHIFT)
    }

    #[must_use]
    pub const fn technical_impact(self) -> Option<SsvcTechnicalImpact> {
        SsvcTechnicalImpact::from_bits(
            (self.0.get() & SSVC_TECH_IMPACT_MASK) >> SSVC_TECH_IMPACT_SHIFT,
        )
    }

    /// Returns `true` when all three SSVC decision points are populated.
    #[must_use]
    pub const fn is_complete(self) -> bool {
        (self.0.get() & SSVC_EXPLOITATION_MASK) != 0
            && (self.0.get() & SSVC_AUTOMATABLE_MASK) != 0
            && (self.0.get() & SSVC_TECH_IMPACT_MASK) != 0
    }

    /// Merges two [`SsvcSignals`] values by taking the conservative maximum of each present
    /// dimension (`Active > Poc > None`, `Yes > No`, `Total > Partial`).
    #[must_use]
    pub const fn merged_with(self, other: Self) -> Self {
        let a = self.0.get();
        let b = other.0.get();
        let exp = max_u8(a & SSVC_EXPLOITATION_MASK, b & SSVC_EXPLOITATION_MASK);
        let auto = max_u8(
            (a & SSVC_AUTOMATABLE_MASK) >> SSVC_AUTOMATABLE_SHIFT,
            (b & SSVC_AUTOMATABLE_MASK) >> SSVC_AUTOMATABLE_SHIFT,
        );
        let impact = max_u8(
            (a & SSVC_TECH_IMPACT_MASK) >> SSVC_TECH_IMPACT_SHIFT,
            (b & SSVC_TECH_IMPACT_MASK) >> SSVC_TECH_IMPACT_SHIFT,
        );
        let combined = pack_ssvc_bits(exp, auto, impact);
        match NonZeroU8::new(combined) {
            Some(bits) => Self(bits),
            None => self,
        }
    }
}

impl fmt::Debug for SsvcSignals {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsvcSignals")
            .field("exploitation", &self.exploitation())
            .field("automatable", &self.automatable())
            .field("technical_impact", &self.technical_impact())
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SsvcSignalsWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exploitation: Option<SsvcExploitation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    automatable: Option<SsvcAutomatable>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    technical_impact: Option<SsvcTechnicalImpact>,
}

impl Serialize for SsvcSignals {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = SsvcSignalsWire {
            exploitation: self.exploitation(),
            automatable: self.automatable(),
            technical_impact: self.technical_impact(),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SsvcSignals {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = SsvcSignalsWire::deserialize(deserializer)?;
        Self::new(wire.exploitation, wire.automatable, wire.technical_impact).ok_or_else(|| {
            serde::de::Error::custom(
                "SSVC object must contain at least one of exploitation, automatable, or technical_impact",
            )
        })
    }
}

/// Canonical security finding emitted by any Uirapia engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Finding {
    pub rule_id: String,
    pub engine: EngineKind,
    pub severity: Severity,
    pub confidence: Confidence,
    pub cwe: Option<CweId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owasp: Option<String>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    pub path: PathBuf,
    pub start: SourcePosition,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<NonZeroUsize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reachable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epss: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_percentile: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kev: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vex_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vex_provenance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_scope: Option<crate::sbom::DependencyScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vuln_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssvc: Option<SsvcSignals>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssvc_decision: Option<crate::ssvc::SsvcDecision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bod_26_04_sla: Option<crate::ssvc::Bod2604Sla>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack_chains: Vec<crate::chains::FindingChainSummary>,
}

impl Finding {
    /// Constructs a [`Finding`] with required core identity fields and all optional enrichments
    /// initialized to `None` / empty.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use uirapia_core::{Confidence, EngineKind, Finding, Severity, SourcePosition};
    ///
    /// let finding = Finding::new(
    ///     "UIRAPIA-PY-001".to_string(),
    ///     EngineKind::Sast,
    ///     Severity::High,
    ///     Confidence::High,
    ///     "Unsafe shell call".to_string(),
    ///     PathBuf::from("app.py"),
    ///     SourcePosition::one(),
    ///     "0".repeat(64),
    /// );
    /// assert_eq!(finding.rule_id, "UIRAPIA-PY-001");
    /// assert!(finding.scope.is_none());
    /// ```
    // Preserved for SemVer compatibility with published v0.4.0 public API (#452 / #272).
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub const fn new(
        rule_id: String,
        engine: EngineKind,
        severity: Severity,
        confidence: Confidence,
        message: String,
        path: PathBuf,
        start: SourcePosition,
        fingerprint: String,
    ) -> Self {
        Self {
            rule_id,
            engine,
            severity,
            confidence,
            cwe: None,
            owasp: None,
            message,
            remediation: None,
            path,
            start,
            end_line: None,
            snippet: None,
            fingerprint,
            legacy_fingerprint: None,
            reachable: None,
            epss: None,
            epss_percentile: None,
            kev: None,
            purl: None,
            vex_status: None,
            vex_provenance: None,
            scope: None,
            dependency_scope: None,
            vuln_id: None,
            aliases: Vec::new(),
            ssvc: None,
            ssvc_decision: None,
            bod_26_04_sla: None,
            attack_chains: Vec::new(),
        }
    }
}

/// Sorts security findings deterministically severity-first (`Critical` down to `Info`), then by
/// path, 1-based source position, rule ID, message, and fingerprint.
pub fn sort_findings_deterministic(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.start.line.cmp(&b.start.line))
            .then_with(|| a.start.column.cmp(&b.start.column))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.message.cmp(&b.message))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssvc_signals_bit_pack_roundtrips_all_36_states_and_rejects_invalid_json() {
        assert_eq!(std::mem::size_of::<SsvcSignals>(), 1);
        assert_eq!(std::mem::size_of::<Option<SsvcSignals>>(), 1);

        let exps = [
            None,
            Some(SsvcExploitation::None),
            Some(SsvcExploitation::Poc),
            Some(SsvcExploitation::Active),
        ];
        let autos = [None, Some(SsvcAutomatable::No), Some(SsvcAutomatable::Yes)];
        let impacts = [
            None,
            Some(SsvcTechnicalImpact::Partial),
            Some(SsvcTechnicalImpact::Total),
        ];

        let mut non_empty_count = 0usize;
        for exp in exps {
            for auto in autos {
                for impact in impacts {
                    let packed = SsvcSignals::new(exp, auto, impact);
                    if exp.is_none() && auto.is_none() && impact.is_none() {
                        assert_eq!(packed, None);
                        continue;
                    }
                    non_empty_count += 1;
                    let Some(sig) = packed else {
                        continue;
                    };
                    assert_eq!(sig.exploitation(), exp);
                    assert_eq!(sig.automatable(), auto);
                    assert_eq!(sig.technical_impact(), impact);
                    assert_eq!(
                        sig.is_complete(),
                        exp.is_some() && auto.is_some() && impact.is_some()
                    );
                    let json = serde_json::to_string(&sig).unwrap_or_default();
                    let decoded: Result<SsvcSignals, _> = serde_json::from_str(&json);
                    assert_eq!(decoded.ok(), Some(sig));
                }
            }
        }
        assert_eq!(non_empty_count, 35);

        assert!(serde_json::from_str::<SsvcSignals>("{}").is_err());
        assert!(
            serde_json::from_str::<SsvcSignals>(r#"{"exploitation":"poc","extra":1}"#).is_err()
        );
        assert!(serde_json::from_str::<SsvcSignals>(r#"{"exploitation":"unknown"}"#).is_err());

        let dbg = format!(
            "{:?}",
            SsvcSignals::new(
                Some(SsvcExploitation::Active),
                Some(SsvcAutomatable::Yes),
                Some(SsvcTechnicalImpact::Total)
            )
        );
        assert!(dbg.contains("Active") && dbg.contains("Yes") && dbg.contains("Total"));

        assert_eq!(
            SsvcExploitation::parse(" ACTIVE "),
            Some(SsvcExploitation::Active)
        );
        assert_eq!(SsvcExploitation::None.to_string(), "none");
        assert_eq!(SsvcAutomatable::parse("Yes"), Some(SsvcAutomatable::Yes));
        assert_eq!(SsvcAutomatable::No.to_string(), "no");
        assert_eq!(
            SsvcTechnicalImpact::parse("TOTAL"),
            Some(SsvcTechnicalImpact::Total)
        );
        assert_eq!(SsvcTechnicalImpact::Partial.to_string(), "partial");
        assert_eq!(SsvcExploitation::parse("bad"), None);
        assert_eq!(SsvcAutomatable::parse("bad"), None);
        assert_eq!(SsvcTechnicalImpact::parse("bad"), None);
    }

    #[test]
    fn ssvc_signals_merge_is_conservative_commutative_and_idempotent() {
        let low = SsvcSignals::new(
            Some(SsvcExploitation::None),
            Some(SsvcAutomatable::No),
            None,
        );
        let high = SsvcSignals::new(
            Some(SsvcExploitation::Poc),
            None,
            Some(SsvcTechnicalImpact::Total),
        );
        if let (Some(a), Some(b)) = (low, high) {
            let ab = a.merged_with(b);
            let ba = b.merged_with(a);
            assert_eq!(ab, ba);
            assert_eq!(a.merged_with(a), a);
            assert_eq!(ab.exploitation(), Some(SsvcExploitation::Poc));
            assert_eq!(ab.automatable(), Some(SsvcAutomatable::No));
            assert_eq!(ab.technical_impact(), Some(SsvcTechnicalImpact::Total));
            assert!(ab.is_complete());
        }
    }
}
