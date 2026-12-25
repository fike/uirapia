// SPDX-License-Identifier: Apache-2.0

//! Core domain model types shared across all Uirapia engines and protocol servers.

use std::fmt;
use std::num::NonZeroUsize;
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
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vuln_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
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
            scope: None,
            vuln_id: None,
            aliases: Vec::new(),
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
