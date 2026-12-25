// SPDX-License-Identifier: Apache-2.0

//! Extensible `SBOM` (`CycloneDX`) domain primitives and `RFC 3339` `UTC` timestamp helpers.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::model::{CweId, Severity};

/// `CycloneDX`-aligned component classification for software and `AI` supply-chain inventories.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SbomComponentType {
    #[default]
    Library,
    Application,
    Framework,
    MachineLearningModel,
    Data,
    OperatingSystem,
    Container,
}

impl SbomComponentType {
    /// Returns the canonical `CycloneDX` 1.6 `component.type` string.
    #[must_use]
    pub const fn as_cdx_str(self) -> &'static str {
        match self {
            Self::Library => "library",
            Self::Application => "application",
            Self::Framework => "framework",
            Self::MachineLearningModel => "machine-learning-model",
            Self::Data => "data",
            Self::OperatingSystem => "operating-system",
            Self::Container => "container",
        }
    }
}

/// Cryptographic digest attached to an [`SbomComponent`] (e.g., `SHA-256`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SbomHash {
    pub alg: String,
    pub content: String,
}

impl SbomHash {
    #[must_use]
    pub const fn new(alg: String, content: String) -> Self {
        Self { alg, content }
    }
}

/// Directed dependency graph edge referencing component `bom-ref` / `PURL` identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SbomDependencyEdge {
    pub parent_ref: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

impl SbomDependencyEdge {
    #[must_use]
    pub const fn new(parent_ref: String, depends_on: Vec<String>) -> Self {
        Self {
            parent_ref,
            depends_on,
        }
    }
}

/// Single third-party package component discovered in a workspace lockfile or manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SbomComponent {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub version: String,
    pub ecosystem: String,
    pub purl: String,
    pub manifest_paths: Vec<String>,
    #[serde(default)]
    pub component_type: SbomComponentType,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<SbomHash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omnibor_gitoid: Option<String>,
}

impl SbomComponent {
    /// Constructs a library [`SbomComponent`] with optional metadata left empty.
    #[must_use]
    pub const fn new(
        name: String,
        version: String,
        ecosystem: String,
        purl: String,
        manifest_paths: Vec<String>,
    ) -> Self {
        Self {
            name,
            group: None,
            version,
            ecosystem,
            purl,
            manifest_paths,
            component_type: SbomComponentType::Library,
            hashes: Vec::new(),
            omnibor_gitoid: None,
        }
    }
}

/// Provenance of dependency reachability evaluation for an [`SbomVulnerability`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ReachabilityProvenance {
    DirectImport,
    NotImported,
    Unknown,
}

/// Vulnerable third-party component enriched with reachability, `EPSS`, `CISA` `KEV`, and fingerprint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SbomVulnerability {
    pub id: String,
    pub purl: String,
    pub package_name: String,
    pub installed_version: String,
    pub fixed_version: String,
    pub ecosystem: String,
    pub manifest_path: String,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwe: Option<CweId>,
    pub summary: String,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachability_provenance: Option<ReachabilityProvenance>,
    pub epss: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_percentile: Option<f64>,
    pub kev: bool,
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_fingerprint: Option<String>,
}

impl SbomVulnerability {
    /// Constructs an [`SbomVulnerability`] with required core triage fields and optional fields
    /// (`cwe`, `reachability_provenance`, `epss_percentile`, `legacy_fingerprint`) initialized to
    /// `None`.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub const fn new(
        id: String,
        purl: String,
        package_name: String,
        installed_version: String,
        fixed_version: String,
        ecosystem: String,
        manifest_path: String,
        severity: Severity,
        summary: String,
        reachable: bool,
        epss: f64,
        kev: bool,
        fingerprint: String,
    ) -> Self {
        Self {
            id,
            purl,
            package_name,
            installed_version,
            fixed_version,
            ecosystem,
            manifest_path,
            severity,
            cwe: None,
            summary,
            reachable,
            reachability_provenance: None,
            epss,
            epss_percentile: None,
            kev,
            fingerprint,
            legacy_fingerprint: None,
        }
    }

    /// Returns the explicit [`ReachabilityProvenance`] when recorded, falling back to
    /// [`ReachabilityProvenance::DirectImport`] / [`ReachabilityProvenance::NotImported`] from
    /// `self.reachable` for legacy `v0.3.x` payloads.
    #[must_use]
    pub const fn effective_reachability(&self) -> ReachabilityProvenance {
        match self.reachability_provenance {
            Some(prov) => prov,
            None if self.reachable => ReachabilityProvenance::DirectImport,
            None => ReachabilityProvenance::NotImported,
        }
    }
}

/// Combined workspace software inventory, dependency edges, and vulnerability triage snapshot.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SbomReport {
    pub components: Vec<SbomComponent>,
    pub vulnerabilities: Vec<SbomVulnerability>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<SbomDependencyEdge>,
}

impl SbomReport {
    /// Constructs an [`SbomReport`] from components and vulnerabilities with empty dependency edges.
    #[must_use]
    pub const fn new(
        components: Vec<SbomComponent>,
        vulnerabilities: Vec<SbomVulnerability>,
    ) -> Self {
        Self {
            components,
            vulnerabilities,
            dependencies: Vec::new(),
        }
    }
}

/// Formats a Unix epoch timestamp (seconds) as strict `UTC` `RFC 3339` (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn format_unix_utc_rfc3339(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let day_secs = secs % 86_400;
    let hour = day_secs / 3_600;
    let minute = (day_secs % 3_600) / 60;
    let second = day_secs % 60;

    // Howard Hinnant's civil_from_days algorithm over proleptic Gregorian days since 1970-01-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z.rem_euclid(146_097)).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Returns the current wall-clock time formatted as `RFC 3339` `UTC` (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn current_utc_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_unix_utc_rfc3339(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_rfc3339_formats_epoch_and_leap_day() {
        assert_eq!(format_unix_utc_rfc3339(0), "1970-01-01T00:00:00Z");
        // 2024-02-29T12:34:56Z -> 19782 days * 86400 + 12*3600 + 34*60 + 56
        assert_eq!(
            format_unix_utc_rfc3339(19_782 * 86_400 + 45_296),
            "2024-02-29T12:34:56Z"
        );
    }

    #[test]
    fn sbom_component_and_report_deserialize_legacy_v030_and_roundtrip_extensions() {
        let legacy_json = r#"{
            "components": [{
                "name": "serde",
                "version": "1.0.210",
                "ecosystem": "cargo",
                "purl": "pkg:cargo/serde@1.0.210",
                "manifest_paths": ["Cargo.lock"]
            }],
            "vulnerabilities": []
        }"#;
        let parsed: Result<SbomReport, _> = serde_json::from_str(legacy_json);
        assert!(parsed.is_ok());
        if let Ok(mut report) = parsed {
            assert_eq!(
                report.components.first().map(|c| c.component_type),
                Some(SbomComponentType::Library)
            );
            assert!(
                report
                    .components
                    .first()
                    .is_some_and(|c| c.hashes.is_empty() && c.omnibor_gitoid.is_none())
            );
            assert_eq!(report.dependencies, [] as [SbomDependencyEdge; 0]);

            if let Some(comp) = report.components.first_mut() {
                comp.component_type = SbomComponentType::MachineLearningModel;
                comp.hashes
                    .push(SbomHash::new("SHA-256".to_string(), "a".repeat(64)));
                comp.omnibor_gitoid = Some(format!("gitoid:blob:sha256:{}", "b".repeat(64)));
            }
            report.dependencies.push(SbomDependencyEdge::new(
                "pkg:generic/app".to_string(),
                vec!["pkg:cargo/serde@1.0.210".to_string()],
            ));
            let rt_json = serde_json::to_string(&report);
            assert!(rt_json.is_ok());
            if let Ok(json) = rt_json {
                let decoded: Result<SbomReport, _> = serde_json::from_str(&json);
                assert_eq!(decoded.ok(), Some(report));
            }
        }
    }
}
