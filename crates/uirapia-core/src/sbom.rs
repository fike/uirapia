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
    File,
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
            Self::File => "file",
            Self::MachineLearningModel => "machine-learning-model",
            Self::Data => "data",
            Self::OperatingSystem => "operating-system",
            Self::Container => "container",
        }
    }
}

/// Name/value metadata property attached to an `SBOM` component, service, or tool entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SbomProperty {
    pub name: String,
    pub value: String,
}

impl SbomProperty {
    /// Constructs a name/value [`SbomProperty`].
    #[must_use]
    pub const fn new(name: String, value: String) -> Self {
        Self { name, value }
    }
}

/// External reference (such as a `build-meta` or `evidence` `OmniBOR` `gitoid:blob:sha256` link).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SbomExternalReference {
    pub kind: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<SbomHash>,
}

impl SbomExternalReference {
    /// Constructs an [`SbomExternalReference`] with optional comment and hashes left empty.
    #[must_use]
    pub const fn new(kind: String, url: String) -> Self {
        Self {
            kind,
            url,
            comment: None,
            hashes: Vec::new(),
        }
    }
}

/// Structured `CycloneDX` 1.6 `modelCard.modelParameters` metadata for AI/ML model components.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SbomModelCard {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture_family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tasks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outputs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub datasets: Vec<String>,
}

impl SbomModelCard {
    /// Returns `true` when no model-card attributes are populated.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.architecture_family.is_none()
            && self.model_architecture.is_none()
            && self.learning_type.is_none()
            && self.tasks.is_empty()
            && self.inputs.is_empty()
            && self.outputs.is_empty()
            && self.datasets.is_empty()
    }
}

/// Service entry (such as an `MCP` server) represented in `CycloneDX` 1.6 `services[]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SbomService {
    pub bom_ref: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticated: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_references: Vec<SbomExternalReference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<SbomProperty>,
}

impl SbomService {
    /// Constructs an [`SbomService`] with optional metadata left empty.
    #[must_use]
    pub const fn new(bom_ref: String, name: String) -> Self {
        Self {
            bom_ref,
            name,
            group: None,
            version: None,
            description: None,
            endpoints: Vec::new(),
            authenticated: None,
            external_references: Vec::new(),
            properties: Vec::new(),
        }
    }
}

/// Verified external scanner/plugin binary emitted in `CycloneDX` 1.6 `metadata.tools.components[]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SbomToolComponent {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<SbomHash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omnibor_gitoid: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_references: Vec<SbomExternalReference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<SbomProperty>,
}

impl SbomToolComponent {
    /// Constructs an [`SbomToolComponent`] with optional digests and metadata left empty.
    #[must_use]
    pub const fn new(name: String) -> Self {
        Self {
            name,
            version: None,
            description: None,
            hashes: Vec::new(),
            omnibor_gitoid: None,
            external_references: Vec::new(),
            properties: Vec::new(),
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

/// Dependency lifecycle scope reported by lockfile metadata (never used to suppress findings).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DependencyScope {
    Prod,
    Dev,
    Test,
    Optional,
}

impl DependencyScope {
    /// Returns the canonical lowercase scope label (`"prod"`, `"dev"`, `"test"`, `"optional"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prod => "prod",
            Self::Dev => "dev",
            Self::Test => "test",
            Self::Optional => "optional",
        }
    }

    const fn precedence(self) -> u8 {
        match self {
            Self::Prod => 4,
            Self::Optional => 3,
            Self::Dev => 2,
            Self::Test => 1,
        }
    }

    /// Merges two optional scopes using `Prod > Optional > Dev > Test > None` precedence so a
    /// production usage is never downgraded by a dev or test reference.
    ///
    /// # Examples
    ///
    /// ```
    /// use uirapia_core::DependencyScope;
    ///
    /// assert_eq!(
    ///     DependencyScope::merge_opt(Some(DependencyScope::Dev), Some(DependencyScope::Prod)),
    ///     Some(DependencyScope::Prod)
    /// );
    /// assert_eq!(
    ///     DependencyScope::merge_opt(Some(DependencyScope::Test), Some(DependencyScope::Optional)),
    ///     Some(DependencyScope::Optional)
    /// );
    /// assert_eq!(DependencyScope::merge_opt(None, None), None);
    /// ```
    #[must_use]
    pub const fn merge_opt(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        match (a, b) {
            (Some(x), Some(y)) => {
                if x.precedence() >= y.precedence() {
                    Some(x)
                } else {
                    Some(y)
                }
            }
            (Some(x), None) => Some(x),
            (None, Some(y)) => Some(y),
            (None, None) => None,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_scope: Option<DependencyScope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hashes: Vec<SbomHash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omnibor_gitoid: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<SbomProperty>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_references: Vec<SbomExternalReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_card: Option<SbomModelCard>,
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
            dependency_scope: None,
            hashes: Vec::new(),
            omnibor_gitoid: None,
            properties: Vec::new(),
            external_references: Vec::new(),
            model_card: None,
        }
    }
}

/// Provenance of dependency reachability evaluation for an [`SbomVulnerability`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ReachabilityProvenance {
    DirectImport,
    TransitiveImport,
    NotImported,
    Unknown,
}

/// Vulnerable third-party component enriched with reachability, `EPSS`, `CISA` `KEV`, and fingerprint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SbomVulnerability {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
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
    /// (`aliases`, `cwe`, `reachability_provenance`, `epss_percentile`, `legacy_fingerprint`)
    /// initialized empty or to `None`.
    // Preserved for SemVer compatibility with published v0.4.0 public API (#452 / #272).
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
            aliases: Vec::new(),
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

/// Combined workspace software inventory, AI services, dependency edges, and vulnerability snapshot.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SbomReport {
    pub components: Vec<SbomComponent>,
    pub vulnerabilities: Vec<SbomVulnerability>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<SbomDependencyEdge>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<SbomService>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub root_external_references: Vec<SbomExternalReference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_components: Vec<SbomToolComponent>,
}

impl SbomReport {
    /// Constructs an [`SbomReport`] from components and vulnerabilities with optional metadata empty.
    #[must_use]
    pub const fn new(
        components: Vec<SbomComponent>,
        vulnerabilities: Vec<SbomVulnerability>,
    ) -> Self {
        Self {
            components,
            vulnerabilities,
            dependencies: Vec::new(),
            services: Vec::new(),
            root_external_references: Vec::new(),
            tool_components: Vec::new(),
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
                comp.properties.push(SbomProperty::new(
                    "uirapia:ai_category".to_string(),
                    "llm-sdk".to_string(),
                ));
                let mut ext_ref = SbomExternalReference::new(
                    "build-meta".to_string(),
                    format!("gitoid:blob:sha256:{}", "b".repeat(64)),
                );
                ext_ref.comment = Some("Source lockfile: Cargo.lock".to_string());
                ext_ref
                    .hashes
                    .push(SbomHash::new("SHA-256".to_string(), "a".repeat(64)));
                comp.external_references.push(ext_ref.clone());
                let mut card = SbomModelCard::default();
                assert!(card.is_empty());
                card.architecture_family = Some("llama".to_string());
                card.model_architecture = Some("LlamaForCausalLM".to_string());
                card.tasks.push("text-generation".to_string());
                assert!(!card.is_empty());
                comp.model_card = Some(card);
                report.root_external_references.push(ext_ref);
            }
            let mut svc = SbomService::new(
                "urn:uirapia:mcp-service:mcp:demo:01020304".to_string(),
                "demo".to_string(),
            );
            svc.endpoints.push("https://example.org/mcp".to_string());
            svc.authenticated = Some(true);
            report.services.push(svc);
            let mut tool = SbomToolComponent::new("aws-cspm".to_string());
            tool.omnibor_gitoid = Some(format!("gitoid:blob:sha256:{}", "c".repeat(64)));
            report.tool_components.push(tool);
            assert_eq!(SbomComponentType::File.as_cdx_str(), "file");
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

    #[test]
    fn model_card_is_empty_checks_every_field() {
        assert!(SbomModelCard::default().is_empty());

        let c1 = SbomModelCard {
            architecture_family: Some("llama".to_string()),
            ..Default::default()
        };
        assert!(!c1.is_empty());

        let c2 = SbomModelCard {
            model_architecture: Some("LlamaForCausalLM".to_string()),
            ..Default::default()
        };
        assert!(!c2.is_empty());

        let c3 = SbomModelCard {
            learning_type: Some("supervised".to_string()),
            ..Default::default()
        };
        assert!(!c3.is_empty());

        let mut c4 = SbomModelCard::default();
        c4.tasks.push("text-generation".to_string());
        assert!(!c4.is_empty());

        let mut c5 = SbomModelCard::default();
        c5.inputs.push("text".to_string());
        assert!(!c5.is_empty());

        let mut c6 = SbomModelCard::default();
        c6.outputs.push("text".to_string());
        assert!(!c6.is_empty());

        let mut c7 = SbomModelCard::default();
        c7.datasets.push("corpus-a".to_string());
        assert!(!c7.is_empty());
    }

    #[test]
    fn sbom_vulnerability_aliases_roundtrip_and_omit_when_empty() {
        let mut vuln = SbomVulnerability::new(
            "CVE-2026-1000".to_string(),
            "pkg:cargo/demo@1.0.0".to_string(),
            "demo".to_string(),
            "1.0.0".to_string(),
            "1.0.1".to_string(),
            "cargo".to_string(),
            "Cargo.lock".to_string(),
            Severity::High,
            "summary".to_string(),
            false,
            0.1,
            false,
            "a".repeat(64),
        );
        let empty_json = serde_json::to_value(&vuln);
        assert!(empty_json.is_ok());
        if let Ok(val) = empty_json {
            assert!(val.get("aliases").is_none());
            let legacy: Result<SbomVulnerability, _> = serde_json::from_value(val);
            assert!(legacy.is_ok_and(|v| v.aliases.is_empty()));
        }

        vuln.aliases = vec!["GHSA-demo-1234".to_string()];
        let populated = serde_json::to_string(&vuln);
        assert!(populated.is_ok());
        if let Ok(json) = populated {
            assert!(json.contains("\"aliases\":[\"GHSA-demo-1234\"]"));
            let roundtrip: Result<SbomVulnerability, _> = serde_json::from_str(&json);
            assert_eq!(roundtrip.ok(), Some(vuln));
        }
    }

    #[test]
    fn dependency_scope_precedence_and_serde() {
        use DependencyScope::{Dev, Optional, Prod, Test};

        assert_eq!(Prod.as_str(), "prod");
        assert_eq!(Optional.as_str(), "optional");
        assert_eq!(Dev.as_str(), "dev");
        assert_eq!(Test.as_str(), "test");

        let order = [Test, Dev, Optional, Prod];
        for (i, &a) in order.iter().enumerate() {
            assert_eq!(DependencyScope::merge_opt(Some(a), None), Some(a));
            assert_eq!(DependencyScope::merge_opt(None, Some(a)), Some(a));
            for (j, &b) in order.iter().enumerate() {
                let want = if i >= j { a } else { b };
                assert_eq!(DependencyScope::merge_opt(Some(a), Some(b)), Some(want));
            }
        }
        assert_eq!(DependencyScope::merge_opt(None, None), None);

        let mut comp = SbomComponent::new(
            "demo".to_string(),
            "1.0.0".to_string(),
            "npm".to_string(),
            "pkg:npm/demo@1.0.0".to_string(),
            vec!["package-lock.json".to_string()],
        );
        let empty = serde_json::to_value(&comp);
        assert!(empty.is_ok_and(|v| v.get("dependency_scope").is_none()));
        comp.dependency_scope = Some(Dev);
        let json = serde_json::to_string(&comp).unwrap_or_default();
        assert!(json.contains("\"dependency_scope\":\"dev\""));
        let parsed: Result<SbomComponent, _> = serde_json::from_str(&json);
        assert_eq!(parsed.ok().and_then(|c| c.dependency_scope), Some(Dev));
    }
}
