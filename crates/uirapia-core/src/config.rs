// SPDX-License-Identifier: Apache-2.0

//! `uirapia.toml` configuration schema, TOML parser, and fail-closed validator.

use std::fmt;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::fs_safe::read_bounded_regular_file;
use crate::model::Severity;

/// Controls how `.git` commit history secret scanning behaves when `.git` metadata is absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GitHistoryMode {
    #[default]
    Never,
    Auto,
    Always,
}

impl GitHistoryMode {
    /// Parses `"never" | "auto" | "always"` (plus boolean aliases `"true"`/`"false"`/`"on"`/`"off"`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "never" | "false" | "off" => Some(Self::Never),
            "auto" => Some(Self::Auto),
            "always" | "true" | "on" => Some(Self::Always),
            _ => None,
        }
    }

    /// Returns `true` when commit history scanning is requested (`Auto` or `Always`).
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Never)
    }
}

impl<'de> Deserialize<'de> for GitHistoryMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct GitHistoryModeVisitor;

        impl serde::de::Visitor<'_> for GitHistoryModeVisitor {
            type Value = GitHistoryMode;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("`never`, `auto`, `always`, or a boolean")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(if v {
                    GitHistoryMode::Always
                } else {
                    GitHistoryMode::Never
                })
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                GitHistoryMode::parse(v).ok_or_else(|| {
                    E::invalid_value(serde::de::Unexpected::Str(v), &"never|auto|always")
                })
            }
        }

        deserializer.deserialize_any(GitHistoryModeVisitor)
    }
}

/// Parsed `uirapia.toml` workspace configuration.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UirapiaConfig {
    #[serde(default)]
    pub scan: ScanSectionConfig,
    #[serde(default)]
    pub rules: RulesSectionConfig,
    #[serde(default)]
    pub advisories: AdvisoriesSectionConfig,
    #[serde(default)]
    pub context: ContextSectionConfig,
    #[serde(default)]
    pub chains: ChainsSectionConfig,
}

const fn default_chains_enabled() -> bool {
    true
}

/// Deterministic multi-domain attack-chain correlation settings (`[chains]` section in
/// `uirapia.toml`, `ADR 0018`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainsSectionConfig {
    #[serde(default = "default_chains_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub max_chains: Option<usize>,
}

impl Default for ChainsSectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_chains: None,
        }
    }
}

/// Organizational mission & well-being impact tier used by the `SSVC v2.1` decision table.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum MissionImpact {
    Low,
    #[default]
    Medium,
    High,
}

impl MissionImpact {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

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

impl fmt::Display for MissionImpact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Asset posture configuration (`[context]` section in `uirapia.toml`) feeding deterministic
/// `SSVC v2.1` and `CISA BOD 26-04` triage evaluation (`ADR 0015`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextSectionConfig {
    #[serde(default)]
    pub internet_exposed: bool,
    #[serde(default)]
    pub mission_impact: MissionImpact,
}

/// Workspace `[scan]` configuration section inside `uirapia.toml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanSectionConfig {
    pub fail_on: Option<Severity>,
    pub max_file_bytes: Option<u64>,
    pub max_line_bytes: Option<u64>,
    pub max_history_commits: Option<usize>,
    #[serde(default)]
    pub git_history: Option<GitHistoryMode>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

/// Custom declarative rule directory configuration (`[rules]` section in `uirapia.toml`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesSectionConfig {
    #[serde(default)]
    pub dirs: Vec<String>,
}

/// Offline `OSV` advisory freshness gate and outbound sync privacy policy configuration
/// (`[advisories]` section in `uirapia.toml`, `ADR 0019`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoriesSectionConfig {
    #[serde(default)]
    pub require_fresh: bool,
    pub max_age_hours: Option<u64>,
    #[serde(default)]
    pub exclude_packages: Vec<String>,
    #[serde(default)]
    pub public_registries: Vec<String>,
    #[serde(default)]
    pub only_verified_public: bool,
    #[serde(default)]
    pub respect_goprivate: bool,
}

/// Parses `raw` as a `uirapia.toml` [`UirapiaConfig`] document (for fuzz targets and external
/// callers without direct `toml` dependency coupling), rejecting unknown fields and invalid values.
pub fn parse_uirapia_config_toml(raw: &str) -> Result<UirapiaConfig, CoreError> {
    let cfg: UirapiaConfig = toml::from_str(raw)
        .map_err(|err| CoreError::InvalidInput(format!("invalid TOML: {err}")))?;
    cfg.validate()?;
    Ok(cfg)
}

impl UirapiaConfig {
    /// Validates semantic invariants on a parsed [`UirapiaConfig`] (for example,
    /// `scan.max_file_bytes > 0` and `scan.max_line_bytes > 0`).
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.scan.max_file_bytes == Some(0) {
            return Err(CoreError::InvalidInput(
                "invalid `scan.max_file_bytes`: must be greater than 0".to_string(),
            ));
        }
        if self.scan.max_line_bytes == Some(0) {
            return Err(CoreError::InvalidInput(
                "invalid `scan.max_line_bytes`: must be greater than 0".to_string(),
            ));
        }
        if let Some(max_chains) = self.chains.max_chains
            && (max_chains == 0 || max_chains > crate::chains::MAX_ATTACK_CHAINS_CAP)
        {
            return Err(CoreError::InvalidInput(format!(
                "invalid `chains.max_chains`: must be between 1 and {} (got {max_chains})",
                crate::chains::MAX_ATTACK_CHAINS_CAP
            )));
        }
        let _ = crate::privacy::OsvPrivacyPolicy::from_advisories_config(&self.advisories)?;
        Ok(())
    }

    /// Loads `<workspace_root>/uirapia.toml` if present; returns `Ok(default)` when absent, or
    /// `Err` if the TOML file is symlinked, non-regular, oversized, malformed, contains unknown
    /// keys, or violates [`UirapiaConfig::validate`].
    pub fn load_from_root(workspace_root: &Path) -> Result<Self, CoreError> {
        const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
        let cfg_path = workspace_root.join("uirapia.toml");
        if let Err(err) = fs::symlink_metadata(&cfg_path)
            && err.kind() == std::io::ErrorKind::NotFound
        {
            return Ok(Self::default());
        }
        let buf =
            read_bounded_regular_file(&cfg_path, MAX_CONFIG_BYTES, true).map_err(
                |err| match err {
                    CoreError::SymlinkRejected(_) => CoreError::SymlinkRejected(format!(
                        "refusing symlinked config file `{}`",
                        cfg_path.display()
                    )),
                    other => other,
                },
            )?;
        let raw = String::from_utf8(buf).map_err(|err| {
            CoreError::InvalidInput(format!("failed reading {}: {err}", cfg_path.display()))
        })?;
        let cfg: Self = toml::from_str(&raw).map_err(|err| {
            CoreError::InvalidInput(format!("invalid TOML in {}: {err}", cfg_path.display()))
        })?;
        cfg.validate()?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uirapia_config_deserializes_rules_section_and_defaults() {
        let with_rules: Result<UirapiaConfig, _> = toml::from_str(
            r#"
[scan]
fail_on = "medium"

[rules]
dirs = ["rules/custom", "policies/sast.yaml"]
"#,
        );
        assert!(with_rules.is_ok());
        if let Ok(cfg) = with_rules {
            assert_eq!(cfg.scan.fail_on, Some(Severity::Medium));
            assert_eq!(cfg.rules.dirs, vec!["rules/custom", "policies/sast.yaml"]);
        }

        let without_rules: Result<UirapiaConfig, _> =
            toml::from_str("[scan]\nfail_on = \"high\"\n");
        assert!(without_rules.is_ok());
        if let Ok(cfg) = without_rules {
            assert_eq!(cfg.rules.dirs, Vec::<String>::new());
            assert_eq!(cfg.scan.max_line_bytes, None);
        }

        let with_max_line = parse_uirapia_config_toml("[scan]\nmax_line_bytes = 65536\n");
        assert!(with_max_line.is_ok());
        if let Ok(cfg) = with_max_line {
            assert_eq!(cfg.scan.max_line_bytes, Some(65_536));
        }
    }

    #[test]
    fn uirapia_config_parses_advisories_and_git_history_modes() {
        let auto_toml: Result<UirapiaConfig, _> = toml::from_str(
            r#"
[scan]
fail_on = "medium"
git_history = "auto"

[advisories]
require_fresh = true
max_age_hours = 24
"#,
        );
        assert!(auto_toml.is_ok());
        if let Ok(cfg) = auto_toml {
            assert_eq!(cfg.scan.git_history, Some(GitHistoryMode::Auto));
            assert!(cfg.advisories.require_fresh);
            assert_eq!(cfg.advisories.max_age_hours, Some(24));
        }

        let bool_toml: Result<UirapiaConfig, _> = toml::from_str("[scan]\ngit_history = true\n");
        assert!(bool_toml.is_ok());
        if let Ok(cfg) = bool_toml {
            assert_eq!(cfg.scan.git_history, Some(GitHistoryMode::Always));
        }

        let false_toml: Result<UirapiaConfig, _> = toml::from_str("[scan]\ngit_history = false\n");
        assert!(false_toml.is_ok());
        if let Ok(cfg) = false_toml {
            assert_eq!(cfg.scan.git_history, Some(GitHistoryMode::Never));
        }

        let bad_toml: Result<UirapiaConfig, _> =
            toml::from_str("[scan]\ngit_history = \"bogus\"\n");
        assert!(bad_toml.is_err());

        assert_eq!(GitHistoryMode::parse("auto"), Some(GitHistoryMode::Auto));
        assert_eq!(
            GitHistoryMode::parse("always"),
            Some(GitHistoryMode::Always)
        );
        assert_eq!(GitHistoryMode::parse("never"), Some(GitHistoryMode::Never));
        assert_eq!(GitHistoryMode::parse("invalid"), None);
        assert!(GitHistoryMode::Auto.is_enabled());
        assert!(GitHistoryMode::Always.is_enabled());
        assert!(!GitHistoryMode::Never.is_enabled());
    }

    #[test]
    fn uirapia_config_rejects_unknown_fields_and_zero_max_file_bytes() {
        for bad_toml in [
            "unknown_top = 1\n",
            "[unknown]\nkey = true\n",
            "[scan]\nmax_commits = 10\n",
            "[scan]\nfail-on = \"high\"\n",
            "[scan]\nexcludes = [\"dist\"]\n",
            "[rules]\ndir = [\"rules\"]\n",
            "[advisories]\nrequire_fresh_advisories = true\n",
            "[scan]\nmax_file_bytes = 0\n",
            "[scan]\nmax_line_bytes = 0\n",
        ] {
            assert!(
                parse_uirapia_config_toml(bad_toml).is_err(),
                "expected config rejection for:\n{bad_toml}"
            );
        }

        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        assert!(
            fs::write(
                tmp.path().join("uirapia.toml"),
                "[scan]\nmax_file_bytes = 0\n"
            )
            .is_ok()
        );
        let zero_res = UirapiaConfig::load_from_root(tmp.path());
        assert!(matches!(zero_res, Err(CoreError::InvalidInput(_))));

        assert!(
            fs::write(
                tmp.path().join("uirapia.toml"),
                "[scan]\nmax_line_bytes = 0\n"
            )
            .is_ok()
        );
        let zero_line_res = UirapiaConfig::load_from_root(tmp.path());
        assert!(matches!(zero_line_res, Err(CoreError::InvalidInput(_))));

        assert!(
            fs::write(
                tmp.path().join("uirapia.toml"),
                "[scan]\nmax_commits = 100\n"
            )
            .is_ok()
        );
        let unknown_res = UirapiaConfig::load_from_root(tmp.path());
        assert!(matches!(unknown_res, Err(CoreError::InvalidInput(_))));
    }

    #[test]
    fn context_section_parses_defaults_enums_and_rejects_invalid_keys() {
        let omitted = parse_uirapia_config_toml("[scan]\nfail_on = \"high\"\n");
        assert!(omitted.is_ok());
        if let Ok(cfg) = omitted {
            assert!(!cfg.context.internet_exposed);
            assert_eq!(cfg.context.mission_impact, MissionImpact::Medium);
        }

        let explicit = parse_uirapia_config_toml(
            "[context]\ninternet_exposed = true\nmission_impact = \"high\"\n",
        );
        assert!(explicit.is_ok());
        if let Ok(cfg) = explicit {
            assert!(cfg.context.internet_exposed);
            assert_eq!(cfg.context.mission_impact, MissionImpact::High);
        }

        assert_eq!(MissionImpact::parse(" LOW "), Some(MissionImpact::Low));
        assert_eq!(MissionImpact::parse("Medium"), Some(MissionImpact::Medium));
        assert_eq!(MissionImpact::parse("HIGH"), Some(MissionImpact::High));
        assert_eq!(MissionImpact::parse("critical"), None);
        assert_eq!(MissionImpact::Low.to_string(), "low");
        assert_eq!(MissionImpact::Medium.to_string(), "medium");
        assert_eq!(MissionImpact::High.to_string(), "high");

        for bad in [
            "[context]\nmission_impact = \"critical\"\n",
            "[context]\ninternet_exposed = \"yes\"\n",
            "[context]\nextra = true\n",
        ] {
            assert!(
                parse_uirapia_config_toml(bad).is_err(),
                "expected rejection for:\n{bad}"
            );
        }
    }

    #[test]
    fn chains_section_parses_defaults_and_validates_bounds() {
        let omitted = parse_uirapia_config_toml("[scan]\nfail_on = \"high\"\n");
        assert!(omitted.is_ok());
        if let Ok(cfg) = omitted {
            assert!(cfg.chains.enabled);
            assert_eq!(cfg.chains.max_chains, None);
        }

        let explicit = parse_uirapia_config_toml("[chains]\nenabled = false\nmax_chains = 12\n");
        assert!(explicit.is_ok());
        if let Ok(cfg) = explicit {
            assert!(!cfg.chains.enabled);
            assert_eq!(cfg.chains.max_chains, Some(12));
        }

        let at_cap = parse_uirapia_config_toml(&format!(
            "[chains]\nmax_chains = {}\n",
            crate::chains::MAX_ATTACK_CHAINS_CAP
        ));
        assert!(at_cap.is_ok());
        if let Ok(cfg) = at_cap {
            assert!(cfg.chains.enabled);
            assert_eq!(
                cfg.chains.max_chains,
                Some(crate::chains::MAX_ATTACK_CHAINS_CAP)
            );
        }

        for bad in [
            "[chains]\nmax_chains = 0\n".to_string(),
            format!(
                "[chains]\nmax_chains = {}\n",
                crate::chains::MAX_ATTACK_CHAINS_CAP + 1
            ),
            "[chains]\nunknown = true\n".to_string(),
        ] {
            assert!(
                parse_uirapia_config_toml(&bad).is_err(),
                "expected rejection for:\n{bad}"
            );
        }
    }

    #[test]
    fn advisories_privacy_fields_parse_and_validate_fail_closed() {
        let valid = parse_uirapia_config_toml(
            r#"
[advisories]
require_fresh = false
max_age_hours = 168
exclude_packages = ["npm:@acme/*", "maven:com.acme.*:*", "go:github.com/acme/*"]
public_registries = ["https://artifactory.corp.example/api/npm/npm-virtual"]
only_verified_public = true
respect_goprivate = true
"#,
        );
        assert!(valid.is_ok(), "expected valid config, got {valid:?}");
        if let Ok(cfg) = valid {
            assert_eq!(cfg.advisories.exclude_packages.len(), 3);
            assert_eq!(cfg.advisories.public_registries.len(), 1);
            assert!(cfg.advisories.only_verified_public);
            assert!(cfg.advisories.respect_goprivate);
        }

        for bad in [
            "[advisories]\nexclude_packages = [\"nmp:@acme/*\"]\n",
            "[advisories]\nexclude_packages = [\"missing-colon\"]\n",
            "[advisories]\npublic_registries = [\"http://artifactory.corp/npm\"]\n",
            "[advisories]\npublic_registries = [\"https://user@artifactory.corp/npm\"]\n",
            "[advisories]\npublic_registries = [\"https://artifactory.corp/npm?x=1\"]\n",
            "[advisories]\nprivacy = {}\n",
        ] {
            assert!(
                parse_uirapia_config_toml(bad).is_err(),
                "expected rejection for:\n{bad}"
            );
        }
    }
}
