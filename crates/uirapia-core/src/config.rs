// SPDX-License-Identifier: Apache-2.0

//! `uirapia.toml` configuration schema, TOML parser, and fail-closed validator.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::fs_safe::read_bounded_regular_file;
use crate::model::{EngineKind, Finding, RuleMetadata, Severity};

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

/// Maximum combined rule ID entries accepted across `[rules].disable`, `severity_override`, and
/// `[[rules.overrides]]`.
pub const MAX_RULE_POLICY_ENTRIES: usize = 512;

/// Maximum `[[rules.overrides]]` blocks accepted in `uirapia.toml`.
pub const MAX_RULE_OVERRIDES: usize = 128;

/// Maximum `paths` patterns accepted inside a single `[[rules.overrides]]` block.
pub const MAX_OVERRIDE_PATHS: usize = 64;

const MAX_RULE_ID_BYTES: usize = 128;
const MAX_OVERRIDE_PATH_BYTES: usize = 256;
const MAX_OVERRIDE_PATH_WILDCARDS: usize = 8;

/// Path-scoped rule policy override entry (`[[rules.overrides]]` in `uirapia.toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulePathOverrideConfig {
    pub paths: Vec<String>,
    #[serde(default)]
    pub disable: Vec<String>,
    #[serde(default)]
    pub severity_override: BTreeMap<String, Severity>,
}

/// Custom declarative rule directory and rule-policy override configuration (`[rules]` section in
/// `uirapia.toml`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesSectionConfig {
    #[serde(default)]
    pub dirs: Vec<String>,
    #[serde(default)]
    pub allow_disable_critical_secrets: bool,
    #[serde(default)]
    pub disable: Vec<String>,
    #[serde(default)]
    pub severity_override: BTreeMap<String, Severity>,
    #[serde(default)]
    pub overrides: Vec<RulePathOverrideConfig>,
}

/// Summary counts of findings modified or suppressed by `[rules]` policy overrides.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RulePolicyAudit {
    pub disabled_count: usize,
    pub severity_overridden_count: usize,
}

fn validate_policy_rule_id(raw: &str, field: &str) -> Result<(), CoreError> {
    if raw.is_empty() || raw.len() > MAX_RULE_ID_BYTES {
        return Err(CoreError::InvalidInput(format!(
            "invalid `{field}` rule ID: must be 1..={MAX_RULE_ID_BYTES} bytes"
        )));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CoreError::InvalidInput(format!(
            "invalid `{field}` rule ID `{raw}`: allowed ASCII chars are [A-Za-z0-9._-]"
        )));
    }
    Ok(())
}

fn normalize_policy_path(raw: &str) -> String {
    let slash = raw.trim().replace('\\', "/");
    let mut s = slash.as_str();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s.trim_end_matches('/').to_string()
}

fn validate_override_path_pattern(raw: &str) -> Result<(), CoreError> {
    if raw.len() > MAX_OVERRIDE_PATH_BYTES {
        return Err(CoreError::InvalidInput(format!(
            "invalid `rules.overrides.paths` entry: exceeds {MAX_OVERRIDE_PATH_BYTES} bytes"
        )));
    }
    if raw.chars().any(char::is_control) {
        return Err(CoreError::InvalidInput(
            "invalid `rules.overrides.paths` entry: control characters are disallowed".to_string(),
        ));
    }
    let norm = normalize_policy_path(raw);
    if norm.is_empty() {
        return Err(CoreError::InvalidInput(
            "invalid `rules.overrides.paths` entry: pattern cannot be empty".to_string(),
        ));
    }
    if norm.split('/').any(|seg| seg == "..") {
        return Err(CoreError::InvalidInput(format!(
            "invalid `rules.overrides.paths` entry `{raw}`: parent traversal `..` is disallowed"
        )));
    }
    let wildcards = norm.chars().filter(|ch| matches!(ch, '*' | '?')).count();
    if wildcards > MAX_OVERRIDE_PATH_WILDCARDS {
        return Err(CoreError::InvalidInput(format!(
            "invalid `rules.overrides.paths` entry `{raw}`: exceeds {MAX_OVERRIDE_PATH_WILDCARDS} wildcards"
        )));
    }
    Ok(())
}

impl RulesSectionConfig {
    /// Returns `true` when any rule disable, severity override, or path override is configured.
    #[must_use]
    pub fn has_policy_rules(&self) -> bool {
        !self.disable.is_empty() || !self.severity_override.is_empty() || !self.overrides.is_empty()
    }

    /// Validates structural bounds and syntax on `[rules]` policy fields.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.overrides.len() > MAX_RULE_OVERRIDES {
            return Err(CoreError::InvalidInput(format!(
                "invalid `rules.overrides`: exceeds {MAX_RULE_OVERRIDES} override blocks"
            )));
        }
        let mut total_entries = self
            .disable
            .len()
            .saturating_add(self.severity_override.len());
        for id in &self.disable {
            validate_policy_rule_id(id, "rules.disable")?;
        }
        for id in self.severity_override.keys() {
            validate_policy_rule_id(id, "rules.severity_override")?;
        }
        for ov in &self.overrides {
            if ov.paths.is_empty() || ov.paths.len() > MAX_OVERRIDE_PATHS {
                return Err(CoreError::InvalidInput(format!(
                    "invalid `rules.overrides.paths`: expected 1..={MAX_OVERRIDE_PATHS} paths"
                )));
            }
            if ov.disable.is_empty() && ov.severity_override.is_empty() {
                return Err(CoreError::InvalidInput(
                    "invalid `rules.overrides` block: must specify `disable` and/or `severity_override`"
                        .to_string(),
                ));
            }
            for pat in &ov.paths {
                validate_override_path_pattern(pat)?;
            }
            total_entries = total_entries
                .saturating_add(ov.disable.len())
                .saturating_add(ov.severity_override.len());
            for id in &ov.disable {
                validate_policy_rule_id(id, "rules.overrides.disable")?;
            }
            for id in ov.severity_override.keys() {
                validate_policy_rule_id(id, "rules.overrides.severity_override")?;
            }
        }
        if total_entries > MAX_RULE_POLICY_ENTRIES {
            return Err(CoreError::InvalidInput(format!(
                "invalid `[rules]` policy: exceeds {MAX_RULE_POLICY_ENTRIES} total rule entries"
            )));
        }
        Ok(())
    }
}

fn check_rule_id_in_catalog(
    rule_id: &str,
    field: &str,
    active_ids: &HashSet<&str>,
    candidates: &[&str],
) -> Result<(), CoreError> {
    if active_ids.contains(rule_id) {
        return Ok(());
    }
    let hint = crate::sanitize::suggest_closest_by(rule_id, candidates, 1, |in_len, _| {
        if in_len >= 7 { 3 } else { 2 }
    })
    .map_or_else(String::new, |s| format!(" (did you mean `{s}`?)"));
    Err(CoreError::InvalidInput(format!(
        "unknown rule ID `{rule_id}` in `{field}`{hint}"
    )))
}

fn check_disable_allowed(
    rule_id: &str,
    field: &str,
    allow_critical_secrets: bool,
    critical_secret_ids: &HashSet<&str>,
) -> Result<(), CoreError> {
    if !allow_critical_secrets && critical_secret_ids.contains(rule_id) {
        return Err(CoreError::InvalidInput(format!(
            "refusing to disable critical secret rule `{rule_id}` in `{field}` without `rules.allow_disable_critical_secrets = true`"
        )));
    }
    Ok(())
}

/// Validates every rule ID referenced in `[rules]` against the active built-in + custom catalog
/// and enforces the opt-in guard for disabling `Critical` secret rules.
pub fn validate_rule_policy_against_catalog(
    rules_cfg: &RulesSectionConfig,
    active_rules: &[RuleMetadata],
) -> Result<(), CoreError> {
    if !rules_cfg.has_policy_rules() {
        return Ok(());
    }
    let active_ids: HashSet<&str> = active_rules.iter().map(|r| r.id.as_str()).collect();
    let candidates: Vec<&str> = active_rules.iter().map(|r| r.id.as_str()).collect();
    let critical_secret_ids: HashSet<&str> = active_rules
        .iter()
        .filter(|r| r.engine == EngineKind::Secrets && r.severity == Severity::Critical)
        .map(|r| r.id.as_str())
        .collect();

    for id in &rules_cfg.disable {
        check_rule_id_in_catalog(id, "rules.disable", &active_ids, &candidates)?;
        check_disable_allowed(
            id,
            "rules.disable",
            rules_cfg.allow_disable_critical_secrets,
            &critical_secret_ids,
        )?;
    }
    for id in rules_cfg.severity_override.keys() {
        check_rule_id_in_catalog(id, "rules.severity_override", &active_ids, &candidates)?;
    }
    for ov in &rules_cfg.overrides {
        for id in &ov.disable {
            check_rule_id_in_catalog(id, "rules.overrides.disable", &active_ids, &candidates)?;
            check_disable_allowed(
                id,
                "rules.overrides.disable",
                rules_cfg.allow_disable_critical_secrets,
                &critical_secret_ids,
            )?;
        }
        for id in ov.severity_override.keys() {
            check_rule_id_in_catalog(
                id,
                "rules.overrides.severity_override",
                &active_ids,
                &candidates,
            )?;
        }
    }
    Ok(())
}

/// Returns `true` when `rel_path` matches a normalized `[rules.overrides].paths` pattern.
///
/// Patterns containing `*` or `?` match segment-by-segment (`**` matches zero or more path
/// segments); literal patterns match exact paths or directory prefixes on `/` boundaries.
#[must_use]
pub fn rule_override_path_matches(rel_path: &Path, raw_pattern: &str) -> bool {
    let norm_path = normalize_policy_path(&rel_path.to_string_lossy());
    let norm_pat = normalize_policy_path(raw_pattern);
    if norm_pat.is_empty() {
        return false;
    }
    if !norm_pat.contains(['*', '?']) {
        return norm_path == norm_pat
            || norm_path
                .strip_prefix(&norm_pat)
                .is_some_and(|rest| rest.starts_with('/'));
    }
    let path_segs: Vec<&str> = norm_path.split('/').filter(|s| !s.is_empty()).collect();
    let glob_segs: Vec<&str> = norm_pat.split('/').filter(|s| !s.is_empty()).collect();
    let mut dp = vec![false; path_segs.len() + 1];
    if let Some(first) = dp.first_mut() {
        *first = true;
    }
    for pat_seg in glob_segs {
        let mut next = vec![false; path_segs.len() + 1];
        if pat_seg == "**" {
            if let Some(slot) = next.first_mut() {
                *slot = dp.first().copied().unwrap_or(false);
            }
            for j in 0..path_segs.len() {
                let matched = dp.get(j + 1).copied().unwrap_or(false)
                    || next.get(j).copied().unwrap_or(false);
                if let Some(slot) = next.get_mut(j + 1) {
                    *slot = matched;
                }
            }
        } else {
            for (j, path_seg) in path_segs.iter().enumerate() {
                let matched = dp.get(j).copied().unwrap_or(false)
                    && crate::privacy::match_package_glob(pat_seg, path_seg);
                if let Some(slot) = next.get_mut(j + 1) {
                    *slot = matched;
                }
            }
        }
        dp = next;
    }
    dp.last().copied().unwrap_or(false)
}

/// Applies `[rules]` `disable`, `severity_override`, and path-scoped `[[rules.overrides]]`
/// policies to collected findings, returning the kept findings and audit counts.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{
///     Confidence, EngineKind, Finding, RulesSectionConfig, Severity, SourcePosition,
///     apply_rule_policy,
/// };
///
/// let f = Finding::new(
///     "UIRAPIA-PY-001".to_string(),
///     EngineKind::Sast,
///     Severity::High,
///     Confidence::High,
///     "shell=True".to_string(),
///     PathBuf::from("app.py"),
///     SourcePosition::one(),
///     "1".repeat(64),
/// );
/// let mut cfg = RulesSectionConfig::default();
/// cfg.severity_override.insert("UIRAPIA-PY-001".to_string(), Severity::Low);
/// let (out, audit) = apply_rule_policy(vec![f], &cfg);
/// assert_eq!(out.first().map(|x| x.severity), Some(Severity::Low));
/// assert_eq!(audit.severity_overridden_count, 1);
/// assert_eq!(audit.disabled_count, 0);
/// ```
#[must_use]
pub fn apply_rule_policy(
    findings: Vec<Finding>,
    rules_cfg: &RulesSectionConfig,
) -> (Vec<Finding>, RulePolicyAudit) {
    if !rules_cfg.has_policy_rules() {
        return (findings, RulePolicyAudit::default());
    }
    let mut audit = RulePolicyAudit::default();
    let mut kept = Vec::with_capacity(findings.len());
    for mut finding in findings {
        let mut disabled = rules_cfg.disable.iter().any(|id| id == &finding.rule_id);
        let mut target_sev = rules_cfg.severity_override.get(&finding.rule_id).copied();
        for ov in &rules_cfg.overrides {
            if !ov
                .paths
                .iter()
                .any(|pat| rule_override_path_matches(&finding.path, pat))
            {
                continue;
            }
            if ov.disable.iter().any(|id| id == &finding.rule_id) {
                disabled = true;
            }
            if let Some(&sev) = ov.severity_override.get(&finding.rule_id) {
                target_sev = Some(sev);
            }
        }
        if disabled {
            audit.disabled_count += 1;
            continue;
        }
        if let Some(new_sev) = target_sev
            && new_sev != finding.severity
        {
            finding.severity = new_sev;
            audit.severity_overridden_count += 1;
        }
        kept.push(finding);
    }
    (kept, audit)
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
        self.rules.validate()?;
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

    #[test]
    fn rules_policy_validation_glob_matching_and_application() {
        let valid = parse_uirapia_config_toml(
            r#"
[rules]
allow_disable_critical_secrets = false
disable = ["UIRAPIA-DOCKER-002"]
severity_override = { UIRAPIA-PY-001 = "medium" }

[[rules.overrides]]
paths = ["tests/**/*.py", "fixtures"]
disable = ["UIRAPIA-JS-001"]
severity_override = { UIRAPIA-PY-001 = "low" }
"#,
        );
        assert!(valid.is_ok(), "got {valid:?}");
        let Ok(cfg) = valid else {
            return;
        };
        assert!(cfg.rules.has_policy_rules());

        assert!(rule_override_path_matches(
            Path::new("tests/a.py"),
            "tests/**/*.py"
        ));
        assert!(rule_override_path_matches(
            Path::new("tests/sub/dir/a.py"),
            "./tests/**/*.py"
        ));
        assert!(!rule_override_path_matches(
            Path::new("tests/sub/a.py"),
            "tests/*.py"
        ));
        assert!(rule_override_path_matches(
            Path::new("fixtures/a.yml"),
            "fixtures/"
        ));
        assert!(!rule_override_path_matches(
            Path::new("fixtures_extra/a.yml"),
            "fixtures"
        ));
        assert!(rule_override_path_matches(Path::new("a\\b.py"), "a/b.py"));
        assert!(!rule_override_path_matches(Path::new("a.py"), "  "));

        for bad in [
            "[rules]\ndisable = [\"\"]\n".to_string(),
            "[rules]\ndisable = [\"bad rule\"]\n".to_string(),
            format!(
                "[rules]\ndisable = [\"{}\"]\n",
                "A".repeat(MAX_RULE_ID_BYTES + 1)
            ),
            "[rules]\nseverity_override = { \"bad/id\" = \"low\" }\n".to_string(),
            "[[rules.overrides]]\npaths = []\ndisable = [\"R\"]\n".to_string(),
            "[[rules.overrides]]\npaths = [\"tests\"]\n".to_string(),
            "[[rules.overrides]]\npaths = [\"../outside\"]\ndisable = [\"R\"]\n".to_string(),
            "[[rules.overrides]]\npaths = [\"  \"]\ndisable = [\"R\"]\n".to_string(),
            "[[rules.overrides]]\npaths = [\"a\\tb\"]\ndisable = [\"R\"]\n".to_string(),
            "[[rules.overrides]]\npaths = [\"*/*/*/*/*/*/*/*/*\"]\ndisable = [\"R\"]\n".to_string(),
            format!(
                "[[rules.overrides]]\npaths = [\"{}\"]\ndisable = [\"R\"]\n",
                "a".repeat(MAX_OVERRIDE_PATH_BYTES + 1)
            ),
            format!(
                "[rules]\ndisable = [{}]\n",
                (0..=MAX_RULE_POLICY_ENTRIES)
                    .map(|i| format!("\"R-{i}\""))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            "[[rules.overrides]]\npaths = [\"a\"]\ndisable = [\"R\"]\n"
                .repeat(MAX_RULE_OVERRIDES + 1),
        ] {
            assert!(
                parse_uirapia_config_toml(&bad).is_err(),
                "expected rejection for:\n{bad}"
            );
        }
    }

    #[test]
    fn rules_policy_catalog_validation_and_application() {
        let cfg = parse_uirapia_config_toml(
            r#"
[rules]
allow_disable_critical_secrets = false
disable = ["UIRAPIA-DOCKER-002"]
severity_override = { UIRAPIA-PY-001 = "medium" }

[[rules.overrides]]
paths = ["tests/**/*.py", "fixtures"]
disable = ["UIRAPIA-JS-001"]
severity_override = { UIRAPIA-PY-001 = "low" }
"#,
        )
        .ok()
        .unwrap_or_default();
        let mk_rule = |id: &str, engine: EngineKind, severity: Severity, cwe: u32| RuleMetadata {
            id: id.to_string(),
            engine,
            languages: vec!["*".to_string()],
            severity,
            confidence: crate::model::Confidence::High,
            cwe: crate::model::CweId::new(cwe),
            owasp: None,
            message: "m".to_string(),
            remediation: "r".to_string(),
            references: Vec::new(),
        };
        let catalog = vec![
            mk_rule("UIRAPIA-PY-001", EngineKind::Sast, Severity::High, 78),
            mk_rule("UIRAPIA-JS-001", EngineKind::Sast, Severity::High, 95),
            mk_rule("UIRAPIA-DOCKER-002", EngineKind::Iac, Severity::Medium, 250),
            mk_rule(
                "UIRAPIA-SEC-001",
                EngineKind::Secrets,
                Severity::Critical,
                798,
            ),
        ];
        assert!(validate_rule_policy_against_catalog(&cfg.rules, &catalog).is_ok());

        let typo_cfg = parse_uirapia_config_toml("[rules]\ndisable = [\"UIRAPIA-PY-01\"]\n")
            .ok()
            .unwrap_or_default();
        let typo_err = validate_rule_policy_against_catalog(&typo_cfg.rules, &catalog).err();
        assert!(matches!(
            typo_err,
            Some(CoreError::InvalidInput(m)) if m.contains("did you mean `UIRAPIA-PY-001`")
        ));

        let sec_cfg = parse_uirapia_config_toml("[rules]\ndisable = [\"UIRAPIA-SEC-001\"]\n")
            .ok()
            .unwrap_or_default();
        assert!(matches!(
            validate_rule_policy_against_catalog(&sec_cfg.rules, &catalog).err(),
            Some(CoreError::InvalidInput(m)) if m.contains("allow_disable_critical_secrets")
        ));

        let sec_ok = parse_uirapia_config_toml(
            "[rules]\nallow_disable_critical_secrets = true\ndisable = [\"UIRAPIA-SEC-001\"]\n",
        )
        .ok()
        .unwrap_or_default();
        assert!(validate_rule_policy_against_catalog(&sec_ok.rules, &catalog).is_ok());

        let mk_f = |rule_id: &str, path: &str, sev: Severity| {
            Finding::new(
                rule_id.to_string(),
                EngineKind::Sast,
                sev,
                crate::model::Confidence::High,
                "m".to_string(),
                std::path::PathBuf::from(path),
                crate::model::SourcePosition::one(),
                "a".repeat(64),
            )
        };
        let (kept, audit) = apply_rule_policy(
            vec![
                mk_f("UIRAPIA-DOCKER-002", "Dockerfile", Severity::Medium),
                mk_f("UIRAPIA-PY-001", "src/app.py", Severity::High),
                mk_f("UIRAPIA-PY-001", "tests/unit/t.py", Severity::High),
                mk_f("UIRAPIA-JS-001", "tests/unit/t.py", Severity::High),
                mk_f("UIRAPIA-PY-001", "src/same.py", Severity::Medium),
            ],
            &cfg.rules,
        );
        assert_eq!(audit.disabled_count, 2);
        assert_eq!(audit.severity_overridden_count, 2);
        assert_eq!(
            kept.iter().map(|f| f.severity).collect::<Vec<_>>(),
            vec![Severity::Medium, Severity::Low, Severity::Medium]
        );
    }

    #[test]
    fn rules_policy_exact_boundaries_and_non_critical_secrets() {
        assert!(!RulesSectionConfig::default().has_policy_rules());
        let ov_only = parse_uirapia_config_toml(
            "[[rules.overrides]]\npaths = [\"tests\"]\nseverity_override = { R = \"low\" }\n",
        );
        assert!(ov_only.is_ok_and(|c| c.rules.has_policy_rules()));

        let exact_id = format!(
            "[rules]\ndisable = [\"{}\"]\n",
            "A".repeat(MAX_RULE_ID_BYTES)
        );
        assert!(parse_uirapia_config_toml(&exact_id).is_ok());

        let exact_path = format!(
            "[[rules.overrides]]\npaths = [\"{}\"]\ndisable = [\"R\"]\n",
            "a".repeat(MAX_OVERRIDE_PATH_BYTES)
        );
        assert!(parse_uirapia_config_toml(&exact_path).is_ok());

        let exact_wildcards =
            "[[rules.overrides]]\npaths = [\"*/*/*/*/*/*/*/*\"]\ndisable = [\"R\"]\n";
        assert!(parse_uirapia_config_toml(exact_wildcards).is_ok());

        let exact_overrides =
            "[[rules.overrides]]\npaths = [\"a\"]\ndisable = [\"R\"]\n".repeat(MAX_RULE_OVERRIDES);
        assert!(parse_uirapia_config_toml(&exact_overrides).is_ok());

        let ok_paths = (0..MAX_OVERRIDE_PATHS)
            .map(|i| format!("\"p{i}\""))
            .collect::<Vec<_>>()
            .join(",");
        assert!(
            parse_uirapia_config_toml(&format!(
                "[[rules.overrides]]\npaths = [{ok_paths}]\ndisable = [\"R\"]\n"
            ))
            .is_ok()
        );
        let too_many_paths = (0..=MAX_OVERRIDE_PATHS)
            .map(|i| format!("\"p{i}\""))
            .collect::<Vec<_>>()
            .join(",");
        assert!(
            parse_uirapia_config_toml(&format!(
                "[[rules.overrides]]\npaths = [{too_many_paths}]\ndisable = [\"R\"]\n"
            ))
            .is_err()
        );

        let exact_entries = (0..MAX_RULE_POLICY_ENTRIES)
            .map(|i| format!("\"R-{i}\""))
            .collect::<Vec<_>>()
            .join(",");
        assert!(
            parse_uirapia_config_toml(&format!("[rules]\ndisable = [{exact_entries}]\n")).is_ok()
        );

        // Distance-3 typo on a >=7 char ID must suggest; High (non-Critical) secret may be disabled.
        let mk_rule = |id: &str, engine: EngineKind, severity: Severity, cwe: u32| RuleMetadata {
            id: id.to_string(),
            engine,
            languages: vec!["*".to_string()],
            severity,
            confidence: crate::model::Confidence::High,
            cwe: crate::model::CweId::new(cwe),
            owasp: None,
            message: "m".to_string(),
            remediation: "r".to_string(),
            references: Vec::new(),
        };
        let catalog = vec![
            mk_rule("UIRAPIA-PY-001", EngineKind::Sast, Severity::High, 78),
            mk_rule("UIRAPIA-SEC-004", EngineKind::Secrets, Severity::High, 798),
        ];
        let dist3_cfg = parse_uirapia_config_toml("[rules]\ndisable = [\"UIRAPIA-PY-XXX\"]\n")
            .ok()
            .unwrap_or_default();
        assert!(matches!(
            validate_rule_policy_against_catalog(&dist3_cfg.rules, &catalog).err(),
            Some(CoreError::InvalidInput(m)) if m.contains("did you mean `UIRAPIA-PY-001`")
        ));
        let high_sec = parse_uirapia_config_toml("[rules]\ndisable = [\"UIRAPIA-SEC-004\"]\n")
            .ok()
            .unwrap_or_default();
        assert!(validate_rule_policy_against_catalog(&high_sec.rules, &catalog).is_ok());
    }
}
