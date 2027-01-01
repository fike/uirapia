// SPDX-License-Identifier: Apache-2.0

//! Deterministic, bounded `O(N)` multi-domain attack-chain correlation over post-VEX
//! [`Finding`] sets (`ADR 0018`).
//!
//! Correlates isolated `Medium`/`Low` and cross-engine flaws (infrastructure exposure, privileged
//! runtime, credentials, `MCP`/agent configs, CI/CD drift, and reachable `SAST`/`SCA` sinks)
//! without mutating individual severities, fingerprints, or `SSVC` decisions.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::fingerprint::compute_fingerprint;
use crate::model::{
    Confidence, CweId, EngineKind, Finding, RuleMetadata, Severity, SourcePosition,
};
use crate::ssvc::SsvcDecision;

/// Maximum number of active findings inspected by [`correlate_attack_chains`].
pub const MAX_CORRELATION_INPUT_FINDINGS: usize = 50_000;

/// Maximum number of distinct workload scope buckets tracked in memory.
pub const MAX_BUCKETS: usize = 256;

/// Default maximum number of correlated attack chains emitted per scan.
pub const DEFAULT_MAX_ATTACK_CHAINS: usize = 64;

/// Hard upper bound for configured `max_chains` (`[chains].max_chains`).
pub const MAX_ATTACK_CHAINS_CAP: usize = 256;

/// Maximum number of steps attached to a single [`AttackChain`].
pub const MAX_CHAIN_STEPS: usize = 4;

/// Maximum number of chain summaries / `relatedLocations` attached to a single [`Finding`].
pub const MAX_RELATED_LOCATIONS_PER_RESULT: usize = 16;

const CAP_INFRA_EXPOSURE: u16 = 0x0001;
const CAP_INFRA_PRIVILEGED: u16 = 0x0002;
const CAP_APP_OR_DEP_SINK: u16 = 0x0004;
const CAP_PIVOT_SINK: u16 = 0x0008;
const CAP_CREDENTIAL: u16 = 0x0010;
const CAP_AGENT_MCP: u16 = 0x0020;
const CAP_CI_SUPPLY_CHAIN: u16 = 0x0040;
const CAP_CI_EXEC_OR_TOKEN: u16 = 0x0080;
const CAP_DATA_UNENCRYPTED: u16 = 0x0100;
const CAP_WEAK_CRYPTO: u16 = 0x0200;

const MONOREPO_PREFIXES: &[&str] = &[
    "services",
    "apps",
    "packages",
    "crates",
    "microservices",
    "modules",
    "workloads",
];

const SHARED_ROOT_PREFIXES: &[&str] = &[
    "src",
    "app",
    "lib",
    "cmd",
    "pkg",
    "internal",
    "k8s",
    "deploy",
    "helm",
    "charts",
    "infra",
    "terraform",
    "tf",
    "manifests",
    "config",
    ".agents",
    ".cursor",
    ".claude",
    ".github",
    ".vscode",
];

/// Semantic role played by a single finding inside a correlated [`AttackChain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttackChainRole {
    Exposure,
    EntryPoint,
    Credential,
    Sink,
    PrivilegeEscalation,
}

impl AttackChainRole {
    /// Returns the canonical lowercase kebab-case role label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exposure => "exposure",
            Self::EntryPoint => "entry-point",
            Self::Credential => "credential",
            Self::Sink => "sink",
            Self::PrivilegeEscalation => "privilege-escalation",
        }
    }
}

/// Controls whether findings are grouped into monorepo workload buckets or correlated as one
/// unit (such as a single container image archive).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChainScopeMode {
    #[default]
    WorkspaceBuckets,
    SingleWorkload,
}

/// Configuration passed to [`correlate_attack_chains`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChainCorrelationConfig {
    pub enabled: bool,
    pub max_chains: usize,
    pub internet_exposed: bool,
    pub scope_mode: ChainScopeMode,
}

impl Default for ChainCorrelationConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_chains: DEFAULT_MAX_ATTACK_CHAINS,
            internet_exposed: false,
            scope_mode: ChainScopeMode::WorkspaceBuckets,
        }
    }
}

impl ChainCorrelationConfig {
    /// Creates an enabled configuration using default caps and workspace bucket scoping.
    #[must_use]
    pub const fn new(enabled: bool, max_chains: usize, internet_exposed: bool) -> Self {
        Self {
            enabled,
            max_chains,
            internet_exposed,
            scope_mode: ChainScopeMode::WorkspaceBuckets,
        }
    }

    /// Sets the [`ChainScopeMode`] on this configuration.
    #[must_use]
    pub const fn with_scope_mode(mut self, scope_mode: ChainScopeMode) -> Self {
        self.scope_mode = scope_mode;
        self
    }
}

/// Ordered finding reference participating in an [`AttackChain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AttackChainStep {
    pub step_index: usize,
    pub role: AttackChainRole,
    pub rule_id: String,
    pub engine: EngineKind,
    pub severity: Severity,
    pub path: PathBuf,
    pub start: SourcePosition,
    pub fingerprint: String,
}

impl AttackChainStep {
    /// Builds an [`AttackChainStep`] referencing `finding` without mutating it.
    #[must_use]
    pub fn from_finding(step_index: usize, role: AttackChainRole, finding: &Finding) -> Self {
        Self {
            step_index,
            role,
            rule_id: finding.rule_id.clone(),
            engine: finding.engine,
            severity: finding.severity,
            path: finding.path.clone(),
            start: finding.start,
            fingerprint: finding.fingerprint.clone(),
        }
    }
}

/// Correlated multi-domain attack chain synthesized from active post-VEX findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AttackChain {
    pub attack_chain_id: String,
    pub pattern_id: String,
    pub title: String,
    pub scope: String,
    pub effective_priority: Severity,
    pub ssvc_boost_hint: SsvcDecision,
    pub rationale: String,
    pub steps: Vec<AttackChainStep>,
}

impl AttackChain {
    /// Constructs an [`AttackChain`] with a deterministic `attack_chain_id` derived from
    /// `pattern_id` and its ordered step fingerprints.
    #[must_use]
    pub fn new(
        pattern_id: String,
        title: String,
        scope: String,
        effective_priority: Severity,
        ssvc_boost_hint: SsvcDecision,
        rationale: String,
        mut steps: Vec<AttackChainStep>,
    ) -> Self {
        steps.truncate(MAX_CHAIN_STEPS);
        for (idx, step) in steps.iter_mut().enumerate() {
            step.step_index = idx + 1;
        }
        let joined_fps = steps
            .iter()
            .map(|s| s.fingerprint.as_str())
            .collect::<Vec<_>>()
            .join("|");
        let full_fp = compute_fingerprint("attack-chain-v1", &pattern_id, &joined_fps);
        let short_hex = full_fp.get(..16).unwrap_or(&full_fp);
        let attack_chain_id = format!("{pattern_id}:{short_hex}");
        Self {
            attack_chain_id,
            pattern_id,
            title,
            scope,
            effective_priority,
            ssvc_boost_hint,
            rationale,
            steps,
        }
    }
}

/// Lightweight per-finding reference attached to [`Finding::attack_chains`] without modifying
/// the finding's own `severity`, `fingerprint`, or `ssvc_decision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FindingChainSummary {
    pub attack_chain_id: String,
    pub pattern_id: String,
    pub effective_priority: Severity,
    pub role: AttackChainRole,
    pub chain_steps: usize,
    pub related_fingerprints: Vec<String>,
}

impl FindingChainSummary {
    /// Constructs a [`FindingChainSummary`] linking a finding to its peer step fingerprints.
    #[must_use]
    pub const fn new(
        attack_chain_id: String,
        pattern_id: String,
        effective_priority: Severity,
        role: AttackChainRole,
        chain_steps: usize,
        related_fingerprints: Vec<String>,
    ) -> Self {
        Self {
            attack_chain_id,
            pattern_id,
            effective_priority,
            role,
            chain_steps,
            related_fingerprints,
        }
    }
}

/// Derives a deterministic workload or service scope bucket from a finding's relative path.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use uirapia_core::derive_workload_scope;
///
/// assert_eq!(derive_workload_scope(Path::new("services/api/app.py")), "services/api");
/// assert_eq!(derive_workload_scope(Path::new(".github/workflows/ci.yml")), ".github/workflows/ci.yml");
/// assert_eq!(derive_workload_scope(Path::new("k8s/deploy.yaml")), ".");
/// ```
#[must_use]
pub fn derive_workload_scope(path: &Path) -> String {
    let norm = path.to_string_lossy().replace('\\', "/");
    let segments: Vec<&str> = norm
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    if let (Some(&first), Some(&second)) = (segments.first(), segments.get(1))
        && MONOREPO_PREFIXES
            .iter()
            .any(|prefix| first.eq_ignore_ascii_case(prefix))
    {
        return format!("{}/{second}", first.to_ascii_lowercase());
    }
    if let (Some(&first), Some(&second), Some(&third)) =
        (segments.first(), segments.get(1), segments.get(2))
        && first.eq_ignore_ascii_case(".github")
        && second.eq_ignore_ascii_case("workflows")
    {
        return format!(".github/workflows/{third}");
    }
    if segments
        .first()
        .is_some_and(|first| first.eq_ignore_ascii_case(".sumex"))
    {
        return ".sumex".to_string();
    }
    if segments.len() <= 1
        || segments.first().is_some_and(|first| {
            SHARED_ROOT_PREFIXES
                .iter()
                .any(|prefix| first.eq_ignore_ascii_case(prefix))
        })
    {
        return ".".to_string();
    }
    segments.first().copied().unwrap_or(".").to_string()
}

fn is_pivot_sast_rule(rule_id: &str) -> bool {
    matches!(
        rule_id,
        "UIRAPIA-PY-001"
            | "UIRAPIA-PY-002"
            | "UIRAPIA-PY-003"
            | "UIRAPIA-JS-001"
            | "UIRAPIA-JS-002"
            | "UIRAPIA-JS-003"
            | "UIRAPIA-GO-001"
            | "UIRAPIA-GO-002"
            | "UIRAPIA-RS-001"
            | "UIRAPIA-RS-002"
            | "UIRAPIA-JAVA-001"
            | "UIRAPIA-JAVA-002"
            | "UIRAPIA-JAVA-003"
            | "UIRAPIA-JAVA-004"
            | "UIRAPIA-PHP-001"
            | "UIRAPIA-PHP-002"
            | "UIRAPIA-PHP-003"
            | "UIRAPIA-PHP-004"
            | "UIRAPIA-CPP-003"
            | "UIRAPIA-RB-001"
            | "UIRAPIA-RB-002"
            | "UIRAPIA-RB-003"
            | "UIRAPIA-RB-004"
    )
}

fn capability_mask(finding: &Finding) -> u16 {
    let rule = finding.rule_id.as_str();
    let cwe = finding.cwe.map(crate::model::CweId::number);
    let mut mask = 0u16;

    if matches!(
        rule,
        "UIRAPIA-TF-001"
            | "UIRAPIA-TF-002"
            | "UIRAPIA-TF-005"
            | "UIRAPIA-K8S-002"
            | "UIRAPIA-K8S-005"
            | "UIRAPIA-DOCKER-001"
            | "UIRAPIA-IMG-003"
    ) || (finding.engine == EngineKind::Iac && matches!(cwe, Some(284 | 732 | 319 | 295)))
    {
        mask |= CAP_INFRA_EXPOSURE;
    }

    if matches!(
        rule,
        "UIRAPIA-K8S-001"
            | "UIRAPIA-K8S-003"
            | "UIRAPIA-K8S-004"
            | "UIRAPIA-DOCKER-002"
            | "UIRAPIA-IMG-001"
            | "UIRAPIA-TF-004"
    ) || (finding.engine == EngineKind::Iac && matches!(cwe, Some(250 | 269)))
    {
        mask |= CAP_INFRA_PRIVILEGED;
    }

    let is_sast_cred = matches!(rule, "UIRAPIA-PHP-005" | "UIRAPIA-RS-003");
    if (finding.engine == EngineKind::Sast && !is_sast_cred)
        || (finding.engine == EngineKind::Sca && finding.reachable != Some(false))
    {
        mask |= CAP_APP_OR_DEP_SINK;
    }

    if (finding.engine == EngineKind::Sast
        && (matches!(
            cwe,
            Some(22 | 78 | 79 | 89 | 94 | 95 | 295 | 502 | 601 | 918)
        ) || is_pivot_sast_rule(rule)))
        || (finding.engine == EngineKind::Sca && finding.reachable == Some(true))
    {
        mask |= CAP_PIVOT_SINK;
    }

    if finding.severity >= Severity::Medium
        && finding.confidence >= Confidence::Medium
        && (finding.engine == EngineKind::Secrets
            || matches!(
                rule,
                "UIRAPIA-MCP-002" | "UIRAPIA-IMG-002" | "UIRAPIA-PHP-005" | "UIRAPIA-RS-003"
            )
            || matches!(cwe, Some(798 | 321)))
    {
        mask |= CAP_CREDENTIAL;
    }
    if cwe == Some(327) {
        mask |= CAP_WEAK_CRYPTO;
    }

    if rule.starts_with("UIRAPIA-MCP-") {
        mask |= CAP_AGENT_MCP;
    }
    if matches!(rule, "UIRAPIA-GHA-001" | "UIRAPIA-SUMEX-004") {
        mask |= CAP_CI_SUPPLY_CHAIN;
    }
    if matches!(
        rule,
        "UIRAPIA-GHA-002" | "UIRAPIA-SUMEX-001" | "UIRAPIA-SUMEX-002" | "UIRAPIA-SUMEX-003"
    ) {
        mask |= CAP_CI_EXEC_OR_TOKEN;
    }
    if matches!(rule, "UIRAPIA-TF-002" | "UIRAPIA-TF-003" | "UIRAPIA-TF-005") {
        mask |= CAP_DATA_UNENCRYPTED;
    }
    mask
}

fn is_better_candidate(cand: &Finding, existing: &Finding) -> bool {
    let key = (
        cand.severity,
        cand.confidence,
        std::cmp::Reverse(&cand.path),
        std::cmp::Reverse(cand.start.line),
        std::cmp::Reverse(cand.start.column),
        std::cmp::Reverse(&cand.rule_id),
        std::cmp::Reverse(&cand.fingerprint),
    );
    let cur = (
        existing.severity,
        existing.confidence,
        std::cmp::Reverse(&existing.path),
        std::cmp::Reverse(existing.start.line),
        std::cmp::Reverse(existing.start.column),
        std::cmp::Reverse(&existing.rule_id),
        std::cmp::Reverse(&existing.fingerprint),
    );
    key > cur
}

#[derive(Clone, Copy, Default)]
struct RoleSlots {
    first: Option<usize>,
    second: Option<usize>,
}

impl RoleSlots {
    fn insert(&mut self, findings: &[Finding], idx: usize) {
        let Some(cand) = findings.get(idx) else {
            return;
        };
        if let Some(f_idx) = self.first
            && findings
                .get(f_idx)
                .is_some_and(|f| f.fingerprint == cand.fingerprint)
        {
            return;
        }
        if let Some(s_idx) = self.second
            && findings
                .get(s_idx)
                .is_some_and(|f| f.fingerprint == cand.fingerprint)
        {
            return;
        }

        let Some(first_idx) = self.first else {
            self.first = Some(idx);
            return;
        };
        let Some(first_f) = findings.get(first_idx) else {
            self.first = Some(idx);
            return;
        };

        if is_better_candidate(cand, first_f) {
            let old_first = first_idx;
            self.first = Some(idx);
            self.insert_secondary(findings, idx, old_first);
        } else {
            self.insert_secondary(findings, first_idx, idx);
        }
    }

    fn insert_secondary(&mut self, findings: &[Finding], primary_idx: usize, cand_idx: usize) {
        let (Some(primary), Some(cand)) = (findings.get(primary_idx), findings.get(cand_idx))
        else {
            return;
        };
        let Some(sec_idx) = self.second else {
            self.second = Some(cand_idx);
            return;
        };
        let Some(sec) = findings.get(sec_idx) else {
            self.second = Some(cand_idx);
            return;
        };
        let cand_diff = cand.rule_id != primary.rule_id;
        let sec_diff = sec.rule_id != primary.rule_id;
        if (cand_diff && !sec_diff) || (cand_diff == sec_diff && is_better_candidate(cand, sec)) {
            self.second = Some(cand_idx);
        }
    }

    fn indices(self) -> [Option<usize>; 2] {
        [self.first, self.second]
    }
}

#[derive(Clone, Copy, Default)]
struct ScopeBucket {
    exposure: RoleSlots,
    privileged: RoleSlots,
    app_or_dep_sink: RoleSlots,
    pivot_sink: RoleSlots,
    credential: RoleSlots,
    agent_mcp: RoleSlots,
    ci_supply_chain: RoleSlots,
    ci_exec_or_token: RoleSlots,
    data_unencrypted: RoleSlots,
    weak_crypto: RoleSlots,
}

impl ScopeBucket {
    fn insert(&mut self, findings: &[Finding], idx: usize, mask: u16) {
        if (mask & CAP_INFRA_EXPOSURE) != 0 {
            self.exposure.insert(findings, idx);
        }
        if (mask & CAP_INFRA_PRIVILEGED) != 0 {
            self.privileged.insert(findings, idx);
        }
        if (mask & CAP_APP_OR_DEP_SINK) != 0 {
            self.app_or_dep_sink.insert(findings, idx);
        }
        if (mask & CAP_PIVOT_SINK) != 0 {
            self.pivot_sink.insert(findings, idx);
        }
        if (mask & CAP_CREDENTIAL) != 0 {
            self.credential.insert(findings, idx);
        }
        if (mask & CAP_AGENT_MCP) != 0 {
            self.agent_mcp.insert(findings, idx);
        }
        if (mask & CAP_CI_SUPPLY_CHAIN) != 0 {
            self.ci_supply_chain.insert(findings, idx);
        }
        if (mask & CAP_CI_EXEC_OR_TOKEN) != 0 {
            self.ci_exec_or_token.insert(findings, idx);
        }
        if (mask & CAP_DATA_UNENCRYPTED) != 0 {
            self.data_unencrypted.insert(findings, idx);
        }
        if (mask & CAP_WEAK_CRYPTO) != 0 {
            self.weak_crypto.insert(findings, idx);
        }
    }
}

fn find_distinct_pair(
    findings: &[Finding],
    a_slots: RoleSlots,
    b_slots: RoleSlots,
    require_diff_engine: bool,
    require_diff_rule: bool,
) -> Option<(usize, usize)> {
    for a_opt in a_slots.indices() {
        let Some(a_idx) = a_opt else { continue };
        let Some(a) = findings.get(a_idx) else {
            continue;
        };
        for b_opt in b_slots.indices() {
            let Some(b_idx) = b_opt else { continue };
            let Some(b) = findings.get(b_idx) else {
                continue;
            };
            if a.fingerprint == b.fingerprint {
                continue;
            }
            if require_diff_engine && a.engine == b.engine {
                continue;
            }
            if require_diff_rule && a.rule_id == b.rule_id {
                continue;
            }
            return Some((a_idx, b_idx));
        }
    }
    None
}

fn pick_distinct_third(findings: &[Finding], slots: RoleSlots, used_fps: &[&str]) -> Option<usize> {
    for idx_opt in slots.indices() {
        let Some(idx) = idx_opt else { continue };
        let Some(f) = findings.get(idx) else { continue };
        if used_fps.iter().all(|&fp| fp != f.fingerprint.as_str()) {
            return Some(idx);
        }
    }
    None
}

fn make_step(
    findings: &[Finding],
    step_index: usize,
    role: AttackChainRole,
    idx: usize,
) -> Option<AttackChainStep> {
    findings
        .get(idx)
        .map(|f| AttackChainStep::from_finding(step_index, role, f))
}

fn build_chain_001(
    findings: &[Finding],
    scope: &str,
    bucket: &ScopeBucket,
    internet_exposed: bool,
) -> Option<AttackChain> {
    let (infra_idx, sink_idx, infra_role) = if let Some((a, b)) = find_distinct_pair(
        findings,
        bucket.exposure,
        bucket.app_or_dep_sink,
        false,
        false,
    ) {
        (a, b, AttackChainRole::Exposure)
    } else {
        let (a, b) = find_distinct_pair(
            findings,
            bucket.privileged,
            bucket.app_or_dep_sink,
            false,
            false,
        )?;
        (a, b, AttackChainRole::PrivilegeEscalation)
    };
    let (Some(infra), Some(sink)) = (findings.get(infra_idx), findings.get(sink_idx)) else {
        return None;
    };
    let used = [infra.fingerprint.as_str(), sink.fingerprint.as_str()];
    let third = if infra_role == AttackChainRole::Exposure {
        pick_distinct_third(findings, bucket.privileged, &used)
            .map(|idx| (idx, AttackChainRole::PrivilegeEscalation))
            .or_else(|| {
                pick_distinct_third(findings, bucket.credential, &used)
                    .map(|idx| (idx, AttackChainRole::Credential))
            })
    } else {
        pick_distinct_third(findings, bucket.exposure, &used)
            .map(|idx| (idx, AttackChainRole::Exposure))
            .or_else(|| {
                pick_distinct_third(findings, bucket.credential, &used)
                    .map(|idx| (idx, AttackChainRole::Credential))
            })
    };

    let mut steps = vec![
        AttackChainStep::from_finding(1, infra_role, infra),
        AttackChainStep::from_finding(2, AttackChainRole::Sink, sink),
    ];
    let has_third = if let Some((t_idx, t_role)) = third
        && let Some(step) = make_step(findings, 3, t_role, t_idx)
    {
        steps.push(step);
        true
    } else {
        false
    };
    let (priority, ssvc_hint) = if has_third || internet_exposed {
        (Severity::Critical, SsvcDecision::Act)
    } else {
        (Severity::High, SsvcDecision::Attend)
    };
    Some(AttackChain::new(
        "UIRAPIA-CHAIN-001".to_string(),
        "Exposed/Privileged Infrastructure -> Application/Dependency Exploitation".to_string(),
        scope.to_string(),
        priority,
        ssvc_hint,
        "Infrastructure exposure or elevated runtime privileges compound an application or reachable dependency weakness in the same workload scope.".to_string(),
        steps,
    ))
}

fn build_chain_002(
    findings: &[Finding],
    scope: &str,
    bucket: &ScopeBucket,
    root_mcp: RoleSlots,
) -> Option<AttackChain> {
    let mcp_slots = if bucket.agent_mcp.first.is_some() {
        bucket.agent_mcp
    } else {
        root_mcp
    };
    let (mcp_idx, second_idx, second_role) = if let Some((a, b)) =
        find_distinct_pair(findings, mcp_slots, bucket.pivot_sink, false, false)
    {
        (a, b, AttackChainRole::Sink)
    } else {
        let (a, b) = find_distinct_pair(findings, mcp_slots, bucket.credential, false, false)?;
        (a, b, AttackChainRole::Credential)
    };
    let (Some(mcp), Some(second)) = (findings.get(mcp_idx), findings.get(second_idx)) else {
        return None;
    };
    let used = [mcp.fingerprint.as_str(), second.fingerprint.as_str()];
    let third = if second_role == AttackChainRole::Sink {
        pick_distinct_third(findings, bucket.credential, &used)
            .map(|idx| (idx, AttackChainRole::Credential))
    } else {
        pick_distinct_third(findings, bucket.pivot_sink, &used)
            .map(|idx| (idx, AttackChainRole::Sink))
    };

    let mut steps = vec![
        AttackChainStep::from_finding(1, AttackChainRole::EntryPoint, mcp),
        AttackChainStep::from_finding(2, second_role, second),
    ];
    let has_third = if let Some((t_idx, t_role)) = third
        && let Some(step) = make_step(findings, 3, t_role, t_idx)
    {
        steps.push(step);
        true
    } else {
        false
    };
    let is_critical = has_third
        || (second_role == AttackChainRole::Credential && mcp.rule_id == "UIRAPIA-MCP-003");
    let (priority, ssvc_hint) = if is_critical {
        (Severity::Critical, SsvcDecision::Act)
    } else {
        (Severity::High, SsvcDecision::Attend)
    };
    Some(AttackChain::new(
        "UIRAPIA-CHAIN-002".to_string(),
        "Agent / MCP Surface -> Application Sink or Credential Pivot".to_string(),
        scope.to_string(),
        priority,
        ssvc_hint,
        "An AI agent or MCP configuration risk paired with an exploitable sink or credential exposure enables automated agent-assisted pivoting.".to_string(),
        steps,
    ))
}

fn find_chain_003_pair(
    findings: &[Finding],
    source: RoleSlots,
    bucket: &ScopeBucket,
) -> Option<(usize, usize, AttackChainRole)> {
    if let Some((a, b)) = find_distinct_pair(findings, source, bucket.exposure, true, false) {
        Some((a, b, AttackChainRole::Exposure))
    } else if let Some((a, b)) =
        find_distinct_pair(findings, source, bucket.privileged, true, false)
    {
        Some((a, b, AttackChainRole::PrivilegeEscalation))
    } else {
        let (a, b) = find_distinct_pair(findings, source, bucket.pivot_sink, true, false)?;
        Some((a, b, AttackChainRole::Sink))
    }
}

fn build_chain_003(findings: &[Finding], scope: &str, bucket: &ScopeBucket) -> Option<AttackChain> {
    let (cred_idx, target_idx, target_role) =
        find_chain_003_pair(findings, bucket.credential, bucket)
            .or_else(|| find_chain_003_pair(findings, bucket.weak_crypto, bucket))?;
    let (Some(cred), Some(target)) = (findings.get(cred_idx), findings.get(target_idx)) else {
        return None;
    };
    let high_impact_cred = cred.engine == EngineKind::Secrets
        || matches!(cred.rule_id.as_str(), "UIRAPIA-IMG-002" | "UIRAPIA-MCP-002")
        || cred.cwe.map(crate::model::CweId::number) == Some(798);
    let (priority, ssvc_hint) = if high_impact_cred {
        (Severity::Critical, SsvcDecision::Act)
    } else {
        (Severity::High, SsvcDecision::Attend)
    };
    Some(AttackChain::new(
        "UIRAPIA-CHAIN-003".to_string(),
        "Credential Exposure -> Exposed Runtime or Exploitable Sink".to_string(),
        scope.to_string(),
        priority,
        ssvc_hint,
        "A credential or weak cryptographic defect combined with an exposed runtime or pivot sink in another engine expands blast radius across domains.".to_string(),
        vec![
            AttackChainStep::from_finding(1, AttackChainRole::Credential, cred),
            AttackChainStep::from_finding(2, target_role, target),
        ],
    ))
}

fn build_chain_004(
    findings: &[Finding],
    scope: &str,
    bucket: &ScopeBucket,
    root_cred: RoleSlots,
) -> Option<AttackChain> {
    let cred_slots = if bucket.credential.first.is_some() {
        bucket.credential
    } else {
        root_cred
    };
    let (ci_idx, target_idx, target_role) = if let Some((a, b)) = find_distinct_pair(
        findings,
        bucket.ci_supply_chain,
        bucket.ci_exec_or_token,
        false,
        false,
    ) {
        (a, b, AttackChainRole::Sink)
    } else {
        let (a, b) =
            find_distinct_pair(findings, bucket.ci_supply_chain, cred_slots, false, false)?;
        (a, b, AttackChainRole::Credential)
    };
    let (Some(ci), Some(target)) = (findings.get(ci_idx), findings.get(target_idx)) else {
        return None;
    };
    let is_critical = target_role == AttackChainRole::Credential
        || matches!(
            target.rule_id.as_str(),
            "UIRAPIA-GHA-002" | "UIRAPIA-SUMEX-002"
        );
    let (priority, ssvc_hint) = if is_critical {
        (Severity::Critical, SsvcDecision::Act)
    } else {
        (Severity::High, SsvcDecision::Attend)
    };
    Some(AttackChain::new(
        "UIRAPIA-CHAIN-004".to_string(),
        "CI/CD Supply-Chain Drift -> Untrusted Execution or Token Exposure".to_string(),
        scope.to_string(),
        priority,
        ssvc_hint,
        "Unpinned or unbounded CI/CD steps paired with untrusted execution or exposed credentials create a software supply-chain compromise path.".to_string(),
        vec![
            AttackChainStep::from_finding(1, AttackChainRole::EntryPoint, ci),
            AttackChainStep::from_finding(2, target_role, target),
        ],
    ))
}

fn build_chain_005(findings: &[Finding], scope: &str, bucket: &ScopeBucket) -> Option<AttackChain> {
    let (exp_idx, priv_idx) = if let Some(pair) =
        find_distinct_pair(findings, bucket.exposure, bucket.privileged, false, true)
    {
        pair
    } else {
        find_distinct_pair(
            findings,
            bucket.data_unencrypted,
            bucket.privileged,
            false,
            true,
        )?
    };
    let (Some(exp), Some(priv_f)) = (findings.get(exp_idx), findings.get(priv_idx)) else {
        return None;
    };
    let high_risk_pair = matches!(
        exp.rule_id.as_str(),
        "UIRAPIA-TF-001" | "UIRAPIA-TF-002" | "UIRAPIA-K8S-002"
    ) && matches!(
        priv_f.rule_id.as_str(),
        "UIRAPIA-K8S-001" | "UIRAPIA-K8S-004" | "UIRAPIA-TF-004"
    );
    let (priority, ssvc_hint) = if exp.severity == Severity::Critical
        || priv_f.severity == Severity::Critical
        || high_risk_pair
    {
        (Severity::Critical, SsvcDecision::Act)
    } else {
        (Severity::High, SsvcDecision::Attend)
    };
    Some(AttackChain::new(
        "UIRAPIA-CHAIN-005".to_string(),
        "Privileged Container/Cloud Posture -> Network or Data Exposure".to_string(),
        scope.to_string(),
        priority,
        ssvc_hint,
        "Combining network or unencrypted-data exposure with privileged container or wildcard IAM posture creates a direct lateral-movement path.".to_string(),
        vec![
            AttackChainStep::from_finding(1, AttackChainRole::Exposure, exp),
            AttackChainStep::from_finding(2, AttackChainRole::PrivilegeEscalation, priv_f),
        ],
    ))
}

fn attach_chain_summaries(findings: &mut [Finding], chains: &[AttackChain]) {
    let mut fp_to_indices: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, f) in findings.iter().enumerate() {
        fp_to_indices
            .entry(f.fingerprint.clone())
            .or_default()
            .push(idx);
    }
    for chain in chains {
        for step in &chain.steps {
            let related_fps: Vec<String> = chain
                .steps
                .iter()
                .filter(|other| other.fingerprint != step.fingerprint)
                .map(|other| other.fingerprint.clone())
                .collect();
            let Some(indices) = fp_to_indices.get(&step.fingerprint) else {
                continue;
            };
            for &idx in indices {
                let Some(finding) = findings.get_mut(idx) else {
                    continue;
                };
                if finding.attack_chains.len() >= MAX_RELATED_LOCATIONS_PER_RESULT
                    || finding
                        .attack_chains
                        .iter()
                        .any(|s| s.attack_chain_id == chain.attack_chain_id)
                {
                    continue;
                }
                finding.attack_chains.push(FindingChainSummary::new(
                    chain.attack_chain_id.clone(),
                    chain.pattern_id.clone(),
                    chain.effective_priority,
                    step.role,
                    chain.steps.len(),
                    related_fps.clone(),
                ));
            }
        }
    }
}

/// Runs bounded `O(N)` multi-domain attack-chain correlation over active post-VEX `findings`,
/// attaching [`FindingChainSummary`] metadata to participating findings without mutating their
/// `severity`, `fingerprint`, `legacy_fingerprint`, or `ssvc_decision`.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{
///     ChainCorrelationConfig, Confidence, CweId, EngineKind, Finding, Severity, SourcePosition,
///     correlate_attack_chains,
/// };
///
/// let mut infra = Finding::new(
///     "UIRAPIA-K8S-003".to_string(),
///     EngineKind::Iac,
///     Severity::Medium,
///     Confidence::High,
///     "Runs as root".to_string(),
///     PathBuf::from("k8s/deploy.yaml"),
///     SourcePosition::one(),
///     "1".repeat(64),
/// );
/// infra.cwe = CweId::new(250);
/// let mut sink = Finding::new(
///     "UIRAPIA-RB-004".to_string(),
///     EngineKind::Sast,
///     Severity::Medium,
///     Confidence::Medium,
///     "Unescaped HTML".to_string(),
///     PathBuf::from("app.rb"),
///     SourcePosition::one(),
///     "2".repeat(64),
/// );
/// sink.cwe = CweId::new(79);
///
/// let mut findings = vec![infra, sink];
/// let chains = correlate_attack_chains(&mut findings, ChainCorrelationConfig::default());
/// assert_eq!(chains.len(), 1);
/// assert_eq!(findings[0].severity, Severity::Medium);
/// assert_eq!(findings[0].attack_chains.len(), 1);
/// ```
pub fn correlate_attack_chains(
    findings: &mut [Finding],
    cfg: ChainCorrelationConfig,
) -> Vec<AttackChain> {
    if !cfg.enabled || findings.len() < 2 || cfg.max_chains == 0 {
        return Vec::new();
    }
    let max_chains = cfg.max_chains.clamp(1, MAX_ATTACK_CHAINS_CAP);

    let mut buckets: BTreeMap<String, ScopeBucket> = BTreeMap::new();
    for (idx, finding) in findings
        .iter()
        .enumerate()
        .take(MAX_CORRELATION_INPUT_FINDINGS)
    {
        let mask = capability_mask(finding);
        if mask == 0 {
            continue;
        }
        let scope = match cfg.scope_mode {
            ChainScopeMode::SingleWorkload => ".".to_string(),
            ChainScopeMode::WorkspaceBuckets => derive_workload_scope(&finding.path),
        };
        if !buckets.contains_key(&scope) && buckets.len() >= MAX_BUCKETS {
            continue;
        }
        buckets
            .entry(scope)
            .or_default()
            .insert(findings, idx, mask);
    }

    let root_mcp = buckets
        .get(".")
        .map_or_else(RoleSlots::default, |b| b.agent_mcp);
    let root_cred = buckets
        .get(".")
        .map_or_else(RoleSlots::default, |b| b.credential);

    let mut seen_ids = BTreeSet::new();
    let mut chains = Vec::new();
    for (scope, bucket) in &buckets {
        let candidates = [
            build_chain_001(findings, scope, bucket, cfg.internet_exposed),
            build_chain_002(findings, scope, bucket, root_mcp),
            build_chain_003(findings, scope, bucket),
            build_chain_004(findings, scope, bucket, root_cred),
            build_chain_005(findings, scope, bucket),
        ];
        for chain in candidates.into_iter().flatten() {
            if seen_ids.insert(chain.attack_chain_id.clone()) {
                chains.push(chain);
            }
        }
    }

    chains.sort_by(|a, b| {
        b.effective_priority
            .cmp(&a.effective_priority)
            .then_with(|| b.steps.len().cmp(&a.steps.len()))
            .then_with(|| a.pattern_id.cmp(&b.pattern_id))
            .then_with(|| a.scope.cmp(&b.scope))
            .then_with(|| a.attack_chain_id.cmp(&b.attack_chain_id))
    });
    chains.truncate(max_chains);
    attach_chain_summaries(findings, &chains);
    chains
}

const ADR_0018_URL: &str = "https://fike.github.io/uirapia/docs/adr/0018-deterministic-multi-domain-attack-chain-correlation.html";

/// Returns descriptive [`RuleMetadata`] entries for the five deterministic multi-domain
/// attack-chain correlation patterns (`UIRAPIA-CHAIN-001..005`, `ADR 0018`).
///
/// These metadata records are exposed via `uirapia rules explain` and `MCP`
/// `uirapia_explain_rule` without expanding the 58 built-in single-engine detection rules list.
///
/// # Examples
///
/// ```
/// use uirapia_core::builtin_attack_chain_rules;
///
/// let patterns = builtin_attack_chain_rules();
/// assert_eq!(patterns.len(), 5);
/// assert_eq!(patterns[0].id, "UIRAPIA-CHAIN-001");
/// ```
#[must_use]
pub fn builtin_attack_chain_rules() -> Vec<RuleMetadata> {
    let make = |id: &str,
                engine: EngineKind,
                severity: Severity,
                cwe_num: u32,
                owasp: &str,
                message: &str,
                remediation: &str| RuleMetadata {
        id: id.to_string(),
        engine,
        languages: vec!["multi-domain".to_string()],
        severity,
        confidence: Confidence::High,
        cwe: CweId::new(cwe_num),
        owasp: Some(owasp.to_string()),
        message: message.to_string(),
        remediation: remediation.to_string(),
        references: vec![
            ADR_0018_URL.to_string(),
            format!("https://cwe.mitre.org/data/definitions/{cwe_num}.html"),
        ],
    };
    vec![
        make(
            "UIRAPIA-CHAIN-001",
            EngineKind::Iac,
            Severity::High,
            284,
            "A05:2021",
            "Exposed/Privileged Infrastructure -> Application/Dependency Exploitation: infrastructure exposure or elevated runtime privileges compound an application or non-unreachable dependency weakness in the same workload scope (escalates to Critical/Act for 3-step chains or internet-exposed contexts).",
            "Remove unnecessary network exposure or privileged runtime settings, patch or isolate the paired application/dependency sink, and verify the chain clears with `uirapia scan`.",
        ),
        make(
            "UIRAPIA-CHAIN-002",
            EngineKind::Iac,
            Severity::High,
            74,
            "LLM01:2025",
            "Agent / MCP Surface -> Application Sink or Credential Pivot: an AI agent or MCP configuration risk paired with a reachable pivot sink or credential exposure enables automated agent-assisted pivoting (escalates to Critical/Act for 3-step chains or `UIRAPIA-MCP-003` + credential).",
            "Pin MCP server dependencies, remove hardcoded credentials from agent configs, sanitize prompt/instruction files, and remediate the paired sink in the same scope.",
        ),
        make(
            "UIRAPIA-CHAIN-003",
            EngineKind::Secrets,
            Severity::Critical,
            798,
            "A07:2021",
            "Credential Exposure -> Exposed Runtime or Exploitable Sink: a credential or weak cryptography finding pairs with an exposed runtime, privileged workload, or pivot sink across distinct engines to expand blast radius.",
            "Rotate and revoke the exposed credential immediately, move secrets to a runtime secret store, upgrade weak cryptographic primitives, and harden the paired exposed or privileged component.",
        ),
        make(
            "UIRAPIA-CHAIN-004",
            EngineKind::Iac,
            Severity::High,
            829,
            "A08:2021",
            "CI/CD Supply-Chain Drift -> Untrusted Execution or Token Exposure: unpinned or unbounded CI/CD steps (`UIRAPIA-GHA-001` / `UIRAPIA-SUMEX-004`) paired with untrusted execution or exposed tokens create a software supply-chain compromise path.",
            "Pin third-party actions to full 40-hex commit SHAs, enforce resource bounds and least-privilege `env_allowlist` / token permissions, and eliminate direct interpolation of untrusted event data in shell steps.",
        ),
        make(
            "UIRAPIA-CHAIN-005",
            EngineKind::Iac,
            Severity::High,
            250,
            "A05:2021",
            "Privileged Container/Cloud Posture -> Network or Data Exposure: combining network or unencrypted-data exposure with privileged container or wildcard IAM posture (distinct rule IDs) creates a direct lateral-movement path.",
            "Disable `privileged: true` / host namespaces and wildcard IAM policies, restrict public ingress, enable encryption at rest and in transit, and verify the chain clears with `uirapia scan`.",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Confidence, CweId};

    fn mk(
        rule_id: &str,
        engine: EngineKind,
        severity: Severity,
        confidence: Confidence,
        cwe: Option<u32>,
        path: &str,
        fp_id: usize,
    ) -> Finding {
        let mut f = Finding::new(
            rule_id.to_string(),
            engine,
            severity,
            confidence,
            "msg".to_string(),
            PathBuf::from(path),
            SourcePosition::one(),
            format!("{fp_id:064x}"),
        );
        f.cwe = cwe.and_then(CweId::new);
        f
    }

    #[test]
    fn roles_and_scope_edge_cases() {
        assert_eq!(AttackChainRole::Exposure.as_str(), "exposure");
        assert_eq!(AttackChainRole::EntryPoint.as_str(), "entry-point");
        assert_eq!(AttackChainRole::Credential.as_str(), "credential");
        assert_eq!(AttackChainRole::Sink.as_str(), "sink");
        assert_eq!(
            AttackChainRole::PrivilegeEscalation.as_str(),
            "privilege-escalation"
        );
        assert_eq!(
            derive_workload_scope(Path::new(".github/actions/ci.yml")),
            "."
        );
        assert_eq!(
            derive_workload_scope(Path::new("other/workflows/ci.yml")),
            "other"
        );
        assert_eq!(
            derive_workload_scope(Path::new("./services/api/app.py")),
            "services/api"
        );
        assert_eq!(
            derive_workload_scope(Path::new("services//api/app.py")),
            "services/api"
        );
    }

    #[test]
    fn capability_mask_infra_and_pivot_branches() {
        let m = |rule: &str, eng: EngineKind, cwe: Option<u32>, path: &str, id: usize| {
            capability_mask(&mk(
                rule,
                eng,
                Severity::Medium,
                Confidence::Medium,
                cwe,
                path,
                id,
            ))
        };
        assert_eq!(
            m("UIRAPIA-CUSTOM-001", EngineKind::Sast, None, "a.py", 1),
            CAP_APP_OR_DEP_SINK
        );
        assert_ne!(
            m("UIRAPIA-RB-004", EngineKind::Sast, None, "a.rb", 2) & CAP_PIVOT_SINK,
            0
        );
        assert_eq!(
            m("UIRAPIA-CUSTOM-002", EngineKind::Sast, Some(284), "a.py", 3) & CAP_INFRA_EXPOSURE,
            0
        );
        assert_ne!(
            m("UIRAPIA-CUSTOM-IAC", EngineKind::Iac, Some(284), "a.tf", 4) & CAP_INFRA_EXPOSURE,
            0
        );
        let iac_other = m("UIRAPIA-CUSTOM-IAC", EngineKind::Iac, Some(20), "a.tf", 5);
        assert_eq!(
            iac_other & (CAP_INFRA_EXPOSURE | CAP_INFRA_PRIVILEGED | CAP_CREDENTIAL),
            0
        );
        assert_ne!(
            m("UIRAPIA-K8S-003", EngineKind::Iac, None, "k.yaml", 6) & CAP_INFRA_PRIVILEGED,
            0
        );
        assert_eq!(
            m("UIRAPIA-CUSTOM-003", EngineKind::Sast, Some(250), "a.py", 7) & CAP_INFRA_PRIVILEGED,
            0
        );
        assert_ne!(
            m(
                "UIRAPIA-CUSTOM-IAC",
                EngineKind::Iac,
                Some(250),
                "k.yaml",
                8
            ) & CAP_INFRA_PRIVILEGED,
            0
        );
        let php_cred = m("UIRAPIA-PHP-005", EngineKind::Sast, None, "a.php", 9);
        assert_eq!(php_cred & CAP_APP_OR_DEP_SINK, 0);
        assert_ne!(php_cred & CAP_CREDENTIAL, 0);
        assert_ne!(
            m(
                "UIRAPIA-CUSTOM-004",
                EngineKind::Sast,
                Some(918),
                "a.py",
                13
            ) & CAP_PIVOT_SINK,
            0
        );
        assert_eq!(
            m("UIRAPIA-CUSTOM-IAC", EngineKind::Iac, Some(78), "a.tf", 14) & CAP_PIVOT_SINK,
            0
        );
        assert_ne!(
            m("UIRAPIA-SEC-001", EngineKind::Secrets, None, "a.env", 15) & CAP_CREDENTIAL,
            0
        );
        assert_ne!(
            m("UIRAPIA-MCP-002", EngineKind::Iac, None, ".mcp.json", 16) & CAP_CREDENTIAL,
            0
        );
        assert_ne!(
            m(
                "UIRAPIA-CUSTOM-005",
                EngineKind::Sast,
                Some(321),
                "a.py",
                17
            ) & CAP_CREDENTIAL,
            0
        );
        assert_ne!(
            m("UIRAPIA-TF-003", EngineKind::Iac, None, "main.tf", 18) & CAP_DATA_UNENCRYPTED,
            0
        );
    }

    #[test]
    fn capability_mask_sca_reachability_branches() {
        let sca = |reach: Option<bool>, id: usize| {
            let mut f = mk(
                "UIRAPIA-SCA-001",
                EngineKind::Sca,
                Severity::Medium,
                Confidence::Medium,
                None,
                "Cargo.lock",
                id,
            );
            f.reachable = reach;
            capability_mask(&f)
        };
        assert_eq!(
            sca(Some(false), 10) & (CAP_APP_OR_DEP_SINK | CAP_PIVOT_SINK),
            0
        );
        let unknown = sca(None, 11);
        assert_ne!(unknown & CAP_APP_OR_DEP_SINK, 0);
        assert_eq!(unknown & CAP_PIVOT_SINK, 0);
        assert_ne!(sca(Some(true), 12) & CAP_PIVOT_SINK, 0);
    }

    #[test]
    fn role_slots_and_bucket_insert_ranking_and_dedup() {
        let item = |rule: &str, sev: Severity, conf: Confidence, id: usize| {
            mk(rule, EngineKind::Sast, sev, conf, None, "a.rs", id)
        };
        let findings = vec![
            item("RULE-A", Severity::High, Confidence::High, 1),
            item("RULE-A", Severity::Medium, Confidence::High, 2),
            item("RULE-A", Severity::High, Confidence::Low, 3),
            item("RULE-B", Severity::Low, Confidence::Low, 4),
            item("RULE-C", Severity::Critical, Confidence::High, 5),
            item("RULE-B", Severity::High, Confidence::High, 6),
            item("RULE-C", Severity::Low, Confidence::Low, 7),
            item("RULE-B", Severity::Medium, Confidence::High, 8),
        ];
        if let (Some(hi_a), Some(med_a), Some(hi_a_low)) =
            (findings.first(), findings.get(1), findings.get(2))
        {
            assert!(is_better_candidate(hi_a, med_a));
            assert!(is_better_candidate(hi_a, hi_a_low));
            assert!(!is_better_candidate(hi_a, hi_a));
            assert!(!is_better_candidate(med_a, hi_a));
        }

        let mut slots = RoleSlots::default();
        slots.insert(&findings, 0);
        slots.insert(&findings, 0);
        assert_eq!(slots.indices(), [Some(0), None]);
        slots.insert(&findings, 1);
        slots.insert(&findings, 1);
        slots.insert(&findings, 2);
        assert_eq!(slots.indices(), [Some(0), Some(2)]);
        slots.insert(&findings, 3);
        assert_eq!(slots.indices(), [Some(0), Some(3)]);
        slots.insert(&findings, 4);
        assert_eq!(slots.indices(), [Some(4), Some(0)]);

        let mut tie_slots = RoleSlots::default();
        tie_slots.insert(&findings, 0);
        tie_slots.insert(&findings, 5);
        tie_slots.insert(&findings, 6);
        tie_slots.insert(&findings, 7);
        assert_eq!(tie_slots.indices(), [Some(0), Some(5)]);

        let mut upgrade = RoleSlots::default();
        upgrade.insert(&findings, 0);
        upgrade.insert(&findings, 3);
        upgrade.insert(&findings, 5);
        assert_eq!(upgrade.indices(), [Some(0), Some(5)]);

        let mut bucket = ScopeBucket::default();
        bucket.insert(&findings, 0, CAP_INFRA_EXPOSURE);
        assert!(bucket.exposure.first.is_some());
        assert!(bucket.ci_supply_chain.first.is_none());
        assert!(bucket.ci_exec_or_token.first.is_none());
        assert!(bucket.data_unencrypted.first.is_none());
    }

    fn run_priority(findings: &mut [Finding], pattern_id: &str) -> Option<(usize, Severity)> {
        correlate_attack_chains(findings, ChainCorrelationConfig::default())
            .into_iter()
            .find(|c| c.pattern_id == pattern_id)
            .map(|c| (c.steps.len(), c.effective_priority))
    }

    #[test]
    fn chain_002_priority_branches() {
        let mut c2_three = vec![
            mk(
                "UIRAPIA-MCP-001",
                EngineKind::Iac,
                Severity::Medium,
                Confidence::High,
                None,
                ".mcp.json",
                1,
            ),
            mk(
                "UIRAPIA-RB-004",
                EngineKind::Sast,
                Severity::Medium,
                Confidence::High,
                Some(79),
                "app.rb",
                2,
            ),
            mk(
                "UIRAPIA-SEC-001",
                EngineKind::Secrets,
                Severity::High,
                Confidence::High,
                None,
                "a.env",
                3,
            ),
        ];
        assert_eq!(
            run_priority(&mut c2_three, "UIRAPIA-CHAIN-002"),
            Some((3, Severity::Critical))
        );
        let mut c2_two = vec![
            mk(
                "UIRAPIA-MCP-001",
                EngineKind::Iac,
                Severity::Medium,
                Confidence::High,
                None,
                ".mcp.json",
                4,
            ),
            mk(
                "UIRAPIA-SEC-001",
                EngineKind::Secrets,
                Severity::High,
                Confidence::High,
                None,
                "a.env",
                5,
            ),
        ];
        assert_eq!(
            run_priority(&mut c2_two, "UIRAPIA-CHAIN-002"),
            Some((2, Severity::High))
        );
        let mut c2_mcp3_sink = vec![
            mk(
                "UIRAPIA-MCP-003",
                EngineKind::Iac,
                Severity::Medium,
                Confidence::High,
                None,
                ".mcp.json",
                6,
            ),
            mk(
                "UIRAPIA-RB-004",
                EngineKind::Sast,
                Severity::Medium,
                Confidence::High,
                Some(79),
                "app.rb",
                7,
            ),
        ];
        assert_eq!(
            run_priority(&mut c2_mcp3_sink, "UIRAPIA-CHAIN-002"),
            Some((2, Severity::High))
        );
    }

    #[test]
    fn chain_003_priority_branches() {
        for (cred, expected) in [
            (
                mk(
                    "UIRAPIA-SEC-001",
                    EngineKind::Secrets,
                    Severity::Medium,
                    Confidence::High,
                    None,
                    "a.env",
                    10,
                ),
                Severity::Critical,
            ),
            (
                mk(
                    "UIRAPIA-IMG-002",
                    EngineKind::Iac,
                    Severity::Medium,
                    Confidence::High,
                    None,
                    "img",
                    11,
                ),
                Severity::Critical,
            ),
            (
                mk(
                    "UIRAPIA-CUSTOM-C",
                    EngineKind::Sast,
                    Severity::Medium,
                    Confidence::High,
                    Some(798),
                    "a.py",
                    12,
                ),
                Severity::Critical,
            ),
            (
                mk(
                    "UIRAPIA-CUSTOM-W",
                    EngineKind::Sast,
                    Severity::Medium,
                    Confidence::High,
                    Some(321),
                    "a.py",
                    13,
                ),
                Severity::High,
            ),
        ] {
            let peer = if cred.engine == EngineKind::Iac {
                mk(
                    "UIRAPIA-RB-004",
                    EngineKind::Sast,
                    Severity::Medium,
                    Confidence::High,
                    Some(79),
                    "app.rb",
                    14,
                )
            } else {
                mk(
                    "UIRAPIA-DOCKER-001",
                    EngineKind::Iac,
                    Severity::Medium,
                    Confidence::High,
                    None,
                    "Dockerfile",
                    14,
                )
            };
            let mut fs = vec![cred, peer];
            assert_eq!(
                run_priority(&mut fs, "UIRAPIA-CHAIN-003"),
                Some((2, expected))
            );
        }
    }

    #[test]
    fn chain_003_credential_severity_and_confidence_gates() {
        // Low-confidence doc/test credentials must not trigger CHAIN-003.
        let low_conf_cred = mk(
            "UIRAPIA-SEC-001",
            EngineKind::Secrets,
            Severity::Critical,
            Confidence::Low,
            Some(798),
            "pkg/docs/x.md",
            10,
        );
        let dom_xss = mk(
            "UIRAPIA-JS-002",
            EngineKind::Sast,
            Severity::High,
            Confidence::High,
            Some(79),
            "pkg/ui/c.js",
            11,
        );
        let mut doc_pair = vec![low_conf_cred, dom_xss.clone()];
        assert_eq!(run_priority(&mut doc_pair, "UIRAPIA-CHAIN-003"), None);

        let low_sev_cred = mk(
            "UIRAPIA-SEC-001",
            EngineKind::Secrets,
            Severity::Low,
            Confidence::High,
            Some(798),
            "pkg/src/a.rs",
            12,
        );
        let mut low_sev_pair = vec![low_sev_cred, dom_xss.clone()];
        assert_eq!(run_priority(&mut low_sev_pair, "UIRAPIA-CHAIN-003"), None);

        let med_med_cred = mk(
            "UIRAPIA-SEC-001",
            EngineKind::Secrets,
            Severity::Medium,
            Confidence::Medium,
            Some(798),
            "pkg/src/a.rs",
            13,
        );
        let mut med_med_pair = vec![med_med_cred, dom_xss];
        assert_eq!(
            run_priority(&mut med_med_pair, "UIRAPIA-CHAIN-003"),
            Some((2, Severity::Critical))
        );
    }

    #[test]
    fn chain_004_priority_branches() {
        let mut c4_high = vec![
            mk(
                "UIRAPIA-SUMEX-004",
                EngineKind::Iac,
                Severity::Medium,
                Confidence::High,
                None,
                ".sumex/pipeline.ts",
                20,
            ),
            mk(
                "UIRAPIA-SUMEX-001",
                EngineKind::Iac,
                Severity::Medium,
                Confidence::High,
                None,
                ".sumex/pipeline.ts",
                21,
            ),
        ];
        assert_eq!(
            run_priority(&mut c4_high, "UIRAPIA-CHAIN-004"),
            Some((2, Severity::High))
        );
        let mut c4_crit = vec![
            mk(
                "UIRAPIA-GHA-001",
                EngineKind::Iac,
                Severity::Medium,
                Confidence::High,
                None,
                ".github/workflows/ci.yml",
                22,
            ),
            mk(
                "UIRAPIA-SEC-001",
                EngineKind::Secrets,
                Severity::Medium,
                Confidence::High,
                None,
                "token.env",
                23,
            ),
        ];
        assert_eq!(
            run_priority(&mut c4_crit, "UIRAPIA-CHAIN-004"),
            Some((2, Severity::Critical))
        );
    }

    #[test]
    fn chain_005_priority_branches() {
        let mut c5_high = vec![
            mk(
                "UIRAPIA-TF-001",
                EngineKind::Iac,
                Severity::Medium,
                Confidence::High,
                None,
                "main.tf",
                30,
            ),
            mk(
                "UIRAPIA-K8S-003",
                EngineKind::Iac,
                Severity::Medium,
                Confidence::High,
                None,
                "k8s/d.yaml",
                31,
            ),
        ];
        assert_eq!(
            run_priority(&mut c5_high, "UIRAPIA-CHAIN-005"),
            Some((2, Severity::High))
        );
        let mut c5_crit_sev = vec![
            mk(
                "UIRAPIA-K8S-005",
                EngineKind::Iac,
                Severity::Medium,
                Confidence::High,
                None,
                "k8s/i.yaml",
                32,
            ),
            mk(
                "UIRAPIA-K8S-001",
                EngineKind::Iac,
                Severity::Critical,
                Confidence::High,
                None,
                "k8s/d.yaml",
                33,
            ),
        ];
        assert_eq!(
            run_priority(&mut c5_crit_sev, "UIRAPIA-CHAIN-005"),
            Some((2, Severity::Critical))
        );
        let mut c5_crit_pair = vec![
            mk(
                "UIRAPIA-TF-001",
                EngineKind::Iac,
                Severity::Medium,
                Confidence::High,
                None,
                "main.tf",
                34,
            ),
            mk(
                "UIRAPIA-TF-004",
                EngineKind::Iac,
                Severity::Medium,
                Confidence::High,
                None,
                "iam.tf",
                35,
            ),
        ];
        assert_eq!(
            run_priority(&mut c5_crit_pair, "UIRAPIA-CHAIN-005"),
            Some((2, Severity::Critical))
        );
    }

    #[test]
    fn attach_summaries_dedup_and_cap() {
        let f1 = mk(
            "UIRAPIA-K8S-003",
            EngineKind::Iac,
            Severity::Medium,
            Confidence::High,
            None,
            "k8s/d.yaml",
            1,
        );
        let f2 = mk(
            "UIRAPIA-RB-004",
            EngineKind::Sast,
            Severity::Medium,
            Confidence::High,
            Some(79),
            "app.rb",
            2,
        );
        let mut findings = vec![f1.clone(), f2.clone()];
        let steps = vec![
            AttackChainStep::from_finding(1, AttackChainRole::PrivilegeEscalation, &f1),
            AttackChainStep::from_finding(2, AttackChainRole::Sink, &f2),
        ];
        let dup_chain = AttackChain::new(
            "UIRAPIA-CHAIN-001".to_string(),
            "t".to_string(),
            ".".to_string(),
            Severity::High,
            SsvcDecision::Attend,
            "r".to_string(),
            steps.clone(),
        );
        attach_chain_summaries(&mut findings, &[dup_chain.clone(), dup_chain]);
        assert_eq!(findings.first().map(|f| f.attack_chains.len()), Some(1));
        assert_eq!(
            findings
                .first()
                .and_then(|f| f.attack_chains.first())
                .map(|s| s.related_fingerprints.as_slice()),
            Some(std::slice::from_ref(&f2.fingerprint))
        );

        let mut many_findings = vec![f1.clone(), f2];
        let many_chains: Vec<AttackChain> = (0..18)
            .map(|idx| {
                AttackChain::new(
                    format!("UIRAPIA-CHAIN-{idx:03}"),
                    "t".to_string(),
                    ".".to_string(),
                    Severity::High,
                    SsvcDecision::Attend,
                    "r".to_string(),
                    steps.clone(),
                )
            })
            .collect();
        attach_chain_summaries(&mut many_findings, &many_chains);
        assert_eq!(
            many_findings.first().map(|f| f.attack_chains.len()),
            Some(MAX_RELATED_LOCATIONS_PER_RESULT)
        );
    }

    #[test]
    fn correlate_guards_and_bucket_cap_boundaries() {
        let f1 = mk(
            "UIRAPIA-K8S-003",
            EngineKind::Iac,
            Severity::Medium,
            Confidence::High,
            None,
            "k8s/d.yaml",
            1,
        );
        let f2 = mk(
            "UIRAPIA-RB-004",
            EngineKind::Sast,
            Severity::Medium,
            Confidence::High,
            Some(79),
            "app.rb",
            2,
        );
        let empty: [AttackChain; 0] = [];
        let mut disabled = vec![f1.clone(), f2];
        assert_eq!(
            correlate_attack_chains(&mut disabled, ChainCorrelationConfig::new(false, 10, false)),
            empty
        );
        assert_eq!(
            correlate_attack_chains(&mut disabled, ChainCorrelationConfig::new(true, 0, false)),
            empty
        );
        assert_eq!(
            correlate_attack_chains(&mut [f1], ChainCorrelationConfig::default()),
            empty
        );

        let mut bucket_findings: Vec<Finding> = (0..MAX_BUCKETS)
            .map(|idx| {
                mk(
                    "UIRAPIA-K8S-003",
                    EngineKind::Iac,
                    Severity::Medium,
                    Confidence::High,
                    None,
                    &format!("s{idx:03}/d.yaml"),
                    idx + 100,
                )
            })
            .collect();
        bucket_findings.push(mk(
            "UIRAPIA-K8S-003",
            EngineKind::Iac,
            Severity::Medium,
            Confidence::High,
            None,
            "s999/d.yaml",
            500,
        ));
        bucket_findings.push(mk(
            "UIRAPIA-RB-004",
            EngineKind::Sast,
            Severity::Medium,
            Confidence::High,
            Some(79),
            "s999/app.rb",
            501,
        ));
        bucket_findings.push(mk(
            "UIRAPIA-RB-004",
            EngineKind::Sast,
            Severity::Medium,
            Confidence::High,
            Some(79),
            "s000/app.rb",
            502,
        ));
        let capped =
            correlate_attack_chains(&mut bucket_findings, ChainCorrelationConfig::default());
        assert_eq!(capped.len(), 1);
        assert_eq!(capped.first().map(|c| c.scope.as_str()), Some("s000"));
    }

    #[test]
    fn builtin_attack_chain_rules_exposes_all_five_patterns_with_metadata() {
        let rules = builtin_attack_chain_rules();
        let ids: Vec<&str> = rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "UIRAPIA-CHAIN-001",
                "UIRAPIA-CHAIN-002",
                "UIRAPIA-CHAIN-003",
                "UIRAPIA-CHAIN-004",
                "UIRAPIA-CHAIN-005",
            ]
        );
        for rule in &rules {
            assert_eq!(rule.languages, vec!["multi-domain".to_string()]);
            assert_eq!(rule.confidence, Confidence::High);
            assert!(rule.cwe.is_some());
            assert!(rule.owasp.is_some());
            assert_ne!(rule.message, "");
            assert_ne!(rule.remediation, "");
            assert_eq!(rule.references.len(), 2);
            assert!(rule.references.first().is_some_and(|u| u == ADR_0018_URL));
        }
    }
}
