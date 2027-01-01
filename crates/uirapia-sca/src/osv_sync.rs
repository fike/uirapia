// SPDX-License-Identifier: Apache-2.0

//! Opt-in `OSV.dev` v1 batch advisory synchronizer (`POST /querybatch` + `GET /vulns/{id}`).
//!
//! Keeps `uirapia scan` 100% offline by exporting normalized [`AdvisoryEntry`] records to JSON
//! (e.g. `.uirapia-advisories.json`) for subsequent `--advisory-db` consumption.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use uirapia_core::{CweId, ScannedFile, Severity};
use ureq::Agent;

use crate::advisories::{
    AdvisoryEntry, AdvisoryVersionRange, compare_ecosystem_versions, normalize_pep503_name,
};
use crate::cvss::{cvss_score_to_severity, parse_cvss_base_score};
use crate::epss_kev_sync::{
    AdvisorySyncOptions, MAX_OSV_RESPONSE_BYTES, enrich_advisories_with_epss_and_kev,
    ensure_http_success, read_bounded_body, resolve_sync_urls, send_get, send_post_json,
};
use crate::lockfiles::{is_lockfile, parse_lockfile};
use crate::vulnrichment_sync::enrich_advisories_with_vulnrichment;

/// Default `OSV.dev` v1 `HTTPS` API base URL.
pub const DEFAULT_OSV_API_URL: &str = "https://api.osv.dev/v1";

const MAX_QUERY_BATCH_SIZE: usize = 500;
const MAX_EXACT_VERSION_RANGES: usize = 512;
const HYDRATE_WORKER_THREADS: usize = 6;
const MAX_OSV_VULN_ID_LEN: usize = 128;
pub(crate) const MAX_UNIQUE_OSV_VULN_IDS: usize = 10_000;
pub(crate) const MAX_TOTAL_HYDRATED_BYTES: u64 = 128 * 1024 * 1024;

/// Summary statistics returned by [`sync_osv_advisories`] and [`sync_osv_advisories_with_options`].
#[derive(Debug, Clone, PartialEq)]
pub struct OsvSyncReport {
    pub lockfiles_scanned: usize,
    pub unique_packages_queried: usize,
    pub skipped_non_public_packages: usize,
    pub skipped_by_policy_packages: usize,
    pub epss_enriched_count: usize,
    pub kev_enriched_count: usize,
    pub ssvc_enriched_count: usize,
    pub epss_status: crate::epss_kev_sync::EnrichmentFeedStatus,
    pub kev_status: crate::epss_kev_sync::EnrichmentFeedStatus,
    pub ssvc_status: crate::epss_kev_sync::EnrichmentFeedStatus,
    pub advisories: Vec<AdvisoryEntry>,
}

/// Provenance state recorded for a dependency included in an outbound `OSV.dev` query plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OsvQueryProvenance {
    /// Positive proof of an official public registry or declared `public_registries` HTTPS mirror.
    VerifiedPublic,
    /// Origin metadata absent; queried unless `only_verified_public` is enabled.
    UnknownOrigin,
}

/// Exact normalized `(ecosystem, name, version)` tuple planned for `POST /v1/querybatch`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct OsvPlannedQuery {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub provenance: OsvQueryProvenance,
}

/// Aggregate skip counts grouped by safe reason category (never containing private package names).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct OsvSkippedReasons {
    pub non_public_origin: usize,
    pub unlisted_os_distro: usize,
    pub unknown_origin_only_verified_public: usize,
    pub excluded_by_policy: usize,
}

/// Deterministic offline audit plan describing what `uirapia advisories sync` would send to
/// `OSV.dev` without making any network requests or writing cache files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OsvQueryPlan {
    pub dry_run: bool,
    pub source_kind: &'static str,
    pub sources_scanned: usize,
    pub only_verified_public: bool,
    pub unique_packages_queried: usize,
    pub verified_public_queried: usize,
    pub unknown_origin_queried: usize,
    pub skipped_non_public_packages: usize,
    pub skipped_by_policy_packages: usize,
    pub skipped_reasons: OsvSkippedReasons,
    pub queries: Vec<OsvPlannedQuery>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedTargetState {
    UnknownOrigin,
    NonPublicLocalOrPrivate { unlisted_os_distro: bool },
    VerifiedPublic,
    PolicyExcluded,
}

impl ResolvedTargetState {
    const fn rank(self) -> u8 {
        match self {
            Self::UnknownOrigin => 0,
            Self::NonPublicLocalOrPrivate { .. } => 1,
            Self::VerifiedPublic => 2,
            Self::PolicyExcluded => 3,
        }
    }

    fn merge(self, incoming: Self) -> Self {
        match (self, incoming) {
            (
                Self::NonPublicLocalOrPrivate {
                    unlisted_os_distro: a,
                },
                Self::NonPublicLocalOrPrivate {
                    unlisted_os_distro: b,
                },
            ) => Self::NonPublicLocalOrPrivate {
                unlisted_os_distro: a || b,
            },
            _ if incoming.rank() > self.rank() => incoming,
            _ => self,
        }
    }
}

#[derive(Debug, Default)]
struct QueryTargetCollector {
    states: BTreeMap<QueryTarget, ResolvedTargetState>,
}

#[derive(Clone, Copy)]
struct TargetOrigin<'a> {
    eligibility: crate::lockfiles::OsvQueryEligibility,
    registry_url: Option<&'a str>,
    extra_registry_urls: &'a [String],
    unlisted_os_distro: bool,
}

struct CollectedQueryPlan {
    targets: Vec<QueryTarget>,
    planned_queries: Vec<OsvPlannedQuery>,
    verified_public_queried: usize,
    unknown_origin_queried: usize,
    skipped_non_public: usize,
    skipped_by_policy: usize,
    skipped_reasons: OsvSkippedReasons,
}

impl QueryTargetCollector {
    fn record(
        &mut self,
        target: QueryTarget,
        dep_ecosystem: &str,
        dep_raw_name: &str,
        origin: TargetOrigin<'_>,
        policy: Option<&uirapia_core::OsvPrivacyPolicy>,
    ) {
        let state = if policy
            .is_some_and(|p| p.is_package_excluded(dep_ecosystem, dep_raw_name, &target.osv_name))
        {
            ResolvedTargetState::PolicyExcluded
        } else if origin.eligibility
            == crate::lockfiles::OsvQueryEligibility::NonPublicLocalOrPrivate
            && policy.is_some_and(|p| {
                origin
                    .registry_url
                    .is_some_and(|url| p.matches_public_registry(url))
                    && origin
                        .extra_registry_urls
                        .iter()
                        .all(|url| p.matches_public_registry(url))
            })
        {
            ResolvedTargetState::VerifiedPublic
        } else {
            match origin.eligibility {
                crate::lockfiles::OsvQueryEligibility::VerifiedPublic => {
                    ResolvedTargetState::VerifiedPublic
                }
                crate::lockfiles::OsvQueryEligibility::UnknownOrigin => {
                    ResolvedTargetState::UnknownOrigin
                }
                crate::lockfiles::OsvQueryEligibility::NonPublicLocalOrPrivate => {
                    ResolvedTargetState::NonPublicLocalOrPrivate {
                        unlisted_os_distro: origin.unlisted_os_distro,
                    }
                }
            }
        };
        self.states
            .entry(target)
            .and_modify(|existing| *existing = existing.merge(state))
            .or_insert(state);
    }

    fn finish(self, only_verified_public: bool) -> CollectedQueryPlan {
        let mut targets = Vec::new();
        let mut planned_queries = Vec::new();
        let mut verified_public_queried = 0usize;
        let mut unknown_origin_queried = 0usize;
        let mut skipped_non_public = 0usize;
        let mut skipped_by_policy = 0usize;
        let mut skipped_reasons = OsvSkippedReasons::default();
        for (target, state) in self.states {
            match state {
                ResolvedTargetState::VerifiedPublic => {
                    planned_queries.push(OsvPlannedQuery {
                        ecosystem: target.osv_ecosystem.clone(),
                        name: target.osv_name.clone(),
                        version: target.osv_version.clone(),
                        provenance: OsvQueryProvenance::VerifiedPublic,
                    });
                    verified_public_queried += 1;
                    targets.push(target);
                }
                ResolvedTargetState::UnknownOrigin => {
                    if only_verified_public {
                        skipped_non_public += 1;
                        skipped_reasons.unknown_origin_only_verified_public += 1;
                    } else {
                        planned_queries.push(OsvPlannedQuery {
                            ecosystem: target.osv_ecosystem.clone(),
                            name: target.osv_name.clone(),
                            version: target.osv_version.clone(),
                            provenance: OsvQueryProvenance::UnknownOrigin,
                        });
                        unknown_origin_queried += 1;
                        targets.push(target);
                    }
                }
                ResolvedTargetState::NonPublicLocalOrPrivate { unlisted_os_distro } => {
                    skipped_non_public += 1;
                    if unlisted_os_distro {
                        skipped_reasons.unlisted_os_distro += 1;
                    } else {
                        skipped_reasons.non_public_origin += 1;
                    }
                }
                ResolvedTargetState::PolicyExcluded => {
                    skipped_by_policy += 1;
                    skipped_reasons.excluded_by_policy += 1;
                }
            }
        }
        planned_queries.sort();
        CollectedQueryPlan {
            targets,
            planned_queries,
            verified_public_queried,
            unknown_origin_queried,
            skipped_non_public,
            skipped_by_policy,
            skipped_reasons,
        }
    }
}

fn build_osv_query_plan(
    source_kind: &'static str,
    sources_scanned: usize,
    only_verified_public: bool,
    collected: CollectedQueryPlan,
) -> OsvQueryPlan {
    OsvQueryPlan {
        dry_run: true,
        source_kind,
        sources_scanned,
        only_verified_public,
        unique_packages_queried: collected.targets.len(),
        verified_public_queried: collected.verified_public_queried,
        unknown_origin_queried: collected.unknown_origin_queried,
        skipped_non_public_packages: collected.skipped_non_public,
        skipped_by_policy_packages: collected.skipped_by_policy,
        skipped_reasons: collected.skipped_reasons,
        queries: collected.planned_queries,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct QueryTarget {
    local_ecosystem: String,
    osv_ecosystem: String,
    version_ecosystem: String,
    local_name: String,
    osv_name: String,
    local_version: String,
    osv_version: String,
}

#[derive(Debug, Serialize)]
struct OsvBatchRequest<'a> {
    queries: Vec<OsvQueryItem<'a>>,
}

#[derive(Debug, Serialize)]
struct OsvQueryItem<'a> {
    package: OsvPackageRef<'a>,
    version: &'a str,
}

#[derive(Debug, Serialize)]
struct OsvPackageRef<'a> {
    name: &'a str,
    ecosystem: &'a str,
}

#[derive(Debug, Deserialize, Default)]
struct OsvBatchResponse {
    #[serde(default)]
    results: Vec<OsvBatchResult>,
}

#[derive(Debug, Deserialize, Default)]
struct OsvBatchResult {
    #[serde(default)]
    vulns: Vec<OsvVulnStub>,
}

#[derive(Debug, Deserialize)]
struct OsvVulnStub {
    id: String,
}

#[derive(Debug, Deserialize)]
struct OsvVulnerability {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    details: String,
    #[serde(default)]
    severity: Vec<OsvSeverityEntry>,
    #[serde(default)]
    database_specific: OsvDbSpecific,
    #[serde(default)]
    affected: Vec<OsvAffected>,
}

#[derive(Debug, Deserialize, Default)]
struct OsvSeverityEntry {
    #[serde(default)]
    score: String,
}

#[derive(Debug, Deserialize, Default)]
struct OsvDbSpecific {
    #[serde(default)]
    severity: String,
    #[serde(default)]
    cwe_ids: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
struct OsvAffectedPackage {
    #[serde(default)]
    ecosystem: String,
    #[serde(default)]
    name: String,
}

#[derive(Debug, Deserialize, Default)]
struct OsvAffected {
    #[serde(default)]
    package: Option<OsvAffectedPackage>,
    #[serde(default)]
    ranges: Vec<OsvRange>,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    severity: Vec<OsvSeverityEntry>,
    #[serde(default)]
    ecosystem_specific: serde_json::Value,
    #[serde(default)]
    database_specific: serde_json::Value,
}

#[derive(Debug, Deserialize, Default)]
struct OsvRange {
    #[serde(default, rename = "type")]
    range_type: String,
    #[serde(default)]
    events: Vec<OsvEvent>,
}

#[derive(Debug, Deserialize, Default)]
struct OsvEvent {
    #[serde(default)]
    introduced: Option<String>,
    #[serde(default)]
    fixed: Option<String>,
    #[serde(default)]
    last_affected: Option<String>,
    #[serde(default)]
    limit: Option<String>,
}

fn map_osv_ecosystem(local_eco: &str) -> Option<&'static str> {
    match local_eco {
        "cargo" => Some("crates.io"),
        "npm" => Some("npm"),
        "pypi" => Some("PyPI"),
        "go" => Some("Go"),
        "maven" => Some("Maven"),
        "packagist" => Some("Packagist"),
        "rubygems" => Some("RubyGems"),
        _ => None,
    }
}

fn normalize_osv_query_version(local_eco: &str, raw_ver: &str) -> String {
    let trimmed = raw_ver.trim();
    match local_eco {
        "go" => trimmed
            .trim_start_matches('v')
            .trim_end_matches("+incompatible")
            .to_string(),
        "packagist" => trimmed.trim_start_matches(['v', 'V']).to_string(),
        _ => trimmed.to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidatedSyncUrl {
    pub(crate) url: String,
    pub(crate) is_loopback_http: bool,
}

fn is_exact_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "[::1]"
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn has_encoded_backslash(raw: &str) -> bool {
    raw.as_bytes()
        .windows(3)
        .any(|w| matches!(w, [b'%', b'5', b'c' | b'C']))
}

fn has_encoded_control_byte(raw: &str) -> bool {
    raw.as_bytes().windows(3).any(|w| {
        matches!(w, [b'%', h1, h2] if matches!(
            (decode_hex_nibble(*h1), decode_hex_nibble(*h2)),
            (Some(hi), Some(lo)) if {
                let decoded = (hi << 4) | lo;
                decoded <= 0x1f || decoded == 0x7f
            }
        ))
    })
}

fn is_dot_traversal_segment(seg: &str) -> bool {
    seg == "."
        || seg == ".."
        || seg.eq_ignore_ascii_case("%2e")
        || seg.eq_ignore_ascii_case("%2e%2e")
        || seg.eq_ignore_ascii_case(".%2e")
        || seg.eq_ignore_ascii_case("%2e.")
}

fn has_dot_traversal_in_segment(seg: &str) -> bool {
    seg.to_ascii_lowercase()
        .split("%2f")
        .any(is_dot_traversal_segment)
}

fn has_dot_traversal_in_sync_path(path: &str) -> bool {
    path.split('/').any(has_dot_traversal_in_segment)
}

fn rfind_userinfo_marker(authority: &str) -> Option<usize> {
    let bytes = authority.as_bytes();
    for idx in (0..bytes.len()).rev() {
        if matches!(bytes.get(idx..), Some([b'@', ..] | [b'%', b'4', b'0', ..])) {
            return Some(idx);
        }
    }
    None
}

fn strip_sync_url_userinfo(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    if !text.contains("://") {
        let auth_end = text
            .find(['/', '?', '#', ' ', '\t', '"', '\'', ';', '\r', '\n'])
            .unwrap_or(text.len());
        if let Some(authority) = text.get(..auth_end)
            && let Some(at_idx) = rfind_userinfo_marker(authority)
        {
            out.push_str("[REDACTED]");
            if let Some(tail) = text.get(at_idx..) {
                out.push_str(tail);
            }
            return out;
        }
        return text.to_string();
    }

    while let Some(rel) = text.get(cursor..).and_then(|s| s.find("://")) {
        let authority_start = cursor + rel + 3;
        let Some(after) = text.get(authority_start..) else {
            break;
        };
        let auth_end_rel = after
            .find(['/', '?', '#', ' ', '\t', '"', '\'', ';', '\r', '\n'])
            .unwrap_or(after.len());
        if let Some(authority) = after.get(..auth_end_rel)
            && let Some(at_rel) = rfind_userinfo_marker(authority)
        {
            if let Some(prefix) = text.get(cursor..authority_start) {
                out.push_str(prefix);
            }
            out.push_str("[REDACTED]");
            cursor = authority_start + at_rel;
            continue;
        }
        if let Some(prefix) = text.get(cursor..authority_start) {
            out.push_str(prefix);
        }
        cursor = authority_start;
    }
    if cursor < text.len()
        && let Some(tail) = text.get(cursor..)
    {
        out.push_str(tail);
    }
    out
}

fn redact_sync_query_values(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while let Some(rel_q) = text.get(cursor..).and_then(|s| s.find('?')) {
        let q_pos = cursor + rel_q + 1;
        if let Some(prefix) = text.get(cursor..q_pos) {
            out.push_str(prefix);
        }
        let Some(rest) = text.get(q_pos..) else {
            cursor = text.len();
            break;
        };
        let q_end_rel = rest
            .find(['#', ' ', '\t', '"', '\'', ';', '\r', '\n'])
            .unwrap_or(rest.len());
        if let Some(query) = rest.get(..q_end_rel) {
            let mut first = true;
            for pair in query.split('&') {
                if !first {
                    out.push('&');
                }
                first = false;
                if let Some((k, v)) = pair.split_once('=') {
                    out.push_str(k);
                    out.push('=');
                    out.push_str(&uirapia_core::redact_secret(v));
                } else {
                    out.push_str(pair);
                }
            }
        }
        cursor = q_pos + q_end_rel;
    }
    if cursor < text.len()
        && let Some(tail) = text.get(cursor..)
    {
        out.push_str(tail);
    }
    out
}

fn redact_auth_and_known_tokens(text: &str) -> String {
    const KNOWN_PREFIXES: &[&str] = &[
        "github_pat_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "AKIA",
        "ASIA",
        "npm_",
        "pypi-",
        "sk-ant-",
        "sk-proj-",
        "sk-live-",
        "sk-",
    ];
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let bytes = text.as_bytes();
    while cursor < bytes.len() {
        let auth_match = ["bearer", "basic", "token"].iter().find_map(|scheme| {
            let tail = text.get(cursor..)?;
            let head = tail.get(..scheme.len())?;
            if !head.eq_ignore_ascii_case(scheme) {
                return None;
            }
            if cursor > 0
                && bytes
                    .get(cursor - 1)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                return None;
            }
            let after = tail.get(scheme.len()..)?;
            let ws_len = after
                .bytes()
                .take_while(|b| *b == b' ' || *b == b'\t')
                .count();
            if ws_len == 0 {
                return None;
            }
            let val_start = cursor + scheme.len() + ws_len;
            let val_tail = text.get(val_start..)?;
            let val_len = val_tail
                .bytes()
                .take_while(|b| {
                    !matches!(b, b' ' | b'\t' | b'"' | b'\'' | b',' | b';' | b'\r' | b'\n')
                })
                .count();
            if val_len == 0 {
                return None;
            }
            Some((val_start, val_start + val_len, val_tail.get(..val_len)?))
        });
        if let Some((val_start, val_end, val)) = auth_match {
            if let Some(prefix) = text.get(cursor..val_start) {
                out.push_str(prefix);
            }
            out.push_str(&uirapia_core::redact_secret(val));
            cursor = val_end;
            continue;
        }

        let token_match = KNOWN_PREFIXES.iter().find_map(|pref| {
            let tail = text.get(cursor..)?;
            if !tail.starts_with(pref) {
                return None;
            }
            if cursor > 0
                && bytes
                    .get(cursor - 1)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                return None;
            }
            let tok_len = tail
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                .count();
            if tok_len < pref.len() + 6 {
                return None;
            }
            Some((cursor + tok_len, tail.get(..tok_len)?))
        });
        if let Some((tok_end, tok)) = token_match {
            out.push_str(&uirapia_core::redact_secret(tok));
            cursor = tok_end;
            continue;
        }

        if let Some(ch) = text.get(cursor..).and_then(|s| s.chars().next()) {
            out.push(ch);
            cursor += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

pub(crate) fn sanitize_sync_error_text(raw: &str) -> String {
    let without_userinfo = strip_sync_url_userinfo(raw);
    let without_query_vals = redact_sync_query_values(&without_userinfo);
    let without_tokens = redact_auth_and_known_tokens(&without_query_vals);
    uirapia_core::sanitize_snippet(&without_tokens)
}

fn validate_sync_authority<'a>(
    authority: &'a ureq::http::uri::Authority,
    raw_url: &str,
) -> Result<&'a str, String> {
    let safe_url = sanitize_sync_error_text(raw_url);
    let auth_str = authority.as_str();
    if auth_str.contains('@') || auth_str.contains("%40") {
        return Err(format!(
            "refusing advisory sync URL `{safe_url}` containing userinfo `@`"
        ));
    }
    if auth_str.ends_with(':') {
        return Err(format!(
            "invalid advisory sync URL `{safe_url}` (empty port separator)"
        ));
    }
    let host = authority.host();
    if host.is_empty() {
        return Err(format!(
            "invalid advisory sync URL `{safe_url}` (missing host)"
        ));
    }
    let Some(auth_suffix) = auth_str.strip_prefix(host) else {
        return Err(format!(
            "invalid advisory sync URL `{safe_url}` (malformed authority)"
        ));
    };
    if !auth_suffix.is_empty() {
        let Some(port_str) = auth_suffix.strip_prefix(':') else {
            return Err(format!(
                "invalid advisory sync URL `{safe_url}` (unexpected trailing authority characters)"
            ));
        };
        let safe_port = uirapia_core::sanitize_snippet(port_str);
        if port_str.is_empty()
            || port_str.starts_with('0')
            || !port_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(format!(
                "invalid advisory sync URL `{safe_url}` (invalid port `{safe_port}`)"
            ));
        }
        let Ok(port) = port_str.parse::<u16>() else {
            return Err(format!(
                "invalid advisory sync URL `{safe_url}` (port out of range `{safe_port}`)"
            ));
        };
        if port == 0 || authority.port_u16() != Some(port) {
            return Err(format!(
                "invalid advisory sync URL `{safe_url}` (unrecognized port `{safe_port}`)"
            ));
        }
    }
    Ok(host)
}

pub(crate) fn parse_sync_url(raw_url: &str, allow_query: bool) -> Result<ValidatedSyncUrl, String> {
    if raw_url.chars().any(char::is_control) {
        return Err(format!(
            "invalid advisory sync URL `{}` (control characters are disallowed)",
            sanitize_sync_error_text(raw_url)
        ));
    }
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("advisory sync URL cannot be empty".to_string());
    }
    let safe_url = sanitize_sync_error_text(trimmed);
    if trimmed.chars().any(char::is_whitespace) {
        return Err(format!(
            "invalid advisory sync URL `{safe_url}` (whitespace is disallowed)"
        ));
    }
    if trimmed.contains('#') {
        return Err(format!(
            "invalid advisory sync URL `{safe_url}` (URL fragments `#` are disallowed)"
        ));
    }
    if trimmed.contains('\\') || has_encoded_backslash(trimmed) {
        return Err(format!(
            "invalid advisory sync URL `{safe_url}` (backslashes are disallowed)"
        ));
    }
    if has_encoded_control_byte(trimmed) {
        return Err(format!(
            "invalid advisory sync URL `{safe_url}` (encoded control characters are disallowed)"
        ));
    }

    let uri = trimmed.parse::<ureq::http::Uri>().map_err(|err| {
        format!(
            "invalid advisory sync URL `{safe_url}`: {}",
            sanitize_sync_error_text(&err.to_string())
        )
    })?;
    let Some(scheme) = uri.scheme_str() else {
        return Err(format!(
            "invalid advisory sync URL `{safe_url}` (missing scheme)"
        ));
    };
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        let safe_scheme = uirapia_core::sanitize_snippet(scheme);
        return Err(format!(
            "refusing unsupported advisory sync URL scheme `{safe_scheme}` in `{safe_url}` (expected `https` or loopback `http`)"
        ));
    }
    let Some(authority) = uri.authority() else {
        return Err(format!(
            "invalid advisory sync URL `{safe_url}` (missing authority)"
        ));
    };
    let host = validate_sync_authority(authority, trimmed)?;
    if has_dot_traversal_in_sync_path(uri.path()) {
        return Err(format!(
            "invalid advisory sync URL `{safe_url}` (path traversal segments are disallowed)"
        ));
    }
    if !allow_query && uri.query().is_some() {
        return Err(format!(
            "invalid advisory sync URL `{safe_url}` (query parameters are disallowed on this endpoint)"
        ));
    }

    let is_http = scheme.eq_ignore_ascii_case("http");
    if is_http && !is_exact_loopback_host(host) {
        return Err(format!(
            "refusing insecure non-HTTPS advisory sync URL `{safe_url}` (use `https://` or loopback `http://127.0.0.1` / `http://localhost` / `http://[::1]`)"
        ));
    }

    let base = if uri.query().is_none() {
        trimmed.trim_end_matches('/')
    } else {
        trimmed
    };
    let scheme_lower = scheme.to_ascii_lowercase();
    let normalized = match base.get(scheme.len()..) {
        Some(rest) => format!("{scheme_lower}{rest}"),
        None => base.to_string(),
    };
    Ok(ValidatedSyncUrl {
        url: normalized,
        is_loopback_http: is_http,
    })
}

pub(crate) fn validate_api_url(raw_url: &str) -> Result<String, String> {
    parse_sync_url(raw_url, false).map(|v| v.url)
}

pub(crate) fn validate_epss_api_url(raw_url: &str) -> Result<String, String> {
    parse_sync_url(raw_url, true).map(|v| v.url)
}

pub(crate) fn validate_osv_vuln_id(raw: &str) -> Result<&str, String> {
    if raw.is_empty() || raw.len() > MAX_OSV_VULN_ID_LEN {
        return Err(format!(
            "invalid OSV vulnerability ID `{}` (expected 1..={MAX_OSV_VULN_ID_LEN} ASCII `[A-Za-z0-9._-]` characters)",
            uirapia_core::sanitize_snippet(raw)
        ));
    }
    if raw == "."
        || raw.contains("..")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid OSV vulnerability ID `{}` (rejected disallowed path or control characters)",
            uirapia_core::sanitize_snippet(raw)
        ));
    }
    Ok(raw)
}

pub(crate) fn collect_unique_vuln_ids(
    batch_hits: &[(usize, Vec<String>)],
    max_ids: usize,
) -> Result<BTreeSet<String>, String> {
    let mut unique_ids = BTreeSet::new();
    for (_, ids) in batch_hits {
        for id in ids {
            if !unique_ids.contains(id) {
                if unique_ids.len() >= max_ids {
                    return Err(format!(
                        "OSV `/querybatch` returned more than {max_ids} unique vulnerability IDs (safety limit exceeded)"
                    ));
                }
                unique_ids.insert(id.clone());
            }
        }
    }
    Ok(unique_ids)
}

#[allow(deprecated)]
fn install_tls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn build_http_agent() -> Agent {
    install_tls_provider();
    Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(30)))
        .timeout_connect(Some(Duration::from_secs(15)))
        .user_agent(concat!("uirapia/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

fn collect_workspace_query_plan(
    files: &[ScannedFile],
    policy: Option<&uirapia_core::OsvPrivacyPolicy>,
) -> (usize, CollectedQueryPlan) {
    let mut lockfiles_scanned = 0usize;
    let mut collector = QueryTargetCollector::default();

    for file in files {
        if !is_lockfile(file) {
            continue;
        }
        lockfiles_scanned += 1;
        for dep in parse_lockfile(file) {
            let Some(osv_eco) = map_osv_ecosystem(dep.ecosystem) else {
                continue;
            };
            let dep_raw_name = dep.name.clone();
            let osv_name = dep.osv_package.unwrap_or_else(|| dep.name.clone());
            let local_name = if matches!(dep.ecosystem, "go" | "maven") {
                osv_name.clone()
            } else {
                dep.name
            };
            let osv_version = normalize_osv_query_version(dep.ecosystem, &dep.version);
            if osv_name.is_empty() || osv_version.is_empty() {
                continue;
            }
            let target = QueryTarget {
                local_ecosystem: dep.ecosystem.to_string(),
                osv_ecosystem: osv_eco.to_string(),
                version_ecosystem: dep.ecosystem.to_string(),
                local_name,
                osv_name,
                local_version: dep.version,
                osv_version,
            };
            collector.record(
                target,
                dep.ecosystem,
                &dep_raw_name,
                TargetOrigin {
                    eligibility: dep.osv_eligibility,
                    registry_url: dep.registry_url.as_deref(),
                    extra_registry_urls: &dep.extra_registry_urls,
                    unlisted_os_distro: false,
                },
                policy,
            );
        }
    }

    let only_verified = policy.is_some_and(uirapia_core::OsvPrivacyPolicy::only_verified_public);
    (lockfiles_scanned, collector.finish(only_verified))
}

#[cfg(test)]
fn collect_query_targets(
    files: &[ScannedFile],
    policy: Option<&uirapia_core::OsvPrivacyPolicy>,
) -> (usize, Vec<QueryTarget>, usize, usize) {
    let (lockfiles_scanned, collected) = collect_workspace_query_plan(files, policy);
    (
        lockfiles_scanned,
        collected.targets,
        collected.skipped_non_public,
        collected.skipped_by_policy,
    )
}

fn query_osv_batches(
    agent: &Agent,
    base_url: &str,
    targets: &[QueryTarget],
) -> Result<Vec<(usize, Vec<String>)>, String> {
    let endpoint = format!("{base_url}/querybatch");
    let mut hits = Vec::new();

    for (chunk_idx, chunk) in targets.chunks(MAX_QUERY_BATCH_SIZE).enumerate() {
        let req_payload = OsvBatchRequest {
            queries: chunk
                .iter()
                .map(|t| OsvQueryItem {
                    package: OsvPackageRef {
                        name: &t.osv_name,
                        ecosystem: &t.osv_ecosystem,
                    },
                    version: &t.osv_version,
                })
                .collect(),
        };
        let body_json = serde_json::to_string(&req_payload)
            .map_err(|e| format!("failed serializing OSV batch request: {e}"))?;
        let mut resp = send_post_json(agent, &endpoint, body_json.as_str(), "OSV `/querybatch`")?;
        ensure_http_success(&resp, "OSV `/querybatch`")?;
        let resp_str = read_bounded_body(&mut resp, MAX_OSV_RESPONSE_BYTES, "OSV `/querybatch`")?;

        let parsed: OsvBatchResponse = serde_json::from_str(&resp_str)
            .map_err(|e| format!("invalid OSV `/querybatch` JSON: {e}"))?;

        let base_offset = chunk_idx * MAX_QUERY_BATCH_SIZE;
        for (rel_idx, res) in parsed.results.into_iter().enumerate() {
            if !res.vulns.is_empty() {
                let mut ids = Vec::with_capacity(res.vulns.len());
                for stub in res.vulns {
                    let valid_id = validate_osv_vuln_id(&stub.id)?;
                    ids.push(valid_id.to_string());
                }
                hits.push((base_offset + rel_idx, ids));
            }
        }
    }

    Ok(hits)
}

fn try_reserve_budget_bytes(total_bytes: &AtomicU64, max_total_bytes: u64, amount: u64) -> bool {
    let mut current = total_bytes.load(Ordering::Acquire);
    loop {
        let Some(next) = current.checked_add(amount) else {
            return false;
        };
        if next > max_total_bytes {
            return false;
        }
        match total_bytes.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

fn read_bounded_body_with_shared_budget<R: std::io::Read>(
    mut reader: R,
    per_req_cap: u64,
    total_bytes: &AtomicU64,
    max_total_bytes: u64,
    label: &str,
) -> Result<String, String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut req_bytes = 0u64;
    loop {
        let read_n = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("failed reading {label} response: {err}")),
        };
        let n_u64 = u64::try_from(read_n).unwrap_or(u64::MAX);
        req_bytes = req_bytes.saturating_add(n_u64);
        if req_bytes > per_req_cap {
            return Err(format!(
                "{label} response exceeded {per_req_cap} byte safety limit"
            ));
        }
        if !try_reserve_budget_bytes(total_bytes, max_total_bytes, n_u64) {
            return Err(format!(
                "cumulative OSV `/vulns` hydration exceeded {max_total_bytes} byte safety limit"
            ));
        }
        if let Some(slice) = chunk.get(..read_n) {
            buf.extend_from_slice(slice);
        }
    }
    String::from_utf8(buf).map_err(|e| format!("non-UTF-8 {label} response: {e}"))
}

fn fetch_single_vuln_with_budget(
    agent: &Agent,
    base_url: &str,
    id: &str,
    total_bytes: &AtomicU64,
    max_total_bytes: u64,
) -> Result<OsvVulnerability, String> {
    let valid_id = validate_osv_vuln_id(id)?;
    if total_bytes.load(Ordering::Acquire) >= max_total_bytes {
        return Err(format!(
            "cumulative OSV `/vulns` hydration exceeded {max_total_bytes} byte safety limit"
        ));
    }
    let url = format!("{base_url}/vulns/{valid_id}");
    let label = format!("OSV `/vulns/{valid_id}`");
    let mut resp = send_get(agent, &url, &label)?;
    ensure_http_success(&resp, &label)?;
    let body = read_bounded_body_with_shared_budget(
        resp.body_mut().as_reader(),
        MAX_OSV_RESPONSE_BYTES,
        total_bytes,
        max_total_bytes,
        &label,
    )?;
    serde_json::from_str::<OsvVulnerability>(&body)
        .map_err(|e| format!("invalid OSV `/vulns/{valid_id}` JSON: {e}"))
}

fn hydrate_vulnerabilities_with_limits(
    agent: &Agent,
    base_url: &str,
    vuln_ids: &BTreeSet<String>,
    max_ids: usize,
    max_total_bytes: u64,
) -> Result<BTreeMap<String, OsvVulnerability>, String> {
    if vuln_ids.len() > max_ids {
        return Err(format!(
            "OSV `/querybatch` returned {} unique vulnerability IDs exceeding {max_ids} safety limit",
            vuln_ids.len()
        ));
    }
    let ids_vec: Vec<&String> = vuln_ids.iter().collect();
    let total_hydrated_bytes = AtomicU64::new(0);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(HYDRATE_WORKER_THREADS)
        .build()
        .map_err(|e| format!("failed building OSV worker pool: {e}"))?;

    let results: Result<Vec<(String, OsvVulnerability)>, String> = pool.install(|| {
        ids_vec
            .par_iter()
            .map(|id| {
                let vuln = fetch_single_vuln_with_budget(
                    agent,
                    base_url,
                    id,
                    &total_hydrated_bytes,
                    max_total_bytes,
                )?;
                Ok(((*id).clone(), vuln))
            })
            .collect()
    });

    Ok(results?.into_iter().collect())
}

fn hydrate_vulnerabilities(
    agent: &Agent,
    base_url: &str,
    vuln_ids: &BTreeSet<String>,
) -> Result<BTreeMap<String, OsvVulnerability>, String> {
    hydrate_vulnerabilities_with_limits(
        agent,
        base_url,
        vuln_ids,
        MAX_UNIQUE_OSV_VULN_IDS,
        MAX_TOTAL_HYDRATED_BYTES,
    )
}

fn qualitative_severity(raw: &str) -> Option<Severity> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => Some(Severity::Critical),
        "HIGH" | "IMPORTANT" => Some(Severity::High),
        "MODERATE" | "MEDIUM" => Some(Severity::Medium),
        "LOW" | "NEGLIGIBLE" | "UNIMPORTANT" => Some(Severity::Low),
        _ => None,
    }
}

fn parse_severity_entry(entry: &OsvSeverityEntry) -> Option<(Option<String>, f64)> {
    let raw = entry.score.trim();
    if let Ok(num) = raw.parse::<f64>()
        && num.is_finite()
        && (0.0..=10.0).contains(&num)
    {
        return Some((None, num));
    }
    parse_cvss_base_score(raw).map(|score| (Some(raw.to_string()), score))
}

fn extract_osv_cvss(
    vuln: &OsvVulnerability,
    matched_affected: &[&OsvAffected],
) -> (Option<String>, Option<f64>) {
    let best_top = vuln
        .severity
        .iter()
        .filter_map(parse_severity_entry)
        .max_by(|a, b| a.1.total_cmp(&b.1));
    let best = best_top.or_else(|| {
        matched_affected
            .iter()
            .flat_map(|aff| aff.severity.iter())
            .filter_map(parse_severity_entry)
            .max_by(|a, b| a.1.total_cmp(&b.1))
    });
    match best {
        Some((vec, score)) => (vec, Some(score)),
        None => (None, None),
    }
}

fn parse_osv_severity_for_affected(
    vuln: &OsvVulnerability,
    matched_affected: &[&OsvAffected],
) -> Severity {
    if let Some(sev) = qualitative_severity(&vuln.database_specific.severity) {
        return sev;
    }

    if let Some(score) = extract_osv_cvss(vuln, matched_affected).1 {
        return cvss_score_to_severity(score);
    }

    if let Some(sev) = matched_affected
        .iter()
        .flat_map(|aff| {
            [
                aff.ecosystem_specific
                    .get("severity")
                    .and_then(serde_json::Value::as_str),
                aff.database_specific
                    .get("severity")
                    .and_then(serde_json::Value::as_str),
            ]
        })
        .flatten()
        .filter_map(qualitative_severity)
        .max()
    {
        return sev;
    }

    Severity::Medium
}

#[cfg_attr(not(test), allow(dead_code))]
fn parse_osv_severity(vuln: &OsvVulnerability) -> Severity {
    let all: Vec<&OsvAffected> = vuln.affected.iter().collect();
    parse_osv_severity_for_affected(vuln, &all)
}

fn parse_osv_cwe(vuln: &OsvVulnerability) -> Option<CweId> {
    for raw in &vuln.database_specific.cwe_ids {
        if let Some(digits) = raw.trim().strip_prefix("CWE-")
            && let Ok(num) = digits.parse::<u32>()
            && let Some(id) = CweId::new(num)
        {
            return Some(id);
        }
    }
    None
}

fn split_eco_release(eco: &str) -> (&str, Option<&str>) {
    match eco.split_once(':') {
        Some((base, rel)) if !rel.trim().is_empty() => (base.trim(), Some(rel.trim())),
        _ => (eco.trim(), None),
    }
}

fn osv_ecosystem_matches(aff_eco: &str, target_osv_eco: &str, target_local_eco: &str) -> bool {
    let aff_trimmed = aff_eco.trim();
    if aff_trimmed.is_empty() {
        return true;
    }
    if aff_trimmed.eq_ignore_ascii_case(target_osv_eco)
        || aff_trimmed.eq_ignore_ascii_case(target_local_eco)
    {
        return true;
    }
    let (a_base, a_rel) = split_eco_release(aff_trimmed);
    for candidate in [target_osv_eco, target_local_eco] {
        let (t_base, t_rel) = split_eco_release(candidate);
        if a_base.eq_ignore_ascii_case(t_base) && (a_rel.is_none() || t_rel.is_none()) {
            return true;
        }
    }
    false
}

fn osv_package_name_matches(aff_name: &str, target: &QueryTarget) -> bool {
    let norm_aff = aff_name.trim();
    if norm_aff.is_empty() {
        return false;
    }
    if norm_aff.eq_ignore_ascii_case(&target.osv_name)
        || norm_aff.eq_ignore_ascii_case(&target.local_name)
    {
        return true;
    }
    if target.local_ecosystem.eq_ignore_ascii_case("pypi")
        || target.osv_ecosystem.eq_ignore_ascii_case("pypi")
    {
        let p_aff = normalize_pep503_name(norm_aff);
        return p_aff == normalize_pep503_name(&target.osv_name)
            || p_aff == normalize_pep503_name(&target.local_name);
    }
    if target.local_ecosystem.eq_ignore_ascii_case("cargo")
        || target.osv_ecosystem.eq_ignore_ascii_case("crates.io")
    {
        let c_aff = norm_aff.to_ascii_lowercase().replace('_', "-");
        return c_aff == target.osv_name.to_ascii_lowercase().replace('_', "-")
            || c_aff == target.local_name.to_ascii_lowercase().replace('_', "-");
    }
    false
}

fn affected_matches_target(aff: &OsvAffected, target: &QueryTarget) -> bool {
    let Some(pkg) = &aff.package else {
        return true;
    };
    osv_ecosystem_matches(
        &pkg.ecosystem,
        &target.osv_ecosystem,
        &target.local_ecosystem,
    ) && osv_package_name_matches(&pkg.name, target)
}

fn push_unique_range(
    seen: &mut BTreeSet<AdvisoryVersionRange>,
    out: &mut Vec<AdvisoryVersionRange>,
    range: AdvisoryVersionRange,
    cap: usize,
) {
    if out.len() < cap && seen.insert(range.clone()) {
        out.push(range);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OsvEventKind {
    Introduced,
    LastAffected,
    Fixed,
    Limit,
}

const MAX_TOTAL_RANGES: usize = 1024;

fn same_event_version(ecosystem: &str, a: &str, b: &str) -> bool {
    match (a == "0", b == "0") {
        (true, true) => true,
        (true, false) | (false, true) => false,
        (false, false) => compare_ecosystem_versions(ecosystem, a, b) == std::cmp::Ordering::Equal,
    }
}

fn collect_normalized_osv_events(events: &[OsvEvent]) -> Vec<(String, OsvEventKind)> {
    let mut normalized = Vec::new();
    for ev in events {
        if let Some(raw_intro) = ev
            .introduced
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            normalized.push((raw_intro.to_string(), OsvEventKind::Introduced));
        }
        if let Some(raw_last) = ev
            .last_affected
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            normalized.push((raw_last.to_string(), OsvEventKind::LastAffected));
        }
        if let Some(raw_fixed) = ev.fixed.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            normalized.push((raw_fixed.to_string(), OsvEventKind::Fixed));
        }
        if let Some(raw_limit) = ev
            .limit
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "*")
        {
            normalized.push((raw_limit.to_string(), OsvEventKind::Limit));
        }
    }
    normalized
}

fn close_range_at_version(
    intro: Option<String>,
    rep_ver: &str,
    has_fixed: bool,
    has_last: bool,
    has_limit: bool,
) -> AdvisoryVersionRange {
    let (fixed, last_affected, limit) = if has_fixed {
        (Some(rep_ver.to_string()), None, None)
    } else if has_last {
        (None, Some(rep_ver.to_string()), None)
    } else if has_limit {
        (None, None, Some(rep_ver.to_string()))
    } else {
        (None, None, None)
    };
    AdvisoryVersionRange {
        introduced: intro,
        fixed,
        last_affected,
        limit,
    }
}

fn extract_ranges_from_range_obj(
    rng: &OsvRange,
    ecosystem: &str,
    seen: &mut BTreeSet<AdvisoryVersionRange>,
    out: &mut Vec<AdvisoryVersionRange>,
) -> bool {
    if rng.range_type.trim().eq_ignore_ascii_case("GIT") || out.len() >= MAX_TOTAL_RANGES {
        return false;
    }
    let mut normalized_events = collect_normalized_osv_events(&rng.events);
    let saw_events = !normalized_events.is_empty();
    let has_any_introduced = normalized_events
        .iter()
        .any(|(_, kind)| *kind == OsvEventKind::Introduced);

    normalized_events.sort_by(|(a_ver, _), (b_ver, _)| {
        (a_ver != "0")
            .cmp(&(b_ver != "0"))
            .then_with(|| compare_ecosystem_versions(ecosystem, a_ver, b_ver))
    });

    let mut current_introduced: Option<String> = None;
    let mut idx = 0usize;
    while let Some((rep_ver, _)) = normalized_events.get(idx).cloned() {
        let (mut has_intro, mut has_fixed, mut has_last, mut has_limit) =
            (false, false, false, false);
        while let Some((ver, kind)) = normalized_events.get(idx)
            && same_event_version(ecosystem, &rep_ver, ver)
        {
            match kind {
                OsvEventKind::Introduced => has_intro = true,
                OsvEventKind::Fixed => has_fixed = true,
                OsvEventKind::LastAffected => has_last = true,
                OsvEventKind::Limit => has_limit = true,
            }
            idx += 1;
        }

        let had_open_or_prefix = current_introduced.is_some() || !has_any_introduced;
        if had_open_or_prefix && (has_fixed || has_last || has_limit) {
            let intro = current_introduced.take();
            let range = close_range_at_version(intro, &rep_ver, has_fixed, has_last, has_limit);
            push_unique_range(seen, out, range, MAX_TOTAL_RANGES);
        }

        if has_intro && current_introduced.is_none() {
            if !had_open_or_prefix && (has_fixed || has_limit) {
                // Degenerate empty `[rep_ver, rep_ver)` interval cancels out without opening.
            } else if !had_open_or_prefix && has_last {
                push_unique_range(
                    seen,
                    out,
                    AdvisoryVersionRange {
                        introduced: Some(rep_ver.clone()),
                        fixed: None,
                        last_affected: Some(rep_ver),
                        limit: None,
                    },
                    MAX_TOTAL_RANGES,
                );
            } else {
                current_introduced = Some(rep_ver);
            }
        }
    }
    if let Some(intro) = current_introduced.take() {
        push_unique_range(
            seen,
            out,
            AdvisoryVersionRange {
                introduced: Some(intro),
                fixed: None,
                last_affected: None,
                limit: None,
            },
            MAX_TOTAL_RANGES,
        );
    }
    saw_events
}

fn extract_ranges_from_affected(
    affected: &[&OsvAffected],
    ecosystem: &str,
    installed_ver: &str,
) -> (Vec<AdvisoryVersionRange>, bool) {
    let mut all_ranges = Vec::new();
    let mut all_seen = BTreeSet::new();
    let mut saw_non_git_range_events = false;
    let inst_trimmed = installed_ver.trim();

    for aff in affected {
        if all_ranges.len() >= MAX_TOTAL_RANGES {
            break;
        }
        let mut aff_ranges = Vec::new();
        let mut aff_seen = BTreeSet::new();
        for rng in &aff.ranges {
            saw_non_git_range_events |=
                extract_ranges_from_range_obj(rng, ecosystem, &mut aff_seen, &mut aff_ranges);
        }
        if !aff.versions.is_empty() {
            if !inst_trimmed.is_empty()
                && let Some(matched_raw) = aff.versions.iter().find(|v| {
                    let vt = v.trim();
                    vt == inst_trimmed
                        || (!vt.is_empty()
                            && compare_ecosystem_versions(ecosystem, vt, inst_trimmed)
                                == std::cmp::Ordering::Equal)
                })
            {
                let ver_trimmed = matched_raw.trim();
                let already_covered = aff_ranges
                    .iter()
                    .any(|r| r.contains_version(ecosystem, ver_trimmed));
                if !already_covered {
                    push_unique_range(
                        &mut aff_seen,
                        &mut aff_ranges,
                        AdvisoryVersionRange {
                            introduced: Some(ver_trimmed.to_string()),
                            fixed: None,
                            last_affected: Some(ver_trimmed.to_string()),
                            limit: None,
                        },
                        MAX_TOTAL_RANGES,
                    );
                }
            }
            let mut added_exact = 0usize;
            for raw_ver in &aff.versions {
                if added_exact >= MAX_EXACT_VERSION_RANGES || aff_ranges.len() >= MAX_TOTAL_RANGES {
                    break;
                }
                let ver = raw_ver.trim();
                if ver.is_empty() {
                    continue;
                }
                let already_covered = aff_ranges
                    .iter()
                    .any(|r| r.contains_version(ecosystem, ver));
                if already_covered {
                    continue;
                }
                let prev_len = aff_ranges.len();
                push_unique_range(
                    &mut aff_seen,
                    &mut aff_ranges,
                    AdvisoryVersionRange {
                        introduced: Some(ver.to_string()),
                        fixed: None,
                        last_affected: Some(ver.to_string()),
                        limit: None,
                    },
                    MAX_TOTAL_RANGES,
                );
                if aff_ranges.len() > prev_len {
                    added_exact += 1;
                }
            }
        }
        for range in aff_ranges {
            push_unique_range(&mut all_seen, &mut all_ranges, range, MAX_TOTAL_RANGES);
        }
    }

    let saw_constraint = !all_ranges.is_empty() || saw_non_git_range_events;
    (all_ranges, saw_constraint)
}

#[cfg_attr(not(test), allow(dead_code))]
fn select_fixed_version(
    vuln: &OsvVulnerability,
    ecosystem: &str,
    installed_ver: &str,
) -> (Option<String>, bool) {
    let all: Vec<&OsvAffected> = vuln.affected.iter().collect();
    let (ranges, _) = extract_ranges_from_affected(&all, ecosystem, installed_ver);
    let best = ranges
        .iter()
        .filter(|range| range.contains_version(ecosystem, installed_ver))
        .filter_map(|range| {
            range
                .fixed
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .min_by(|a, b| compare_ecosystem_versions(ecosystem, a, b))
        .map(str::to_string);
    let has_fix = best.is_some();
    (best, has_fix)
}

fn collect_vuln_aliases(vuln: &OsvVulnerability, primary_cve: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for cand in std::iter::once(&vuln.id).chain(vuln.aliases.iter()) {
        let trimmed = cand.trim();
        if !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case(primary_cve)
            && seen.insert(trimmed.to_ascii_uppercase())
        {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn build_advisory_entry(target: &QueryTarget, vuln: &OsvVulnerability) -> Option<AdvisoryEntry> {
    let matched_affected: Vec<&OsvAffected> = vuln
        .affected
        .iter()
        .filter(|aff| affected_matches_target(aff, target))
        .collect();
    if !vuln.affected.is_empty() && matched_affected.is_empty() {
        return None;
    }

    let (mut ranges, saw_constraint) = extract_ranges_from_affected(
        &matched_affected,
        &target.version_ecosystem,
        &target.local_version,
    );
    let (fixed_version, has_fix) = if saw_constraint {
        let matching_ranges: Vec<&AdvisoryVersionRange> = ranges
            .iter()
            .filter(|range| {
                range.contains_version(&target.version_ecosystem, &target.local_version)
            })
            .collect();
        if matching_ranges.is_empty() {
            return None;
        }
        let best_fix = matching_ranges
            .iter()
            .filter_map(|range| {
                range
                    .fixed
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .min_by(|a, b| compare_ecosystem_versions(&target.version_ecosystem, a, b))
            .map(str::to_string);
        let has_fix = best_fix.is_some();
        (best_fix, has_fix)
    } else {
        // Scope `GIT`-only or unconstrained OSV hits strictly to the queried version so newer
        // upgraded releases are not falsely flagged on subsequent offline scans.
        let queried = target.local_version.trim();
        if !queried.is_empty() {
            ranges.push(AdvisoryVersionRange {
                introduced: Some(queried.to_string()),
                fixed: None,
                last_affected: Some(queried.to_string()),
                limit: None,
            });
        }
        (None, false)
    };

    let cve = vuln
        .aliases
        .iter()
        .find(|a| a.starts_with("CVE-"))
        .cloned()
        .unwrap_or_else(|| vuln.id.clone());
    let aliases = collect_vuln_aliases(vuln, &cve);
    let (cvss_vector, cvss_score) = extract_osv_cvss(vuln, &matched_affected);
    let raw_summary = if vuln.summary.trim().is_empty() {
        vuln.details.lines().next().unwrap_or("OSV advisory").trim()
    } else {
        vuln.summary.trim()
    };
    let clean_summary: String = raw_summary.chars().take(160).collect();
    let summary = if has_fix {
        clean_summary
    } else {
        format!("{clean_summary} (no upstream fix version published yet)")
    };

    Some(AdvisoryEntry {
        package: target.local_name.clone(),
        ecosystem: Some(target.local_ecosystem.clone()),
        fixed_version,
        ranges,
        cve,
        aliases,
        cwe: parse_osv_cwe(vuln),
        severity: parse_osv_severity_for_affected(vuln, &matched_affected),
        cvss_vector,
        cvss_score,
        epss: None,
        epss_percentile: None,
        kev: None,
        kev_date_added: None,
        kev_due_date: None,
        kev_ransomware_use: None,
        ssvc: None,
        summary,
    })
}

/// Bounded fuzz entry point exercising `OSV` vulnerability JSON deserialization, `affected`
/// package/ecosystem filtering, and interval matching across untrusted payloads.
#[doc(hidden)]
pub fn fuzz_osv_vuln_json(raw_json: &str) {
    let Ok(vuln) = serde_json::from_str::<OsvVulnerability>(raw_json) else {
        return;
    };
    let targets = [
        QueryTarget {
            local_ecosystem: "cargo".to_string(),
            osv_ecosystem: "crates.io".to_string(),
            version_ecosystem: "cargo".to_string(),
            local_name: "demo".to_string(),
            osv_name: "demo".to_string(),
            local_version: "1.2.3".to_string(),
            osv_version: "1.2.3".to_string(),
        },
        QueryTarget {
            local_ecosystem: "npm".to_string(),
            osv_ecosystem: "npm".to_string(),
            version_ecosystem: "npm".to_string(),
            local_name: "axios".to_string(),
            osv_name: "axios".to_string(),
            local_version: "0.31.2".to_string(),
            osv_version: "0.31.2".to_string(),
        },
        QueryTarget {
            local_ecosystem: "Debian:12".to_string(),
            osv_ecosystem: "Debian:12".to_string(),
            version_ecosystem: "Debian:12".to_string(),
            local_name: "openssl".to_string(),
            osv_name: "openssl".to_string(),
            local_version: "1:1.2.11.dfsg-2".to_string(),
            osv_version: "1:1.2.11.dfsg-2".to_string(),
        },
    ];
    for target in &targets {
        if let Some(entry) = build_advisory_entry(target, &vuln) {
            let _ = entry.matches_version(&target.version_ecosystem, &target.local_version);
            let _ = entry.effective_fixed_version(&target.version_ecosystem, &target.local_version);
        }
    }
}

/// Validates configured `OSV.dev`, `EPSS`, `KEV`, and `Vulnrichment` sync URLs offline without
/// issuing any network requests.
pub fn validate_advisory_sync_urls(opts: &AdvisorySyncOptions<'_>) -> Result<(), String> {
    resolve_sync_urls(opts, DEFAULT_OSV_API_URL).map(|_| ())
}

/// Computes the deterministic offline `OSV.dev` query plan for workspace lockfiles without making
/// any network requests.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{LineIndex, ScannedFile};
/// use uirapia_sca::{OsvQueryProvenance, plan_osv_sync};
///
/// let cargo = "[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
/// let files = vec![ScannedFile {
///     abs_path: PathBuf::from("Cargo.lock"),
///     rel_path: PathBuf::from("Cargo.lock"),
///     line_index: LineIndex::new(cargo),
///     content: cargo.to_string(),
/// }];
/// let plan = plan_osv_sync(&files, None);
/// assert!(plan.dry_run);
/// assert_eq!(plan.unique_packages_queried, 1);
/// assert_eq!(plan.queries[0].provenance, OsvQueryProvenance::VerifiedPublic);
/// ```
#[must_use]
pub fn plan_osv_sync(
    files: &[ScannedFile],
    privacy_policy: Option<&uirapia_core::OsvPrivacyPolicy>,
) -> OsvQueryPlan {
    let only_verified =
        privacy_policy.is_some_and(uirapia_core::OsvPrivacyPolicy::only_verified_public);
    let (lockfiles_scanned, collected) = collect_workspace_query_plan(files, privacy_policy);
    build_osv_query_plan("workspace", lockfiles_scanned, only_verified, collected)
}

/// Queries `OSV.dev` (or a custom `OSV` v1 mirror) for all lockfile dependencies in `files`,
/// enriching matched `CVE`s with `FIRST.org` `EPSS` and `CISA KEV` telemetry when enabled.
pub fn sync_osv_advisories_with_options(
    files: &[ScannedFile],
    opts: &AdvisorySyncOptions<'_>,
) -> Result<OsvSyncReport, String> {
    let (lockfiles_scanned, collected) = collect_workspace_query_plan(files, opts.privacy_policy);
    execute_osv_sync(
        lockfiles_scanned,
        &collected.targets,
        collected.skipped_non_public,
        collected.skipped_by_policy,
        opts,
    )
}

/// Queries `OSV.dev` (or a custom `OSV` v1 mirror) for all lockfile dependencies in `files`
/// and returns normalized [`AdvisoryEntry`] records ready to serialize for `--advisory-db`.
pub fn sync_osv_advisories(
    files: &[ScannedFile],
    api_url: Option<&str>,
) -> Result<OsvSyncReport, String> {
    sync_osv_advisories_with_options(
        files,
        &AdvisorySyncOptions {
            osv_api_url: api_url,
            ..Default::default()
        },
    )
}

fn is_valid_os_version_suffix(suffix: &str) -> bool {
    let bytes = suffix.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes.first().is_some_and(u8::is_ascii_digit)
        && bytes.last().is_some_and(u8::is_ascii_digit)
        && bytes.iter().all(|b| b.is_ascii_digit() || *b == b'.')
        && !suffix.contains("..")
}

pub(crate) fn is_allowed_osv_os_distro(distro: &str) -> bool {
    matches!(
        distro,
        "Alpine" | "Wolfi" | "Chainguard" | "Debian" | "Ubuntu"
    ) || distro
        .strip_prefix("Alpine:v")
        .or_else(|| distro.strip_prefix("Debian:"))
        .or_else(|| distro.strip_prefix("Ubuntu:"))
        .is_some_and(is_valid_os_version_suffix)
}

fn collect_image_query_plan(
    archive_path: &Path,
    privacy_policy: Option<&uirapia_core::OsvPrivacyPolicy>,
) -> Result<(usize, CollectedQueryPlan), String> {
    let inventory = crate::oci_image::scan_oci_image_packages_for_sync(archive_path)?;
    let mut collector = QueryTargetCollector::default();
    for dep in inventory.packages {
        let dep_raw_name = dep.name.clone();
        let mut dep_elig = dep.osv_eligibility;
        let mut dep_reg_url = dep.registry_url;
        let mut dep_extra_urls = dep.extra_registry_urls;
        let mut unlisted_os_distro = false;
        let (local_ecosystem, osv_ecosystem, version_ecosystem, local_name, osv_name) =
            if matches!(dep.ecosystem, "apk" | "deb") {
                let distro = inventory.os_distro.clone().unwrap_or_else(|| {
                    if dep.ecosystem == "apk" {
                        "Alpine".to_string()
                    } else {
                        "Debian".to_string()
                    }
                });
                if !is_allowed_osv_os_distro(&distro) {
                    dep_elig = crate::lockfiles::OsvQueryEligibility::NonPublicLocalOrPrivate;
                    dep_reg_url = None;
                    dep_extra_urls.clear();
                    unlisted_os_distro = true;
                }
                let ver_eco = if crate::advisories::is_os_ecosystem(&distro) {
                    distro.clone()
                } else {
                    dep.ecosystem.to_string()
                };
                let query_name = dep.osv_package.unwrap_or_else(|| dep.name.clone());
                (
                    distro.clone(),
                    distro,
                    ver_eco,
                    query_name.clone(),
                    query_name,
                )
            } else if let Some(osv_eco) = map_osv_ecosystem(dep.ecosystem) {
                let query_name = dep.osv_package.unwrap_or_else(|| dep.name.clone());
                let local_name = if matches!(dep.ecosystem, "go" | "maven") {
                    query_name.clone()
                } else {
                    dep.name
                };
                (
                    dep.ecosystem.to_string(),
                    osv_eco.to_string(),
                    dep.ecosystem.to_string(),
                    local_name,
                    query_name,
                )
            } else {
                continue;
            };
        let osv_version = normalize_osv_query_version(dep.ecosystem, &dep.version);
        if local_name.is_empty() || osv_name.is_empty() || osv_version.is_empty() {
            continue;
        }
        let target = QueryTarget {
            local_ecosystem,
            osv_ecosystem,
            version_ecosystem,
            local_name,
            osv_name,
            local_version: dep.version,
            osv_version,
        };
        collector.record(
            target,
            dep.ecosystem,
            &dep_raw_name,
            TargetOrigin {
                eligibility: dep_elig,
                registry_url: dep_reg_url.as_deref(),
                extra_registry_urls: &dep_extra_urls,
                unlisted_os_distro,
            },
            privacy_policy,
        );
    }
    let only_verified =
        privacy_policy.is_some_and(uirapia_core::OsvPrivacyPolicy::only_verified_public);
    Ok((inventory.layers_scanned, collector.finish(only_verified)))
}

/// Computes the deterministic offline `OSV.dev` query plan for an OCI / `docker save` container
/// archive without making any network requests.
pub fn plan_image_osv_sync(
    archive_path: &Path,
    privacy_policy: Option<&uirapia_core::OsvPrivacyPolicy>,
) -> Result<OsvQueryPlan, String> {
    let only_verified =
        privacy_policy.is_some_and(uirapia_core::OsvPrivacyPolicy::only_verified_public);
    let (layers_scanned, collected) = collect_image_query_plan(archive_path, privacy_policy)?;
    Ok(build_osv_query_plan(
        "image",
        layers_scanned,
        only_verified,
        collected,
    ))
}

/// Inventories packages from an OCI / `docker save` container archive and queries `OSV.dev`
/// plus optional `EPSS`/`KEV` feeds for allowlisted OS (`Alpine`, `Alpine:v*`, `Wolfi`,
/// `Chainguard`, `Debian`, `Debian:*`, `Ubuntu`, `Ubuntu:*`) and application dependencies.
///
/// Packages from unknown/custom `/etc/os-release` `ID=` values and non-public container package
/// origins (`node_modules/*/package.json`, `node_modules/.package-lock.json`, PEP 610
/// `*.dist-info/direct_url.json`) are classified as non-public and withheld from `OSV.dev` while
/// remaining in local `CycloneDX` SBOMs and offline scans.
pub fn sync_image_osv_advisories_with_options(
    archive_path: &Path,
    opts: &AdvisorySyncOptions<'_>,
) -> Result<OsvSyncReport, String> {
    let (layers_scanned, collected) = collect_image_query_plan(archive_path, opts.privacy_policy)?;
    execute_osv_sync(
        layers_scanned,
        &collected.targets,
        collected.skipped_non_public,
        collected.skipped_by_policy,
        opts,
    )
}

/// Inventories packages from an OCI / `docker save` container archive and queries `OSV.dev`
/// for OS (`apk`/`deb`) and application dependencies cleanly.
pub fn sync_image_osv_advisories(
    archive_path: &Path,
    api_url: Option<&str>,
) -> Result<OsvSyncReport, String> {
    sync_image_osv_advisories_with_options(
        archive_path,
        &AdvisorySyncOptions {
            osv_api_url: api_url,
            ..Default::default()
        },
    )
}

fn merge_ranged_advisory(
    existing: &mut AdvisoryEntry,
    incoming: &mut AdvisoryEntry,
    version_ecosystem: &str,
) {
    for range in incoming.ranges.drain(..) {
        if !existing.ranges.contains(&range) {
            existing.ranges.push(range);
        }
    }
    for alias in incoming.aliases.drain(..) {
        if !existing
            .aliases
            .iter()
            .any(|a| a.eq_ignore_ascii_case(&alias))
        {
            existing.aliases.push(alias);
        }
    }
    match (&existing.fixed_version, &incoming.fixed_version) {
        (None, Some(new_fix)) => existing.fixed_version = Some(new_fix.clone()),
        (Some(old_fix), Some(new_fix))
            if compare_ecosystem_versions(version_ecosystem, new_fix, old_fix)
                == std::cmp::Ordering::Less =>
        {
            existing.fixed_version = Some(new_fix.clone());
        }
        _ => {}
    }
    existing.severity = existing.severity.max(incoming.severity);
    existing.cwe = existing.cwe.or(incoming.cwe);
    if let Some(new_score) = incoming.cvss_score
        && existing.cvss_score.is_none_or(|old| new_score > old)
    {
        existing.cvss_score = Some(new_score);
        existing.cvss_vector.clone_from(&incoming.cvss_vector);
    }
    if let Some(incoming_ssvc) = incoming.ssvc {
        existing.ssvc = Some(match existing.ssvc {
            Some(old) => old.merged_with(incoming_ssvc),
            None => incoming_ssvc,
        });
    }
}

fn execute_osv_sync(
    lockfiles_scanned: usize,
    targets: &[QueryTarget],
    skipped_non_public_packages: usize,
    skipped_by_policy_packages: usize,
    opts: &AdvisorySyncOptions<'_>,
) -> Result<OsvSyncReport, String> {
    let urls = resolve_sync_urls(opts, DEFAULT_OSV_API_URL)?;
    if targets.is_empty() {
        return Ok(OsvSyncReport {
            lockfiles_scanned,
            unique_packages_queried: 0,
            skipped_non_public_packages,
            skipped_by_policy_packages,
            epss_enriched_count: 0,
            kev_enriched_count: 0,
            ssvc_enriched_count: 0,
            epss_status: urls.status_for_epss(0),
            kev_status: urls.status_for_kev(0),
            ssvc_status: urls.status_for_ssvc(0),
            advisories: Vec::new(),
        });
    }

    let agent = build_http_agent();
    let batch_hits = query_osv_batches(&agent, &urls.osv, targets)?;
    let unique_ids = collect_unique_vuln_ids(&batch_hits, MAX_UNIQUE_OSV_VULN_IDS)?;

    if unique_ids.is_empty() {
        return Ok(OsvSyncReport {
            lockfiles_scanned,
            unique_packages_queried: targets.len(),
            skipped_non_public_packages,
            skipped_by_policy_packages,
            epss_enriched_count: 0,
            kev_enriched_count: 0,
            ssvc_enriched_count: 0,
            epss_status: urls.status_for_epss(0),
            kev_status: urls.status_for_kev(0),
            ssvc_status: urls.status_for_ssvc(0),
            advisories: Vec::new(),
        });
    }

    let hydrated = hydrate_vulnerabilities(&agent, &urls.osv, &unique_ids)?;
    let mut seen_entries = BTreeSet::new();
    let mut ranged_entry_idx: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    let mut advisories: Vec<AdvisoryEntry> = Vec::new();

    for (target_idx, ids) in batch_hits {
        let Some(target) = targets.get(target_idx) else {
            continue;
        };
        for id in ids {
            let Some(vuln) = hydrated.get(&id) else {
                continue;
            };
            let Some(mut entry) = build_advisory_entry(target, vuln) else {
                continue;
            };
            if !entry.ranges.is_empty() {
                let ranged_key = (
                    entry.ecosystem.clone().unwrap_or_default(),
                    entry.package.clone(),
                    entry.cve.clone(),
                );
                if let Some(&idx) = ranged_entry_idx.get(&ranged_key)
                    && let Some(existing) = advisories.get_mut(idx)
                {
                    merge_ranged_advisory(existing, &mut entry, &target.version_ecosystem);
                    continue;
                }
                let idx = advisories.len();
                ranged_entry_idx.insert(ranged_key, idx);
                advisories.push(entry);
                continue;
            }
            let dedup_key = (
                entry.ecosystem.clone().unwrap_or_default(),
                entry.package.clone(),
                entry.cve.clone(),
                entry.fixed_version.clone(),
            );
            if seen_entries.insert(dedup_key) {
                advisories.push(entry);
            }
        }
    }

    let (epss_enriched_count, kev_enriched_count) = enrich_advisories_with_epss_and_kev(
        &agent,
        &mut advisories,
        urls.epss.as_deref(),
        urls.kev.as_deref(),
    )?;
    let ssvc_enriched_count =
        enrich_advisories_with_vulnrichment(&agent, &mut advisories, urls.vulnrichment.as_deref())?;

    Ok(OsvSyncReport {
        lockfiles_scanned,
        unique_packages_queried: targets.len(),
        skipped_non_public_packages,
        skipped_by_policy_packages,
        epss_enriched_count,
        kev_enriched_count,
        ssvc_enriched_count,
        epss_status: urls.status_for_epss(epss_enriched_count),
        kev_status: urls.status_for_kev(kev_enriched_count),
        ssvc_status: urls.status_for_ssvc(ssvc_enriched_count),
        advisories,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::thread;

    use uirapia_core::LineIndex;

    use super::*;

    fn mem_file(rel: &str, content: &str) -> ScannedFile {
        ScannedFile {
            abs_path: PathBuf::from(rel),
            rel_path: PathBuf::from(rel),
            content: content.to_string(),
            line_index: LineIndex::new(content),
        }
    }

    fn accept_with_timeout(
        listener: &TcpListener,
        timeout: Duration,
    ) -> Option<std::net::TcpStream> {
        let _ = listener.set_nonblocking(true);
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(timeout));
                    return Some(stream);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        return None;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return None,
            }
        }
    }

    #[test]
    fn rejects_plaintext_remote_http_osv_url() {
        let res = sync_osv_advisories(&[], Some("http://example.com/v1"));
        assert!(res.is_err());
    }

    #[test]
    fn syncs_go_and_npm_advisories_against_mock_local_osv_server() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let handle = thread::spawn(move || {
            for _ in 0..3 {
                let Some(mut stream) = accept_with_timeout(&listener, Duration::from_secs(2))
                else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let first_line = req.lines().next().unwrap_or("");
                let body = if first_line.starts_with("POST /v1/querybatch") {
                    r#"{"results":[{"vulns":[{"id":"GO-2026-1"}]},{"vulns":[{"id":"GHSA-ax1"}]}]}"#
                } else if first_line.contains("/v1/vulns/GHSA-ax1") {
                    r#"{"id":"GHSA-ax1","aliases":["CVE-2026-44494"],"summary":"MitM gadget","database_specific":{"severity":"HIGH","cwe_ids":["CWE-1321"]},"affected":[{"ranges":[{"events":[{"fixed":"0.31.1"},{"fixed":"1.16.0"}]}]}]}"#
                } else {
                    r#"{"id":"GO-2026-1","aliases":["CVE-2026-33186"],"summary":"gRPC path auth bypass","database_specific":{"severity":"CRITICAL","cwe_ids":["CWE-285"]},"affected":[{"ranges":[{"events":[{"fixed":"1.79.3"}]}]}]}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let pkg_lock = "{\n  \"packages\": {\n    \"node_modules/axios\": { \"version\": \"1.13.2\" }\n  }\n}\n";
        let go_mod = "module demo\nrequire (\n\tgoogle.golang.org/grpc v1.76.0\n)\n";
        let files = vec![
            mem_file("package-lock.json", pkg_lock),
            mem_file("go.mod", go_mod),
        ];
        let url = format!("http://{addr}/v1");
        let report_res = sync_osv_advisories(&files, Some(&url));
        let _ = handle.join();
        assert!(report_res.is_ok());
        let Ok(report) = report_res else {
            return;
        };
        assert_eq!(report.lockfiles_scanned, 2);
        assert_eq!(report.unique_packages_queried, 2);
        assert_eq!(report.advisories.len(), 2);

        let axios = report.advisories.iter().find(|a| a.package == "axios");
        let grpc = report
            .advisories
            .iter()
            .find(|a| a.package == "google.golang.org/grpc");
        assert!(axios.is_some());
        assert!(grpc.is_some());
        if let Some(a) = axios {
            assert_eq!(a.fixed_version.as_deref(), Some("1.16.0"));
            assert_eq!(a.cve, "CVE-2026-44494");
            assert_eq!(a.severity, Severity::High);
        }
        if let Some(g) = grpc {
            assert_eq!(g.fixed_version.as_deref(), Some("1.79.3"));
            assert_eq!(g.cve, "CVE-2026-33186");
            assert_eq!(g.severity, Severity::Critical);
        }
    }

    fn spawn_mock_image_osv_server(listener: TcpListener) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            for _ in 0..2 {
                let Some(mut stream) = accept_with_timeout(&listener, Duration::from_secs(2))
                else {
                    break;
                };
                let Ok(cloned) = stream.try_clone() else {
                    break;
                };
                let mut reader = std::io::BufReader::new(cloned);
                let mut header_block = String::new();
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if std::io::BufRead::read_line(&mut reader, &mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                    header_block.push_str(&line);
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                }
                let mut body_buf = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body_buf);
                }
                let req_body = String::from_utf8_lossy(&body_buf);
                let body = if header_block.contains("POST /v1/querybatch") {
                    assert!(req_body.contains("Alpine:v3.20"), "got body: {req_body}");
                    r#"{"results":[{"vulns":[{"id":"OSV-2025-9999"}]}]}"#
                } else if header_block.contains("GET /v1/vulns/OSV-2025-9999") {
                    r#"{"id":"OSV-2025-9999","aliases":["CVE-2025-9999"],"summary":"Test zlib alpine issue","database_specific":{"severity":"HIGH","cwe_ids":["CWE-120"]},"affected":[{"ranges":[{"events":[{"fixed":"1.3.1-r5"}]}]}]}"#
                } else {
                    "{}"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        })
    }

    #[test]
    fn sync_image_osv_advisories_queries_alpine_and_roundtrips_scan() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let handle = spawn_mock_image_osv_server(listener);

        let layer = crate::tests::build_tar_bytes(&[
            (
                "etc/os-release",
                b'0',
                b"ID=alpine\nVERSION_ID=3.20.3\n",
                "",
            ),
            ("lib/apk/db/installed", b'0', b"P:zlib\nV:1.3.1-r1\n\n", ""),
        ]);
        let manifest = br#"[{"Config":"cfg.json","RepoTags":["alpine:3.20"],"Layers":["l1.tar"]}]"#;
        let cfg = br#"{"config":{"Cmd":["/bin/sh"]}}"#;
        let outer = crate::tests::build_tar_bytes(&[
            ("l1.tar", b'0', &layer, ""),
            ("cfg.json", b'0', cfg, ""),
            ("manifest.json", b'0', manifest, ""),
        ]);

        let Ok(archive_tmp) = tempfile::NamedTempFile::new() else {
            return;
        };
        assert!(std::fs::write(archive_tmp.path(), outer).is_ok());

        let url = format!("http://{addr}/v1");
        let sync_res = sync_image_osv_advisories(archive_tmp.path(), Some(&url));
        assert!(sync_res.is_ok(), "image osv sync failed: {sync_res:?}");
        let Ok(sync_report) = sync_res else { return };
        assert!(sync_report.unique_packages_queried > 0);
        assert_ne!(sync_report.advisories.len(), 0);
        let _ = handle.join();
        assert_eq!(sync_report.lockfiles_scanned, 1);
        assert_eq!(sync_report.unique_packages_queried, 1);
        assert_eq!(sync_report.advisories.len(), 1);
        assert_eq!(
            sync_report
                .advisories
                .first()
                .and_then(|a| a.ecosystem.as_deref()),
            Some("Alpine:v3.20")
        );

        let Ok(db_tmp) = tempfile::NamedTempFile::new() else {
            return;
        };
        let db_json = serde_json::to_string_pretty(&sync_report.advisories).unwrap_or_default();
        assert!(std::fs::write(db_tmp.path(), db_json).is_ok());

        let rescan = crate::scan_oci_image_archive_with_visitor(
            archive_tmp.path(),
            Some(db_tmp.path()),
            |_, _, _| Vec::new(),
        );
        assert!(rescan.is_ok());
        let Ok(ok) = rescan else {
            return;
        };
        assert!(
            ok.sca_findings
                .iter()
                .any(|f| f.message.contains("CVE-2025-9999"))
        );
    }

    #[test]
    fn syncs_bun_lock_npm_advisories_against_mock_local_osv_server() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let handle = thread::spawn(move || {
            for _ in 0..2 {
                let Some(mut stream) = accept_with_timeout(&listener, Duration::from_secs(2))
                else {
                    break;
                };
                let Ok(cloned) = stream.try_clone() else {
                    break;
                };
                let mut reader = std::io::BufReader::new(cloned);
                let mut header_block = String::new();
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if std::io::BufRead::read_line(&mut reader, &mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                    header_block.push_str(&line);
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                }
                let mut body_buf = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body_buf);
                }
                let req_body = String::from_utf8_lossy(&body_buf);
                let body = if header_block.contains("POST /v1/querybatch") {
                    assert!(req_body.contains("\"@grpc/grpc-js\""));
                    assert!(req_body.contains("\"ecosystem\":\"npm\""));
                    r#"{"results":[{"vulns":[{"id":"GHSA-bun-1"}]}]}"#
                } else {
                    r#"{"id":"GHSA-bun-1","aliases":["CVE-2026-48068"],"summary":"gRPC DoS","database_specific":{"severity":"HIGH","cwe_ids":["CWE-400"]},"affected":[{"ranges":[{"events":[{"fixed":"1.14.4"}]}]}]}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let bun_lock = "{\n  // JSONC lockfile\n  \"lockfileVersion\": 1,\n  \"packages\": {\n    \"@grpc/grpc-js\": [\"@grpc/grpc-js@1.14.0\", \"\", {}, \"sha512-ok\",],\n  },\n}\n";
        let files = vec![mem_file("bun.lock", bun_lock)];
        let url = format!("http://{addr}/v1");
        let report_res = sync_osv_advisories(&files, Some(&url));
        let _ = handle.join();
        assert!(report_res.is_ok());
        if let Ok(report) = report_res {
            assert_eq!(report.lockfiles_scanned, 1);
            assert_eq!(report.unique_packages_queried, 1);
            assert_eq!(report.advisories.len(), 1);
            assert_eq!(
                report.advisories.first().map(|a| a.package.as_str()),
                Some("@grpc/grpc-js")
            );
            assert_eq!(
                report.advisories.first().map(|a| a.cve.as_str()),
                Some("CVE-2026-48068")
            );
        }
    }

    fn parse_test_vuln(json: &str) -> OsvVulnerability {
        serde_json::from_str(json).unwrap_or_else(|_| OsvVulnerability {
            id: "ERR".to_string(),
            aliases: Vec::new(),
            summary: String::new(),
            details: String::new(),
            severity: Vec::new(),
            database_specific: OsvDbSpecific::default(),
            affected: Vec::new(),
        })
    }

    #[test]
    fn parse_osv_severity_handles_cvss_v3_v4_numeric_max_and_ecosystem_fallback() {
        let rustsec = parse_test_vuln(
            r#"{"id":"RUSTSEC-2026-0001","severity":[{"score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}"#,
        );
        assert_eq!(parse_osv_severity(&rustsec), Severity::Critical);

        let pysec = parse_test_vuln(
            r#"{"id":"PYSEC-2026-0001","severity":[{"score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]}"#,
        );
        assert_eq!(parse_osv_severity(&pysec), Severity::High);

        let go_v4_crit = parse_test_vuln(
            r#"{"id":"GO-2026-9001","severity":[{"score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]}"#,
        );
        assert_eq!(parse_osv_severity(&go_v4_crit), Severity::Critical);

        let v4_low = parse_test_vuln(
            r#"{"id":"GO-2026-9002","severity":[{"score":"CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"}]}"#,
        );
        assert_eq!(parse_osv_severity(&v4_low), Severity::Low);

        let numeric_float = parse_test_vuln(r#"{"id":"OSV-NUM","severity":[{"score":"8.2"}]}"#);
        assert_eq!(parse_osv_severity(&numeric_float), Severity::High);

        let multi_max = parse_test_vuln(
            r#"{"id":"OSV-MAX","severity":[{"score":"3.1"},{"score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]}"#,
        );
        assert_eq!(parse_osv_severity(&multi_max), Severity::Critical);

        let eco_fallback = parse_test_vuln(
            r#"{"id":"OSV-ECO","affected":[{"ecosystem_specific":{"severity":"CRITICAL"}}]}"#,
        );
        assert_eq!(parse_osv_severity(&eco_fallback), Severity::Critical);

        let hostile_non_str = parse_test_vuln(
            r#"{"id":"OSV-BAD","affected":[{"ecosystem_specific":{"severity":123},"database_specific":{"severity":["HIGH"]}}]}"#,
        );
        assert_eq!(parse_osv_severity(&hostile_non_str), Severity::Medium);
    }

    #[test]
    fn select_fixed_version_honors_ecosystem_ordering_for_debian_epochs_tildes_and_alpine() {
        let deb_epoch = parse_test_vuln(
            r#"{"id":"DEB-1","affected":[{"ranges":[{"events":[{"fixed":"1:1.2.11.dfsg-1"},{"fixed":"1:1.2.11.dfsg-10"},{"fixed":"1:1.2.11.dfsg-4"}]}]}]}"#,
        );
        assert_eq!(
            select_fixed_version(&deb_epoch, "Debian:12", "1:1.2.11.dfsg-2"),
            (Some("1:1.2.11.dfsg-4".to_string()), true)
        );
        assert_eq!(
            select_fixed_version(&deb_epoch, "deb", "1:1.2.11.dfsg-10"),
            (None, false)
        );

        let deb_tilde = parse_test_vuln(
            r#"{"id":"DEB-2","affected":[{"ranges":[{"events":[{"fixed":"3.0.13-1~deb12u0"},{"fixed":"3.0.13-1~deb12u2"}]}]}]}"#,
        );
        assert_eq!(
            select_fixed_version(&deb_tilde, "Debian:12", "3.0.13-1~deb12u1"),
            (Some("3.0.13-1~deb12u2".to_string()), true)
        );

        let apk_rev = parse_test_vuln(
            r#"{"id":"APK-1","affected":[{"ranges":[{"events":[{"fixed":"1.3.1-r0"},{"fixed":"1.3.1-r10"},{"fixed":"1.3.1-r5"}]}]}]}"#,
        );
        assert_eq!(
            select_fixed_version(&apk_rev, "Alpine:v3.20", "1.3.1-r1"),
            (Some("1.3.1-r5".to_string()), true)
        );
    }

    #[test]
    fn syncs_rustsec_critical_cvss_vector_without_downgrade_to_medium() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let handle = thread::spawn(move || {
            for _ in 0..2 {
                let Some(mut stream) = accept_with_timeout(&listener, Duration::from_secs(2))
                else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let body = if req.starts_with("POST /v1/querybatch") {
                    r#"{"results":[{"vulns":[{"id":"RUSTSEC-2026-0001"}]}]}"#
                } else {
                    r#"{"id":"RUSTSEC-2026-0001","aliases":["CVE-2026-0001"],"summary":"Critical RCE","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"affected":[{"ranges":[{"events":[{"fixed":"2.0.0"}]}]}]}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let cargo_lock = "[[package]]\nname = \"demo-crate\"\nversion = \"1.5.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        let files = vec![mem_file("Cargo.lock", cargo_lock)];
        let url = format!("http://{addr}/v1");
        let res = sync_osv_advisories(&files, Some(&url));
        let _ = handle.join();
        assert!(res.is_ok());
        if let Ok(report) = res {
            assert_eq!(report.advisories.len(), 1);
            assert_eq!(
                report.advisories.first().map(|a| a.severity),
                Some(Severity::Critical)
            );
            assert_eq!(
                report
                    .advisories
                    .first()
                    .and_then(|a| a.fixed_version.as_deref()),
                Some("2.0.0")
            );
        }
    }

    fn npm_target(name: &str, ver: &str) -> QueryTarget {
        QueryTarget {
            local_ecosystem: "npm".to_string(),
            osv_ecosystem: "npm".to_string(),
            version_ecosystem: "npm".to_string(),
            local_name: name.to_string(),
            osv_name: name.to_string(),
            local_version: ver.to_string(),
            osv_version: ver.to_string(),
        }
    }

    #[test]
    fn build_advisory_entry_filters_packages_and_disjoint_branch_intervals() {
        let multi_branch = parse_test_vuln(
            r#"{
                "id":"GHSA-ax1",
                "aliases":["CVE-2026-44494"],
                "summary":"Multi-branch SSRF",
                "affected":[{
                    "package":{"ecosystem":"npm","name":"axios"},
                    "ranges":[{"type":"SEMVER","events":[
                        {"introduced":"0.1.0"},{"fixed":"0.31.1"},
                        {"introduced":"1.0.0"},{"fixed":"1.16.0"}
                    ]}]
                }]
            }"#,
        );
        assert!(build_advisory_entry(&npm_target("axios", "0.31.2"), &multi_branch).is_none());
        let v0 = build_advisory_entry(&npm_target("axios", "0.30.0"), &multi_branch);
        assert!(v0.is_some());
        if let Some(entry) = v0 {
            assert_eq!(entry.fixed_version.as_deref(), Some("0.31.1"));
            assert_eq!(entry.ranges.len(), 2);
        }
        let v1 = build_advisory_entry(&npm_target("axios", "1.15.0"), &multi_branch);
        assert!(v1.is_some());
        if let Some(entry) = v1 {
            assert_eq!(entry.fixed_version.as_deref(), Some("1.16.0"));
            assert_eq!(entry.ranges.len(), 2);
        }

        let multi_pkg = parse_test_vuln(
            r#"{
                "id":"GHSA-shared",
                "aliases":["CVE-2026-50000"],
                "summary":"Shared advisory",
                "affected":[
                    {
                        "package":{"ecosystem":"npm","name":"other-pkg"},
                        "ecosystem_specific":{"severity":"CRITICAL"},
                        "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"9.9.9"}]}]
                    },
                    {
                        "package":{"ecosystem":"PyPI","name":"axios"},
                        "ecosystem_specific":{"severity":"HIGH"},
                        "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"8.8.8"}]}]
                    },
                    {
                        "package":{"ecosystem":"npm","name":"axios"},
                        "ecosystem_specific":{"severity":"LOW"},
                        "ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.0"}]}]
                    }
                ]
            }"#,
        );
        let filtered = build_advisory_entry(&npm_target("axios", "1.1.0"), &multi_pkg);
        assert!(filtered.is_some());
        if let Some(entry) = filtered {
            assert_eq!(entry.fixed_version.as_deref(), Some("1.2.0"));
            assert_eq!(entry.severity, Severity::Low);
            assert_eq!(entry.ranges.len(), 1);
        }
        assert!(build_advisory_entry(&npm_target("unrelated", "1.0.0"), &multi_pkg).is_none());

        let deb_vuln = parse_test_vuln(
            r#"{"id":"DEB-11","affected":[{"package":{"ecosystem":"Debian:11","name":"openssl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.1.1w-0+deb11u2"}]}]}]}"#,
        );
        let deb12_target = QueryTarget {
            local_ecosystem: "Debian:12".to_string(),
            osv_ecosystem: "Debian:12".to_string(),
            version_ecosystem: "Debian:12".to_string(),
            local_name: "openssl".to_string(),
            osv_name: "openssl".to_string(),
            local_version: "3.0.10-1~deb12u1".to_string(),
            osv_version: "3.0.10-1~deb12u1".to_string(),
        };
        assert!(build_advisory_entry(&deb12_target, &deb_vuln).is_none());
    }

    #[test]
    fn osv_range_parser_handles_git_last_affected_versions_unpatched_and_normalization() {
        let git_plus_versions = parse_test_vuln(
            r#"{
                "id":"PYSEC-2026-10",
                "summary":"Git ignored, exact versions enforced",
                "affected":[{
                    "package":{"ecosystem":"PyPI","name":"zope.interface"},
                    "ranges":[{"type":"GIT","events":[{"introduced":"deadbeef"},{"fixed":"cafebabe"}]}],
                    "versions":["5.4.0","5.4.1"]
                }]
            }"#,
        );
        let py_hit = QueryTarget {
            local_ecosystem: "pypi".to_string(),
            osv_ecosystem: "PyPI".to_string(),
            version_ecosystem: "pypi".to_string(),
            local_name: "zope_interface".to_string(),
            osv_name: "zope-interface".to_string(),
            local_version: "5.4.1".to_string(),
            osv_version: "5.4.1".to_string(),
        };
        let py_miss = QueryTarget {
            local_version: "5.5.0".to_string(),
            osv_version: "5.5.0".to_string(),
            ..py_hit.clone()
        };
        assert!(build_advisory_entry(&py_hit, &git_plus_versions).is_some());
        assert!(build_advisory_entry(&py_miss, &git_plus_versions).is_none());

        let last_aff_vuln = parse_test_vuln(
            r#"{"id":"GHSA-last","affected":[{"package":{"ecosystem":"npm","name":"demo"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"last_affected":"1.5.2"}]}]}]}"#,
        );
        let la_hit = build_advisory_entry(&npm_target("demo", "1.5.2"), &last_aff_vuln);
        assert!(la_hit.is_some());
        if let Some(entry) = la_hit {
            assert_eq!(entry.fixed_version, None);
            assert!(entry.summary.contains("no upstream fix version"));
            assert!(entry.matches_version("npm", "1.0.0"));
            assert!(!entry.matches_version("npm", "1.5.3"));
        }
        assert!(build_advisory_entry(&npm_target("demo", "1.5.3"), &last_aff_vuln).is_none());

        let open_cargo = parse_test_vuln(
            r#"{"id":"RUSTSEC-open","affected":[{"package":{"ecosystem":"crates.io","name":"serde_json"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.50"}]}]}]}"#,
        );
        let cargo_target = QueryTarget {
            local_ecosystem: "cargo".to_string(),
            osv_ecosystem: "crates.io".to_string(),
            version_ecosystem: "cargo".to_string(),
            local_name: "serde-json".to_string(),
            osv_name: "serde-json".to_string(),
            local_version: "1.0.60".to_string(),
            osv_version: "1.0.60".to_string(),
        };
        assert!(build_advisory_entry(&cargo_target, &open_cargo).is_some());
    }

    fn spawn_monorepo_mock_osv_server(listener: TcpListener) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            for _ in 0..2 {
                let Some(mut stream) = accept_with_timeout(&listener, Duration::from_secs(2))
                else {
                    break;
                };
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let body = if req.starts_with("POST /v1/querybatch") {
                    r#"{"results":[{"vulns":[{"id":"GHSA-mono"}]},{"vulns":[{"id":"GHSA-mono"}]},{"vulns":[{"id":"GHSA-mono"}]}]}"#
                } else {
                    r#"{"id":"GHSA-mono","aliases":["CVE-2026-44494"],"summary":"Monorepo multi-branch SSRF","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],"affected":[{"package":{"ecosystem":"npm","name":"other-pkg"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"9.9.9"}]}]},{"package":{"ecosystem":"npm","name":"axios"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0.1.0"},{"fixed":"0.31.1"},{"introduced":"1.0.0"},{"fixed":"1.16.0"}]}]}]}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        })
    }

    #[test]
    fn sync_osv_monorepo_merges_branches_excludes_patched_and_roundtrips_scan() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let handle = spawn_monorepo_mock_osv_server(listener);
        let lock_clean = "{\n  \"packages\": {\n    \"node_modules/axios\": { \"version\": \"0.31.2\" }\n  }\n}\n";
        let lock_v0 = "{\n  \"packages\": {\n    \"node_modules/axios\": { \"version\": \"0.30.0\" }\n  }\n}\n";
        let lock_v1 = "{\n  \"packages\": {\n    \"node_modules/axios\": { \"version\": \"1.15.0\" }\n  }\n}\n";
        let files = vec![
            mem_file("apps/patched/package-lock.json", lock_clean),
            mem_file("apps/v0/package-lock.json", lock_v0),
            mem_file("apps/v1/package-lock.json", lock_v1),
        ];
        let url = format!("http://{addr}/v1");
        let sync_res = sync_osv_advisories(&files, Some(&url));
        let _ = handle.join();
        assert!(sync_res.is_ok(), "sync failed: {sync_res:?}");
        let Ok(sync_report) = sync_res else { return };
        assert_eq!(sync_report.advisories.len(), 1);
        if let Some(adv) = sync_report.advisories.first() {
            assert_eq!(adv.ranges.len(), 2);
            assert_eq!(adv.severity, Severity::High);
        }

        let Ok(tmp) = tempfile::NamedTempFile::new() else {
            return;
        };
        let encoded = serde_json::to_string_pretty(&sync_report.advisories).unwrap_or_default();
        assert!(std::fs::write(tmp.path(), encoded).is_ok());

        let scan_res = crate::scan_workspace(&files, Some(tmp.path()));
        assert!(scan_res.is_ok());
        let findings = scan_res.unwrap_or_default();
        assert_eq!(findings.len(), 2);
        assert!(
            !findings
                .iter()
                .any(|f| f.path.ends_with("patched/package-lock.json"))
        );
        assert!(
            findings.iter().any(|f| {
                f.path.ends_with("v0/package-lock.json") && f.message.contains("0.31.1")
            })
        );
        assert!(
            findings.iter().any(|f| {
                f.path.ends_with("v1/package-lock.json") && f.message.contains("1.16.0")
            })
        );
    }

    #[test]
    fn extract_ranges_preserves_bounds_on_multi_fixed_unsorted_events_and_go_large_lists() {
        let multi_fixed = parse_test_vuln(
            r#"{
                "id":"GHSA-mf1",
                "summary":"Multi-fixed single-intro advisory",
                "affected":[{
                    "package":{"ecosystem":"npm","name":"demo"},
                    "ranges":[{"type":"SEMVER","events":[
                        {"introduced":"1.0.0"},
                        {"fixed":"1.2.0"},
                        {"fixed":"2.1.0"}
                    ]}]
                }]
            }"#,
        );
        assert!(build_advisory_entry(&npm_target("demo", "0.5.0"), &multi_fixed).is_none());
        assert!(build_advisory_entry(&npm_target("demo", "1.2.0"), &multi_fixed).is_none());
        assert!(build_advisory_entry(&npm_target("demo", "1.1.0"), &multi_fixed).is_some());

        let grouped_unsorted = parse_test_vuln(
            r#"{
                "id":"GHSA-unsort",
                "summary":"Grouped unsorted branch events",
                "affected":[{
                    "package":{"ecosystem":"npm","name":"axios"},
                    "ranges":[{"type":"SEMVER","events":[
                        {"introduced":"0.1.0"},
                        {"introduced":"1.0.0"},
                        {"fixed":"0.31.1"},
                        {"fixed":"1.16.0"}
                    ]}]
                }]
            }"#,
        );
        assert!(build_advisory_entry(&npm_target("axios", "0.31.2"), &grouped_unsorted).is_none());
        assert!(build_advisory_entry(&npm_target("axios", "0.0.9"), &grouped_unsorted).is_none());
        assert!(build_advisory_entry(&npm_target("axios", "0.30.0"), &grouped_unsorted).is_some());
        assert!(build_advisory_entry(&npm_target("axios", "1.15.0"), &grouped_unsorted).is_some());

        let mut big_versions = Vec::new();
        for i in 0..520 {
            big_versions.push(format!("\"1.0.{i}\""));
        }
        big_versions.push("\"1.9.1\"".to_string());
        let go_json = format!(
            "{{\"id\":\"GO-2026-9999\",\"summary\":\"Go large list\",\"affected\":[{{\"package\":{{\"ecosystem\":\"Go\",\"name\":\"golang.org/x/net\"}},\"versions\":[{}]}}]}}",
            big_versions.join(",")
        );
        let go_vuln = parse_test_vuln(&go_json);
        let go_target = QueryTarget {
            local_ecosystem: "go".to_string(),
            osv_ecosystem: "Go".to_string(),
            version_ecosystem: "go".to_string(),
            local_name: "golang.org/x/net".to_string(),
            osv_name: "golang.org/x/net".to_string(),
            local_version: "v1.9.1".to_string(),
            osv_version: "1.9.1".to_string(),
        };
        let go_entry = build_advisory_entry(&go_target, &go_vuln);
        assert!(go_entry.is_some());
    }

    #[test]
    fn extract_ranges_handles_adjacent_prerelease_limit_and_degenerate_bounds() {
        // Adjacent ranges sharing boundary `1.5.0` must preserve both `[1.0.0, 1.5.0)` and `[1.5.0, 2.0.0)`.
        let adjacent = parse_test_vuln(
            r#"{
                "id":"GHSA-adj",
                "summary":"Adjacent boundary intervals",
                "affected":[{
                    "package":{"ecosystem":"npm","name":"demo"},
                    "ranges":[{"type":"SEMVER","events":[
                        {"introduced":"1.0.0"},
                        {"fixed":"1.5.0"},
                        {"introduced":"1.5.0"},
                        {"fixed":"2.0.0"}
                    ]}]
                }]
            }"#,
        );
        assert!(build_advisory_entry(&npm_target("demo", "1.4.0"), &adjacent).is_some());
        assert!(build_advisory_entry(&npm_target("demo", "1.6.0"), &adjacent).is_some());
        assert!(build_advisory_entry(&npm_target("demo", "2.0.0"), &adjacent).is_none());

        // Numeric SemVer prerelease comparison prevents `1.0.0-rc.10` < `1.0.0-rc.2` inversion.
        let prerelease = parse_test_vuln(
            r#"{
                "id":"GHSA-pre",
                "summary":"Bounded prerelease range",
                "affected":[{
                    "package":{"ecosystem":"npm","name":"demo"},
                    "ranges":[{"type":"SEMVER","events":[
                        {"introduced":"1.0.0-rc.2"},
                        {"fixed":"1.0.0-rc.10"}
                    ]}]
                }]
            }"#,
        );
        assert!(build_advisory_entry(&npm_target("demo", "1.0.0-rc.5"), &prerelease).is_some());
        assert!(build_advisory_entry(&npm_target("demo", "1.0.0"), &prerelease).is_none());
        assert!(build_advisory_entry(&npm_target("demo", "2.0.0"), &prerelease).is_none());

        let degenerate = parse_test_vuln(
            r#"{
                "id":"GHSA-deg",
                "summary":"Degenerate equal fixed",
                "affected":[{
                    "package":{"ecosystem":"npm","name":"demo"},
                    "ranges":[{"type":"SEMVER","events":[{"introduced":"1.5.0"},{"fixed":"1.5.0"}]}]
                }]
            }"#,
        );
        assert!(build_advisory_entry(&npm_target("demo", "1.5.0"), &degenerate).is_none());
        assert!(build_advisory_entry(&npm_target("demo", "1.6.0"), &degenerate).is_none());

        let point_last = parse_test_vuln(
            r#"{
                "id":"GHSA-pt",
                "summary":"Point last_affected range",
                "affected":[{
                    "package":{"ecosystem":"npm","name":"demo"},
                    "ranges":[{"type":"SEMVER","events":[{"introduced":"1.5.0"},{"last_affected":"1.5.0"}]}]
                }]
            }"#,
        );
        assert!(build_advisory_entry(&npm_target("demo", "1.5.0"), &point_last).is_some());
        assert!(build_advisory_entry(&npm_target("demo", "1.5.1"), &point_last).is_none());

        let same_fixed = parse_test_vuln(
            r#"{
                "id":"GHSA-samefix",
                "summary":"Last affected superseded by fixed at same version",
                "affected":[{
                    "package":{"ecosystem":"npm","name":"demo"},
                    "ranges":[{"type":"SEMVER","events":[
                        {"introduced":"1.0.0"},
                        {"last_affected":"1.2.0"},
                        {"fixed":"1.2.0"}
                    ]}]
                }]
            }"#,
        );
        assert!(build_advisory_entry(&npm_target("demo", "1.1.0"), &same_fixed).is_some());
        assert!(build_advisory_entry(&npm_target("demo", "1.2.0"), &same_fixed).is_none());
    }

    #[test]
    fn extract_ranges_handles_wildcard_limit_and_coinciding_events() {
        let with_limit = parse_test_vuln(
            r#"{
                "id":"GHSA-limit",
                "summary":"Upper bound limit event",
                "affected":[{
                    "package":{"ecosystem":"npm","name":"demo"},
                    "ranges":[{"type":"SEMVER","events":[
                        {"introduced":"1.0.0"},
                        {"limit":"2.0.0"}
                    ]}]
                }]
            }"#,
        );
        let limit_entry = build_advisory_entry(&npm_target("demo", "1.9.0"), &with_limit);
        assert!(limit_entry.is_some());
        if let Some(entry) = limit_entry {
            assert_eq!(entry.fixed_version, None);
            assert!(
                entry
                    .ranges
                    .first()
                    .is_some_and(|r| r.fixed.is_none() && r.limit.as_deref() == Some("2.0.0"))
            );
            assert!(
                entry
                    .summary
                    .contains("no upstream fix version published yet")
            );
        }
        assert!(build_advisory_entry(&npm_target("demo", "2.0.0"), &with_limit).is_none());

        let wildcard_limit = parse_test_vuln(
            r#"{
                "id":"GHSA-wildcard-limit",
                "summary":"Unbounded star limit",
                "affected":[{
                    "package":{"ecosystem":"npm","name":"demo"},
                    "ranges":[{"type":"SEMVER","events":[
                        {"introduced":"1.0.0"},
                        {"limit":"*"}
                    ]}]
                }]
            }"#,
        );
        let star_entry = build_advisory_entry(&npm_target("demo", "99.0.0"), &wildcard_limit);
        assert!(star_entry.is_some());
        assert!(star_entry.is_some_and(|e| e.fixed_version.is_none()));

        let overlapping = parse_test_vuln(
            r#"{
                "id":"GHSA-overlap",
                "summary":"Duplicate fixed and coinciding last_affected+fixed+introduced",
                "affected":[
                    {
                        "package":{"ecosystem":"npm","name":"demo"},
                        "ranges":[{"type":"SEMVER","events":[
                            {"introduced":"1.0.0"},
                            {"fixed":"1.5.0"},
                            {"fixed":"1.5.0"},
                            {"introduced":"1.5.0"},
                            {"fixed":"2.0.0"}
                        ]}]
                    },
                    {
                        "package":{"ecosystem":"npm","name":"demo"},
                        "ranges":[{"type":"SEMVER","events":[
                            {"introduced":"3.0.0"},
                            {"last_affected":"3.5.0"},
                            {"fixed":"3.5.0"},
                            {"introduced":"3.5.0"},
                            {"fixed":"4.0.0"}
                        ]}]
                    }
                ]
            }"#,
        );
        assert!(build_advisory_entry(&npm_target("demo", "1.7.0"), &overlapping).is_some());
        assert!(build_advisory_entry(&npm_target("demo", "3.7.0"), &overlapping).is_some());
        assert!(build_advisory_entry(&npm_target("demo", "4.0.0"), &overlapping).is_none());
    }

    #[test]
    fn validate_api_url_rejects_ssrf_userinfo_control_chars_fragments_and_non_loopback_http() {
        for bad in [
            "http://localhost.evil.com/v1",
            "http://localhost./v1",
            "http://127.0.0.1.evil.com/v1",
            "http://127.0.0.1@evil.com/v1",
            "http://user@127.0.0.1/v1",
            "https://user:pass@api.osv.dev/v1",
            "http://0.0.0.0/v1",
            "http://169.254.169.254/v1",
            "http://[::ffff:127.0.0.1]/v1",
            "http://[::1].evil.com:8080/v1",
            "http://[::1]evil:8080/v1",
            "http://localhost:notaport/v1",
            "http://localhost:0/v1",
            "http://localhost:08080/v1",
            "http://[::1]:99999/v1",
            "https://[::1].evil.com:443/v1",
            "https://:443/v1",
            "http://localhost:/v1",
            "https://api.osv.dev/v1#frag",
            "https://api.osv.dev/v1?q=1",
            "https://api.osv.dev/v1\r\n",
            "https://api.osv.dev/v 1",
            "https://api.osv.dev\\v1",
            "https://user%40api.osv.dev/v1",
            "https://api.osv.dev/v1%5cadmin",
            "https://api.osv.dev/v1%5Cadmin",
            "https://api.osv.dev/v1/%2e%2e/admin",
            "https://api.osv.dev/v1/%2E%2E%2fadmin",
            "https://api.osv.dev/v1/..%2fadmin",
            "https://api.osv.dev/v1/./admin",
            "https://api.osv.dev/v1/.%2e/admin",
            "https://api.osv.dev/v1/%2e./admin",
            "https://api.osv.dev/v1/path%00",
            "https://api.osv.dev/v1/path%1f",
            "https://api.osv.dev/v1/path%7f",
            "ftp://api.osv.dev/v1",
            "",
            "   ",
        ] {
            assert!(
                validate_api_url(bad).is_err(),
                "expected validate_api_url to reject `{bad}`"
            );
        }

        let auth_marker = concat!("alice_", "marker_987654");
        let auth_url = format!("https://op:{auth_marker}@api.osv.dev/v1");
        let auth_err = validate_api_url(&auth_url).err().unwrap_or_default();
        assert!(auth_err.starts_with("refusing advisory sync URL"));
        assert!(auth_err.contains("[REDACTED]@api.osv.dev"));
        assert!(!auth_err.contains(auth_marker));

        let pct40_url = format!("https://op:{auth_marker}%40api.osv.dev/v1");
        let pct40_err = validate_api_url(&pct40_url).err().unwrap_or_default();
        assert!(
            pct40_err.starts_with("invalid advisory sync URL")
                || pct40_err.starts_with("refusing advisory sync URL")
        );
        assert!(pct40_err.contains("[REDACTED]%40api.osv.dev"));
        assert!(!pct40_err.contains(auth_marker));

        let q_marker = concat!("qval_", "marker_abcdef123456");
        let q_url = format!("https://api.osv.dev/v1?k={q_marker}");
        let q_err = validate_api_url(&q_url).err().unwrap_or_default();
        assert!(q_err.starts_with("invalid advisory sync URL"));
        assert!(!q_err.contains(q_marker));

        let raw_transport = format!(
            "connect error to https://op:{auth_marker}@proxy.example/v1 with Bearer {q_marker}\x1b[31m"
        );
        let scrubbed = sanitize_sync_error_text(&raw_transport);
        assert!(scrubbed.contains("[REDACTED]@proxy.example"));
        assert!(!scrubbed.contains(auth_marker));
        assert!(!scrubbed.contains(q_marker));
        assert!(!scrubbed.contains('\x1b'));

        assert_eq!(
            validate_api_url("https://api.osv.dev/v1/").as_deref(),
            Ok("https://api.osv.dev/v1")
        );
        assert_eq!(
            validate_api_url("HTTPS://api.osv.dev/v1").as_deref(),
            Ok("https://api.osv.dev/v1")
        );
        assert_eq!(
            validate_api_url("http://127.0.0.1:8080/v1").as_deref(),
            Ok("http://127.0.0.1:8080/v1")
        );
        assert_eq!(
            validate_api_url("http://localhost:8080/v1").as_deref(),
            Ok("http://localhost:8080/v1")
        );
        assert_eq!(
            validate_api_url("http://[::1]:8080/v1").as_deref(),
            Ok("http://[::1]:8080/v1")
        );
        assert_eq!(
            validate_api_url("http://LOCALHOST/v1").as_deref(),
            Ok("http://LOCALHOST/v1")
        );
        assert_eq!(
            validate_epss_api_url("https://api.first.org/data/v1/epss?scope=public").as_deref(),
            Ok("https://api.first.org/data/v1/epss?scope=public")
        );
    }

    #[test]
    fn decode_hex_nibble_and_encoded_control_byte_boundaries() {
        assert_eq!(decode_hex_nibble(b'0'), Some(0));
        assert_eq!(decode_hex_nibble(b'9'), Some(9));
        assert_eq!(decode_hex_nibble(b'a'), Some(10));
        assert_eq!(decode_hex_nibble(b'f'), Some(15));
        assert_eq!(decode_hex_nibble(b'A'), Some(10));
        assert_eq!(decode_hex_nibble(b'F'), Some(15));
        for non_hex in *b"/:@Gg" {
            assert_eq!(decode_hex_nibble(non_hex), None, "byte={non_hex}");
        }

        for ctl in ["%00", "%0a", "%0A", "%1f", "%1F", "%7f", "%7F"] {
            assert!(has_encoded_control_byte(ctl), "{ctl}");
            let url = format!("https://api.osv.dev/v1/p{ctl}");
            assert!(parse_sync_url(&url, false).is_err(), "{url}");
        }
        assert!(!has_encoded_control_byte("%20%2f%2F%41%7e%7E%80%FF"));
        assert!(parse_sync_url("https://api.osv.dev/v1/%20%2f%2F%41%7e%7E%80%FF", false).is_ok());

        assert_eq!(rfind_userinfo_marker("user%40host"), Some(4));
        assert_eq!(rfind_userinfo_marker("user%41host"), None);
        assert_eq!(rfind_userinfo_marker("u@host"), Some(1));
        assert_eq!(rfind_userinfo_marker("u:p@a%40h"), Some(5));
        assert_eq!(rfind_userinfo_marker("plain:443"), None);
    }

    #[test]
    fn rejects_osv_http_redirects_without_following() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let Ok(trap_listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(trap_addr) = trap_listener.local_addr() else {
            return;
        };
        assert!(trap_listener.set_nonblocking(true).is_ok());

        let handle = thread::spawn(move || {
            if let Some(mut stream) = accept_with_timeout(&listener, Duration::from_secs(2)) {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{trap_addr}/trap\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let files = vec![mem_file(
            "package-lock.json",
            "{\"packages\":{\"node_modules/lodash\":{\"version\":\"4.17.20\"}}}",
        )];
        let url = format!("http://{addr}/v1");
        let res = sync_osv_advisories(&files, Some(&url));
        let _ = handle.join();
        assert!(res.is_err(), "expected redirect rejection, got {res:?}");
        assert!(
            res.err().unwrap_or_default().contains("redirect"),
            "expected redirect error message"
        );
        assert!(
            trap_listener.accept().is_err(),
            "trap listener must receive 0 connections"
        );
    }

    #[test]
    fn validate_osv_vuln_id_rejects_path_traversal_and_special_chars() {
        let long_bad = "A".repeat(MAX_OSV_VULN_ID_LEN + 1);
        for bad in [
            "",
            ".",
            "..",
            "a..b",
            "../etc/passwd",
            "GHSA/123",
            "GHSA\\123",
            "GHSA?x=1",
            "GHSA#frag",
            "GHSA%2f1",
            "GHSA 1",
            "GHSA\n1",
            long_bad.as_str(),
        ] {
            assert!(
                validate_osv_vuln_id(bad).is_err(),
                "expected validate_osv_vuln_id to reject `{bad}`"
            );
        }

        let long_ok = "A".repeat(MAX_OSV_VULN_ID_LEN);
        for ok in [
            "GHSA-1234-abcd",
            "CVE-2026-0001",
            "RUSTSEC-2026-0001",
            "PYSEC-2023.1",
            "a_b-1",
            long_ok.as_str(),
        ] {
            assert_eq!(validate_osv_vuln_id(ok), Ok(ok));
        }
    }

    #[test]
    fn sync_rejects_malformed_vuln_id_from_querybatch_before_hydration() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering as AtomicOrdering},
        };

        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let vuln_hits = Arc::new(AtomicUsize::new(0));
        let vuln_hits_clone = Arc::clone(&vuln_hits);
        let handle = thread::spawn(move || {
            if let Some(mut stream) = accept_with_timeout(&listener, Duration::from_secs(2)) {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                if req.contains("/vulns/") {
                    vuln_hits_clone.fetch_add(1, AtomicOrdering::Relaxed);
                }
                let body = r#"{"results":[{"vulns":[{"id":"../../admin"}]}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let files = vec![mem_file(
            "package-lock.json",
            "{\"packages\":{\"node_modules/lodash\":{\"version\":\"4.17.20\"}}}",
        )];
        let url = format!("http://{addr}/v1");
        let res = sync_osv_advisories(&files, Some(&url));
        let _ = handle.join();
        assert!(res.is_err());
        let err = res.err().unwrap_or_default();
        assert!(
            err.contains("invalid OSV vulnerability ID"),
            "unexpected error: {err}"
        );
        assert_eq!(vuln_hits.load(AtomicOrdering::Relaxed), 0);
    }

    fn spawn_cancellable_vuln_mock(
        listener: TcpListener,
        raw_response: Vec<u8>,
    ) -> (
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        thread::JoinHandle<()>,
    ) {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering as AtomicOrdering},
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !stop_flag.load(AtomicOrdering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf);
                        let _ = stream.write_all(&raw_response);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        (stop, handle)
    }

    #[test]
    fn collect_unique_vuln_ids_enforces_10000_cap_and_hydrate_enforces_cumulative_byte_cap() {
        use std::sync::atomic::Ordering as AtomicOrdering;

        let exact_ids: Vec<String> = (0..MAX_UNIQUE_OSV_VULN_IDS)
            .map(|i| format!("OSV-2026-{i:05}"))
            .collect();
        let ok_hits = vec![(0usize, exact_ids.clone())];
        let collected = collect_unique_vuln_ids(&ok_hits, MAX_UNIQUE_OSV_VULN_IDS);
        assert!(collected.is_ok());
        assert_eq!(collected.map(|s| s.len()), Ok(MAX_UNIQUE_OSV_VULN_IDS));

        let mut over_ids = exact_ids;
        over_ids.push("OSV-2026-10000".to_string());
        let over_hits = vec![(0usize, over_ids)];
        let err_res = collect_unique_vuln_ids(&over_hits, MAX_UNIQUE_OSV_VULN_IDS);
        assert!(err_res.is_err());
        assert!(err_res.err().unwrap_or_default().contains("10000"));

        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let pad = "a".repeat(200);
        let body = format!(
            r#"{{"id":"GHSA-cap-1","summary":"{pad}","affected":[{{"ranges":[{{"events":[{{"fixed":"1.0.1"}}]}}]}}]}}"#
        );
        let body_len = u64::try_from(body.len()).unwrap_or(0);
        let http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes();
        let (stop, handle) = spawn_cancellable_vuln_mock(listener, http_resp);

        let agent = build_http_agent();
        let base_url = format!("http://{addr}/v1");

        // 1. Exact `vuln_ids.len() == max_ids` and exact `body_len == max_total_bytes` succeed.
        let one_id: BTreeSet<String> = ["GHSA-cap-1"].into_iter().map(String::from).collect();
        let exact_ok = hydrate_vulnerabilities_with_limits(&agent, &base_url, &one_id, 1, body_len);
        assert!(
            exact_ok.is_ok(),
            "exact max_ids and exact max_total_bytes must succeed: {exact_ok:?}"
        );

        // 2. `vuln_ids.len() == max_ids + 1` fails closed on the ID cap.
        let two_ids: BTreeSet<String> = ["GHSA-cap-1", "GHSA-cap-2"]
            .into_iter()
            .map(String::from)
            .collect();
        let over_id_cap = hydrate_vulnerabilities_with_limits(
            &agent,
            &base_url,
            &two_ids,
            1,
            body_len.saturating_mul(4),
        );
        assert!(over_id_cap.is_err());
        assert!(
            over_id_cap
                .err()
                .unwrap_or_default()
                .contains("exceeding 1 safety limit")
        );

        // 3. Single response exceeding `per_req_cap` (`max_total_bytes = body_len - 1 < MAX_OSV_RESPONSE_BYTES`)
        // reports the cumulative OSV `/vulns` hydration error.
        let single_over_cap = hydrate_vulnerabilities_with_limits(
            &agent,
            &base_url,
            &one_id,
            10,
            body_len.saturating_sub(1),
        );
        assert!(single_over_cap.is_err());
        let single_err = single_over_cap.err().unwrap_or_default();
        assert!(
            single_err.contains("cumulative OSV `/vulns` hydration exceeded"),
            "unexpected error: {single_err}"
        );

        // 4. Multi-ID cumulative byte cap fails closed without hanging the mock thread.
        let three_ids: BTreeSet<String> = ["GHSA-cap-1", "GHSA-cap-2", "GHSA-cap-3"]
            .into_iter()
            .map(String::from)
            .collect();
        let multi_res = hydrate_vulnerabilities_with_limits(&agent, &base_url, &three_ids, 10, 400);
        stop.store(true, AtomicOrdering::Release);
        let _ = handle.join();
        assert!(multi_res.is_err(), "expected cumulative byte cap failure");
        let multi_err = multi_res.err().unwrap_or_default();
        assert!(
            multi_err.contains("cumulative OSV `/vulns` hydration exceeded 400 byte safety limit"),
            "unexpected error: {multi_err}"
        );
    }

    #[test]
    fn hydrate_preserves_non_utf8_error_under_cumulative_cap() {
        use std::sync::atomic::Ordering as AtomicOrdering;

        let Ok(bad_utf8_listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(bad_utf8_addr) = bad_utf8_listener.local_addr() else {
            return;
        };
        let mut bad_utf8_resp =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n"
                .to_vec();
        bad_utf8_resp.extend_from_slice(&[0xff, 0xfe]);
        let (stop_utf8, handle_utf8) =
            spawn_cancellable_vuln_mock(bad_utf8_listener, bad_utf8_resp);
        let agent = build_http_agent();
        let one_id: BTreeSet<String> = ["GHSA-cap-1"].into_iter().map(String::from).collect();
        let utf8_res = hydrate_vulnerabilities_with_limits(
            &agent,
            &format!("http://{bad_utf8_addr}/v1"),
            &one_id,
            10,
            400,
        );
        stop_utf8.store(true, AtomicOrdering::Release);
        let _ = handle_utf8.join();
        assert!(utf8_res.is_err());
        let utf8_err = utf8_res.err().unwrap_or_default();
        assert!(
            utf8_err.contains("non-UTF-8"),
            "expected non-UTF-8 error, got: {utf8_err}"
        );
    }

    fn spawn_mock_dpkg_source_osv_server(
        listener: TcpListener,
        distro_for_srv: String,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            for _ in 0..2 {
                let Some(mut stream) = accept_with_timeout(&listener, Duration::from_secs(2))
                else {
                    break;
                };
                let Ok(cloned) = stream.try_clone() else {
                    break;
                };
                let mut reader = std::io::BufReader::new(cloned);
                let mut header_block = String::new();
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if std::io::BufRead::read_line(&mut reader, &mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                    header_block.push_str(&line);
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                }
                let mut body_buf = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body_buf);
                }
                let req_body = String::from_utf8_lossy(&body_buf);
                let body = if header_block.contains("POST /v1/querybatch") {
                    assert!(req_body.contains("\"name\":\"openssl\""));
                    assert!(!req_body.contains("\"name\":\"libssl3\""));
                    assert!(req_body.contains(&format!("\"ecosystem\":\"{distro_for_srv}\"")));
                    r#"{"results":[{"vulns":[{"id":"DEB-2026-SRC"}]}]}"#.to_string()
                } else {
                    format!(
                        r#"{{"id":"DEB-2026-SRC","aliases":["CVE-2026-7777"],"summary":"Split dpkg source CVE","database_specific":{{"severity":"HIGH","cwe_ids":["CWE-120"]}},"affected":[{{"package":{{"ecosystem":"{distro_for_srv}","name":"openssl"}},"ranges":[{{"type":"ECOSYSTEM","events":[{{"introduced":"0"}},{{"fixed":"1:1.2.11.dfsg-4"}}]}}]}}]}}"#
                    )
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        })
    }

    #[test]
    fn sync_image_osv_advisories_queries_allowed_distros_and_withholds_unlisted() {
        for (os_rel, expected_eco) in [
            ("ID=debian\nVERSION_ID=\"12\"\n", "Debian:12"),
            ("ID=ubuntu\nVERSION_ID=\"24.04\"\n", "Ubuntu:24.04"),
        ] {
            let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
                return;
            };
            let Ok(addr) = listener.local_addr() else {
                return;
            };
            let handle = spawn_mock_dpkg_source_osv_server(listener, expected_eco.to_string());

            let layer = crate::tests::build_tar_bytes(&[
                ("etc/os-release", b'0', os_rel.as_bytes(), ""),
                (
                    "var/lib/dpkg/status",
                    b'0',
                    b"Package: libssl3\nSource: openssl (1:1.2.11.dfsg-2)\nVersion: 1:1.2.11.dfsg-2\nStatus: install ok installed\n\nPackage: libcrypto3\nSource: openssl\nVersion: 1:1.2.11.dfsg-2\nStatus: install ok installed\n\n",
                    "",
                ),
            ]);
            let manifest =
                br#"[{"Config":"cfg.json","RepoTags":["allowed:deb"],"Layers":["l1.tar"]}]"#;
            let outer = crate::tests::build_tar_bytes(&[
                ("l1.tar", b'0', &layer, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest, ""),
            ]);
            let Ok(archive_tmp) = tempfile::NamedTempFile::new() else {
                return;
            };
            assert!(std::fs::write(archive_tmp.path(), outer).is_ok());

            let url = format!("http://{addr}/v1");
            let sync_res = sync_image_osv_advisories(archive_tmp.path(), Some(&url));
            assert!(
                sync_res.is_ok(),
                "image osv sync failed for {expected_eco}: {sync_res:?}"
            );
            let Ok(sync_report) = sync_res else { return };
            let _ = handle.join();
            assert_eq!(sync_report.unique_packages_queried, 1);
            assert_eq!(sync_report.skipped_non_public_packages, 0);
            assert_eq!(sync_report.advisories.len(), 1);
            assert_eq!(
                sync_report.advisories.first().map(|a| a.package.as_str()),
                Some("openssl")
            );
            assert_eq!(
                sync_report
                    .advisories
                    .first()
                    .and_then(|a| a.ecosystem.as_deref()),
                Some(expected_eco)
            );

            let Ok(db_tmp) = tempfile::NamedTempFile::new() else {
                return;
            };
            let db_json = serde_json::to_string_pretty(&sync_report.advisories).unwrap_or_default();
            assert!(std::fs::write(db_tmp.path(), db_json).is_ok());
            let rescan = crate::scan_oci_image_archive_with_visitor(
                archive_tmp.path(),
                Some(db_tmp.path()),
                |_, _, _| Vec::new(),
            );
            assert!(rescan.is_ok());
            if let Ok(ok) = rescan {
                assert_eq!(ok.sca_findings.len(), 2);
                assert!(
                    ok.sca_findings
                        .iter()
                        .all(|f| f.message.contains("CVE-2026-7777"))
                );
            }
        }
    }

    #[test]
    fn sync_image_osv_advisories_withholds_unlisted_distros() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        for distro_id in ["acme-linux", "customdebian", "kali"] {
            let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
                return;
            };
            let _ = listener.set_nonblocking(true);
            let Ok(addr) = listener.local_addr() else {
                return;
            };
            let stop = Arc::new(AtomicBool::new(false));
            let hit = Arc::new(AtomicBool::new(false));
            let stop_srv = Arc::clone(&stop);
            let hit_srv = Arc::clone(&hit);
            let handle = thread::spawn(move || {
                while !stop_srv.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            hit_srv.store(true, Ordering::Relaxed);
                            let mut buf = [0u8; 4096];
                            let _ = stream.read(&mut buf);
                            let body = r#"{"results":[{}]}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            break;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            let os_rel = format!("ID={distro_id}\nVERSION_ID=\"2026\"\n");
            let layer = crate::tests::build_tar_bytes(&[
                ("etc/os-release", b'0', os_rel.as_bytes(), ""),
                (
                    "var/lib/dpkg/status",
                    b'0',
                    b"Package: libssl3\nSource: openssl (1:1.2.11.dfsg-2)\nVersion: 1:1.2.11.dfsg-2\nStatus: install ok installed\n\n",
                    "",
                ),
            ]);
            let manifest =
                br#"[{"Config":"cfg.json","RepoTags":["custom:deb"],"Layers":["l1.tar"]}]"#;
            let outer = crate::tests::build_tar_bytes(&[
                ("l1.tar", b'0', &layer, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest, ""),
            ]);
            let Ok(archive_tmp) = tempfile::NamedTempFile::new() else {
                stop.store(true, Ordering::Relaxed);
                let _ = handle.join();
                return;
            };
            assert!(std::fs::write(archive_tmp.path(), outer).is_ok());

            let url = format!("http://{addr}/v1");
            let sync_res = sync_image_osv_advisories(archive_tmp.path(), Some(&url));
            stop.store(true, Ordering::Relaxed);
            let _ = handle.join();
            assert!(
                sync_res.is_ok(),
                "unlisted distro sync should succeed with skip for {distro_id}: {sync_res:?}"
            );
            let Ok(sync_report) = sync_res else { return };
            assert!(
                !hit.load(Ordering::Relaxed),
                "unlisted distro {distro_id} must not send HTTP requests"
            );
            assert_eq!(sync_report.unique_packages_queried, 0);
            assert_eq!(sync_report.skipped_non_public_packages, 1);
            assert_eq!(sync_report.advisories, []);

            let sbom_scan =
                crate::scan_oci_image_archive_with_visitor(archive_tmp.path(), None, |_, _, _| {
                    Vec::new()
                });
            assert!(sbom_scan.is_ok());
            if let Ok(ok) = sbom_scan {
                assert!(
                    ok.sbom_report
                        .components
                        .iter()
                        .any(|c| c.purl == format!("pkg:deb/{distro_id}/libssl3@1%3A1.2.11.dfsg-2"))
                );
            }
        }
    }

    #[test]
    fn osv_unions_versions_with_ranges_and_scopes_git_only_hits() {
        let union_vuln = parse_test_vuln(
            r#"{
                "id":"GHSA-union",
                "summary":"Range plus out-of-range exact version",
                "affected":[{
                    "package":{"ecosystem":"npm","name":"demo"},
                    "ranges":[{"type":"SEMVER","events":[{"introduced":"2.0.0"},{"fixed":"2.1.0"}]}],
                    "versions":["1.5.0","2.0.5"]
                }]
            }"#,
        );
        let hit_exact = build_advisory_entry(&npm_target("demo", "1.5.0"), &union_vuln);
        assert!(
            hit_exact.is_some(),
            "expected 1.5.0 from versions[] to union with ranges[]"
        );
        if let Some(entry) = hit_exact {
            assert!(entry.matches_version("npm", "1.5.0"));
            assert!(entry.matches_version("npm", "2.0.5"));
            assert!(!entry.matches_version("npm", "1.6.0"));
        }

        let git_only = parse_test_vuln(
            r#"{
                "id":"OSV-GIT-ONLY",
                "summary":"Commit-only advisory",
                "affected":[{
                    "package":{"ecosystem":"npm","name":"demo"},
                    "ranges":[{"type":"GIT","events":[{"introduced":"aaaa"},{"fixed":"bbbb"}]}]
                }]
            }"#,
        );
        let git_hit = build_advisory_entry(&npm_target("demo", "1.2.3"), &git_only);
        assert!(git_hit.is_some());
        if let Some(entry) = git_hit {
            assert!(entry.matches_version("npm", "1.2.3"));
            assert!(
                !entry.matches_version("npm", "2.0.0"),
                "GIT-only hit must not poison newer versions"
            );
        }
    }

    fn spawn_mock_go_maven_osv_server(listener: TcpListener) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            for _ in 0..3 {
                let Some(mut stream) = accept_with_timeout(&listener, Duration::from_secs(2))
                else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let first_line = req.lines().next().unwrap_or("");
                let body = if first_line.starts_with("POST /v1/querybatch") {
                    r#"{"results":[{"vulns":[{"id":"GO-2026-GRPC"}]},{"vulns":[{"id":"GHSA-LOG4J"}]}]}"#
                } else if first_line.contains("/v1/vulns/GO-2026-GRPC") {
                    r#"{"id":"GO-2026-GRPC","aliases":["CVE-2026-33186","GHSA-grpc-alias"],"summary":"gRPC bypass","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"affected":[{"package":{"ecosystem":"Go","name":"google.golang.org/grpc"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.79.3"}]}]}]}"#
                } else {
                    r#"{"id":"GHSA-LOG4J","aliases":["CVE-2021-44228"],"summary":"Log4Shell","database_specific":{"severity":"CRITICAL"},"affected":[{"package":{"ecosystem":"Maven","name":"org.apache.logging.log4j:log4j-core"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0.0"},{"fixed":"2.17.1"}]}]}]}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        })
    }

    #[test]
    fn sync_image_go_and_maven_stores_full_coordinates_and_roundtrips_rescan() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let handle = spawn_mock_go_maven_osv_server(listener);

        let layer = crate::tests::build_tar_bytes(&[
            (
                "app/go.mod",
                b'0',
                b"module demo\nrequire google.golang.org/grpc v1.76.0\n",
                "",
            ),
            (
                "app/pom.xml",
                b'0',
                b"<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>",
                "",
            ),
        ]);
        let manifest =
            br#"[{"Config":"cfg.json","RepoTags":["polyglot:1.0"],"Layers":["l1.tar"]}]"#;
        let outer = crate::tests::build_tar_bytes(&[
            ("l1.tar", b'0', &layer, ""),
            ("cfg.json", b'0', br"{}", ""),
            ("manifest.json", b'0', manifest, ""),
        ]);
        let Ok(archive_tmp) = tempfile::NamedTempFile::new() else {
            return;
        };
        assert!(std::fs::write(archive_tmp.path(), outer).is_ok());
        let url = format!("http://{addr}/v1");
        let sync_res = sync_image_osv_advisories(archive_tmp.path(), Some(&url));
        assert!(sync_res.is_ok(), "sync failed: {sync_res:?}");
        let Ok(report) = sync_res else { return };
        assert!(report.unique_packages_queried > 0);
        assert_ne!(report.advisories.len(), 0);
        let _ = handle.join();
        let grpc = report
            .advisories
            .iter()
            .find(|a| a.package == "google.golang.org/grpc");
        let log4j = report
            .advisories
            .iter()
            .find(|a| a.package == "org.apache.logging.log4j:log4j-core");
        assert!(grpc.is_some(), "expected full Go coordinate");
        assert!(log4j.is_some(), "expected full Maven coordinate");
        if let Some(g) = grpc {
            assert!(g.aliases.iter().any(|a| a == "GO-2026-GRPC"));
            assert!(g.aliases.iter().any(|a| a == "GHSA-grpc-alias"));
            assert_eq!(
                g.cvss_vector.as_deref(),
                Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
            );
            assert_eq!(g.cvss_score, Some(9.8));
        }

        let Ok(db_tmp) = tempfile::NamedTempFile::new() else {
            return;
        };
        let encoded = serde_json::to_string_pretty(&report.advisories).unwrap_or_default();
        assert!(std::fs::write(db_tmp.path(), encoded).is_ok());
        let rescan = crate::scan_oci_image_archive_with_visitor(
            archive_tmp.path(),
            Some(db_tmp.path()),
            |_, _, _| Vec::new(),
        );
        assert!(rescan.is_ok());
        if let Ok(ok) = rescan {
            assert_eq!(ok.sca_findings.len(), 2, "got: {:?}", ok.sca_findings);
            for f in &ok.sca_findings {
                assert_eq!(f.reachable, None);
                assert_eq!(f.confidence, uirapia_core::Confidence::Medium);
                assert!(f.message.contains("reachability unknown"));
            }
            for v in &ok.sbom_report.vulnerabilities {
                assert_eq!(
                    v.reachability_provenance,
                    Some(uirapia_core::ReachabilityProvenance::Unknown)
                );
            }
        }
    }

    fn mk_merge_entry(
        severity: Severity,
        cwe: Option<CweId>,
        cvss_score: Option<f64>,
        cvss_vector: Option<&str>,
    ) -> AdvisoryEntry {
        AdvisoryEntry {
            package: "demo-crate".to_string(),
            ecosystem: Some("cargo".to_string()),
            fixed_version: Some("1.5.2".to_string()),
            ranges: Vec::new(),
            cve: "CVE-2026-7777".to_string(),
            aliases: Vec::new(),
            cwe,
            severity,
            cvss_vector: cvss_vector.map(str::to_string),
            cvss_score,
            epss: None,
            epss_percentile: None,
            kev: None,
            kev_date_added: None,
            kev_due_date: None,
            kev_ransomware_use: None,
            ssvc: None,
            summary: "merge test".to_string(),
        }
    }

    #[test]
    fn merge_ranged_advisory_upgrades_severity_and_backfills_missing_cwe() {
        let vec_98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        let mut low_first = mk_merge_entry(Severity::Medium, None, None, None);
        let mut crit_second =
            mk_merge_entry(Severity::Critical, CweId::new(787), Some(9.8), Some(vec_98));
        merge_ranged_advisory(&mut low_first, &mut crit_second, "cargo");
        assert_eq!(low_first.severity, Severity::Critical);
        assert_eq!(low_first.cwe, CweId::new(787));
        assert_eq!(low_first.cvss_score, Some(9.8));
        assert_eq!(low_first.cvss_vector.as_deref(), Some(vec_98));

        let mut crit_first =
            mk_merge_entry(Severity::Critical, CweId::new(79), Some(9.8), Some(vec_98));
        let mut low_second = mk_merge_entry(Severity::Medium, CweId::new(787), None, None);
        merge_ranged_advisory(&mut crit_first, &mut low_second, "cargo");
        assert_eq!(crit_first.severity, Severity::Critical);
        assert_eq!(crit_first.cwe, CweId::new(79));
        assert_eq!(crit_first.cvss_score, Some(9.8));

        let mut with_cwe = mk_merge_entry(Severity::High, CweId::new(79), None, None);
        let mut no_cwe = mk_merge_entry(Severity::High, None, None, None);
        merge_ranged_advisory(&mut with_cwe, &mut no_cwe, "cargo");
        assert_eq!(with_cwe.cwe, CweId::new(79));
    }

    #[test]
    fn sync_osv_upgrades_merged_advisory_severity_and_backfills_cwe() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let handle = thread::spawn(move || {
            for _ in 0..3 {
                let Some(mut stream) = accept_with_timeout(&listener, Duration::from_secs(2))
                else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let body = if req.starts_with("POST /v1/querybatch") {
                    r#"{"results":[{"vulns":[{"id":"GHSA-low-first"},{"id":"RUSTSEC-crit-second"}]}]}"#
                } else if req.starts_with("GET /v1/vulns/GHSA-low-first") {
                    r#"{"id":"GHSA-low-first","aliases":["CVE-2026-7777"],"summary":"Initial unrated record","affected":[{"ranges":[{"events":[{"fixed":"1.5.2"}]}]}]}"#
                } else {
                    r#"{"id":"RUSTSEC-crit-second","aliases":["CVE-2026-7777"],"summary":"Critical CVSS alias","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"database_specific":{"cwe_ids":["CWE-787"]},"affected":[{"ranges":[{"events":[{"fixed":"1.5.2"}]}]}]}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let cargo_lock = "[[package]]\nname = \"demo-crate\"\nversion = \"1.5.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        let files = vec![mem_file("Cargo.lock", cargo_lock)];
        let url = format!("http://{addr}/v1");
        let res = sync_osv_advisories(&files, Some(&url));
        let _ = handle.join();
        assert!(res.is_ok(), "sync failed: {res:?}");
        if let Ok(report) = res {
            assert_eq!(report.advisories.len(), 1);
            if let Some(entry) = report.advisories.first() {
                assert_eq!(entry.cve, "CVE-2026-7777");
                assert_eq!(entry.severity, Severity::Critical);
                assert_eq!(entry.cvss_score, Some(9.8));
                assert_eq!(entry.cwe, CweId::new(787));
                assert!(entry.aliases.iter().any(|a| a == "GHSA-low-first"));
                assert!(entry.aliases.iter().any(|a| a == "RUSTSEC-crit-second"));
            }
        }
    }

    #[test]
    fn collect_query_targets_skips_non_public_cargo_sources_and_keeps_pypi() {
        let cargo_lock = r#"version = 4

[[package]]
name = "acme-local-member"
version = "0.1.0"

[[package]]
name = "acme-private-git"
version = "0.2.0"
source = "git+ssh://git.example.com/acme/private.git?rev=abc#abc"

[[package]]
name = "acme-private-registry"
version = "0.3.0"
source = "registry+https://cargo.example.com/index"

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "tokio"
version = "1.40.0"
source = "sparse+https://index.crates.io/"
"#;
        let poetry_lock = "[[package]]\nname = \"requests\"\nversion = \"2.32.3\"\n";
        let files = vec![
            mem_file("Cargo.lock", cargo_lock),
            mem_file("poetry.lock", poetry_lock),
        ];
        let (lockfiles, targets, skipped, skipped_pol) = collect_query_targets(&files, None);
        assert_eq!(lockfiles, 2);
        assert_eq!(skipped, 3);
        assert_eq!(skipped_pol, 0);
        let names: Vec<&str> = targets.iter().map(|t| t.osv_name.as_str()).collect();
        assert_eq!(names, vec!["serde", "tokio", "requests"]);
    }

    #[test]
    fn sync_image_osv_advisories_skips_non_public_cargo_crate() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let handle = thread::spawn(move || {
            let Some(mut stream) = accept_with_timeout(&listener, Duration::from_secs(2)) else {
                return;
            };
            let Ok(cloned) = stream.try_clone() else {
                return;
            };
            let mut reader = std::io::BufReader::new(cloned);
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                if std::io::BufRead::read_line(&mut reader, &mut line).unwrap_or(0) == 0 {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
            }
            let mut body_buf = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body_buf);
            }
            let req_body = String::from_utf8_lossy(&body_buf);
            assert!(
                req_body.contains("serde"),
                "expected public crate in {req_body}"
            );
            assert!(
                !req_body.contains("acme-local-member"),
                "non-public crate leaked in {req_body}"
            );
            let body = r#"{"results":[{}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        });

        let cargo_lock = r#"version = 4

[[package]]
name = "acme-local-member"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        let layer =
            crate::tests::build_tar_bytes(&[("app/Cargo.lock", b'0', cargo_lock.as_bytes(), "")]);
        let manifest = br#"[{"Config":"cfg.json","RepoTags":["demo:1"],"Layers":["l1.tar"]}]"#;
        let outer = crate::tests::build_tar_bytes(&[
            ("l1.tar", b'0', &layer, ""),
            ("cfg.json", b'0', br"{}", ""),
            ("manifest.json", b'0', manifest, ""),
        ]);
        let Ok(archive_tmp) = tempfile::NamedTempFile::new() else {
            return;
        };
        assert!(std::fs::write(archive_tmp.path(), outer).is_ok());

        let url = format!("http://{addr}/v1");
        let opts = AdvisorySyncOptions {
            osv_api_url: Some(&url),
            ..Default::default()
        };
        let res = sync_image_osv_advisories_with_options(archive_tmp.path(), &opts);
        let _ = handle.join();
        assert!(res.is_ok(), "image sync failed: {res:?}");
        if let Ok(report) = res {
            assert_eq!(report.unique_packages_queried, 1);
            assert_eq!(report.skipped_non_public_packages, 1);
            assert_eq!(report.skipped_by_policy_packages, 0);
        }
    }

    #[test]
    fn privacy_lattice_enforces_precedence_public_registries_and_dual_name_oci() {
        let cargo_a = r#"
[[package]]
name = "dual-pub"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "mirror-ok"
version = "1.0.0"
source = "registry+https://cargo.corp.example/crates"

[[package]]
name = "mirror-blocked"
version = "1.0.0"
source = "registry+https://cargo.corp.example/crates"

[[package]]
name = "local-only"
version = "1.0.0"

[[package]]
name = "http-reg"
version = "1.0.0"
source = "registry+http://cargo.corp.example/crates"
"#;
        let cargo_b = r#"
[[package]]
name = "dual-pub"
version = "1.0.0"
"#;
        let npm_unknown = r#"{"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#;
        let files = vec![
            mem_file("a/Cargo.lock", cargo_a),
            mem_file("b/Cargo.lock", cargo_b),
            mem_file("package-lock.json", npm_unknown),
        ];

        let cfg = uirapia_core::parse_uirapia_config_toml(
            r#"
[advisories]
exclude_packages = ["cargo:mirror-blocked"]
public_registries = ["https://cargo.corp.example/crates"]
"#,
        );
        assert!(cfg.is_ok());
        let Ok(cfg) = cfg else { return };
        let policy = uirapia_core::OsvPrivacyPolicy::from_advisories_config(&cfg.advisories);
        assert!(policy.is_ok());
        let Ok(mut policy) = policy else { return };

        let (_, targets, skipped_np, skipped_pol) = collect_query_targets(&files, Some(&policy));
        let names: Vec<&str> = targets.iter().map(|t| t.osv_name.as_str()).collect();
        // `VerifiedPublic` beats `NonPublicLocalOrPrivate` (`dual-pub`), corporate HTTPS mirror
        // promotes `mirror-ok`, `PolicyExcluded` overrides promoted `mirror-blocked`, plaintext
        // `http-reg` stays non-public, and `UnknownOrigin` `lodash` is queried in default mode.
        assert_eq!(names, vec!["dual-pub", "mirror-ok", "lodash"]);
        assert_eq!(skipped_np, 2);
        assert_eq!(skipped_pol, 1);

        // Strict `only_verified_public` withholds `UnknownOrigin` (`lodash`).
        policy.set_only_verified_public(true);
        let (_, strict_targets, strict_np, strict_pol) =
            collect_query_targets(&files, Some(&policy));
        let strict_names: Vec<&str> = strict_targets.iter().map(|t| t.osv_name.as_str()).collect();
        assert_eq!(strict_names, vec!["dual-pub", "mirror-ok"]);
        assert_eq!(strict_np, 3);
        assert_eq!(strict_pol, 1);
    }

    #[test]
    fn privacy_lattice_blocks_unknown_override_and_matches_oci_dual_name() {
        // Dual-source lattice: `NonPublicLocalOrPrivate` defeats `UnknownOrigin`.
        let mut collector = QueryTargetCollector::default();
        let tgt = QueryTarget {
            local_ecosystem: "npm".to_string(),
            osv_ecosystem: "npm".to_string(),
            version_ecosystem: "npm".to_string(),
            local_name: "@acme/priv".to_string(),
            osv_name: "@acme/priv".to_string(),
            local_version: "1.0.0".to_string(),
            osv_version: "1.0.0".to_string(),
        };
        collector.record(
            tgt.clone(),
            "npm",
            "@acme/priv",
            TargetOrigin {
                eligibility: crate::lockfiles::OsvQueryEligibility::NonPublicLocalOrPrivate,
                registry_url: None,
                extra_registry_urls: &[],
                unlisted_os_distro: false,
            },
            None,
        );
        collector.record(
            tgt,
            "npm",
            "@acme/priv",
            TargetOrigin {
                eligibility: crate::lockfiles::OsvQueryEligibility::UnknownOrigin,
                registry_url: None,
                extra_registry_urls: &[],
                unlisted_os_distro: false,
            },
            None,
        );
        let dual_plan = collector.finish(false);
        assert_eq!(dual_plan.targets, Vec::new());
        assert_eq!(dual_plan.skipped_non_public, 1);
        assert_eq!(dual_plan.skipped_by_policy, 0);

        // OCI `apk` dual-name exclusion matches `raw_name` even when `osv_name` is an origin pkg.
        let mut oci_collector = QueryTargetCollector::default();
        let apk_tgt = QueryTarget {
            local_ecosystem: "Alpine:v3.20".to_string(),
            osv_ecosystem: "Alpine:v3.20".to_string(),
            version_ecosystem: "Alpine:v3.20".to_string(),
            local_name: "origin-pkg".to_string(),
            osv_name: "origin-pkg".to_string(),
            local_version: "1.0.0".to_string(),
            osv_version: "1.0.0".to_string(),
        };
        let apk_policy = uirapia_core::OsvPrivacyPolicy::from_advisories_config(
            &uirapia_core::parse_uirapia_config_toml(
                "[advisories]\nexclude_packages = [\"apk:acme-*\"]\n",
            )
            .map(|c| c.advisories)
            .unwrap_or_default(),
        );
        assert!(apk_policy.is_ok());
        if let Ok(p) = apk_policy {
            oci_collector.record(
                apk_tgt,
                "apk",
                "acme-bin",
                TargetOrigin {
                    eligibility: crate::lockfiles::OsvQueryEligibility::UnknownOrigin,
                    registry_url: None,
                    extra_registry_urls: &[],
                    unlisted_os_distro: false,
                },
                Some(&p),
            );
            let oci_plan = oci_collector.finish(false);
            assert_eq!(oci_plan.targets, Vec::new());
            assert_eq!(oci_plan.skipped_non_public, 0);
            assert_eq!(oci_plan.skipped_by_policy, 1);
        }
    }

    fn python_privacy_fixtures() -> Vec<ScannedFile> {
        let poetry = r#"
[[package]]
name = "requests"
version = "2.32.3"

[[package]]
name = "acme-poetry-priv"
version = "1.0.0"
[package.extras]
cli = ["click"]
[package.source]
type = "directory"
url = "../acme-poetry-priv"

[[package]]
name = "acme-poetry-mirror"
version = "2.0.0"
[package.source]
type = "legacy"
url = "https://artifactory.corp.example/api/pypi/pypi-virtual/simple"
"#;
        let uv = r#"
[[package]]
name = "urllib3"
version = "2.2.3"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "acme-uv-git"
version = "0.5.0"
source = { git = "https://git.corp.example/acme/lib.git#main" }

[[package]]
name = "acme-uv-mirror"
version = "0.6.0"
source = { registry = "https://artifactory.corp.example/api/pypi/pypi-virtual/simple" }
"#;
        let reqs_priv = "--index-url https://artifactory.corp.example/api/pypi/pypi-virtual/simple\nacme-req-mirror==1.2.3\n";
        let reqs_mixed =
            "flask==3.0.3\n--extra-index-url https://corp.example/simple\nacme-req-mixed==0.9.0\n";
        let reqs_plain = "click==8.1.7\n";
        vec![
            mem_file("poetry.lock", poetry),
            mem_file("uv.lock", uv),
            mem_file("requirements-corp.txt", reqs_priv),
            mem_file("requirements-mixed.txt", reqs_mixed),
            mem_file("requirements.txt", reqs_plain),
        ]
    }

    fn run_python_privacy_mock_osv_server(listener: TcpListener) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let Some(mut stream) = accept_with_timeout(&listener, Duration::from_secs(2)) else {
                return;
            };
            let Ok(cloned) = stream.try_clone() else {
                return;
            };
            let mut reader = std::io::BufReader::new(cloned);
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                if std::io::BufRead::read_line(&mut reader, &mut line).unwrap_or(0) == 0 {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
            }
            let mut body_buf = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body_buf);
            }
            let req_body = String::from_utf8_lossy(&body_buf);
            for expected in [
                "requests",
                "urllib3",
                "acme-poetry-mirror",
                "acme-uv-mirror",
                "acme-req-mirror",
                "click",
            ] {
                assert!(
                    req_body.contains(expected),
                    "expected `{expected}` in {req_body}"
                );
            }
            for blocked in ["acme-poetry-priv", "acme-uv-git", "acme-req-mixed", "flask"] {
                assert!(
                    !req_body.contains(blocked),
                    "non-public package `{blocked}` leaked in {req_body}"
                );
            }
            let body = r#"{"results":[{},{},{},{},{},{}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        })
    }

    #[test]
    fn python_lockfiles_withhold_non_public_origins_while_retaining_sbom_inventory() {
        let files = python_privacy_fixtures();

        // Local SBOM retains all 10 Python packages regardless of OSV origin verdict.
        let sbom = crate::collect_lockfile_sbom_report(&files);
        for pkg in [
            "requests",
            "acme-poetry-priv",
            "acme-poetry-mirror",
            "urllib3",
            "acme-uv-git",
            "acme-uv-mirror",
            "acme-req-mirror",
            "flask",
            "acme-req-mixed",
            "click",
        ] {
            assert!(
                sbom.components.iter().any(|c| c.name == pkg),
                "SBOM dropped `{pkg}`"
            );
        }

        // Without `public_registries`, only canonical PyPI + UnknownOrigin (`click`) are queried.
        let (_, targets_default, skipped_default, pol_default) =
            collect_query_targets(&files, None);
        let default_names: Vec<&str> = targets_default
            .iter()
            .map(|t| t.osv_name.as_str())
            .collect();
        assert_eq!(default_names, vec!["click", "requests", "urllib3"]);
        assert_eq!(skipped_default, 7);
        assert_eq!(pol_default, 0);

        // With `public_registries` allowlisting the corporate mirror, mock OSV receives mirrored
        // + public packages, and still withholds local/git/mixed-index packages.
        let cfg = uirapia_core::parse_uirapia_config_toml(
            "[advisories]\npublic_registries = [\"https://artifactory.corp.example/api/pypi/pypi-virtual/simple\"]\n",
        )
        .map(|c| c.advisories)
        .unwrap_or_default();
        let Ok(mirror_policy) = uirapia_core::OsvPrivacyPolicy::from_advisories_config(&cfg) else {
            return;
        };
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let handle = run_python_privacy_mock_osv_server(listener);
        let osv_url = format!("http://{addr}/v1");
        let report = sync_osv_advisories_with_options(
            &files,
            &crate::AdvisorySyncOptions {
                osv_api_url: Some(&osv_url),
                skip_enrichment: true,
                privacy_policy: Some(&mirror_policy),
                ..Default::default()
            },
        );
        let _ = handle.join();
        assert!(report.is_ok(), "{report:?}");
        if let Ok(rep) = report {
            assert_eq!(rep.unique_packages_queried, 6);
            assert_eq!(rep.skipped_non_public_packages, 4);
        }

        // With `only_verified_public = true`, `UnknownOrigin` (`click`) is also withheld.
        let mut strict_policy = mirror_policy;
        strict_policy.set_only_verified_public(true);
        let (_, strict_targets, strict_skipped, _) =
            collect_query_targets(&files, Some(&strict_policy));
        let strict_names: Vec<&str> = strict_targets.iter().map(|t| t.osv_name.as_str()).collect();
        assert_eq!(
            strict_names,
            vec![
                "acme-poetry-mirror",
                "acme-req-mirror",
                "acme-uv-mirror",
                "requests",
                "urllib3",
            ]
        );
        assert_eq!(strict_skipped, 5);
    }

    fn js_privacy_fixtures() -> Vec<ScannedFile> {
        let pkg_lock = r#"{
  "lockfileVersion": 2,
  "packages": {
    "": { "name": "app", "version": "1.0.0" },
    "packages/local-ws": { "name": "acme-v2-link", "version": "1.0.0" },
    "node_modules/acme-v2-link": { "link": true, "resolved": "packages/local-ws" },
    "node_modules/pub-npm": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/pub-npm/-/pub-npm-1.0.0.tgz"
    },
    "node_modules/pub-npm/node_modules/bundled-pub": { "version": "1.0.0", "inBundle": true },
    "node_modules/mirror-npm": {
      "version": "1.0.0",
      "resolved": "https://artifactory.corp.example/api/npm/npm-virtual/mirror-npm/-/mirror-npm-1.0.0.tgz"
    },
    "node_modules/acme-v2-priv": { "version": "1.0.0", "private": true },
    "node_modules/unknown-npm": { "version": "1.0.0" }
  },
  "dependencies": {
    "acme-v2-link": { "version": "1.0.0" },
    "acme-v2-priv": { "version": "1.0.0" }
  }
}"#;
        let pnpm = "\
lockfileVersion: '9.0'
snapshots:
  acme-pnpm-snap@1.0.0: {}
packages:
  pnpm-pub@2.0.0:
    resolution: {tarball: https://registry.npmjs.org/pnpm-pub/-/pnpm-pub-2.0.0.tgz}
  acme-pnpm-snap@1.0.0:
    resolution: {type: directory, directory: ../local}
  acme-pnpm-dir@1.0.0:
    resolution:
      type: git
      repo: https://git.corp.example/acme/pkg.git
  mirror-pnpm@1.0.0:
    resolution: {tarball: https://artifactory.corp.example/api/npm/npm-virtual/mirror-pnpm/-/mirror-pnpm-1.0.0.tgz}
";
        let yarn_classic = "\
# yarn lockfile v1
yarn-pub@^1.0.0:
  version \"1.0.0\"
  resolved \"https://registry.yarnpkg.com/yarn-pub/-/yarn-pub-1.0.0.tgz#abc\"
acme-yarn-priv@^1.0.0:
  version \"1.0.0\"
  resolved \"https://registry.yarnpkg.com.evil.example/a.tgz\"
mirror-yarn@^1.0.0:
  version \"1.0.0\"
  resolved \"https://artifactory.corp.example/api/npm/npm-virtual/mirror-yarn/-/mirror-yarn-1.0.0.tgz\"
";
        let yarn_berry = "\
__metadata:
  version: 8
\"berry-npm@npm:^1.0.0\":
  version: 1.0.0
  resolution: \"berry-npm@npm:1.0.0\"
\"acme-yarn-patch@patch:acme-yarn-patch@file%3A../local#~/.yarn/patches/p.patch\":
  version: 1.0.0
  resolution: \"acme-yarn-patch@patch:acme-yarn-patch@file%3A../local#~/.yarn/patches/p.patch\"
";
        let oversized = format!("https://registry.npmjs.org/{}", "a".repeat(2_100));
        let bun = format!(
            r#"{{"lockfileVersion":1,"packages":{{
"bun-pub":["bun-pub@1.0.0","https://registry.npmjs.org/bun-pub/-/bun-pub-1.0.0.tgz",{{}},""],
"bun-unknown":["bun-unknown@1.0.0","",{{}},""],
"mirror-bun":["mirror-bun@1.0.0","https://artifactory.corp.example/api/npm/npm-virtual/mirror-bun/-/mirror-bun-1.0.0.tgz",{{}},""],
"acme-bun-priv":["acme-bun-priv@1.0.0","https://user:pass@registry.npmjs.org/a.tgz",{{}},""],
"acme-bun-oversized":["acme-bun-oversized@1.0.0","{oversized}",{{}},""]
}}}}"#
        );
        vec![
            mem_file("package-lock.json", pkg_lock),
            mem_file("pnpm-lock.yaml", pnpm),
            mem_file("yarn.lock", yarn_classic),
            mem_file("apps/berry/yarn.lock", yarn_berry),
            mem_file("bun.lock", &bun),
        ]
    }

    fn run_js_privacy_mock_osv_server(listener: TcpListener) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let Some(mut stream) = accept_with_timeout(&listener, Duration::from_secs(2)) else {
                return;
            };
            let Ok(cloned) = stream.try_clone() else {
                return;
            };
            let mut reader = std::io::BufReader::new(cloned);
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                if std::io::BufRead::read_line(&mut reader, &mut line).unwrap_or(0) == 0 {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
            }
            let mut body_buf = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body_buf);
            }
            let req_body = String::from_utf8_lossy(&body_buf);
            for expected in [
                "berry-npm",
                "bun-pub",
                "bun-unknown",
                "bundled-pub",
                "mirror-bun",
                "mirror-npm",
                "mirror-pnpm",
                "mirror-yarn",
                "pnpm-pub",
                "pub-npm",
                "unknown-npm",
                "yarn-pub",
            ] {
                assert!(
                    req_body.contains(expected),
                    "expected `{expected}` in {req_body}"
                );
            }
            for blocked in [
                "acme-bun-oversized",
                "acme-bun-priv",
                "acme-pnpm-dir",
                "acme-pnpm-snap",
                "acme-v2-link",
                "acme-v2-priv",
                "acme-yarn-patch",
                "acme-yarn-priv",
            ] {
                assert!(
                    !req_body.contains(blocked),
                    "non-public package `{blocked}` leaked in {req_body}"
                );
            }
            let body = r#"{"results":[{},{},{},{},{},{},{},{},{},{},{},{}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        })
    }

    #[test]
    fn sync_osv_advisories_with_options_enforces_js_ts_privacy_and_retains_sbom() {
        let files = js_privacy_fixtures();
        let sbom = crate::collect_lockfile_components(&files);
        for pkg in [
            "acme-bun-oversized",
            "acme-bun-priv",
            "acme-pnpm-dir",
            "acme-pnpm-snap",
            "acme-v2-priv",
            "acme-yarn-patch",
            "acme-yarn-priv",
            "berry-npm",
            "bun-pub",
            "bun-unknown",
            "bundled-pub",
            "mirror-bun",
            "mirror-npm",
            "mirror-pnpm",
            "mirror-yarn",
            "pnpm-pub",
            "pub-npm",
            "unknown-npm",
            "yarn-pub",
        ] {
            assert!(sbom.iter().any(|c| c.name == pkg), "SBOM dropped `{pkg}`");
        }

        let (_, default_targets, default_skipped, default_pol) =
            collect_query_targets(&files, None);
        assert_eq!(default_targets.len(), 8);
        assert_eq!(default_skipped, 11);
        assert_eq!(default_pol, 0);

        let cfg = uirapia_core::parse_uirapia_config_toml(
            "[advisories]\npublic_registries = [\"https://artifactory.corp.example/api/npm/npm-virtual\"]\n",
        )
        .map(|c| c.advisories)
        .unwrap_or_default();
        let Ok(mirror_policy) = uirapia_core::OsvPrivacyPolicy::from_advisories_config(&cfg) else {
            return;
        };
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let handle = run_js_privacy_mock_osv_server(listener);
        let osv_url = format!("http://{addr}/v1");
        let report = sync_osv_advisories_with_options(
            &files,
            &crate::AdvisorySyncOptions {
                osv_api_url: Some(&osv_url),
                skip_enrichment: true,
                privacy_policy: Some(&mirror_policy),
                ..Default::default()
            },
        );
        let _ = handle.join();
        assert!(report.is_ok(), "{report:?}");
        if let Ok(rep) = report {
            assert_eq!(rep.unique_packages_queried, 12);
            assert_eq!(rep.skipped_non_public_packages, 7);
        }

        let mut strict_policy = mirror_policy;
        strict_policy.set_only_verified_public(true);
        let (_, strict_targets, strict_skipped, _) =
            collect_query_targets(&files, Some(&strict_policy));
        assert_eq!(strict_targets.len(), 9);
        assert_eq!(strict_skipped, 10);
    }

    fn polyglot_privacy_fixtures() -> Vec<ScannedFile> {
        let cargo = "\
[[package]]
name = \"serde\"
version = \"1.0.200\"
source = \"REGISTRY+HTTPS://GITHUB.COM/rust-lang/crates.io-index\"
[[package]]
name = \"acme-cargo-git\"
version = \"0.1.0\"
source = \"git+https://git.corp.example/acme/lib.git#deadbeef\" # trailing comment
[[package]]
name = \"mirror-cargo\"
version = \"0.2.0\"
source = \"sparse+https://artifactory.corp.example/cargo/index\"
";
        let gemfile = "\
GEM
  remote: https://rubygems.org/
  remote: https://index.rubygems.org/
  specs:
    rack (2.2.8)
GEM
  remote: https://artifactory.corp.example/gem-a
  remote: https://artifactory.corp.example/gem-b
  specs:
    mirror-gem-ok (1.0.0)
GEM
  remote: https://artifactory.corp.example/gem-a
  remote: https://other.corp.example/gem-c
  specs:
    acme-gem-partial (1.0.0)
PATH
  remote: ../local
  specs:
    acme-gem-path (0.1.0)
";
        let composer = r#"{"packages":[
{"name":"vendor/pub-pack","version":"1.0.0","notification-url":"https://packagist.org/downloads/","dist":{"type":"zip","url":"https://api.github.com/repos/vendor/pub-pack/zipball/1"}},
{"name":"vendor/gh-unknown","version":"1.0.0","dist":{"type":"zip","url":"https://api.github.com/repos/vendor/gh-unknown/zipball/1"}},
{"name":"vendor/mirror-php","version":"1.0.0","notification-url":"https://artifactory.corp.example/php/notify"},
{"name":"vendor/acme-php-path","version":"1.0.0","dist":{"type":"path","url":"../local"}},
{"name":"vendor/acme-php-ssh","version":"1.0.0","source":{"type":"git","url":"git@github.com:acme/priv.git"}}
]}"#;
        let pom = "\
<project><properties><pv>1.0.0</pv></properties><dependencies>
  <dependency><groupId>org.apache.commons</groupId><artifactId>commons-lang3</artifactId><version>3.14.0</version></dependency>
  <dependency><groupId>com.acme</groupId><artifactId>acme-snap</artifactId><version>1.0.0-SNAPSHOT</version></dependency>
  <dependency><groupId>com.acme</groupId><artifactId>acme-prop</artifactId><version>${project.version}</version></dependency>
  <dependency><groupId>com.acme</groupId><artifactId>acme-sys</artifactId><version>${pv}</version><scope>system</scope></dependency>
</dependencies></project>";
        let gradle = "dependencies {\n  implementation 'org.slf4j:slf4j-api:2.0.12'\n  implementation 'com.acme:acme-gradle-snap:2.0.0-snapshot'\n}\n";
        let go_mod = "\
module demo
require (
  github.com/acme/svc v1.0.0
  github.com/acme-oss/lib v1.0.0
  corp.internal/svc v1.0.0
  10.0.0.5/private v1.0.0
  github.com/local/mod v1.0.0
)
replace github.com/local/mod => C:\\local\\mod
";
        vec![
            mem_file("Cargo.lock", cargo),
            mem_file("Gemfile.lock", gemfile),
            mem_file("composer.lock", composer),
            mem_file("pom.xml", pom),
            mem_file("build.gradle.kts", gradle),
            mem_file("go.mod", go_mod),
        ]
    }

    fn run_polyglot_privacy_mock_osv_server(listener: TcpListener) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let Some(mut stream) = accept_with_timeout(&listener, Duration::from_secs(2)) else {
                return;
            };
            let Ok(cloned) = stream.try_clone() else {
                return;
            };
            let mut reader = std::io::BufReader::new(cloned);
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                if std::io::BufRead::read_line(&mut reader, &mut line).unwrap_or(0) == 0 {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
            }
            let mut body_buf = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body_buf);
            }
            let req_body = String::from_utf8_lossy(&body_buf);
            for expected in [
                "serde",
                "mirror-cargo",
                "rack",
                "mirror-gem-ok",
                "vendor/pub-pack",
                "vendor/gh-unknown",
                "vendor/mirror-php",
                "org.apache.commons:commons-lang3",
                "org.slf4j:slf4j-api",
                "github.com/acme-oss/lib",
            ] {
                assert!(
                    req_body.contains(expected),
                    "expected `{expected}` in {req_body}"
                );
            }
            for blocked in [
                "acme-cargo-git",
                "acme-gem-partial",
                "acme-gem-path",
                "acme-php-path",
                "acme-php-ssh",
                "acme-snap",
                "acme-prop",
                "acme-sys",
                "acme-gradle-snap",
                "github.com/acme/svc",
                "corp.internal/svc",
                "10.0.0.5/private",
            ] {
                assert!(
                    !req_body.contains(blocked),
                    "non-public package `{blocked}` leaked in {req_body}"
                );
            }
            let body = r#"{"results":[{},{},{},{},{},{},{},{},{},{}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        })
    }

    #[test]
    fn sync_osv_advisories_enforces_polyglot_privacy_multi_remote_goprivate_and_sbom() {
        let files = polyglot_privacy_fixtures();
        let sbom = crate::collect_lockfile_components(&files);
        for pkg in [
            "acme-cargo-git",
            "acme-gem-partial",
            "acme-gem-path",
            "acme-php-path",
            "acme-php-ssh",
            "acme-snap",
            "acme-prop",
            "acme-sys",
            "acme-gradle-snap",
            "svc",
            "private",
        ] {
            assert!(sbom.iter().any(|c| c.name == pkg), "SBOM dropped `{pkg}`");
        }
        let (_, default_targets, default_skipped, default_pol) =
            collect_query_targets(&files, None);
        assert_eq!(default_targets.len(), 8);
        assert_eq!(default_skipped, 14);
        assert_eq!(default_pol, 0);

        let cfg = uirapia_core::parse_uirapia_config_toml(
            "[advisories]\npublic_registries = [\
\"https://artifactory.corp.example/cargo/index\",\
\"https://artifactory.corp.example/gem-a\",\
\"https://artifactory.corp.example/gem-b\",\
\"https://artifactory.corp.example/php/notify\"]\n",
        )
        .map(|c| c.advisories)
        .unwrap_or_default();
        let Ok(mut policy) = uirapia_core::OsvPrivacyPolicy::from_advisories_config(&cfg) else {
            return;
        };
        assert!(policy.with_goprivate("github.com/acme").is_ok());

        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let handle = run_polyglot_privacy_mock_osv_server(listener);
        let osv_url = format!("http://{addr}/v1");
        let report = sync_osv_advisories_with_options(
            &files,
            &crate::AdvisorySyncOptions {
                osv_api_url: Some(&osv_url),
                skip_enrichment: true,
                privacy_policy: Some(&policy),
                ..Default::default()
            },
        );
        let _ = handle.join();
        assert!(report.is_ok(), "{report:?}");
        if let Ok(rep) = report {
            assert_eq!(rep.unique_packages_queried, 10);
            assert_eq!(rep.skipped_non_public_packages, 11);
            assert_eq!(rep.skipped_by_policy_packages, 1);
        }

        policy.set_only_verified_public(true);
        let (_, strict_targets, strict_skipped, strict_pol) =
            collect_query_targets(&files, Some(&policy));
        assert_eq!(strict_targets.len(), 6);
        assert_eq!(strict_skipped, 15);
        assert_eq!(strict_pol, 1);
    }

    #[test]
    fn oci_distro_allowlist_accepts_only_supported_osv_ecosystems() {
        for ok in [
            "Alpine",
            "Alpine:v3.20",
            "Alpine:v3.20.1",
            "Wolfi",
            "Chainguard",
            "Debian",
            "Debian:12",
            "Debian:12.5",
            "Ubuntu",
            "Ubuntu:24.04",
        ] {
            assert!(is_allowed_osv_os_distro(ok), "expected allowed: {ok}");
        }
        let max_len = format!("Debian:{}", "1".repeat(32));
        let too_long = format!("Debian:{}", "1".repeat(33));
        assert!(is_allowed_osv_os_distro(&max_len));
        for blocked in [
            "",
            "alpine",
            "debian",
            "ubuntu",
            "wolfi",
            "chainguard",
            "acme-linux",
            "customdebian",
            "kali",
            "Alpine:3.20",
            "Alpine:v",
            "Alpine:v3..20",
            "Alpine:v.3",
            "Alpine:v3.",
            "Wolfi:1",
            "Chainguard:1",
            "Debian:",
            "Debian:12-corp",
            "Ubuntu:24.04 ",
            &too_long,
        ] {
            assert!(
                !is_allowed_osv_os_distro(blocked),
                "expected blocked: {blocked}"
            );
        }
    }

    fn run_oci_provenance_mock_osv_server(listener: TcpListener) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let Some(mut stream) = accept_with_timeout(&listener, Duration::from_secs(2)) else {
                return;
            };
            let Ok(cloned) = stream.try_clone() else {
                return;
            };
            let mut reader = std::io::BufReader::new(cloned);
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                if std::io::BufRead::read_line(&mut reader, &mut line).unwrap_or(0) == 0 {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                }
                if line == "\r\n" || line == "\n" {
                    break;
                }
            }
            let mut body_buf = vec![0u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body_buf);
            }
            let req = String::from_utf8_lossy(&body_buf);
            for must_allow in [
                "pub-access-pkg",
                "legacy-pub",
                "mirror-ok",
                "lock-pub",
                "py-pub",
                "py-after-wh",
            ] {
                assert!(
                    req.contains(&format!("\"{must_allow}\"")),
                    "expected {must_allow} in OSV batch: {req}"
                );
            }
            for must_block in [
                "acme-os-pkg",
                "nm-priv",
                "nm-corp-reg",
                "nm-legacy-priv",
                "lock-priv",
                "lock-link",
                "py-dir",
                "py-vcs",
                "py-priv-url",
                "dual-priv",
            ] {
                assert!(
                    !req.contains(&format!("\"{must_block}\"")),
                    "blocked {must_block} leaked to OSV batch: {req}"
                );
            }
            let body = r#"{"results":[{},{},{},{},{},{}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        })
    }

    fn build_oci_e2e_python_entries() -> Vec<(&'static str, u8, &'static [u8], &'static str)> {
        vec![
            (
                "site/py_dir-1.0.dist-info/METADATA",
                b'0',
                b"Name: py-dir\nVersion: 1.0.0\n",
                "",
            ),
            (
                "site/py_dir-1.0.dist-info/direct_url.json",
                b'0',
                br#"{"dir_info":{"editable":true},"url":"file:///src/py_dir"}"#,
                "",
            ),
            (
                "site/py_vcs-1.0.dist-info/METADATA",
                b'0',
                b"Name: py-vcs\nVersion: 1.0.0\n",
                "",
            ),
            (
                "site/py_vcs-1.0.dist-info/direct_url.json",
                b'0',
                br#"{"vcs_info":{"vcs":"git"},"url":"git+https://git.corp.example/py_vcs.git"}"#,
                "",
            ),
            (
                "site/py_priv-1.0.dist-info/METADATA",
                b'0',
                b"Name: py-priv-url\nVersion: 1.0.0\n",
                "",
            ),
            (
                "site/py_priv-1.0.dist-info/direct_url.json",
                b'0',
                br#"{"url":"https://pypi.internal/simple/py-priv-url-1.0.0.whl"}"#,
                "",
            ),
            (
                "site/py_pub-1.0.dist-info/METADATA",
                b'0',
                b"Name: py-pub\nVersion: 1.0.0\n",
                "",
            ),
            (
                "site/py_pub-1.0.dist-info/direct_url.json",
                b'0',
                br#"{"url":"https://files.pythonhosted.org/packages/py_pub-1.0.0.whl"}"#,
                "",
            ),
            (
                "site/py_after_wh-1.0.dist-info/METADATA",
                b'0',
                b"Name: py-after-wh\nVersion: 1.0.0\n",
                "",
            ),
            (
                "site/py_after_wh-1.0.dist-info/direct_url.json",
                b'0',
                br#"{"dir_info":{},"url":"file:///tmp/old"}"#,
                "",
            ),
        ]
    }

    fn build_oci_e2e_node_entries() -> Vec<(&'static str, u8, &'static [u8], &'static str)> {
        vec![
            (
                "app/node_modules/dual-priv/package.json",
                b'0',
                br#"{"name":"dual-priv","version":"1.0.0"}"#,
                "",
            ),
            (
                "app/node_modules/nm-priv/package.json",
                b'0',
                br#"{"name":"nm-priv","version":"1.0.0","private":true}"#,
                "",
            ),
            (
                "app/node_modules/nm-corp-reg/package.json",
                b'0',
                br#"{"name":"nm-corp-reg","version":"1.0.0","publishConfig":{"registry":"https://npm.internal/private"}}"#,
                "",
            ),
            (
                "app/node_modules/pub-access-pkg/package.json",
                b'0',
                br#"{"name":"pub-access-pkg","version":"1.0.0","publishConfig":{"access":"public"}}"#,
                "",
            ),
            (
                "app/node_modules/legacy-pub/package.json",
                b'0',
                br#"{"name":"legacy-pub","version":"1.0.0","_resolved":"https://registry.npmjs.org/legacy-pub/-/legacy-pub-1.0.0.tgz"}"#,
                "",
            ),
            (
                "app/node_modules/nm-legacy-priv/package.json",
                b'0',
                br#"{"name":"nm-legacy-priv","version":"1.0.0","_resolved":"https://npm.internal/nm-legacy-priv.tgz"}"#,
                "",
            ),
            (
                "app/node_modules/mirror-ok/package.json",
                b'0',
                br#"{"name":"mirror-ok","version":"1.0.0","_resolved":"https://mirror.corp.example/npm/mirror-ok.tgz"}"#,
                "",
            ),
            (
                "app/node_modules/lock-pub/package.json",
                b'0',
                br#"{"name":"lock-pub","version":"1.0.0"}"#,
                "",
            ),
            (
                "app/node_modules/lock-priv/package.json",
                b'0',
                br#"{"name":"lock-priv","version":"1.0.0"}"#,
                "",
            ),
            (
                "app/node_modules/lock-link/package.json",
                b'0',
                br#"{"name":"lock-link","version":"1.0.0"}"#,
                "",
            ),
        ]
    }

    fn build_oci_provenance_e2e_archive() -> Vec<u8> {
        let mut l1_entries = vec![
            (
                "etc/os-release",
                b'0',
                b"ID=alpine\nVERSION_ID=3.20\n".as_slice(),
                "",
            ),
            (
                "lib/apk/db/installed",
                b'0',
                b"P:acme-os-pkg\nV:1.0.0-r0\n\n",
                "",
            ),
            (
                "app/package-lock.json",
                b'0',
                br#"{"packages":{"node_modules/dual-priv":{"version":"1.0.0","resolved":"https://npm.internal/dual-priv.tgz"}}}"#,
                "",
            ),
            (
                "app/node_modules/.package-lock.json",
                b'0',
                br#"{"packages":{"node_modules/lock-pub":{"version":"1.0.0","resolved":"https://registry.npmjs.org/lock-pub/-/lock-pub-1.0.0.tgz"},"node_modules/lock-priv":{"version":"1.0.0","resolved":"https://npm.internal/lock-priv.tgz"},"node_modules/lock-link":{"link":true,"version":"1.0.0"}}}"#,
                "",
            ),
        ];
        l1_entries.extend(build_oci_e2e_node_entries());
        l1_entries.extend(build_oci_e2e_python_entries());
        let l1 = crate::tests::build_tar_bytes(&l1_entries);
        let l2 = crate::tests::build_tar_bytes(&[
            (
                "etc/os-release",
                b'0',
                b"ID=acme-linux\nVERSION_ID=2026\n",
                "",
            ),
            (
                "site/py_after_wh-1.0.dist-info/.wh.direct_url.json",
                b'0',
                b"",
                "",
            ),
        ]);
        let manifest =
            br#"[{"Config":"cfg.json","RepoTags":["oci-prov:1.0"],"Layers":["l1.tar","l2.tar"]}]"#;
        crate::tests::build_tar_bytes(&[
            ("l1.tar", b'0', &l1, ""),
            ("l2.tar", b'0', &l2, ""),
            ("cfg.json", b'0', br"{}", ""),
            ("manifest.json", b'0', manifest, ""),
        ])
    }

    #[test]
    fn sync_image_oci_provenance_enforces_allowlist_and_retains_sbom() {
        let Ok(archive_tmp) = tempfile::NamedTempFile::new() else {
            return;
        };
        assert!(std::fs::write(archive_tmp.path(), build_oci_provenance_e2e_archive()).is_ok());
        let cfg = uirapia_core::parse_uirapia_config_toml(
            "[advisories]\npublic_registries = [\"https://mirror.corp.example/npm\"]\n",
        )
        .map(|c| c.advisories)
        .unwrap_or_default();
        let Ok(policy) = uirapia_core::OsvPrivacyPolicy::from_advisories_config(&cfg) else {
            return;
        };
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let handle = run_oci_provenance_mock_osv_server(listener);
        let osv_url = format!("http://{addr}/v1");
        let report = sync_image_osv_advisories_with_options(
            archive_tmp.path(),
            &crate::AdvisorySyncOptions {
                osv_api_url: Some(&osv_url),
                skip_enrichment: true,
                privacy_policy: Some(&policy),
                ..Default::default()
            },
        );
        let _ = handle.join();
        assert!(report.is_ok(), "{report:?}");
        if let Ok(rep) = report {
            assert_eq!(rep.unique_packages_queried, 6);
            assert_eq!(rep.skipped_non_public_packages, 10);
            assert_eq!(rep.skipped_by_policy_packages, 0);
        }

        let sbom_res =
            crate::scan_oci_image_archive_with_visitor(archive_tmp.path(), None, |_, _, _| {
                Vec::new()
            });
        assert!(sbom_res.is_ok(), "{sbom_res:?}");
        if let Ok(scan) = sbom_res {
            for retained in [
                "acme-os-pkg",
                "nm-priv",
                "nm-corp-reg",
                "nm-legacy-priv",
                "lock-priv",
                "lock-link",
                "py-dir",
                "py-vcs",
                "py-priv-url",
                "dual-priv",
                "pub-access-pkg",
            ] {
                assert!(
                    scan.sbom_report
                        .components
                        .iter()
                        .any(|c| c.name == retained),
                    "expected {retained} retained in local SBOM"
                );
            }
        }
    }

    proptest::proptest! {
        #[test]
        fn proptest_oci_distro_allowlist_rejects_custom_ids(
            suffix in "[a-z0-9-]{1,16}"
        ) {
            let custom = format!("acme-{suffix}");
            proptest::prop_assert!(!is_allowed_osv_os_distro(&custom));
            let deb_custom = format!("Debian:{suffix}x");
            proptest::prop_assert!(!is_allowed_osv_os_distro(&deb_custom));
        }
    }

    #[test]
    fn resolved_target_state_merge_preserves_lattice_and_unlisted_flag() {
        let non_pub = ResolvedTargetState::NonPublicLocalOrPrivate {
            unlisted_os_distro: false,
        };
        let unlisted = ResolvedTargetState::NonPublicLocalOrPrivate {
            unlisted_os_distro: true,
        };
        assert_eq!(non_pub.merge(unlisted), unlisted);
        assert_eq!(unlisted.merge(non_pub), unlisted);
        assert_eq!(ResolvedTargetState::UnknownOrigin.merge(non_pub), non_pub);
        assert_eq!(
            unlisted.merge(ResolvedTargetState::VerifiedPublic),
            ResolvedTargetState::VerifiedPublic
        );
        assert_eq!(
            ResolvedTargetState::VerifiedPublic.merge(ResolvedTargetState::PolicyExcluded),
            ResolvedTargetState::PolicyExcluded
        );
        assert_eq!(
            ResolvedTargetState::PolicyExcluded.merge(ResolvedTargetState::VerifiedPublic),
            ResolvedTargetState::PolicyExcluded
        );
    }

    #[test]
    fn plan_osv_sync_matches_live_targets_and_counts_skip_reasons() {
        let cargo = "\
[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\
[[package]]\nname = \"acme-local\"\nversion = \"0.1.0\"\n\
[[package]]\nname = \"acme-blocked\"\nversion = \"0.2.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        let go_mod = "module demo\nrequire golang.org/x/crypto v0.21.0\n";
        let files = vec![mem_file("Cargo.lock", cargo), mem_file("go.mod", go_mod)];
        let cfg = uirapia_core::parse_uirapia_config_toml(
            "[advisories]\nexclude_packages = [\"cargo:acme-blocked\"]\n",
        )
        .map(|c| c.advisories)
        .unwrap_or_default();
        let Ok(mut policy) = uirapia_core::OsvPrivacyPolicy::from_advisories_config(&cfg) else {
            return;
        };

        let plan_a = plan_osv_sync(&files, Some(&policy));
        let plan_b = plan_osv_sync(&files, Some(&policy));
        assert_eq!(plan_a, plan_b);
        assert!(plan_a.dry_run);
        assert_eq!(plan_a.source_kind, "workspace");
        assert_eq!(plan_a.sources_scanned, 2);
        assert!(!plan_a.only_verified_public);
        assert_eq!(plan_a.unique_packages_queried, 2);
        assert_eq!(plan_a.verified_public_queried, 1);
        assert_eq!(plan_a.unknown_origin_queried, 1);
        assert_eq!(plan_a.skipped_non_public_packages, 1);
        assert_eq!(plan_a.skipped_by_policy_packages, 1);
        assert_eq!(
            plan_a.skipped_reasons,
            OsvSkippedReasons {
                non_public_origin: 1,
                unlisted_os_distro: 0,
                unknown_origin_only_verified_public: 0,
                excluded_by_policy: 1,
            }
        );
        assert_eq!(
            plan_a.queries,
            vec![
                OsvPlannedQuery {
                    ecosystem: "Go".to_string(),
                    name: "golang.org/x/crypto".to_string(),
                    version: "0.21.0".to_string(),
                    provenance: OsvQueryProvenance::UnknownOrigin,
                },
                OsvPlannedQuery {
                    ecosystem: "crates.io".to_string(),
                    name: "serde".to_string(),
                    version: "1.0.200".to_string(),
                    provenance: OsvQueryProvenance::VerifiedPublic,
                },
            ]
        );
        let serialized = serde_json::to_string(&plan_a).unwrap_or_default();
        assert!(!serialized.contains("acme-local"));
        assert!(!serialized.contains("acme-blocked"));

        policy.set_only_verified_public(true);
        let strict = plan_osv_sync(&files, Some(&policy));
        assert!(strict.only_verified_public);
        assert_eq!(strict.unique_packages_queried, 1);
        assert_eq!(strict.verified_public_queried, 1);
        assert_eq!(strict.unknown_origin_queried, 0);
        assert_eq!(strict.skipped_non_public_packages, 2);
        assert_eq!(
            strict.skipped_reasons,
            OsvSkippedReasons {
                non_public_origin: 1,
                unlisted_os_distro: 0,
                unknown_origin_only_verified_public: 1,
                excluded_by_policy: 1,
            }
        );
    }

    #[test]
    fn plan_image_osv_sync_tracks_unlisted_distro_and_container_provenance() {
        let Ok(archive_tmp) = tempfile::NamedTempFile::new() else {
            return;
        };
        assert!(std::fs::write(archive_tmp.path(), build_oci_provenance_e2e_archive()).is_ok());
        let cfg = uirapia_core::parse_uirapia_config_toml(
            "[advisories]\npublic_registries = [\"https://mirror.corp.example/npm\"]\nexclude_packages = [\"npm:legacy-pub\"]\n",
        )
        .map(|c| c.advisories)
        .unwrap_or_default();
        let Ok(policy) = uirapia_core::OsvPrivacyPolicy::from_advisories_config(&cfg) else {
            return;
        };
        let plan_res = plan_image_osv_sync(archive_tmp.path(), Some(&policy));
        assert!(plan_res.is_ok(), "{plan_res:?}");
        let Ok(plan) = plan_res else { return };
        assert!(plan.dry_run);
        assert_eq!(plan.source_kind, "image");
        assert_eq!(plan.sources_scanned, 2);
        assert_eq!(plan.unique_packages_queried, 5);
        assert_eq!(plan.verified_public_queried, 3);
        assert_eq!(plan.unknown_origin_queried, 2);
        assert_eq!(plan.skipped_non_public_packages, 10);
        assert_eq!(plan.skipped_by_policy_packages, 1);
        assert_eq!(
            plan.skipped_reasons,
            OsvSkippedReasons {
                non_public_origin: 9,
                unlisted_os_distro: 1,
                unknown_origin_only_verified_public: 0,
                excluded_by_policy: 1,
            }
        );
        let serialized = serde_json::to_string(&plan).unwrap_or_default();
        for blocked in [
            "acme-os-pkg",
            "acme-linux",
            "nm-priv",
            "nm-corp-reg",
            "legacy-pub",
            "dual-priv",
            "py-dir",
            "py-vcs",
        ] {
            assert!(
                !serialized.contains(blocked),
                "plan leaked `{blocked}`: {serialized}"
            );
        }
    }

    #[test]
    fn validate_advisory_sync_urls_accepts_https_and_loopback_and_rejects_insecure() {
        assert!(
            validate_advisory_sync_urls(&crate::AdvisorySyncOptions {
                osv_api_url: Some("https://api.osv.dev/v1"),
                skip_enrichment: true,
                ..Default::default()
            })
            .is_ok()
        );
        assert!(
            validate_advisory_sync_urls(&crate::AdvisorySyncOptions {
                osv_api_url: Some("http://127.0.0.1:8080/v1"),
                skip_enrichment: true,
                ..Default::default()
            })
            .is_ok()
        );
        assert!(
            validate_advisory_sync_urls(&crate::AdvisorySyncOptions {
                osv_api_url: Some("http://evil.example/v1"),
                skip_enrichment: true,
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn shared_budget_reader_enforces_exact_cap_per_request_cap_and_retries_interrupted() {
        struct InterruptedOnceReader {
            data: &'static [u8],
            interrupted: bool,
            sent: bool,
        }

        struct FatalIoReader {
            failed: bool,
        }

        impl std::io::Read for FatalIoReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.failed {
                    self.failed = true;
                    return Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset));
                }
                Ok(0)
            }
        }

        impl std::io::Read for InterruptedOnceReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
                }
                if self.sent {
                    return Ok(0);
                }
                self.sent = true;
                let n = self.data.len().min(buf.len());
                if let (Some(dst), Some(src)) = (buf.get_mut(..n), self.data.get(..n)) {
                    dst.copy_from_slice(src);
                }
                Ok(n)
            }
        }

        let budget = AtomicU64::new(0);
        assert!(try_reserve_budget_bytes(&budget, 10, 6));
        assert!(try_reserve_budget_bytes(&budget, 10, 4));
        assert!(!try_reserve_budget_bytes(&budget, 10, 1));
        assert_eq!(budget.load(Ordering::Acquire), 10);

        let near_max = AtomicU64::new(u64::MAX - 2);
        assert!(!try_reserve_budget_bytes(&near_max, u64::MAX, 5));
        assert_eq!(near_max.load(Ordering::Acquire), u64::MAX - 2);

        let shared = AtomicU64::new(0);
        let reader = InterruptedOnceReader {
            data: b"hello",
            interrupted: false,
            sent: false,
        };
        let ok = read_bounded_body_with_shared_budget(reader, 5, &shared, 5, "test-ok");
        assert_eq!(ok.as_deref(), Ok("hello"));
        assert_eq!(shared.load(Ordering::Acquire), 5);

        let per_req_err = read_bounded_body_with_shared_budget(
            std::io::Cursor::new(b"123456"),
            5,
            &AtomicU64::new(0),
            100,
            "test-req",
        );
        assert!(per_req_err.is_err_and(|e| e.contains("exceeded 5 byte safety limit")));

        let utf8_err = read_bounded_body_with_shared_budget(
            std::io::Cursor::new([0xffu8, 0xfeu8]),
            16,
            &AtomicU64::new(0),
            16,
            "test-utf8",
        );
        assert!(utf8_err.is_err_and(|e| e.contains("non-UTF-8")));

        let io_err = read_bounded_body_with_shared_budget(
            FatalIoReader { failed: false },
            16,
            &AtomicU64::new(0),
            16,
            "test-io",
        );
        assert!(io_err.is_err_and(|e| e.contains("failed reading test-io response")));
    }

    #[test]
    fn concurrent_shared_budget_readers_never_exceed_max_total_bytes() {
        let max_total_bytes = 64 * 1024u64;
        let payload_len = 32 * 1024usize;
        let total_bytes = std::sync::Arc::new(AtomicU64::new(0));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(HYDRATE_WORKER_THREADS));
        let payload = std::sync::Arc::new(vec![b'a'; payload_len]);

        let handles: Vec<_> = (0..HYDRATE_WORKER_THREADS)
            .map(|_| {
                let total = std::sync::Arc::clone(&total_bytes);
                let gate = std::sync::Arc::clone(&barrier);
                let data = std::sync::Arc::clone(&payload);
                std::thread::spawn(move || {
                    gate.wait();
                    read_bounded_body_with_shared_budget(
                        std::io::Cursor::new(data.as_slice()),
                        MAX_OSV_RESPONSE_BYTES,
                        &total,
                        max_total_bytes,
                        "concurrent-osv",
                    )
                })
            })
            .collect();

        let mut errs = 0usize;
        let mut oks = 0usize;
        let mut joined_ok = true;
        for h in handles {
            match h.join() {
                Ok(Ok(body)) => {
                    assert_eq!(body.len(), payload_len);
                    oks += 1;
                }
                Ok(Err(err)) => {
                    assert!(
                        err.contains("cumulative OSV `/vulns` hydration exceeded"),
                        "unexpected err: {err}"
                    );
                    errs += 1;
                }
                Err(_) => joined_ok = false,
            }
        }
        assert!(joined_ok, "worker thread panicked");
        assert!(
            errs >= 4,
            "expected at least four workers to hit shared cap"
        );
        assert!(
            oks <= 2,
            "expected at most 2x32KiB responses within 64KiB cap"
        );
        assert!(total_bytes.load(Ordering::Acquire) <= max_total_bytes);
    }
}
