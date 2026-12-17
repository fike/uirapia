// SPDX-License-Identifier: Apache-2.0

//! Opt-in `OSV.dev` v1 batch advisory synchronizer (`POST /querybatch` + `GET /vulns/{id}`).
//!
//! Keeps `uirapia scan` 100% offline by exporting normalized [`AdvisoryEntry`] records to JSON
//! (e.g. `.uirapia-advisories.json`) for subsequent `--advisory-db` consumption.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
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
    read_bounded_body, resolve_sync_urls,
};
use crate::lockfiles::{is_lockfile, parse_lockfile};

/// Default `OSV.dev` v1 `HTTPS` API base URL.
pub const DEFAULT_OSV_API_URL: &str = "https://api.osv.dev/v1";

const MAX_QUERY_BATCH_SIZE: usize = 500;
const MAX_EXACT_VERSION_RANGES: usize = 512;
const HYDRATE_WORKER_THREADS: usize = 6;
const UNPATCHED_SENTINEL_VERSION: &str = "999999.0.0";

/// Summary statistics returned by [`sync_osv_advisories`] and [`sync_osv_advisories_with_options`].
#[derive(Debug, Clone, PartialEq)]
pub struct OsvSyncReport {
    pub lockfiles_scanned: usize,
    pub unique_packages_queried: usize,
    pub epss_enriched_count: usize,
    pub kev_enriched_count: usize,
    pub advisories: Vec<AdvisoryEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct QueryTarget {
    local_ecosystem: String,
    osv_ecosystem: String,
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

pub(crate) fn validate_api_url(raw_url: &str) -> Result<String, String> {
    let clean = raw_url.trim().trim_end_matches('/');
    if clean.starts_with("https://") {
        return Ok(clean.to_string());
    }
    if clean.starts_with("http://127.0.0.1")
        || clean.starts_with("http://localhost")
        || clean.starts_with("http://[::1]")
    {
        return Ok(clean.to_string());
    }
    Err(format!(
        "refusing insecure non-HTTPS OSV API URL `{raw_url}` (use `https://` or `http://127.0.0.1`)"
    ))
}

#[allow(deprecated)]
fn install_tls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn build_http_agent() -> Agent {
    install_tls_provider();
    Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .timeout_connect(Some(Duration::from_secs(15)))
        .user_agent(concat!("uirapia/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

fn collect_query_targets(files: &[ScannedFile]) -> (usize, Vec<QueryTarget>) {
    let mut lockfiles_scanned = 0usize;
    let mut set = BTreeSet::new();

    for file in files {
        if !is_lockfile(file) {
            continue;
        }
        lockfiles_scanned += 1;
        for dep in parse_lockfile(file) {
            let Some(osv_eco) = map_osv_ecosystem(dep.ecosystem) else {
                continue;
            };
            let osv_name = dep.osv_package.unwrap_or_else(|| dep.name.clone());
            let osv_version = normalize_osv_query_version(dep.ecosystem, &dep.version);
            if osv_name.is_empty() || osv_version.is_empty() {
                continue;
            }
            set.insert(QueryTarget {
                local_ecosystem: dep.ecosystem.to_string(),
                osv_ecosystem: osv_eco.to_string(),
                local_name: dep.name,
                osv_name,
                local_version: dep.version,
                osv_version,
            });
        }
    }

    (lockfiles_scanned, set.into_iter().collect())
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
        let mut resp = agent
            .post(&endpoint)
            .header("Content-Type", "application/json")
            .send(body_json.as_str())
            .map_err(|e| format!("OSV `/querybatch` request failed: {e}"))?;
        let resp_str = read_bounded_body(&mut resp, MAX_OSV_RESPONSE_BYTES, "OSV `/querybatch`")?;

        let parsed: OsvBatchResponse = serde_json::from_str(&resp_str)
            .map_err(|e| format!("invalid OSV `/querybatch` JSON: {e}"))?;

        let base_offset = chunk_idx * MAX_QUERY_BATCH_SIZE;
        for (rel_idx, res) in parsed.results.into_iter().enumerate() {
            if !res.vulns.is_empty() {
                let ids: Vec<String> = res.vulns.into_iter().map(|v| v.id).collect();
                hits.push((base_offset + rel_idx, ids));
            }
        }
    }

    Ok(hits)
}

fn fetch_single_vuln(agent: &Agent, base_url: &str, id: &str) -> Result<OsvVulnerability, String> {
    let url = format!("{base_url}/vulns/{id}");
    let mut resp = agent
        .get(&url)
        .call()
        .map_err(|e| format!("OSV `/vulns/{id}` request failed: {e}"))?;
    let label = format!("OSV `/vulns/{id}`");
    let body = read_bounded_body(&mut resp, MAX_OSV_RESPONSE_BYTES, &label)?;
    serde_json::from_str::<OsvVulnerability>(&body)
        .map_err(|e| format!("invalid OSV `/vulns/{id}` JSON: {e}"))
}

fn hydrate_vulnerabilities(
    agent: &Agent,
    base_url: &str,
    vuln_ids: &BTreeSet<String>,
) -> Result<BTreeMap<String, OsvVulnerability>, String> {
    let ids_vec: Vec<&String> = vuln_ids.iter().collect();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(HYDRATE_WORKER_THREADS)
        .build()
        .map_err(|e| format!("failed building OSV worker pool: {e}"))?;

    let results: Result<Vec<(String, OsvVulnerability)>, String> = pool.install(|| {
        ids_vec
            .par_iter()
            .map(|id| {
                let vuln = fetch_single_vuln(agent, base_url, id)?;
                Ok(((*id).clone(), vuln))
            })
            .collect()
    });

    Ok(results?.into_iter().collect())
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

fn parse_severity_entry_score(entry: &OsvSeverityEntry) -> Option<f64> {
    let raw = entry.score.trim();
    if let Ok(num) = raw.parse::<f64>()
        && num.is_finite()
        && (0.0..=10.0).contains(&num)
    {
        return Some(num);
    }
    parse_cvss_base_score(raw)
}

fn parse_osv_severity_for_affected(
    vuln: &OsvVulnerability,
    matched_affected: &[&OsvAffected],
) -> Severity {
    if let Some(sev) = qualitative_severity(&vuln.database_specific.severity) {
        return sev;
    }

    if let Some(score) = vuln
        .severity
        .iter()
        .filter_map(parse_severity_entry_score)
        .reduce(f64::max)
    {
        return cvss_score_to_severity(score);
    }

    if let Some(score) = matched_affected
        .iter()
        .flat_map(|aff| aff.severity.iter())
        .filter_map(parse_severity_entry_score)
        .reduce(f64::max)
    {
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
        if aff_ranges.is_empty() && !aff.versions.is_empty() {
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
                push_unique_range(
                    &mut aff_seen,
                    &mut aff_ranges,
                    AdvisoryVersionRange {
                        introduced: Some(ver_trimmed.to_string()),
                        fixed: None,
                        last_affected: Some(ver_trimmed.to_string()),
                        limit: None,
                    },
                    MAX_EXACT_VERSION_RANGES,
                );
            }
            for raw_ver in &aff.versions {
                if aff_ranges.len() >= MAX_EXACT_VERSION_RANGES {
                    break;
                }
                let ver = raw_ver.trim();
                if ver.is_empty() {
                    continue;
                }
                push_unique_range(
                    &mut aff_seen,
                    &mut aff_ranges,
                    AdvisoryVersionRange {
                        introduced: Some(ver.to_string()),
                        fixed: None,
                        last_affected: Some(ver.to_string()),
                        limit: None,
                    },
                    MAX_EXACT_VERSION_RANGES,
                );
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
) -> (String, bool) {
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
    if let Some(fix) = best {
        (fix, true)
    } else {
        (UNPATCHED_SENTINEL_VERSION.to_string(), false)
    }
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

    let (ranges, saw_constraint) = extract_ranges_from_affected(
        &matched_affected,
        &target.local_ecosystem,
        &target.local_version,
    );
    let (fixed_version, has_fix) = if saw_constraint {
        let matching_ranges: Vec<&AdvisoryVersionRange> = ranges
            .iter()
            .filter(|range| range.contains_version(&target.local_ecosystem, &target.local_version))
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
            .min_by(|a, b| compare_ecosystem_versions(&target.local_ecosystem, a, b))
            .map(str::to_string);
        match best_fix {
            Some(fix) => (fix, true),
            None => (UNPATCHED_SENTINEL_VERSION.to_string(), false),
        }
    } else {
        (UNPATCHED_SENTINEL_VERSION.to_string(), false)
    };

    let cve = vuln
        .aliases
        .iter()
        .find(|a| a.starts_with("CVE-"))
        .cloned()
        .unwrap_or_else(|| vuln.id.clone());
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
        cwe: parse_osv_cwe(vuln),
        severity: parse_osv_severity_for_affected(vuln, &matched_affected),
        epss: 0.0,
        epss_percentile: None,
        kev: false,
        summary,
    })
}

/// Bounded fuzz entry point exercising `OSV` vulnerability JSON deserialization, `affected`
/// package/ecosystem filtering, and interval matching across untrusted payloads.
pub fn fuzz_osv_vuln_json(raw_json: &str) {
    let Ok(vuln) = serde_json::from_str::<OsvVulnerability>(raw_json) else {
        return;
    };
    let targets = [
        QueryTarget {
            local_ecosystem: "cargo".to_string(),
            osv_ecosystem: "crates.io".to_string(),
            local_name: "demo".to_string(),
            osv_name: "demo".to_string(),
            local_version: "1.2.3".to_string(),
            osv_version: "1.2.3".to_string(),
        },
        QueryTarget {
            local_ecosystem: "npm".to_string(),
            osv_ecosystem: "npm".to_string(),
            local_name: "axios".to_string(),
            osv_name: "axios".to_string(),
            local_version: "0.31.2".to_string(),
            osv_version: "0.31.2".to_string(),
        },
        QueryTarget {
            local_ecosystem: "Debian:12".to_string(),
            osv_ecosystem: "Debian:12".to_string(),
            local_name: "openssl".to_string(),
            osv_name: "openssl".to_string(),
            local_version: "1:1.2.11.dfsg-2".to_string(),
            osv_version: "1:1.2.11.dfsg-2".to_string(),
        },
    ];
    for target in &targets {
        if let Some(entry) = build_advisory_entry(target, &vuln) {
            let _ = entry.matches_version(&target.local_ecosystem, &target.local_version);
            let _ = entry.effective_fixed_version(&target.local_ecosystem, &target.local_version);
        }
    }
}

/// Queries `OSV.dev` (or a custom `OSV` v1 mirror) for all lockfile dependencies in `files`,
/// enriching matched `CVE`s with `FIRST.org` `EPSS` and `CISA KEV` telemetry when enabled.
pub fn sync_osv_advisories_with_options(
    files: &[ScannedFile],
    opts: &AdvisorySyncOptions<'_>,
) -> Result<OsvSyncReport, String> {
    let (lockfiles_scanned, targets) = collect_query_targets(files);
    execute_osv_sync(lockfiles_scanned, &targets, opts)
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

/// Inventories packages from an OCI / `docker save` container archive and queries `OSV.dev`
/// plus optional `EPSS`/`KEV` feeds for OS (`apk`/`deb`) and application dependencies.
pub fn sync_image_osv_advisories_with_options(
    archive_path: &Path,
    opts: &AdvisorySyncOptions<'_>,
) -> Result<OsvSyncReport, String> {
    let report =
        crate::scan_oci_image_archive_with_visitor(archive_path, None, |_, _, _| Vec::new())?;
    let mut targets = BTreeSet::new();
    for comp in &report.sbom_report.components {
        let local_name = match (comp.ecosystem.as_str(), &comp.group) {
            ("npm" | "go" | "packagist", Some(grp)) => format!("{grp}/{}", comp.name),
            ("maven", Some(grp)) => format!("{grp}:{}", comp.name),
            _ => comp.name.clone(),
        };
        let (local_ecosystem, osv_ecosystem) = if matches!(comp.ecosystem.as_str(), "apk" | "deb") {
            let distro = report.os_distro.clone().unwrap_or_else(|| {
                if comp.ecosystem == "apk" {
                    "Alpine".to_string()
                } else {
                    "Debian".to_string()
                }
            });
            (distro.clone(), distro)
        } else if let Some(osv_eco) = map_osv_ecosystem(&comp.ecosystem) {
            (comp.ecosystem.clone(), osv_eco.to_string())
        } else {
            continue;
        };
        let osv_version = normalize_osv_query_version(&comp.ecosystem, &comp.version);
        if local_name.is_empty() || osv_version.is_empty() {
            continue;
        }
        targets.insert(QueryTarget {
            local_ecosystem,
            osv_ecosystem,
            local_name: local_name.clone(),
            osv_name: local_name,
            local_version: comp.version.clone(),
            osv_version,
        });
    }
    let collected: Vec<QueryTarget> = targets.into_iter().collect();
    execute_osv_sync(report.layers_scanned, &collected, opts)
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

fn execute_osv_sync(
    lockfiles_scanned: usize,
    targets: &[QueryTarget],
    opts: &AdvisorySyncOptions<'_>,
) -> Result<OsvSyncReport, String> {
    let (base_url, epss_url, kev_url) = resolve_sync_urls(opts, DEFAULT_OSV_API_URL)?;
    if targets.is_empty() {
        return Ok(OsvSyncReport {
            lockfiles_scanned,
            unique_packages_queried: 0,
            epss_enriched_count: 0,
            kev_enriched_count: 0,
            advisories: Vec::new(),
        });
    }

    let agent = build_http_agent();
    let batch_hits = query_osv_batches(&agent, &base_url, targets)?;
    let mut unique_ids = BTreeSet::new();
    for (_, ids) in &batch_hits {
        for id in ids {
            unique_ids.insert(id.clone());
        }
    }

    if unique_ids.is_empty() {
        return Ok(OsvSyncReport {
            lockfiles_scanned,
            unique_packages_queried: targets.len(),
            epss_enriched_count: 0,
            kev_enriched_count: 0,
            advisories: Vec::new(),
        });
    }

    let hydrated = hydrate_vulnerabilities(&agent, &base_url, &unique_ids)?;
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
                    for range in entry.ranges.drain(..) {
                        if !existing.ranges.contains(&range) {
                            existing.ranges.push(range);
                        }
                    }
                    if compare_ecosystem_versions(
                        &target.local_ecosystem,
                        &entry.fixed_version,
                        &existing.fixed_version,
                    ) == std::cmp::Ordering::Less
                    {
                        existing.fixed_version = entry.fixed_version;
                    }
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
        epss_url.as_deref(),
        kev_url.as_deref(),
    )?;

    Ok(OsvSyncReport {
        lockfiles_scanned,
        unique_packages_queried: targets.len(),
        epss_enriched_count,
        kev_enriched_count,
        advisories,
    })
}

#[cfg(test)]
mod tests {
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
                let Ok((mut stream, _)) = listener.accept() else {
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
        let grpc = report.advisories.iter().find(|a| a.package == "grpc");
        assert!(axios.is_some());
        assert!(grpc.is_some());
        if let Some(a) = axios {
            assert_eq!(a.fixed_version, "1.16.0");
            assert_eq!(a.cve, "CVE-2026-44494");
            assert_eq!(a.severity, Severity::High);
        }
        if let Some(g) = grpc {
            assert_eq!(g.fixed_version, "1.79.3");
            assert_eq!(g.cve, "CVE-2026-33186");
            assert_eq!(g.severity, Severity::Critical);
        }
    }

    fn spawn_mock_image_osv_server(listener: TcpListener) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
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
        let _ = handle.join();
        assert!(sync_res.is_ok(), "image osv sync failed: {sync_res:?}");
        let Ok(sync_report) = sync_res else { return };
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
                let Ok((mut stream, _)) = listener.accept() else {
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
            ("1:1.2.11.dfsg-4".to_string(), true)
        );
        assert_eq!(
            select_fixed_version(&deb_epoch, "deb", "1:1.2.11.dfsg-10"),
            (UNPATCHED_SENTINEL_VERSION.to_string(), false)
        );

        let deb_tilde = parse_test_vuln(
            r#"{"id":"DEB-2","affected":[{"ranges":[{"events":[{"fixed":"3.0.13-1~deb12u0"},{"fixed":"3.0.13-1~deb12u2"}]}]}]}"#,
        );
        assert_eq!(
            select_fixed_version(&deb_tilde, "Debian:12", "3.0.13-1~deb12u1"),
            ("3.0.13-1~deb12u2".to_string(), true)
        );

        let apk_rev = parse_test_vuln(
            r#"{"id":"APK-1","affected":[{"ranges":[{"events":[{"fixed":"1.3.1-r0"},{"fixed":"1.3.1-r10"},{"fixed":"1.3.1-r5"}]}]}]}"#,
        );
        assert_eq!(
            select_fixed_version(&apk_rev, "Alpine:v3.20", "1.3.1-r1"),
            ("1.3.1-r5".to_string(), true)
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
                let Ok((mut stream, _)) = listener.accept() else {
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

        let cargo_lock = "[[package]]\nname = \"demo-crate\"\nversion = \"1.5.0\"\n";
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
                report.advisories.first().map(|a| a.fixed_version.as_str()),
                Some("2.0.0")
            );
        }
    }

    fn npm_target(name: &str, ver: &str) -> QueryTarget {
        QueryTarget {
            local_ecosystem: "npm".to_string(),
            osv_ecosystem: "npm".to_string(),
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
            assert_eq!(entry.fixed_version, "0.31.1");
            assert_eq!(entry.ranges.len(), 2);
        }
        let v1 = build_advisory_entry(&npm_target("axios", "1.15.0"), &multi_branch);
        assert!(v1.is_some());
        if let Some(entry) = v1 {
            assert_eq!(entry.fixed_version, "1.16.0");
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
            assert_eq!(entry.fixed_version, "1.2.0");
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
            assert_eq!(entry.fixed_version, UNPATCHED_SENTINEL_VERSION);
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
                let Ok((mut stream, _)) = listener.accept() else {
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
            assert_eq!(entry.fixed_version, super::UNPATCHED_SENTINEL_VERSION);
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
        assert!(star_entry.is_some_and(|e| e.fixed_version == super::UNPATCHED_SENTINEL_VERSION));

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
}
