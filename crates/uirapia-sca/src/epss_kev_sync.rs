// SPDX-License-Identifier: Apache-2.0

//! Bounded `HTTPS` exploitability enrichment from `FIRST.org` (`EPSS` score + percentile) and the
//! `CISA KEV` catalog during explicit `uirapia advisories sync`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;

use serde::Deserialize;
use serde_json::Value;
use ureq::Agent;

use crate::advisories::AdvisoryEntry;
use crate::osv_sync::{
    parse_sync_url, sanitize_sync_error_text, validate_api_url, validate_epss_api_url,
};
use crate::vulnrichment_sync::DEFAULT_VULNRICHMENT_URL;

/// Default `FIRST.org` `EPSS` v1 `HTTPS` API endpoint.
pub const DEFAULT_EPSS_API_URL: &str = "https://api.first.org/data/v1/epss";

/// Default `CISA KEV` `HTTPS` JSON catalog feed URL.
pub const DEFAULT_KEV_FEED_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

pub(crate) const MAX_OSV_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EPSS_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_KEV_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EPSS_CVE_BATCH: usize = 80;

/// Optional endpoint and enrichment controls for [`crate::sync_osv_advisories_with_options`] and
/// [`crate::sync_image_osv_advisories_with_options`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdvisorySyncOptions<'a> {
    pub osv_api_url: Option<&'a str>,
    pub epss_api_url: Option<&'a str>,
    pub kev_feed_url: Option<&'a str>,
    pub vulnrichment_url: Option<&'a str>,
    pub skip_enrichment: bool,
    pub privacy_policy: Option<&'a uirapia_core::OsvPrivacyPolicy>,
}

/// Per-feed enrichment outcome reported in [`crate::OsvSyncReport`], distinguishing feeds that
/// were queried (even with zero matches) from feeds that were intentionally skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EnrichmentFeedStatus {
    /// Feed was queried and enriched `n` advisory records (`0` means queried, no matching data).
    Queried(usize),
    /// Feed was skipped because `--no-enrich` (`skip_enrichment: true`) was requested.
    SkippedNoEnrich,
    /// Feed was skipped because `--api-url` targeted loopback HTTP without explicit feed URLs.
    SkippedLoopbackDefault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnrichmentSkipReason {
    NoEnrich,
    LoopbackDefault,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedSyncUrls {
    pub(crate) osv: String,
    pub(crate) epss: Option<String>,
    pub(crate) epss_skip: Option<EnrichmentSkipReason>,
    pub(crate) kev: Option<String>,
    pub(crate) kev_skip: Option<EnrichmentSkipReason>,
    pub(crate) vulnrichment: Option<String>,
    pub(crate) vulnrichment_skip: Option<EnrichmentSkipReason>,
}

impl ResolvedSyncUrls {
    pub(crate) fn status_for_epss(&self, count: usize) -> EnrichmentFeedStatus {
        match self.epss_skip {
            Some(EnrichmentSkipReason::NoEnrich) => EnrichmentFeedStatus::SkippedNoEnrich,
            Some(EnrichmentSkipReason::LoopbackDefault) => {
                EnrichmentFeedStatus::SkippedLoopbackDefault
            }
            None => EnrichmentFeedStatus::Queried(count),
        }
    }

    pub(crate) fn status_for_kev(&self, count: usize) -> EnrichmentFeedStatus {
        match self.kev_skip {
            Some(EnrichmentSkipReason::NoEnrich) => EnrichmentFeedStatus::SkippedNoEnrich,
            Some(EnrichmentSkipReason::LoopbackDefault) => {
                EnrichmentFeedStatus::SkippedLoopbackDefault
            }
            None => EnrichmentFeedStatus::Queried(count),
        }
    }

    pub(crate) fn status_for_ssvc(&self, count: usize) -> EnrichmentFeedStatus {
        match self.vulnrichment_skip {
            Some(EnrichmentSkipReason::NoEnrich) => EnrichmentFeedStatus::SkippedNoEnrich,
            Some(EnrichmentSkipReason::LoopbackDefault) => {
                EnrichmentFeedStatus::SkippedLoopbackDefault
            }
            None => EnrichmentFeedStatus::Queried(count),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct EpssScores {
    probability: f64,
    percentile: Option<f64>,
}

#[derive(Debug, Deserialize, Default)]
struct KevCatalog {
    #[serde(default)]
    vulnerabilities: Vec<KevEntry>,
}

#[derive(Debug, Deserialize, Default)]
struct KevEntry {
    #[serde(rename = "cveID", default)]
    cve_id: String,
    #[serde(rename = "dateAdded", default)]
    date_added: String,
    #[serde(rename = "dueDate", default)]
    due_date: String,
    #[serde(rename = "knownRansomwareCampaignUse", default)]
    known_ransomware_campaign_use: String,
}

#[derive(Debug, Clone, Default)]
struct KevMetadata {
    date_added: Option<String>,
    due_date: Option<String>,
    ransomware_use: Option<String>,
}

pub(crate) fn is_loopback_http(raw_url: &str) -> bool {
    parse_sync_url(raw_url, true).is_ok_and(|v| v.is_loopback_http)
}

pub(crate) fn ensure_http_success(
    resp: &ureq::http::Response<ureq::Body>,
    label: &str,
) -> Result<(), String> {
    let status = resp.status();
    if status.is_redirection() {
        return Err(format!(
            "refusing HTTP redirect ({}) from {label}",
            status.as_u16()
        ));
    }
    if !status.is_success() {
        return Err(format!(
            "{label} returned unexpected HTTP status {}",
            status.as_u16()
        ));
    }
    Ok(())
}

pub(crate) fn send_get(
    agent: &Agent,
    url: &str,
    label: &str,
) -> Result<ureq::http::Response<ureq::Body>, String> {
    let result = if is_loopback_http(url) {
        agent.get(url).config().https_only(false).build().call()
    } else {
        agent.get(url).call()
    };
    result.map_err(|e| {
        format!(
            "{label} request failed: {}",
            sanitize_sync_error_text(&e.to_string())
        )
    })
}

pub(crate) fn send_post_json(
    agent: &Agent,
    url: &str,
    body_json: &str,
    label: &str,
) -> Result<ureq::http::Response<ureq::Body>, String> {
    let result = if is_loopback_http(url) {
        agent
            .post(url)
            .header("Content-Type", "application/json")
            .config()
            .https_only(false)
            .build()
            .send(body_json)
    } else {
        agent
            .post(url)
            .header("Content-Type", "application/json")
            .send(body_json)
    };
    result.map_err(|e| {
        format!(
            "{label} request failed: {}",
            sanitize_sync_error_text(&e.to_string())
        )
    })
}

pub(crate) fn resolve_sync_urls(
    opts: &AdvisorySyncOptions<'_>,
    default_osv_url: &str,
) -> Result<ResolvedSyncUrls, String> {
    let osv_url = validate_api_url(opts.osv_api_url.unwrap_or(default_osv_url))?;
    let validated_epss = opts.epss_api_url.map(validate_epss_api_url).transpose()?;
    let validated_kev = opts.kev_feed_url.map(validate_api_url).transpose()?;
    let validated_vulnrichment = opts.vulnrichment_url.map(validate_api_url).transpose()?;

    if opts.skip_enrichment {
        return Ok(ResolvedSyncUrls {
            osv: osv_url,
            epss: None,
            epss_skip: Some(EnrichmentSkipReason::NoEnrich),
            kev: None,
            kev_skip: Some(EnrichmentSkipReason::NoEnrich),
            vulnrichment: None,
            vulnrichment_skip: Some(EnrichmentSkipReason::NoEnrich),
        });
    }

    let use_loopback_hermetic_default = opts.osv_api_url.is_some_and(is_loopback_http);
    let (epss, epss_skip) = match validated_epss {
        Some(url) => (Some(url), None),
        None if use_loopback_hermetic_default => {
            (None, Some(EnrichmentSkipReason::LoopbackDefault))
        }
        None => (Some(DEFAULT_EPSS_API_URL.to_string()), None),
    };
    let (kev, kev_skip) = match validated_kev {
        Some(url) => (Some(url), None),
        None if use_loopback_hermetic_default => {
            (None, Some(EnrichmentSkipReason::LoopbackDefault))
        }
        None => (Some(DEFAULT_KEV_FEED_URL.to_string()), None),
    };
    let (vulnrichment, vulnrichment_skip) = match validated_vulnrichment {
        Some(url) => (Some(url), None),
        None if use_loopback_hermetic_default => {
            (None, Some(EnrichmentSkipReason::LoopbackDefault))
        }
        None => (Some(DEFAULT_VULNRICHMENT_URL.to_string()), None),
    };

    Ok(ResolvedSyncUrls {
        osv: osv_url,
        epss,
        epss_skip,
        kev,
        kev_skip,
        vulnrichment,
        vulnrichment_skip,
    })
}

pub(crate) fn read_bounded_body(
    resp: &mut ureq::http::Response<ureq::Body>,
    max_bytes: u64,
    label: &str,
) -> Result<String, String> {
    let cap = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    resp.body_mut()
        .as_reader()
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading {label} response: {e}"))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "{label} response exceeded {max_bytes} byte safety limit"
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("non-UTF-8 {label} response: {e}"))
}

pub(crate) fn normalize_valid_cve(raw: &str) -> Option<String> {
    let upper = raw.trim().to_ascii_uppercase();
    if !(9..=32).contains(&upper.len()) {
        return None;
    }
    let rest = upper.strip_prefix("CVE-")?;
    let (year, seq) = rest.split_once('-')?;
    if year.len() < 4 || seq.is_empty() {
        return None;
    }
    if !year.bytes().all(|b| b.is_ascii_digit()) || !seq.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(upper)
}

fn parse_unit_prob(val: &Value) -> Option<f64> {
    let num = match val {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }?;
    (num.is_finite() && (0.0..=1.0).contains(&num)).then_some(num)
}

fn parse_epss_response(body: &str, out: &mut BTreeMap<String, EpssScores>) -> Result<(), String> {
    let root: Value =
        serde_json::from_str(body).map_err(|e| format!("invalid FIRST.org EPSS JSON: {e}"))?;
    let Some(rows) = root.get("data").and_then(Value::as_array) else {
        return Ok(());
    };
    for row in rows {
        let Some(cve_raw) = row.get("cve").and_then(Value::as_str) else {
            continue;
        };
        let Some(cve) = normalize_valid_cve(cve_raw) else {
            continue;
        };
        let Some(probability) = row.get("epss").and_then(parse_unit_prob) else {
            continue;
        };
        let percentile = row.get("percentile").and_then(parse_unit_prob);
        out.insert(
            cve,
            EpssScores {
                probability,
                percentile,
            },
        );
    }
    Ok(())
}

fn fetch_epss_scores(
    agent: &Agent,
    epss_base: &str,
    cves: &[String],
) -> Result<BTreeMap<String, EpssScores>, String> {
    let mut scores = BTreeMap::new();
    let sep = if epss_base.contains('?') { '&' } else { '?' };

    for chunk in cves.chunks(MAX_EPSS_CVE_BATCH) {
        let url = format!("{epss_base}{sep}cve={}", chunk.join(","));
        let mut resp = send_get(agent, &url, "FIRST.org EPSS")?;
        ensure_http_success(&resp, "FIRST.org EPSS")?;
        let body = read_bounded_body(&mut resp, MAX_EPSS_RESPONSE_BYTES, "FIRST.org EPSS")?;
        parse_epss_response(&body, &mut scores)?;
    }

    Ok(scores)
}

fn non_empty_trimmed(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn fetch_kev_cves(agent: &Agent, kev_url: &str) -> Result<BTreeMap<String, KevMetadata>, String> {
    let mut resp = send_get(agent, kev_url, "CISA KEV")?;
    ensure_http_success(&resp, "CISA KEV")?;
    let body = read_bounded_body(&mut resp, MAX_KEV_RESPONSE_BYTES, "CISA KEV")?;
    let catalog: KevCatalog =
        serde_json::from_str(&body).map_err(|e| format!("invalid CISA KEV JSON: {e}"))?;

    let mut map = BTreeMap::new();
    for item in catalog.vulnerabilities {
        if let Some(cve) = normalize_valid_cve(&item.cve_id) {
            map.insert(
                cve,
                KevMetadata {
                    date_added: non_empty_trimmed(&item.date_added),
                    due_date: non_empty_trimmed(&item.due_date),
                    ransomware_use: non_empty_trimmed(&item.known_ransomware_campaign_use),
                },
            );
        }
    }
    Ok(map)
}

pub(crate) fn entry_cves(entry: &AdvisoryEntry) -> Vec<String> {
    let mut set = BTreeSet::new();
    if let Some(cve) = normalize_valid_cve(&entry.cve) {
        set.insert(cve);
    }
    for alias in &entry.aliases {
        if let Some(cve) = normalize_valid_cve(alias) {
            set.insert(cve);
        }
    }
    set.into_iter().collect()
}

/// Enriches synced `OSV` [`AdvisoryEntry`] records with `FIRST.org` `EPSS` scores/percentiles and
/// `CISA KEV` active-exploitation flags over `rustls`, returning `(epss_enriched, kev_enriched)`.
pub(crate) fn enrich_advisories_with_epss_and_kev(
    agent: &Agent,
    advisories: &mut [AdvisoryEntry],
    epss_url: Option<&str>,
    kev_url: Option<&str>,
) -> Result<(usize, usize), String> {
    if advisories.is_empty() || (epss_url.is_none() && kev_url.is_none()) {
        return Ok((0, 0));
    }

    let cves: Vec<String> = advisories
        .iter()
        .flat_map(entry_cves)
        .collect::<BTreeSet<String>>()
        .into_iter()
        .collect();
    if cves.is_empty() {
        return Ok((0, 0));
    }

    let epss_map = match epss_url {
        Some(url) => fetch_epss_scores(agent, url, &cves)?,
        None => BTreeMap::new(),
    };
    let kev_map = match kev_url {
        Some(url) => fetch_kev_cves(agent, url)?,
        None => BTreeMap::new(),
    };

    let mut epss_enriched = 0usize;
    let mut kev_enriched = 0usize;
    for entry in advisories {
        let candidates = entry_cves(entry);
        if candidates.is_empty() {
            continue;
        }
        if epss_url.is_some()
            && let Some(best_scores) = candidates
                .iter()
                .filter_map(|cve| epss_map.get(cve).copied())
                .max_by(|a, b| a.probability.total_cmp(&b.probability))
        {
            entry.epss = Some(best_scores.probability);
            entry.epss_percentile = best_scores.percentile;
            epss_enriched += 1;
        }
        if kev_url.is_some() {
            if let Some(kev_meta) = candidates.iter().find_map(|cve| kev_map.get(cve)) {
                entry.kev = Some(true);
                entry.kev_date_added.clone_from(&kev_meta.date_added);
                entry.kev_due_date.clone_from(&kev_meta.due_date);
                entry
                    .kev_ransomware_use
                    .clone_from(&kev_meta.ransomware_use);
                kev_enriched += 1;
            } else {
                entry.kev = Some(false);
            }
        }
    }

    Ok((epss_enriched, kev_enriched))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::thread;

    use uirapia_core::{LineIndex, ScannedFile};

    use super::*;
    use crate::{sync_osv_advisories, sync_osv_advisories_with_options};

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
        timeout: std::time::Duration,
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
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => return None,
            }
        }
    }

    fn spawn_full_mock_server(listener: TcpListener) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            for _ in 0..5 {
                let Some(mut stream) =
                    accept_with_timeout(&listener, std::time::Duration::from_secs(2))
                else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let first_line = req.lines().next().unwrap_or("");
                let body = if first_line.starts_with("POST /v1/querybatch") {
                    r#"{"results":[{"vulns":[{"id":"GHSA-lod1"}]},{"vulns":[{"id":"PYSEC-2023-pil"}]}]}"#
                        .to_string()
                } else if first_line.contains("/v1/vulns/GHSA-lod1") {
                    r#"{"id":"GHSA-lod1","aliases":["CVE-2021-23337"],"summary":"lodash template injection","database_specific":{"severity":"HIGH","cwe_ids":["CWE-94"]},"affected":[{"ranges":[{"events":[{"fixed":"4.17.21"}]}]}]}"#
                        .to_string()
                } else if first_line.contains("/v1/vulns/PYSEC-2023-pil") {
                    r#"{"id":"PYSEC-2023-pil","aliases":["CVE-2023-4863"],"summary":"libwebp heap overflow","database_specific":{"severity":"CRITICAL","cwe_ids":["CWE-787"]},"affected":[{"ranges":[{"events":[{"fixed":"10.0.1"}]}]}]}"#
                        .to_string()
                } else if first_line.contains("GET /epss") {
                    r#"{"status":"OK","data":[{"cve":"CVE-2021-23337","epss":"0.4215","percentile":"0.9735"},{"cve":"CVE-2023-4863","epss":0.9412,"percentile":0.9998}]}"#
                        .to_string()
                } else if first_line.contains("GET /kev.json") {
                    r#"{"catalogVersion":"2026.12","vulnerabilities":[{"cveID":"CVE-2023-4863","dateAdded":"2023-09-14","dueDate":"2023-10-05","knownRansomwareCampaignUse":"Known"}]}"#
                        .to_string()
                } else {
                    "{}".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        })
    }

    fn spawn_oversized_epss_server(listener: TcpListener) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            for _ in 0..3 {
                let Some(mut stream) =
                    accept_with_timeout(&listener, std::time::Duration::from_secs(2))
                else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let first_line = req.lines().next().unwrap_or("");
                let body = if first_line.starts_with("POST /v1/querybatch") {
                    r#"{"results":[{"vulns":[{"id":"GHSA-lod1"}]}]}"#.to_string()
                } else if first_line.contains("/v1/vulns/GHSA-lod1") {
                    r#"{"id":"GHSA-lod1","aliases":["CVE-2021-23337"],"summary":"lodash","database_specific":{"severity":"HIGH"},"affected":[{"ranges":[{"events":[{"fixed":"4.17.21"}]}]}]}"#
                        .to_string()
                } else {
                    "x".repeat(usize::try_from(MAX_EPSS_RESPONSE_BYTES).unwrap_or(0) + 64)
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
    fn cve_normalization_blocks_query_injection_and_non_cve_ids() {
        assert_eq!(
            normalize_valid_cve(" cve-2024-12345 "),
            Some("CVE-2024-12345".to_string())
        );
        assert_eq!(normalize_valid_cve("GHSA-1234-5678"), None);
        assert_eq!(normalize_valid_cve("CVE-2024-1234&admin=true"), None);
        assert_eq!(normalize_valid_cve("CVE-24-1"), None);
    }

    #[test]
    fn sync_with_options_rejects_plaintext_remote_epss_and_kev_urls() {
        let opts_epss = AdvisorySyncOptions {
            osv_api_url: Some("http://127.0.0.1:9999/v1"),
            epss_api_url: Some("http://example.com/epss"),
            kev_feed_url: None,
            vulnrichment_url: None,
            skip_enrichment: false,
            privacy_policy: None,
        };
        assert!(sync_osv_advisories_with_options(&[], &opts_epss).is_err());

        let opts_kev = AdvisorySyncOptions {
            osv_api_url: Some("http://127.0.0.1:9999/v1"),
            epss_api_url: None,
            kev_feed_url: Some("http://example.com/kev.json"),
            vulnrichment_url: None,
            skip_enrichment: false,
            privacy_policy: None,
        };
        assert!(sync_osv_advisories_with_options(&[], &opts_kev).is_err());
    }

    #[test]
    fn enriches_synced_advisories_with_first_epss_percentile_and_cisa_kev() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let handle = spawn_full_mock_server(listener);

        let files = vec![
            mem_file(
                "package-lock.json",
                "{\"packages\":{\"node_modules/lodash\":{\"version\":\"4.17.20\"}}}",
            ),
            mem_file("requirements.txt", "pillow==10.0.0\n"),
        ];
        let osv_url = format!("http://{addr}/v1");
        let epss_url = format!("http://{addr}/epss");
        let kev_url = format!("http://{addr}/kev.json");
        let opts = AdvisorySyncOptions {
            osv_api_url: Some(&osv_url),
            epss_api_url: Some(&epss_url),
            kev_feed_url: Some(&kev_url),
            vulnrichment_url: None,
            skip_enrichment: false,
            privacy_policy: None,
        };
        let res = sync_osv_advisories_with_options(&files, &opts);
        let _ = handle.join();
        assert!(res.is_ok(), "expected EPSS+KEV sync success, got {res:?}");
        let Ok(report) = res else { return };
        assert_eq!(report.epss_enriched_count, 2);
        assert_eq!(report.kev_enriched_count, 1);

        let lodash = report.advisories.iter().find(|a| a.package == "lodash");
        let pillow = report.advisories.iter().find(|a| a.package == "pillow");
        assert_eq!(lodash.and_then(|a| a.epss), Some(0.4215));
        assert_eq!(lodash.and_then(|a| a.epss_percentile), Some(0.9735));
        assert_eq!(lodash.and_then(|a| a.kev), Some(false));
        assert_eq!(pillow.and_then(|a| a.epss), Some(0.9412));
        assert_eq!(pillow.and_then(|a| a.epss_percentile), Some(0.9998));
        assert_eq!(pillow.and_then(|a| a.kev), Some(true));
        assert_eq!(
            pillow.and_then(|a| a.kev_date_added.as_deref()),
            Some("2023-09-14")
        );
        assert_eq!(
            pillow.and_then(|a| a.kev_due_date.as_deref()),
            Some("2023-10-05")
        );
        assert_eq!(
            pillow.and_then(|a| a.kev_ransomware_use.as_deref()),
            Some("Known")
        );
    }

    #[test]
    fn no_enrich_skips_epss_and_kev_requests() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let enrich_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&enrich_hits);
        let handle = thread::spawn(move || {
            for _ in 0..2 {
                let Some(mut stream) =
                    accept_with_timeout(&listener, std::time::Duration::from_secs(2))
                else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let first_line = req.lines().next().unwrap_or("");
                if first_line.contains("/epss") || first_line.contains("/kev") {
                    hits_clone.fetch_add(1, Ordering::Relaxed);
                }
                let body = if first_line.starts_with("POST /v1/querybatch") {
                    r#"{"results":[{"vulns":[{"id":"GHSA-lod1"}]}]}"#
                } else {
                    r#"{"id":"GHSA-lod1","aliases":["CVE-2021-23337"],"summary":"lodash","database_specific":{"severity":"HIGH"},"affected":[{"ranges":[{"events":[{"fixed":"4.17.21"}]}]}]}"#
                };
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
        let osv_url = format!("http://{addr}/v1");
        let epss_url = format!("http://{addr}/epss");
        let kev_url = format!("http://{addr}/kev.json");
        let opts = AdvisorySyncOptions {
            osv_api_url: Some(&osv_url),
            epss_api_url: Some(&epss_url),
            kev_feed_url: Some(&kev_url),
            vulnrichment_url: None,
            skip_enrichment: true,
            privacy_policy: None,
        };
        let res = sync_osv_advisories_with_options(&files, &opts);
        let _ = handle.join();
        assert!(res.is_ok());
        assert_eq!(enrich_hits.load(Ordering::Relaxed), 0);
        if let Ok(report) = res {
            assert_eq!(report.epss_enriched_count, 0);
            assert_eq!(report.kev_enriched_count, 0);
            assert_eq!(
                report.advisories.first().and_then(|a| a.epss_percentile),
                None
            );
        }
    }

    #[test]
    fn rejects_oversized_epss_http_response_body() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let handle = spawn_oversized_epss_server(listener);
        let files = vec![mem_file(
            "package-lock.json",
            "{\"packages\":{\"node_modules/lodash\":{\"version\":\"4.17.20\"}}}",
        )];
        let osv_url = format!("http://{addr}/v1");
        let epss_url = format!("http://{addr}/epss");
        let opts = AdvisorySyncOptions {
            osv_api_url: Some(&osv_url),
            epss_api_url: Some(&epss_url),
            kev_feed_url: None,
            vulnrichment_url: None,
            skip_enrichment: false,
            privacy_policy: None,
        };
        let res = sync_osv_advisories_with_options(&files, &opts);
        let _ = handle.join();
        assert!(res.is_err());
        assert!(res.err().unwrap_or_default().contains("byte safety limit"));

        let _ = sync_osv_advisories(&[], Some("http://127.0.0.1:1/v1"));
    }

    #[test]
    fn is_loopback_http_uses_strict_uri_host_matching() {
        for non_loopback in [
            "http://localhost.evil.com/epss",
            "http://localhost./epss",
            "http://127.0.0.1@evil.com/epss",
            "http://user@localhost:8080/epss",
            "http://127.0.0.2/epss",
            "http://[::ffff:127.0.0.1]/epss",
            "https://127.0.0.1/epss",
            "https://api.first.org/data/v1/epss",
            "http://localhost:/epss",
        ] {
            assert!(
                !is_loopback_http(non_loopback),
                "expected is_loopback_http == false for `{non_loopback}`"
            );
        }

        for loopback in [
            "http://127.0.0.1:8080/epss",
            "http://localhost:8080/epss?scope=public",
            "http://LOCALHOST/epss",
            "http://[::1]:8080/kev.json",
        ] {
            assert!(
                is_loopback_http(loopback),
                "expected is_loopback_http == true for `{loopback}`"
            );
        }
    }

    fn spawn_redirect_mock_server(
        listener: TcpListener,
        trap_addr: std::net::SocketAddr,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            for _ in 0..3 {
                let Some(mut stream) =
                    accept_with_timeout(&listener, std::time::Duration::from_secs(2))
                else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let first_line = req.lines().next().unwrap_or("");
                let http_reply = if first_line.starts_with("POST /v1/querybatch") {
                    let body = r#"{"results":[{"vulns":[{"id":"GHSA-lod1"}]}]}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if first_line.contains("/v1/vulns/GHSA-lod1") {
                    let body = r#"{"id":"GHSA-lod1","aliases":["CVE-2021-23337"],"summary":"lodash","database_specific":{"severity":"HIGH"},"affected":[{"ranges":[{"events":[{"fixed":"4.17.21"}]}]}]}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{trap_addr}/trap\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                };
                let _ = stream.write_all(http_reply.as_bytes());
            }
        })
    }

    #[test]
    fn rejects_epss_and_kev_redirects() {
        let Ok(trap_listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(trap_addr) = trap_listener.local_addr() else {
            return;
        };
        assert!(trap_listener.set_nonblocking(true).is_ok());

        let files = vec![mem_file(
            "package-lock.json",
            "{\"packages\":{\"node_modules/lodash\":{\"version\":\"4.17.20\"}}}",
        )];

        // 1. EPSS returns 302 Found.
        let Ok(epss_redir_listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(epss_redir_addr) = epss_redir_listener.local_addr() else {
            return;
        };
        let h1 = spawn_redirect_mock_server(epss_redir_listener, trap_addr);
        let osv_url_1 = format!("http://{epss_redir_addr}/v1");
        let epss_url_1 = format!("http://{epss_redir_addr}/epss");
        let epss_res = sync_osv_advisories_with_options(
            &files,
            &AdvisorySyncOptions {
                osv_api_url: Some(&osv_url_1),
                epss_api_url: Some(&epss_url_1),
                kev_feed_url: None,
                vulnrichment_url: None,
                skip_enrichment: false,
                privacy_policy: None,
            },
        );
        let _ = h1.join();
        assert!(epss_res.is_err());
        assert!(epss_res.err().unwrap_or_default().contains("redirect"));

        // 2. KEV returns 302 Found.
        let Ok(kev_redir_listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(kev_redir_addr) = kev_redir_listener.local_addr() else {
            return;
        };
        let h2 = spawn_redirect_mock_server(kev_redir_listener, trap_addr);
        let osv_url_2 = format!("http://{kev_redir_addr}/v1");
        let kev_url_2 = format!("http://{kev_redir_addr}/kev.json");
        let kev_res = sync_osv_advisories_with_options(
            &files,
            &AdvisorySyncOptions {
                osv_api_url: Some(&osv_url_2),
                epss_api_url: None,
                kev_feed_url: Some(&kev_url_2),
                vulnrichment_url: None,
                skip_enrichment: false,
                privacy_policy: None,
            },
        );
        let _ = h2.join();
        assert!(kev_res.is_err());
        assert!(kev_res.err().unwrap_or_default().contains("redirect"));
        assert!(
            trap_listener.accept().is_err(),
            "trap listener must receive 0 connections"
        );
    }

    #[test]
    fn missing_epss_percentile_remains_none() {
        let mut map = BTreeMap::new();
        let body = r#"{"status":"OK","data":[{"cve":"CVE-2024-1111","epss":"0.25"}]}"#;
        assert!(parse_epss_response(body, &mut map).is_ok());
        let entry = map.get("CVE-2024-1111");
        assert!(entry.is_some());
        assert_eq!(entry.and_then(|e| e.percentile), None);
    }

    #[test]
    fn resolve_sync_urls_applies_loopback_default_only_for_loopback_osv() {
        let loopback = resolve_sync_urls(
            &AdvisorySyncOptions {
                osv_api_url: Some("http://127.0.0.1:8080/v1"),
                ..Default::default()
            },
            "https://api.osv.dev/v1",
        );
        assert!(loopback.is_ok());
        if let Ok(urls) = loopback {
            assert_eq!(urls.epss, None);
            assert_eq!(urls.epss_skip, Some(EnrichmentSkipReason::LoopbackDefault));
            assert_eq!(urls.kev, None);
            assert_eq!(urls.kev_skip, Some(EnrichmentSkipReason::LoopbackDefault));
            assert_eq!(urls.vulnrichment, None);
            assert_eq!(
                urls.vulnrichment_skip,
                Some(EnrichmentSkipReason::LoopbackDefault)
            );
        }

        let public = resolve_sync_urls(&AdvisorySyncOptions::default(), "https://api.osv.dev/v1");
        assert!(public.is_ok());
        if let Ok(urls) = public {
            assert_eq!(urls.epss.as_deref(), Some(DEFAULT_EPSS_API_URL));
            assert_eq!(urls.epss_skip, None);
            assert_eq!(urls.kev.as_deref(), Some(DEFAULT_KEV_FEED_URL));
            assert_eq!(urls.kev_skip, None);
            assert_eq!(urls.vulnrichment.as_deref(), Some(DEFAULT_VULNRICHMENT_URL));
            assert_eq!(urls.vulnrichment_skip, None);
        }
    }

    #[test]
    fn send_get_and_post_scrub_transport_error_credentials_and_tokens() {
        let Ok(ephemeral) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(closed_addr) = ephemeral.local_addr() else {
            return;
        };
        drop(ephemeral);

        let agent: Agent = Agent::config_builder()
            .timeout_global(Some(std::time::Duration::from_secs(2)))
            .build()
            .into();
        let auth_marker = concat!("probe_user_", "marker_987654");
        let query_marker = concat!("probe_q_", "marker_abcdef1234");
        let loopback_url =
            format!("http://op:{auth_marker}@{closed_addr}/epss?scope={query_marker}");
        let get_err = send_get(&agent, &loopback_url, "EPSS test")
            .err()
            .unwrap_or_default();
        assert!(get_err.starts_with("EPSS test request failed:"));
        assert!(!get_err.contains(auth_marker));
        assert!(!get_err.contains(query_marker));

        let post_err = send_post_json(&agent, &loopback_url, "{}", "OSV test")
            .err()
            .unwrap_or_default();
        assert!(post_err.starts_with("OSV test request failed:"));
        assert!(!post_err.contains(auth_marker));
        assert!(!post_err.contains(query_marker));
    }
}
