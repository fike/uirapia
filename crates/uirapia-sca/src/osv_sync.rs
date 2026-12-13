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

use crate::advisories::{AdvisoryEntry, is_version_vulnerable, parse_semver};
use crate::epss_kev_sync::{
    AdvisorySyncOptions, MAX_OSV_RESPONSE_BYTES, enrich_advisories_with_epss_and_kev,
    read_bounded_body, resolve_sync_urls,
};
use crate::lockfiles::{is_lockfile, parse_lockfile};

/// Default `OSV.dev` v1 `HTTPS` API base URL.
pub const DEFAULT_OSV_API_URL: &str = "https://api.osv.dev/v1";

const MAX_QUERY_BATCH_SIZE: usize = 500;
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
struct OsvAffected {
    #[serde(default)]
    ranges: Vec<OsvRange>,
}

#[derive(Debug, Deserialize, Default)]
struct OsvRange {
    #[serde(default)]
    events: Vec<OsvEvent>,
}

#[derive(Debug, Deserialize, Default)]
struct OsvEvent {
    #[serde(default)]
    fixed: Option<String>,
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

fn parse_osv_severity(vuln: &OsvVulnerability) -> Severity {
    match vuln
        .database_specific
        .severity
        .trim()
        .to_ascii_uppercase()
        .as_str()
    {
        "CRITICAL" => return Severity::Critical,
        "HIGH" => return Severity::High,
        "MODERATE" | "MEDIUM" => return Severity::Medium,
        "LOW" => return Severity::Low,
        _ => {}
    }
    for s in &vuln.severity {
        if let Ok(score) = s.score.trim().parse::<f64>() {
            return if score >= 9.0 {
                Severity::Critical
            } else if score >= 7.0 {
                Severity::High
            } else if score >= 4.0 {
                Severity::Medium
            } else {
                Severity::Low
            };
        }
    }
    Severity::Medium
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

fn select_fixed_version(vuln: &OsvVulnerability, installed_ver: &str) -> (String, bool) {
    let mut candidates: Vec<String> = Vec::new();
    for aff in &vuln.affected {
        for rng in &aff.ranges {
            for ev in &rng.events {
                if let Some(fixed) = &ev.fixed
                    && is_version_vulnerable(installed_ver, fixed)
                {
                    candidates.push(fixed.clone());
                }
            }
        }
    }
    candidates.sort_by(|a, b| match (parse_semver(a), parse_semver(b)) {
        (Some(pa), Some(pb)) => pa
            .tuple
            .cmp(&pb.tuple)
            .then_with(|| pa.subpatch.cmp(&pb.subpatch)),
        _ => a.cmp(b),
    });
    if let Some(best) = candidates.into_iter().next() {
        (best, true)
    } else {
        (UNPATCHED_SENTINEL_VERSION.to_string(), false)
    }
}

fn build_advisory_entry(target: &QueryTarget, vuln: &OsvVulnerability) -> AdvisoryEntry {
    let cve = vuln
        .aliases
        .iter()
        .find(|a| a.starts_with("CVE-"))
        .cloned()
        .unwrap_or_else(|| vuln.id.clone());
    let (fixed_version, has_fix) = select_fixed_version(vuln, &target.local_version);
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

    AdvisoryEntry {
        package: target.local_name.clone(),
        ecosystem: Some(target.local_ecosystem.clone()),
        fixed_version,
        cve,
        cwe: parse_osv_cwe(vuln),
        severity: parse_osv_severity(vuln),
        epss: 0.0,
        epss_percentile: None,
        kev: false,
        summary,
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
    let mut advisories = Vec::new();

    for (target_idx, ids) in batch_hits {
        let Some(target) = targets.get(target_idx) else {
            continue;
        };
        for id in ids {
            let Some(vuln) = hydrated.get(&id) else {
                continue;
            };
            let entry = build_advisory_entry(target, vuln);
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
}
