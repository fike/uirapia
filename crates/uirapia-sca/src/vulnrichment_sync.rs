// SPDX-License-Identifier: Apache-2.0

//! Bounded streaming `CISA Vulnrichment` SSVC enrichment (`ADR 0014`).
//!
//! Supports two ingestion modes via `--vulnrichment-url <URL>`:
//! - **Option A (default):** Targeted CVE 5.1 ADP lookup (`{base}/{year}/{bucket}xxx/{CVE}.json`)
//!   for only the unique CVEs matched by `OSV.dev` sync.
//! - **Option B (`.json` / `.json.gz`):** Single streaming compact pre-indexed SSVC feed skipping
//!   unmatched CVEs via `serde::de::IgnoredAny`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{self, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::read::MultiGzDecoder;
use rayon::prelude::*;
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use uirapia_core::{SsvcAutomatable, SsvcExploitation, SsvcSignals, SsvcTechnicalImpact};
use ureq::Agent;

use crate::advisories::AdvisoryEntry;
use crate::epss_kev_sync::{
    ensure_http_success, entry_cves, is_loopback_http, normalize_valid_cve, send_get,
};
use crate::osv_sync::sanitize_sync_error_text;

/// Default `CISA Vulnrichment` raw CVE 5.1 ADP base URL (Option A targeted lookup).
pub const DEFAULT_VULNRICHMENT_URL: &str =
    "https://raw.githubusercontent.com/cisagov/vulnrichment/develop";

const CISA_ADP_ORG_ID: &str = "134c704f-9b21-4f2e-91b3-4a467353bcc0";
const MAX_VULNRICHMENT_CVES: usize = 500;
const MAX_VULNRICHMENT_CVE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_VULNRICHMENT_INDEX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_VULNRICHMENT_COMPRESSED_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TOTAL_VULNRICHMENT_BYTES: u64 = 32 * 1024 * 1024;
const VULNRICHMENT_WORKER_THREADS: usize = 6;
const VULNRICHMENT_GZIP_RATIO_FLOOR_BYTES: u64 = 256 * 1024;
const MAX_VULNRICHMENT_GZIP_RATIO: u64 = 100;
const MAX_VULNRICHMENT_JSON_DEPTH: usize = 32;
const MAX_COMPACT_INDEX_ENTRIES: usize = 500_000;
const MAX_FUZZ_PAYLOAD_BYTES: usize = 64 * 1024;

/// Maps a validated `CVE-YYYY-NNNN...` identifier to its relative path in `cisagov/vulnrichment`
/// (for example, `CVE-2023-4863` -> `2023/4xxx/CVE-2023-4863.json`).
pub(crate) fn cve_to_vulnrichment_rel_path(cve: &str) -> Option<String> {
    let norm = normalize_valid_cve(cve)?;
    let rest = norm.strip_prefix("CVE-")?;
    let (year, seq) = rest.split_once('-')?;
    let bucket = if seq.len() <= 3 {
        "0xxx".to_string()
    } else {
        let prefix_len = seq.len() - 3;
        let prefix = seq.get(..prefix_len)?.trim_start_matches('0');
        if prefix.is_empty() {
            "0xxx".to_string()
        } else {
            format!("{prefix}xxx")
        }
    };
    Some(format!("{year}/{bucket}/{norm}.json"))
}

/// Returns `true` when `url` selects Option B compact pre-indexed `.json` or `.json.gz` mode.
pub(crate) fn is_compact_index_url(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed
        .len()
        .checked_sub(5)
        .and_then(|start| trimmed.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(".json"))
        || trimmed
            .len()
            .checked_sub(8)
            .and_then(|start| trimmed.get(start..))
            .is_some_and(|tail| tail.eq_ignore_ascii_case(".json.gz"))
}

fn read_up_to_two<R: Read>(reader: &mut R) -> io::Result<([u8; 2], usize)> {
    let mut prefix = [0u8; 2];
    let mut filled = 0usize;
    while filled < 2 {
        let Some(dst) = prefix.get_mut(filled..) else {
            break;
        };
        match reader.read(dst) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok((prefix, filled))
}

struct PeekTwoCountingReader<R> {
    prefix: [u8; 2],
    prefix_len: usize,
    prefix_pos: usize,
    compressed_bytes: Arc<AtomicU64>,
    max_compressed_bytes: u64,
    inner: R,
}

impl<R: Read> PeekTwoCountingReader<R> {
    fn from_reader(mut inner: R, max_compressed_bytes: u64) -> io::Result<(Self, [u8; 2], usize)> {
        let (prefix, prefix_len) = read_up_to_two(&mut inner)?;
        let len_u64 = u64::try_from(prefix_len).unwrap_or(u64::MAX);
        if len_u64 > max_compressed_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "CISA Vulnrichment compressed payload exceeded {max_compressed_bytes} byte safety limit"
                ),
            ));
        }
        let compressed_bytes = Arc::new(AtomicU64::new(len_u64));
        Ok((
            Self {
                prefix,
                prefix_len,
                prefix_pos: 0,
                compressed_bytes,
                max_compressed_bytes,
                inner,
            },
            prefix,
            prefix_len,
        ))
    }

    fn compressed_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.compressed_bytes)
    }
}

impl<R: Read> Read for PeekTwoCountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.prefix_pos < self.prefix_len {
            let avail = self
                .prefix
                .get(self.prefix_pos..self.prefix_len)
                .unwrap_or(&[]);
            let to_copy = avail.len().min(buf.len());
            if let (Some(dst), Some(src)) = (buf.get_mut(..to_copy), avail.get(..to_copy)) {
                dst.copy_from_slice(src);
                self.prefix_pos += to_copy;
                return Ok(to_copy);
            }
            return Ok(0);
        }
        let read = self.inner.read(buf)?;
        if read > 0 {
            let delta = u64::try_from(read).unwrap_or(u64::MAX);
            let prev = self.compressed_bytes.fetch_add(delta, Ordering::Relaxed);
            if prev.saturating_add(delta) > self.max_compressed_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "CISA Vulnrichment compressed payload exceeded {} byte safety limit",
                        self.max_compressed_bytes
                    ),
                ));
            }
        }
        Ok(read)
    }
}

struct GzipRatioReader<R: Read> {
    decoder: MultiGzDecoder<PeekTwoCountingReader<R>>,
    compressed_bytes: Arc<AtomicU64>,
    decompressed_bytes: u64,
    label: &'static str,
}

impl<R: Read> Read for GzipRatioReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.decoder.read(buf)?;
        if n == 0 {
            return Ok(0);
        }
        self.decompressed_bytes = self
            .decompressed_bytes
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        let compressed = self.compressed_bytes.load(Ordering::Relaxed).max(1);
        if self.decompressed_bytes > VULNRICHMENT_GZIP_RATIO_FLOOR_BYTES
            && self.decompressed_bytes > compressed.saturating_mul(MAX_VULNRICHMENT_GZIP_RATIO)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} gzip decompression ratio exceeded {MAX_VULNRICHMENT_GZIP_RATIO}:1 safety limit",
                    self.label
                ),
            ));
        }
        Ok(n)
    }
}

enum MaybeGzipReader<R: Read> {
    Plain(PeekTwoCountingReader<R>),
    Gzip(Box<GzipRatioReader<R>>),
}

impl<R: Read> Read for MaybeGzipReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(r) => r.read(buf),
            Self::Gzip(r) => r.read(buf),
        }
    }
}

struct StreamBudgetConfig<'a> {
    max_bytes: u64,
    max_compressed_bytes: u64,
    http_gzip_content_len: Option<u64>,
    total_budget: Option<&'a AtomicU64>,
    max_total_bytes: u64,
    label: &'static str,
}

struct BoundedJsonStreamReader<'a, R: Read> {
    inner: MaybeGzipReader<R>,
    bytes_read: u64,
    cfg: StreamBudgetConfig<'a>,
    depth: usize,
    in_string: bool,
    escaped: bool,
}

impl<'a, R: Read> BoundedJsonStreamReader<'a, R> {
    fn open(inner: R, cfg: StreamBudgetConfig<'a>) -> io::Result<Self> {
        let (peek, magic, len) =
            PeekTwoCountingReader::from_reader(inner, cfg.max_compressed_bytes)?;
        let maybe_gzip = if len == 2 && magic == [0x1f, 0x8b] {
            let compressed_bytes = peek.compressed_counter();
            MaybeGzipReader::Gzip(Box::new(GzipRatioReader {
                decoder: MultiGzDecoder::new(peek),
                compressed_bytes,
                decompressed_bytes: 0,
                label: cfg.label,
            }))
        } else {
            MaybeGzipReader::Plain(peek)
        };
        Ok(Self {
            inner: maybe_gzip,
            bytes_read: 0,
            cfg,
            depth: 0,
            in_string: false,
            escaped: false,
        })
    }

    fn track_json_depth(&mut self, chunk: &[u8]) -> io::Result<()> {
        for &b in chunk {
            if self.in_string {
                if self.escaped {
                    self.escaped = false;
                } else if b == b'\\' {
                    self.escaped = true;
                } else if b == b'"' {
                    self.in_string = false;
                }
                continue;
            }
            match b {
                b'"' => self.in_string = true,
                b'{' | b'[' => {
                    self.depth += 1;
                    if self.depth > MAX_VULNRICHMENT_JSON_DEPTH {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "{} JSON exceeded maximum nesting depth ({MAX_VULNRICHMENT_JSON_DEPTH})",
                                self.cfg.label
                            ),
                        ));
                    }
                }
                b'}' | b']' => {
                    self.depth = self.depth.saturating_sub(1);
                }
                _ => {}
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for BoundedJsonStreamReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 {
            return Ok(0);
        }
        let delta = u64::try_from(n).unwrap_or(u64::MAX);
        self.bytes_read = self.bytes_read.saturating_add(delta);
        if self.bytes_read > self.cfg.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} response exceeded {} byte safety limit",
                    self.cfg.label, self.cfg.max_bytes
                ),
            ));
        }
        if let Some(content_len) = self.cfg.http_gzip_content_len {
            let compressed = content_len.max(1);
            if self.bytes_read > VULNRICHMENT_GZIP_RATIO_FLOOR_BYTES
                && self.bytes_read > compressed.saturating_mul(MAX_VULNRICHMENT_GZIP_RATIO)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{} gzip decompression ratio exceeded {MAX_VULNRICHMENT_GZIP_RATIO}:1 safety limit",
                        self.cfg.label
                    ),
                ));
            }
        }
        if let Some(total) = self.cfg.total_budget {
            let prev = total.fetch_add(delta, Ordering::AcqRel);
            if prev.saturating_add(delta) > self.cfg.max_total_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "cumulative {} hydration exceeded {} byte safety limit",
                        self.cfg.label, self.cfg.max_total_bytes
                    ),
                ));
            }
        }
        if let Some(chunk) = buf.get(..n) {
            self.track_json_depth(chunk)?;
        }
        Ok(n)
    }
}

fn response_http_gzip_content_len(resp: &ureq::http::Response<ureq::Body>) -> Option<u64> {
    let is_gzip = resp
        .headers()
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|enc| enc.trim().eq_ignore_ascii_case("gzip"));
    if !is_gzip {
        return None;
    }
    resp.headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

#[derive(Debug, Default)]
struct PartialSsvc {
    exploitation: Option<SsvcExploitation>,
    automatable: Option<SsvcAutomatable>,
    technical_impact: Option<SsvcTechnicalImpact>,
}

impl PartialSsvc {
    fn merge_signals(&mut self, incoming: SsvcSignals) {
        if let Some(exp) = incoming.exploitation() {
            self.exploitation = Some(match self.exploitation {
                Some(prev) => prev.max(exp),
                None => exp,
            });
        }
        if let Some(auto) = incoming.automatable() {
            self.automatable = Some(match self.automatable {
                Some(prev) => prev.max(auto),
                None => auto,
            });
        }
        if let Some(impact) = incoming.technical_impact() {
            self.technical_impact = Some(match self.technical_impact {
                Some(prev) => prev.max(impact),
                None => impact,
            });
        }
    }

    const fn into_signals(self) -> Option<SsvcSignals> {
        SsvcSignals::new(self.exploitation, self.automatable, self.technical_impact)
    }
}

struct SsvcOptionEntry(Option<SsvcSignals>);

impl<'de> Deserialize<'de> for SsvcOptionEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SsvcOptionVisitor;

        impl<'de> Visitor<'de> for SsvcOptionVisitor {
            type Value = SsvcOptionEntry;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an SSVC option JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut partial = PartialSsvc::default();
                while let Some(key) = map.next_key::<String>()? {
                    match key.trim().to_ascii_lowercase().as_str() {
                        "exploitation" => {
                            let val = map.next_value::<String>()?;
                            let parsed = SsvcExploitation::parse(&val).ok_or_else(|| {
                                de::Error::custom(format!(
                                    "invalid SSVC Exploitation value `{val}`"
                                ))
                            })?;
                            partial.exploitation = Some(parsed);
                        }
                        "automatable" => {
                            let val = map.next_value::<String>()?;
                            let parsed = SsvcAutomatable::parse(&val).ok_or_else(|| {
                                de::Error::custom(format!("invalid SSVC Automatable value `{val}`"))
                            })?;
                            partial.automatable = Some(parsed);
                        }
                        "technical impact" | "technical_impact" => {
                            let val = map.next_value::<String>()?;
                            let parsed = SsvcTechnicalImpact::parse(&val).ok_or_else(|| {
                                de::Error::custom(format!(
                                    "invalid SSVC Technical Impact value `{val}`"
                                ))
                            })?;
                            partial.technical_impact = Some(parsed);
                        }
                        _ => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(SsvcOptionEntry(partial.into_signals()))
            }
        }

        deserializer.deserialize_map(SsvcOptionVisitor)
    }
}

#[derive(Deserialize)]
struct Cve5Record {
    #[serde(rename = "dataType", default)]
    data_type: Option<String>,
    #[serde(rename = "cveMetadata", default)]
    cve_metadata: Option<Cve5Metadata>,
    containers: Cve5Containers,
}

#[derive(Deserialize, Default)]
struct Cve5Metadata {
    #[serde(rename = "cveId", default)]
    cve_id: Option<String>,
}

#[derive(Deserialize, Default)]
struct Cve5Containers {
    #[serde(default)]
    adp: Vec<Cve5AdpContainer>,
}

#[derive(Deserialize, Default)]
struct Cve5AdpContainer {
    #[serde(rename = "providerMetadata", default)]
    provider_metadata: Option<Cve5ProviderMetadata>,
    #[serde(default)]
    metrics: Vec<Cve5Metric>,
}

#[derive(Deserialize, Default)]
struct Cve5ProviderMetadata {
    #[serde(rename = "shortName", default)]
    short_name: Option<String>,
    #[serde(rename = "orgId", default)]
    org_id: Option<String>,
}

#[derive(Deserialize, Default)]
struct Cve5Metric {
    #[serde(default)]
    other: Option<Cve5OtherMetric>,
}

#[derive(Deserialize, Default)]
struct Cve5OtherMetric {
    #[serde(rename = "type", default)]
    metric_type: String,
    #[serde(default)]
    content: Option<Cve5SsvcContent>,
}

#[derive(Deserialize, Default)]
struct Cve5SsvcContent {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    options: Option<Vec<SsvcOptionEntry>>,
}

fn is_cisa_adp(meta: Option<&Cve5ProviderMetadata>) -> bool {
    let Some(m) = meta else {
        return false;
    };
    m.short_name
        .as_deref()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("CISA-ADP"))
        || m.org_id
            .as_deref()
            .is_some_and(|id| id.trim().eq_ignore_ascii_case(CISA_ADP_ORG_ID))
}

fn extract_ssvc_from_adp(
    adp: &Cve5AdpContainer,
    expected_cve: Option<&str>,
) -> Result<Option<SsvcSignals>, String> {
    let mut partial = PartialSsvc::default();
    for metric in &adp.metrics {
        let Some(other) = &metric.other else {
            continue;
        };
        if !other.metric_type.trim().eq_ignore_ascii_case("ssvc") {
            continue;
        }
        let Some(content) = &other.content else {
            return Err("invalid CVE 5.1 SSVC metric: missing `content` object".to_string());
        };
        if let (Some(exp), Some(raw_id)) = (expected_cve, content.id.as_deref())
            && normalize_valid_cve(raw_id).as_deref() != Some(exp)
        {
            return Err(format!(
                "CVE 5.1 SSVC content id mismatch (expected `{exp}`, got `{}`)",
                uirapia_core::sanitize_snippet(raw_id)
            ));
        }
        let Some(options) = &content.options else {
            return Err("invalid CVE 5.1 SSVC content: missing `options` array".to_string());
        };
        for opt in options {
            if let Some(sig) = opt.0 {
                partial.merge_signals(sig);
            }
        }
    }
    Ok(partial.into_signals())
}

fn parse_cve5_ssvc_reader<R: Read>(
    reader: R,
    expected_cve: Option<&str>,
) -> Result<Option<SsvcSignals>, String> {
    let mut de = serde_json::Deserializer::from_reader(reader);
    let record = Cve5Record::deserialize(&mut de)
        .map_err(|e| format!("invalid CISA Vulnrichment CVE 5.1 JSON: {e}"))?;
    de.end()
        .map_err(|e| format!("trailing data after CISA Vulnrichment CVE 5.1 JSON: {e}"))?;

    match record.data_type.as_deref().map(str::trim) {
        Some("CVE_RECORD") => {}
        Some(dt) => {
            return Err(format!(
                "unexpected CVE 5.1 dataType `{}` (expected `CVE_RECORD`)",
                uirapia_core::sanitize_snippet(dt)
            ));
        }
        None => {
            return Err("missing CVE 5.1 `dataType` field (expected `CVE_RECORD`)".to_string());
        }
    }
    if let Some(exp) = expected_cve {
        let Some(raw_id) = record
            .cve_metadata
            .as_ref()
            .and_then(|m| m.cve_id.as_deref())
        else {
            return Err(format!(
                "missing CVE 5.1 `cveMetadata.cveId` (expected `{exp}`)"
            ));
        };
        if normalize_valid_cve(raw_id).as_deref() != Some(exp) {
            return Err(format!(
                "CVE 5.1 cveMetadata.cveId mismatch (expected `{exp}`, got `{}`)",
                uirapia_core::sanitize_snippet(raw_id)
            ));
        }
    }

    let mut cisa_signals: Option<SsvcSignals> = None;
    let mut other_signals: Option<SsvcSignals> = None;
    for adp in &record.containers.adp {
        let Some(sig) = extract_ssvc_from_adp(adp, expected_cve)? else {
            continue;
        };
        let target = if is_cisa_adp(adp.provider_metadata.as_ref()) {
            &mut cisa_signals
        } else {
            &mut other_signals
        };
        *target = Some(match *target {
            Some(prev) => prev.merged_with(sig),
            None => sig,
        });
    }
    Ok(cisa_signals.or(other_signals))
}

struct CveMapSeed<'a> {
    target_cves: &'a BTreeSet<String>,
}

impl<'de> DeserializeSeed<'de> for CveMapSeed<'_> {
    type Value = BTreeMap<String, SsvcSignals>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct CveMapVisitor<'a> {
            target_cves: &'a BTreeSet<String>,
        }

        impl<'de> Visitor<'de> for CveMapVisitor<'_> {
            type Value = BTreeMap<String, SsvcSignals>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map of CVE IDs to SSVC signal objects")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = BTreeMap::new();
                let mut count = 0usize;
                while let Some(raw_key) = map.next_key::<String>()? {
                    count += 1;
                    if count > MAX_COMPACT_INDEX_ENTRIES {
                        return Err(de::Error::custom(format!(
                            "compact SSVC index exceeded {MAX_COMPACT_INDEX_ENTRIES} entries safety limit"
                        )));
                    }
                    let cve = normalize_valid_cve(&raw_key).ok_or_else(|| {
                        de::Error::custom(format!(
                            "invalid CVE key `{}` in compact SSVC index",
                            uirapia_core::sanitize_snippet(&raw_key)
                        ))
                    })?;
                    if self.target_cves.contains(&cve) {
                        let signals: SsvcSignals = map.next_value()?;
                        insert_merged_signal(&mut out, cve, signals);
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                Ok(out)
            }
        }

        deserializer.deserialize_map(CveMapVisitor {
            target_cves: self.target_cves,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IndexShape {
    Unknown,
    FlatMap,
    Envelope,
}

fn insert_merged_signal(map: &mut BTreeMap<String, SsvcSignals>, cve: String, sig: SsvcSignals) {
    if let Some(existing) = map.get_mut(&cve) {
        *existing = existing.merged_with(sig);
    } else {
        map.insert(cve, sig);
    }
}

fn handle_envelope_field<'de, A: MapAccess<'de>>(
    key: &str,
    map: &mut A,
    target_cves: &BTreeSet<String>,
    schema_version: &mut Option<u64>,
    envelope_ssvc: &mut Option<BTreeMap<String, SsvcSignals>>,
) -> Result<(), A::Error> {
    match key {
        "schema_version" => {
            let ver: u64 = map.next_value()?;
            if ver != 1 {
                return Err(de::Error::custom(format!(
                    "unsupported compact SSVC index schema_version `{ver}` (expected 1)"
                )));
            }
            *schema_version = Some(ver);
        }
        "generated_at" | "source" => {
            let _: String = map.next_value()?;
        }
        "ssvc" => {
            if envelope_ssvc.is_some() {
                return Err(de::Error::custom(
                    "duplicate `ssvc` field in compact SSVC index envelope",
                ));
            }
            *envelope_ssvc = Some(map.next_value_seed(CveMapSeed { target_cves })?);
        }
        other => {
            return Err(de::Error::custom(format!(
                "unexpected field `{}` in compact SSVC index envelope",
                uirapia_core::sanitize_snippet(other)
            )));
        }
    }
    Ok(())
}

struct CompactIndexRootSeed<'a> {
    target_cves: &'a BTreeSet<String>,
}

impl<'de> DeserializeSeed<'de> for CompactIndexRootSeed<'_> {
    type Value = BTreeMap<String, SsvcSignals>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct RootVisitor<'a> {
            target_cves: &'a BTreeSet<String>,
        }

        impl<'de> Visitor<'de> for RootVisitor<'_> {
            type Value = BTreeMap<String, SsvcSignals>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a compact SSVC index JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut shape = IndexShape::Unknown;
                let mut flat_out = BTreeMap::new();
                let mut flat_count = 0usize;
                let mut schema_version: Option<u64> = None;
                let mut envelope_ssvc: Option<BTreeMap<String, SsvcSignals>> = None;

                while let Some(key) = map.next_key::<String>()? {
                    let is_envelope_key = matches!(
                        key.as_str(),
                        "schema_version" | "generated_at" | "source" | "ssvc"
                    );
                    if is_envelope_key {
                        if shape == IndexShape::FlatMap {
                            return Err(de::Error::custom(format!(
                                "unexpected envelope key `{key}` in flat CVE map"
                            )));
                        }
                        shape = IndexShape::Envelope;
                        handle_envelope_field(
                            &key,
                            &mut map,
                            self.target_cves,
                            &mut schema_version,
                            &mut envelope_ssvc,
                        )?;
                        continue;
                    }
                    if shape == IndexShape::Envelope {
                        return Err(de::Error::custom(format!(
                            "unexpected field `{}` in compact SSVC index envelope",
                            uirapia_core::sanitize_snippet(&key)
                        )));
                    }
                    shape = IndexShape::FlatMap;
                    flat_count += 1;
                    if flat_count > MAX_COMPACT_INDEX_ENTRIES {
                        return Err(de::Error::custom(format!(
                            "compact SSVC index exceeded {MAX_COMPACT_INDEX_ENTRIES} entries safety limit"
                        )));
                    }
                    let cve = normalize_valid_cve(&key).ok_or_else(|| {
                        de::Error::custom(format!(
                            "unexpected key `{}` in compact SSVC index",
                            uirapia_core::sanitize_snippet(&key)
                        ))
                    })?;
                    if self.target_cves.contains(&cve) {
                        let sig: SsvcSignals = map.next_value()?;
                        insert_merged_signal(&mut flat_out, cve, sig);
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }

                match shape {
                    IndexShape::Unknown | IndexShape::FlatMap => Ok(flat_out),
                    IndexShape::Envelope => envelope_ssvc.ok_or_else(|| {
                        de::Error::custom("compact SSVC index envelope missing `ssvc` map")
                    }),
                }
            }
        }

        deserializer.deserialize_map(RootVisitor {
            target_cves: self.target_cves,
        })
    }
}

fn parse_compact_ssvc_index_reader<R: Read>(
    reader: R,
    target_cves: &BTreeSet<String>,
) -> Result<BTreeMap<String, SsvcSignals>, String> {
    let mut de = serde_json::Deserializer::from_reader(reader);
    let map = CompactIndexRootSeed { target_cves }
        .deserialize(&mut de)
        .map_err(|e| format!("invalid compact CISA Vulnrichment SSVC index JSON: {e}"))?;
    de.end().map_err(|e| {
        format!("trailing data after compact CISA Vulnrichment SSVC index JSON: {e}")
    })?;
    Ok(map)
}

fn prioritize_target_cves(advisories: &[AdvisoryEntry]) -> Vec<String> {
    let mut rank: BTreeMap<String, (bool, f64)> = BTreeMap::new();
    for entry in advisories {
        for cve in entry_cves(entry) {
            let slot = rank.entry(cve).or_insert((false, 0.0));
            slot.0 |= entry.kev == Some(true);
            if let Some(epss) = entry.epss
                && epss.is_finite()
            {
                slot.1 = slot.1.max(epss);
            }
        }
    }
    let mut ordered: Vec<(String, bool, f64)> = rank
        .into_iter()
        .map(|(cve, (kev, epss))| (cve, kev, epss))
        .collect();
    ordered.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.2.total_cmp(&a.2))
            .then_with(|| a.0.cmp(&b.0))
    });
    ordered
        .into_iter()
        .take(MAX_VULNRICHMENT_CVES)
        .map(|(cve, _, _)| cve)
        .collect()
}

fn fetch_compact_index(
    agent: &Agent,
    url: &str,
    target_cves: &BTreeSet<String>,
) -> Result<BTreeMap<String, SsvcSignals>, String> {
    let mut resp = send_get(agent, url, "CISA Vulnrichment index")?;
    ensure_http_success(&resp, "CISA Vulnrichment index")?;
    let http_gzip_content_len = response_http_gzip_content_len(&resp);
    let stream = BoundedJsonStreamReader::open(
        resp.body_mut().as_reader(),
        StreamBudgetConfig {
            max_bytes: MAX_VULNRICHMENT_INDEX_BYTES,
            max_compressed_bytes: MAX_VULNRICHMENT_COMPRESSED_BYTES,
            http_gzip_content_len,
            total_budget: None,
            max_total_bytes: MAX_VULNRICHMENT_INDEX_BYTES,
            label: "CISA Vulnrichment index",
        },
    )
    .map_err(|e| format!("failed reading CISA Vulnrichment index stream: {e}"))?;
    parse_compact_ssvc_index_reader(stream, target_cves)
}

fn send_get_allow_not_found(
    agent: &Agent,
    url: &str,
    label: &str,
) -> Result<ureq::http::Response<ureq::Body>, String> {
    let builder = agent
        .get(url)
        .config()
        .http_status_as_error(false)
        .https_only(!is_loopback_http(url));
    builder.build().call().map_err(|e| {
        format!(
            "{label} request failed: {}",
            sanitize_sync_error_text(&e.to_string())
        )
    })
}

fn fetch_single_cve_ssvc(
    agent: &Agent,
    base_url: &str,
    cve: &str,
    total_budget: &AtomicU64,
    max_total_bytes: u64,
) -> Result<Option<(String, SsvcSignals)>, String> {
    let Some(rel_path) = cve_to_vulnrichment_rel_path(cve) else {
        return Ok(None);
    };
    let url = format!("{base_url}/{rel_path}");
    let label = "CISA Vulnrichment CVE";
    let mut resp = send_get_allow_not_found(agent, &url, label)?;
    if resp.status().as_u16() == 404 {
        return Ok(None);
    }
    ensure_http_success(&resp, label)?;
    let http_gzip_content_len = response_http_gzip_content_len(&resp);
    let stream = BoundedJsonStreamReader::open(
        resp.body_mut().as_reader(),
        StreamBudgetConfig {
            max_bytes: MAX_VULNRICHMENT_CVE_BYTES,
            max_compressed_bytes: MAX_VULNRICHMENT_CVE_BYTES,
            http_gzip_content_len,
            total_budget: Some(total_budget),
            max_total_bytes,
            label,
        },
    )
    .map_err(|e| format!("failed reading {label} `{cve}` stream: {e}"))?;
    let parsed = parse_cve5_ssvc_reader(stream, Some(cve))?;
    Ok(parsed.map(|signals| (cve.to_string(), signals)))
}

fn fetch_targeted_cves(
    agent: &Agent,
    base_url: &str,
    cves: &[String],
    max_total_bytes: u64,
) -> Result<BTreeMap<String, SsvcSignals>, String> {
    let total_budget = AtomicU64::new(0);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(VULNRICHMENT_WORKER_THREADS)
        .build()
        .map_err(|e| format!("failed building CISA Vulnrichment worker pool: {e}"))?;
    let results: Result<Vec<Option<(String, SsvcSignals)>>, String> = pool.install(|| {
        cves.par_iter()
            .map(|cve| fetch_single_cve_ssvc(agent, base_url, cve, &total_budget, max_total_bytes))
            .collect()
    });
    let mut map = BTreeMap::new();
    for item in results?.into_iter().flatten() {
        insert_merged_signal(&mut map, item.0, item.1);
    }
    Ok(map)
}

/// Enriches synced `OSV` [`AdvisoryEntry`] records with compact `CISA Vulnrichment` SSVC signals
/// over `rustls` without cloning the repository, returning the count of enriched entries.
pub(crate) fn enrich_advisories_with_vulnrichment(
    agent: &Agent,
    advisories: &mut [AdvisoryEntry],
    vulnrichment_url: Option<&str>,
) -> Result<usize, String> {
    let Some(url) = vulnrichment_url else {
        return Ok(0);
    };
    if advisories.is_empty() {
        return Ok(0);
    }

    let cve_map = if is_compact_index_url(url) {
        let targets: BTreeSet<String> = advisories.iter().flat_map(entry_cves).collect();
        if targets.is_empty() {
            return Ok(0);
        }
        fetch_compact_index(agent, url, &targets)?
    } else {
        let prioritized = prioritize_target_cves(advisories);
        if prioritized.is_empty() {
            return Ok(0);
        }
        fetch_targeted_cves(agent, url, &prioritized, MAX_TOTAL_VULNRICHMENT_BYTES)?
    };

    let mut enriched_count = 0usize;
    for entry in advisories {
        let merged = entry_cves(entry)
            .into_iter()
            .filter_map(|cve| cve_map.get(&cve).copied())
            .reduce(SsvcSignals::merged_with);
        if let Some(sig) = merged {
            entry.ssvc = Some(match entry.ssvc {
                Some(prev) => prev.merged_with(sig),
                None => sig,
            });
            enriched_count += 1;
        }
    }
    Ok(enriched_count)
}

/// Bounded fuzz entry point exercising both CVE 5.1 ADP and compact SSVC index streaming parsers
/// across gzip magic detection, decompression ratio limits, and JSON depth guards.
#[doc(hidden)]
pub fn fuzz_vulnrichment_payload(data: &[u8]) {
    if data.len() > MAX_FUZZ_PAYLOAD_BYTES {
        return;
    }
    let cap = u64::try_from(MAX_FUZZ_PAYLOAD_BYTES).unwrap_or(65_536);
    if let Ok(cve_stream) = BoundedJsonStreamReader::open(
        data,
        StreamBudgetConfig {
            max_bytes: MAX_VULNRICHMENT_CVE_BYTES,
            max_compressed_bytes: cap,
            http_gzip_content_len: None,
            total_budget: None,
            max_total_bytes: MAX_VULNRICHMENT_CVE_BYTES,
            label: "CISA Vulnrichment fuzz CVE",
        },
    ) {
        let _ = parse_cve5_ssvc_reader(cve_stream, None);
    }

    let mut targets = BTreeSet::new();
    targets.insert("CVE-2023-4863".to_string());
    targets.insert("CVE-2021-23337".to_string());
    if let Ok(idx_stream) = BoundedJsonStreamReader::open(
        data,
        StreamBudgetConfig {
            max_bytes: MAX_VULNRICHMENT_INDEX_BYTES,
            max_compressed_bytes: cap,
            http_gzip_content_len: None,
            total_budget: None,
            max_total_bytes: MAX_VULNRICHMENT_INDEX_BYTES,
            label: "CISA Vulnrichment fuzz index",
        },
    ) {
        let _ = parse_compact_ssvc_index_reader(idx_stream, &targets);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use std::thread;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use uirapia_core::{LineIndex, ScannedFile};

    use super::*;
    use crate::epss_kev_sync::AdvisorySyncOptions;
    use crate::sync_osv_advisories_with_options;

    fn mem_file(rel: &str, content: &str) -> ScannedFile {
        ScannedFile {
            abs_path: PathBuf::from(rel),
            rel_path: PathBuf::from(rel),
            content: content.to_string(),
            line_index: LineIndex::new(content),
        }
    }

    fn cve5_sample(cve: &str, exp: &str, auto: &str, impact: &str) -> String {
        format!(
            r#"{{
  "dataType": "CVE_RECORD",
  "dataVersion": "5.1",
  "cveMetadata": {{ "cveId": "{cve}" }},
  "containers": {{
    "cna": {{ "descriptions": [{{ "lang": "en", "value": "ignored prose" }}] }},
    "adp": [
      {{
        "providerMetadata": {{ "orgId": "{CISA_ADP_ORG_ID}", "shortName": "CISA-ADP" }},
        "metrics": [
          {{
            "other": {{
              "type": "ssvc",
              "content": {{
                "id": "{cve}",
                "role": "CISA Coordinator",
                "options": [
                  {{ "Exploitation": "{exp}" }},
                  {{ "Automatable": "{auto}" }},
                  {{ "Technical Impact": "{impact}" }}
                ],
                "version": "2.0.3"
              }}
            }}
          }}
        ]
      }}
    ]
  }}
}}"#
        )
    }

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        let _ = enc.write_all(raw);
        enc.finish().unwrap_or_default()
    }

    fn http_reply(status: &str, content_type: &str, body: &[u8], extra_headers: &str) -> Vec<u8> {
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n",
            body.len()
        );
        let mut out = head.into_bytes();
        out.extend_from_slice(body);
        out
    }

    fn serve_requests<F>(listener: TcpListener, count: usize, handler: F) -> thread::JoinHandle<()>
    where
        F: Fn(&str) -> Vec<u8> + Send + 'static,
    {
        thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            for _ in 0..count {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
                let accepted = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break Some(stream),
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            if std::time::Instant::now() >= deadline {
                                break None;
                            }
                            thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(_) => break None,
                    }
                };
                let Some(mut stream) = accepted else {
                    break;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let first_line = req.lines().next().unwrap_or("");
                let reply = handler(first_line);
                let _ = stream.write_all(&reply);
            }
        })
    }

    #[test]
    fn cve_to_rel_path_handles_small_medium_large_and_invalid_ids() {
        assert_eq!(
            cve_to_vulnrichment_rel_path("cve-2024-0001"),
            Some("2024/0xxx/CVE-2024-0001.json".to_string())
        );
        assert_eq!(
            cve_to_vulnrichment_rel_path("CVE-2023-4863"),
            Some("2023/4xxx/CVE-2023-4863.json".to_string())
        );
        assert_eq!(
            cve_to_vulnrichment_rel_path("CVE-2024-21574"),
            Some("2024/21xxx/CVE-2024-21574.json".to_string())
        );
        assert_eq!(
            cve_to_vulnrichment_rel_path("CVE-2026-100001"),
            Some("2026/100xxx/CVE-2026-100001.json".to_string())
        );
        assert_eq!(
            cve_to_vulnrichment_rel_path("CVE-2024-999"),
            Some("2024/0xxx/CVE-2024-999.json".to_string())
        );
        assert_eq!(cve_to_vulnrichment_rel_path("GHSA-1234-5678"), None);
        assert_eq!(cve_to_vulnrichment_rel_path("CVE-2024-1234/../x"), None);
    }

    #[test]
    fn compact_index_url_detection_is_case_insensitive() {
        assert!(is_compact_index_url("https://mirror.example/ssvc.json"));
        assert!(is_compact_index_url("https://mirror.example/SSVC.JSON.GZ"));
        assert!(!is_compact_index_url(DEFAULT_VULNRICHMENT_URL));
    }

    #[test]
    fn cve5_parser_handles_valid_partial_cisa_preference_and_rejects_malformed() {
        let full = cve5_sample("CVE-2023-4863", "active", "yes", "total");
        let parsed = parse_cve5_ssvc_reader(full.as_bytes(), Some("CVE-2023-4863"));
        assert_eq!(
            parsed,
            Ok(SsvcSignals::new(
                Some(SsvcExploitation::Active),
                Some(SsvcAutomatable::Yes),
                Some(SsvcTechnicalImpact::Total),
            ))
        );

        let partial = r#"{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2024-1234"},"containers":{"adp":[{"providerMetadata":{"shortName":"CISA-ADP"},"metrics":[{"other":{"type":"SSVC","content":{"id":"CVE-2024-1234","options":[{"Exploitation":"poc"},{"Technical Impact":"partial"},{"FutureKey":"ignored"}]}}}]}]}}"#;
        assert_eq!(
            parse_cve5_ssvc_reader(partial.as_bytes(), Some("CVE-2024-1234")),
            Ok(SsvcSignals::new(
                Some(SsvcExploitation::Poc),
                None,
                Some(SsvcTechnicalImpact::Partial),
            ))
        );

        // Prefer CISA-ADP over another ADP container.
        let both_adp = format!(
            r#"{{"dataType":"CVE_RECORD","cveMetadata":{{"cveId":"CVE-2024-5555"}},"containers":{{"adp":[{{"providerMetadata":{{"shortName":"OTHER-ADP"}},"metrics":[{{"other":{{"type":"ssvc","content":{{"options":[{{"Exploitation":"active"}},{{"Automatable":"yes"}},{{"Technical Impact":"total"}}]}}}}}}]}},{{"providerMetadata":{{"orgId":"{CISA_ADP_ORG_ID}","shortName":"CISA-ADP"}},"metrics":[{{"other":{{"type":"ssvc","content":{{"options":[{{"Exploitation":"none"}},{{"Automatable":"no"}},{{"Technical Impact":"partial"}}]}}}}}}]}}]}}}}"#
        );
        assert_eq!(
            parse_cve5_ssvc_reader(both_adp.as_bytes(), Some("CVE-2024-5555")),
            Ok(SsvcSignals::new(
                Some(SsvcExploitation::None),
                Some(SsvcAutomatable::No),
                Some(SsvcTechnicalImpact::Partial),
            ))
        );

        // Non-SSVC ADP returns Ok(None).
        let no_ssvc = r#"{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2024-1111"},"containers":{"adp":[]}}"#;
        assert_eq!(
            parse_cve5_ssvc_reader(no_ssvc.as_bytes(), Some("CVE-2024-1111")),
            Ok(None)
        );

        // Malformed cases fail closed.
        for bad in [
            r#"{"foo":"bar"}"#,
            r#"{"dataType":"OTHER","containers":{"adp":[]}}"#,
            r#"{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2024-9999"},"containers":{"adp":[]}}"#,
            r#"{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2024-1111"},"containers":{"adp":[{"metrics":[{"other":{"type":"ssvc"}}]}]}}"#,
            r#"{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2024-1111"},"containers":{"adp":[{"metrics":[{"other":{"type":"ssvc","content":{"id":"CVE-2024-9999","options":[]}}}]}]}}"#,
            r#"{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2024-1111"},"containers":{"adp":[{"metrics":[{"other":{"type":"ssvc","content":{}}}]}]}}"#,
            r#"{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2024-1111"},"containers":{"adp":[{"metrics":[{"other":{"type":"ssvc","content":{"options":[{"Exploitation":"invalid"}]}}}]}]}}"#,
            r#"{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2024-1111"},"containers":{"adp":[{"metrics":[{"other":{"type":"ssvc","content":{"options":[{"Automatable":"maybe"}]}}}]}]}}"#,
            r#"{"dataType":"CVE_RECORD","cveMetadata":{"cveId":"CVE-2024-1111"},"containers":{"adp":[{"metrics":[{"other":{"type":"ssvc","content":{"options":[{"Technical Impact":"full"}]}}}]}]}}"#,
            r#"{"dataType":"CVE_RECORD","containers":{"adp":[]}} trailing"#,
        ] {
            assert!(
                parse_cve5_ssvc_reader(bad.as_bytes(), Some("CVE-2024-1111")).is_err(),
                "expected error for malformed CVE 5.1 payload: {bad}"
            );
        }
    }

    #[test]
    fn cve5_parser_requires_cve_record_datatype_and_matching_cve_id() {
        let missing_dt = r#"{"cveMetadata":{"cveId":"CVE-2024-1111"},"containers":{"adp":[{"providerMetadata":{"shortName":"CISA-ADP"},"metrics":[{"other":{"type":"ssvc","content":{"options":[{"Exploitation":"active"}]}}}]}]}}"#;
        for expected in [Some("CVE-2024-1111"), None] {
            let err = parse_cve5_ssvc_reader(missing_dt.as_bytes(), expected);
            assert!(
                err.is_err_and(|m| m.contains("missing CVE 5.1") && m.contains("dataType")),
                "expected missing dataType error"
            );
        }

        let wrong_dt = r#"{"dataType":"OTHER","cveMetadata":{"cveId":"CVE-2024-1111"},"containers":{"adp":[]}}"#;
        assert!(
            parse_cve5_ssvc_reader(wrong_dt.as_bytes(), Some("CVE-2024-1111"))
                .is_err_and(|m| m.contains("unexpected CVE 5.1 dataType"))
        );

        let missing_meta = r#"{"dataType":"CVE_RECORD","containers":{"adp":[]}}"#;
        assert!(
            parse_cve5_ssvc_reader(missing_meta.as_bytes(), Some("CVE-2024-1111"))
                .is_err_and(|m| m.contains("missing CVE 5.1 `cveMetadata.cveId`"))
        );
        assert_eq!(
            parse_cve5_ssvc_reader(missing_meta.as_bytes(), None),
            Ok(None)
        );

        let empty_meta = r#"{"dataType":"CVE_RECORD","cveMetadata":{},"containers":{"adp":[]}}"#;
        assert!(
            parse_cve5_ssvc_reader(empty_meta.as_bytes(), Some("CVE-2024-1111"))
                .is_err_and(|m| m.contains("missing CVE 5.1 `cveMetadata.cveId`"))
        );

        for bad_id in ["CVE-2024-9999", "not-a-cve"] {
            let payload = format!(
                r#"{{"dataType":"CVE_RECORD","cveMetadata":{{"cveId":"{bad_id}"}},"containers":{{"adp":[]}}}}"#
            );
            assert!(
                parse_cve5_ssvc_reader(payload.as_bytes(), Some("CVE-2024-1111"))
                    .is_err_and(|m| m.contains("cveMetadata.cveId mismatch"))
            );
        }

        let trimmed_lower = r#"{"dataType":" CVE_RECORD ","cveMetadata":{"cveId":"cve-2024-1111"},"containers":{"adp":[]}}"#;
        assert_eq!(
            parse_cve5_ssvc_reader(trimmed_lower.as_bytes(), Some("CVE-2024-1111")),
            Ok(None)
        );
    }

    #[test]
    fn bounded_stream_rejects_excessive_depth_and_gzip_ratio_bomb() {
        let deep = format!(
            r#"{{"containers":{{"adp":[]}},"ignored":{}{}}}"#,
            "[".repeat(32),
            "]".repeat(32)
        );
        let deep_stream = BoundedJsonStreamReader::open(
            deep.as_bytes(),
            StreamBudgetConfig {
                max_bytes: MAX_VULNRICHMENT_CVE_BYTES,
                max_compressed_bytes: MAX_VULNRICHMENT_CVE_BYTES,
                http_gzip_content_len: None,
                total_budget: None,
                max_total_bytes: MAX_VULNRICHMENT_CVE_BYTES,
                label: "test depth",
            },
        );
        assert!(deep_stream.is_ok());
        if let Ok(stream) = deep_stream {
            let err = parse_cve5_ssvc_reader(stream, None)
                .err()
                .unwrap_or_default();
            assert!(err.contains("nesting depth"), "unexpected err: {err}");
        }

        // Exact depth 32 stays accepted by the depth tracker.
        let ok_depth = format!("{}{}", "[".repeat(32), "]".repeat(32));
        if let Ok(mut stream) = BoundedJsonStreamReader::open(
            ok_depth.as_bytes(),
            StreamBudgetConfig {
                max_bytes: 1024,
                max_compressed_bytes: 1024,
                http_gzip_content_len: None,
                total_budget: None,
                max_total_bytes: 1024,
                label: "test depth 32",
            },
        ) {
            let mut out = Vec::new();
            assert!(stream.read_to_end(&mut out).is_ok());
        }

        // Gzip bomb: 300 KiB of spaces compresses to < 500 bytes (> 100:1 after 256 KiB floor).
        let bomb_raw = vec![b' '; 300 * 1024];
        let bomb_gz = gzip_bytes(&bomb_raw);
        assert!(bomb_gz.len() < 1024);
        if let Ok(mut stream) = BoundedJsonStreamReader::open(
            bomb_gz.as_slice(),
            StreamBudgetConfig {
                max_bytes: MAX_VULNRICHMENT_INDEX_BYTES,
                max_compressed_bytes: MAX_VULNRICHMENT_COMPRESSED_BYTES,
                http_gzip_content_len: None,
                total_budget: None,
                max_total_bytes: MAX_VULNRICHMENT_INDEX_BYTES,
                label: "test bomb",
            },
        ) {
            let mut out = Vec::new();
            let err = stream
                .read_to_end(&mut out)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert!(
                err.contains("decompression ratio"),
                "expected ratio guard error, got: {err}"
            );
        }

        // HTTP Content-Encoding: gzip ratio guard via Content-Length.
        if let Ok(mut stream) = BoundedJsonStreamReader::open(
            bomb_raw.as_slice(),
            StreamBudgetConfig {
                max_bytes: MAX_VULNRICHMENT_INDEX_BYTES,
                max_compressed_bytes: MAX_VULNRICHMENT_COMPRESSED_BYTES,
                http_gzip_content_len: Some(300),
                total_budget: None,
                max_total_bytes: MAX_VULNRICHMENT_INDEX_BYTES,
                label: "test http gzip bomb",
            },
        ) {
            let mut out = Vec::new();
            let err = stream
                .read_to_end(&mut out)
                .err()
                .map(|e| e.to_string())
                .unwrap_or_default();
            assert!(err.contains("decompression ratio"), "unexpected err: {err}");
        }
    }

    #[test]
    fn targeted_cve5_mock_sync_enriches_matches_skips_404_and_rejects_bad_urls() {
        let opts_bad = AdvisorySyncOptions {
            osv_api_url: Some("http://127.0.0.1:9999/v1"),
            epss_api_url: None,
            kev_feed_url: None,
            vulnrichment_url: Some("http://example.com/vulnrichment"),
            skip_enrichment: false,
            privacy_policy: None,
        };
        assert!(sync_osv_advisories_with_options(&[], &opts_bad).is_err());

        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let pillow_cve5 = cve5_sample("CVE-2023-4863", "active", "yes", "total");
        let handle = serve_requests(listener, 5, move |first_line| {
            if first_line.starts_with("POST /v1/querybatch") {
                http_reply(
                    "200 OK",
                    "application/json",
                    br#"{"results":[{"vulns":[{"id":"GHSA-lod1"}]},{"vulns":[{"id":"PYSEC-2023-pil"}]}]}"#,
                    "",
                )
            } else if first_line.contains("/v1/vulns/GHSA-lod1") {
                http_reply(
                    "200 OK",
                    "application/json",
                    br#"{"id":"GHSA-lod1","aliases":["CVE-2021-23337"],"summary":"lodash","database_specific":{"severity":"HIGH"},"affected":[{"ranges":[{"events":[{"fixed":"4.17.21"}]}]}]}"#,
                    "",
                )
            } else if first_line.contains("/v1/vulns/PYSEC-2023-pil") {
                http_reply(
                    "200 OK",
                    "application/json",
                    br#"{"id":"PYSEC-2023-pil","aliases":["CVE-2023-4863"],"summary":"pillow","database_specific":{"severity":"CRITICAL"},"affected":[{"ranges":[{"events":[{"fixed":"10.0.1"}]}]}]}"#,
                    "",
                )
            } else if first_line.contains("/vuln/2023/4xxx/CVE-2023-4863.json") {
                http_reply("200 OK", "application/json", pillow_cve5.as_bytes(), "")
            } else if first_line.contains("/vuln/2021/23xxx/CVE-2021-23337.json") {
                http_reply("404 Not Found", "text/plain", b"not found", "")
            } else {
                http_reply("404 Not Found", "text/plain", b"", "")
            }
        });

        let files = vec![
            mem_file(
                "package-lock.json",
                "{\"packages\":{\"node_modules/lodash\":{\"version\":\"4.17.20\"}}}",
            ),
            mem_file("requirements.txt", "pillow==10.0.0\n"),
        ];
        let osv_url = format!("http://{addr}/v1");
        let vuln_url = format!("http://{addr}/vuln");
        let res = sync_osv_advisories_with_options(
            &files,
            &AdvisorySyncOptions {
                osv_api_url: Some(&osv_url),
                epss_api_url: None,
                kev_feed_url: None,
                vulnrichment_url: Some(&vuln_url),
                skip_enrichment: false,
                privacy_policy: None,
            },
        );
        let _ = handle.join();
        assert!(res.is_ok(), "targeted CVE 5.1 sync failed: {res:?}");
        let Ok(report) = res else { return };
        assert_eq!(report.ssvc_enriched_count, 1);
        let pillow = report.advisories.iter().find(|a| a.package == "pillow");
        let lodash = report.advisories.iter().find(|a| a.package == "lodash");
        assert_eq!(
            pillow.and_then(|a| a.ssvc),
            SsvcSignals::new(
                Some(SsvcExploitation::Active),
                Some(SsvcAutomatable::Yes),
                Some(SsvcTechnicalImpact::Total),
            )
        );
        assert_eq!(lodash.and_then(|a| a.ssvc), None);
    }

    #[test]
    fn compact_index_flat_envelope_and_gzip_stream_skip_unrelated_cves() {
        let mut targets = BTreeSet::new();
        targets.insert("CVE-2023-4863".to_string());

        let flat = r#"{
            "CVE-1999-0001": {"not_validated_for_unmatched": [1, 2, 3]},
            "CVE-2023-4863": {"exploitation": "active", "automatable": "yes", "technical_impact": "total"}
        }"#;
        let flat_map = parse_compact_ssvc_index_reader(flat.as_bytes(), &targets);
        assert!(flat_map.is_ok());
        assert_eq!(
            flat_map.ok().and_then(|m| m.get("CVE-2023-4863").copied()),
            SsvcSignals::new(
                Some(SsvcExploitation::Active),
                Some(SsvcAutomatable::Yes),
                Some(SsvcTechnicalImpact::Total),
            )
        );

        let envelope = r#"{
            "schema_version": 1,
            "generated_at": "2026-12-26T00:00:00Z",
            "source": "cisagov/vulnrichment",
            "ssvc": {
                "CVE-2023-4863": {"exploitation": "poc", "technical_impact": "partial"}
            }
        }"#;
        let env_map = parse_compact_ssvc_index_reader(envelope.as_bytes(), &targets);
        assert!(env_map.is_ok());
        assert_eq!(
            env_map.ok().and_then(|m| m.get("CVE-2023-4863").copied()),
            SsvcSignals::new(
                Some(SsvcExploitation::Poc),
                None,
                Some(SsvcTechnicalImpact::Partial),
            )
        );

        for bad in [
            r#"{"schema_version": 2, "ssvc": {}}"#,
            r#"{"schema_version": 1}"#,
            r#"{"unexpected": {}}"#,
            r#"{"schema_version": 1, "ssvc": {"BAD-ID": {}}}"#,
            r#"{"CVE-2023-4863": {"exploitation": "poc"}, "schema_version": 1}"#,
        ] {
            assert!(
                parse_compact_ssvc_index_reader(bad.as_bytes(), &targets).is_err(),
                "expected error for {bad}"
            );
        }

        // End-to-end `.json.gz` mock server fetch.
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let gz_body = gzip_bytes(envelope.as_bytes());
        let handle = serve_requests(listener, 3, move |first_line| {
            if first_line.starts_with("POST /v1/querybatch") {
                http_reply(
                    "200 OK",
                    "application/json",
                    br#"{"results":[{"vulns":[{"id":"PYSEC-2023-pil"}]}]}"#,
                    "",
                )
            } else if first_line.contains("/v1/vulns/PYSEC-2023-pil") {
                http_reply(
                    "200 OK",
                    "application/json",
                    br#"{"id":"PYSEC-2023-pil","aliases":["CVE-2023-4863"],"summary":"pillow","database_specific":{"severity":"CRITICAL"},"affected":[{"ranges":[{"events":[{"fixed":"10.0.1"}]}]}]}"#,
                    "",
                )
            } else {
                http_reply("200 OK", "application/gzip", &gz_body, "")
            }
        });
        let files = vec![mem_file("requirements.txt", "pillow==10.0.0\n")];
        let osv_url = format!("http://{addr}/v1");
        let idx_url = format!("http://{addr}/ssvc-index.json.gz");
        let res = sync_osv_advisories_with_options(
            &files,
            &AdvisorySyncOptions {
                osv_api_url: Some(&osv_url),
                epss_api_url: None,
                kev_feed_url: None,
                vulnrichment_url: Some(&idx_url),
                skip_enrichment: false,
                privacy_policy: None,
            },
        );
        let _ = handle.join();
        assert!(res.is_ok(), "compact .json.gz sync failed: {res:?}");
        if let Ok(report) = res {
            assert_eq!(report.ssvc_enriched_count, 1);
            assert_eq!(
                report
                    .advisories
                    .first()
                    .and_then(|a| a.ssvc)
                    .and_then(SsvcSignals::exploitation),
                Some(SsvcExploitation::Poc)
            );
        }
    }

    fn run_lodash_vuln_mock<F>(
        skip_enrichment: bool,
        requests: usize,
        vuln_handler: F,
    ) -> Result<crate::OsvSyncReport, String>
    where
        F: Fn(&str) -> Vec<u8> + Send + 'static,
    {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return Err("failed binding mock listener".to_string());
        };
        let Ok(addr) = listener.local_addr() else {
            return Err("failed reading mock listener addr".to_string());
        };
        let handle = serve_requests(listener, requests, move |first_line| {
            if first_line.starts_with("POST /v1/querybatch") {
                http_reply(
                    "200 OK",
                    "application/json",
                    br#"{"results":[{"vulns":[{"id":"GHSA-lod1"}]}]}"#,
                    "",
                )
            } else if first_line.contains("/v1/vulns/GHSA-lod1") {
                http_reply(
                    "200 OK",
                    "application/json",
                    br#"{"id":"GHSA-lod1","aliases":["CVE-2021-23337"],"summary":"lodash","database_specific":{"severity":"HIGH"},"affected":[{"ranges":[{"events":[{"fixed":"4.17.21"}]}]}]}"#,
                    "",
                )
            } else {
                vuln_handler(first_line)
            }
        });
        let files = vec![mem_file(
            "package-lock.json",
            "{\"packages\":{\"node_modules/lodash\":{\"version\":\"4.17.20\"}}}",
        )];
        let osv_url = format!("http://{addr}/v1");
        let vuln_url = format!("http://{addr}/vuln");
        let res = sync_osv_advisories_with_options(
            &files,
            &AdvisorySyncOptions {
                osv_api_url: Some(&osv_url),
                epss_api_url: None,
                kev_feed_url: None,
                vulnrichment_url: Some(&vuln_url),
                skip_enrichment,
                privacy_policy: None,
            },
        );
        let _ = handle.join();
        res
    }

    #[test]
    fn no_enrich_redirect_oversize_and_500_guards_hold() {
        // 1. --no-enrich skips vulnrichment requests.
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let ne_res = run_lodash_vuln_mock(true, 2, move |_line| {
            hits_clone.fetch_add(1, AtomicOrdering::Relaxed);
            http_reply("404 Not Found", "text/plain", b"", "")
        });
        assert!(ne_res.is_ok());
        assert_eq!(hits.load(AtomicOrdering::Relaxed), 0);

        // 2. HTTP 302 redirect refused with zero trap connections.
        let Ok(trap) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(trap_addr) = trap.local_addr() else {
            return;
        };
        assert!(trap.set_nonblocking(true).is_ok());
        let r_res = run_lodash_vuln_mock(false, 3, move |_line| {
            let loc = format!("Location: http://{trap_addr}/trap\r\n");
            http_reply("302 Found", "text/plain", b"", &loc)
        });
        assert!(r_res.err().unwrap_or_default().contains("redirect"));
        assert!(trap.accept().is_err());

        // 3. Oversized CVE response rejected during streaming.
        let oversized = vec![b' '; usize::try_from(MAX_VULNRICHMENT_CVE_BYTES).unwrap_or(0) + 64];
        let o_res = run_lodash_vuln_mock(false, 3, move |_line| {
            http_reply("200 OK", "application/json", &oversized, "")
        });
        assert!(
            o_res
                .err()
                .unwrap_or_default()
                .contains("byte safety limit")
        );

        // 4. HTTP 500 fails closed.
        let e_res = run_lodash_vuln_mock(false, 3, |_line| {
            http_reply("500 Internal Server Error", "text/plain", b"boom", "")
        });
        assert!(e_res.err().unwrap_or_default().contains("500"));
    }

    #[test]
    fn fuzz_vulnrichment_payload_accepts_valid_and_rejects_oversized_without_panicking() {
        let sample = cve5_sample("CVE-2023-4863", "active", "yes", "total");
        fuzz_vulnrichment_payload(sample.as_bytes());
        fuzz_vulnrichment_payload(&gzip_bytes(sample.as_bytes()));
        let oversized = vec![b'{'; MAX_FUZZ_PAYLOAD_BYTES + 1];
        fuzz_vulnrichment_payload(&oversized);
    }

    struct InterruptedOnceReader<'a> {
        data: &'a [u8],
        pos: usize,
        interrupted: bool,
    }

    impl Read for InterruptedOnceReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::Error::new(io::ErrorKind::Interrupted, "retry"));
            }
            let Some(&b) = self.data.get(self.pos) else {
                return Ok(0);
            };
            let Some(dst) = buf.first_mut() else {
                return Ok(0);
            };
            *dst = b;
            self.pos += 1;
            Ok(1)
        }
    }

    fn make_budget_cfg(
        max_bytes: u64,
        max_compressed_bytes: u64,
        http_gzip_content_len: Option<u64>,
        total_budget: Option<&AtomicU64>,
        max_total_bytes: u64,
    ) -> StreamBudgetConfig<'_> {
        StreamBudgetConfig {
            max_bytes,
            max_compressed_bytes,
            http_gzip_content_len,
            total_budget,
            max_total_bytes,
            label: "boundary test",
        }
    }

    #[test]
    fn constants_interrupted_peek_and_exact_byte_boundaries_hold() {
        assert_eq!(MAX_VULNRICHMENT_CVE_BYTES, 2_097_152);
        assert_eq!(MAX_VULNRICHMENT_INDEX_BYTES, 16_777_216);
        assert_eq!(MAX_VULNRICHMENT_COMPRESSED_BYTES, 16_777_216);
        assert_eq!(MAX_TOTAL_VULNRICHMENT_BYTES, 33_554_432);
        assert_eq!(VULNRICHMENT_GZIP_RATIO_FLOOR_BYTES, 262_144);
        assert_eq!(MAX_FUZZ_PAYLOAD_BYTES, 65_536);

        let mut interrupted = InterruptedOnceReader {
            data: b"[1]",
            pos: 0,
            interrupted: false,
        };
        assert_eq!(read_up_to_two(&mut interrupted).ok(), Some((*b"[1", 2)));

        assert!(PeekTwoCountingReader::from_reader(b"abc".as_slice(), 1).is_err());
        assert!(PeekTwoCountingReader::from_reader(b"ab".as_slice(), 2).is_ok());

        let exact_reader =
            PeekTwoCountingReader::from_reader(b"abcd".as_slice(), 4).map(|(r, _, _)| r);
        assert!(exact_reader.is_ok());
        if let Ok(mut r) = exact_reader {
            let mut out = Vec::new();
            assert!(r.read_to_end(&mut out).is_ok());
            assert_eq!(out, b"abcd");
        }
        let over_reader =
            PeekTwoCountingReader::from_reader(b"abcde".as_slice(), 4).map(|(r, _, _)| r);
        if let Ok(mut r) = over_reader {
            let mut out = Vec::new();
            assert!(r.read_to_end(&mut out).is_err());
        }

        // Exact max_bytes and cumulative total_budget succeed; +1 fails.
        let total_ok = AtomicU64::new(0);
        if let Ok(mut s) = BoundedJsonStreamReader::open(
            b"1234".as_slice(),
            make_budget_cfg(4, 4, None, Some(&total_ok), 4),
        ) {
            let mut out = Vec::new();
            assert!(s.read_to_end(&mut out).is_ok());
        }
        let total_over = AtomicU64::new(1);
        if let Ok(mut s) = BoundedJsonStreamReader::open(
            b"1234".as_slice(),
            make_budget_cfg(5, 5, None, Some(&total_over), 4),
        ) {
            let mut out = Vec::new();
            assert!(s.read_to_end(&mut out).is_err());
        }
    }

    #[test]
    fn json_string_escapes_sibling_arrays_gzip_floor_and_http_header_hold() {
        // Escaped quotes/backslashes inside strings and sequential sibling arrays stay under depth 32.
        let escaped = format!(
            r#"{{"s":"{}\\\"{}","a":{}{},"b":{}{}}}"#,
            "{".repeat(40),
            "}".repeat(40),
            "[".repeat(20),
            "]".repeat(20),
            "[".repeat(20),
            "]".repeat(20),
        );
        if let Ok(mut s) = BoundedJsonStreamReader::open(
            escaped.as_bytes(),
            make_budget_cfg(4096, 4096, None, None, 4096),
        ) {
            let mut out = Vec::new();
            assert!(s.read_to_end(&mut out).is_ok());
        }

        // Low-ratio valid gzip (>256 KiB decompressed, ratio < 100:1) passes GzipRatioReader.
        let mut varied = Vec::with_capacity(300 * 1024);
        let mut state = 0x1234_5678_u32;
        for _ in 0..(300 * 1024) {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            varied.push(b'a' + u8::try_from((state >> 24) % 26).unwrap_or(0));
        }
        let varied_gz = gzip_bytes(&varied);
        assert!(varied_gz.len() > 150_000);
        if let Ok(mut s) = BoundedJsonStreamReader::open(
            varied_gz.as_slice(),
            make_budget_cfg(
                MAX_VULNRICHMENT_INDEX_BYTES,
                MAX_VULNRICHMENT_COMPRESSED_BYTES,
                None,
                None,
                MAX_VULNRICHMENT_INDEX_BYTES,
            ),
        ) {
            let mut out = Vec::new();
            assert!(s.read_to_end(&mut out).is_ok());
            assert_eq!(out.len(), varied.len());
        }

        // HTTP gzip ratio guard respects floor (200 KiB with tiny Content-Length passes) and valid ratio.
        let under_floor = vec![b' '; 200 * 1024];
        if let Ok(mut s) = BoundedJsonStreamReader::open(
            under_floor.as_slice(),
            make_budget_cfg(
                MAX_VULNRICHMENT_INDEX_BYTES,
                MAX_VULNRICHMENT_COMPRESSED_BYTES,
                Some(100),
                None,
                MAX_VULNRICHMENT_INDEX_BYTES,
            ),
        ) {
            let mut out = Vec::new();
            assert!(s.read_to_end(&mut out).is_ok());
        }
        let ok_ratio = vec![b' '; 300 * 1024];
        if let Ok(mut s) = BoundedJsonStreamReader::open(
            ok_ratio.as_slice(),
            make_budget_cfg(
                MAX_VULNRICHMENT_INDEX_BYTES,
                MAX_VULNRICHMENT_COMPRESSED_BYTES,
                Some(4096),
                None,
                MAX_VULNRICHMENT_INDEX_BYTES,
            ),
        ) {
            let mut out = Vec::new();
            assert!(s.read_to_end(&mut out).is_ok());
        }

        // response_http_gzip_content_len inspects Content-Encoding and Content-Length strictly.
        let gzip_resp = ureq::http::Response::builder()
            .header("Content-Encoding", "gzip")
            .header("Content-Length", "321")
            .body(ureq::Body::builder().data(b"{}"));
        if let Ok(resp) = gzip_resp {
            assert_eq!(response_http_gzip_content_len(&resp), Some(321));
        }
        let plain_resp = ureq::http::Response::builder()
            .header("Content-Length", "321")
            .body(ureq::Body::builder().data(b"{}"));
        if let Ok(resp) = plain_resp {
            assert_eq!(response_http_gzip_content_len(&resp), None);
        }
    }

    #[test]
    fn cisa_adp_matching_and_target_cve_prioritization_preserve_semantics() {
        assert!(is_cisa_adp(Some(&Cve5ProviderMetadata {
            short_name: Some("CISA-ADP".to_string()),
            org_id: None,
        })));
        assert!(is_cisa_adp(Some(&Cve5ProviderMetadata {
            short_name: Some("OTHER".to_string()),
            org_id: Some(CISA_ADP_ORG_ID.to_string()),
        })));
        assert!(!is_cisa_adp(Some(&Cve5ProviderMetadata {
            short_name: Some("OTHER".to_string()),
            org_id: Some("00000000-0000-0000-0000-000000000000".to_string()),
        })));

        let base = |cve: &str, epss: f64, kev: bool| AdvisoryEntry {
            package: "demo".to_string(),
            ecosystem: Some("npm".to_string()),
            fixed_version: Some("1.0.0".to_string()),
            ranges: Vec::new(),
            cve: cve.to_string(),
            aliases: Vec::new(),
            cwe: None,
            severity: uirapia_core::Severity::High,
            cvss_vector: None,
            cvss_score: None,
            epss: Some(epss),
            epss_percentile: None,
            kev: Some(kev),
            kev_date_added: None,
            kev_due_date: None,
            kev_ransomware_use: None,
            ssvc: None,
            summary: String::new(),
        };
        let ordered = prioritize_target_cves(&[
            base("CVE-2024-0001", 0.2, false),
            base("CVE-2024-0002", 0.9, false),
            base("CVE-2024-0001", 0.1, true),
            base("CVE-2024-0003", 0.5, false),
            base("CVE-2024-0003", 0.95, false),
        ]);
        assert_eq!(
            ordered,
            vec!["CVE-2024-0001", "CVE-2024-0003", "CVE-2024-0002"]
        );
    }

    #[test]
    fn send_get_allow_not_found_scrubs_transport_error_credentials() {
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
        let url = format!("https://op:{auth_marker}@{closed_addr}/cve.json?scope={query_marker}");
        let err_msg = send_get_allow_not_found(&agent, &url, "CISA Vulnrichment CVE")
            .err()
            .unwrap_or_default();
        assert!(err_msg.starts_with("CISA Vulnrichment CVE request failed:"));
        assert!(!err_msg.contains(auth_marker));
        assert!(!err_msg.contains(query_marker));
    }
}
