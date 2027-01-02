// SPDX-License-Identifier: Apache-2.0

//! Single-pass streaming OCI / Docker container image archive scanner (`.tar`, `.tar.gz`, `.tar.zst`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{self, BufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use serde_json::Value;
use uirapia_core::{
    ArtifactDigests, CweId, Finding, LineIndex, ReachabilityProvenance, SbomComponent,
    SbomComponentType, SbomExternalReference, SbomHash, SbomProperty, SbomReport, ScannedFile,
    SourcePosition, StreamingArtifactHasher, build_purl, compute_artifact_digests_bytes,
    compute_fingerprint, decode_text_bytes,
};

use crate::advisories::{AdvisoryEntry, AdvisoryIndex, is_os_ecosystem, load_advisories};
use crate::build_sca_finding_from_parts;
use crate::js_lockfiles::classify_npm_registry_url;
use crate::lockfiles::{
    MAX_LOCKFILE_DEPENDENCIES, OsvQueryEligibility, ParsedDependency, classify_npm_package_entry,
    is_lockfile_path, parse_lockfile,
};
use crate::tar_stream::{
    StreamBudget, TarReader, is_tar_header_block, open_decompressed_stream, probe_uncompressed_tar,
    read_up_to,
};

const IO_BUF_BYTES: usize = 64 * 1024;
const MAX_JSON_BLOB_BYTES: usize = 2 * 1024 * 1024;
const TOTAL_JSON_BUDGET_BYTES: usize = 16 * 1024 * 1024;
const SMALL_JSON_RESERVE_BYTES: usize = 1024 * 1024;
const SMALL_JSON_BLOB_THRESHOLD_BYTES: usize = 64 * 1024;
const MAX_METADATA_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_LOCKFILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_DIRECT_URL_BYTES: usize = 256 * 1024;
const MAX_SECRET_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_INDEX_DEPTH: usize = 4;
const MAX_SCANNED_LAYERS: usize = 256;
const MAX_BLOB_ALIASES: usize = 4_096;
const MAX_TOTAL_IMAGE_PACKAGES: usize = 250_000;
const MAX_TOTAL_IMAGE_PROVENANCE_ENTRIES: usize = 250_000;
const MAX_PROVENANCE_KEY_BYTES: usize = 2_048;
const MAX_TOTAL_IMAGE_WHITEOUTS: usize = 200_000;
const MAX_TOTAL_IMAGE_SECRET_FINDINGS: usize = 20_000;
const MAX_TOTAL_LAYER_SUMMARY_BYTES: usize = 128 * 1024 * 1024;

/// Summary produced by streaming an OCI / `docker save` container image archive.
#[derive(Debug, Clone, Default)]
pub struct ImageScanReport {
    pub image_name: String,
    pub os_distro: Option<String>,
    pub layers_scanned: usize,
    pub config_path: Option<String>,
    pub config_json: Option<String>,
    pub sbom_report: SbomReport,
    pub sca_findings: Vec<Finding>,
    pub layer_secret_findings: Vec<Finding>,
}

pub(crate) struct ImageSyncInventory {
    pub(crate) os_distro: Option<String>,
    pub(crate) layers_scanned: usize,
    pub(crate) packages: Vec<ParsedDependency>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProvenanceOrigin {
    eligibility: OsvQueryEligibility,
    registry_url: Option<String>,
}

impl ProvenanceOrigin {
    const fn non_public() -> Self {
        Self {
            eligibility: OsvQueryEligibility::NonPublicLocalOrPrivate,
            registry_url: None,
        }
    }

    fn estimated_bytes(&self) -> usize {
        self.registry_url
            .as_ref()
            .map_or(0, String::len)
            .saturating_add(48)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NpmLockProvenance {
    version: Option<String>,
    origin: ProvenanceOrigin,
}

#[derive(Debug, Default, Clone)]
struct LayerSummary {
    pkg_batches: BTreeMap<String, Vec<ParsedDependency>>,
    npm_hidden_locks: BTreeMap<String, BTreeMap<String, NpmLockProvenance>>,
    python_direct_urls: BTreeMap<String, ProvenanceOrigin>,
    touched_paths: HashSet<String>,
    whiteouts: HashSet<(String, String)>,
    opaque_dirs: HashSet<String>,
    os_releases: BTreeMap<String, String>,
    secret_findings: Vec<Finding>,
    layer_digests: Option<ArtifactDigests>,
    lockfile_digests: BTreeMap<String, ArtifactDigests>,
}

#[derive(Debug, Clone)]
struct LayerMemoryBudget {
    packages: usize,
    provenance_entries: usize,
    whiteouts: usize,
    secret_findings: usize,
    estimated_bytes: usize,
    max_packages: usize,
    max_provenance_entries: usize,
    max_whiteouts: usize,
    max_secret_findings: usize,
    max_bytes: usize,
}

impl Default for LayerMemoryBudget {
    fn default() -> Self {
        Self {
            packages: 0,
            provenance_entries: 0,
            whiteouts: 0,
            secret_findings: 0,
            estimated_bytes: 0,
            max_packages: MAX_TOTAL_IMAGE_PACKAGES,
            max_provenance_entries: MAX_TOTAL_IMAGE_PROVENANCE_ENTRIES,
            max_whiteouts: MAX_TOTAL_IMAGE_WHITEOUTS,
            max_secret_findings: MAX_TOTAL_IMAGE_SECRET_FINDINGS,
            max_bytes: MAX_TOTAL_LAYER_SUMMARY_BYTES,
        }
    }
}

impl LayerMemoryBudget {
    #[cfg(test)]
    fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            ..Self::default()
        }
    }

    fn memory_limit_err() -> String {
        "container image metadata exceeded memory safety limit".to_string()
    }

    fn charge_bytes(&mut self, bytes: usize) -> Result<(), String> {
        self.estimated_bytes = self.estimated_bytes.saturating_add(bytes);
        if self.estimated_bytes > self.max_bytes {
            return Err(Self::memory_limit_err());
        }
        Ok(())
    }

    fn add_touched_path(&mut self, path: &str) -> Result<(), String> {
        self.charge_bytes(path.len().saturating_add(32))
    }

    fn add_whiteout(&mut self, parent: &str, name: &str) -> Result<(), String> {
        self.whiteouts = self.whiteouts.saturating_add(1);
        if self.whiteouts > self.max_whiteouts {
            return Err(Self::memory_limit_err());
        }
        self.charge_bytes(parent.len().saturating_add(name.len()).saturating_add(48))
    }

    fn add_opaque_dir(&mut self, parent: &str) -> Result<(), String> {
        self.whiteouts = self.whiteouts.saturating_add(1);
        if self.whiteouts > self.max_whiteouts {
            return Err(Self::memory_limit_err());
        }
        self.charge_bytes(parent.len().saturating_add(32))
    }

    fn batch_cost(path: &str, deps: &[ParsedDependency]) -> usize {
        let deps_bytes: usize = deps
            .iter()
            .map(|d| {
                let extra_bytes: usize = d.extra_registry_urls.iter().map(String::len).sum();
                d.name
                    .len()
                    .saturating_add(d.version.len())
                    .saturating_add(d.osv_package.as_ref().map_or(0, String::len))
                    .saturating_add(d.registry_url.as_ref().map_or(0, String::len))
                    .saturating_add(extra_bytes)
                    .saturating_add(128)
            })
            .sum();
        path.len().saturating_add(32).saturating_add(deps_bytes)
    }

    fn direct_url_cost(path: &str, origin: &ProvenanceOrigin) -> usize {
        path.len()
            .saturating_add(32)
            .saturating_add(origin.estimated_bytes())
    }

    fn add_direct_url(&mut self, path: &str, origin: &ProvenanceOrigin) -> Result<(), String> {
        let next_entries = self.provenance_entries.saturating_add(1);
        if next_entries > self.max_provenance_entries {
            return Err(Self::memory_limit_err());
        }
        self.charge_bytes(Self::direct_url_cost(path, origin))?;
        self.provenance_entries = next_entries;
        Ok(())
    }

    fn refund_direct_url(&mut self, path: &str, origin: &ProvenanceOrigin) {
        self.provenance_entries = self.provenance_entries.saturating_sub(1);
        self.estimated_bytes = self
            .estimated_bytes
            .saturating_sub(Self::direct_url_cost(path, origin));
    }

    fn npm_hidden_lock_cost(path: &str, entries: &BTreeMap<String, NpmLockProvenance>) -> usize {
        let entries_bytes: usize = entries
            .iter()
            .map(|(k, v)| {
                k.len()
                    .saturating_add(v.version.as_ref().map_or(0, String::len))
                    .saturating_add(v.origin.estimated_bytes())
                    .saturating_add(32)
            })
            .sum();
        path.len().saturating_add(32).saturating_add(entries_bytes)
    }

    fn add_npm_hidden_lock(
        &mut self,
        path: &str,
        entries: &BTreeMap<String, NpmLockProvenance>,
    ) -> Result<(), String> {
        let next_entries = self.provenance_entries.saturating_add(entries.len());
        if next_entries > self.max_provenance_entries {
            return Err(Self::memory_limit_err());
        }
        self.charge_bytes(Self::npm_hidden_lock_cost(path, entries))?;
        self.provenance_entries = next_entries;
        Ok(())
    }

    fn refund_npm_hidden_lock(
        &mut self,
        path: &str,
        entries: &BTreeMap<String, NpmLockProvenance>,
    ) {
        self.provenance_entries = self.provenance_entries.saturating_sub(entries.len());
        self.estimated_bytes = self
            .estimated_bytes
            .saturating_sub(Self::npm_hidden_lock_cost(path, entries));
    }

    fn add_pkg_batch(&mut self, path: &str, deps: &[ParsedDependency]) -> Result<(), String> {
        self.packages = self.packages.saturating_add(deps.len());
        if self.packages > self.max_packages {
            return Err(Self::memory_limit_err());
        }
        self.charge_bytes(Self::batch_cost(path, deps))
    }

    fn refund_pkg_batch(&mut self, path: &str, deps: &[ParsedDependency]) {
        self.packages = self.packages.saturating_sub(deps.len());
        self.estimated_bytes = self
            .estimated_bytes
            .saturating_sub(Self::batch_cost(path, deps));
    }

    fn add_lockfile_digest(&mut self, path: &str) -> Result<(), String> {
        self.charge_bytes(path.len().saturating_add(220))
    }

    fn refund_lockfile_digest(&mut self, path: &str) {
        self.estimated_bytes = self
            .estimated_bytes
            .saturating_sub(path.len().saturating_add(220));
    }

    fn os_release_cost(path: &str, distro: &str) -> usize {
        path.len().saturating_add(distro.len()).saturating_add(48)
    }

    fn add_os_release(&mut self, path: &str, distro: &str) -> Result<(), String> {
        self.charge_bytes(Self::os_release_cost(path, distro))
    }

    fn refund_os_release(&mut self, path: &str, distro: &str) {
        self.estimated_bytes = self
            .estimated_bytes
            .saturating_sub(Self::os_release_cost(path, distro));
    }

    fn add_secrets(&mut self, findings: &[Finding]) -> Result<(), String> {
        self.secret_findings = self.secret_findings.saturating_add(findings.len());
        if self.secret_findings > self.max_secret_findings {
            return Err(Self::memory_limit_err());
        }
        let bytes: usize = findings
            .iter()
            .map(|f| {
                f.message
                    .len()
                    .saturating_add(f.path.as_os_str().len())
                    .saturating_add(f.snippet.as_ref().map_or(0, String::len))
                    .saturating_add(256)
            })
            .sum();
        self.charge_bytes(bytes)
    }
}

struct PrefixBlockReader<R> {
    block: [u8; 512],
    pos: usize,
    inner: R,
}

impl<R: Read> Read for PrefixBlockReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < 512 {
            let avail = 512 - self.pos;
            let n = avail.min(buf.len());
            if let (Some(dst), Some(src)) =
                (buf.get_mut(..n), self.block.get(self.pos..self.pos + n))
            {
                dst.copy_from_slice(src);
            }
            self.pos += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

struct HashingReader<'a, R> {
    inner: R,
    hasher: &'a mut StreamingArtifactHasher,
}

impl<R: Read> Read for HashingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if let Some(chunk) = buf.get(..n) {
            self.hasher.update(chunk);
        }
        Ok(n)
    }
}

fn ensure_layer_capacity(
    layers: &HashMap<String, LayerSummary>,
    entry_path: &str,
) -> Result<(), String> {
    if !layers.contains_key(entry_path) && layers.len() >= MAX_SCANNED_LAYERS {
        return Err(format!(
            "image archive exceeded maximum supported layer limit ({MAX_SCANNED_LAYERS})"
        ));
    }
    Ok(())
}

fn alias_entry_bytes(path: &str, target: &str) -> usize {
    path.len().saturating_add(target.len()).saturating_add(64)
}

fn record_blob_alias(
    blob_aliases: &mut HashMap<String, String>,
    summary_budget: &mut LayerMemoryBudget,
    clean_path: String,
    target: String,
    max_aliases: usize,
) -> Result<(), String> {
    if !blob_aliases.contains_key(&clean_path) && blob_aliases.len() >= max_aliases {
        return Err(format!(
            "image archive exceeded maximum supported alias limit ({max_aliases})"
        ));
    }
    if let Some(prev) = blob_aliases.get(&clean_path) {
        summary_budget.estimated_bytes = summary_budget
            .estimated_bytes
            .saturating_sub(alias_entry_bytes(&clean_path, prev));
    }
    summary_budget.charge_bytes(alias_entry_bytes(&clean_path, &target))?;
    blob_aliases.insert(clean_path, target);
    Ok(())
}

fn finish_layer_digest<R: Read>(
    payload: &mut R,
    layer_hasher: &mut StreamingArtifactHasher,
    entry_path: &str,
) -> Result<ArtifactDigests, String> {
    drain_into_hasher(payload, layer_hasher)?;
    let hasher = std::mem::replace(layer_hasher, StreamingArtifactHasher::new(0));
    hasher
        .finish()
        .map_err(|err| format!("failed hashing layer `{entry_path}`: {err}"))
}

struct HasherWriter<'a>(&'a mut StreamingArtifactHasher);

impl io::Write for HasherWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn drain_into_hasher<R: Read>(
    reader: &mut R,
    hasher: &mut StreamingArtifactHasher,
) -> Result<(), String> {
    io::copy(reader, &mut HasherWriter(hasher))
        .map(|_| ())
        .map_err(|err| format!("failed draining layer blob for hashing: {err}"))
}

struct OrderedLayerMeta {
    index: usize,
    path: String,
    digests: Option<ArtifactDigests>,
}

struct ScannedArchiveCore {
    resolved: ResolvedManifest,
    os_distro: Option<String>,
    layers_scanned: usize,
    layer_meta: Vec<OrderedLayerMeta>,
    final_manifests: Vec<(String, Option<ArtifactDigests>, Vec<ParsedDependency>)>,
    layer_secret_findings: Vec<Finding>,
}

/// Scans an OCI or `docker save` container archive (`.tar`, `.tar.gz`, `.tar.zst`) in one
/// streaming pass without extracting any files to disk.
pub fn scan_oci_image_archive_with_visitor<F>(
    archive_path: &Path,
    custom_advisory_db: Option<&Path>,
    on_layer_text_file: F,
) -> Result<ImageScanReport, String>
where
    F: FnMut(&str, &Path, &str) -> Vec<Finding>,
{
    scan_oci_image_archive_with_visitor_checked(
        archive_path,
        custom_advisory_db,
        false,
        on_layer_text_file,
    )
}

/// Scans an OCI or `docker save` container archive using bounded parallel multi-layer decoding
/// on uncompressed seekable outer `.tar` archives (falling back cleanly to streaming sequential
/// decoding for compressed outer archives, non-Unix targets, or missing manifests).
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use uirapia_sca::scan_oci_image_archive_parallel_with_visitor_checked;
///
/// let err = scan_oci_image_archive_parallel_with_visitor_checked(
///     Path::new("."),
///     None,
///     true,
///     |_, _, _| Vec::new(),
/// )
/// .unwrap_err();
/// assert!(err.contains("not a regular file"));
/// ```
pub fn scan_oci_image_archive_parallel_with_visitor_checked<F>(
    archive_path: &Path,
    custom_advisory_db: Option<&Path>,
    reject_symlink: bool,
    on_layer_text_file: F,
) -> Result<ImageScanReport, String>
where
    F: Fn(&str, &Path, &str) -> Vec<Finding> + Sync,
{
    let core =
        scan_oci_image_archive_parallel_core(archive_path, reject_symlink, &on_layer_text_file)?;
    finish_image_scan_report(core, custom_advisory_db)
}

fn finish_image_scan_report(
    core: ScannedArchiveCore,
    custom_advisory_db: Option<&Path>,
) -> Result<ImageScanReport, String> {
    let purl_distro = core
        .os_distro
        .as_deref()
        .map_or_else(|| "linux".to_string(), os_distro_to_purl_namespace);

    let advisories = load_advisories(custom_advisory_db)?;
    let (sbom_report, sca_findings) = evaluate_image_packages(
        &core.layer_meta,
        &core.final_manifests,
        core.os_distro.as_deref(),
        &purl_distro,
        advisories,
    );

    Ok(ImageScanReport {
        image_name: core.resolved.image_name,
        os_distro: core.os_distro,
        layers_scanned: core.layers_scanned,
        config_path: core.resolved.config_path,
        config_json: core.resolved.config_json,
        sbom_report,
        sca_findings,
        layer_secret_findings: core.layer_secret_findings,
    })
}

/// Scans an OCI or `docker save` container archive using [`uirapia_core::open_regular_file_for_read`]
/// (`O_NONBLOCK` and post-open `is_file()`, plus `O_NOFOLLOW` and `(dev, ino)` verification on Unix
/// when `reject_symlink` is `true`).
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use uirapia_sca::scan_oci_image_archive_with_visitor_checked;
///
/// let err = scan_oci_image_archive_with_visitor_checked(
///     Path::new("."),
///     None,
///     true,
///     |_, _, _| Vec::new(),
/// )
/// .unwrap_err();
/// assert!(err.contains("not a regular file"));
/// ```
pub fn scan_oci_image_archive_with_visitor_checked<F>(
    archive_path: &Path,
    custom_advisory_db: Option<&Path>,
    reject_symlink: bool,
    on_layer_text_file: F,
) -> Result<ImageScanReport, String>
where
    F: FnMut(&str, &Path, &str) -> Vec<Finding>,
{
    let core = scan_oci_image_archive_core(archive_path, reject_symlink, on_layer_text_file)?;
    finish_image_scan_report(core, custom_advisory_db)
}

pub(crate) fn scan_oci_image_packages_for_sync(
    archive_path: &Path,
) -> Result<ImageSyncInventory, String> {
    let core = scan_oci_image_archive_parallel_core(archive_path, false, &|_, _, _| Vec::new())?;
    let packages = core
        .final_manifests
        .into_iter()
        .flat_map(|(_, _, deps)| deps)
        .collect();
    Ok(ImageSyncInventory {
        os_distro: core.os_distro,
        layers_scanned: core.layers_scanned,
        packages,
    })
}

fn maybe_store_outer_json_blob<R: Read>(
    entry_path: String,
    first_chunk: &[u8],
    decoded: R,
    json_blobs: &mut HashMap<String, String>,
    total_json_bytes: &mut usize,
) -> Result<(), String> {
    let looks_json = first_chunk
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|&b| matches!(b, b'{' | b'['));
    if !looks_json {
        return Ok(());
    }

    let is_root_manifest = matches!(entry_path.as_str(), "manifest.json" | "index.json");
    let is_metadata_json = is_root_manifest
        || entry_path.starts_with("blobs/")
        || (!entry_path.contains('/')
            && Path::new(&entry_path)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json")));
    let precheck_cap = if is_metadata_json {
        TOTAL_JSON_BUDGET_BYTES
    } else {
        TOTAL_JSON_BUDGET_BYTES.saturating_sub(SMALL_JSON_RESERVE_BYTES)
    };
    if !is_root_manifest && *total_json_bytes >= precheck_cap {
        return Ok(());
    }

    let mut raw_buf = first_chunk.to_vec();
    let remaining_cap = MAX_JSON_BLOB_BYTES.saturating_sub(raw_buf.len());
    let mut limited =
        decoded.take(u64::try_from(remaining_cap.saturating_add(1)).unwrap_or(u64::MAX));
    limited
        .read_to_end(&mut raw_buf)
        .map_err(|err| format!("failed reading JSON blob `{entry_path}`: {err}"))?;
    if raw_buf.len() > MAX_JSON_BLOB_BYTES {
        if is_root_manifest {
            return Err(format!(
                "invalid `{entry_path}`: exceeds {MAX_JSON_BLOB_BYTES} byte limit"
            ));
        }
        return Ok(());
    }
    if let Some(txt) = decode_text_bytes(&raw_buf) {
        if is_root_manifest {
            json_blobs.insert(entry_path, txt);
        } else {
            let budget_limit = if is_metadata_json && txt.len() <= SMALL_JSON_BLOB_THRESHOLD_BYTES {
                TOTAL_JSON_BUDGET_BYTES
            } else {
                TOTAL_JSON_BUDGET_BYTES.saturating_sub(SMALL_JSON_RESERVE_BYTES)
            };
            if total_json_bytes.saturating_add(txt.len()) <= budget_limit {
                *total_json_bytes = total_json_bytes.saturating_add(txt.len());
                json_blobs.insert(entry_path, txt);
            }
        }
    }
    Ok(())
}

fn try_record_outer_link(
    typeflag: u8,
    clean_path: &str,
    linkname: &str,
    blob_aliases: &mut HashMap<String, String>,
    summary_budget: &mut LayerMemoryBudget,
) -> Result<bool, String> {
    let target = match typeflag {
        b'2' => resolve_archive_symlink(clean_path, linkname),
        b'1' => normalize_archive_path(linkname),
        _ => return Ok(false),
    };
    if let Some(resolved) = target {
        record_blob_alias(
            blob_aliases,
            summary_budget,
            clean_path.to_string(),
            resolved,
            MAX_BLOB_ALIASES,
        )?;
    }
    Ok(true)
}

fn lock_layer_budget(
    budget: &Mutex<LayerMemoryBudget>,
) -> std::sync::MutexGuard<'_, LayerMemoryBudget> {
    budget.lock().unwrap_or_else(PoisonError::into_inner)
}

fn is_metadata_json_path(entry_path: &str) -> bool {
    matches!(entry_path, "manifest.json" | "index.json")
        || entry_path.starts_with("blobs/")
        || (!entry_path.contains('/')
            && Path::new(entry_path)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json")))
}

#[derive(Clone, Copy)]
struct DeferredBlob {
    payload_offset: u64,
    entry_size: u64,
}

#[cfg(unix)]
struct OffsetRangeReader<'a> {
    file: &'a std::fs::File,
    offset: u64,
    budget: &'a StreamBudget,
    abort: &'a AtomicBool,
}

#[cfg(unix)]
impl Read for OffsetRangeReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use std::os::unix::fs::FileExt as _;

        if self.abort.load(Ordering::Relaxed) {
            return Err(io::Error::other("aborted due to error in sibling layer"));
        }
        let n = self.file.read_at(buf, self.offset)?;
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        self.offset = self.offset.saturating_add(n_u64);
        self.budget
            .charge(n_u64)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
        Ok(n)
    }
}

#[cfg(unix)]
fn decode_deferred_layer<F>(
    file: &std::fs::File,
    entry_path: &str,
    blob: DeferredBlob,
    shared_budget: &StreamBudget,
    summary_budget: &Mutex<LayerMemoryBudget>,
    abort: &AtomicBool,
    on_layer_text_file: &F,
) -> Result<Option<LayerSummary>, String>
where
    F: Fn(&str, &Path, &str) -> Vec<Finding> + Sync,
{
    let range = OffsetRangeReader {
        file,
        offset: blob.payload_offset,
        budget: shared_budget,
        abort,
    }
    .take(blob.entry_size);
    let mut payload = BufReader::with_capacity(IO_BUF_BYTES, range);
    let mut layer_hasher = StreamingArtifactHasher::new(blob.entry_size);
    let hashing_payload = HashingReader {
        inner: &mut payload,
        hasher: &mut layer_hasher,
    };
    let mut decoded = open_decompressed_stream(hashing_payload)?;
    let mut first_block = [0u8; 512];
    let got = read_up_to(&mut decoded, &mut first_block)
        .map_err(|err| format!("failed inspecting entry `{entry_path}`: {err}"))?;
    if got == 0 {
        return Ok(None);
    }
    if got == 512 && is_tar_header_block(&first_block) {
        let prefixed = PrefixBlockReader {
            block: first_block,
            pos: 0,
            inner: decoded,
        };
        let mut summary = scan_inner_layer_tar(
            entry_path,
            prefixed,
            shared_budget.clone(),
            summary_budget,
            on_layer_text_file,
        )?;
        summary.layer_digests = Some(finish_layer_digest(
            &mut payload,
            &mut layer_hasher,
            entry_path,
        )?);
        return Ok(Some(summary));
    }
    if got == 512 && first_block.iter().all(|&b| b == 0) {
        drop(decoded);
        let layer_digests = Some(finish_layer_digest(
            &mut payload,
            &mut layer_hasher,
            entry_path,
        )?);
        return Ok(Some(LayerSummary {
            layer_digests,
            ..LayerSummary::default()
        }));
    }
    Ok(None)
}

#[cfg(unix)]
struct SeekableOuterIndex {
    json_blobs: HashMap<String, String>,
    blob_aliases: HashMap<String, String>,
    deferred_blobs: HashMap<String, DeferredBlob>,
}

#[cfg(unix)]
type LayerWorkerResult = Result<(String, Option<LayerSummary>), String>;

#[cfg(unix)]
fn collect_seekable_outer_entries(
    file: &mut std::fs::File,
    file_len: u64,
    shared_budget: &StreamBudget,
    summary_budget: &Mutex<LayerMemoryBudget>,
) -> Result<Option<SeekableOuterIndex>, String> {
    let mut outer_tar = TarReader::with_budget(file, shared_budget.clone());
    let mut json_blobs: HashMap<String, String> = HashMap::new();
    let mut total_json_bytes = 0usize;
    let mut blob_aliases: HashMap<String, String> = HashMap::new();
    let mut deferred_blobs: HashMap<String, DeferredBlob> = HashMap::new();

    while let Some(entry) = outer_tar.next_entry()? {
        let Some(clean_path) = normalize_archive_path(&entry.path) else {
            continue;
        };
        if try_record_outer_link(
            entry.typeflag,
            &clean_path,
            &entry.linkname,
            &mut blob_aliases,
            &mut lock_layer_budget(summary_budget),
        )? {
            continue;
        }
        if !matches!(entry.typeflag, b'0' | 0) || entry.size == 0 {
            continue;
        }
        let is_root_manifest = matches!(clean_path.as_str(), "manifest.json" | "index.json");
        let max_json_u64 = u64::try_from(MAX_JSON_BLOB_BYTES).unwrap_or(u64::MAX);
        if is_root_manifest && entry.size > max_json_u64 {
            return Err(format!(
                "invalid `{clean_path}`: exceeds {MAX_JSON_BLOB_BYTES} byte limit"
            ));
        }
        if entry.size <= max_json_u64 && is_metadata_json_path(&clean_path) {
            let mut first_block = [0u8; 512];
            let got = outer_tar.peek_current_prefix(&mut first_block)?;
            let first_chunk = first_block.get(..got).unwrap_or(&[]);
            let looks_json = first_chunk
                .iter()
                .find(|b| !b.is_ascii_whitespace())
                .is_some_and(|&b| matches!(b, b'{' | b'['));
            let is_tar_hdr = <&[u8; 512]>::try_from(first_chunk).is_ok_and(is_tar_header_block);
            if looks_json
                && !is_tar_hdr
                && let Some(raw_buf) = outer_tar.read_current_to_vec(MAX_JSON_BLOB_BYTES)?
            {
                maybe_store_outer_json_blob(
                    clean_path,
                    &raw_buf,
                    io::empty(),
                    &mut json_blobs,
                    &mut total_json_bytes,
                )?;
                continue;
            }
        }
        if !deferred_blobs.contains_key(&clean_path) && deferred_blobs.len() >= MAX_BLOB_ALIASES {
            return Ok(None);
        }
        let payload_offset = outer_tar.current_payload_offset()?;
        deferred_blobs.insert(
            clean_path,
            DeferredBlob {
                payload_offset,
                entry_size: entry.size,
            },
        );
        outer_tar.skip_current_by_seek(file_len)?;
    }

    Ok(Some(SeekableOuterIndex {
        json_blobs,
        blob_aliases,
        deferred_blobs,
    }))
}

#[cfg(unix)]
fn decode_referenced_layers_parallel<F>(
    file: &std::fs::File,
    resolved: &ResolvedManifest,
    blob_aliases: &HashMap<String, String>,
    deferred_blobs: &HashMap<String, DeferredBlob>,
    shared_budget: &StreamBudget,
    summary_budget: &Mutex<LayerMemoryBudget>,
    on_layer_text_file: &F,
) -> Result<HashMap<String, LayerSummary>, String>
where
    F: Fn(&str, &Path, &str) -> Vec<Finding> + Sync,
{
    let mut unique_targets: Vec<(String, DeferredBlob)> = Vec::new();
    let mut seen_keys: HashSet<String> = HashSet::new();
    for raw_layer_path in &resolved.layer_paths {
        if let Some(target_key) = resolve_alias_key(blob_aliases, deferred_blobs, raw_layer_path)
            && seen_keys.insert(target_key.clone())
            && let Some(&blob) = deferred_blobs.get(&target_key)
        {
            unique_targets.push((target_key, blob));
        }
    }

    let mut layers: HashMap<String, LayerSummary> = HashMap::with_capacity(unique_targets.len());
    if unique_targets.is_empty() {
        return Ok(layers);
    }

    let abort = AtomicBool::new(false);
    if unique_targets.len() == 1 {
        if let Some((key, blob)) = unique_targets.into_iter().next()
            && let Some(summary) = decode_deferred_layer(
                file,
                &key,
                blob,
                shared_budget,
                summary_budget,
                &abort,
                on_layer_text_file,
            )?
        {
            layers.insert(key, summary);
        }
        return Ok(layers);
    }

    let workers = unique_targets.len().min(
        std::thread::available_parallelism()
            .map_or(2, std::num::NonZeroUsize::get)
            .min(4),
    );
    let next_idx = AtomicUsize::new(0);
    let slots: Vec<Mutex<Option<LayerWorkerResult>>> = (0..unique_targets.len())
        .map(|_| Mutex::new(None))
        .collect();

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    if abort.load(Ordering::Relaxed) {
                        break;
                    }
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some((key, blob)) = unique_targets.get(idx) else {
                        break;
                    };
                    let res = decode_deferred_layer(
                        file,
                        key,
                        *blob,
                        shared_budget,
                        summary_budget,
                        &abort,
                        on_layer_text_file,
                    )
                    .map(|opt| (key.clone(), opt));
                    if res.is_err() {
                        abort.store(true, Ordering::Relaxed);
                    }
                    if let Some(slot) = slots.get(idx) {
                        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(res);
                    }
                }
            });
        }
    });

    for slot in slots {
        let Some(res) = slot.lock().unwrap_or_else(PoisonError::into_inner).take() else {
            continue;
        };
        let (key, opt) = res?;
        if let Some(summary) = opt {
            layers.insert(key, summary);
        }
    }
    Ok(layers)
}

fn scan_oci_image_archive_parallel_core<F>(
    archive_path: &Path,
    reject_symlink: bool,
    on_layer_text_file: &F,
) -> Result<ScannedArchiveCore, String>
where
    F: Fn(&str, &Path, &str) -> Vec<Finding> + Sync,
{
    #[cfg(unix)]
    {
        let mut file = uirapia_core::open_regular_file_for_read(archive_path, reject_symlink)
            .map_err(|err| {
                format!(
                    "failed opening image archive {}: {err}",
                    archive_path.display()
                )
            })?;
        let file_len = file
            .metadata()
            .map_err(|err| {
                format!(
                    "failed reading image archive metadata {}: {err}",
                    archive_path.display()
                )
            })?
            .len();
        if probe_uncompressed_tar(&mut file)? {
            let shared_budget = StreamBudget::default_limit();
            let summary_budget = Mutex::new(LayerMemoryBudget::default());
            if let Some(index) = collect_seekable_outer_entries(
                &mut file,
                file_len,
                &shared_budget,
                &summary_budget,
            )? && let Ok(resolved) =
                resolve_image_manifest(archive_path, &index.json_blobs, &index.blob_aliases)
            {
                if resolved.layer_paths.len() > MAX_SCANNED_LAYERS {
                    return Err(format!(
                        "image manifest exceeded maximum supported layer limit ({MAX_SCANNED_LAYERS})"
                    ));
                }
                let layers = decode_referenced_layers_parallel(
                    &file,
                    &resolved,
                    &index.blob_aliases,
                    &index.deferred_blobs,
                    &shared_budget,
                    &summary_budget,
                    on_layer_text_file,
                )?;
                return assemble_image_core(
                    archive_path,
                    &index.json_blobs,
                    &index.blob_aliases,
                    &layers,
                );
            }
        }
    }
    scan_oci_image_archive_core(archive_path, reject_symlink, |id, p, s| {
        on_layer_text_file(id, p, s)
    })
}

fn scan_oci_image_archive_core<F>(
    archive_path: &Path,
    reject_symlink: bool,
    mut on_layer_text_file: F,
) -> Result<ScannedArchiveCore, String>
where
    F: FnMut(&str, &Path, &str) -> Vec<Finding>,
{
    let file =
        uirapia_core::open_regular_file_for_read(archive_path, reject_symlink).map_err(|err| {
            format!(
                "failed opening image archive {}: {err}",
                archive_path.display()
            )
        })?;
    let buffered = BufReader::with_capacity(IO_BUF_BYTES, file);
    let stream = open_decompressed_stream(buffered)?;
    let mut outer_tar = TarReader::new(stream);
    let shared_budget = outer_tar.budget();
    let summary_budget = Mutex::new(LayerMemoryBudget::default());

    let mut json_blobs: HashMap<String, String> = HashMap::new();
    let mut total_json_bytes = 0usize;
    let mut blob_aliases: HashMap<String, String> = HashMap::new();
    let mut layers: HashMap<String, LayerSummary> = HashMap::new();

    while let Some(entry) = outer_tar.next_entry()? {
        let Some(clean_path) = normalize_archive_path(&entry.path) else {
            continue;
        };

        if try_record_outer_link(
            entry.typeflag,
            &clean_path,
            &entry.linkname,
            &mut blob_aliases,
            &mut lock_layer_budget(&summary_budget),
        )? {
            continue;
        }

        if !matches!(entry.typeflag, b'0' | 0) || entry.size == 0 {
            continue;
        }

        let entry_path = clean_path.clone();
        let entry_size = entry.size;
        outer_tar.with_entry_reader(|payload| {
            let mut layer_hasher = StreamingArtifactHasher::new(entry_size);
            let hashing_payload = HashingReader {
                inner: &mut *payload,
                hasher: &mut layer_hasher,
            };
            let mut decoded = open_decompressed_stream(hashing_payload)?;
            let mut first_block = [0u8; 512];
            let got = read_up_to(&mut decoded, &mut first_block)
                .map_err(|err| format!("failed inspecting entry `{entry_path}`: {err}"))?;
            if got == 0 {
                return Ok(());
            }

            if got == 512 && is_tar_header_block(&first_block) {
                ensure_layer_capacity(&layers, &entry_path)?;
                let prefixed = PrefixBlockReader {
                    block: first_block,
                    pos: 0,
                    inner: decoded,
                };
                let mut summary = scan_inner_layer_tar(
                    &entry_path,
                    prefixed,
                    shared_budget.clone(),
                    &summary_budget,
                    &mut on_layer_text_file,
                )?;
                summary.layer_digests = Some(finish_layer_digest(
                    &mut *payload,
                    &mut layer_hasher,
                    &entry_path,
                )?);
                layers.insert(entry_path, summary);
                return Ok(());
            }

            if got == 512 && first_block.iter().all(|&b| b == 0) {
                ensure_layer_capacity(&layers, &entry_path)?;
                drop(decoded);
                let layer_digests = Some(finish_layer_digest(
                    &mut *payload,
                    &mut layer_hasher,
                    &entry_path,
                )?);
                layers.insert(
                    entry_path,
                    LayerSummary {
                        layer_digests,
                        ..LayerSummary::default()
                    },
                );
                return Ok(());
            }

            let first_chunk = first_block.get(..got).unwrap_or(&[]);
            maybe_store_outer_json_blob(
                entry_path,
                first_chunk,
                decoded,
                &mut json_blobs,
                &mut total_json_bytes,
            )
        })?;
    }

    assemble_image_core(archive_path, &json_blobs, &blob_aliases, &layers)
}

fn handle_layer_whiteout(
    rel_path: &Path,
    summary: &mut LayerSummary,
    summary_budget: &mut LayerMemoryBudget,
) -> Result<bool, String> {
    let Some(file_name) = rel_path.file_name().and_then(|s| s.to_str()) else {
        return Ok(false);
    };
    let parent = rel_path
        .parent()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    if file_name == ".wh..wh..opq" {
        if summary.opaque_dirs.insert(parent.clone()) {
            summary_budget.add_opaque_dir(&parent)?;
        }
        return Ok(true);
    }
    if let Some(deleted_name) = file_name.strip_prefix(".wh.")
        && !deleted_name.is_empty()
    {
        if summary
            .whiteouts
            .insert((parent.clone(), deleted_name.to_string()))
        {
            summary_budget.add_whiteout(&parent, deleted_name)?;
        }
        return Ok(true);
    }
    Ok(false)
}

fn record_python_direct_url(
    clean_rel: &str,
    origin: ProvenanceOrigin,
    summary: &mut LayerSummary,
    summary_budget: &mut LayerMemoryBudget,
) -> Result<(), String> {
    if let Some(prev) = summary.python_direct_urls.remove(clean_rel) {
        summary_budget.refund_direct_url(clean_rel, &prev);
    }
    summary_budget.add_direct_url(clean_rel, &origin)?;
    summary
        .python_direct_urls
        .insert(clean_rel.to_string(), origin);
    Ok(())
}

fn record_npm_hidden_lock(
    clean_rel: &str,
    text: &str,
    summary: &mut LayerSummary,
    summary_budget: &mut LayerMemoryBudget,
) -> Result<(), String> {
    let entries = parse_npm_hidden_lockfile(text);
    if !entries.is_empty() {
        summary_budget.add_npm_hidden_lock(clean_rel, &entries)?;
        summary
            .npm_hidden_locks
            .insert(clean_rel.to_string(), entries);
    }
    Ok(())
}

fn record_layer_packages(
    clean_rel: &str,
    rel_path: &Path,
    raw_bytes: &[u8],
    text: &str,
    summary: &mut LayerSummary,
    summary_budget: &mut LayerMemoryBudget,
) -> Result<(), String> {
    if is_os_release_path(clean_rel)
        && let Some(distro) = parse_os_release(text)
    {
        if let Some(prev) = summary.os_releases.remove(clean_rel) {
            summary_budget.refund_os_release(clean_rel, &prev);
        }
        summary_budget.add_os_release(clean_rel, &distro)?;
        summary.os_releases.insert(clean_rel.to_string(), distro);
    }
    if is_node_modules_hidden_lockfile(clean_rel) {
        record_npm_hidden_lock(clean_rel, text, summary, summary_budget)?;
    }
    let is_lock = is_lockfile_path(rel_path);
    let deps = if clean_rel == "lib/apk/db/installed" {
        parse_apk_installed(text)
    } else if is_dpkg_status_path(clean_rel) {
        parse_dpkg_status(text)
    } else if is_lock {
        let sf = ScannedFile {
            abs_path: rel_path.to_path_buf(),
            rel_path: rel_path.to_path_buf(),
            content: text.to_string(),
            line_index: LineIndex::lazy(),
        };
        parse_lockfile(&sf)
    } else if is_python_dist_info_metadata(clean_rel) {
        parse_python_dist_info_metadata(text).into_iter().collect()
    } else if is_node_modules_package_json(clean_rel) {
        parse_node_modules_package_json(text).into_iter().collect()
    } else {
        Vec::new()
    };
    if !deps.is_empty() {
        summary_budget.add_pkg_batch(clean_rel, &deps)?;
        summary.pkg_batches.insert(clean_rel.to_string(), deps);
        if is_lock {
            summary_budget.add_lockfile_digest(clean_rel)?;
            summary.lockfile_digests.insert(
                clean_rel.to_string(),
                compute_artifact_digests_bytes(raw_bytes),
            );
        }
    }
    Ok(())
}

fn refund_overwritten_layer_entry(
    clean_rel: &str,
    summary: &mut LayerSummary,
    summary_budget: &mut LayerMemoryBudget,
) {
    if let Some(prev) = summary.pkg_batches.remove(clean_rel) {
        summary_budget.refund_pkg_batch(clean_rel, &prev);
    }
    if summary.lockfile_digests.remove(clean_rel).is_some() {
        summary_budget.refund_lockfile_digest(clean_rel);
    }
    if let Some(prev) = summary.python_direct_urls.remove(clean_rel) {
        summary_budget.refund_direct_url(clean_rel, &prev);
    }
    if let Some(prev) = summary.npm_hidden_locks.remove(clean_rel) {
        summary_budget.refund_npm_hidden_lock(clean_rel, &prev);
    }
    if let Some(prev) = summary.os_releases.remove(clean_rel) {
        summary_budget.refund_os_release(clean_rel, &prev);
    }
}

fn max_bytes_for_layer_entry(
    clean_rel: &str,
    rel_path: &Path,
    entry_size: u64,
) -> Option<(usize, bool)> {
    let scan_secrets = should_scan_layer_entry_for_secrets(clean_rel, entry_size);
    let max_bytes = if clean_rel == "lib/apk/db/installed" || is_dpkg_status_path(clean_rel) {
        MAX_METADATA_FILE_BYTES
    } else if is_lockfile_path(rel_path)
        || is_os_release_path(clean_rel)
        || is_python_dist_info_metadata(clean_rel)
        || is_node_modules_package_json(clean_rel)
        || is_node_modules_hidden_lockfile(clean_rel)
    {
        MAX_LOCKFILE_BYTES
    } else if is_python_dist_info_direct_url(clean_rel) {
        MAX_DIRECT_URL_BYTES
    } else if scan_secrets {
        MAX_SECRET_FILE_BYTES
    } else {
        return None;
    };
    Some((max_bytes, scan_secrets))
}

fn is_tracked_layer_metadata_path(clean_rel: &str, rel_path: &Path) -> bool {
    clean_rel == "lib/apk/db/installed"
        || is_dpkg_status_path(clean_rel)
        || is_os_release_path(clean_rel)
        || is_python_dist_info_metadata(clean_rel)
        || is_python_dist_info_direct_url(clean_rel)
        || is_node_modules_package_json(clean_rel)
        || is_node_modules_hidden_lockfile(clean_rel)
        || is_lockfile_path(rel_path)
}

fn scan_inner_layer_tar<R: Read, F>(
    layer_entry_path: &str,
    inner_reader: R,
    shared_budget: StreamBudget,
    summary_budget: &Mutex<LayerMemoryBudget>,
    mut on_layer_text_file: F,
) -> Result<LayerSummary, String>
where
    F: FnMut(&str, &Path, &str) -> Vec<Finding>,
{
    let short_id = short_layer_id(layer_entry_path);
    let mut summary = LayerSummary::default();
    let mut inner_tar = TarReader::with_budget(inner_reader, shared_budget);

    while let Some(entry) = inner_tar.next_entry()? {
        let Some(clean_rel) = normalize_archive_path(&entry.path) else {
            continue;
        };
        let rel_path = Path::new(&clean_rel);
        let is_whiteout = entry
            .path
            .rsplit('/')
            .next()
            .is_some_and(|name| name.starts_with(".wh."));
        if is_whiteout {
            let mut guard = lock_layer_budget(summary_budget);
            if handle_layer_whiteout(rel_path, &mut summary, &mut guard)? {
                continue;
            }
        }
        if is_tracked_layer_metadata_path(&clean_rel, rel_path) {
            let mut guard = lock_layer_budget(summary_budget);
            if summary.touched_paths.insert(clean_rel.clone()) {
                guard.add_touched_path(&clean_rel)?;
            }
            refund_overwritten_layer_entry(&clean_rel, &mut summary, &mut guard);
        }

        if !matches!(entry.typeflag, b'0' | 0) {
            continue;
        }
        let is_py_direct_url = is_python_dist_info_direct_url(&clean_rel);
        if entry.size == 0 {
            if is_py_direct_url {
                let mut guard = lock_layer_budget(summary_budget);
                record_python_direct_url(
                    &clean_rel,
                    ProvenanceOrigin::non_public(),
                    &mut summary,
                    &mut guard,
                )?;
            }
            continue;
        }
        let Some((max_bytes, scan_secrets)) =
            max_bytes_for_layer_entry(&clean_rel, rel_path, entry.size)
        else {
            continue;
        };
        let text_opt = inner_tar
            .read_current_to_vec(max_bytes)?
            .and_then(|raw| decode_text_bytes(&raw).map(|text| (raw, text)));
        let Some((raw_bytes, text)) = text_opt else {
            if is_py_direct_url {
                let mut guard = lock_layer_budget(summary_budget);
                record_python_direct_url(
                    &clean_rel,
                    ProvenanceOrigin::non_public(),
                    &mut summary,
                    &mut guard,
                )?;
            }
            continue;
        };
        if is_py_direct_url {
            let origin = parse_pep610_direct_url_json(&text);
            let mut guard = lock_layer_budget(summary_budget);
            record_python_direct_url(&clean_rel, origin, &mut summary, &mut guard)?;
        }
        if is_tracked_layer_metadata_path(&clean_rel, rel_path) {
            let mut guard = lock_layer_budget(summary_budget);
            record_layer_packages(
                &clean_rel,
                rel_path,
                &raw_bytes,
                &text,
                &mut summary,
                &mut guard,
            )?;
        }
        if scan_secrets {
            let mut found = on_layer_text_file(&short_id, rel_path, &text);
            for f in &mut found {
                f.path = PathBuf::from(format!("layer:{short_id}/{clean_rel}"));
                if !f.message.contains("[layer ") {
                    f.message = format!("{} [layer {short_id}]", f.message.trim_end_matches('.'));
                }
                f.fingerprint = compute_fingerprint(&f.rule_id, &clean_rel, &f.fingerprint);
            }
            lock_layer_budget(summary_budget).add_secrets(&found)?;
            summary.secret_findings.extend(found);
        }
    }

    Ok(summary)
}

fn assemble_image_core(
    archive_path: &Path,
    json_blobs: &HashMap<String, String>,
    blob_aliases: &HashMap<String, String>,
    layers: &HashMap<String, LayerSummary>,
) -> Result<ScannedArchiveCore, String> {
    let resolved = resolve_image_manifest(archive_path, json_blobs, blob_aliases)?;
    if resolved.layer_paths.len() > MAX_SCANNED_LAYERS {
        return Err(format!(
            "image manifest exceeded maximum supported layer limit ({MAX_SCANNED_LAYERS})"
        ));
    }

    let mut ordered_layers: Vec<&LayerSummary> = Vec::with_capacity(resolved.layer_paths.len());
    let mut layer_meta: Vec<OrderedLayerMeta> = Vec::with_capacity(resolved.layer_paths.len());
    let mut seen_secret_layers: HashSet<String> = HashSet::new();
    let mut secret_findings = Vec::new();

    for raw_layer_path in &resolved.layer_paths {
        if let Some(target_key) = resolve_alias_key(blob_aliases, layers, raw_layer_path)
            && let Some(layer) = layers.get(&target_key)
        {
            let index = ordered_layers.len();
            ordered_layers.push(layer);
            layer_meta.push(OrderedLayerMeta {
                index,
                path: target_key.clone(),
                digests: layer.layer_digests.clone(),
            });
            if seen_secret_layers.insert(target_key) {
                secret_findings.extend(layer.secret_findings.iter().cloned());
            }
        }
    }

    if ordered_layers.is_empty() && !layers.is_empty() && resolved.layer_paths.is_empty() {
        return Err(
            "image archive contains layers but no readable OCI or Docker manifest".to_string(),
        );
    }

    let os_distro = fold_os_distro(&ordered_layers);
    let final_manifests = fold_layer_package_batches(&ordered_layers);

    Ok(ScannedArchiveCore {
        resolved,
        os_distro,
        layers_scanned: ordered_layers.len(),
        layer_meta,
        final_manifests,
        layer_secret_findings: secret_findings,
    })
}

struct ResolvedManifest {
    image_name: String,
    config_path: Option<String>,
    config_json: Option<String>,
    layer_paths: Vec<String>,
}

fn resolve_image_manifest(
    archive_path: &Path,
    json_blobs: &HashMap<String, String>,
    blob_aliases: &HashMap<String, String>,
) -> Result<ResolvedManifest, String> {
    let fallback_name = archive_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("image.tar")
        .to_string();

    if let Some(manifest_raw) = resolve_json_blob(json_blobs, blob_aliases, "manifest.json")
        && let Ok(arr) = serde_json::from_str::<Vec<Value>>(manifest_raw)
        && let Some(first) = arr.first()
    {
        let image_name = first
            .get("RepoTags")
            .and_then(Value::as_array)
            .and_then(|tags| tags.first())
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map_or_else(|| fallback_name.clone(), str::to_string);
        let config_path = first
            .get("Config")
            .and_then(Value::as_str)
            .and_then(normalize_archive_path);
        let config_json = config_path
            .as_deref()
            .and_then(|cp| resolve_json_blob(json_blobs, blob_aliases, cp))
            .cloned();
        let layer_paths = first
            .get("Layers")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .filter_map(normalize_archive_path)
                    .collect()
            })
            .unwrap_or_default();
        return Ok(ResolvedManifest {
            image_name,
            config_path,
            config_json,
            layer_paths,
        });
    }

    if let Some(index_raw) = resolve_json_blob(json_blobs, blob_aliases, "index.json")
        && let Some(resolved) =
            resolve_from_oci_index(index_raw, json_blobs, blob_aliases, &fallback_name, 0)
    {
        return Ok(resolved);
    }

    Err(format!(
        "archive {} is missing a valid Docker `manifest.json` or OCI `index.json`",
        archive_path.display()
    ))
}

fn resolve_from_oci_index(
    raw_json: &str,
    json_blobs: &HashMap<String, String>,
    blob_aliases: &HashMap<String, String>,
    fallback_name: &str,
    depth: usize,
) -> Option<ResolvedManifest> {
    if depth > MAX_INDEX_DEPTH {
        return None;
    }
    let val = serde_json::from_str::<Value>(raw_json).ok()?;

    if let Some(manifests) = val.get("manifests").and_then(Value::as_array) {
        let mut best_idx = None;
        for (idx, item) in manifests.iter().enumerate() {
            let is_attestation = item
                .pointer("/annotations/vnd.docker.reference.type")
                .and_then(Value::as_str)
                == Some("attestation-manifest");
            if is_attestation {
                continue;
            }
            let os = item.pointer("/platform/os").and_then(Value::as_str);
            let arch = item
                .pointer("/platform/architecture")
                .and_then(Value::as_str);
            if os == Some("linux") && arch == Some("amd64") {
                best_idx = Some(idx);
                break;
            }
            if best_idx.is_none() || (os == Some("linux") && arch == Some("arm64")) {
                best_idx = Some(idx);
            }
        }
        let chosen = best_idx.and_then(|i| manifests.get(i))?;
        let tagged_name = chosen
            .pointer("/annotations/io.containerd.image.name")
            .or_else(|| chosen.pointer("/annotations/org.opencontainers.image.ref.name"))
            .and_then(Value::as_str)
            .map_or(fallback_name, |s| s);
        let digest = chosen.get("digest").and_then(Value::as_str)?;
        let blob_path = digest_to_blob_path(digest)?;
        let target_raw = resolve_json_blob(json_blobs, blob_aliases, &blob_path)?;
        return resolve_from_oci_index(
            target_raw,
            json_blobs,
            blob_aliases,
            tagged_name,
            depth + 1,
        );
    }

    let config_digest = val.pointer("/config/digest").and_then(Value::as_str);
    let config_path = config_digest.and_then(digest_to_blob_path);
    let config_json = config_path
        .as_deref()
        .and_then(|cp| resolve_json_blob(json_blobs, blob_aliases, cp))
        .cloned();
    let layer_paths: Vec<String> = val
        .get("layers")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(|l| l.get("digest").and_then(Value::as_str))
        .filter_map(digest_to_blob_path)
        .collect();

    Some(ResolvedManifest {
        image_name: fallback_name.to_string(),
        config_path,
        config_json,
        layer_paths,
    })
}

fn digest_to_blob_path(digest: &str) -> Option<String> {
    let (alg, hex) = digest.trim().split_once(':')?;
    if alg.is_empty() || hex.is_empty() || hex.contains('/') || hex.contains("..") {
        return None;
    }
    Some(format!("blobs/{alg}/{hex}"))
}

fn resolve_alias_key<V>(
    aliases: &HashMap<String, String>,
    map: &HashMap<String, V>,
    raw_key: &str,
) -> Option<String> {
    let mut cur = normalize_archive_path(raw_key)?;
    for _ in 0..5 {
        if map.contains_key(&cur) {
            return Some(cur);
        }
        let Some(next) = aliases.get(&cur) else {
            break;
        };
        cur = next.clone();
    }
    None
}

fn resolve_json_blob<'a>(
    blobs: &'a HashMap<String, String>,
    aliases: &HashMap<String, String>,
    key: &str,
) -> Option<&'a String> {
    let resolved = resolve_alias_key(aliases, blobs, key)?;
    blobs.get(&resolved)
}

fn lookup_npm_hidden_lock_provenance<'a>(
    manifest_path: &str,
    dep_version: &str,
    active_npm_hidden_locks: &'a BTreeMap<String, &'a BTreeMap<String, NpmLockProvenance>>,
) -> Option<&'a ProvenanceOrigin> {
    let pkg_dir = manifest_path.strip_suffix("/package.json")?;
    let positions: Vec<usize> = pkg_dir
        .match_indices("node_modules/")
        .map(|(pos, _)| pos)
        .filter(|&pos| pos == 0 || pkg_dir.as_bytes().get(pos - 1) == Some(&b'/'))
        .collect();
    for pos in positions.into_iter().rev() {
        let prefix = pkg_dir.get(..pos)?;
        let lock_path = format!("{prefix}node_modules/.package-lock.json");
        let pkg_key = pkg_dir.get(pos..)?;
        if let Some(entries) = active_npm_hidden_locks.get(&lock_path)
            && let Some(prov) = entries.get(pkg_key)
            && prov.version.as_deref().is_none_or(|v| v == dep_version)
        {
            return Some(&prov.origin);
        }
    }
    None
}

fn fold_os_distro(layers: &[&LayerSummary]) -> Option<String> {
    let mut active_os_releases: BTreeMap<&str, &str> = BTreeMap::new();
    for (idx, layer) in layers.iter().enumerate() {
        for (rel_path, distro) in &layer.os_releases {
            if !is_superseded_or_whiteout(idx, rel_path, layers) {
                active_os_releases.insert(rel_path.as_str(), distro.as_str());
            }
        }
    }
    active_os_releases
        .get("etc/os-release")
        .or_else(|| active_os_releases.get("usr/lib/os-release"))
        .map(|&distro| distro.to_string())
}

fn fold_layer_package_batches(
    layers: &[&LayerSummary],
) -> Vec<(String, Option<ArtifactDigests>, Vec<ParsedDependency>)> {
    let mut active_direct_urls: BTreeMap<String, &ProvenanceOrigin> = BTreeMap::new();
    let mut active_npm_hidden_locks: BTreeMap<String, &BTreeMap<String, NpmLockProvenance>> =
        BTreeMap::new();
    let mut active: Vec<(
        usize,
        String,
        Option<ArtifactDigests>,
        Vec<ParsedDependency>,
    )> = Vec::new();
    for (idx, layer) in layers.iter().enumerate() {
        for (direct_url_path, origin) in &layer.python_direct_urls {
            if !is_superseded_or_whiteout(idx, direct_url_path, layers) {
                active_direct_urls.insert(direct_url_path.clone(), origin);
            }
        }
        for (hidden_lock_path, entries) in &layer.npm_hidden_locks {
            if !is_superseded_or_whiteout(idx, hidden_lock_path, layers) {
                active_npm_hidden_locks.insert(hidden_lock_path.clone(), entries);
            }
        }
        for (manifest_path, deps) in &layer.pkg_batches {
            let lock_digests = layer.lockfile_digests.get(manifest_path).cloned();
            active.push((idx, manifest_path.clone(), lock_digests, deps.clone()));
        }
    }

    active
        .into_iter()
        .filter(|(layer_idx, path_str, _, _)| {
            !is_superseded_or_whiteout(*layer_idx, path_str, layers)
        })
        .map(|(_, path_str, lock_digests, mut deps)| {
            if let Some(prefix) = is_python_dist_info_metadata(&path_str)
                .then(|| path_str.strip_suffix("METADATA"))
                .flatten()
            {
                let sibling = format!("{prefix}direct_url.json");
                if let Some(origin) = active_direct_urls.get(&sibling) {
                    for dep in &mut deps {
                        dep.osv_eligibility = origin.eligibility;
                        dep.registry_url.clone_from(&origin.registry_url);
                        dep.extra_registry_urls.clear();
                    }
                }
            } else if is_node_modules_package_json(&path_str) {
                for dep in &mut deps {
                    if dep.osv_eligibility == OsvQueryEligibility::UnknownOrigin
                        && let Some(origin) = lookup_npm_hidden_lock_provenance(
                            &path_str,
                            &dep.version,
                            &active_npm_hidden_locks,
                        )
                    {
                        dep.osv_eligibility = origin.eligibility;
                        dep.registry_url.clone_from(&origin.registry_url);
                        dep.extra_registry_urls.clear();
                    }
                }
            }
            (path_str, lock_digests, deps)
        })
        .collect()
}

fn is_superseded_or_whiteout(layer_idx: usize, path_str: &str, layers: &[&LayerSummary]) -> bool {
    let Some(later_layers) = layers.get(layer_idx + 1..) else {
        return false;
    };
    let path = Path::new(path_str);
    let parent_dir = path
        .parent()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default();
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path_str);

    for later in later_layers {
        if later.touched_paths.contains(path_str) {
            return true;
        }
        if later
            .whiteouts
            .contains(&(parent_dir.clone(), file_name.to_string()))
        {
            return true;
        }
        for anc in path.ancestors().skip(1) {
            let anc_str = anc.to_string_lossy().replace('\\', "/");
            if later.opaque_dirs.contains(&anc_str) {
                return true;
            }
            if let (Some(anc_parent), Some(anc_name)) = (
                anc.parent().map(|p| p.to_string_lossy().replace('\\', "/")),
                anc.file_name().and_then(|s| s.to_str()),
            ) && later
                .whiteouts
                .contains(&(anc_parent, anc_name.to_string()))
            {
                return true;
            }
        }
    }
    false
}

fn record_oci_layer_components(
    layer_meta: &[OrderedLayerMeta],
    component_map: &mut BTreeMap<String, SbomComponent>,
    root_ext_refs: &mut BTreeMap<(String, String), SbomExternalReference>,
) {
    for meta in layer_meta {
        let Some(digests) = &meta.digests else {
            continue;
        };
        let short_id = short_layer_id(&meta.path);
        let short_sha = digests.sha256.get(..12).unwrap_or(&digests.sha256);
        let name = format!("layer-{:02}-{short_id}", meta.index);
        let purl = format!("pkg:oci/{name}@sha256%3A{}", digests.sha256);
        let mut ext_ref =
            SbomExternalReference::new("build-meta".to_string(), digests.omnibor_gitoid.clone());
        ext_ref.comment = Some(format!("OCI layer {}: {}", meta.index, meta.path));
        ext_ref
            .hashes
            .push(SbomHash::new("SHA-256".to_string(), digests.sha256.clone()));
        crate::insert_root_ext_ref(root_ext_refs, ext_ref.clone());

        let mut layer_comp = SbomComponent::new(
            name,
            format!("sha256:{short_sha}"),
            "oci".to_string(),
            purl.clone(),
            vec![meta.path.clone()],
        );
        layer_comp.component_type = SbomComponentType::Container;
        layer_comp
            .hashes
            .push(SbomHash::new("SHA-256".to_string(), digests.sha256.clone()));
        layer_comp.omnibor_gitoid = Some(digests.omnibor_gitoid.clone());
        layer_comp.external_references.push(ext_ref);
        layer_comp.properties.push(SbomProperty::new(
            "uirapia:oci_layer_index".to_string(),
            meta.index.to_string(),
        ));
        layer_comp.properties.push(SbomProperty::new(
            "uirapia:oci_layer_path".to_string(),
            meta.path.clone(),
        ));
        component_map.insert(purl, layer_comp);
    }
}

fn build_lockfile_ext_ref(
    manifest_path: &str,
    lock_digests: Option<&ArtifactDigests>,
    root_ext_refs: &mut BTreeMap<(String, String), SbomExternalReference>,
) -> Option<SbomExternalReference> {
    let digests = lock_digests?;
    let mut ext_ref =
        SbomExternalReference::new("build-meta".to_string(), digests.omnibor_gitoid.clone());
    ext_ref.comment = Some(format!("Source lockfile: {manifest_path}"));
    ext_ref
        .hashes
        .push(SbomHash::new("SHA-256".to_string(), digests.sha256.clone()));
    crate::insert_root_ext_ref(root_ext_refs, ext_ref.clone());
    Some(ext_ref)
}

fn evaluate_image_packages(
    layer_meta: &[OrderedLayerMeta],
    manifests: &[(String, Option<ArtifactDigests>, Vec<ParsedDependency>)],
    os_distro: Option<&str>,
    purl_distro: &str,
    advisories: Vec<AdvisoryEntry>,
) -> (SbomReport, Vec<Finding>) {
    let advisory_index = AdvisoryIndex::from_advisories(advisories);
    let mut component_map: BTreeMap<String, SbomComponent> = BTreeMap::new();
    let mut root_ext_refs: BTreeMap<(String, String), SbomExternalReference> = BTreeMap::new();
    let mut findings = Vec::new();
    let mut vulnerabilities = Vec::new();
    let mut seen_vulns = BTreeSet::new();

    record_oci_layer_components(layer_meta, &mut component_map, &mut root_ext_refs);

    for (manifest_path, lock_digests, deps) in manifests {
        let lock_ext_ref =
            build_lockfile_ext_ref(manifest_path, lock_digests.as_ref(), &mut root_ext_refs);
        for dep in deps {
            let is_os_pkg = matches!(dep.ecosystem, "apk" | "deb");
            let purl_override = if is_os_pkg {
                Some(purl_distro)
            } else {
                dep.osv_package.as_deref()
            };
            let (group, comp_name, purl) = build_purl(
                dep.ecosystem,
                &dep.name,
                purl_override,
                &dep.version,
                manifest_path,
            );

            let entry = component_map.entry(purl.clone()).or_insert_with(|| {
                let mut comp = SbomComponent::new(
                    comp_name,
                    dep.version.clone(),
                    dep.ecosystem.to_string(),
                    purl.clone(),
                    Vec::new(),
                );
                comp.group = group;
                comp
            });
            if !entry.manifest_paths.contains(manifest_path) {
                entry.manifest_paths.push(manifest_path.clone());
            }
            if let Some(ext_ref) = &lock_ext_ref {
                crate::push_unique_ext_ref(&mut entry.external_references, ext_ref);
            }

            let distro_hint = is_os_pkg.then_some(os_distro).flatten();
            for adv in advisory_index.matching_for_dep(dep, distro_hint) {
                let raw_eco = adv.ecosystem.as_deref().unwrap_or(dep.ecosystem);
                let effective_eco = if is_os_pkg && !is_os_ecosystem(raw_eco) {
                    dep.ecosystem
                } else {
                    raw_eco
                };
                if !adv.matches_version(effective_eco, &dep.version) {
                    continue;
                }
                if !seen_vulns.insert((purl.clone(), adv.cve.clone())) {
                    continue;
                }
                let rel_path = Path::new(manifest_path);
                let mut finding = build_sca_finding_from_parts(
                    rel_path,
                    manifest_path,
                    Some(format!("{} {} (in container image)", dep.name, dep.version)),
                    dep,
                    adv,
                    ReachabilityProvenance::Unknown,
                    None,
                );
                finding.fingerprint = compute_fingerprint(
                    &finding.rule_id,
                    manifest_path,
                    &format!("{}:{}:{}", dep.name, dep.version, adv.cve),
                );
                finding.purl = Some(purl.clone());
                let mut vuln = uirapia_core::SbomVulnerability::new(
                    adv.cve.clone(),
                    purl.clone(),
                    dep.name.clone(),
                    dep.version.clone(),
                    adv.effective_fixed_version(effective_eco, &dep.version)
                        .unwrap_or("")
                        .to_string(),
                    dep.ecosystem.to_string(),
                    manifest_path.clone(),
                    adv.severity,
                    adv.summary.clone(),
                    false,
                    adv.epss.unwrap_or(0.0),
                    adv.kev.unwrap_or(false),
                    finding.fingerprint.clone(),
                );
                vuln.aliases.clone_from(&adv.aliases);
                vuln.cwe = adv.cwe.or_else(|| CweId::new(1395));
                vuln.reachability_provenance = Some(ReachabilityProvenance::Unknown);
                vuln.epss_percentile = adv.epss_percentile;
                vulnerabilities.push(vuln);
                findings.push(finding);
            }
        }
    }

    let mut report = SbomReport::new(component_map.into_values().collect(), vulnerabilities);
    report.root_external_references = root_ext_refs.into_values().collect();
    (report, findings)
}

pub(crate) fn short_layer_id(raw: &str) -> String {
    let last = raw.rsplit('/').next().unwrap_or(raw);
    let clean = last.strip_suffix(".tar").unwrap_or(last);
    clean.chars().take(12).collect()
}

fn is_already_normalized_archive_path(trimmed: &str) -> bool {
    !trimmed.starts_with('/')
        && !trimmed.ends_with('/')
        && !trimmed.contains('\\')
        && !trimmed.contains("//")
        && trimmed
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

pub(crate) fn normalize_archive_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    if is_already_normalized_archive_path(trimmed) {
        return Some(trimmed.to_string());
    }
    let mut parts = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn resolve_archive_symlink(link_path: &str, target: &str) -> Option<String> {
    let target_trimmed = target.trim();
    if target_trimmed.is_empty() || target_trimmed.contains('\0') {
        return None;
    }
    let mut stack: Vec<String> = if target_trimmed.starts_with('/') {
        Vec::new()
    } else {
        Path::new(link_path)
            .parent()
            .map(|p| {
                p.components()
                    .filter_map(|c| match c {
                        Component::Normal(seg) => Some(seg.to_string_lossy().into_owned()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    };

    for comp in Path::new(target_trimmed).components() {
        match comp {
            Component::Normal(seg) => stack.push(seg.to_string_lossy().into_owned()),
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir => {
                stack.pop()?;
            }
            Component::Prefix(_) => return None,
        }
    }
    if stack.is_empty() {
        None
    } else {
        Some(stack.join("/"))
    }
}

fn is_os_release_path(clean_rel: &str) -> bool {
    clean_rel == "etc/os-release" || clean_rel == "usr/lib/os-release"
}

fn is_dpkg_status_path(clean_rel: &str) -> bool {
    clean_rel == "var/lib/dpkg/status"
        || (clean_rel.starts_with("var/lib/dpkg/status.d/") && !clean_rel.ends_with(".md5sums"))
}

fn is_python_dist_info_metadata(clean_rel: &str) -> bool {
    clean_rel.ends_with(".dist-info/METADATA")
}

fn is_python_dist_info_direct_url(clean_rel: &str) -> bool {
    clean_rel.ends_with(".dist-info/direct_url.json")
}

fn is_node_modules_hidden_lockfile(clean_rel: &str) -> bool {
    clean_rel == "node_modules/.package-lock.json"
        || clean_rel.ends_with("/node_modules/.package-lock.json")
}

fn is_node_modules_package_json(clean_rel: &str) -> bool {
    if !clean_rel.ends_with("/package.json") {
        return false;
    }
    let Some(nm_pos) = clean_rel.rfind("node_modules/") else {
        return false;
    };
    if nm_pos > 0 && clean_rel.as_bytes().get(nm_pos - 1) != Some(&b'/') {
        return false;
    }
    let tail = clean_rel
        .get(nm_pos + "node_modules/".len()..clean_rel.len() - "/package.json".len())
        .unwrap_or("");
    if tail.is_empty() || tail.starts_with('.') {
        return false;
    }
    let slash_count = tail.bytes().filter(|&b| b == b'/').count();
    (slash_count == 0 && !tail.starts_with('@')) || (slash_count == 1 && tail.starts_with('@'))
}

const BINARY_SKIP_EXTS: &[&str] = &[
    "so", "a", "o", "pyc", "pyo", "class", "jar", "wasm", "exe", "dll", "dylib", "png", "jpg",
    "jpeg", "gif", "webp", "ico", "woff", "woff2", "ttf", "eot", "otf", "mp3", "mp4", "pdf", "zip",
    "gz", "xz", "bz2", "zst", "tar", "deb", "rpm", "apk", "db", "sqlite", "mo",
];

fn should_scan_layer_entry_for_secrets(clean_rel: &str, size: u64) -> bool {
    if size == 0 || size > u64::try_from(MAX_SECRET_FILE_BYTES).unwrap_or(u64::MAX) {
        return false;
    }
    if [
        "usr/share/doc/",
        "usr/share/man/",
        "usr/share/locale/",
        "usr/share/i18n/",
        "usr/share/zoneinfo/",
        "usr/lib/locale/",
        "lib/modules/",
        "lib/firmware/",
        "usr/include/",
        "var/lib/dpkg/",
        "lib/apk/db/",
        "var/cache/",
    ]
    .iter()
    .any(|pref| clean_rel.starts_with(pref))
    {
        return false;
    }
    let file_name = Path::new(clean_rel)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if file_name.contains(".so.") {
        return false;
    }
    let ext = Path::new(clean_rel).extension().and_then(|s| s.to_str());
    !ext.is_some_and(|e| {
        BINARY_SKIP_EXTS
            .iter()
            .any(|skip| e.eq_ignore_ascii_case(skip))
    })
}

fn parse_os_release(content: &str) -> Option<String> {
    let mut id = String::new();
    let mut version_id = String::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            let clean_val = v.trim().trim_matches(|c| matches!(c, '"' | '\''));
            if k.trim() == "ID" {
                id = clean_val.to_ascii_lowercase();
            } else if k.trim() == "VERSION_ID" {
                version_id = clean_val.to_string();
            }
        }
    }
    match id.as_str() {
        "alpine" => {
            let mut parts = version_id.split('.');
            match (parts.next(), parts.next()) {
                (Some(maj), Some(min)) if !maj.is_empty() && !min.is_empty() => {
                    Some(format!("Alpine:v{maj}.{min}"))
                }
                _ => Some("Alpine".to_string()),
            }
        }
        "debian" => {
            if version_id.is_empty() {
                Some("Debian".to_string())
            } else {
                Some(format!("Debian:{version_id}"))
            }
        }
        "ubuntu" => {
            if version_id.is_empty() {
                Some("Ubuntu".to_string())
            } else {
                Some(format!("Ubuntu:{version_id}"))
            }
        }
        "wolfi" => Some("Wolfi".to_string()),
        "chainguard" => Some("Chainguard".to_string()),
        "" => None,
        other => Some(other.to_string()),
    }
}

fn os_distro_to_purl_namespace(os_distro: &str) -> String {
    os_distro
        .split(':')
        .next()
        .unwrap_or("linux")
        .trim()
        .to_ascii_lowercase()
}

fn parse_apk_installed(content: &str) -> Vec<ParsedDependency> {
    let mut out = Vec::new();
    let mut pkg_name = String::new();
    let mut pkg_origin: Option<String> = None;
    let mut pkg_ver = String::new();
    let mut start_line = 1usize;

    let flush = |name: &mut String,
                 origin: &mut Option<String>,
                 ver: &mut String,
                 line_no: usize,
                 dst: &mut Vec<ParsedDependency>| {
        if !name.is_empty() && !ver.is_empty() {
            dst.push(ParsedDependency {
                name: std::mem::take(name),
                osv_package: origin.take(),
                version: std::mem::take(ver),
                ecosystem: "apk",
                pos: SourcePosition::from_1_based(line_no.max(1), 1),
                osv_eligibility: crate::lockfiles::OsvQueryEligibility::UnknownOrigin,
                registry_url: None,
                extra_registry_urls: Vec::new(),
                dependency_scope: None,
            });
        } else {
            name.clear();
            *origin = None;
            ver.clear();
        }
    };

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            flush(
                &mut pkg_name,
                &mut pkg_origin,
                &mut pkg_ver,
                start_line,
                &mut out,
            );
            start_line = idx + 2;
            continue;
        }
        if let Some(val) = trimmed.strip_prefix("P:") {
            pkg_name = val.trim().to_string();
            start_line = idx + 1;
        } else if let Some(val) = trimmed.strip_prefix("o:") {
            let clean = val.trim();
            pkg_origin = (!clean.is_empty()).then(|| clean.to_string());
        } else if let Some(val) = trimmed.strip_prefix("V:") {
            pkg_ver = val.trim().to_string();
        }
    }
    flush(
        &mut pkg_name,
        &mut pkg_origin,
        &mut pkg_ver,
        start_line,
        &mut out,
    );
    out
}

fn parse_dpkg_status(content: &str) -> Vec<ParsedDependency> {
    let mut out = Vec::new();
    let mut pkg_name = String::new();
    let mut pkg_source: Option<String> = None;
    let mut pkg_ver = String::new();
    let mut status = String::new();
    let mut start_line = 1usize;

    let flush = |name: &mut String,
                 source: &mut Option<String>,
                 ver: &mut String,
                 st: &mut String,
                 line_no: usize,
                 dst: &mut Vec<ParsedDependency>| {
        let active = st.is_empty()
            || (st.contains("installed")
                && !st.contains("not-installed")
                && !st.contains("deinstall")
                && !st.contains("config-files"));
        if active && !name.is_empty() && !ver.is_empty() {
            dst.push(ParsedDependency {
                name: std::mem::take(name),
                osv_package: source.take(),
                version: std::mem::take(ver),
                ecosystem: "deb",
                pos: SourcePosition::from_1_based(line_no.max(1), 1),
                osv_eligibility: crate::lockfiles::OsvQueryEligibility::UnknownOrigin,
                registry_url: None,
                extra_registry_urls: Vec::new(),
                dependency_scope: None,
            });
        }
        name.clear();
        *source = None;
        ver.clear();
        st.clear();
    };

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            flush(
                &mut pkg_name,
                &mut pkg_source,
                &mut pkg_ver,
                &mut status,
                start_line,
                &mut out,
            );
            start_line = idx + 2;
            continue;
        }
        if let Some(val) = trimmed.strip_prefix("Package:") {
            pkg_name = val.trim().to_string();
            start_line = idx + 1;
        } else if let Some(val) = trimmed.strip_prefix("Source:") {
            let raw_src = val.trim();
            let src_name = raw_src
                .split(|c: char| c.is_ascii_whitespace() || c == '(')
                .next()
                .unwrap_or("")
                .trim();
            pkg_source = (!src_name.is_empty()).then(|| src_name.to_string());
        } else if let Some(val) = trimmed.strip_prefix("Version:") {
            pkg_ver = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("Status:") {
            status = val.trim().to_ascii_lowercase();
        }
    }
    flush(
        &mut pkg_name,
        &mut pkg_source,
        &mut pkg_ver,
        &mut status,
        start_line,
        &mut out,
    );
    out
}

fn parse_python_dist_info_metadata(content: &str) -> Option<ParsedDependency> {
    let mut name = None;
    let mut version = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some(v) = trimmed.strip_prefix("Name:") {
            let clean = v.trim();
            if !clean.is_empty() {
                name = Some(clean.to_string());
            }
        } else if let Some(v) = trimmed.strip_prefix("Version:") {
            let clean = v.trim();
            if !clean.is_empty() {
                version = Some(clean.to_string());
            }
        }
    }
    Some(ParsedDependency {
        name: name?,
        osv_package: None,
        version: version?,
        ecosystem: "pypi",
        pos: SourcePosition::from_1_based(1, 1),
        osv_eligibility: crate::lockfiles::OsvQueryEligibility::UnknownOrigin,
        registry_url: None,
        extra_registry_urls: Vec::new(),
        dependency_scope: None,
    })
}

fn classify_node_modules_resolved(
    resolved: Option<&Value>,
) -> (OsvQueryEligibility, Option<String>, Vec<String>) {
    match resolved {
        Some(Value::String(raw)) => {
            let (elig, url) = classify_npm_registry_url(raw);
            (elig, url, Vec::new())
        }
        Some(v) if !v.is_null() => (
            OsvQueryEligibility::NonPublicLocalOrPrivate,
            None,
            Vec::new(),
        ),
        _ => (OsvQueryEligibility::UnknownOrigin, None, Vec::new()),
    }
}

fn classify_node_modules_package_json(
    val: &Value,
) -> (OsvQueryEligibility, Option<String>, Vec<String>) {
    if val.get("private").and_then(Value::as_bool) == Some(true) {
        return (
            OsvQueryEligibility::NonPublicLocalOrPrivate,
            None,
            Vec::new(),
        );
    }
    let resolved = val.get("_resolved");
    if let Some(reg_val) = val
        .get("publishConfig")
        .and_then(Value::as_object)
        .and_then(|pc| pc.get("registry"))
        .filter(|v| !v.is_null())
    {
        let Some(reg_str) = reg_val.as_str() else {
            return (
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                None,
                Vec::new(),
            );
        };
        let (pub_cfg_elig, pub_cfg_url) = classify_npm_registry_url(reg_str);
        if pub_cfg_elig == OsvQueryEligibility::NonPublicLocalOrPrivate {
            let Some(primary_url) = pub_cfg_url else {
                return (
                    OsvQueryEligibility::NonPublicLocalOrPrivate,
                    None,
                    Vec::new(),
                );
            };
            return match resolved {
                Some(Value::String(res_raw)) => {
                    let (resolved_elig, resolved_url) = classify_npm_registry_url(res_raw);
                    if resolved_elig == OsvQueryEligibility::VerifiedPublic {
                        (
                            OsvQueryEligibility::NonPublicLocalOrPrivate,
                            Some(primary_url),
                            Vec::new(),
                        )
                    } else if let Some(secondary_url) = resolved_url {
                        let extra = if secondary_url == primary_url {
                            Vec::new()
                        } else {
                            vec![secondary_url]
                        };
                        (
                            OsvQueryEligibility::NonPublicLocalOrPrivate,
                            Some(primary_url),
                            extra,
                        )
                    } else {
                        (
                            OsvQueryEligibility::NonPublicLocalOrPrivate,
                            None,
                            Vec::new(),
                        )
                    }
                }
                Some(v) if !v.is_null() => (
                    OsvQueryEligibility::NonPublicLocalOrPrivate,
                    None,
                    Vec::new(),
                ),
                _ => (
                    OsvQueryEligibility::NonPublicLocalOrPrivate,
                    Some(primary_url),
                    Vec::new(),
                ),
            };
        }
    }
    classify_node_modules_resolved(resolved)
}

fn parse_node_modules_package_json(content: &str) -> Option<ParsedDependency> {
    let val: Value = serde_json::from_str(content).ok()?;
    let name = val.get("name").and_then(Value::as_str)?.trim();
    let version = val.get("version").and_then(Value::as_str)?.trim();
    if name.is_empty() || version.is_empty() {
        return None;
    }
    let (osv_eligibility, registry_url, extra_registry_urls) =
        classify_node_modules_package_json(&val);
    Some(ParsedDependency {
        name: name.to_string(),
        osv_package: None,
        version: version.to_string(),
        ecosystem: "npm",
        pos: SourcePosition::from_1_based(1, 1),
        osv_eligibility,
        registry_url,
        extra_registry_urls,
        dependency_scope: None,
    })
}

fn parse_npm_hidden_lockfile(content: &str) -> BTreeMap<String, NpmLockProvenance> {
    let Ok(root) = serde_json::from_str::<Value>(content) else {
        return BTreeMap::new();
    };
    let Some(packages) = root.get("packages").and_then(Value::as_object) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for (key, entry) in packages.iter().take(MAX_LOCKFILE_DEPENDENCIES) {
        if !key.starts_with("node_modules/") || key.len() > MAX_PROVENANCE_KEY_BYTES {
            continue;
        }
        let (eligibility, registry_url) =
            if entry.get("link").and_then(Value::as_bool) == Some(true) {
                (OsvQueryEligibility::NonPublicLocalOrPrivate, None)
            } else {
                classify_npm_package_entry(key, entry, packages)
            };
        if eligibility == OsvQueryEligibility::UnknownOrigin {
            continue;
        }
        let version = entry
            .get("version")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string);
        out.insert(
            key.clone(),
            NpmLockProvenance {
                version,
                origin: ProvenanceOrigin {
                    eligibility,
                    registry_url,
                },
            },
        );
    }
    out
}

fn parse_pep610_direct_url_json(content: &str) -> ProvenanceOrigin {
    let Ok(val) = serde_json::from_str::<Value>(content) else {
        return ProvenanceOrigin::non_public();
    };
    let Some(obj) = val.as_object() else {
        return ProvenanceOrigin::non_public();
    };
    if obj.get("dir_info").is_some_and(|v| !v.is_null())
        || obj.get("vcs_info").is_some_and(|v| !v.is_null())
    {
        return ProvenanceOrigin::non_public();
    }
    let Some(raw_url) = obj.get("url").and_then(Value::as_str).map(str::trim) else {
        return ProvenanceOrigin::non_public();
    };
    let Some((host, port, _path)) = uirapia_core::parse_https_url_host_port_path(raw_url) else {
        return ProvenanceOrigin::non_public();
    };
    if port.is_none()
        && matches!(
            host.as_str(),
            "files.pythonhosted.org" | "pypi.org" | "pypi.python.org"
        )
    {
        ProvenanceOrigin {
            eligibility: OsvQueryEligibility::VerifiedPublic,
            registry_url: None,
        }
    } else {
        ProvenanceOrigin {
            eligibility: OsvQueryEligibility::NonPublicLocalOrPrivate,
            registry_url: Some(raw_url.to_string()),
        }
    }
}

/// Fuzz helper exercising OCI distro allowlist and container package provenance parsers.
#[doc(hidden)]
pub fn fuzz_oci_provenance_inputs(content: &str) {
    let _ = parse_os_release(content).map(|d| crate::osv_sync::is_allowed_osv_os_distro(&d));
    let _ = crate::osv_sync::is_allowed_osv_os_distro(content);
    let _ = is_python_dist_info_metadata(content);
    let _ = is_python_dist_info_direct_url(content);
    let _ = is_node_modules_hidden_lockfile(content);
    let _ = is_node_modules_package_json(content);
    let _ = parse_node_modules_package_json(content);
    let _ = parse_npm_hidden_lockfile(content);
    let _ = parse_pep610_direct_url_json(content);
    let prefixed_pkg = format!(
        "{{\"name\":\"a\",\"version\":\"1.0.0\",\"publishConfig\":{{\"registry\":\"{content}\"}},\"_resolved\":\"{content}\"}}"
    );
    let _ = parse_node_modules_package_json(&prefixed_pkg);
    let prefixed_direct = format!("{{\"url\":\"{content}\"}}");
    let _ = parse_pep610_direct_url_json(&prefixed_direct);
    let prefixed_hidden = format!(
        "{{\"packages\":{{\"node_modules/a\":{{\"version\":\"1.0.0\",\"resolved\":\"{content}\"}}}}}}"
    );
    let _ = parse_npm_hidden_lockfile(&prefixed_hidden);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use uirapia_core::{Confidence, CweId, EngineKind, Severity};

    fn write_octal(field: &mut [u8], val: u64) {
        let width = field.len().saturating_sub(1);
        let formatted = format!("{val:0width$o}");
        let bytes = formatted.as_bytes();
        let copy_len = bytes.len().min(width);
        if let (Some(dst), Some(src)) = (field.get_mut(..copy_len), bytes.get(..copy_len)) {
            dst.copy_from_slice(src);
        }
        if let Some(last) = field.get_mut(width) {
            *last = 0;
        }
    }

    fn build_tar_with_magic(entries: &[(&str, u8, &[u8], &str)], ustar_magic: bool) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, tf, data, link) in entries {
            let mut hdr = [0u8; 512];
            let nb = name.as_bytes();
            let nlen = nb.len().min(100);
            if let (Some(dst), Some(src)) = (hdr.get_mut(..nlen), nb.get(..nlen)) {
                dst.copy_from_slice(src);
            }
            if let Some(mode) = hdr.get_mut(100..108) {
                write_octal(mode, 0o644);
            }
            if let Some(sz) = hdr.get_mut(124..136) {
                write_octal(sz, data.len() as u64);
            }
            if let Some(tf_slot) = hdr.get_mut(156) {
                *tf_slot = *tf;
            }
            let lb = link.as_bytes();
            let llen = lb.len().min(100);
            if let (Some(dst), Some(src)) = (hdr.get_mut(157..157 + llen), lb.get(..llen)) {
                dst.copy_from_slice(src);
            }
            if ustar_magic {
                if let Some(m) = hdr.get_mut(257..263) {
                    m.copy_from_slice(b"ustar\0");
                }
                if let Some(v) = hdr.get_mut(263..265) {
                    v.copy_from_slice(b"00");
                }
            } else {
                if let Some(m) = hdr.get_mut(257..265) {
                    m.copy_from_slice(b"ustar  \0");
                }
                if let Some(atime) = hdr.get_mut(345..357) {
                    write_octal(atime, 0o1_234_567);
                }
            }
            if let Some(ck) = hdr.get_mut(148..156) {
                ck.copy_from_slice(b"        ");
            }
            let sum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
            let ck_str = format!("{sum:06o}\0 ");
            if let Some(ck) = hdr.get_mut(148..156) {
                ck.copy_from_slice(ck_str.as_bytes());
            }
            out.extend_from_slice(&hdr);
            out.extend_from_slice(data);
            let rem = data.len() % 512;
            if rem != 0 {
                out.resize(out.len() + (512 - rem), 0);
            }
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut enc = flate2::write::GzEncoder::new(&mut out, flate2::Compression::fast());
        let _ = enc.write_all(data);
        let _ = enc.finish();
        out
    }

    fn write_temp_archive(bytes: &[u8]) -> Option<tempfile::NamedTempFile> {
        let tmp = tempfile::NamedTempFile::new().ok()?;
        std::fs::write(tmp.path(), bytes).ok()?;
        Some(tmp)
    }

    #[test]
    fn shared_budget_stops_multi_layer_bomb_and_ratio_ceiling() {
        let layer1 = build_tar_with_magic(
            &[("app/package-lock.json", b'0', br#"{"packages":{}}"#, "")],
            true,
        );
        let layer2 = build_tar_with_magic(&[("app/other.txt", b'0', b"payload", "")], true);
        let shared = StreamBudget::new(3_000);
        let mem = Mutex::new(LayerMemoryBudget::default());
        assert!(
            scan_inner_layer_tar(
                "l1",
                io::Cursor::new(layer1),
                shared.clone(),
                &mem,
                |_, _, _| Vec::new(),
            )
            .is_ok()
        );
        let res2 = scan_inner_layer_tar("l2", io::Cursor::new(layer2), shared, &mem, |_, _, _| {
            Vec::new()
        });
        assert!(res2.is_err());
        if let Err(msg) = res2 {
            assert!(msg.contains("byte safety limit"));
        }

        // Inner layer >100:1 after 4 MiB floor (5 MiB zero-filled tar) fails ratio ceiling
        let big_zeros = vec![0u8; 5 * 1024 * 1024];
        let inner_tar = build_tar_with_magic(&[("big.bin", b'0', &big_zeros, "")], true);
        let inner_gz = gzip_bytes(&inner_tar);
        let manifest = br#"[{"Config":"cfg.json","RepoTags":["bomb:v1"],"Layers":["l1.tar.gz"]}]"#;
        let outer = build_tar_with_magic(
            &[
                ("l1.tar.gz", b'0', &inner_gz, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest, ""),
            ],
            true,
        );
        let Some(tmp) = write_temp_archive(&outer) else {
            return;
        };
        let res = scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new());
        assert!(res.is_err());
        if let Err(msg) = res {
            assert!(msg.contains("decompression ratio exceeded 100:1"));
        }
    }

    fn assert_outer_layer_cap_with_blob(blob: &[u8]) {
        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        for i in 0..MAX_SCANNED_LAYERS {
            entries.push((format!("layers/l{i}.tar"), blob.to_vec()));
        }
        // Overwriting existing key `layers/l0.tar` at len == MAX_SCANNED_LAYERS must succeed
        entries.push(("layers/l0.tar".to_string(), blob.to_vec()));
        let manifest_ok =
            br#"[{"Config":"cfg.json","RepoTags":["ok:v1"],"Layers":["layers/l0.tar"]}]"#;
        let mut ok_borrowed: Vec<(&str, u8, &[u8], &str)> = entries
            .iter()
            .map(|(n, b)| (n.as_str(), b'0', b.as_slice(), ""))
            .collect();
        ok_borrowed.push(("cfg.json", b'0', br"{}", ""));
        ok_borrowed.push(("manifest.json", b'0', manifest_ok, ""));
        if let Some(tmp) = write_temp_archive(&build_tar_with_magic(&ok_borrowed, true)) {
            assert!(
                scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new()).is_ok()
            );
        }

        entries.push((format!("layers/l{MAX_SCANNED_LAYERS}.tar"), blob.to_vec()));
        let err_borrowed: Vec<(&str, u8, &[u8], &str)> = entries
            .iter()
            .map(|(n, b)| (n.as_str(), b'0', b.as_slice(), ""))
            .collect();
        if let Some(tmp) = write_temp_archive(&build_tar_with_magic(&err_borrowed, true)) {
            let res = scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new());
            assert!(res.is_err());
            if let Err(msg) = res {
                assert!(msg.contains("maximum supported layer limit"));
            }
        }
    }

    #[test]
    fn layer_count_and_summary_ram_caps_reject_bombs() {
        // 1. > MAX_SCANNED_LAYERS outer all-zero layers (400) and tar-header layers (378) fail
        let empty_tar = vec![0u8; 1024];
        assert_outer_layer_cap_with_blob(&empty_tar);
        let real_tar = build_tar_with_magic(&[("a.txt", b'0', b"1", "")], true);
        assert_outer_layer_cap_with_blob(&real_tar);

        // 2. > MAX_SCANNED_LAYERS manifest-referenced reused layers fails
        let layer_list = vec!["\"l0.tar\""; MAX_SCANNED_LAYERS + 1];
        let manifest_json = format!(
            "[{{\"Config\":\"cfg.json\",\"RepoTags\":[\"dup:v1\"],\"Layers\":[{}]}}]",
            layer_list.join(",")
        );
        let dup_outer = build_tar_with_magic(
            &[
                ("l0.tar", b'0', &empty_tar, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest_json.as_bytes(), ""),
            ],
            true,
        );
        if let Some(tmp) = write_temp_archive(&dup_outer) {
            let res = scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new());
            assert!(res.is_err());
            if let Err(msg) = res {
                assert!(msg.contains("maximum supported layer limit"));
            }
        }

        // 3. LayerMemoryBudget cap rejects excess & refunds on same-layer overwrite
        let small_budget = Mutex::new(LayerMemoryBudget::with_max_bytes(700));
        let lock = br#"{"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#;
        let overwrite_layer = build_tar_with_magic(
            &[
                ("app/package-lock.json", b'0', lock, ""),
                ("app/.wh.package-lock.json", b'0', b"", ""),
                ("app/package-lock.json", b'0', lock, ""),
            ],
            true,
        );
        assert!(
            scan_inner_layer_tar(
                "l1",
                io::Cursor::new(overwrite_layer),
                StreamBudget::default_limit(),
                &small_budget,
                |_, _, _| Vec::new(),
            )
            .is_ok()
        );
        let lock2 = br#"{"packages":{"node_modules/a":{"version":"1.0.0"},"node_modules/b":{"version":"1.0.0"}}}"#;
        let second_layer =
            build_tar_with_magic(&[("app2/package-lock.json", b'0', lock2, "")], true);
        let over_res = scan_inner_layer_tar(
            "l2",
            io::Cursor::new(second_layer),
            StreamBudget::default_limit(),
            &small_budget,
            |_, _, _| Vec::new(),
        );
        assert!(over_res.is_err());
        if let Err(msg) = over_res {
            assert!(msg.contains("memory safety limit"));
        }
    }

    #[test]
    fn decoy_json_blobs_do_not_evict_root_manifests_or_small_oci_blobs() {
        let decoy_payload = format!("{{\"padding\":\"{}\"}}", "x".repeat(2 * 1024 * 1024 - 32));
        let mut decoy_entries: Vec<(String, Vec<u8>)> = Vec::new();
        for i in 0..9 {
            decoy_entries.push((
                format!("blobs/sha256/decoy{i}"),
                decoy_payload.as_bytes().to_vec(),
            ));
        }
        // Also an oversized >2 MiB non-root JSON blob (must be skipped without failing scan)
        let huge_non_root = format!("{{\"sbom\":\"{}\"}}", "y".repeat(MAX_JSON_BLOB_BYTES + 128));
        let layer1 = build_tar_with_magic(
            &[(
                "app/package-lock.json",
                b'0',
                br#"{"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#,
                "",
            )],
            true,
        );
        let oci_manifest = br#"{"schemaVersion":2,"config":{"digest":"sha256:cfg001"},"layers":[{"digest":"sha256:lay001"}]}"#;
        let oci_config = br#"{"config":{"User":"app"}}"#;
        let oci_index = br#"{"schemaVersion":2,"manifests":[{"digest":"sha256:man001","platform":{"os":"linux","architecture":"amd64"},"annotations":{"org.opencontainers.image.ref.name":"decoy-safe:v1"}}]}"#;

        let mut tar_entries: Vec<(&str, u8, &[u8], &str)> = decoy_entries
            .iter()
            .map(|(n, b)| (n.as_str(), b'0', b.as_slice(), ""))
            .collect();
        tar_entries.push(("blobs/sha256/big_sbom", b'0', huge_non_root.as_bytes(), ""));
        tar_entries.push(("blobs/sha256/lay001", b'0', &layer1, ""));
        tar_entries.push(("blobs/sha256/cfg001", b'0', oci_config, ""));
        tar_entries.push(("blobs/sha256/man001", b'0', oci_manifest, ""));
        tar_entries.push(("index.json", b'0', oci_index, ""));

        let outer = build_tar_with_magic(&tar_entries, true);
        let Some(tmp) = write_temp_archive(&outer) else {
            return;
        };
        let res = scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new());
        assert!(res.is_ok(), "decoy scan failed: {res:?}");
        if let Ok(report) = res {
            assert_eq!(report.image_name, "decoy-safe:v1");
            assert!(report.config_json.is_some());
            assert!(
                report
                    .sbom_report
                    .components
                    .iter()
                    .any(|c| c.purl == "pkg:npm/lodash@4.17.20")
            );
        }

        // Oversized root manifest.json (> 2 MiB) must fail closed with `invalid manifest.json`
        let huge_root = format!(
            "[{{\"Config\":\"{}\"}}]",
            "z".repeat(MAX_JSON_BLOB_BYTES + 64)
        );
        let bad_outer =
            build_tar_with_magic(&[("manifest.json", b'0', huge_root.as_bytes(), "")], true);
        if let Some(bad_tmp) = write_temp_archive(&bad_outer) {
            let err =
                scan_oci_image_archive_with_visitor(bad_tmp.path(), None, |_, _, _| Vec::new());
            assert!(err.is_err());
            if let Err(msg) = err {
                assert!(msg.contains("invalid `manifest.json`"));
            }
        }
    }

    #[test]
    fn small_decoy_json_blobs_do_not_exhaust_budget_for_oci_or_docker_metadata() {
        let small_decoy = format!("{{\"d\":\"{}\"}}", "x".repeat(16 * 1024 - 8));
        let mut decoy_entries: Vec<(String, Vec<u8>)> = Vec::new();
        for i in 0..1_024 {
            decoy_entries.push((
                format!("decoys/d_{i}.json"),
                small_decoy.as_bytes().to_vec(),
            ));
        }
        let layer1 = build_tar_with_magic(
            &[(
                "app/package-lock.json",
                b'0',
                br#"{"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#,
                "",
            )],
            true,
        );

        // 1. OCI layout: index.json + blobs/sha256/<manifest> + blobs/sha256/<config>
        let oci_manifest = br#"{"schemaVersion":2,"config":{"digest":"sha256:cfg001"},"layers":[{"digest":"sha256:lay001"}]}"#;
        let oci_config = br#"{"config":{"User":"app"}}"#;
        let oci_index = br#"{"schemaVersion":2,"manifests":[{"digest":"sha256:man001","platform":{"os":"linux","architecture":"amd64"},"annotations":{"org.opencontainers.image.ref.name":"small-decoy-oci:v1"}}]}"#;
        let mut oci_entries: Vec<(&str, u8, &[u8], &str)> = decoy_entries
            .iter()
            .map(|(n, b)| (n.as_str(), b'0', b.as_slice(), ""))
            .collect();
        oci_entries.push(("blobs/sha256/lay001", b'0', &layer1, ""));
        oci_entries.push(("blobs/sha256/cfg001", b'0', oci_config, ""));
        oci_entries.push(("blobs/sha256/man001", b'0', oci_manifest, ""));
        oci_entries.push(("index.json", b'0', oci_index, ""));
        if let Some(tmp) = write_temp_archive(&build_tar_with_magic(&oci_entries, true)) {
            let res = scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new());
            assert!(res.is_ok(), "small decoy OCI scan failed: {res:?}");
            if let Ok(report) = res {
                assert_eq!(report.image_name, "small-decoy-oci:v1");
                assert!(report.config_json.is_some());
                assert!(
                    report
                        .sbom_report
                        .components
                        .iter()
                        .any(|c| c.purl == "pkg:npm/lodash@4.17.20")
                );
            }
        }

        // 2. Docker save layout: manifest.json + top-level cfg.json
        let docker_manifest =
            br#"[{"Config":"cfg.json","RepoTags":["small-decoy-docker:v1"],"Layers":["l1.tar"]}]"#;
        let mut docker_entries: Vec<(&str, u8, &[u8], &str)> = decoy_entries
            .iter()
            .map(|(n, b)| (n.as_str(), b'0', b.as_slice(), ""))
            .collect();
        docker_entries.push(("l1.tar", b'0', &layer1, ""));
        docker_entries.push(("cfg.json", b'0', oci_config, ""));
        docker_entries.push(("manifest.json", b'0', docker_manifest, ""));
        if let Some(tmp) = write_temp_archive(&build_tar_with_magic(&docker_entries, true)) {
            let res = scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new());
            assert!(res.is_ok(), "small decoy Docker scan failed: {res:?}");
            if let Ok(report) = res {
                assert_eq!(report.image_name, "small-decoy-docker:v1");
                assert!(report.config_json.is_some());
                assert!(
                    report
                        .sbom_report
                        .components
                        .iter()
                        .any(|c| c.purl == "pkg:npm/lodash@4.17.20")
                );
            }
        }
    }

    #[test]
    fn multi_frame_zstd_and_oldgnu_layers_scan_completely() {
        let part1 = build_tar_with_magic(
            &[(
                "etc/os-release",
                b'0',
                b"ID=alpine\nVERSION_ID=3.20.0\n",
                "",
            )],
            false,
        );
        // Strip the 1024-byte EOF trailer from part1 so concatenated frames form one tar stream
        let part1_body = part1.get(..part1.len().saturating_sub(1024)).unwrap_or(&[]);
        let part2 = build_tar_with_magic(
            &[
                (
                    "lib/apk/db/installed",
                    b'0',
                    b"P:busybox\nV:1.34.1-r0\n\n",
                    "",
                ),
                ("app/.env", b'0', b"TOKEN=synthetic\n", ""),
            ],
            false,
        );

        let f1 = ruzstd::encoding::compress_to_vec(
            part1_body,
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let f2 = ruzstd::encoding::compress_to_vec(
            &part2[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let mut skippable = Vec::new();
        skippable.extend_from_slice(&0x184D_2A52u32.to_le_bytes());
        skippable.extend_from_slice(&4u32.to_le_bytes());
        skippable.extend_from_slice(b"meta");

        let mut layer_zst = Vec::new();
        layer_zst.extend_from_slice(&f1);
        layer_zst.extend_from_slice(&skippable);
        layer_zst.extend_from_slice(&f2);

        let manifest =
            br#"[{"Config":"cfg.json","RepoTags":["zstd-oldgnu:v1"],"Layers":["l1.tar.zst"]}]"#;
        let outer = build_tar_with_magic(
            &[
                ("l1.tar.zst", b'0', &layer_zst, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest, ""),
            ],
            true,
        );
        let Some(tmp) = write_temp_archive(&outer) else {
            return;
        };
        let res = scan_oci_image_archive_with_visitor(tmp.path(), None, |_, rel, _| {
            if rel == Path::new("app/.env") {
                let mut f = Finding::new(
                    "UIRAPIA-SEC-001".to_string(),
                    EngineKind::Secrets,
                    Severity::High,
                    Confidence::High,
                    "secret found".to_string(),
                    rel.to_path_buf(),
                    SourcePosition::from_1_based(1, 1),
                    "fp1".to_string(),
                );
                f.cwe = CweId::new(798);
                f.end_line = std::num::NonZero::new(1);
                vec![f]
            } else {
                Vec::new()
            }
        });
        assert!(res.is_ok(), "multi-frame zstd oldgnu scan failed: {res:?}");
        if let Ok(report) = res {
            assert_eq!(report.os_distro.as_deref(), Some("Alpine:v3.20"));
            assert!(
                report
                    .sbom_report
                    .components
                    .iter()
                    .any(|c| c.purl == "pkg:apk/alpine/busybox@1.34.1-r0")
            );
            assert_eq!(report.layer_secret_findings.len(), 1);
        }
    }

    #[test]
    fn oci_archive_and_layer_prefixed_with_zstd_skippable_frames_scan_completely() {
        let layer_tar = build_tar_with_magic(
            &[
                (
                    "etc/os-release",
                    b'0',
                    b"ID=alpine\nVERSION_ID=3.20.0\n",
                    "",
                ),
                (
                    "lib/apk/db/installed",
                    b'0',
                    b"P:busybox\nV:1.34.1-r0\n\n",
                    "",
                ),
                ("app/.env", b'0', b"TOKEN=synthetic\n", ""),
            ],
            true,
        );
        let mut layer_zst = Vec::new();
        layer_zst.extend_from_slice(&0x184D_2A5Fu32.to_le_bytes());
        layer_zst.extend_from_slice(&4u32.to_le_bytes());
        layer_zst.extend_from_slice(b"meta");
        layer_zst.extend_from_slice(&ruzstd::encoding::compress_to_vec(
            &layer_tar[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        ));

        let manifest =
            br#"[{"Config":"cfg.json","RepoTags":["zstd-skip:v1"],"Layers":["l1.tar.zst"]}]"#;
        let outer_tar = build_tar_with_magic(
            &[
                ("l1.tar.zst", b'0', &layer_zst, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest, ""),
            ],
            true,
        );
        let mut outer_zst = Vec::new();
        outer_zst.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
        outer_zst.extend_from_slice(&8u32.to_le_bytes());
        outer_zst.extend_from_slice(b"zstd:toc");
        outer_zst.extend_from_slice(&ruzstd::encoding::compress_to_vec(
            &outer_tar[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        ));

        let Some(tmp) = write_temp_archive(&outer_zst) else {
            return;
        };
        let res = scan_oci_image_archive_with_visitor(tmp.path(), None, |_, rel, _| {
            if rel == Path::new("app/.env") {
                let mut f = Finding::new(
                    "UIRAPIA-SEC-001".to_string(),
                    EngineKind::Secrets,
                    Severity::High,
                    Confidence::High,
                    "secret found".to_string(),
                    rel.to_path_buf(),
                    SourcePosition::from_1_based(1, 1),
                    "fp-skip".to_string(),
                );
                f.cwe = CweId::new(798);
                f.end_line = std::num::NonZero::new(1);
                vec![f]
            } else {
                Vec::new()
            }
        });
        assert!(res.is_ok(), "skippable-prefixed oci scan failed: {res:?}");
        if let Ok(report) = res {
            assert_eq!(report.os_distro.as_deref(), Some("Alpine:v3.20"));
            assert!(
                report
                    .sbom_report
                    .components
                    .iter()
                    .any(|c| c.purl == "pkg:apk/alpine/busybox@1.34.1-r0")
            );
            assert_eq!(report.layer_secret_findings.len(), 1);
        }
    }

    #[test]
    fn layer_overwrites_supersede_lower_layers_and_last_entry_wins() {
        let lock_v1 = br#"{"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#;
        let lock_v2 = br#"{"packages":{"node_modules/lodash":{"version":"4.17.21"}}}"#;
        let lock_empty = br#"{"packages":{}}"#;

        let l1 = build_tar_with_magic(
            &[
                ("zero/package-lock.json", b'0', lock_v1, ""),
                ("empty/package-lock.json", b'0', lock_v1, ""),
                ("sym/package-lock.json", b'0', lock_v1, ""),
                ("hard/package-lock.json", b'0', lock_v1, ""),
                ("dirkeep/package-lock.json", b'0', lock_v1, ""),
                ("opq/package-lock.json", b'0', lock_v1, ""),
            ],
            true,
        );
        let l2_no_root_opq = build_tar_with_magic(
            &[
                ("zero/package-lock.json", b'0', b"", ""),
                ("empty/package-lock.json", b'0', lock_empty, ""),
                ("sym/package-lock.json", b'2', b"", "/dev/null"),
                ("hard/package-lock.json", b'1', b"", "other/file"),
                ("dirkeep/", b'5', b"", ""),
                ("same/package-lock.json", b'0', lock_v1, ""),
                ("same/package-lock.json", b'0', lock_v2, ""),
            ],
            true,
        );
        let manifest =
            br#"[{"Config":"cfg.json","RepoTags":["ov:v1"],"Layers":["l1.tar","l2.tar"]}]"#;
        let outer = build_tar_with_magic(
            &[
                ("l1.tar", b'0', &l1, ""),
                ("l2.tar", b'0', &l2_no_root_opq, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest, ""),
            ],
            true,
        );
        let Some(tmp) = write_temp_archive(&outer) else {
            return;
        };
        let res = scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new());
        assert!(res.is_ok(), "layer overwrite scan failed: {res:?}");
        if let Ok(report) = res {
            let comps = &report.sbom_report.components;
            let v1_comp = comps.iter().find(|c| c.purl == "pkg:npm/lodash@4.17.20");
            assert!(v1_comp.is_some());
            if let Some(c) = v1_comp {
                assert_eq!(
                    c.manifest_paths,
                    vec!["dirkeep/package-lock.json", "opq/package-lock.json"]
                );
            }
            let v2_comp = comps.iter().find(|c| c.purl == "pkg:npm/lodash@4.17.21");
            assert!(v2_comp.is_some());
            if let Some(c) = v2_comp {
                assert_eq!(c.manifest_paths, vec!["same/package-lock.json"]);
            }
        }
    }

    #[test]
    fn root_opaque_whiteout_clears_lower_layers_while_preserving_same_layer_entries() {
        let lock_v1 = br#"{"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#;
        let lock_v2 = br#"{"packages":{"node_modules/lodash":{"version":"4.17.21"}}}"#;
        let l1 = build_tar_with_magic(&[("opq/package-lock.json", b'0', lock_v1, "")], true);
        let l2 = build_tar_with_magic(
            &[
                ("same_root/package-lock.json", b'0', lock_v1, ""),
                (".wh..wh..opq", b'0', b"", ""),
                ("post_opq/package-lock.json", b'0', lock_v2, ""),
            ],
            true,
        );
        let manifest =
            br#"[{"Config":"cfg.json","RepoTags":["opq:v1"],"Layers":["l1.tar","l2.tar"]}]"#;
        let outer_opq = build_tar_with_magic(
            &[
                ("l1.tar", b'0', &l1, ""),
                ("l2.tar", b'0', &l2, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest, ""),
            ],
            true,
        );
        if let Some(opq_tmp) = write_temp_archive(&outer_opq) {
            let res_opq =
                scan_oci_image_archive_with_visitor(opq_tmp.path(), None, |_, _, _| Vec::new());
            assert!(res_opq.is_ok());
            if let Ok(report) = res_opq {
                let v1 = report
                    .sbom_report
                    .components
                    .iter()
                    .find(|c| c.version == "4.17.20");
                assert_eq!(
                    v1.map(|c| c.manifest_paths.as_slice()),
                    Some(&["same_root/package-lock.json".to_string()][..])
                );
                let v2 = report
                    .sbom_report
                    .components
                    .iter()
                    .find(|c| c.version == "4.17.21");
                assert_eq!(
                    v2.map(|c| c.manifest_paths.as_slice()),
                    Some(&["post_opq/package-lock.json".to_string()][..])
                );
            }
        }
    }

    #[test]
    fn same_layer_whiteouts_only_affect_lower_parent_layers_regardless_of_tar_order() {
        let lodash_old = br#"{"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#;
        let lodash_new = br#"{"packages":{"node_modules/lodash":{"version":"4.17.21"}}}"#;
        let axios_old = br#"{"packages":{"node_modules/axios":{"version":"1.6.0"}}}"#;
        let axios_new = br#"{"packages":{"node_modules/axios":{"version":"1.7.0"}}}"#;
        let react_old = br#"{"packages":{"node_modules/react":{"version":"18.2.0"}}}"#;
        let react_new = br#"{"packages":{"node_modules/react":{"version":"18.3.0"}}}"#;
        let chalk_old = br#"{"packages":{"node_modules/chalk":{"version":"5.0.0"}}}"#;

        let l1 = build_tar_with_magic(
            &[
                ("app/package-lock.json", b'0', lodash_old, ""),
                ("dir/sub/package-lock.json", b'0', axios_old, ""),
                ("dir2/package-lock.json", b'0', react_old, ""),
                ("keep/package-lock.json", b'0', chalk_old, ""),
            ],
            true,
        );
        let l2 = build_tar_with_magic(
            &[
                ("app/package-lock.json", b'0', lodash_new, ""),
                ("app/.wh.package-lock.json", b'0', b"", ""),
                ("dir/sub/package-lock.json", b'0', axios_new, ""),
                ("dir/.wh..wh..opq", b'0', b"", ""),
                ("dir2/package-lock.json", b'0', react_new, ""),
                (".wh.dir2", b'0', b"", ""),
                ("keep/.wh.package-lock.json", b'0', b"", ""),
            ],
            true,
        );
        let manifest =
            br#"[{"Config":"cfg.json","RepoTags":["wh-order:v1"],"Layers":["l1.tar","l2.tar"]}]"#;
        let outer = build_tar_with_magic(
            &[
                ("l1.tar", b'0', &l1, ""),
                ("l2.tar", b'0', &l2, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest, ""),
            ],
            true,
        );
        let Some(tmp) = write_temp_archive(&outer) else {
            return;
        };
        let res = scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new());
        assert!(res.is_ok(), "whiteout order scan failed: {res:?}");
        let Ok(report) = res else {
            return;
        };
        let comps = &report.sbom_report.components;
        for gone in [
            "pkg:npm/lodash@4.17.20",
            "pkg:npm/axios@1.6.0",
            "pkg:npm/react@18.2.0",
            "pkg:npm/chalk@5.0.0",
        ] {
            assert!(
                !comps.iter().any(|c| c.purl == gone),
                "lower-layer package {gone} should be hidden by whiteout"
            );
        }
        for (purl, path) in [
            ("pkg:npm/lodash@4.17.21", "app/package-lock.json"),
            ("pkg:npm/axios@1.7.0", "dir/sub/package-lock.json"),
            ("pkg:npm/react@18.3.0", "dir2/package-lock.json"),
        ] {
            assert!(
                comps.iter().any(|c| {
                    c.purl == purl
                        && c.manifest_paths == vec![path]
                        && !c.external_references.is_empty()
                }),
                "upper-layer package {purl} at {path} was dropped by same-layer whiteout"
            );
        }

        let mut summary = LayerSummary::default();
        let mut budget = LayerMemoryBudget::default();
        assert_eq!(
            handle_layer_whiteout(Path::new("app/.wh."), &mut summary, &mut budget),
            Ok(false)
        );
        assert_eq!(
            handle_layer_whiteout(Path::new("app/.wh..wh..opq"), &mut summary, &mut budget),
            Ok(true)
        );
        let after_opq = budget.estimated_bytes;
        assert_eq!(
            handle_layer_whiteout(Path::new("app/.wh..wh..opq"), &mut summary, &mut budget),
            Ok(true)
        );
        assert_eq!(budget.estimated_bytes, after_opq);
        assert_eq!(
            handle_layer_whiteout(Path::new("app/.wh.foo"), &mut summary, &mut budget),
            Ok(true)
        );
        let after_wh = budget.estimated_bytes;
        assert_eq!(
            handle_layer_whiteout(Path::new("app/.wh.foo"), &mut summary, &mut budget),
            Ok(true)
        );
        assert_eq!(budget.estimated_bytes, after_wh);
    }

    #[test]
    fn reused_layer_digest_and_outer_hardlink_resolve() {
        let layer_tar = build_tar_with_magic(
            &[
                (
                    "app/package-lock.json",
                    b'0',
                    br#"{"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#,
                    "",
                ),
                ("app/.env", b'0', b"SECRET=val\n", ""),
            ],
            true,
        );
        let manifest = br#"[{"Config":"cfg.json","RepoTags":["reused:v1"],"Layers":["l1/layer.tar","l2/layer.tar"]}]"#;
        let outer = build_tar_with_magic(
            &[
                ("blobs/sha256/real_layer", b'0', &layer_tar, ""),
                // Outer tar hardlinks (`b'1'`) use archive-root-relative linkname
                ("l1/layer.tar", b'1', b"", "blobs/sha256/real_layer"),
                ("l2/layer.tar", b'1', b"", "./blobs/sha256/real_layer"),
                (
                    "blobs/sha256/real_cfg",
                    b'0',
                    br#"{"config":{"User":"app"}}"#,
                    "",
                ),
                ("cfg.json", b'1', b"", "blobs/sha256/real_cfg"),
                ("blobs/sha256/real_manifest", b'0', manifest, ""),
                ("manifest.json", b'1', b"", "blobs/sha256/real_manifest"),
            ],
            true,
        );
        let Some(tmp) = write_temp_archive(&outer) else {
            return;
        };
        let res = scan_oci_image_archive_with_visitor(tmp.path(), None, |_, rel, _| {
            if rel == Path::new("app/.env") {
                let mut f = Finding::new(
                    "UIRAPIA-SEC-001".to_string(),
                    EngineKind::Secrets,
                    Severity::High,
                    Confidence::High,
                    "secret found".to_string(),
                    rel.to_path_buf(),
                    SourcePosition::from_1_based(1, 1),
                    "fp1".to_string(),
                );
                f.cwe = CweId::new(798);
                f.end_line = std::num::NonZero::new(1);
                vec![f]
            } else {
                Vec::new()
            }
        });
        assert!(res.is_ok(), "reused digest + hardlink scan failed: {res:?}");
        if let Ok(report) = res {
            assert_eq!(report.layers_scanned, 2);
            // Secret findings deduplicated by resolved layer digest
            assert_eq!(report.layer_secret_findings.len(), 1);
            assert!(
                report
                    .sbom_report
                    .components
                    .iter()
                    .any(|c| c.purl == "pkg:npm/lodash@4.17.20")
            );
        }
    }

    #[test]
    fn dpkg_source_and_apk_origin_match_split_package_cves_and_unlisted_debian_distro() {
        // Verify stanza isolation: Source:/o: must not bleed into next stanza
        let dpkg_parsed = parse_dpkg_status(
            "Package: libssl3\nSource: openssl (3.0.11-1~deb12u2)\nVersion: 3.0.11-1~deb12u1\nStatus: install ok installed\n\nPackage: zlib1g\nVersion: 1:1.2.11.dfsg-2\nStatus: install ok installed\n\n",
        );
        assert_eq!(dpkg_parsed.len(), 2);
        assert_eq!(
            dpkg_parsed.first().and_then(|d| d.osv_package.as_deref()),
            Some("openssl")
        );
        assert_eq!(
            dpkg_parsed.get(1).and_then(|d| d.osv_package.as_deref()),
            None
        );

        let apk_parsed = parse_apk_installed(
            "P:libcrypto3\no:openssl\nV:3.1.4-r1\n\nP:busybox\nV:1.36.1-r0\n\nP:orphan_name\n\nV:1.0.0-r0\n\n",
        );
        assert_eq!(apk_parsed.len(), 2);
        assert_eq!(
            apk_parsed.first().and_then(|d| d.osv_package.as_deref()),
            Some("openssl")
        );
        assert_eq!(
            apk_parsed.get(1).and_then(|d| d.osv_package.as_deref()),
            None
        );

        // Verify postmarketos pre-release ordering via is_alpine_ecosystem
        assert_eq!(
            crate::advisories::compare_ecosystem_versions("postmarketos", "1.0_rc1-r0", "1.0-r0"),
            std::cmp::Ordering::Less
        );

        // Scan genuinely unlisted distro `ID=customdebian` and known `ID=kali`
        for distro_id in ["customdebian", "kali"] {
            let os_rel = format!("ID={distro_id}\nVERSION_ID=\"2026\"\n");
            let layer = build_tar_with_magic(
                &[
                    ("etc/os-release", b'0', os_rel.as_bytes(), ""),
                    (
                        "var/lib/dpkg/status",
                        b'0',
                        b"Package: libssl3\nSource: openssl (3.0.11-1~deb12u2)\nVersion: 3.0.11-1~deb12u1\nStatus: install ok installed\n\nPackage: zlib1g\nVersion: 1:1.2.11.dfsg-2\nStatus: install ok installed\n\nPackage: zlib1g-safe\nVersion: 1:1.2.11.dfsg-10\nStatus: install ok installed\n\n",
                        "",
                    ),
                ],
                true,
            );
            let manifest =
                br#"[{"Config":"cfg.json","RepoTags":["deb-test:v1"],"Layers":["l1.tar"]}]"#;
            let outer = build_tar_with_magic(
                &[
                    ("l1.tar", b'0', &layer, ""),
                    ("cfg.json", b'0', br"{}", ""),
                    ("manifest.json", b'0', manifest, ""),
                ],
                true,
            );
            let adv_json = format!(
                r#"[
                    {{"package":"openssl","ecosystem":"{distro_id}","fixed_version":"3.0.11-1~deb12u2","cve":"CVE-2026-1001","severity":"high","epss":0.5,"kev":false,"summary":"OpenSSL split source CVE"}},
                    {{"package":"zlib1g","ecosystem":"{distro_id}","fixed_version":"1:1.2.11.dfsg-4","cve":"CVE-2026-1002","severity":"high","epss":0.5,"kev":false,"summary":"Zlib numeric deb ordering"}},
                    {{"package":"zlib1g-safe","ecosystem":"{distro_id}","fixed_version":"1:1.2.11.dfsg-4","cve":"CVE-2026-1003","severity":"high","epss":0.5,"kev":false,"summary":"Should not match -10 >= -4"}}
                ]"#
            );
            let Some(archive_tmp) = write_temp_archive(&outer) else {
                return;
            };
            let Some(adv_tmp) = write_temp_archive(adv_json.as_bytes()) else {
                return;
            };
            let res = scan_oci_image_archive_with_visitor(
                archive_tmp.path(),
                Some(adv_tmp.path()),
                |_, _, _| Vec::new(),
            );
            assert!(res.is_ok(), "scan failed for {distro_id}: {res:?}");
            if let Ok(report) = res {
                let cves: Vec<&str> = report
                    .sbom_report
                    .vulnerabilities
                    .iter()
                    .map(|v| v.id.as_str())
                    .collect();
                assert!(
                    cves.contains(&"CVE-2026-1001"),
                    "missing source-package match for {distro_id}"
                );
                assert!(
                    cves.contains(&"CVE-2026-1002"),
                    "missing deb epoch match for {distro_id}"
                );
                assert!(
                    !cves.contains(&"CVE-2026-1003"),
                    "lexicographic -10 < -4 regression for {distro_id}"
                );
                let expected_purl = format!("pkg:deb/{distro_id}/libssl3@3.0.11-1~deb12u1");
                assert!(
                    report
                        .sbom_report
                        .components
                        .iter()
                        .any(|c| c.purl == expected_purl)
                );
            }
        }
    }

    #[test]
    fn layer_memory_budget_enforces_touched_whiteout_opaque_and_secret_caps() {
        let mut touched_cap = LayerMemoryBudget::with_max_bytes(40);
        assert!(touched_cap.add_touched_path("a").is_ok());
        assert!(touched_cap.add_touched_path("long/path/overflow").is_err());

        let mut whiteout_cap = LayerMemoryBudget {
            max_whiteouts: 1,
            ..LayerMemoryBudget::default()
        };
        assert!(whiteout_cap.add_whiteout("app", "one").is_ok());
        assert!(whiteout_cap.add_whiteout("app", "two").is_err());

        let mut opaque_cap = LayerMemoryBudget {
            max_whiteouts: 1,
            ..LayerMemoryBudget::default()
        };
        assert!(opaque_cap.add_opaque_dir("app").is_ok());
        assert!(opaque_cap.add_opaque_dir("app2").is_err());

        let mut dummy_finding = Finding::new(
            "UIRAPIA-SEC-001".to_string(),
            EngineKind::Secrets,
            Severity::High,
            Confidence::High,
            "secret".to_string(),
            PathBuf::from("a.env"),
            SourcePosition::from_1_based(1, 1),
            "fp".to_string(),
        );
        dummy_finding.cwe = CweId::new(798);
        dummy_finding.end_line = std::num::NonZero::new(1);
        let mut secret_cap = LayerMemoryBudget {
            max_secret_findings: 1,
            ..LayerMemoryBudget::default()
        };
        assert!(
            secret_cap
                .add_secrets(std::slice::from_ref(&dummy_finding))
                .is_ok()
        );
        assert!(
            secret_cap
                .add_secrets(std::slice::from_ref(&dummy_finding))
                .is_err()
        );

        let mut pkg_cap = LayerMemoryBudget {
            max_packages: 1,
            ..LayerMemoryBudget::default()
        };
        let dep = ParsedDependency {
            name: "a".to_string(),
            osv_package: None,
            version: "1.0.0".to_string(),
            ecosystem: "npm",
            pos: SourcePosition::from_1_based(1, 1),
            osv_eligibility: crate::lockfiles::OsvQueryEligibility::UnknownOrigin,
            registry_url: None,
            extra_registry_urls: Vec::new(),
            dependency_scope: None,
        };
        assert!(
            pkg_cap
                .add_pkg_batch("p", std::slice::from_ref(&dep))
                .is_ok()
        );
        assert!(pkg_cap.add_pkg_batch("p2", &[dep]).is_err());
    }

    #[test]
    fn oci_layers_and_inner_lockfiles_emit_exact_sha256_and_omnibor_digests() {
        let reqs_bytes = b"openai==1.55.0\n";
        let raw_layer = build_tar_with_magic(
            &[
                (
                    "etc/os-release",
                    b'0',
                    b"ID=alpine\nVERSION_ID=3.20.0\n",
                    "",
                ),
                ("app/requirements.txt", b'0', reqs_bytes, ""),
            ],
            true,
        );
        let gz_layer = gzip_bytes(&raw_layer);
        let zst_layer = ruzstd::encoding::compress_to_vec(
            &build_tar_with_magic(&[("opt/extra.txt", b'0', b"ok", "")], true)[..],
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let raw_d = compute_artifact_digests_bytes(&raw_layer);
        let gz_d = compute_artifact_digests_bytes(&gz_layer);
        let zst_d = compute_artifact_digests_bytes(&zst_layer);
        let req_d = compute_artifact_digests_bytes(reqs_bytes);

        let manifest = br#"[{"Config":"cfg.json","RepoTags":["omni:1.0"],"Layers":["raw.tar","gz.tar.gz","zst.tar.zst"]}]"#;
        let outer = build_tar_with_magic(
            &[
                ("raw.tar", b'0', &raw_layer, ""),
                ("gz.tar.gz", b'0', &gz_layer, ""),
                ("zst.tar.zst", b'0', &zst_layer, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest, ""),
            ],
            true,
        );
        let Some(tmp) = write_temp_archive(&outer) else {
            return;
        };
        let res = scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new());
        assert!(res.is_ok(), "oci hash scan failed: {res:?}");
        let Ok(report) = res else {
            return;
        };
        assert_eq!(report.layers_scanned, 3);
        for (idx, expected) in [raw_d, gz_d, zst_d].into_iter().enumerate() {
            assert!(
                report.sbom_report.components.iter().any(|c| {
                    c.component_type == SbomComponentType::Container
                        && c.omnibor_gitoid.as_deref() == Some(expected.omnibor_gitoid.as_str())
                        && c.hashes
                            .iter()
                            .any(|h| h.alg == "SHA-256" && h.content == expected.sha256)
                        && c.properties.iter().any(|p| {
                            p.name == "uirapia:oci_layer_index" && p.value == idx.to_string()
                        })
                }),
                "missing layer {idx} digests"
            );
            assert!(
                report
                    .sbom_report
                    .root_external_references
                    .iter()
                    .any(|r| r.url == expected.omnibor_gitoid)
            );
        }
        assert!(report.sbom_report.components.iter().any(|c| {
            c.name == "openai"
                && c.external_references.iter().any(|r| {
                    r.url == req_d.omnibor_gitoid
                        && r.hashes
                            .iter()
                            .any(|h| h.alg == "SHA-256" && h.content == req_d.sha256)
                })
        }));
    }

    #[test]
    fn empty_tar_layer_emits_layer_digests() {
        let empty_layer = vec![0u8; 1024];
        let expected = compute_artifact_digests_bytes(&empty_layer);
        let manifest =
            br#"[{"Config":"cfg.json","RepoTags":["empty:1.0"],"Layers":["empty.tar"]}]"#;
        let outer = build_tar_with_magic(
            &[
                ("empty.tar", b'0', &empty_layer, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest, ""),
            ],
            true,
        );
        let Some(tmp) = write_temp_archive(&outer) else {
            return;
        };
        let res = scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new());
        assert!(res.is_ok(), "empty layer scan failed: {res:?}");
        let Ok(report) = res else {
            return;
        };
        assert!(report.sbom_report.components.iter().any(|c| {
            c.component_type == SbomComponentType::Container
                && c.omnibor_gitoid.as_deref() == Some(expected.omnibor_gitoid.as_str())
                && c.hashes
                    .iter()
                    .any(|h| h.alg == "SHA-256" && h.content == expected.sha256)
        }));
    }

    #[test]
    fn record_blob_alias_enforces_entry_cap_and_memory_budget() {
        assert_eq!(alias_entry_bytes("ab", "cde"), 69);

        let mut aliases = HashMap::new();
        let exact = alias_entry_bytes("a1", "t1") + alias_entry_bytes("a2", "t2");
        let mut budget = LayerMemoryBudget::with_max_bytes(exact);
        assert!(record_blob_alias(&mut aliases, &mut budget, "a1".into(), "t1".into(), 2).is_ok());
        assert!(record_blob_alias(&mut aliases, &mut budget, "a2".into(), "t2".into(), 2).is_ok());
        assert!(record_blob_alias(&mut aliases, &mut budget, "a1".into(), "t3".into(), 2).is_ok());
        assert_eq!(budget.estimated_bytes, exact);
        assert_eq!(aliases.get("a1").map(String::as_str), Some("t3"));

        let over = record_blob_alias(&mut aliases, &mut budget, "a3".into(), "t4".into(), 2);
        assert!(over.is_err_and(|m| m.contains("maximum supported alias limit (2)")));

        let mut tight_aliases = HashMap::new();
        let mut tight_budget = LayerMemoryBudget::with_max_bytes(alias_entry_bytes("k1", "v1") - 1);
        let mem_err = record_blob_alias(
            &mut tight_aliases,
            &mut tight_budget,
            "k1".into(),
            "v1".into(),
            10,
        );
        assert!(mem_err.is_err_and(|m| m.contains("memory safety limit")));
    }

    fn run_outer_alias_storm(
        typeflag: u8,
        count: usize,
        overwrite_first: bool,
    ) -> Result<ImageScanReport, String> {
        let empty_layer = vec![0u8; 1024];
        let manifest = br#"[{"Config":"cfg.json","RepoTags":["alias:1.0"],"Layers":["l0.tar"]}]"#;
        let names: Vec<String> = (0..count).map(|i| format!("aliases/a{i}")).collect();
        let mut entries: Vec<(&str, u8, &[u8], &str)> = names
            .iter()
            .map(|n| (n.as_str(), typeflag, b"".as_slice(), "l0.tar"))
            .collect();
        if overwrite_first {
            entries.push(("aliases/a0", typeflag, b"", "l1.tar"));
        }
        entries.push(("l0.tar", b'0', &empty_layer, ""));
        entries.push(("cfg.json", b'0', br"{}", ""));
        entries.push(("manifest.json", b'0', manifest, ""));
        let outer = build_tar_with_magic(&entries, true);
        let tmp = write_temp_archive(&outer).ok_or_else(|| "temp archive failed".to_string())?;
        scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new())
    }

    #[test]
    fn outer_tar_symlink_and_hardlink_storms_hit_alias_cap() {
        assert!(run_outer_alias_storm(b'2', MAX_BLOB_ALIASES, true).is_ok());
        assert!(
            run_outer_alias_storm(b'2', MAX_BLOB_ALIASES + 1, false)
                .is_err_and(|m| m.contains("maximum supported alias limit"))
        );
        assert!(
            run_outer_alias_storm(b'1', MAX_BLOB_ALIASES + 1, false)
                .is_err_and(|m| m.contains("maximum supported alias limit"))
        );
    }

    #[test]
    fn scan_oci_image_archive_safe_open_rejects_dir_fifo_and_confined_symlink() {
        let Ok(dir) = tempfile::TempDir::new() else {
            return;
        };
        let dir_err = scan_oci_image_archive_with_visitor(dir.path(), None, |_, _, _| Vec::new());
        assert!(dir_err.is_err_and(|m| m.contains("not a regular file")));

        #[cfg(unix)]
        {
            let empty_layer = vec![0u8; 1024];
            let manifest = br#"[{"Config":"cfg.json","RepoTags":["sym:1.0"],"Layers":["l0.tar"]}]"#;
            let outer = build_tar_with_magic(
                &[
                    ("l0.tar", b'0', &empty_layer, ""),
                    ("cfg.json", b'0', br"{}", ""),
                    ("manifest.json", b'0', manifest, ""),
                ],
                true,
            );
            let tar_path = dir.path().join("real.tar");
            assert!(std::fs::write(&tar_path, outer).is_ok());
            let link_path = dir.path().join("link.tar");
            assert!(std::os::unix::fs::symlink(&tar_path, &link_path).is_ok());

            assert!(
                scan_oci_image_archive_with_visitor(&link_path, None, |_, _, _| Vec::new()).is_ok()
            );
            assert!(
                scan_oci_image_archive_with_visitor_checked(&link_path, None, false, |_, _, _| {
                    Vec::new()
                })
                .is_ok()
            );
            let sym_err =
                scan_oci_image_archive_with_visitor_checked(&link_path, None, true, |_, _, _| {
                    Vec::new()
                });
            assert!(sym_err.is_err_and(|m| m.contains("symlink")));

            let fifo_path = dir.path().join("archive.fifo");
            if let Ok(out) = std::process::Command::new("mkfifo")
                .arg(&fifo_path)
                .output()
                && out.status.success()
            {
                let fifo_err =
                    scan_oci_image_archive_with_visitor(&fifo_path, None, |_, _, _| Vec::new());
                assert!(fifo_err.is_err_and(|m| m.contains("not a regular file")));
                let fifo_checked = scan_oci_image_archive_with_visitor_checked(
                    &fifo_path,
                    None,
                    true,
                    |_, _, _| Vec::new(),
                );
                assert!(fifo_checked.is_err_and(|m| m.contains("not a regular file")));
            }
        }
    }

    #[test]
    fn oci_image_sbom_populates_aliases_and_cwe_1395_fallback() {
        let custom_json = r#"[
          {
            "package": "alpha-pkg",
            "ecosystem": "apk",
            "fixed_version": "1.0.1-r0",
            "cve": "CVE-2026-1111",
            "aliases": ["GHSA-img-alias-9999"],
            "severity": "high",
            "epss": 0.2,
            "kev": false,
            "summary": "Missing CWE falls back to CWE-1395"
          },
          {
            "package": "beta-pkg",
            "ecosystem": "apk",
            "fixed_version": "1.0.1-r0",
            "cve": "CVE-2026-2222",
            "cwe": "CWE-787",
            "severity": "high",
            "epss": 0.2,
            "kev": false,
            "summary": "Explicit CWE preserved"
          }
        ]"#;
        let Ok(adv_tmp) = tempfile::NamedTempFile::new() else {
            return;
        };
        assert!(std::fs::write(adv_tmp.path(), custom_json).is_ok());

        let layer = build_tar_with_magic(
            &[
                (
                    "etc/os-release",
                    b'0',
                    b"ID=alpine\nVERSION_ID=3.20.0\n",
                    "",
                ),
                (
                    "lib/apk/db/installed",
                    b'0',
                    b"P:alpha-pkg\nV:1.0.0-r0\n\nP:beta-pkg\nV:1.0.0-r0\n\n",
                    "",
                ),
            ],
            true,
        );
        let manifest =
            br#"[{"Config":"cfg.json","RepoTags":["alias-cwe:v1"],"Layers":["l1.tar"]}]"#;
        let outer = build_tar_with_magic(
            &[
                ("l1.tar", b'0', &layer, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest, ""),
            ],
            true,
        );
        let Some(img_tmp) = write_temp_archive(&outer) else {
            return;
        };

        let res =
            scan_oci_image_archive_with_visitor(img_tmp.path(), Some(adv_tmp.path()), |_, _, _| {
                Vec::new()
            });
        assert!(res.is_ok(), "image scan failed: {res:?}");
        if let Ok(report) = res {
            let alpha = report
                .sbom_report
                .vulnerabilities
                .iter()
                .find(|v| v.id == "CVE-2026-1111");
            let beta = report
                .sbom_report
                .vulnerabilities
                .iter()
                .find(|v| v.id == "CVE-2026-2222");
            assert_eq!(alpha.and_then(|v| v.cwe), CweId::new(1395));
            assert_eq!(
                alpha.map(|v| v.aliases.as_slice()),
                Some(["GHSA-img-alias-9999".to_string()].as_slice())
            );
            assert_eq!(beta.and_then(|v| v.cwe), CweId::new(787));
        }
    }

    #[test]
    fn parse_node_modules_package_json_extracts_valid_npm_dep_and_rejects_blank() {
        let parsed = parse_node_modules_package_json(r#"{"name":"lodash","version":"4.17.21"}"#);
        assert!(parsed.is_some());
        if let Some(dep) = parsed {
            assert_eq!(dep.name, "lodash");
            assert_eq!(dep.version, "4.17.21");
            assert_eq!(dep.ecosystem, "npm");
            assert_eq!(
                dep.osv_eligibility,
                crate::lockfiles::OsvQueryEligibility::UnknownOrigin
            );
        }
        for invalid in [
            "not-json",
            r#"{"name":"","version":"1.0.0"}"#,
            r#"{"name":"pkg","version":"   "}"#,
            r#"{"name":"pkg"}"#,
        ] {
            assert!(parse_node_modules_package_json(invalid).is_none());
        }
    }

    #[test]
    fn node_modules_package_json_and_path_predicates_classify_origins() {
        assert!(is_node_modules_package_json("node_modules/a/package.json"));
        assert!(is_node_modules_package_json(
            "app/node_modules/@scope/a/package.json"
        ));
        assert!(!is_node_modules_package_json(
            "my_node_modules/a/package.json"
        ));
        assert!(!is_node_modules_package_json(
            "app/node_modules/.package-lock.json"
        ));
        assert!(is_node_modules_hidden_lockfile(
            "node_modules/.package-lock.json"
        ));
        assert!(is_node_modules_hidden_lockfile(
            "app/node_modules/.package-lock.json"
        ));
        assert!(!is_node_modules_hidden_lockfile(
            "app/my_node_modules/.package-lock.json"
        ));
        assert!(is_python_dist_info_direct_url(
            "usr/lib/python3.12/site-packages/demo-1.0.dist-info/direct_url.json"
        ));
        assert!(!is_python_dist_info_direct_url(
            "usr/lib/python3.12/site-packages/demo-1.0.dist-info/METADATA"
        ));

        let priv_pkg = parse_node_modules_package_json(
            r#"{"name":"corp","version":"1.0.0","private":true,"_resolved":"https://registry.npmjs.org/corp/-/corp-1.0.0.tgz"}"#,
        );
        assert_eq!(
            priv_pkg.as_ref().map(|d| (
                d.osv_eligibility,
                d.registry_url.as_deref(),
                d.extra_registry_urls.len()
            )),
            Some((OsvQueryEligibility::NonPublicLocalOrPrivate, None, 0))
        );

        let access_public = parse_node_modules_package_json(
            r#"{"name":"pub","version":"1.0.0","publishConfig":{"access":"public"}}"#,
        );
        assert_eq!(
            access_public.as_ref().map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::UnknownOrigin)
        );

        let upstream_pub_cfg = parse_node_modules_package_json(
            r#"{"name":"fork","version":"1.0.0","publishConfig":{"registry":"https://registry.npmjs.org/"}}"#,
        );
        assert_eq!(
            upstream_pub_cfg.as_ref().map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::UnknownOrigin)
        );

        let corp_reg = parse_node_modules_package_json(
            r#"{"name":"corp-m","version":"1.0.0","publishConfig":{"registry":"https://npm.corp.example/repo"}}"#,
        );
        assert_eq!(
            corp_reg
                .as_ref()
                .map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
            Some((
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                Some("https://npm.corp.example/repo"),
            ))
        );

        let dual_priv = parse_node_modules_package_json(
            r#"{"name":"dual","version":"1.0.0","publishConfig":{"registry":"https://a.corp.example/npm"},"_resolved":"https://b.corp.example/dual-1.0.0.tgz"}"#,
        );
        assert_eq!(
            dual_priv.as_ref().map(|d| (
                d.osv_eligibility,
                d.registry_url.as_deref(),
                d.extra_registry_urls.as_slice(),
            )),
            Some((
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                Some("https://a.corp.example/npm"),
                ["https://b.corp.example/dual-1.0.0.tgz".to_string()].as_slice(),
            ))
        );
    }

    #[test]
    fn node_modules_package_json_handles_mixed_and_invalid_fields() {
        let same_priv = parse_node_modules_package_json(
            r#"{"name":"same","version":"1.0.0","publishConfig":{"registry":"https://a.corp.example/npm"},"_resolved":"https://a.corp.example/npm"}"#,
        );
        assert_eq!(
            same_priv.as_ref().map(|d| d.extra_registry_urls.len()),
            Some(0)
        );

        let pub_plus_priv_reg = parse_node_modules_package_json(
            r#"{"name":"mixed","version":"1.0.0","publishConfig":{"registry":"https://a.corp.example/npm"},"_resolved":"https://registry.npmjs.org/mixed/-/mixed-1.0.0.tgz"}"#,
        );
        assert_eq!(
            pub_plus_priv_reg
                .as_ref()
                .map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
            Some((
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                Some("https://a.corp.example/npm"),
            ))
        );

        let local_res_override = parse_node_modules_package_json(
            r#"{"name":"loc","version":"1.0.0","publishConfig":{"registry":"https://a.corp.example/npm"},"_resolved":"file:../loc"}"#,
        );
        assert_eq!(
            local_res_override
                .as_ref()
                .map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
            Some((OsvQueryEligibility::NonPublicLocalOrPrivate, None))
        );

        let non_str_registry = parse_node_modules_package_json(
            r#"{"name":"bad1","version":"1.0.0","publishConfig":{"registry":123}}"#,
        );
        let non_str_resolved = parse_node_modules_package_json(
            r#"{"name":"bad2","version":"1.0.0","publishConfig":{"registry":"https://a.corp.example/npm"},"_resolved":false}"#,
        );
        let bad_res_only =
            parse_node_modules_package_json(r#"{"name":"bad3","version":"1.0.0","_resolved":42}"#);
        let bad_reg_url = parse_node_modules_package_json(
            r#"{"name":"bad4","version":"1.0.0","publishConfig":{"registry":"http://insecure.example/"}}"#,
        );
        for blocked in [
            non_str_registry,
            non_str_resolved,
            bad_res_only,
            bad_reg_url,
        ] {
            assert_eq!(
                blocked
                    .as_ref()
                    .map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
                Some((OsvQueryEligibility::NonPublicLocalOrPrivate, None))
            );
        }

        let public_res = parse_node_modules_package_json(
            r#"{"name":"ok","version":"1.0.0","_resolved":"https://registry.npmjs.org/ok/-/ok-1.0.0.tgz"}"#,
        );
        assert_eq!(
            public_res
                .as_ref()
                .map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
            Some((OsvQueryEligibility::VerifiedPublic, None))
        );

        let null_res = parse_node_modules_package_json(
            r#"{"name":"ok2","version":"1.0.0","publishConfig":{"registry":null},"_resolved":null}"#,
        );
        assert_eq!(
            null_res.as_ref().map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::UnknownOrigin)
        );
        let priv_reg_null_res = parse_node_modules_package_json(
            r#"{"name":"ok3","version":"1.0.0","publishConfig":{"registry":"https://a.corp.example/npm"},"_resolved":null}"#,
        );
        assert_eq!(
            priv_reg_null_res
                .as_ref()
                .map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
            Some((
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                Some("https://a.corp.example/npm"),
            ))
        );
    }

    #[test]
    fn max_bytes_for_layer_entry_returns_expected_caps() {
        for lock_like in [
            "app/package-lock.json",
            "etc/os-release",
            "site/demo-1.0.dist-info/METADATA",
            "app/node_modules/a/package.json",
            "app/node_modules/.package-lock.json",
        ] {
            assert_eq!(
                max_bytes_for_layer_entry(lock_like, Path::new(lock_like), 16).map(|(b, _)| b),
                Some(MAX_LOCKFILE_BYTES),
                "unexpected cap for {lock_like}"
            );
        }
        assert_eq!(
            max_bytes_for_layer_entry(
                "site/demo-1.0.dist-info/direct_url.json",
                Path::new("site/demo-1.0.dist-info/direct_url.json"),
                16
            )
            .map(|(b, _)| b),
            Some(MAX_DIRECT_URL_BYTES)
        );
    }

    #[test]
    fn npm_hidden_lockfile_and_pep610_direct_url_parse_strictly() {
        let exact_key = format!(
            "node_modules/{}",
            "k".repeat(MAX_PROVENANCE_KEY_BYTES - "node_modules/".len())
        );
        let oversized_key = format!("node_modules/{}", "a".repeat(MAX_PROVENANCE_KEY_BYTES));
        let hidden_json = serde_json::json!({
            "packages": {
                "ignored": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/x.tgz"},
                exact_key.clone(): {"version": "1.0.0", "resolved": "https://npm.internal/exact.tgz"},
                oversized_key: {"version": "1.0.0", "resolved": "https://registry.npmjs.org/x.tgz"},
                "node_modules/unknown-pkg": {"version": "1.0.0"},
                "node_modules/linked": {"link": true, "resolved": "../linked"},
                "node_modules/pub": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-2.0.0.tgz"},
                "node_modules/priv": {"version": "3.0.0", "resolved": "https://npm.internal/priv-3.0.0.tgz"},
                "node_modules/pub/node_modules/bun": {"version": "1.0.0", "inBundle": true},
                "node_modules/priv/node_modules/bun": {"version": "1.0.0", "inBundle": true}
            }
        })
        .to_string();
        let parsed = parse_npm_hidden_lockfile(&hidden_json);
        assert!(!parsed.contains_key("ignored"));
        assert!(parsed.contains_key(&exact_key));
        assert!(!parsed.contains_key("node_modules/unknown-pkg"));
        assert_eq!(parsed.len(), 6);
        assert_eq!(
            parsed
                .get("node_modules/linked")
                .map(|p| (p.version.as_deref(), p.origin.eligibility)),
            Some((None, OsvQueryEligibility::NonPublicLocalOrPrivate))
        );
        assert_eq!(
            parsed
                .get("node_modules/pub/node_modules/bun")
                .map(|p| p.origin.eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
        assert_eq!(
            parsed
                .get("node_modules/priv/node_modules/bun")
                .map(|p| (p.origin.eligibility, p.origin.registry_url.as_deref())),
            Some((
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                Some("https://npm.internal/priv-3.0.0.tgz"),
            ))
        );
        assert!(parse_npm_hidden_lockfile("not-json").is_empty());
        assert!(parse_npm_hidden_lockfile("{}").is_empty());

        for blocked in [
            "",
            "[]",
            "{}",
            r#"{"url":"file:///tmp/pkg.whl"}"#,
            r#"{"url":"https://user:pass@files.pythonhosted.org/p.whl"}"#,
            r#"{"dir_info":{"editable":true},"url":"https://files.pythonhosted.org/p.whl"}"#,
            r#"{"vcs_info":{"vcs":"git"},"url":"https://files.pythonhosted.org/p.whl"}"#,
        ] {
            assert_eq!(
                parse_pep610_direct_url_json(blocked),
                ProvenanceOrigin::non_public(),
                "expected fail-closed non-public for {blocked}"
            );
        }
        for private_https in [
            "https://files.pythonhosted.org.evil.com/p.whl",
            "https://files.pythonhosted.org:8443/p.whl",
        ] {
            let body = format!(r#"{{"url":"{private_https}"}}"#);
            assert_eq!(
                parse_pep610_direct_url_json(&body),
                ProvenanceOrigin {
                    eligibility: OsvQueryEligibility::NonPublicLocalOrPrivate,
                    registry_url: Some(private_https.to_string()),
                },
                "expected non-public HTTPS url for {private_https}"
            );
        }
        for host in ["files.pythonhosted.org", "pypi.org", "pypi.python.org"] {
            let body = format!(r#"{{"url":"https://{host}/packages/demo-1.0.whl"}}"#);
            assert_eq!(
                parse_pep610_direct_url_json(&body),
                ProvenanceOrigin {
                    eligibility: OsvQueryEligibility::VerifiedPublic,
                    registry_url: None,
                }
            );
        }
        let mirror = parse_pep610_direct_url_json(
            r#"{"url":"https://pypi.corp.example/simple/demo/demo-1.0.whl","dir_info":null,"vcs_info":null}"#,
        );
        assert_eq!(
            mirror,
            ProvenanceOrigin {
                eligibility: OsvQueryEligibility::NonPublicLocalOrPrivate,
                registry_url: Some(
                    "https://pypi.corp.example/simple/demo/demo-1.0.whl".to_string()
                ),
            }
        );
    }

    #[test]
    fn layer_memory_budget_tracks_and_refunds_provenance_entries() {
        let mut budget = LayerMemoryBudget {
            max_provenance_entries: 2,
            ..LayerMemoryBudget::default()
        };
        let origin = ProvenanceOrigin {
            eligibility: OsvQueryEligibility::NonPublicLocalOrPrivate,
            registry_url: Some("https://corp.example/pkg.whl".to_string()),
        };
        assert_eq!(
            origin.estimated_bytes(),
            "https://corp.example/pkg.whl".len() + 48
        );
        let expected_direct_cost = "a/direct_url.json".len() + 32 + origin.estimated_bytes();
        assert_eq!(
            LayerMemoryBudget::direct_url_cost("a/direct_url.json", &origin),
            expected_direct_cost
        );
        assert!(budget.add_direct_url("a/direct_url.json", &origin).is_ok());
        assert_eq!(budget.provenance_entries, 1);
        assert_eq!(budget.estimated_bytes, expected_direct_cost);
        budget.refund_direct_url("a/direct_url.json", &origin);
        assert_eq!(budget.provenance_entries, 0);
        assert_eq!(budget.estimated_bytes, 0);

        let mut lock_entries = BTreeMap::new();
        lock_entries.insert(
            "node_modules/a".to_string(),
            NpmLockProvenance {
                version: Some("1.0.0".to_string()),
                origin: origin.clone(),
            },
        );
        lock_entries.insert(
            "node_modules/b".to_string(),
            NpmLockProvenance {
                version: Some("2.0.0".to_string()),
                origin: origin.clone(),
            },
        );
        let expected_lock_cost = "app/node_modules/.package-lock.json".len()
            + 32
            + 2 * ("node_modules/a".len() + "1.0.0".len() + origin.estimated_bytes() + 32);
        assert_eq!(
            LayerMemoryBudget::npm_hidden_lock_cost(
                "app/node_modules/.package-lock.json",
                &lock_entries
            ),
            expected_lock_cost
        );
        assert!(
            budget
                .add_npm_hidden_lock("app/node_modules/.package-lock.json", &lock_entries)
                .is_ok()
        );
        assert_eq!(budget.estimated_bytes, expected_lock_cost);
        assert!(budget.add_direct_url("b/direct_url.json", &origin).is_err());
        budget.refund_npm_hidden_lock("app/node_modules/.package-lock.json", &lock_entries);
        assert_eq!(budget.provenance_entries, 0);
        assert_eq!(budget.estimated_bytes, 0);

        let mut summary = LayerSummary::default();
        let mut tight = LayerMemoryBudget {
            max_provenance_entries: 1,
            ..LayerMemoryBudget::default()
        };
        assert!(
            record_python_direct_url(
                "d/direct_url.json",
                origin.clone(),
                &mut summary,
                &mut tight
            )
            .is_ok()
        );
        assert!(
            record_python_direct_url(
                "d/direct_url.json",
                ProvenanceOrigin::non_public(),
                &mut summary,
                &mut tight
            )
            .is_ok()
        );
        assert_eq!(tight.provenance_entries, 1);
        refund_overwritten_layer_entry("d/direct_url.json", &mut summary, &mut tight);
        assert_eq!(tight.provenance_entries, 0);
        assert_eq!(tight.estimated_bytes, 0);
    }

    fn build_whiteout_provenance_layer1() -> Vec<u8> {
        build_tar_with_magic(
            &[
                (
                    "site/keep-1.0.dist-info/METADATA",
                    b'0',
                    b"Name: keep\nVersion: 1.0.0\n",
                    "",
                ),
                (
                    "site/keep-1.0.dist-info/direct_url.json",
                    b'0',
                    br#"{"dir_info":{"editable":true},"url":"file:///src/keep"}"#,
                    "",
                ),
                (
                    "site/whited-1.0.dist-info/METADATA",
                    b'0',
                    b"Name: whited\nVersion: 1.0.0\n",
                    "",
                ),
                (
                    "site/whited-1.0.dist-info/direct_url.json",
                    b'0',
                    br#"{"vcs_info":{"vcs":"git"},"url":"git+https://git.corp.example/w.git"}"#,
                    "",
                ),
                (
                    "site/empty-1.0.dist-info/METADATA",
                    b'0',
                    b"Name: empty\nVersion: 1.0.0\n",
                    "",
                ),
                ("site/empty-1.0.dist-info/direct_url.json", b'0', b"", ""),
                (
                    "site/corrupt-1.0.dist-info/METADATA",
                    b'0',
                    b"Name: corrupt\nVersion: 1.0.0\n",
                    "",
                ),
                (
                    "site/corrupt-1.0.dist-info/direct_url.json",
                    b'0',
                    b"\xff\xfe",
                    "",
                ),
                (
                    "app/node_modules/.package-lock.json",
                    b'0',
                    br#"{"packages":{"node_modules/a":{"version":"1.0.0","resolved":"https://npm.corp.example/a.tgz"},"node_modules/a/node_modules/b":{"version":"2.0.0","resolved":"https://registry.npmjs.org/b/-/b-2.0.0.tgz"},"node_modules/ver-miss":{"version":"1.0.0","resolved":"https://npm.corp.example/v.tgz"},"node_modules/gone":{"version":"1.0.0","resolved":"https://npm.corp.example/g.tgz"}}}"#,
                    "",
                ),
                (
                    "app/node_modules/a/package.json",
                    b'0',
                    br#"{"name":"a","version":"1.0.0"}"#,
                    "",
                ),
                (
                    "app/node_modules/a/node_modules/b/package.json",
                    b'0',
                    br#"{"name":"b","version":"2.0.0"}"#,
                    "",
                ),
                (
                    "app/node_modules/ver-miss/package.json",
                    b'0',
                    br#"{"name":"ver-miss","version":"2.0.0"}"#,
                    "",
                ),
                (
                    "opq/node_modules/.package-lock.json",
                    b'0',
                    br#"{"packages":{"node_modules/old":{"version":"1.0.0","resolved":"https://npm.corp.example/old.tgz"}}}"#,
                    "",
                ),
            ],
            true,
        )
    }

    fn fold_layer_provenance_respects_whiteouts_and_nested_npm_locks_inner() -> Vec<u8> {
        let l1 = build_whiteout_provenance_layer1();
        let l2 = build_tar_with_magic(
            &[
                (
                    "site/whited-1.0.dist-info/.wh.direct_url.json",
                    b'0',
                    b"",
                    "",
                ),
                ("opq/node_modules/.wh..wh..opq", b'0', b"", ""),
                (
                    "opq/node_modules/old/package.json",
                    b'0',
                    br#"{"name":"old","version":"1.0.0"}"#,
                    "",
                ),
                (
                    "app/node_modules/gone/package.json",
                    b'0',
                    br#"{"name":"gone","version":"1.0.0"}"#,
                    "",
                ),
                ("app/node_modules/.wh..package-lock.json", b'0', b"", ""),
                (
                    "site/pub-1.0.dist-info/METADATA",
                    b'0',
                    b"Name: pub\nVersion: 1.0.0\n",
                    "",
                ),
                (
                    "site/pub-1.0.dist-info/direct_url.json",
                    b'0',
                    br#"{"url":"https://files.pythonhosted.org/packages/pub-1.0.0.whl"}"#,
                    "",
                ),
            ],
            true,
        );
        let manifest =
            br#"[{"Config":"cfg.json","RepoTags":["prov:1.0"],"Layers":["l1.tar","l2.tar"]}]"#;
        build_tar_with_magic(
            &[
                ("l1.tar", b'0', &l1, ""),
                ("l2.tar", b'0', &l2, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest, ""),
            ],
            true,
        )
    }

    #[test]
    fn fold_layer_provenance_respects_whiteouts_and_nested_npm_locks() {
        let outer = fold_layer_provenance_respects_whiteouts_and_nested_npm_locks_inner();
        let Some(tmp) = write_temp_archive(&outer) else {
            return;
        };
        let inv = scan_oci_image_packages_for_sync(tmp.path());
        assert!(inv.is_ok());
        let Ok(inventory) = inv else { return };
        let by_name = |n: &str| {
            inventory
                .packages
                .iter()
                .find(|d| d.name == n)
                .map(|d| (d.osv_eligibility, d.registry_url.as_deref()))
        };
        assert_eq!(
            by_name("keep"),
            Some((OsvQueryEligibility::NonPublicLocalOrPrivate, None))
        );
        assert_eq!(
            by_name("whited"),
            Some((OsvQueryEligibility::UnknownOrigin, None))
        );
        assert_eq!(
            by_name("empty"),
            Some((OsvQueryEligibility::NonPublicLocalOrPrivate, None))
        );
        assert_eq!(
            by_name("corrupt"),
            Some((OsvQueryEligibility::NonPublicLocalOrPrivate, None))
        );
        assert_eq!(
            by_name("pub"),
            Some((OsvQueryEligibility::VerifiedPublic, None))
        );
        // `app/node_modules/.package-lock.json` was whited out in layer 2!
        assert_eq!(
            by_name("a"),
            Some((OsvQueryEligibility::UnknownOrigin, None))
        );
        assert_eq!(
            by_name("b"),
            Some((OsvQueryEligibility::UnknownOrigin, None))
        );
        assert_eq!(
            by_name("ver-miss"),
            Some((OsvQueryEligibility::UnknownOrigin, None))
        );
        assert_eq!(
            by_name("gone"),
            Some((OsvQueryEligibility::UnknownOrigin, None))
        );
        assert_eq!(
            by_name("old"),
            Some((OsvQueryEligibility::UnknownOrigin, None))
        );
    }

    #[test]
    fn fold_layer_provenance_correlates_hidden_lock_without_whiteout() {
        let l1 = build_tar_with_magic(
            &[
                (
                    "app/node_modules/.package-lock.json",
                    b'0',
                    br#"{"packages":{"node_modules/a":{"version":"1.0.0","resolved":"https://npm.corp.example/a.tgz"},"node_modules/a/node_modules/b":{"version":"2.0.0","resolved":"https://registry.npmjs.org/b/-/b-2.0.0.tgz"},"node_modules/ver-miss":{"version":"1.0.0","resolved":"https://npm.corp.example/v.tgz"}}}"#,
                    "",
                ),
                (
                    "app/node_modules/a/package.json",
                    b'0',
                    br#"{"name":"a","version":"1.0.0"}"#,
                    "",
                ),
                (
                    "app/node_modules/a/node_modules/b/package.json",
                    b'0',
                    br#"{"name":"b","version":"2.0.0"}"#,
                    "",
                ),
                (
                    "app/node_modules/ver-miss/package.json",
                    b'0',
                    br#"{"name":"ver-miss","version":"2.0.0"}"#,
                    "",
                ),
            ],
            true,
        );
        let manifest = br#"[{"Config":"cfg.json","RepoTags":["prov:2.0"],"Layers":["l1.tar"]}]"#;
        let outer = build_tar_with_magic(
            &[
                ("l1.tar", b'0', &l1, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest, ""),
            ],
            true,
        );
        let Some(tmp) = write_temp_archive(&outer) else {
            return;
        };
        let Ok(inventory) = scan_oci_image_packages_for_sync(tmp.path()) else {
            return;
        };
        let by_name = |n: &str| {
            inventory
                .packages
                .iter()
                .find(|d| d.name == n)
                .map(|d| (d.osv_eligibility, d.registry_url.as_deref()))
        };
        assert_eq!(
            by_name("a"),
            Some((
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                Some("https://npm.corp.example/a.tgz"),
            ))
        );
        assert_eq!(
            by_name("b"),
            Some((OsvQueryEligibility::VerifiedPublic, None))
        );
        assert_eq!(
            by_name("ver-miss"),
            Some((OsvQueryEligibility::UnknownOrigin, None))
        );

        let mut decoy_map = BTreeMap::new();
        let mut inner_entries = BTreeMap::new();
        inner_entries.insert(
            "node_modules/a".to_string(),
            NpmLockProvenance {
                version: Some("1.0.0".to_string()),
                origin: ProvenanceOrigin::non_public(),
            },
        );
        decoy_map.insert(
            "my_node_modules/node_modules/.package-lock.json".to_string(),
            &inner_entries,
        );
        assert_eq!(
            lookup_npm_hidden_lock_provenance(
                "my_node_modules/node_modules/a/package.json",
                "1.0.0",
                &decoy_map
            ),
            Some(&ProvenanceOrigin::non_public())
        );
        let mut prefixed_only = BTreeMap::new();
        prefixed_only.insert(
            "my_node_modules/.package-lock.json".to_string(),
            &inner_entries,
        );
        assert_eq!(
            lookup_npm_hidden_lock_provenance(
                "my_node_modules/a/package.json",
                "1.0.0",
                &prefixed_only
            ),
            None
        );
    }

    #[test]
    fn oversized_direct_url_fails_closed_as_non_public() {
        assert_eq!(MAX_DIRECT_URL_BYTES, 256 * 1024);
        let valid_large = format!(
            r#"{{"url":"https://files.pythonhosted.org/packages/ok-1.0.whl"{}}}"#,
            " ".repeat(2_048)
        );
        let oversized = vec![b'x'; MAX_DIRECT_URL_BYTES + 1];
        let l1 = build_tar_with_magic(
            &[
                (
                    "site/ok_large-1.0.dist-info/METADATA",
                    b'0',
                    b"Name: ok-large\nVersion: 1.0.0\n",
                    "",
                ),
                (
                    "site/ok_large-1.0.dist-info/direct_url.json",
                    b'0',
                    valid_large.as_bytes(),
                    "",
                ),
                (
                    "site/big-1.0.dist-info/METADATA",
                    b'0',
                    b"Name: big\nVersion: 1.0.0\n",
                    "",
                ),
                (
                    "site/big-1.0.dist-info/direct_url.json",
                    b'0',
                    &oversized,
                    "",
                ),
            ],
            true,
        );
        let manifest = br#"[{"Config":"cfg.json","RepoTags":["big:1.0"],"Layers":["l1.tar"]}]"#;
        let outer = build_tar_with_magic(
            &[
                ("l1.tar", b'0', &l1, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest, ""),
            ],
            true,
        );
        let Some(tmp) = write_temp_archive(&outer) else {
            return;
        };
        let Ok(inventory) = scan_oci_image_packages_for_sync(tmp.path()) else {
            return;
        };
        assert_eq!(
            inventory
                .packages
                .iter()
                .find(|d| d.name == "ok-large")
                .map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
            Some((OsvQueryEligibility::VerifiedPublic, None))
        );
        assert_eq!(
            inventory
                .packages
                .iter()
                .find(|d| d.name == "big")
                .map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
            Some((OsvQueryEligibility::NonPublicLocalOrPrivate, None))
        );
    }

    fn build_two_layer_os_image(l0: &[u8], l1: &[u8]) -> Vec<u8> {
        let manifest =
            br#"[{"Config":"cfg.json","RepoTags":["os-wh:v1"],"Layers":["l0.tar","l1.tar"]}]"#;
        build_tar_with_magic(
            &[
                ("l0.tar", b'0', l0, ""),
                ("l1.tar", b'0', l1, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest, ""),
            ],
            true,
        )
    }

    #[test]
    fn os_release_folding_respects_whiteouts_and_fallback_precedence() {
        let l0_alpine = build_tar_with_magic(
            &[(
                "etc/os-release",
                b'0',
                b"ID=alpine\nVERSION_ID=3.20.0\n",
                "",
            )],
            true,
        );
        let l1_wh = build_tar_with_magic(&[("etc/.wh.os-release", b'0', b"", "")], true);
        if let Some(tmp) = write_temp_archive(&build_two_layer_os_image(&l0_alpine, &l1_wh)) {
            let report =
                scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new());
            assert!(report.is_ok(), "whiteout os-release failed: {report:?}");
            if let Ok(rep) = report {
                assert_eq!(rep.os_distro, None);
            }
        }

        let l1_opq = build_tar_with_magic(&[("etc/.wh..wh..opq", b'0', b"", "")], true);
        if let Some(tmp) = write_temp_archive(&build_two_layer_os_image(&l0_alpine, &l1_opq)) {
            let report =
                scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new());
            assert!(report.is_ok(), "opaque os-release failed: {report:?}");
            if let Ok(rep) = report {
                assert_eq!(rep.os_distro, None);
            }
        }

        let l0_both = build_tar_with_magic(
            &[
                (
                    "etc/os-release",
                    b'0',
                    b"ID=alpine\nVERSION_ID=3.20.0\n",
                    "",
                ),
                ("usr/lib/os-release", b'0', b"ID=customcorp\n", ""),
                (
                    "lib/apk/db/installed",
                    b'0',
                    b"P:acme-base\nV:1.0.0-r0\n\n",
                    "",
                ),
            ],
            true,
        );
        if let Some(tmp) = write_temp_archive(&build_two_layer_os_image(&l0_both, &l1_wh)) {
            let inv = scan_oci_image_packages_for_sync(tmp.path());
            assert!(
                inv.is_ok(),
                "fallback inventory failed: {:?}",
                inv.as_ref().err()
            );
            if let Ok(inventory) = inv {
                assert_eq!(inventory.os_distro.as_deref(), Some("customcorp"));
            }
            let plan = crate::osv_sync::plan_image_osv_sync(tmp.path(), None);
            assert!(plan.is_ok(), "fallback plan failed: {plan:?}");
            if let Ok(p) = plan {
                assert_eq!(p.unique_packages_queried, 0);
                assert_eq!(p.skipped_non_public_packages, 1);
                assert_eq!(p.skipped_reasons.unlisted_os_distro, 1);
            }
        }

        let manifest_single =
            br#"[{"Config":"cfg.json","RepoTags":["os-prec:v1"],"Layers":["l0.tar"]}]"#;
        let outer_prec = build_tar_with_magic(
            &[
                ("l0.tar", b'0', &l0_both, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest_single, ""),
            ],
            true,
        );
        if let Some(tmp) = write_temp_archive(&outer_prec) {
            let report =
                scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new());
            assert!(report.is_ok());
            if let Ok(rep) = report {
                assert_eq!(rep.os_distro.as_deref(), Some("Alpine:v3.20"));
            }
        }
    }

    #[test]
    fn os_release_intra_layer_overwrite_and_budget_refunds() {
        let intra_overwrite = build_tar_with_magic(
            &[
                (
                    "etc/os-release",
                    b'0',
                    b"ID=alpine\nVERSION_ID=3.20.0\n",
                    "",
                ),
                ("etc/os-release", b'0', b"ID=customcorp\n", ""),
            ],
            true,
        );
        let manifest_single =
            br#"[{"Config":"cfg.json","RepoTags":["os-intra:v1"],"Layers":["l0.tar"]}]"#;
        let outer_intra = build_tar_with_magic(
            &[
                ("l0.tar", b'0', &intra_overwrite, ""),
                ("cfg.json", b'0', br"{}", ""),
                ("manifest.json", b'0', manifest_single, ""),
            ],
            true,
        );
        if let Some(tmp) = write_temp_archive(&outer_intra) {
            let report =
                scan_oci_image_archive_with_visitor(tmp.path(), None, |_, _, _| Vec::new());
            assert!(report.is_ok());
            if let Ok(rep) = report {
                assert_eq!(rep.os_distro.as_deref(), Some("customcorp"));
            }
        }

        let mut summary = LayerSummary::default();
        let touched_cost = "etc/os-release".len() + 32;
        let first_cost = LayerMemoryBudget::os_release_cost("etc/os-release", "Alpine:v3.20");
        let second_cost = LayerMemoryBudget::os_release_cost("etc/os-release", "customcorp");
        let expected_after_second = touched_cost + second_cost;
        let tight_budget = Mutex::new(LayerMemoryBudget::with_max_bytes(touched_cost + first_cost));
        let scanned = scan_inner_layer_tar(
            "l0",
            io::Cursor::new(intra_overwrite),
            StreamBudget::default_limit(),
            &tight_budget,
            |_, _, _| Vec::new(),
        );
        assert!(
            scanned.is_ok(),
            "intra-layer overwrite should fit within exact single-entry budget: {scanned:?}"
        );
        assert_eq!(
            lock_layer_budget(&tight_budget).estimated_bytes,
            expected_after_second
        );
        if let Ok(mut layer_sum) = scanned {
            assert_eq!(
                layer_sum
                    .os_releases
                    .get("etc/os-release")
                    .map(String::as_str),
                Some("customcorp")
            );
            let mut guard = lock_layer_budget(&tight_budget);
            refund_overwritten_layer_entry("etc/os-release", &mut layer_sum, &mut guard);
            assert!(layer_sum.os_releases.is_empty());
            assert_eq!(guard.estimated_bytes, touched_cost);
        }

        let mut unit_budget = LayerMemoryBudget::with_max_bytes(first_cost);
        assert!(
            unit_budget
                .add_os_release("etc/os-release", "Alpine:v3.20")
                .is_ok()
        );
        summary
            .os_releases
            .insert("etc/os-release".to_string(), "Alpine:v3.20".to_string());
        refund_overwritten_layer_entry("etc/os-release", &mut summary, &mut unit_budget);
        assert_eq!(unit_budget.estimated_bytes, 0);
        assert!(
            unit_budget
                .add_os_release("etc/os-release", "customcorp")
                .is_ok()
        );
        summary
            .os_releases
            .insert("etc/os-release".to_string(), "customcorp".to_string());
        assert_eq!(unit_budget.estimated_bytes, second_cost);
        refund_overwritten_layer_entry("etc/os-release", &mut summary, &mut unit_budget);
        assert_eq!(unit_budget.estimated_bytes, 0);
    }

    #[test]
    fn layer_memory_budget_charges_and_refunds_os_release_cost() {
        let expected_cost = "etc/os-release".len() + "Alpine:3.20".len() + 48;
        let mut budget = LayerMemoryBudget::with_max_bytes(expected_cost);
        assert!(
            budget
                .add_os_release("etc/os-release", "Alpine:3.20")
                .is_ok()
        );
        assert_eq!(budget.estimated_bytes, expected_cost);
        budget.refund_os_release("etc/os-release", "Alpine:3.20");
        assert_eq!(budget.estimated_bytes, 0);
        assert!(
            budget
                .add_os_release("etc/os-release", "Alpine:3.20")
                .is_ok()
        );
        assert!(
            budget
                .add_os_release("usr/lib/os-release", "Debian:12")
                .is_err()
        );
    }

    proptest::proptest! {
        #[test]
        fn proptest_node_modules_private_always_non_public(url in "https://[a-z0-9.-]{1,24}/[a-z0-9._-]{1,16}") {
            let doc = serde_json::json!({
                "name": "pkg",
                "version": "1.0.0",
                "private": true,
                "publishConfig": { "registry": url },
                "_resolved": url,
            })
            .to_string();
            let parsed = parse_node_modules_package_json(&doc);
            proptest::prop_assert_eq!(
                parsed.map(|d| (d.osv_eligibility, d.registry_url)),
                Some((OsvQueryEligibility::NonPublicLocalOrPrivate, None))
            );
        }

        #[test]
        fn proptest_direct_url_dir_or_vcs_always_non_public(
            is_vcs in proptest::bool::ANY,
            host in "[a-z0-9-]{1,16}\\.[a-z]{2,8}",
        ) {
            let key = if is_vcs { "vcs_info" } else { "dir_info" };
            let doc = format!(
                r#"{{"url":"https://{host}/pkg-1.0.whl","{key}":{{"marker":true}}}}"#
            );
            proptest::prop_assert_eq!(
                parse_pep610_direct_url_json(&doc),
                ProvenanceOrigin::non_public()
            );
        }
    }

    #[test]
    fn parallel_oci_matches_sequential_across_layers_whiteouts_and_secrets() {
        let layer0 = build_tar_with_magic(
            &[
                (
                    "etc/os-release",
                    b'0',
                    b"ID=alpine\nVERSION_ID=3.20.0\n",
                    "",
                ),
                (
                    "lib/apk/db/installed",
                    b'0',
                    b"P:openssl\nV:3.3.1-r0\n\nP:zlib\nV:1.3.1-r0\n\n",
                    "",
                ),
                (
                    "app/package-lock.json",
                    b'0',
                    br#"{"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#,
                    "",
                ),
                ("app/note.txt", b'0', b"hello world", ""),
            ],
            true,
        );
        let layer1 = build_tar_with_magic(
            &[
                ("app/.wh.package-lock.json", b'0', b"", ""),
                ("app/IMAGE.PNG", b'0', b"binary", ""),
                ("app/config.env", b'0', b"SAFE_FLAG=1\n", ""),
                (
                    "lib/apk/db/installed",
                    b'0',
                    b"P:openssl\nV:3.3.2-r0\n\n",
                    "",
                ),
            ],
            true,
        );
        let layer2 = build_tar_with_magic(&[], true);
        let manifest = serde_json::json!([{
            "RepoTags": ["acme/demo:1.0"],
            "Layers": ["l0/layer.tar", "l1/layer.tar", "l2/layer.tar", "l0/layer.tar"]
        }])
        .to_string();
        let outer = build_tar_with_magic(
            &[
                ("manifest.json", b'0', manifest.as_bytes(), ""),
                ("l0/layer.tar", b'0', &layer0, ""),
                ("l1/layer.tar", b'0', &layer1, ""),
                ("l2/layer.tar", b'0', &layer2, ""),
                ("alias/l0.tar", b'2', b"", "../l0/layer.tar"),
            ],
            true,
        );
        let tmp = tempfile::NamedTempFile::new();
        assert!(tmp.is_ok());
        let Ok(mut f) = tmp else {
            return;
        };
        assert!(io::Write::write_all(&mut f, &outer).is_ok());

        let visitor = |layer_id: &str, rel: &Path, text: &str| {
            if text.contains("SAFE_FLAG=1") {
                vec![Finding::new(
                    "TEST-MARKER".to_string(),
                    uirapia_core::EngineKind::Secrets,
                    uirapia_core::Severity::Low,
                    uirapia_core::Confidence::High,
                    format!("marker in {layer_id}"),
                    rel.to_path_buf(),
                    SourcePosition::one(),
                    "a".repeat(64),
                )]
            } else {
                Vec::new()
            }
        };
        let seq = scan_oci_image_archive_with_visitor_checked(f.path(), None, true, visitor);
        let par =
            scan_oci_image_archive_parallel_with_visitor_checked(f.path(), None, true, visitor);
        assert!(seq.is_ok() && par.is_ok(), "seq={seq:?} par={par:?}");
        if let (Ok(s), Ok(p)) = (seq, par) {
            assert_eq!(s.image_name, p.image_name);
            assert_eq!(s.os_distro, p.os_distro);
            assert_eq!(s.layers_scanned, p.layers_scanned);
            assert_eq!(s.sbom_report.components, p.sbom_report.components);
            assert_eq!(s.sca_findings, p.sca_findings);
            assert_eq!(s.layer_secret_findings, p.layer_secret_findings);
            assert_eq!(p.layer_secret_findings.len(), 1);
            assert_eq!(p.os_distro.as_deref(), Some("Alpine:v3.20"));
        }
    }

    #[test]
    fn fast_path_helpers_classify_metadata_and_extensions() {
        // Fast-path helpers coverage
        assert_eq!(
            normalize_archive_path("lib/apk/db/installed").as_deref(),
            Some("lib/apk/db/installed")
        );
        assert_eq!(normalize_archive_path("./a/../b"), None);
        assert!(is_tracked_layer_metadata_path(
            "etc/os-release",
            Path::new("etc/os-release")
        ));
        assert!(!is_tracked_layer_metadata_path(
            "app/note.txt",
            Path::new("app/note.txt")
        ));
        assert!(!should_scan_layer_entry_for_secrets("app/photo.PNG", 128));
        assert!(should_scan_layer_entry_for_secrets("app/settings.env", 128));
        assert!(is_metadata_json_path("manifest.json"));
        assert!(is_metadata_json_path("blobs/sha256/abc"));
        assert!(is_metadata_json_path("config.JSON"));
        assert!(!is_metadata_json_path("sub/data.json"));
        assert!(is_already_normalized_archive_path("lib/apk/db/installed"));
        assert!(!is_already_normalized_archive_path("/abs"));
        assert!(!is_already_normalized_archive_path("dir/"));
        assert!(!is_already_normalized_archive_path("a\\b"));
        assert!(!is_already_normalized_archive_path("a//b"));
        assert!(!is_already_normalized_archive_path("a/./b"));
        assert!(!is_already_normalized_archive_path("a/../b"));
        assert!(!is_already_normalized_archive_path(""));
    }

    #[test]
    fn parallel_oci_boundary_caps_and_seekable_index_edges() {
        // 1. OffsetRangeReader zero-length buffer vs zero remaining.
        let tmp_r = tempfile::NamedTempFile::new();
        assert!(tmp_r.is_ok());
        if let Ok(mut f) = tmp_r {
            assert!(io::Write::write_all(&mut f, b"abcdef").is_ok());
            let budget = StreamBudget::default_limit();
            let abort = AtomicBool::new(false);
            let mut r_empty_buf = OffsetRangeReader {
                file: f.as_file(),
                offset: 0,
                budget: &budget,
                abort: &abort,
            };
            assert_eq!(r_empty_buf.read(&mut []).ok(), Some(0));
            let mut r_zero = OffsetRangeReader {
                file: f.as_file(),
                offset: 0,
                budget: &budget,
                abort: &abort,
            }
            .take(0);
            let mut out = [0u8; 4];
            assert_eq!(r_zero.read(&mut out).ok(), Some(0));

            // 2. decode_deferred_layer: <512 zero bytes and 512 non-zero non-tar bytes return Ok(None).
            let mem = Mutex::new(LayerMemoryBudget::default());
            let short_res = decode_deferred_layer(
                f.as_file(),
                "short.bin",
                DeferredBlob {
                    payload_offset: 0,
                    entry_size: 6,
                },
                &budget,
                &mem,
                &abort,
                &|_, _, _| Vec::new(),
            );
            assert!(matches!(short_res, Ok(None)));
            assert!(io::Write::write_all(&mut f, &[0xABu8; 512]).is_ok());
            let nontar_res = decode_deferred_layer(
                f.as_file(),
                "nontar.bin",
                DeferredBlob {
                    payload_offset: 6,
                    entry_size: 512,
                },
                &budget,
                &mem,
                &abort,
                &|_, _, _| Vec::new(),
            );
            assert!(matches!(nontar_res, Ok(None)));
        }

        // 3. collect_seekable_outer_entries: empty regular file, dir, leading-space manifest,
        // non-metadata json, tar header starting with `{`, non-json blob, and MAX_BLOB_ALIASES.
        let tar_brace = build_tar_with_magic(&[("{brace.txt", b'0', b"hi", "")], true);
        let outer = build_tar_with_magic(
            &[
                ("empty.txt", b'0', b"", ""),
                ("dir/", b'5', b"", ""),
                (
                    "manifest.json",
                    b'0',
                    br#"  [{"RepoTags":["a:1"],"Layers":[]}]"#,
                    "",
                ),
                ("sub/other.json", b'0', br#"{"x":1}"#, ""),
                ("blobs/sha256/brace", b'0', &tar_brace, ""),
                ("blobs/sha256/raw", b'0', b"notjson", ""),
                (
                    "blobs/sha256/big",
                    b'0',
                    &vec![b'{'; MAX_JSON_BLOB_BYTES + 1],
                    "",
                ),
            ],
            true,
        );
        let tmp_i = tempfile::NamedTempFile::new();
        assert!(tmp_i.is_ok());
        if let Ok(mut f) = tmp_i {
            assert!(io::Write::write_all(&mut f, &outer).is_ok());
            let flen = u64::try_from(outer.len()).unwrap_or(0);
            assert!(io::Seek::seek(f.as_file_mut(), io::SeekFrom::Start(0)).is_ok());
            let budget = StreamBudget::default_limit();
            let mem = Mutex::new(LayerMemoryBudget::default());
            let idx = collect_seekable_outer_entries(f.as_file_mut(), flen, &budget, &mem);
            assert!(matches!(idx, Ok(Some(_))));
            if let Ok(Some(parsed)) = idx {
                assert!(parsed.json_blobs.contains_key("manifest.json"));
                assert!(!parsed.json_blobs.contains_key("sub/other.json"));
                assert!(!parsed.json_blobs.contains_key("blobs/sha256/brace"));
                assert!(!parsed.json_blobs.contains_key("blobs/sha256/raw"));
                assert!(parsed.deferred_blobs.contains_key("blobs/sha256/brace"));
                assert!(parsed.deferred_blobs.contains_key("blobs/sha256/raw"));
                assert!(parsed.deferred_blobs.contains_key("blobs/sha256/big"));
                assert!(!parsed.deferred_blobs.contains_key("empty.txt"));
                assert!(!parsed.deferred_blobs.contains_key("dir"));
            }
        }
    }

    #[test]
    fn parallel_oci_exact_manifest_size_blob_alias_cap_and_layer_limit() {
        // Exact MAX_JSON_BLOB_BYTES manifest.json passes size cap (fails JSON parse instead).
        let exact = vec![b' '; MAX_JSON_BLOB_BYTES];
        let exact_outer = build_tar_with_magic(&[("manifest.json", b'0', &exact, "")], true);
        let tmp_e = tempfile::NamedTempFile::new();
        assert!(tmp_e.is_ok());
        if let Ok(mut f) = tmp_e {
            assert!(io::Write::write_all(&mut f, &exact_outer).is_ok());
            let res = scan_oci_image_archive_parallel_with_visitor_checked(
                f.path(),
                None,
                false,
                |_, _, _| Vec::new(),
            );
            assert!(res.err().is_some_and(|m| !m.contains("exceeds 2097152")));
        }

        // MAX_SCANNED_LAYERS succeeds; MAX_SCANNED_LAYERS + 1 fails layer limit.
        let ok_layers: Vec<String> = (0..MAX_SCANNED_LAYERS)
            .map(|i| format!("l{i}.tar"))
            .collect();
        let over_layers: Vec<String> = (0..=MAX_SCANNED_LAYERS)
            .map(|i| format!("l{i}.tar"))
            .collect();
        for (paths, expect_ok) in [(ok_layers, true), (over_layers, false)] {
            let man = serde_json::json!([{"RepoTags": ["t:1"], "Layers": paths}]).to_string();
            let tar = build_tar_with_magic(&[("manifest.json", b'0', man.as_bytes(), "")], true);
            let tmp = tempfile::NamedTempFile::new();
            assert!(tmp.is_ok());
            if let Ok(mut f) = tmp {
                assert!(io::Write::write_all(&mut f, &tar).is_ok());
                let res = scan_oci_image_archive_parallel_with_visitor_checked(
                    f.path(),
                    None,
                    false,
                    |_, _, _| Vec::new(),
                );
                assert_eq!(res.is_ok(), expect_ok, "res={res:?}");
            }
        }

        // Duplicate blob keeps count at MAX_BLOB_ALIASES; +1 distinct returns Ok(None).
        let mut entries: Vec<(String, u8, &[u8], &str)> = (0..MAX_BLOB_ALIASES)
            .map(|i| (format!("b{i}"), b'0', b"x".as_slice(), ""))
            .collect();
        entries.push(("b0".to_string(), b'0', b"x".as_slice(), ""));
        let refs: Vec<(&str, u8, &[u8], &str)> = entries
            .iter()
            .map(|(n, t, d, l)| (n.as_str(), *t, *d, *l))
            .collect();
        let exact_tar = build_tar_with_magic(&refs, true);
        let tmp_cap = tempfile::NamedTempFile::new();
        assert!(tmp_cap.is_ok());
        if let Ok(mut f) = tmp_cap {
            assert!(io::Write::write_all(&mut f, &exact_tar).is_ok());
            let flen = u64::try_from(exact_tar.len()).unwrap_or(0);
            assert!(io::Seek::seek(f.as_file_mut(), io::SeekFrom::Start(0)).is_ok());
            let budget = StreamBudget::default_limit();
            let mem = Mutex::new(LayerMemoryBudget::default());
            assert!(matches!(
                collect_seekable_outer_entries(f.as_file_mut(), flen, &budget, &mem),
                Ok(Some(_))
            ));
        }

        let mut over_entries = entries;
        over_entries.push(("overflow".to_string(), b'0', b"x".as_slice(), ""));
        let over_refs: Vec<(&str, u8, &[u8], &str)> = over_entries
            .iter()
            .map(|(n, t, d, l)| (n.as_str(), *t, *d, *l))
            .collect();
        let over_tar = build_tar_with_magic(&over_refs, true);
        let tmp_over = tempfile::NamedTempFile::new();
        assert!(tmp_over.is_ok());
        if let Ok(mut f) = tmp_over {
            assert!(io::Write::write_all(&mut f, &over_tar).is_ok());
            let flen = u64::try_from(over_tar.len()).unwrap_or(0);
            assert!(io::Seek::seek(f.as_file_mut(), io::SeekFrom::Start(0)).is_ok());
            let budget = StreamBudget::default_limit();
            let mem = Mutex::new(LayerMemoryBudget::default());
            assert!(matches!(
                collect_seekable_outer_entries(f.as_file_mut(), flen, &budget, &mem),
                Ok(None)
            ));
        }
    }

    #[test]
    fn parallel_oci_propagates_errors_and_handles_missing_manifest_and_single_layer() {
        // Corrupt gzip inside referenced layer aborts parallel scan cleanly.
        let good_layer = build_tar_with_magic(&[("a.txt", b'0', b"ok", "")], true);
        let bad_gz = [0x1F, 0x8B, 0x08, 0x00, 0xFF, 0xFF, 0xFF, 0xFF];
        let manifest = serde_json::json!([{
            "RepoTags": ["acme/bad:1.0"],
            "Layers": ["good.tar", "bad.tar.gz"]
        }])
        .to_string();
        let corrupt_outer = build_tar_with_magic(
            &[
                ("manifest.json", b'0', manifest.as_bytes(), ""),
                ("good.tar", b'0', &good_layer, ""),
                ("bad.tar.gz", b'0', &bad_gz, ""),
            ],
            true,
        );
        let tmp = tempfile::NamedTempFile::new();
        assert!(tmp.is_ok());
        if let Ok(mut f) = tmp {
            assert!(io::Write::write_all(&mut f, &corrupt_outer).is_ok());
            let err = scan_oci_image_archive_parallel_with_visitor_checked(
                f.path(),
                None,
                false,
                |_, _, _| Vec::new(),
            );
            assert!(err.is_err());
        }

        // Single referenced layer path + zero-block layer
        let zero_block = [0u8; 512];
        let single_manifest = serde_json::json!([{
            "RepoTags": ["acme/one:1.0"],
            "Layers": ["zero.tar"]
        }])
        .to_string();
        let single_outer = build_tar_with_magic(
            &[
                ("manifest.json", b'0', single_manifest.as_bytes(), ""),
                ("zero.tar", b'0', &zero_block, ""),
            ],
            true,
        );
        let tmp2 = tempfile::NamedTempFile::new();
        assert!(tmp2.is_ok());
        if let Ok(mut f2) = tmp2 {
            assert!(io::Write::write_all(&mut f2, &single_outer).is_ok());
            let seq =
                scan_oci_image_archive_with_visitor_checked(f2.path(), None, false, |_, _, _| {
                    Vec::new()
                });
            let par = scan_oci_image_archive_parallel_with_visitor_checked(
                f2.path(),
                None,
                false,
                |_, _, _| Vec::new(),
            );
            assert!(seq.is_ok() && par.is_ok());
            if let (Ok(s), Ok(p)) = (seq, par) {
                assert_eq!(s.layers_scanned, p.layers_scanned);
                assert_eq!(s.sbom_report.components, p.sbom_report.components);
            }
        }
    }

    #[test]
    fn parallel_oci_handles_missing_manifest_and_oversized_root_json() {
        let good_layer = build_tar_with_magic(&[("a.txt", b'0', b"ok", "")], true);
        // Missing manifest falls back to sequential and reports the same error.
        let no_manifest = build_tar_with_magic(&[("l0.tar", b'0', &good_layer, "")], true);
        let tmp3 = tempfile::NamedTempFile::new();
        assert!(tmp3.is_ok());
        if let Ok(mut f3) = tmp3 {
            assert!(io::Write::write_all(&mut f3, &no_manifest).is_ok());
            let s_err =
                scan_oci_image_archive_with_visitor_checked(f3.path(), None, false, |_, _, _| {
                    Vec::new()
                })
                .err();
            let p_err = scan_oci_image_archive_parallel_with_visitor_checked(
                f3.path(),
                None,
                false,
                |_, _, _| Vec::new(),
            )
            .err();
            assert_eq!(s_err, p_err);
        }

        // Oversized manifest.json rejected before loading into memory.
        let mut big_hdr_outer = Vec::new();
        let big_size = u64::try_from(MAX_JSON_BLOB_BYTES + 1).unwrap_or(0);
        let mut raw_tar = build_tar_with_magic(
            &[(
                "manifest.json",
                b'0',
                &vec![b' '; MAX_JSON_BLOB_BYTES + 1],
                "",
            )],
            true,
        );
        big_hdr_outer.append(&mut raw_tar);
        let tmp4 = tempfile::NamedTempFile::new();
        assert!(tmp4.is_ok());
        if let Ok(mut f4) = tmp4 {
            assert!(io::Write::write_all(&mut f4, &big_hdr_outer).is_ok());
            let res = scan_oci_image_archive_parallel_with_visitor_checked(
                f4.path(),
                None,
                false,
                |_, _, _| Vec::new(),
            );
            assert!(
                res.err()
                    .is_some_and(|m| m.contains(&big_size.to_string()) || m.contains("limit"))
            );
        }
    }
}
