// SPDX-License-Identifier: Apache-2.0

//! Single-pass streaming OCI / Docker container image archive scanner (`.tar`, `.tar.gz`, `.tar.zst`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::{Component, Path, PathBuf};

use serde_json::Value;
use uirapia_core::{
    Finding, LineIndex, SbomComponent, SbomReport, ScannedFile, SourcePosition, build_purl,
    compute_fingerprint, decode_text_bytes,
};

use crate::advisories::{AdvisoryEntry, load_advisories, matches_package_with_distro};
use crate::build_sca_finding_from_parts;
use crate::lockfiles::{ParsedDependency, is_lockfile_path, parse_lockfile};
use crate::tar_stream::{TarReader, is_tar_header_block, open_decompressed_stream, read_up_to};

const IO_BUF_BYTES: usize = 64 * 1024;
const MAX_JSON_BLOB_BYTES: usize = 2 * 1024 * 1024;
const TOTAL_JSON_BUDGET_BYTES: usize = 16 * 1024 * 1024;
const MAX_METADATA_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_LOCKFILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_SECRET_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_INDEX_DEPTH: usize = 4;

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

#[derive(Debug, Default)]
struct LayerSummary {
    pkg_batches: Vec<(String, Vec<ParsedDependency>)>,
    whiteouts: HashSet<(String, String)>,
    opaque_dirs: HashSet<String>,
    os_release_distro: Option<String>,
    secret_findings: Vec<Finding>,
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

/// Scans an OCI or `docker save` container archive (`.tar`, `.tar.gz`, `.tar.zst`) in one
/// streaming pass without extracting any files to disk.
pub fn scan_oci_image_archive_with_visitor<F>(
    archive_path: &Path,
    custom_advisory_db: Option<&Path>,
    mut on_layer_text_file: F,
) -> Result<ImageScanReport, String>
where
    F: FnMut(&str, &Path, &str) -> Vec<Finding>,
{
    let file = File::open(archive_path).map_err(|err| {
        format!(
            "failed opening image archive {}: {err}",
            archive_path.display()
        )
    })?;
    let buffered = BufReader::with_capacity(IO_BUF_BYTES, file);
    let stream = open_decompressed_stream(buffered)?;
    let mut outer_tar = TarReader::new(stream);

    let mut json_blobs: HashMap<String, String> = HashMap::new();
    let mut total_json_bytes = 0usize;
    let mut blob_aliases: HashMap<String, String> = HashMap::new();
    let mut layers: HashMap<String, LayerSummary> = HashMap::new();

    while let Some(entry) = outer_tar.next_entry()? {
        let Some(clean_path) = normalize_archive_path(&entry.path) else {
            continue;
        };

        if entry.typeflag == b'2' {
            if let Some(target) = resolve_archive_symlink(&clean_path, &entry.linkname) {
                blob_aliases.insert(clean_path, target);
            }
            continue;
        }

        if !matches!(entry.typeflag, b'0' | 0) || entry.size == 0 {
            continue;
        }

        let entry_path = clean_path.clone();
        outer_tar.with_entry_reader(|payload| {
            let mut decoded = open_decompressed_stream(payload)?;
            let mut first_block = [0u8; 512];
            let got = read_up_to(&mut decoded, &mut first_block)
                .map_err(|err| format!("failed inspecting entry `{entry_path}`: {err}"))?;
            if got == 0 {
                return Ok(());
            }

            if got == 512 && is_tar_header_block(&first_block) {
                let prefixed = PrefixBlockReader {
                    block: first_block,
                    pos: 0,
                    inner: decoded,
                };
                let summary = scan_inner_layer_tar(&entry_path, prefixed, &mut on_layer_text_file)?;
                layers.insert(entry_path, summary);
                return Ok(());
            }

            if got == 512 && first_block.iter().all(|&b| b == 0) {
                layers.insert(entry_path, LayerSummary::default());
                return Ok(());
            }

            let first_chunk = first_block.get(..got).unwrap_or(&[]);
            let looks_json = first_chunk
                .iter()
                .find(|b| !b.is_ascii_whitespace())
                .is_some_and(|&b| matches!(b, b'{' | b'['));

            if looks_json
                && entry.size <= u64::try_from(MAX_JSON_BLOB_BYTES).unwrap_or(u64::MAX)
                && total_json_bytes < TOTAL_JSON_BUDGET_BYTES
            {
                let mut raw_buf = first_chunk.to_vec();
                let remaining_cap = MAX_JSON_BLOB_BYTES.saturating_sub(raw_buf.len());
                let mut limited = decoded.take(u64::try_from(remaining_cap).unwrap_or(0));
                limited
                    .read_to_end(&mut raw_buf)
                    .map_err(|err| format!("failed reading JSON blob `{entry_path}`: {err}"))?;
                if let Some(txt) = decode_text_bytes(&raw_buf) {
                    total_json_bytes = total_json_bytes.saturating_add(txt.len());
                    json_blobs.insert(entry_path, txt);
                }
            }
            Ok(())
        })?;
    }

    assemble_image_report(
        archive_path,
        custom_advisory_db,
        &json_blobs,
        &blob_aliases,
        layers,
    )
}

fn scan_inner_layer_tar<R: Read, F>(
    layer_entry_path: &str,
    inner_reader: R,
    on_layer_text_file: &mut F,
) -> Result<LayerSummary, String>
where
    F: FnMut(&str, &Path, &str) -> Vec<Finding>,
{
    let short_id = short_layer_id(layer_entry_path);
    let mut summary = LayerSummary::default();
    let mut inner_tar = TarReader::new(inner_reader);

    while let Some(entry) = inner_tar.next_entry()? {
        if !matches!(entry.typeflag, b'0' | 0) {
            continue;
        }
        let Some(clean_rel) = normalize_archive_path(&entry.path) else {
            continue;
        };
        let rel_path = Path::new(&clean_rel);
        if let Some(file_name) = rel_path.file_name().and_then(|s| s.to_str()) {
            let parent = rel_path
                .parent()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            if file_name == ".wh..wh..opq" {
                summary.opaque_dirs.insert(parent);
                continue;
            }
            if let Some(deleted_name) = file_name.strip_prefix(".wh.")
                && !deleted_name.is_empty()
            {
                summary.whiteouts.insert((parent, deleted_name.to_string()));
                continue;
            }
        }

        if entry.size == 0 {
            continue;
        }

        let is_os_rel = is_os_release_path(&clean_rel);
        let is_apk_db = clean_rel == "lib/apk/db/installed";
        let is_dpkg_db = is_dpkg_status_path(&clean_rel);
        let is_lock = is_lockfile_path(rel_path);
        let is_py_meta = is_python_dist_info_metadata(&clean_rel);
        let is_node_pkg = is_node_modules_package_json(&clean_rel);
        let scan_secrets = should_scan_layer_entry_for_secrets(&clean_rel, entry.size);

        let max_bytes = if is_apk_db || is_dpkg_db {
            MAX_METADATA_FILE_BYTES
        } else if is_lock || is_os_rel || is_py_meta || is_node_pkg {
            MAX_LOCKFILE_BYTES
        } else if scan_secrets {
            MAX_SECRET_FILE_BYTES
        } else {
            continue;
        };

        let Some(raw_bytes) = inner_tar.read_current_to_vec(max_bytes)? else {
            continue;
        };
        let Some(text) = decode_text_bytes(&raw_bytes) else {
            continue;
        };

        if is_os_rel && let Some(distro) = parse_os_release(&text) {
            summary.os_release_distro = Some(distro);
        }
        if is_apk_db {
            let deps = parse_apk_installed(&text);
            if !deps.is_empty() {
                summary.pkg_batches.push((clean_rel.clone(), deps));
            }
        } else if is_dpkg_db {
            let deps = parse_dpkg_status(&text);
            if !deps.is_empty() {
                summary.pkg_batches.push((clean_rel.clone(), deps));
            }
        } else if is_lock {
            let sf = ScannedFile {
                abs_path: rel_path.to_path_buf(),
                rel_path: rel_path.to_path_buf(),
                content: text.clone(),
                line_index: LineIndex::lazy(),
            };
            let deps = parse_lockfile(&sf);
            if !deps.is_empty() {
                summary.pkg_batches.push((clean_rel.clone(), deps));
            }
        } else if is_py_meta && let Some(dep) = parse_python_dist_info_metadata(&text) {
            summary.pkg_batches.push((clean_rel.clone(), vec![dep]));
        } else if is_node_pkg && let Some(dep) = parse_node_modules_package_json(&text) {
            summary.pkg_batches.push((clean_rel.clone(), vec![dep]));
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
            summary.secret_findings.extend(found);
        }
    }

    Ok(summary)
}

fn assemble_image_report(
    archive_path: &Path,
    custom_advisory_db: Option<&Path>,
    json_blobs: &HashMap<String, String>,
    blob_aliases: &HashMap<String, String>,
    mut layers: HashMap<String, LayerSummary>,
) -> Result<ImageScanReport, String> {
    let resolved = resolve_image_manifest(archive_path, json_blobs, blob_aliases)?;
    let mut ordered_layers = Vec::with_capacity(resolved.layer_paths.len());

    for raw_layer_path in &resolved.layer_paths {
        if let Some(target_key) = resolve_alias_key(blob_aliases, &layers, raw_layer_path)
            && let Some(layer) = layers.remove(&target_key)
        {
            ordered_layers.push(layer);
        }
    }

    if ordered_layers.is_empty() && !layers.is_empty() && resolved.layer_paths.is_empty() {
        return Err(
            "image archive contains layers but no readable OCI or Docker manifest".to_string(),
        );
    }

    let mut os_distro = None;
    let mut secret_findings = Vec::new();
    for layer in &mut ordered_layers {
        if let Some(d) = &layer.os_release_distro {
            os_distro = Some(d.clone());
        }
        secret_findings.append(&mut layer.secret_findings);
    }

    let final_manifests = fold_layer_package_batches(&ordered_layers);
    let purl_distro = os_distro
        .as_deref()
        .map_or_else(|| "linux".to_string(), os_distro_to_purl_namespace);

    let advisories = load_advisories(custom_advisory_db)?;
    let (sbom_report, sca_findings) = evaluate_image_packages(
        &final_manifests,
        os_distro.as_deref(),
        &purl_distro,
        &advisories,
    );

    Ok(ImageScanReport {
        image_name: resolved.image_name,
        os_distro,
        layers_scanned: ordered_layers.len(),
        config_path: resolved.config_path,
        config_json: resolved.config_json,
        sbom_report,
        sca_findings,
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

    if let Some(manifest_raw) = json_blobs.get("manifest.json")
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

    if let Some(index_raw) = json_blobs.get("index.json")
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

fn fold_layer_package_batches(layers: &[LayerSummary]) -> Vec<(String, Vec<ParsedDependency>)> {
    let mut active: Vec<(usize, String, Vec<ParsedDependency>)> = Vec::new();
    for (idx, layer) in layers.iter().enumerate() {
        for (manifest_path, deps) in &layer.pkg_batches {
            active.push((idx, manifest_path.clone(), deps.clone()));
        }
    }

    active
        .into_iter()
        .filter(|(layer_idx, path_str, _)| !is_superseded_or_whiteout(*layer_idx, path_str, layers))
        .map(|(_, path_str, deps)| (path_str, deps))
        .collect()
}

fn is_superseded_or_whiteout(layer_idx: usize, path_str: &str, layers: &[LayerSummary]) -> bool {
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
        if later.pkg_batches.iter().any(|(p, _)| p == path_str) {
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

fn evaluate_image_packages(
    manifests: &[(String, Vec<ParsedDependency>)],
    os_distro: Option<&str>,
    purl_distro: &str,
    advisories: &[AdvisoryEntry],
) -> (SbomReport, Vec<Finding>) {
    let mut component_map: BTreeMap<String, SbomComponent> = BTreeMap::new();
    let mut findings = Vec::new();
    let mut vulnerabilities = Vec::new();
    let mut seen_vulns = BTreeSet::new();

    for (manifest_path, deps) in manifests {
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

            let entry = component_map
                .entry(purl.clone())
                .or_insert_with(|| SbomComponent {
                    name: comp_name,
                    group,
                    version: dep.version.clone(),
                    ecosystem: dep.ecosystem.to_string(),
                    purl: purl.clone(),
                    manifest_paths: Vec::new(),
                });
            if !entry.manifest_paths.contains(manifest_path) {
                entry.manifest_paths.push(manifest_path.clone());
            }

            let distro_hint = is_os_pkg.then_some(os_distro).flatten();
            for adv in advisories {
                if !matches_package_with_distro(adv, dep.ecosystem, distro_hint, &dep.name) {
                    continue;
                }
                let effective_eco = adv.ecosystem.as_deref().unwrap_or(dep.ecosystem);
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
                    true,
                );
                finding.fingerprint = compute_fingerprint(
                    &finding.rule_id,
                    manifest_path,
                    &format!("{}:{}:{}", dep.name, dep.version, adv.cve),
                );
                finding.purl = Some(purl.clone());
                vulnerabilities.push(uirapia_core::SbomVulnerability {
                    id: adv.cve.clone(),
                    purl: purl.clone(),
                    package_name: dep.name.clone(),
                    installed_version: dep.version.clone(),
                    fixed_version: adv
                        .effective_fixed_version(effective_eco, &dep.version)
                        .to_string(),
                    ecosystem: dep.ecosystem.to_string(),
                    manifest_path: manifest_path.clone(),
                    severity: adv.severity,
                    cwe: adv.cwe,
                    summary: adv.summary.clone(),
                    reachable: true,
                    epss: adv.epss,
                    epss_percentile: adv.epss_percentile,
                    kev: adv.kev,
                    fingerprint: finding.fingerprint.clone(),
                });
                findings.push(finding);
            }
        }
    }

    (
        SbomReport {
            components: component_map.into_values().collect(),
            vulnerabilities,
        },
        findings,
    )
}

pub(crate) fn short_layer_id(raw: &str) -> String {
    let last = raw.rsplit('/').next().unwrap_or(raw);
    let clean = last.strip_suffix(".tar").unwrap_or(last);
    clean.chars().take(12).collect()
}

pub(crate) fn normalize_archive_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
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

fn is_node_modules_package_json(clean_rel: &str) -> bool {
    if !clean_rel.ends_with("/package.json") {
        return false;
    }
    let Some(nm_pos) = clean_rel.rfind("node_modules/") else {
        return false;
    };
    let tail = clean_rel
        .get(nm_pos + "node_modules/".len()..clean_rel.len() - "/package.json".len())
        .unwrap_or("");
    if tail.is_empty() || tail.starts_with('.') {
        return false;
    }
    let slash_count = tail.bytes().filter(|&b| b == b'/').count();
    (slash_count == 0 && !tail.starts_with('@')) || (slash_count == 1 && tail.starts_with('@'))
}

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
    let ext = Path::new(clean_rel)
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    !ext.as_deref().is_some_and(|e| {
        matches!(
            e,
            "so" | "a"
                | "o"
                | "pyc"
                | "pyo"
                | "class"
                | "jar"
                | "wasm"
                | "exe"
                | "dll"
                | "dylib"
                | "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "webp"
                | "ico"
                | "woff"
                | "woff2"
                | "ttf"
                | "eot"
                | "otf"
                | "mp3"
                | "mp4"
                | "pdf"
                | "zip"
                | "gz"
                | "xz"
                | "bz2"
                | "zst"
                | "tar"
                | "deb"
                | "rpm"
                | "apk"
                | "db"
                | "sqlite"
                | "mo"
        )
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
    let mut pkg_ver = String::new();
    let mut start_line = 1usize;

    let flush =
        |name: &mut String, ver: &mut String, line_no: usize, dst: &mut Vec<ParsedDependency>| {
            if !name.is_empty() && !ver.is_empty() {
                dst.push(ParsedDependency {
                    name: std::mem::take(name),
                    osv_package: None,
                    version: std::mem::take(ver),
                    ecosystem: "apk",
                    pos: SourcePosition::from_1_based(line_no.max(1), 1),
                });
            } else {
                name.clear();
                ver.clear();
            }
        };

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            flush(&mut pkg_name, &mut pkg_ver, start_line, &mut out);
            start_line = idx + 2;
            continue;
        }
        if let Some(val) = trimmed.strip_prefix("P:") {
            pkg_name = val.trim().to_string();
            start_line = idx + 1;
        } else if let Some(val) = trimmed.strip_prefix("V:") {
            pkg_ver = val.trim().to_string();
        }
    }
    flush(&mut pkg_name, &mut pkg_ver, start_line, &mut out);
    out
}

fn parse_dpkg_status(content: &str) -> Vec<ParsedDependency> {
    let mut out = Vec::new();
    let mut pkg_name = String::new();
    let mut pkg_ver = String::new();
    let mut status = String::new();
    let mut start_line = 1usize;

    let flush = |name: &mut String,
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
                osv_package: None,
                version: std::mem::take(ver),
                ecosystem: "deb",
                pos: SourcePosition::from_1_based(line_no.max(1), 1),
            });
        }
        name.clear();
        ver.clear();
        st.clear();
    };

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            flush(
                &mut pkg_name,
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
        } else if let Some(val) = trimmed.strip_prefix("Version:") {
            pkg_ver = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("Status:") {
            status = val.trim().to_ascii_lowercase();
        }
    }
    flush(
        &mut pkg_name,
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
    })
}

fn parse_node_modules_package_json(content: &str) -> Option<ParsedDependency> {
    let val: Value = serde_json::from_str(content).ok()?;
    let name = val.get("name").and_then(Value::as_str)?.trim();
    let version = val.get("version").and_then(Value::as_str)?.trim();
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some(ParsedDependency {
        name: name.to_string(),
        osv_package: None,
        version: version.to_string(),
        ecosystem: "npm",
        pos: SourcePosition::from_1_based(1, 1),
    })
}
