// SPDX-License-Identifier: Apache-2.0

//! Bounded multi-source `VEX` discovery, format auto-detection (`OASIS CSAF 2.0`, `OpenVEX v0.2.0`,
//! `CycloneDX 1.6 VEX`), and authority-tiered [`VexPolicy`] ingestion (`ADR 0016`).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use uirapia_core::{
    Baseline, BaselineEntry, MAX_BASELINE_BYTES, OpenVexRule, VexAuthority, VexPolicy, VexStatus,
    parse_purl, read_bounded_regular_file, sanitize_snippet,
};

use crate::csaf::{
    MAX_VEX_JSON_DEPTH, VexTargetScope, check_json_nesting_depth, parse_csaf_vex_value_scoped,
};

/// Maximum directory nesting depth walked for `--vex <DIR>`.
pub const MAX_VEX_DIR_DEPTH: usize = 8;

/// Maximum total `.json` files collected across all `--vex` arguments.
pub const MAX_VEX_FILES: usize = 256;

/// Maximum directory entries inspected across all `--vex <DIR>` arguments.
pub const MAX_VEX_DIR_ENTRIES: usize = 4_096;

/// Detected wire format of an external `VEX` document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DetectedVexFormat {
    CsafVex,
    OpenVex,
    CycloneDxVex,
}

impl DetectedVexFormat {
    /// Returns the canonical lowercase format label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CsafVex => "csaf_vex",
            Self::OpenVex => "openvex",
            Self::CycloneDxVex => "cyclonedx_vex",
        }
    }
}

fn collect_cdx_bom_refs(root: &Value) -> Result<HashMap<String, String>, String> {
    let mut ref_to_purl = HashMap::new();
    let mut stack: Vec<(&Value, usize)> = Vec::new();
    if let Some(meta_comp) = root.pointer("/metadata/component") {
        stack.push((meta_comp, 1));
    }
    if let Some(comps) = root.get("components").and_then(Value::as_array) {
        for c in comps {
            stack.push((c, 1));
        }
    }
    while let Some((comp, depth)) = stack.pop() {
        if depth > 32 {
            return Err("CycloneDX component nesting exceeds maximum depth of 32".to_string());
        }
        if let (Some(bom_ref), Some(purl)) = (
            comp.get("bom-ref").and_then(Value::as_str).map(str::trim),
            comp.get("purl").and_then(Value::as_str).map(str::trim),
        ) && !bom_ref.is_empty()
            && parse_purl(purl).is_some()
        {
            ref_to_purl.insert(bom_ref.to_string(), purl.to_string());
        }
        if let Some(children) = comp.get("components").and_then(Value::as_array) {
            for child in children {
                stack.push((child, depth + 1));
            }
        }
    }
    Ok(ref_to_purl)
}

fn extract_cdx_fingerprint(vuln: &Value) -> Option<String> {
    vuln.get("properties")
        .and_then(Value::as_array)?
        .iter()
        .find(|p| p.get("name").and_then(Value::as_str) == Some("uirapia:fingerprint"))
        .and_then(|p| p.get("value").and_then(Value::as_str))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn parse_cyclonedx_vex_value_scoped(
    root: &Value,
    scope: Option<&VexTargetScope>,
) -> Result<Baseline, String> {
    if root.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") {
        return Err("invalid CycloneDX VEX: missing `bomFormat: \"CycloneDX\"`".to_string());
    }
    let ref_to_purl = collect_cdx_bom_refs(root)?;
    let mut entries = Vec::new();
    let mut rules = Vec::new();
    if let Some(vulns) = root.get("vulnerabilities").and_then(Value::as_array) {
        for (idx, vuln) in vulns.iter().enumerate() {
            let Some(vuln_id) = vuln
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(raw_state) = vuln
                .pointer("/analysis/state")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(parsed_status) = VexStatus::parse(raw_state) else {
                continue;
            };
            let fp = extract_cdx_fingerprint(vuln);
            if scope.is_some_and(|s| {
                s.is_active()
                    && !s.matches_vuln_id(vuln_id)
                    && !fp.as_deref().is_some_and(|f| s.matches_fingerprint(f))
            }) {
                continue;
            }
            let justification = [
                vuln.pointer("/analysis/justification")
                    .and_then(Value::as_str),
                vuln.pointer("/analysis/detail").and_then(Value::as_str),
            ]
            .into_iter()
            .flatten()
            .map(sanitize_snippet)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" | ");
            let status_str = parsed_status.as_openvex_str().to_string();
            if let Some(fingerprint) = fp {
                let mut entry = BaselineEntry::new(
                    fingerprint,
                    vuln_id.to_string(),
                    status_str.clone(),
                    justification.clone(),
                );
                entry.statement_ordinal = Some(idx);
                entries.push(entry);
                continue;
            }
            let Some(affects) = vuln.get("affects").and_then(Value::as_array) else {
                continue;
            };
            for affect in affects {
                let Some(bom_ref) = affect.get("ref").and_then(Value::as_str).map(str::trim) else {
                    continue;
                };
                let purl_candidate = ref_to_purl.get(bom_ref).map_or(bom_ref, String::as_str);
                let Some(parsed_purl) = parse_purl(purl_candidate) else {
                    continue;
                };
                let mut rule = OpenVexRule::new(
                    vuln_id.to_string(),
                    Some(parsed_purl.purl_type),
                    parsed_purl.namespace,
                    Some(parsed_purl.name),
                    parsed_purl.version,
                    status_str.clone(),
                    justification.clone(),
                );
                rule.qualifiers = parsed_purl.qualifiers;
                rule.statement_ordinal = Some(idx);
                rules.push(rule);
            }
        }
    }
    Ok(Baseline::new(entries, rules))
}

/// Parses a `CycloneDX 1.6` document containing `vulnerabilities[]` into a scoped [`Baseline`].
pub fn parse_cyclonedx_vex_json_scoped(
    raw: &str,
    scope: Option<&VexTargetScope>,
) -> Result<Baseline, String> {
    check_json_nesting_depth(raw, MAX_VEX_JSON_DEPTH)?;
    let root: Value =
        serde_json::from_str(raw).map_err(|err| format!("invalid CycloneDX VEX JSON: {err}"))?;
    parse_cyclonedx_vex_value_scoped(&root, scope)
}

/// Auto-detects `OASIS CSAF 2.0` (`csaf_vex`), `CycloneDX 1.6 VEX`, or `OpenVEX v0.2.0`,
/// returning `(format, authority, baseline)`.
pub fn parse_vex_document_auto(
    raw: &str,
    scope: Option<&VexTargetScope>,
) -> Result<(DetectedVexFormat, VexAuthority, Baseline), String> {
    check_json_nesting_depth(raw, MAX_VEX_JSON_DEPTH)?;
    let root: Value =
        serde_json::from_str(raw).map_err(|err| format!("invalid VEX JSON: {err}"))?;
    if root.get("document").is_some()
        && (root.pointer("/document/csaf_version").is_some()
            || root.pointer("/document/category").is_some())
    {
        let csaf = parse_csaf_vex_value_scoped(&root, scope)?;
        return Ok((
            DetectedVexFormat::CsafVex,
            VexAuthority::VendorCsaf,
            csaf.into_baseline(),
        ));
    }
    if root.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
        let bl = parse_cyclonedx_vex_value_scoped(&root, scope)?;
        return Ok((
            DetectedVexFormat::CycloneDxVex,
            VexAuthority::ExternalOpenVex,
            bl,
        ));
    }
    if root.get("statements").and_then(Value::as_array).is_some() {
        let bl = Baseline::from_json_value(root).map_err(|e| e.to_string())?;
        return Ok((
            DetectedVexFormat::OpenVex,
            VexAuthority::ExternalOpenVex,
            bl,
        ));
    }
    Err("unrecognized VEX document format (expected OASIS CSAF 2.0 `csaf_vex`, OpenVEX v0.2.0, or CycloneDX 1.6 VEX)".to_string())
}

fn is_json_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
}

fn walk_vex_dir(
    root: &Path,
    files: &mut Vec<PathBuf>,
    entries_seen: &mut usize,
) -> Result<usize, String> {
    let mut found_in_dir = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_VEX_DIR_DEPTH {
            return Err(format!(
                "VEX directory traversal exceeds maximum depth of {MAX_VEX_DIR_DEPTH}: {}",
                dir.display()
            ));
        }
        let read_dir = fs::read_dir(&dir)
            .map_err(|err| format!("failed reading VEX directory `{}`: {err}", dir.display()))?;
        let mut children = Vec::new();
        for item in read_dir {
            *entries_seen = entries_seen.saturating_add(1);
            if *entries_seen > MAX_VEX_DIR_ENTRIES {
                return Err(format!(
                    "VEX directory scan exceeds maximum of {MAX_VEX_DIR_ENTRIES} entries"
                ));
            }
            let entry = item.map_err(|err| {
                format!("failed iterating VEX directory `{}`: {err}", dir.display())
            })?;
            children.push(entry.path());
        }
        children.sort();
        for child in children.into_iter().rev() {
            let meta = fs::symlink_metadata(&child).map_err(|err| {
                format!("failed inspecting VEX entry `{}`: {err}", child.display())
            })?;
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlinked VEX path `{}`", child.display()));
            }
            if meta.is_dir() {
                stack.push((child, depth + 1));
            } else if meta.is_file() && is_json_extension(&child) {
                if files.len() >= MAX_VEX_FILES {
                    return Err(format!(
                        "VEX input exceeds maximum of {MAX_VEX_FILES} JSON file(s)"
                    ));
                }
                files.push(child);
                found_in_dir += 1;
            }
        }
    }
    Ok(found_in_dir)
}

/// Discovers non-symlinked `VEX` JSON files from repeatable `--vex <FILE_OR_DIR>` paths.
pub fn discover_vex_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let mut entries_seen = 0usize;
    for path in paths {
        let meta = fs::symlink_metadata(path).map_err(|err| {
            format!(
                "VEX path does not exist or cannot be inspected `{}`: {err}",
                path.display()
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlinked VEX path `{}`", path.display()));
        }
        if meta.is_dir() {
            let before = files.len();
            let count = walk_vex_dir(path, &mut files, &mut entries_seen)?;
            if count == 0 {
                return Err(format!(
                    "VEX directory `{}` contains no `.json` files",
                    path.display()
                ));
            }
            if let Some(slice) = files.get_mut(before..) {
                slice.sort();
            }
        } else if meta.is_file() {
            if files.len() >= MAX_VEX_FILES {
                return Err(format!(
                    "VEX input exceeds maximum of {MAX_VEX_FILES} JSON file(s)"
                ));
            }
            files.push(path.clone());
        } else {
            return Err(format!(
                "VEX path must be a regular file or directory: `{}`",
                path.display()
            ));
        }
    }
    Ok(files)
}

/// Reads, validates, and loads discovered `VEX` files into `policy`.
///
/// Every file is strictly validated even when `ignore_vendor_vex == true`; external vendor layers
/// (`VendorCsaf`, `ExternalOpenVex`) are simply omitted from `policy` when ignored.
pub fn load_vex_files_into_policy(
    files: &[PathBuf],
    scope: Option<&VexTargetScope>,
    ignore_vendor_vex: bool,
    policy: &mut VexPolicy,
) -> Result<Vec<(PathBuf, DetectedVexFormat, VexAuthority)>, String> {
    let mut loaded = Vec::with_capacity(files.len());
    for file in files {
        let bytes = read_bounded_regular_file(file, MAX_BASELINE_BYTES, true)
            .map_err(|err| format!("failed reading VEX file `{}`: {err}", file.display()))?;
        let raw = String::from_utf8(bytes)
            .map_err(|err| format!("VEX file `{}` is not valid UTF-8: {err}", file.display()))?;
        let (fmt, authority, baseline) = parse_vex_document_auto(&raw, scope)
            .map_err(|err| format!("invalid VEX file `{}`: {err}", file.display()))?;
        if !(ignore_vendor_vex && authority.is_external_vendor()) {
            policy.add_layer(authority, baseline);
        }
        loaded.push((file.clone(), fmt, authority));
    }
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn sample_csaf_str() -> &'static str {
        r#"{
            "document": { "csaf_version": "2.0", "category": "csaf_vex", "title": "Vendor VEX" },
            "product_tree": {
                "full_product_names": [{
                    "product_id": "p1",
                    "name": "openssl",
                    "product_identification_helper": { "purl": "pkg:deb/debian/openssl@3.0.13" }
                }]
            },
            "vulnerabilities": [{
                "cve": "CVE-2025-1111",
                "product_status": { "known_not_affected": ["p1"] }
            }]
        }"#
    }

    fn sample_openvex_str() -> &'static str {
        r#"{
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [{
                "vulnerability": { "name": "CVE-2025-1111" },
                "products": [{ "@id": "pkg:deb/debian/openssl@3.0.13" }],
                "status": "affected",
                "action_statement": "External OpenVEX marks affected"
            }]
        }"#
    }

    fn sample_cdx_str() -> String {
        serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{
                "type": "library",
                "bom-ref": "ref-curl",
                "name": "curl",
                "version": "7.88.1",
                "purl": "pkg:deb/debian/curl@7.88.1"
            }],
            "vulnerabilities": [{
                "id": "CVE-2025-2222",
                "analysis": { "state": "not_affected", "justification": "code_not_reachable" },
                "affects": [{ "ref": "ref-curl" }]
            }]
        })
        .to_string()
    }

    #[test]
    fn auto_detects_all_three_formats_and_enforces_precedence() {
        let csaf = parse_vex_document_auto(sample_csaf_str(), None);
        assert!(matches!(
            csaf,
            Ok((DetectedVexFormat::CsafVex, VexAuthority::VendorCsaf, _))
        ));
        assert_eq!(DetectedVexFormat::CsafVex.as_str(), "csaf_vex");
        assert_eq!(DetectedVexFormat::OpenVex.as_str(), "openvex");
        assert_eq!(DetectedVexFormat::CycloneDxVex.as_str(), "cyclonedx_vex");

        let ov = parse_vex_document_auto(sample_openvex_str(), None);
        assert!(matches!(
            ov,
            Ok((DetectedVexFormat::OpenVex, VexAuthority::ExternalOpenVex, _))
        ));
        let cdx = parse_vex_document_auto(&sample_cdx_str(), None);
        assert!(matches!(
            cdx,
            Ok((
                DetectedVexFormat::CycloneDxVex,
                VexAuthority::ExternalOpenVex,
                _
            ))
        ));
        assert!(parse_vex_document_auto(r#"{"foo":"bar"}"#, None).is_err());
        assert!(parse_cyclonedx_vex_json_scoped(r#"{"bomFormat":"SPDX"}"#, None).is_err());
    }

    #[test]
    fn discover_and_load_mixed_dir_honors_ignore_vendor_vex_and_validates_fail_closed() {
        let Ok(tmp) = TempDir::new() else {
            return;
        };
        let dir = tmp.path().join("vex");
        assert!(fs::create_dir_all(&dir).is_ok());
        assert!(fs::write(dir.join("01-vendor.json"), sample_csaf_str()).is_ok());
        assert!(fs::write(dir.join("02-external.json"), sample_openvex_str()).is_ok());
        assert!(fs::write(dir.join("03-cdx.json"), sample_cdx_str()).is_ok());
        assert!(fs::write(dir.join("README.txt"), "ignored").is_ok());

        let files = discover_vex_files(std::slice::from_ref(&dir));
        assert!(files.as_ref().is_ok_and(|f| f.len() == 3));
        let Ok(files) = files else { return };

        let mut policy = VexPolicy::empty();
        let loaded = load_vex_files_into_policy(&files, None, false, &mut policy);
        assert!(loaded.is_ok_and(|items| items.len() == 3));
        assert_eq!(policy.layer_count(), 3);

        let mut ignored_policy = VexPolicy::empty();
        let ignored_loaded = load_vex_files_into_policy(&files, None, true, &mut ignored_policy);
        assert!(ignored_loaded.is_ok_and(|items| items.len() == 3));
        assert_eq!(ignored_policy.layer_count(), 0);

        // Corrupt vendor file still fails closed even when `ignore_vendor_vex == true`.
        let bad_file = tmp.path().join("bad.json");
        assert!(
            fs::write(
                &bad_file,
                r#"{"document":{"csaf_version":"2.0","category":"other"}}"#
            )
            .is_ok()
        );
        let mut p = VexPolicy::empty();
        assert!(load_vex_files_into_policy(&[bad_file], None, true, &mut p).is_err());

        // Empty directory fails loudly.
        let empty = tmp.path().join("empty");
        assert!(fs::create_dir_all(&empty).is_ok());
        assert!(discover_vex_files(&[empty]).is_err());

        // Excessive directory depth fails closed.
        let mut deep = tmp.path().join("d0");
        for i in 1..=(MAX_VEX_DIR_DEPTH + 1) {
            deep = deep.join(format!("d{i}"));
        }
        assert!(fs::create_dir_all(&deep).is_ok());
        assert!(fs::write(deep.join("x.json"), sample_csaf_str()).is_ok());
        assert!(discover_vex_files(&[tmp.path().join("d0")]).is_err());

        #[cfg(unix)]
        {
            let link = tmp.path().join("link.json");
            assert!(std::os::unix::fs::symlink(dir.join("01-vendor.json"), &link).is_ok());
            assert!(discover_vex_files(&[link]).is_err());
            let sublink = dir.join("sublink.json");
            assert!(std::os::unix::fs::symlink(dir.join("01-vendor.json"), &sublink).is_ok());
            assert!(discover_vex_files(&[dir]).is_err());
        }
    }

    #[test]
    fn cdx_vex_nested_refs_fingerprint_scope_and_dir_caps() {
        let mut nested = serde_json::json!({
            "bom-ref": "leaf-ref",
            "purl": "pkg:npm/lodash@4.17.20"
        });
        for _ in 1..32 {
            nested = serde_json::json!({ "components": [nested] });
        }
        let ok_cdx =
            serde_json::json!({ "bomFormat": "CycloneDX", "components": [nested.clone()] });
        let refs_ok = collect_cdx_bom_refs(&ok_cdx);
        assert!(
            refs_ok.as_ref().is_ok_and(
                |m| m.get("leaf-ref").map(String::as_str) == Some("pkg:npm/lodash@4.17.20")
            )
        );
        let too_deep_cdx = serde_json::json!({
            "bomFormat": "CycloneDX",
            "components": [{ "components": [nested] }]
        });
        assert!(collect_cdx_bom_refs(&too_deep_cdx).is_err());

        let valid_fp = "Ab".repeat(32);
        let fp_vuln = serde_json::json!({
            "properties": [
                { "name": "other", "value": "c".repeat(64) },
                { "name": "uirapia:fingerprint", "value": valid_fp }
            ]
        });
        assert_eq!(extract_cdx_fingerprint(&fp_vuln), Some("ab".repeat(32)));
        assert_eq!(
            extract_cdx_fingerprint(&serde_json::json!({
                "properties": [{ "name": "uirapia:fingerprint", "value": "a".repeat(63) }]
            })),
            None
        );
        assert_eq!(
            extract_cdx_fingerprint(&serde_json::json!({
                "properties": [{ "name": "uirapia:fingerprint", "value": "z".repeat(64) }]
            })),
            None
        );

        let scoped_cdx = serde_json::json!({
            "bomFormat": "CycloneDX",
            "components": [{ "bom-ref": "ok", "purl": "pkg:npm/lodash@4.17.20" }],
            "vulnerabilities": [
                { "id": "", "analysis": { "state": "not_affected" }, "affects": [{ "ref": "ok" }] },
                { "id": "CVE-1", "analysis": { "state": "" }, "affects": [{ "ref": "ok" }] },
                {
                    "id": "CUSTOM-NO-CVE",
                    "analysis": { "state": "not_affected", "justification": "code_not_reachable", "detail": "" },
                    "properties": [{ "name": "uirapia:fingerprint", "value": "f".repeat(64) }]
                },
                { "id": "CVE-SKIP", "analysis": { "state": "not_affected" }, "affects": [{ "ref": "ok" }] },
                { "id": "CVE-BAD-PURL", "analysis": { "state": "not_affected" }, "affects": [{ "ref": "not-a-purl" }] }
            ]
        });
        let mut scope = VexTargetScope::default();
        scope.vuln_ids.insert("cve-bad-purl".to_string());
        scope.fingerprints.insert("f".repeat(64));
        let bl = parse_cyclonedx_vex_json_scoped(&scoped_cdx.to_string(), Some(&scope));
        assert!(bl.is_ok());
        if let Ok(parsed) = bl {
            assert_eq!(parsed.entries.len(), 1);
            assert_eq!(
                parsed.entries.first().map(|e| e.justification.as_str()),
                Some("code_not_reachable")
            );
            assert_eq!(parsed.vex_rules, [] as [uirapia_core::OpenVexRule; 0]);
        }

        assert!(
            parse_vex_document_auto(r#"{"document":{"other":1}}"#, None)
                .is_err_and(|e| e.contains("unrecognized"))
        );
        assert!(
            parse_vex_document_auto(r#"{"document":{"category":"csaf_vex"}}"#, None)
                .is_err_and(|e| e.contains("CSAF version"))
        );
        assert!(
            parse_vex_document_auto(r#"{"document":{"csaf_version":"2.0"}}"#, None)
                .is_err_and(|e| e.contains("CSAF category"))
        );
    }

    #[test]
    fn vex_dir_depth_entry_and_file_caps_enforce_exact_boundaries() {
        let Ok(tmp) = TempDir::new() else {
            return;
        };
        let mut exact_dir = tmp.path().join("d0");
        for i in 1..=MAX_VEX_DIR_DEPTH {
            exact_dir = exact_dir.join(format!("d{i}"));
        }
        assert!(fs::create_dir_all(&exact_dir).is_ok());
        assert!(fs::write(exact_dir.join("ok.json"), sample_csaf_str()).is_ok());
        assert!(discover_vex_files(&[tmp.path().join("d0")]).is_ok());

        let mut seen_exact = MAX_VEX_DIR_ENTRIES - 1;
        let mut out_files = Vec::new();
        assert!(walk_vex_dir(&exact_dir, &mut out_files, &mut seen_exact).is_ok());
        let mut seen_over = MAX_VEX_DIR_ENTRIES;
        assert!(walk_vex_dir(&exact_dir, &mut out_files, &mut seen_over).is_err());

        let cap_dir = tmp.path().join("cap");
        assert!(fs::create_dir_all(&cap_dir).is_ok());
        let exact_paths: Vec<PathBuf> = (0..MAX_VEX_FILES)
            .map(|i| {
                let p = cap_dir.join(format!("f{i}.json"));
                assert!(fs::write(&p, "{}").is_ok());
                p
            })
            .collect();
        assert!(discover_vex_files(&exact_paths).is_ok());
        let extra = cap_dir.join("extra.json");
        assert!(fs::write(&extra, "{}").is_ok());
        let mut over_paths = exact_paths;
        over_paths.push(extra);
        assert!(discover_vex_files(&over_paths).is_err());
    }

    #[test]
    fn multi_file_csaf_later_file_ordinal_zero_overrides_earlier_high_ordinal() {
        let Ok(tmp) = TempDir::new() else {
            return;
        };
        let stale = tmp.path().join("01-stale.csaf.json");
        let corrective = tmp.path().join("02-corrective.csaf.json");
        let stale_json = r#"{
            "document": { "csaf_version": "2.0", "category": "csaf_vex", "title": "Stale" },
            "product_tree": {
                "full_product_names": [{
                    "product_id": "p1",
                    "name": "openssl",
                    "product_identification_helper": { "purl": "pkg:deb/debian/openssl@3.0.13" }
                }]
            },
            "vulnerabilities": [
                { "cve": "CVE-2025-0001", "product_status": { "known_not_affected": ["p1"] } },
                { "cve": "CVE-2025-0002", "product_status": { "known_not_affected": ["p1"] } },
                { "cve": "CVE-2025-0003", "product_status": { "known_not_affected": ["p1"] } },
                { "cve": "CVE-2025-1111", "product_status": { "known_not_affected": ["p1"] } }
            ]
        }"#;
        let corrective_json = r#"{
            "document": { "csaf_version": "2.0", "category": "csaf_vex", "title": "Corrective" },
            "product_tree": {
                "full_product_names": [{
                    "product_id": "p1",
                    "name": "openssl",
                    "product_identification_helper": { "purl": "pkg:deb/debian/openssl@3.0.13" }
                }]
            },
            "vulnerabilities": [{
                "cve": "CVE-2025-1111",
                "product_status": { "known_affected": ["p1"] }
            }]
        }"#;
        assert!(fs::write(&stale, stale_json).is_ok());
        assert!(fs::write(&corrective, corrective_json).is_ok());

        let mut policy = VexPolicy::empty();
        assert!(load_vex_files_into_policy(&[stale, corrective], None, false, &mut policy).is_ok());

        let fp = "b".repeat(64);
        let purl = "pkg:deb/debian/openssl@3.0.13";
        let mut finding = uirapia_core::Finding::new(
            "UIRAPIA-SCA-001".to_string(),
            uirapia_core::EngineKind::Sca,
            uirapia_core::Severity::High,
            uirapia_core::Confidence::High,
            "Vulnerable dependency `openssl@3.0.13` (CVE-2025-1111: x)".to_string(),
            PathBuf::from("image.tar"),
            uirapia_core::SourcePosition::one(),
            fp.clone(),
        );
        finding.purl = Some(purl.to_string());
        finding.vuln_id = Some("CVE-2025-1111".to_string());
        let vuln = uirapia_core::SbomVulnerability::new(
            "CVE-2025-1111".to_string(),
            purl.to_string(),
            "openssl".to_string(),
            "3.0.13".to_string(),
            "3.0.14".to_string(),
            "deb".to_string(),
            "var/lib/dpkg/status".to_string(),
            uirapia_core::Severity::High,
            "summary".to_string(),
            true,
            0.2,
            false,
            fp,
        );
        let resolver = policy.resolver();
        assert_eq!(
            resolver
                .resolve_finding(&finding)
                .map(|d| (d.status, d.authority)),
            Some((uirapia_core::VexStatus::Affected, VexAuthority::VendorCsaf))
        );
        assert_eq!(
            resolver
                .resolve_sbom_vulnerability(&vuln)
                .map(|d| (d.status, d.authority)),
            Some((uirapia_core::VexStatus::Affected, VexAuthority::VendorCsaf))
        );
    }
}
