// SPDX-License-Identifier: Apache-2.0

//! Deterministic workspace security hygiene checks (`ADR 0019` / `#509`):
//! - **E1 (`check_outbound_egress_isolation`)**: Verifies HTTP client crate dependencies and
//!   non-test outbound network primitives (`ureq::`, `TcpStream`, `TcpListener`, `UdpSocket`)
//!   are strictly confined to `crates/uirapia-sca` and its approved sync modules.
//! - **E2 (`check_lockfile_to_fuzz_parity`)**: Verifies every lockfile filename matched by
//!   `is_lockfile_path` in `crates/uirapia-sca/src/lockfiles.rs` plus `fuzz_oci_provenance_inputs`
//!   is wired into `fuzz/fuzz_targets/fuzz_lockfiles_and_tar.rs`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const HTTP_CLIENT_CRATES: &[&str] = &["ureq", "reqwest", "hyper", "surf", "isahc", "attohttpc"];

const APPROVED_SYNC_MODULES: &[&str] = &[
    "crates/uirapia-sca/src/osv_sync.rs",
    "crates/uirapia-sca/src/epss_kev_sync.rs",
    "crates/uirapia-sca/src/vulnrichment_sync.rs",
];

const EGRESS_PRIMITIVES: &[&str] = &["TcpStream", "TcpListener", "UdpSocket"];

/// Runs deterministic E1 and E2 workspace security hygiene checks.
pub(crate) fn check_all(root: &Path) -> Result<(), String> {
    check_outbound_egress_isolation(root)?;
    check_lockfile_to_fuzz_parity(root)?;
    Ok(())
}

/// E1: Verifies HTTP client crates and non-test outbound network primitives are isolated to
/// `crates/uirapia-sca` and its approved sync modules.
pub(crate) fn check_outbound_egress_isolation(root: &Path) -> Result<(), String> {
    let mut violations = Vec::new();
    check_cargo_manifests(root, &mut violations)?;
    check_non_test_sources(root, &mut violations)?;

    if !violations.is_empty() {
        violations.sort();
        return Err(format!(
            "outbound egress isolation check failed ({} violation(s)):\n  - {}",
            violations.len(),
            violations.join("\n  - ")
        ));
    }
    Ok(())
}

/// E2: Verifies every lockfile filename registered in `is_lockfile_path` plus
/// `fuzz_oci_provenance_inputs` appears in `fuzz/fuzz_targets/fuzz_lockfiles_and_tar.rs`.
pub(crate) fn check_lockfile_to_fuzz_parity(root: &Path) -> Result<(), String> {
    let lockfiles_path = root.join("crates/uirapia-sca/src/lockfiles.rs");
    let lockfiles_src = fs::read_to_string(&lockfiles_path)
        .map_err(|err| format!("failed reading {}: {err}", lockfiles_path.display()))?;
    let expected_lockfiles = parse_is_lockfile_path_names(&lockfiles_src)?;

    let fuzz_path = root.join("fuzz/fuzz_targets/fuzz_lockfiles_and_tar.rs");
    let fuzz_src = fs::read_to_string(&fuzz_path)
        .map_err(|err| format!("failed reading {}: {err}", fuzz_path.display()))?;

    let (fuzz_strings_lower, fuzz_idents) = extract_fuzz_strings_and_idents(&fuzz_src);

    let mut missing = Vec::new();
    for lockfile in &expected_lockfiles {
        let lower = lockfile.to_ascii_lowercase();
        if !fuzz_strings_lower.contains(&lower) {
            missing.push(format!("missing lockfile `{lockfile}`"));
        }
    }
    if !fuzz_idents.contains("fuzz_oci_provenance_inputs") {
        missing.push("missing `fuzz_oci_provenance_inputs`".to_string());
    }

    if !missing.is_empty() {
        return Err(format!(
            "lockfile-to-fuzz parity check failed in {}:\n  - {}",
            fuzz_path.display(),
            missing.join("\n  - ")
        ));
    }
    Ok(())
}

fn check_cargo_manifests(root: &Path, violations: &mut Vec<String>) -> Result<(), String> {
    let root_manifest = root.join("Cargo.toml");
    let root_text = fs::read_to_string(&root_manifest)
        .map_err(|err| format!("failed reading {}: {err}", root_manifest.display()))?;
    for (section, dep_name) in extract_cargo_dependency_crates(&root_text) {
        if HTTP_CLIENT_CRATES.contains(&dep_name.as_str()) {
            let allowed = dep_name == "ureq"
                && (section == "workspace.dependencies"
                    || section.starts_with("workspace.dependencies."));
            if !allowed {
                violations.push(format!(
                    "Cargo.toml: forbidden HTTP client dependency `{dep_name}` in `[{section}]`"
                ));
            }
        }
    }

    let crates_dir = root.join("crates");
    let entries = fs::read_dir(&crates_dir)
        .map_err(|err| format!("failed reading {}: {err}", crates_dir.display()))?;
    let mut crate_manifests = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path();
        if path.is_dir() {
            let manifest = path.join("Cargo.toml");
            if manifest.is_file() {
                crate_manifests.push(manifest);
            }
        }
    }
    crate_manifests.sort();

    for manifest in crate_manifests {
        let rel = manifest
            .strip_prefix(root)
            .map_err(|err| err.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        let text = fs::read_to_string(&manifest)
            .map_err(|err| format!("failed reading {}: {err}", manifest.display()))?;
        let is_sca = rel == "crates/uirapia-sca/Cargo.toml";
        for (section, dep_name) in extract_cargo_dependency_crates(&text) {
            if HTTP_CLIENT_CRATES.contains(&dep_name.as_str()) {
                let allowed = is_sca && dep_name == "ureq";
                if !allowed {
                    violations.push(format!(
                        "{rel}: forbidden HTTP client dependency `{dep_name}` in `[{section}]`"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn push_char_at(line: &str, i: usize, out: &mut String) -> Option<usize> {
    let ch = line.get(i..)?.chars().next()?;
    out.push(ch);
    Some(i + ch.len_utf8())
}

fn strip_toml_comment_and_update_depth(
    line: &str,
    in_multiline: &mut Option<&'static str>,
    brace_depth: &mut usize,
    bracket_depth: &mut usize,
) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while let Some(&b) = bytes.get(i) {
        if let Some(delim) = *in_multiline {
            if bytes.get(i..i + 3) == Some(delim.as_bytes()) {
                *in_multiline = None;
                out.push_str(delim);
                i += 3;
            } else if let Some(next) = push_char_at(line, i, &mut out) {
                i = next;
            } else {
                break;
            }
            continue;
        }
        if in_double {
            let Some(next) = push_char_at(line, i, &mut out) else {
                break;
            };
            i = next;
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            let Some(next) = push_char_at(line, i, &mut out) else {
                break;
            };
            i = next;
            if b == b'\'' {
                in_single = false;
            }
            continue;
        }

        if bytes.get(i..i + 3) == Some(b"\"\"\"") {
            *in_multiline = Some("\"\"\"");
            out.push_str("\"\"\"");
            i += 3;
            continue;
        }
        if bytes.get(i..i + 3) == Some(b"'''") {
            *in_multiline = Some("'''");
            out.push_str("'''");
            i += 3;
            continue;
        }
        match b {
            b'#' => break,
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'{' => *brace_depth += 1,
            b'}' => *brace_depth = brace_depth.saturating_sub(1),
            b'[' => *bracket_depth += 1,
            b']' => *bracket_depth = bracket_depth.saturating_sub(1),
            _ => {}
        }
        if let Some(next) = push_char_at(line, i, &mut out) {
            i = next;
        } else {
            break;
        }
    }
    out
}

fn is_dependency_table_name(section: &str) -> bool {
    let last = section.rsplit('.').next().unwrap_or("");
    matches!(
        last,
        "dependencies" | "dev-dependencies" | "build-dependencies"
    )
}

fn inline_dependency_subtable_crate(section: &str) -> Option<String> {
    let mut parts: Vec<&str> = section.split('.').map(str::trim).collect();
    let crate_seg = parts.pop()?;
    let parent_seg = parts.last().copied()?;
    if matches!(
        parent_seg,
        "dependencies" | "dev-dependencies" | "build-dependencies"
    ) {
        let clean = crate_seg.trim_matches(['"', '\'']).trim();
        if !clean.is_empty() {
            return Some(clean.to_string());
        }
    }
    None
}

fn extract_cargo_dependency_crates(toml_text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut current_section = String::new();
    let mut in_multiline: Option<&'static str> = None;
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;

    for raw_line in toml_text.lines() {
        let prev_in_multiline = in_multiline.is_some();
        let prev_brace = brace_depth;
        let prev_bracket = bracket_depth;
        let code = strip_toml_comment_and_update_depth(
            raw_line,
            &mut in_multiline,
            &mut brace_depth,
            &mut bracket_depth,
        );
        if prev_in_multiline || prev_brace > 0 || prev_bracket > 0 {
            continue;
        }
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && !trimmed.starts_with("[[") && trimmed.ends_with(']') {
            let inner = trimmed
                .get(1..trimmed.len().saturating_sub(1))
                .unwrap_or("")
                .trim();
            current_section = inner.to_string();
            if let Some(crate_name) = inline_dependency_subtable_crate(&current_section) {
                out.push((current_section.clone(), crate_name));
            }
            continue;
        }
        if is_dependency_table_name(&current_section)
            && let Some((lhs, _)) = trimmed.split_once('=')
        {
            let first_key = lhs
                .split('.')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches(['"', '\'']);
            if !first_key.is_empty() {
                out.push((current_section.clone(), first_key.to_string()));
            }
        }
    }
    out
}

fn collect_crate_src_rs_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let crates_dir = root.join("crates");
    let entries = fs::read_dir(&crates_dir)
        .map_err(|err| format!("failed reading {}: {err}", crates_dir.display()))?;
    let mut src_roots = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path();
        if path.is_dir() {
            let src_dir = path.join("src");
            if src_dir.is_dir() {
                src_roots.push(src_dir);
            }
        }
    }
    src_roots.sort();

    let mut files = Vec::new();
    let mut stack = src_roots;
    while let Some(dir) = stack.pop() {
        let dir_entries =
            fs::read_dir(&dir).map_err(|err| format!("failed reading {}: {err}", dir.display()))?;
        for entry in dir_entries {
            let entry = entry.map_err(|err| err.to_string())?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|err| format!("failed stating {}: {err}", path.display()))?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if path.file_name().and_then(|n| n.to_str()) == Some("target") {
                    continue;
                }
                stack.push(path);
            } else if meta.is_file()
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
            {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}

fn check_non_test_sources(root: &Path, violations: &mut Vec<String>) -> Result<(), String> {
    let approved: BTreeSet<&str> = APPROVED_SYNC_MODULES.iter().copied().collect();
    for path in collect_crate_src_rs_files(root)? {
        let rel = path
            .strip_prefix(root)
            .map_err(|err| err.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        if approved.contains(rel.as_str()) {
            continue;
        }
        let content = fs::read_to_string(&path)
            .map_err(|err| format!("failed reading {}: {err}", path.display()))?;
        for (line_num, primitive) in find_non_test_egress_primitives(&content) {
            violations.push(format!(
                "{rel}:{line_num}: non-test outbound network primitive `{primitive}` is only allowed in approved sync modules"
            ));
        }
    }
    Ok(())
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_cfg_test_attribute(attr_inner: &str) -> bool {
    let compact: String = attr_inner
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact == "cfg(test)" {
        return true;
    }
    if let Some(rest) = compact
        .strip_prefix("cfg(all(")
        .and_then(|s| s.strip_suffix("))"))
    {
        return rest.split(',').any(|part| part == "test");
    }
    false
}

fn skip_rust_raw_string(bytes: &[u8], start: usize, line_num: &mut usize) -> Option<usize> {
    let slice = bytes.get(start..)?;
    let (prefix_len, after_r) = if slice.starts_with(b"r") {
        (1usize, slice.get(1..)?)
    } else if slice.starts_with(b"br") || slice.starts_with(b"cr") {
        (2usize, slice.get(2..)?)
    } else {
        return None;
    };
    if start > 0 && bytes.get(start - 1).copied().is_some_and(is_ident_continue) {
        return None;
    }
    let hashes = after_r.iter().take_while(|&&b| b == b'#').count();
    if after_r.get(hashes) != Some(&b'"') {
        return None;
    }
    let body_start = prefix_len + hashes + 1;
    let body = slice.get(body_start..).unwrap_or_default();
    for (pos, &b) in body.iter().enumerate() {
        if b == b'\n' {
            *line_num += 1;
        } else if b == b'"'
            && body
                .get(pos + 1..pos + 1 + hashes)
                .is_some_and(|tail| tail.iter().all(|&h| h == b'#'))
        {
            return Some(start + body_start + pos + 1 + hashes);
        }
    }
    Some(bytes.len())
}

fn skip_rust_comment_or_literal(content: &str, i: usize, line_num: &mut usize) -> Option<usize> {
    let bytes = content.as_bytes();
    let slice = bytes.get(i..)?;
    if slice.starts_with(b"//") {
        let len = slice
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or(slice.len());
        return Some(i + len);
    }
    if slice.starts_with(b"/*") {
        let mut cdepth = 1usize;
        let mut pos = i + 2;
        while pos < bytes.len() {
            let pair = bytes.get(pos..pos + 2);
            if pair == Some(b"/*") {
                cdepth += 1;
                pos += 2;
                continue;
            }
            if pair == Some(b"*/") {
                cdepth -= 1;
                pos += 2;
                if cdepth == 0 {
                    return Some(pos);
                }
                continue;
            }
            if bytes.get(pos) == Some(&b'\n') {
                *line_num += 1;
            }
            pos += 1;
        }
        return Some(bytes.len());
    }
    if let Some(next) = skip_rust_raw_string(bytes, i, line_num) {
        return Some(next);
    }
    if slice.starts_with(b"\"") {
        let mut escaped = false;
        for (offset, &b) in slice.get(1..).unwrap_or_default().iter().enumerate() {
            if b == b'\n' {
                *line_num += 1;
            }
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                return Some(i + offset + 2);
            }
        }
        return Some(bytes.len());
    }
    if slice.starts_with(b"'") {
        if slice.get(1) == Some(&b'\\') {
            let window_end = slice.len().min(11);
            if let Some(tail) = slice.get(3..window_end)
                && let Some(pos) = tail.iter().position(|&b| b == b'\'')
            {
                return Some(i + 3 + pos + 1);
            }
        } else if let Some(ch) = content.get(i + 1..).and_then(|s| s.chars().next())
            && bytes.get(i + 1 + ch.len_utf8()) == Some(&b'\'')
        {
            if ch == '\n' {
                *line_num += 1;
            }
            return Some(i + 1 + ch.len_utf8() + 1);
        }
    }
    None
}

fn parse_rust_attribute_end(
    content: &str,
    attr_open_bracket: usize,
    line_num: &mut usize,
) -> usize {
    let bytes = content.as_bytes();
    let mut pos = attr_open_bracket + 1;
    let mut bracket_depth = 1usize;
    while pos < bytes.len() {
        if let Some(next) = skip_rust_comment_or_literal(content, pos, line_num) {
            pos = next;
            continue;
        }
        match bytes.get(pos) {
            Some(b'\n') => *line_num += 1,
            Some(b'[') => bracket_depth += 1,
            Some(b']') => {
                bracket_depth -= 1;
                if bracket_depth == 0 {
                    return pos + 1;
                }
            }
            _ => {}
        }
        pos += 1;
    }
    bytes.len()
}

pub(crate) fn find_non_test_egress_primitives(content: &str) -> Vec<(usize, &'static str)> {
    let bytes = content.as_bytes();
    let mut findings = Vec::new();
    let mut i = 0usize;
    let mut line_num = 1usize;
    let mut depth = 0usize;
    let mut pending_cfg_test = false;
    let mut cfg_test_depths: Vec<usize> = Vec::new();

    while let Some(&b) = bytes.get(i) {
        if b == b'\n' {
            line_num += 1;
            i += 1;
            continue;
        }
        if let Some(next) = skip_rust_comment_or_literal(content, i, &mut line_num) {
            i = next;
            continue;
        }
        if b == b'#' {
            let (is_inner, open_bracket) = if bytes.get(i + 1) == Some(&b'[') {
                (false, Some(i + 1))
            } else if bytes.get(i + 1) == Some(&b'!') && bytes.get(i + 2) == Some(&b'[') {
                (true, Some(i + 2))
            } else {
                (false, None)
            };
            if let Some(bracket_idx) = open_bracket {
                let end = parse_rust_attribute_end(content, bracket_idx, &mut line_num);
                if end > bracket_idx + 1
                    && let Some(inner) = content.get(bracket_idx + 1..end - 1)
                    && is_cfg_test_attribute(inner)
                {
                    if is_inner {
                        if depth == 0 {
                            break;
                        }
                        if cfg_test_depths.last() != Some(&depth) {
                            cfg_test_depths.push(depth);
                        }
                    } else {
                        pending_cfg_test = true;
                    }
                }
                i = end;
                continue;
            }
        }
        if b == b'{' {
            depth += 1;
            if pending_cfg_test {
                cfg_test_depths.push(depth);
                pending_cfg_test = false;
            }
            i += 1;
            continue;
        }
        if b == b'}' {
            if cfg_test_depths.last() == Some(&depth) {
                cfg_test_depths.pop();
            }
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if b == b';' {
            pending_cfg_test = false;
            i += 1;
            continue;
        }

        if is_ident_start(b) {
            let start = i;
            let mut end = i + 1;
            while bytes.get(end).copied().is_some_and(is_ident_continue) {
                end += 1;
            }
            let in_cfg_test = pending_cfg_test || !cfg_test_depths.is_empty();
            if !in_cfg_test && let Some(ident) = content.get(start..end) {
                if let Some(prim) = EGRESS_PRIMITIVES.iter().copied().find(|&p| p == ident) {
                    findings.push((line_num, prim));
                } else if ident == "ureq" {
                    let mut after_ws = end;
                    while bytes.get(after_ws).is_some_and(u8::is_ascii_whitespace) {
                        after_ws += 1;
                    }
                    if bytes.get(after_ws..after_ws + 2) == Some(b"::") {
                        findings.push((line_num, "ureq::"));
                    }
                }
            }
            i = end;
            continue;
        }

        i += 1;
    }

    findings
}

fn parse_is_lockfile_path_names(lockfiles_src: &str) -> Result<Vec<String>, String> {
    let fn_pos = lockfiles_src
        .find("fn is_lockfile_path(")
        .ok_or_else(|| "failed to locate `fn is_lockfile_path(` in lockfiles.rs".to_string())?;
    let fn_slice = lockfiles_src
        .get(fn_pos..)
        .ok_or_else(|| "invalid slice at `is_lockfile_path`".to_string())?;
    let open_brace = fn_slice
        .find('{')
        .ok_or_else(|| "missing `{` in `is_lockfile_path`".to_string())?;
    let body = fn_slice
        .get(open_brace..)
        .ok_or_else(|| "invalid body slice in `is_lockfile_path`".to_string())?;

    let mut depth = 0usize;
    let mut end_byte = body.len();
    let mut line_num = 1usize;
    let mut i = 0usize;
    let bytes = body.as_bytes();
    while let Some(&b) = bytes.get(i) {
        if b == b'\n' {
            line_num += 1;
            i += 1;
            continue;
        }
        if let Some(next) = skip_rust_comment_or_literal(body, i, &mut line_num) {
            i = next;
            continue;
        }
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                end_byte = i + 1;
                break;
            }
        }
        i += 1;
    }
    let fn_body = body
        .get(..end_byte)
        .ok_or_else(|| "unterminated `is_lockfile_path` body".to_string())?;

    let list_start = fn_body
        .find('[')
        .ok_or_else(|| "missing lockfile array `[` inside `is_lockfile_path`".to_string())?;
    let after_open = fn_body
        .get(list_start + 1..)
        .ok_or_else(|| "invalid array slice inside `is_lockfile_path`".to_string())?;
    let list_end = after_open.find(']').ok_or_else(|| {
        "missing closing `]` for lockfile array in `is_lockfile_path`".to_string()
    })?;
    let array_body = after_open
        .get(..list_end)
        .ok_or_else(|| "invalid lockfile array slice".to_string())?;

    let mut names = Vec::new();
    let mut rest = array_body;
    while let Some((_, after_q)) = rest.split_once('"') {
        let Some((val, tail)) = after_q.split_once('"') else {
            break;
        };
        if !val.is_empty() {
            names.push(val.to_string());
        }
        rest = tail;
    }

    if names.is_empty() {
        return Err("no lockfile filenames parsed from `is_lockfile_path`".to_string());
    }
    Ok(names)
}

fn extract_fuzz_strings_and_idents(fuzz_src: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut strings_lower = BTreeSet::new();
    let mut idents = BTreeSet::new();
    let bytes = fuzz_src.as_bytes();
    let mut i = 0usize;
    let mut line_num = 1usize;

    while let Some(&b) = bytes.get(i) {
        if b == b'\n' {
            line_num += 1;
            i += 1;
            continue;
        }
        if (bytes.get(i..i + 2) == Some(b"//") || bytes.get(i..i + 2) == Some(b"/*"))
            && let Some(next) = skip_rust_comment_or_literal(fuzz_src, i, &mut line_num)
        {
            i = next;
            continue;
        }
        if b == b'"'
            && let Some(next) = skip_rust_comment_or_literal(fuzz_src, i, &mut line_num)
        {
            if let Some(inner) = fuzz_src.get(i + 1..next.saturating_sub(1)) {
                strings_lower.insert(inner.to_ascii_lowercase());
            }
            i = next;
            continue;
        }
        if is_ident_start(b) {
            let start = i;
            let mut end = i + 1;
            while bytes.get(end).copied().is_some_and(is_ident_continue) {
                end += 1;
            }
            if let Some(ident) = fuzz_src.get(start..end) {
                idents.insert(ident.to_string());
            }
            i = end;
            continue;
        }
        i += 1;
    }

    (strings_lower, idents)
}

#[cfg(test)]
mod tests {
    use super::{
        check_all, check_lockfile_to_fuzz_parity, check_outbound_egress_isolation,
        extract_cargo_dependency_crates, find_non_test_egress_primitives,
    };
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir(prefix: &str) -> Result<PathBuf, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    fn write_file(root: &Path, rel: &str, content: &str) -> Result<(), String> {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&full, content).map_err(|e| e.to_string())
    }

    fn scaffold_clean_repo(root: &Path) -> Result<(), String> {
        write_file(
            root,
            "Cargo.toml",
            "[workspace]\nmembers = [\"crates/uirapia-core\", \"crates/uirapia-sca\"]\n\n[workspace.dependencies]\nureq = \"3.6\"\n",
        )?;
        write_file(
            root,
            "crates/uirapia-core/Cargo.toml",
            "[package]\nname = \"uirapia-core\"\n\n[dependencies]\nserde.workspace = true\n",
        )?;
        write_file(
            root,
            "crates/uirapia-core/src/lib.rs",
            "//! Doc mentioning ureq::get and TcpStream\npub fn ok() {\n    // TcpListener::bind\n    /* UdpSocket::bind /* nested TcpStream */ */\n    let s = \"ureq::get TcpStream\";\n    let _ = s;\n}\n\n#[cfg(test)]\nmod tests {\n    use std::net::{TcpListener, TcpStream, UdpSocket};\n    #[test]\n    fn mock() {\n        let _ = (TcpListener::bind(\"127.0.0.1:0\"), TcpStream::connect(\"127.0.0.1:1\"), UdpSocket::bind(\"127.0.0.1:0\"));\n    }\n}\n",
        )?;
        write_file(
            root,
            "crates/uirapia-core/tests/e2e.rs",
            "use std::net::TcpListener;\n#[test]\nfn mock() { let _ = TcpListener::bind(\"127.0.0.1:0\"); }\n",
        )?;
        write_file(
            root,
            "crates/uirapia-sca/Cargo.toml",
            "[package]\nname = \"uirapia-sca\"\n\n[dependencies]\nureq.workspace = true\n",
        )?;
        write_file(
            root,
            "crates/uirapia-sca/src/osv_sync.rs",
            "use ureq::Agent;\npub fn sync(agent: &Agent) { let _ = agent; }\n#[cfg(test)]\nmod tests { use std::net::TcpListener; }\n",
        )?;
        write_file(
            root,
            "crates/uirapia-sca/src/epss_kev_sync.rs",
            "pub fn sync() { let _ = ureq::Agent::config_builder(); }\n",
        )?;
        write_file(
            root,
            "crates/uirapia-sca/src/vulnrichment_sync.rs",
            "pub fn sync() { let _ = ureq::Agent::config_builder(); }\n",
        )?;
        write_file(
            root,
            "crates/uirapia-sca/src/lockfiles.rs",
            "pub fn is_lockfile_path(rel_path: &std::path::Path) -> bool {\n    let Some(name) = rel_path.file_name().and_then(|s| s.to_str()) else { return false; };\n    [\"cargo.lock\", \"package-lock.json\", \"gemfile.lock\"].iter().any(|c| name.eq_ignore_ascii_case(c))\n}\n",
        )?;
        write_file(
            root,
            "fuzz/fuzz_targets/fuzz_lockfiles_and_tar.rs",
            "use uirapia_sca::fuzz_oci_provenance_inputs;\nfn run(content: &str) {\n    let _ = [\"Cargo.lock\", \"package-lock.json\", \"Gemfile.lock\"];\n    fuzz_oci_provenance_inputs(content);\n}\n",
        )?;
        Ok(())
    }

    #[test]
    fn real_workspace_passes_e1_and_e2_security_hygiene() -> Result<(), String> {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir
            .parent()
            .ok_or_else(|| "missing workspace root".to_string())?;
        if !root.join("crates").is_dir()
            || !root
                .join("fuzz/fuzz_targets/fuzz_lockfiles_and_tar.rs")
                .is_file()
        {
            // Sumex `coverage-xtask` mounts only `xtask/` + root Cargo files; the full
            // workspace is always verified by `cargo xtask verify` and full-checkout tests,
            // while `synthetic_clean_repo_passes_both_checks` covers `check_all` here.
            return Ok(());
        }
        check_all(root)
    }

    #[test]
    fn synthetic_clean_repo_passes_both_checks() -> Result<(), String> {
        let root = temp_dir("uirapia-hygiene-clean")?;
        let _cleanup = Cleanup(root.clone());
        scaffold_clean_repo(&root)?;
        check_all(&root)
    }

    #[test]
    fn e1_rejects_forbidden_http_crates_in_root_and_crate_manifests() -> Result<(), String> {
        let root = temp_dir("uirapia-hygiene-manifest")?;
        let _cleanup = Cleanup(root.clone());
        scaffold_clean_repo(&root)?;

        write_file(
            &root,
            "Cargo.toml",
            "[workspace]\n[workspace.dependencies]\nureq = \"3.6\"\nreqwest = \"0.12\"\n",
        )?;
        let root_err = check_outbound_egress_isolation(&root)
            .err()
            .ok_or_else(|| "expected root Cargo.toml violation".to_string())?;
        assert!(root_err.contains("reqwest"));

        scaffold_clean_repo(&root)?;
        write_file(
            &root,
            "crates/uirapia-core/Cargo.toml",
            "[package]\nname = \"uirapia-core\"\n\n[dev-dependencies]\nureq.workspace = true\n",
        )?;
        let core_err = check_outbound_egress_isolation(&root)
            .err()
            .ok_or_else(|| "expected uirapia-core Cargo.toml violation".to_string())?;
        assert!(core_err.contains("crates/uirapia-core/Cargo.toml"));

        scaffold_clean_repo(&root)?;
        write_file(
            &root,
            "crates/uirapia-sca/Cargo.toml",
            "[package]\nname = \"uirapia-sca\"\n\n[dependencies.hyper]\nversion = \"1.0\"\n",
        )?;
        let sca_err = check_outbound_egress_isolation(&root)
            .err()
            .ok_or_else(|| "expected uirapia-sca hyper violation".to_string())?;
        assert!(sca_err.contains("hyper"));
        Ok(())
    }

    #[test]
    fn e1_rejects_non_test_egress_primitives_outside_approved_modules() -> Result<(), String> {
        let root = temp_dir("uirapia-hygiene-src")?;
        let _cleanup = Cleanup(root.clone());
        scaffold_clean_repo(&root)?;

        write_file(
            &root,
            "crates/uirapia-sca/src/lockfiles.rs",
            "pub fn leak() { let _ = ureq::get(\"https://example.com\"); }\n",
        )?;
        let sca_err = check_outbound_egress_isolation(&root)
            .err()
            .ok_or_else(|| "expected ureq:: in lockfiles.rs to fail".to_string())?;
        assert!(sca_err.contains("crates/uirapia-sca/src/lockfiles.rs:1"));
        assert!(sca_err.contains("ureq::"));

        scaffold_clean_repo(&root)?;
        write_file(
            &root,
            "crates/uirapia-core/src/nested/net.rs",
            "use std::net::TcpStream;\npub fn connect() { let _ = TcpStream::connect(\"1.2.3.4:80\"); }\n",
        )?;
        let core_err = check_outbound_egress_isolation(&root)
            .err()
            .ok_or_else(|| "expected TcpStream in uirapia-core to fail".to_string())?;
        assert!(core_err.contains("crates/uirapia-core/src/nested/net.rs:1"));
        assert!(core_err.contains("TcpStream"));
        Ok(())
    }

    #[test]
    fn e1_scanner_skips_comments_strings_char_literals_and_cfg_test_blocks() {
        let src = r##"
// ureq::get TcpStream
/// TcpListener::bind
//! UdpSocket::bind
/* TcpStream /* ureq::post */ TcpListener */
#[doc = "[TcpStream]"]
pub fn clean<'a>() -> &'a str {
    let brace = '{';
    let esc = '\'';
    let raw = r#"TcpStream ureq::get #[cfg(test)]"#;
    let s = "UdpSocket TcpListener";
    let _ = (brace, esc, raw);
    s
}

#[cfg(all(test, unix))]
#[allow(dead_code)]
fn test_helper(l: &std::net::TcpListener) -> Option<std::net::TcpStream> {
    let _ = std::net::UdpSocket::bind("127.0.0.1:0");
    l.accept().ok().map(|(s, _)| s)
}

#[cfg(test)]
use std::net::TcpListener;

pub fn prod_bad() {
    let _ = std::net::UdpSocket::bind("127.0.0.1:0");
}
"##;
        let findings = find_non_test_egress_primitives(src);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings.first().map(|f| f.1), Some("UdpSocket"));
    }

    #[test]
    fn e1_scanner_handles_inner_cfg_test_and_multiline_toml() {
        let inner_test = "pub fn ok() {}\n#![cfg(test)]\nuse std::net::TcpListener;\n";
        assert_eq!(
            find_non_test_egress_primitives(inner_test),
            Vec::<(usize, &str)>::new()
        );

        let toml = r#"
[package]
name = "demo"
description = """
[dependencies]
reqwest = "0.1"
"""

[dependencies]
serde = {
    version = "1.0",
    features = ["derive"]
}
"ureq".workspace = true

[target.'cfg(unix)'.dependencies.hyper]
version = "1.0"
"#;
        let deps = extract_cargo_dependency_crates(toml);
        assert!(deps.contains(&("dependencies".to_string(), "serde".to_string())));
        assert!(deps.contains(&("dependencies".to_string(), "ureq".to_string())));
        assert!(deps.contains(&(
            "target.'cfg(unix)'.dependencies.hyper".to_string(),
            "hyper".to_string()
        )));
        assert!(!deps.iter().any(|(_, c)| c == "reqwest" || c == "version"));
    }

    #[test]
    fn e2_detects_missing_lockfile_and_missing_oci_provenance_fuzz_call() -> Result<(), String> {
        let root = temp_dir("uirapia-hygiene-fuzz")?;
        let _cleanup = Cleanup(root.clone());
        scaffold_clean_repo(&root)?;

        write_file(
            &root,
            "fuzz/fuzz_targets/fuzz_lockfiles_and_tar.rs",
            "use uirapia_sca::fuzz_oci_provenance_inputs;\n// \"gemfile.lock\"\nfn run(content: &str) {\n    let _ = [\"Cargo.lock\", \"package-lock.json\"];\n    fuzz_oci_provenance_inputs(content);\n}\n",
        )?;
        let missing_lock = check_lockfile_to_fuzz_parity(&root)
            .err()
            .ok_or_else(|| "expected missing gemfile.lock error".to_string())?;
        assert!(missing_lock.contains("gemfile.lock"));

        write_file(
            &root,
            "fuzz/fuzz_targets/fuzz_lockfiles_and_tar.rs",
            "// fuzz_oci_provenance_inputs(content);\nfn run() {\n    let _ = [\"Cargo.lock\", \"package-lock.json\", \"Gemfile.lock\"];\n}\n",
        )?;
        let missing_oci = check_lockfile_to_fuzz_parity(&root)
            .err()
            .ok_or_else(|| "expected missing fuzz_oci_provenance_inputs error".to_string())?;
        assert!(missing_oci.contains("fuzz_oci_provenance_inputs"));

        write_file(
            &root,
            "crates/uirapia-sca/src/lockfiles.rs",
            "pub fn other() {}\n",
        )?;
        assert!(check_lockfile_to_fuzz_parity(&root).is_err());
        Ok(())
    }
}
