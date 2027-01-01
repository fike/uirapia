// SPDX-License-Identifier: Apache-2.0

//! Bounded, zero-dependency parsers for `pnpm-lock.yaml` (`v5.4`–`v9`),
//! `yarn.lock` (`Classic v1` & `Berry v2`–`v4`), and `bun.lock` (`JSONC`).

use std::collections::BTreeSet;

use uirapia_core::{ScannedFile, SourcePosition};

use crate::lockfiles::{MAX_LOCKFILE_DEPENDENCIES, ParsedDependency, ParsedLockfile, push_edge};

const MAX_KEY_BYTES: usize = 512;
const MAX_BUN_LOCK_BYTES: usize = 16 * 1024 * 1024;
const MAX_JSONC_DEPTH: usize = 64;

fn strip_matching_quotes(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('\'') && trimmed.ends_with('\''))
            || (trimmed.starts_with('"') && trimmed.ends_with('"')))
    {
        return trimmed.get(1..trimmed.len() - 1).unwrap_or(trimmed).trim();
    }
    trimmed
}

fn is_valid_npm_pkg_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 214 {
        return false;
    }
    if name.contains(char::is_whitespace) || name.contains(['(', ')', '&', '*', ':']) {
        return false;
    }
    let Some(first) = name.bytes().next() else {
        return false;
    };
    first.is_ascii_alphanumeric() || first == b'@'
}

fn clean_semver_token(raw: &str) -> Option<String> {
    let stripped = strip_matching_quotes(raw);
    let clean = match stripped.strip_prefix(['v', 'V']) {
        Some(rest) if rest.bytes().next().is_some_and(|b| b.is_ascii_digit()) => rest,
        _ => stripped,
    };
    if clean.is_empty()
        || clean == "0.0.0-use.local"
        || !clean.bytes().next().is_some_and(|b| b.is_ascii_digit())
        || clean.contains(char::is_whitespace)
        || clean.contains(['\'', '"', ':', '&', '*', '/'])
    {
        return None;
    }
    Some(clean.to_string())
}

fn find_npm_name_and_rest(spec: &str) -> Option<(&str, &str)> {
    let search_start = if spec.starts_with('@') {
        spec.find('/').map(|i| i + 1)?
    } else {
        0
    };
    let tail = spec.get(search_start..)?;
    let rel_at = tail.find('@')?;
    let at_pos = search_start + rel_at;
    let name = spec.get(..at_pos)?;
    let rest = spec.get(at_pos + 1..)?;
    Some((name, rest))
}

fn split_pnpm_name_and_version(spec: &str) -> Option<(String, String)> {
    let clean = spec.split('(').next().unwrap_or(spec).trim();
    let search_start = if clean.starts_with('@') {
        clean.find('/').map(|i| i + 1)?
    } else {
        0
    };
    let tail = clean.get(search_start..)?;

    let (raw_name, raw_ver) = match (tail.find('@'), tail.find('/')) {
        (Some(rel_at), Some(rel_slash)) if rel_slash < rel_at => {
            let slash_pos = search_start + rel_slash;
            (clean.get(..slash_pos)?, clean.get(slash_pos + 1..)?)
        }
        (Some(rel_at), _) => {
            let at_pos = search_start + rel_at;
            let lhs = clean.get(..at_pos)?;
            let rhs = clean.get(at_pos + 1..)?;
            if let Some(aliased) = rhs.strip_prefix("npm:") {
                return split_pnpm_name_and_version(aliased);
            }
            (lhs, rhs)
        }
        (None, Some(rel_slash)) => {
            let slash_pos = search_start + rel_slash;
            (clean.get(..slash_pos)?, clean.get(slash_pos + 1..)?)
        }
        (None, None) => return None,
    };

    if !is_valid_npm_pkg_name(raw_name) {
        return None;
    }
    let ver_no_peers = raw_ver.split('_').next().unwrap_or(raw_ver);
    let version = clean_semver_token(ver_no_peers)?;
    Some((raw_name.to_string(), version))
}

fn parse_pnpm_package_key(raw_key: &str) -> Option<(String, String)> {
    let unquoted = strip_matching_quotes(raw_key);
    if unquoted.is_empty()
        || unquoted.len() > MAX_KEY_BYTES
        || unquoted.starts_with(['&', '*'])
        || unquoted.chars().any(char::is_control)
    {
        return None;
    }
    let trimmed = unquoted.strip_prefix('/').unwrap_or(unquoted);
    if trimmed.starts_with("link:")
        || trimmed.starts_with("file:")
        || trimmed.starts_with("workspace:")
    {
        return None;
    }
    split_pnpm_name_and_version(trimmed)
}

#[derive(Debug)]
struct PendingPnpmEntry {
    name: Option<String>,
    version: Option<String>,
    line: usize,
}

fn flush_pnpm_entry(
    pending: &mut Option<PendingPnpmEntry>,
    seen: &mut BTreeSet<(String, String)>,
    out: &mut Vec<ParsedDependency>,
) {
    let Some(entry) = pending.take() else {
        return;
    };
    if out.len() >= MAX_LOCKFILE_DEPENDENCIES {
        return;
    }
    if let (Some(name), Some(version)) = (entry.name, entry.version)
        && is_valid_npm_pkg_name(&name)
        && seen.insert((name.clone(), version.clone()))
    {
        out.push(ParsedDependency {
            name,
            osv_package: None,
            version,
            ecosystem: "npm",
            pos: SourcePosition::from_1_based(entry.line, 1),
            osv_eligibility: crate::lockfiles::OsvQueryEligibility::UnknownOrigin,
            registry_url: None,
        });
    }
}

fn extract_pnpm_mapping_key(line: &str) -> Option<&str> {
    let without_comment = line.split(" #").next().unwrap_or(line).trim_end();
    if let Some(raw_key) = without_comment.strip_suffix(':') {
        return Some(raw_key);
    }
    let bytes = without_comment.as_bytes();
    let quote = bytes.first().copied().filter(|&b| b == b'\'' || b == b'"');
    let mut i = usize::from(quote.is_some());
    while let Some(&b) = bytes.get(i) {
        if let Some(q) = quote {
            if b == q {
                let after = without_comment.get(i + 1..)?.trim_start();
                let rhs = after.strip_prefix(':')?.trim_start();
                if rhs.is_empty() || rhs.starts_with('{') {
                    return without_comment.get(..=i);
                }
                return None;
            }
        } else if b == b':' {
            let rhs = without_comment.get(i + 1..)?.trim_start();
            if rhs.is_empty() || rhs.starts_with('{') {
                return without_comment.get(..i);
            }
        }
        i += 1;
    }
    None
}

fn handle_pnpm_importer_line(
    raw_line: &str,
    in_root_importer: &mut bool,
    in_root_deps: &mut bool,
    direct_roots: &mut BTreeSet<String>,
) {
    if let Some(after2) = raw_line.strip_prefix("  ")
        && !after2.starts_with([' ', '\t'])
    {
        let key = after2.split(':').next().unwrap_or("").trim();
        *in_root_importer = key == "." || key == "'.'" || key == "\".\"";
        *in_root_deps = false;
    } else if *in_root_importer
        && let Some(after4) = raw_line.strip_prefix("    ")
        && !after4.starts_with([' ', '\t'])
    {
        let key = after4.split(':').next().unwrap_or("").trim();
        *in_root_deps = matches!(
            key,
            "dependencies" | "devDependencies" | "optionalDependencies"
        );
    } else if *in_root_deps
        && let Some(after6) = raw_line.strip_prefix("      ")
        && !after6.starts_with([' ', '\t'])
        && let Some(raw_dep) = extract_pnpm_mapping_key(after6)
    {
        let dep = strip_matching_quotes(raw_dep);
        if is_valid_npm_pkg_name(dep) {
            direct_roots.insert(dep.to_string());
        }
    }
}

pub(crate) fn parse_pnpm_lock_yaml_graph(file: &ScannedFile) -> ParsedLockfile {
    let mut graph = ParsedLockfile::default();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut in_pkg_section = false;
    let mut in_importers = false;
    let mut in_root_importer = false;
    let mut in_root_deps = false;
    let mut in_pkg_deps = false;
    let mut pending: Option<PendingPnpmEntry> = None;

    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with([' ', '\t']) {
            flush_pnpm_entry(&mut pending, &mut seen, &mut graph.deps);
            let section = trimmed.split(" #").next().unwrap_or(trimmed).trim();
            in_pkg_section = section == "packages:" || section == "snapshots:";
            in_importers = section == "importers:";
            in_root_importer = false;
            in_root_deps = false;
            in_pkg_deps = false;
            continue;
        }
        if in_importers {
            handle_pnpm_importer_line(
                raw_line,
                &mut in_root_importer,
                &mut in_root_deps,
                &mut graph.direct_roots,
            );
            continue;
        }
        if !in_pkg_section || graph.deps.len() >= MAX_LOCKFILE_DEPENDENCIES {
            continue;
        }

        if let Some(after2) = raw_line.strip_prefix("  ")
            && !after2.starts_with([' ', '\t'])
        {
            flush_pnpm_entry(&mut pending, &mut seen, &mut graph.deps);
            in_pkg_deps = false;
            let Some(raw_key) = extract_pnpm_mapping_key(after2) else {
                continue;
            };
            let parsed = parse_pnpm_package_key(raw_key);
            pending = Some(PendingPnpmEntry {
                name: parsed.as_ref().map(|(n, _)| n.clone()),
                version: parsed.map(|(_, v)| v),
                line: line_no,
            });
        } else if let Some(after4) = raw_line.strip_prefix("    ")
            && !after4.starts_with([' ', '\t'])
            && let Some(cur) = pending.as_mut()
            && let Some((k, v)) = after4.split_once(':')
        {
            let key = k.trim();
            let val = v.split(" #").next().unwrap_or(v).trim();
            in_pkg_deps = matches!(key, "dependencies" | "optionalDependencies");
            if key == "name" && cur.name.is_none() {
                let candidate = strip_matching_quotes(val);
                if is_valid_npm_pkg_name(candidate) {
                    cur.name = Some(candidate.to_string());
                }
            } else if key == "version"
                && cur.version.is_none()
                && let Some(clean_ver) = clean_semver_token(val)
            {
                cur.version = Some(clean_ver);
                cur.line = line_no;
            }
        } else if in_pkg_deps
            && let Some(after6) = raw_line.strip_prefix("      ")
            && !after6.starts_with([' ', '\t'])
            && let Some(parent) = pending.as_ref().and_then(|p| p.name.as_deref())
            && let Some((raw_child, _)) = after6.split_once(':')
        {
            let child = strip_matching_quotes(raw_child);
            if is_valid_npm_pkg_name(child) {
                push_edge(&mut graph.edges, parent, child);
            }
        }
    }

    flush_pnpm_entry(&mut pending, &mut seen, &mut graph.deps);
    graph
}

#[cfg(test)]
pub(crate) fn parse_pnpm_lock_yaml(file: &ScannedFile) -> Vec<ParsedDependency> {
    parse_pnpm_lock_yaml_graph(file).deps
}

fn parse_yarn_header_pkg(raw_header: &str) -> Option<String> {
    let first_selector = raw_header
        .split(',')
        .next()
        .unwrap_or(raw_header)
        .trim()
        .trim_matches(['"', '\'', ' ']);
    if first_selector.is_empty()
        || first_selector.len() > MAX_KEY_BYTES
        || first_selector.contains("@workspace:")
        || first_selector.contains("@portal:")
        || first_selector.contains("@link:")
        || first_selector.contains("@file:")
    {
        return None;
    }

    let (lhs_name, rhs_spec) = find_npm_name_and_rest(first_selector)?;
    let resolved = if let Some(after_npm) = rhs_spec.strip_prefix("npm:") {
        find_npm_name_and_rest(after_npm).map_or(lhs_name, |(real_pkg, _)| real_pkg)
    } else if let Some(after_patch) = rhs_spec.strip_prefix("patch:") {
        find_npm_name_and_rest(after_patch).map_or(lhs_name, |(real_pkg, _)| real_pkg)
    } else {
        lhs_name
    };

    is_valid_npm_pkg_name(resolved).then(|| resolved.to_string())
}

fn flush_yarn_entry(
    pkg_name: &mut Option<String>,
    pkg_ver: &mut Option<(String, usize)>,
    seen: &mut BTreeSet<(String, String)>,
    out: &mut Vec<ParsedDependency>,
) {
    if out.len() >= MAX_LOCKFILE_DEPENDENCIES {
        *pkg_name = None;
        *pkg_ver = None;
        return;
    }
    if let (Some(name), Some((version, line))) = (pkg_name.take(), pkg_ver.take())
        && seen.insert((name.clone(), version.clone()))
    {
        out.push(ParsedDependency {
            name,
            osv_package: None,
            version,
            ecosystem: "npm",
            pos: SourcePosition::from_1_based(line, 1),
            osv_eligibility: crate::lockfiles::OsvQueryEligibility::UnknownOrigin,
            registry_url: None,
        });
    } else {
        *pkg_name = None;
        *pkg_ver = None;
    }
}

pub(crate) fn parse_yarn_lock_graph(file: &ScannedFile) -> ParsedLockfile {
    let mut graph = ParsedLockfile::default();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut current_pkg: Option<String> = None;
    let mut current_ver: Option<(String, usize)> = None;
    let mut in_deps = false;

    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with([' ', '\t']) {
            flush_yarn_entry(
                &mut current_pkg,
                &mut current_ver,
                &mut seen,
                &mut graph.deps,
            );
            in_deps = false;
            if graph.deps.len() >= MAX_LOCKFILE_DEPENDENCIES {
                break;
            }
            if trimmed == "__metadata:" {
                continue;
            }
            if let Some(header) = trimmed.strip_suffix(':') {
                current_pkg = parse_yarn_header_pkg(header);
            }
            continue;
        }

        if current_pkg.is_none() {
            continue;
        }
        if in_deps
            && let Some(after4) = raw_line.strip_prefix("    ")
            && !after4.starts_with([' ', '\t'])
            && let Some(parent) = current_pkg.as_deref()
        {
            let raw_child = after4
                .split(':')
                .next()
                .unwrap_or(after4)
                .split_ascii_whitespace()
                .next()
                .unwrap_or("");
            let child = strip_matching_quotes(raw_child);
            if is_valid_npm_pkg_name(child) {
                push_edge(&mut graph.edges, parent, child);
            }
            continue;
        }
        let Some(field) = raw_line.strip_prefix("  ") else {
            continue;
        };
        if field.starts_with([' ', '\t']) {
            continue;
        }
        in_deps = matches!(field.trim(), "dependencies:" | "optionalDependencies:");
        if field.starts_with("resolution:")
            && (field.contains("@workspace:")
                || field.contains("@portal:")
                || field.contains("@link:")
                || field.contains("@file:"))
        {
            current_pkg = None;
            current_ver = None;
            in_deps = false;
            continue;
        }
        if let Some(raw_val) = field
            .strip_prefix("version ")
            .or_else(|| field.strip_prefix("version:"))
            && let Some(clean_ver) = clean_semver_token(raw_val)
        {
            current_ver = Some((clean_ver, line_no));
        }
    }

    flush_yarn_entry(
        &mut current_pkg,
        &mut current_ver,
        &mut seen,
        &mut graph.deps,
    );
    graph
}

#[cfg(test)]
pub(crate) fn parse_yarn_lock(file: &ScannedFile) -> Vec<ParsedDependency> {
    parse_yarn_lock_graph(file).deps
}

#[derive(Debug, Clone, Copy)]
enum JsoncFrame {
    ObjKeyOrEnd,
    ObjColon,
    ObjVal,
    ObjCommaOrEnd,
    ArrValOrEnd,
    ArrCommaOrEnd,
}

enum BoundedStr {
    Valid(String, usize),
    TooLong,
    Invalid,
}

struct JsoncScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> JsoncScanner<'a> {
    fn new(content: &'a str) -> Self {
        let raw = content.as_bytes();
        let pos = if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
            3
        } else {
            0
        };
        Self {
            bytes: raw,
            pos,
            line: 1,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) -> bool {
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b' ' | b'\t' | b'\r' => {
                    self.pos += 1;
                }
                b'\n' => {
                    self.pos += 1;
                    self.line += 1;
                }
                b'/' => {
                    let next = self.bytes.get(self.pos + 1).copied();
                    if next == Some(b'/') {
                        self.pos += 2;
                        while let Some(&c) = self.bytes.get(self.pos) {
                            self.pos += 1;
                            if c == b'\n' {
                                self.line += 1;
                                break;
                            }
                        }
                    } else if next == Some(b'*') {
                        self.pos += 2;
                        let mut closed = false;
                        while let Some(&c) = self.bytes.get(self.pos) {
                            self.pos += 1;
                            if c == b'\n' {
                                self.line += 1;
                            } else if c == b'*' && self.bytes.get(self.pos) == Some(&b'/') {
                                self.pos += 1;
                                closed = true;
                                break;
                            }
                        }
                        if !closed {
                            return false;
                        }
                    } else {
                        return true;
                    }
                }
                _ => return true,
            }
        }
        true
    }

    fn skip_string(&mut self) -> bool {
        if self.peek() != Some(b'"') {
            return false;
        }
        self.pos += 1;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b < 0x20 {
                return false;
            }
            self.pos += 1;
            if b == b'"' {
                return true;
            }
            if b == b'\\' {
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return false;
                };
                if esc < 0x20 {
                    return false;
                }
                self.pos += 1;
            }
        }
        false
    }

    fn read_bounded_string(&mut self, max_bytes: usize) -> BoundedStr {
        if self.peek() != Some(b'"') {
            return BoundedStr::Invalid;
        }
        let start_line = self.line;
        let quote_start = self.pos;
        self.pos += 1;
        let content_start = self.pos;
        let mut has_escape = false;

        while let Some(&b) = self.bytes.get(self.pos) {
            if b < 0x20 {
                return BoundedStr::Invalid;
            }
            self.pos += 1;
            if b == b'"' {
                let content_end = self.pos - 1;
                if !has_escape {
                    if content_end - content_start > max_bytes {
                        return BoundedStr::TooLong;
                    }
                    let Some(slice) = self.bytes.get(content_start..content_end) else {
                        return BoundedStr::Invalid;
                    };
                    let Ok(s) = std::str::from_utf8(slice) else {
                        return BoundedStr::Invalid;
                    };
                    return BoundedStr::Valid(s.to_string(), start_line);
                }
                let raw_end = self.pos;
                if raw_end - quote_start > max_bytes.saturating_mul(6).saturating_add(2) {
                    return BoundedStr::TooLong;
                }
                let Some(raw_slice) = self.bytes.get(quote_start..raw_end) else {
                    return BoundedStr::Invalid;
                };
                let Ok(raw_str) = std::str::from_utf8(raw_slice) else {
                    return BoundedStr::Invalid;
                };
                let Ok(decoded) = serde_json::from_str::<String>(raw_str) else {
                    return BoundedStr::Invalid;
                };
                if decoded.len() > max_bytes {
                    return BoundedStr::TooLong;
                }
                return BoundedStr::Valid(decoded, start_line);
            }
            if b == b'\\' {
                has_escape = true;
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return BoundedStr::Invalid;
                };
                if esc < 0x20 {
                    return BoundedStr::Invalid;
                }
                self.pos += 1;
            }
        }
        BoundedStr::Invalid
    }

    fn skip_primitive(&mut self) -> bool {
        let Some(first) = self.peek() else {
            return false;
        };
        let tail = self.bytes.get(self.pos..).unwrap_or(&[]);
        match first {
            b't' if tail.starts_with(b"true") => {
                self.pos += 4;
            }
            b'f' if tail.starts_with(b"false") => {
                self.pos += 5;
            }
            b'n' if tail.starts_with(b"null") => {
                self.pos += 4;
            }
            b'-' | b'0'..=b'9' => {
                let mut saw_digit = false;
                while let Some(&b) = self.bytes.get(self.pos) {
                    if b.is_ascii_digit() {
                        saw_digit = true;
                        self.pos += 1;
                    } else if matches!(b, b'+' | b'-' | b'.' | b'e' | b'E') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if !saw_digit {
                    return false;
                }
            }
            _ => return false,
        }
        !self
            .peek()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
    }

    fn dispatch_value_in_container(
        &mut self,
        stack: &mut Vec<JsoncFrame>,
        base_depth: usize,
    ) -> bool {
        match self.peek() {
            Some(b'"') => self.skip_string(),
            Some(b'{') => {
                if base_depth + stack.len() >= MAX_JSONC_DEPTH {
                    return false;
                }
                self.pos += 1;
                stack.push(JsoncFrame::ObjKeyOrEnd);
                true
            }
            Some(b'[') => {
                if base_depth + stack.len() >= MAX_JSONC_DEPTH {
                    return false;
                }
                self.pos += 1;
                stack.push(JsoncFrame::ArrValOrEnd);
                true
            }
            Some(_) => self.skip_primitive(),
            None => false,
        }
    }

    fn skip_container_loop(&mut self, mut stack: Vec<JsoncFrame>, base_depth: usize) -> bool {
        while let Some(&state) = stack.last() {
            if !self.skip_ws_and_comments() {
                return false;
            }
            let Some(b) = self.peek() else {
                return false;
            };
            match state {
                JsoncFrame::ObjKeyOrEnd => match b {
                    b'}' => {
                        self.pos += 1;
                        stack.pop();
                    }
                    b'"' => {
                        if !self.skip_string() {
                            return false;
                        }
                        if let Some(top) = stack.last_mut() {
                            *top = JsoncFrame::ObjColon;
                        }
                    }
                    _ => return false,
                },
                JsoncFrame::ObjColon => {
                    if b != b':' {
                        return false;
                    }
                    self.pos += 1;
                    if let Some(top) = stack.last_mut() {
                        *top = JsoncFrame::ObjVal;
                    }
                }
                JsoncFrame::ObjVal => {
                    if let Some(top) = stack.last_mut() {
                        *top = JsoncFrame::ObjCommaOrEnd;
                    }
                    if !self.dispatch_value_in_container(&mut stack, base_depth) {
                        return false;
                    }
                }
                JsoncFrame::ObjCommaOrEnd => match b {
                    b',' => {
                        self.pos += 1;
                        if let Some(top) = stack.last_mut() {
                            *top = JsoncFrame::ObjKeyOrEnd;
                        }
                    }
                    b'}' => {
                        self.pos += 1;
                        stack.pop();
                    }
                    _ => return false,
                },
                JsoncFrame::ArrValOrEnd => {
                    if b == b']' {
                        self.pos += 1;
                        stack.pop();
                    } else {
                        if let Some(top) = stack.last_mut() {
                            *top = JsoncFrame::ArrCommaOrEnd;
                        }
                        if !self.dispatch_value_in_container(&mut stack, base_depth) {
                            return false;
                        }
                    }
                }
                JsoncFrame::ArrCommaOrEnd => match b {
                    b',' => {
                        self.pos += 1;
                        if let Some(top) = stack.last_mut() {
                            *top = JsoncFrame::ArrValOrEnd;
                        }
                    }
                    b']' => {
                        self.pos += 1;
                        stack.pop();
                    }
                    _ => return false,
                },
            }
        }
        true
    }

    fn skip_value(&mut self, base_depth: usize) -> bool {
        if !self.skip_ws_and_comments() {
            return false;
        }
        let mut stack = Vec::new();
        if !self.dispatch_value_in_container(&mut stack, base_depth) {
            return false;
        }
        if stack.is_empty() {
            return true;
        }
        self.skip_container_loop(stack, base_depth)
    }
}

fn is_strict_npm_pkg_name(name: &str) -> bool {
    if !is_valid_npm_pkg_name(name) || name.starts_with('.') || name.contains(['\\', '"', '\'']) {
        return false;
    }
    if let Some(after_at) = name.strip_prefix('@') {
        let Some((scope, pkg)) = after_at.split_once('/') else {
            return false;
        };
        !scope.is_empty()
            && !pkg.is_empty()
            && !scope.contains('@')
            && !pkg.contains('@')
            && !pkg.contains('/')
            && !pkg.starts_with('.')
    } else {
        !name.contains('/') && !name.contains('@')
    }
}

fn parse_bun_package_spec(spec: &str, depth: usize) -> Option<(String, String)> {
    if depth > 2 {
        return None;
    }
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_KEY_BYTES || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    let (lhs_name, rhs_spec) = find_npm_name_and_rest(trimmed)?;
    if let Some(after_npm) = rhs_spec.strip_prefix("npm:") {
        return parse_bun_package_spec(after_npm, depth + 1);
    }
    if rhs_spec.starts_with("workspace:")
        || rhs_spec.starts_with("link:")
        || rhs_spec.starts_with("file:")
        || rhs_spec.starts_with("portal:")
        || rhs_spec.starts_with("git:")
        || rhs_spec.starts_with("git+")
        || rhs_spec.starts_with("github:")
        || rhs_spec.starts_with("http:")
        || rhs_spec.starts_with("https:")
        || rhs_spec.starts_with("patch:")
        || rhs_spec.contains('/')
    {
        return None;
    }
    if !is_strict_npm_pkg_name(lhs_name) {
        return None;
    }
    let version = clean_semver_token(rhs_spec)?;
    Some((lhs_name.to_string(), version))
}

fn collect_bun_dep_map_keys(
    scanner: &mut JsoncScanner<'_>,
    depth: usize,
    on_key: impl FnMut(String),
) -> bool {
    collect_bun_dep_map_keys_with_cap(scanner, depth, MAX_LOCKFILE_DEPENDENCIES, on_key)
}

fn collect_bun_dep_map_keys_with_cap(
    scanner: &mut JsoncScanner<'_>,
    depth: usize,
    max_entries: usize,
    mut on_key: impl FnMut(String),
) -> bool {
    if !scanner.skip_ws_and_comments() {
        return false;
    }
    if scanner.peek() != Some(b'{') {
        return scanner.skip_value(depth);
    }
    scanner.pos += 1;
    let mut visited = 0usize;
    loop {
        if !scanner.skip_ws_and_comments() {
            return false;
        }
        match scanner.peek() {
            Some(b'}') => {
                scanner.pos += 1;
                return true;
            }
            Some(b'"') => {
                visited += 1;
                if visited > max_entries {
                    return false;
                }
                let dep_name = match scanner.read_bounded_string(MAX_KEY_BYTES) {
                    BoundedStr::Valid(k, _) => is_valid_npm_pkg_name(&k).then_some(k),
                    BoundedStr::TooLong => None,
                    BoundedStr::Invalid => return false,
                };
                if !scanner.skip_ws_and_comments() || scanner.peek() != Some(b':') {
                    return false;
                }
                scanner.pos += 1;
                if let Some(name) = dep_name {
                    on_key(name);
                }
                if !scanner.skip_value(depth + 1) {
                    return false;
                }
                if !scanner.skip_ws_and_comments() {
                    return false;
                }
                match scanner.peek() {
                    Some(b',') => scanner.pos += 1,
                    Some(b'}') => {
                        scanner.pos += 1;
                        return true;
                    }
                    _ => return false,
                }
            }
            _ => return false,
        }
    }
}

fn parse_bun_meta_edges(
    scanner: &mut JsoncScanner<'_>,
    parent: &str,
    edges: &mut Vec<(String, String)>,
) -> bool {
    if !scanner.skip_ws_and_comments() {
        return false;
    }
    if scanner.peek() != Some(b'{') {
        return scanner.skip_value(3);
    }
    scanner.pos += 1;
    loop {
        if !scanner.skip_ws_and_comments() {
            return false;
        }
        match scanner.peek() {
            Some(b'}') => {
                scanner.pos += 1;
                return true;
            }
            Some(b'"') => {
                let is_dep_field = match scanner.read_bounded_string(MAX_KEY_BYTES) {
                    BoundedStr::Valid(k, _) => matches!(
                        k.as_str(),
                        "dependencies" | "optionalDependencies" | "peerDependencies"
                    ),
                    BoundedStr::TooLong => false,
                    BoundedStr::Invalid => return false,
                };
                if !scanner.skip_ws_and_comments() || scanner.peek() != Some(b':') {
                    return false;
                }
                scanner.pos += 1;
                if is_dep_field {
                    if !collect_bun_dep_map_keys(scanner, 4, |child| {
                        push_edge(edges, parent, &child);
                    }) {
                        return false;
                    }
                } else if !scanner.skip_value(4) {
                    return false;
                }
                if !scanner.skip_ws_and_comments() {
                    return false;
                }
                match scanner.peek() {
                    Some(b',') => scanner.pos += 1,
                    Some(b'}') => {
                        scanner.pos += 1;
                        return true;
                    }
                    _ => return false,
                }
            }
            _ => return false,
        }
    }
}

fn split_bun_nested_parent(key: &str) -> Option<(&str, &str)> {
    let (seg, after_first) = key.split_once('/')?;
    if seg.starts_with('@') {
        let (_pkg, rest) = after_first.split_once('/')?;
        let parent_len = key.len().checked_sub(rest.len() + 1)?;
        let parent = key.get(..parent_len)?;
        return (!rest.is_empty()).then_some((parent, rest));
    }
    (!after_first.is_empty()).then_some((seg, after_first))
}

fn parse_bun_package_tuple(
    scanner: &mut JsoncScanner<'_>,
    valid_key: Option<&str>,
    seen: &mut BTreeSet<(String, String)>,
    graph: &mut ParsedLockfile,
) -> bool {
    if scanner.peek() != Some(b'[') {
        return scanner.skip_value(2);
    }
    scanner.pos += 1;
    if !scanner.skip_ws_and_comments() {
        return false;
    }
    match scanner.peek() {
        Some(b']') => {
            scanner.pos += 1;
            true
        }
        Some(b'"') => {
            let spec_opt = match scanner.read_bounded_string(MAX_KEY_BYTES) {
                BoundedStr::Valid(spec, line) => Some((spec, line)),
                BoundedStr::TooLong => None,
                BoundedStr::Invalid => return false,
            };
            let parsed_dep = spec_opt.as_ref().and_then(|(spec, line)| {
                parse_bun_package_spec(spec, 0).map(|(n, v)| (n, v, *line))
            });
            if let (Some(key), Some((name, _, _))) = (valid_key, parsed_dep.as_ref())
                && let Some((parent, _)) = split_bun_nested_parent(key)
            {
                let leaf_parent = parent
                    .rsplit_once('/')
                    .map_or(parent, |(p, s)| if p.starts_with('@') { parent } else { s });
                push_edge(&mut graph.edges, leaf_parent, name);
            }
            let mut elem_idx = 0usize;
            loop {
                if !scanner.skip_ws_and_comments() {
                    return false;
                }
                match scanner.peek() {
                    Some(b']') => {
                        scanner.pos += 1;
                        break;
                    }
                    Some(b',') => {
                        scanner.pos += 1;
                        elem_idx += 1;
                        if !scanner.skip_ws_and_comments() {
                            return false;
                        }
                        if scanner.peek() == Some(b']') {
                            scanner.pos += 1;
                            break;
                        }
                        if elem_idx == 2
                            && scanner.peek() == Some(b'{')
                            && let Some((parent, _, _)) = parsed_dep.as_ref()
                        {
                            if !parse_bun_meta_edges(scanner, parent, &mut graph.edges) {
                                return false;
                            }
                        } else if !scanner.skip_value(3) {
                            return false;
                        }
                    }
                    _ => return false,
                }
            }
            if valid_key.is_some()
                && graph.deps.len() < MAX_LOCKFILE_DEPENDENCIES
                && let Some((name, version, line)) = parsed_dep
                && seen.insert((name.clone(), version.clone()))
            {
                graph.deps.push(ParsedDependency {
                    name,
                    osv_package: None,
                    version,
                    ecosystem: "npm",
                    pos: SourcePosition::from_1_based(line, 1),
                    osv_eligibility: crate::lockfiles::OsvQueryEligibility::UnknownOrigin,
                    registry_url: None,
                });
            }
            true
        }
        Some(_) => scanner.skip_container_loop(vec![JsoncFrame::ArrValOrEnd], 2),
        None => false,
    }
}

fn parse_bun_packages_object(
    scanner: &mut JsoncScanner<'_>,
    seen: &mut BTreeSet<(String, String)>,
    graph: &mut ParsedLockfile,
) -> bool {
    if !scanner.skip_ws_and_comments() {
        return false;
    }
    if scanner.peek() != Some(b'{') {
        return scanner.skip_value(1);
    }
    scanner.pos += 1;
    let mut entries_visited = 0usize;

    loop {
        if !scanner.skip_ws_and_comments() {
            return false;
        }
        match scanner.peek() {
            Some(b'}') => {
                scanner.pos += 1;
                return true;
            }
            Some(b'"') => {
                entries_visited += 1;
                if entries_visited > MAX_LOCKFILE_DEPENDENCIES {
                    return false;
                }
                let valid_key = match scanner.read_bounded_string(MAX_KEY_BYTES) {
                    BoundedStr::Valid(key, _) => {
                        (!key.is_empty() && !key.chars().any(char::is_control)).then_some(key)
                    }
                    BoundedStr::TooLong => None,
                    BoundedStr::Invalid => return false,
                };
                if !scanner.skip_ws_and_comments() || scanner.peek() != Some(b':') {
                    return false;
                }
                scanner.pos += 1;
                if !scanner.skip_ws_and_comments() {
                    return false;
                }
                if !parse_bun_package_tuple(scanner, valid_key.as_deref(), seen, graph) {
                    return false;
                }
                if !scanner.skip_ws_and_comments() {
                    return false;
                }
                match scanner.peek() {
                    Some(b',') => scanner.pos += 1,
                    Some(b'}') => {
                        scanner.pos += 1;
                        return true;
                    }
                    _ => return false,
                }
            }
            _ => return false,
        }
    }
}

fn parse_bun_workspaces_object(
    scanner: &mut JsoncScanner<'_>,
    direct_roots: &mut BTreeSet<String>,
) -> bool {
    if !scanner.skip_ws_and_comments() {
        return false;
    }
    if scanner.peek() != Some(b'{') {
        return scanner.skip_value(1);
    }
    scanner.pos += 1;
    loop {
        if !scanner.skip_ws_and_comments() {
            return false;
        }
        match scanner.peek() {
            Some(b'}') => {
                scanner.pos += 1;
                return true;
            }
            Some(b'"') => {
                let is_root = match scanner.read_bounded_string(MAX_KEY_BYTES) {
                    BoundedStr::Valid(k, _) => k.is_empty(),
                    BoundedStr::TooLong => false,
                    BoundedStr::Invalid => return false,
                };
                if !scanner.skip_ws_and_comments() || scanner.peek() != Some(b':') {
                    return false;
                }
                scanner.pos += 1;
                if is_root {
                    let mut root_edges = Vec::new();
                    if !parse_bun_meta_edges(scanner, "", &mut root_edges) {
                        return false;
                    }
                    for (_, dep_name) in root_edges {
                        direct_roots.insert(dep_name);
                    }
                } else if !scanner.skip_value(2) {
                    return false;
                }
                if !scanner.skip_ws_and_comments() {
                    return false;
                }
                match scanner.peek() {
                    Some(b',') => scanner.pos += 1,
                    Some(b'}') => {
                        scanner.pos += 1;
                        return true;
                    }
                    _ => return false,
                }
            }
            _ => return false,
        }
    }
}

pub(crate) fn parse_bun_lock_graph(file: &ScannedFile) -> ParsedLockfile {
    let mut graph = ParsedLockfile::default();
    if file.content.len() > MAX_BUN_LOCK_BYTES {
        return graph;
    }
    let mut scanner = JsoncScanner::new(&file.content);
    if !scanner.skip_ws_and_comments() || scanner.peek() != Some(b'{') {
        return graph;
    }
    scanner.pos += 1;

    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();

    loop {
        if !scanner.skip_ws_and_comments() {
            break;
        }
        match scanner.peek() {
            Some(b'}') => {
                break;
            }
            Some(b'"') => {
                let key_name = match scanner.read_bounded_string(MAX_KEY_BYTES) {
                    BoundedStr::Valid(key, _) => Some(key),
                    BoundedStr::TooLong => None,
                    BoundedStr::Invalid => break,
                };
                if !scanner.skip_ws_and_comments() || scanner.peek() != Some(b':') {
                    break;
                }
                scanner.pos += 1;
                if key_name.as_deref() == Some("packages") {
                    if !parse_bun_packages_object(&mut scanner, &mut seen, &mut graph) {
                        break;
                    }
                } else if key_name.as_deref() == Some("workspaces") {
                    if !parse_bun_workspaces_object(&mut scanner, &mut graph.direct_roots) {
                        break;
                    }
                } else if !scanner.skip_value(1) {
                    break;
                }
                if !scanner.skip_ws_and_comments() {
                    break;
                }
                match scanner.peek() {
                    Some(b',') => scanner.pos += 1,
                    Some(b'}') => {
                        break;
                    }
                    _ => break,
                }
            }
            _ => break,
        }
    }
    graph
}

#[cfg(test)]
pub(crate) fn parse_bun_lock(file: &ScannedFile) -> Vec<ParsedDependency> {
    parse_bun_lock_graph(file).deps
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use uirapia_core::{Confidence, LineIndex, build_purl};

    use super::*;
    use crate::scan_workspace;

    fn mem_file(rel: &str, content: &str) -> ScannedFile {
        ScannedFile {
            abs_path: PathBuf::from(rel),
            rel_path: PathBuf::from(rel),
            content: content.to_string(),
            line_index: LineIndex::new(content),
        }
    }

    #[test]
    fn pnpm_v6_and_v9_parse_scoped_aliased_and_peer_packages_with_reachability() {
        let pnpm_v6 = "\
lockfileVersion: '6.0'

dependencies:
  '@grpc/grpc-js':
    specifier: ^1.14.0
    version: 1.14.0
  lodash:
    specifier: ^4.17.20
    version: 4.17.20

packages:

  /@grpc/grpc-js@1.14.0:
    resolution: {integrity: sha512-abc}

  /lodash@4.17.20(peer@1.0.0):
    resolution: {integrity: sha512-def}

  /local-pkg@link:../packages/local:
    resolution: {directory: ../packages/local}
";
        let app_ts = "import * as grpc from '@grpc/grpc-js';\nexport const g = grpc;\n";
        let files = vec![
            mem_file("pnpm-lock.yaml", pnpm_v6),
            mem_file("src/client.ts", app_ts),
        ];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 2);

        let grpc = findings
            .iter()
            .find(|f| f.message.contains("@grpc/grpc-js@1.14.0"));
        let lodash = findings
            .iter()
            .find(|f| f.message.contains("lodash@4.17.20"));
        assert_eq!(grpc.and_then(|f| f.reachable), Some(true));
        assert_eq!(grpc.map(|f| f.confidence), Some(Confidence::High));
        assert_eq!(grpc.map(|f| f.start.line.get()), Some(13));
        assert_eq!(lodash.and_then(|f| f.reachable), Some(false));
        assert_eq!(lodash.map(|f| f.confidence), Some(Confidence::Low));
        assert_eq!(lodash.map(|f| f.start.line.get()), Some(16));

        let pnpm_v9 = "\
lockfileVersion: '9.0'
packages:
  '@apollo/server@5.3.0':
    resolution: {integrity: sha512-xyz}
  lodash-alias@npm:lodash@4.17.20:
    resolution: {integrity: sha512-def}
snapshots:
  '@apollo/server@5.3.0(graphql@16.8.1)': {}
";
        let v9_deps = parse_pnpm_lock_yaml(&mem_file("pnpm-lock.yaml", pnpm_v9));
        assert_eq!(v9_deps.len(), 2);
        assert!(
            v9_deps
                .iter()
                .any(|d| d.name == "@apollo/server" && d.version == "5.3.0")
        );
        assert!(
            v9_deps
                .iter()
                .any(|d| d.name == "lodash" && d.version == "4.17.20")
        );
        let (_, _, purl) = build_purl("npm", "@grpc/grpc-js", None, "1.14.0", "pnpm-lock.yaml");
        assert_eq!(purl, "pkg:npm/%40grpc/grpc-js@1.14.0");
    }

    #[test]
    fn yarn_classic_v1_and_berry_v2_plus_parse_with_reachability_and_purls() {
        let yarn_v1 = "\
# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1

\"@grpc/grpc-js@^1.14.0\":
  version \"1.14.0\"
  resolved \"https://registry.yarnpkg.com/@grpc/grpc-js/-/grpc-js-1.14.0.tgz\"

lodash@^4.17.20, lodash@^4.17.21:
  version \"4.17.20\"

my-axios@npm:axios@^0.21.1:
  version \"0.27.2\"
";
        let src_js = "const grpc = require('@grpc/grpc-js');\nmodule.exports = grpc;\n";
        let files = vec![mem_file("yarn.lock", yarn_v1), mem_file("index.js", src_js)];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 3);
        let grpc = findings
            .iter()
            .find(|f| f.message.contains("@grpc/grpc-js@1.14.0"));
        let axios = findings.iter().find(|f| f.message.contains("axios@0.27.2"));
        assert_eq!(grpc.and_then(|f| f.reachable), Some(true));
        assert_eq!(grpc.map(|f| f.start.line.get()), Some(5));
        assert_eq!(axios.and_then(|f| f.reachable), Some(false));
        assert_eq!(axios.map(|f| f.start.line.get()), Some(12));

        let yarn_berry = "\
__metadata:
  version: 8
  cacheKey: 10

\"@apollo/server@npm:^5.3.0, @apollo/server@npm:^5.3.1\":
  version: 5.3.0
  resolution: \"@apollo/server@npm:5.3.0\"
  dependencies:
    graphql: \"npm:^16.8.0\"

\"lodash@patch:lodash@npm%3A4.17.20#~/.yarn/patches/lodash.patch\":
  version: 4.17.20
  resolution: \"lodash@patch:lodash@npm%3A4.17.20#~/.yarn/patches/lodash.patch\"

\"monorepo-root@workspace:.\":
  version: 0.0.0-use.local
  resolution: \"monorepo-root@workspace:.\"
";
        let berry_deps = parse_yarn_lock(&mem_file("yarn.lock", yarn_berry));
        assert_eq!(berry_deps.len(), 2);
        assert!(
            berry_deps
                .iter()
                .any(|d| d.name == "@apollo/server" && d.version == "5.3.0")
        );
        assert!(
            berry_deps
                .iter()
                .any(|d| d.name == "lodash" && d.version == "4.17.20")
        );
        let (_, _, purl) = build_purl("npm", "@apollo/server", None, "5.3.0", "yarn.lock");
        assert_eq!(purl, "pkg:npm/%40apollo/server@5.3.0");
    }

    const SAMPLE_BUN_LOCK: &str = r#"{
  // Leading JSONC comment: "ignored": ["evil@0.0.1"]
  "lockfileVersion": 1,
  "configVersion": 1,
  "workspaces": {
    "": {
      "name": "solid-playwright-app",
      "dependencies": {
        "@grpc/grpc-js": "^1.14.0",
        "lodash": "^4.17.20",
        "solid-js": "^1.9.3",
      },
      "devDependencies": {
        "@playwright/test": "^1.49.1",
      },
    },
    "packages/ui": {
      // Nested key named "packages" inside workspaces must be ignored
      "name": "@repo/ui",
      "packages": {
        "bogus": ["bogus@0.0.1"],
      },
    },
  },
  /* Multi-line block comment before packages
     "fake-pkg": ["fake-pkg@9.9.9"],
  */
  "trustedDependencies": ["esbuild",],
  "packages": {
    "@grpc/grpc-js": ["@grpc/grpc-js@1.14.0", "https://registry.npmjs.org/@grpc/grpc-js/-/grpc-js-1.14.0.tgz", { "dependencies": {} }, "sha512-abc",],
    /*/*/ "lodash": [
      "lodash@4.17.20",
      "https://example.com/*not-a-comment*/pkg.tgz",
      {
        "description": "escaped \" // /* inside string",
      },
      "sha512-def",
    ],
    "parent/lodash": ["lodash@4.17.19", "", {}, "sha512-nested"],
    "\u0040apollo/server": ["\u0040apollo/server@5.3.0", "", {}, "sha512-uni"],
    "my-axios": ["axios@0.27.2", "", {}, "sha512-alias"],
    "explicit-alias": ["explicit-alias@npm:xlsx@0.19.2", "", {}, "sha512-npm-alias"],
    "solid-js": ["solid-js@1.9.3", "", {}, "sha512-solid"],
    "@playwright/test": ["@playwright/test@1.49.1", "", {}, "sha512-pw"],
    "@repo/ui": ["@repo/ui@workspace:packages/ui"],
    "local-link": ["local-link@link:../local", "", {}, ""],
    "local-file": ["local-file@file:../file-pkg", "", {}, ""],
    "local-portal": ["local-portal@portal:../portal-pkg", "", {}, ""],
    "git-pkg": ["uWebSockets.js@github:uNetworking/uWebSockets.js#6609a88", "", {}, ""],
    "tarball-pkg": ["custom@https://example.com/custom-1.0.0.tgz", "", {}, ""],
    "local-dummy": ["dummy@0.0.0-use.local", "", {}, ""],
  },
}
"#;

    #[test]
    fn bun_lock_parses_jsonc_comments_trailing_commas_scoped_and_aliases() {
        let parsed = parse_bun_lock(&mem_file("bun.lock", SAMPLE_BUN_LOCK));
        let expected_pairs = [
            ("@grpc/grpc-js", "1.14.0"),
            ("lodash", "4.17.20"),
            ("lodash", "4.17.19"),
            ("@apollo/server", "5.3.0"),
            ("axios", "0.27.2"),
            ("xlsx", "0.19.2"),
            ("solid-js", "1.9.3"),
            ("@playwright/test", "1.49.1"),
        ];
        for (name, ver) in expected_pairs {
            assert!(parsed.iter().any(|d| d.name == name && d.version == ver));
        }
        for skipped in [
            "@repo/ui",
            "local-link",
            "local-file",
            "local-portal",
            "uWebSockets.js",
            "custom",
            "dummy",
            "bogus",
            "evil",
            "fake-pkg",
        ] {
            assert!(!parsed.iter().any(|d| d.name == skipped));
        }
        assert_eq!(parsed.len(), 8);
    }

    #[test]
    fn bun_lock_reachability_marks_imported_packages_and_exact_lines() {
        let app_tsx = "\
import * as grpc from '@grpc/grpc-js';
import { createSignal } from 'solid-js';
import { test } from '@playwright/test';
export { grpc, createSignal, test };
";
        let files = vec![
            mem_file("bun.lock", SAMPLE_BUN_LOCK),
            mem_file("src/app.tsx", app_tsx),
        ];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 6);
        let grpc = findings
            .iter()
            .find(|f| f.message.contains("@grpc/grpc-js@1.14.0"));
        let lodash = findings
            .iter()
            .find(|f| f.message.contains("lodash@4.17.20"));
        let axios = findings.iter().find(|f| f.message.contains("axios@0.27.2"));
        let xlsx = findings.iter().find(|f| f.message.contains("xlsx@0.19.2"));
        assert_eq!(grpc.and_then(|f| f.reachable), Some(true));
        assert_eq!(grpc.map(|f| f.confidence), Some(Confidence::High));
        assert_eq!(grpc.map(|f| f.start.line.get()), Some(30));
        assert_eq!(lodash.and_then(|f| f.reachable), Some(false));
        assert_eq!(lodash.map(|f| f.confidence), Some(Confidence::Low));
        assert_eq!(lodash.map(|f| f.start.line.get()), Some(32));
        assert_eq!(axios.and_then(|f| f.reachable), Some(false));
        assert_eq!(xlsx.and_then(|f| f.reachable), Some(false));

        let (_, _, purl) = build_purl("npm", "@grpc/grpc-js", None, "1.14.0", "bun.lock");
        assert_eq!(purl, "pkg:npm/%40grpc/grpc-js@1.14.0");
    }

    #[test]
    fn bun_lock_integrates_with_watch_plan_and_sbom_components() {
        let bun_lock = r#"{
  // SolidJS + Playwright workspace
  "lockfileVersion": 1,
  "packages": {
    "@grpc/grpc-js": ["@grpc/grpc-js@1.14.0", "", {}, "sha512-abc",],
    "lodash": ["lodash@4.17.20", "", {}, "sha512-def",],
    "solid-js": ["solid-js@1.9.3", "", {}, "sha512-solid",],
    "@playwright/test": ["@playwright/test@1.49.1", "", {}, "sha512-pw",],
    "web": ["web@workspace:apps/web"],
  },
}
"#;
        let files = vec![
            mem_file("bun.lock", bun_lock),
            mem_file(
                "src/app.tsx",
                "import * as grpc from '@grpc/grpc-js';\nimport { test } from '@playwright/test';\nexport { grpc, test };\n",
            ),
        ];

        let sbom_components = crate::collect_lockfile_components(&files);
        assert_eq!(sbom_components.len(), 4);
        assert!(
            sbom_components
                .iter()
                .any(|c| c.purl == "pkg:npm/%40playwright/test@1.49.1"
                    && c.manifest_paths == vec!["bun.lock".to_string()])
        );
        assert!(
            sbom_components
                .iter()
                .any(|c| c.purl == "pkg:npm/solid-js@1.9.3")
        );

        let expected = scan_workspace(&files, None).unwrap_or_default();
        let builder_res = crate::ScaWatchBuilder::new_with_inventory(None, true);
        assert!(builder_res.is_ok());
        if let Ok(mut builder) = builder_res {
            for f in &files {
                builder.ingest_lockfile(f);
            }
            let plan = builder.build();
            for f in &files {
                plan.observe_source_file(f);
            }
            let (watch_findings, sbom_report) = plan.finish_with_sbom();
            assert_eq!(watch_findings, expected);
            assert_eq!(sbom_report.components, sbom_components);
            assert!(
                sbom_report
                    .vulnerabilities
                    .iter()
                    .any(|v| v.purl == "pkg:npm/%40grpc/grpc-js@1.14.0" && v.reachable)
            );
            assert!(
                sbom_report
                    .vulnerabilities
                    .iter()
                    .any(|v| v.purl == "pkg:npm/lodash@4.17.20" && !v.reachable)
            );
        }
    }

    #[test]
    fn bun_lock_enforces_depth_key_and_malformed_input_bounds() {
        let bom_lock = "\u{feff}{\"packages\": {\"lodash\": [\"lodash@4.17.20\"]}}";
        assert_eq!(parse_bun_lock(&mem_file("bun.lock", bom_lock)).len(), 1);

        let oversized_file = format!(
            "{{\"packages\": {{\"lodash\": [\"lodash@4.17.20\"]}}}}{}",
            " ".repeat(MAX_BUN_LOCK_BYTES)
        );
        assert_eq!(
            parse_bun_lock(&mem_file("bun.lock", &oversized_file)).len(),
            0
        );

        let deep_open = "[".repeat(512);
        let deep_close = "]".repeat(512);
        let depth_bomb = format!(
            "{{\"workspaces\": {deep_open}{deep_close}, \"packages\": {{\"lodash\": [\"lodash@4.17.20\"]}}}}"
        );
        assert_eq!(parse_bun_lock(&mem_file("bun.lock", &depth_bomb)).len(), 0);

        let nested_tuple_bomb = format!(
            "{{\"packages\": {{\"lodash\": [\"lodash@4.17.20\", {deep_open}{deep_close}]}}}}"
        );
        assert_eq!(
            parse_bun_lock(&mem_file("bun.lock", &nested_tuple_bomb)).len(),
            0
        );

        let huge_key = "a".repeat(2048);
        let oversized_entry = format!(
            "{{\"packages\": {{\"{huge_key}\": [\"evil@1.0.0\"], \"oversized-spec\": [\"{huge_key}@1.0.0\"], \"lodash\": [\"lodash@4.17.20\"]}}}}"
        );
        let deps = parse_bun_lock(&mem_file("bun.lock", &oversized_entry));
        assert_eq!(deps.len(), 1);
        assert_eq!(deps.first().map(|d| d.name.as_str()), Some("lodash"));

        for hostile in [
            "",
            "#!/usr/bin/env bun\0binary-lockb",
            "{ \"packages\": { \"lodash\": [\"lodash@4.17.20\"",
            "{ /* unterminated comment \"packages\": { \"lodash\": [\"lodash@4.17.20\"] }",
            "{ \"packages\": \"not-an-object\" }",
            "{ \"packages\": { \"evil\": [\"../evil@1.0.0\"] } }",
        ] {
            assert_eq!(parse_bun_lock(&mem_file("bun.lock", hostile)).len(), 0);
        }
    }

    #[test]
    fn pnpm_parses_inline_empty_objects_and_v54_scoped_peer_deps() {
        let pnpm = "\
lockfileVersion: 5.4

packages:
  lodash@4.17.20: {}
  '@grpc/grpc-js@1.14.0': {}
  /@babel/plugin-transform-runtime/7.18.6_@babel+core@7.18.6:
    resolution: {integrity: sha512-abc}
  /eslint-plugin-react/7.31.11_eslint@8.28.0:
    resolution: {integrity: sha512-def}
";
        let deps = parse_pnpm_lock_yaml(&mem_file("pnpm-lock.yaml", pnpm));
        assert_eq!(deps.len(), 4, "got pnpm deps: {deps:?}");
        assert!(
            deps.iter()
                .any(|d| d.name == "lodash" && d.version == "4.17.20")
        );
        assert!(
            deps.iter()
                .any(|d| d.name == "@grpc/grpc-js" && d.version == "1.14.0")
        );
        assert!(
            deps.iter()
                .any(|d| d.name == "@babel/plugin-transform-runtime" && d.version == "7.18.6")
        );
        assert!(
            deps.iter()
                .any(|d| d.name == "eslint-plugin-react" && d.version == "7.31.11")
        );
    }

    #[test]
    fn pnpm_yarn_and_bun_edge_parsers_handle_indent_bounds_and_malformed_maps() {
        let pnpm = "\
lockfileVersion: '9.0'
snapshots:
  app@1.0.0:
    dependencies:
      lodash: 4.17.21
        nested-fake: 1.0.0
";
        let pnpm_graph = parse_pnpm_lock_yaml_graph(&mem_file("pnpm-lock.yaml", pnpm));
        assert!(
            pnpm_graph
                .edges
                .iter()
                .any(|(p, c)| p == "app" && c == "lodash")
        );
        assert!(!pnpm_graph.edges.iter().any(|(_, c)| c == "nested-fake"));

        let yarn = "\
app@^1.0.0:
  version \"1.0.0\"
  dependencies:
    lodash \"^4.17.21\"
      nested-fake \"1.0.0\"
";
        let yarn_graph = parse_yarn_lock_graph(&mem_file("yarn.lock", yarn));
        assert!(
            yarn_graph
                .edges
                .iter()
                .any(|(p, c)| p == "app" && c == "lodash")
        );
        assert!(!yarn_graph.edges.iter().any(|(_, c)| c == "nested-fake"));

        // Non-object value skipped cleanly leaving trailing comma.
        let mut s_non_obj = JsoncScanner::new("[\"x\"],");
        let mut keys = Vec::new();
        assert!(collect_bun_dep_map_keys(&mut s_non_obj, 1, |k| keys.push(k)));
        assert_eq!(keys, Vec::<String>::new());
        assert_eq!(s_non_obj.peek(), Some(b','));

        // Object without trailing comma returns true and stops at outer comma.
        let mut s_no_comma = JsoncScanner::new(r#"{"a":"1","b":"2"},"#);
        keys.clear();
        assert!(collect_bun_dep_map_keys(&mut s_no_comma, 1, |k| keys.push(k)));
        assert_eq!(keys, vec!["a", "b"]);
        assert_eq!(s_no_comma.peek(), Some(b','));

        // Unclosed comment after key and missing ':' both fail closed.
        let mut s_unclosed = JsoncScanner::new(r#"{"a" /* unclosed"#);
        assert!(!collect_bun_dep_map_keys(&mut s_unclosed, 1, |_| {}));
        let mut s_no_colon = JsoncScanner::new(r#"{"a" "1"}"#);
        assert!(!collect_bun_dep_map_keys(&mut s_no_colon, 1, |_| {}));
        let mut s_bad_sep = JsoncScanner::new(r#"{"a" x"1"}"#);
        assert!(!collect_bun_dep_map_keys(&mut s_bad_sep, 1, |_| {}));

        // Depth boundary: `skip_value(depth + 1)` rejects `[1]` when `depth + 1 == MAX_JSONC_DEPTH`
        // (`base_depth + stack.len() >= MAX_JSONC_DEPTH`) and accepts at `MAX_JSONC_DEPTH - 2`.
        let mut s_at_max = JsoncScanner::new(r#"{"a":[1]}"#);
        assert!(!collect_bun_dep_map_keys(
            &mut s_at_max,
            MAX_JSONC_DEPTH - 1,
            |_| {}
        ));
        let mut s_below_max = JsoncScanner::new(r#"{"a":[1]}"#);
        assert!(collect_bun_dep_map_keys(
            &mut s_below_max,
            MAX_JSONC_DEPTH - 2,
            |_| {}
        ));

        // Entry cap boundary via `_with_cap`.
        let mut s_exact_cap = JsoncScanner::new(r#"{"a":"1","b":"2"}"#);
        keys.clear();
        assert!(collect_bun_dep_map_keys_with_cap(
            &mut s_exact_cap,
            1,
            2,
            |k| keys.push(k)
        ));
        assert_eq!(keys, vec!["a", "b"]);
        let mut s_over_cap = JsoncScanner::new(r#"{"a":"1","b":"2","c":"3"}"#);
        assert!(!collect_bun_dep_map_keys_with_cap(
            &mut s_over_cap,
            1,
            2,
            |_| {}
        ));

        // `parse_bun_meta_edges`: non-object, empty object, populated object, and malformed keys.
        let mut edges = Vec::new();
        let mut m_null = JsoncScanner::new("null,");
        assert!(parse_bun_meta_edges(&mut m_null, "pkg", &mut edges));
        assert_eq!(edges, Vec::<(String, String)>::new());
        assert_eq!(m_null.peek(), Some(b','));

        let mut m_empty = JsoncScanner::new("{},");
        assert!(parse_bun_meta_edges(&mut m_empty, "pkg", &mut edges));
        assert_eq!(edges, Vec::<(String, String)>::new());
        assert_eq!(m_empty.peek(), Some(b','));

        let mut m_pop = JsoncScanner::new(r#"{"dependencies":{"child":"1.0.0"},"other":1},"#);
        assert!(parse_bun_meta_edges(&mut m_pop, "pkg", &mut edges));
        assert_eq!(edges, vec![("pkg".to_string(), "child".to_string())]);
        assert_eq!(m_pop.peek(), Some(b','));

        let mut m_unclosed = JsoncScanner::new(r#"{"dependencies" /*"#);
        assert!(!parse_bun_meta_edges(&mut m_unclosed, "pkg", &mut edges));
        let mut m_no_colon = JsoncScanner::new(r#"{"dependencies" {}}"#);
        assert!(!parse_bun_meta_edges(&mut m_no_colon, "pkg", &mut edges));
        let mut m_bad_sep = JsoncScanner::new(r#"{"dependencies" x{}}"#);
        assert!(!parse_bun_meta_edges(&mut m_bad_sep, "pkg", &mut edges));
    }
}
