// SPDX-License-Identifier: Apache-2.0

//! Bounded, zero-dependency parsers with `OSV.dev` origin classification (`ADR 0019`) for
//! `pnpm-lock.yaml` (`v5.4`–`v9`), `yarn.lock` (`Classic v1` & `Berry v2`–`v4`), and `bun.lock`
//! (`JSONC`).

use std::collections::{BTreeSet, HashMap};

use uirapia_core::{DependencyScope, ScannedFile, SourcePosition};

use crate::lockfiles::{
    MAX_LOCKFILE_DEPENDENCIES, OsvQueryEligibility, ParsedDependency, ParsedLockfile,
    propagate_graph_dependency_scopes, push_edge,
};

const MAX_KEY_BYTES: usize = 512;
const MAX_BUN_LOCK_BYTES: usize = 16 * 1024 * 1024;
const MAX_BUN_URL_BYTES: usize = 2_048;
const MAX_JSONC_DEPTH: usize = 64;
const MAX_INLINE_RESOLUTION_FIELDS: usize = 16;
const MAX_YARN_PROTOCOL_DEPTH: usize = 3;
const MAX_YARN_HEADER_SELECTORS: usize = 64;

const NON_PUBLIC_NPM_PROTOCOLS: &[&str] = &[
    "file:",
    "link:",
    "workspace:",
    "portal:",
    "git:",
    "git+",
    "github:",
    "gitlab:",
    "bitbucket:",
    "ssh:",
    "http:",
    "https:",
    "exec:",
    "path:",
];

pub(crate) fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

pub(crate) fn is_non_public_npm_protocol(raw: &str) -> bool {
    let trimmed = raw.trim();
    NON_PUBLIC_NPM_PROTOCOLS
        .iter()
        .any(|proto| starts_with_ignore_ascii_case(trimmed, proto))
}

pub(crate) fn classify_npm_registry_url(raw_url: &str) -> (OsvQueryEligibility, Option<String>) {
    let trimmed = raw_url.trim();
    let Some((host, port, _path)) = uirapia_core::parse_https_url_host_port_path(trimmed) else {
        return (OsvQueryEligibility::NonPublicLocalOrPrivate, None);
    };
    if port.is_none() && matches!(host.as_str(), "registry.npmjs.org" | "registry.yarnpkg.com") {
        (OsvQueryEligibility::VerifiedPublic, None)
    } else {
        (
            OsvQueryEligibility::NonPublicLocalOrPrivate,
            Some(trimmed.to_string()),
        )
    }
}

const fn eligibility_rank(eligibility: OsvQueryEligibility) -> u8 {
    match eligibility {
        OsvQueryEligibility::UnknownOrigin => 0,
        OsvQueryEligibility::NonPublicLocalOrPrivate => 1,
        OsvQueryEligibility::VerifiedPublic => 2,
    }
}

pub(crate) fn merge_dep_origin(
    existing: &mut ParsedDependency,
    new_elig: OsvQueryEligibility,
    new_url: Option<String>,
    new_extra_urls: Vec<String>,
) {
    if eligibility_rank(new_elig) > eligibility_rank(existing.osv_eligibility) {
        existing.osv_eligibility = new_elig;
        existing.registry_url = new_url;
        existing.extra_registry_urls = new_extra_urls;
    } else if new_elig == OsvQueryEligibility::NonPublicLocalOrPrivate
        && existing.osv_eligibility == OsvQueryEligibility::NonPublicLocalOrPrivate
        && existing.registry_url.is_none()
        && new_url.is_some()
    {
        existing.registry_url = new_url;
        existing.extra_registry_urls = new_extra_urls;
    }
}

pub(crate) fn upsert_parsed_dep(
    seen: &mut HashMap<(String, String), usize>,
    deps: &mut Vec<ParsedDependency>,
    dep: ParsedDependency,
) {
    let key = (dep.name.clone(), dep.version.clone());
    if let Some(&idx) = seen.get(&key) {
        if let Some(existing) = deps.get_mut(idx) {
            merge_dep_origin(
                existing,
                dep.osv_eligibility,
                dep.registry_url,
                dep.extra_registry_urls,
            );
            existing.dependency_scope =
                DependencyScope::merge_opt(existing.dependency_scope, dep.dependency_scope);
        }
        return;
    }
    if deps.len() >= MAX_LOCKFILE_DEPENDENCIES {
        return;
    }
    let idx = deps.len();
    seen.insert(key, idx);
    deps.push(dep);
}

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

#[derive(Debug, Clone, PartialEq, Eq)]
enum PnpmKeyParse {
    Registry { name: String, version: String },
    NonPublic { name: Option<String> },
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PnpmSection {
    None,
    Importers,
    Packages,
    Snapshots,
}

fn split_pnpm_name_and_version(spec: &str, depth: usize) -> PnpmKeyParse {
    if depth >= 2 {
        return PnpmKeyParse::Invalid;
    }
    let clean = spec.split('(').next().unwrap_or(spec).trim();
    let search_start = if clean.starts_with('@') {
        let Some(idx) = clean.find('/').map(|i| i + 1) else {
            return PnpmKeyParse::Invalid;
        };
        idx
    } else {
        0
    };
    let Some(tail) = clean.get(search_start..) else {
        return PnpmKeyParse::Invalid;
    };

    let (raw_name, raw_ver) = match (tail.find('@'), tail.find('/')) {
        (Some(rel_at), Some(rel_slash)) if rel_slash < rel_at => {
            let slash_pos = search_start + rel_slash;
            let (Some(lhs), Some(rhs)) = (clean.get(..slash_pos), clean.get(slash_pos + 1..))
            else {
                return PnpmKeyParse::Invalid;
            };
            (lhs, rhs)
        }
        (Some(rel_at), _) => {
            let at_pos = search_start + rel_at;
            let (Some(lhs), Some(rhs)) = (clean.get(..at_pos), clean.get(at_pos + 1..)) else {
                return PnpmKeyParse::Invalid;
            };
            if starts_with_ignore_ascii_case(rhs, "npm:") {
                let Some(aliased) = rhs.get(4..) else {
                    return PnpmKeyParse::Invalid;
                };
                return split_pnpm_name_and_version(aliased, depth + 1);
            }
            if is_non_public_npm_protocol(rhs) {
                return PnpmKeyParse::NonPublic {
                    name: is_valid_npm_pkg_name(lhs).then(|| lhs.to_string()),
                };
            }
            (lhs, rhs)
        }
        (None, Some(rel_slash)) => {
            let slash_pos = search_start + rel_slash;
            let (Some(lhs), Some(rhs)) = (clean.get(..slash_pos), clean.get(slash_pos + 1..))
            else {
                return PnpmKeyParse::Invalid;
            };
            (lhs, rhs)
        }
        (None, None) => return PnpmKeyParse::Invalid,
    };

    if !is_valid_npm_pkg_name(raw_name) {
        return PnpmKeyParse::Invalid;
    }
    let ver_no_peers = raw_ver.split('_').next().unwrap_or(raw_ver);
    match clean_semver_token(ver_no_peers) {
        Some(version) => PnpmKeyParse::Registry {
            name: raw_name.to_string(),
            version,
        },
        None => PnpmKeyParse::Invalid,
    }
}

fn parse_pnpm_package_key(raw_key: &str) -> PnpmKeyParse {
    let unquoted = strip_matching_quotes(raw_key);
    if unquoted.is_empty()
        || unquoted.len() > MAX_KEY_BYTES
        || unquoted.starts_with(['&', '*'])
        || unquoted.chars().any(char::is_control)
    {
        return PnpmKeyParse::Invalid;
    }
    let trimmed = unquoted.strip_prefix('/').unwrap_or(unquoted);
    if is_non_public_npm_protocol(trimmed) {
        return PnpmKeyParse::NonPublic { name: None };
    }
    split_pnpm_name_and_version(trimmed, 0)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum PnpmScopeFlag {
    #[default]
    Unset,
    Optional,
    Dev,
}

#[derive(Debug, Default)]
struct PendingPnpmEntry {
    name: Option<String>,
    version: Option<String>,
    line: usize,
    key_non_public: bool,
    has_private_resolution: bool,
    resolution_malformed: bool,
    tarball_url: Option<String>,
    scope_flag: PnpmScopeFlag,
}

fn strip_yaml_inline_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        match quote {
            Some(b'"') => {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    quote = None;
                }
            }
            Some(_) => {
                if b == b'\'' {
                    quote = None;
                }
            }
            None => {
                if b == b'#'
                    && i > 0
                    && bytes
                        .get(i - 1)
                        .is_some_and(|prev| matches!(prev, b' ' | b'\t'))
                {
                    return raw.get(..i).unwrap_or(raw).trim_end();
                }
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                }
            }
        }
    }
    raw.trim_end()
}

fn split_yaml_kv_colon(seg: &str) -> Option<(&str, &str)> {
    let bytes = seg.as_bytes();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        match quote {
            Some(b'"') => {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    quote = None;
                }
            }
            Some(_) => {
                if b == b'\'' {
                    quote = None;
                }
            }
            None => {
                if b == b':' {
                    return Some((seg.get(..idx)?, seg.get(idx + 1..)?));
                }
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                }
            }
        }
    }
    None
}

fn push_yaml_flow_kv(entries: &mut Vec<(String, String)>, seg: &str) -> Option<()> {
    if entries.len() >= MAX_INLINE_RESOLUTION_FIELDS {
        return None;
    }
    let (raw_k, raw_v) = split_yaml_kv_colon(seg)?;
    let key = strip_matching_quotes(raw_k);
    if key.is_empty() {
        return None;
    }
    entries.push((key.to_string(), strip_matching_quotes(raw_v).to_string()));
    Some(())
}

fn parse_yaml_inline_flow_map(raw: &str) -> Option<Vec<(String, String)>> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with('{') && trimmed.ends_with('}')) {
        return None;
    }
    let inner = trimmed.get(1..trimmed.len() - 1)?.trim();
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let mut entries = Vec::new();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut nesting = 0usize;
    let mut seg_start = 0usize;
    for (idx, &b) in inner.as_bytes().iter().enumerate() {
        match quote {
            Some(b'"') => {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    quote = None;
                }
            }
            Some(_) => {
                if b == b'\'' {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'{' | b'[' => nesting = nesting.saturating_add(1),
                b'}' | b']' => {
                    if nesting == 0 {
                        return None;
                    }
                    nesting -= 1;
                }
                b',' if nesting == 0 => {
                    let seg = inner.get(seg_start..idx)?.trim();
                    push_yaml_flow_kv(&mut entries, seg)?;
                    seg_start = idx + 1;
                }
                _ => {}
            },
        }
    }
    if quote.is_some() || nesting != 0 {
        return None;
    }
    let tail = inner.get(seg_start..)?.trim();
    if !tail.is_empty() {
        push_yaml_flow_kv(&mut entries, tail)?;
    }
    Some(entries)
}

fn apply_pnpm_resolution_field(entry: &mut PendingPnpmEntry, key: &str, val: &str) {
    match key {
        "directory" | "repo" => {
            if !val.is_empty() {
                entry.has_private_resolution = true;
            }
        }
        "type" => {
            if !val.is_empty() && !val.eq_ignore_ascii_case("tarball") {
                entry.has_private_resolution = true;
            }
        }
        "tarball" => {
            if entry.tarball_url.is_some() {
                entry.has_private_resolution = true;
            } else {
                entry.tarball_url = Some(val.to_string());
            }
        }
        _ => {}
    }
}

fn classify_pnpm_entry(entry: &PendingPnpmEntry) -> (OsvQueryEligibility, Option<String>) {
    if entry.key_non_public || entry.has_private_resolution || entry.resolution_malformed {
        return (OsvQueryEligibility::NonPublicLocalOrPrivate, None);
    }
    if let Some(url) = entry.tarball_url.as_deref() {
        return classify_npm_registry_url(url);
    }
    (OsvQueryEligibility::UnknownOrigin, None)
}

fn flush_pnpm_entry(
    pending: &mut Option<PendingPnpmEntry>,
    seen: &mut HashMap<(String, String), usize>,
    out: &mut Vec<ParsedDependency>,
) {
    let Some(entry) = pending.take() else {
        return;
    };
    let (osv_eligibility, registry_url) = classify_pnpm_entry(&entry);
    let dependency_scope = match entry.scope_flag {
        PnpmScopeFlag::Dev => Some(DependencyScope::Dev),
        PnpmScopeFlag::Optional => Some(DependencyScope::Optional),
        PnpmScopeFlag::Unset => None,
    };
    if let (Some(name), Some(version)) = (entry.name, entry.version)
        && is_valid_npm_pkg_name(&name)
    {
        upsert_parsed_dep(
            seen,
            out,
            ParsedDependency {
                name,
                osv_package: None,
                version,
                ecosystem: "npm",
                pos: SourcePosition::from_1_based(entry.line, 1),
                osv_eligibility,
                registry_url,
                extra_registry_urls: Vec::new(),
                dependency_scope,
            },
        );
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
    root_dep_scope: &mut Option<DependencyScope>,
    direct_roots: &mut BTreeSet<String>,
    scoped_roots: &mut Vec<(DependencyScope, Vec<String>)>,
) {
    if let Some(after2) = raw_line.strip_prefix("  ")
        && !after2.starts_with([' ', '\t'])
    {
        let key = after2.split(':').next().unwrap_or("").trim();
        *in_root_importer = key == "." || key == "'.'" || key == "\".\"";
        *root_dep_scope = None;
    } else if *in_root_importer
        && let Some(after4) = raw_line.strip_prefix("    ")
        && !after4.starts_with([' ', '\t'])
    {
        let key = after4.split(':').next().unwrap_or("").trim();
        *root_dep_scope = match key {
            "dependencies" => Some(DependencyScope::Prod),
            "devDependencies" => Some(DependencyScope::Dev),
            "optionalDependencies" => Some(DependencyScope::Optional),
            _ => None,
        };
    } else if let Some(scope) = *root_dep_scope
        && let Some(after6) = raw_line.strip_prefix("      ")
        && !after6.starts_with([' ', '\t'])
        && let Some(raw_dep) = extract_pnpm_mapping_key(after6)
    {
        let dep = strip_matching_quotes(raw_dep);
        if is_valid_npm_pkg_name(dep) {
            direct_roots.insert(dep.to_string());
            scoped_roots.push((scope, vec![dep.to_string()]));
        }
    }
}

fn handle_pnpm_entry_field(
    section: PnpmSection,
    after4: &str,
    line_no: usize,
    cur: &mut PendingPnpmEntry,
    in_pkg_deps: &mut bool,
    in_pkg_resolution: &mut bool,
) {
    let Some((k, v)) = after4.split_once(':') else {
        return;
    };
    let key = k.trim();
    let val = strip_yaml_inline_comment(v).trim();
    *in_pkg_deps = matches!(key, "dependencies" | "optionalDependencies");
    *in_pkg_resolution = section == PnpmSection::Packages && key == "resolution" && val.is_empty();
    if key == "dev" && val.eq_ignore_ascii_case("true") {
        cur.scope_flag = PnpmScopeFlag::Dev;
    } else if key == "optional"
        && val.eq_ignore_ascii_case("true")
        && cur.scope_flag != PnpmScopeFlag::Dev
    {
        cur.scope_flag = PnpmScopeFlag::Optional;
    } else if section == PnpmSection::Packages && key == "resolution" && !val.is_empty() {
        match parse_yaml_inline_flow_map(val) {
            Some(fields) => {
                for (rk, rv) in fields {
                    apply_pnpm_resolution_field(cur, &rk, &rv);
                }
            }
            None => cur.resolution_malformed = true,
        }
    } else if key == "name" && cur.name.is_none() {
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
}

fn start_pnpm_entry(raw_key: &str, line_no: usize) -> Option<PendingPnpmEntry> {
    match parse_pnpm_package_key(raw_key) {
        PnpmKeyParse::Registry { name, version } => Some(PendingPnpmEntry {
            name: Some(name),
            version: Some(version),
            line: line_no,
            ..PendingPnpmEntry::default()
        }),
        PnpmKeyParse::NonPublic { name } => Some(PendingPnpmEntry {
            name,
            key_non_public: true,
            ..PendingPnpmEntry::default()
        }),
        PnpmKeyParse::Invalid => None,
    }
}

pub(crate) fn parse_pnpm_lock_yaml_graph(file: &ScannedFile) -> ParsedLockfile {
    let mut graph = ParsedLockfile::default();
    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    let mut section = PnpmSection::None;
    let mut in_root_importer = false;
    let mut root_dep_scope: Option<DependencyScope> = None;
    let mut scoped_roots: Vec<(DependencyScope, Vec<String>)> = Vec::new();
    let mut in_pkg_deps = false;
    let mut in_pkg_resolution = false;
    let mut pending: Option<PendingPnpmEntry> = None;

    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with([' ', '\t']) {
            flush_pnpm_entry(&mut pending, &mut seen, &mut graph.deps);
            let header = strip_yaml_inline_comment(trimmed).trim();
            section = match header {
                "importers:" => PnpmSection::Importers,
                "packages:" => PnpmSection::Packages,
                "snapshots:" => PnpmSection::Snapshots,
                _ => PnpmSection::None,
            };
            in_root_importer = false;
            root_dep_scope = None;
            in_pkg_deps = false;
            in_pkg_resolution = false;
            continue;
        }
        if section == PnpmSection::Importers {
            handle_pnpm_importer_line(
                raw_line,
                &mut in_root_importer,
                &mut root_dep_scope,
                &mut graph.direct_roots,
                &mut scoped_roots,
            );
            continue;
        }
        if !matches!(section, PnpmSection::Packages | PnpmSection::Snapshots) {
            continue;
        }

        if let Some(after2) = raw_line.strip_prefix("  ")
            && !after2.starts_with([' ', '\t'])
        {
            flush_pnpm_entry(&mut pending, &mut seen, &mut graph.deps);
            in_pkg_deps = false;
            in_pkg_resolution = false;
            if let Some(raw_key) = extract_pnpm_mapping_key(after2) {
                pending = start_pnpm_entry(raw_key, line_no);
            }
        } else if let Some(after4) = raw_line.strip_prefix("    ")
            && !after4.starts_with([' ', '\t'])
            && let Some(cur) = pending.as_mut()
        {
            handle_pnpm_entry_field(
                section,
                after4,
                line_no,
                cur,
                &mut in_pkg_deps,
                &mut in_pkg_resolution,
            );
        } else if let Some(after6) = raw_line.strip_prefix("      ")
            && !after6.starts_with([' ', '\t'])
        {
            if in_pkg_resolution && let Some(cur) = pending.as_mut() {
                let clean = strip_yaml_inline_comment(after6).trim();
                if let Some((rk, rv)) = split_yaml_kv_colon(clean) {
                    apply_pnpm_resolution_field(
                        cur,
                        strip_matching_quotes(rk),
                        strip_matching_quotes(rv),
                    );
                }
            } else if in_pkg_deps
                && let Some(parent) = pending.as_ref().and_then(|p| p.name.as_deref())
                && let Some((raw_child, _)) = after6.split_once(':')
            {
                let child = strip_matching_quotes(raw_child);
                if is_valid_npm_pkg_name(child) {
                    push_edge(&mut graph.edges, parent, child);
                }
            }
        }
    }

    flush_pnpm_entry(&mut pending, &mut seen, &mut graph.deps);
    propagate_graph_dependency_scopes(&mut graph, &scoped_roots);
    graph
}

#[cfg(test)]
pub(crate) fn parse_pnpm_lock_yaml(file: &ScannedFile) -> Vec<ParsedDependency> {
    parse_pnpm_lock_yaml_graph(file).deps
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_ascii_bounded(raw: &str) -> Option<String> {
    if raw.len() > MAX_KEY_BYTES {
        return None;
    }
    let mut iter = raw.as_bytes().iter().copied();
    let mut out = String::with_capacity(raw.len());
    while let Some(b) = iter.next() {
        if b == b'%' {
            let hi = hex_nibble(iter.next()?)?;
            let lo = hex_nibble(iter.next()?)?;
            let decoded = hi * 16 + lo;
            if !(0x21..=0x7E).contains(&decoded) {
                return None;
            }
            out.push(decoded as char);
        } else if (0x21..=0x7E).contains(&b) {
            out.push(b as char);
        } else {
            return None;
        }
    }
    Some(out)
}

fn is_berry_resolution_public_npm(rhs_spec: &str, depth: usize) -> bool {
    if depth > MAX_YARN_PROTOCOL_DEPTH {
        return false;
    }
    let trimmed = rhs_spec.trim();
    if starts_with_ignore_ascii_case(trimmed, "npm:") {
        let after = trimmed.get(4..).unwrap_or("");
        if after.is_empty() {
            return false;
        }
        return match find_npm_name_and_rest(after) {
            Some((_, inner_rhs)) => !is_yarn_spec_non_public(inner_rhs, depth + 1),
            None => !is_non_public_npm_protocol(after) && !after.contains('/'),
        };
    }
    if starts_with_ignore_ascii_case(trimmed, "patch:") {
        let after = trimmed.get(6..).unwrap_or("");
        let before_hash = after.split('#').next().unwrap_or(after);
        let Some(decoded) = percent_decode_ascii_bounded(before_hash) else {
            return false;
        };
        let Some((_, inner_rhs)) = find_npm_name_and_rest(&decoded) else {
            return false;
        };
        return is_berry_resolution_public_npm(inner_rhs, depth + 1);
    }
    if starts_with_ignore_ascii_case(trimmed, "virtual:") {
        let after = trimmed.get(8..).unwrap_or("");
        let Some((_, inner_proto)) = after.split_once('#') else {
            return false;
        };
        return is_berry_resolution_public_npm(inner_proto, depth + 1);
    }
    false
}

fn is_yarn_spec_non_public(rhs_spec: &str, depth: usize) -> bool {
    if depth > MAX_YARN_PROTOCOL_DEPTH {
        return true;
    }
    let trimmed = rhs_spec.trim();
    if starts_with_ignore_ascii_case(trimmed, "npm:")
        || starts_with_ignore_ascii_case(trimmed, "patch:")
        || starts_with_ignore_ascii_case(trimmed, "virtual:")
    {
        return !is_berry_resolution_public_npm(trimmed, depth);
    }
    is_non_public_npm_protocol(trimmed) || trimmed.contains('/')
}

fn parse_yarn_header(raw_header: &str) -> Option<(String, bool)> {
    let mut selectors = raw_header.split(',');
    let first_selector = selectors.next()?.trim().trim_matches(['"', '\'', ' ']);
    if first_selector.is_empty() || first_selector.len() > MAX_KEY_BYTES {
        return None;
    }
    let (lhs_name, rhs_spec) = find_npm_name_and_rest(first_selector)?;
    let resolved = if starts_with_ignore_ascii_case(rhs_spec, "npm:") {
        let after_npm = rhs_spec.get(4..).unwrap_or("");
        find_npm_name_and_rest(after_npm).map_or_else(
            || lhs_name.to_string(),
            |(real_pkg, _)| real_pkg.to_string(),
        )
    } else if starts_with_ignore_ascii_case(rhs_spec, "patch:") {
        let after_patch = rhs_spec.get(6..).unwrap_or("");
        let before_hash = after_patch.split('#').next().unwrap_or(after_patch);
        let decoded = percent_decode_ascii_bounded(before_hash);
        decoded
            .as_deref()
            .and_then(find_npm_name_and_rest)
            .map_or_else(
                || lhs_name.to_string(),
                |(real_pkg, _)| real_pkg.to_string(),
            )
    } else {
        lhs_name.to_string()
    };
    if !is_valid_npm_pkg_name(&resolved) {
        return None;
    }
    let mut header_non_public = is_yarn_spec_non_public(rhs_spec, 0);
    let mut count = 1usize;
    for extra in selectors {
        count += 1;
        if count > MAX_YARN_HEADER_SELECTORS {
            header_non_public = true;
            break;
        }
        let sel = extra.trim().trim_matches(['"', '\'', ' ']);
        if sel.is_empty() || sel.len() > MAX_KEY_BYTES {
            header_non_public = true;
            continue;
        }
        if find_npm_name_and_rest(sel).is_none_or(|(_, rhs)| is_yarn_spec_non_public(rhs, 0)) {
            header_non_public = true;
        }
    }
    Some((resolved, header_non_public))
}

#[derive(Debug)]
struct PendingYarnEntry {
    name: String,
    version: Option<(String, usize)>,
    header_non_public: bool,
    classic_resolved: Option<String>,
    classic_resolved_conflict: bool,
    berry_resolution_non_public: bool,
}

fn classify_yarn_entry(entry: &PendingYarnEntry) -> (OsvQueryEligibility, Option<String>) {
    if entry.header_non_public
        || entry.berry_resolution_non_public
        || entry.classic_resolved_conflict
    {
        return (OsvQueryEligibility::NonPublicLocalOrPrivate, None);
    }
    if let Some(url) = entry.classic_resolved.as_deref() {
        return classify_npm_registry_url(url);
    }
    (OsvQueryEligibility::UnknownOrigin, None)
}

fn flush_yarn_entry(
    pending: &mut Option<PendingYarnEntry>,
    seen: &mut HashMap<(String, String), usize>,
    out: &mut Vec<ParsedDependency>,
) {
    let Some(entry) = pending.take() else {
        return;
    };
    let (osv_eligibility, registry_url) = classify_yarn_entry(&entry);
    if let Some((version, line)) = entry.version {
        upsert_parsed_dep(
            seen,
            out,
            ParsedDependency {
                name: entry.name,
                osv_package: None,
                version,
                ecosystem: "npm",
                pos: SourcePosition::from_1_based(line, 1),
                osv_eligibility,
                registry_url,
                extra_registry_urls: Vec::new(),
                dependency_scope: None,
            },
        );
    }
}

pub(crate) fn parse_yarn_lock_graph(file: &ScannedFile) -> ParsedLockfile {
    let mut graph = ParsedLockfile::default();
    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    let mut pending: Option<PendingYarnEntry> = None;
    let mut in_deps = false;

    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with([' ', '\t']) {
            flush_yarn_entry(&mut pending, &mut seen, &mut graph.deps);
            in_deps = false;
            if trimmed == "__metadata:" {
                continue;
            }
            if let Some(header) = trimmed.strip_suffix(':')
                && let Some((name, header_non_public)) = parse_yarn_header(header)
            {
                pending = Some(PendingYarnEntry {
                    name,
                    version: None,
                    header_non_public,
                    classic_resolved: None,
                    classic_resolved_conflict: false,
                    berry_resolution_non_public: false,
                });
            }
            continue;
        }

        let Some(cur) = pending.as_mut() else {
            continue;
        };
        if in_deps
            && let Some(after4) = raw_line.strip_prefix("    ")
            && !after4.starts_with([' ', '\t'])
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
                push_edge(&mut graph.edges, &cur.name, child);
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
        if let Some(raw_val) = field.strip_prefix("resolved ") {
            let url = strip_matching_quotes(raw_val);
            if cur.classic_resolved.is_some() {
                cur.classic_resolved_conflict = true;
            } else {
                cur.classic_resolved = Some(url.to_string());
            }
        } else if let Some(raw_val) = field.strip_prefix("resolution:") {
            let res = strip_matching_quotes(raw_val);
            if find_npm_name_and_rest(res)
                .is_none_or(|(_, rhs)| !is_berry_resolution_public_npm(rhs, 0))
            {
                cur.berry_resolution_non_public = true;
            }
        } else if let Some(raw_val) = field
            .strip_prefix("version ")
            .or_else(|| field.strip_prefix("version:"))
            && let Some(clean_ver) = clean_semver_token(raw_val)
        {
            cur.version = Some((clean_ver, line_no));
        }
    }

    flush_yarn_entry(&mut pending, &mut seen, &mut graph.deps);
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
    if starts_with_ignore_ascii_case(rhs_spec, "npm:") {
        return parse_bun_package_spec(rhs_spec.get(4..)?, depth + 1);
    }
    // `clean_semver_token` below rejects all non-registry protocol prefixes (`file:`, `link:`,
    // `workspace:`, `portal:`, `git:`, `git+`, `github:`, `http:`, `https:`, `patch:`, etc.) and `/`.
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

fn parse_bun_meta_edges_scoped(
    scanner: &mut JsoncScanner<'_>,
    parent: &str,
    include_dev: bool,
    edges: &mut Vec<(String, String)>,
    scoped_out: Option<&mut Vec<(DependencyScope, Vec<String>)>>,
) -> bool {
    if !scanner.skip_ws_and_comments() {
        return false;
    }
    if scanner.peek() != Some(b'{') {
        return scanner.skip_value(3);
    }
    let mut scoped_slot = scoped_out;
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
                let dep_scope = match scanner.read_bounded_string(MAX_KEY_BYTES) {
                    BoundedStr::Valid(k, _) => match k.as_str() {
                        "dependencies" => Some(DependencyScope::Prod),
                        "optionalDependencies" | "peerDependencies" => {
                            Some(DependencyScope::Optional)
                        }
                        "devDependencies" if include_dev => Some(DependencyScope::Dev),
                        _ => None,
                    },
                    BoundedStr::TooLong => None,
                    BoundedStr::Invalid => return false,
                };
                if !scanner.skip_ws_and_comments() || scanner.peek() != Some(b':') {
                    return false;
                }
                scanner.pos += 1;
                if let Some(scope) = dep_scope {
                    let mut names = Vec::new();
                    if !collect_bun_dep_map_keys(scanner, 4, |child| {
                        push_edge(edges, parent, &child);
                        names.push(child);
                    }) {
                        return false;
                    }
                    if let Some(out) = scoped_slot.as_deref_mut()
                        && !names.is_empty()
                    {
                        out.push((scope, names));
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

fn parse_bun_meta_edges(
    scanner: &mut JsoncScanner<'_>,
    parent: &str,
    edges: &mut Vec<(String, String)>,
) -> bool {
    parse_bun_meta_edges_scoped(scanner, parent, false, edges, None)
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

fn read_bun_tuple_origin(
    scanner: &mut JsoncScanner<'_>,
) -> Option<(OsvQueryEligibility, Option<String>)> {
    if scanner.peek() == Some(b'"') {
        match scanner.read_bounded_string(MAX_BUN_URL_BYTES) {
            BoundedStr::Valid(url, _) => {
                if url.is_empty() {
                    Some((OsvQueryEligibility::UnknownOrigin, None))
                } else {
                    Some(classify_npm_registry_url(&url))
                }
            }
            BoundedStr::TooLong => Some((OsvQueryEligibility::NonPublicLocalOrPrivate, None)),
            BoundedStr::Invalid => None,
        }
    } else if scanner.skip_value(3) {
        Some((OsvQueryEligibility::NonPublicLocalOrPrivate, None))
    } else {
        None
    }
}

fn parse_bun_package_tuple(
    scanner: &mut JsoncScanner<'_>,
    valid_key: Option<&str>,
    seen: &mut HashMap<(String, String), usize>,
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
            let mut origin = (OsvQueryEligibility::UnknownOrigin, None);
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
                        if elem_idx == 1 {
                            let Some(parsed_origin) = read_bun_tuple_origin(scanner) else {
                                return false;
                            };
                            origin = parsed_origin;
                        } else if elem_idx == 2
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
                && let Some((name, version, line)) = parsed_dep
            {
                upsert_parsed_dep(
                    seen,
                    &mut graph.deps,
                    ParsedDependency {
                        name,
                        osv_package: None,
                        version,
                        ecosystem: "npm",
                        pos: SourcePosition::from_1_based(line, 1),
                        osv_eligibility: origin.0,
                        registry_url: origin.1,
                        extra_registry_urls: Vec::new(),
                        dependency_scope: None,
                    },
                );
            }
            true
        }
        Some(_) => scanner.skip_container_loop(vec![JsoncFrame::ArrValOrEnd], 2),
        None => false,
    }
}

fn parse_bun_packages_object(
    scanner: &mut JsoncScanner<'_>,
    seen: &mut HashMap<(String, String), usize>,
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
    scoped_roots: &mut Vec<(DependencyScope, Vec<String>)>,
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
                    if !parse_bun_meta_edges_scoped(
                        scanner,
                        "",
                        true,
                        &mut root_edges,
                        Some(scoped_roots),
                    ) {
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

    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    let mut scoped_roots: Vec<(DependencyScope, Vec<String>)> = Vec::new();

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
                    if !parse_bun_workspaces_object(
                        &mut scanner,
                        &mut graph.direct_roots,
                        &mut scoped_roots,
                    ) {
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
    propagate_graph_dependency_scopes(&mut graph, &scoped_roots);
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

    #[test]
    fn pnpm_classifies_flow_block_resolutions_pending_leak_and_snapshots_order() {
        let pnpm = "\
lockfileVersion: '9.0'
snapshots:
  snap-before-priv@1.0.0: {}
  snap-spoof@1.0.0:
    resolution: {tarball: https://registry.npmjs.org/snap-spoof/-/snap-spoof-1.0.0.tgz}
packages:
  pub-inline@1.0.0:
    resolution: {integrity: sha512-a, tarball: 'https://registry.npmjs.org/pub-inline/-/pub-inline-1.0.0.tgz'}
  pub-block@1.0.0:
    resolution:
      type: tarball
      tarball: https://registry.yarnpkg.com/pub-block/-/pub-block-1.0.0.tgz#frag
  mirror-pkg@1.0.0:
    resolution: {tarball: 'https://artifactory.corp.example/api/npm/a,b/mirror.tgz'} # trailing comment
  dir-inline@1.0.0:
    resolution: {type: directory, directory: ../local}
  git-block@1.0.0:
    resolution:
      type: git
      repo: https://git.corp.example/acme/lib.git
  dup-tarball@1.0.0:
    resolution: {tarball: https://registry.npmjs.org/a.tgz, tarball: https://evil.example/b.tgz}
  bad-flow@1.0.0:
    resolution: {tarball: https://registry.npmjs.org/a.tgz
  snap-before-priv@1.0.0:
    resolution: {directory: ../private}
  snap-spoof@1.0.0:
    resolution: {type: git}
  plain-pkg@1.0.0:
    resolution: {integrity: sha512-ok}
  &anchor-invalid:
    name: leaked-anchor
    version: 1.0.0
  local-at@file:../local:
    name: local-at
    version: 1.2.3
  http-at@https://corp.example/http-at.tgz:
    version: 2.3.4
  alias-priv@npm:real-priv@git+https://corp.example/repo.git:
    version: 3.4.5
";
        let deps = parse_pnpm_lock_yaml(&mem_file("pnpm-lock.yaml", pnpm));
        let find = |name: &str| deps.iter().find(|d| d.name == name);
        assert!(find("leaked-anchor").is_none(), "pending leak: {deps:?}");
        assert_eq!(
            find("pub-inline").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
        assert_eq!(
            find("pub-block").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
        assert_eq!(
            find("mirror-pkg").and_then(|d| d.registry_url.as_deref()),
            Some("https://artifactory.corp.example/api/npm/a,b/mirror.tgz")
        );
        for blocked in [
            "dir-inline",
            "git-block",
            "dup-tarball",
            "bad-flow",
            "snap-before-priv",
            "snap-spoof",
            "local-at",
            "http-at",
            "real-priv",
        ] {
            assert_eq!(
                find(blocked).map(|d| d.osv_eligibility),
                Some(OsvQueryEligibility::NonPublicLocalOrPrivate),
                "expected NonPublicLocalOrPrivate for `{blocked}`: {:?}",
                find(blocked)
            );
        }
        assert_eq!(
            find("plain-pkg").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::UnknownOrigin)
        );
    }

    #[test]
    fn yarn_classic_and_berry_classify_resolved_patch_encoding_and_virtual() {
        let yarn_classic = "\
# yarn lockfile v1

pub-v1@^1.0.0:
  version \"1.0.0\"
  resolved \"https://registry.yarnpkg.com/pub-v1/-/pub-v1-1.0.0.tgz#deadbeef\"

mirror-v1@^1.0.0:
  version \"1.0.0\"
  resolved \"https://artifactory.corp.example/api/npm/mirror-v1.tgz\"

spoof-v1@^1.0.0:
  version \"1.0.0\"
  resolved \"https://registry.npmjs.org.evil.example/spoof.tgz\"

dup-resolved@^1.0.0:
  version \"1.0.0\"
  resolved \"https://registry.npmjs.org/a.tgz\"
  resolved \"https://evil.example/b.tgz\"

multi-sel@^1.0.0, multi-sel@file:../local:
  version \"1.0.0\"
  resolved \"https://registry.npmjs.org/multi-sel.tgz\"

plain-v1@^1.0.0:
  version \"1.0.0\"
";
        let classic = parse_yarn_lock(&mem_file("yarn.lock", yarn_classic));
        let fc = |name: &str| classic.iter().find(|d| d.name == name);
        assert_eq!(
            fc("pub-v1").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
        assert_eq!(
            fc("mirror-v1").and_then(|d| d.registry_url.as_deref()),
            Some("https://artifactory.corp.example/api/npm/mirror-v1.tgz")
        );
        for blocked in ["spoof-v1", "dup-resolved", "multi-sel"] {
            assert_eq!(
                fc(blocked).map(|d| d.osv_eligibility),
                Some(OsvQueryEligibility::NonPublicLocalOrPrivate),
                "unexpected `{blocked}`: {:?}",
                fc(blocked)
            );
        }
        assert_eq!(
            fc("plain-v1").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::UnknownOrigin)
        );

        let yarn_berry = "\
__metadata:
  version: 8

\"patch-ok@patch:patch-ok@npm%3a1.0.0#~/.yarn/patches/ok.patch\":
  version: 1.0.0
  resolution: \"patch-ok@patch:patch-ok@npm%3a1.0.0#~/.yarn/patches/ok.patch\"

\"patch-file@patch:patch-file@file%3A../local#~/.yarn/patches/f.patch\":
  version: 1.0.0
  resolution: \"patch-file@patch:patch-file@file%3A../local#~/.yarn/patches/f.patch\"

\"patch-double@patch:patch-double@npm%253A1.0.0#~/.yarn/patches/d.patch\":
  version: 1.0.0
  resolution: \"patch-double@patch:patch-double@npm%253A1.0.0#~/.yarn/patches/d.patch\"

\"patch-badhex@patch:patch-badhex@npm%ZZ1.0.0#~/.yarn/patches/b.patch\":
  version: 1.0.0
  resolution: \"patch-badhex@patch:patch-badhex@npm%ZZ1.0.0#~/.yarn/patches/b.patch\"

\"virt-ok@npm:^1.0.0\":
  version: 1.0.0
  resolution: \"virt-ok@virtual:abc#npm:1.0.0\"

\"virt-priv@npm:^1.0.0\":
  version: 1.0.0
  resolution: \"virt-priv@virtual:abc#workspace:.\"

\"ws-real@workspace:../pkg\":
  version: 1.2.3
  resolution: \"ws-real@workspace:../pkg\"

\"exec-real@exec:./gen.js\":
  version: 2.0.0
  resolution: \"exec-real@exec:./gen.js\"
";
        let berry = parse_yarn_lock(&mem_file("yarn.lock", yarn_berry));
        let fb = |name: &str| berry.iter().find(|d| d.name == name);
        for unknown in ["patch-ok", "virt-ok"] {
            assert_eq!(
                fb(unknown).map(|d| d.osv_eligibility),
                Some(OsvQueryEligibility::UnknownOrigin)
            );
        }
        for blocked in [
            "patch-file",
            "patch-double",
            "patch-badhex",
            "virt-priv",
            "ws-real",
            "exec-real",
        ] {
            assert_eq!(
                fb(blocked).map(|d| d.osv_eligibility),
                Some(OsvQueryEligibility::NonPublicLocalOrPrivate),
                "unexpected `{blocked}`: {:?}",
                fb(blocked)
            );
        }
    }

    #[test]
    fn bun_lock_classifies_tuple_url_oversized_non_string_and_precedence() {
        let long_url = format!(
            "https://registry.npmjs.org/{}",
            "a".repeat(MAX_BUN_URL_BYTES)
        );
        let bun_lock = format!(
            r#"{{
  "lockfileVersion": 1,
  "packages": {{
    "pub-bun": ["pub-bun@1.0.0", "https://registry.npmjs.org/pub-bun/-/pub-bun-1.0.0.tgz", {{}}, ""],
    "empty-bun": ["empty-bun@1.0.0", "", {{}}, ""],
    "mirror-bun": ["mirror-bun@1.0.0", "https://artifactory.corp.example/api/npm/m.tgz", {{}}, ""],
    "null-bun": ["null-bun@1.0.0", null, {{}}, ""],
    "num-bun": ["num-bun@1.0.0", 123, {{}}, ""],
    "obj-bun": ["obj-bun@1.0.0", {{}}, {{}}, ""],
    "oversized-bun": ["oversized-bun@1.0.0", "{long_url}", {{}}, ""],
    "after-oversized": ["after-oversized@1.0.0", "https://registry.yarnpkg.com/after.tgz", {{}}, ""],
    "dup-merge": ["dup-merge@1.0.0", "", {{}}, ""],
    "p/dup-merge": ["dup-merge@1.0.0", "https://artifactory.corp.example/api/npm/d.tgz", {{}}, ""],
    "q/dup-merge": ["dup-merge@1.0.0", "https://registry.npmjs.org/d.tgz", {{}}, ""]
  }}
}}"#
        );
        let deps = parse_bun_lock(&mem_file("bun.lock", &bun_lock));
        let find = |name: &str| deps.iter().find(|d| d.name == name);
        assert_eq!(
            find("pub-bun").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
        assert_eq!(
            find("after-oversized").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
        assert_eq!(
            find("dup-merge").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
        assert_eq!(
            find("empty-bun").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::UnknownOrigin)
        );
        assert_eq!(
            find("mirror-bun").and_then(|d| d.registry_url.as_deref()),
            Some("https://artifactory.corp.example/api/npm/m.tgz")
        );
        for blocked in ["null-bun", "num-bun", "obj-bun", "oversized-bun"] {
            assert_eq!(
                find(blocked).map(|d| d.osv_eligibility),
                Some(OsvQueryEligibility::NonPublicLocalOrPrivate),
                "expected NonPublicLocalOrPrivate for `{blocked}`"
            );
        }
        let mut merged = ParsedDependency {
            name: "m".to_string(),
            osv_package: None,
            version: "1.0.0".to_string(),
            ecosystem: "npm",
            pos: SourcePosition::one(),
            osv_eligibility: OsvQueryEligibility::NonPublicLocalOrPrivate,
            registry_url: None,
            extra_registry_urls: Vec::new(),
            dependency_scope: None,
        };
        merge_dep_origin(
            &mut merged,
            OsvQueryEligibility::NonPublicLocalOrPrivate,
            Some("https://artifactory.corp.example/npm".to_string()),
            Vec::new(),
        );
        assert_eq!(
            merged.registry_url.as_deref(),
            Some("https://artifactory.corp.example/npm")
        );
    }

    #[test]
    fn merge_origin_yaml_helpers_and_pnpm_boundaries_hold() {
        let mk = |elig: OsvQueryEligibility, url: Option<&str>| ParsedDependency {
            name: "p".to_string(),
            osv_package: None,
            version: "1.0.0".to_string(),
            ecosystem: "npm",
            pos: SourcePosition::one(),
            osv_eligibility: elig,
            registry_url: url.map(str::to_string),
            extra_registry_urls: Vec::new(),
            dependency_scope: None,
        };
        let mut a = mk(
            OsvQueryEligibility::NonPublicLocalOrPrivate,
            Some("https://corp.example/a"),
        );
        merge_dep_origin(
            &mut a,
            OsvQueryEligibility::NonPublicLocalOrPrivate,
            None,
            Vec::new(),
        );
        assert_eq!(a.registry_url.as_deref(), Some("https://corp.example/a"));
        merge_dep_origin(
            &mut a,
            OsvQueryEligibility::NonPublicLocalOrPrivate,
            Some("https://corp.example/b".to_string()),
            Vec::new(),
        );
        assert_eq!(a.registry_url.as_deref(), Some("https://corp.example/a"));
        merge_dep_origin(&mut a, OsvQueryEligibility::UnknownOrigin, None, Vec::new());
        assert_eq!(
            a.osv_eligibility,
            OsvQueryEligibility::NonPublicLocalOrPrivate
        );
        let mut v = mk(OsvQueryEligibility::VerifiedPublic, None);
        merge_dep_origin(
            &mut v,
            OsvQueryEligibility::NonPublicLocalOrPrivate,
            Some("https://corp.example/c".to_string()),
            Vec::new(),
        );
        assert_eq!(v.osv_eligibility, OsvQueryEligibility::VerifiedPublic);
        assert_eq!(v.registry_url, None);
        let mut u = mk(OsvQueryEligibility::UnknownOrigin, None);
        merge_dep_origin(
            &mut u,
            OsvQueryEligibility::UnknownOrigin,
            Some("https://corp.example/u".to_string()),
            Vec::new(),
        );
        assert_eq!(u.registry_url, None);

        assert_eq!(
            strip_yaml_inline_comment(r#""a\" #keep" #strip"#),
            r#""a\" #keep""#
        );
        assert_eq!(strip_yaml_inline_comment("'a #keep'\t#strip"), "'a #keep'");
        assert_eq!(strip_yaml_inline_comment("#only"), "#only");
        assert_eq!(
            strip_yaml_inline_comment("https://example.com#frag"),
            "https://example.com#frag"
        );
        assert_eq!(
            split_yaml_kv_colon(r#""a\":b": "c:d""#),
            Some((r#""a\":b""#, r#" "c:d""#))
        );
        assert_eq!(
            split_yaml_kv_colon("'a:b': 'c:d'"),
            Some(("'a:b'", " 'c:d'"))
        );

        let flow = parse_yaml_inline_flow_map(
            r#"{meta: {a: "1,23", b: [1, 2]}, single: 'p,q', tarball: 'https://registry.npmjs.org/z.tgz'}"#,
        );
        assert_eq!(flow.as_ref().map(Vec::len), Some(3));
        assert!(parse_yaml_inline_flow_map("{a: \"x\\\",y\"}").is_some());
        assert!(parse_yaml_inline_flow_map("{a: 1}}").is_none());
        assert!(parse_yaml_inline_flow_map("{a: 'unclosed}").is_none());
        assert!(parse_yaml_inline_flow_map("{a: [1, 2}").is_none());
    }

    #[test]
    fn pnpm_alias_importers_and_version_guard_hold() {
        assert_eq!(
            parse_pnpm_package_key("@scope/a@npm:@scope/b/1.2.3"),
            PnpmKeyParse::Registry {
                name: "@scope/b".to_string(),
                version: "1.2.3".to_string(),
            }
        );
        assert_eq!(
            parse_pnpm_package_key("@scope/a@npm:b@npm:c@1.0.0"),
            PnpmKeyParse::Invalid
        );
        assert_eq!(
            parse_pnpm_package_key("@scope/a@file:../local"),
            PnpmKeyParse::NonPublic {
                name: Some("@scope/a".to_string()),
            }
        );
        let pnpm = "\
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      pub-pkg:
        specifier: ^1.0.0
        version: 1.0.0
packages:
  pub-pkg@1.0.0:
    name: spoof-name
    version: 9.9.9
    resolution: {integrity: sha512-ok}
    dependencies:
      directory: ../not-a-resolution
  file:../no-name:
    other: leaked-name
    version: 1.0.0
snapshots:
  snap-only@1.0.0:
    resolution: {type: git}
";
        let graph = parse_pnpm_lock_yaml_graph(&mem_file("pnpm-lock.yaml", pnpm));
        assert!(graph.direct_roots.contains("pub-pkg"));
        assert!(!graph.deps.iter().any(|d| d.name == "spoof-name"));
        assert!(!graph.deps.iter().any(|d| d.name == "leaked-name"));
        let pub_pkg = graph.deps.iter().find(|d| d.name == "pub-pkg");
        assert_eq!(pub_pkg.map(|d| d.version.as_str()), Some("1.0.0"));
        assert_eq!(pub_pkg.map(|d| d.pos.line.get()), Some(9));
        assert_eq!(
            pub_pkg.map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::UnknownOrigin)
        );
        let snap = graph.deps.iter().find(|d| d.name == "snap-only");
        assert_eq!(
            snap.map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::UnknownOrigin)
        );
    }

    #[test]
    fn yarn_percent_decode_depth_selectors_and_bun_edges_hold() {
        let exact_key = "a".repeat(MAX_KEY_BYTES);
        assert_eq!(percent_decode_ascii_bounded(&exact_key), Some(exact_key));
        assert_eq!(
            percent_decode_ascii_bounded(&"a".repeat(MAX_KEY_BYTES + 1)),
            None
        );
        assert_eq!(percent_decode_ascii_bounded("0%30"), Some("00".to_string()));
        assert_eq!(percent_decode_ascii_bounded("%2F"), Some("/".to_string()));

        assert!(is_berry_resolution_public_npm(
            "npm:1.0.0",
            MAX_YARN_PROTOCOL_DEPTH
        ));
        assert!(!is_berry_resolution_public_npm(
            "npm:1.0.0",
            MAX_YARN_PROTOCOL_DEPTH + 1
        ));
        assert!(is_berry_resolution_public_npm("npm:real@1.0.0", 0));
        assert!(is_berry_resolution_public_npm(
            "npm:real@1.0.0",
            MAX_YARN_PROTOCOL_DEPTH - 1
        ));
        assert!(!is_berry_resolution_public_npm(
            "npm:real@1.0.0",
            MAX_YARN_PROTOCOL_DEPTH
        ));
        assert!(!is_berry_resolution_public_npm("npm:real@file:../x", 0));
        assert!(!is_berry_resolution_public_npm("npm:1.0.0/extra", 0));
        assert!(!is_berry_resolution_public_npm("npm:file:local", 0));
        assert!(is_berry_resolution_public_npm(
            "patch:a@npm%3A1.0.0#p1",
            MAX_YARN_PROTOCOL_DEPTH - 1
        ));
        assert!(!is_berry_resolution_public_npm(
            "patch:a@npm%3A1.0.0#p1",
            MAX_YARN_PROTOCOL_DEPTH
        ));
        assert!(is_berry_resolution_public_npm(
            "virtual:h#npm:1.0.0",
            MAX_YARN_PROTOCOL_DEPTH - 1
        ));
        assert!(!is_berry_resolution_public_npm(
            "virtual:h#npm:1.0.0",
            MAX_YARN_PROTOCOL_DEPTH
        ));
        assert!(is_yarn_spec_non_public(
            "npm:a@file:../x",
            MAX_YARN_PROTOCOL_DEPTH
        ));
        assert!(!is_yarn_spec_non_public("^1.0.0", MAX_YARN_PROTOCOL_DEPTH));
        assert!(is_yarn_spec_non_public(
            "^1.0.0",
            MAX_YARN_PROTOCOL_DEPTH + 1
        ));
        assert!(is_yarn_spec_non_public(
            "npm:1.0.0",
            MAX_YARN_PROTOCOL_DEPTH + 1
        ));
        assert!(is_yarn_spec_non_public("org/repo#abc", 0));
        assert!(is_yarn_spec_non_public("file:local", 0));
        assert!(!is_yarn_spec_non_public("^1.0.0", 0));

        let exact_hdr = format!("pkg@{}", "1".repeat(MAX_KEY_BYTES - 4));
        assert_eq!(
            parse_yarn_header(&exact_hdr),
            Some(("pkg".to_string(), false))
        );
        let over_hdr = format!("pkg@{}", "1".repeat(MAX_KEY_BYTES - 3));
        assert_eq!(parse_yarn_header(&over_hdr), None);

        let sels_64: Vec<String> = (0..MAX_YARN_HEADER_SELECTORS)
            .map(|i| format!("pkg@^1.{i}.0"))
            .collect();
        assert_eq!(
            parse_yarn_header(&sels_64.join(", ")),
            Some(("pkg".to_string(), false))
        );
        let mut sels_65 = sels_64;
        sels_65.push("pkg@^2.0.0".to_string());
        assert_eq!(
            parse_yarn_header(&sels_65.join(", ")),
            Some(("pkg".to_string(), true))
        );
        let exact_extra = format!("pkg@^1.0.0, pkg@{}", "1".repeat(MAX_KEY_BYTES - 4));
        assert_eq!(
            parse_yarn_header(&exact_extra),
            Some(("pkg".to_string(), false))
        );
        let over_extra = format!("pkg@^1.0.0, pkg@{}", "1".repeat(MAX_KEY_BYTES - 3));
        assert_eq!(
            parse_yarn_header(&over_extra),
            Some(("pkg".to_string(), true))
        );
        assert_eq!(
            parse_yarn_header("pkg@^1.0.0, "),
            Some(("pkg".to_string(), true))
        );
    }

    #[test]
    fn bun_alias_depth_and_meta_edges_hold() {
        assert_eq!(parse_bun_package_spec("a@patch:foo", 0), None);
        assert_eq!(
            parse_bun_package_spec("a@npm:b@npm:c@1.0.0", 0),
            Some(("c".to_string(), "1.0.0".to_string()))
        );
        assert_eq!(parse_bun_package_spec("a@npm:b@npm:c@npm:d@1.0.0", 0), None);
        let bun_edges = r#"{"packages":{"pub":["pub@1.0.0","https://registry.npmjs.org/pub.tgz",{"dependencies":{"child":"1.0.0"}},""]}}"#;
        let bgraph = parse_bun_lock_graph(&mem_file("bun.lock", bun_edges));
        assert!(bgraph.edges.iter().any(|(p, c)| p == "pub" && c == "child"));
    }

    mod prop_tests {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            #[test]
            fn prop_spoofed_npm_urls_are_never_verified_public(
                suffix in "[a-z0-9-]{1,12}",
                scheme in prop::sample::select(vec!["http://", "https://user:pass@", "git+https://", "https://registry.npmjs.org."]),
            ) {
                let url = format!("{scheme}{suffix}.example/pkg.tgz");
                let (elig, _) = classify_npm_registry_url(&url);
                prop_assert_eq!(elig, OsvQueryEligibility::NonPublicLocalOrPrivate);
            }

            #[test]
            fn prop_canonical_npm_urls_are_verified_public(
                host in prop::sample::select(vec!["registry.npmjs.org", "registry.yarnpkg.com", "REGISTRY.NPMJS.ORG:443"]),
                pkg in "[a-z][a-z0-9-]{1,10}",
            ) {
                let url = format!("https://{host}/{pkg}/-/{pkg}-1.0.0.tgz");
                prop_assert_eq!(
                    classify_npm_registry_url(&url),
                    (OsvQueryEligibility::VerifiedPublic, None)
                );
            }

            #[test]
            fn prop_yarn_patch_non_npm_protocols_fail_closed(
                proto in prop::sample::select(vec!["file", "workspace", "link", "portal", "https", "http", "git+https", "ssh", "github", "exec"]),
                ver in "[0-9]+\\.[0-9]+\\.[0-9]+",
            ) {
                let spec = format!("patch:demo@{proto}%3A{ver}#~/.yarn/patches/demo.patch");
                prop_assert!(!is_berry_resolution_public_npm(&spec, 0));
                let ok_spec = format!("patch:demo@npm%3A{ver}#~/.yarn/patches/demo.patch");
                prop_assert!(is_berry_resolution_public_npm(&ok_spec, 0));
            }

            #[test]
            fn prop_pnpm_snapshots_never_promote_non_public_packages(
                pkg in "[a-z][a-z0-9-]{1,10}",
                snapshots_first in any::<bool>(),
            ) {
                let snap = format!("snapshots:\n  {pkg}@1.0.0: {{}}\n");
                let pkgs = format!("packages:\n  {pkg}@1.0.0:\n    resolution: {{type: directory, directory: ../local}}\n");
                let content = if snapshots_first {
                    format!("{snap}{pkgs}")
                } else {
                    format!("{pkgs}{snap}")
                };
                let deps = parse_pnpm_lock_yaml(&mem_file("pnpm-lock.yaml", &content));
                prop_assert_eq!(deps.len(), 1);
                prop_assert_eq!(
                    deps.first().map(|d| d.osv_eligibility),
                    Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
                );
            }

            #[test]
            fn prop_bun_tuple_url_classifies_consistently(
                pkg in "[a-z][a-z0-9-]{1,10}",
                kind in 0u8..4u8,
            ) {
                let tuple1 = match kind {
                    0 => "\"\"".to_string(),
                    1 => format!("\"https://registry.npmjs.org/{pkg}/-/{pkg}-1.0.0.tgz\""),
                    2 => format!("\"https://corp.example/npm/{pkg}.tgz\""),
                    _ => "null".to_string(),
                };
                let expected = match kind {
                    0 => OsvQueryEligibility::UnknownOrigin,
                    1 => OsvQueryEligibility::VerifiedPublic,
                    _ => OsvQueryEligibility::NonPublicLocalOrPrivate,
                };
                let lock = format!("{{\"packages\":{{\"{pkg}\":[\"{pkg}@1.0.0\",{tuple1},{{}},\"\"]}}}}");
                let deps = parse_bun_lock(&mem_file("bun.lock", &lock));
                prop_assert_eq!(deps.len(), 1);
                prop_assert_eq!(deps.first().map(|d| d.osv_eligibility), Some(expected));
            }

            #[test]
            fn prop_js_lockfile_parsers_never_panic_on_arbitrary_input(raw in ".*") {
                let pnpm = mem_file("pnpm-lock.yaml", &raw);
                let yarn = mem_file("yarn.lock", &raw);
                let bun = mem_file("bun.lock", &raw);
                let _ = parse_pnpm_lock_yaml(&pnpm);
                let _ = parse_yarn_lock(&yarn);
                let _ = parse_bun_lock(&bun);
            }
        }
    }
}
