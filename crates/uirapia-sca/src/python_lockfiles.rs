// SPDX-License-Identifier: Apache-2.0

//! Bounded, zero-dependency Python lockfile parsers with `OSV.dev` origin classification
//! (`ADR 0019`): `poetry.lock`, `uv.lock`, and `requirements*.txt`.

use uirapia_core::{DependencyScope, ScannedFile, SourcePosition};

use crate::lockfiles::{
    MAX_LOCKFILE_DEPENDENCIES, OsvQueryEligibility, ParsedDependency, ParsedLockfile,
    propagate_graph_dependency_scopes, push_edge,
};

const MAX_INLINE_TABLE_ENTRIES: usize = 16;
const MAX_PEP503_NAME_BYTES: usize = 256;
const MAX_REQ_VERSION_BYTES: usize = 128;
const MAX_REQ_LOGICAL_LINE_BYTES: usize = 16_384;

/// Strips a trailing TOML `#` comment while preserving `#` inside double- or single-quoted strings.
pub(crate) fn strip_toml_comment(line: &str) -> &str {
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for (idx, &b) in line.as_bytes().iter().enumerate() {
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
                if b == b'#' {
                    return line.get(..idx).unwrap_or(line);
                }
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                }
            }
        }
    }
    line
}

fn strip_toml_quotes(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return trimmed.get(1..trimmed.len() - 1).unwrap_or(trimmed);
    }
    trimmed
}

fn is_canonical_pypi_url(raw_url: &str) -> bool {
    uirapia_core::parse_https_url_host_port_path(raw_url).is_some_and(|(host, port, path)| {
        port.is_none()
            && matches!(host.as_str(), "pypi.org" | "pypi.python.org")
            && path == "/simple"
    })
}

fn extract_valid_https_registry_url(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    uirapia_core::parse_https_url_host_port_path(trimmed)?;
    Some(trimmed.to_string())
}

fn update_toml_nesting(line: &str, depth: &mut usize) {
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for &b in line.as_bytes() {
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
                b'[' | b'{' => *depth = depth.saturating_add(1),
                b']' | b'}' => *depth = depth.saturating_sub(1),
                _ => {}
            },
        }
    }
}

fn parse_toml_inline_table(raw: &str) -> Option<Vec<(String, String)>> {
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
                b'[' | b'{' => nesting = nesting.saturating_add(1),
                b']' | b'}' => {
                    if nesting == 0 {
                        return None;
                    }
                    nesting -= 1;
                }
                b',' if nesting == 0 => {
                    let seg = inner.get(seg_start..idx)?.trim();
                    push_inline_kv(&mut entries, seg)?;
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
        push_inline_kv(&mut entries, tail)?;
    }
    Some(entries)
}

fn push_inline_kv(entries: &mut Vec<(String, String)>, seg: &str) -> Option<()> {
    if entries.len() >= MAX_INLINE_TABLE_ENTRIES {
        return None;
    }
    let (k, v) = seg.split_once('=')?;
    let key = strip_toml_quotes(k);
    if key.is_empty() {
        return None;
    }
    entries.push((key.to_string(), strip_toml_quotes(v).to_string()));
    Some(())
}

fn is_valid_pep503_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return false;
    };
    bytes.len() <= MAX_PEP503_NAME_BYTES
        && first.is_ascii_alphanumeric()
        && last.is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PoetrySection {
    Outside,
    Package,
    Dependencies,
    Source,
    OtherPackageSubtable,
}

#[derive(Debug, Default)]
struct PendingPoetryPkg {
    name: Option<String>,
    version: Option<(String, usize)>,
    deps: Vec<String>,
    groups: Vec<String>,
    category: Option<String>,
    optional: bool,
    has_source_table: bool,
    source_type: Option<String>,
    source_url: Option<String>,
}

fn extract_poetry_groups(rhs: &str, out: &mut Vec<String>) {
    let Some((_, after_open)) = rhs.split_once('[') else {
        return;
    };
    let inner = after_open.split(']').next().unwrap_or(after_open);
    for raw in inner.split(',') {
        let g = strip_toml_quotes(raw).trim();
        if !g.is_empty() {
            out.push(g.to_string());
        }
    }
}

fn classify_poetry_scope(pkg: &PendingPoetryPkg) -> Option<DependencyScope> {
    if pkg.optional {
        return Some(DependencyScope::Optional);
    }
    let mut resolved: Option<DependencyScope> = None;
    for raw in pkg.groups.iter().chain(pkg.category.iter()) {
        let mapped = match raw.trim().to_ascii_lowercase().as_str() {
            "main" => Some(DependencyScope::Prod),
            "test" | "tests" => Some(DependencyScope::Test),
            "dev" => Some(DependencyScope::Dev),
            _ => None,
        };
        resolved = DependencyScope::merge_opt(resolved, mapped);
    }
    resolved
}

fn classify_poetry_origin(pkg: &PendingPoetryPkg) -> (OsvQueryEligibility, Option<String>) {
    if !pkg.has_source_table {
        return (OsvQueryEligibility::VerifiedPublic, None);
    }
    let is_legacy = pkg
        .source_type
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("legacy"));
    if is_legacy && let Some(url) = pkg.source_url.as_deref() {
        if is_canonical_pypi_url(url) {
            return (OsvQueryEligibility::VerifiedPublic, None);
        }
        return (
            OsvQueryEligibility::NonPublicLocalOrPrivate,
            extract_valid_https_registry_url(url),
        );
    }
    (OsvQueryEligibility::NonPublicLocalOrPrivate, None)
}

fn flush_poetry_pkg(graph: &mut ParsedLockfile, pending: &mut PendingPoetryPkg) {
    let pkg = std::mem::take(pending);
    if graph.deps.len() >= MAX_LOCKFILE_DEPENDENCIES {
        return;
    }
    let (Some(name), Some((version, line))) = (pkg.name.clone(), pkg.version.clone()) else {
        return;
    };
    for child in &pkg.deps {
        push_edge(&mut graph.edges, &name, child);
    }
    let (osv_eligibility, registry_url) = classify_poetry_origin(&pkg);
    let dependency_scope = classify_poetry_scope(&pkg);
    graph.deps.push(ParsedDependency {
        name,
        osv_package: None,
        version,
        ecosystem: "pypi",
        pos: SourcePosition::from_1_based(line, 1),
        osv_eligibility,
        registry_url,
        extra_registry_urls: Vec::new(),
        dependency_scope,
    });
}

/// Parses `poetry.lock`, keeping `[[package]]` open across `[package.*]` sub-tables so
/// `[package.source]` classifies origin accurately without premature flushing.
pub(crate) fn parse_poetry_lock_graph(file: &ScannedFile) -> ParsedLockfile {
    let mut graph = ParsedLockfile::default();
    let mut section = PoetrySection::Outside;
    let mut nesting_depth = 0usize;
    let mut pending = PendingPoetryPkg::default();

    for (idx, raw_line) in file.content.lines().enumerate() {
        if graph.deps.len() >= MAX_LOCKFILE_DEPENDENCIES {
            break;
        }
        let line_no = idx + 1;
        let trimmed = strip_toml_comment(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if nesting_depth == 0 && trimmed.starts_with('[') {
            if trimmed == "[[package]]" {
                flush_poetry_pkg(&mut graph, &mut pending);
                section = PoetrySection::Package;
            } else if section == PoetrySection::Outside {
                continue;
            } else if trimmed == "[package.dependencies]" {
                section = PoetrySection::Dependencies;
            } else if trimmed == "[package.source]" {
                pending.has_source_table = true;
                section = PoetrySection::Source;
            } else if trimmed.starts_with("[package.") || trimmed.starts_with("[[package.") {
                section = PoetrySection::OtherPackageSubtable;
            } else {
                flush_poetry_pkg(&mut graph, &mut pending);
                section = PoetrySection::Outside;
            }
            continue;
        }

        if nesting_depth == 0
            && let Some((lhs, rhs)) = trimmed.split_once('=')
        {
            let key = lhs.trim();
            let val = strip_toml_quotes(rhs);
            match section {
                PoetrySection::Package => {
                    if key == "name" && pending.name.is_none() && !val.is_empty() {
                        pending.name = Some(val.to_string());
                    } else if key == "version" && pending.version.is_none() && !val.is_empty() {
                        pending.version = Some((val.to_string(), line_no));
                    } else if key == "category" && !val.is_empty() {
                        pending.category = Some(val.to_string());
                    } else if key == "optional" && val.eq_ignore_ascii_case("true") {
                        pending.optional = true;
                    } else if key == "groups" {
                        extract_poetry_groups(rhs, &mut pending.groups);
                    }
                }
                PoetrySection::Dependencies => {
                    let dep_name = strip_toml_quotes(lhs);
                    if !dep_name.is_empty() {
                        pending.deps.push(dep_name.to_string());
                    }
                }
                PoetrySection::Source => {
                    if key == "type" && !val.is_empty() {
                        pending.source_type = Some(val.to_string());
                    } else if key == "url" && !val.is_empty() {
                        pending.source_url = Some(val.to_string());
                    }
                }
                PoetrySection::Outside | PoetrySection::OtherPackageSubtable => {}
            }
        }
        if section != PoetrySection::Outside {
            update_toml_nesting(trimmed, &mut nesting_depth);
        }
    }
    flush_poetry_pkg(&mut graph, &mut pending);
    graph
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UvSection {
    Outside,
    Package,
    Source,
    DevDependencies,
    OptionalDependencies,
    OtherPackageSubtable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UvArrayTarget {
    Deps,
    DevDeps,
    TestDeps,
    OptionalDeps,
}

#[derive(Debug, Default)]
struct PendingUvPkg {
    name: Option<String>,
    version: Option<(String, usize)>,
    deps: Vec<String>,
    dev_deps: Vec<String>,
    test_deps: Vec<String>,
    optional_deps: Vec<String>,
    source_pairs: Option<Vec<(String, String)>>,
    source_malformed: bool,
}

impl PendingUvPkg {
    fn target_vec(&mut self, target: UvArrayTarget) -> &mut Vec<String> {
        match target {
            UvArrayTarget::Deps => &mut self.deps,
            UvArrayTarget::DevDeps => &mut self.dev_deps,
            UvArrayTarget::TestDeps => &mut self.test_deps,
            UvArrayTarget::OptionalDeps => &mut self.optional_deps,
        }
    }
}

fn extract_uv_dep_names_from_array_chunk(chunk: &str, pending_deps: &mut Vec<String>) {
    let mut rest = chunk;
    while let Some((_, after_name)) = rest.split_once("name") {
        let after_eq = after_name.trim_start();
        let Some(after_eq) = after_eq.strip_prefix('=') else {
            rest = after_name;
            continue;
        };
        let val = after_eq.trim_start();
        let quote = val.chars().next().filter(|&c| c == '"' || c == '\'');
        if let Some(q) = quote
            && let Some(inner) = val.get(1..)
            && let Some((name, after_close)) = inner.split_once(q)
        {
            if !name.is_empty() {
                pending_deps.push(name.to_string());
            }
            rest = after_close;
        } else {
            rest = val;
        }
    }
}

fn classify_uv_origin(pkg: &PendingUvPkg) -> (OsvQueryEligibility, Option<String>) {
    if pkg.source_malformed {
        return (OsvQueryEligibility::NonPublicLocalOrPrivate, None);
    }
    if let Some(pairs) = pkg.source_pairs.as_deref()
        && let [(key, val)] = pairs
        && key == "registry"
        && !val.is_empty()
    {
        if is_canonical_pypi_url(val) {
            return (OsvQueryEligibility::VerifiedPublic, None);
        }
        return (
            OsvQueryEligibility::NonPublicLocalOrPrivate,
            extract_valid_https_registry_url(val),
        );
    }
    (OsvQueryEligibility::NonPublicLocalOrPrivate, None)
}

fn flush_uv_pkg(
    graph: &mut ParsedLockfile,
    pending: &mut PendingUvPkg,
    scoped_roots: &mut Vec<(DependencyScope, Vec<String>)>,
) {
    let pkg = std::mem::take(pending);
    if graph.deps.len() >= MAX_LOCKFILE_DEPENDENCIES {
        return;
    }
    let (Some(name), Some((version, line))) = (pkg.name.clone(), pkg.version.clone()) else {
        return;
    };
    let is_workspace_root = pkg
        .source_pairs
        .as_deref()
        .is_some_and(|pairs| pairs.iter().any(|(k, _)| k == "virtual" || k == "editable"));
    if is_workspace_root {
        for (scope, list) in [
            (DependencyScope::Prod, &pkg.deps),
            (DependencyScope::Optional, &pkg.optional_deps),
            (DependencyScope::Dev, &pkg.dev_deps),
            (DependencyScope::Test, &pkg.test_deps),
        ] {
            if !list.is_empty() {
                for child in list {
                    graph.direct_roots.insert(child.clone());
                }
                scoped_roots.push((scope, list.clone()));
            }
        }
    }
    for child in pkg
        .deps
        .iter()
        .chain(pkg.optional_deps.iter())
        .chain(pkg.dev_deps.iter())
        .chain(pkg.test_deps.iter())
    {
        push_edge(&mut graph.edges, &name, child);
    }
    let (osv_eligibility, registry_url) = classify_uv_origin(&pkg);
    graph.deps.push(ParsedDependency {
        name,
        osv_package: None,
        version,
        ecosystem: "pypi",
        pos: SourcePosition::from_1_based(line, 1),
        osv_eligibility,
        registry_url,
        extra_registry_urls: Vec::new(),
        dependency_scope: None,
    });
}

fn handle_uv_package_kv(
    key: &str,
    rhs: &str,
    line_no: usize,
    pending: &mut PendingUvPkg,
    active_array: &mut Option<UvArrayTarget>,
) {
    let val = strip_toml_quotes(rhs);
    if key == "name" && pending.name.is_none() && !val.is_empty() {
        pending.name = Some(val.to_string());
    } else if key == "version" && pending.version.is_none() && !val.is_empty() {
        pending.version = Some((val.to_string(), line_no));
    } else if key == "source" {
        if pending.source_pairs.is_some() {
            pending.source_malformed = true;
        } else if let Some(pairs) = parse_toml_inline_table(rhs) {
            pending.source_pairs = Some(pairs);
        } else {
            pending.source_malformed = true;
        }
    } else if key == "dependencies" {
        let rhs_trim = rhs.trim();
        if rhs_trim.starts_with('[') {
            extract_uv_dep_names_from_array_chunk(rhs_trim, &mut pending.deps);
            *active_array = Some(UvArrayTarget::Deps);
        }
    }
}

fn handle_uv_group_kv(
    section: UvSection,
    key: &str,
    rhs: &str,
    pending: &mut PendingUvPkg,
    active_array: &mut Option<UvArrayTarget>,
) {
    let rhs_trim = rhs.trim();
    if !rhs_trim.starts_with('[') {
        return;
    }
    let target = match section {
        UvSection::DevDependencies => {
            if key.to_ascii_lowercase().contains("test") {
                UvArrayTarget::TestDeps
            } else {
                UvArrayTarget::DevDeps
            }
        }
        UvSection::OptionalDependencies => UvArrayTarget::OptionalDeps,
        _ => return,
    };
    extract_uv_dep_names_from_array_chunk(rhs_trim, pending.target_vec(target));
    *active_array = Some(target);
}

/// Parses `uv.lock`, inspecting inline `source = { ... }` tables and `[package.source]`
/// sub-tables so only canonical `PyPI` or allowlisted `public_registries` entries are `VerifiedPublic`.
pub(crate) fn parse_uv_lock_graph(file: &ScannedFile) -> ParsedLockfile {
    let mut graph = ParsedLockfile::default();
    let mut scoped_roots: Vec<(DependencyScope, Vec<String>)> = Vec::new();
    let mut section = UvSection::Outside;
    let mut nesting_depth = 0usize;
    let mut active_array: Option<UvArrayTarget> = None;
    let mut pending = PendingUvPkg::default();

    for (idx, raw_line) in file.content.lines().enumerate() {
        if graph.deps.len() >= MAX_LOCKFILE_DEPENDENCIES {
            break;
        }
        let line_no = idx + 1;
        let trimmed = strip_toml_comment(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(target) = active_array {
            extract_uv_dep_names_from_array_chunk(trimmed, pending.target_vec(target));
            update_toml_nesting(trimmed, &mut nesting_depth);
            if nesting_depth == 0 {
                active_array = None;
            }
            continue;
        }
        if nesting_depth == 0 && trimmed.starts_with('[') {
            if trimmed == "[[package]]" {
                flush_uv_pkg(&mut graph, &mut pending, &mut scoped_roots);
                section = UvSection::Package;
            } else if section == UvSection::Outside {
                continue;
            } else if trimmed == "[package.source]" {
                section = UvSection::Source;
            } else if trimmed == "[package.dev-dependencies]" {
                section = UvSection::DevDependencies;
            } else if trimmed == "[package.optional-dependencies]" {
                section = UvSection::OptionalDependencies;
            } else if trimmed.starts_with("[package.") || trimmed.starts_with("[[package.") {
                section = UvSection::OtherPackageSubtable;
            } else {
                flush_uv_pkg(&mut graph, &mut pending, &mut scoped_roots);
                section = UvSection::Outside;
            }
            continue;
        }
        if nesting_depth == 0
            && let Some((lhs, rhs)) = trimmed.split_once('=')
        {
            let key = lhs.trim();
            match section {
                UvSection::Package => {
                    handle_uv_package_kv(key, rhs, line_no, &mut pending, &mut active_array);
                }
                UvSection::Source => {
                    let entries = pending.source_pairs.get_or_insert_with(Vec::new);
                    if entries.is_empty() {
                        entries.push((key.to_string(), strip_toml_quotes(rhs).to_string()));
                    } else {
                        pending.source_malformed = true;
                    }
                }
                UvSection::DevDependencies | UvSection::OptionalDependencies => {
                    handle_uv_group_kv(section, key, rhs, &mut pending, &mut active_array);
                }
                UvSection::Outside | UvSection::OtherPackageSubtable => {}
            }
        }
        if section != UvSection::Outside {
            update_toml_nesting(trimmed, &mut nesting_depth);
            if active_array.is_some() && nesting_depth == 0 {
                active_array = None;
            }
        }
    }
    flush_uv_pkg(&mut graph, &mut pending, &mut scoped_roots);
    propagate_graph_dependency_scopes(&mut graph, &scoped_roots);
    graph
}

#[derive(Debug, Default)]
struct ReqIndexState {
    has_no_index: bool,
    has_malformed_index: bool,
    has_extra_index: bool,
    index_urls: Vec<String>,
}

impl ReqIndexState {
    fn is_flag_token(tok: &str, flag: &str) -> bool {
        tok.strip_prefix(flag)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
    }

    fn record_option(&mut self, line: &str) {
        let mut tokens = line.split_whitespace();
        while let Some(tok) = tokens.next() {
            if Self::is_flag_token(tok, "--no-index")
                || Self::is_flag_token(tok, "--extra-index-url")
                || Self::is_flag_token(tok, "--find-links")
                || Self::is_flag_token(tok, "--trusted-host")
                || tok.starts_with("-f")
            {
                self.has_extra_index = true;
                return;
            } else if let Some(rest) = tok.strip_prefix("--index-url") {
                if let Some(val) = rest.strip_prefix('=') {
                    self.push_index_url(val);
                } else if rest.is_empty() {
                    let next = tokens.next().unwrap_or("");
                    self.push_index_url(next);
                }
            } else if let Some(rest) = tok.strip_prefix("-i") {
                if let Some(val) = rest.strip_prefix('=') {
                    self.push_index_url(val);
                } else if !rest.is_empty() {
                    self.push_index_url(rest);
                } else {
                    let next = tokens.next().unwrap_or("");
                    self.push_index_url(next);
                }
            }
        }
    }

    fn push_index_url(&mut self, raw_val: &str) {
        let unquoted = strip_toml_quotes(raw_val).trim();
        if unquoted.is_empty() {
            self.has_malformed_index = true;
        } else {
            self.index_urls.push(unquoted.to_string());
        }
    }

    fn classify(&self) -> (OsvQueryEligibility, Option<String>) {
        if self.has_no_index || self.has_malformed_index || self.has_extra_index {
            return (OsvQueryEligibility::NonPublicLocalOrPrivate, None);
        }
        if self.index_urls.is_empty() {
            return (OsvQueryEligibility::UnknownOrigin, None);
        }
        if self.index_urls.iter().all(|u| is_canonical_pypi_url(u)) {
            return (OsvQueryEligibility::VerifiedPublic, None);
        }
        if let [single] = self.index_urls.as_slice() {
            return (
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                extract_valid_https_registry_url(single),
            );
        }
        (OsvQueryEligibility::NonPublicLocalOrPrivate, None)
    }
}

/// Strips a pip comment line or trailing `<whitespace>#...` comment while keeping URL fragments
/// like `#egg=...` and `#sha256=...` intact.
fn strip_pip_comment(line: &str) -> &str {
    if line.trim_start().starts_with('#') {
        return "";
    }
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'#'
            && idx
                .checked_sub(1)
                .and_then(|prev| bytes.get(prev))
                .is_some_and(u8::is_ascii_whitespace)
        {
            return line.get(..idx).unwrap_or(line);
        }
    }
    line
}

fn parse_req_package_name(raw_pkg: &str) -> Option<&str> {
    let trimmed = raw_pkg.trim();
    let name = match trimmed.split_once('[') {
        None => trimmed,
        Some((base, rest)) => {
            let extras = rest.strip_suffix(']')?;
            if !extras
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b',' | b' '))
            {
                return None;
            }
            base.trim()
        }
    };
    is_valid_pep503_name(name).then_some(name)
}

fn parse_req_pin_line(spec_line: &str) -> Option<(String, String)> {
    let spec = spec_line.split(';').next().unwrap_or("").trim();
    let (raw_pkg, raw_ver) = spec.split_once("===").or_else(|| spec.split_once("=="))?;
    let pkg = parse_req_package_name(raw_pkg)?;
    let ver = raw_ver
        .trim()
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .next()
        .unwrap_or("")
        .trim();
    if ver.is_empty()
        || ver.len() > MAX_REQ_VERSION_BYTES
        || ver
            .bytes()
            .any(|b| b.is_ascii_control() || matches!(b, b'/' | b'\\' | b'@'))
    {
        return None;
    }
    Some((pkg.to_string(), ver.to_string()))
}

fn collect_req_logical_lines(content: &str) -> (Vec<(usize, String)>, bool) {
    let mut logical = Vec::new();
    let mut buf = String::new();
    let mut start_line = 0usize;
    let mut overflowed = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let stripped = strip_pip_comment(raw_line).trim_end();
        let continued = stripped.strip_suffix('\\');
        let chunk = continued.unwrap_or(stripped).trim();
        if buf.is_empty() {
            if chunk.is_empty() {
                continue;
            }
            start_line = line_no;
        }
        if !chunk.is_empty() {
            let needed = chunk.len() + usize::from(!buf.is_empty());
            if buf.len().saturating_add(needed) > MAX_REQ_LOGICAL_LINE_BYTES {
                overflowed = true;
                buf.clear();
                continue;
            }
            if !buf.is_empty() {
                buf.push(' ');
            }
            buf.push_str(chunk);
        }
        if continued.is_none() && !buf.is_empty() {
            logical.push((start_line, std::mem::take(&mut buf)));
        }
    }
    if !buf.is_empty() {
        logical.push((start_line, buf));
    }
    (logical, overflowed)
}

/// Parses `requirements*.txt` with backslash continuation joining, PEP 503 package-name
/// validation, and file-level index directive classification (`--no-index`, `-i`/`--index-url`,
/// `--extra-index-url`).
pub(crate) fn parse_requirements_txt(file: &ScannedFile) -> Vec<ParsedDependency> {
    let (logical_lines, overflowed) = collect_req_logical_lines(&file.content);
    let mut index_state = ReqIndexState {
        has_malformed_index: overflowed,
        ..ReqIndexState::default()
    };
    let mut parsed = Vec::new();

    for (line_no, line) in logical_lines {
        index_state.record_option(&line);
        if line.starts_with('-') {
            continue;
        }
        if parsed.len() >= MAX_LOCKFILE_DEPENDENCIES {
            continue;
        }
        if let Some((pkg, ver)) = parse_req_pin_line(&line) {
            parsed.push((pkg, ver, line_no));
        }
    }

    let (osv_eligibility, registry_url) = index_state.classify();
    let lower_name = file.file_name_str().unwrap_or("").to_ascii_lowercase();
    let file_scope = if lower_name.contains("dev") {
        DependencyScope::Dev
    } else if lower_name.contains("test") {
        DependencyScope::Test
    } else {
        DependencyScope::Prod
    };
    parsed
        .into_iter()
        .map(|(name, version, line_no)| ParsedDependency {
            name,
            osv_package: None,
            version,
            ecosystem: "pypi",
            pos: SourcePosition::from_1_based(line_no, 1),
            osv_eligibility,
            registry_url: registry_url.clone(),
            extra_registry_urls: Vec::new(),
            dependency_scope: Some(file_scope),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use uirapia_core::LineIndex;

    use super::*;

    fn mem_file(rel: &str, content: &str) -> ScannedFile {
        ScannedFile {
            abs_path: std::path::PathBuf::from(rel),
            rel_path: std::path::PathBuf::from(rel),
            content: content.to_string(),
            line_index: LineIndex::new(content),
        }
    }

    #[test]
    fn strip_toml_comment_and_inline_table_preserve_quoted_hashes_and_reject_malformed() {
        assert_eq!(
            strip_toml_comment(r#"url = "https://corp/pkg.whl#sha256=abc" # trailing"#).trim(),
            r#"url = "https://corp/pkg.whl#sha256=abc""#
        );
        assert_eq!(
            strip_toml_comment(r"url = 'https://corp/pkg#egg=demo' # trailing").trim(),
            r"url = 'https://corp/pkg#egg=demo'"
        );
        assert_eq!(
            strip_toml_comment(r##"note = "a\"#b" # after"##).trim(),
            r##"note = "a\"#b""##
        );
        assert_eq!(
            parse_toml_inline_table(r#"{ registry = "https://pypi.org/simple" }"#),
            Some(vec![(
                "registry".to_string(),
                "https://pypi.org/simple".to_string()
            )])
        );
        assert_eq!(
            parse_toml_inline_table(r"{ a = 'x,y', b = [1, 2], c = 'z' }"),
            Some(vec![
                ("a".to_string(), "x,y".to_string()),
                ("b".to_string(), "[1, 2]".to_string()),
                ("c".to_string(), "z".to_string()),
            ])
        );
        assert_eq!(parse_toml_inline_table("{}"), Some(Vec::new()));
        assert_eq!(parse_toml_inline_table("{ registry = \"unclosed }"), None);
        assert_eq!(parse_toml_inline_table("{ missing_eq }"), None);
        assert_eq!(parse_toml_inline_table("not_a_table"), None);
        assert_eq!(parse_toml_inline_table("{ a = 1"), None);
        assert_eq!(parse_toml_inline_table("a = 1 }"), None);
        assert_eq!(parse_toml_inline_table("{ a = ] }"), None);
        assert_eq!(parse_toml_inline_table("{ a = [1, 2] ] }"), None);
        assert_eq!(parse_toml_inline_table("{ = \"val\" }"), None);
        assert_eq!(strip_toml_quotes("'single'"), "single");
        assert_eq!(strip_toml_quotes("\"double\""), "double");
        assert_eq!(strip_toml_quotes("\"mismatch'"), "\"mismatch'");
        assert_eq!(strip_toml_quotes("'mismatch\""), "'mismatch\"");
        assert_eq!(strip_toml_quotes("\"unclosed"), "\"unclosed");
        assert_eq!(strip_toml_quotes("unopened\""), "unopened\"");
        let mut depth = 0usize;
        update_toml_nesting(r"k = 'a[b'", &mut depth);
        assert_eq!(depth, 0);
        update_toml_nesting(r#"k = "a[b""#, &mut depth);
        assert_eq!(depth, 0);
        update_toml_nesting(r"k = [1, 2", &mut depth);
        assert_eq!(depth, 1);
        update_toml_nesting("]", &mut depth);
        assert_eq!(depth, 0);
        assert!(is_canonical_pypi_url("https://pypi.org/simple/"));
        assert!(is_canonical_pypi_url("https://pypi.python.org:443/simple"));
        assert!(!is_canonical_pypi_url("https://pypi.org:8443/simple"));
        assert!(!is_canonical_pypi_url("https://pypi.org.evil.com/simple"));
        assert!(!is_canonical_pypi_url("http://pypi.org/simple"));
    }

    #[test]
    fn poetry_lock_keeps_package_open_across_subtables_and_classifies_sources() {
        let poetry = r#"
[metadata]
files = [
  "ignored.whl"
]

[[package]]
name = "requests"
name = "ignored-dup"
version = ""
version = "2.32.3"
version = "9.9.9"
tags = [
  ["nested"],
]
[package.dependencies]
urllib3 = ">=2.0"
[package.extras]
security = ["cryptography"]
[[package.files]]
file = "requests.whl"
hash = "sha256:abc"

[[package]]
name = ""
name = "acme-corp"
version = "1.0.0"
[package.extras]
dev = ["pytest"]
[package.source]
type = "legacy"
url = "https://artifactory.corp.example/api/pypi/pypi-virtual/simple"
url = ""

[[package]]
name = "pypi-legacy"
version = "2.0.0"
[package.source]
type = "LEGACY"
url = "https://pypi.org/simple/"

[[package]]
name = "local-dir"
version = "0.1.0"
[package.source]
type = "directory"
url = "../local-dir"

[[package]]
name = "git-lib"
version = "0.2.0"
[package.source]
type = "git"
url = "https://git.corp.example/acme/lib.git#main"

[[package]]
name = "bad-legacy"
version = "0.3.0"
[package.source]
type = "legacy"
url = "http://internal.corp/simple"

[[package]]
name = "empty-legacy"
version = "0.4.0"
[package.source]
type = "legacy"

[metadata]
lock-version = "2.0"
"#;
        let graph = parse_poetry_lock_graph(&mem_file("poetry.lock", poetry));
        assert_eq!(graph.deps.len(), 7, "got {:?}", graph.deps);
        assert!(
            graph
                .edges
                .contains(&("requests".to_string(), "urllib3".to_string()))
        );
        let find = |n: &str| graph.deps.iter().find(|d| d.name == n);
        assert_eq!(find("requests").map(|d| d.pos.line.get()), Some(11));
        assert_eq!(find("requests").map(|d| d.version.as_str()), Some("2.32.3"));
        assert_eq!(
            find("requests").map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
            Some((OsvQueryEligibility::VerifiedPublic, None))
        );
        assert_eq!(
            find("pypi-legacy").map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
            Some((OsvQueryEligibility::VerifiedPublic, None))
        );
        assert_eq!(
            find("acme-corp").map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
            Some((
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                Some("https://artifactory.corp.example/api/pypi/pypi-virtual/simple")
            ))
        );
        for non_pub in ["local-dir", "git-lib", "bad-legacy", "empty-legacy"] {
            assert_eq!(
                find(non_pub).map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
                Some((OsvQueryEligibility::NonPublicLocalOrPrivate, None)),
                "unexpected classification for {non_pub}"
            );
        }
    }

    #[test]
    fn uv_lock_classifies_inline_and_subtable_sources_and_preserves_edges() {
        let uv = r#"
version = 1
[package.source]
registry = "https://ignored-outside.example/simple"

[[package]]
name = "my-app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "requests" },
    { name = 'acme-priv' },
]

[[package]]
name = ""
name = "requests"
name = "ignored-dup"
version = ""
version = "2.32.3"
version = "9.9.9"
source = { registry = "https://pypi.org/simple" } # public
[package.metadata]
requires-dist = [{ name = "ignored" }]
[[package.wheels]]
url = "https://pypi.org/ignored.whl"

[[package]]
name = "acme-priv"
version = "1.2.3"
source = { registry = "https://nexus.corp.example/repository/pypi/simple" }

[[package]]
name = "edit-pkg"
version = "0.6.0"
source = { editable = "packages/edit-pkg" }
dependencies = [
    { name = "edit-dep" },
]

[[package]]
name = "subtable-pub"
version = "1.0.0"
[package.metadata]
note = "before-source"
[package.source]
registry = "https://pypi.python.org/simple"
"#;
        let graph = parse_uv_lock_graph(&mem_file("uv.lock", uv));
        assert_eq!(graph.deps.len(), 5, "got {:?}", graph.deps);
        assert!(graph.direct_roots.contains("requests"));
        assert!(graph.direct_roots.contains("acme-priv"));
        assert!(graph.direct_roots.contains("edit-dep"));
        assert!(
            graph
                .edges
                .contains(&("my-app".to_string(), "requests".to_string()))
        );
        let find = |n: &str| graph.deps.iter().find(|d| d.name == n);
        assert_eq!(find("my-app").map(|d| d.pos.line.get()), Some(8));
        assert_eq!(find("requests").map(|d| d.version.as_str()), Some("2.32.3"));
        assert_eq!(
            find("requests").map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
            Some((OsvQueryEligibility::VerifiedPublic, None))
        );
        assert_eq!(
            find("subtable-pub").map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
            Some((OsvQueryEligibility::VerifiedPublic, None))
        );
        assert_eq!(
            find("acme-priv").map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
            Some((
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                Some("https://nexus.corp.example/repository/pypi/simple")
            ))
        );
        for non_pub in ["my-app", "edit-pkg"] {
            assert_eq!(
                find(non_pub).map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
                Some((OsvQueryEligibility::NonPublicLocalOrPrivate, None)),
                "unexpected classification for {non_pub}"
            );
        }
    }

    #[test]
    fn uv_lock_rejects_missing_git_multi_key_and_malformed_sources() {
        let uv = r#"
[[package]]
name = "missing-source"
version = "1.0.0"

[[package]]
name = "git-pkg"
version = "0.5.0"
source = { git = "https://github.com/acme/repo.git#rev=deadbeef" }

[[package]]
name = "multi-key"
version = "0.7.0"
source = { registry = "https://pypi.org/simple", path = "local" }

[[package]]
name = "malformed-src"
version = "0.8.0"
source = broken

[[package]]
name = "subtable-multi"
version = "1.1.0"
[package.source]
registry = "https://pypi.org/simple"
extra = "bad"
"#;
        let graph = parse_uv_lock_graph(&mem_file("uv.lock", uv));
        assert_eq!(graph.deps.len(), 5, "got {:?}", graph.deps);
        for non_pub in [
            "missing-source",
            "git-pkg",
            "multi-key",
            "malformed-src",
            "subtable-multi",
        ] {
            assert_eq!(
                graph
                    .deps
                    .iter()
                    .find(|d| d.name == non_pub)
                    .map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
                Some((OsvQueryEligibility::NonPublicLocalOrPrivate, None)),
                "unexpected classification for {non_pub}"
            );
        }
    }

    #[test]
    fn requirements_txt_handles_index_directives_continuations_and_pep503() {
        let plain = parse_requirements_txt(&mem_file(
            "requirements.txt",
            "PyYAML==5.3.1 # comment\nrequests[security]==2.32.3\nzope.interface===6.0\n",
        ));
        assert_eq!(plain.len(), 3);
        assert!(
            plain
                .iter()
                .all(|d| d.osv_eligibility == OsvQueryEligibility::UnknownOrigin)
        );
        assert_eq!(plain.get(1).map(|d| d.name.as_str()), Some("requests"));

        let pub_idx = parse_requirements_txt(&mem_file(
            "requirements.txt",
            "--index-url=https://pypi.org/simple/\nurllib3==2.0.5 \\\n  ; python_version >= '3.9'\n",
        ));
        assert_eq!(pub_idx.len(), 1);
        assert_eq!(
            pub_idx.first().map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );

        let priv_short = parse_requirements_txt(&mem_file(
            "requirements.txt",
            "-ihttps://mirror.corp.example/pypi/simple\nacme-sdk==1.0.0\n",
        ));
        assert_eq!(
            priv_short
                .first()
                .map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
            Some((
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                Some("https://mirror.corp.example/pypi/simple")
            ))
        );

        for (label, content) in [
            ("no-index", "--no-index\nacme-lib==1.0.0\n"),
            (
                "extra-index",
                "requests==2.32.3\n--extra-index-url https://corp.example/simple\n",
            ),
            ("malformed-index", "--index-url\nrequests==2.32.3\n"),
            (
                "multi-index",
                "--index-url https://pypi.org/simple\n--index-url https://corp.example/simple\nrequests==2.32.3\n",
            ),
        ] {
            let deps = parse_requirements_txt(&mem_file("requirements.txt", content));
            assert_eq!(deps.len(), 1, "{label}: {deps:?}");
            assert_eq!(
                deps.first()
                    .map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
                Some((OsvQueryEligibility::NonPublicLocalOrPrivate, None)),
                "{label}"
            );
        }
    }

    #[test]
    fn requirements_txt_blocks_wheelhouse_tab_and_inline_directives() {
        let pub_hashed = parse_requirements_txt(&mem_file(
            "requirements.txt",
            "--index-url https://pypi.org/simple\npublic-pkg==1.0.0 --hash=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
        ));
        assert_eq!(pub_hashed.len(), 1);
        assert_eq!(
            pub_hashed.first().map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );

        for (label, content) in [
            (
                "find-links-space",
                "--index-url https://pypi.org/simple\n--find-links ./wheels\nacme-wheel==1.0.0\n",
            ),
            (
                "find-links-eq",
                "--index-url https://pypi.org/simple\n--find-links=https://wheels.corp.example/\nacme-wheel==1.0.0\n",
            ),
            (
                "find-links-empty",
                "--index-url https://pypi.org/simple\n--find-links\nacme-wheel==1.0.0\n",
            ),
            (
                "short-f-space",
                "--index-url https://pypi.org/simple\n-f ./wheels\nacme-wheel==1.0.0\n",
            ),
            (
                "short-f-inline",
                "--index-url https://pypi.org/simple\n-f./wheels\nacme-wheel==1.0.0\n",
            ),
            (
                "short-f-eq",
                "--index-url https://pypi.org/simple\n-f=https://wheels.corp.example/simple\nacme-wheel==1.0.0\n",
            ),
            (
                "trusted-host-space",
                "--index-url https://pypi.org/simple\n--trusted-host internal.corp.example\nacme-wheel==1.0.0\n",
            ),
            (
                "trusted-host-eq",
                "--index-url https://pypi.org/simple\n--trusted-host=internal.corp.example\nacme-wheel==1.0.0\n",
            ),
            (
                "trusted-host-empty",
                "--index-url https://pypi.org/simple\n--trusted-host\nacme-wheel==1.0.0\n",
            ),
            (
                "no-index-tab-find-links",
                "--index-url https://pypi.org/simple\n--no-index\t--find-links ./wheels\nacme-secret==1.0.0\n",
            ),
            (
                "inline-no-index-after-index-url",
                "--index-url https://pypi.org/simple --no-index\nacme-secret==1.0.0\n",
            ),
            (
                "inline-find-links-on-req-line",
                "--index-url https://pypi.org/simple\nacme-secret==1.0.0 --find-links ./wheels\n",
            ),
            (
                "inline-short-f-on-req-line",
                "--index-url https://pypi.org/simple\nacme-secret==1.0.0 -f./wheels\n",
            ),
            (
                "inline-trusted-host-on-req-line",
                "--index-url https://pypi.org/simple\nacme-secret==1.0.0 --trusted-host=internal.corp.example\n",
            ),
            (
                "no-index-eq",
                "--index-url https://pypi.org/simple\n--no-index=true\nacme-secret==1.0.0\n",
            ),
            (
                "extra-index-url-eq",
                "--index-url https://pypi.org/simple\n--extra-index-url=https://mirror.example/simple\nacme-secret==1.0.0\n",
            ),
            (
                "extra-index-url-space",
                "--index-url https://pypi.org/simple\n--extra-index-url https://mirror.example/simple\nacme-secret==1.0.0\n",
            ),
        ] {
            let deps = parse_requirements_txt(&mem_file("requirements.txt", content));
            assert_eq!(deps.len(), 1, "{label}: {deps:?}");
            assert_eq!(
                deps.first()
                    .map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
                Some((OsvQueryEligibility::NonPublicLocalOrPrivate, None)),
                "{label}"
            );
        }
    }

    #[test]
    fn requirements_txt_ignores_prefix_colliding_unknown_flags() {
        // Prefix-colliding unknown flags must not trip exact flag matching.
        for (label, content) in [
            (
                "find-links-other",
                "--index-url https://pypi.org/simple\n--find-links-other foo\npublic-pkg==1.0.0\n",
            ),
            (
                "trusted-host-other",
                "--index-url https://pypi.org/simple\n--trusted-host-other bar\npublic-pkg==1.0.0\n",
            ),
            (
                "no-index-other",
                "--index-url https://pypi.org/simple\n--no-index-other\npublic-pkg==1.0.0\n",
            ),
            (
                "extra-index-url-other",
                "--index-url https://pypi.org/simple\n--extra-index-url-other\npublic-pkg==1.0.0\n",
            ),
        ] {
            let deps = parse_requirements_txt(&mem_file("requirements.txt", content));
            assert_eq!(deps.len(), 1, "{label}: {deps:?}");
            assert_eq!(
                deps.first()
                    .map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
                Some((OsvQueryEligibility::VerifiedPublic, None)),
                "{label}"
            );
        }
    }

    #[test]
    fn requirements_txt_rejects_hostile_lines_and_handles_boundaries() {
        let hostile = "\
git+https://git.corp.example/acme/pkg.git#egg=acme==1.0.0
https://corp.example/wheel.whl?k==v
./local/pkg==1.0.0
acme @ https://corp.example/acme-1.0.0.whl#sha256==deadbeef
bad[extra]trailing==1.0.0
bad[ext!]==1.0.0
-bad-name==1.0.0
valid-pkg==1.0/bad
valid-pkg==1.0\\bad
valid-pkg==1.0@bad
valid-pkg==1.0\x1fbad
";
        assert_eq!(
            parse_requirements_txt(&mem_file("requirements.txt", hostile)),
            Vec::new()
        );
        assert_eq!(strip_pip_comment("pkg==1.0#frag"), "pkg==1.0#frag");
        assert_eq!(strip_pip_comment("pkg==1.0 # c"), "pkg==1.0 ");
        let exact_ver = format!("pkg=={}\n", "1".repeat(MAX_REQ_VERSION_BYTES));
        assert_eq!(
            parse_requirements_txt(&mem_file("requirements.txt", &exact_ver)).len(),
            1
        );
        let over_ver = format!("pkg=={}\n", "1".repeat(MAX_REQ_VERSION_BYTES + 1));
        assert_eq!(
            parse_requirements_txt(&mem_file("requirements.txt", &over_ver)),
            Vec::new()
        );
        let comma_ver = parse_requirements_txt(&mem_file(
            "requirements.txt",
            "demo==1.2.3,!=1.2.4 \\\n  --hash=sha256:abc\n",
        ));
        assert_eq!(comma_ver.first().map(|d| d.version.as_str()), Some("1.2.3"));
        let (joined, overflowed) = collect_req_logical_lines("a \\\n  b\ntail \\");
        assert!(!overflowed);
        assert_eq!(
            joined,
            vec![(1, "a b".to_string()), (3, "tail".to_string())]
        );
        let exact_line = "a".repeat(MAX_REQ_LOGICAL_LINE_BYTES);
        let (ok_lines, ok_ovf) = collect_req_logical_lines(&exact_line);
        assert!(!ok_ovf);
        assert_eq!(ok_lines.len(), 1);
        let over_line = format!(
            "{}\nrequests==2.32.3\n",
            "a".repeat(MAX_REQ_LOGICAL_LINE_BYTES + 1)
        );
        let over_deps = parse_requirements_txt(&mem_file("requirements.txt", &over_line));
        assert_eq!(
            over_deps
                .first()
                .map(|d| (d.osv_eligibility, d.registry_url.as_deref())),
            Some((OsvQueryEligibility::NonPublicLocalOrPrivate, None))
        );
        let cont_over = format!("{} \\\nb\n", "a".repeat(MAX_REQ_LOGICAL_LINE_BYTES - 1));
        assert!(collect_req_logical_lines(&cont_over).1);
    }
}
