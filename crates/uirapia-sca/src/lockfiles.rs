// SPDX-License-Identifier: Apache-2.0

//! Exact-line lockfile parsers for `Cargo.lock`, `poetry.lock`, `uv.lock`, `package-lock.json`,
//! `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `requirements.txt`, `go.mod`, `pom.xml`, `build.gradle`,
//! `composer.lock`, `conanfile.txt`, `vcpkg.json`, and `Gemfile.lock`.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::Path;

use serde_json::{Map, Value};
use uirapia_core::{DependencyScope, ScannedFile, SourcePosition};

use crate::js_lockfiles::{
    classify_npm_registry_url, is_non_public_npm_protocol, parse_bun_lock_graph,
    parse_pnpm_lock_yaml_graph, parse_yarn_lock_graph, upsert_parsed_dep,
};
use crate::origin_classifiers::{
    MAX_GEM_REMOTES_PER_BLOCK, classify_cargo_source, classify_composer_package_origin,
    classify_gemfile_remotes, classify_go_module_origin, classify_maven_gradle_origin,
    is_local_go_replace,
};

const MAX_BUNDLE_PARENT_DEPTH: usize = 32;

pub(crate) const MAX_LOCKFILE_DEPENDENCIES: usize = 100_000;
pub(crate) const MAX_LOCKFILE_EDGES: usize = 65_536;
pub(crate) const MAX_RESOLVED_ANCESTORS: usize = 64;

#[derive(Debug, Clone, Default)]
pub(crate) struct ParsedLockfile {
    pub(crate) deps: Vec<ParsedDependency>,
    pub(crate) direct_roots: BTreeSet<String>,
    pub(crate) edges: Vec<(String, String)>,
}

pub(crate) fn push_edge(edges: &mut Vec<(String, String)>, parent: &str, child: &str) {
    let p = parent.trim();
    let c = child.trim();
    if edges.len() >= MAX_LOCKFILE_EDGES || p.is_empty() || c.is_empty() || p == c {
        return;
    }
    edges.push((p.to_string(), c.to_string()));
}

pub(crate) fn build_reverse_adjacency(edges: &[(String, String)]) -> HashMap<&str, Vec<&str>> {
    let mut rev: HashMap<&str, Vec<&str>> = HashMap::new();
    for (parent, child) in edges {
        rev.entry(child.as_str()).or_default().push(parent.as_str());
    }
    rev
}

/// Resolves direct workspace ancestor dependencies that pull in `target` via lockfile edges.
/// Bounded and cycle-safe against hostile/fuzzed dependency graphs.
pub(crate) fn resolve_direct_ancestors(
    target: &str,
    direct_roots: &BTreeSet<String>,
    reverse_adj: &HashMap<&str, Vec<&str>>,
) -> Vec<String> {
    let Some(immediate_parents) = reverse_adj.get(target) else {
        return Vec::new();
    };
    let mut visited: BTreeSet<&str> = BTreeSet::new();
    visited.insert(target);
    let mut queue: VecDeque<&str> = VecDeque::new();
    let mut roots: BTreeSet<String> = BTreeSet::new();
    let mut fallback_top: BTreeSet<String> = BTreeSet::new();

    for &p in immediate_parents {
        if visited.insert(p) {
            queue.push_back(p);
        }
    }

    while let Some(node) = queue.pop_front() {
        if visited.len() > MAX_LOCKFILE_DEPENDENCIES {
            break;
        }
        if direct_roots.contains(node) {
            roots.insert(node.to_string());
            if roots.len() >= MAX_RESOLVED_ANCESTORS {
                break;
            }
            continue;
        }
        match reverse_adj.get(node) {
            Some(parents) if !parents.is_empty() => {
                let mut pushed_any = false;
                for &p in parents {
                    if visited.insert(p) {
                        queue.push_back(p);
                        pushed_any = true;
                    }
                }
                if !pushed_any && fallback_top.len() < MAX_RESOLVED_ANCESTORS {
                    fallback_top.insert(node.to_string());
                }
            }
            _ => {
                if fallback_top.len() < MAX_RESOLVED_ANCESTORS {
                    fallback_top.insert(node.to_string());
                }
            }
        }
    }

    if !roots.is_empty() {
        roots.into_iter().collect()
    } else if !fallback_top.is_empty() {
        fallback_top.into_iter().collect()
    } else {
        let mut imm: BTreeSet<String> = immediate_parents
            .iter()
            .filter(|&&p| p != target)
            .map(|&p| p.to_string())
            .collect();
        while imm.len() > MAX_RESOLVED_ANCESTORS {
            imm.pop_last();
        }
        imm.into_iter().collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum OsvQueryEligibility {
    VerifiedPublic,
    #[default]
    UnknownOrigin,
    NonPublicLocalOrPrivate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedDependency {
    pub(crate) name: String,
    pub(crate) osv_package: Option<String>,
    pub(crate) version: String,
    pub(crate) ecosystem: &'static str,
    pub(crate) pos: SourcePosition,
    pub(crate) osv_eligibility: OsvQueryEligibility,
    pub(crate) registry_url: Option<String>,
    pub(crate) extra_registry_urls: Vec<String>,
    pub(crate) dependency_scope: Option<DependencyScope>,
}

pub(crate) fn propagate_graph_dependency_scopes_with_caps(
    graph: &mut ParsedLockfile,
    scoped_roots: &[(DependencyScope, Vec<String>)],
    max_nodes: usize,
    max_steps: usize,
) {
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for (parent, child) in &graph.edges {
        adj.entry(parent.as_str()).or_default().push(child.as_str());
    }
    let mut resolved: HashMap<&str, DependencyScope> = HashMap::new();
    let mut queue: VecDeque<(&str, DependencyScope)> = VecDeque::new();
    for (scope, roots) in scoped_roots {
        for root_name in roots {
            let key = root_name.as_str();
            let prev = resolved.get(key).copied();
            let merged = DependencyScope::merge_opt(prev, Some(*scope));
            if merged != prev
                && let Some(next_scope) = merged
            {
                resolved.insert(key, next_scope);
                queue.push_back((key, next_scope));
            }
        }
    }
    let mut steps = 0usize;
    while let Some((node, scope)) = queue.pop_front() {
        steps += 1;
        if steps > max_steps {
            break;
        }
        let Some(children) = adj.get(node) else {
            continue;
        };
        for &child in children {
            let prev = resolved.get(child).copied();
            let merged = DependencyScope::merge_opt(prev, Some(scope));
            if merged != prev
                && let Some(next_scope) = merged
                && (resolved.contains_key(child) || resolved.len() < max_nodes)
            {
                resolved.insert(child, next_scope);
                queue.push_back((child, next_scope));
            }
        }
    }
    for dep in &mut graph.deps {
        if let Some(&propagated) = resolved.get(dep.name.as_str()) {
            dep.dependency_scope =
                DependencyScope::merge_opt(dep.dependency_scope, Some(propagated));
        }
    }
}

/// Propagates lifecycle scopes declared on root manifests (`uv.lock`, `pnpm-lock.yaml`,
/// `bun.lock`) across directed dependency edges using `Prod > Optional > Dev > Test` precedence,
/// bounded by `MAX_LOCKFILE_DEPENDENCIES`.
pub(crate) fn propagate_graph_dependency_scopes(
    graph: &mut ParsedLockfile,
    scoped_roots: &[(DependencyScope, Vec<String>)],
) {
    propagate_graph_dependency_scopes_with_caps(
        graph,
        scoped_roots,
        MAX_LOCKFILE_DEPENDENCIES,
        MAX_LOCKFILE_DEPENDENCIES.saturating_mul(4),
    );
}

fn classify_npm_lock_scope(entry: &Value) -> DependencyScope {
    if entry.get("dev").and_then(Value::as_bool) == Some(true)
        || entry.get("devOptional").and_then(Value::as_bool) == Some(true)
    {
        DependencyScope::Dev
    } else if entry.get("optional").and_then(Value::as_bool) == Some(true) {
        DependencyScope::Optional
    } else {
        DependencyScope::Prod
    }
}

fn classify_gradle_scope(line: &str) -> Option<DependencyScope> {
    let config = line
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '(' | '\'' | '"'))
        .find(|tok| !tok.is_empty())?;
    match config {
        "testImplementation"
        | "testCompileOnly"
        | "testRuntimeOnly"
        | "androidTestImplementation"
        | "testCompile" => Some(DependencyScope::Test),
        "implementation" | "api" | "compileOnly" | "runtimeOnly" | "compile" => {
            Some(DependencyScope::Prod)
        }
        _ => None,
    }
}

/// Returns `true` when `rel_path` matches a supported lockfile or dependency manifest filename.
#[must_use]
pub fn is_lockfile_path(rel_path: &Path) -> bool {
    let Some(name) = rel_path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if [
        "cargo.lock",
        "poetry.lock",
        "uv.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "requirements.txt",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "composer.lock",
        "conanfile.txt",
        "vcpkg.json",
        "gemfile.lock",
    ]
    .iter()
    .any(|cand| name.eq_ignore_ascii_case(cand))
    {
        return true;
    }
    let is_requirements_prefix = name
        .get(.."requirements".len())
        .is_some_and(|head| head.eq_ignore_ascii_case("requirements"));
    let is_txt_ext = rel_path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"));
    is_requirements_prefix && is_txt_ext
}

pub(crate) fn is_lockfile(file: &ScannedFile) -> bool {
    is_lockfile_path(&file.rel_path)
}

pub(crate) fn parse_lockfile_graph(file: &ScannedFile) -> ParsedLockfile {
    let Some(name) = file.file_name_str() else {
        return ParsedLockfile::default();
    };
    let lower = name.to_ascii_lowercase();
    if lower == "cargo.lock" {
        parse_cargo_lock_graph(file)
    } else if lower == "poetry.lock" {
        crate::python_lockfiles::parse_poetry_lock_graph(file)
    } else if lower == "uv.lock" {
        crate::python_lockfiles::parse_uv_lock_graph(file)
    } else if lower == "package-lock.json" {
        parse_package_lock_json_graph(file)
    } else if lower == "pnpm-lock.yaml" {
        parse_pnpm_lock_yaml_graph(file)
    } else if lower == "yarn.lock" {
        parse_yarn_lock_graph(file)
    } else if lower == "bun.lock" {
        parse_bun_lock_graph(file)
    } else if lower == "composer.lock" {
        parse_composer_lock_graph(file)
    } else if lower == "gemfile.lock" {
        parse_gemfile_lock_graph(file)
    } else {
        let deps = if lower == "go.mod" {
            parse_go_mod(file)
        } else if lower == "pom.xml" {
            parse_maven_pom_xml(file)
        } else if lower == "build.gradle" || lower == "build.gradle.kts" {
            parse_gradle_build(file)
        } else if lower == "conanfile.txt" {
            parse_conanfile_txt(file)
        } else if lower == "vcpkg.json" {
            parse_vcpkg_json(file)
        } else if lower == "requirements.txt"
            || (lower.starts_with("requirements")
                && file
                    .extension_lower()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("txt")))
        {
            crate::python_lockfiles::parse_requirements_txt(file)
        } else {
            Vec::new()
        };
        ParsedLockfile {
            deps,
            ..ParsedLockfile::default()
        }
    }
}

pub(crate) fn parse_lockfile(file: &ScannedFile) -> Vec<ParsedDependency> {
    parse_lockfile_graph(file).deps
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

fn extract_cargo_dep_names_from_array_chunk(chunk: &str, pending_deps: &mut Vec<String>) {
    let mut rest = chunk;
    while let Some((_, after_open)) = rest.split_once('"') {
        let Some((item, after_close)) = after_open.split_once('"') else {
            break;
        };
        if let Some(name) = item.split_ascii_whitespace().next()
            && !name.is_empty()
        {
            pending_deps.push(name.to_string());
        }
        rest = after_close;
    }
}

fn flush_cargo_pkg_graph(
    graph: &mut ParsedLockfile,
    pkg_name: &mut Option<String>,
    pkg_ver: &mut Option<(String, usize)>,
    pkg_source: &mut Option<String>,
    pkg_deps: &mut Vec<String>,
) {
    if graph.deps.len() >= MAX_LOCKFILE_DEPENDENCIES {
        *pkg_name = None;
        *pkg_ver = None;
        *pkg_source = None;
        pkg_deps.clear();
        return;
    }
    let source = pkg_source.take();
    let has_source = source.is_some();
    let deps_list = std::mem::take(pkg_deps);
    if let (Some(name), Some((version, line))) = (pkg_name.take(), pkg_ver.take()) {
        if !has_source {
            // Workspace/path members without `source` are direct roots for transitive edges.
            for child in &deps_list {
                graph.direct_roots.insert(child.clone());
            }
        }
        for child in &deps_list {
            push_edge(&mut graph.edges, &name, child);
        }
        let (osv_eligibility, registry_url) = classify_cargo_source(source.as_deref());
        graph.deps.push(ParsedDependency {
            name,
            osv_package: None,
            version,
            ecosystem: "cargo",
            pos: SourcePosition::from_1_based(line, 1),
            osv_eligibility,
            registry_url,
            extra_registry_urls: Vec::new(),
            dependency_scope: None,
        });
    } else {
        *pkg_name = None;
        *pkg_ver = None;
    }
}

fn parse_cargo_lock_graph(file: &ScannedFile) -> ParsedLockfile {
    let mut graph = ParsedLockfile::default();
    let mut in_pkg = false;
    let mut in_deps_array = false;
    let mut pkg_name: Option<String> = None;
    let mut pkg_ver: Option<(String, usize)> = None;
    let mut pkg_source: Option<String> = None;
    let mut pkg_deps: Vec<String> = Vec::new();

    for (idx, raw_line) in file.content.lines().enumerate() {
        if graph.deps.len() >= MAX_LOCKFILE_DEPENDENCIES {
            break;
        }
        let line_no = idx + 1;
        let trimmed = crate::python_lockfiles::strip_toml_comment(raw_line).trim();
        if in_deps_array {
            extract_cargo_dep_names_from_array_chunk(trimmed, &mut pkg_deps);
            if trimmed.contains(']') {
                in_deps_array = false;
            }
            continue;
        }
        if trimmed == "[[package]]" {
            flush_cargo_pkg_graph(
                &mut graph,
                &mut pkg_name,
                &mut pkg_ver,
                &mut pkg_source,
                &mut pkg_deps,
            );
            in_pkg = true;
        } else if trimmed.starts_with('[') {
            flush_cargo_pkg_graph(
                &mut graph,
                &mut pkg_name,
                &mut pkg_ver,
                &mut pkg_source,
                &mut pkg_deps,
            );
            in_pkg = false;
        } else if in_pkg && let Some((lhs, rhs)) = trimmed.split_once('=') {
            let key = lhs.trim();
            let val = strip_toml_quotes(rhs);
            if key == "name" && !val.is_empty() {
                pkg_name = Some(val.to_string());
            } else if key == "version" && !val.is_empty() {
                pkg_ver = Some((val.to_string(), line_no));
            } else if key == "source" && !val.is_empty() {
                pkg_source = Some(val.to_string());
            } else if key == "dependencies" {
                let rhs_trim = rhs.trim();
                if rhs_trim.starts_with('[') {
                    extract_cargo_dep_names_from_array_chunk(rhs_trim, &mut pkg_deps);
                    if !rhs_trim.contains(']') {
                        in_deps_array = true;
                    }
                }
            }
        }
    }
    flush_cargo_pkg_graph(
        &mut graph,
        &mut pkg_name,
        &mut pkg_ver,
        &mut pkg_source,
        &mut pkg_deps,
    );
    graph
}

struct JsonOffsetFrame {
    key: Option<String>,
    key_offset: usize,
    pending_key: Option<(String, usize)>,
    expect_value: bool,
    direct_version: Option<(String, usize)>,
}

fn read_json_string_token(bytes: &[u8], content: &str, start: usize) -> Option<(String, usize)> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut i = start + 1;
    let mut has_escape = false;
    while let Some(&b) = bytes.get(i) {
        if b == b'\\' {
            has_escape = true;
            i += 2;
            continue;
        }
        if b == b'"' {
            let raw = content.get(start..=i)?;
            let decoded = if has_escape {
                serde_json::from_str::<String>(raw).ok()?
            } else {
                content.get(start + 1..i)?.to_string()
            };
            return Some((decoded, i + 1));
        }
        i += 1;
    }
    None
}

fn index_json_version_offsets(content: &str) -> HashMap<String, Vec<(Option<String>, usize)>> {
    let mut map: HashMap<String, Vec<(Option<String>, usize)>> = HashMap::new();
    let bytes = content.as_bytes();
    let mut stack: Vec<JsonOffsetFrame> = Vec::new();
    let mut i = 0usize;

    while let Some(&b) = bytes.get(i) {
        match b {
            b'"' => {
                let Some((val, next_i)) = read_json_string_token(bytes, content, i) else {
                    break;
                };
                if let Some(top) = stack.last_mut() {
                    if top.expect_value {
                        if let Some((k, k_off)) = top.pending_key.take()
                            && k == "version"
                            && top.direct_version.is_none()
                        {
                            top.direct_version = Some((val, k_off));
                        }
                        top.expect_value = false;
                    } else {
                        top.pending_key = Some((val, i));
                    }
                }
                i = next_i;
            }
            b':' => {
                if let Some(top) = stack.last_mut()
                    && top.pending_key.is_some()
                {
                    top.expect_value = true;
                }
                i += 1;
            }
            b',' => {
                if let Some(top) = stack.last_mut() {
                    top.pending_key = None;
                    top.expect_value = false;
                }
                i += 1;
            }
            b'{' => {
                let (key, key_offset) = if let Some(top) = stack.last_mut()
                    && top.expect_value
                {
                    top.expect_value = false;
                    match top.pending_key.take() {
                        Some((k, off)) => (Some(k), off),
                        None => (None, i),
                    }
                } else {
                    (None, i)
                };
                stack.push(JsonOffsetFrame {
                    key,
                    key_offset,
                    pending_key: None,
                    expect_value: false,
                    direct_version: None,
                });
                i += 1;
            }
            b'}' => {
                if let Some(frame) = stack.pop()
                    && let Some(key) = frame.key
                    && !key.is_empty()
                {
                    let (ver_opt, off) = match frame.direct_version {
                        Some((v, v_off)) => (Some(v), v_off),
                        None => (None, frame.key_offset),
                    };
                    map.entry(key).or_default().push((ver_opt, off));
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    map
}

fn lookup_indexed_pos(
    file: &ScannedFile,
    offsets: &HashMap<String, Vec<(Option<String>, usize)>>,
    key: &str,
    version: &str,
) -> SourcePosition {
    if let Some(entries) = offsets.get(key) {
        if let Some(&(_, off)) = entries.iter().find(|(v, _)| v.as_deref() == Some(version)) {
            return file.line_index.position_at_byte(&file.content, off);
        }
        if let Some(&(_, off)) = entries.first() {
            return file.line_index.position_at_byte(&file.content, off);
        }
    }
    SourcePosition::one()
}

fn record_json_dep_edges(
    entry: &Value,
    parent: &str,
    fields: &[&str],
    edges: &mut Vec<(String, String)>,
) {
    for field in fields {
        if let Some(map) = entry.get(*field).and_then(Value::as_object) {
            for child in map.keys() {
                push_edge(edges, parent, child);
            }
        }
    }
}

fn is_npm_bundled(entry: &Value) -> bool {
    entry.get("inBundle").and_then(Value::as_bool) == Some(true)
        || entry.get("bundled").and_then(Value::as_bool) == Some(true)
}

fn is_npm_entry_explicitly_private(entry: &Value) -> bool {
    entry.get("private").and_then(Value::as_bool) == Some(true)
        || entry
            .get("version")
            .and_then(Value::as_str)
            .is_some_and(is_non_public_npm_protocol)
        || entry
            .get("from")
            .and_then(Value::as_str)
            .is_some_and(is_non_public_npm_protocol)
}

fn resolve_bundled_parent_origin(
    key: &str,
    packages: &Map<String, Value>,
) -> (OsvQueryEligibility, Option<String>) {
    let mut cur_key = key;
    for _ in 0..MAX_BUNDLE_PARENT_DEPTH {
        let Some((prefix, _)) = cur_key.rsplit_once("node_modules/") else {
            return (OsvQueryEligibility::NonPublicLocalOrPrivate, None);
        };
        let parent_key = prefix.trim_end_matches('/');
        if parent_key.is_empty() || !parent_key.contains("node_modules/") {
            return (OsvQueryEligibility::NonPublicLocalOrPrivate, None);
        }
        let Some(parent_entry) = packages.get(parent_key) else {
            return (OsvQueryEligibility::UnknownOrigin, None);
        };
        if parent_entry.get("link").and_then(Value::as_bool) == Some(true)
            || is_npm_entry_explicitly_private(parent_entry)
        {
            return (OsvQueryEligibility::NonPublicLocalOrPrivate, None);
        }
        match parent_entry.get("resolved") {
            Some(Value::String(url)) => return classify_npm_registry_url(url),
            Some(_) if !is_npm_bundled(parent_entry) => {
                return (OsvQueryEligibility::NonPublicLocalOrPrivate, None);
            }
            None if !is_npm_bundled(parent_entry) => {
                return (OsvQueryEligibility::UnknownOrigin, None);
            }
            _ => cur_key = parent_key,
        }
    }
    (OsvQueryEligibility::NonPublicLocalOrPrivate, None)
}

pub(crate) fn classify_npm_package_entry(
    key: &str,
    entry: &Value,
    packages: &Map<String, Value>,
) -> (OsvQueryEligibility, Option<String>) {
    if is_npm_entry_explicitly_private(entry) {
        return (OsvQueryEligibility::NonPublicLocalOrPrivate, None);
    }
    match entry.get("resolved") {
        Some(Value::String(url)) => classify_npm_registry_url(url),
        Some(_) => {
            if is_npm_bundled(entry) {
                resolve_bundled_parent_origin(key, packages)
            } else {
                (OsvQueryEligibility::NonPublicLocalOrPrivate, None)
            }
        }
        None => {
            if is_npm_bundled(entry) {
                resolve_bundled_parent_origin(key, packages)
            } else {
                (OsvQueryEligibility::UnknownOrigin, None)
            }
        }
    }
}

fn classify_npm_v1_entry(
    entry: &Value,
    parent_origin: Option<&(OsvQueryEligibility, Option<String>)>,
) -> (OsvQueryEligibility, Option<String>) {
    if is_npm_entry_explicitly_private(entry) {
        return (OsvQueryEligibility::NonPublicLocalOrPrivate, None);
    }
    match entry.get("resolved") {
        Some(Value::String(url)) => classify_npm_registry_url(url),
        Some(_) => {
            if is_npm_bundled(entry) {
                parent_origin
                    .cloned()
                    .unwrap_or((OsvQueryEligibility::NonPublicLocalOrPrivate, None))
            } else {
                (OsvQueryEligibility::NonPublicLocalOrPrivate, None)
            }
        }
        None => {
            if is_npm_bundled(entry) {
                parent_origin
                    .cloned()
                    .unwrap_or((OsvQueryEligibility::NonPublicLocalOrPrivate, None))
            } else {
                (OsvQueryEligibility::UnknownOrigin, None)
            }
        }
    }
}

struct NpmV1Ctx<'a> {
    file: &'a ScannedFile,
    offsets: &'a HashMap<String, Vec<(Option<String>, usize)>>,
    seen: &'a mut HashMap<(String, String), usize>,
    graph: &'a mut ParsedLockfile,
}

fn collect_npm_deps_tree(
    ctx: &mut NpmV1Ctx<'_>,
    deps_map: &Map<String, Value>,
    parent_pkg: Option<&str>,
    parent_origin: Option<&(OsvQueryEligibility, Option<String>)>,
    depth: usize,
) {
    if depth > 16 || ctx.graph.deps.len() >= MAX_LOCKFILE_DEPENDENCIES {
        return;
    }
    for (pkg_name, entry) in deps_map {
        if ctx.graph.deps.len() >= MAX_LOCKFILE_DEPENDENCIES {
            break;
        }
        match parent_pkg {
            None => {
                ctx.graph.direct_roots.insert(pkg_name.clone());
            }
            Some(parent) => {
                push_edge(&mut ctx.graph.edges, parent, pkg_name);
            }
        }
        record_json_dep_edges(entry, pkg_name, &["requires"], &mut ctx.graph.edges);
        let origin = classify_npm_v1_entry(entry, parent_origin);
        if let Some(ver) = entry.get("version").and_then(Value::as_str)
            && !pkg_name.is_empty()
            && !ver.is_empty()
        {
            upsert_parsed_dep(
                ctx.seen,
                &mut ctx.graph.deps,
                ParsedDependency {
                    name: pkg_name.clone(),
                    osv_package: None,
                    version: ver.to_string(),
                    ecosystem: "npm",
                    pos: lookup_indexed_pos(ctx.file, ctx.offsets, pkg_name, ver),
                    osv_eligibility: origin.0,
                    registry_url: origin.1.clone(),
                    extra_registry_urls: Vec::new(),
                    dependency_scope: Some(classify_npm_lock_scope(entry)),
                },
            );
        }
        if let Some(nested) = entry.get("dependencies").and_then(Value::as_object) {
            collect_npm_deps_tree(
                ctx,
                nested,
                Some(pkg_name.as_str()),
                Some(&origin),
                depth + 1,
            );
        }
    }
}

fn parse_package_lock_json_graph(file: &ScannedFile) -> ParsedLockfile {
    let Ok(root) = serde_json::from_str::<Value>(&file.content) else {
        return ParsedLockfile::default();
    };
    let offsets = index_json_version_offsets(&file.content);
    let mut graph = ParsedLockfile::default();
    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    let has_packages = root
        .get("packages")
        .and_then(Value::as_object)
        .is_some_and(|p| !p.is_empty());

    if let Some(packages) = root.get("packages").and_then(Value::as_object) {
        if let Some(root_entry) = packages.get("") {
            for field in [
                "dependencies",
                "devDependencies",
                "optionalDependencies",
                "peerDependencies",
            ] {
                if let Some(map) = root_entry.get(field).and_then(Value::as_object) {
                    for dep_name in map.keys() {
                        graph.direct_roots.insert(dep_name.clone());
                    }
                }
            }
        }
        for (key, entry) in packages {
            if key.is_empty() || entry.get("link").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let Some((prefix, derived)) = key.rsplit_once("node_modules/") else {
                continue;
            };
            let Some(ver) = entry.get("version").and_then(Value::as_str) else {
                continue;
            };
            let pkg_name = entry
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(derived);
            if let Some((_, parent_name)) = prefix
                .trim_end_matches('/')
                .rsplit_once("node_modules/")
                .filter(|(_, p)| !p.is_empty())
            {
                push_edge(&mut graph.edges, parent_name, pkg_name);
            }
            record_json_dep_edges(
                entry,
                pkg_name,
                &["dependencies", "optionalDependencies", "peerDependencies"],
                &mut graph.edges,
            );
            if !pkg_name.is_empty() && !ver.is_empty() {
                let (osv_eligibility, registry_url) =
                    classify_npm_package_entry(key, entry, packages);
                upsert_parsed_dep(
                    &mut seen,
                    &mut graph.deps,
                    ParsedDependency {
                        name: pkg_name.to_string(),
                        osv_package: None,
                        version: ver.to_string(),
                        ecosystem: "npm",
                        pos: lookup_indexed_pos(file, &offsets, key, ver),
                        osv_eligibility,
                        registry_url,
                        extra_registry_urls: Vec::new(),
                        dependency_scope: Some(classify_npm_lock_scope(entry)),
                    },
                );
            }
        }
    }
    if !has_packages && let Some(deps) = root.get("dependencies").and_then(Value::as_object) {
        let mut ctx = NpmV1Ctx {
            file,
            offsets: &offsets,
            seen: &mut seen,
            graph: &mut graph,
        };
        collect_npm_deps_tree(&mut ctx, deps, None, None, 0);
    }
    graph
}

fn go_short_name(mod_path: &str) -> String {
    let mut segments = mod_path.rsplit('/');
    let last_seg = segments.next().unwrap_or(mod_path);
    let is_go_major_suffix = last_seg
        .strip_prefix('v')
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    if is_go_major_suffix {
        segments.next().unwrap_or(last_seg).to_string()
    } else {
        last_seg.to_string()
    }
}

fn clean_go_token(tok: &str) -> &str {
    tok.trim_matches('"')
}

type GoReplaceTarget = Option<(String, String, SourcePosition)>;
type GoExactReplaceMap = HashMap<(String, String), GoReplaceTarget>;

fn record_go_replace_line(
    body: &str,
    line_no: usize,
    exact_replaces: &mut GoExactReplaceMap,
    mod_replaces: &mut HashMap<String, GoReplaceTarget>,
) {
    let Some((lhs, rhs)) = body.split_once("=>") else {
        return;
    };
    let mut lcols = lhs.split_whitespace();
    let Some(old_mod_raw) = lcols.next() else {
        return;
    };
    let old_mod = clean_go_token(old_mod_raw).to_string();
    let old_ver = lcols.next().map(|v| clean_go_token(v).to_string());
    let mut rcols = rhs.split_whitespace();
    let Some(new_target_raw) = rcols.next() else {
        return;
    };
    let new_target = clean_go_token(new_target_raw);
    let new_ver = rcols.next().map(clean_go_token);
    let replacement = if is_local_go_replace(new_target) {
        None
    } else {
        new_ver.map(|nv| {
            (
                new_target.to_string(),
                nv.to_string(),
                SourcePosition::from_1_based(line_no, 1),
            )
        })
    };
    if let Some(ov) = old_ver {
        exact_replaces.insert((old_mod, ov), replacement);
    } else {
        mod_replaces.insert(old_mod, replacement);
    }
}

fn parse_go_mod(file: &ScannedFile) -> Vec<ParsedDependency> {
    let mut required: Vec<(String, String, SourcePosition)> = Vec::new();
    let mut exact_replaces: GoExactReplaceMap = HashMap::new();
    let mut mod_replaces: HashMap<String, GoReplaceTarget> = HashMap::new();
    let mut in_require = false;
    let mut in_replace = false;

    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.split("//").next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed
            .strip_prefix("require")
            .is_some_and(|r| r.trim_start().starts_with('('))
        {
            in_require = true;
            in_replace = false;
            continue;
        }
        if trimmed
            .strip_prefix("replace")
            .is_some_and(|r| r.trim_start().starts_with('('))
        {
            in_replace = true;
            in_require = false;
            continue;
        }
        if (in_require || in_replace) && trimmed == ")" {
            in_require = false;
            in_replace = false;
            continue;
        }
        if in_replace {
            record_go_replace_line(trimmed, line_no, &mut exact_replaces, &mut mod_replaces);
            continue;
        }
        if let Some(rest) = trimmed
            .strip_prefix("replace")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            record_go_replace_line(rest.trim(), line_no, &mut exact_replaces, &mut mod_replaces);
            continue;
        }
        let body = if let Some(rest) = trimmed
            .strip_prefix("require")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            rest.trim()
        } else if in_require {
            trimmed
        } else {
            continue;
        };
        let mut cols = body.split_whitespace();
        let (Some(mod_raw), Some(ver_raw)) = (cols.next(), cols.next()) else {
            continue;
        };
        if required.len() >= MAX_LOCKFILE_DEPENDENCIES {
            break;
        }
        required.push((
            clean_go_token(mod_raw).to_string(),
            clean_go_token(ver_raw).to_string(),
            SourcePosition::from_1_based(line_no, 1),
        ));
    }

    let mut out = Vec::with_capacity(required.len());
    for (mod_path, ver, pos) in required {
        let override_opt = exact_replaces
            .get(&(mod_path.clone(), ver.clone()))
            .or_else(|| mod_replaces.get(&mod_path));
        let (final_mod, final_ver, final_pos) = match override_opt {
            Some(None) => continue,
            Some(Some((nm, nv, np))) => (nm.clone(), nv.clone(), *np),
            None => (mod_path, ver, pos),
        };
        let osv_eligibility = classify_go_module_origin(&final_mod);
        out.push(ParsedDependency {
            name: go_short_name(&final_mod),
            osv_package: Some(final_mod),
            version: final_ver,
            ecosystem: "go",
            pos: final_pos,
            osv_eligibility,
            registry_url: None,
            extra_registry_urls: Vec::new(),
            dependency_scope: None,
        });
    }
    out
}

enum XmlToken<'a> {
    Open { name: &'a str, self_closing: bool },
    Close { name: &'a str },
    Text { text: &'a str, offset: usize },
}

fn scan_xml_tokens(content: &str) -> Vec<XmlToken<'_>> {
    let mut tokens = Vec::new();
    let bytes = content.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let Some(rest) = content.get(i..) else {
            break;
        };
        if bytes.get(i) != Some(&b'<') {
            let text_len = rest.find('<').unwrap_or(rest.len());
            if let Some(text) = rest.get(..text_len)
                && !text.trim().is_empty()
            {
                tokens.push(XmlToken::Text { text, offset: i });
            }
            i += text_len;
            continue;
        }
        if rest.starts_with("<!--") {
            let end_rel = rest
                .get(4..)
                .and_then(|s| s.find("-->"))
                .map_or(rest.len(), |p| p + 7);
            i += end_rel;
            continue;
        }
        if rest.starts_with("<![CDATA[") {
            let body_end = rest
                .get(9..)
                .and_then(|s| s.find("]]>"))
                .map_or(rest.len(), |p| p + 9);
            if let Some(text) = rest.get(9..body_end)
                && !text.trim().is_empty()
            {
                tokens.push(XmlToken::Text {
                    text,
                    offset: i + 9,
                });
            }
            i += (body_end + 3).min(rest.len());
            continue;
        }
        if rest.starts_with("<?") {
            let end_rel = rest
                .get(2..)
                .and_then(|s| s.find("?>"))
                .map_or(rest.len(), |p| p + 4);
            i += end_rel;
            continue;
        }
        if rest.starts_with("<!") {
            let end_rel = rest.find('>').map_or(rest.len(), |p| p + 1);
            i += end_rel;
            continue;
        }
        let Some(gt_rel) = rest.find('>') else {
            break;
        };
        let inner = rest.get(1..gt_rel).unwrap_or("").trim();
        if let Some(close_raw) = inner.strip_prefix('/') {
            let name = close_raw.split_whitespace().next().unwrap_or("");
            if !name.is_empty() {
                tokens.push(XmlToken::Close { name });
            }
        } else {
            let (tag_body, self_closing) = match inner.strip_suffix('/') {
                Some(b) => (b.trim(), true),
                None => (inner, false),
            };
            let name = tag_body.split_whitespace().next().unwrap_or("");
            if !name.is_empty() {
                tokens.push(XmlToken::Open { name, self_closing });
            }
        }
        i += gt_rel + 1;
    }
    tokens
}

fn resolve_maven_prop(raw: &str, props: &BTreeMap<String, String>) -> String {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("${")
        .and_then(|s| s.strip_suffix('}'))
        .and_then(|k| props.get(k))
        .map_or_else(|| trimmed.to_string(), Clone::clone)
}

fn collect_pom_properties(tokens: &[XmlToken<'_>]) -> BTreeMap<String, String> {
    let mut props = BTreeMap::new();
    let mut in_props_depth = 0usize;
    let mut active_prop: Option<String> = None;

    for tok in tokens {
        match tok {
            XmlToken::Open { name, self_closing } => {
                if *name == "properties" {
                    if !*self_closing {
                        in_props_depth += 1;
                    }
                } else if in_props_depth == 1 && !*self_closing {
                    active_prop = Some((*name).to_string());
                }
            }
            XmlToken::Close { name } => {
                if *name == "properties" {
                    in_props_depth = in_props_depth.saturating_sub(1);
                    active_prop = None;
                } else if active_prop.as_deref() == Some(*name) {
                    active_prop = None;
                }
            }
            XmlToken::Text { text, .. } => {
                if let Some(key) = &active_prop {
                    props
                        .entry(key.clone())
                        .and_modify(|v: &mut String| v.push_str(text.trim()))
                        .or_insert_with(|| text.trim().to_string());
                }
            }
        }
    }
    props
}

#[derive(Default)]
struct PendingPomDep {
    group: Option<String>,
    artifact: Option<String>,
    version: Option<(String, usize)>,
    scope: Option<String>,
    optional: Option<String>,
    has_system_path: bool,
}

fn flush_pom_dep(
    pending: &mut PendingPomDep,
    props: &BTreeMap<String, String>,
    file: &ScannedFile,
    out: &mut Vec<ParsedDependency>,
) {
    let dep = std::mem::take(pending);
    if out.len() >= MAX_LOCKFILE_DEPENDENCIES {
        return;
    }
    let (Some(raw_art), Some((raw_ver, ver_off))) = (dep.artifact, dep.version) else {
        return;
    };
    let resolved_grp = dep.group.map(|g| resolve_maven_prop(&g, props));
    let resolved_art = resolve_maven_prop(&raw_art, props);
    let resolved_ver = resolve_maven_prop(&raw_ver, props);
    let resolved_scope = dep.scope.map(|s| resolve_maven_prop(&s, props));
    let resolved_optional = dep.optional.map(|o| resolve_maven_prop(&o, props));
    let dependency_scope = if resolved_scope
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("test"))
    {
        Some(DependencyScope::Test)
    } else if resolved_optional
        .as_deref()
        .is_some_and(|o| o.eq_ignore_ascii_case("true"))
    {
        Some(DependencyScope::Optional)
    } else {
        Some(DependencyScope::Prod)
    };
    let osv_eligibility = classify_maven_gradle_origin(
        resolved_grp.as_deref(),
        &resolved_art,
        &resolved_ver,
        resolved_scope.as_deref(),
        dep.has_system_path,
    );
    let osv_package = resolved_grp.map(|grp| format!("{grp}:{resolved_art}"));
    out.push(ParsedDependency {
        name: resolved_art,
        osv_package,
        version: resolved_ver,
        ecosystem: "maven",
        pos: file.line_index.position_at_byte(&file.content, ver_off),
        osv_eligibility,
        registry_url: None,
        extra_registry_urls: Vec::new(),
        dependency_scope,
    });
}

fn parse_maven_pom_xml(file: &ScannedFile) -> Vec<ParsedDependency> {
    let tokens = scan_xml_tokens(&file.content);
    let props = collect_pom_properties(&tokens);
    let mut out = Vec::new();
    let mut dep_mgmt_depth = 0usize;
    let mut exclusions_depth = 0usize;
    let mut in_dep = false;
    let mut dep_field: Option<&str> = None;
    let mut dep_child_depth = 0usize;
    let mut pending = PendingPomDep::default();

    for tok in &tokens {
        match tok {
            XmlToken::Open { name, self_closing } => {
                if *name == "dependencyManagement" {
                    if !*self_closing {
                        dep_mgmt_depth += 1;
                    }
                } else if !in_dep {
                    if dep_mgmt_depth == 0 && *name == "dependency" && !*self_closing {
                        in_dep = true;
                        dep_field = None;
                        dep_child_depth = 0;
                        exclusions_depth = 0;
                        pending = PendingPomDep::default();
                    }
                } else if *name == "exclusions" || *name == "exclusion" {
                    if !*self_closing {
                        exclusions_depth += 1;
                    }
                } else if exclusions_depth == 0 && dep_child_depth == 0 && *name == "systemPath" {
                    pending.has_system_path = true;
                    if !*self_closing {
                        dep_child_depth = 1;
                        dep_field = None;
                    }
                } else if exclusions_depth == 0 && dep_child_depth == 0 && !*self_closing {
                    dep_child_depth = 1;
                    dep_field = match *name {
                        "groupId" | "artifactId" | "version" | "scope" | "optional" => Some(*name),
                        _ => None,
                    };
                } else if !*self_closing {
                    dep_child_depth += 1;
                }
            }
            XmlToken::Close { name } => {
                if *name == "dependencyManagement" {
                    dep_mgmt_depth = dep_mgmt_depth.saturating_sub(1);
                } else if in_dep && (*name == "exclusions" || *name == "exclusion") {
                    exclusions_depth = exclusions_depth.saturating_sub(1);
                } else if in_dep && *name == "dependency" && exclusions_depth == 0 {
                    flush_pom_dep(&mut pending, &props, file, &mut out);
                    in_dep = false;
                    dep_field = None;
                    dep_child_depth = 0;
                } else if in_dep && dep_child_depth > 0 {
                    dep_child_depth -= 1;
                    if dep_child_depth == 0 {
                        dep_field = None;
                    }
                }
            }
            XmlToken::Text { text, offset } => {
                if in_dep && exclusions_depth == 0 && dep_child_depth == 1 {
                    let val = text.trim();
                    match dep_field {
                        Some("groupId") => pending.group = Some(val.to_string()),
                        Some("artifactId") => pending.artifact = Some(val.to_string()),
                        Some("version") => pending.version = Some((val.to_string(), *offset)),
                        Some("scope") => pending.scope = Some(val.to_string()),
                        Some("optional") => pending.optional = Some(val.to_string()),
                        _ => {}
                    }
                }
            }
        }
    }
    out
}

fn parse_gradle_build(file: &ScannedFile) -> Vec<ParsedDependency> {
    parse_gradle_build_with_cap(file, MAX_LOCKFILE_DEPENDENCIES)
}

fn parse_gradle_build_with_cap(file: &ScannedFile, max_deps: usize) -> Vec<ParsedDependency> {
    let mut out = Vec::new();
    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with("id ") || line.starts_with("id(") {
            continue;
        }
        for quote in ['\'', '"'] {
            let mut parts = line.split(quote);
            let _ = parts.next();
            while let Some(coord) = parts.next() {
                let mut segs = coord.split(':');
                if let (Some(grp), Some(art), Some(ver)) = (segs.next(), segs.next(), segs.next())
                    && segs.next().is_none()
                    && grp.contains('.')
                    && !art.is_empty()
                    && !ver.is_empty()
                    && out.len() < max_deps
                {
                    let grp_t = grp.trim();
                    let art_t = art.trim();
                    let ver_t = ver.trim();
                    let osv_eligibility =
                        classify_maven_gradle_origin(Some(grp_t), art_t, ver_t, None, false);
                    let dependency_scope = classify_gradle_scope(line);
                    out.push(ParsedDependency {
                        name: art_t.to_string(),
                        osv_package: Some(format!("{grp_t}:{art_t}")),
                        version: ver_t.to_string(),
                        ecosystem: "maven",
                        pos: SourcePosition::from_1_based(line_no, 1),
                        osv_eligibility,
                        registry_url: None,
                        extra_registry_urls: Vec::new(),
                        dependency_scope,
                    });
                }
                let _ = parts.next();
            }
        }
    }
    out
}

fn parse_composer_lock_graph(file: &ScannedFile) -> ParsedLockfile {
    let Ok(root) = serde_json::from_str::<Value>(&file.content) else {
        return ParsedLockfile::default();
    };
    let mut graph = ParsedLockfile::default();
    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    let mut cursor_byte = 0usize;
    for section in ["packages", "packages-dev"] {
        let section_scope = if section == "packages-dev" {
            DependencyScope::Dev
        } else {
            DependencyScope::Prod
        };
        let Some(arr) = root.get(section).and_then(Value::as_array) else {
            continue;
        };
        for item in arr {
            if graph.deps.len() >= MAX_LOCKFILE_DEPENDENCIES {
                return graph;
            }
            let Some(obj) = item.as_object() else {
                continue;
            };
            let (Some(name), Some(ver)) = (
                obj.get("name").and_then(Value::as_str),
                obj.get("version").and_then(Value::as_str),
            ) else {
                continue;
            };
            for field in ["require", "require-dev"] {
                if let Some(req_map) = obj.get(field).and_then(Value::as_object) {
                    for child in req_map.keys() {
                        if child != "php" && !child.starts_with("ext-") {
                            push_edge(&mut graph.edges, name, child);
                        }
                    }
                }
            }
            let needle = format!("\"{name}\"");
            let matched_name = file
                .content
                .get(cursor_byte..)
                .and_then(|s| s.find(&needle))
                .map(|rel| cursor_byte + rel);
            let name_off = matched_name.unwrap_or(cursor_byte);
            let matched_ver = file
                .content
                .get(name_off..)
                .and_then(|s| s.find("\"version\""))
                .map(|rel| name_off + rel);
            let ver_off = matched_ver.unwrap_or(name_off);
            if let Some(vpos) = matched_ver {
                cursor_byte = vpos.saturating_add(9).min(file.content.len());
            } else if let Some(npos) = matched_name {
                cursor_byte = npos.saturating_add(needle.len()).min(file.content.len());
            }
            let pos = file.line_index.position_at_byte(&file.content, ver_off);
            let (osv_eligibility, registry_url) = classify_composer_package_origin(obj);
            upsert_parsed_dep(
                &mut seen,
                &mut graph.deps,
                ParsedDependency {
                    name: name.to_string(),
                    osv_package: None,
                    version: ver.to_string(),
                    ecosystem: "packagist",
                    pos,
                    osv_eligibility,
                    registry_url,
                    extra_registry_urls: Vec::new(),
                    dependency_scope: Some(section_scope),
                },
            );
        }
    }
    graph
}

fn parse_conanfile_txt(file: &ScannedFile) -> Vec<ParsedDependency> {
    let mut out = Vec::new();
    let mut current_scope: Option<DependencyScope> = None;
    for (idx, raw_line) in file.content.lines().enumerate() {
        if out.len() >= MAX_LOCKFILE_DEPENDENCIES {
            break;
        }
        let line_no = idx + 1;
        let trimmed = raw_line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            current_scope = match trimmed {
                "[requires]" => Some(DependencyScope::Prod),
                "[tool_requires]" | "[build_requires]" => Some(DependencyScope::Dev),
                "[test_requires]" => Some(DependencyScope::Test),
                _ => None,
            };
            continue;
        }
        let Some(scope) = current_scope else {
            continue;
        };
        let without_channel = trimmed.split('@').next().unwrap_or(trimmed).trim();
        if let Some((pkg, ver)) = without_channel.split_once('/') {
            let clean_ver = ver.split('#').next().unwrap_or(ver).trim();
            if !pkg.trim().is_empty() && !clean_ver.is_empty() {
                out.push(ParsedDependency {
                    name: pkg.trim().to_string(),
                    osv_package: None,
                    version: clean_ver.to_string(),
                    ecosystem: "cpp",
                    pos: SourcePosition::from_1_based(line_no, 1),
                    osv_eligibility: OsvQueryEligibility::UnknownOrigin,
                    registry_url: None,
                    extra_registry_urls: Vec::new(),
                    dependency_scope: Some(scope),
                });
            }
        }
    }
    out
}

fn locate_vcpkg_entry_pos(
    file: &ScannedFile,
    cursor_byte: &mut usize,
    name: &str,
) -> SourcePosition {
    let needle = format!("\"{name}\"");
    if let Some(rel) = file
        .content
        .get(*cursor_byte..)
        .and_then(|s| s.find(&needle))
    {
        let found = *cursor_byte + rel;
        *cursor_byte = found.saturating_add(needle.len()).min(file.content.len());
        return file.line_index.position_at_byte(&file.content, found);
    }
    if let Some(found) = file.content.find(&needle) {
        return file.line_index.position_at_byte(&file.content, found);
    }
    file.line_index
        .position_at_byte(&file.content, *cursor_byte)
}

fn parse_vcpkg_json(file: &ScannedFile) -> Vec<ParsedDependency> {
    let Ok(root) = serde_json::from_str::<Value>(&file.content) else {
        return Vec::new();
    };
    let mut overrides: BTreeMap<String, (String, SourcePosition)> = BTreeMap::new();
    let mut ovr_cursor = 0usize;
    if let Some(arr) = root.get("overrides").and_then(Value::as_array) {
        for item in arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let Some(name) = obj.get("name").and_then(Value::as_str) else {
                continue;
            };
            let Some(ver) = [
                "version",
                "version-semver",
                "version-string",
                "version-date",
            ]
            .iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_str)) else {
                continue;
            };
            let pos = locate_vcpkg_entry_pos(file, &mut ovr_cursor, name);
            overrides.insert(name.to_string(), (ver.to_string(), pos));
        }
    }

    let mut out = Vec::new();
    let mut emitted = BTreeSet::new();
    let mut cursor_byte = 0usize;
    if let Some(arr) = root.get("dependencies").and_then(Value::as_array) {
        for item in arr {
            if out.len() >= MAX_LOCKFILE_DEPENDENCIES {
                return out;
            }
            let (name, declared_ver) = if let Some(dep_name) = item.as_str() {
                (dep_name, None)
            } else if let Some(obj) = item.as_object() {
                let Some(dep_name) = obj.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let ver_opt = [
                    "version",
                    "version>=",
                    "version-semver",
                    "version-string",
                    "version-date",
                ]
                .iter()
                .find_map(|k| obj.get(*k).and_then(Value::as_str));
                (dep_name, ver_opt)
            } else {
                continue;
            };
            let pos = locate_vcpkg_entry_pos(file, &mut cursor_byte, name);
            if let Some((ovr_ver, ovr_pos)) = overrides.get(name) {
                emitted.insert(name.to_string());
                push_vcpkg_dep(&mut out, name.to_string(), ovr_ver.clone(), *ovr_pos);
            } else if let Some(ver) = declared_ver {
                emitted.insert(name.to_string());
                push_vcpkg_dep(&mut out, name.to_string(), ver.to_string(), pos);
            }
        }
    }
    for (name, (ver, pos)) in overrides {
        if out.len() >= MAX_LOCKFILE_DEPENDENCIES {
            break;
        }
        if emitted.insert(name.clone()) {
            push_vcpkg_dep(&mut out, name, ver, pos);
        }
    }
    out
}

fn push_vcpkg_dep(
    out: &mut Vec<ParsedDependency>,
    name: String,
    version: String,
    pos: SourcePosition,
) {
    out.push(ParsedDependency {
        name,
        osv_package: None,
        version,
        ecosystem: "cpp",
        pos,
        osv_eligibility: OsvQueryEligibility::UnknownOrigin,
        registry_url: None,
        extra_registry_urls: Vec::new(),
        dependency_scope: None,
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GemfileSection {
    None,
    Gem,
    NonPublicSource,
}

fn parse_gemfile_lock_graph(file: &ScannedFile) -> ParsedLockfile {
    let mut graph = ParsedLockfile::default();
    let mut seen: HashMap<(String, String), usize> = HashMap::new();
    let mut section = GemfileSection::None;
    let mut remotes: Vec<String> = Vec::new();
    let mut in_specs = false;
    let mut current_gem: Option<String> = None;
    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed_end = raw_line.trim_end();
        if trimmed_end.is_empty() {
            continue;
        }
        if !trimmed_end.starts_with(' ') {
            in_specs = false;
            current_gem = None;
            remotes.clear();
            section = match trimmed_end {
                "GEM" => GemfileSection::Gem,
                "PATH" | "GIT" | "PLUGIN SOURCE" => GemfileSection::NonPublicSource,
                _ => GemfileSection::None,
            };
            continue;
        }
        if trimmed_end == "  specs:" {
            in_specs = matches!(
                section,
                GemfileSection::Gem | GemfileSection::NonPublicSource
            );
            current_gem = None;
            continue;
        }
        if !in_specs {
            if section == GemfileSection::Gem
                && let Some(raw_remote) = trimmed_end.strip_prefix("  remote:")
            {
                let clean_remote = raw_remote.trim();
                if !clean_remote.is_empty() && remotes.len() <= MAX_GEM_REMOTES_PER_BLOCK {
                    remotes.push(clean_remote.to_string());
                }
            }
            continue;
        }
        let Some(after_indent) = trimmed_end.strip_prefix("    ") else {
            continue;
        };
        if let Some(sub_dep) = after_indent.strip_prefix("  ") {
            if let Some(parent) = current_gem.as_deref() {
                let child = sub_dep
                    .split(|c: char| c.is_ascii_whitespace() || c == '(')
                    .next()
                    .unwrap_or("")
                    .trim();
                push_edge(&mut graph.edges, parent, child);
            }
            continue;
        }
        let Some((gem_name, rest)) = after_indent.trim().split_once(" (") else {
            continue;
        };
        let Some(raw_ver) = rest.strip_suffix(')') else {
            continue;
        };
        let clean_ver = raw_ver.split('-').next().unwrap_or(raw_ver).trim();
        let clean_name = gem_name.trim();
        if !clean_name.is_empty() {
            current_gem = Some(clean_name.to_string());
        }
        if !clean_name.is_empty() && !clean_ver.is_empty() {
            let (osv_eligibility, registry_url, extra_registry_urls) =
                classify_gemfile_remotes(section == GemfileSection::Gem, &remotes);
            upsert_parsed_dep(
                &mut seen,
                &mut graph.deps,
                ParsedDependency {
                    name: clean_name.to_string(),
                    osv_package: None,
                    version: clean_ver.to_string(),
                    ecosystem: "rubygems",
                    pos: SourcePosition::from_1_based(line_no, 1),
                    osv_eligibility,
                    registry_url,
                    extra_registry_urls,
                    dependency_scope: None,
                },
            );
        }
    }
    graph
}

#[cfg(test)]
fn parse_cargo_lock(file: &ScannedFile) -> Vec<ParsedDependency> {
    parse_cargo_lock_graph(file).deps
}

#[cfg(test)]
fn parse_package_lock_json(file: &ScannedFile) -> Vec<ParsedDependency> {
    parse_package_lock_json_graph(file).deps
}

#[cfg(test)]
fn parse_composer_lock(file: &ScannedFile) -> Vec<ParsedDependency> {
    parse_composer_lock_graph(file).deps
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
    fn pom_xml_ignores_exclusions_and_comments_and_parses_single_line_dependency() {
        let pom = "\
<project>
  <dependencies>
    <!-- <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency> -->
    <!--
    <dependency>
      <groupId>org.yaml</groupId>
      <artifactId>snakeyaml</artifactId>
      <version>1.33</version>
    </dependency>
    -->
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>safe-app</artifactId>
      <version>1.0.0</version>
      <exclusions>
        <exclusion>
          <groupId>org.apache.logging.log4j</groupId>
          <artifactId>log4j-core</artifactId>
        </exclusion>
      </exclusions>
    </dependency>
    <dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency>
  </dependencies>
</project>
";
        let deps = parse_maven_pom_xml(&mem_file("pom.xml", pom));
        assert_eq!(deps.len(), 2, "got deps: {deps:?}");
        assert!(
            deps.iter()
                .any(|d| d.osv_package.as_deref() == Some("com.example:safe-app")
                    && d.version == "1.0.0")
        );
        assert!(deps.iter().any(|d| d.osv_package.as_deref()
            == Some("org.apache.commons:commons-text")
            && d.version == "1.9"
            && d.pos.line.get() == 22));
        assert!(!deps.iter().any(|d| d.name == "log4j-core"));
        assert!(!deps.iter().any(|d| d.name == "snakeyaml"));
    }

    #[test]
    fn package_lock_skips_workspace_entries_and_handles_utf8_offsets() {
        let lock = "{\n\
  \"packages\": {\n\
    \"\": { \"name\": \"root\", \"version\": \"1.0.0\" },\n\
    \"packages/web\": { \"name\": \"lodash\", \"version\": \"4.17.20\" },\n\
    \"node_modules/linked\": { \"link\": true, \"resolved\": \"packages/web\" },\n\
    \"node_modules/utf8pkg\": {\n\
      \"note\": \"éééééééééééééééééééééééééééééé\",\n\
      \"version\": \"1.2.3\"\n\
    },\n\
    \"node_modules/lodash\": {\n\
      \"version\": \"4.17.20\"\n\
    }\n\
  }\n\
}\n";
        let deps = parse_package_lock_json(&mem_file("package-lock.json", lock));
        assert_eq!(deps.len(), 2, "got deps: {deps:?}");
        let lodash = deps.iter().find(|d| d.name == "lodash");
        assert_eq!(lodash.map(|d| d.pos.line.get()), Some(11));
        let utf8 = deps.iter().find(|d| d.name == "utf8pkg");
        assert_eq!(utf8.map(|d| d.pos.line.get()), Some(8));
    }

    #[test]
    fn composer_and_vcpkg_handle_failed_needle_and_overrides() {
        let composer = "{\n\
  \"packages\": [\n\
    { \"name\": \"vendor/pkg-a\", \"version\": \"1.0.0\", \"description\": \"café\" },\n\
    { \"name\": \"vendor/pkg-b\", \"version\": \"2.0.0\" }\n\
  ]\n\
}\n";
        let comp_deps = parse_composer_lock(&mem_file("composer.lock", composer));
        assert_eq!(comp_deps.len(), 2);
        assert_eq!(comp_deps.get(1).map(|d| d.pos.line.get()), Some(4));

        let vcpkg = "{\n\
  \"dependencies\": [\n\
    { \"name\": \"zlib\", \"version>=\": \"1.2.11\" }\n\
  ],\n\
  \"overrides\": [\n\
    { \"name\": \"zlib\", \"version\": \"1.2.13\" },\n\
    { \"name\": \"curl\", \"version\": \"8.4.0\" }\n\
  ]\n\
}\n";
        let vcpkg_deps = parse_vcpkg_json(&mem_file("vcpkg.json", vcpkg));
        assert_eq!(vcpkg_deps.len(), 2, "got vcpkg deps: {vcpkg_deps:?}");
        assert!(
            vcpkg_deps
                .iter()
                .any(|d| d.name == "zlib" && d.version == "1.2.13")
        );
        assert!(
            !vcpkg_deps
                .iter()
                .any(|d| d.name == "zlib" && d.version == "1.2.11")
        );
        assert!(
            vcpkg_deps
                .iter()
                .any(|d| d.name == "curl" && d.version == "8.4.0")
        );
    }

    #[test]
    fn go_mod_honors_replace_directives_and_toml_single_quotes() {
        let go_mod = "\
module example.com/app

require (
    google.golang.org/grpc v1.76.0
    github.com/old/pkg v1.0.0
    example.com/local v0.0.0
)

replace google.golang.org/grpc v1.76.0 => google.golang.org/grpc v1.79.3
replace (
    github.com/old/pkg => github.com/new/fork v2.1.0
    example.com/local => ./vendor/local
)
";
        let go_deps = parse_go_mod(&mem_file("go.mod", go_mod));
        assert_eq!(go_deps.len(), 2, "got go deps: {go_deps:?}");
        assert!(
            go_deps.iter().any(
                |d| d.osv_package.as_deref() == Some("google.golang.org/grpc")
                    && d.version == "v1.79.3"
                    && d.pos.line.get() == 9
            ),
            "got go_deps: {go_deps:?}"
        );
        assert!(
            go_deps
                .iter()
                .any(|d| d.osv_package.as_deref() == Some("github.com/new/fork")
                    && d.name == "fork"
                    && d.version == "v2.1.0")
        );
        assert!(
            !go_deps
                .iter()
                .any(|d| d.osv_package.as_deref() == Some("example.com/local"))
        );

        let cargo_single = "[[package]]\nname = 'openssl'\nversion = '0.10.50'\n";
        let cargo_deps = parse_cargo_lock(&mem_file("Cargo.lock", cargo_single));
        assert_eq!(cargo_deps.len(), 1);
        assert_eq!(cargo_deps.first().map(|d| d.name.as_str()), Some("openssl"));
        assert_eq!(
            cargo_deps.first().map(|d| d.version.as_str()),
            Some("0.10.50")
        );
        assert_eq!(
            cargo_deps.first().map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );
        let cargo_public = "[[package]]\nname = 'serde'\nversion = '1.0.200'\nsource = 'registry+https://github.com/rust-lang/crates.io-index'\nchecksum = 'deadbeef'\n";
        let pub_deps = parse_cargo_lock(&mem_file("Cargo.lock", cargo_public));
        assert_eq!(
            pub_deps.first().map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
    }

    #[test]
    fn covers_v1_npm_tree_xml_directives_vcpkg_string_dep_and_quoted_go_mod() {
        let npm_v1 = "{\n\
  \"lockfileVersion\": 1,\n\
  \"dependencies\": {\n\
    \"outer\": {\n\
      \"version\": \"1.0.0\",\n\
      \"note\": \"escaped \\\"quote\\\"\",\n\
      \"dependencies\": {\n\
        \"lodash\": { \"version\": \"4.17.20\" }\n\
      }\n\
    }\n\
  }\n\
}\n";
        let npm_deps = parse_package_lock_json(&mem_file("package-lock.json", npm_v1));
        assert!(
            npm_deps
                .iter()
                .any(|d| d.name == "outer" && d.version == "1.0.0")
        );
        assert!(
            npm_deps
                .iter()
                .any(|d| d.name == "lodash" && d.version == "4.17.20" && d.pos.line.get() == 8)
        );

        let pom = "\
<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE project>
<project>
  <properties><sv>1.33</sv></properties>
  <dependencyManagement>
    <dependencies>
      <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>${sv}</version></dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId><![CDATA[org.apache.commons]]></groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
      <optional/>
    </dependency>
  </dependencies>
</project>
";
        let pom_deps = parse_maven_pom_xml(&mem_file("pom.xml", pom));
        assert_eq!(pom_deps.len(), 1, "got pom_deps: {pom_deps:?}");
        assert_eq!(
            pom_deps.first().and_then(|d| d.osv_package.as_deref()),
            Some("org.apache.commons:commons-text")
        );

        let vcpkg = r#"{
            "dependencies": ["zlib", { "name": "expat", "version-date": "2022-01-01" }],
            "overrides": [{ "name": "zlib", "version": "1.2.13" }]
        }"#;
        let vcpkg_deps = parse_vcpkg_json(&mem_file("vcpkg.json", vcpkg));
        assert_eq!(vcpkg_deps.len(), 2);
        assert!(
            vcpkg_deps
                .iter()
                .any(|d| d.name == "zlib" && d.version == "1.2.13")
        );
        assert!(
            vcpkg_deps
                .iter()
                .any(|d| d.name == "expat" && d.version == "2022-01-01")
        );

        let go_mod = "module demo\nrequire \"golang.org/x/crypto\" v0.10.0\n";
        let go_deps = parse_go_mod(&mem_file("go.mod", go_mod));
        assert_eq!(go_deps.len(), 1);
        assert_eq!(
            go_deps.first().and_then(|d| d.osv_package.as_deref()),
            Some("golang.org/x/crypto")
        );
    }

    #[test]
    fn package_lock_v2_classifies_resolved_private_protocols_and_blocks_dual_section_leak() {
        let lock = r#"{
  "lockfileVersion": 2,
  "packages": {
    "": { "name": "app", "version": "1.0.0" },
    "packages/local-ws": { "name": "ws-pkg", "version": "1.0.0" },
    "node_modules/ws-pkg": { "version": "1.0.0", "link": true, "resolved": "packages/local-ws" },
    "node_modules/empty-ver": { "version": "" },
    "node_modules/pub-npm": { "version": "1.0.0", "resolved": "https://REGISTRY.NPMJS.ORG:443/pub-npm/-/pub-npm-1.0.0.tgz" },
    "node_modules/pub-yarn": { "version": "1.0.0", "resolved": "https://registry.yarnpkg.com/pub-yarn/-/pub-yarn-1.0.0.tgz" },
    "node_modules/mirror-pkg": { "version": "1.0.0", "resolved": "https://artifactory.corp.example/api/npm/npm-virtual/mirror-pkg.tgz" },
    "node_modules/spoof-host": { "version": "1.0.0", "resolved": "https://registry.npmjs.org.evil.example/spoof.tgz" },
    "node_modules/bad-port": { "version": "1.0.0", "resolved": "https://registry.npmjs.org:8443/pkg.tgz" },
    "node_modules/userinfo-url": { "version": "1.0.0", "resolved": "https://user:pass@registry.npmjs.org/pkg.tgz" },
    "node_modules/http-url": { "version": "1.0.0", "resolved": "http://registry.npmjs.org/pkg.tgz" },
    "node_modules/git-url": { "version": "1.0.0", "resolved": "git+ssh://git@corp.example/repo.git#abc" },
    "node_modules/non-str-resolved": { "version": "1.0.0", "resolved": false },
    "node_modules/priv-flag": { "version": "1.0.0", "private": true, "resolved": "https://registry.npmjs.org/priv-flag/-/priv-flag-1.0.0.tgz" },
    "node_modules/proto-ver": { "version": "file:../local" },
    "node_modules/from-proto": { "version": "1.0.0", "from": "git+https://corp.example/repo.git" },
    "node_modules/unknown-pkg": { "version": "1.0.0" }
  },
  "dependencies": {
    "ws-pkg": { "version": "1.0.0" },
    "priv-flag": { "version": "1.0.0" },
    "proto-ver": { "version": "file:../local" }
  }
}"#;
        let deps = parse_package_lock_json(&mem_file("package-lock.json", lock));
        let find = |name: &str| deps.iter().find(|d| d.name == name);
        assert!(find("ws-pkg").is_none(), "v2 link leaked: {deps:?}");
        assert!(
            find("empty-ver").is_none(),
            "empty version leaked: {deps:?}"
        );
        assert_eq!(
            find("pub-npm").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
        assert_eq!(
            find("pub-yarn").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
        let mirror = find("mirror-pkg");
        assert_eq!(
            mirror.map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );
        assert_eq!(
            mirror.and_then(|d| d.registry_url.as_deref()),
            Some("https://artifactory.corp.example/api/npm/npm-virtual/mirror-pkg.tgz")
        );
        for (host_case, expected_url) in [
            (
                "spoof-host",
                "https://registry.npmjs.org.evil.example/spoof.tgz",
            ),
            ("bad-port", "https://registry.npmjs.org:8443/pkg.tgz"),
        ] {
            let entry = find(host_case);
            assert_eq!(
                entry.map(|d| d.osv_eligibility),
                Some(OsvQueryEligibility::NonPublicLocalOrPrivate),
                "expected NonPublicLocalOrPrivate for `{host_case}`: {entry:?}"
            );
            assert_eq!(
                entry.and_then(|d| d.registry_url.as_deref()),
                Some(expected_url)
            );
        }
        for blocked in [
            "userinfo-url",
            "http-url",
            "git-url",
            "non-str-resolved",
            "priv-flag",
            "proto-ver",
            "from-proto",
        ] {
            let entry = find(blocked);
            assert_eq!(
                entry.map(|d| d.osv_eligibility),
                Some(OsvQueryEligibility::NonPublicLocalOrPrivate),
                "expected NonPublicLocalOrPrivate for `{blocked}`: {entry:?}"
            );
            assert_eq!(entry.and_then(|d| d.registry_url.as_deref()), None);
        }
        assert_eq!(
            find("unknown-pkg").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::UnknownOrigin)
        );
    }

    #[test]
    fn package_lock_v2_inbundle_inherits_parent_eligibility() {
        let lock_v2 = r#"{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/pub-parent": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/pub-parent/-/pub-parent-1.0.0.tgz"
    },
    "node_modules/pub-parent/node_modules/mid-bundle": {
      "version": "1.0.0",
      "inBundle": true
    },
    "node_modules/pub-parent/node_modules/mid-bundle/node_modules/deep-bundle": {
      "version": "1.0.0",
      "bundled": true,
      "resolved": false
    },
    "node_modules/priv-parent": {
      "version": "1.0.0",
      "resolved": "https://artifactory.corp.example/api/npm/priv-parent.tgz"
    },
    "node_modules/priv-parent/node_modules/priv-child": {
      "version": "1.0.0",
      "inBundle": true
    },
    "node_modules/priv-parent/node_modules/override-child": {
      "version": "1.0.0",
      "inBundle": true,
      "private": true
    },
    "node_modules/unknown-parent": { "version": "1.0.0" },
    "node_modules/unknown-parent/node_modules/unknown-child": {
      "version": "1.0.0",
      "inBundle": true
    },
    "node_modules/root-bundle": { "version": "1.0.0", "inBundle": true },
    "node_modules/orphan/node_modules/orphan-child": {
      "version": "1.0.0",
      "inBundle": true
    },
    "packages/ws/node_modules/ws-child": { "version": "1.0.0", "inBundle": true }
  }
}"#;
        let deps = parse_package_lock_json(&mem_file("package-lock.json", lock_v2));
        let find = |name: &str| deps.iter().find(|d| d.name == name);
        assert_eq!(
            find("mid-bundle").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
        assert_eq!(
            find("deep-bundle").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
        assert_eq!(
            find("priv-child").and_then(|d| d.registry_url.as_deref()),
            Some("https://artifactory.corp.example/api/npm/priv-parent.tgz")
        );
        assert_eq!(
            find("override-child").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );
        assert_eq!(
            find("override-child").and_then(|d| d.registry_url.as_deref()),
            None
        );
        assert_eq!(
            find("unknown-child").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::UnknownOrigin)
        );
        assert_eq!(
            find("orphan-child").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::UnknownOrigin)
        );
        assert_eq!(
            find("root-bundle").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );
        assert_eq!(
            find("ws-child").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );
    }

    #[test]
    fn package_lock_v1_tree_classifies_origins() {
        let lock_v1 = r#"{
  "lockfileVersion": 1,
  "packages": {},
  "dependencies": {
    "pub-v1": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/pub-v1/-/pub-v1-1.0.0.tgz",
      "dependencies": {
        "b-v1": { "version": "1.0.0", "bundled": true },
        "b-false": { "version": "1.0.0", "bundled": true, "resolved": false }
      }
    },
    "non-str-v1": { "version": "1.0.0", "resolved": 42 },
    "top-bundled-v1": { "version": "1.0.0", "bundled": true },
    "priv-v1": { "version": "1.0.0", "private": true },
    "plain-v1": { "version": "1.0.0" }
  }
}"#;
        let v1 = parse_package_lock_json(&mem_file("package-lock.json", lock_v1));
        let fv1 = |name: &str| v1.iter().find(|d| d.name == name);
        assert_eq!(
            fv1("b-v1").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
        assert_eq!(
            fv1("b-false").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
        assert_eq!(
            fv1("non-str-v1").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );
        assert_eq!(
            fv1("top-bundled-v1").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );
        assert_eq!(
            fv1("priv-v1").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );
        assert_eq!(
            fv1("plain-v1").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::UnknownOrigin)
        );
    }

    #[test]
    fn package_lock_bundled_parent_handles_link_non_str_and_max_depth() {
        use std::fmt::Write as _;

        let mut pkgs = String::from(
            r#""node_modules/lnk":{"version":"1.0.0","link":true,"resolved":"https://registry.npmjs.org/x.tgz"},
"node_modules/lnk/node_modules/lnk-child":{"version":"1.0.0","inBundle":true},
"node_modules/pw":{"version":"1.0.0","resolved":"https://registry.npmjs.org/pw.tgz"},
"node_modules/pw/node_modules/bad":{"version":"1.0.0","resolved":false},
"node_modules/pw/node_modules/bad/node_modules/bad-child":{"version":"1.0.0","inBundle":true}"#,
        );
        let mut path = String::from("node_modules/d0");
        let _ = write!(
            pkgs,
            ",\n\"{path}\":{{\"version\":\"1.0.0\",\"resolved\":\"https://registry.npmjs.org/d0.tgz\"}}"
        );
        for i in 1..=(MAX_BUNDLE_PARENT_DEPTH + 2) {
            let _ = write!(path, "/node_modules/d{i}");
            let _ = write!(
                pkgs,
                ",\n\"{path}\":{{\"version\":\"1.0.0\",\"inBundle\":true}}"
            );
        }
        let json = format!("{{\"packages\":{{{pkgs}}}}}");
        let deps = parse_package_lock_json(&mem_file("package-lock.json", &json));
        let find = |name: &str| deps.iter().find(|d| d.name == name);
        assert_eq!(
            find("lnk-child").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );
        assert_eq!(
            find("bad-child").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );
        let deep_name = format!("d{}", MAX_BUNDLE_PARENT_DEPTH + 2);
        assert_eq!(
            find(&deep_name).map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );

        let false_bundled = r#"{"packages":{
"node_modules/pub":{"version":"1.0.0","resolved":"https://registry.npmjs.org/pub.tgz"},
"node_modules/pub/node_modules/mid":{"version":"1.0.0","inBundle":true,"resolved":false},
"node_modules/pub/node_modules/mid/node_modules/leaf":{"version":"1.0.0","inBundle":true}}}"#;
        let fb = parse_package_lock_json(&mem_file("package-lock.json", false_bundled));
        assert_eq!(
            fb.iter()
                .find(|d| d.name == "leaf")
                .map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );

        // Verify v1 `collect_npm_deps_tree` depth boundary (depth 16 / `d17` accepted, depth 17 / `d18` skipped).
        let mut tree = String::from(r#"{"d18":{"version":"1.0.0"}}"#);
        for d in (1..=17).rev() {
            tree = format!("{{\"d{d}\":{{\"version\":\"1.0.0\",\"dependencies\":{tree}}}}}");
        }
        let v1_deep = format!("{{\"lockfileVersion\":1,\"dependencies\":{tree}}}");
        let deep_deps = parse_package_lock_json(&mem_file("package-lock.json", &v1_deep));
        assert!(deep_deps.iter().any(|d| d.name == "d17"));
        assert!(!deep_deps.iter().any(|d| d.name == "d18"));
    }

    #[test]
    fn cargo_gem_and_composer_parsers_wire_origin_classifiers() {
        let cargo = "\
[[package]]
name = \"serde\"
version = \"1.0.200\"
source = \"REGISTRY+HTTPS://GITHUB.COM/rust-lang/crates.io-index\"
[[package]]
name = \"git-hash\"
version = \"0.1.0\"
source = \"git+https://git.corp.example/acme/lib.git#deadbeef\" # trailing comment
";
        let cdeps = parse_cargo_lock(&mem_file("Cargo.lock", cargo));
        assert_eq!(
            cdeps.first().map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
        assert_eq!(
            cdeps.get(1).map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );

        let gemfile = "\
GEM
  remote:
  remote: https://rubygems.org/
  specs:
    rack (2.2.8)
    empty-ver ()
GEM
  remote: https://gem-a.corp.example/
  remote: https://gem-b.corp.example/
  specs:
    dual-gem (1.0.0)
PATH
  remote: ../local
  specs:
    local-gem (0.1.0)
";
        let gem_deps = parse_gemfile_lock_graph(&mem_file("Gemfile.lock", gemfile)).deps;
        let gf = |n: &str| gem_deps.iter().find(|d| d.name == n);
        assert!(gf("empty-ver").is_none());
        assert_eq!(
            gf("rack").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
        assert_eq!(
            gf("dual-gem").and_then(|d| d.registry_url.as_deref()),
            Some("https://gem-a.corp.example/")
        );
        assert_eq!(
            gf("dual-gem").map(|d| d.extra_registry_urls.as_slice()),
            Some(&["https://gem-b.corp.example/".to_string()][..])
        );
        assert_eq!(
            gf("local-gem").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );

        let composer = r#"{"packages":[
{"name":"v/dup","version":"1.0.0","dist":{"type":"zip","url":"https://api.github.com/repos/v/dup/zipball/1"}},
{"name":"v/dup","version":"1.0.0","notification-url":"https://packagist.org/downloads/"},
{"name":"v/priv","version":"1.0.0","dist":{"type":"path","url":"../priv"}}
]}"#;
        let php_deps = parse_composer_lock(&mem_file("composer.lock", composer));
        assert_eq!(
            php_deps
                .iter()
                .find(|d| d.name == "v/dup")
                .map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::VerifiedPublic)
        );
        assert_eq!(
            php_deps
                .iter()
                .find(|d| d.name == "v/priv")
                .map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );
    }

    #[test]
    fn maven_gradle_and_go_parsers_wire_origin_classifiers() {
        let pom = "\
<project><properties><myver>1.0.0-SNAPSHOT</myver></properties><dependencies>
  <dependency><groupId>com.acme</groupId><artifactId>snap</artifactId><version>${myver}</version></dependency>
  <dependency><groupId>com.acme</groupId><artifactId>sys</artifactId><version>1.0.0</version><scope>system</scope><systemPath>/lib/a.jar</systemPath></dependency>
  <dependency><systemPath/><groupId>com.acme</groupId><artifactId>sc</artifactId><version>1.0.0</version></dependency>
  <dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.12</version></dependency>
</dependencies></project>";
        let mvn_deps = parse_maven_pom_xml(&mem_file("pom.xml", pom));
        let mf = |n: &str| mvn_deps.iter().find(|d| d.name == n);
        assert_eq!(
            mf("snap").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );
        assert_eq!(
            mf("sys").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );
        assert_eq!(
            mf("sc").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );
        assert_eq!(
            mf("slf4j-api").map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::UnknownOrigin)
        );

        let gradle = "dependencies {\n  implementation 'com.acme:lib:$ver'\n  implementation 'org.slf4j:slf4j-api:2.0.12'\n}\n";
        let gradle_deps = parse_gradle_build(&mem_file("build.gradle.kts", gradle));
        assert_eq!(gradle_deps.len(), 2);
        assert_eq!(
            parse_gradle_build_with_cap(&mem_file("build.gradle.kts", gradle), 1).len(),
            1
        );
        assert_eq!(
            gradle_deps.first().map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );
        assert_eq!(
            gradle_deps.get(1).map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::UnknownOrigin)
        );

        let go_mod = "module demo\nrequire (\n  corp.internal/svc v1.0.0\n  github.com/org/local v1.0.0\n  github.com/org/pub v1.0.0\n)\nreplace github.com/org/local => C:\\local\\mod\n";
        let go_deps = parse_go_mod(&mem_file("go.mod", go_mod));
        assert_eq!(go_deps.len(), 2);
        assert_eq!(
            go_deps.first().map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::NonPublicLocalOrPrivate)
        );
        assert_eq!(
            go_deps.get(1).map(|d| d.osv_eligibility),
            Some(OsvQueryEligibility::UnknownOrigin)
        );
    }
}
