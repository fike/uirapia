// SPDX-License-Identifier: Apache-2.0

//! Compiled declarative YAML custom `Tree-sitter` `SAST` rule packs (`ADR 0011`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::Read;
use std::ops::ControlFlow;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use aho_corasick::AhoCorasick;
use tree_sitter::{
    Language, Node, Query, QueryCursor, QueryCursorOptions, QueryCursorState, StreamingIterator,
};
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, RuleMetadata, ScannedFile, Severity, sanitize_snippet,
};

use crate::common::{build_prefilter, compute_node_fingerprints, prefilter_matches};
use crate::yaml_manifest::{MAX_RULE_FILE_BYTES, RawYamlRule, parse_yaml_rule_manifests};

/// Maximum compiled custom rules allowed per session to bound startup and memory.
pub(crate) const MAX_CUSTOM_RULES: usize = 512;
/// Maximum YAML rule files discovered across configured paths per session.
pub(crate) const MAX_RULE_FILES: usize = 512;
/// Maximum filesystem entries traversed during custom rule discovery per session.
pub(crate) const MAX_RULE_DIR_ENTRIES: usize = 4096;
/// Maximum directory recursion depth when discovering `.yaml` / `.yml` rule files.
pub(crate) const MAX_RULE_DIR_DEPTH: usize = 8;
/// Upper bound on `Tree-sitter` in-progress match states per rule per file.
const QUERY_MATCH_LIMIT: u32 = 1024;
/// Maximum emitted findings per custom rule per scanned file.
const MAX_RULE_FILE_MATCHES: usize = 1024;
/// Maximum `Tree-sitter` cursor progress callback ticks (~1000 work units each) per rule per file.
const MAX_QUERY_PROGRESS_TICKS: usize = 4096;

/// Concrete `Tree-sitter` grammar supported by declarative custom `SAST` rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum SastGrammar {
    Python,
    JavaScript,
    TypeScript,
    Tsx,
    Go,
    Rust,
    Java,
    Php,
    C,
    Cpp,
    Ruby,
}

impl SastGrammar {
    pub(crate) fn ts_language(self) -> Language {
        match self {
            Self::Python => Language::from(tree_sitter_python::LANGUAGE),
            Self::JavaScript => Language::from(tree_sitter_javascript::LANGUAGE),
            Self::TypeScript => Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
            Self::Tsx => Language::from(tree_sitter_typescript::LANGUAGE_TSX),
            Self::Go => Language::from(tree_sitter_go::LANGUAGE),
            Self::Rust => Language::from(tree_sitter_rust::LANGUAGE),
            Self::Java => Language::from(tree_sitter_java::LANGUAGE),
            Self::Php => Language::from(tree_sitter_php::LANGUAGE_PHP),
            Self::C => Language::from(tree_sitter_c::LANGUAGE),
            Self::Cpp => Language::from(tree_sitter_cpp::LANGUAGE),
            Self::Ruby => Language::from(tree_sitter_ruby::LANGUAGE),
        }
    }
}

fn parse_language_targets(raw: &str) -> Result<&'static [SastGrammar], String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "python" | "py" => Ok(&[SastGrammar::Python]),
        "javascript" | "js" | "jsx" => Ok(&[SastGrammar::JavaScript]),
        "typescript" => Ok(&[SastGrammar::TypeScript, SastGrammar::Tsx]),
        "ts" => Ok(&[SastGrammar::TypeScript]),
        "tsx" => Ok(&[SastGrammar::Tsx]),
        "go" | "golang" => Ok(&[SastGrammar::Go]),
        "rust" | "rs" => Ok(&[SastGrammar::Rust]),
        "java" => Ok(&[SastGrammar::Java]),
        "php" => Ok(&[SastGrammar::Php]),
        "c" => Ok(&[SastGrammar::C]),
        "cpp" | "c++" | "cxx" => Ok(&[SastGrammar::Cpp]),
        "ruby" | "rb" => Ok(&[SastGrammar::Ruby]),
        other => Err(format!("unsupported SAST language `{other}`")),
    }
}

fn validate_rule_id(raw: &str, origin: &Path) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(format!(
            "{}: rule `id` must be 1..=64 characters (got `{trimmed}`)",
            origin.display()
        ));
    }
    let valid_first = trimmed
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric());
    let valid_rest = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !valid_first || !valid_rest {
        return Err(format!(
            "{}: rule `id` (`{trimmed}`) must start with ASCII alphanumeric and contain only `[A-Za-z0-9_-]`",
            origin.display()
        ));
    }
    if trimmed
        .as_bytes()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"UIRAPIA-"))
    {
        return Err(format!(
            "{}: custom rule `id` (`{trimmed}`) uses reserved `UIRAPIA-` prefix and collides with built-in Uirapia rule namespace",
            origin.display()
        ));
    }
    Ok(trimmed.to_string())
}

fn select_anchor_capture_index(query: &Query) -> Option<u32> {
    let names = query.capture_names();
    if names.is_empty() {
        return None;
    }
    let idx = names
        .iter()
        .position(|n| *n == "finding")
        .or_else(|| names.iter().position(|n| matches!(*n, "sink" | "vuln")))
        .or_else(|| names.iter().position(|n| !n.starts_with('_')))
        .unwrap_or(0);
    u32::try_from(idx).ok()
}

struct CompiledGrammarRule {
    meta: Arc<RuleMetadata>,
    has_prefilters: bool,
    query: Query,
    anchor_capture_idx: u32,
}

#[derive(Default)]
struct GrammarRulePlan {
    has_unfiltered: bool,
    prefilter: Option<AhoCorasick>,
    /// Maps `AhoCorasick` pattern index -> deduplicated indices into `rules`.
    pattern_rule_indices: Vec<Vec<usize>>,
    rules: Vec<CompiledGrammarRule>,
}

#[derive(Default)]
struct CustomRuleSetInner {
    metadata: Vec<RuleMetadata>,
    plans: HashMap<SastGrammar, GrammarRulePlan>,
}

/// Compiled, immutable set of declarative YAML custom `Tree-sitter` rules.
#[derive(Clone, Default)]
pub struct CustomRuleSet {
    inner: Arc<CustomRuleSetInner>,
}

impl fmt::Debug for CustomRuleSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomRuleSet")
            .field("rule_count", &self.inner.metadata.len())
            .finish()
    }
}

struct PendingRuleData {
    meta: Arc<RuleMetadata>,
    prefilters: Vec<String>,
    compiled: Vec<(SastGrammar, Query, u32)>,
}

fn require_sanitized_field(
    val: Option<String>,
    field: &str,
    id: &str,
    origin: &Path,
) -> Result<String, String> {
    let raw = val.ok_or_else(|| format!("{}: rule `{id}` missing `{field}`", origin.display()))?;
    let clean = sanitize_snippet(raw.trim());
    if clean.is_empty() {
        return Err(format!(
            "{}: rule `{id}` has empty `{field}`",
            origin.display()
        ));
    }
    Ok(clean)
}

type CompiledGrammarQueries = Vec<(SastGrammar, Query, u32)>;

fn compile_grammar_queries(
    languages: &[String],
    query_src: &str,
    id: &str,
    origin: &Path,
) -> Result<(Vec<String>, CompiledGrammarQueries), String> {
    let mut grammars = Vec::new();
    let mut normalized_langs = Vec::with_capacity(languages.len());
    for lang in languages {
        let targets = parse_language_targets(lang)
            .map_err(|e| format!("{}: rule `{id}`: {e}", origin.display()))?;
        normalized_langs.push(lang.trim().to_ascii_lowercase());
        for &g in targets {
            if !grammars.contains(&g) {
                grammars.push(g);
            }
        }
    }

    let mut compiled = Vec::with_capacity(grammars.len());
    for grammar in grammars {
        let query = Query::new(&grammar.ts_language(), query_src).map_err(|err| {
            format!(
                "{}: rule `{id}` has invalid Tree-sitter query for {:?}: {}",
                origin.display(),
                grammar,
                err.message
            )
        })?;
        validate_query_predicates(&query, grammar, id, origin)?;
        let anchor = select_anchor_capture_index(&query).ok_or_else(|| {
            format!(
                "{}: rule `{id}` query for {:?} must define at least one capture (e.g. `@finding`)",
                origin.display(),
                grammar
            )
        })?;
        compiled.push((grammar, query, anchor));
    }
    Ok((normalized_langs, compiled))
}

const SUPPORTED_TS_PREDICATES: &str = "#eq?, #not-eq?, #any-eq?, #any-not-eq?, #match?, #not-match?, #any-match?, #any-not-match?, #any-of?, #not-any-of?";

fn validate_query_predicates(
    query: &Query,
    grammar: SastGrammar,
    id: &str,
    origin: &Path,
) -> Result<(), String> {
    for pattern_idx in 0..query.pattern_count() {
        if let Some(pred) = query.general_predicates(pattern_idx).first() {
            let op = pred.operator.as_ref();
            let hint = match op {
                "equals?" => "; use `#eq?`",
                "not-equals?" => "; use `#not-eq?`",
                "contains?" | "substr?" => "; use `#match?`",
                "not-contains?" => "; use `#not-match?`",
                _ => "",
            };
            return Err(format!(
                "{}: rule `{id}` uses unsupported Tree-sitter predicate `#{op}` for {grammar:?} (supported: {SUPPORTED_TS_PREDICATES}){hint}",
                origin.display()
            ));
        }
        if let Some((prop, is_positive)) = query.property_predicates(pattern_idx).first() {
            let op = if *is_positive { "is?" } else { "is-not?" };
            return Err(format!(
                "{}: rule `{id}` uses unsupported Tree-sitter predicate `#{op}` (property `{}`) for {grammar:?} (supported: {SUPPORTED_TS_PREDICATES})",
                origin.display(),
                prop.key
            ));
        }
        if let Some(prop) = query.property_settings(pattern_idx).first() {
            return Err(format!(
                "{}: rule `{id}` uses unsupported Tree-sitter directive `#set!` (property `{}`) for {grammar:?} (supported: {SUPPORTED_TS_PREDICATES})",
                origin.display(),
                prop.key
            ));
        }
    }
    Ok(())
}

fn parse_severity_confidence_cwe(
    raw: &RawYamlRule,
    id: &str,
    origin: &Path,
) -> Result<(Severity, Confidence, CweId), String> {
    let sev_str = raw
        .severity
        .as_deref()
        .ok_or_else(|| format!("{}: rule `{id}` missing `severity`", origin.display()))?;
    let severity = Severity::parse(sev_str).ok_or_else(|| {
        format!(
            "{}: rule `{id}` has invalid severity `{sev_str}`",
            origin.display()
        )
    })?;
    let conf_str = raw
        .confidence
        .as_deref()
        .ok_or_else(|| format!("{}: rule `{id}` missing `confidence`", origin.display()))?;
    let confidence = Confidence::parse(conf_str).ok_or_else(|| {
        format!(
            "{}: rule `{id}` has invalid confidence `{conf_str}`",
            origin.display()
        )
    })?;
    let cwe_str = raw
        .cwe
        .as_deref()
        .ok_or_else(|| format!("{}: rule `{id}` missing `cwe`", origin.display()))?;
    let cwe = CweId::parse(cwe_str).ok_or_else(|| {
        format!(
            "{}: rule `{id}` has invalid CWE `{cwe_str}`",
            origin.display()
        )
    })?;
    Ok((severity, confidence, cwe))
}

fn compile_raw_rule(
    raw: RawYamlRule,
    origin: &Path,
    builtin_ids: &HashSet<String>,
    seen_ids: &mut HashSet<String>,
) -> Result<PendingRuleData, String> {
    let id_raw = raw
        .id
        .as_deref()
        .ok_or_else(|| format!("{}: missing required rule `id`", origin.display()))?;
    let id = validate_rule_id(id_raw, origin)?;
    let key = id.to_ascii_lowercase();
    if builtin_ids.contains(&key) {
        return Err(format!(
            "{}: custom rule `{id}` collides with a built-in Uirapia rule ID",
            origin.display()
        ));
    }
    if !seen_ids.insert(key) {
        return Err(format!(
            "{}: duplicate custom rule ID `{id}`",
            origin.display()
        ));
    }
    if raw.license.as_deref().is_some_and(|l| l.trim().is_empty()) {
        return Err(format!(
            "{}: rule `{id}` has empty `license`",
            origin.display()
        ));
    }
    if let Some(engine) = &raw.engine
        && !engine.trim().eq_ignore_ascii_case("sast")
    {
        return Err(format!(
            "{}: rule `{id}` declares unsupported custom engine `{}` (only `sast` is supported)",
            origin.display(),
            engine.trim()
        ));
    }
    if raw.languages.is_empty() {
        return Err(format!(
            "{}: rule `{id}` must specify at least one target in `languages`",
            origin.display()
        ));
    }
    let (severity, confidence, cwe) = parse_severity_confidence_cwe(&raw, &id, origin)?;
    let message = require_sanitized_field(raw.message, "message", &id, origin)?;
    let remediation = require_sanitized_field(raw.remediation, "remediation", &id, origin)?;
    let query_src = raw
        .query
        .ok_or_else(|| format!("{}: rule `{id}` missing `query`", origin.display()))?;
    if query_src.trim().is_empty() {
        return Err(format!(
            "{}: rule `{id}` has empty `query`",
            origin.display()
        ));
    }
    if raw.prefilters.iter().any(String::is_empty) {
        return Err(format!(
            "{}: rule `{id}` contains an empty string inside `prefilters`",
            origin.display()
        ));
    }

    let (normalized_langs, compiled) =
        compile_grammar_queries(&raw.languages, &query_src, &id, origin)?;
    let owasp = raw
        .owasp
        .map(|s| sanitize_snippet(s.trim()))
        .filter(|s| !s.is_empty());
    let references = raw
        .references
        .into_iter()
        .map(|r| sanitize_snippet(r.trim()))
        .filter(|r| !r.is_empty())
        .collect();

    Ok(PendingRuleData {
        meta: Arc::new(RuleMetadata {
            id,
            engine: EngineKind::Sast,
            languages: normalized_langs,
            severity,
            confidence,
            cwe: Some(cwe),
            owasp,
            message,
            remediation,
            references,
        }),
        prefilters: raw.prefilters,
        compiled,
    })
}

fn build_ruleset(pending: Vec<PendingRuleData>) -> Result<CustomRuleSet, String> {
    if pending.len() > MAX_CUSTOM_RULES {
        return Err(format!(
            "custom rule count ({}) exceeds maximum {MAX_CUSTOM_RULES}",
            pending.len()
        ));
    }

    let mut inner = CustomRuleSetInner::default();
    let mut plan_needles: HashMap<SastGrammar, (Vec<String>, HashMap<String, usize>)> =
        HashMap::new();

    for rule in pending {
        inner.metadata.push((*rule.meta).clone());
        let has_prefilters = !rule.prefilters.is_empty();
        for (grammar, query, anchor_capture_idx) in rule.compiled {
            let plan = inner.plans.entry(grammar).or_default();
            let rule_idx = plan.rules.len();
            if has_prefilters {
                let (needles, needle_to_pat) = plan_needles.entry(grammar).or_default();
                for needle in &rule.prefilters {
                    let pat_idx = if let Some(&existing) = needle_to_pat.get(needle) {
                        existing
                    } else {
                        let next_idx = needles.len();
                        needles.push(needle.clone());
                        needle_to_pat.insert(needle.clone(), next_idx);
                        plan.pattern_rule_indices.push(Vec::new());
                        next_idx
                    };
                    if let Some(rule_list) = plan.pattern_rule_indices.get_mut(pat_idx)
                        && rule_list.last().copied() != Some(rule_idx)
                    {
                        rule_list.push(rule_idx);
                    }
                }
            } else {
                plan.has_unfiltered = true;
            }
            plan.rules.push(CompiledGrammarRule {
                meta: Arc::clone(&rule.meta),
                has_prefilters,
                query,
                anchor_capture_idx,
            });
        }
    }

    for (grammar, plan) in &mut inner.plans {
        if let Some((needles, _)) = plan_needles.get(grammar)
            && !needles.is_empty()
        {
            let refs: Vec<&str> = needles.iter().map(String::as_str).collect();
            plan.prefilter = build_prefilter(&refs, false);
        }
    }

    Ok(CustomRuleSet {
        inner: Arc::new(inner),
    })
}

fn is_yaml_rule_file(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
}

fn normalize_lexical_path(base: &Path) -> Result<PathBuf, String> {
    let mut normalized = PathBuf::new();
    for comp in base.components() {
        match comp {
            Component::ParentDir => {
                if !matches!(
                    normalized.components().next_back(),
                    Some(Component::Normal(_))
                ) || !normalized.pop()
                {
                    return Err(format!(
                        "custom rules path `{}` traverses outside workspace root",
                        base.display()
                    ));
                }
            }
            Component::CurDir => {}
            other => normalized.push(other),
        }
    }
    Ok(normalized)
}

fn check_confined_path(path: &Path, root: &Path) -> Result<PathBuf, String> {
    let canonical_root = fs::canonicalize(root)
        .map_err(|err| format!("failed resolving workspace root {}: {err}", root.display()))?;
    let rel = if path.is_relative() {
        let normalized = normalize_lexical_path(&canonical_root.join(path)).map_err(|_| {
            format!(
                "custom rules path `{}` traverses outside workspace root",
                path.display()
            )
        })?;
        normalized
            .strip_prefix(&canonical_root)
            .map(Path::to_path_buf)
            .map_err(|_| {
                format!(
                    "custom rules path `{}` escapes workspace root `{}`",
                    path.display(),
                    canonical_root.display()
                )
            })?
    } else {
        let normalized = normalize_lexical_path(path).map_err(|_| {
            format!(
                "custom rules path `{}` traverses outside workspace root",
                path.display()
            )
        })?;
        if let Ok(rel_direct) = normalized.strip_prefix(&canonical_root) {
            rel_direct.to_path_buf()
        } else {
            let mut prefix = PathBuf::new();
            let mut matched_prefix: Option<PathBuf> = None;
            for comp in normalized.components() {
                prefix.push(comp);
                if fs::canonicalize(&prefix).ok().as_deref() == Some(canonical_root.as_path()) {
                    matched_prefix = Some(prefix);
                    break;
                }
            }
            let Some(matched) = matched_prefix else {
                return Err(format!(
                    "custom rules path `{}` escapes workspace root `{}`",
                    path.display(),
                    canonical_root.display()
                ));
            };
            normalized
                .strip_prefix(&matched)
                .map(Path::to_path_buf)
                .map_err(|_| {
                    format!(
                        "custom rules path `{}` escapes workspace root `{}`",
                        path.display(),
                        canonical_root.display()
                    )
                })?
        }
    };

    let mut walk = canonical_root.clone();
    for comp in rel.components() {
        walk.push(comp);
        let meta = fs::symlink_metadata(&walk).map_err(|err| {
            format!(
                "custom rules path `{}` cannot be accessed: {err}",
                path.display()
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "custom rules path `{}` traverses a symlink `{}`",
                path.display(),
                walk.display()
            ));
        }
    }
    let canonical = fs::canonicalize(&walk)
        .map_err(|err| format!("invalid custom rules path `{}`: {err}", path.display()))?;
    if !canonical.starts_with(&canonical_root) {
        return Err(format!(
            "custom rules path `{}` escapes workspace root `{}`",
            path.display(),
            canonical_root.display()
        ));
    }
    Ok(canonical)
}

fn collect_yaml_files_recursive(
    dir: &Path,
    depth: usize,
    entries_seen: &mut usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if depth > MAX_RULE_DIR_DEPTH {
        return Err(format!(
            "custom rules directory `{}` exceeds maximum recursion depth ({MAX_RULE_DIR_DEPTH})",
            dir.display()
        ));
    }
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("failed reading rules directory `{}`: {err}", dir.display()))?;
    let mut children = Vec::new();
    for entry in entries {
        *entries_seen += 1;
        if *entries_seen > MAX_RULE_DIR_ENTRIES {
            return Err(format!(
                "custom rules directory traversal exceeds maximum {MAX_RULE_DIR_ENTRIES} entries"
            ));
        }
        let entry =
            entry.map_err(|err| format!("failed reading entry in `{}`: {err}", dir.display()))?;
        children.push(entry.path());
    }
    children.sort();

    for child in children {
        let meta = fs::symlink_metadata(&child)
            .map_err(|err| format!("failed inspecting rules path `{}`: {err}", child.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "custom rules path `{}` refuses symlinked entry",
                child.display()
            ));
        }
        if meta.is_dir() {
            collect_yaml_files_recursive(&child, depth + 1, entries_seen, out)?;
        } else if meta.is_file() && is_yaml_rule_file(&child) {
            if out.len() >= MAX_RULE_FILES {
                return Err(format!(
                    "custom rules file count exceeds maximum {MAX_RULE_FILES}"
                ));
            }
            out.push(child);
        }
    }
    Ok(())
}

fn collect_yaml_rule_files(
    paths: &[PathBuf],
    confine_root: Option<&Path>,
) -> Result<Vec<PathBuf>, String> {
    let mut yaml_files = Vec::new();
    let mut entries_seen = 0usize;
    for raw_path in paths {
        let target = if let Some(root) = confine_root {
            check_confined_path(raw_path, root)?
        } else {
            let meta = fs::symlink_metadata(raw_path).map_err(|err| {
                format!(
                    "custom rules path `{}` cannot be accessed: {err}",
                    raw_path.display()
                )
            })?;
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "custom rules path `{}` refuses symlinked entry",
                    raw_path.display()
                ));
            }
            fs::canonicalize(raw_path).map_err(|err| {
                format!(
                    "custom rules path `{}` cannot be canonicalized: {err}",
                    raw_path.display()
                )
            })?
        };

        let meta = fs::symlink_metadata(&target).map_err(|err| {
            format!(
                "custom rules path `{}` cannot be accessed: {err}",
                target.display()
            )
        })?;
        if meta.is_dir() {
            collect_yaml_files_recursive(&target, 0, &mut entries_seen, &mut yaml_files)?;
        } else if meta.is_file() {
            if !is_yaml_rule_file(&target) {
                return Err(format!(
                    "custom rules file `{}` must have a `.yaml` or `.yml` extension",
                    target.display()
                ));
            }
            yaml_files.push(target);
        } else {
            return Err(format!(
                "custom rules path `{}` is not a regular file or directory",
                target.display()
            ));
        }
    }
    yaml_files.sort();
    yaml_files.dedup();
    if yaml_files.len() > MAX_RULE_FILES {
        return Err(format!(
            "custom rules file count ({}) exceeds maximum {MAX_RULE_FILES}",
            yaml_files.len()
        ));
    }
    Ok(yaml_files)
}

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "mips64",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ))]
    {
        0x20000
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0x8000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86",
                target_arch = "x86_64",
                target_arch = "mips64",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

fn read_bounded_regular_rule_file(path: &Path) -> Result<String, String> {
    let lstat = fs::symlink_metadata(path)
        .map_err(|err| format!("failed inspecting rule file `{}`: {err}", path.display()))?;
    if lstat.file_type().is_symlink() {
        return Err(format!(
            "custom rules path `{}` refuses symlinked entry",
            path.display()
        ));
    }
    if !lstat.file_type().is_file() {
        return Err(format!(
            "custom rules path `{}` is not a regular file",
            path.display()
        ));
    }
    let max_bytes_u64 = u64::try_from(MAX_RULE_FILE_BYTES).unwrap_or(u64::MAX);
    if lstat.len() > max_bytes_u64 {
        return Err(format!(
            "{}: rule file exceeds {MAX_RULE_FILE_BYTES} byte limit",
            path.display()
        ));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = unix_o_nofollow_flag();
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    let file = opts
        .open(path)
        .map_err(|err| format!("failed reading rule file `{}`: {err}", path.display()))?;
    let fd_meta = file
        .metadata()
        .map_err(|err| format!("failed inspecting rule file `{}`: {err}", path.display()))?;
    if !fd_meta.file_type().is_file() {
        return Err(format!(
            "custom rules path `{}` is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fd_meta.dev(), fd_meta.ino()) != (lstat.dev(), lstat.ino()) {
            return Err(format!(
                "custom rules path `{}` changed during open",
                path.display()
            ));
        }
    }
    if fd_meta.len() > max_bytes_u64 {
        return Err(format!(
            "{}: rule file exceeds {MAX_RULE_FILE_BYTES} byte limit",
            path.display()
        ));
    }

    let cap = usize::try_from(fd_meta.len())
        .unwrap_or(0)
        .min(MAX_RULE_FILE_BYTES);
    let mut buf = Vec::with_capacity(cap);
    let limit_u64 = u64::try_from(MAX_RULE_FILE_BYTES.saturating_add(1)).unwrap_or(u64::MAX);
    file.take(limit_u64)
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed reading rule file `{}`: {err}", path.display()))?;
    if buf.len() > MAX_RULE_FILE_BYTES {
        return Err(format!(
            "{}: rule file exceeds {MAX_RULE_FILE_BYTES} byte limit",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|err| {
        format!(
            "failed reading rule file `{}` as UTF-8: {err}",
            path.display()
        )
    })
}

impl CustomRuleSet {
    /// Returns `true` when zero custom rules are loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.metadata.is_empty()
    }

    /// Returns metadata descriptors for all loaded custom rules in deterministic order.
    #[must_use]
    pub fn metadata(&self) -> &[RuleMetadata] {
        &self.inner.metadata
    }

    /// Compiles one or more YAML rule manifests from an in-memory string.
    pub fn from_yaml_str(raw: &str, origin: &Path) -> Result<Self, String> {
        let builtin_ids: HashSet<String> = crate::builtin_rules()
            .into_iter()
            .map(|r| r.id.to_ascii_lowercase())
            .collect();
        let mut seen_ids = HashSet::new();
        let parsed = parse_yaml_rule_manifests(raw, origin)?;
        let mut pending = Vec::with_capacity(parsed.len());
        for raw_rule in parsed {
            pending.push(compile_raw_rule(
                raw_rule,
                origin,
                &builtin_ids,
                &mut seen_ids,
            )?);
            if pending.len() > MAX_CUSTOM_RULES {
                return Err(format!(
                    "{}: custom rule count exceeds maximum {MAX_CUSTOM_RULES}",
                    origin.display()
                ));
            }
        }
        build_ruleset(pending)
    }

    /// Discovers, validates, and compiles `.yaml` / `.yml` rule files from `paths`.
    ///
    /// When `confine_root` is `Some(root)`, every path in `paths` must remain inside `root`
    /// without traversing symlinks (enforced for repository-controlled `uirapia.toml` `[rules]`).
    pub fn load_from_paths(paths: &[PathBuf], confine_root: Option<&Path>) -> Result<Self, String> {
        Self::load_combined(confine_root, paths, &[])
    }

    /// Combines workspace-confined rule paths (e.g. `uirapia.toml` `[rules].dirs`) and explicit
    /// CLI `--rules` paths into a single deduplicated [`CustomRuleSet`].
    pub fn load_combined(
        confine_root: Option<&Path>,
        confined_paths: &[PathBuf],
        operator_paths: &[PathBuf],
    ) -> Result<Self, String> {
        if confined_paths.is_empty() && operator_paths.is_empty() {
            return Ok(Self::default());
        }
        let mut yaml_files = if confined_paths.is_empty() {
            Vec::new()
        } else {
            collect_yaml_rule_files(confined_paths, confine_root)?
        };
        if !operator_paths.is_empty() {
            yaml_files.extend(collect_yaml_rule_files(operator_paths, None)?);
        }
        yaml_files.sort();
        yaml_files.dedup();
        if yaml_files.len() > MAX_RULE_FILES {
            return Err(format!(
                "custom rules file count ({}) exceeds maximum {MAX_RULE_FILES}",
                yaml_files.len()
            ));
        }

        let builtin_ids: HashSet<String> = crate::builtin_rules()
            .into_iter()
            .map(|r| r.id.to_ascii_lowercase())
            .collect();
        let mut seen_ids = HashSet::new();
        let mut pending = Vec::new();

        for file_path in yaml_files {
            let raw = read_bounded_regular_rule_file(&file_path)?;
            let parsed = parse_yaml_rule_manifests(&raw, &file_path)?;
            for raw_rule in parsed {
                pending.push(compile_raw_rule(
                    raw_rule,
                    &file_path,
                    &builtin_ids,
                    &mut seen_ids,
                )?);
                if pending.len() > MAX_CUSTOM_RULES {
                    return Err(format!(
                        "custom rule count exceeds maximum {MAX_CUSTOM_RULES}"
                    ));
                }
            }
        }

        build_ruleset(pending)
    }

    pub(crate) fn should_parse(&self, grammar: SastGrammar, content: &str) -> bool {
        let Some(plan) = self.inner.plans.get(&grammar) else {
            return false;
        };
        if plan.rules.is_empty() {
            return false;
        }
        plan.has_unfiltered || prefilter_matches(plan.prefilter.as_ref(), content)
    }

    pub(crate) fn eval_tree(
        &self,
        grammar: SastGrammar,
        root: Node<'_>,
        file: &ScannedFile,
        findings: &mut Vec<Finding>,
    ) {
        let Some(plan) = self.inner.plans.get(&grammar) else {
            return;
        };
        if plan.rules.is_empty() {
            return;
        }

        let mut active = vec![false; plan.rules.len()];
        let mut any_active = false;
        let mut remaining_filtered = 0usize;
        for (idx, rule) in plan.rules.iter().enumerate() {
            if rule.has_prefilters {
                remaining_filtered += 1;
            } else {
                if let Some(slot) = active.get_mut(idx) {
                    *slot = true;
                }
                any_active = true;
            }
        }

        if remaining_filtered > 0 {
            if let Some(ac) = plan.prefilter.as_ref()
                && let Ok(matches) = ac.try_find_overlapping_iter(&file.content)
            {
                let mut seen_patterns = vec![false; plan.pattern_rule_indices.len()];
                for mat in matches {
                    let pat_idx = mat.pattern().as_usize();
                    if seen_patterns.get(pat_idx).copied().unwrap_or(true) {
                        continue;
                    }
                    if let Some(seen) = seen_patterns.get_mut(pat_idx) {
                        *seen = true;
                    }
                    if let Some(rule_indices) = plan.pattern_rule_indices.get(pat_idx) {
                        for &rule_idx in rule_indices {
                            if let Some(slot) = active.get_mut(rule_idx)
                                && !*slot
                            {
                                *slot = true;
                                any_active = true;
                                remaining_filtered = remaining_filtered.saturating_sub(1);
                            }
                        }
                    }
                    if remaining_filtered == 0 {
                        break;
                    }
                }
            } else {
                // Conservative fallback: never silently skip filtered rules if prefilter is absent or unavailable.
                for (idx, rule) in plan.rules.iter().enumerate() {
                    if rule.has_prefilters
                        && let Some(slot) = active.get_mut(idx)
                    {
                        *slot = true;
                        any_active = true;
                    }
                }
            }
        }

        if !any_active {
            return;
        }
        let rel_path = file.rel_path_str();
        let mut cursor = QueryCursor::new();
        cursor.set_match_limit(QUERY_MATCH_LIMIT);
        for (idx, rule) in plan.rules.iter().enumerate() {
            if !active.get(idx).copied().unwrap_or(false) {
                continue;
            }
            eval_rule_with_limits(
                &rule.query,
                &rule.meta,
                rule.anchor_capture_idx,
                &mut cursor,
                root,
                file,
                &rel_path,
                findings,
                MAX_RULE_FILE_MATCHES,
                MAX_QUERY_PROGRESS_TICKS,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn eval_rule_with_limits(
    query: &Query,
    meta: &RuleMetadata,
    anchor_capture_idx: u32,
    cursor: &mut QueryCursor,
    root: Node<'_>,
    file: &ScannedFile,
    rel_path: &str,
    findings: &mut Vec<Finding>,
    max_matches: usize,
    max_progress_ticks: usize,
) {
    let src_bytes = file.content.as_bytes();
    let mut progress_ticks = 0usize;
    let mut progress_cb = |_state: &QueryCursorState| -> ControlFlow<()> {
        progress_ticks += 1;
        if progress_ticks >= max_progress_ticks {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    };
    let options = QueryCursorOptions::new().progress_callback(&mut progress_cb);
    let mut matches = cursor.matches_with_options(query, root, src_bytes, options);
    let mut emitted = 0usize;
    while let Some(m) = matches.next() {
        if emitted >= max_matches {
            break;
        }
        let capture = m
            .captures()
            .iter()
            .find(|cap| cap.index == anchor_capture_idx)
            .or_else(|| m.captures().first());
        let Some(cap) = capture else {
            continue;
        };
        findings.push(build_custom_finding(file, rel_path, meta, cap.node));
        emitted += 1;
    }
}

fn build_custom_finding(
    file: &ScannedFile,
    rel_path: &str,
    meta: &RuleMetadata,
    node: Node<'_>,
) -> Finding {
    let start = file
        .line_index
        .position_at_byte(&file.content, node.start_byte());
    let end_byte = node.end_byte().saturating_sub(1).max(node.start_byte());
    let end_line = Some(
        file.line_index
            .position_at_byte(&file.content, end_byte)
            .line,
    );
    let snippet = file.line_index.sanitized_line(&file.content, start.line);
    let (fingerprint, legacy_v1, scope) =
        compute_node_fingerprints(file, &meta.id, rel_path, node, start.line.get());

    let mut finding = Finding::new(
        meta.id.clone(),
        EngineKind::Sast,
        meta.severity,
        meta.confidence,
        meta.message.clone(),
        file.rel_path.clone(),
        start,
        fingerprint,
    );
    finding.cwe = meta.cwe;
    finding.owasp.clone_from(&meta.owasp);
    finding.remediation = Some(meta.remediation.clone());
    finding.end_line = end_line;
    finding.snippet = snippet;
    finding.legacy_fingerprint = Some(legacy_v1);
    finding.reachable = Some(true);
    let clean_scope = sanitize_snippet(&scope);
    finding.scope = (!clean_scope.is_empty()).then_some(clean_scope);
    finding
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    use tree_sitter::Parser;
    use uirapia_core::LineIndex;

    use super::*;

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Result<Self, String> {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "uirapia-sast-test-{label}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&dir)
                .map_err(|e| format!("failed creating temp dir {}: {e}", dir.display()))?;
            Ok(Self { path: dir })
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn rule_yaml(id: &str, query: &str) -> String {
        format!(
            "\
id: {id}
license: Apache-2.0
engine: sast
languages: [python]
severity: medium
confidence: high
cwe: CWE-20
message: \"Test rule {id}\"
remediation: \"Fix finding\"
query: |
  {query}
"
        )
    }

    fn mem_py(rel: &str, content: &str) -> ScannedFile {
        ScannedFile {
            abs_path: PathBuf::from(rel),
            rel_path: PathBuf::from(rel),
            content: content.to_string(),
            line_index: LineIndex::new(content),
        }
    }

    #[test]
    fn rejects_unsupported_and_typo_predicates_while_allowing_supported_ones() {
        let unsupported = [
            ("((call function: (identifier) @f) (#is? @f local))", "#is?"),
            (
                "((call function: (identifier) @f) (#is-not? @f local))",
                "#is-not?",
            ),
            (
                "((call function: (identifier) @f) (#set! @f foo \"bar\"))",
                "#set!",
            ),
            (
                "((call function: (identifier) @f) (#contains? @f \"eval\"))",
                "#contains?",
            ),
            (
                "((call function: (identifier) @f) (#equals? @f \"eval\"))",
                "#equals?",
            ),
            (
                "((call function: (identifier) @f) (#not-equals? @f \"eval\"))",
                "#not-equals?",
            ),
            (
                "((call function: (identifier) @f) (#eqq? @f \"eval\"))",
                "#eqq?",
            ),
            (
                "((call function: (identifier) @f) (#not-contains? @f \"eval\"))",
                "#not-contains?",
            ),
            (
                "((call function: (identifier) @f) (#substr? @f \"eval\"))",
                "#substr?",
            ),
        ];

        for (query, expected_op) in unsupported {
            let yaml = rule_yaml("ORG-PRED-BAD", query);
            let res = CustomRuleSet::from_yaml_str(&yaml, Path::new("pred.yaml"));
            assert!(
                res.is_err(),
                "expected unsupported predicate {expected_op} to fail"
            );
            if let Err(err) = res {
                assert!(
                    err.contains(expected_op) && err.contains("supported:"),
                    "unexpected error for {expected_op}: {err}"
                );
            }
        }

        let valid_predicates = [
            "((call function: (identifier) @f) (#eq? @f \"eval\"))",
            "((call function: (identifier) @f) (#not-eq? @f \"safe\"))",
            "((call function: (identifier) @f) (#any-eq? @f \"eval\"))",
            "((call function: (identifier) @f) (#any-not-eq? @f \"safe\"))",
            "((call function: (identifier) @f) (#match? @f \"^eval\"))",
            "((call function: (identifier) @f) (#not-match? @f \"^safe\"))",
            "((call function: (identifier) @f) (#any-match? @f \"^eval\"))",
            "((call function: (identifier) @f) (#any-not-match? @f \"^safe\"))",
            "((call function: (identifier) @f) (#any-of? @f \"eval\" \"exec\"))",
            "((call function: (identifier) @f) (#not-any-of? @f \"print\" \"len\"))",
        ];

        for query in valid_predicates {
            let yaml = rule_yaml("ORG-PRED-OK", query);
            let res = CustomRuleSet::from_yaml_str(&yaml, Path::new("ok.yaml"));
            assert!(res.is_ok(), "valid predicate failed ({query}): {res:?}");
        }
    }

    #[test]
    fn reserves_uirapia_prefix_case_insensitively() {
        let Ok(tmp) = TempDirGuard::new("prefix") else {
            return;
        };
        for spoof_id in [
            "UIRAPIA-SEC-001",
            "UIRAPIA-MCP-001",
            "UIRAPIA-TF-001",
            "UIRAPIA-SCA-001",
            "UIRAPIA-PY-999",
            "uirapia-custom-1",
            "UiRaPiA-x",
        ] {
            let yaml = rule_yaml(spoof_id, "(call) @finding");
            let err_mem = CustomRuleSet::from_yaml_str(&yaml, Path::new("spoof.yaml"));
            assert!(
                err_mem
                    .as_ref()
                    .is_err_and(|e| e.contains("reserved") && e.contains("collides")),
                "expected reserved+collides error for {spoof_id}, got: {err_mem:?}"
            );

            let rule_file = tmp.path().join(format!("{spoof_id}.yaml"));
            let written = fs::write(&rule_file, &yaml);
            assert!(written.is_ok());
            let err_file = CustomRuleSet::load_combined(None, &[], &[rule_file]);
            assert!(
                err_file
                    .as_ref()
                    .is_err_and(|e| e.contains("reserved") && e.contains("collides")),
                "expected reserved+collides file error for {spoof_id}, got: {err_file:?}"
            );
        }
    }

    #[test]
    fn query_match_limit_and_progress_budget_terminate_cleanly() {
        let yaml = rule_yaml("ORG-CAP-001", "(call function: (identifier) @finding)");
        let compiled = CustomRuleSet::from_yaml_str(&yaml, Path::new("cap.yaml"));
        assert!(compiled.is_ok());
        let Ok(ruleset) = compiled else {
            return;
        };

        // 1500 matching calls should be capped at MAX_RULE_FILE_MATCHES (1024).
        let mut src = String::new();
        for i in 0..1500 {
            let _ = writeln!(src, "call_fn({i})");
        }
        let file = mem_py("many.py", &src);
        let findings = crate::scan_file_with_custom(&file, Some(&ruleset));
        assert_eq!(findings.len(), MAX_RULE_FILE_MATCHES);

        // Exercise eval_rule_with_limits progress callback ControlFlow::Break(()).
        let Some(plan) = ruleset.inner.plans.get(&SastGrammar::Python) else {
            return;
        };
        let Some(rule) = plan.rules.first() else {
            return;
        };
        let mut parser = Parser::new();
        assert!(
            parser
                .set_language(&SastGrammar::Python.ts_language())
                .is_ok()
        );
        // Generate enough AST nodes so Tree-sitter invokes the progress callback (>1000 work units).
        let mut large_src = String::new();
        for i in 0..3000 {
            let _ = writeln!(large_src, "call_fn({i})");
        }
        let large_file = mem_py("large.py", &large_src);
        let Some(tree) = parser.parse(large_file.content.as_bytes(), None) else {
            return;
        };
        let mut cursor = QueryCursor::new();
        cursor.set_match_limit(QUERY_MATCH_LIMIT);
        let mut limited_findings = Vec::new();
        eval_rule_with_limits(
            &rule.query,
            &rule.meta,
            rule.anchor_capture_idx,
            &mut cursor,
            tree.root_node(),
            &large_file,
            "large.py",
            &mut limited_findings,
            10_000,
            1,
        );
        assert!(
            limited_findings.len() < 3000,
            "expected progress callback ControlFlow::Break(()) to stop early, got {}",
            limited_findings.len()
        );
    }

    #[test]
    fn discovery_entry_and_file_caps_and_bounded_reader_reject_abuse() {
        // 1. Entry cap (> MAX_RULE_DIR_ENTRIES = 4096).
        let Ok(dir_entries) = TempDirGuard::new("entries") else {
            return;
        };
        for idx in 0..=MAX_RULE_DIR_ENTRIES {
            let p = dir_entries.path().join(format!("note-{idx}.txt"));
            if fs::write(&p, b"").is_err() {
                return;
            }
        }
        let res_entries = CustomRuleSet::load_from_paths(&[dir_entries.path().to_path_buf()], None);
        assert!(
            res_entries.is_err_and(|e| e.contains("exceeds maximum 4096 entries")),
            "expected entry cap error"
        );

        // 2. File cap (> MAX_RULE_FILES = 512).
        let Ok(dir_files) = TempDirGuard::new("files") else {
            return;
        };
        for idx in 0..=MAX_RULE_FILES {
            let p = dir_files.path().join(format!("r-{idx}.yaml"));
            if fs::write(&p, b"id: ORG-1\n").is_err() {
                return;
            }
        }
        let res_files = CustomRuleSet::load_from_paths(&[dir_files.path().to_path_buf()], None);
        assert!(
            res_files.is_err_and(|e| e.contains("file count exceeds maximum 512")),
            "expected file cap error"
        );

        // 3. Depth cap (> MAX_RULE_DIR_DEPTH = 8).
        let Ok(dir_depth) = TempDirGuard::new("depth") else {
            return;
        };
        let mut cur = dir_depth.path().to_path_buf();
        for level in 0..=(MAX_RULE_DIR_DEPTH + 1) {
            cur = cur.join(format!("d{level}"));
            if fs::create_dir_all(&cur).is_err() {
                return;
            }
        }
        let res_depth = CustomRuleSet::load_from_paths(&[dir_depth.path().to_path_buf()], None);
        assert!(
            res_depth.is_err_and(|e| e.contains("exceeds maximum recursion depth")),
            "expected depth cap error"
        );

        // 4. Bounded reader rejects oversized (> 256 KiB), non-UTF-8, and non-regular files.
        let Ok(dir_reader) = TempDirGuard::new("reader") else {
            return;
        };
        let big_file = dir_reader.path().join("big.yaml");
        let big_bytes = vec![b'a'; MAX_RULE_FILE_BYTES + 1];
        assert!(fs::write(&big_file, &big_bytes).is_ok());
        assert!(
            CustomRuleSet::load_combined(None, &[], &[big_file])
                .is_err_and(|e| e.contains("byte limit"))
        );

        let bad_utf8 = dir_reader.path().join("bad-utf8.yaml");
        assert!(fs::write(&bad_utf8, [0xff_u8, 0xfe_u8, 0x00_u8]).is_ok());
        assert!(
            CustomRuleSet::load_combined(None, &[], &[bad_utf8])
                .is_err_and(|e| e.contains("UTF-8"))
        );

        assert!(
            read_bounded_regular_rule_file(dir_reader.path())
                .is_err_and(|e| e.contains("not a regular file"))
        );

        #[cfg(unix)]
        {
            let target = dir_reader.path().join("real.yaml");
            assert!(fs::write(&target, rule_yaml("ORG-SYM-1", "(call) @finding")).is_ok());
            let link = dir_reader.path().join("link.yaml");
            assert!(std::os::unix::fs::symlink(&target, &link).is_ok());
            assert!(
                read_bounded_regular_rule_file(&link)
                    .is_err_and(|e| e.contains("refuses symlinked entry"))
            );
            assert!(
                CustomRuleSet::load_combined(None, &[], &[link])
                    .is_err_and(|e| e.contains("refuses symlinked entry"))
            );
        }
    }

    #[test]
    fn check_confined_path_handles_root_aliases_and_blocks_internal_symlinks_and_escapes() {
        let Ok(tmp) = TempDirGuard::new("confine") else {
            return;
        };
        let real_root = tmp.path().join("real_root");
        let rules_dir = real_root.join("rules");
        let outside = tmp.path().join("outside.yaml");
        assert!(fs::create_dir_all(&rules_dir).is_ok());
        let valid_rule = rules_dir.join("a.yaml");
        assert!(fs::write(&valid_rule, rule_yaml("ORG-CONF-1", "(call) @finding")).is_ok());
        assert!(fs::write(&outside, rule_yaml("ORG-OUT-1", "(call) @finding")).is_ok());

        // Relative escape rejected.
        assert!(
            check_confined_path(Path::new("../outside.yaml"), &real_root)
                .is_err_and(|e| e.contains("escapes") || e.contains("outside"))
        );
        // Absolute outside root rejected.
        assert!(check_confined_path(&outside, &real_root).is_err_and(|e| e.contains("escapes")));

        #[cfg(unix)]
        {
            // Symlinked root alias (mimics macOS /var -> /private/var).
            let alias_root = tmp.path().join("alias_root");
            assert!(std::os::unix::fs::symlink(&real_root, &alias_root).is_ok());

            let aliased_rule = alias_root.join("rules").join("a.yaml");
            let ok = check_confined_path(&aliased_rule, &alias_root);
            assert!(
                ok.is_ok(),
                "expected symlinked root alias path to succeed: {ok:?}"
            );

            // Symlink *inside* the workspace root must still be rejected.
            let inner_link = rules_dir.join("evil-link.yaml");
            assert!(std::os::unix::fs::symlink(&outside, &inner_link).is_ok());
            let aliased_inner_link = alias_root.join("rules").join("evil-link.yaml");
            assert!(
                check_confined_path(&aliased_inner_link, &alias_root)
                    .is_err_and(|e| e.contains("traverses a symlink"))
            );
        }
    }

    #[test]
    fn single_pass_overlapping_prefilters_activate_all_matching_rules() {
        let yaml = "\
id: ORG-OV-1
languages: [python]
severity: low
confidence: high
cwe: CWE-94
message: \"Banned eval\"
remediation: \"Remove eval\"
prefilters: [eval]
query: |
  ((call function: (identifier) @f) (#eq? @f \"eval\"))
---
id: ORG-OV-2
languages: [python]
severity: high
confidence: high
cwe: CWE-94
message: \"Banned eval_unsafe\"
remediation: \"Remove eval_unsafe\"
prefilters: [eval_unsafe]
query: |
  ((call function: (identifier) @f) (#eq? @f \"eval_unsafe\"))
---
id: ORG-OV-3
languages: [python]
severity: medium
confidence: high
cwe: CWE-327
message: \"Banned md5\"
remediation: \"Use sha256\"
prefilters: [md5]
query: |
  ((call function: (attribute attribute: (identifier) @f)) (#eq? @f \"md5\"))
---
id: ORG-OV-4
languages: [python]
severity: medium
confidence: high
cwe: CWE-327
message: \"Banned hashlib.md5\"
remediation: \"Use sha256\"
prefilters: [hashlib.md5]
query: |
  ((call function: (attribute object: (identifier) @o attribute: (identifier) @f)
    (#eq? @o \"hashlib\") (#eq? @f \"md5\")))
---
id: ORG-UNFILT-5
languages: [python]
severity: low
confidence: low
cwe: CWE-20
message: \"Unfiltered rule\"
remediation: \"Check\"
query: |
  ((call function: (identifier) @f) (#eq? @f \"unfiltered_hit\"))
";
        let compiled = CustomRuleSet::from_yaml_str(yaml, Path::new("overlap.yaml"));
        assert!(compiled.is_ok(), "unexpected error: {compiled:?}");
        let Ok(ruleset) = compiled else {
            return;
        };

        let py_src = "\
import hashlib
eval_unsafe(x)
hashlib.md5(x)
unfiltered_hit()
";
        let findings = crate::scan_file_with_custom(&mem_py("ov.py", py_src), Some(&ruleset));
        let ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(ids.contains(&"ORG-OV-2"), "missing ORG-OV-2 in {ids:?}");
        assert!(ids.contains(&"ORG-OV-3"), "missing ORG-OV-3 in {ids:?}");
        assert!(ids.contains(&"ORG-OV-4"), "missing ORG-OV-4 in {ids:?}");
        assert!(
            ids.contains(&"ORG-UNFILT-5"),
            "missing ORG-UNFILT-5 in {ids:?}"
        );
        assert!(!ids.contains(&"ORG-OV-1"), "unexpected ORG-OV-1 in {ids:?}");
    }

    #[test]
    fn eval_tree_conservatively_activates_filtered_rules_when_prefilter_missing() {
        let filtered_only = "\
id: ORG-FALLBACK-1
languages: [python]
severity: low
confidence: high
cwe: CWE-94
message: \"Fallback check\"
remediation: \"Fix\"
prefilters: [custom_sink]
query: |
  ((call function: (identifier) @f) (#eq? @f \"custom_sink\"))
";
        let Ok(mut fb_set) = CustomRuleSet::from_yaml_str(filtered_only, Path::new("fb.yaml"))
        else {
            return;
        };
        if let Some(inner) = Arc::get_mut(&mut fb_set.inner)
            && let Some(plan) = inner.plans.get_mut(&SastGrammar::Python)
        {
            plan.prefilter = None;
        }
        let fb_file = mem_py("fb.py", "custom_sink(1)\n");
        let fb_findings = crate::scan_file_with_custom(&fb_file, Some(&fb_set));
        assert_eq!(fb_findings.len(), 1);
        assert_eq!(
            fb_findings.first().map(|f| f.rule_id.as_str()),
            Some("ORG-FALLBACK-1")
        );
    }

    #[test]
    fn prefiltered_rule_with_matching_ast_is_skipped_when_needle_absent() {
        // Both filtered-only and mixed (unfiltered + filtered) plans must skip filtered rules
        // whose prefilter needle is absent from source, even when the AST matches the query.
        let filtered_yaml = "\
id: ORG-SKIP-1
languages: [python]
severity: low
confidence: high
cwe: CWE-20
message: \"Skipped by prefilter\"
remediation: \"Fix\"
prefilters: [never_present_needle]
query: |
  (call function: (identifier) @finding)
";
        let compiled_filtered = CustomRuleSet::from_yaml_str(filtered_yaml, Path::new("skip.yaml"));
        assert!(compiled_filtered.is_ok());
        if let Ok(set) = compiled_filtered {
            let src = mem_py("skip.py", "other_call(1)\n");
            assert!(!set.should_parse(SastGrammar::Python, &src.content));
            assert_eq!(crate::scan_file_with_custom(&src, Some(&set)).len(), 0);
        }

        let mixed_yaml = format!(
            "{filtered_yaml}---\n{}",
            rule_yaml(
                "ORG-UNFILT-MIX",
                "((call function: (identifier) @f) (#eq? @f \"hit\"))"
            )
        );
        let compiled_mixed = CustomRuleSet::from_yaml_str(&mixed_yaml, Path::new("mixed.yaml"));
        assert!(compiled_mixed.is_ok());
        if let Ok(set) = compiled_mixed {
            let src = mem_py("mixed.py", "hit(1)\n");
            assert!(set.should_parse(SastGrammar::Python, &src.content));
            let findings = crate::scan_file_with_custom(&src, Some(&set));
            assert_eq!(findings.len(), 1);
            assert_eq!(
                findings.first().map(|f| f.rule_id.as_str()),
                Some("ORG-UNFILT-MIX")
            );
        }
    }

    #[test]
    fn loads_valid_multi_file_directory_and_ignores_non_yaml_files() {
        let Ok(tmp) = TempDirGuard::new("multifile") else {
            return;
        };
        let sub = tmp.path().join("nested");
        assert!(fs::create_dir_all(&sub).is_ok());
        assert!(fs::write(tmp.path().join("README.txt"), "ignored non-yaml").is_ok());
        assert!(
            fs::write(
                tmp.path().join("a.yaml"),
                rule_yaml("ORG-DIR-1", "(call) @finding")
            )
            .is_ok()
        );
        assert!(
            fs::write(
                sub.join("b.yml"),
                rule_yaml("ORG-DIR-2", "(identifier) @finding")
            )
            .is_ok()
        );

        let loaded = CustomRuleSet::load_from_paths(&[tmp.path().to_path_buf()], None);
        assert!(loaded.is_ok(), "unexpected error: {loaded:?}");
        if let Ok(set) = loaded {
            assert_eq!(set.metadata().len(), 2);
        }

        let combined = CustomRuleSet::load_combined(
            Some(tmp.path()),
            &[PathBuf::from("a.yaml")],
            &[sub.join("b.yml")],
        );
        assert!(combined.is_ok(), "unexpected error: {combined:?}");
        if let Ok(set) = combined {
            assert_eq!(set.metadata().len(), 2);
        }
    }

    #[test]
    fn exact_boundary_limits_succeed_at_limit_and_fail_at_limit_plus_one() {
        // 1. MAX_RULE_DIR_DEPTH == 8 succeeds, 9 fails.
        let Ok(depth_tmp) = TempDirGuard::new("depth-exact") else {
            return;
        };
        let mut d8 = depth_tmp.path().to_path_buf();
        for level in 1..=MAX_RULE_DIR_DEPTH {
            d8 = d8.join(format!("d{level}"));
        }
        assert!(fs::create_dir_all(&d8).is_ok());
        assert!(fs::write(d8.join("ok.yaml"), rule_yaml("ORG-D8", "(call) @finding")).is_ok());
        let ok_d8 = CustomRuleSet::load_from_paths(&[depth_tmp.path().to_path_buf()], None);
        assert!(ok_d8.is_ok(), "depth == 8 should pass: {ok_d8:?}");
        let d9 = d8.join("d9");
        assert!(fs::create_dir_all(&d9).is_ok());
        let err_d9 = CustomRuleSet::load_from_paths(&[depth_tmp.path().to_path_buf()], None);
        assert!(err_d9.is_err_and(|e| e.contains("recursion depth")));

        // 2. MAX_RULE_DIR_ENTRIES == 4096 succeeds, 4097 fails.
        let Ok(ent_tmp) = TempDirGuard::new("entries-exact") else {
            return;
        };
        for i in 0..(MAX_RULE_DIR_ENTRIES - 1) {
            if fs::write(ent_tmp.path().join(format!("n-{i}.txt")), b"").is_err() {
                return;
            }
        }
        assert!(
            fs::write(
                ent_tmp.path().join("ok.yaml"),
                rule_yaml("ORG-E4096", "(call) @finding")
            )
            .is_ok()
        );
        let ok_ent = CustomRuleSet::load_from_paths(&[ent_tmp.path().to_path_buf()], None);
        assert!(ok_ent.is_ok(), "entries == 4096 should pass: {ok_ent:?}");
        assert!(fs::write(ent_tmp.path().join("extra.txt"), b"").is_ok());
        let err_ent = CustomRuleSet::load_from_paths(&[ent_tmp.path().to_path_buf()], None);
        assert!(err_ent.is_err_and(|e| e.contains("4096 entries")));

        // 3. MAX_RULE_FILES == 512 succeeds, 513 fails; MAX_CUSTOM_RULES == 512 succeeds, 513 fails.
        let Ok(files_tmp) = TempDirGuard::new("files-exact") else {
            return;
        };
        for i in 0..MAX_RULE_FILES {
            let p = files_tmp.path().join(format!("r-{i:03}.yaml"));
            if fs::write(&p, rule_yaml(&format!("ORG-F-{i:03}"), "(call) @finding")).is_err() {
                return;
            }
        }
        let ok_files = CustomRuleSet::load_from_paths(&[files_tmp.path().to_path_buf()], None);
        assert!(
            ok_files.is_ok(),
            "512 files/rules should pass: {ok_files:?}"
        );
        if let Ok(set) = ok_files {
            assert_eq!(set.metadata().len(), MAX_RULE_FILES);
        }
        assert!(
            fs::write(
                files_tmp.path().join("r-512.yaml"),
                rule_yaml("ORG-F-512", "(call) @finding")
            )
            .is_ok()
        );
        let err_files = CustomRuleSet::load_from_paths(&[files_tmp.path().to_path_buf()], None);
        assert!(err_files.is_err_and(|e| e.contains("maximum 512")));

        // 4. MAX_CUSTOM_RULES == 512 in memory succeeds, 513 fails.
        let mut many_docs = String::new();
        for i in 0..MAX_CUSTOM_RULES {
            if i > 0 {
                many_docs.push_str("---\n");
            }
            many_docs.push_str(&rule_yaml(&format!("ORG-M-{i:03}"), "(call) @finding"));
        }
        let ok_mem = CustomRuleSet::from_yaml_str(&many_docs, Path::new("512.yaml"));
        assert!(
            ok_mem.is_ok(),
            "512 rules in-memory should pass: {ok_mem:?}"
        );
        many_docs.push_str("---\n");
        many_docs.push_str(&rule_yaml("ORG-M-512", "(call) @finding"));
        let err_mem = CustomRuleSet::from_yaml_str(&many_docs, Path::new("513.yaml"));
        assert!(err_mem.is_err_and(|e| e.contains("exceeds maximum 512")));

        // 5. MAX_RULE_FILE_BYTES == 256 KiB succeeds via read_bounded_regular_rule_file, +1 fails.
        let Ok(size_tmp) = TempDirGuard::new("size-exact") else {
            return;
        };
        let mut exact_bytes = rule_yaml("ORG-EXACT-BYTES", "(call) @finding");
        if exact_bytes.len() < MAX_RULE_FILE_BYTES {
            exact_bytes.push_str(&"#".repeat(MAX_RULE_FILE_BYTES - exact_bytes.len()));
        }
        assert_eq!(exact_bytes.len(), MAX_RULE_FILE_BYTES);
        let exact_path = size_tmp.path().join("exact.yaml");
        assert!(fs::write(&exact_path, &exact_bytes).is_ok());
        assert!(read_bounded_regular_rule_file(&exact_path).is_ok());
        exact_bytes.push('#');
        assert!(fs::write(&exact_path, &exact_bytes).is_ok());
        assert!(
            read_bounded_regular_rule_file(&exact_path).is_err_and(|e| e.contains("byte limit"))
        );
    }

    #[test]
    fn validate_rule_id_and_normalize_lexical_path_edge_cases() {
        let orig = Path::new("id.yaml");
        assert!(validate_rule_id("", orig).is_err());
        assert!(validate_rule_id("   ", orig).is_err());
        let len64 = "A".repeat(64);
        assert_eq!(validate_rule_id(&len64, orig), Ok(len64));
        let len65 = "A".repeat(65);
        assert!(validate_rule_id(&len65, orig).is_err());
        assert!(validate_rule_id("-bad", orig).is_err());
        assert!(validate_rule_id("_bad", orig).is_err());
        assert!(validate_rule_id("bad!id", orig).is_err());
        assert!(validate_rule_id("bad id", orig).is_err());
        assert_eq!(
            validate_rule_id("Org_1-ok", orig),
            Ok("Org_1-ok".to_string())
        );

        assert!(normalize_lexical_path(Path::new("..")).is_err());
        assert!(normalize_lexical_path(Path::new("/../etc")).is_err());
        assert_eq!(
            normalize_lexical_path(Path::new("/root/a/./b/../c")),
            Ok(PathBuf::from("/root/a/c"))
        );
    }
}
