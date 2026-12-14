// SPDX-License-Identifier: Apache-2.0

//! Compiled declarative YAML custom `Tree-sitter` `SAST` rule packs (`ADR 0011`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use aho_corasick::AhoCorasick;
use tree_sitter::{Language, Node, Query, QueryCursor, StreamingIterator};
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, RuleMetadata, ScannedFile, Severity,
    compute_fingerprint, sanitize_snippet,
};

use crate::common::{build_prefilter, node_text, prefilter_matches};
use crate::yaml_manifest::{MAX_RULE_FILE_BYTES, RawYamlRule, parse_yaml_rule_manifests};

/// Maximum compiled custom rules allowed per session to bound startup and memory.
pub(crate) const MAX_CUSTOM_RULES: usize = 512;
/// Maximum directory recursion depth when discovering `.yaml` / `.yml` rule files.
pub(crate) const MAX_RULE_DIR_DEPTH: usize = 8;
/// Upper bound on `Tree-sitter` query matches per rule per file against pathological backtracking.
const QUERY_MATCH_LIMIT: u32 = 1024;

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
    prefilters: Vec<String>,
    query: Query,
    anchor_capture_idx: u32,
}

#[derive(Default)]
struct GrammarRulePlan {
    has_unfiltered: bool,
    prefilter: Option<AhoCorasick>,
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
    let mut plan_needles: HashMap<SastGrammar, Vec<String>> = HashMap::new();

    for rule in pending {
        inner.metadata.push((*rule.meta).clone());
        let unfiltered = rule.prefilters.is_empty();
        for (grammar, query, anchor_capture_idx) in rule.compiled {
            let plan = inner.plans.entry(grammar).or_default();
            if unfiltered {
                plan.has_unfiltered = true;
            } else {
                plan_needles
                    .entry(grammar)
                    .or_default()
                    .extend(rule.prefilters.iter().cloned());
            }
            plan.rules.push(CompiledGrammarRule {
                meta: Arc::clone(&rule.meta),
                prefilters: rule.prefilters.clone(),
                query,
                anchor_capture_idx,
            });
        }
    }

    for (grammar, plan) in &mut inner.plans {
        if !plan.has_unfiltered
            && let Some(needles) = plan_needles.get(grammar)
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

fn check_confined_path(path: &Path, root: &Path) -> Result<PathBuf, String> {
    let canonical_root = fs::canonicalize(root)
        .map_err(|err| format!("failed resolving workspace root {}: {err}", root.display()))?;
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        canonical_root.join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err(format!(
                        "custom rules path `{}` traverses outside workspace root",
                        path.display()
                    ));
                }
            }
            Component::CurDir => {}
            other => normalized.push(other),
        }
    }
    let Ok(rel) = normalized.strip_prefix(&canonical_root) else {
        return Err(format!(
            "custom rules path `{}` escapes workspace root `{}`",
            path.display(),
            canonical_root.display()
        ));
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
            collect_yaml_files_recursive(&child, depth + 1, out)?;
        } else if meta.is_file() && is_yaml_rule_file(&child) {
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
            collect_yaml_files_recursive(&target, 0, &mut yaml_files)?;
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
    Ok(yaml_files)
}

impl CustomRuleSet {
    /// Returns `true` when zero custom rules are loaded.
    pub fn is_empty(&self) -> bool {
        self.inner.metadata.is_empty()
    }

    /// Returns metadata descriptors for all loaded custom rules in deterministic order.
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

        let builtin_ids: HashSet<String> = crate::builtin_rules()
            .into_iter()
            .map(|r| r.id.to_ascii_lowercase())
            .collect();
        let mut seen_ids = HashSet::new();
        let mut pending = Vec::new();

        for file_path in yaml_files {
            let meta = fs::symlink_metadata(&file_path).map_err(|err| {
                format!(
                    "failed inspecting rule file `{}`: {err}",
                    file_path.display()
                )
            })?;
            if meta.len() > u64::try_from(MAX_RULE_FILE_BYTES).unwrap_or(u64::MAX) {
                return Err(format!(
                    "{}: rule file exceeds {MAX_RULE_FILE_BYTES} byte limit",
                    file_path.display()
                ));
            }
            let raw = fs::read_to_string(&file_path).map_err(|err| {
                format!("failed reading rule file `{}`: {err}", file_path.display())
            })?;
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
        let src_bytes = file.content.as_bytes();
        let rel_path = file.rel_path_str();

        for rule in &plan.rules {
            if !rule.prefilters.is_empty()
                && !rule
                    .prefilters
                    .iter()
                    .any(|needle| file.content.contains(needle.as_str()))
            {
                continue;
            }
            let mut cursor = QueryCursor::new();
            cursor.set_match_limit(QUERY_MATCH_LIMIT);
            let mut matches = cursor.matches(&rule.query, root, src_bytes);
            while let Some(m) = matches.next() {
                let capture = m
                    .captures()
                    .iter()
                    .find(|cap| cap.index == rule.anchor_capture_idx)
                    .or_else(|| m.captures().first());
                let Some(cap) = capture else {
                    continue;
                };
                findings.push(build_custom_finding(file, &rel_path, &rule.meta, cap.node));
            }
        }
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
    let raw_node = node_text(node, &file.content);
    let structural_token = format!("{}:{raw_node}", start.line.get());
    let fingerprint = compute_fingerprint(&meta.id, rel_path, &structural_token);

    Finding {
        rule_id: meta.id.clone(),
        engine: EngineKind::Sast,
        severity: meta.severity,
        confidence: meta.confidence,
        cwe: meta.cwe,
        owasp: meta.owasp.clone(),
        message: meta.message.clone(),
        remediation: Some(meta.remediation.clone()),
        path: file.rel_path.clone(),
        start,
        end_line,
        snippet,
        fingerprint,
        reachable: Some(true),
        epss: None,
        epss_percentile: None,
        kev: None,
        purl: None,
        vex_status: None,
    }
}
