// SPDX-License-Identifier: Apache-2.0

//! Shared `Tree-sitter` AST helpers, bounded recursion guards, and [`Finding`] constructors.

use std::cell::RefCell;
use std::sync::{Condvar, Mutex};

use aho_corasick::AhoCorasick;
use tree_sitter::{Language, Node, Parser};
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, RuleMetadata, ScannedFile, Severity,
    compute_fingerprint,
};

/// Maximum recursion depth when walking untrusted `Tree-sitter` ASTs to prevent stack exhaustion.
pub(crate) const MAX_AST_DEPTH: usize = 256;

/// Files above this byte size acquire a bounded parse permit and drop their `Parser`/`Tree`
/// immediately so concurrent 32-thread giant C/Go headers cannot spike `glibc` heap RSS.
const LARGE_AST_THRESHOLD_BYTES: usize = 256 * 1024;
const MAX_CONCURRENT_LARGE_ASTS: usize = 8;

struct LargeAstLimiter {
    in_flight: Mutex<usize>,
    available: Condvar,
}

impl LargeAstLimiter {
    const fn new() -> Self {
        Self {
            in_flight: Mutex::new(0),
            available: Condvar::new(),
        }
    }

    fn acquire(&self) -> LargeAstPermit<'_> {
        let mut guard = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *guard >= MAX_CONCURRENT_LARGE_ASTS {
            guard = self
                .available
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *guard += 1;
        LargeAstPermit { limiter: self }
    }
}

struct LargeAstPermit<'a> {
    limiter: &'a LargeAstLimiter,
}

impl Drop for LargeAstPermit<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .limiter
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = guard.saturating_sub(1);
        self.limiter.available.notify_one();
    }
}

static LARGE_AST_LIMITER: LargeAstLimiter = LargeAstLimiter::new();

pub(crate) fn build_prefilter(
    needles: &[&str],
    ascii_case_insensitive: bool,
) -> Option<AhoCorasick> {
    AhoCorasick::builder()
        .ascii_case_insensitive(ascii_case_insensitive)
        .build(needles)
        .ok()
}

pub(crate) fn prefilter_matches(ac: Option<&AhoCorasick>, content: &str) -> bool {
    ac.is_none_or(|matcher| matcher.is_match(content))
}

/// Static specification for a built-in `SAST` rule.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RuleSpec {
    pub(crate) id: &'static str,
    pub(crate) severity: Severity,
    pub(crate) confidence: Confidence,
    pub(crate) cwe: u32,
    pub(crate) owasp: &'static str,
    pub(crate) message: &'static str,
    pub(crate) remediation: &'static str,
}

impl RuleSpec {
    pub(crate) fn to_metadata(self, languages: &[&str], references: &[&str]) -> RuleMetadata {
        RuleMetadata {
            id: self.id.to_string(),
            engine: EngineKind::Sast,
            languages: languages.iter().map(|s| (*s).to_string()).collect(),
            severity: self.severity,
            confidence: self.confidence,
            cwe: CweId::new(self.cwe),
            owasp: Some(self.owasp.to_string()),
            message: self.message.to_string(),
            remediation: self.remediation.to_string(),
            references: references.iter().map(|s| (*s).to_string()).collect(),
        }
    }
}

/// Safely extracts the UTF-8 slice covered by `node` without panicking on boundary mismatches.
pub(crate) fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    src.get(node.start_byte()..node.end_byte()).unwrap_or("")
}

thread_local! {
    static THREAD_PARSER: RefCell<Parser> = RefCell::new(Parser::new());
}

/// Parses `file` once with `language` and invokes `walk` on the root AST node.
/// Giant files (`> 128 KiB`) run under a bounded concurrency gate with an ephemeral `Parser`
/// that is freed along with its `Tree` before releasing the permit.
pub(crate) fn with_parsed_tree<F>(file: &ScannedFile, language: &Language, walk: F) -> Vec<Finding>
where
    F: FnOnce(Node<'_>) -> Vec<Finding>,
{
    if file.content.is_empty() {
        return Vec::new();
    }
    let src = file.content.as_bytes();
    if src.len() > LARGE_AST_THRESHOLD_BYTES {
        let permit = LARGE_AST_LIMITER.acquire();
        let findings = {
            let mut parser = Parser::new();
            if parser.set_language(language).is_err() {
                Vec::new()
            } else if let Some(tree) = parser.parse(src, None) {
                walk(tree.root_node())
            } else {
                Vec::new()
            }
        };
        drop(permit);
        return findings;
    }

    THREAD_PARSER.with(|cell| {
        let tree = if let Ok(mut parser) = cell.try_borrow_mut() {
            parser.reset();
            if parser.set_language(language).is_err() {
                return Vec::new();
            }
            parser.parse(src, None)
        } else {
            let mut parser = Parser::new();
            if parser.set_language(language).is_err() {
                return Vec::new();
            }
            parser.parse(src, None)
        };
        tree.map_or_else(Vec::new, |t| walk(t.root_node()))
    })
}

/// Scans `file` in a single `Tree-sitter` parse when either the built-in prefilter or any custom
/// YAML rule for `grammar` matches.
pub(crate) fn scan_with_optional_custom<F>(
    file: &ScannedFile,
    language: &Language,
    grammar: crate::custom_rules::SastGrammar,
    run_builtin: bool,
    custom: Option<&crate::custom_rules::CustomRuleSet>,
    walk_builtin: F,
) -> Vec<Finding>
where
    F: FnOnce(Node<'_>, &mut Vec<Finding>),
{
    let run_custom = custom.is_some_and(|set| set.should_parse(grammar, &file.content));
    if !run_builtin && !run_custom {
        return Vec::new();
    }
    with_parsed_tree(file, language, |root| {
        let mut findings = Vec::new();
        if run_builtin {
            walk_builtin(root, &mut findings);
        }
        if run_custom && let Some(set) = custom {
            set.eval_tree(grammar, root, file, &mut findings);
        }
        findings
    })
}

/// Constructs a canonical [`Finding`] anchored at `node` with a sanitized preview and `SHA-256` fingerprint.
pub(crate) fn make_finding(
    file: &ScannedFile,
    spec: &RuleSpec,
    node: Node<'_>,
    severity_override: Option<Severity>,
    cwe_override: Option<u32>,
    custom_message: Option<&str>,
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
    let rel_path = file.rel_path_str();
    let raw_node = node_text(node, &file.content);
    let structural_token = format!("{}:{raw_node}", start.line.get());
    let fingerprint = compute_fingerprint(spec.id, &rel_path, &structural_token);

    Finding {
        rule_id: spec.id.to_string(),
        engine: EngineKind::Sast,
        severity: severity_override.unwrap_or(spec.severity),
        confidence: spec.confidence,
        cwe: CweId::new(cwe_override.unwrap_or(spec.cwe)),
        owasp: Some(spec.owasp.to_string()),
        message: custom_message.unwrap_or(spec.message).to_string(),
        remediation: Some(spec.remediation.to_string()),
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

/// Checks whether `node` or any descendant within `MAX_AST_DEPTH` has `kind() == target_kind`.
pub(crate) fn contains_kind(node: Node<'_>, target_kind: &str, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    if node.kind() == target_kind {
        return true;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if contains_kind(child, target_kind, depth + 1) {
            return true;
        }
    }
    false
}
