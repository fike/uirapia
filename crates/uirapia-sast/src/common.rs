// SPDX-License-Identifier: Apache-2.0

//! Shared `Tree-sitter` AST helpers, bounded recursion guards, and [`Finding`] constructors.

use std::cell::RefCell;
use std::sync::{Condvar, Mutex};

use aho_corasick::AhoCorasick;
use tree_sitter::{Language, Node, Parser};
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, RuleMetadata, ScannedFile, Severity,
    compute_fingerprint, compute_fingerprint_v2, normalize_structural_token,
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
        drop(guard);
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
        drop(guard);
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

fn extract_c_declarator_name<'a>(mut decl: Node<'a>, src: &'a str) -> &'a str {
    for _ in 0..16 {
        if let Some(inner) = decl.child_by_field_name("declarator") {
            decl = inner;
        } else {
            break;
        }
    }
    node_text(decl, src)
}

fn scope_segment(cur: Node<'_>, anchor: Node<'_>, src: &str) -> Option<String> {
    let raw = match cur.kind() {
        "function_definition" => cur
            .child_by_field_name("name")
            .map(|n| node_text(n, src))
            .or_else(|| {
                cur.child_by_field_name("declarator")
                    .map(|d| extract_c_declarator_name(d, src))
            })?,
        "class_definition"
        | "function_declaration"
        | "function_expression"
        | "generator_function_declaration"
        | "generator_function"
        | "method_definition"
        | "class_declaration"
        | "class"
        | "method_declaration"
        | "type_spec"
        | "function_item"
        | "struct_item"
        | "enum_item"
        | "trait_item"
        | "mod_item"
        | "constructor_declaration"
        | "interface_declaration"
        | "enum_declaration"
        | "record_declaration"
        | "trait_declaration"
        | "namespace_definition"
        | "class_specifier"
        | "struct_specifier"
        | "method"
        | "singleton_method"
        | "module" => cur.child_by_field_name("name").map(|n| node_text(n, src))?,
        "impl_item" => cur.child_by_field_name("type").map(|n| node_text(n, src))?,
        "variable_declarator" | "pair" => {
            let val = cur.child_by_field_name("value")?;
            let in_fn_val = matches!(
                val.kind(),
                "arrow_function" | "function_expression" | "function" | "generator_function"
            ) && val.start_byte() <= anchor.start_byte()
                && anchor.end_byte() <= val.end_byte();
            if !in_fn_val {
                return None;
            }
            let key_field = if cur.kind() == "pair" { "key" } else { "name" };
            cur.child_by_field_name(key_field)
                .map(|n| node_text(n, src))?
        }
        _ => return None,
    };
    let clean = normalize_structural_token(raw);
    (!clean.is_empty()).then_some(clean)
}

/// Extracts a bounded enclosing scope path (e.g., `ClassName::method_name`) by walking
/// ancestor CST nodes without referencing line numbers.
pub(crate) fn enclosing_scope(node: Node<'_>, src: &str) -> String {
    let mut parts = Vec::new();
    let mut cur = node.parent();
    for _ in 0..MAX_AST_DEPTH {
        let Some(anc) = cur else {
            break;
        };
        if let Some(seg) = scope_segment(anc, node, src) {
            parts.push(seg);
            if parts.len() >= 8 {
                break;
            }
        }
        cur = anc.parent();
    }
    if parts.is_empty() {
        return "<module>".to_string();
    }
    parts.reverse();
    parts.join("::")
}

/// Computes `(uirapia_v2, legacy_v1, scope)` fingerprints for an anchored `Tree-sitter` AST node.
pub(crate) fn compute_node_fingerprints(
    file: &ScannedFile,
    rule_id: &str,
    rel_path: &str,
    node: Node<'_>,
    line_num: usize,
) -> (String, String, String) {
    let raw_node = node_text(node, &file.content);
    let legacy_token = format!("{line_num}:{raw_node}");
    let legacy_v1 = compute_fingerprint(rule_id, rel_path, &legacy_token);
    let scope = enclosing_scope(node, &file.content);
    let fp_v2 = compute_fingerprint_v2(rule_id, rel_path, &scope, raw_node, 0);
    (fp_v2, legacy_v1, scope)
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
    let (fingerprint, legacy_v1, scope) =
        compute_node_fingerprints(file, spec.id, &rel_path, node, start.line.get());

    let mut finding = Finding::new(
        spec.id.to_string(),
        EngineKind::Sast,
        severity_override.unwrap_or(spec.severity),
        spec.confidence,
        custom_message.unwrap_or(spec.message).to_string(),
        file.rel_path.clone(),
        start,
        fingerprint,
    );
    finding.cwe = CweId::new(cwe_override.unwrap_or(spec.cwe));
    finding.owasp = Some(spec.owasp.to_string());
    finding.remediation = Some(spec.remediation.to_string());
    finding.end_line = end_line;
    finding.snippet = snippet;
    finding.legacy_fingerprint = Some(legacy_v1);
    finding.reachable = Some(true);
    let clean_scope = uirapia_core::sanitize_snippet(&scope);
    finding.scope = (!clean_scope.is_empty()).then_some(clean_scope);
    finding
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{LargeAstLimiter, MAX_CONCURRENT_LARGE_ASTS};

    #[test]
    fn large_ast_limiter_bounds_concurrency_and_wakes_waiters_cleanly() {
        let limiter = LargeAstLimiter::new();
        {
            let _permit = limiter.acquire();
            let current = *limiter
                .in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(current, 1);
        }
        let after_single = *limiter
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(after_single, 0);

        let workers = MAX_CONCURRENT_LARGE_ASTS * 2;
        let active = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let completed = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    let permit = limiter.acquire();
                    let now_active = active.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now_active, Ordering::SeqCst);
                    std::thread::yield_now();
                    active.fetch_sub(1, Ordering::SeqCst);
                    drop(permit);
                    completed.fetch_add(1, Ordering::SeqCst);
                });
            }
        });

        let final_in_flight = *limiter
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(completed.load(Ordering::SeqCst), workers);
        assert!(peak.load(Ordering::SeqCst) <= MAX_CONCURRENT_LARGE_ASTS);
        assert_eq!(final_in_flight, 0);
    }
}
