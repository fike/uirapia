// SPDX-License-Identifier: Apache-2.0

//! Shared `Tree-sitter` AST helpers, bounded recursion guards, and [`Finding`] constructors.

use std::cell::RefCell;

use tree_sitter::{Language, Node, Parser, Tree};
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, RuleMetadata, ScannedFile, Severity,
    compute_fingerprint,
};

/// Maximum recursion depth when walking untrusted `Tree-sitter` ASTs to prevent stack exhaustion.
pub(crate) const MAX_AST_DEPTH: usize = 256;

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

/// Parses `file` once with the provided `Tree-sitter` `language`, reusing the thread-local parser.
pub(crate) fn parse_once(file: &ScannedFile, language: &Language) -> Option<Tree> {
    if file.content.is_empty() {
        return None;
    }
    let src = file.content.as_bytes();
    THREAD_PARSER.with(|cell| {
        if let Ok(mut parser) = cell.try_borrow_mut() {
            parser.reset();
            parser.set_language(language).ok()?;
            parser.parse(src, None)
        } else {
            let mut parser = Parser::new();
            parser.set_language(language).ok()?;
            parser.parse(src, None)
        }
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
        kev: None,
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
