// SPDX-License-Identifier: Apache-2.0

//! Audited inline suppression directive parser and matcher
//! (`uirapia:ignore <RULE_ID>[,<RULE_ID>...] -- <reason>`).
//!
//! Directives fail safe: blanket ignores, wildcards, invalid rule IDs, string literals,
//! missing `--` separators, and reasons shorter than [`MIN_INLINE_REASON_CHARS`] are rejected.

use crate::model::Finding;
use crate::sanitize::sanitize_terminal_text;
use crate::vex::{SuppressedFinding, VexAuthority, VexDecision, VexJustification, VexStatus};

/// Maximum number of comma-separated rule IDs accepted in a single inline comment.
pub const MAX_INLINE_RULE_IDS_PER_COMMENT: usize = 16;

/// Maximum sanitized character length preserved for an inline suppression justification.
pub const MAX_INLINE_REASON_CHARS: usize = 256;

/// Minimum sanitized character length required for an inline suppression justification.
pub const MIN_INLINE_REASON_CHARS: usize = 3;

const MAX_RULE_ID_BYTES: usize = 64;
const DIRECTIVE_MARKER: &[u8] = b"uirapia:ignore";

/// Parsed inline suppression directive anchored to a single source line.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InlineSuppression {
    pub rule_ids: Vec<String>,
    pub reason: String,
    pub comment_line: usize,
    pub target_line: usize,
}

impl InlineSuppression {
    /// Constructs a validated [`InlineSuppression`] record.
    #[must_use]
    pub fn new(
        rule_ids: Vec<String>,
        reason: String,
        comment_line: usize,
        target_line: usize,
    ) -> Self {
        Self {
            rule_ids,
            reason,
            comment_line,
            target_line,
        }
    }
}

/// Fast ASCII case-insensitive substring check for `"uirapia:ignore"`.
fn has_inline_ignore_marker(content: &str) -> bool {
    find_ascii_ci(content.as_bytes(), DIRECTIVE_MARKER).is_some()
}

fn find_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return None;
    }
    haystack
        .windows(needle_lower.len())
        .position(|w| w.eq_ignore_ascii_case(needle_lower))
}

/// Extracts `(comment_body, is_standalone)` from `line`, ignoring comment-like tokens inside quotes.
fn extract_line_comment(line: &str) -> Option<(&str, bool)> {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for (idx, b) in bytes.iter().copied().enumerate() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' && q != b'`' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => quote = Some(b),
            b'/' if bytes.get(idx + 1) == Some(&b'/') => {
                let prefix = line.get(..idx).unwrap_or("");
                let body = line.get(idx + 2..).unwrap_or("");
                return Some((body, prefix.bytes().all(|c| c.is_ascii_whitespace())));
            }
            b'/' if bytes.get(idx + 1) == Some(&b'*') => {
                let prefix = line.get(..idx).unwrap_or("");
                let rest = line.get(idx + 2..).unwrap_or("");
                let body = rest.split_once("*/").map_or(rest, |(inner, _)| inner);
                return Some((body, prefix.bytes().all(|c| c.is_ascii_whitespace())));
            }
            b'#' => {
                let prefix = line.get(..idx).unwrap_or("");
                let body = line.get(idx + 1..).unwrap_or("");
                return Some((body, prefix.bytes().all(|c| c.is_ascii_whitespace())));
            }
            b'-' if bytes.get(idx + 1) == Some(&b'-')
                && bytes.get(idx + 2).is_some_and(u8::is_ascii_whitespace)
                && (idx == 0 || bytes.get(idx - 1).is_some_and(u8::is_ascii_whitespace)) =>
            {
                let prefix = line.get(..idx).unwrap_or("");
                let body = line.get(idx + 2..).unwrap_or("");
                return Some((body, prefix.bytes().all(|c| c.is_ascii_whitespace())));
            }
            b'<' if bytes.get(idx..idx + 4) == Some(b"<!--") => {
                let prefix = line.get(..idx).unwrap_or("");
                let rest = line.get(idx + 4..).unwrap_or("");
                let body = rest.split_once("-->").map_or(rest, |(inner, _)| inner);
                return Some((body, prefix.bytes().all(|c| c.is_ascii_whitespace())));
            }
            _ => {}
        }
    }
    None
}

fn find_reason_separator(rest: &str) -> Option<(&str, &str)> {
    let bytes = rest.as_bytes();
    for i in 1..bytes.len().saturating_sub(2) {
        if bytes.get(i..i + 2) == Some(b"--")
            && bytes.get(i - 1).is_some_and(u8::is_ascii_whitespace)
            && bytes.get(i + 2).is_some_and(u8::is_ascii_whitespace)
        {
            return Some((rest.get(..i)?, rest.get(i + 2..)?));
        }
    }
    None
}

fn is_valid_inline_rule_id(tok: &str) -> bool {
    !tok.is_empty()
        && tok.len() <= MAX_RULE_ID_BYTES
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && tok.contains('-')
        && tok.bytes().any(|b| b.is_ascii_alphanumeric())
}

fn parse_directive_body(
    body: &str,
    comment_line: usize,
    is_standalone: bool,
) -> Option<InlineSuppression> {
    let body_bytes = body.as_bytes();
    let marker_pos = find_ascii_ci(body_bytes, DIRECTIVE_MARKER)?;
    let preceded_ok = marker_pos == 0
        || body_bytes
            .get(marker_pos - 1)
            .is_some_and(u8::is_ascii_whitespace);
    let after_marker = marker_pos + DIRECTIVE_MARKER.len();
    let followed_ok = body_bytes
        .get(after_marker)
        .is_some_and(u8::is_ascii_whitespace);
    if !preceded_ok || !followed_ok {
        return None;
    }

    let rest = body.get(after_marker..)?;
    let (raw_ids, raw_reason) = find_reason_separator(rest)?;
    let mut rule_ids = Vec::new();
    for part in raw_ids.split(',') {
        let tok = part.trim();
        if !is_valid_inline_rule_id(tok) {
            return None;
        }
        rule_ids.push(tok.to_string());
        if rule_ids.len() > MAX_INLINE_RULE_IDS_PER_COMMENT {
            return None;
        }
    }
    if rule_ids.is_empty() {
        return None;
    }

    let clean_reason = sanitize_terminal_text(raw_reason.trim());
    let reason: String = clean_reason
        .trim()
        .chars()
        .take(MAX_INLINE_REASON_CHARS)
        .collect();
    if reason.chars().count() < MIN_INLINE_REASON_CHARS {
        return None;
    }

    let target_line = if is_standalone {
        comment_line.saturating_add(1)
    } else {
        comment_line
    };
    Some(InlineSuppression {
        rule_ids,
        reason,
        comment_line,
        target_line,
    })
}

/// Parses audited `uirapia:ignore <RULE_ID> -- <reason>` comments from source text.
///
/// Standalone comments target the following line (`comment_line + 1`); trailing comments target
/// the same line (`comment_line`). Blanket ignores, wildcards, string literals, and missing or
/// overly short reasons are ignored (fail-safe).
///
/// # Examples
///
/// ```
/// use uirapia_core::parse_inline_suppressions;
///
/// let src = "// uirapia:ignore UIRAPIA-JS-001 -- constant expression\neval('1');\n";
/// let directives = parse_inline_suppressions(src);
/// assert_eq!(directives.len(), 1);
/// assert_eq!(directives[0].target_line, 2);
/// assert_eq!(directives[0].rule_ids, vec!["UIRAPIA-JS-001"]);
/// ```
#[must_use]
pub fn parse_inline_suppressions(content: &str) -> Vec<InlineSuppression> {
    if !has_inline_ignore_marker(content) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        if !has_inline_ignore_marker(line) {
            continue;
        }
        if let Some((body, is_standalone)) = extract_line_comment(line)
            && let Some(dir) = parse_directive_body(body, idx + 1, is_standalone)
        {
            out.push(dir);
        }
    }
    out
}

/// Splits `findings` into `(active, inline_suppressed)` according to parsed `directives`.
///
/// Each suppressed finding receives [`VexAuthority::InlineSource`] provenance,
/// [`VexStatus::NotAffected`], and the directive's sanitized justification.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{
///     Confidence, EngineKind, Finding, Severity, SourcePosition, VexAuthority,
///     apply_inline_suppressions, parse_inline_suppressions,
/// };
///
/// let src = "eval(x) // uirapia:ignore UIRAPIA-JS-001 -- audited sandbox\n";
/// let directives = parse_inline_suppressions(src);
/// let f = Finding::new(
///     "UIRAPIA-JS-001".to_string(),
///     EngineKind::Sast,
///     Severity::High,
///     Confidence::High,
///     "Dynamic eval".to_string(),
///     PathBuf::from("app.js"),
///     SourcePosition::one(),
///     "0".repeat(64),
/// );
/// let (active, suppressed) = apply_inline_suppressions(vec![f], &directives);
/// assert!(active.is_empty());
/// assert_eq!(suppressed.len(), 1);
/// assert_eq!(suppressed[0].decision.authority, VexAuthority::InlineSource);
/// ```
#[must_use]
pub fn apply_inline_suppressions(
    findings: Vec<Finding>,
    directives: &[InlineSuppression],
) -> (Vec<Finding>, Vec<SuppressedFinding>) {
    if directives.is_empty() {
        return (findings, Vec::new());
    }
    let mut active = Vec::with_capacity(findings.len());
    let mut suppressed = Vec::new();
    for finding in findings {
        let line = finding.start.line.get();
        if let Some(dir) = directives.iter().find(|d| {
            d.target_line == line
                && d.rule_ids
                    .iter()
                    .any(|id| id.eq_ignore_ascii_case(&finding.rule_id))
        }) {
            suppressed.push(SuppressedFinding {
                finding,
                decision: VexDecision {
                    status: VexStatus::NotAffected,
                    raw_status: "in_source".to_string(),
                    justification: Some(VexJustification::InlineMitigationsAlreadyExist),
                    note: dir.reason.clone(),
                    authority: VexAuthority::InlineSource,
                    statement_ordinal: Some(dir.comment_line),
                },
            });
        } else {
            active.push(finding);
        }
    }
    (active, suppressed)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::model::{Confidence, EngineKind, Severity, SourcePosition};

    fn sample_finding(rule_id: &str, line: usize) -> Finding {
        Finding::new(
            rule_id.to_string(),
            EngineKind::Sast,
            Severity::High,
            Confidence::High,
            "Sample finding".to_string(),
            PathBuf::from("app.rs"),
            SourcePosition::from_1_based(line, 1),
            "1".repeat(64),
        )
    }

    #[test]
    fn parses_all_comment_styles_and_standalone_vs_inline_targets() {
        let src = "\
// uirapia:ignore UIRAPIA-JS-001 -- next line slash
code1();
code2(); // uirapia:ignore UIRAPIA-JS-002, ORG-JS-009 -- same line multi
# uirapia:ignore UIRAPIA-PY-001 -- python hash
run()
-- uirapia:ignore UIRAPIA-SQL-001 -- sql dash
SELECT 1
/* uirapia:ignore UIRAPIA-CPP-001 -- block comment */
gets(buf);
<!-- uirapia:ignore UIRAPIA-K8S-001 -- html comment -->
privileged: true
";
        let dirs = parse_inline_suppressions(src);
        assert_eq!(dirs.len(), 6, "got: {dirs:?}");
        assert_eq!(
            dirs.first().map(|d| (d.comment_line, d.target_line)),
            Some((1, 2))
        );
        assert_eq!(
            dirs.get(1)
                .map(|d| (d.comment_line, d.target_line, d.rule_ids.as_slice())),
            Some((
                3,
                3,
                ["UIRAPIA-JS-002".to_string(), "ORG-JS-009".to_string()].as_slice()
            ))
        );
        assert_eq!(dirs.get(2).map(|d| d.target_line), Some(5));
        assert_eq!(dirs.get(3).map(|d| d.target_line), Some(7));
        assert_eq!(dirs.get(4).map(|d| d.target_line), Some(9));
        assert_eq!(dirs.get(5).map(|d| d.target_line), Some(11));
    }

    #[test]
    fn rejects_strings_blankets_wildcards_invalid_ids_and_short_reasons() {
        let src = "\
const s = \"// uirapia:ignore UIRAPIA-JS-001 -- inside double quotes\";
const s2 = 'it\\'s # uirapia:ignore UIRAPIA-PY-001 -- inside single quotes';
const s3 = `# uirapia:ignore UIRAPIA-PY-001 -- inside backticks`;
let x = i-- uirapia:ignore UIRAPIA-JS-001 -- decrement not comment;
// uirapia:ignore
// uirapia:ignore * -- wildcard rejected
// uirapia:ignore UIRAPIA-JS-001
// uirapia:ignore UIRAPIA-JS-001 -- ok
// uirapia:ignore all -- missing dash
// uirapia:ignore UIRAPIA-JS-001 --   
// uirapia:ignorex UIRAPIA-JS-001 -- malformed marker
// prefixuirapia:ignore UIRAPIA-JS-001 -- malformed prefix
// uirapia:ignore UIRAPIA-JS-001--nospace
";
        assert_eq!(parse_inline_suppressions(src).len(), 0);
    }

    #[test]
    fn enforces_max_rule_ids_sanitizes_reason_and_matches_case_insensitively() {
        let exact_ids: Vec<String> = (1..=MAX_INLINE_RULE_IDS_PER_COMMENT)
            .map(|i| format!("ORG-R-{i:02}"))
            .collect();
        let over_ids: Vec<String> = (1..=MAX_INLINE_RULE_IDS_PER_COMMENT + 1)
            .map(|i| format!("ORG-R-{i:02}"))
            .collect();
        assert_eq!(
            parse_inline_suppressions(&format!(
                "// uirapia:ignore {} -- valid reason",
                exact_ids.join(",")
            ))
            .len(),
            1
        );
        assert_eq!(
            parse_inline_suppressions(&format!(
                "// uirapia:ignore {} -- too many ids",
                over_ids.join(",")
            ))
            .len(),
            0
        );

        let ansi = format!(
            "// uirapia:ignore uirapia-py-001 -- \x1b[31m\u{202e}safe\x1b[0m {}\n",
            "x".repeat(300)
        );
        let dirs = parse_inline_suppressions(&ansi);
        assert_eq!(dirs.len(), 1);
        let first_reason = dirs.first().map_or("", |d| d.reason.as_str());
        assert!(!first_reason.contains('\x1b'));
        assert!(!first_reason.contains('\u{202e}'));
        assert!(first_reason.chars().count() <= MAX_INLINE_REASON_CHARS);

        let (active, supp) = apply_inline_suppressions(
            vec![
                sample_finding("UIRAPIA-PY-001", 2),
                sample_finding("UIRAPIA-PY-002", 2),
                sample_finding("UIRAPIA-PY-001", 3),
            ],
            &dirs,
        );
        assert_eq!(active.len(), 2);
        assert_eq!(supp.len(), 1);
        assert_eq!(
            supp.first().map(|s| s.decision.authority),
            Some(VexAuthority::InlineSource)
        );
        assert_eq!(
            supp.first().and_then(|s| s.decision.statement_ordinal),
            Some(1)
        );
        assert_eq!(
            supp.first().map(|s| s.decision.raw_status.as_str()),
            Some("in_source")
        );

        // Exactly 3-char reason succeeds; 2-char fails.
        assert_eq!(
            parse_inline_suppressions("// uirapia:ignore ORG-A-1 -- yes").len(),
            1
        );
        assert_eq!(
            parse_inline_suppressions("// uirapia:ignore ORG-A-1 -- no").len(),
            0
        );
        // Empty input and marker-less input return empty.
        assert_eq!(parse_inline_suppressions("").len(), 0);
        assert_eq!(parse_inline_suppressions("fn main() {}\n").len(), 0);
        // apply_inline_suppressions with no directives keeps findings untouched.
        let (kept, none) =
            apply_inline_suppressions(vec![sample_finding("UIRAPIA-PY-001", 1)], &[]);
        assert_eq!(kept.len(), 1);
        assert_eq!(none.len(), 0);
    }

    #[test]
    fn kills_marker_comment_offset_backtick_and_underscore_mutants() {
        assert!(!has_inline_ignore_marker("abc"));
        assert!(has_inline_ignore_marker("uirapia:ignore"));
        assert_eq!(find_ascii_ci(b"abc", b""), None);
        assert_eq!(find_ascii_ci(b"ab", b"abc"), None);
        assert_eq!(find_ascii_ci(b"abc", b"abc"), Some(0));
        assert_eq!(find_ascii_ci(b"xAbC", b"abc"), Some(1));
        assert_eq!(find_reason_separator(" ORG-A-1 --"), None);
        assert!(extract_line_comment("a / b").is_none());
        assert!(extract_line_comment("a < b").is_none());
        assert!(extract_line_comment("a -  b").is_none());
        assert_eq!(extract_line_comment("a #body"), Some(("body", false)));
        assert_eq!(
            parse_inline_suppressions(
                "const s = 'x'; // uirapia:ignore ORG-Q-1 -- after single quote"
            )
            .len(),
            1
        );

        let lines = "\
const s = `\\`; // uirapia:ignore ORG_TEAM-001 -- backslash ends backtick
const d = a / b; // uirapia:ignore ORG-JS-002 -- division before slash
const e = a / b; /* uirapia:ignore ORG-JS-003 -- division before block */
const h = 1; # uirapia:ignore ORG-PY-004 -- trailing hash after code
const q = 1; -- uirapia:ignore ORG-SQL-005 -- trailing sql after code
const m = 1 < 2; <!-- uirapia:ignore ORG-HTML-006 -- lt before html -->
";
        let dirs = parse_inline_suppressions(lines);
        assert_eq!(dirs.len(), 6, "got: {dirs:?}");
        assert_eq!(
            dirs.first().map(|d| d.rule_ids.as_slice()),
            Some(["ORG_TEAM-001".to_string()].as_slice())
        );
        assert_eq!(
            dirs.get(1).map(|d| d.reason.as_str()),
            Some("division before slash")
        );
        assert_eq!(
            dirs.get(2).map(|d| d.reason.as_str()),
            Some("division before block")
        );
        assert_eq!(
            dirs.get(3).map(|d| d.reason.as_str()),
            Some("trailing hash after code")
        );
        assert_eq!(
            dirs.get(4).map(|d| d.reason.as_str()),
            Some("trailing sql after code")
        );
        assert_eq!(
            dirs.get(5).map(|d| d.reason.as_str()),
            Some("lt before html")
        );
        assert_eq!(
            parse_inline_suppressions("a -- uirapia:ignore ORG-X-1 -- exact idx two")
                .first()
                .map(|d| d.reason.as_str()),
            Some("exact idx two")
        );
    }
}
