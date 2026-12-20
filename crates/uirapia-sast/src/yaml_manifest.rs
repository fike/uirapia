// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency, bounded declarative YAML rule manifest parser.
//!
//! Supports single- and multi-document (`---`) YAML rule files covering scalar fields,
//! single/double-quoted strings, block scalars (`|`, `|-`, `|+`, `>`, `>-`, `>+`),
//! block sequence lists (`- item`), and inline flow lists (`[a, b]`), while rejecting
//! unknown keys, YAML anchors/aliases, and oversized inputs.

use std::collections::HashSet;
use std::path::Path;

/// Maximum accepted YAML rule manifest file size (`256 KiB`).
pub(crate) const MAX_RULE_FILE_BYTES: usize = 256 * 1024;
/// Maximum accepted `Tree-sitter` S-expression query size per rule (`32 KiB`).
pub(crate) const MAX_QUERY_BYTES: usize = 32 * 1024;
/// Maximum accepted YAML block scalar size (`64 KiB`).
const MAX_BLOCK_SCALAR_BYTES: usize = MAX_QUERY_BYTES * 2;

#[derive(Debug, Clone, Default)]
pub(crate) struct RawYamlRule {
    pub(crate) id: Option<String>,
    pub(crate) license: Option<String>,
    pub(crate) engine: Option<String>,
    pub(crate) languages: Vec<String>,
    pub(crate) severity: Option<String>,
    pub(crate) confidence: Option<String>,
    pub(crate) cwe: Option<String>,
    pub(crate) owasp: Option<String>,
    pub(crate) message: Option<String>,
    pub(crate) remediation: Option<String>,
    pub(crate) prefilters: Vec<String>,
    pub(crate) references: Vec<String>,
    pub(crate) query: Option<String>,
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn is_comment_or_empty(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.is_empty() || trimmed.starts_with('#')
}

fn strip_inline_comment_quote_aware(raw: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut iter = raw.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        match quote {
            Some('"') => {
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == '\\' {
                    escaped = true;
                    continue;
                }
                if ch == '"' {
                    quote = None;
                }
            }
            Some('\'') => {
                if ch == '\'' {
                    if iter.peek().is_some_and(|(_, next_ch)| *next_ch == '\'') {
                        let _ = iter.next();
                    } else {
                        quote = None;
                    }
                }
            }
            _ => match ch {
                '"' | '\''
                    if idx == 0
                        || matches!(
                            raw.as_bytes().get(idx - 1),
                            Some(b' ' | b'\t' | b'[' | b',')
                        ) =>
                {
                    quote = Some(ch);
                }
                '#' if idx > 0 && matches!(raw.as_bytes().get(idx - 1), Some(b' ' | b'\t')) => {
                    return raw.get(..idx).unwrap_or(raw).trim_end();
                }
                _ => {}
            },
        }
    }
    raw.trim()
}

fn validate_quoted_tail(
    tail: &str,
    quote: char,
    origin: &Path,
    line_no: usize,
) -> Result<(), String> {
    let valid = tail.is_empty()
        || (tail.starts_with([' ', '\t']) && {
            let rest = tail.trim_start();
            rest.is_empty() || rest.starts_with('#')
        });
    if !valid {
        return Err(format!(
            "{}:{line_no}: unexpected trailing content after closing `{quote}` in YAML string",
            origin.display()
        ));
    }
    Ok(())
}

fn reject_anchor_or_alias(val: &str, origin: &Path, line_no: usize) -> Result<(), String> {
    if val.starts_with('&') || val.starts_with('*') {
        return Err(format!(
            "{}:{line_no}: YAML anchors and aliases (`&`/`*`) are not supported in rule files",
            origin.display()
        ));
    }
    Ok(())
}

fn unescape_double_quoted(inner: &str, origin: &Path, line_no: usize) -> Result<String, String> {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(esc) = chars.next() else {
            return Err(format!(
                "{}:{line_no}: trailing backslash inside double-quoted YAML string",
                origin.display()
            ));
        };
        match esc {
            '\\' => out.push('\\'),
            '"' => out.push('"'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '0' => out.push('\0'),
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    Ok(out)
}

fn parse_scalar_value(raw: &str, origin: &Path, line_no: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end_quote = find_closing_double_quote(rest).ok_or_else(|| {
            format!(
                "{}:{line_no}: unterminated double-quoted YAML string",
                origin.display()
            )
        })?;
        let after_quote = rest.get(end_quote + 1..).unwrap_or("");
        validate_quoted_tail(after_quote, '"', origin, line_no)?;
        let inner = rest.get(..end_quote).unwrap_or("");
        return unescape_double_quoted(inner, origin, line_no);
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let (inner, tail) = parse_single_quoted_inner(rest, origin, line_no)?;
        let after_quote = rest.get(tail..).unwrap_or("");
        validate_quoted_tail(after_quote, '\'', origin, line_no)?;
        return Ok(inner);
    }
    let clean = strip_inline_comment_quote_aware(trimmed);
    reject_anchor_or_alias(clean, origin, line_no)?;
    Ok(clean.to_string())
}

fn find_closing_double_quote(rest: &str) -> Option<usize> {
    let mut escaped = false;
    for (idx, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            return Some(idx);
        }
    }
    None
}

fn parse_single_quoted_inner(
    rest: &str,
    origin: &Path,
    line_no: usize,
) -> Result<(String, usize), String> {
    let mut out = String::with_capacity(rest.len());
    let mut iter = rest.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        if ch != '\'' {
            out.push(ch);
            continue;
        }
        if iter.peek().is_some_and(|(_, next_ch)| *next_ch == '\'') {
            let _ = iter.next();
            out.push('\'');
            continue;
        }
        return Ok((out, idx + 1));
    }
    Err(format!(
        "{}:{line_no}: unterminated single-quoted YAML string",
        origin.display()
    ))
}

#[derive(Clone, Copy)]
enum BlockStyle {
    Literal,
    Folded,
}

#[derive(Clone, Copy)]
enum BlockChomp {
    Clip,
    Strip,
    Keep,
}

fn parse_block_header(spec: &str) -> Option<(BlockStyle, BlockChomp)> {
    let cleaned = strip_inline_comment_quote_aware(spec.trim());
    let mut chars = cleaned.chars();
    let style = match chars.next()? {
        '|' => BlockStyle::Literal,
        '>' => BlockStyle::Folded,
        _ => return None,
    };
    let mut chomp = BlockChomp::Clip;
    for ch in chars {
        match ch {
            '-' => chomp = BlockChomp::Strip,
            '+' => chomp = BlockChomp::Keep,
            '1'..='9' => {}
            _ => return None,
        }
    }
    Some((style, chomp))
}

fn consume_block_scalar(
    lines: &[&str],
    idx: &mut usize,
    base_line: usize,
    style: BlockStyle,
    chomp: BlockChomp,
    key_indent: usize,
    origin: &Path,
) -> Result<String, String> {
    let mut block_indent: Option<usize> = None;
    let mut collected: Vec<String> = Vec::new();
    let mut total_bytes: usize = 0;

    while let Some(&raw_line) = lines.get(*idx) {
        let line_no = base_line + *idx;
        if raw_line.trim().is_empty() {
            total_bytes = total_bytes.saturating_add(1);
            if total_bytes > MAX_BLOCK_SCALAR_BYTES {
                return Err(format!(
                    "{}:{line_no}: YAML block scalar exceeds {MAX_BLOCK_SCALAR_BYTES} byte limit",
                    origin.display()
                ));
            }
            collected.push(String::new());
            *idx += 1;
            continue;
        }
        let indent = leading_spaces(raw_line);
        let content_indent = if let Some(bi) = block_indent {
            bi
        } else {
            if indent <= key_indent {
                break;
            }
            block_indent = Some(indent);
            indent
        };
        if indent < content_indent {
            break;
        }
        let stripped = raw_line.get(content_indent..).unwrap_or("");
        total_bytes = total_bytes.saturating_add(stripped.len().saturating_add(1));
        if total_bytes > MAX_BLOCK_SCALAR_BYTES {
            return Err(format!(
                "{}:{line_no}: YAML block scalar exceeds {MAX_BLOCK_SCALAR_BYTES} byte limit",
                origin.display()
            ));
        }
        collected.push(stripped.to_string());
        *idx += 1;
    }

    let trailing_empty = collected.iter().rev().take_while(|l| l.is_empty()).count();
    let trim_len = collected.len().saturating_sub(trailing_empty);
    let body_lines = collected.get(..trim_len).unwrap_or(&[]);

    let mut out = match style {
        BlockStyle::Literal => body_lines.join("\n"),
        BlockStyle::Folded => fold_block_lines(body_lines),
    };

    match chomp {
        BlockChomp::Strip => {}
        BlockChomp::Clip => {
            if !out.is_empty() || !body_lines.is_empty() {
                out.push('\n');
            }
        }
        BlockChomp::Keep => {
            for _ in 0..=trailing_empty {
                out.push('\n');
            }
        }
    }
    Ok(out)
}

fn fold_block_lines(lines: &[String]) -> String {
    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate() {
        if line.is_empty() {
            out.push('\n');
            continue;
        }
        if idx > 0 && !out.ends_with('\n') {
            out.push(' ');
        }
        out.push_str(line);
    }
    out
}

fn parse_flow_list(raw: &str, origin: &Path, line_no: usize) -> Result<Vec<String>, String> {
    let trimmed = strip_inline_comment_quote_aware(raw.trim());
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| {
            format!(
                "{}:{line_no}: malformed inline YAML list `{trimmed}`",
                origin.display()
            )
        })?
        .trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    let mut start = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut iter = inner.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        if let Some(q) = quote {
            if q == '"' && escaped {
                escaped = false;
                continue;
            }
            if q == '"' && ch == '\\' {
                escaped = true;
                continue;
            }
            if q == '\'' && ch == '\'' {
                if iter.peek().is_some_and(|(_, next_ch)| *next_ch == '\'') {
                    let _ = iter.next();
                } else {
                    quote = None;
                }
                continue;
            }
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\''
                if idx == start
                    || matches!(inner.as_bytes().get(idx - 1), Some(b' ' | b'\t' | b',')) =>
            {
                quote = Some(ch);
            }
            ',' => {
                let seg = inner.get(start..idx).unwrap_or("").trim();
                items.push(parse_scalar_value(seg, origin, line_no)?);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if quote.is_some() {
        return Err(format!(
            "{}:{line_no}: unterminated quoted item in YAML list",
            origin.display()
        ));
    }
    let tail = inner.get(start..).unwrap_or("").trim();
    if !tail.is_empty() {
        items.push(parse_scalar_value(tail, origin, line_no)?);
    }
    Ok(items)
}

fn consume_block_list(
    lines: &[&str],
    idx: &mut usize,
    base_line: usize,
    key_indent: usize,
    origin: &Path,
) -> Result<Vec<String>, String> {
    let mut items = Vec::new();
    while let Some(&raw_line) = lines.get(*idx) {
        if is_comment_or_empty(raw_line) {
            *idx += 1;
            continue;
        }
        let indent = leading_spaces(raw_line);
        let trimmed = raw_line.trim_start();
        let is_seq_item = trimmed == "-" || trimmed.starts_with("- ");
        if !is_seq_item || indent < key_indent {
            break;
        }
        let line_no = base_line + *idx;
        let after_dash = trimmed.strip_prefix('-').unwrap_or("").trim_start();
        items.push(parse_scalar_value(after_dash, origin, line_no)?);
        *idx += 1;
    }
    Ok(items)
}

fn assign_scalar_field(
    rule: &mut RawYamlRule,
    key: &str,
    val: String,
    origin: &Path,
    line_no: usize,
) -> Result<(), String> {
    match key {
        "id" => rule.id = Some(val),
        "license" => rule.license = Some(val),
        "engine" => rule.engine = Some(val),
        "severity" => rule.severity = Some(val),
        "confidence" => rule.confidence = Some(val),
        "cwe" => rule.cwe = Some(val),
        "owasp" => rule.owasp = Some(val),
        "message" => rule.message = Some(val),
        "remediation" => rule.remediation = Some(val),
        "query" => {
            if val.len() > MAX_QUERY_BYTES {
                return Err(format!(
                    "{}:{line_no}: `query` exceeds {MAX_QUERY_BYTES} byte limit",
                    origin.display()
                ));
            }
            rule.query = Some(val);
        }
        "languages" | "prefilters" | "references" => {
            return Err(format!(
                "{}:{line_no}: `{key}` expects a YAML list (`[...]` or `- item`)",
                origin.display()
            ));
        }
        other => {
            return Err(format!(
                "{}:{line_no}: unsupported YAML rule field `{other}`",
                origin.display()
            ));
        }
    }
    Ok(())
}

fn assign_list_field(
    rule: &mut RawYamlRule,
    key: &str,
    items: Vec<String>,
    origin: &Path,
    line_no: usize,
) -> Result<(), String> {
    match key {
        "languages" => rule.languages = items,
        "prefilters" => rule.prefilters = items,
        "references" => rule.references = items,
        other => {
            return Err(format!(
                "{}:{line_no}: field `{other}` does not accept a YAML list",
                origin.display()
            ));
        }
    }
    Ok(())
}

fn parse_single_document(
    lines: &[&str],
    base_line: usize,
    origin: &Path,
) -> Result<Option<RawYamlRule>, String> {
    let mut rule = RawYamlRule::default();
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut idx = 0usize;
    let mut has_fields = false;

    while let Some(&raw_line) = lines.get(idx) {
        if is_comment_or_empty(raw_line) {
            idx += 1;
            continue;
        }
        let line_no = base_line + idx;
        if raw_line.trim() == "..." {
            idx += 1;
            continue;
        }
        let key_indent = leading_spaces(raw_line);
        if key_indent != 0 {
            return Err(format!(
                "{}:{line_no}: unexpected indentation outside list or block scalar",
                origin.display()
            ));
        }
        let Some((raw_key, raw_rest)) = raw_line.split_once(':') else {
            return Err(format!(
                "{}:{line_no}: expected `key: value` mapping entry",
                origin.display()
            ));
        };
        let key = raw_key.trim();
        if !seen_keys.insert(key.to_string()) {
            return Err(format!(
                "{}:{line_no}: duplicate YAML rule field `{key}`",
                origin.display()
            ));
        }
        let rest_trimmed = raw_rest.trim_start();
        has_fields = true;
        idx += 1;

        if matches!(key, "languages" | "prefilters" | "references") {
            let items = if rest_trimmed.starts_with('[') {
                parse_flow_list(rest_trimmed, origin, line_no)?
            } else if rest_trimmed.is_empty() || rest_trimmed.starts_with('#') {
                consume_block_list(lines, &mut idx, base_line, key_indent, origin)?
            } else {
                return Err(format!(
                    "{}:{line_no}: `{key}` expects `[...]` or `- item` list syntax",
                    origin.display()
                ));
            };
            assign_list_field(&mut rule, key, items, origin, line_no)?;
            continue;
        }

        if let Some((style, chomp)) = parse_block_header(rest_trimmed) {
            let block_val =
                consume_block_scalar(lines, &mut idx, base_line, style, chomp, key_indent, origin)?;
            assign_scalar_field(&mut rule, key, block_val, origin, line_no)?;
            continue;
        }

        if rest_trimmed.is_empty() || rest_trimmed.starts_with('#') {
            return Err(format!(
                "{}:{line_no}: scalar key `{key}` is missing a value",
                origin.display()
            ));
        }
        let val = parse_scalar_value(rest_trimmed, origin, line_no)?;
        assign_scalar_field(&mut rule, key, val, origin, line_no)?;
    }

    Ok(has_fields.then_some(rule))
}

fn is_column0_doc_separator(line: &str) -> bool {
    line.strip_prefix("---")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
}

fn is_top_level_block_scalar_header(line: &str) -> bool {
    !line.starts_with('#')
        && leading_spaces(line) == 0
        && line
            .split_once(':')
            .is_some_and(|(_, rest)| parse_block_header(rest.trim_start()).is_some())
}

/// Parses one or more YAML rule manifests separated by top-level `---` lines.
pub(crate) fn parse_yaml_rule_manifests(
    raw: &str,
    origin: &Path,
) -> Result<Vec<RawYamlRule>, String> {
    if raw.len() > MAX_RULE_FILE_BYTES {
        return Err(format!(
            "{}: rule file exceeds {MAX_RULE_FILE_BYTES} byte limit",
            origin.display()
        ));
    }
    let normalized = raw.trim_start_matches('\u{feff}').replace("\r\n", "\n");
    let all_lines: Vec<&str> = normalized.lines().collect();

    let mut rules = Vec::new();
    let mut doc_start = 0usize;
    let mut in_block_scalar = false;
    for (idx, &line) in all_lines.iter().enumerate() {
        if in_block_scalar {
            if line.trim().is_empty() || leading_spaces(line) > 0 {
                continue;
            }
            in_block_scalar = false;
        }
        if is_column0_doc_separator(line) {
            if let Some(doc) = all_lines.get(doc_start..idx)
                && let Some(parsed) = parse_single_document(doc, doc_start + 1, origin)?
            {
                rules.push(parsed);
            }
            doc_start = idx + 1;
            continue;
        }
        if is_top_level_block_scalar_header(line) {
            in_block_scalar = true;
        }
    }
    if let Some(tail) = all_lines.get(doc_start..)
        && let Some(parsed) = parse_single_document(tail, doc_start + 1, origin)?
    {
        rules.push(parsed);
    }

    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin() -> &'static Path {
        Path::new("test-rule.yaml")
    }

    #[test]
    fn parses_multi_doc_with_bom_crlf_escapes_block_scalars_and_lists() {
        let raw = concat!(
            "\u{feff}---\r\n",
            "# leading comment\r\n",
            "\r\n",
            "---\r\n",
            "id: ORG-TEST-001\r\n",
            "license: \"Apache-2.0\" # trailing comment\r\n",
            "engine: 'sast' # single-quoted\r\n",
            "languages: [\"py\", 'js',] # flow list with trailing comma\r\n",
            "severity: high\r\n",
            "confidence: medium\r\n",
            "cwe: CWE-78\r\n",
            "owasp: \"A03:2021\"\r\n",
            "message: \"Escaped: \\\\ \\\" \\n \\r \\t \\0 \\x and don't break\"\r\n",
            "remediation: 'It''s safe # inside single quotes' # comment\r\n",
            "prefilters:\r\n",
            "  # comment inside block list\r\n",
            "\r\n",
            "  - exec(\r\n",
            "  - \r\n",
            "references:\r\n",
            "  - https://example.com/1\r\n",
            "query: |2\r\n",
            "  (call) @finding\r\n",
            "...\r\n",
            "--- # second doc\r\n",
            "id: ORG-TEST-002\r\n",
            "languages: []\r\n",
            "severity: low\r\n",
            "confidence: low\r\n",
            "cwe: CWE-20\r\n",
            "message: >-\r\n",
            "  folded line one\r\n",
            "  folded line two\r\n",
            "\r\n",
            "  folded paragraph two\r\n",
            "remediation: |+\r\n",
            "  keep trailing\r\n",
            "\r\n",
            "query: |-\r\n",
            "  (identifier) @finding\r\n",
            "---\r\n",
            "# empty trailing doc\r\n",
        );

        let parsed = parse_yaml_rule_manifests(raw, origin());
        assert!(parsed.is_ok(), "unexpected parse error: {parsed:?}");
        let Ok(rules) = parsed else {
            return;
        };
        assert_eq!(rules.len(), 2);

        let Some(r0) = rules.first() else {
            return;
        };
        assert_eq!(r0.id.as_deref(), Some("ORG-TEST-001"));
        assert_eq!(r0.license.as_deref(), Some("Apache-2.0"));
        assert_eq!(r0.engine.as_deref(), Some("sast"));
        assert_eq!(r0.languages, vec!["py", "js"]);
        assert_eq!(r0.owasp.as_deref(), Some("A03:2021"));
        assert_eq!(
            r0.message.as_deref(),
            Some("Escaped: \\ \" \n \r \t \0 \\x and don't break")
        );
        assert_eq!(
            r0.remediation.as_deref(),
            Some("It's safe # inside single quotes")
        );
        assert_eq!(r0.prefilters, vec!["exec(", ""]);
        assert_eq!(r0.references, vec!["https://example.com/1"]);
        assert_eq!(r0.query.as_deref(), Some("(call) @finding\n"));

        let Some(r1) = rules.get(1) else {
            return;
        };
        assert_eq!(r1.id.as_deref(), Some("ORG-TEST-002"));
        assert_eq!(r1.languages, Vec::<String>::new());
        assert_eq!(
            r1.message.as_deref(),
            Some("folded line one folded line two\nfolded paragraph two")
        );
        assert_eq!(r1.remediation.as_deref(), Some("keep trailing\n\n"));
        assert_eq!(r1.query.as_deref(), Some("(identifier) @finding"));
    }

    #[test]
    fn indented_triple_dash_in_block_scalar_does_not_split_document() {
        let raw = "\
id: ORG-SPLIT-001
languages: [python]
severity: low
confidence: high
cwe: CWE-20
message: |
  First paragraph
  ---
  Second paragraph after indented separator
query: |
  ; comment with --- inside query
  ---
  (call) @finding
---
id: ORG-SPLIT-002
languages: [python]
severity: low
confidence: high
cwe: CWE-20
message: \"Second doc\"
remediation: \"Fix\"
query: (call) @finding
";
        let parsed = parse_yaml_rule_manifests(raw, origin());
        assert!(parsed.is_ok(), "unexpected error: {parsed:?}");
        let Ok(rules) = parsed else {
            return;
        };
        assert_eq!(rules.len(), 2);
        assert_eq!(
            rules.first().and_then(|r| r.message.as_deref()),
            Some("First paragraph\n---\nSecond paragraph after indented separator\n")
        );
        assert_eq!(
            rules.first().and_then(|r| r.query.as_deref()),
            Some("; comment with --- inside query\n---\n(call) @finding\n")
        );
        assert_eq!(
            rules.get(1).and_then(|r| r.id.as_deref()),
            Some("ORG-SPLIT-002")
        );
    }

    #[test]
    fn block_scalar_bounds_reject_overflow_including_blank_lines_and_handle_many_lines() {
        // Multi-thousand line block within 32 KiB query cap succeeds quickly.
        let mut ok_doc = String::from(
            "id: ORG-MANY-001\nlanguages: [python]\nseverity: low\nconfidence: low\ncwe: CWE-20\nmessage: m\nremediation: r\nquery: |\n",
        );
        for _ in 0..3000 {
            ok_doc.push_str("  # line\n");
        }
        ok_doc.push_str("  (call) @finding\n");
        let ok = parse_yaml_rule_manifests(&ok_doc, origin());
        assert!(ok.is_ok(), "many-line block within limit failed: {ok:?}");

        // Block scalar inflated past MAX_BLOCK_SCALAR_BYTES (64 KiB) via blank lines errors cleanly.
        let mut blank_bomb = String::from(
            "id: ORG-BOMB-001\nlanguages: [python]\nseverity: low\nconfidence: low\ncwe: CWE-20\nmessage: |\n",
        );
        for _ in 0..=(MAX_BLOCK_SCALAR_BYTES + 16) {
            blank_bomb.push('\n');
        }
        blank_bomb.push_str("  end\nremediation: r\nquery: (call) @finding\n");
        let err_blank = parse_yaml_rule_manifests(&blank_bomb, origin());
        assert!(err_blank.is_err_and(|e| e.contains("YAML block scalar exceeds")));

        // Oversized content block scalar > 64 KiB errors cleanly.
        let big_line = "  ".to_string() + &"a".repeat(200) + "\n";
        let mut content_bomb = String::from("id: ORG-BOMB-002\nmessage: |\n");
        for _ in 0..350 {
            content_bomb.push_str(&big_line);
        }
        let err_content = parse_yaml_rule_manifests(&content_bomb, origin());
        assert!(err_content.is_err_and(|e| e.contains("YAML block scalar exceeds")));

        // Query > MAX_QUERY_BYTES (32 KiB) rejected even if <= MAX_BLOCK_SCALAR_BYTES (64 KiB).
        let big_query = format!(
            "id: ORG-Q-001\nquery: |\n  {}\n",
            "a".repeat(MAX_QUERY_BYTES + 10)
        );
        assert!(
            parse_yaml_rule_manifests(&big_query, origin())
                .is_err_and(|e| e.contains("`query` exceeds"))
        );

        // File > MAX_RULE_FILE_BYTES (256 KiB) rejected.
        let huge_file = "a".repeat(MAX_RULE_FILE_BYTES + 1);
        assert!(
            parse_yaml_rule_manifests(&huge_file, origin())
                .is_err_and(|e| e.contains("rule file exceeds"))
        );
    }

    #[test]
    fn quote_aware_comments_and_trailing_quote_validation() {
        let yaml = "\
id: ORG-Q-002
languages: [\"py # one\", 'it''s # two'] # trailing comment
prefilters: [\"a\\\"#b\", don't] # comment after bare item
severity: low
confidence: low
cwe: CWE-20
message: \"ok # kept\" # trailing comment
remediation: 'ok ''#'' kept' # trailing comment
query: (call) @finding
";
        let parsed = parse_yaml_rule_manifests(yaml, origin());
        assert!(parsed.is_ok(), "unexpected error: {parsed:?}");
        let Ok(rules) = parsed else {
            return;
        };
        let Some(rule) = rules.first() else {
            return;
        };
        assert_eq!(rule.languages, vec!["py # one", "it's # two"]);
        assert_eq!(rule.prefilters, vec!["a\"#b", "don't"]);
        assert_eq!(rule.message.as_deref(), Some("ok # kept"));
        assert_eq!(rule.remediation.as_deref(), Some("ok '#' kept"));

        // Trailing garbage after closing double/single quote rejected.
        for bad in [
            "id: \"ORG-1\" garbage\n",
            "id: \"ORG-1\"#nospace\n",
            "id: 'ORG-1' 123\n",
            "id: 'ORG-1'#nospace\n",
            "languages: [\"py\" junk]\n",
        ] {
            assert!(
                parse_yaml_rule_manifests(bad, origin())
                    .is_err_and(|e| e.contains("unexpected trailing content")),
                "expected trailing garbage error for `{bad}`"
            );
        }

        // Unterminated strings, trailing backslash, and malformed flow lists rejected.
        assert!(
            parse_yaml_rule_manifests("id: \"unterminated\n", origin())
                .is_err_and(|e| e.contains("unterminated double-quoted"))
        );
        assert!(
            parse_yaml_rule_manifests("id: \"bad\\\"\n", origin())
                .is_err_and(|e| e.contains("unterminated double-quoted"))
        );
        assert!(
            unescape_double_quoted("abc\\", origin(), 1)
                .is_err_and(|e| e.contains("trailing backslash"))
        );
        assert!(
            parse_yaml_rule_manifests("id: 'unterminated\n", origin())
                .is_err_and(|e| e.contains("unterminated single-quoted"))
        );
        assert!(
            parse_yaml_rule_manifests("languages: [\"unclosed\n", origin())
                .is_err_and(|e| e.contains("malformed inline YAML list"))
        );
        assert!(
            parse_yaml_rule_manifests("languages: [\"unterminated]\n", origin())
                .is_err_and(|e| e.contains("unterminated quoted item"))
        );
    }

    #[test]
    fn duplicate_keys_anchors_and_syntax_errors_fail_loudly() {
        // Duplicate scalar key.
        let dup_scalar = "id: ORG-1\nseverity: low\nseverity: high\n";
        assert!(
            parse_yaml_rule_manifests(dup_scalar, origin())
                .is_err_and(|e| e.contains("duplicate YAML rule field `severity`"))
        );

        // Duplicate list key (even when first is empty).
        let dup_list = "id: ORG-1\nprefilters: []\nprefilters: [x]\n";
        assert!(
            parse_yaml_rule_manifests(dup_list, origin())
                .is_err_and(|e| e.contains("duplicate YAML rule field `prefilters`"))
        );

        // Anchors and aliases rejected.
        assert!(
            parse_yaml_rule_manifests("id: &a ORG-1\n", origin())
                .is_err_and(|e| e.contains("anchors and aliases"))
        );
        assert!(
            parse_yaml_rule_manifests("id: *a\n", origin())
                .is_err_and(|e| e.contains("anchors and aliases"))
        );

        // Unknown key, type mismatches, missing values, bad indentation, missing colon.
        assert!(
            parse_yaml_rule_manifests("unknown_field: 1\n", origin())
                .is_err_and(|e| e.contains("unsupported YAML rule field"))
        );
        assert!(
            parse_yaml_rule_manifests("id:\n", origin())
                .is_err_and(|e| e.contains("missing a value"))
        );
        assert!(
            parse_yaml_rule_manifests("languages: python\n", origin())
                .is_err_and(|e| e.contains("expects `[...]` or `- item`"))
        );
        assert!(
            parse_yaml_rule_manifests("  id: ORG-1\n", origin())
                .is_err_and(|e| e.contains("unexpected indentation"))
        );
        assert!(
            parse_yaml_rule_manifests("not_a_mapping\n", origin())
                .is_err_and(|e| e.contains("expected `key: value`"))
        );
        assert!(
            parse_yaml_rule_manifests("languages: |\n  python\n", origin())
                .is_err_and(|e| e.contains("expects `[...]` or `- item`"))
        );
        assert!(
            assign_scalar_field(
                &mut RawYamlRule::default(),
                "languages",
                "x".to_string(),
                origin(),
                1
            )
            .is_err_and(|e| e.contains("expects a YAML list"))
        );
        assert!(
            assign_list_field(
                &mut RawYamlRule::default(),
                "id",
                vec!["x".to_string()],
                origin(),
                1
            )
            .is_err_and(|e| e.contains("does not accept a YAML list"))
        );
    }

    #[test]
    fn block_scalar_folded_keep_and_header_variants() {
        let raw = "\
id: ORG-FOLD-1
message: >+
  alpha
  beta

remediation: >
  gamma

  delta
query: (call) @finding
";
        let parsed = parse_yaml_rule_manifests(raw, origin());
        assert!(parsed.is_ok(), "unexpected error: {parsed:?}");
        let Ok(rules) = parsed else {
            return;
        };
        let Some(r) = rules.first() else {
            return;
        };
        assert_eq!(r.message.as_deref(), Some("alpha beta\n\n"));
        assert_eq!(r.remediation.as_deref(), Some("gamma\ndelta\n"));
        assert!(parse_block_header("|").is_some());
        assert!(parse_block_header("|bad").is_none());
        assert!(parse_block_header("plain").is_none());
    }

    #[test]
    fn exact_bounds_and_parser_edge_cases_for_comments_chomping_flow_lists_and_blanks() {
        // 1. Exact MAX_BLOCK_SCALAR_BYTES (64 KiB) passes, +1 fails.
        let mut exact_block = String::from("id: ORG-BLK-EXACT\nmessage: |\n");
        let line_1024 = format!("  {}\n", "a".repeat(1023));
        for _ in 0..64 {
            exact_block.push_str(&line_1024);
        }
        assert!(parse_yaml_rule_manifests(&exact_block, origin()).is_ok());
        exact_block.push('\n');
        assert!(
            parse_yaml_rule_manifests(&exact_block, origin())
                .is_err_and(|e| e.contains("YAML block scalar exceeds"))
        );

        // 2. Exact MAX_QUERY_BYTES (32 KiB) passes, +1 fails.
        let exact_q = format!(
            "id: ORG-Q-EXACT\nquery: |\n  {}\n",
            "a".repeat(MAX_QUERY_BYTES - 1)
        );
        assert!(parse_yaml_rule_manifests(&exact_q, origin()).is_ok());
        let over_q = format!(
            "id: ORG-Q-OVER\nquery: |\n  {}\n",
            "a".repeat(MAX_QUERY_BYTES)
        );
        assert!(
            parse_yaml_rule_manifests(&over_q, origin())
                .is_err_and(|e| e.contains("`query` exceeds"))
        );

        // 3. Exact MAX_RULE_FILE_BYTES (256 KiB) passes, +1 fails.
        let mut exact_file = String::from("id: ORG-F-EXACT\n");
        exact_file.push_str(&"#".repeat(MAX_RULE_FILE_BYTES - exact_file.len()));
        assert_eq!(exact_file.len(), MAX_RULE_FILE_BYTES);
        assert!(parse_yaml_rule_manifests(&exact_file, origin()).is_ok());
        exact_file.push('#');
        assert!(
            parse_yaml_rule_manifests(&exact_file, origin())
                .is_err_and(|e| e.contains("rule file exceeds"))
        );

        // 4. strip_inline_comment_quote_aware with `#` at index 0 and no-space `#`.
        assert_eq!(strip_inline_comment_quote_aware("#leading"), "#leading");
        assert_eq!(
            strip_inline_comment_quote_aware("val#nospace"),
            "val#nospace"
        );
        assert_eq!(strip_inline_comment_quote_aware("val #cmt"), "val");

        // 5. consume_block_scalar Clip (`|`) vs Keep (`|+`) trailing newlines.
        let chomp_yaml = "\
id: ORG-CHOMP
message: |
  hi


remediation: |+
  hi


query: |
  (call) @finding
";
        let chomp_res = parse_yaml_rule_manifests(chomp_yaml, origin());
        assert!(chomp_res.is_ok(), "unexpected error: {chomp_res:?}");
        if let Ok(rules) = chomp_res
            && let Some(r) = rules.first()
        {
            assert_eq!(r.message.as_deref(), Some("hi\n"));
            assert_eq!(r.remediation.as_deref(), Some("hi\n\n\n"));
        }

        // 6. parse_flow_list with escaped `\"` and `''` plus commas inside quoted items.
        let flow = parse_flow_list("[\"a\\\"b,c\", 'd''e,f'] # comment", origin(), 1);
        assert_eq!(flow, Ok(vec!["a\"b,c".to_string(), "d'e,f".to_string()]));

        // 7. Blank line inside block scalar followed by indented `---` stays one document.
        let blank_then_dash = "\
id: ORG-BLANK-DASH
message: |
  top

  ---
  bottom
query: (call) @finding
";
        let parsed = parse_yaml_rule_manifests(blank_then_dash, origin());
        assert!(parsed.is_ok(), "unexpected error: {parsed:?}");
        if let Ok(rules) = parsed {
            assert_eq!(rules.len(), 1);
            assert_eq!(
                rules.first().and_then(|r| r.message.as_deref()),
                Some("top\n\n---\nbottom\n")
            );
        }
    }
}
