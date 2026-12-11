// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency, bounded declarative YAML rule manifest parser.
//!
//! Supports single- and multi-document (`---`) YAML rule files covering scalar fields,
//! single/double-quoted strings, block scalars (`|`, `|-`, `|+`, `>`, `>-`, `>+`),
//! block sequence lists (`- item`), and inline flow lists (`[a, b]`), while rejecting
//! unknown keys, YAML anchors/aliases, and oversized inputs.

use std::path::Path;

/// Maximum accepted YAML rule manifest file size (`256 KiB`).
pub(crate) const MAX_RULE_FILE_BYTES: usize = 256 * 1024;
/// Maximum accepted `Tree-sitter` S-expression query size per rule (`32 KiB`).
pub(crate) const MAX_QUERY_BYTES: usize = 32 * 1024;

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

fn strip_inline_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'#' && idx > 0 && matches!(bytes.get(idx - 1), Some(b' ' | b'\t')) {
            return raw.get(..idx).unwrap_or(raw).trim_end();
        }
    }
    raw.trim()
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
        let inner = rest.get(..end_quote).unwrap_or("");
        return unescape_double_quoted(inner, origin, line_no);
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let (inner, _tail) = parse_single_quoted_inner(rest, origin, line_no)?;
        return Ok(inner);
    }
    let clean = strip_inline_comment(trimmed);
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
    let cleaned = strip_inline_comment(spec.trim());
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
) -> String {
    let mut block_indent: Option<usize> = None;
    let mut collected: Vec<String> = Vec::new();

    while let Some(&raw_line) = lines.get(*idx) {
        if raw_line.trim().is_empty() {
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
        collected.push(stripped.to_string());
        *idx += 1;
        if collected.iter().map(String::len).sum::<usize>() > MAX_QUERY_BYTES * 2 {
            break;
        }
    }

    let _ = base_line;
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
    out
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
    let trimmed = strip_inline_comment(raw.trim());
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
    for (idx, ch) in inner.char_indices() {
        if let Some(q) = quote {
            if q == '"' && escaped {
                escaped = false;
                continue;
            }
            if q == '"' && ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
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
                consume_block_scalar(lines, &mut idx, base_line, style, chomp, key_indent);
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
    for (idx, &line) in all_lines.iter().enumerate() {
        let trimmed = line.trim();
        let is_sep = trimmed == "---" || trimmed.starts_with("--- ");
        if is_sep {
            if let Some(doc) = all_lines.get(doc_start..idx)
                && let Some(parsed) = parse_single_document(doc, doc_start + 1, origin)?
            {
                rules.push(parsed);
            }
            doc_start = idx + 1;
        }
    }
    if let Some(tail) = all_lines.get(doc_start..)
        && let Some(parsed) = parse_single_document(tail, doc_start + 1, origin)?
    {
        rules.push(parsed);
    }

    Ok(rules)
}
