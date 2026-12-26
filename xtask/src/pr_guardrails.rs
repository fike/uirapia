// SPDX-License-Identifier: Apache-2.0

//! Deterministic PR size labeling (`size/XS`..`size/XL`) and non-blocking atomic-scope /
//! 4-surface documentation guardrail evaluator (`cargo xtask pr-guardrails`).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const MARKER: &str = "<!-- uirapia-pr-guardrails -->";
const GENERATED_AGENT_PACK: &str = "crates/uirapia-cli/assets/agent-pack/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PrFileDelta {
    pub(crate) filename: String,
    pub(crate) additions: u64,
    pub(crate) deletions: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GuardrailReport {
    pub(crate) size_label: &'static str,
    pub(crate) net_lines: u64,
    pub(crate) counted_files: usize,
    pub(crate) excluded_files: usize,
    pub(crate) closed_issues: Vec<u64>,
    pub(crate) reminders: Vec<String>,
}

#[derive(Debug, Default)]
struct CliArgs {
    files_json: Option<PathBuf>,
    body_file: Option<PathBuf>,
    out_label: Option<PathBuf>,
    out_comment: Option<PathBuf>,
    out_summary: Option<PathBuf>,
}

fn parse_cli_args(args: &[String]) -> Result<CliArgs, String> {
    let mut parsed = CliArgs::default();
    let rest = args.get(1..).unwrap_or(&[]);
    let mut idx = 0usize;
    while let Some(flag) = rest.get(idx) {
        let Some(val) = rest.get(idx + 1) else {
            return Err(format!("missing value after `{flag}`"));
        };
        match flag.as_str() {
            "--files-json" => parsed.files_json = Some(PathBuf::from(val)),
            "--body-file" => parsed.body_file = Some(PathBuf::from(val)),
            "--out-label" => parsed.out_label = Some(PathBuf::from(val)),
            "--out-comment" => parsed.out_comment = Some(PathBuf::from(val)),
            "--out-summary" => parsed.out_summary = Some(PathBuf::from(val)),
            other => {
                return Err(format!(
                    "unknown argument for `pr-guardrails`: `{other}` (expected --files-json, --body-file, --out-label, --out-comment, --out-summary)"
                ));
            }
        }
        idx += 2;
    }
    if parsed.files_json.is_none() || parsed.body_file.is_none() {
        return Err(
            "usage: cargo xtask pr-guardrails --files-json <path> --body-file <path> [--out-label <path>] [--out-comment <path>] [--out-summary <path>]"
                .to_string(),
        );
    }
    Ok(parsed)
}

pub(crate) fn run(args: &[String]) -> Result<(), String> {
    let cli = parse_cli_args(args)?;
    let files_path = cli
        .files_json
        .ok_or_else(|| "missing `--files-json`".to_string())?;
    let body_path = cli
        .body_file
        .ok_or_else(|| "missing `--body-file`".to_string())?;
    let files_raw = fs::read_to_string(&files_path)
        .map_err(|err| format!("failed reading {}: {err}", files_path.display()))?;
    let body_raw = fs::read_to_string(&body_path)
        .map_err(|err| format!("failed reading {}: {err}", body_path.display()))?;

    let files = parse_pr_files_json(&files_raw)?;
    let report = evaluate_guardrails(&files, &body_raw);
    let comment = render_comment_markdown(&report);
    let summary = render_summary_markdown(&report);

    let wrote_any =
        cli.out_label.is_some() || cli.out_comment.is_some() || cli.out_summary.is_some();
    if let Some(path) = cli.out_label {
        fs::write(&path, format!("{}\n", report.size_label))
            .map_err(|err| format!("failed writing {}: {err}", path.display()))?;
    }
    if let Some(path) = cli.out_comment {
        fs::write(&path, comment)
            .map_err(|err| format!("failed writing {}: {err}", path.display()))?;
    }
    if let Some(path) = cli.out_summary {
        fs::write(&path, summary)
            .map_err(|err| format!("failed writing {}: {err}", path.display()))?;
    }
    if !wrote_any {
        let _ = writeln!(io::stdout(), "{}", report.size_label);
    }
    Ok(())
}

fn normalize_repo_path(path: &str) -> String {
    let slashed = path.trim().replace('\\', "/");
    slashed.strip_prefix("./").unwrap_or(&slashed).to_string()
}

pub(crate) fn is_excluded_from_size(path: &str) -> bool {
    let norm = normalize_repo_path(path);
    let lower = norm.to_ascii_lowercase();
    let file_name = Path::new(&lower)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if matches!(
        file_name,
        "cargo.lock" | "package-lock.json" | "pnpm-lock.yaml" | "yarn.lock" | "bun.lock"
    ) {
        return true;
    }
    if norm.starts_with("testdata/corpus/")
        || norm.starts_with("fuzz/corpus/")
        || norm == "CLAUDE.md"
        || norm.starts_with(".claude/")
        || norm.starts_with(".cursor/")
        || norm == ".vscode/mcp.json"
        || norm.starts_with(".github/agents/")
        || norm == ".github/copilot-instructions.md"
        || norm.starts_with(GENERATED_AGENT_PACK)
        || norm.starts_with("site/assets/")
        || norm.starts_with("docs/assets/")
    {
        return true;
    }
    Path::new(&lower)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            matches!(
                ext,
                "woff2"
                    | "woff"
                    | "ttf"
                    | "otf"
                    | "png"
                    | "jpg"
                    | "jpeg"
                    | "webp"
                    | "gif"
                    | "ico"
                    | "svg"
            )
        })
}

pub(crate) fn classify_size_label(net_lines: u64) -> &'static str {
    match net_lines {
        0..=29 => "size/XS",
        30..=99 => "size/S",
        100..=399 => "size/M",
        400..=999 => "size/L",
        _ => "size/XL",
    }
}

fn parse_json_string(bytes: &[u8], start_quote: usize) -> Result<(String, usize), String> {
    if bytes.get(start_quote) != Some(&b'"') {
        return Err(format!("expected JSON string at byte {start_quote}"));
    }
    let mut pos = start_quote + 1;
    let mut out = String::new();
    while let Some(&byte) = bytes.get(pos) {
        match byte {
            b'"' => return Ok((out, pos + 1)),
            b'\\' => {
                let esc = bytes
                    .get(pos + 1)
                    .copied()
                    .ok_or_else(|| "truncated JSON escape".to_string())?;
                pos += 2;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'u' => {
                        let hex = std::str::from_utf8(
                            bytes
                                .get(pos..pos + 4)
                                .ok_or_else(|| "truncated \\u escape".to_string())?,
                        )
                        .map_err(|_| "invalid UTF-8 in \\u escape".to_string())?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| format!("invalid \\u escape `{hex}`"))?;
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                        pos += 4;
                    }
                    _ => return Err(format!("unsupported JSON escape `\\{}`", char::from(esc))),
                }
            }
            _ => {
                let slice = std::str::from_utf8(bytes.get(pos..).unwrap_or(&[]))
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                let ch = slice
                    .chars()
                    .next()
                    .ok_or_else(|| "unexpected EOF in JSON string".to_string())?;
                out.push(ch);
                pos += ch.len_utf8();
            }
        }
    }
    Err("unterminated JSON string".to_string())
}

fn skip_json_value(bytes: &[u8], mut pos: usize) -> Result<usize, String> {
    while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
        pos += 1;
    }
    let Some(&byte) = bytes.get(pos) else {
        return Err("unexpected EOF in JSON value".to_string());
    };
    match byte {
        b'"' => Ok(parse_json_string(bytes, pos)?.1),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut in_str = false;
            let mut escaped = false;
            while let Some(&ch) = bytes.get(pos) {
                pos += 1;
                if in_str {
                    if escaped {
                        escaped = false;
                    } else if ch == b'\\' {
                        escaped = true;
                    } else if ch == b'"' {
                        in_str = false;
                    }
                } else {
                    match ch {
                        b'"' => in_str = true,
                        b'{' | b'[' => depth += 1,
                        b'}' | b']' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                return Ok(pos);
                            }
                        }
                        _ => {}
                    }
                }
            }
            Err("unterminated JSON container".to_string())
        }
        _ => {
            while let Some(&ch) = bytes.get(pos) {
                if matches!(ch, b',' | b'}' | b']') || ch.is_ascii_whitespace() {
                    break;
                }
                pos += 1;
            }
            Ok(pos)
        }
    }
}

fn parse_u64_token(bytes: &[u8], mut pos: usize) -> Result<(u64, usize), String> {
    while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
        pos += 1;
    }
    let start = pos;
    while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
        pos += 1;
    }
    let slice = std::str::from_utf8(bytes.get(start..pos).unwrap_or(&[]))
        .map_err(|_| "invalid UTF-8 in JSON integer".to_string())?;
    let val = slice
        .parse::<u64>()
        .map_err(|_| format!("invalid integer `{slice}` in PR files JSON"))?;
    Ok((val, pos))
}

fn parse_file_object(bytes: &[u8], mut pos: usize) -> Result<(PrFileDelta, usize), String> {
    pos += 1; // skip '{'
    let mut filename = None;
    let mut additions = 0u64;
    let mut deletions = 0u64;
    loop {
        while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
            pos += 1;
        }
        match bytes.get(pos).copied() {
            Some(b'}') => {
                pos += 1;
                break;
            }
            Some(b',') => {
                pos += 1;
                continue;
            }
            Some(b'"') => {}
            _ => return Err(format!("expected object key or `}}` at byte {pos}")),
        }
        let (key, after_key) = parse_json_string(bytes, pos)?;
        pos = after_key;
        while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
            pos += 1;
        }
        if bytes.get(pos) != Some(&b':') {
            return Err(format!("expected `:` after key `{key}` at byte {pos}"));
        }
        pos += 1;
        while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
            pos += 1;
        }
        match key.as_str() {
            "filename" => {
                let (val, next) = parse_json_string(bytes, pos)?;
                filename = Some(val);
                pos = next;
            }
            "additions" => {
                let (val, next) = parse_u64_token(bytes, pos)?;
                additions = val;
                pos = next;
            }
            "deletions" => {
                let (val, next) = parse_u64_token(bytes, pos)?;
                deletions = val;
                pos = next;
            }
            _ => pos = skip_json_value(bytes, pos)?,
        }
    }
    let filename = filename.ok_or_else(|| "PR file entry missing `filename` field".to_string())?;
    Ok((
        PrFileDelta {
            filename,
            additions,
            deletions,
        },
        pos,
    ))
}

pub(crate) fn parse_pr_files_json(raw: &str) -> Result<Vec<PrFileDelta>, String> {
    let bytes = raw.as_bytes();
    let mut pos = 0usize;
    let mut files = Vec::new();
    let mut saw_array = false;
    while pos < bytes.len() {
        while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        if bytes.get(pos) != Some(&b'[') {
            return Err(format!("expected `[` at byte {pos} in PR files JSON"));
        }
        saw_array = true;
        pos += 1;
        loop {
            while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
                pos += 1;
            }
            match bytes.get(pos).copied() {
                Some(b']') => {
                    pos += 1;
                    break;
                }
                Some(b',') => {
                    pos += 1;
                }
                Some(b'{') => {
                    let (entry, next) = parse_file_object(bytes, pos)?;
                    files.push(entry);
                    pos = next;
                }
                _ => {
                    return Err(format!(
                        "expected `{{` or `]` at byte {pos} in PR files JSON"
                    ));
                }
            }
        }
    }
    if !saw_array {
        return Err("PR files JSON did not contain an array".to_string());
    }
    Ok(files)
}

fn strip_comments_and_fences(body: &str) -> String {
    let mut no_comments = String::with_capacity(body.len());
    let mut rest = body;
    while let Some((before, after_open)) = rest.split_once("<!--") {
        no_comments.push_str(before);
        if let Some((_, after_close)) = after_open.split_once("-->") {
            rest = after_close;
        } else {
            rest = "";
            break;
        }
    }
    no_comments.push_str(rest);

    let mut out = String::with_capacity(no_comments.len());
    let mut fence: Option<(u8, usize)> = None;
    for line in no_comments.lines() {
        let trimmed = line.trim_start();
        let first = trimmed.as_bytes().first().copied();
        if matches!(first, Some(b'`' | b'~')) {
            let marker = first.unwrap_or(b'`');
            let count = trimmed.bytes().take_while(|&b| b == marker).count();
            if count >= 3 {
                match fence {
                    None => fence = Some((marker, count)),
                    Some((open, open_n)) if marker == open && count >= open_n => fence = None,
                    Some(_) => {}
                }
                continue;
            }
        }
        if fence.is_none() {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn extract_closed_issues(body: &str) -> Vec<u64> {
    let cleaned = strip_comments_and_fences(body);
    let mut issues = BTreeSet::new();
    let lower = cleaned.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for keyword in [
        "closes", "closed", "close", "fixes", "fixed", "fix", "resolves", "resolved", "resolve",
    ] {
        let mut cursor = 0usize;
        while let Some(rel) = lower.get(cursor..).and_then(|s| s.find(keyword)) {
            let start = cursor + rel;
            let end = start + keyword.len();
            cursor = end;
            let prev_ok =
                start == 0 || !bytes.get(start - 1).is_some_and(u8::is_ascii_alphanumeric);
            if !prev_ok {
                continue;
            }
            let tail = lower.get(end..).unwrap_or("");
            let tail = tail.strip_prefix(':').unwrap_or(tail).trim_start();
            let after_repo = tail.strip_prefix("fike/uirapia").unwrap_or(tail);
            let Some(after_hash) = after_repo.strip_prefix('#') else {
                continue;
            };
            let digits: String = after_hash
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if let Ok(issue_id) = digits.parse::<u64>()
                && issue_id > 0
            {
                issues.insert(issue_id);
            }
        }
    }
    issues.into_iter().collect()
}

fn has_shared_root_cause_note(body: &str) -> bool {
    let lower = strip_comments_and_fences(body).to_ascii_lowercase();
    [
        "shared root cause",
        "same root cause",
        "single root cause",
        "duplicate",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn extract_doc_impact_section(body: &str) -> Option<String> {
    let cleaned = strip_comments_and_fences(body);
    let mut in_section = false;
    let mut buf = String::new();
    for line in cleaned.lines() {
        let trimmed = line.trim();
        if let Some(heading) = trimmed.strip_prefix("## ") {
            if in_section {
                break;
            }
            if heading
                .trim()
                .eq_ignore_ascii_case("Documentation & Knowledge Impact")
            {
                in_section = true;
            }
            continue;
        }
        if in_section {
            buf.push_str(line);
            buf.push('\n');
        }
    }
    in_section.then_some(buf)
}

fn has_substantive_na_justification(body: &str) -> bool {
    let section =
        extract_doc_impact_section(body).unwrap_or_else(|| strip_comments_and_fences(body));
    for raw_line in section.lines() {
        let cleaned = raw_line.replace('`', "");
        let lower = cleaned.to_ascii_lowercase();
        if let Some(pos) = lower.find("n/a") {
            let after_token = cleaned.get(pos + 3..).unwrap_or("");
            let trimmed = after_token
                .trim_start_matches(|ch: char| {
                    ch.is_whitespace() || matches!(ch, '—' | '–' | '-' | ':' | '*')
                })
                .trim();
            let trimmed_lower = trimmed.to_ascii_lowercase();
            if trimmed.chars().count() >= 8
                && !trimmed_lower.contains("<reason>")
                && !trimmed_lower.starts_with("for internal-only")
            {
                return true;
            }
        }
    }
    false
}

pub(crate) fn evaluate_guardrails(files: &[PrFileDelta], body: &str) -> GuardrailReport {
    let mut net_lines = 0u64;
    let mut counted_files = 0usize;
    let mut excluded_files = 0usize;
    let mut touches_prod_or_rules = false;
    let mut touches_docs_or_site = false;

    for file in files {
        let norm = normalize_repo_path(&file.filename);
        if is_excluded_from_size(&norm) {
            excluded_files += 1;
        } else {
            counted_files += 1;
            net_lines = net_lines
                .saturating_add(file.additions)
                .saturating_add(file.deletions);
        }
        if (norm.starts_with("crates/") && !norm.starts_with(GENERATED_AGENT_PACK))
            || norm.starts_with("rules/")
            || norm.starts_with("integrations/agent-pack/")
        {
            touches_prod_or_rules = true;
        }
        if norm.starts_with("docs/") || norm.starts_with("site/") || norm == "README.md" {
            touches_docs_or_site = true;
        }
    }

    let size_label = classify_size_label(net_lines);
    let closed_issues = extract_closed_issues(body);
    let mut reminders = Vec::new();

    if matches!(size_label, "size/L" | "size/XL") {
        reminders.push(format!(
            "**Large diff (`{size_label}`, `{net_lines}` net lines across `{counted_files}` counted file(s)):** please verify the `git revert` test (`GOVERNANCE.md` Section 3) and consider splitting pure refactors or unrelated concerns into separate atomic PRs."
        ));
    }
    if closed_issues.len() >= 2 && !has_shared_root_cause_note(body) {
        let list: Vec<String> = closed_issues.iter().map(|id| format!("`#{id}`")).collect();
        reminders.push(format!(
            "**Multiple closed issues ({}):** per `GOVERNANCE.md` Section 3, close multiple issues in one PR only when they share a single root cause or are duplicates (add a brief shared-root-cause/duplicate note, or split)."
            ,
            list.join(", ")
        ));
    }
    if touches_prod_or_rules && !touches_docs_or_site && !has_substantive_na_justification(body) {
        reminders.push(
            "**4-Surface Documentation Check:** this PR modifies `crates/`, `rules/`, or `integrations/agent-pack/` without updating `docs/`, `site/`, or `README.md`. Please evaluate all 4 documentation surfaces in `## Documentation & Knowledge Impact` or record an explicit `N/A — <reason>` justification.".to_string(),
        );
    }

    GuardrailReport {
        size_label,
        net_lines,
        counted_files,
        excluded_files,
        closed_issues,
        reminders,
    }
}

fn render_comment_markdown(report: &GuardrailReport) -> String {
    if report.reminders.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    let _ = writeln!(out, "{MARKER}");
    let _ = writeln!(
        out,
        "### Automated Atomic-Scope & Documentation Guardrails (Non-Blocking)"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Applied **`{}`** (`{}` net lines across `{}` counted file(s); `{}` generated/lockfile/corpus/asset file(s) excluded).",
        report.size_label, report.net_lines, report.counted_files, report.excluded_files
    );
    let _ = writeln!(out);
    for reminder in &report.reminders {
        let _ = writeln!(out, "- {reminder}");
    }
    out
}

fn render_summary_markdown(report: &GuardrailReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "### PR Size & Atomic-Scope Guardrails");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Label | Net Lines | Counted Files | Excluded Files | Closed Issues | Reminders |"
    );
    let _ = writeln!(out, "| :--- | ---: | ---: | ---: | ---: | ---: |");
    let _ = writeln!(
        out,
        "| `{}` | {} | {} | {} | {} | {} |",
        report.size_label,
        report.net_lines,
        report.counted_files,
        report.excluded_files,
        report.closed_issues.len(),
        report.reminders.len()
    );
    if !report.reminders.is_empty() {
        let _ = writeln!(out);
        for reminder in &report.reminders {
            let _ = writeln!(out, "- {reminder}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        PrFileDelta, classify_size_label, evaluate_guardrails, extract_closed_issues,
        has_substantive_na_justification, is_excluded_from_size, parse_pr_files_json,
        render_comment_markdown, render_summary_markdown, run,
    };
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempCleanup(PathBuf);
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mk_tmp(prefix: &str) -> Result<PathBuf, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    #[test]
    fn exclusions_and_size_buckets_match_policy() {
        for excluded in [
            "Cargo.lock",
            "fuzz/Cargo.lock",
            "web/package-lock.json",
            "testdata/corpus/py/safe.py",
            "fuzz/corpus/fuzz_lsp_and_mcp/malformed_lsp_frames",
            "CLAUDE.md",
            ".claude/agents/dev.md",
            ".cursor/rules/a.mdc",
            ".vscode/mcp.json",
            ".github/agents/dev.agent.md",
            ".github/copilot-instructions.md",
            "crates/uirapia-cli/assets/agent-pack/s/SKILL.md",
            "site/assets/fonts/font.woff2",
            "docs/assets/trust-boundaries.svg",
            "banner.PNG",
        ] {
            assert!(
                is_excluded_from_size(excluded),
                "expected exclude: {excluded}"
            );
        }
        for counted in [
            "crates/uirapia-core/src/lib.rs",
            "rules/sast/py.yaml",
            "integrations/agent-pack/skills/s/SKILL.md",
            ".github/workflows/pr-guardrails.yml",
            "docs/reference/cli.md",
        ] {
            assert!(!is_excluded_from_size(counted), "expected count: {counted}");
        }
        assert_eq!(classify_size_label(0), "size/XS");
        assert_eq!(classify_size_label(29), "size/XS");
        assert_eq!(classify_size_label(30), "size/S");
        assert_eq!(classify_size_label(99), "size/S");
        assert_eq!(classify_size_label(100), "size/M");
        assert_eq!(classify_size_label(399), "size/M");
        assert_eq!(classify_size_label(400), "size/L");
        assert_eq!(classify_size_label(999), "size/L");
        assert_eq!(classify_size_label(1000), "size/XL");
    }

    #[test]
    fn parse_pr_files_json_handles_single_and_paginated_arrays() -> Result<(), String> {
        let single = r#"[{"filename":"crates/a.rs","additions":12,"deletions":3,"status":"modified","patch":"{\"k\":1}"}]"#;
        let parsed = parse_pr_files_json(single)?;
        assert_eq!(
            parsed,
            vec![PrFileDelta {
                filename: "crates/a.rs".to_string(),
                additions: 12,
                deletions: 3,
            }]
        );
        let paginated = r#"[{"filename":"a.rs","additions":1,"deletions":2}][{"filename":"b.rs","additions":3,"deletions":4}]"#;
        let both = parse_pr_files_json(paginated)?;
        assert_eq!(both.len(), 2);
        assert!(parse_pr_files_json("{}").is_err());
        assert!(parse_pr_files_json(r#"[{"additions":1}]"#).is_err());
        Ok(())
    }

    #[test]
    fn guardrails_detect_large_diff_multi_close_and_missing_docs_with_exemptions() {
        assert_eq!(
            extract_closed_issues(
                "<!-- Closes #1 -->\n```md\nFixes #2\n```\nCloses #10\nFixes fike/uirapia#20\n"
            ),
            vec![10, 20]
        );
        assert!(!has_substantive_na_justification(
            "## Documentation & Knowledge Impact\n- **Updated Docs:** `N/A — <reason>`\n"
        ));
        assert!(has_substantive_na_justification(
            "## Documentation & Knowledge Impact\n- **rustdoc:** N/A — internal CI workflow only.\n"
        ));

        let files = vec![
            PrFileDelta {
                filename: "crates/uirapia-core/src/lib.rs".to_string(),
                additions: 300,
                deletions: 150,
            },
            PrFileDelta {
                filename: "Cargo.lock".to_string(),
                additions: 900,
                deletions: 100,
            },
        ];
        let flagged = evaluate_guardrails(
            &files,
            "Closes #10\nFixes #11\n## Documentation & Knowledge Impact\n- `N/A — <reason>`\n",
        );
        assert_eq!(flagged.size_label, "size/L");
        assert_eq!(flagged.net_lines, 450);
        assert_eq!(flagged.counted_files, 1);
        assert_eq!(flagged.excluded_files, 1);
        assert_eq!(flagged.reminders.len(), 3);
        let comment = render_comment_markdown(&flagged);
        assert!(comment.starts_with("<!-- uirapia-pr-guardrails -->"));
        assert!(render_summary_markdown(&flagged).contains("`size/L`"));

        let exempt = evaluate_guardrails(
            &[PrFileDelta {
                filename: "crates/uirapia-core/src/lib.rs".to_string(),
                additions: 20,
                deletions: 5,
            }],
            "Closes #10\nCloses #11\nShared root cause in parser.\n## Documentation & Knowledge Impact\n- N/A — internal bugfix with no public API changes.\n",
        );
        assert_eq!(exempt.size_label, "size/XS");
        assert_eq!(exempt.reminders, Vec::<String>::new());
        assert_eq!(render_comment_markdown(&exempt), "");
    }

    #[test]
    fn cli_run_writes_outputs_and_rejects_bad_args() -> Result<(), String> {
        let dir = mk_tmp("uirapia-pr-guard")?;
        let _cleanup = TempCleanup(dir.clone());
        let files_json = dir.join("files.json");
        let body_md = dir.join("body.md");
        let out_label = dir.join("label.txt");
        let out_comment = dir.join("comment.md");
        let out_summary = dir.join("summary.md");
        fs::write(
            &files_json,
            r#"[{"filename":"Cargo.lock","additions":500,"deletions":500},{"filename":"docs/a.md","additions":10,"deletions":2}]"#,
        )
        .map_err(|e| e.to_string())?;
        fs::write(&body_md, "Closes #164\n").map_err(|e| e.to_string())?;

        run(&[
            "pr-guardrails".to_string(),
            "--files-json".to_string(),
            files_json.display().to_string(),
            "--body-file".to_string(),
            body_md.display().to_string(),
            "--out-label".to_string(),
            out_label.display().to_string(),
            "--out-comment".to_string(),
            out_comment.display().to_string(),
            "--out-summary".to_string(),
            out_summary.display().to_string(),
        ])?;
        assert_eq!(
            fs::read_to_string(&out_label).map_err(|e| e.to_string())?,
            "size/XS\n"
        );
        assert_eq!(
            fs::read_to_string(&out_comment).map_err(|e| e.to_string())?,
            ""
        );
        assert!(
            fs::read_to_string(&out_summary)
                .map_err(|e| e.to_string())?
                .contains("`size/XS`")
        );
        assert!(run(&["pr-guardrails".to_string()]).is_err());
        assert!(
            run(&[
                "pr-guardrails".to_string(),
                "--bogus".to_string(),
                "1".to_string()
            ])
            .is_err()
        );
        Ok(())
    }
}
