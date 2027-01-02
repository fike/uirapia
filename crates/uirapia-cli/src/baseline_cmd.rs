// SPDX-License-Identifier: Apache-2.0

//! Offline `uirapia baseline audit` subcommand for detecting and optionally pruning orphaned
//! entries in `.uirapia-baseline.json` or `OpenVEX v0.2.0` documents.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::Serialize;
use serde_json::Value;
use uirapia_core::{
    Baseline, BaselineAuditResult, BaselineEntry, CoreError, Finding, MAX_BASELINE_BYTES,
    current_utc_rfc3339, discover_workspace_root, read_bounded_regular_file,
    safe_write_file_atomic_no_symlink, sanitize_snippet, sanitize_terminal_text,
};

use crate::cli_args::{
    ColorChoice, TextOrJsonFormat, format_unknown_option, has_help_flag, reject_inline_value,
    split_option_arg,
};
use crate::io_out::{OutputDest, write_rendered_output};
use crate::scan_engine::{ScanInvocation, execute_scan};
use crate::workspace_ctx::DEFAULT_BASELINE_FILENAME;
use crate::{CliError, write_help};

const BASELINE_SUBCOMMANDS: &[&str] = &["audit", "help"];

pub(crate) const BASELINE_AUDIT_KNOWN_FLAGS: &[&str] = &[
    "--baseline",
    "--advisory-db",
    "--rules",
    "--format",
    "-f",
    "--prune",
    "--output",
    "-o",
    "--color",
    "--help",
    "-h",
];

const BASELINE_AUDIT_VALUE_FLAGS: &[&str] = &[
    "--baseline",
    "--advisory-db",
    "--rules",
    "--format",
    "-f",
    "--output",
    "-o",
    "--color",
];

pub(crate) const BASELINE_USAGE: &str = "\
Inspect and prune orphaned baseline or OpenVEX suppressions against live scan findings.

USAGE:
    uirapia baseline <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
    audit [PATH] [OPTIONS]     Report matched vs. orphaned suppressions (read-only unless --prune)

OPTIONS:
    -h, --help                 Print this help message
";

pub(crate) const BASELINE_AUDIT_USAGE: &str = "\
Compare `.uirapia-baseline.json` or OpenVEX v0.2.0 entries against live scan findings.

USAGE:
    uirapia baseline audit [PATH] [OPTIONS]

OPTIONS:
    --baseline <FILE>          Explicit baseline or OpenVEX JSON file (default: <ws>/.uirapia-baseline.json)
    --advisory-db <FILE>       Load a custom offline OSV advisory JSON database
    --rules <PATH>             Load declarative YAML custom SAST rules (repeatable)
    -f, --format <FORMAT>      Output format: text or json (default: text)
    --prune                    Atomically remove orphaned entries/statements in place
    -o, --output <FILE|->      Write report to FILE atomically, or `-` for stdout
    --color <MODE>             ANSI color mode: auto, always, or never (default: auto)
    -h, --help                 Print this help message
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BaselineFileFormat {
    Baseline,
    OpenVex,
}

impl BaselineFileFormat {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::OpenVex => "openvex",
        }
    }
}

#[derive(Debug)]
struct BaselineAuditArgs {
    target: PathBuf,
    baseline_path: Option<PathBuf>,
    advisory_db_path: Option<PathBuf>,
    custom_rule_paths: Vec<PathBuf>,
    format: TextOrJsonFormat,
    prune: bool,
    output: OutputDest,
    color: ColorChoice,
}

impl Default for BaselineAuditArgs {
    fn default() -> Self {
        Self {
            target: PathBuf::from("."),
            baseline_path: None,
            advisory_db_path: None,
            custom_rule_paths: Vec::new(),
            format: TextOrJsonFormat::Text,
            prune: false,
            output: OutputDest::Stdout,
            color: ColorChoice::Auto,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct AuditItemRecord {
    index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
    rule_id: String,
    status: String,
    justification: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    products: Vec<String>,
}

#[derive(Debug, Serialize)]
struct BaselineAuditReport {
    baseline_path: String,
    format: &'static str,
    total_entries: usize,
    matched_count: usize,
    orphaned_count: usize,
    pruned: bool,
    pruned_count: usize,
    matched: Vec<AuditItemRecord>,
    orphaned: Vec<AuditItemRecord>,
}

fn next_flag_value<'a>(
    iter: &mut impl Iterator<Item = &'a String>,
    inline: Option<&'a str>,
    flag: &str,
    expected: &str,
) -> Result<&'a str, CliError> {
    if let Some(val) = inline {
        return Ok(val);
    }
    iter.next()
        .map(String::as_str)
        .ok_or_else(|| CliError::Usage(format!("{flag} requires {expected}")))
}

fn parse_baseline_audit_args(args: &[String]) -> Result<BaselineAuditArgs, CliError> {
    let mut parsed = BaselineAuditArgs::default();
    let mut target_set = false;
    let mut positional_only = false;
    let mut iter = args.iter();

    while let Some(arg) = iter.next() {
        if !positional_only && arg == "--" {
            positional_only = true;
            continue;
        }
        if !positional_only && arg.starts_with('-') && arg != "-" {
            let (flag, inline) = split_option_arg(arg);
            match flag {
                "--baseline" => {
                    let val = next_flag_value(&mut iter, inline, "--baseline", "a file path")?;
                    parsed.baseline_path = Some(PathBuf::from(val));
                }
                "--advisory-db" => {
                    let val = next_flag_value(&mut iter, inline, "--advisory-db", "a file path")?;
                    parsed.advisory_db_path = Some(PathBuf::from(val));
                }
                "--rules" => {
                    let val = next_flag_value(&mut iter, inline, "--rules", "a file or dir path")?;
                    parsed.custom_rule_paths.push(PathBuf::from(val));
                }
                "--format" | "-f" => {
                    let val = next_flag_value(&mut iter, inline, flag, "text or json")?;
                    parsed.format = TextOrJsonFormat::parse(flag, val)?;
                }
                "--prune" => {
                    reject_inline_value("--prune", inline)?;
                    parsed.prune = true;
                }
                "--output" | "-o" => {
                    let val = next_flag_value(&mut iter, inline, flag, "a file path or `-`")?;
                    parsed.output = OutputDest::from_option(Some(val))?;
                }
                "--color" => {
                    let val = next_flag_value(&mut iter, inline, "--color", "auto|always|never")?;
                    parsed.color = ColorChoice::parse(val)?;
                }
                unknown => {
                    return Err(CliError::Usage(format_unknown_option(
                        "flag",
                        unknown,
                        BASELINE_AUDIT_KNOWN_FLAGS,
                    )));
                }
            }
            continue;
        }
        if target_set {
            return Err(CliError::Usage(format!(
                "unexpected positional argument `{arg}` for `uirapia baseline audit`"
            )));
        }
        parsed.target = PathBuf::from(arg);
        target_set = true;
    }
    Ok(parsed)
}

fn resolve_audit_baseline_path(target: &Path, explicit: Option<&Path>) -> PathBuf {
    if let Some(path) = explicit {
        return path.to_path_buf();
    }
    let anchor = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let dir = if anchor.is_dir() {
        anchor
    } else {
        anchor
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
    };
    discover_workspace_root(&dir).join(DEFAULT_BASELINE_FILENAME)
}

fn load_validated_baseline(path: &Path) -> Result<(BaselineFileFormat, Value, Baseline), CliError> {
    let bytes =
        read_bounded_regular_file(path, MAX_BASELINE_BYTES, true).map_err(|err| match err {
            CoreError::SymlinkRejected(_) => CliError::Usage(format!(
                "refusing symlinked baseline file `{}`",
                path.display()
            )),
            other => CliError::Usage(format!(
                "failed reading baseline `{}`: {other}",
                path.display()
            )),
        })?;
    let raw = String::from_utf8(bytes).map_err(|err| {
        CliError::Usage(format!(
            "baseline `{}` is not valid UTF-8: {err}",
            path.display()
        ))
    })?;
    let root: Value = serde_json::from_str(&raw).map_err(|err| {
        CliError::Usage(format!("invalid baseline JSON `{}`: {err}", path.display()))
    })?;
    let format = if root.get("statements").and_then(Value::as_array).is_some() {
        BaselineFileFormat::OpenVex
    } else {
        BaselineFileFormat::Baseline
    };
    let baseline = Baseline::from_json_value(root.clone()).map_err(|err| {
        CliError::Usage(format!("invalid baseline JSON `{}`: {err}", path.display()))
    })?;
    Ok((format, root, baseline))
}

fn collect_statement_products(stmt: &Value) -> Vec<String> {
    let mut products = Vec::new();
    let Some(arr) = stmt.get("products").and_then(Value::as_array) else {
        return products;
    };
    for prod in arr {
        if let Some(id_str) = prod.get("@id").and_then(Value::as_str) {
            products.push(sanitize_snippet(id_str));
        } else if let Some(purl_str) = prod.pointer("/identifiers/purl").and_then(Value::as_str) {
            products.push(sanitize_snippet(purl_str));
        }
    }
    products
}

fn build_audit_records(
    format: BaselineFileFormat,
    root: &Value,
    baseline: &Baseline,
    audit: &BaselineAuditResult,
) -> (Vec<AuditItemRecord>, Vec<AuditItemRecord>) {
    let mut matched = Vec::new();
    let mut orphaned = Vec::new();

    match format {
        BaselineFileFormat::Baseline => {
            for (idx, entry) in baseline.entries.iter().enumerate() {
                let rec = AuditItemRecord {
                    index: idx,
                    fingerprint: Some(sanitize_snippet(&entry.fingerprint)),
                    rule_id: sanitize_snippet(&entry.rule_id),
                    status: sanitize_snippet(&entry.status),
                    justification: sanitize_snippet(&entry.justification),
                    products: Vec::new(),
                };
                if audit.matched_entry_indices.contains(&idx) {
                    matched.push(rec);
                } else {
                    orphaned.push(rec);
                }
            }
        }
        BaselineFileFormat::OpenVex => {
            let statements = root
                .get("statements")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            for (idx, stmt) in statements.iter().enumerate() {
                let rule_id = stmt
                    .pointer("/vulnerability/name")
                    .and_then(Value::as_str)
                    .unwrap_or("UIRAPIA-OPENVEX");
                let status = stmt.get("status").and_then(Value::as_str).unwrap_or("");
                let note = [
                    "justification",
                    "impact_statement",
                    "status_notes",
                    "action_statement",
                ]
                .into_iter()
                .filter_map(|k| stmt.get(k).and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join(" | ");
                let fp = uirapia_core::extract_uirapia_fingerprint(&note);
                let rec = AuditItemRecord {
                    index: idx,
                    fingerprint: fp,
                    rule_id: sanitize_snippet(rule_id),
                    status: sanitize_snippet(status),
                    justification: sanitize_snippet(&note),
                    products: collect_statement_products(stmt),
                };
                if audit.is_statement_matched(idx) {
                    matched.push(rec);
                } else {
                    orphaned.push(rec);
                }
            }
        }
    }
    (matched, orphaned)
}

fn prune_baseline_file(
    path: &Path,
    format: BaselineFileFormat,
    root: &Value,
    baseline: &Baseline,
    audit: &BaselineAuditResult,
) -> Result<(), CliError> {
    let serialized = match format {
        BaselineFileFormat::Baseline => {
            let kept: Vec<BaselineEntry> = audit
                .matched_entry_indices
                .iter()
                .filter_map(|&idx| baseline.entries.get(idx).cloned())
                .collect();
            let pruned = Baseline::new(kept, Vec::new());
            serde_json::to_string_pretty(&pruned)
                .map_err(|err| CliError::Engine(format!("failed serializing baseline: {err}")))?
        }
        BaselineFileFormat::OpenVex => {
            let mut doc = root.clone();
            if let Some(obj) = doc.as_object_mut() {
                if let Some(stmts) = obj.get("statements").and_then(Value::as_array) {
                    let kept: Vec<Value> = stmts
                        .iter()
                        .enumerate()
                        .filter(|(idx, _)| audit.is_statement_matched(*idx))
                        .map(|(_, val)| val.clone())
                        .collect();
                    obj.insert("statements".to_string(), Value::Array(kept));
                }
                if let Some(ver) = obj.get("version").and_then(Value::as_u64) {
                    obj.insert(
                        "version".to_string(),
                        Value::Number(ver.saturating_add(1).into()),
                    );
                }
                obj.insert(
                    "timestamp".to_string(),
                    Value::String(current_utc_rfc3339()),
                );
            }
            serde_json::to_string_pretty(&doc)
                .map_err(|err| CliError::Engine(format!("failed serializing OpenVEX: {err}")))?
        }
    };
    let mut payload = serialized;
    payload.push('\n');
    safe_write_file_atomic_no_symlink(path, payload.as_bytes()).map_err(|err| match err {
        CoreError::SymlinkRejected(_) | CoreError::PathPolicy(_) | CoreError::InvalidInput(_) => {
            CliError::Usage(err.to_string())
        }
        other => CliError::Engine(other.to_string()),
    })
}

fn render_audit_text(report: &BaselineAuditReport, use_color: bool) -> String {
    let mut out = String::new();
    for item in &report.orphaned {
        let badge = if use_color {
            "\x1b[33mORPHANED\x1b[0m"
        } else {
            "ORPHANED"
        };
        let target_id = if let Some(fp) = &item.fingerprint {
            fp.as_str()
        } else if !item.products.is_empty() {
            item.products.first().map_or("", String::as_str)
        } else {
            "-"
        };
        let _ = writeln!(
            out,
            "{badge} [#{}] {} ({}) {} -- {}",
            item.index,
            sanitize_terminal_text(&item.rule_id),
            sanitize_terminal_text(&item.status),
            sanitize_terminal_text(target_id),
            sanitize_terminal_text(&item.justification)
        );
    }
    out
}

fn cmd_baseline_audit(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, BASELINE_AUDIT_VALUE_FLAGS) {
        return write_help(BASELINE_AUDIT_USAGE);
    }
    let parsed = parse_baseline_audit_args(args)?;
    let baseline_path =
        resolve_audit_baseline_path(&parsed.target, parsed.baseline_path.as_deref());
    let (format, root, baseline) = load_validated_baseline(&baseline_path)?;

    let scan_report = execute_scan(&ScanInvocation {
        target: parsed.target,
        advisory_db_path: parsed.advisory_db_path,
        custom_rule_paths: parsed.custom_rule_paths,
        ..Default::default()
    })
    .map_err(|err| match err {
        crate::ScanError::ConfigOrInput(msg) => CliError::Usage(msg),
        crate::ScanError::Engine(msg) => CliError::Engine(msg),
    })?;

    let mut live_findings: Vec<Finding> = scan_report.findings;
    live_findings.extend(
        scan_report
            .suppressed_findings
            .into_iter()
            .map(|sup| sup.finding),
    );
    let audit = baseline.audit_against_findings(&live_findings);
    let (matched, orphaned) = build_audit_records(format, &root, &baseline, &audit);

    let pruned = parsed.prune && !orphaned.is_empty();
    let pruned_count = if pruned {
        prune_baseline_file(&baseline_path, format, &root, &baseline, &audit)?;
        orphaned.len()
    } else {
        0
    };

    let report = BaselineAuditReport {
        baseline_path: sanitize_terminal_text(&baseline_path.display().to_string()),
        format: format.as_str(),
        total_entries: matched.len() + orphaned.len(),
        matched_count: matched.len(),
        orphaned_count: orphaned.len(),
        pruned,
        pruned_count,
        matched,
        orphaned,
    };

    let rendered = match parsed.format {
        TextOrJsonFormat::Json => {
            let mut json = serde_json::to_string_pretty(&report)
                .map_err(|err| CliError::Engine(format!("failed serializing audit JSON: {err}")))?;
            json.push('\n');
            json
        }
        TextOrJsonFormat::Text => {
            let use_color = parsed.color.should_color(parsed.output.is_stdout());
            render_audit_text(&report, use_color)
        }
    };
    write_rendered_output(&parsed.output, &rendered, true)?;

    let suffix = if pruned {
        format!(", pruned {pruned_count}")
    } else if report.orphaned_count > 0 {
        " (read-only; pass --prune to remove)".to_string()
    } else {
        String::new()
    };
    let _ = writeln!(
        io::stderr(),
        "uirapia baseline audit: {} total, {} matched, {} orphaned ({} files scanned){suffix}",
        report.total_entries,
        report.matched_count,
        report.orphaned_count,
        scan_report.files_scanned
    );

    if !parsed.prune && report.orphaned_count > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

pub(crate) fn cmd_baseline(args: &[String]) -> Result<ExitCode, CliError> {
    let Some(first) = args.first().map(String::as_str) else {
        return write_help(BASELINE_USAGE);
    };
    match first {
        "-h" | "--help" => write_help(BASELINE_USAGE),
        "help" => match args.get(1).map(String::as_str) {
            None => write_help(BASELINE_USAGE),
            Some("audit") => write_help(BASELINE_AUDIT_USAGE),
            Some(unknown) => Err(CliError::Usage(format_unknown_option(
                "baseline subcommand",
                unknown,
                &["audit"],
            ))),
        },
        "audit" => cmd_baseline_audit(args.get(1..).unwrap_or(&[])),
        unknown => Err(CliError::Usage(format_unknown_option(
            "baseline subcommand",
            unknown,
            BASELINE_SUBCOMMANDS,
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parse_baseline_audit_args_supports_all_flags_inline_values_and_double_dash() {
        let parsed = parse_baseline_audit_args(&owned(&[
            "--baseline=b.json",
            "--advisory-db",
            "adv.json",
            "--rules",
            "r1.yaml",
            "--rules=r2.yaml",
            "-f=json",
            "--prune",
            "-o=out.json",
            "--color=never",
            "--",
            "-target",
        ]));
        assert!(parsed.is_ok());
        if let Ok(p) = parsed {
            assert_eq!(p.target, PathBuf::from("-target"));
            assert_eq!(p.baseline_path, Some(PathBuf::from("b.json")));
            assert_eq!(p.advisory_db_path, Some(PathBuf::from("adv.json")));
            assert_eq!(
                p.custom_rule_paths,
                vec![PathBuf::from("r1.yaml"), PathBuf::from("r2.yaml")]
            );
            assert_eq!(p.format, TextOrJsonFormat::Json);
            assert!(p.prune);
            assert_eq!(p.output, OutputDest::File(PathBuf::from("out.json")));
            assert_eq!(p.color, ColorChoice::Never);
        }

        for bad in [
            vec!["--prune=true"],
            vec!["--unknown"],
            vec!["--baseline"],
            vec!["--advisory-db"],
            vec!["--rules"],
            vec!["--format"],
            vec!["-o"],
            vec!["--color"],
            vec!["a", "b"],
        ] {
            assert!(
                parse_baseline_audit_args(&owned(&bad)).is_err(),
                "bad={bad:?}"
            );
        }
    }

    #[test]
    fn render_audit_text_handles_color_fp_product_and_sanitization() {
        let report = BaselineAuditReport {
            baseline_path: "b.json".to_string(),
            format: "openvex",
            total_entries: 3,
            matched_count: 0,
            orphaned_count: 3,
            pruned: false,
            pruned_count: 0,
            matched: Vec::new(),
            orphaned: vec![
                AuditItemRecord {
                    index: 0,
                    fingerprint: Some("a".repeat(64)),
                    rule_id: "R1\x1b[31m".to_string(),
                    status: "fixed".to_string(),
                    justification: "done".to_string(),
                    products: Vec::new(),
                },
                AuditItemRecord {
                    index: 1,
                    fingerprint: None,
                    rule_id: "CVE-2025-1".to_string(),
                    status: "not_affected".to_string(),
                    justification: "gone".to_string(),
                    products: vec!["pkg:npm/a@1.0.0".to_string()],
                },
                AuditItemRecord {
                    index: 2,
                    fingerprint: None,
                    rule_id: "CVE-2025-2".to_string(),
                    status: "not_affected".to_string(),
                    justification: "empty".to_string(),
                    products: Vec::new(),
                },
            ],
        };
        let plain = render_audit_text(&report, false);
        assert!(!plain.contains("\x1b["));
        assert!(plain.contains("ORPHANED [#0]"));
        assert!(plain.contains("pkg:npm/a@1.0.0"));
        assert!(plain.contains(") - -- empty"));
        let colored = render_audit_text(&report, true);
        assert!(colored.contains("\x1b[33mORPHANED\x1b[0m"));
    }

    #[test]
    fn cmd_baseline_help_and_unknown_subcommands() {
        assert!(cmd_baseline(&[]).is_ok());
        assert!(cmd_baseline(&owned(&["-h"])).is_ok());
        assert!(cmd_baseline(&owned(&["help"])).is_ok());
        assert!(cmd_baseline(&owned(&["help", "audit"])).is_ok());
        assert!(cmd_baseline(&owned(&["audit", "--help"])).is_ok());
        assert!(cmd_baseline(&owned(&["help", "nope"])).is_err());
        assert!(cmd_baseline(&owned(&["nope"])).is_err());
    }
}
