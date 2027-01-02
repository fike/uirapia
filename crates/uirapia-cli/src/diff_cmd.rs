// SPDX-License-Identifier: Apache-2.0

//! Offline OASIS SARIF 2.1.0 snapshot delta comparator (`uirapia diff <OLD.sarif> <NEW.sarif>`).

use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::Serialize;
use uirapia_core::{
    Finding, MAX_SARIF_INPUT_BYTES, Severity, read_bounded_regular_file, sanitize_terminal_text,
};
use uirapia_sarif::{
    SarifDiffReport, SarifLog, diff_sarif_logs, parse_sarif_json, to_sarif_json_pretty,
};

use crate::cli_args::{
    ColorChoice, format_invalid_value, format_unknown_option, has_help_flag, reject_inline_value,
    split_option_arg,
};
use crate::io_out::{OutputDest, write_rendered_output};
use crate::{CliError, VERSION, format_severity_badge, write_help, write_text_report_with_chains};

const DIFF_VALUE_FLAGS: &[&str] = &["--format", "-f", "--fail-on", "--output", "-o", "--color"];

pub(crate) const DIFF_KNOWN_FLAGS: &[&str] = &[
    "--format",
    "-f",
    "--fail-on",
    "--include-resolved",
    "--output",
    "-o",
    "--color",
    "--help",
    "-h",
];

const DIFF_USAGE: &str = "\
Compare two OASIS SARIF 2.1.0 snapshots offline and gate on newly introduced findings.

USAGE:
    uirapia diff [OPTIONS] <OLD.sarif> <NEW.sarif>

OPTIONS:
    -f, --format <FORMAT>      Output format: text, json, or sarif (default: text)
    --fail-on <SEVERITY>       Exit 1 if new findings >= info|low|medium|high|critical (default: high)
    --include-resolved         Include resolved findings in text or json output
    -o, --output <FILE|->      Write output to <FILE> or `-` for stdout
    --color <auto|always|never>  Control ANSI colors in text output (default: auto)
    -h, --help                 Print this help message
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffFormat {
    Text,
    Json,
    Sarif,
}

impl DiffFormat {
    fn parse(raw: &str) -> Result<Self, CliError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "sarif" => Ok(Self::Sarif),
            _ => Err(CliError::Usage(format_invalid_value(
                "--format",
                raw,
                &["text", "json", "sarif"],
            ))),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct DiffArgs {
    old_path: PathBuf,
    new_path: PathBuf,
    fmt: DiffFormat,
    fail_on: Severity,
    include_resolved: bool,
    output: OutputDest,
    color: ColorChoice,
}

#[derive(Debug, Serialize)]
struct DiffJsonReport<'a> {
    unchanged_count: usize,
    new_count: usize,
    resolved_count: usize,
    new_findings: &'a [Finding],
    #[serde(skip_serializing_if = "Option::is_none")]
    resolved_findings: Option<&'a [Finding]>,
}

fn take_next_value<'a>(
    iter: &mut std::slice::Iter<'a, String>,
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

fn parse_diff_args(args: &[String]) -> Result<DiffArgs, CliError> {
    let mut paths: Vec<PathBuf> = Vec::with_capacity(2);
    let mut fmt = DiffFormat::Text;
    let mut fail_on = Severity::High;
    let mut include_resolved = false;
    let mut output = OutputDest::Stdout;
    let mut color = ColorChoice::Auto;
    let mut after_double_dash = false;
    let mut arg_iter = args.iter();

    while let Some(arg) = arg_iter.next() {
        if after_double_dash {
            paths.push(PathBuf::from(arg));
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            continue;
        }
        let (flag, inline) = split_option_arg(arg);
        match flag {
            "--format" | "-f" => {
                let val =
                    take_next_value(&mut arg_iter, inline, "--format", "text, json, or sarif")?;
                fmt = DiffFormat::parse(val)?;
            }
            "--fail-on" => {
                let val = take_next_value(
                    &mut arg_iter,
                    inline,
                    "--fail-on",
                    "info, low, medium, high, or critical",
                )?;
                fail_on = Severity::parse(val).ok_or_else(|| {
                    CliError::Usage(format_invalid_value(
                        "--fail-on",
                        val,
                        &["info", "low", "medium", "high", "critical"],
                    ))
                })?;
            }
            "--include-resolved" => {
                reject_inline_value(flag, inline)?;
                include_resolved = true;
            }
            "--output" | "-o" => {
                let val = take_next_value(&mut arg_iter, inline, "--output", "a file path or `-`")?;
                output = OutputDest::from_option(Some(val))?;
            }
            "--color" => {
                let val =
                    take_next_value(&mut arg_iter, inline, "--color", "auto, always, or never")?;
                color = ColorChoice::parse(val)?;
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(CliError::Usage(format_unknown_option(
                    "diff flag",
                    other,
                    DIFF_KNOWN_FLAGS,
                )));
            }
            _ => paths.push(PathBuf::from(arg)),
        }
    }

    let mut iter = paths.into_iter();
    let (Some(old_path), Some(new_path)) = (iter.next(), iter.next()) else {
        return Err(CliError::Usage(
            "diff requires exactly two SARIF file paths: <OLD.sarif> <NEW.sarif>".to_string(),
        ));
    };
    if let Some(extra) = iter.next() {
        return Err(CliError::Usage(format!(
            "unexpected extra argument `{}` (diff expects <OLD.sarif> <NEW.sarif>)",
            extra.to_string_lossy()
        )));
    }
    Ok(DiffArgs {
        old_path,
        new_path,
        fmt,
        fail_on,
        include_resolved,
        output,
        color,
    })
}

fn read_sarif_file(path: &Path) -> Result<SarifLog, CliError> {
    let bytes = read_bounded_regular_file(path, MAX_SARIF_INPUT_BYTES, true).map_err(|err| {
        CliError::Usage(format!(
            "failed reading SARIF `{}`: {err}",
            path.to_string_lossy()
        ))
    })?;
    let raw = String::from_utf8(bytes).map_err(|err| {
        CliError::Usage(format!(
            "failed reading SARIF `{}` as UTF-8: {err}",
            path.to_string_lossy()
        ))
    })?;
    parse_sarif_json(&raw).map_err(|err| {
        CliError::Usage(format!(
            "failed parsing SARIF `{}`: {err}",
            path.to_string_lossy()
        ))
    })
}

fn render_diff_text(
    report: &SarifDiffReport,
    include_resolved: bool,
    color: bool,
) -> Result<String, CliError> {
    let mut buf = Vec::new();
    write_text_report_with_chains(&report.new_findings, &[], &mut buf, color)
        .map_err(|e| CliError::Engine(e.to_string()))?;
    let mut text = String::from_utf8(buf).map_err(|e| CliError::Engine(e.to_string()))?;
    if include_resolved && !report.resolved_findings.is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        let _ = writeln!(
            text,
            "Resolved Findings ({}):",
            report.resolved_findings.len()
        );
        for f in &report.resolved_findings {
            let badge = format_severity_badge(f.severity, color);
            let rule_id = sanitize_terminal_text(&f.rule_id);
            let cwe_str = f.cwe.map_or_else(String::new, |c| format!(" ({c})"));
            let path = sanitize_terminal_text(&f.path.to_string_lossy());
            let message = sanitize_terminal_text(&f.message);
            let _ = writeln!(
                text,
                "[-] {badge} {rule_id}{cwe_str} {path}:{}:{} — {message}",
                f.start.line, f.start.column
            );
        }
    }
    Ok(text)
}

fn render_diff_json(report: &SarifDiffReport, include_resolved: bool) -> Result<String, CliError> {
    let payload = DiffJsonReport {
        unchanged_count: report.unchanged_count,
        new_count: report.new_findings.len(),
        resolved_count: report.resolved_findings.len(),
        new_findings: &report.new_findings,
        resolved_findings: include_resolved.then_some(report.resolved_findings.as_slice()),
    };
    serde_json::to_string_pretty(&payload).map_err(|e| CliError::Engine(format!("JSON error: {e}")))
}

pub(crate) fn cmd_diff(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, DIFF_VALUE_FLAGS) {
        return write_help(DIFF_USAGE);
    }
    let parsed = parse_diff_args(args)?;
    let old_log = read_sarif_file(&parsed.old_path)?;
    let new_log = read_sarif_file(&parsed.new_path)?;
    let report = diff_sarif_logs(&old_log, &new_log, VERSION);

    let use_color = parsed
        .color
        .should_color(matches!(parsed.output, OutputDest::Stdout));
    match parsed.fmt {
        DiffFormat::Text => {
            let rendered = render_diff_text(&report, parsed.include_resolved, use_color)?;
            write_rendered_output(&parsed.output, &rendered, false)?;
        }
        DiffFormat::Json => {
            let json = render_diff_json(&report, parsed.include_resolved)?;
            write_rendered_output(&parsed.output, &json, true)?;
        }
        DiffFormat::Sarif => {
            let json = to_sarif_json_pretty(&report.new_log).map_err(CliError::Engine)?;
            write_rendered_output(&parsed.output, &json, true)?;
        }
    }

    let blocking = report
        .new_findings
        .iter()
        .filter(|f| f.severity >= parsed.fail_on)
        .count();
    let _ = writeln!(
        io::stderr(),
        "uirapia diff: {} new, {} resolved, {} unchanged ({blocking} >= {})",
        report.new_findings.len(),
        report.resolved_findings.len(),
        report.unchanged_count,
        parsed.fail_on
    );

    if blocking > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uirapia_core::{Confidence, CweId, EngineKind, SourcePosition};
    use uirapia_sarif::findings_to_sarif;

    fn owned(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parse_diff_args_supports_flags_inline_values_and_double_dash() {
        let parsed = parse_diff_args(&owned(&[
            "--format=JSON",
            "--fail-on=critical",
            "--include-resolved",
            "-o=out.json",
            "--color=never",
            "--",
            "-old.sarif",
            "new.sarif",
        ]))
        .ok();
        assert_eq!(
            parsed,
            Some(DiffArgs {
                old_path: PathBuf::from("-old.sarif"),
                new_path: PathBuf::from("new.sarif"),
                fmt: DiffFormat::Json,
                fail_on: Severity::Critical,
                include_resolved: true,
                output: OutputDest::File(PathBuf::from("out.json")),
                color: ColorChoice::Never,
            })
        );

        let sarif_sep = parse_diff_args(&owned(&[
            "-f",
            "sarif",
            "--fail-on",
            "low",
            "--output",
            "-",
            "--color",
            "always",
            "a.sarif",
            "-",
        ]))
        .ok();
        assert_eq!(
            sarif_sep,
            Some(DiffArgs {
                old_path: PathBuf::from("a.sarif"),
                new_path: PathBuf::from("-"),
                fmt: DiffFormat::Sarif,
                fail_on: Severity::Low,
                include_resolved: false,
                output: OutputDest::Stdout,
                color: ColorChoice::Always,
            })
        );

        assert_eq!(DiffFormat::parse("text").ok(), Some(DiffFormat::Text));
        assert!(matches!(
            parse_diff_args(&owned(&["only-one.sarif"])).err(),
            Some(CliError::Usage(m)) if m.contains("exactly two")
        ));
        assert!(matches!(
            parse_diff_args(&owned(&["a", "b", "c"])).err(),
            Some(CliError::Usage(m)) if m.contains("extra argument")
        ));
        assert!(matches!(
            parse_diff_args(&owned(&["--include-resolved=true", "a", "b"])).err(),
            Some(CliError::Usage(m)) if m.contains("does not take a value")
        ));
        assert!(matches!(
            parse_diff_args(&owned(&["--format", "yaml", "a", "b"])).err(),
            Some(CliError::Usage(m)) if m.contains("--format")
        ));
        assert!(matches!(
            parse_diff_args(&owned(&["--fail-on", "urgent", "a", "b"])).err(),
            Some(CliError::Usage(m)) if m.contains("--fail-on")
        ));
        assert!(matches!(
            parse_diff_args(&owned(&["--color", "neon", "a", "b"])).err(),
            Some(CliError::Usage(m)) if m.contains("--color")
        ));
        assert!(matches!(
            parse_diff_args(&owned(&["--fomat", "json", "a", "b"])).err(),
            Some(CliError::Usage(m)) if m.contains("did you mean")
        ));
    }

    #[test]
    fn render_diff_text_and_json_cover_resolved_and_sanitization() {
        let mut old_f = Finding::new(
            "UIRAPIA-PY-001".to_string(),
            EngineKind::Sast,
            Severity::Medium,
            Confidence::High,
            "old\x1b[31m msg".to_string(),
            PathBuf::from("old.py"),
            SourcePosition::one(),
            "1".repeat(64),
        );
        old_f.cwe = CweId::new(78);
        let new_f = Finding::new(
            "UIRAPIA-JS-001".to_string(),
            EngineKind::Sast,
            Severity::High,
            Confidence::High,
            "new msg".to_string(),
            PathBuf::from("new.js"),
            SourcePosition::one(),
            "2".repeat(64),
        );
        let old_log = findings_to_sarif(&[old_f], &[], VERSION);
        let new_log = findings_to_sarif(&[new_f], &[], VERSION);
        let report = diff_sarif_logs(&old_log, &new_log, VERSION);

        let text_no_res = render_diff_text(&report, false, false)
            .ok()
            .unwrap_or_default();
        assert!(text_no_res.contains("UIRAPIA-JS-001"));
        assert!(!text_no_res.contains("Resolved Findings"));

        let text_with_res = render_diff_text(&report, true, false)
            .ok()
            .unwrap_or_default();
        assert!(text_with_res.contains("Resolved Findings (1):"));
        assert!(text_with_res.contains("[-] [MEDIUM] UIRAPIA-PY-001 (CWE-78) old.py:1:1"));
        assert!(!text_with_res.contains('\x1b'));

        let empty_new = diff_sarif_logs(&old_log, &findings_to_sarif(&[], &[], VERSION), VERSION);
        let resolved_only_text = render_diff_text(&empty_new, true, false)
            .ok()
            .unwrap_or_default();
        assert!(resolved_only_text.starts_with("Resolved Findings (1):"));

        let json_no_res = render_diff_json(&report, false).ok().unwrap_or_default();
        assert!(!json_no_res.contains("\"resolved_findings\""));
        assert!(json_no_res.contains("\"resolved_count\": 1"));

        let json_with_res = render_diff_json(&report, true).ok().unwrap_or_default();
        assert!(json_with_res.contains("\"resolved_findings\""));
    }
}
