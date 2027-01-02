// SPDX-License-Identifier: Apache-2.0

//! Uirapia single-binary CLI (`scan`, `image`, `sbom`, `advisories`, `plugin`, `rules`, `merge`, `diff`, `doctor`, `baseline`, `mcp`, `lsp`, `init`, `completions`).
//!
//! Stream hygiene: structured outputs (`json`, `sarif`, `cyclonedx`, `openvex`, `text` report)
//! go to `stdout`; progress summaries and errors go to `stderr`; honors `NO_COLOR`, `TERM=dumb`,
//! and `--color <auto|always|never>`.

mod advisories_cmd;
mod baseline_cmd;
mod cli_args;
mod completions_cmd;
mod diff_cmd;
mod doctor_cmd;
mod image_cmd;
mod init_cmd;
mod io_out;
mod lsp_scanner;
mod mcp_backend;
mod plugin_cmd;
mod sbom_cmd;
mod scan_engine;
mod triage_vex;
mod workspace_ctx;

use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cli_args::{
    ColorChoice, TextOrJsonFormat, format_invalid_value, format_sync_hint_target,
    format_unknown_option, has_help_flag, reject_inline_value, split_option_arg, suggest_closest,
    take_value,
};
use io_out::{OutputDest, write_rendered_output, write_streamed_output};
use lsp_scanner::scan_in_memory_document_in_root;
use mcp_backend::UirapiaMcpEngine;
use scan_engine::{ScanInvocation, ScanReport, SlowFileTiming, execute_scan};
use uirapia_core::{
    EngineKind, Finding, GitHistoryMode, MAX_SARIF_INPUT_BYTES, RuleMetadata, Severity,
    SsvcDecision, UirapiaConfig, discover_workspace_root, read_bounded_regular_file,
    sanitize_terminal_text,
};
use uirapia_sarif::{
    build_cyclonedx_bom_with_policy, build_openvex_document_with_policy,
    findings_to_sarif_with_chains, merge_sarif_logs, parse_sarif_json, to_sarif_json_pretty,
};
#[cfg(test)]
use uirapia_sarif::{to_cyclonedx_json_pretty, to_openvex_json_pretty};
use workspace_ctx::{ScanError, resolve_custom_rules};

pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

pub(crate) const TOP_LEVEL_COMMANDS: &[&str] = &[
    "scan",
    "image",
    "sbom",
    "advisories",
    "plugin",
    "rules",
    "merge",
    "diff",
    "doctor",
    "baseline",
    "mcp",
    "lsp",
    "init",
    "completions",
    "version",
    "help",
];

const SCAN_VALUE_FLAGS: &[&str] = &[
    "--format",
    "-f",
    "--fail-on",
    "--fail-on-ssvc",
    "--diff",
    "--max-commits",
    "--max-line-bytes",
    "--slow-files-ms",
    "--baseline",
    "--vex",
    "--advisory-db",
    "--max-advisory-age-hours",
    "--rules",
    "--output",
    "-o",
    "--color",
];

pub(crate) const SCAN_KNOWN_FLAGS: &[&str] = &[
    "--format",
    "-f",
    "--fail-on",
    "--fail-on-ssvc",
    "--diff",
    "--git-history",
    "--max-commits",
    "--max-line-bytes",
    "--slow-files-ms",
    "--baseline",
    "--vex",
    "--ignore-vendor-vex",
    "--ignore-inline-suppressions",
    "--no-chains",
    "--advisory-db",
    "--require-fresh-advisories",
    "--max-advisory-age-hours",
    "--rules",
    "--output",
    "-o",
    "--color",
    "--help",
    "-h",
];

const RULES_VALUE_FLAGS: &[&str] = &[
    "--format",
    "-f",
    "--rules",
    "--engine",
    "--severity",
    "--language",
];

pub(crate) const RULES_KNOWN_FLAGS: &[&str] = &[
    "--format",
    "-f",
    "--rules",
    "--engine",
    "--severity",
    "--language",
    "--help",
    "-h",
];

const RULES_EXPLAIN_VALUE_FLAGS: &[&str] = &["--format", "-f", "--rules"];

pub(crate) const RULES_EXPLAIN_KNOWN_FLAGS: &[&str] =
    &["--format", "-f", "--rules", "--help", "-h"];

pub(crate) const MERGE_KNOWN_FLAGS: &[&str] = &["--output", "-o", "--help", "-h"];

pub(crate) const INIT_KNOWN_FLAGS: &[&str] = &["--agents", "--force", "--help", "-h"];

const USAGE: &str = "\
Uirapia — Agentic-First Rust AppSec Engine (Apache-2.0)

USAGE:
    uirapia <COMMAND> [OPTIONS]

COMMANDS:
    scan [PATH]               Scan repository or file (SAST, Secrets, Reachable SCA, IaC/MCP)
    image <ARCHIVE>           Stream OCI / Docker archive (.tar, .tar.gz, .tar.zst) without Docker
    sbom [PATH|--image TAR]   Emit CycloneDX 1.6 SBOM or OpenVEX v0.2.0 statement (--with-vex)
    advisories <sync|status>  Sync OSV.dev + EPSS/KEV/SSVC advisories or inspect offline cache freshness
    plugin <SUBCMD>           Manage & run SHA-256 verified plugins (list, trust, verify, remove, run)
    rules [explain|OPTIONS]   List or explain built-in and custom YAML detection rules
    merge <SARIF...>          Deduplicate and merge multiple SARIF 2.1.0 reports
    diff <OLD> <NEW>          Compare two SARIF 2.1.0 snapshots offline and gate on new findings
    doctor [PATH] [OPTIONS]   Run offline diagnostics for config, git, advisories, plugins, and env
    baseline audit [PATH]     Detect and optionally prune orphaned baseline/OpenVEX suppressions
    mcp                       Start Model Context Protocol (MCP) JSON-RPC server over stdio
    lsp                       Start Language Server Protocol (LSP) server over stdio
    init [PATH] [OPTIONS]     Create uirapia.toml and optionally install AppSec Agent Skills & reviewer
    completions <SHELL>       Generate shell completions (bash, zsh, fish, powershell, elvish)
    version                   Print version information
    help                      Print this help message

SCAN OPTIONS:
    -f, --format <FORMAT>                         text, json, sarif, cyclonedx|cdx, openvex|vex (default: text)
    --fail-on <SEVERITY>                          Exit 1 if findings >= info|low|medium|high|critical (default: high)
    --fail-on-ssvc <DECISION>                     Exit 1 if SSVC v2.1 decision >= act|attend|track-star
    --diff <GIT_REF>                              Scan only files changed relative to <GIT_REF>
    --git-history[=<never|auto|always>]           Stream .git commit history diffs (`auto` skips .git-less sandboxes)
    --max-commits <N>                             Limit --git-history depth (default: 500, 0 = all)
    --max-line-bytes <BYTES>                      Skip files with any line exceeding <BYTES> (opt-in, stderr warning)
    --slow-files-ms <MS>                          Report files taking >= <MS> ms to stderr only
    --baseline <FILE>                             Suppress findings via .uirapia-baseline.json or OpenVEX JSON
    --vex <FILE_OR_DIR>                           Load OASIS CSAF 2.0, OpenVEX v0.2.0, or CycloneDX VEX (repeatable)
    --ignore-vendor-vex                           Validate --vex fail-closed while ignoring vendor/external VEX suppressions
    --ignore-inline-suppressions                  Ignore in-source `uirapia:ignore` comments (strict CI mode)
    --no-chains                                   Disable deterministic multi-domain attack-chain correlation
    --advisory-db <FILE>                          Load additional SCA advisories from JSON <FILE>
    --require-fresh-advisories                    Fail closed (exit 2) if lockfiles lack a fresh advisory cache
    --max-advisory-age-hours <HOURS>              Maximum age in hours before advisory cache is stale (default: 168)
    --rules <PATH>                                Load custom YAML SAST rule pack(s) from file or directory
    -o, --output <FILE|->                         Write output to <FILE> or `-` for stdout
    --color <auto|always|never>                   Control ANSI colors in text output (default: auto)
";

const SCAN_USAGE: &str = "\
Run single-pass SAST, Secrets, Reachable SCA, and IaC/MCP checks.

USAGE:
    uirapia scan [PATH] [OPTIONS]

OPTIONS:
    -f, --format <FORMAT>      Output format: text, json, sarif, cyclonedx|cdx, openvex|vex (default: text)
    --fail-on <SEVERITY>       Exit 1 if findings >= info|low|medium|high|critical (default: uirapia.toml or high)
    --fail-on-ssvc <DECISION>  Exit 1 if SSVC v2.1 decision >= act|attend|track-star
    --diff <GIT_REF>           Scan files changed relative to <GIT_REF> plus untracked files
    --git-history[=<MODE>]     Stream .git commit history diffs (`always` default, `auto` skips .git-less sandboxes, `never`)
    --max-commits <N>          Limit --git-history depth (default: 500, 0 = all)
    --max-line-bytes <BYTES>   Skip files with any line exceeding <BYTES> (opt-in, stderr warning)
    --slow-files-ms <MS>       Report files taking >= <MS> ms to stderr only
    --baseline <FILE>          Suppress findings via .uirapia-baseline.json or OpenVEX JSON
    --vex <FILE_OR_DIR>        Load OASIS CSAF 2.0, OpenVEX v0.2.0, or CycloneDX VEX (repeatable)
    --ignore-vendor-vex        Validate --vex fail-closed while ignoring vendor/external VEX suppressions
    --ignore-inline-suppressions Ignore in-source `uirapia:ignore` comments (strict CI mode)
    --no-chains                Disable deterministic multi-domain attack-chain correlation
    --advisory-db <FILE>       Load additional SCA advisories from JSON <FILE>
    --require-fresh-advisories Fail closed (exit 2) when lockfiles lack a fresh advisory cache
    --max-advisory-age-hours <N> Max age in hours for fresh advisory cache check (default: 168)
    --rules <PATH>             Load custom YAML SAST rule pack(s) from file or directory
    -o, --output <FILE|->      Write rendered output to <FILE> or `-` for stdout
    --color <MODE>             ANSI color output: auto, always, or never (default: auto)
    -h, --help                 Print this help message
";

const RULES_USAGE: &str = "\
List or explain built-in and custom declarative YAML detection rules.

USAGE:
    uirapia rules [OPTIONS]
    uirapia rules explain <RULE_ID> [OPTIONS]

OPTIONS:
    -f, --format <FORMAT>      Output format: text or json (default: text)
    --rules <PATH>             Load custom YAML SAST rule pack(s) from file or directory
    --engine <ENGINE>          Filter by engine: sast, secrets, sca, iac
    --severity <SEVERITY>      Filter by exact severity: info, low, medium, high, critical
    --language <LANG>          Filter by language (e.g., python|py, typescript|ts, rust|rs, hcl|tf)
    -h, --help                 Print this help message
";

const RULES_EXPLAIN_USAGE: &str = "\
Show detailed metadata and remediation guidance for a single detection rule or attack-chain pattern (UIRAPIA-CHAIN-001..005).

USAGE:
    uirapia rules explain <RULE_ID> [OPTIONS]

OPTIONS:
    -f, --format <FORMAT>      Output format: text or json (default: text)
    --rules <PATH>             Load custom YAML SAST rule pack(s) from file or directory
    -h, --help                 Print this help message
";

const MERGE_USAGE: &str = "\
Deduplicate and merge multiple OASIS SARIF 2.1.0 reports.

USAGE:
    uirapia merge [OPTIONS] <SARIF...>

OPTIONS:
    -o, --output <FILE|->      Write merged SARIF to <FILE> or `-` for stdout
    -h, --help                 Print this help message
";

const INIT_USAGE: &str = "\
Create starter uirapia.toml and optionally install AppSec Agent Skills.

USAGE:
    uirapia init [PATH] [OPTIONS]

OPTIONS:
    --agents                   Install .agents/skills/ and .agents/subagents/
    --force                    Overwrite existing uirapia.toml and Agent Skills files
    -h, --help                 Print this help message
";

const MCP_USAGE: &str = "\
Start the Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.

USAGE:
    uirapia mcp

OPTIONS:
    -h, --help                 Print this help message
";

const LSP_USAGE: &str = "\
Start the Language Server Protocol (LSP) server over stdio.

USAGE:
    uirapia lsp

OPTIONS:
    -h, --help                 Print this help message
";

pub(crate) fn write_help(usage: &str) -> Result<ExitCode, CliError> {
    io::stdout()
        .write_all(usage.as_bytes())
        .map_err(|e| CliError::Engine(e.to_string()))?;
    Ok(ExitCode::SUCCESS)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutputFormat {
    Text,
    Json,
    Sarif,
    CycloneDx,
    OpenVex,
}

impl OutputFormat {
    pub(crate) fn parse(raw: &str) -> Result<Self, CliError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "sarif" => Ok(Self::Sarif),
            "cyclonedx" | "cdx" => Ok(Self::CycloneDx),
            "openvex" | "vex" => Ok(Self::OpenVex),
            _ => Err(CliError::Usage(format_invalid_value(
                "--format",
                raw,
                &[
                    "text",
                    "json",
                    "sarif",
                    "cyclonedx",
                    "cdx",
                    "openvex",
                    "vex",
                ],
            ))),
        }
    }
}

#[derive(Debug)]
pub(crate) enum CliError {
    Usage(String),
    Engine(String),
}

pub(crate) fn format_severity_badge(sev: Severity, color: bool) -> String {
    let label = sev.as_str().to_ascii_uppercase();
    if !color {
        return format!("[{label}]");
    }
    let ansi = match sev {
        Severity::Critical => "\x1b[1;31m",
        Severity::High => "\x1b[31m",
        Severity::Medium => "\x1b[33m",
        Severity::Low | Severity::Info => "\x1b[36m",
    };
    format!("{ansi}[{label}]\x1b[0m")
}

pub(crate) fn write_text_report_with_chains(
    findings: &[Finding],
    attack_chains: &[uirapia_core::AttackChain],
    out: &mut dyn Write,
    color: bool,
) -> io::Result<()> {
    for f in findings {
        let badge = format_severity_badge(f.severity, color);
        let rule_id = sanitize_terminal_text(&f.rule_id);
        let cwe_str = f.cwe.map_or_else(String::new, |c| format!(" ({c})"));
        let vex_str = f.vex_status.as_deref().map_or_else(String::new, |v| {
            format!(" [vex: {}]", sanitize_terminal_text(v))
        });
        let ssvc_str = f
            .ssvc_decision
            .map_or_else(String::new, |d| format!(" [ssvc: {}]", d.as_cli_label()));
        let chain_str = f.attack_chains.first().map_or_else(String::new, |c| {
            format!(
                " [chain: {} -> {}]",
                sanitize_terminal_text(&c.pattern_id),
                c.effective_priority
            )
        });
        let path = sanitize_terminal_text(&f.path.to_string_lossy());
        let message = sanitize_terminal_text(&f.message);
        writeln!(
            out,
            "{badge} {rule_id}{cwe_str}{vex_str}{ssvc_str}{chain_str} {path}:{}:{} — {message}",
            f.start.line, f.start.column
        )?;
        if let Some(snippet) = &f.snippet {
            let clean_snip = sanitize_terminal_text(snippet);
            if !clean_snip.is_empty() {
                writeln!(out, "    | {clean_snip}")?;
            }
        }
    }
    if !attack_chains.is_empty() {
        writeln!(out)?;
        writeln!(out, "Attack Chains Detected ({}):", attack_chains.len())?;
        for chain in attack_chains {
            let badge = format_severity_badge(chain.effective_priority, color);
            let id = sanitize_terminal_text(&chain.attack_chain_id);
            let title = sanitize_terminal_text(&chain.title);
            let scope = sanitize_terminal_text(&chain.scope);
            writeln!(
                out,
                "  {badge} {id} [scope: {scope}] [ssvc-hint: {}] — {title}",
                chain.ssvc_boost_hint.as_cli_label()
            )?;
            for step in &chain.steps {
                let rule_id = sanitize_terminal_text(&step.rule_id);
                let path = sanitize_terminal_text(&step.path.to_string_lossy());
                writeln!(
                    out,
                    "    {}. [{}] {rule_id} ({}) {path}:{}:{}",
                    step.step_index,
                    step.role.as_str(),
                    step.severity,
                    step.start.line,
                    step.start.column
                )?;
            }
        }
    }
    Ok(())
}

struct ScanCliArgs {
    inv: ScanInvocation,
    fmt: OutputFormat,
    output: OutputDest,
    color: ColorChoice,
}

fn parse_scan_git_history_flag(
    inline: Option<&str>,
    args: &[String],
    idx: &mut usize,
    inv: &mut ScanInvocation,
) -> Result<(), CliError> {
    if let Some(raw_mode) = inline {
        let mode = GitHistoryMode::parse(raw_mode).ok_or_else(|| {
            CliError::Usage(format_invalid_value(
                "--git-history",
                raw_mode,
                &["never", "auto", "always"],
            ))
        })?;
        inv.git_history = mode.is_enabled();
        inv.git_history_mode = Some(mode);
    } else if let Some(next) = args.get(*idx + 1)
        && let Some(mode) = GitHistoryMode::parse(next)
    {
        inv.git_history = mode.is_enabled();
        inv.git_history_mode = Some(mode);
        *idx += 1;
    } else {
        inv.git_history = true;
        inv.git_history_mode = Some(GitHistoryMode::Always);
    }
    Ok(())
}

fn parse_scan_u64_flag(
    flag: &str,
    inline: Option<&str>,
    args: &[String],
    idx: &mut usize,
    expected: &str,
    require_nonzero: bool,
) -> Result<u64, CliError> {
    let val = take_value(args, idx, inline, flag, expected)?;
    let clean = sanitize_terminal_text(val);
    let parsed = val
        .parse::<u64>()
        .map_err(|_| CliError::Usage(format!("invalid {flag} `{clean}`")))?;
    if require_nonzero && parsed == 0 {
        return Err(CliError::Usage(format!(
            "invalid {flag} `0` (must be greater than 0)"
        )));
    }
    Ok(parsed)
}

fn apply_scan_threshold_flag(
    flag: &str,
    inline: Option<&str>,
    args: &[String],
    idx: &mut usize,
    inv: &mut ScanInvocation,
) -> Result<bool, CliError> {
    match flag {
        "--fail-on" => {
            let val = take_value(args, idx, inline, "--fail-on", "a severity")?;
            let sev = Severity::parse(val).ok_or_else(|| {
                CliError::Usage(format_invalid_value(
                    "--fail-on",
                    val,
                    &["info", "low", "medium", "high", "critical"],
                ))
            })?;
            inv.fail_on_override = Some(sev);
            Ok(true)
        }
        "--fail-on-ssvc" => {
            let val = take_value(
                args,
                idx,
                inline,
                "--fail-on-ssvc",
                "act, attend, or track-star",
            )?;
            let decision = SsvcDecision::parse_fail_on_threshold(val).ok_or_else(|| {
                CliError::Usage(format_invalid_value(
                    "--fail-on-ssvc",
                    val,
                    &["act", "attend", "track-star"],
                ))
            })?;
            inv.fail_on_ssvc = Some(decision);
            Ok(true)
        }
        "--vex" => {
            let val = take_value(args, idx, inline, "--vex", "a file or directory path")?;
            inv.vex_paths.push(PathBuf::from(val));
            Ok(true)
        }
        "--ignore-vendor-vex" => {
            reject_inline_value(flag, inline)?;
            inv.vendor_vex_mode = scan_engine::VendorVexMode::Ignore;
            Ok(true)
        }
        "--ignore-inline-suppressions" => {
            reject_inline_value(flag, inline)?;
            inv.ignore_inline_suppressions = scan_engine::InlineSuppressionMode::Ignore;
            Ok(true)
        }
        "--no-chains" => {
            reject_inline_value(flag, inline)?;
            inv.chains_mode = scan_engine::ChainsMode::Disable;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn apply_scan_flag(
    flag: &str,
    inline: Option<&str>,
    args: &[String],
    idx: &mut usize,
    parsed: &mut ScanCliArgs,
) -> Result<(), CliError> {
    if apply_scan_threshold_flag(flag, inline, args, idx, &mut parsed.inv)? {
        return Ok(());
    }
    match flag {
        "--format" | "-f" => {
            let val = take_value(args, idx, inline, "--format", "a format value")?;
            parsed.fmt = OutputFormat::parse(val)?;
        }
        "--diff" => {
            let val = take_value(args, idx, inline, "--diff", "a git ref")?;
            parsed.inv.diff_ref = Some(val.to_string());
        }
        "--git-history" => {
            parse_scan_git_history_flag(inline, args, idx, &mut parsed.inv)?;
        }
        "--max-commits" => {
            let val = take_value(args, idx, inline, "--max-commits", "a commit count")?;
            let count = val
                .parse::<usize>()
                .map_err(|_| CliError::Usage(format!("invalid --max-commits `{val}`")))?;
            parsed.inv.max_commits = Some(count);
        }
        "--max-line-bytes" => {
            let bytes = parse_scan_u64_flag(
                "--max-line-bytes",
                inline,
                args,
                idx,
                "a positive byte count",
                true,
            )?;
            parsed.inv.max_line_bytes_override = Some(bytes);
        }
        "--slow-files-ms" => {
            let ms = parse_scan_u64_flag(
                "--slow-files-ms",
                inline,
                args,
                idx,
                "a millisecond threshold",
                false,
            )?;
            parsed.inv.slow_files_ms = Some(ms);
        }
        "--baseline" => {
            let val = take_value(args, idx, inline, "--baseline", "a file path")?;
            parsed.inv.baseline_path = Some(PathBuf::from(val));
        }
        "--advisory-db" => {
            let val = take_value(args, idx, inline, "--advisory-db", "a file path")?;
            parsed.inv.advisory_db_path = Some(PathBuf::from(val));
        }
        "--require-fresh-advisories" => {
            reject_inline_value(flag, inline)?;
            parsed.inv.require_fresh_advisories = true;
        }
        "--max-advisory-age-hours" => {
            let val = take_value(
                args,
                idx,
                inline,
                "--max-advisory-age-hours",
                "an integer hour value",
            )?;
            let hours = val.parse::<u64>().map_err(|_| {
                CliError::Usage(format!("invalid --max-advisory-age-hours `{val}`"))
            })?;
            parsed.inv.max_advisory_age_hours = Some(hours);
        }
        "--rules" => {
            let val = take_value(args, idx, inline, "--rules", "a file or directory path")?;
            parsed.inv.custom_rule_paths.push(PathBuf::from(val));
        }
        "--output" | "-o" => {
            let val = take_value(args, idx, inline, "--output", "a file path or `-`")?;
            parsed.output = OutputDest::from_option(Some(val))?;
        }
        "--color" => {
            let val = take_value(args, idx, inline, "--color", "auto, always, or never")?;
            parsed.color = ColorChoice::parse(val)?;
        }
        other => {
            return Err(CliError::Usage(format_unknown_option(
                "scan option",
                other,
                SCAN_KNOWN_FLAGS,
            )));
        }
    }
    Ok(())
}

fn parse_scan_args(args: &[String]) -> Result<ScanCliArgs, CliError> {
    let mut parsed = ScanCliArgs {
        inv: ScanInvocation {
            target: PathBuf::from("."),
            ..ScanInvocation::default()
        },
        fmt: OutputFormat::Text,
        output: OutputDest::Stdout,
        color: ColorChoice::Auto,
    };
    let mut target_set = false;
    let mut after_double_dash = false;
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if after_double_dash {
            if target_set {
                return Err(CliError::Usage(format!("unexpected extra path `{arg}`")));
            }
            parsed.inv.target = PathBuf::from(arg);
            target_set = true;
            idx += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            idx += 1;
            continue;
        }
        let (flag, inline) = split_option_arg(arg);
        if flag.starts_with('-') && flag != "-" {
            apply_scan_flag(flag, inline, args, &mut idx, &mut parsed)?;
        } else {
            if target_set {
                return Err(CliError::Usage(format!("unexpected extra path `{arg}`")));
            }
            parsed.inv.target = PathBuf::from(arg);
            target_set = true;
        }
        idx += 1;
    }

    parsed.inv.collect_sbom = matches!(parsed.fmt, OutputFormat::CycloneDx | OutputFormat::OpenVex);
    Ok(parsed)
}

#[cfg(test)]
pub(crate) fn render_scan_report(
    fmt: OutputFormat,
    report: &ScanReport,
    color: bool,
) -> Result<String, CliError> {
    match fmt {
        OutputFormat::Text => {
            let mut buf = Vec::new();
            write_text_report_with_chains(&report.findings, &report.attack_chains, &mut buf, color)
                .map_err(|e| CliError::Engine(format!("format error: {e}")))?;
            Ok(String::from_utf8_lossy(&buf).into_owned())
        }
        OutputFormat::Json => serde_json::to_string_pretty(&report.findings)
            .map_err(|e| CliError::Engine(format!("JSON error: {e}"))),
        OutputFormat::Sarif => {
            let sarif = findings_to_sarif_with_chains(
                &report.findings,
                &report.suppressed_findings,
                &report.attack_chains,
                &report.active_rules,
                VERSION,
            );
            to_sarif_json_pretty(&sarif).map_err(CliError::Engine)
        }
        OutputFormat::CycloneDx => {
            let bom = build_cyclonedx_bom_with_policy(
                &report.workspace_name,
                &report.sbom_report,
                true,
                report.vex_policy.as_ref(),
                VERSION,
                None,
            );
            to_cyclonedx_json_pretty(&bom).map_err(CliError::Engine)
        }
        OutputFormat::OpenVex => {
            let doc = build_openvex_document_with_policy(
                &report.workspace_name,
                &report.sbom_report,
                report.vex_policy.as_ref(),
                VERSION,
                None,
            );
            to_openvex_json_pretty(&doc).map_err(CliError::Engine)
        }
    }
}

fn write_json_pretty_line<T: serde::Serialize>(
    value: &T,
    label: &str,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    serde_json::to_writer_pretty(&mut *out, value)
        .map_err(|e| CliError::Engine(format!("{label}: {e}")))?;
    out.write_all(b"\n")
        .map_err(|e| CliError::Engine(format!("{label}: {e}")))
}

pub(crate) fn write_scan_report(
    fmt: OutputFormat,
    report: &ScanReport,
    color: bool,
    dest: &OutputDest,
) -> Result<(), CliError> {
    write_streamed_output(dest, |out| match fmt {
        OutputFormat::Text => {
            write_text_report_with_chains(&report.findings, &report.attack_chains, out, color)
                .map_err(|e| CliError::Engine(format!("format error: {e}")))
        }
        OutputFormat::Json => write_json_pretty_line(&report.findings, "JSON error", out),
        OutputFormat::Sarif => {
            let sarif = findings_to_sarif_with_chains(
                &report.findings,
                &report.suppressed_findings,
                &report.attack_chains,
                &report.active_rules,
                VERSION,
            );
            write_json_pretty_line(&sarif, "SARIF serialization error", out)
        }
        OutputFormat::CycloneDx => {
            let bom = build_cyclonedx_bom_with_policy(
                &report.workspace_name,
                &report.sbom_report,
                true,
                report.vex_policy.as_ref(),
                VERSION,
                None,
            );
            write_json_pretty_line(&bom, "CycloneDX serialization error", out)
        }
        OutputFormat::OpenVex => {
            let doc = build_openvex_document_with_policy(
                &report.workspace_name,
                &report.sbom_report,
                report.vex_policy.as_ref(),
                VERSION,
                None,
            );
            write_json_pretty_line(&doc, "OpenVEX serialization error", out)
        }
    })
}

fn emit_scan_advisory_note(report: &ScanReport, target: &Path) {
    let Some(adv) = &report.advisories_status else {
        return;
    };
    if !adv.sync_recommended || adv.workspace_lockfiles == 0 {
        return;
    }
    let sync_hint = format_sync_hint_target(target);
    match adv.cache_state.as_str() {
        "missing" => {
            let _ = writeln!(
                io::stderr(),
                "uirapia note: {} lockfile(s) scanned with built-in catalog only ({} advisories); run 'uirapia advisories sync {sync_hint}' for full OSV/EPSS coverage.",
                adv.workspace_lockfiles,
                adv.effective_advisories
            );
        }
        "stale" => {
            let age_desc = match adv.cache_age_hours {
                Some(age) if age > adv.max_age_hours => {
                    format!("{age}h old > {}h limit", adv.max_age_hours)
                }
                Some(_) => format!(">{}h old (limit {}h)", adv.max_age_hours, adv.max_age_hours),
                None => format!("unknown cache age (limit {}h)", adv.max_age_hours),
            };
            let _ = writeln!(
                io::stderr(),
                "uirapia note: {} lockfile(s) scanned with stale advisory cache ({age_desc}, {} advisories); run 'uirapia advisories sync {sync_hint}' to refresh OSV/EPSS coverage.",
                adv.workspace_lockfiles,
                adv.effective_advisories
            );
        }
        _ => {
            let _ = writeln!(
                io::stderr(),
                "uirapia note: advisory cache is invalid for {} lockfile(s); run 'uirapia advisories sync {sync_hint}' to regenerate.",
                adv.workspace_lockfiles
            );
        }
    }
}

const MAX_SKIPPED_LONG_LINE_PREVIEW: usize = 5;
const MAX_SLOW_FILES_DISPLAY: usize = 50;

fn write_skipped_long_line_warning(report: &ScanReport, out: &mut dyn Write) -> io::Result<()> {
    let (Some(limit), false) = (
        report.effective_max_line_bytes,
        report.skipped_long_line_files.is_empty(),
    ) else {
        return Ok(());
    };
    let total = report.skipped_long_line_files.len();
    let mut parts: Vec<String> = report
        .skipped_long_line_files
        .iter()
        .take(MAX_SKIPPED_LONG_LINE_PREVIEW)
        .map(|entry| {
            let clean_path =
                sanitize_terminal_text(&entry.rel_path.to_string_lossy().replace('\\', "/"));
            format!("{clean_path} ({} B)", entry.line_bytes)
        })
        .collect();
    if total > MAX_SKIPPED_LONG_LINE_PREVIEW {
        parts.push(format!(
            "... (+{} more)",
            total - MAX_SKIPPED_LONG_LINE_PREVIEW
        ));
    }
    writeln!(
        out,
        "uirapia warning: skipped {total} file(s) with lines exceeding max_line_bytes ({limit} B): {}",
        parts.join(", ")
    )
}

fn write_slow_files_report(
    slow_files: &[SlowFileTiming],
    threshold_ms: u64,
    out: &mut dyn Write,
) -> io::Result<()> {
    if slow_files.is_empty() {
        return Ok(());
    }
    let total = slow_files.len();
    writeln!(
        out,
        "uirapia slow-files: {total} file(s) >= {threshold_ms} ms (slowest first):"
    )?;
    for entry in slow_files.iter().take(MAX_SLOW_FILES_DISPLAY) {
        let clean_path =
            sanitize_terminal_text(&entry.rel_path.to_string_lossy().replace('\\', "/"));
        writeln!(out, "  {:>6} ms  {clean_path}", entry.elapsed_ms)?;
    }
    if total > MAX_SLOW_FILES_DISPLAY {
        writeln!(
            out,
            "  ... (+{} more file(s) >= {threshold_ms} ms)",
            total - MAX_SLOW_FILES_DISPLAY
        )?;
    }
    Ok(())
}

pub(crate) fn count_blocking_findings(
    findings: &[Finding],
    fail_on: Severity,
    fail_on_override: Option<Severity>,
    fail_on_ssvc: Option<SsvcDecision>,
) -> (usize, String) {
    match (fail_on_ssvc, fail_on_override) {
        (Some(ssvc_thresh), Some(sev)) => (
            findings
                .iter()
                .filter(|f| f.severity >= sev || f.ssvc_decision.is_some_and(|d| d >= ssvc_thresh))
                .count(),
            format!("{sev} or ssvc:{ssvc_thresh}"),
        ),
        (Some(ssvc_thresh), None) => (
            findings
                .iter()
                .filter(|f| f.ssvc_decision.is_some_and(|d| d >= ssvc_thresh))
                .count(),
            format!("ssvc:{ssvc_thresh}"),
        ),
        (None, _) => (
            findings.iter().filter(|f| f.severity >= fail_on).count(),
            fail_on.to_string(),
        ),
    }
}

fn cmd_scan(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, SCAN_VALUE_FLAGS) {
        return write_help(SCAN_USAGE);
    }
    let parsed = parse_scan_args(args)?;
    let report = execute_scan(&parsed.inv).map_err(|err| match err {
        ScanError::ConfigOrInput(m) => CliError::Usage(m),
        ScanError::Engine(m) => CliError::Engine(m),
    })?;
    let color = parsed.color.should_color(parsed.output.is_stdout());
    write_scan_report(parsed.fmt, &report, color, &parsed.output)?;

    if let Some(skip_note) = &report.git_history_skipped_note {
        let _ = writeln!(io::stderr(), "uirapia note: {skip_note}");
    }
    emit_scan_advisory_note(&report, &parsed.inv.target);
    let _ = write_skipped_long_line_warning(&report, &mut io::stderr());
    if let Some(threshold_ms) = parsed.inv.slow_files_ms {
        let _ = write_slow_files_report(&report.slow_files, threshold_ms, &mut io::stderr());
    }

    if report.rule_policy_audit.disabled_count > 0
        || report.rule_policy_audit.severity_overridden_count > 0
    {
        let _ = writeln!(
            io::stderr(),
            "uirapia policy: disabled {} finding(s), overrode severity on {} finding(s) via uirapia.toml [rules]",
            report.rule_policy_audit.disabled_count,
            report.rule_policy_audit.severity_overridden_count
        );
    }
    let skipped_suffix = if report.skipped_long_line_files.is_empty() {
        String::new()
    } else {
        format!(
            ", {} skipped (max_line_bytes)",
            report.skipped_long_line_files.len()
        )
    };
    let chain_suffix = if report.attack_chains.is_empty() {
        String::new()
    } else {
        format!(", {} attack chain(s)", report.attack_chains.len())
    };
    let (blocking, gate_label) = count_blocking_findings(
        &report.findings,
        report.effective_fail_on,
        parsed.inv.fail_on_override,
        report.effective_fail_on_ssvc,
    );
    let inline_suppressed = report.inline_suppressed_count();
    let suppressed_label = if inline_suppressed > 0 {
        format!(
            "{} suppressed ({inline_suppressed} inline)",
            report.suppressed_count
        )
    } else {
        format!("{} suppressed", report.suppressed_count)
    };
    if report.history_commits_scanned > 0
        || report.git_history_ran
        || (parsed.inv.git_history && report.git_history_skipped_note.is_none())
    {
        let _ = writeln!(
            io::stderr(),
            "uirapia: scanned {} file(s) and {} commit(s) -> {} finding(s) ({blocking} >= {gate_label}, {suppressed_label}{skipped_suffix}{chain_suffix})",
            report.files_scanned,
            report.history_commits_scanned,
            report.findings.len()
        );
    } else {
        let _ = writeln!(
            io::stderr(),
            "uirapia: scanned {} file(s) -> {} finding(s) ({blocking} >= {gate_label}, {suppressed_label}{skipped_suffix}{chain_suffix})",
            report.files_scanned,
            report.findings.len()
        );
    }

    if blocking > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn normalize_rule_language(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "py" => "python",
        "js" | "jsx" => "javascript",
        "ts" | "tsx" => "typescript",
        "rs" => "rust",
        "rb" => "ruby",
        "c++" | "cxx" => "cpp",
        "golang" => "go",
        "tf" | "terraform" => "hcl",
        "yml" => "yaml",
        "md" => "markdown",
        "docker" => "dockerfile",
        other => return other.to_string(),
    }
    .to_string()
}

fn load_active_rules(custom_rule_paths: &[PathBuf]) -> Result<Vec<RuleMetadata>, CliError> {
    let cwd =
        env::current_dir().map_err(|e| CliError::Engine(format!("failed resolving CWD: {e}")))?;
    let ws_root = discover_workspace_root(&cwd);
    let repo_cfg =
        UirapiaConfig::load_from_root(&ws_root).map_err(|e| CliError::Usage(e.to_string()))?;
    let (_custom, rules) = resolve_custom_rules(Some(&ws_root), Some(&repo_cfg), custom_rule_paths)
        .map_err(|err| match err {
            ScanError::ConfigOrInput(m) => CliError::Usage(m),
            ScanError::Engine(m) => CliError::Engine(m),
        })?;
    Ok(rules)
}

fn cmd_rules_explain(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, RULES_EXPLAIN_VALUE_FLAGS) {
        return write_help(RULES_EXPLAIN_USAGE);
    }
    let mut rule_id: Option<String> = None;
    let mut fmt = TextOrJsonFormat::Text;
    let mut custom_rule_paths = Vec::new();
    let mut after_double_dash = false;
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if after_double_dash {
            if rule_id.is_some() {
                return Err(CliError::Usage(format!("unexpected extra rule ID `{arg}`")));
            }
            rule_id = Some(arg.clone());
            idx += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            idx += 1;
            continue;
        }
        let (flag, inline) = split_option_arg(arg);
        match flag {
            "--format" | "-f" => {
                let val = take_value(args, &mut idx, inline, "--format", "text or json")?;
                fmt = TextOrJsonFormat::parse("--format", val)?;
            }
            "--rules" => {
                let val = take_value(
                    args,
                    &mut idx,
                    inline,
                    "--rules",
                    "a file or directory path",
                )?;
                custom_rule_paths.push(PathBuf::from(val));
            }
            other if other.starts_with('-') => {
                return Err(CliError::Usage(format_unknown_option(
                    "`rules explain` option",
                    other,
                    RULES_EXPLAIN_KNOWN_FLAGS,
                )));
            }
            positional => {
                if rule_id.is_some() {
                    return Err(CliError::Usage(format!(
                        "unexpected extra rule ID `{positional}`"
                    )));
                }
                rule_id = Some(positional.to_string());
            }
        }
        idx += 1;
    }

    let wanted = rule_id.ok_or_else(|| {
        CliError::Usage("expected `uirapia rules explain <RULE_ID> [OPTIONS]`".to_string())
    })?;
    let rules = workspace_ctx::all_explainable_rules(load_active_rules(&custom_rule_paths)?);
    let Some(rule) = rules.iter().find(|r| r.id.eq_ignore_ascii_case(&wanted)) else {
        let all_ids: Vec<&str> = rules.iter().map(|r| r.id.as_str()).collect();
        let clean = sanitize_terminal_text(&wanted);
        return Err(match suggest_closest(&wanted, &all_ids) {
            Some(hint) => {
                CliError::Usage(format!("unknown rule `{clean}` (did you mean `{hint}`?)"))
            }
            None => CliError::Usage(format!("unknown rule `{clean}`")),
        });
    };

    let mut stdout = io::stdout().lock();
    if fmt == TextOrJsonFormat::Json {
        let payload = serde_json::to_string_pretty(rule)
            .map_err(|e| CliError::Engine(format!("JSON error: {e}")))?;
        writeln!(stdout, "{payload}").map_err(|e| CliError::Engine(e.to_string()))?;
    } else {
        write_rule_detail_text(rule, &mut stdout).map_err(|e| CliError::Engine(e.to_string()))?;
    }
    Ok(ExitCode::SUCCESS)
}

fn write_rule_detail_text(rule: &RuleMetadata, out: &mut dyn Write) -> io::Result<()> {
    let cwe = rule.cwe.map_or_else(|| "-".to_string(), |c| c.to_string());
    let langs = if rule.languages.is_empty() {
        "-".to_string()
    } else {
        rule.languages.join(", ")
    };
    writeln!(out, "Rule:        {}", sanitize_terminal_text(&rule.id))?;
    writeln!(
        out,
        "Engine:      {}",
        format!("{:?}", rule.engine).to_ascii_lowercase()
    )?;
    writeln!(out, "Severity:    {}", rule.severity)?;
    writeln!(
        out,
        "Confidence:  {}",
        format!("{:?}", rule.confidence).to_ascii_lowercase()
    )?;
    writeln!(out, "Languages:   {}", sanitize_terminal_text(&langs))?;
    writeln!(out, "CWE:         {cwe}")?;
    if let Some(owasp) = &rule.owasp {
        writeln!(out, "OWASP:       {}", sanitize_terminal_text(owasp))?;
    }
    writeln!(
        out,
        "Message:     {}",
        sanitize_terminal_text(&rule.message)
    )?;
    writeln!(
        out,
        "Remediation: {}",
        sanitize_terminal_text(&rule.remediation)
    )?;
    if !rule.references.is_empty() {
        writeln!(out, "References:")?;
        for r in &rule.references {
            writeln!(out, "  - {}", sanitize_terminal_text(r))?;
        }
    }
    Ok(())
}

struct RulesListArgs {
    fmt: TextOrJsonFormat,
    custom_rule_paths: Vec<PathBuf>,
    engine_filter: Option<EngineKind>,
    severity_filter: Option<Severity>,
    language_filter: Option<String>,
}

fn parse_rules_list_args(args: &[String]) -> Result<RulesListArgs, CliError> {
    let mut parsed = RulesListArgs {
        fmt: TextOrJsonFormat::Text,
        custom_rule_paths: Vec::new(),
        engine_filter: None,
        severity_filter: None,
        language_filter: None,
    };
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if arg == "--" {
            if let Some(extra) = args.get(idx + 1) {
                return Err(CliError::Usage(format!("unknown rules option `{extra}`")));
            }
            break;
        }
        let (flag, inline) = split_option_arg(arg);
        match flag {
            "--format" | "-f" => {
                let val = take_value(args, &mut idx, inline, "--format", "text or json")?;
                parsed.fmt = TextOrJsonFormat::parse("--format", val)?;
            }
            "--rules" => {
                let val = take_value(
                    args,
                    &mut idx,
                    inline,
                    "--rules",
                    "a file or directory path",
                )?;
                parsed.custom_rule_paths.push(PathBuf::from(val));
            }
            "--engine" => {
                let val = take_value(args, &mut idx, inline, "--engine", "an engine name")?;
                let eng = EngineKind::parse(val).ok_or_else(|| {
                    CliError::Usage(format_invalid_value(
                        "--engine",
                        val,
                        &["sast", "secrets", "sca", "iac"],
                    ))
                })?;
                parsed.engine_filter = Some(eng);
            }
            "--severity" => {
                let val = take_value(args, &mut idx, inline, "--severity", "a severity")?;
                let sev = Severity::parse(val).ok_or_else(|| {
                    CliError::Usage(format_invalid_value(
                        "--severity",
                        val,
                        &["info", "low", "medium", "high", "critical"],
                    ))
                })?;
                parsed.severity_filter = Some(sev);
            }
            "--language" => {
                let val = take_value(args, &mut idx, inline, "--language", "a language name")?;
                if val.trim().is_empty() {
                    return Err(CliError::Usage("`--language` cannot be empty".to_string()));
                }
                parsed.language_filter = Some(normalize_rule_language(val));
            }
            other => {
                return Err(CliError::Usage(format_unknown_option(
                    "rules option",
                    other,
                    RULES_KNOWN_FLAGS,
                )));
            }
        }
        idx += 1;
    }
    Ok(parsed)
}

fn cmd_rules(args: &[String]) -> Result<ExitCode, CliError> {
    if args.first().map(String::as_str) == Some("help") {
        return match args.get(1..) {
            None | Some([]) => write_help(RULES_USAGE),
            Some([sub]) if sub == "explain" => write_help(RULES_EXPLAIN_USAGE),
            Some([sub, extra, ..]) if sub == "explain" => Err(CliError::Usage(format!(
                "unexpected help argument `{extra}` for `uirapia rules help explain`"
            ))),
            Some([other, ..]) => Err(CliError::Usage(format_unknown_option(
                "`rules` help topic",
                other,
                &["explain"],
            ))),
        };
    }
    if args.first().map(String::as_str) == Some("explain") {
        return cmd_rules_explain(args.get(1..).unwrap_or(&[]));
    }
    if has_help_flag(args, RULES_VALUE_FLAGS) {
        return write_help(RULES_USAGE);
    }
    let parsed = parse_rules_list_args(args)?;
    let rules: Vec<RuleMetadata> = load_active_rules(&parsed.custom_rule_paths)?
        .into_iter()
        .filter(|r| parsed.engine_filter.is_none_or(|e| r.engine == e))
        .filter(|r| parsed.severity_filter.is_none_or(|s| r.severity == s))
        .filter(|r| {
            parsed.language_filter.as_deref().is_none_or(|want| {
                r.languages
                    .iter()
                    .any(|lang| normalize_rule_language(lang) == want)
            })
        })
        .collect();

    let mut stdout = io::stdout().lock();
    if parsed.fmt == TextOrJsonFormat::Json {
        let payload = serde_json::to_string_pretty(&rules)
            .map_err(|e| CliError::Engine(format!("JSON error: {e}")))?;
        writeln!(stdout, "{payload}").map_err(|e| CliError::Engine(e.to_string()))?;
    } else {
        for r in &rules {
            let cwe = r.cwe.map_or_else(|| "-".to_string(), |c| c.to_string());
            writeln!(
                stdout,
                "{:<18} {:<8} {:<8} {:<9} {}",
                sanitize_terminal_text(&r.id),
                format!("{:?}", r.engine).to_ascii_lowercase(),
                r.severity,
                cwe,
                sanitize_terminal_text(&r.message)
            )
            .map_err(|e| CliError::Engine(e.to_string()))?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

struct MergeArgs<'a> {
    paths: Vec<&'a str>,
    output: OutputDest,
}

fn parse_merge_args(args: &[String]) -> Result<MergeArgs<'_>, CliError> {
    let mut paths: Vec<&str> = Vec::with_capacity(args.len());
    let mut output = OutputDest::Stdout;
    let mut after_double_dash = false;
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if after_double_dash {
            paths.push(arg.as_str());
            idx += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            idx += 1;
            continue;
        }
        let (flag, inline) = split_option_arg(arg);
        match flag {
            "--output" | "-o" => {
                let val = take_value(args, &mut idx, inline, "--output", "a file path or `-`")?;
                output = OutputDest::from_option(Some(val))?;
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(CliError::Usage(format_unknown_option(
                    "merge flag",
                    other,
                    MERGE_KNOWN_FLAGS,
                )));
            }
            _ => paths.push(arg.as_str()),
        }
        idx += 1;
    }
    if paths.is_empty() {
        return Err(CliError::Usage(
            "merge requires at least one SARIF file path".to_string(),
        ));
    }
    Ok(MergeArgs { paths, output })
}

fn cmd_merge(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, &["--output", "-o"]) {
        return write_help(MERGE_USAGE);
    }
    let parsed = parse_merge_args(args)?;
    let mut logs = Vec::with_capacity(parsed.paths.len());
    for path in parsed.paths {
        let bytes = read_bounded_regular_file(Path::new(path), MAX_SARIF_INPUT_BYTES, true)
            .map_err(|err| CliError::Usage(format!("failed reading SARIF `{path}`: {err}")))?;
        let raw = String::from_utf8(bytes).map_err(|err| {
            CliError::Usage(format!("failed reading SARIF `{path}` as UTF-8: {err}"))
        })?;
        logs.push(parse_sarif_json(&raw).map_err(CliError::Usage)?);
    }
    let merged = merge_sarif_logs(&logs, VERSION);
    let json = to_sarif_json_pretty(&merged).map_err(CliError::Engine)?;
    write_rendered_output(&parsed.output, &json, true)?;
    Ok(ExitCode::SUCCESS)
}

#[derive(Debug, PartialEq, Eq)]
struct InitArgs {
    target: PathBuf,
    install_agents: bool,
    force: bool,
}

fn parse_init_args(args: &[String]) -> Result<InitArgs, CliError> {
    let mut install_agents = false;
    let mut force = false;
    let mut target = PathBuf::from(".");
    let mut target_set = false;
    let mut after_double_dash = false;
    for arg in args {
        if after_double_dash {
            if target_set {
                return Err(CliError::Usage(format!("unexpected extra path `{arg}`")));
            }
            target = PathBuf::from(arg);
            target_set = true;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            continue;
        }
        let (flag, inline) = split_option_arg(arg);
        match flag {
            "--agents" => {
                reject_inline_value(flag, inline)?;
                install_agents = true;
            }
            "--force" => {
                reject_inline_value(flag, inline)?;
                force = true;
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(CliError::Usage(format_unknown_option(
                    "init flag",
                    other,
                    INIT_KNOWN_FLAGS,
                )));
            }
            _ => {
                if target_set {
                    return Err(CliError::Usage(format!("unexpected extra path `{arg}`")));
                }
                target = PathBuf::from(arg);
                target_set = true;
            }
        }
    }
    Ok(InitArgs {
        target,
        install_agents,
        force,
    })
}

fn cmd_init(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, &[]) {
        return write_help(INIT_USAGE);
    }
    let parsed = parse_init_args(args)?;
    let report =
        init_cmd::run_init(&parsed.target, parsed.install_agents, parsed.force).map_err(|err| {
            match err {
                ScanError::ConfigOrInput(m) => CliError::Usage(m),
                ScanError::Engine(m) => CliError::Engine(m),
            }
        })?;
    for item in &report.created {
        let _ = writeln!(io::stderr(), "uirapia init: created {item}");
    }
    for item in &report.overwritten {
        let _ = writeln!(io::stderr(), "uirapia init: overwritten {item}");
    }
    for item in &report.skipped {
        let _ = writeln!(
            io::stderr(),
            "uirapia init: skipped existing {item} (pass --force to overwrite)"
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn validate_no_args(cmd: &str, args: &[String]) -> Result<(), CliError> {
    match args {
        [] => Ok(()),
        [only] if only == "--" => Ok(()),
        [first, second, ..] if first == "--" => Err(CliError::Usage(format!(
            "unknown `{cmd}` argument `{second}` (run `uirapia {cmd} --help`)"
        ))),
        [unexpected, ..] => Err(CliError::Usage(format!(
            "unknown `{cmd}` argument `{unexpected}` (run `uirapia {cmd} --help`)"
        ))),
    }
}

fn cmd_mcp(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, &[]) {
        return write_help(MCP_USAGE);
    }
    validate_no_args("mcp", args)?;
    let engine = UirapiaMcpEngine::from_cwd().map_err(CliError::Engine)?;
    uirapia_mcp::serve_stdio(&engine, VERSION)
        .map(|()| ExitCode::SUCCESS)
        .map_err(|err| {
            if uirapia_mcp::is_mcp_input_error(&err) {
                CliError::Usage(err)
            } else {
                CliError::Engine(err)
            }
        })
}

fn cmd_lsp(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, &[]) {
        return write_help(LSP_USAGE);
    }
    validate_no_args("lsp", args)?;
    uirapia_lsp::serve_stdio_with_context(scan_in_memory_document_in_root, VERSION)
        .map(|status| ExitCode::from(status.exit_code()))
        .map_err(CliError::Engine)
}

fn dispatch_help(rest: &[String]) -> Result<ExitCode, CliError> {
    let Some(target) = rest.first().map(String::as_str) else {
        return write_help(USAGE);
    };
    let nested = matches!(target, "advisories" | "plugin" | "rules" | "baseline");
    if !nested && let Some(extra) = rest.get(1) {
        return Err(CliError::Usage(format!(
            "unexpected help argument `{extra}` for `uirapia help {target}`"
        )));
    }
    if nested && let Some(extra) = rest.get(2) {
        return Err(CliError::Usage(format!(
            "unexpected help argument `{extra}` for `uirapia help {target}`"
        )));
    }
    let help_args: Vec<String> = match (nested, rest.get(1)) {
        (true, Some(sub)) => vec!["help".to_string(), sub.clone()],
        _ => vec!["--help".to_string()],
    };
    match target {
        "scan" => cmd_scan(&help_args),
        "image" => image_cmd::cmd_image(&help_args),
        "sbom" => sbom_cmd::cmd_sbom(&help_args, VERSION),
        "advisories" => advisories_cmd::cmd_advisories(&help_args),
        "plugin" => plugin_cmd::cmd_plugin(&help_args),
        "rules" => cmd_rules(&help_args),
        "merge" => cmd_merge(&help_args),
        "diff" => diff_cmd::cmd_diff(&help_args),
        "doctor" => doctor_cmd::cmd_doctor(&help_args),
        "baseline" => baseline_cmd::cmd_baseline(&help_args),
        "init" => cmd_init(&help_args),
        "completions" => completions_cmd::cmd_completions(&help_args),
        "mcp" => cmd_mcp(&help_args),
        "lsp" => cmd_lsp(&help_args),
        "version" => {
            writeln!(io::stdout(), "uirapia {VERSION}")
                .map_err(|e| CliError::Engine(e.to_string()))?;
            Ok(ExitCode::SUCCESS)
        }
        "help" | "-h" | "--help" => write_help(USAGE),
        unknown => Err(CliError::Usage(format!(
            "{} (run `uirapia --help`)",
            format_unknown_option("command", unknown, TOP_LEVEL_COMMANDS)
        ))),
    }
}

fn dispatch() -> Result<ExitCode, CliError> {
    let all_args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = all_args.first().map(String::as_str) else {
        return write_help(USAGE);
    };
    let rest = all_args.get(1..).unwrap_or(&[]);

    match cmd {
        "-h" | "--help" => write_help(USAGE),
        "help" => dispatch_help(rest),
        "-V" | "--version" | "version" => {
            writeln!(io::stdout(), "uirapia {VERSION}")
                .map_err(|e| CliError::Engine(e.to_string()))?;
            Ok(ExitCode::SUCCESS)
        }
        "scan" => cmd_scan(rest),
        "image" => image_cmd::cmd_image(rest),
        "sbom" => sbom_cmd::cmd_sbom(rest, VERSION),
        "advisories" => advisories_cmd::cmd_advisories(rest),
        "plugin" => plugin_cmd::cmd_plugin(rest),
        "rules" => cmd_rules(rest),
        "merge" => cmd_merge(rest),
        "diff" => diff_cmd::cmd_diff(rest),
        "doctor" => doctor_cmd::cmd_doctor(rest),
        "baseline" => baseline_cmd::cmd_baseline(rest),
        "init" => cmd_init(rest),
        "completions" => completions_cmd::cmd_completions(rest),
        "mcp" => cmd_mcp(rest),
        "lsp" => cmd_lsp(rest),
        unknown => Err(CliError::Usage(format!(
            "{} (run `uirapia --help`)",
            format_unknown_option("command", unknown, TOP_LEVEL_COMMANDS)
        ))),
    }
}

fn format_cli_error(err: &CliError) -> (String, ExitCode) {
    match err {
        CliError::Usage(msg) => (
            format!("uirapia error: {}", sanitize_terminal_text(msg)),
            ExitCode::from(2),
        ),
        CliError::Engine(msg) => (
            format!("uirapia engine error: {}", sanitize_terminal_text(msg)),
            ExitCode::from(3),
        ),
    }
}

fn main() -> ExitCode {
    match dispatch() {
        Ok(code) => code,
        Err(err) => {
            let (line, code) = format_cli_error(&err);
            let _ = writeln!(io::stderr(), "{line}");
            code
        }
    }
}

#[cfg(test)]
mod tests {
    use uirapia_core::{Confidence, CweId, EngineKind, SourcePosition};

    use super::*;

    fn owned(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn output_format_parse_covers_all_variants_and_case_insensitivity() {
        assert_eq!(OutputFormat::parse("text").ok(), Some(OutputFormat::Text));
        assert_eq!(OutputFormat::parse("JSON").ok(), Some(OutputFormat::Json));
        assert_eq!(
            OutputFormat::parse(" Sarif ").ok(),
            Some(OutputFormat::Sarif)
        );
        assert_eq!(
            OutputFormat::parse("CycloneDX").ok(),
            Some(OutputFormat::CycloneDx)
        );
        assert_eq!(
            OutputFormat::parse("CDX").ok(),
            Some(OutputFormat::CycloneDx)
        );
        assert_eq!(
            OutputFormat::parse("OpenVEX").ok(),
            Some(OutputFormat::OpenVex)
        );
        assert_eq!(OutputFormat::parse("VEX").ok(), Some(OutputFormat::OpenVex));
        assert!(OutputFormat::parse("xml").is_err());
    }

    #[test]
    fn parse_scan_args_validates_all_flags_and_inline_values() {
        let ok_args = owned(&[
            "--format=cyclonedx",
            "--fail-on=medium",
            "--diff=origin/main",
            "--git-history",
            "auto",
            "--max-commits=250",
            "--baseline=.uirapia-baseline.json",
            "--advisory-db=.uirapia-advisories.json",
            "--rules=rules/custom.yaml",
            "-o=reports/out.cdx.json",
            "--color=never",
            "src",
        ]);
        let res = parse_scan_args(&ok_args);
        assert!(res.is_ok());
        if let Ok(parsed) = res {
            assert_eq!(parsed.fmt, OutputFormat::CycloneDx);
            assert!(parsed.inv.collect_sbom);
            assert!(parsed.inv.git_history);
            assert_eq!(parsed.inv.git_history_mode, Some(GitHistoryMode::Auto));
            assert_eq!(parsed.inv.fail_on_override, Some(Severity::Medium));
            assert_eq!(parsed.inv.diff_ref.as_deref(), Some("origin/main"));
            assert_eq!(parsed.inv.max_commits, Some(250));
            assert_eq!(parsed.inv.target, PathBuf::from("src"));
            assert_eq!(parsed.inv.custom_rule_paths.len(), 1);
            assert_eq!(
                parsed.output,
                OutputDest::File(PathBuf::from("reports/out.cdx.json"))
            );
            assert_eq!(parsed.color, ColorChoice::Never);
        }

        // Bare `--git-history` before a path must not consume the path.
        assert!(
            parse_scan_args(&owned(&["--git-history", "src"])).is_ok_and(|p| {
                p.inv.git_history
                    && p.inv.git_history_mode == Some(GitHistoryMode::Always)
                    && p.inv.target == Path::new("src")
            })
        );
        assert!(
            parse_scan_args(&owned(&["--git-history", "--", "auto"])).is_ok_and(|p| {
                p.inv.git_history
                    && p.inv.git_history_mode == Some(GitHistoryMode::Always)
                    && p.inv.target == Path::new("auto")
            })
        );

        for bad in [
            vec!["--format"],
            vec!["--fail-on"],
            vec!["--fail-on", "extreme"],
            vec!["--diff"],
            vec!["--max-commits"],
            vec!["--max-commits", "abc"],
            vec!["--baseline"],
            vec!["--advisory-db"],
            vec!["--rules"],
            vec!["--require-fresh-advisories=true"],
            vec!["--output"],
            vec!["--color=purple"],
            vec!["--unknown-flag"],
            vec!["one", "two"],
        ] {
            assert!(
                parse_scan_args(&owned(&bad)).is_err(),
                "expected err for {bad:?}"
            );
        }
    }

    #[test]
    fn severity_badge_and_text_report_sanitize_terminal_sequences() {
        for sev in [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ] {
            assert!(format_severity_badge(sev, false).starts_with('['));
            assert!(format_severity_badge(sev, true).contains("\x1b[0m"));
        }

        let mut sample = Finding::new(
            "UIRAPIA-\x1b[31mTEST-001\x1b[0m".to_string(),
            EngineKind::Sast,
            Severity::High,
            Confidence::High,
            "Unsafe \x1b]8;;https://evil.example\x07cmd\x1b]8;;\x07".to_string(),
            PathBuf::from("src/\u{202E}app.py"),
            SourcePosition::from_1_based(12, 4),
            "a".repeat(64),
        );
        sample.cwe = CweId::new(78);
        sample.vex_status = Some("under_\x1b[31minvestigation\x1b[0m".to_string());
        sample.snippet = Some("os.system(cmd)\x1b[31m".to_string());
        let mut buf = Vec::new();
        assert!(write_text_report_with_chains(&[sample], &[], &mut buf, false).is_ok());
        let txt = String::from_utf8_lossy(&buf);
        assert!(txt.contains(
            "[HIGH] UIRAPIA-TEST-001 (CWE-78) [vex: under_investigation] src/app.py:12:4"
        ));
        assert!(txt.contains("Unsafe cmd"));
        assert!(txt.contains("    | os.system(cmd)"));
        assert!(!txt.contains('\x1b'));
        assert!(!txt.contains('\u{202E}'));
    }

    #[test]
    fn parse_scan_args_supports_git_history_modes_and_freshness_flags() {
        assert!(
            parse_scan_args(&owned(&[
                "--git-history=auto",
                "--require-fresh-advisories",
                "--max-advisory-age-hours=48",
                "--fail-on-ssvc=track-star",
                "-o",
                "-",
            ]))
            .is_ok_and(|p| {
                p.inv.git_history
                    && p.inv.git_history_mode == Some(GitHistoryMode::Auto)
                    && p.inv.require_fresh_advisories
                    && p.inv.max_advisory_age_hours == Some(48)
                    && p.inv.fail_on_ssvc == Some(SsvcDecision::TrackStar)
                    && p.output.is_stdout()
            })
        );
        assert!(
            parse_scan_args(&owned(&["--no-chains"]))
                .is_ok_and(|p| p.inv.chains_mode == scan_engine::ChainsMode::Disable)
        );
        assert!(parse_scan_args(&owned(&["--no-chains=true"])).is_err());
        assert!(parse_scan_args(&owned(&["--fail-on-ssvc", "track"])).is_err());
        assert!(parse_scan_args(&owned(&["--fail-on-ssvc", "bogus"])).is_err());
        assert!(
            parse_scan_args(&owned(&["--git-history=never"])).is_ok_and(|p| {
                !p.inv.git_history && p.inv.git_history_mode == Some(GitHistoryMode::Never)
            })
        );
        assert!(parse_scan_args(&owned(&["--git-history=bogus"])).is_err());
        assert!(parse_scan_args(&owned(&["--max-advisory-age-hours"])).is_err());
        assert!(parse_scan_args(&owned(&["--max-advisory-age-hours", "bad"])).is_err());
    }

    #[test]
    fn cli_parsers_handle_double_dash_init_rules_merge_and_help() {
        assert_eq!(
            parse_init_args(&owned(&["--agents", "--force", "--", "-ws"])).ok(),
            Some(InitArgs {
                target: PathBuf::from("-ws"),
                install_agents: true,
                force: true,
            })
        );
        assert!(parse_init_args(&owned(&["--force=1"])).is_err());
        assert!(parse_init_args(&owned(&["one", "two"])).is_err());
        assert!(parse_init_args(&owned(&["--", "one", "two"])).is_err());
        assert!(parse_init_args(&owned(&["--bogus"])).is_err());

        assert!(validate_no_args("mcp", &owned(&[])).is_ok());
        assert!(validate_no_args("mcp", &owned(&["--"])).is_ok());
        assert!(matches!(
            validate_no_args("mcp", &owned(&["--", "extra"])),
            Err(CliError::Usage(ref msg))
                if msg.contains("unknown `mcp` argument `extra`")
                    && !msg.contains("argument `--`")
        ));
        assert!(matches!(
            validate_no_args("lsp", &owned(&["--bad"])),
            Err(CliError::Usage(ref msg)) if msg.contains("unknown `lsp` argument `--bad`")
        ));

        let merge_args = owned(&["-o=out.sarif", "a.sarif", "--", "-b.sarif", "--", "c.sarif"]);
        assert!(parse_merge_args(&merge_args).is_ok_and(|m| {
            m.output == OutputDest::File(PathBuf::from("out.sarif"))
                && m.paths == vec!["a.sarif", "-b.sarif", "--", "c.sarif"]
        }));
        assert!(parse_merge_args(&owned(&["--"])).is_err());
        assert!(parse_merge_args(&owned(&["--unknown-flag", "a.sarif"])).is_err());
        assert!(parse_merge_args(&owned(&["--", "-dash.sarif"])).is_ok());

        assert!(
            parse_rules_list_args(&owned(&[
                "--format=JSON",
                "--engine=SAST",
                "--severity=HIGH",
                "--language=py",
            ]))
            .is_ok_and(|r| {
                r.fmt == TextOrJsonFormat::Json
                    && r.engine_filter == Some(EngineKind::Sast)
                    && r.severity_filter == Some(Severity::High)
                    && r.language_filter.as_deref() == Some("python")
            })
        );
        assert!(parse_rules_list_args(&owned(&["--engine=bogus"])).is_err());
        assert!(parse_rules_list_args(&owned(&["--severity=bogus"])).is_err());
        assert!(parse_rules_list_args(&owned(&["--language="])).is_err());

        assert!(dispatch_help(&owned(&["scan", "--"])).is_err());
        assert!(dispatch_help(&owned(&["advisories", "sync"])).is_ok());
        assert!(dispatch_help(&owned(&["advisories", "bogus"])).is_err());
        assert!(dispatch_help(&owned(&["plugin", "bogus"])).is_err());
        assert!(dispatch_help(&owned(&["rules", "explain"])).is_ok());
        assert!(dispatch_help(&owned(&["rules", "bogus"])).is_err());
    }

    #[test]
    fn parse_scan_args_validates_max_line_bytes_and_slow_files_ms() {
        assert!(
            parse_scan_args(&owned(&[
                "--max-line-bytes",
                "65536",
                "--slow-files-ms",
                "0"
            ]))
            .is_ok_and(|p| {
                p.inv.max_line_bytes_override == Some(65_536) && p.inv.slow_files_ms == Some(0)
            })
        );
        assert!(
            parse_scan_args(&owned(&["--max-line-bytes=1024", "--slow-files-ms=250"])).is_ok_and(
                |p| {
                    p.inv.max_line_bytes_override == Some(1_024) && p.inv.slow_files_ms == Some(250)
                }
            )
        );
        for bad in [
            vec!["--max-line-bytes"],
            vec!["--max-line-bytes", "0"],
            vec!["--max-line-bytes=0"],
            vec!["--max-line-bytes=abc"],
            vec!["--max-line-bytes=-5"],
            vec!["--slow-files-ms"],
            vec!["--slow-files-ms=abc"],
            vec!["--slow-files-ms=-1"],
        ] {
            assert!(
                parse_scan_args(&owned(&bad)).is_err(),
                "expected err for {bad:?}"
            );
        }
    }

    #[test]
    fn stderr_formatters_truncate_and_sanitize_long_line_and_slow_file_paths() {
        let mut report = ScanReport {
            findings: Vec::new(),
            attack_chains: Vec::new(),
            suppressed_findings: Vec::new(),
            vex_policy: None,
            files_scanned: 0,
            history_commits_scanned: 0,
            suppressed_count: 0,
            effective_fail_on: Severity::High,
            effective_fail_on_ssvc: None,
            asset_context: uirapia_core::ContextSectionConfig::default(),
            workspace_name: "ws".to_string(),
            sbom_report: uirapia_core::SbomReport::default(),
            active_rules: Vec::new(),
            advisories_status: None,
            git_history_ran: false,
            git_history_skipped_note: None,
            effective_max_line_bytes: Some(256),
            skipped_long_line_files: Vec::new(),
            slow_files: Vec::new(),
            rule_policy_audit: uirapia_core::RulePolicyAudit::default(),
        };
        let mut buf = Vec::new();
        assert!(write_skipped_long_line_warning(&report, &mut buf).is_ok());
        assert_eq!(buf, Vec::<u8>::new());

        for idx in 0..7 {
            let name = if idx == 0 {
                "bad/\x1b[31m\u{202E}file0.min.js".to_string()
            } else {
                format!("file{idx}.min.js")
            };
            report
                .skipped_long_line_files
                .push(scan_engine::SkippedLongLineFile {
                    rel_path: PathBuf::from(name),
                    line_bytes: 500 + idx,
                });
        }
        assert!(write_skipped_long_line_warning(&report, &mut buf).is_ok());
        let warn_txt = String::from_utf8_lossy(&buf);
        assert!(warn_txt.contains(
            "uirapia warning: skipped 7 file(s) with lines exceeding max_line_bytes (256 B):"
        ));
        assert!(warn_txt.contains("bad/file0.min.js (500 B)"));
        assert!(warn_txt.contains("... (+2 more)"));
        assert!(!warn_txt.contains('\x1b'));
        assert!(!warn_txt.contains('\u{202E}'));

        let mut slow_buf = Vec::new();
        assert!(write_slow_files_report(&[], 10, &mut slow_buf).is_ok());
        assert_eq!(slow_buf, Vec::<u8>::new());

        let slow_items: Vec<SlowFileTiming> = (0..52)
            .map(|idx| SlowFileTiming {
                rel_path: PathBuf::from(if idx == 0 {
                    "src/\x1b[33m\u{202E}slow0.js".to_string()
                } else {
                    format!("src/slow{idx}.js")
                }),
                elapsed_ms: 1_000 - idx,
            })
            .collect();
        assert!(write_slow_files_report(&slow_items, 10, &mut slow_buf).is_ok());
        let slow_txt = String::from_utf8_lossy(&slow_buf);
        assert!(slow_txt.contains("uirapia slow-files: 52 file(s) >= 10 ms (slowest first):"));
        assert!(slow_txt.contains("  1000 ms  src/slow0.js"));
        assert!(slow_txt.contains("  ... (+2 more file(s) >= 10 ms)"));
        assert!(!slow_txt.contains('\x1b'));
        assert!(!slow_txt.contains('\u{202E}'));
    }

    #[test]
    fn count_blocking_findings_evaluates_severity_ssvc_and_combined_gates() {
        let mk = |sev: Severity, dec: SsvcDecision| {
            let mut f = Finding::new(
                "UIRAPIA-TEST-001".to_string(),
                EngineKind::Sast,
                sev,
                uirapia_core::Confidence::High,
                "msg".to_string(),
                PathBuf::from("a.rs"),
                uirapia_core::SourcePosition::one(),
                "0".repeat(64),
            );
            f.ssvc_decision = Some(dec);
            f
        };

        assert_eq!(
            count_blocking_findings(
                &[mk(Severity::Critical, SsvcDecision::Track)],
                Severity::High,
                Some(Severity::Critical),
                Some(SsvcDecision::Act),
            ),
            (1, "critical or ssvc:act".to_string())
        );
        assert_eq!(
            count_blocking_findings(
                &[mk(Severity::Medium, SsvcDecision::Attend)],
                Severity::High,
                Some(Severity::Critical),
                Some(SsvcDecision::Attend),
            ),
            (1, "critical or ssvc:attend".to_string())
        );
        assert_eq!(
            count_blocking_findings(
                &[mk(Severity::Medium, SsvcDecision::Track)],
                Severity::High,
                Some(Severity::Critical),
                Some(SsvcDecision::Act),
            ),
            (0, "critical or ssvc:act".to_string())
        );
        assert_eq!(
            count_blocking_findings(
                &[mk(Severity::Medium, SsvcDecision::Track)],
                Severity::High,
                None,
                Some(SsvcDecision::Attend),
            ),
            (0, "ssvc:attend".to_string())
        );
        assert_eq!(
            count_blocking_findings(
                &[mk(Severity::Medium, SsvcDecision::Attend)],
                Severity::High,
                None,
                Some(SsvcDecision::Attend),
            ),
            (1, "ssvc:attend".to_string())
        );
        assert_eq!(
            count_blocking_findings(
                &[mk(Severity::Low, SsvcDecision::Track)],
                Severity::High,
                None,
                None,
            ),
            (0, "high".to_string())
        );
        assert_eq!(
            count_blocking_findings(
                &[mk(Severity::High, SsvcDecision::Track)],
                Severity::High,
                None,
                None,
            ),
            (1, "high".to_string())
        );
    }

    #[test]
    fn render_scan_report_cyclonedx_preserves_vex_suppressed_vulnerabilities() {
        let mut active_vuln = uirapia_core::SbomVulnerability::new(
            "CVE-2026-9999".to_string(),
            "pkg:cargo/pkg-b@1.0.0".to_string(),
            "pkg-b".to_string(),
            "1.0.0".to_string(),
            "1.0.1".to_string(),
            "cargo".to_string(),
            "Cargo.lock".to_string(),
            Severity::High,
            "active".to_string(),
            true,
            0.2,
            false,
            "1".repeat(64),
        );
        active_vuln.reachability_provenance =
            Some(uirapia_core::ReachabilityProvenance::DirectImport);

        let mut suppressed_vuln = uirapia_core::SbomVulnerability::new(
            "CVE-2026-8888".to_string(),
            "pkg:cargo/pkg-a@1.0.0".to_string(),
            "pkg-a".to_string(),
            "1.0.0".to_string(),
            "1.0.1".to_string(),
            "cargo".to_string(),
            "Cargo.lock".to_string(),
            Severity::High,
            "suppressed".to_string(),
            true,
            0.2,
            false,
            "2".repeat(64),
        );
        suppressed_vuln.aliases = vec!["GHSA-8888-aaaa-bbbb".to_string()];
        suppressed_vuln.reachability_provenance =
            Some(uirapia_core::ReachabilityProvenance::DirectImport);

        let active_finding = Finding::new(
            "UIRAPIA-SCA-001".to_string(),
            EngineKind::Sca,
            Severity::High,
            uirapia_core::Confidence::High,
            "active".to_string(),
            PathBuf::from("Cargo.lock"),
            uirapia_core::SourcePosition::one(),
            active_vuln.fingerprint.clone(),
        );
        let bl = uirapia_core::Baseline::new(
            Vec::new(),
            vec![uirapia_core::OpenVexRule::new(
                "GHSA-8888-aaaa-bbbb".to_string(),
                Some("cargo".to_string()),
                None,
                Some("pkg-a".to_string()),
                Some("1.0.0".to_string()),
                "not_affected".to_string(),
                "vulnerable_code_not_present".to_string(),
            )],
        );
        let policy = uirapia_core::VexPolicy::from_baseline(bl, uirapia_core::VexAuthority::Local);
        let report = ScanReport {
            findings: vec![active_finding],
            attack_chains: Vec::new(),
            suppressed_findings: Vec::new(),
            vex_policy: Some(policy),
            files_scanned: 1,
            history_commits_scanned: 0,
            suppressed_count: 1,
            effective_fail_on: Severity::High,
            effective_fail_on_ssvc: None,
            asset_context: uirapia_core::ContextSectionConfig::default(),
            workspace_name: "ws".to_string(),
            sbom_report: uirapia_core::SbomReport::new(
                Vec::new(),
                vec![active_vuln, suppressed_vuln],
            ),
            active_rules: Vec::new(),
            advisories_status: None,
            git_history_ran: false,
            git_history_skipped_note: None,
            effective_max_line_bytes: None,
            skipped_long_line_files: Vec::new(),
            slow_files: Vec::new(),
            rule_policy_audit: uirapia_core::RulePolicyAudit::default(),
        };

        let rendered = render_scan_report(OutputFormat::CycloneDx, &report, false);
        assert!(rendered.is_ok());
        if let Ok(json) = rendered {
            let parsed = uirapia_sarif::parse_cyclonedx_json(&json);
            assert!(parsed.is_ok());
            if let Ok(bom) = parsed {
                let vulns = bom.vulnerabilities.unwrap_or_default();
                assert_eq!(vulns.len(), 2);
                let supp = vulns.iter().find(|v| v.id == "CVE-2026-8888");
                assert_eq!(
                    supp.map(|v| v.analysis.state.as_str()),
                    Some("not_affected")
                );
                let act = vulns.iter().find(|v| v.id == "CVE-2026-9999");
                assert_eq!(act.map(|v| v.analysis.state.as_str()), Some("in_triage"));
            }
        }
    }

    #[test]
    fn format_cli_error_sanitizes_ansi_and_bidi_for_usage_and_engine_errors() {
        let (usage_line, usage_code) =
            format_cli_error(&CliError::Usage("bad\x1b[31m\u{202E}flag".to_string()));
        assert_eq!(usage_code, ExitCode::from(2));
        assert_eq!(usage_line, "uirapia error: badflag");

        let (eng_line, eng_code) =
            format_cli_error(&CliError::Engine("boom\x1b[1;31m\u{202D}io".to_string()));
        assert_eq!(eng_code, ExitCode::from(3));
        assert_eq!(eng_line, "uirapia engine error: boomio");
    }
}
