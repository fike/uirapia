// SPDX-License-Identifier: Apache-2.0

//! Uirapia single-binary CLI (`scan`, `image`, `sbom`, `advisories`, `plugin`, `rules`, `merge`, `mcp`, `lsp`, `init`).
//!
//! Stream hygiene: structured outputs (`json`, `sarif`, `cyclonedx`, `openvex`, `text` report)
//! go to `stdout`; progress summaries and errors go to `stderr`; honors `NO_COLOR` and `TERM=dumb`.

mod advisories_cmd;
mod image_cmd;
mod init_cmd;
mod pipeline;
mod plugin_cmd;
mod sbom_cmd;
mod triage_vex;

use std::collections::HashSet;
use std::env;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use pipeline::{
    ScanError, ScanInvocation, UirapiaMcpEngine, execute_scan, resolve_custom_rules,
    scan_in_memory_document,
};
use uirapia_core::{
    Finding, GitHistoryMode, MAX_SARIF_INPUT_BYTES, SbomReport, Severity, UirapiaConfig,
    discover_workspace_root, read_bounded_regular_file,
};
use uirapia_sarif::{
    build_cyclonedx_bom_with_baseline, build_openvex_document, findings_to_sarif, merge_sarif_logs,
    parse_sarif_json, to_cyclonedx_json_pretty, to_openvex_json_pretty, to_sarif_json_pretty,
};

pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
Uirapia — Agentic-First Rust AppSec Engine (Apache-2.0)

USAGE:
    uirapia <COMMAND> [OPTIONS]

COMMANDS:
    scan [PATH]               Scan repository or file (SAST, Secrets, Reachable SCA, IaC/MCP)
    image <ARCHIVE>           Stream OCI / Docker archive (.tar, .tar.gz, .tar.zst) without Docker
    sbom [PATH|--image TAR]   Emit CycloneDX 1.6 SBOM or OpenVEX v0.2.0 statement (--with-vex)
    advisories <sync|status>  Sync OSV.dev + EPSS/KEV advisories or inspect offline cache freshness
    plugin <SUBCMD>           Manage & run SHA-256 verified plugins (list, trust, verify, remove, run)
    rules [--format json]     List built-in and custom YAML detection rules (--rules <PATH>)
    merge <SARIF...>          Deduplicate and merge multiple SARIF 2.1.0 reports
    mcp                       Start Model Context Protocol (MCP) JSON-RPC server over stdio
    lsp                       Start Language Server Protocol (LSP) server over stdio
    init [PATH] [--agents]    Create uirapia.toml and optionally install AppSec Agent Skills & reviewer subagent
    version                   Print version information
    help                      Print this help message

SCAN OPTIONS:
    --format <text|json|sarif|cyclonedx|openvex>  Output format (default: text)
    --fail-on <SEVERITY>                          Exit 1 if findings >= info|low|medium|high|critical (default: high)
    --diff <GIT_REF>                              Scan only files changed relative to <GIT_REF>
    --git-history[=<never|auto|always>]           Stream .git commit history diffs (`auto` skips .git-less sandboxes)
    --max-commits <N>                             Limit --git-history depth (default: 500, 0 = all)
    --baseline <FILE>                             Suppress findings via .uirapia-baseline.json or OpenVEX JSON
    --advisory-db <FILE>                          Load additional SCA advisories from JSON <FILE>
    --require-fresh-advisories                    Fail closed (exit 2) if lockfiles lack a fresh advisory cache
    --max-advisory-age-hours <HOURS>              Maximum age in hours before advisory cache is stale (default: 168)
    --rules <PATH>                                Load custom YAML SAST rule pack(s) from file or directory
";

const SCAN_USAGE: &str = "\
Run single-pass SAST, Secrets, Reachable SCA, and IaC/MCP checks.

USAGE:
    uirapia scan [PATH] [OPTIONS]

OPTIONS:
    -f, --format <FORMAT>      Output format: text, json, sarif, cyclonedx|cdx, openvex|vex (default: text)
    --fail-on <SEVERITY>       Exit 1 if findings >= info|low|medium|high|critical (default: uirapia.toml or high)
    --diff <GIT_REF>           Scan files changed relative to <GIT_REF> plus untracked files
    --git-history[=<MODE>]     Stream .git commit history diffs (`always` default, `auto` skips .git-less sandboxes, `never`)
    --max-commits <N>          Limit --git-history depth (default: 500, 0 = all)
    --baseline <FILE>          Suppress findings via .uirapia-baseline.json or OpenVEX JSON
    --advisory-db <FILE>       Load additional SCA advisories from JSON <FILE>
    --require-fresh-advisories Fail closed (exit 2) when lockfiles lack a fresh advisory cache
    --max-advisory-age-hours <N> Max age in hours for fresh advisory cache check (default: 168)
    --rules <PATH>             Load custom YAML SAST rule pack(s) from file or directory
    -h, --help                 Print this help message
";

const RULES_USAGE: &str = "\
List built-in and custom declarative YAML detection rules.

USAGE:
    uirapia rules [OPTIONS]

OPTIONS:
    -f, --format <FORMAT>      Output format: text or json (default: text)
    --rules <PATH>             Load custom YAML SAST rule pack(s) from file or directory
    -h, --help                 Print this help message
";

const MERGE_USAGE: &str = "\
Deduplicate and merge multiple OASIS SARIF 2.1.0 reports.

USAGE:
    uirapia merge <SARIF...>

OPTIONS:
    -h, --help                 Print this help message
";

const INIT_USAGE: &str = "\
Create starter uirapia.toml and optionally install AppSec Agent Skills.

USAGE:
    uirapia init [PATH] [OPTIONS]

OPTIONS:
    --agents                   Install .agents/skills/ and .agents/subagents/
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

pub(crate) fn has_help_flag(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            break;
        }
        if arg == "-h" || arg == "--help" {
            return true;
        }
    }
    false
}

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
        match raw {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "sarif" => Ok(Self::Sarif),
            "cyclonedx" | "cdx" => Ok(Self::CycloneDx),
            "openvex" | "vex" => Ok(Self::OpenVex),
            other => Err(CliError::Usage(format!("unsupported --format `{other}`"))),
        }
    }
}

#[derive(Debug)]
pub(crate) enum CliError {
    Usage(String),
    Engine(String),
}

pub(crate) fn use_ansi_color() -> bool {
    if env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if env::var("TERM").is_ok_and(|t| t == "dumb") {
        return false;
    }
    io::stdout().is_terminal()
}

fn format_severity_badge(sev: Severity, color: bool) -> String {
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

fn write_text_report(findings: &[Finding], out: &mut dyn Write, color: bool) -> io::Result<()> {
    for f in findings {
        let badge = format_severity_badge(f.severity, color);
        let cwe_str = f.cwe.map_or_else(String::new, |c| format!(" ({c})"));
        let vex_str = f
            .vex_status
            .as_deref()
            .map_or_else(String::new, |v| format!(" [vex: {v}]"));
        writeln!(
            out,
            "{badge} {}{cwe_str}{vex_str} {}:{}:{} — {}",
            f.rule_id,
            f.path.display(),
            f.start.line,
            f.start.column,
            f.message
        )?;
        if let Some(snippet) = &f.snippet
            && !snippet.is_empty()
        {
            writeln!(out, "    | {snippet}")?;
        }
    }
    Ok(())
}

fn next_arg_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    missing_msg: &str,
) -> Result<&'a str, CliError> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| CliError::Usage(missing_msg.to_string()))
}

fn parse_scan_args(args: &[String]) -> Result<(ScanInvocation, OutputFormat), CliError> {
    let mut inv = ScanInvocation {
        target: PathBuf::from("."),
        ..ScanInvocation::default()
    };
    let mut target_set = false;
    let mut fmt = OutputFormat::Text;

    let mut after_double_dash = false;
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if after_double_dash {
            if target_set {
                return Err(CliError::Usage(format!("unexpected extra path `{arg}`")));
            }
            inv.target = PathBuf::from(arg);
            target_set = true;
            idx += 1;
            continue;
        }
        match arg.as_str() {
            "--" => after_double_dash = true,
            "--format" | "-f" => {
                let val = next_arg_value(args, &mut idx, "--format requires a value")?;
                fmt = OutputFormat::parse(val)?;
            }
            "--fail-on" => {
                let val = next_arg_value(args, &mut idx, "--fail-on requires a severity")?;
                let parsed = Severity::parse(val)
                    .ok_or_else(|| CliError::Usage(format!("invalid --fail-on `{val}`")))?;
                inv.fail_on_override = Some(parsed);
            }
            "--diff" => {
                let val = next_arg_value(args, &mut idx, "--diff requires a git ref")?;
                inv.diff_ref = Some(val.to_string());
            }
            "--git-history" => {
                inv.git_history = true;
                inv.git_history_mode = Some(GitHistoryMode::Always);
            }
            val if val.starts_with("--git-history=") => {
                let raw_mode = val.strip_prefix("--git-history=").unwrap_or("");
                let parsed = GitHistoryMode::parse(raw_mode).ok_or_else(|| {
                    CliError::Usage(format!(
                        "invalid --git-history mode `{raw_mode}` (expected `never`, `auto`, or `always`)"
                    ))
                })?;
                inv.git_history = parsed.is_enabled();
                inv.git_history_mode = Some(parsed);
            }
            "--max-commits" => {
                let val = next_arg_value(args, &mut idx, "--max-commits requires a commit count")?;
                let parsed = val
                    .parse::<usize>()
                    .map_err(|_| CliError::Usage(format!("invalid --max-commits `{val}`")))?;
                inv.max_commits = Some(parsed);
            }
            "--baseline" => {
                let val = next_arg_value(args, &mut idx, "--baseline requires a file path")?;
                inv.baseline_path = Some(PathBuf::from(val));
            }
            "--advisory-db" => {
                let val = next_arg_value(args, &mut idx, "--advisory-db requires a file path")?;
                inv.advisory_db_path = Some(PathBuf::from(val));
            }
            "--require-fresh-advisories" => {
                inv.require_fresh_advisories = true;
            }
            "--max-advisory-age-hours" => {
                let val = next_arg_value(
                    args,
                    &mut idx,
                    "--max-advisory-age-hours requires an integer hour value",
                )?;
                let parsed = val.parse::<u64>().map_err(|_| {
                    CliError::Usage(format!("invalid --max-advisory-age-hours `{val}`"))
                })?;
                inv.max_advisory_age_hours = Some(parsed);
            }
            "--rules" => {
                let val =
                    next_arg_value(args, &mut idx, "--rules requires a file or directory path")?;
                inv.custom_rule_paths.push(PathBuf::from(val));
            }
            flag if flag.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown scan option `{flag}`")));
            }
            positional => {
                if target_set {
                    return Err(CliError::Usage(format!(
                        "unexpected extra path `{positional}`"
                    )));
                }
                inv.target = PathBuf::from(positional);
                target_set = true;
            }
        }
        idx += 1;
    }

    inv.collect_sbom = matches!(fmt, OutputFormat::CycloneDx | OutputFormat::OpenVex);
    Ok((inv, fmt))
}

pub(crate) fn render_scan_report(
    fmt: OutputFormat,
    report: &pipeline::ScanReport,
    color: bool,
) -> Result<String, CliError> {
    match fmt {
        OutputFormat::Text => {
            let mut buf = Vec::new();
            write_text_report(&report.findings, &mut buf, color)
                .map_err(|e| CliError::Engine(format!("format error: {e}")))?;
            Ok(String::from_utf8_lossy(&buf).into_owned())
        }
        OutputFormat::Json => serde_json::to_string_pretty(&report.findings)
            .map_err(|e| CliError::Engine(format!("JSON error: {e}"))),
        OutputFormat::Sarif => {
            let sarif = findings_to_sarif(&report.findings, &report.active_rules, VERSION);
            to_sarif_json_pretty(&sarif).map_err(CliError::Engine)
        }
        OutputFormat::CycloneDx => {
            let active_fps: HashSet<&str> = report
                .findings
                .iter()
                .map(|f| f.fingerprint.as_str())
                .collect();
            let filtered_report = SbomReport {
                components: report.sbom_report.components.clone(),
                vulnerabilities: report
                    .sbom_report
                    .vulnerabilities
                    .iter()
                    .filter(|v| active_fps.contains(v.fingerprint.as_str()))
                    .cloned()
                    .collect(),
            };
            let bom = build_cyclonedx_bom_with_baseline(
                &report.workspace_name,
                &filtered_report,
                true,
                report.loaded_baseline.as_ref(),
                VERSION,
                None,
            );
            to_cyclonedx_json_pretty(&bom).map_err(CliError::Engine)
        }
        OutputFormat::OpenVex => {
            let doc = build_openvex_document(
                &report.workspace_name,
                &report.sbom_report,
                report.loaded_baseline.as_ref(),
                VERSION,
                None,
            );
            to_openvex_json_pretty(&doc).map_err(CliError::Engine)
        }
    }
}

fn cmd_scan(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args) {
        return write_help(SCAN_USAGE);
    }
    let (inv, fmt) = parse_scan_args(args)?;
    let report = execute_scan(&inv).map_err(|err| match err {
        ScanError::ConfigOrInput(m) => CliError::Usage(m),
        ScanError::Engine(m) => CliError::Engine(m),
    })?;
    let color = use_ansi_color();
    let rendered = render_scan_report(fmt, &report, color)?;
    if !rendered.is_empty() {
        let mut stdout = io::stdout().lock();
        write!(stdout, "{rendered}")
            .and_then(|()| {
                if rendered.ends_with('\n') {
                    Ok(())
                } else {
                    writeln!(stdout)
                }
            })
            .map_err(|e| CliError::Engine(format!("stdout error: {e}")))?;
    }

    if let Some(skip_note) = &report.git_history_skipped_note {
        let _ = writeln!(io::stderr(), "uirapia note: {skip_note}");
    }
    if let Some(adv) = &report.advisories_status
        && adv.sync_recommended
        && adv.workspace_lockfiles > 0
    {
        match adv.cache_state.as_str() {
            "missing" => {
                let _ = writeln!(
                    io::stderr(),
                    "uirapia note: {} lockfile(s) scanned with built-in catalog only ({} advisories); run 'uirapia advisories sync .' for full OSV/EPSS coverage.",
                    adv.workspace_lockfiles,
                    adv.effective_advisories
                );
            }
            "stale" => {
                let age_desc = match adv.cache_age_hours {
                    Some(age) if age > adv.max_age_hours => {
                        format!("{age}h old > {}h limit", adv.max_age_hours)
                    }
                    Some(_) => {
                        format!(">{}h old (limit {}h)", adv.max_age_hours, adv.max_age_hours)
                    }
                    None => format!("unknown cache age (limit {}h)", adv.max_age_hours),
                };
                let _ = writeln!(
                    io::stderr(),
                    "uirapia note: {} lockfile(s) scanned with stale advisory cache ({age_desc}, {} advisories); run 'uirapia advisories sync .' to refresh OSV/EPSS coverage.",
                    adv.workspace_lockfiles,
                    adv.effective_advisories
                );
            }
            _ => {
                let _ = writeln!(
                    io::stderr(),
                    "uirapia note: advisory cache is invalid for {} lockfile(s); run 'uirapia advisories sync .' to regenerate.",
                    adv.workspace_lockfiles
                );
            }
        }
    }

    let fail_on = report.effective_fail_on;
    let blocking = report
        .findings
        .iter()
        .filter(|f| f.severity >= fail_on)
        .count();
    if report.history_commits_scanned > 0
        || report.git_history_ran
        || (inv.git_history && report.git_history_skipped_note.is_none())
    {
        let _ = writeln!(
            io::stderr(),
            "uirapia: scanned {} file(s) and {} commit(s) -> {} finding(s) ({blocking} >= {fail_on}, {} suppressed)",
            report.files_scanned,
            report.history_commits_scanned,
            report.findings.len(),
            report.suppressed_count
        );
    } else {
        let _ = writeln!(
            io::stderr(),
            "uirapia: scanned {} file(s) -> {} finding(s) ({blocking} >= {fail_on}, {} suppressed)",
            report.files_scanned,
            report.findings.len(),
            report.suppressed_count
        );
    }

    if blocking > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn cmd_rules(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args) {
        return write_help(RULES_USAGE);
    }
    let mut json_mode = false;
    let mut custom_rule_paths = Vec::new();
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        match arg.as_str() {
            "--format" | "-f" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| CliError::Usage("--format requires a value".to_string()))?;
                match val.as_str() {
                    "json" => json_mode = true,
                    "text" => json_mode = false,
                    other => {
                        return Err(CliError::Usage(format!("unsupported --format `{other}`")));
                    }
                }
            }
            "--rules" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    CliError::Usage("--rules requires a file or directory path".to_string())
                })?;
                custom_rule_paths.push(PathBuf::from(val));
            }
            "--" => {
                if let Some(extra) = args.get(idx + 1) {
                    return Err(CliError::Usage(format!("unknown rules option `{extra}`")));
                }
                break;
            }
            other => return Err(CliError::Usage(format!("unknown rules option `{other}`"))),
        }
        idx += 1;
    }

    let cwd =
        env::current_dir().map_err(|e| CliError::Engine(format!("failed resolving CWD: {e}")))?;
    let ws_root = discover_workspace_root(&cwd);
    let repo_cfg = UirapiaConfig::load_from_root(&ws_root).map_err(CliError::Usage)?;
    let (_custom, rules) =
        resolve_custom_rules(Some(&ws_root), Some(&repo_cfg), &custom_rule_paths).map_err(
            |err| match err {
                ScanError::ConfigOrInput(m) => CliError::Usage(m),
                ScanError::Engine(m) => CliError::Engine(m),
            },
        )?;
    let mut stdout = io::stdout().lock();
    if json_mode {
        let payload = serde_json::to_string_pretty(&rules)
            .map_err(|e| CliError::Engine(format!("JSON error: {e}")))?;
        writeln!(stdout, "{payload}").map_err(|e| CliError::Engine(e.to_string()))?;
    } else {
        for r in &rules {
            let cwe = r.cwe.map_or_else(|| "-".to_string(), |c| c.to_string());
            writeln!(
                stdout,
                "{:<18} {:<8} {:<8} {:<9} {}",
                r.id,
                format!("{:?}", r.engine).to_ascii_lowercase(),
                r.severity,
                cwe,
                r.message
            )
            .map_err(|e| CliError::Engine(e.to_string()))?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn parse_merge_paths(args: &[String]) -> Result<Vec<&str>, CliError> {
    let mut paths: Vec<&str> = Vec::with_capacity(args.len());
    let mut after_double_dash = false;
    for arg in args {
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && arg.starts_with('-') {
            return Err(CliError::Usage(format!("unknown merge flag `{arg}`")));
        }
        paths.push(arg.as_str());
    }
    if paths.is_empty() {
        return Err(CliError::Usage(
            "merge requires at least one SARIF file path".to_string(),
        ));
    }
    Ok(paths)
}

fn cmd_merge(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args) {
        return write_help(MERGE_USAGE);
    }
    let paths = parse_merge_paths(args)?;
    let mut logs = Vec::with_capacity(paths.len());
    for path in paths {
        let bytes = read_bounded_regular_file(Path::new(path), MAX_SARIF_INPUT_BYTES, true)
            .map_err(|err| CliError::Usage(format!("failed reading SARIF `{path}`: {err}")))?;
        let raw = String::from_utf8(bytes).map_err(|err| {
            CliError::Usage(format!("failed reading SARIF `{path}` as UTF-8: {err}"))
        })?;
        logs.push(parse_sarif_json(&raw).map_err(CliError::Usage)?);
    }
    let merged = merge_sarif_logs(&logs, VERSION);
    let json = to_sarif_json_pretty(&merged).map_err(CliError::Engine)?;
    writeln!(io::stdout(), "{json}").map_err(|e| CliError::Engine(e.to_string()))?;
    Ok(ExitCode::SUCCESS)
}

fn parse_init_args(args: &[String]) -> Result<(PathBuf, bool), CliError> {
    let mut install_agents = false;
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
        } else if arg == "--agents" {
            install_agents = true;
        } else if arg.starts_with('-') {
            return Err(CliError::Usage(format!("unknown init flag `{arg}`")));
        } else {
            if target_set {
                return Err(CliError::Usage(format!("unexpected extra path `{arg}`")));
            }
            target = PathBuf::from(arg);
            target_set = true;
        }
    }
    Ok((target, install_agents))
}

fn cmd_init(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args) {
        return write_help(INIT_USAGE);
    }
    let (target, install_agents) = parse_init_args(args)?;
    let written = init_cmd::run_init(&target, install_agents).map_err(CliError::Engine)?;
    for item in &written {
        let _ = writeln!(io::stderr(), "uirapia init: created {item}");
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
    if has_help_flag(args) {
        return write_help(MCP_USAGE);
    }
    validate_no_args("mcp", args)?;
    let engine = UirapiaMcpEngine::from_cwd().map_err(CliError::Engine)?;
    uirapia_mcp::serve_stdio(&engine, VERSION)
        .map(|()| ExitCode::SUCCESS)
        .map_err(CliError::Engine)
}

fn cmd_lsp(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args) {
        return write_help(LSP_USAGE);
    }
    validate_no_args("lsp", args)?;
    uirapia_lsp::serve_stdio(scan_in_memory_document, VERSION)
        .map(|()| ExitCode::SUCCESS)
        .map_err(CliError::Engine)
}

fn dispatch_help(rest: &[String]) -> Result<ExitCode, CliError> {
    let Some(target) = rest.first().map(String::as_str) else {
        return write_help(USAGE);
    };
    let nested = matches!(target, "advisories" | "plugin");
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
        (true, Some(sub)) => vec![sub.clone(), "--help".to_string()],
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
        "init" => cmd_init(&help_args),
        "mcp" => cmd_mcp(&help_args),
        "lsp" => cmd_lsp(&help_args),
        "version" => {
            writeln!(io::stdout(), "uirapia {VERSION}")
                .map_err(|e| CliError::Engine(e.to_string()))?;
            Ok(ExitCode::SUCCESS)
        }
        "help" | "-h" | "--help" => write_help(USAGE),
        unknown => Err(CliError::Usage(format!(
            "unknown command `{unknown}` (run `uirapia --help`)"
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
        "init" => cmd_init(rest),
        "mcp" => cmd_mcp(rest),
        "lsp" => cmd_lsp(rest),
        unknown => Err(CliError::Usage(format!(
            "unknown command `{unknown}` (run `uirapia --help`)"
        ))),
    }
}

fn main() -> ExitCode {
    match dispatch() {
        Ok(code) => code,
        Err(CliError::Usage(msg)) => {
            let _ = writeln!(io::stderr(), "uirapia error: {msg}");
            ExitCode::from(2)
        }
        Err(CliError::Engine(msg)) => {
            let _ = writeln!(io::stderr(), "uirapia engine error: {msg}");
            ExitCode::from(3)
        }
    }
}

#[cfg(test)]
mod tests {
    use uirapia_core::{Confidence, CweId, EngineKind, SourcePosition};

    use super::*;

    #[test]
    fn output_format_parse_covers_all_variants_and_errors() {
        assert_eq!(OutputFormat::parse("text").ok(), Some(OutputFormat::Text));
        assert_eq!(OutputFormat::parse("json").ok(), Some(OutputFormat::Json));
        assert_eq!(OutputFormat::parse("sarif").ok(), Some(OutputFormat::Sarif));
        assert_eq!(
            OutputFormat::parse("cyclonedx").ok(),
            Some(OutputFormat::CycloneDx)
        );
        assert_eq!(
            OutputFormat::parse("cdx").ok(),
            Some(OutputFormat::CycloneDx)
        );
        assert_eq!(
            OutputFormat::parse("openvex").ok(),
            Some(OutputFormat::OpenVex)
        );
        assert_eq!(OutputFormat::parse("vex").ok(), Some(OutputFormat::OpenVex));
        assert!(OutputFormat::parse("xml").is_err());
    }

    #[test]
    fn parse_scan_args_validates_all_flags_and_rejects_invalid_inputs() {
        let ok_args: Vec<String> = [
            "--format",
            "cyclonedx",
            "--fail-on",
            "medium",
            "--diff",
            "origin/main",
            "--git-history",
            "--max-commits",
            "250",
            "--baseline",
            ".uirapia-baseline.json",
            "--advisory-db",
            ".uirapia-advisories.json",
            "--rules",
            "rules/custom.yaml",
            "src",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let res = parse_scan_args(&ok_args);
        assert!(res.is_ok());
        if let Ok((inv, fmt)) = res {
            assert_eq!(fmt, OutputFormat::CycloneDx);
            assert!(inv.collect_sbom);
            assert!(inv.git_history);
            assert_eq!(inv.fail_on_override, Some(Severity::Medium));
            assert_eq!(inv.diff_ref.as_deref(), Some("origin/main"));
            assert_eq!(inv.max_commits, Some(250));
            assert_eq!(inv.target, PathBuf::from("src"));
            assert_eq!(inv.custom_rule_paths.len(), 1);
        }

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
            vec!["--unknown-flag"],
            vec!["one", "two"],
        ] {
            let owned: Vec<String> = bad.into_iter().map(String::from).collect();
            assert!(parse_scan_args(&owned).is_err());
        }
    }

    #[test]
    fn severity_badge_and_text_report_render_plain_and_ansi_cleanly() {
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

        let sample = Finding {
            rule_id: "UIRAPIA-TEST-001".to_string(),
            engine: EngineKind::Sast,
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: CweId::new(78),
            owasp: None,
            message: "Unsafe command".to_string(),
            remediation: None,
            path: PathBuf::from("src/app.py"),
            start: SourcePosition::from_1_based(12, 4),
            end_line: None,
            snippet: Some("os.system(cmd)".to_string()),
            fingerprint: "a".repeat(64),
            legacy_fingerprint: None,
            reachable: Some(true),
            epss: None,
            epss_percentile: None,
            kev: None,
            purl: None,
            vex_status: None,
        };
        let mut buf = Vec::new();
        assert!(write_text_report(&[sample], &mut buf, false).is_ok());
        let txt = String::from_utf8_lossy(&buf);
        assert!(txt.contains("[HIGH] UIRAPIA-TEST-001 (CWE-78) src/app.py:12:4"));
        assert!(txt.contains("    | os.system(cmd)"));
    }

    #[test]
    fn parse_scan_args_supports_git_history_modes_and_freshness_flags() {
        let to_vec =
            |items: &[&str]| -> Vec<String> { items.iter().map(|s| (*s).to_string()).collect() };

        if let Ok((inv_auto, _)) = parse_scan_args(&to_vec(&[
            "--git-history=auto",
            "--require-fresh-advisories",
            "--max-advisory-age-hours",
            "48",
        ])) {
            assert!(inv_auto.git_history);
            assert_eq!(inv_auto.git_history_mode, Some(GitHistoryMode::Auto));
            assert!(inv_auto.require_fresh_advisories);
            assert_eq!(inv_auto.max_advisory_age_hours, Some(48));
        } else {
            assert!(parse_scan_args(&to_vec(&["--git-history=auto"])).is_ok());
        }

        if let Ok((inv_never, _)) = parse_scan_args(&to_vec(&["--git-history=never"])) {
            assert!(!inv_never.git_history);
            assert_eq!(inv_never.git_history_mode, Some(GitHistoryMode::Never));
        }

        assert!(parse_scan_args(&to_vec(&["--git-history=bogus"])).is_err());
        assert!(parse_scan_args(&to_vec(&["--max-advisory-age-hours"])).is_err());
        assert!(parse_scan_args(&to_vec(&["--max-advisory-age-hours", "bad"])).is_err());
    }

    #[test]
    fn cli_parsers_handle_double_dash_init_extra_paths_and_zero_arg_subcommands() {
        let to_vec =
            |items: &[&str]| -> Vec<String> { items.iter().map(|s| (*s).to_string()).collect() };

        assert_eq!(
            parse_init_args(&to_vec(&["--agents", "--", "-ws"])).ok(),
            Some((PathBuf::from("-ws"), true))
        );
        assert!(parse_init_args(&to_vec(&["one", "two"])).is_err());
        assert!(parse_init_args(&to_vec(&["--", "one", "two"])).is_err());
        assert!(parse_init_args(&to_vec(&["--bogus"])).is_err());

        assert!(validate_no_args("mcp", &to_vec(&[])).is_ok());
        assert!(validate_no_args("mcp", &to_vec(&["--"])).is_ok());
        let dd_err = validate_no_args("mcp", &to_vec(&["--", "extra"]));
        assert!(matches!(
            dd_err,
            Err(CliError::Usage(ref msg))
                if msg.contains("unknown `mcp` argument `extra`")
                    && !msg.contains("argument `--`")
        ));
        let multi_err = validate_no_args("mcp", &to_vec(&["foo", "bar"]));
        assert!(matches!(
            multi_err,
            Err(CliError::Usage(ref msg))
                if msg.contains("unknown `mcp` argument `foo`")
                    && !msg.contains("argument `bar`")
        ));
        assert!(validate_no_args("lsp", &to_vec(&["--"])).is_ok());
        let bad_err = validate_no_args("lsp", &to_vec(&["--bad"]));
        assert!(matches!(
            bad_err,
            Err(CliError::Usage(ref msg)) if msg.contains("unknown `lsp` argument `--bad`")
        ));

        assert_eq!(
            parse_merge_paths(&to_vec(&["a.sarif", "--", "-b.sarif", "--", "c.sarif"])).ok(),
            Some(vec!["a.sarif", "-b.sarif", "--", "c.sarif"])
        );
        assert!(parse_merge_paths(&to_vec(&["--"])).is_err());
        assert!(parse_merge_paths(&to_vec(&["--unknown-flag", "a.sarif"])).is_err());
        assert!(parse_merge_paths(&to_vec(&["--", "-dash.sarif"])).is_ok());
        assert!(dispatch_help(&to_vec(&["scan", "--"])).is_err());
        assert!(dispatch_help(&to_vec(&["advisories", "sync"])).is_ok());
    }
}
