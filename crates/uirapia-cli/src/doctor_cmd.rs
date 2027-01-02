// SPDX-License-Identifier: Apache-2.0

//! Offline-first environment, configuration, advisory cache, and plugin diagnostic command
//! (`uirapia doctor [PATH] [--format text|json] [--strict]`).

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use serde::Serialize;
use uirapia_core::{
    DEFAULT_MAX_ADVISORY_AGE_HOURS, DEFAULT_MAX_FILE_BYTES, GitHistoryMode, UirapiaConfig,
    WalkConfig, discover_workspace_candidates, discover_workspace_root, sanitize_terminal_text,
};
use uirapia_sca::inspect_advisory_cache_with_max_age;

use crate::cli_args::{
    ColorChoice, TextOrJsonFormat, format_sync_hint_target, format_unknown_option, has_help_flag,
    reject_inline_value, split_option_arg,
};
use crate::io_out::{OutputDest, write_rendered_output};
use crate::plugin_cmd::{list_registered_plugins, resolve_trusted_plugin_dir};
use crate::workspace_ctx::{DEFAULT_ADVISORY_CACHE_FILENAME, rebase_exclude_prefixes};
use crate::{CliError, VERSION, write_help};

const DOCTOR_VALUE_FLAGS: &[&str] = &[
    "--format",
    "-f",
    "--advisory-db",
    "--plugin-dir",
    "--output",
    "-o",
    "--color",
];

pub(crate) const DOCTOR_KNOWN_FLAGS: &[&str] = &[
    "--format",
    "-f",
    "--strict",
    "--advisory-db",
    "--plugin-dir",
    "--output",
    "-o",
    "--color",
    "--help",
    "-h",
];

const BLOCKED_PASS_ENV: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "UIRAPIA_PLUGIN_PROTOCOL",
    "UIRAPIA_PLUGIN_PASS_ENV",
];

const DOCTOR_USAGE: &str = "\
Run offline diagnostics for uirapia.toml, git, advisory cache, plugins, and environment.

USAGE:
    uirapia doctor [PATH] [OPTIONS]

OPTIONS:
    -f, --format <FORMAT>        Output format: text or json (default: text)
    --strict                     Exit 1 on warnings as well as errors
    --advisory-db <FILE>         Inspect a specific offline advisory JSON cache
    --plugin-dir <DIR>           Override trusted plugin directory (default: ~/.uirapia/plugins)
    -o, --output <FILE|->        Write output to <FILE> or `-` for stdout
    --color <auto|always|never>  Control ANSI colors in text output (default: auto)
    -h, --help                   Print this help message
";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum CheckStatus {
    Ok,
    Warn,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DoctorCheck {
    id: &'static str,
    status: CheckStatus,
    summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
struct DoctorSummary {
    ok: usize,
    warn: usize,
    error: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DoctorReport {
    version: &'static str,
    workspace_root: String,
    overall_status: CheckStatus,
    summary: DoctorSummary,
    checks: Vec<DoctorCheck>,
}

#[derive(Debug, PartialEq, Eq)]
struct DoctorArgs {
    target: PathBuf,
    fmt: TextOrJsonFormat,
    strict: bool,
    advisory_db: Option<PathBuf>,
    plugin_dir: Option<PathBuf>,
    output: OutputDest,
    color: ColorChoice,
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

fn parse_doctor_args(args: &[String]) -> Result<DoctorArgs, CliError> {
    let mut target = PathBuf::from(".");
    let mut target_set = false;
    let mut fmt = TextOrJsonFormat::Text;
    let mut strict = false;
    let mut advisory_db = None;
    let mut plugin_dir = None;
    let mut output = OutputDest::Stdout;
    let mut color = ColorChoice::Auto;
    let mut after_double_dash = false;
    let mut arg_iter = args.iter();

    while let Some(arg) = arg_iter.next() {
        if after_double_dash {
            set_doctor_target(&mut target, &mut target_set, arg)?;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            continue;
        }
        let (flag, inline) = split_option_arg(arg);
        match flag {
            "--format" | "-f" => {
                let val = take_next_value(&mut arg_iter, inline, "--format", "text or json")?;
                fmt = TextOrJsonFormat::parse("--format", val)?;
            }
            "--strict" => {
                reject_inline_value(flag, inline)?;
                strict = true;
            }
            "--advisory-db" => {
                let val =
                    take_next_value(&mut arg_iter, inline, "--advisory-db", "a JSON file path")?;
                advisory_db = Some(PathBuf::from(val));
            }
            "--plugin-dir" => {
                let val =
                    take_next_value(&mut arg_iter, inline, "--plugin-dir", "a directory path")?;
                plugin_dir = Some(PathBuf::from(val));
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
                    "doctor flag",
                    other,
                    DOCTOR_KNOWN_FLAGS,
                )));
            }
            _ => set_doctor_target(&mut target, &mut target_set, arg)?,
        }
    }

    Ok(DoctorArgs {
        target,
        fmt,
        strict,
        advisory_db,
        plugin_dir,
        output,
        color,
    })
}

fn set_doctor_target(
    target: &mut PathBuf,
    target_set: &mut bool,
    raw: &str,
) -> Result<(), CliError> {
    if *target_set {
        return Err(CliError::Usage(format!(
            "unexpected extra path `{raw}` (doctor accepts at most one [PATH])"
        )));
    }
    *target = PathBuf::from(raw);
    *target_set = true;
    Ok(())
}

fn check_config(ws_root: &Path) -> (DoctorCheck, Option<UirapiaConfig>) {
    let cfg_path = ws_root.join("uirapia.toml");
    if let Err(err) = fs::symlink_metadata(&cfg_path)
        && err.kind() == io::ErrorKind::NotFound
    {
        return (
            DoctorCheck {
                id: "config",
                status: CheckStatus::Ok,
                summary: "no uirapia.toml found (using built-in defaults)".to_string(),
                detail: None,
                hint: Some("run 'uirapia init' to create starter uirapia.toml".to_string()),
            },
            None,
        );
    }
    match UirapiaConfig::load_from_root(ws_root) {
        Ok(cfg) => {
            let fail_on = cfg
                .scan
                .fail_on
                .map_or_else(|| "high (default)".to_string(), |s| s.to_string());
            let max_file = cfg.scan.max_file_bytes.unwrap_or(DEFAULT_MAX_FILE_BYTES);
            let max_line = cfg
                .scan
                .max_line_bytes
                .map_or_else(|| "disabled".to_string(), |v| format!("{v} B"));
            (
                DoctorCheck {
                    id: "config",
                    status: CheckStatus::Ok,
                    summary: format!(
                        "valid uirapia.toml (fail_on={fail_on}, max_file_bytes={max_file}, max_line_bytes={max_line}, rule_dirs={})",
                        cfg.rules.dirs.len()
                    ),
                    detail: None,
                    hint: None,
                },
                Some(cfg),
            )
        }
        Err(err) => (
            DoctorCheck {
                id: "config",
                status: CheckStatus::Error,
                summary: "invalid or unsafe uirapia.toml".to_string(),
                detail: Some(sanitize_terminal_text(&err.to_string())),
                hint: Some("fix or remove invalid uirapia.toml".to_string()),
            },
            None,
        ),
    }
}

fn check_git(ws_root: &Path, cfg: Option<&UirapiaConfig>) -> DoctorCheck {
    let git_out = Command::new("git")
        .arg("--version")
        .env("LC_ALL", "C")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output();
    let has_repo = fs::symlink_metadata(ws_root.join(".git")).is_ok();
    let git_history_always = cfg
        .and_then(|c| c.scan.git_history)
        .is_some_and(|mode| mode == GitHistoryMode::Always);

    match git_out {
        Ok(out) if out.status.success() => {
            let raw_ver = String::from_utf8_lossy(&out.stdout);
            let ver = sanitize_terminal_text(raw_ver.trim());
            let ver_label = if ver.is_empty() {
                "git available".to_string()
            } else {
                ver
            };
            if has_repo {
                DoctorCheck {
                    id: "git",
                    status: CheckStatus::Ok,
                    summary: format!("{ver_label}; .git repository detected"),
                    detail: None,
                    hint: None,
                }
            } else if git_history_always {
                DoctorCheck {
                    id: "git",
                    status: CheckStatus::Warn,
                    summary: format!(
                        "{ver_label}; no .git repository found with git_history=always"
                    ),
                    detail: None,
                    hint: Some("use git_history = \"auto\" or initialize git".to_string()),
                }
            } else {
                DoctorCheck {
                    id: "git",
                    status: CheckStatus::Ok,
                    summary: format!("{ver_label}; no .git repository at workspace root"),
                    detail: None,
                    hint: None,
                }
            }
        }
        _ => DoctorCheck {
            id: "git",
            status: CheckStatus::Warn,
            summary: "git binary not available".to_string(),
            detail: None,
            hint: Some("install git to enable --diff and --git-history".to_string()),
        },
    }
}

fn check_advisories(
    target: &Path,
    canonical_target: &Path,
    ws_root: &Path,
    cfg: Option<&UirapiaConfig>,
    explicit_advisory_db: Option<&Path>,
) -> DoctorCheck {
    let mut walk_cfg = WalkConfig::new();
    walk_cfg.max_file_bytes = cfg
        .and_then(|c| c.scan.max_file_bytes)
        .unwrap_or(DEFAULT_MAX_FILE_BYTES);
    walk_cfg.exclude_prefixes = cfg.map_or_else(Vec::new, |c| {
        rebase_exclude_prefixes(ws_root, canonical_target, &c.scan.exclude)
    });
    let lockfiles = match discover_workspace_candidates(canonical_target, &walk_cfg) {
        Ok((_, candidates)) => {
            let mut found: Vec<String> = candidates
                .into_iter()
                .filter(|(_, rel)| uirapia_sca::is_lockfile_path(rel))
                .map(|(_, rel)| rel.to_string_lossy().replace('\\', "/"))
                .collect();
            found.sort();
            found.dedup();
            found
        }
        Err(err) => {
            return DoctorCheck {
                id: "advisories",
                status: CheckStatus::Error,
                summary: "failed discovering workspace lockfiles".to_string(),
                detail: Some(sanitize_terminal_text(&err.to_string())),
                hint: None,
            };
        }
    };

    let cache_path = explicit_advisory_db.map_or_else(
        || ws_root.join(DEFAULT_ADVISORY_CACHE_FILENAME),
        Path::to_path_buf,
    );
    let display_cache = sanitize_terminal_text(&cache_path.to_string_lossy());
    let max_age_hours = cfg
        .and_then(|c| c.advisories.max_age_hours)
        .unwrap_or(DEFAULT_MAX_ADVISORY_AGE_HOURS);
    let status =
        inspect_advisory_cache_with_max_age(&cache_path, display_cache, lockfiles, max_age_hours);
    let require_fresh = cfg.is_some_and(|c| c.advisories.require_fresh);

    if status.cache_present && !status.cache_valid {
        return DoctorCheck {
            id: "advisories",
            status: CheckStatus::Error,
            summary: format!("invalid or unsafe advisory cache `{}`", status.cache_path),
            detail: status.cache_error.as_deref().map(sanitize_terminal_text),
            hint: Some(format!(
                "run 'uirapia advisories sync {}' to regenerate the cache",
                format_sync_hint_target(target)
            )),
        };
    }
    if explicit_advisory_db.is_some() && !status.cache_present {
        return DoctorCheck {
            id: "advisories",
            status: CheckStatus::Error,
            summary: format!(
                "explicit --advisory-db file not found: `{}`",
                status.cache_path
            ),
            detail: None,
            hint: Some("pass an existing JSON file or omit --advisory-db".to_string()),
        };
    }
    if status.sync_recommended {
        let check_status = if require_fresh {
            CheckStatus::Error
        } else {
            CheckStatus::Warn
        };
        return DoctorCheck {
            id: "advisories",
            status: check_status,
            summary: format!(
                "{} lockfile(s) detected without fresh advisory cache (max_age_hours={max_age_hours})",
                status.workspace_lockfiles_count
            ),
            detail: None,
            hint: Some(format!(
                "run 'uirapia advisories sync {}' to refresh offline cache",
                format_sync_hint_target(target)
            )),
        };
    }
    DoctorCheck {
        id: "advisories",
        status: CheckStatus::Ok,
        summary: format!(
            "healthy (builtin={}, cached={}, kev={}, ssvc={})",
            status.builtin_advisories_count,
            status.cached_advisories_count,
            status.kev_advisories_count,
            status.ssvc_advisories_count
        ),
        detail: None,
        hint: None,
    }
}

fn check_plugins(explicit_plugin_dir: Option<&Path>) -> DoctorCheck {
    let plugin_dir = match resolve_trusted_plugin_dir(explicit_plugin_dir) {
        Ok(dir) => dir,
        Err(err) => {
            return DoctorCheck {
                id: "plugins",
                status: CheckStatus::Error,
                summary: "invalid trusted plugin directory configuration".to_string(),
                detail: Some(sanitize_terminal_text(&err)),
                hint: Some(
                    "set an absolute path without `..` for --plugin-dir or UIRAPIA_PLUGIN_DIR"
                        .to_string(),
                ),
            };
        }
    };
    match list_registered_plugins(&plugin_dir) {
        Ok(items) => {
            let failing: Vec<String> = items
                .iter()
                .filter(|item| item.status != "verified")
                .map(|item| sanitize_terminal_text(&item.name))
                .collect();
            if failing.is_empty() {
                DoctorCheck {
                    id: "plugins",
                    status: CheckStatus::Ok,
                    summary: format!("{} verified plugin(s)", items.len()),
                    detail: None,
                    hint: None,
                }
            } else {
                DoctorCheck {
                    id: "plugins",
                    status: CheckStatus::Error,
                    summary: format!(
                        "{} plugin(s) failed SHA-256 verification: {}",
                        failing.len(),
                        failing.join(", ")
                    ),
                    detail: None,
                    hint: Some(
                        "run 'uirapia plugin verify' or re-trust modified binaries".to_string(),
                    ),
                }
            }
        }
        Err(err) => DoctorCheck {
            id: "plugins",
            status: CheckStatus::Error,
            summary: "failed inspecting trusted plugin registry".to_string(),
            detail: Some(sanitize_terminal_text(&err)),
            hint: Some(
                "ensure plugin directory is non-symlinked and owner-only (0700)".to_string(),
            ),
        },
    }
}

struct EnvSnapshot<'a> {
    no_color: Option<&'a str>,
    term: Option<&'a str>,
    rayon_threads: Option<&'a str>,
    plugin_dir_set: bool,
    plugin_pass_env: Option<&'a str>,
    max_file_bytes: u64,
    max_line_bytes: Option<u64>,
}

fn check_environment(snap: &EnvSnapshot<'_>) -> DoctorCheck {
    let mut warnings = Vec::new();
    if let Some(raw_threads) = snap.rayon_threads {
        let trimmed = raw_threads.trim();
        let valid = trimmed.parse::<usize>().is_ok_and(|n| n > 0);
        if !valid {
            warnings.push(format!(
                "RAYON_NUM_THREADS=`{}` is invalid (expected positive integer)",
                sanitize_terminal_text(trimmed)
            ));
        }
    }
    if let Some(raw_pass) = snap.plugin_pass_env {
        let blocked: Vec<String> = raw_pass
            .split(',')
            .map(str::trim)
            .filter(|name| {
                !name.is_empty()
                    && BLOCKED_PASS_ENV
                        .iter()
                        .any(|b| name.eq_ignore_ascii_case(b))
            })
            .map(sanitize_terminal_text)
            .collect();
        if !blocked.is_empty() {
            warnings.push(format!(
                "UIRAPIA_PLUGIN_PASS_ENV contains blocked variable(s): {}",
                blocked.join(", ")
            ));
        }
    }

    let no_color_state = if snap.no_color.is_some_and(|v| !v.is_empty()) {
        "set"
    } else {
        "unset"
    };
    let term_state = snap
        .term
        .map_or_else(|| "unset".to_string(), |t| sanitize_terminal_text(t.trim()));
    let max_line_label = snap
        .max_line_bytes
        .map_or_else(|| "disabled".to_string(), |v| format!("{v}B"));
    let summary = format!(
        "NO_COLOR={no_color_state}, TERM={term_state}, UIRAPIA_PLUGIN_DIR={}, max_file_bytes={}B, max_line_bytes={max_line_label}",
        if snap.plugin_dir_set { "set" } else { "unset" },
        snap.max_file_bytes
    );

    if warnings.is_empty() {
        DoctorCheck {
            id: "environment",
            status: CheckStatus::Ok,
            summary,
            detail: None,
            hint: None,
        }
    } else {
        DoctorCheck {
            id: "environment",
            status: CheckStatus::Warn,
            summary,
            detail: Some(warnings.join("; ")),
            hint: Some(
                "unset invalid RAYON_NUM_THREADS or blocked UIRAPIA_PLUGIN_PASS_ENV entries"
                    .to_string(),
            ),
        }
    }
}

fn summarize_checks(checks: &[DoctorCheck]) -> (DoctorSummary, CheckStatus) {
    let mut ok = 0usize;
    let mut warn = 0usize;
    let mut error = 0usize;
    for check in checks {
        match check.status {
            CheckStatus::Ok => ok += 1,
            CheckStatus::Warn => warn += 1,
            CheckStatus::Error => error += 1,
        }
    }
    let overall = if error > 0 {
        CheckStatus::Error
    } else if warn > 0 {
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    };
    (DoctorSummary { ok, warn, error }, overall)
}

fn format_status_badge(status: CheckStatus, color: bool) -> &'static str {
    match (status, color) {
        (CheckStatus::Ok, false) => "[OK]",
        (CheckStatus::Warn, false) => "[WARN]",
        (CheckStatus::Error, false) => "[ERROR]",
        (CheckStatus::Ok, true) => "\x1b[32m[OK]\x1b[0m",
        (CheckStatus::Warn, true) => "\x1b[33m[WARN]\x1b[0m",
        (CheckStatus::Error, true) => "\x1b[31m[ERROR]\x1b[0m",
    }
}

fn render_doctor_text(report: &DoctorReport, color: bool) -> String {
    let mut out = String::new();
    for check in &report.checks {
        let badge = format_status_badge(check.status, color);
        let summary = sanitize_terminal_text(&check.summary);
        let _ = writeln!(out, "{badge} {:<12} {summary}", check.id);
        if let Some(detail) = &check.detail {
            let _ = writeln!(out, "      detail: {}", sanitize_terminal_text(detail));
        }
        if let Some(hint) = &check.hint {
            let _ = writeln!(out, "      hint:   {}", sanitize_terminal_text(hint));
        }
    }
    out
}

fn doctor_exit_code(summary: DoctorSummary, strict: bool) -> ExitCode {
    if summary.error > 0 || (strict && summary.warn > 0) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

pub(crate) fn cmd_doctor(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, DOCTOR_VALUE_FLAGS) {
        return write_help(DOCTOR_USAGE);
    }
    let parsed = parse_doctor_args(args)?;
    let meta = fs::metadata(&parsed.target).map_err(|err| {
        CliError::Usage(format!(
            "cannot inspect target `{}`: {err}",
            parsed.target.to_string_lossy()
        ))
    })?;
    if !meta.is_dir() {
        return Err(CliError::Usage(format!(
            "doctor target `{}` must be a directory",
            parsed.target.to_string_lossy()
        )));
    }
    let canonical_target = fs::canonicalize(&parsed.target).map_err(|err| {
        CliError::Usage(format!(
            "failed canonicalizing target `{}`: {err}",
            parsed.target.to_string_lossy()
        ))
    })?;
    let ws_root = discover_workspace_root(&canonical_target);

    let (cfg_check, cfg) = check_config(&ws_root);
    let git_check = check_git(&ws_root, cfg.as_ref());
    let adv_check = check_advisories(
        &parsed.target,
        &canonical_target,
        &ws_root,
        cfg.as_ref(),
        parsed.advisory_db.as_deref(),
    );
    let plugin_check = check_plugins(parsed.plugin_dir.as_deref());

    let no_color = env::var("NO_COLOR").ok();
    let term = env::var("TERM").ok();
    let rayon_threads = env::var("RAYON_NUM_THREADS").ok();
    let plugin_dir_set = env::var_os("UIRAPIA_PLUGIN_DIR").is_some();
    let plugin_pass_env = env::var("UIRAPIA_PLUGIN_PASS_ENV").ok();
    let env_check = check_environment(&EnvSnapshot {
        no_color: no_color.as_deref(),
        term: term.as_deref(),
        rayon_threads: rayon_threads.as_deref(),
        plugin_dir_set,
        plugin_pass_env: plugin_pass_env.as_deref(),
        max_file_bytes: cfg
            .as_ref()
            .and_then(|c| c.scan.max_file_bytes)
            .unwrap_or(DEFAULT_MAX_FILE_BYTES),
        max_line_bytes: cfg.as_ref().and_then(|c| c.scan.max_line_bytes),
    });

    let checks = vec![cfg_check, git_check, adv_check, plugin_check, env_check];
    let (summary, overall_status) = summarize_checks(&checks);
    let report = DoctorReport {
        version: VERSION,
        workspace_root: sanitize_terminal_text(&ws_root.to_string_lossy()),
        overall_status,
        summary,
        checks,
    };

    match parsed.fmt {
        TextOrJsonFormat::Text => {
            let color = parsed.color.should_color(parsed.output.is_stdout());
            let rendered = render_doctor_text(&report, color);
            write_rendered_output(&parsed.output, &rendered, false)?;
        }
        TextOrJsonFormat::Json => {
            let json = serde_json::to_string_pretty(&report)
                .map_err(|e| CliError::Engine(format!("JSON error: {e}")))?;
            write_rendered_output(&parsed.output, &json, true)?;
        }
    }

    let _ = writeln!(
        io::stderr(),
        "uirapia doctor: {} ok, {} warning(s), {} error(s)",
        summary.ok,
        summary.warn,
        summary.error
    );
    Ok(doctor_exit_code(summary, parsed.strict))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parse_doctor_args_supports_all_flags_inline_values_and_double_dash() {
        let ok = parse_doctor_args(&owned(&[
            "--format=JSON",
            "--strict",
            "--advisory-db=adv.json",
            "--plugin-dir=/opt/plugins",
            "-o=doc.json",
            "--color=never",
            "--",
            "-repo",
        ]))
        .ok();
        assert_eq!(
            ok,
            Some(DoctorArgs {
                target: PathBuf::from("-repo"),
                fmt: TextOrJsonFormat::Json,
                strict: true,
                advisory_db: Some(PathBuf::from("adv.json")),
                plugin_dir: Some(PathBuf::from("/opt/plugins")),
                output: OutputDest::File(PathBuf::from("doc.json")),
                color: ColorChoice::Never,
            })
        );

        let sep = parse_doctor_args(&owned(&[
            "-f",
            "text",
            "--advisory-db",
            "a.json",
            "--plugin-dir",
            "/p",
            "--output",
            "-",
            "--color",
            "always",
            "-",
        ]))
        .ok();
        assert_eq!(
            sep,
            Some(DoctorArgs {
                target: PathBuf::from("-"),
                fmt: TextOrJsonFormat::Text,
                strict: false,
                advisory_db: Some(PathBuf::from("a.json")),
                plugin_dir: Some(PathBuf::from("/p")),
                output: OutputDest::Stdout,
                color: ColorChoice::Always,
            })
        );

        assert!(matches!(
            parse_doctor_args(&owned(&["a", "b"])).err(),
            Some(CliError::Usage(m)) if m.contains("extra path")
        ));
        assert!(matches!(
            parse_doctor_args(&owned(&["--strict=true"])).err(),
            Some(CliError::Usage(m)) if m.contains("does not take a value")
        ));
        assert!(matches!(
            parse_doctor_args(&owned(&["--fomat", "json"])).err(),
            Some(CliError::Usage(m)) if m.contains("did you mean")
        ));
        assert!(matches!(
            parse_doctor_args(&owned(&["--format"])).err(),
            Some(CliError::Usage(m)) if m.contains("requires text or json")
        ));
    }

    #[test]
    fn check_environment_and_summary_and_exit_codes_cover_all_states() {
        let healthy = check_environment(&EnvSnapshot {
            no_color: None,
            term: Some("xterm-256color"),
            rayon_threads: Some("4"),
            plugin_dir_set: false,
            plugin_pass_env: Some("MY_CUSTOM_FLAG"),
            max_file_bytes: 1024,
            max_line_bytes: None,
        });
        assert_eq!(healthy.status, CheckStatus::Ok);
        assert!(healthy.summary.contains("NO_COLOR=unset"));
        assert!(healthy.summary.contains("UIRAPIA_PLUGIN_DIR=unset"));
        assert!(healthy.summary.contains("max_line_bytes=disabled"));

        let warn_env = check_environment(&EnvSnapshot {
            no_color: Some("1"),
            term: None,
            rayon_threads: Some("0"),
            plugin_dir_set: true,
            plugin_pass_env: Some("CUSTOM, ld_preload"),
            max_file_bytes: 2048,
            max_line_bytes: Some(65_536),
        });
        assert_eq!(warn_env.status, CheckStatus::Warn);
        assert!(warn_env.summary.contains("NO_COLOR=set"));
        assert!(warn_env.summary.contains("UIRAPIA_PLUGIN_DIR=set"));
        assert!(warn_env.summary.contains("max_line_bytes=65536B"));
        let detail = warn_env.detail.as_deref().unwrap_or("");
        assert!(detail.contains("RAYON_NUM_THREADS"), "{detail}");
        assert!(detail.contains("ld_preload"), "{detail}");

        let bad_threads = check_environment(&EnvSnapshot {
            no_color: Some(""),
            term: Some("dumb"),
            rayon_threads: Some("abc"),
            plugin_dir_set: false,
            plugin_pass_env: None,
            max_file_bytes: 1024,
            max_line_bytes: None,
        });
        assert_eq!(bad_threads.status, CheckStatus::Warn);
        assert!(bad_threads.summary.contains("NO_COLOR=unset"));

        let ok_only = vec![healthy.clone()];
        let (sum_ok, st_ok) = summarize_checks(&ok_only);
        assert_eq!(st_ok, CheckStatus::Ok);
        assert_eq!(
            sum_ok,
            DoctorSummary {
                ok: 1,
                warn: 0,
                error: 0
            }
        );
        assert_eq!(doctor_exit_code(sum_ok, false), ExitCode::SUCCESS);
        assert_eq!(doctor_exit_code(sum_ok, true), ExitCode::SUCCESS);

        #[cfg(unix)]
        {
            // `/dev/null/uirapia.toml` returns ENOTDIR (not NotFound), so check_config must error.
            let (devnull_check, devnull_cfg) = check_config(Path::new("/dev/null"));
            assert_eq!(devnull_check.status, CheckStatus::Error);
            assert!(devnull_cfg.is_none());
        }

        let with_warn = vec![healthy.clone(), warn_env];
        let (sum_warn, st_warn) = summarize_checks(&with_warn);
        assert_eq!(st_warn, CheckStatus::Warn);
        assert_eq!(doctor_exit_code(sum_warn, false), ExitCode::SUCCESS);
        assert_eq!(doctor_exit_code(sum_warn, true), ExitCode::from(1));

        let with_err = vec![
            healthy,
            DoctorCheck {
                id: "config",
                status: CheckStatus::Error,
                summary: "bad\x1b[31m".to_string(),
                detail: Some("detail".to_string()),
                hint: Some("fix".to_string()),
            },
        ];
        let (sum_err, st_err) = summarize_checks(&with_err);
        assert_eq!(st_err, CheckStatus::Error);
        assert_eq!(doctor_exit_code(sum_err, false), ExitCode::from(1));

        let report = DoctorReport {
            version: VERSION,
            workspace_root: "/ws".to_string(),
            overall_status: st_err,
            summary: sum_err,
            checks: with_err,
        };
        let plain = render_doctor_text(&report, false);
        assert!(plain.contains("[OK]"));
        assert!(plain.contains("[ERROR]"));
        assert!(plain.contains("detail: detail"));
        assert!(plain.contains("hint:   fix"));
        assert!(!plain.contains('\x1b'));
        let colored = render_doctor_text(&report, true);
        assert!(colored.contains("\x1b[32m[OK]\x1b[0m"));
        assert!(colored.contains("\x1b[31m[ERROR]\x1b[0m"));
    }
}
