// SPDX-License-Identifier: Apache-2.0

//! `uirapia advisories sync` subcommand: queries `OSV.dev` for lockfile dependencies and exports
//! a normalized JSON advisory bundle for offline `uirapia scan` execution.

use std::env;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use rayon::prelude::*;
use uirapia_core::{
    DEFAULT_MAX_ADVISORY_AGE_HOURS, DEFAULT_MAX_FILE_BYTES, ScannedFile, UirapiaConfig, WalkConfig,
    create_dir_all_no_symlink, discover_workspace_candidates, discover_workspace_root,
    load_scanned_file, safe_write_file_atomic_no_symlink,
};
use uirapia_sca::{
    AdvisoryDbStatus, AdvisorySyncOptions, inspect_advisory_cache_with_max_age,
    sync_image_osv_advisories_with_options, sync_osv_advisories_with_options,
};

use crate::CliError;
use crate::cli_args::{
    TextOrJsonFormat, format_unknown_option, has_help_flag, reject_inline_value, split_option_arg,
    take_value,
};
use crate::workspace_ctx::{
    DEFAULT_ADVISORY_CACHE_FILENAME, ScanError, classify_oci_image_error, rebase_exclude_prefixes,
};

const ADVISORIES_SYNC_VALUE_FLAGS: &[&str] = &[
    "--image",
    "--output",
    "-o",
    "--api-url",
    "--epss-url",
    "--kev-url",
    "--vulnrichment-url",
];

const ADVISORIES_SYNC_KNOWN_FLAGS: &[&str] = &[
    "--image",
    "--output",
    "-o",
    "--api-url",
    "--epss-url",
    "--kev-url",
    "--vulnrichment-url",
    "--no-enrich",
    "--help",
    "-h",
];

const ADVISORIES_STATUS_VALUE_FLAGS: &[&str] = &["--advisory-db", "--format", "-f"];

const ADVISORIES_STATUS_KNOWN_FLAGS: &[&str] = &["--advisory-db", "--format", "-f", "--help", "-h"];

const ADVISORIES_USAGE: &str = "\
Sync OSV.dev + EPSS/KEV/Vulnrichment SSVC advisories or inspect offline cache freshness.

USAGE:
    uirapia advisories <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
    sync                       Query OSV.dev, EPSS, CISA KEV, and Vulnrichment SSVC into .uirapia-advisories.json
    status                     Inspect offline built-in + cached advisory catalog telemetry

OPTIONS:
    -h, --help                 Print this help message
";

const ADVISORIES_SYNC_USAGE: &str = "\
Query OSV.dev, FIRST.org EPSS, CISA KEV, and CISA Vulnrichment SSVC for lockfiles or OCI archives.

USAGE:
    uirapia advisories sync [PATH] [OPTIONS]

OPTIONS:
    --image <ARCHIVE>          Query advisories for an OCI / Docker container archive
    -o, --output <FILE|->      Destination cache path or `-` for stdout (default: .uirapia-advisories.json)
    --api-url <URL>            Override OSV.dev batch query endpoint
    --epss-url <URL>           Override FIRST.org EPSS endpoint
    --kev-url <URL>            Override CISA KEV JSON catalog endpoint
    --vulnrichment-url <URL>   Override CISA Vulnrichment base URL (CVE 5.1) or compact .json/.json.gz index
    --no-enrich                Skip EPSS, CISA KEV, and CISA Vulnrichment SSVC enrichment
    -h, --help                 Print this help message
";

const ADVISORIES_STATUS_USAGE: &str = "\
Inspect offline built-in and cached advisory catalog freshness.

USAGE:
    uirapia advisories status [PATH] [OPTIONS]

OPTIONS:
    --advisory-db <FILE>       Inspect a specific advisory JSON cache file
    -f, --format <FORMAT>      Output format: text or json (default: text)
    -h, --help                 Print this help message
";

#[derive(Debug)]
struct SyncArgs {
    target: PathBuf,
    image: Option<PathBuf>,
    output: Option<String>,
    api_url: Option<String>,
    epss_url: Option<String>,
    kev_url: Option<String>,
    vulnrichment_url: Option<String>,
    no_enrich: bool,
}

fn parse_sync_args(args: &[String]) -> Result<SyncArgs, CliError> {
    let mut target = PathBuf::from(".");
    let mut target_set = false;
    let mut image = None;
    let mut output = None;
    let mut api_url = None;
    let mut epss_url = None;
    let mut kev_url = None;
    let mut vulnrichment_url = None;
    let mut no_enrich = false;

    let mut after_double_dash = false;
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if after_double_dash {
            if target_set {
                return Err(CliError::Usage(format!("unexpected extra path `{arg}`")));
            }
            target = PathBuf::from(arg);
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
        match flag {
            "--image" => {
                let val = take_value(args, &mut idx, inline, "--image", "an archive path")?;
                image = Some(PathBuf::from(val));
            }
            "--output" | "-o" => {
                let val = take_value(args, &mut idx, inline, "--output", "a file path or `-`")?;
                if val.is_empty() {
                    return Err(CliError::Usage(
                        "`--output` path cannot be empty".to_string(),
                    ));
                }
                output = Some(val.to_string());
            }
            "--api-url" => {
                let val = take_value(args, &mut idx, inline, "--api-url", "a URL")?;
                api_url = Some(val.to_string());
            }
            "--epss-url" => {
                let val = take_value(args, &mut idx, inline, "--epss-url", "a URL")?;
                epss_url = Some(val.to_string());
            }
            "--kev-url" => {
                let val = take_value(args, &mut idx, inline, "--kev-url", "a URL")?;
                kev_url = Some(val.to_string());
            }
            "--vulnrichment-url" => {
                let val = take_value(args, &mut idx, inline, "--vulnrichment-url", "a URL")?;
                vulnrichment_url = Some(val.to_string());
            }
            "--no-enrich" => {
                reject_inline_value(flag, inline)?;
                no_enrich = true;
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(CliError::Usage(format_unknown_option(
                    "`advisories sync` option",
                    other,
                    ADVISORIES_SYNC_KNOWN_FLAGS,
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
        idx += 1;
    }

    if target_set && image.is_some() {
        return Err(CliError::Usage(
            "cannot combine positional `[PATH]` with `--image <ARCHIVE>`".to_string(),
        ));
    }

    Ok(SyncArgs {
        target,
        image,
        output,
        api_url,
        epss_url,
        kev_url,
        vulnrichment_url,
        no_enrich,
    })
}

#[derive(Debug)]
struct StatusArgs {
    target: PathBuf,
    advisory_db: Option<PathBuf>,
    json_mode: bool,
}

fn parse_status_args(args: &[String]) -> Result<StatusArgs, CliError> {
    let mut target = PathBuf::from(".");
    let mut target_set = false;
    let mut advisory_db = None;
    let mut json_mode = false;

    let mut after_double_dash = false;
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if after_double_dash {
            if target_set {
                return Err(CliError::Usage(format!("unexpected extra path `{arg}`")));
            }
            target = PathBuf::from(arg);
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
        match flag {
            "--advisory-db" => {
                let val = take_value(args, &mut idx, inline, "--advisory-db", "a file path")?;
                advisory_db = Some(PathBuf::from(val));
            }
            "--format" | "-f" => {
                let val = take_value(args, &mut idx, inline, "--format", "text or json")?;
                json_mode = TextOrJsonFormat::parse("--format", val)? == TextOrJsonFormat::Json;
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(CliError::Usage(format_unknown_option(
                    "`advisories status` option",
                    other,
                    ADVISORIES_STATUS_KNOWN_FLAGS,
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
        idx += 1;
    }

    Ok(StatusArgs {
        target,
        advisory_db,
        json_mode,
    })
}

/// Computes offline SCA advisory catalog and lockfile freshness telemetry for `target` without
/// performing any network I/O.
pub(crate) fn compute_workspace_advisory_status(
    target: &std::path::Path,
    advisory_db_override: Option<&std::path::Path>,
) -> Result<AdvisoryDbStatus, ScanError> {
    if !target.exists() {
        return Err(ScanError::ConfigOrInput(format!(
            "advisories status path does not exist: {}",
            target.display()
        )));
    }
    let ws_root = discover_workspace_root(target);
    let repo_cfg = UirapiaConfig::load_from_root(&ws_root)
        .map_err(|e| ScanError::ConfigOrInput(e.to_string()))?;
    let max_file_bytes = repo_cfg
        .scan
        .max_file_bytes
        .unwrap_or(DEFAULT_MAX_FILE_BYTES);
    let mut walk_cfg = WalkConfig::new();
    walk_cfg.max_file_bytes = max_file_bytes;
    walk_cfg.exclude_prefixes = if target.is_file() {
        Vec::new()
    } else {
        let canonical_target = std::fs::canonicalize(target).ok();
        rebase_exclude_prefixes(
            &ws_root,
            canonical_target.as_deref().unwrap_or(&ws_root),
            &repo_cfg.scan.exclude,
        )
    };
    let (_canonical_root, candidates) =
        discover_workspace_candidates(target, &walk_cfg).map_err(|err| {
            if err.is_config_or_input() {
                ScanError::ConfigOrInput(err.to_string())
            } else {
                ScanError::Engine(err.to_string())
            }
        })?;
    let mut lockfiles: Vec<String> = candidates
        .into_iter()
        .filter(|(_, rel)| uirapia_sca::is_lockfile_path(rel))
        .map(|(_, rel)| rel.to_string_lossy().replace('\\', "/"))
        .collect();
    lockfiles.sort();
    lockfiles.dedup();

    let default_cache = ws_root.join(DEFAULT_ADVISORY_CACHE_FILENAME);
    let (cache_path, display_path) = match advisory_db_override {
        Some(custom) => {
            let rel = custom
                .strip_prefix(&ws_root)
                .map_or_else(|_| custom.to_path_buf(), std::path::Path::to_path_buf);
            (
                custom.to_path_buf(),
                rel.to_string_lossy().replace('\\', "/"),
            )
        }
        None => (default_cache, DEFAULT_ADVISORY_CACHE_FILENAME.to_string()),
    };

    let max_age_hours = repo_cfg
        .advisories
        .max_age_hours
        .unwrap_or(DEFAULT_MAX_ADVISORY_AGE_HOURS);
    Ok(inspect_advisory_cache_with_max_age(
        &cache_path,
        display_path,
        lockfiles,
        max_age_hours,
    ))
}

fn cmd_advisories_status(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, ADVISORIES_STATUS_VALUE_FLAGS) {
        return crate::write_help(ADVISORIES_STATUS_USAGE);
    }
    let parsed = parse_status_args(args)?;
    let status = compute_workspace_advisory_status(&parsed.target, parsed.advisory_db.as_deref())
        .map_err(|err| match err {
        ScanError::ConfigOrInput(m) => CliError::Usage(m),
        ScanError::Engine(m) => CliError::Engine(m),
    })?;

    if let Some(explicit) = &parsed.advisory_db
        && !status.cache_present
    {
        return Err(CliError::Usage(format!(
            "advisory database does not exist: {}",
            explicit.display()
        )));
    }
    if status.cache_present && !status.cache_valid {
        return Err(CliError::Usage(
            status
                .cache_error
                .unwrap_or_else(|| "advisory cache JSON is invalid".to_string()),
        ));
    }

    let mut stdout = io::stdout().lock();
    if parsed.json_mode {
        let json = serde_json::to_string_pretty(&status)
            .map_err(|e| CliError::Engine(format!("failed serializing advisory status: {e}")))?;
        writeln!(stdout, "{json}").map_err(|e| CliError::Engine(format!("stdout error: {e}")))?;
    } else {
        let cache_state = if status.cache_present {
            format!(
                "valid ({} cached record(s))",
                status.cached_advisories_count
            )
        } else {
            "missing (offline built-in catalog only)".to_string()
        };
        let clean_path = uirapia_core::sanitize_terminal_text(&status.cache_path);
        let clean_vuln_status = uirapia_core::sanitize_terminal_text(&status.vulnrichment_status);
        writeln!(
            stdout,
            "Built-in advisories: {}\nCache file ({clean_path}): {cache_state}\nEffective total: {} ({} KEV, {} high-EPSS >= 0.10, {} SSVC Vulnrichment)\nVulnrichment SSVC: {} ({} complete, {} active exploitation, {} automatable; status: {clean_vuln_status})\nWorkspace lockfiles: {}\nSync recommended: {}",
            status.builtin_advisories_count,
            status.effective_advisories_count,
            status.kev_advisories_count,
            status.high_epss_advisories_count,
            status.ssvc_advisories_count,
            status.ssvc_advisories_count,
            status.ssvc_complete_count,
            status.ssvc_active_exploitation_count,
            status.ssvc_automatable_count,
            status.workspace_lockfiles_count,
            status.sync_recommended
        )
        .map_err(|e| CliError::Engine(format!("stdout error: {e}")))?;
    }
    Ok(ExitCode::SUCCESS)
}

fn classify_sync_error(err: String) -> CliError {
    if err.contains("advisory sync URL cannot be empty")
        || err.contains("invalid advisory sync URL")
        || err.contains("refusing advisory sync URL")
        || err.contains("refusing unsupported advisory sync URL")
        || err.contains("refusing insecure non-HTTPS advisory sync URL")
    {
        CliError::Usage(err)
    } else {
        CliError::Engine(err)
    }
}

pub(crate) fn cmd_advisories(args: &[String]) -> Result<ExitCode, CliError> {
    let Some(subcmd) = args.first().map(String::as_str) else {
        return Err(CliError::Usage(
            "expected `uirapia advisories <sync|status> [PATH]`".to_string(),
        ));
    };
    let rest = args.get(1..).unwrap_or(&[]);
    match subcmd {
        "-h" | "--help" => crate::write_help(ADVISORIES_USAGE),
        "help" => match rest {
            [] => crate::write_help(ADVISORIES_USAGE),
            [topic] if topic == "sync" => crate::write_help(ADVISORIES_SYNC_USAGE),
            [topic] if topic == "status" => crate::write_help(ADVISORIES_STATUS_USAGE),
            [topic, extra, ..] if matches!(topic.as_str(), "sync" | "status") => {
                Err(CliError::Usage(format!(
                    "unexpected help argument `{extra}` for `uirapia advisories help {topic}`"
                )))
            }
            [other, ..] => Err(CliError::Usage(format_unknown_option(
                "`advisories` help topic",
                other,
                &["sync", "status"],
            ))),
        },
        "sync" => cmd_advisories_sync(rest),
        "status" => cmd_advisories_status(rest),
        _ => Err(CliError::Usage(format!(
            "{} (expected `sync` or `status`)",
            format_unknown_option("advisories subcommand", subcmd, &["sync", "status"])
        ))),
    }
}

fn write_sync_output(
    output: Option<String>,
    ws_root: &std::path::Path,
    report: &uirapia_sca::OsvSyncReport,
    source_label: &str,
) -> Result<(), CliError> {
    let json = serde_json::to_string_pretty(&report.advisories)
        .map_err(|e| CliError::Engine(format!("failed serializing advisories JSON: {e}")))?;

    if output.as_deref() == Some("-") {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{json}").map_err(|e| CliError::Engine(format!("stdout error: {e}")))?;
        let _ = writeln!(
            io::stderr(),
            "uirapia advisories sync: {} {source_label}, {} package(s) -> {} advisory record(s) ({} EPSS, {} KEV, {} SSVC) written to stdout",
            report.lockfiles_scanned,
            report.unique_packages_queried,
            report.advisories.len(),
            report.epss_enriched_count,
            report.kev_enriched_count,
            report.ssvc_enriched_count
        );
    } else {
        let is_default_dest = output.is_none();
        let dest = output.map_or_else(
            || ws_root.join(DEFAULT_ADVISORY_CACHE_FILENAME),
            PathBuf::from,
        );
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            let confined_root = if is_default_dest || parent.strip_prefix(ws_root).is_ok() {
                Some(ws_root)
            } else {
                None
            };
            create_dir_all_no_symlink(confined_root, parent).map_err(|e| {
                CliError::Engine(format!("failed creating `{}`: {e}", parent.display()))
            })?;
        }
        safe_write_file_atomic_no_symlink(&dest, format!("{json}\n").as_bytes())
            .map_err(|e| CliError::Engine(format!("failed writing `{}`: {e}", dest.display())))?;
        let _ = writeln!(
            io::stderr(),
            "uirapia advisories sync: {} {source_label}, {} package(s) -> {} advisory record(s) ({} EPSS, {} KEV, {} SSVC) saved to {}",
            report.lockfiles_scanned,
            report.unique_packages_queried,
            report.advisories.len(),
            report.epss_enriched_count,
            report.kev_enriched_count,
            report.ssvc_enriched_count,
            dest.display()
        );
    }
    Ok(())
}

fn cmd_advisories_sync(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, ADVISORIES_SYNC_VALUE_FLAGS) {
        return crate::write_help(ADVISORIES_SYNC_USAGE);
    }
    let parsed = parse_sync_args(args)?;

    let sync_opts = AdvisorySyncOptions {
        osv_api_url: parsed.api_url.as_deref(),
        epss_api_url: parsed.epss_url.as_deref(),
        kev_feed_url: parsed.kev_url.as_deref(),
        vulnrichment_url: parsed.vulnrichment_url.as_deref(),
        skip_enrichment: parsed.no_enrich,
    };

    let (ws_root, report, source_label) = if let Some(archive_path) = &parsed.image {
        if !archive_path.is_file() {
            return Err(CliError::Usage(format!(
                "container image archive does not exist: {}",
                archive_path.display()
            )));
        }
        let ws_root = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let report =
            sync_image_osv_advisories_with_options(archive_path, &sync_opts).map_err(|err| {
                match classify_sync_error(err) {
                    CliError::Usage(m) => CliError::Usage(m),
                    CliError::Engine(m) => match classify_oci_image_error(m) {
                        ScanError::ConfigOrInput(msg) => CliError::Usage(msg),
                        ScanError::Engine(msg) => CliError::Engine(msg),
                    },
                }
            })?;
        (ws_root, report, "layer(s)")
    } else {
        if !parsed.target.exists() {
            return Err(CliError::Usage(format!(
                "advisories sync path does not exist: {}",
                parsed.target.display()
            )));
        }
        let ws_root = discover_workspace_root(&parsed.target);
        let repo_cfg =
            UirapiaConfig::load_from_root(&ws_root).map_err(|e| CliError::Usage(e.to_string()))?;
        let max_file_bytes = repo_cfg
            .scan
            .max_file_bytes
            .unwrap_or(DEFAULT_MAX_FILE_BYTES);
        let mut walk_cfg = WalkConfig::new();
        walk_cfg.max_file_bytes = max_file_bytes;
        walk_cfg.exclude_prefixes = if parsed.target.is_file() {
            Vec::new()
        } else {
            let canonical_target = std::fs::canonicalize(&parsed.target).ok();
            rebase_exclude_prefixes(
                &ws_root,
                canonical_target.as_deref().unwrap_or(&ws_root),
                &repo_cfg.scan.exclude,
            )
        };
        let (canonical_root, candidates) = discover_workspace_candidates(&parsed.target, &walk_cfg)
            .map_err(|e| {
                if e.is_config_or_input() {
                    CliError::Usage(e.to_string())
                } else {
                    CliError::Engine(e.to_string())
                }
            })?;
        let files: Vec<ScannedFile> = candidates
            .into_par_iter()
            .filter(|(_, rel)| uirapia_sca::is_lockfile_path(rel))
            .filter_map(|(abs, rel)| load_scanned_file(&canonical_root, &abs, rel, max_file_bytes))
            .collect();

        let report =
            sync_osv_advisories_with_options(&files, &sync_opts).map_err(classify_sync_error)?;
        (ws_root, report, "lockfile(s)")
    };

    write_sync_output(parsed.output, &ws_root, &report, source_label)?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn parse_sync_args_handles_all_options_and_rejects_malformed_inputs() {
        let args: Vec<String> = [
            "--image=app.tar.zst",
            "-o=-",
            "--api-url=https://api.osv.dev/v1",
            "--epss-url=https://api.first.org/data/v1/epss",
            "--kev-url=https://www.cisa.gov/kev.json",
            "--vulnrichment-url=https://raw.githubusercontent.com/cisagov/vulnrichment/develop",
            "--no-enrich",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let parsed = parse_sync_args(&args);
        assert!(parsed.is_ok());
        if let Ok(ok) = parsed {
            assert_eq!(ok.image, Some(PathBuf::from("app.tar.zst")));
            assert_eq!(ok.output.as_deref(), Some("-"));
            assert_eq!(
                ok.vulnrichment_url.as_deref(),
                Some("https://raw.githubusercontent.com/cisagov/vulnrichment/develop")
            );
            assert!(ok.no_enrich);
            assert_eq!(ok.target, PathBuf::from("."));
        }

        for bad in [
            vec!["--image"],
            vec!["--image", "a.tar", "repo"],
            vec!["--output"],
            vec!["--output="],
            vec!["--api-url"],
            vec!["--epss-url"],
            vec!["--kev-url"],
            vec!["--vulnrichment-url"],
            vec!["--no-enrich=true"],
            vec!["--bogus"],
            vec!["a", "b"],
        ] {
            let owned: Vec<String> = bad.into_iter().map(String::from).collect();
            assert!(
                parse_sync_args(&owned).is_err(),
                "expected err for {owned:?}"
            );
        }
    }

    #[test]
    fn parse_status_args_handles_formats_and_errors() {
        let json_args: Vec<String> = ["--advisory-db", "adv.json", "--format", "json", "ws"]
            .into_iter()
            .map(String::from)
            .collect();
        let ok = parse_status_args(&json_args);
        assert!(ok.is_ok());
        if let Ok(st) = ok {
            assert_eq!(st.advisory_db, Some(PathBuf::from("adv.json")));
            assert!(st.json_mode);
            assert_eq!(st.target, PathBuf::from("ws"));
        }

        let text_args: Vec<String> = ["--format", "text"].into_iter().map(String::from).collect();
        assert!(parse_status_args(&text_args).is_ok_and(|s| !s.json_mode));

        for bad in [
            vec!["--advisory-db"],
            vec!["--format"],
            vec!["--format", "yaml"],
            vec!["--unknown"],
            vec!["a", "b"],
            vec!["--", "a", "b"],
        ] {
            let owned: Vec<String> = bad.into_iter().map(String::from).collect();
            assert!(parse_status_args(&owned).is_err());
        }

        let sync_dd: Vec<String> = ["--", "-repo"].into_iter().map(String::from).collect();
        assert!(parse_sync_args(&sync_dd).is_ok_and(|s| s.target.as_path() == Path::new("-repo")));
        let sync_dd_extra: Vec<String> = ["--", "a", "b"].into_iter().map(String::from).collect();
        assert!(parse_sync_args(&sync_dd_extra).is_err());

        let status_dd: Vec<String> = ["--format", "json", "--", "-ws"]
            .into_iter()
            .map(String::from)
            .collect();
        assert!(
            parse_status_args(&status_dd)
                .is_ok_and(|s| s.json_mode && s.target.as_path() == Path::new("-ws"))
        );
    }
}
