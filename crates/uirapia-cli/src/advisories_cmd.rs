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

pub(crate) const DEFAULT_ADVISORY_CACHE_FILENAME: &str = ".uirapia-advisories.json";

const ADVISORIES_USAGE: &str = "\
Sync OSV.dev + EPSS/KEV advisories or inspect offline cache freshness.

USAGE:
    uirapia advisories <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
    sync                       Query OSV.dev, EPSS, and CISA KEV and save .uirapia-advisories.json
    status                     Inspect offline built-in + cached advisory catalog telemetry

OPTIONS:
    -h, --help                 Print this help message
";

const ADVISORIES_SYNC_USAGE: &str = "\
Query OSV.dev, FIRST.org EPSS, and CISA KEV advisories for lockfiles or OCI archives.

USAGE:
    uirapia advisories sync [PATH] [OPTIONS]

OPTIONS:
    --image <ARCHIVE>          Query advisories for an OCI / Docker container archive
    -o, --output <FILE|->      Destination cache path or `-` for stdout (default: .uirapia-advisories.json)
    --api-url <URL>            Override OSV.dev batch query endpoint
    --epss-url <URL>           Override FIRST.org EPSS endpoint
    --kev-url <URL>            Override CISA KEV JSON catalog endpoint
    --no-enrich                Skip FIRST.org EPSS and CISA KEV enrichment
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
        match arg.as_str() {
            "--" => after_double_dash = true,
            "--image" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    CliError::Usage("--image requires an archive path".to_string())
                })?;
                image = Some(PathBuf::from(val));
            }
            "--output" | "-o" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| CliError::Usage("--output requires a file path".to_string()))?;
                output = Some(val.clone());
            }
            "--api-url" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| CliError::Usage("--api-url requires a URL".to_string()))?;
                api_url = Some(val.clone());
            }
            "--epss-url" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| CliError::Usage("--epss-url requires a URL".to_string()))?;
                epss_url = Some(val.clone());
            }
            "--kev-url" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| CliError::Usage("--kev-url requires a URL".to_string()))?;
                kev_url = Some(val.clone());
            }
            "--no-enrich" => {
                no_enrich = true;
            }
            flag if flag.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown `advisories sync` option `{flag}`"
                )));
            }
            positional => {
                if target_set {
                    return Err(CliError::Usage(format!(
                        "unexpected extra path `{positional}`"
                    )));
                }
                target = PathBuf::from(positional);
                target_set = true;
            }
        }
        idx += 1;
    }

    Ok(SyncArgs {
        target,
        image,
        output,
        api_url,
        epss_url,
        kev_url,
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
        match arg.as_str() {
            "--" => after_double_dash = true,
            "--advisory-db" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    CliError::Usage("--advisory-db requires a file path".to_string())
                })?;
                advisory_db = Some(PathBuf::from(val));
            }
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
            flag if flag.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown `advisories status` option `{flag}`"
                )));
            }
            positional => {
                if target_set {
                    return Err(CliError::Usage(format!(
                        "unexpected extra path `{positional}`"
                    )));
                }
                target = PathBuf::from(positional);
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
) -> Result<AdvisoryDbStatus, String> {
    if !target.exists() {
        return Err(format!(
            "advisories status path does not exist: {}",
            target.display()
        ));
    }
    let ws_root = discover_workspace_root(target);
    let repo_cfg = UirapiaConfig::load_from_root(&ws_root)?;
    let max_file_bytes = repo_cfg
        .scan
        .max_file_bytes
        .unwrap_or(DEFAULT_MAX_FILE_BYTES);
    let mut walk_cfg = WalkConfig::new();
    walk_cfg.max_file_bytes = max_file_bytes;
    walk_cfg.exclude_prefixes = repo_cfg.scan.exclude;
    let (_canonical_root, candidates) = discover_workspace_candidates(target, &walk_cfg)?;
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
    if crate::has_help_flag(args) {
        return crate::write_help(ADVISORIES_STATUS_USAGE);
    }
    let parsed = parse_status_args(args)?;
    if !parsed.target.exists() {
        return Err(CliError::Usage(format!(
            "advisories status path does not exist: {}",
            parsed.target.display()
        )));
    }
    let status = compute_workspace_advisory_status(&parsed.target, parsed.advisory_db.as_deref())
        .map_err(CliError::Usage)?;

    let mut stdout = io::stdout().lock();
    if parsed.json_mode {
        let json = serde_json::to_string_pretty(&status)
            .map_err(|e| CliError::Engine(format!("failed serializing advisory status: {e}")))?;
        writeln!(stdout, "{json}").map_err(|e| CliError::Engine(format!("stdout error: {e}")))?;
    } else {
        let cache_state = if !status.cache_present {
            "missing (offline built-in catalog only)".to_string()
        } else if status.cache_valid {
            format!(
                "valid ({} cached record(s))",
                status.cached_advisories_count
            )
        } else {
            format!(
                "invalid ({})",
                status.cache_error.as_deref().unwrap_or("parse error")
            )
        };
        writeln!(
            stdout,
            "Built-in advisories: {}\nCache file ({}): {}\nEffective total: {} ({} KEV, {} high-EPSS >= 0.10)\nWorkspace lockfiles: {}\nSync recommended: {}",
            status.builtin_advisories_count,
            status.cache_path,
            cache_state,
            status.effective_advisories_count,
            status.kev_advisories_count,
            status.high_epss_advisories_count,
            status.workspace_lockfiles_count,
            status.sync_recommended
        )
        .map_err(|e| CliError::Engine(format!("stdout error: {e}")))?;
    }

    if status.cache_present && !status.cache_valid {
        return Err(CliError::Usage(
            status
                .cache_error
                .unwrap_or_else(|| "advisory cache JSON is invalid".to_string()),
        ));
    }
    Ok(ExitCode::SUCCESS)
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
        "help" => match rest.first().map(String::as_str) {
            Some("sync") => crate::write_help(ADVISORIES_SYNC_USAGE),
            Some("status") => crate::write_help(ADVISORIES_STATUS_USAGE),
            _ => crate::write_help(ADVISORIES_USAGE),
        },
        "sync" => cmd_advisories_sync(rest),
        "status" => cmd_advisories_status(rest),
        _ => Err(CliError::Usage(format!(
            "unknown advisories subcommand `{subcmd}` (expected `sync` or `status`)"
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
            "uirapia advisories sync: {} {source_label}, {} package(s) -> {} advisory record(s) ({} EPSS, {} KEV) written to stdout",
            report.lockfiles_scanned,
            report.unique_packages_queried,
            report.advisories.len(),
            report.epss_enriched_count,
            report.kev_enriched_count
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
            "uirapia advisories sync: {} {source_label}, {} package(s) -> {} advisory record(s) ({} EPSS, {} KEV) saved to {}",
            report.lockfiles_scanned,
            report.unique_packages_queried,
            report.advisories.len(),
            report.epss_enriched_count,
            report.kev_enriched_count,
            dest.display()
        );
    }
    Ok(())
}

fn cmd_advisories_sync(args: &[String]) -> Result<ExitCode, CliError> {
    if crate::has_help_flag(args) {
        return crate::write_help(ADVISORIES_SYNC_USAGE);
    }
    let parsed = parse_sync_args(args)?;

    let sync_opts = AdvisorySyncOptions {
        osv_api_url: parsed.api_url.as_deref(),
        epss_api_url: parsed.epss_url.as_deref(),
        kev_feed_url: parsed.kev_url.as_deref(),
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
        let report = sync_image_osv_advisories_with_options(archive_path, &sync_opts)
            .map_err(CliError::Engine)?;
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
        walk_cfg.exclude_prefixes = repo_cfg.scan.exclude;
        let (canonical_root, candidates) = discover_workspace_candidates(&parsed.target, &walk_cfg)
            .map_err(|e| CliError::Engine(e.to_string()))?;
        let files: Vec<ScannedFile> = candidates
            .into_par_iter()
            .filter(|(_, rel)| uirapia_sca::is_lockfile_path(rel))
            .filter_map(|(abs, rel)| load_scanned_file(&canonical_root, &abs, rel, max_file_bytes))
            .collect();

        let report =
            sync_osv_advisories_with_options(&files, &sync_opts).map_err(CliError::Engine)?;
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
            "--image",
            "app.tar.zst",
            "--output",
            "-",
            "--api-url",
            "https://api.osv.dev/v1",
            "--epss-url",
            "https://api.first.org/data/v1/epss",
            "--kev-url",
            "https://www.cisa.gov/kev.json",
            "--no-enrich",
            "repo",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let parsed = parse_sync_args(&args);
        assert!(parsed.is_ok());
        if let Ok(ok) = parsed {
            assert_eq!(ok.image, Some(PathBuf::from("app.tar.zst")));
            assert_eq!(ok.output.as_deref(), Some("-"));
            assert!(ok.no_enrich);
            assert_eq!(ok.target, PathBuf::from("repo"));
        }

        for bad in [
            vec!["--image"],
            vec!["--output"],
            vec!["--api-url"],
            vec!["--epss-url"],
            vec!["--kev-url"],
            vec!["--bogus"],
            vec!["a", "b"],
        ] {
            let owned: Vec<String> = bad.into_iter().map(String::from).collect();
            assert!(parse_sync_args(&owned).is_err());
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
