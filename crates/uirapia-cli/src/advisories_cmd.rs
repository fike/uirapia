// SPDX-License-Identifier: Apache-2.0

//! `uirapia advisories sync` subcommand: queries `OSV.dev` for lockfile dependencies and exports
//! a normalized JSON advisory bundle for offline `uirapia scan` execution.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use rayon::prelude::*;
use uirapia_core::{
    DEFAULT_MAX_FILE_BYTES, ScannedFile, UirapiaConfig, WalkConfig, discover_workspace_candidates,
    discover_workspace_root, load_scanned_file,
};
use uirapia_sca::{sync_image_osv_advisories, sync_osv_advisories};

use crate::CliError;

pub(crate) const DEFAULT_ADVISORY_CACHE_FILENAME: &str = ".uirapia-advisories.json";

#[derive(Debug)]
struct SyncArgs {
    target: PathBuf,
    image: Option<PathBuf>,
    output: Option<String>,
    api_url: Option<String>,
}

fn parse_sync_args(args: &[String]) -> Result<SyncArgs, CliError> {
    let mut target = PathBuf::from(".");
    let mut target_set = false;
    let mut image = None;
    let mut output = None;
    let mut api_url = None;

    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        match arg.as_str() {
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
    })
}

pub(crate) fn cmd_advisories(args: &[String]) -> Result<ExitCode, CliError> {
    let Some(subcmd) = args.first().map(String::as_str) else {
        return Err(CliError::Usage(
            "expected `uirapia advisories sync [PATH] [--image <ARCHIVE>] [--output <FILE>]`"
                .to_string(),
        ));
    };
    if subcmd != "sync" {
        return Err(CliError::Usage(format!(
            "unknown advisories subcommand `{subcmd}` (expected `sync`)"
        )));
    }
    let rest = args.get(1..).unwrap_or(&[]);
    let parsed = parse_sync_args(rest)?;

    let (ws_root, report, source_label) = if let Some(archive_path) = &parsed.image {
        if !archive_path.is_file() {
            return Err(CliError::Usage(format!(
                "container image archive does not exist: {}",
                archive_path.display()
            )));
        }
        let ws_root = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let report = sync_image_osv_advisories(archive_path, parsed.api_url.as_deref())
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
        let repo_cfg = UirapiaConfig::load_from_root(&ws_root).map_err(CliError::Usage)?;
        let max_file_bytes = repo_cfg
            .scan
            .max_file_bytes
            .unwrap_or(DEFAULT_MAX_FILE_BYTES);
        let walk_cfg = WalkConfig {
            max_file_bytes,
            git_diff_ref: None,
            exclude_prefixes: repo_cfg.scan.exclude,
        };
        let (canonical_root, candidates) =
            discover_workspace_candidates(&parsed.target, &walk_cfg).map_err(CliError::Engine)?;
        let files: Vec<ScannedFile> = candidates
            .into_par_iter()
            .filter(|(_, rel)| uirapia_sca::is_lockfile_path(rel))
            .filter_map(|(abs, rel)| load_scanned_file(&canonical_root, &abs, rel, max_file_bytes))
            .collect();

        let report =
            sync_osv_advisories(&files, parsed.api_url.as_deref()).map_err(CliError::Engine)?;
        (ws_root, report, "lockfile(s)")
    };

    let json = serde_json::to_string_pretty(&report.advisories)
        .map_err(|e| CliError::Engine(format!("failed serializing advisories JSON: {e}")))?;

    if parsed.output.as_deref() == Some("-") {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{json}").map_err(|e| CliError::Engine(format!("stdout error: {e}")))?;
        let _ = writeln!(
            io::stderr(),
            "uirapia advisories sync: {} {source_label}, {} package(s) -> {} advisory record(s) written to stdout",
            report.lockfiles_scanned,
            report.unique_packages_queried,
            report.advisories.len()
        );
    } else {
        let dest = parsed.output.map_or_else(
            || ws_root.join(DEFAULT_ADVISORY_CACHE_FILENAME),
            PathBuf::from,
        );
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                CliError::Engine(format!("failed creating `{}`: {e}", parent.display()))
            })?;
        }
        fs::write(&dest, format!("{json}\n"))
            .map_err(|e| CliError::Engine(format!("failed writing `{}`: {e}", dest.display())))?;
        let _ = writeln!(
            io::stderr(),
            "uirapia advisories sync: {} {source_label}, {} package(s) -> {} advisory record(s) saved to {}",
            report.lockfiles_scanned,
            report.unique_packages_queried,
            report.advisories.len(),
            dest.display()
        );
    }

    Ok(ExitCode::SUCCESS)
}
