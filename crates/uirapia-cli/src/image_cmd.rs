// SPDX-License-Identifier: Apache-2.0

//! Subcommand handler and streaming pipeline glue for `uirapia image`.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use uirapia_core::{
    Baseline, LineIndex, ScannedFile, Severity, UirapiaConfig, discover_workspace_root,
};

use crate::pipeline::{ScanError, ScanReport, dedup_and_sort, scrub_cross_engine_snippets};
use crate::{CliError, OutputFormat, render_scan_report, use_ansi_color};

const IMAGE_USAGE: &str = "\
Stream an OCI / Docker container archive without Docker.

USAGE:
    uirapia image <ARCHIVE> [OPTIONS]

OPTIONS:
    -f, --format <FORMAT>      Output format: text, json, sarif, cyclonedx|cdx, openvex|vex (default: text)
    --fail-on <SEVERITY>       Exit 1 if findings >= info|low|medium|high|critical (default: uirapia.toml or high)
    --baseline <FILE>          Suppress findings via .uirapia-baseline.json or OpenVEX JSON
    --advisory-db <FILE>       Load additional SCA advisories from JSON <FILE>
    -o, --output <FILE>        Write rendered output to <FILE> instead of stdout
    -h, --help                 Print this help message
";

/// Input options for [`execute_image_scan`].
#[derive(Debug, Clone)]
pub(crate) struct ImageScanInvocation {
    pub(crate) archive: PathBuf,
    pub(crate) fail_on_override: Option<Severity>,
    pub(crate) baseline_path: Option<PathBuf>,
    pub(crate) advisory_db_path: Option<PathBuf>,
}

/// Output produced by [`execute_image_scan`].
#[derive(Debug)]
pub(crate) struct ImageCmdReport {
    pub(crate) scan: ScanReport,
    pub(crate) layers_scanned: usize,
    pub(crate) packages_inventoried: usize,
}

fn resolve_default_root_file(
    anchor: &Path,
    filename: &str,
    explicit: Option<&Path>,
) -> Option<PathBuf> {
    explicit.map(Path::to_path_buf).or_else(|| {
        let parent_root = anchor.parent().map(discover_workspace_root);
        if let Some(root) = parent_root {
            let p = root.join(filename);
            if p.is_file() {
                return Some(p);
            }
        }
        env::current_dir()
            .ok()
            .map(|cwd| cwd.join(filename))
            .filter(|p| p.is_file())
    })
}

pub(crate) fn resolve_default_advisory_db(
    anchor: &Path,
    explicit: Option<&Path>,
) -> Option<PathBuf> {
    resolve_default_root_file(
        anchor,
        crate::advisories_cmd::DEFAULT_ADVISORY_CACHE_FILENAME,
        explicit,
    )
}

pub(crate) fn resolve_default_baseline(anchor: &Path, explicit: Option<&Path>) -> Option<PathBuf> {
    resolve_default_root_file(anchor, ".uirapia-baseline.json", explicit)
}

fn load_image_workspace_config(archive: &Path) -> Result<UirapiaConfig, ScanError> {
    if let Some(parent) = archive.parent().filter(|p| !p.as_os_str().is_empty()) {
        let parent_root = discover_workspace_root(parent);
        if parent_root.join("uirapia.toml").is_file() {
            return UirapiaConfig::load_from_root(&parent_root)
                .map_err(|e| ScanError::ConfigOrInput(e.to_string()));
        }
    }
    if let Ok(cwd) = env::current_dir() {
        let cwd_root = discover_workspace_root(&cwd);
        return UirapiaConfig::load_from_root(&cwd_root)
            .map_err(|e| ScanError::ConfigOrInput(e.to_string()));
    }
    Ok(UirapiaConfig::default())
}

pub(crate) fn execute_image_scan(inv: &ImageScanInvocation) -> Result<ImageCmdReport, ScanError> {
    if !inv.archive.is_file() {
        return Err(ScanError::ConfigOrInput(format!(
            "container image archive does not exist or is not a file: {}",
            inv.archive.display()
        )));
    }

    let repo_cfg = load_image_workspace_config(&inv.archive)?;
    let resolved_adv = resolve_default_advisory_db(&inv.archive, inv.advisory_db_path.as_deref());
    let resolved_bl = resolve_default_baseline(&inv.archive, inv.baseline_path.as_deref());

    let report = uirapia_sca::scan_oci_image_archive_with_visitor(
        &inv.archive,
        resolved_adv.as_deref(),
        |_layer_id, rel_path, content| {
            let sf = ScannedFile {
                abs_path: rel_path.to_path_buf(),
                rel_path: rel_path.to_path_buf(),
                content: content.to_string(),
                line_index: LineIndex::lazy(),
            };
            uirapia_secrets::scan_file(&sf)
        },
    )
    .map_err(|err| {
        if err.contains("invalid ")
            || err.contains("missing ")
            || err.contains("advisory cache")
            || err.contains("advisory database")
        {
            ScanError::ConfigOrInput(err)
        } else {
            ScanError::Engine(err)
        }
    })?;

    let mut all_findings = report.sca_findings;
    all_findings.extend(report.layer_secret_findings);
    if let Some(cfg_json) = &report.config_json {
        let cfg_path = report.config_path.as_deref().unwrap_or("config.json");
        all_findings.extend(uirapia_iac::scan_oci_image_config(
            Path::new(cfg_path),
            cfg_json,
        ));
    }

    scrub_cross_engine_snippets(&mut all_findings);
    let sorted = dedup_and_sort(all_findings);
    let loaded_baseline = if let Some(bp) = &resolved_bl {
        Some(Baseline::load(bp).map_err(|e| ScanError::ConfigOrInput(e.to_string()))?)
    } else {
        None
    };
    let (findings, suppressed_count) = if let Some(bl) = &loaded_baseline {
        bl.filter_findings(sorted)
    } else {
        (sorted, 0)
    };

    let packages_inventoried = report.sbom_report.components.len();
    let effective_fail_on = inv
        .fail_on_override
        .or(repo_cfg.scan.fail_on)
        .unwrap_or(Severity::High);
    Ok(ImageCmdReport {
        scan: ScanReport {
            findings,
            files_scanned: packages_inventoried,
            history_commits_scanned: 0,
            suppressed_count,
            effective_fail_on,
            workspace_name: report.image_name,
            sbom_report: report.sbom_report,
            loaded_baseline,
            active_rules: crate::pipeline::all_builtin_rules(),
            advisories_status: None,
            git_history_ran: false,
            git_history_skipped_note: None,
        },
        layers_scanned: report.layers_scanned,
        packages_inventoried,
    })
}

struct ImageCliArgs {
    archive: PathBuf,
    fmt: OutputFormat,
    fail_on_override: Option<Severity>,
    baseline: Option<PathBuf>,
    advisory_db: Option<PathBuf>,
    output: Option<PathBuf>,
}

fn parse_image_args(args: &[String]) -> Result<ImageCliArgs, CliError> {
    let mut archive: Option<PathBuf> = None;
    let mut fmt = OutputFormat::Text;
    let mut fail_on_override = None;
    let mut baseline = None;
    let mut advisory_db = None;
    let mut output = None;

    let mut after_double_dash = false;
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if after_double_dash {
            if archive.is_some() {
                return Err(CliError::Usage(format!("unexpected extra archive `{arg}`")));
            }
            archive = Some(PathBuf::from(arg));
            idx += 1;
            continue;
        }
        match arg.as_str() {
            "--" => after_double_dash = true,
            "--format" | "-f" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| CliError::Usage("--format requires a value".to_string()))?;
                fmt = OutputFormat::parse(val)?;
            }
            "--fail-on" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| CliError::Usage("--fail-on requires a severity".to_string()))?;
                let parsed = Severity::parse(val)
                    .ok_or_else(|| CliError::Usage(format!("invalid --fail-on `{val}`")))?;
                fail_on_override = Some(parsed);
            }
            "--baseline" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    CliError::Usage("--baseline requires a file path".to_string())
                })?;
                baseline = Some(PathBuf::from(val));
            }
            "--advisory-db" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    CliError::Usage("--advisory-db requires a file path".to_string())
                })?;
                advisory_db = Some(PathBuf::from(val));
            }
            "--output" | "-o" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| CliError::Usage("--output requires a file path".to_string()))?;
                output = Some(PathBuf::from(val));
            }
            flag if flag.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown image option `{flag}`")));
            }
            positional => {
                if archive.is_some() {
                    return Err(CliError::Usage(format!(
                        "unexpected extra archive `{positional}`"
                    )));
                }
                archive = Some(PathBuf::from(positional));
            }
        }
        idx += 1;
    }

    let archive = archive.ok_or_else(|| {
        CliError::Usage("expected `uirapia image <ARCHIVE.tar[.gz|.zst]> [OPTIONS]`".to_string())
    })?;

    Ok(ImageCliArgs {
        archive,
        fmt,
        fail_on_override,
        baseline,
        advisory_db,
        output,
    })
}

pub(crate) fn cmd_image(args: &[String]) -> Result<ExitCode, CliError> {
    if crate::has_help_flag(args) {
        return crate::write_help(IMAGE_USAGE);
    }
    let parsed = parse_image_args(args)?;
    let inv = ImageScanInvocation {
        archive: parsed.archive,
        fail_on_override: parsed.fail_on_override,
        baseline_path: parsed.baseline,
        advisory_db_path: parsed.advisory_db,
    };
    let out = execute_image_scan(&inv).map_err(|err| match err {
        ScanError::ConfigOrInput(m) => CliError::Usage(m),
        ScanError::Engine(m) => CliError::Engine(m),
    })?;

    let color = parsed.output.is_none() && use_ansi_color();
    let rendered = render_scan_report(parsed.fmt, &out.scan, color)?;

    if let Some(dest) = &parsed.output {
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                CliError::Engine(format!("failed creating `{}`: {e}", parent.display()))
            })?;
        }
        let body = if rendered.is_empty() || rendered.ends_with('\n') {
            rendered
        } else {
            format!("{rendered}\n")
        };
        fs::write(dest, body)
            .map_err(|e| CliError::Engine(format!("failed writing {}: {e}", dest.display())))?;
    } else if !rendered.is_empty() {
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

    let fail_on = out.scan.effective_fail_on;
    let blocking = out
        .scan
        .findings
        .iter()
        .filter(|f| f.severity >= fail_on)
        .count();
    let _ = writeln!(
        io::stderr(),
        "uirapia: inspected image {} ({} layer(s), {} package(s)) -> {} finding(s) ({blocking} >= {fail_on}, {} suppressed)",
        out.scan.workspace_name,
        out.layers_scanned,
        out.packages_inventoried,
        out.scan.findings.len(),
        out.scan.suppressed_count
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

    #[test]
    fn parse_image_args_supports_double_dash_and_rejects_extra_archives() {
        let args: Vec<String> = ["--format", "json", "--", "-archive.tar.gz"]
            .into_iter()
            .map(String::from)
            .collect();
        let parsed = parse_image_args(&args);
        assert!(parsed.is_ok());
        if let Ok(ok) = parsed {
            assert_eq!(ok.archive, PathBuf::from("-archive.tar.gz"));
            assert_eq!(ok.fmt, OutputFormat::Json);
        }

        let extra: Vec<String> = ["--", "-a.tar", "-b.tar"]
            .into_iter()
            .map(String::from)
            .collect();
        assert!(parse_image_args(&extra).is_err());
        let missing: Vec<String> = ["--"].into_iter().map(String::from).collect();
        assert!(parse_image_args(&missing).is_err());
    }
}
