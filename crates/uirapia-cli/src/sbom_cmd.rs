// SPDX-License-Identifier: Apache-2.0

//! Subcommand handler for `uirapia sbom` (`CycloneDX` 1.6 and `OpenVEX` v0.2.0).

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use uirapia_core::Baseline;
use uirapia_sarif::{
    build_cyclonedx_bom_with_baseline, build_openvex_document, to_cyclonedx_json_pretty,
    to_openvex_json_pretty,
};

use crate::CliError;
use crate::image_cmd::{resolve_default_advisory_db, resolve_default_baseline};
use crate::pipeline::{ScanError, generate_workspace_sbom};

const SBOM_USAGE: &str = "\
Emit CycloneDX 1.6 SBOM or OpenVEX v0.2.0 statements.

USAGE:
    uirapia sbom [PATH] [OPTIONS]

OPTIONS:
    --image <ARCHIVE>          Inspect an OCI / Docker archive instead of a workspace path
    -f, --format <FORMAT>      Output format: cyclonedx|cdx or openvex|vex (default: cyclonedx)
    --with-vex                 Run reachability analysis and embed VEX statements in CycloneDX
    --advisory-db <FILE>       Load custom offline advisory JSON database
    --baseline <FILE>          Suppress findings via .uirapia-baseline.json or OpenVEX JSON
    -o, --output <FILE>        Write output to <FILE> instead of stdout
    -h, --help                 Print this help message
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SbomFormat {
    CycloneDx,
    OpenVex,
}

impl SbomFormat {
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cyclonedx" | "cdx" => Ok(Self::CycloneDx),
            "openvex" | "vex" => Ok(Self::OpenVex),
            other => Err(format!(
                "unsupported SBOM format `{other}` (expected `cyclonedx` or `openvex`)"
            )),
        }
    }
}

struct SbomArgs {
    target: PathBuf,
    image: Option<PathBuf>,
    fmt: SbomFormat,
    with_vex: bool,
    advisory_db: Option<PathBuf>,
    baseline: Option<PathBuf>,
    output: Option<PathBuf>,
}

fn parse_sbom_args(args: &[String]) -> Result<SbomArgs, CliError> {
    let mut target = PathBuf::from(".");
    let mut target_set = false;
    let mut image = None;
    let mut fmt = SbomFormat::CycloneDx;
    let mut with_vex = false;
    let mut advisory_db = None;
    let mut baseline = None;
    let mut output = None;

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
            "--format" | "-f" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| CliError::Usage("--format requires a value".to_string()))?;
                fmt = SbomFormat::parse(val).map_err(CliError::Usage)?;
            }
            "--with-vex" => with_vex = true,
            "--advisory-db" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    CliError::Usage("--advisory-db requires a file path".to_string())
                })?;
                advisory_db = Some(PathBuf::from(val));
            }
            "--baseline" => {
                idx += 1;
                let val = args.get(idx).ok_or_else(|| {
                    CliError::Usage("--baseline requires a file path".to_string())
                })?;
                baseline = Some(PathBuf::from(val));
            }
            "--output" | "-o" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| CliError::Usage("--output requires a file path".to_string()))?;
                output = Some(PathBuf::from(val));
            }
            flag if flag.starts_with('-') => {
                return Err(CliError::Usage(format!("unknown sbom option `{flag}`")));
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

    if fmt == SbomFormat::OpenVex {
        with_vex = true;
    }

    Ok(SbomArgs {
        target,
        image,
        fmt,
        with_vex,
        advisory_db,
        baseline,
        output,
    })
}

pub(crate) fn cmd_sbom(args: &[String], version: &str) -> Result<ExitCode, CliError> {
    if crate::has_help_flag(args) {
        return crate::write_help(SBOM_USAGE);
    }
    let parsed = parse_sbom_args(args)?;
    let (workspace_name, report, loaded_baseline, units_scanned, unit_label) =
        if let Some(archive_path) = &parsed.image {
            if !archive_path.is_file() {
                return Err(CliError::Usage(format!(
                    "container image archive does not exist: {}",
                    archive_path.display()
                )));
            }
            let resolved_adv =
                resolve_default_advisory_db(archive_path, parsed.advisory_db.as_deref());
            let resolved_bl = resolve_default_baseline(archive_path, parsed.baseline.as_deref());
            let img = uirapia_sca::scan_oci_image_archive_with_visitor(
                archive_path,
                resolved_adv.as_deref(),
                |_, _, _| Vec::new(),
            )
            .map_err(CliError::Usage)?;
            let bl = if let Some(bp) = resolved_bl {
                Some(Baseline::load(&bp).map_err(|e| CliError::Usage(e.to_string()))?)
            } else {
                None
            };
            (
                img.image_name,
                img.sbom_report,
                bl,
                img.layers_scanned,
                "layer(s)",
            )
        } else {
            let out = generate_workspace_sbom(
                &parsed.target,
                parsed.with_vex,
                parsed.advisory_db.as_deref(),
                parsed.baseline.as_deref(),
            )
            .map_err(|err| match err {
                ScanError::ConfigOrInput(m) => CliError::Usage(m),
                ScanError::Engine(m) => CliError::Engine(m),
            })?;
            (
                out.workspace_name,
                out.report,
                out.loaded_baseline,
                out.files_scanned,
                "file(s)",
            )
        };

    let rendered = match parsed.fmt {
        SbomFormat::CycloneDx => {
            let bom = build_cyclonedx_bom_with_baseline(
                &workspace_name,
                &report,
                parsed.with_vex,
                loaded_baseline.as_ref(),
                version,
                None,
            );
            to_cyclonedx_json_pretty(&bom).map_err(CliError::Engine)?
        }
        SbomFormat::OpenVex => {
            let doc = build_openvex_document(
                &workspace_name,
                &report,
                loaded_baseline.as_ref(),
                version,
                None,
            );
            to_openvex_json_pretty(&doc).map_err(CliError::Engine)?
        }
    };

    if let Some(dest) = &parsed.output {
        fs::write(dest, format!("{rendered}\n"))
            .map_err(|e| CliError::Engine(format!("failed writing {}: {e}", dest.display())))?;
    } else {
        writeln!(io::stdout(), "{rendered}")
            .map_err(|e| CliError::Engine(format!("stdout error: {e}")))?;
    }

    let _ = writeln!(
        io::stderr(),
        "uirapia sbom: scanned {units_scanned} {unit_label} -> {} component(s), {} VEX entry(ies)",
        report.components.len(),
        report.vulnerabilities.len()
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sbom_args_supports_double_dash_and_rejects_extra_paths() {
        let args: Vec<String> = ["--format", "openvex", "--with-vex", "--", "-ws"]
            .into_iter()
            .map(String::from)
            .collect();
        let parsed = parse_sbom_args(&args);
        assert!(parsed.is_ok());
        if let Ok(ok) = parsed {
            assert_eq!(ok.target, PathBuf::from("-ws"));
            assert_eq!(ok.fmt, SbomFormat::OpenVex);
            assert!(ok.with_vex);
        }

        let extra: Vec<String> = ["--", "-a", "-b"].into_iter().map(String::from).collect();
        assert!(parse_sbom_args(&extra).is_err());
    }
}
