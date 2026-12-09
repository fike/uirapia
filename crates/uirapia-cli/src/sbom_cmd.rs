// SPDX-License-Identifier: Apache-2.0

//! Subcommand handler for `uirapia sbom` (`CycloneDX` 1.6 and `OpenVEX` v0.2.0).

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use uirapia_sarif::{
    build_cyclonedx_bom, build_openvex_document, to_cyclonedx_json_pretty, to_openvex_json_pretty,
};

use crate::CliError;
use crate::pipeline::{ScanError, generate_workspace_sbom};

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
    fmt: SbomFormat,
    with_vex: bool,
    advisory_db: Option<PathBuf>,
    baseline: Option<PathBuf>,
    output: Option<PathBuf>,
}

fn parse_sbom_args(args: &[String]) -> Result<SbomArgs, CliError> {
    let mut target = PathBuf::from(".");
    let mut target_set = false;
    let mut fmt = SbomFormat::CycloneDx;
    let mut with_vex = false;
    let mut advisory_db = None;
    let mut baseline = None;
    let mut output = None;

    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        match arg.as_str() {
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
        fmt,
        with_vex,
        advisory_db,
        baseline,
        output,
    })
}

pub(crate) fn cmd_sbom(args: &[String], version: &str) -> Result<ExitCode, CliError> {
    let parsed = parse_sbom_args(args)?;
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

    let rendered = match parsed.fmt {
        SbomFormat::CycloneDx => {
            let bom = build_cyclonedx_bom(
                &out.workspace_name,
                &out.report,
                parsed.with_vex,
                version,
                None,
            );
            to_cyclonedx_json_pretty(&bom).map_err(CliError::Engine)?
        }
        SbomFormat::OpenVex => {
            let doc = build_openvex_document(
                &out.workspace_name,
                &out.report,
                out.loaded_baseline.as_ref(),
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
        "uirapia sbom: scanned {} file(s) -> {} component(s), {} VEX entry(ies)",
        out.files_scanned,
        out.report.components.len(),
        out.report.vulnerabilities.len()
    );
    Ok(ExitCode::SUCCESS)
}
