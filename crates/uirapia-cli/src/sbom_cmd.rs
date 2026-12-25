// SPDX-License-Identifier: Apache-2.0

//! Subcommand handler for `uirapia sbom` (`CycloneDX` 1.6 and `OpenVEX` v0.2.0).

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use uirapia_core::Baseline;
use uirapia_sarif::{
    build_cyclonedx_bom_with_baseline, build_openvex_document, to_cyclonedx_json_pretty,
    to_openvex_json_pretty,
};

use crate::CliError;
use crate::cli_args::{
    format_unknown_option, has_help_flag, reject_inline_value, split_option_arg, take_value,
};
use crate::io_out::{OutputDest, write_rendered_output};
use crate::scan_engine::{SbomFormat, generate_workspace_sbom};
use crate::workspace_ctx::{
    ScanError, classify_oci_image_error, resolve_default_advisory_db, resolve_default_baseline,
};

const SBOM_VALUE_FLAGS: &[&str] = &[
    "--image",
    "--format",
    "-f",
    "--advisory-db",
    "--baseline",
    "--output",
    "-o",
];

const SBOM_KNOWN_FLAGS: &[&str] = &[
    "--image",
    "--format",
    "-f",
    "--with-vex",
    "--advisory-db",
    "--baseline",
    "--output",
    "-o",
    "--help",
    "-h",
];

const SBOM_USAGE: &str = "\
Emit CycloneDX 1.6 SBOM or OpenVEX v0.2.0 statements.

USAGE:
    uirapia sbom [PATH] [OPTIONS]

OPTIONS:
    --image <ARCHIVE>          Inspect an OCI / Docker archive instead of a workspace path
    -f, --format <FORMAT>      Output format: cyclonedx|cdx or openvex|vex (default: cyclonedx)
    --with-vex                 Run reachability analysis and embed VEX statements in CycloneDX
    --advisory-db <FILE>       Load custom offline advisory JSON database (requires --with-vex or openvex)
    --baseline <FILE>          Suppress findings via baseline/OpenVEX (requires --with-vex or openvex)
    -o, --output <FILE|->      Write output to <FILE> or `-` for stdout
    -h, --help                 Print this help message
";

struct SbomArgs {
    target: PathBuf,
    image: Option<PathBuf>,
    fmt: SbomFormat,
    with_vex: bool,
    advisory_db: Option<PathBuf>,
    baseline: Option<PathBuf>,
    output: OutputDest,
}

fn parse_sbom_args(args: &[String]) -> Result<SbomArgs, CliError> {
    let mut target = PathBuf::from(".");
    let mut target_set = false;
    let mut image = None;
    let mut fmt = SbomFormat::CycloneDx;
    let mut with_vex = false;
    let mut advisory_db = None;
    let mut baseline = None;
    let mut output = OutputDest::Stdout;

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
            "--format" | "-f" => {
                let val = take_value(args, &mut idx, inline, "--format", "a format value")?;
                fmt = SbomFormat::parse(val).map_err(CliError::Usage)?;
            }
            "--with-vex" => {
                reject_inline_value(flag, inline)?;
                with_vex = true;
            }
            "--advisory-db" => {
                let val = take_value(args, &mut idx, inline, "--advisory-db", "a file path")?;
                advisory_db = Some(PathBuf::from(val));
            }
            "--baseline" => {
                let val = take_value(args, &mut idx, inline, "--baseline", "a file path")?;
                baseline = Some(PathBuf::from(val));
            }
            "--output" | "-o" => {
                let val = take_value(args, &mut idx, inline, "--output", "a file path or `-`")?;
                output = OutputDest::from_option(Some(val))?;
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(CliError::Usage(format_unknown_option(
                    "sbom option",
                    other,
                    SBOM_KNOWN_FLAGS,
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

    if fmt == SbomFormat::OpenVex {
        with_vex = true;
    }

    if !with_vex && (advisory_db.is_some() || baseline.is_some()) {
        return Err(CliError::Usage(
            "`--advisory-db` and `--baseline` require `--with-vex` or `--format openvex`"
                .to_string(),
        ));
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
    if has_help_flag(args, SBOM_VALUE_FLAGS) {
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
            let bl = if let Some(bp) = resolved_bl {
                Some(Baseline::load(&bp).map_err(|e| CliError::Usage(e.to_string()))?)
            } else {
                None
            };
            let img = uirapia_sca::scan_oci_image_archive_with_visitor(
                archive_path,
                resolved_adv.as_deref(),
                |_, _, _| Vec::new(),
            )
            .map_err(|err| match classify_oci_image_error(err) {
                ScanError::ConfigOrInput(m) => CliError::Usage(m),
                ScanError::Engine(m) => CliError::Engine(m),
            })?;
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

    write_rendered_output(&parsed.output, &rendered, true)?;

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
    use std::fs;
    use std::path::Path;

    use tempfile::TempDir;

    use super::*;

    fn owned(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn build_ustar_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for &(name, data) in entries {
            let mut hdr = [0u8; 512];
            let name_bytes = name.as_bytes();
            let copy_len = name_bytes.len().min(100);
            if let (Some(dst), Some(src)) = (hdr.get_mut(..copy_len), name_bytes.get(..copy_len)) {
                dst.copy_from_slice(src);
            }
            if let Some(slot) = hdr.get_mut(100..108) {
                slot.copy_from_slice(b"0000644\0");
            }
            let size_str = format!("{:011o}\0", data.len());
            if let Some(slot) = hdr.get_mut(124..136) {
                slot.copy_from_slice(size_str.as_bytes());
            }
            if let Some(slot) = hdr.get_mut(148..156) {
                slot.copy_from_slice(b"        ");
            }
            if let Some(slot) = hdr.get_mut(156) {
                *slot = b'0';
            }
            if let Some(slot) = hdr.get_mut(257..263) {
                slot.copy_from_slice(b"ustar\0");
            }
            if let Some(slot) = hdr.get_mut(263..265) {
                slot.copy_from_slice(b"00");
            }
            let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
            let sum_str = format!("{sum:06o}\0 ");
            if let Some(slot) = hdr.get_mut(148..156) {
                slot.copy_from_slice(sum_str.as_bytes());
            }
            out.extend_from_slice(&hdr);
            out.extend_from_slice(data);
            let rem = data.len() % 512;
            if rem != 0 {
                out.resize(out.len() + (512 - rem), 0);
            }
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    fn write_sample_image(path: &Path) {
        let layer = build_ustar_tar(&[("etc/os-release", b"ID=alpine\nVERSION_ID=3.18.0\n")]);
        let cfg = br#"{"config":{"User":"65532","Cmd":["/app"]}}"#;
        let manifest = br#"[{"Config":"cfg.json","RepoTags":["demo:1.0"],"Layers":["l1.tar"]}]"#;
        let archive = build_ustar_tar(&[
            ("l1.tar", &layer),
            ("cfg.json", cfg),
            ("manifest.json", manifest),
        ]);
        let _ = fs::write(path, archive);
    }

    #[test]
    fn parse_sbom_args_handles_inline_conflicts_and_double_dash() {
        let parsed = parse_sbom_args(&owned(&[
            "--format=OPENVEX",
            "--advisory-db=adv.json",
            "--baseline=bl.json",
            "-o=nested/vex.json",
            "--",
            "-ws",
        ]));
        assert!(parsed.is_ok_and(|ok| {
            ok.target == Path::new("-ws")
                && ok.fmt == SbomFormat::OpenVex
                && ok.with_vex
                && ok.advisory_db == Some(PathBuf::from("adv.json"))
                && ok.baseline == Some(PathBuf::from("bl.json"))
                && ok.output == OutputDest::File(PathBuf::from("nested/vex.json"))
        }));

        assert!(parse_sbom_args(&owned(&["-o=-"])).is_ok_and(|p| p.output.is_stdout()));
        for bad in [
            vec!["--", "-a", "-b"],
            vec!["repo", "--image", "img.tar"],
            vec!["--advisory-db", "adv.json"],
            vec!["--baseline", "bl.json"],
            vec!["--with-vex=true"],
            vec!["--formt=vex"],
            vec!["--output="],
        ] {
            assert!(
                parse_sbom_args(&owned(&bad)).is_err(),
                "expected err for {bad:?}"
            );
        }
    }

    #[test]
    fn cmd_sbom_covers_workspace_image_nested_output_and_error_paths() {
        let Ok(tmp) = TempDir::new() else {
            return;
        };
        let ws = tmp.path();
        assert!(
            fs::write(
                ws.join("Cargo.lock"),
                "[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n"
            )
            .is_ok()
        );

        let cdx_out = ws.join("out/nested/bom.cdx.json");
        assert!(
            cmd_sbom(
                &owned(&[
                    ws.to_string_lossy().as_ref(),
                    "--format=cyclonedx",
                    "-o",
                    cdx_out.to_string_lossy().as_ref(),
                ]),
                "0.3.0"
            )
            .is_ok_and(|c| c == ExitCode::SUCCESS)
        );
        assert!(cdx_out.is_file());

        let vex_out = ws.join("out/vex.json");
        assert!(
            cmd_sbom(
                &owned(&[
                    ws.to_string_lossy().as_ref(),
                    "--format=openvex",
                    "-o",
                    vex_out.to_string_lossy().as_ref(),
                ]),
                "0.3.0"
            )
            .is_ok_and(|c| c == ExitCode::SUCCESS)
        );
        assert!(vex_out.is_file());

        let tar_path = ws.join("demo.tar");
        write_sample_image(&tar_path);
        assert!(
            cmd_sbom(
                &owned(&["--image", tar_path.to_string_lossy().as_ref(), "-o", "-"]),
                "0.3.0"
            )
            .is_ok_and(|c| c == ExitCode::SUCCESS)
        );
        assert!(!ws.join("-").exists());

        assert!(matches!(
            cmd_sbom(
                &owned(&["--image", ws.join("missing.tar").to_string_lossy().as_ref()]),
                "0.3.0"
            ),
            Err(CliError::Usage(_))
        ));
        assert!(matches!(
            cmd_sbom(
                &owned(&[
                    "--image",
                    tar_path.to_string_lossy().as_ref(),
                    "--with-vex",
                    "--baseline",
                    ws.join("missing-bl.json").to_string_lossy().as_ref(),
                ]),
                "0.3.0"
            ),
            Err(CliError::Usage(_))
        ));
        let bad_tar = ws.join("bad.tar");
        assert!(fs::write(&bad_tar, build_ustar_tar(&[("a.txt", b"hi")])).is_ok());
        assert!(matches!(
            cmd_sbom(
                &owned(&["--image", bad_tar.to_string_lossy().as_ref()]),
                "0.3.0"
            ),
            Err(CliError::Usage(_))
        ));
    }
}
