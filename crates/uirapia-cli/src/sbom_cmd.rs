// SPDX-License-Identifier: Apache-2.0

//! Subcommand handler for `uirapia sbom` (`CycloneDX` 1.6 and `OpenVEX` v0.2.0).

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use uirapia_core::{Baseline, VexAuthority, VexPolicy};
use uirapia_sarif::{
    VexTargetScope, build_cyclonedx_bom_with_policy, build_openvex_document_with_policy,
    discover_vex_files, load_vex_files_into_policy, to_cyclonedx_json_pretty,
    to_openvex_json_pretty,
};

use crate::CliError;
use crate::cli_args::{
    format_unknown_option, has_help_flag, reject_inline_value, split_option_arg, take_value,
};
use crate::io_out::{OutputDest, write_rendered_output};
use crate::scan_engine::{AibomMode, SbomFormat, generate_workspace_sbom, scrub_sbom_report};
use crate::workspace_ctx::{
    ScanError, classify_oci_image_error, load_image_workspace_config, resolve_default_advisory_db,
    resolve_default_baseline,
};

const SBOM_VALUE_FLAGS: &[&str] = &[
    "--image",
    "--format",
    "-f",
    "--advisory-db",
    "--baseline",
    "--vex",
    "--plugin-dir",
    "--output",
    "-o",
];

pub(crate) const SBOM_KNOWN_FLAGS: &[&str] = &[
    "--image",
    "--format",
    "-f",
    "--with-vex",
    "--no-aibom",
    "--include-plugins",
    "--plugin-dir",
    "--advisory-db",
    "--baseline",
    "--vex",
    "--ignore-vendor-vex",
    "--output",
    "-o",
    "--help",
    "-h",
];

const SBOM_USAGE: &str = "\
Emit CycloneDX 1.6 SBOM/AIBOM (with OmniBOR hashes) or OpenVEX v0.2.0 statements.

USAGE:
    uirapia sbom [PATH] [OPTIONS]

OPTIONS:
    --image <ARCHIVE>          Inspect an OCI / Docker archive instead of a workspace path
    -f, --format <FORMAT>      Output format: cyclonedx|cdx or openvex|vex (default: cyclonedx)
    --with-vex                 Run reachability analysis and embed VEX statements in CycloneDX
    --no-aibom                 Omit AI/ML models, MCP services, agent skills, and AI SDK tags
    --include-plugins          Include SHA-256 verified plugins under metadata.tools.components
    --plugin-dir <DIR>         Override trusted plugin directory (implies --include-plugins)
    --advisory-db <FILE>       Load custom offline advisory JSON database (requires --with-vex or openvex)
    --baseline <FILE>          Suppress findings via baseline/OpenVEX (requires --with-vex or openvex)
    --vex <FILE_OR_DIR>        Load OASIS CSAF 2.0, OpenVEX v0.2.0, or CycloneDX VEX (repeatable; requires --with-vex or openvex)
    --ignore-vendor-vex        Validate --vex fail-closed while ignoring vendor/external VEX suppressions
    -o, --output <FILE|->      Write output to <FILE> or `-` for stdout
    -h, --help                 Print this help message
";

struct SbomArgs {
    target: PathBuf,
    image: Option<PathBuf>,
    fmt: SbomFormat,
    with_vex: bool,
    aibom_mode: AibomMode,
    include_plugins: bool,
    plugin_dir: Option<PathBuf>,
    advisory_db: Option<PathBuf>,
    baseline: Option<PathBuf>,
    vex_paths: Vec<PathBuf>,
    ignore_vendor_vex: bool,
    output: OutputDest,
}

fn parse_sbom_flag(
    flag: &str,
    inline: Option<&str>,
    args: &[String],
    idx: &mut usize,
    parsed: &mut SbomArgs,
) -> Result<bool, CliError> {
    match flag {
        "--image" => {
            let val = take_value(args, idx, inline, "--image", "an archive path")?;
            parsed.image = Some(PathBuf::from(val));
        }
        "--format" | "-f" => {
            let val = take_value(args, idx, inline, "--format", "a format value")?;
            parsed.fmt = SbomFormat::parse(val).map_err(CliError::Usage)?;
        }
        "--with-vex" => {
            reject_inline_value(flag, inline)?;
            parsed.with_vex = true;
        }
        "--no-aibom" => {
            reject_inline_value(flag, inline)?;
            parsed.aibom_mode = AibomMode::Exclude;
        }
        "--include-plugins" => {
            reject_inline_value(flag, inline)?;
            parsed.include_plugins = true;
        }
        "--plugin-dir" => {
            let val = take_value(args, idx, inline, "--plugin-dir", "a directory path")?;
            if val.trim().is_empty() {
                return Err(CliError::Usage(
                    "`--plugin-dir` cannot be empty".to_string(),
                ));
            }
            parsed.plugin_dir = Some(PathBuf::from(val));
            parsed.include_plugins = true;
        }
        "--advisory-db" => {
            let val = take_value(args, idx, inline, "--advisory-db", "a file path")?;
            parsed.advisory_db = Some(PathBuf::from(val));
        }
        "--baseline" => {
            let val = take_value(args, idx, inline, "--baseline", "a file path")?;
            parsed.baseline = Some(PathBuf::from(val));
        }
        "--vex" => {
            let val = take_value(args, idx, inline, "--vex", "a file or directory path")?;
            parsed.vex_paths.push(PathBuf::from(val));
        }
        "--ignore-vendor-vex" => {
            reject_inline_value(flag, inline)?;
            parsed.ignore_vendor_vex = true;
        }
        "--output" | "-o" => {
            let val = take_value(args, idx, inline, "--output", "a file path or `-`")?;
            parsed.output = OutputDest::from_option(Some(val))?;
        }
        other if other.starts_with('-') && other != "-" => {
            return Err(CliError::Usage(format_unknown_option(
                "sbom option",
                other,
                SBOM_KNOWN_FLAGS,
            )));
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn parse_sbom_args(args: &[String]) -> Result<SbomArgs, CliError> {
    let mut parsed = SbomArgs {
        target: PathBuf::from("."),
        image: None,
        fmt: SbomFormat::CycloneDx,
        with_vex: false,
        aibom_mode: AibomMode::Include,
        include_plugins: false,
        plugin_dir: None,
        advisory_db: None,
        baseline: None,
        vex_paths: Vec::new(),
        ignore_vendor_vex: false,
        output: OutputDest::Stdout,
    };
    let mut target_set = false;
    let mut after_double_dash = false;
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if after_double_dash {
            if target_set {
                return Err(CliError::Usage(format!("unexpected extra path `{arg}`")));
            }
            parsed.target = PathBuf::from(arg);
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
        if !parse_sbom_flag(flag, inline, args, &mut idx, &mut parsed)? {
            if target_set {
                return Err(CliError::Usage(format!("unexpected extra path `{arg}`")));
            }
            parsed.target = PathBuf::from(arg);
            target_set = true;
        }
        idx += 1;
    }

    if target_set && parsed.image.is_some() {
        return Err(CliError::Usage(
            "cannot combine positional `[PATH]` with `--image <ARCHIVE>`".to_string(),
        ));
    }
    if parsed.fmt == SbomFormat::OpenVex {
        parsed.with_vex = true;
    }
    if !parsed.with_vex
        && (parsed.advisory_db.is_some()
            || parsed.baseline.is_some()
            || !parsed.vex_paths.is_empty()
            || parsed.ignore_vendor_vex)
    {
        return Err(CliError::Usage(
            "`--advisory-db`, `--baseline`, `--vex`, and `--ignore-vendor-vex` require `--with-vex` or `--format openvex`"
                .to_string(),
        ));
    }
    Ok(parsed)
}

fn load_sbom_source(
    parsed: &SbomArgs,
) -> Result<
    (
        String,
        uirapia_core::SbomReport,
        Option<Baseline>,
        usize,
        &'static str,
    ),
    CliError,
> {
    if let Some(archive_path) = &parsed.image {
        if !archive_path.is_file() {
            return Err(CliError::Usage(format!(
                "container image archive does not exist: {}",
                archive_path.display()
            )));
        }
        let _repo_cfg = load_image_workspace_config(archive_path).map_err(|err| match err {
            ScanError::ConfigOrInput(m) => CliError::Usage(m),
            ScanError::Engine(m) => CliError::Engine(m),
        })?;
        let resolved_adv = resolve_default_advisory_db(archive_path, parsed.advisory_db.as_deref());
        let resolved_bl = resolve_default_baseline(archive_path, parsed.baseline.as_deref());
        let bl = if let Some(bp) = resolved_bl {
            Some(Baseline::load(&bp).map_err(|e| CliError::Usage(e.to_string()))?)
        } else {
            None
        };
        let mut img = uirapia_sca::scan_oci_image_archive_parallel_with_visitor_checked(
            archive_path,
            resolved_adv.as_deref(),
            false,
            |_, _, _| Vec::new(),
        )
        .map_err(|err| match classify_oci_image_error(err) {
            ScanError::ConfigOrInput(m) => CliError::Usage(m),
            ScanError::Engine(m) => CliError::Engine(m),
        })?;
        if parsed.aibom_mode.is_included() {
            uirapia_sca::annotate_ai_ml_sdk_components(&mut img.sbom_report.components);
        }
        scrub_sbom_report(&mut img.sbom_report);
        img.image_name = uirapia_secrets::scrub_secrets(&img.image_name);
        return Ok((
            img.image_name,
            img.sbom_report,
            bl,
            img.layers_scanned,
            "layer(s)",
        ));
    }
    let out = generate_workspace_sbom(
        &parsed.target,
        parsed.with_vex,
        parsed.aibom_mode,
        parsed.advisory_db.as_deref(),
        parsed.baseline.as_deref(),
    )
    .map_err(|err| match err {
        ScanError::ConfigOrInput(m) => CliError::Usage(m),
        ScanError::Engine(m) => CliError::Engine(m),
    })?;
    Ok((
        out.workspace_name,
        out.report,
        out.loaded_baseline,
        out.files_scanned,
        "file(s)",
    ))
}

fn build_sbom_vex_policy(
    loaded_baseline: Option<&Baseline>,
    vex_files: &[PathBuf],
    ignore_vendor_vex: bool,
    report: &uirapia_core::SbomReport,
) -> Result<Option<VexPolicy>, CliError> {
    let mut policy = VexPolicy::empty();
    if let Some(bl) = loaded_baseline {
        policy.add_layer(VexAuthority::Local, bl.clone());
    }
    if !vex_files.is_empty() {
        let scope = VexTargetScope::from_findings_and_sbom(&[], report);
        load_vex_files_into_policy(vex_files, Some(&scope), ignore_vendor_vex, &mut policy)
            .map_err(CliError::Usage)?;
    }
    Ok((!policy.is_empty()).then_some(policy))
}

pub(crate) fn cmd_sbom(args: &[String], version: &str) -> Result<ExitCode, CliError> {
    if has_help_flag(args, SBOM_VALUE_FLAGS) {
        return crate::write_help(SBOM_USAGE);
    }
    let parsed = parse_sbom_args(args)?;
    let vex_files = discover_vex_files(&parsed.vex_paths).map_err(CliError::Usage)?;
    let (workspace_name, mut report, loaded_baseline, units_scanned, unit_label) =
        load_sbom_source(&parsed)?;
    let vex_policy = build_sbom_vex_policy(
        loaded_baseline.as_ref(),
        &vex_files,
        parsed.ignore_vendor_vex,
        &report,
    )?;

    if parsed.include_plugins {
        let dir = crate::plugin_cmd::resolve_trusted_plugin_dir(parsed.plugin_dir.as_deref())
            .map_err(CliError::Usage)?;
        report.tool_components = crate::plugin_cmd::collect_verified_plugin_tool_components(
            &dir,
            parsed.plugin_dir.is_some(),
        )
        .map_err(CliError::Usage)?;
        scrub_sbom_report(&mut report);
    }

    let rendered = match parsed.fmt {
        SbomFormat::CycloneDx => {
            let bom = build_cyclonedx_bom_with_policy(
                &workspace_name,
                &report,
                parsed.with_vex,
                vex_policy.as_ref(),
                version,
                None,
            );
            to_cyclonedx_json_pretty(&bom).map_err(CliError::Engine)?
        }
        SbomFormat::OpenVex => {
            let doc = build_openvex_document_with_policy(
                &workspace_name,
                &report,
                vex_policy.as_ref(),
                version,
                None,
            );
            to_openvex_json_pretty(&doc).map_err(CliError::Engine)?
        }
    };

    write_rendered_output(&parsed.output, &rendered, true)?;

    if report.services.is_empty() {
        let _ = writeln!(
            io::stderr(),
            "uirapia sbom: scanned {units_scanned} {unit_label} -> {} component(s), {} VEX entry(ies)",
            report.components.len(),
            report.vulnerabilities.len()
        );
    } else {
        let _ = writeln!(
            io::stderr(),
            "uirapia sbom: scanned {units_scanned} {unit_label} -> {} component(s), {} service(s), {} VEX entry(ies)",
            report.components.len(),
            report.services.len(),
            report.vulnerabilities.len()
        );
    }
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
        assert!(
            parse_sbom_args(&owned(&["--no-aibom"])).is_ok_and(|p| !p.aibom_mode.is_included())
        );
        assert!(parse_sbom_args(&owned(&["--include-plugins"])).is_ok_and(|p| p.include_plugins));
        assert!(
            parse_sbom_args(&owned(&["--plugin-dir", "pdir"])).is_ok_and(|p| {
                p.include_plugins && p.plugin_dir == Some(PathBuf::from("pdir"))
            })
        );
        for bad in [
            vec!["--", "-a", "-b"],
            vec!["repo", "--image", "img.tar"],
            vec!["--advisory-db", "adv.json"],
            vec!["--baseline", "bl.json"],
            vec!["--with-vex=true"],
            vec!["--no-aibom=true"],
            vec!["--include-plugins=true"],
            vec!["--plugin-dir="],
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

    #[test]
    fn cmd_sbom_image_scrubs_secrets_without_include_plugins() {
        let Ok(tmp) = TempDir::new() else { return };
        let tok = concat!("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let tar_path = tmp.path().join("secret-sbom.tar");
        let out_path = tmp.path().join("image.cdx.json");
        let apk_db = format!("P:demo-{tok}\nV:1.0.0-{tok}\n\n");
        let layer = build_ustar_tar(&[
            ("etc/os-release", b"ID=alpine\nVERSION_ID=3.20.0\n"),
            ("lib/apk/db/installed", apk_db.as_bytes()),
        ]);
        let cfg = br#"{"config":{"User":"65532","Cmd":["/app"]}}"#;
        let manifest = format!(
            r#"[{{"Config":"cfg.json","RepoTags":["registry.example/app:{tok}"],"Layers":["l1.tar"]}}]"#
        );
        assert!(
            fs::write(
                &tar_path,
                build_ustar_tar(&[
                    ("l1.tar", &layer),
                    ("cfg.json", cfg),
                    ("manifest.json", manifest.as_bytes()),
                ])
            )
            .is_ok()
        );
        let status = cmd_sbom(
            &owned(&[
                "--image",
                tar_path.to_string_lossy().as_ref(),
                "--format=cyclonedx",
                "-o",
                out_path.to_string_lossy().as_ref(),
            ]),
            "0.4.0",
        );
        assert!(
            status.is_ok_and(|c| c == ExitCode::SUCCESS),
            "cmd_sbom --image failed"
        );
        let rendered = fs::read_to_string(&out_path).unwrap_or_default();
        assert!(rendered.contains("CycloneDX"), "expected CycloneDX output");
        assert!(
            !rendered.contains(tok),
            "image CycloneDX output not scrubbed"
        );
    }

    #[test]
    fn parse_sbom_args_validates_vex_and_ignore_vendor_vex() {
        let ok = parse_sbom_args(&owned(&[
            "--with-vex",
            "--vex",
            "a.json",
            "--vex=b.json",
            "--ignore-vendor-vex",
        ]));
        assert!(ok.is_ok_and(|p| {
            p.with_vex
                && p.ignore_vendor_vex
                && p.vex_paths == vec![PathBuf::from("a.json"), PathBuf::from("b.json")]
        }));
        for bad in [
            vec!["--vex", "a.json"],
            vec!["--ignore-vendor-vex"],
            vec!["--with-vex", "--ignore-vendor-vex=true"],
        ] {
            assert!(
                parse_sbom_args(&owned(&bad)).is_err(),
                "expected err for {bad:?}"
            );
        }
    }

    fn write_vex_sbom_fixtures(ws: &Path) -> (PathBuf, PathBuf, &'static str) {
        let cargo_lock = "[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n";
        assert!(fs::write(ws.join("Cargo.lock"), cargo_lock).is_ok());
        assert!(fs::create_dir_all(ws.join("src")).is_ok());
        assert!(
            fs::write(
                ws.join("src/lib.rs"),
                "use openssl::ssl::SslConnector;\npub fn f() {}\n"
            )
            .is_ok()
        );
        let vendor_vex = ws.join("vendor.openvex.json");
        assert!(
            fs::write(
                &vendor_vex,
                r#"{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://vendor.example/vex/1","author":"vendor","timestamp":"2026-01-01T00:00:00Z","version":1,"statements":[{"vulnerability":{"name":"CVE-2023-2650"},"products":[{"@id":"pkg:cargo/openssl@0.10.50"}],"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}]}"#
            )
            .is_ok()
        );
        let local_bl = ws.join("local-bl.json");
        assert!(
            fs::write(
                &local_bl,
                r#"{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://local.example/vex/1","author":"local","timestamp":"2026-01-01T00:00:00Z","version":1,"statements":[{"vulnerability":{"name":"CVE-2023-2650"},"products":[{"@id":"pkg:cargo/openssl@0.10.50"}],"status":"not_affected","justification":"inline_mitigations_already_exist"}]}"#
            )
            .is_ok()
        );
        (vendor_vex, local_bl, cargo_lock)
    }

    #[test]
    fn cmd_sbom_applies_vex_policy_and_ignore_vendor_vex_for_workspace() {
        let Ok(tmp) = TempDir::new() else { return };
        let ws = tmp.path();
        let (vendor_vex, local_bl, _) = write_vex_sbom_fixtures(ws);
        let (ws_s, vex_s, bl_s) = (
            ws.to_string_lossy(),
            vendor_vex.to_string_lossy(),
            local_bl.to_string_lossy(),
        );
        let run_ok = |args: &[&str], out: &Path| {
            let mut full: Vec<&str> = args.to_vec();
            let out_s = out.to_string_lossy();
            full.extend(["-o", out_s.as_ref()]);
            assert!(cmd_sbom(&owned(&full), "0.4.0").is_ok_and(|c| c == ExitCode::SUCCESS));
            fs::read_to_string(out).unwrap_or_default()
        };
        let cdx_vex = run_ok(
            &[ws_s.as_ref(), "--with-vex", "--vex", vex_s.as_ref()],
            &ws.join("cdx-vex.json"),
        );
        assert!(cdx_vex.contains("\"state\": \"not_affected\""));
        let cdx_ign = run_ok(
            &[
                ws_s.as_ref(),
                "--with-vex",
                "--vex",
                vex_s.as_ref(),
                "--ignore-vendor-vex",
            ],
            &ws.join("cdx-ign.json"),
        );
        assert!(!cdx_ign.contains("\"state\": \"not_affected\""));
        let cdx_loc = run_ok(
            &[
                ws_s.as_ref(),
                "--with-vex",
                "--vex",
                vex_s.as_ref(),
                "--baseline",
                bl_s.as_ref(),
                "--ignore-vendor-vex",
            ],
            &ws.join("cdx-loc.json"),
        );
        assert!(cdx_loc.contains("\"state\": \"not_affected\""));
        let ov_raw = run_ok(
            &[ws_s.as_ref(), "--format=openvex", "--vex", vex_s.as_ref()],
            &ws.join("out.openvex.json"),
        );
        assert!(ov_raw.contains("\"status\": \"not_affected\""));
        let bad_vex = ws.join("bad.json");
        assert!(fs::write(&bad_vex, "{bad").is_ok());
        assert!(matches!(
            cmd_sbom(
                &owned(&[
                    ws_s.as_ref(),
                    "--with-vex",
                    "--vex",
                    bad_vex.to_string_lossy().as_ref(),
                    "--ignore-vendor-vex"
                ]),
                "0.4.0"
            ),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn cmd_sbom_applies_vex_policy_for_image() {
        let Ok(tmp) = TempDir::new() else { return };
        let ws = tmp.path();
        let (vendor_vex, _, cargo_lock) = write_vex_sbom_fixtures(ws);
        let tar_path = ws.join("img.tar");
        let layer = build_ustar_tar(&[
            ("etc/os-release", b"ID=alpine\nVERSION_ID=3.18.0\n"),
            ("app/Cargo.lock", cargo_lock.as_bytes()),
        ]);
        let manifest = br#"[{"Config":"cfg.json","RepoTags":["demo:1.0"],"Layers":["l1.tar"]}]"#;
        assert!(
            fs::write(
                &tar_path,
                build_ustar_tar(&[
                    ("l1.tar", &layer),
                    ("cfg.json", br#"{"config":{"User":"65532","Cmd":["/app"]}}"#),
                    ("manifest.json", manifest)
                ])
            )
            .is_ok()
        );
        let img_out = ws.join("img.cdx.json");
        assert!(
            cmd_sbom(
                &owned(&[
                    "--image",
                    tar_path.to_string_lossy().as_ref(),
                    "--with-vex",
                    "--vex",
                    vendor_vex.to_string_lossy().as_ref(),
                    "-o",
                    img_out.to_string_lossy().as_ref()
                ]),
                "0.4.0"
            )
            .is_ok_and(|c| c == ExitCode::SUCCESS)
        );
        assert!(
            fs::read_to_string(&img_out)
                .unwrap_or_default()
                .contains("\"state\": \"not_affected\"")
        );
    }

    #[test]
    fn cmd_sbom_image_fails_closed_on_malformed_or_symlinked_config_and_default_roots() {
        let Ok(tmp) = TempDir::new() else { return };
        let bad_toml_dir = tmp.path().join("bad-toml");
        assert!(fs::create_dir_all(&bad_toml_dir).is_ok());
        let tar_bad_toml = bad_toml_dir.join("img.tar");
        write_sample_image(&tar_bad_toml);
        assert!(
            fs::write(
                bad_toml_dir.join("uirapia.toml"),
                "[scan]\nunknown_key = true\n"
            )
            .is_ok()
        );
        assert!(matches!(
            cmd_sbom(
                &owned(&["--image", tar_bad_toml.to_string_lossy().as_ref()]),
                "0.4.0"
            ),
            Err(CliError::Usage(_))
        ));

        let dir_cfg_ws = tmp.path().join("dir-cfg");
        assert!(fs::create_dir_all(&dir_cfg_ws).is_ok());
        let tar_dir_cfg = dir_cfg_ws.join("img.tar");
        write_sample_image(&tar_dir_cfg);
        assert!(fs::create_dir(dir_cfg_ws.join("uirapia.toml")).is_ok());
        assert!(matches!(
            cmd_sbom(
                &owned(&["--image", tar_dir_cfg.to_string_lossy().as_ref()]),
                "0.4.0"
            ),
            Err(CliError::Usage(_))
        ));

        #[cfg(unix)]
        {
            let sym_cfg_ws = tmp.path().join("sym-cfg");
            assert!(fs::create_dir_all(&sym_cfg_ws).is_ok());
            let tar_sym_cfg = sym_cfg_ws.join("img.tar");
            write_sample_image(&tar_sym_cfg);
            assert!(
                std::os::unix::fs::symlink(
                    "/nonexistent-uirapia-sbom-cfg",
                    sym_cfg_ws.join("uirapia.toml")
                )
                .is_ok()
            );
            assert!(matches!(
                cmd_sbom(
                    &owned(&["--image", tar_sym_cfg.to_string_lossy().as_ref()]),
                    "0.4.0"
                ),
                Err(CliError::Usage(_))
            ));

            let sym_bl_ws = tmp.path().join("sym-bl");
            assert!(fs::create_dir_all(&sym_bl_ws).is_ok());
            let tar_sym_bl = sym_bl_ws.join("img.tar");
            write_sample_image(&tar_sym_bl);
            assert!(
                std::os::unix::fs::symlink(
                    "/nonexistent-uirapia-sbom-bl",
                    sym_bl_ws.join(".uirapia-baseline.json")
                )
                .is_ok()
            );
            assert!(matches!(
                cmd_sbom(
                    &owned(&["--image", tar_sym_bl.to_string_lossy().as_ref()]),
                    "0.4.0"
                ),
                Err(CliError::Usage(_))
            ));
        }
    }
}
