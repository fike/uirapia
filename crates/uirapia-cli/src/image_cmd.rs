// SPDX-License-Identifier: Apache-2.0

//! Subcommand handler and streaming pipeline glue for `uirapia image`.

use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use uirapia_core::{
    Baseline, LineIndex, SbomComponentType, ScannedFile, Severity, SsvcDecision, UirapiaConfig,
    discover_workspace_root, sanitize_terminal_text,
};
use uirapia_sarif::discover_vex_files;

use crate::cli_args::{
    ColorChoice, format_invalid_value, format_unknown_option, has_help_flag, reject_inline_value,
    split_option_arg, take_value,
};
use crate::io_out::{OutputDest, write_rendered_output};
use crate::scan_engine::{
    AibomMode, ChainsMode, ScanReport, VendorVexMode, finalize_with_vex_and_ssvc,
};
use crate::workspace_ctx::{
    ScanError, all_builtin_rules, classify_oci_image_error, resolve_default_advisory_db,
    resolve_default_baseline,
};
use crate::{CliError, OutputFormat, render_scan_report};

const IMAGE_VALUE_FLAGS: &[&str] = &[
    "--format",
    "-f",
    "--fail-on",
    "--fail-on-ssvc",
    "--baseline",
    "--vex",
    "--advisory-db",
    "--output",
    "-o",
    "--color",
];

const IMAGE_KNOWN_FLAGS: &[&str] = &[
    "--format",
    "-f",
    "--fail-on",
    "--fail-on-ssvc",
    "--baseline",
    "--vex",
    "--ignore-vendor-vex",
    "--advisory-db",
    "--no-chains",
    "--no-aibom",
    "--output",
    "-o",
    "--color",
    "--help",
    "-h",
];

const IMAGE_USAGE: &str = "\
Stream an OCI / Docker container archive without Docker.

USAGE:
    uirapia image <ARCHIVE> [OPTIONS]

OPTIONS:
    -f, --format <FORMAT>      Output format: text, json, sarif, cyclonedx|cdx, openvex|vex (default: text)
    --fail-on <SEVERITY>       Exit 1 if findings >= info|low|medium|high|critical (default: uirapia.toml or high)
    --fail-on-ssvc <DECISION>  Exit 1 if SSVC >= act|attend|track-star
    --baseline <FILE>          Suppress findings via .uirapia-baseline.json or OpenVEX JSON
    --vex <FILE_OR_DIR>        Load external VEX feed(s) (OASIS CSAF 2.0, OpenVEX v0.2.0, CycloneDX VEX; repeatable)
    --ignore-vendor-vex        Validate --vex fail-closed while ignoring vendor/external VEX suppressions
    --advisory-db <FILE>       Load additional SCA advisories from JSON <FILE>
    --no-chains                Disable deterministic attack-chain correlation
    --no-aibom                 Omit AI/ML SDK category tags from CycloneDX output
    -o, --output <FILE|->      Write rendered output to <FILE> or `-` for stdout
    --color <MODE>             ANSI color output: auto, always, or never (default: auto)
    -h, --help                 Print this help message
";

/// Input options for [`execute_image_scan`].
#[derive(Debug, Clone)]
pub(crate) struct ImageScanInvocation {
    pub(crate) archive: PathBuf,
    pub(crate) fail_on_override: Option<Severity>,
    pub(crate) fail_on_ssvc: Option<SsvcDecision>,
    pub(crate) baseline_path: Option<PathBuf>,
    pub(crate) vex_paths: Vec<PathBuf>,
    pub(crate) ignore_vendor_vex: bool,
    pub(crate) advisory_db_path: Option<PathBuf>,
    pub(crate) chains_mode: ChainsMode,
    pub(crate) aibom_mode: AibomMode,
    pub(crate) reject_symlink: bool,
}

/// Output produced by [`execute_image_scan`].
#[derive(Debug)]
pub(crate) struct ImageCmdReport {
    pub(crate) scan: ScanReport,
    pub(crate) layers_scanned: usize,
    pub(crate) packages_inventoried: usize,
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
    let loaded_baseline = if let Some(bp) = &resolved_bl {
        Some(Baseline::load(bp).map_err(|e| ScanError::ConfigOrInput(e.to_string()))?)
    } else {
        None
    };
    let vex_files = discover_vex_files(&inv.vex_paths).map_err(ScanError::ConfigOrInput)?;

    let mut report = uirapia_sca::scan_oci_image_archive_with_visitor_checked(
        &inv.archive,
        resolved_adv.as_deref(),
        inv.reject_symlink,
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
    .map_err(classify_oci_image_error)?;
    if inv.aibom_mode.is_included() {
        uirapia_sca::annotate_ai_ml_sdk_components(&mut report.sbom_report.components);
    }
    crate::scan_engine::scrub_sbom_report(&mut report.sbom_report);
    report.image_name = uirapia_secrets::scrub_secrets(&report.image_name);

    let mut all_findings = report.sca_findings;
    all_findings.extend(report.layer_secret_findings);
    if let Some(cfg_json) = &report.config_json {
        let cfg_path = report.config_path.as_deref().unwrap_or("config.json");
        all_findings.extend(uirapia_iac::scan_oci_image_config(
            Path::new(cfg_path),
            cfg_json,
        ));
    }

    let (mut finalized, vex_policy) = finalize_with_vex_and_ssvc(
        all_findings,
        &report.sbom_report,
        loaded_baseline.as_ref(),
        &vex_files,
        VendorVexMode::from_ignore_flag(inv.ignore_vendor_vex),
        repo_cfg.context,
    )?;
    let max_chains = repo_cfg
        .chains
        .max_chains
        .unwrap_or(uirapia_core::DEFAULT_MAX_ATTACK_CHAINS);
    let attack_chains = uirapia_core::correlate_attack_chains(
        &mut finalized.findings,
        uirapia_core::ChainCorrelationConfig::new(
            repo_cfg.chains.enabled && inv.chains_mode.is_enabled(),
            max_chains,
            repo_cfg.context.internet_exposed,
        )
        .with_scope_mode(uirapia_core::ChainScopeMode::SingleWorkload),
    );

    let packages_inventoried = report
        .sbom_report
        .components
        .iter()
        .filter(|c| c.component_type != SbomComponentType::Container)
        .count();
    let effective_fail_on = inv
        .fail_on_override
        .or(repo_cfg.scan.fail_on)
        .unwrap_or(Severity::High);
    Ok(ImageCmdReport {
        scan: ScanReport {
            findings: finalized.findings,
            attack_chains,
            suppressed_findings: finalized.suppressed_findings,
            vex_policy,
            files_scanned: packages_inventoried,
            history_commits_scanned: 0,
            suppressed_count: finalized.suppressed_count,
            effective_fail_on,
            effective_fail_on_ssvc: inv.fail_on_ssvc,
            asset_context: repo_cfg.context,
            workspace_name: report.image_name,
            sbom_report: report.sbom_report,
            active_rules: all_builtin_rules(),
            advisories_status: None,
            git_history_ran: false,
            git_history_skipped_note: None,
            effective_max_line_bytes: None,
            skipped_long_line_files: Vec::new(),
            slow_files: Vec::new(),
        },
        layers_scanned: report.layers_scanned,
        packages_inventoried,
    })
}

struct ImageCliArgs {
    archive: PathBuf,
    fmt: OutputFormat,
    fail_on_override: Option<Severity>,
    fail_on_ssvc: Option<SsvcDecision>,
    baseline: Option<PathBuf>,
    vex_paths: Vec<PathBuf>,
    ignore_vendor_vex: bool,
    advisory_db: Option<PathBuf>,
    chains_mode: ChainsMode,
    aibom_mode: AibomMode,
    output: OutputDest,
    color: ColorChoice,
}

fn apply_image_flag(
    flag: &str,
    inline: Option<&str>,
    args: &[String],
    idx: &mut usize,
    parsed: &mut ImageCliArgs,
) -> Result<(), CliError> {
    match flag {
        "--format" | "-f" => {
            let val = take_value(args, idx, inline, "--format", "a format value")?;
            parsed.fmt = OutputFormat::parse(val)?;
        }
        "--fail-on" => {
            let val = take_value(args, idx, inline, "--fail-on", "a severity")?;
            let sev = Severity::parse(val).ok_or_else(|| {
                CliError::Usage(format_invalid_value(
                    "--fail-on",
                    val,
                    &["info", "low", "medium", "high", "critical"],
                ))
            })?;
            parsed.fail_on_override = Some(sev);
        }
        "--fail-on-ssvc" => {
            let val = take_value(
                args,
                idx,
                inline,
                "--fail-on-ssvc",
                "act, attend, or track-star",
            )?;
            let decision = SsvcDecision::parse_fail_on_threshold(val).ok_or_else(|| {
                CliError::Usage(format_invalid_value(
                    "--fail-on-ssvc",
                    val,
                    &["act", "attend", "track-star"],
                ))
            })?;
            parsed.fail_on_ssvc = Some(decision);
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
        "--advisory-db" => {
            let val = take_value(args, idx, inline, "--advisory-db", "a file path")?;
            parsed.advisory_db = Some(PathBuf::from(val));
        }
        "--no-chains" => {
            reject_inline_value(flag, inline)?;
            parsed.chains_mode = ChainsMode::Disable;
        }
        "--no-aibom" => {
            reject_inline_value(flag, inline)?;
            parsed.aibom_mode = AibomMode::Exclude;
        }
        "--output" | "-o" => {
            let val = take_value(args, idx, inline, "--output", "a file path or `-`")?;
            parsed.output = OutputDest::from_option(Some(val))?;
        }
        "--color" => {
            let val = take_value(args, idx, inline, "--color", "auto, always, or never")?;
            parsed.color = ColorChoice::parse(val)?;
        }
        other => {
            return Err(CliError::Usage(format_unknown_option(
                "image option",
                other,
                IMAGE_KNOWN_FLAGS,
            )));
        }
    }
    Ok(())
}

fn parse_image_args(args: &[String]) -> Result<ImageCliArgs, CliError> {
    let mut parsed = ImageCliArgs {
        archive: PathBuf::new(),
        fmt: OutputFormat::Text,
        fail_on_override: None,
        fail_on_ssvc: None,
        baseline: None,
        vex_paths: Vec::new(),
        ignore_vendor_vex: false,
        advisory_db: None,
        chains_mode: ChainsMode::Auto,
        aibom_mode: AibomMode::Include,
        output: OutputDest::Stdout,
        color: ColorChoice::Auto,
    };
    let mut archive_set = false;
    let mut after_double_dash = false;
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if after_double_dash {
            if archive_set {
                return Err(CliError::Usage(format!("unexpected extra archive `{arg}`")));
            }
            parsed.archive = PathBuf::from(arg);
            archive_set = true;
            idx += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            idx += 1;
            continue;
        }
        let (flag, inline) = split_option_arg(arg);
        if flag.starts_with('-') && flag != "-" {
            apply_image_flag(flag, inline, args, &mut idx, &mut parsed)?;
        } else {
            if archive_set {
                return Err(CliError::Usage(format!("unexpected extra archive `{arg}`")));
            }
            parsed.archive = PathBuf::from(arg);
            archive_set = true;
        }
        idx += 1;
    }
    if !archive_set {
        return Err(CliError::Usage(
            "expected `uirapia image <ARCHIVE.tar[.gz|.zst]> [OPTIONS]`".to_string(),
        ));
    }
    Ok(parsed)
}

fn format_image_summary_line(out: &ImageCmdReport, blocking: usize, gate_label: &str) -> String {
    let safe_name = sanitize_terminal_text(&out.scan.workspace_name);
    let chain_suffix = if out.scan.attack_chains.is_empty() {
        String::new()
    } else {
        format!(", {} attack chain(s)", out.scan.attack_chains.len())
    };
    format!(
        "uirapia: inspected image {safe_name} ({} layer(s), {} package(s)) -> {} finding(s) ({blocking} >= {gate_label}, {} suppressed{chain_suffix})",
        out.layers_scanned,
        out.packages_inventoried,
        out.scan.findings.len(),
        out.scan.suppressed_count
    )
}

pub(crate) fn cmd_image(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, IMAGE_VALUE_FLAGS) {
        return crate::write_help(IMAGE_USAGE);
    }
    let parsed = parse_image_args(args)?;
    let inv = ImageScanInvocation {
        archive: parsed.archive,
        fail_on_override: parsed.fail_on_override,
        fail_on_ssvc: parsed.fail_on_ssvc,
        baseline_path: parsed.baseline,
        vex_paths: parsed.vex_paths,
        ignore_vendor_vex: parsed.ignore_vendor_vex,
        advisory_db_path: parsed.advisory_db,
        chains_mode: parsed.chains_mode,
        aibom_mode: parsed.aibom_mode,
        reject_symlink: false,
    };
    let out = execute_image_scan(&inv).map_err(|err| match err {
        ScanError::ConfigOrInput(m) => CliError::Usage(m),
        ScanError::Engine(m) => CliError::Engine(m),
    })?;

    let color = parsed.color.should_color(parsed.output.is_stdout());
    let rendered = render_scan_report(parsed.fmt, &out.scan, color)?;
    write_rendered_output(&parsed.output, &rendered, true)?;

    let (blocking, gate_label) = crate::count_blocking_findings(
        &out.scan.findings,
        out.scan.effective_fail_on,
        parsed.fail_on_override,
        out.scan.effective_fail_on_ssvc,
    );
    let _ = writeln!(
        io::stderr(),
        "{}",
        format_image_summary_line(&out, blocking, &gate_label)
    );

    if blocking > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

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

    fn write_sample_image(path: &Path, user: &str) {
        let layer = build_ustar_tar(&[("etc/os-release", b"ID=alpine\nVERSION_ID=3.18.0\n")]);
        let cfg = format!("{{\"config\":{{\"User\":\"{user}\",\"Cmd\":[\"/app\"]}}}}");
        let manifest = br#"[{"Config":"cfg.json","RepoTags":["demo:1.0"],"Layers":["l1.tar"]}]"#;
        let archive = build_ustar_tar(&[
            ("l1.tar", &layer),
            ("cfg.json", cfg.as_bytes()),
            ("manifest.json", manifest),
        ]);
        let _ = fs::write(path, archive);
    }

    #[test]
    fn parse_image_args_supports_inline_flags_color_output_and_double_dash() {
        let args = owned(&[
            "--format=JSON",
            "--fail-on=MEDIUM",
            "--baseline=bl.json",
            "--vex=vendor.csaf.json",
            "--vex",
            "vex-dir",
            "--ignore-vendor-vex",
            "--advisory-db=adv.json",
            "-o=reports/img.json",
            "--color=always",
            "--",
            "-archive.tar.gz",
        ]);
        let parsed = parse_image_args(&args);
        assert!(parsed.is_ok());
        if let Ok(ok) = parsed {
            assert_eq!(ok.archive, PathBuf::from("-archive.tar.gz"));
            assert_eq!(ok.fmt, OutputFormat::Json);
            assert_eq!(ok.fail_on_override, Some(Severity::Medium));
            assert_eq!(ok.baseline, Some(PathBuf::from("bl.json")));
            assert_eq!(
                ok.vex_paths,
                vec![PathBuf::from("vendor.csaf.json"), PathBuf::from("vex-dir")]
            );
            assert!(ok.ignore_vendor_vex);
            assert_eq!(ok.advisory_db, Some(PathBuf::from("adv.json")));
            assert_eq!(
                ok.output,
                OutputDest::File(PathBuf::from("reports/img.json"))
            );
            assert_eq!(ok.color, ColorChoice::Always);
        }

        assert!(
            parse_image_args(&owned(&["-o", "-", "a.tar"])).is_ok_and(|p| p.output.is_stdout())
        );
        assert!(
            parse_image_args(&owned(&["--formt=json", "a.tar"])).is_err_and(|e| matches!(
                e,
                CliError::Usage(m) if m.contains("did you mean `--format`?")
            ))
        );
        for bad in [
            vec!["--", "-a.tar", "-b.tar"],
            vec!["--"],
            vec!["--fail-on=extreme", "a.tar"],
            vec!["--color=pink", "a.tar"],
            vec!["--output=", "a.tar"],
        ] {
            assert!(
                parse_image_args(&owned(&bad)).is_err(),
                "expected err for {bad:?}"
            );
        }
    }

    fn test_image_invocation(archive: PathBuf, reject_symlink: bool) -> ImageScanInvocation {
        ImageScanInvocation {
            archive,
            fail_on_override: None,
            fail_on_ssvc: None,
            baseline_path: None,
            vex_paths: Vec::new(),
            ignore_vendor_vex: false,
            advisory_db_path: None,
            chains_mode: ChainsMode::Auto,
            aibom_mode: AibomMode::Include,
            reject_symlink,
        }
    }

    #[test]
    fn execute_image_scan_and_cmd_image_cover_errors_config_and_nested_output() {
        let Ok(tmp) = TempDir::new() else {
            return;
        };
        let ws = tmp.path();
        assert!(matches!(
            execute_image_scan(&test_image_invocation(ws.join("missing.tar"), false)),
            Err(ScanError::ConfigOrInput(_))
        ));

        let invalid_tar = ws.join("invalid.tar");
        assert!(fs::write(&invalid_tar, build_ustar_tar(&[("a.txt", b"hi")])).is_ok());
        assert!(matches!(
            execute_image_scan(&test_image_invocation(invalid_tar.clone(), false)),
            Err(ScanError::ConfigOrInput(_))
        ));
        let mut bl_inv = test_image_invocation(invalid_tar, false);
        bl_inv.baseline_path = Some(ws.join("missing-bl.json"));
        assert!(matches!(
            execute_image_scan(&bl_inv),
            Err(ScanError::ConfigOrInput(m)) if m.contains("baseline") || m.contains("missing")
        ));

        let clean_tar = ws.join("clean.tar");
        write_sample_image(&clean_tar, "65532");
        let out_file = ws.join("nested/dir/image.json");
        let clean_res = cmd_image(&owned(&[
            clean_tar.to_string_lossy().as_ref(),
            "--format=json",
            "-o",
            out_file.to_string_lossy().as_ref(),
        ]));
        assert!(clean_res.is_ok_and(|c| c == ExitCode::SUCCESS));
        assert!(out_file.is_file());

        let root_tar = ws.join("root.tar");
        write_sample_image(&root_tar, "0");
        assert!(fs::write(ws.join("uirapia.toml"), "[scan]\nfail_on = \"medium\"\n").is_ok());
        let blocking_res = cmd_image(&owned(&[
            root_tar.to_string_lossy().as_ref(),
            "--format=text",
            "--color=never",
            "-o=-",
        ]));
        assert!(blocking_res.is_ok_and(|c| c == ExitCode::from(1)));
        assert!(!ws.join("-").exists());

        // Missing or corrupt --vex fails closed before streaming layers.
        let csaf_tar = ws.join("alpine-vuln.tar");
        let layer = build_ustar_tar(&[
            ("etc/os-release", b"ID=alpine\nVERSION_ID=3.18.0\n"),
            ("lib/apk/db/installed", b"P:openssl\nV:3.0.10-r0\n\n"),
        ]);
        let cfg = br#"{"config":{"User":"65532","Cmd":["/app"]}}"#;
        let manifest =
            br#"[{"Config":"cfg.json","RepoTags":["alpine-vuln:1.0"],"Layers":["l1.tar"]}]"#;
        assert!(
            fs::write(
                &csaf_tar,
                build_ustar_tar(&[
                    ("l1.tar", &layer),
                    ("cfg.json", cfg),
                    ("manifest.json", manifest),
                ])
            )
            .is_ok()
        );
        let bad_vex = ws.join("bad-csaf.json");
        assert!(
            fs::write(
                &bad_vex,
                r#"{"document":{"csaf_version":"1.2","category":"csaf_vex"}}"#
            )
            .is_ok()
        );
        let mut vex_inv = test_image_invocation(csaf_tar, false);
        vex_inv.vex_paths = vec![bad_vex];
        vex_inv.ignore_vendor_vex = true;
        assert!(matches!(
            execute_image_scan(&vex_inv),
            Err(ScanError::ConfigOrInput(m)) if m.contains("VEX") || m.contains("CSAF")
        ));
    }

    #[test]
    fn execute_image_scan_files_scanned_excludes_container_layers() {
        let Ok(tmp) = TempDir::new() else { return };
        let tar_path = tmp.path().join("two-layers.tar");
        let layer1 = build_ustar_tar(&[
            ("etc/os-release", b"ID=alpine\nVERSION_ID=3.20.0\n"),
            ("lib/apk/db/installed", b"P:zlib\nV:1.3.1-r1\n\n"),
        ]);
        let layer2 = build_ustar_tar(&[("opt/hello.txt", b"world")]);
        let cfg = br#"{"config":{"User":"65532","Cmd":["/app"]}}"#;
        let manifest =
            br#"[{"Config":"cfg.json","RepoTags":["two:1.0"],"Layers":["l1.tar","l2.tar"]}]"#;
        assert!(
            fs::write(
                &tar_path,
                build_ustar_tar(&[
                    ("l1.tar", &layer1),
                    ("l2.tar", &layer2),
                    ("cfg.json", cfg),
                    ("manifest.json", manifest),
                ])
            )
            .is_ok()
        );
        let res = execute_image_scan(&test_image_invocation(tar_path, false));
        assert!(res.is_ok(), "image scan failed: {res:?}");
        if let Ok(report) = res {
            assert_eq!(report.scan.files_scanned, 1);
        }
    }

    #[test]
    fn execute_image_scan_scrubs_secrets_from_image_name_and_sbom_report() {
        let Ok(tmp) = TempDir::new() else { return };
        let tok = concat!("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        let tar_path = tmp.path().join("secret-meta.tar");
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
        let res = execute_image_scan(&test_image_invocation(tar_path, false));
        assert!(res.is_ok(), "image scan failed");
        if let Ok(report) = res {
            assert!(
                !report.scan.workspace_name.contains(tok),
                "image workspace_name was not scrubbed"
            );
            assert!(
                report
                    .scan
                    .sbom_report
                    .components
                    .iter()
                    .any(|c| c.ecosystem == "apk" && c.name.starts_with("demo-")),
                "expected scrubbed apk component"
            );
            let serialized = format!("{:?}", report.scan.sbom_report);
            assert!(
                !serialized.contains(tok),
                "image sbom_report was not scrubbed"
            );
        }
    }

    #[test]
    fn execute_image_scan_and_cmd_image_respect_reject_symlink_mode() {
        #[cfg(unix)]
        {
            let Ok(tmp) = TempDir::new() else { return };
            let real_tar = tmp.path().join("real.tar");
            write_sample_image(&real_tar, "65532");
            let link_tar = tmp.path().join("link.tar");
            assert!(std::os::unix::fs::symlink(&real_tar, &link_tar).is_ok());

            let rejected = execute_image_scan(&test_image_invocation(link_tar.clone(), true));
            assert!(matches!(
                rejected,
                Err(ScanError::ConfigOrInput(m)) if m.contains("symlink")
            ));

            let allowed = execute_image_scan(&test_image_invocation(link_tar.clone(), false));
            assert!(
                allowed.is_ok(),
                "symlink scan with reject_symlink=false failed"
            );

            let out_file = tmp.path().join("out.json");
            let cli_res = cmd_image(&owned(&[
                link_tar.to_string_lossy().as_ref(),
                "--format=json",
                "-o",
                out_file.to_string_lossy().as_ref(),
            ]));
            assert!(cli_res.is_ok_and(|c| c == ExitCode::SUCCESS));
        }
    }

    #[test]
    fn parse_image_args_supports_fail_on_ssvc_no_chains_and_no_aibom() {
        let parsed = parse_image_args(&owned(&[
            "--fail-on-ssvc=track-star",
            "--no-chains",
            "--no-aibom",
            "img.tar",
        ]));
        assert!(parsed.is_ok_and(|p| {
            p.fail_on_ssvc == Some(SsvcDecision::TrackStar)
                && p.chains_mode == ChainsMode::Disable
                && p.aibom_mode == AibomMode::Exclude
        }));
        for bad in [
            vec!["--fail-on-ssvc", "track", "img.tar"],
            vec!["--fail-on-ssvc=invalid", "img.tar"],
            vec!["--no-chains=true", "img.tar"],
            vec!["--no-aibom=true", "img.tar"],
        ] {
            assert!(
                parse_image_args(&owned(&bad)).is_err(),
                "expected err for {bad:?}"
            );
        }
    }

    #[test]
    fn execute_image_scan_honors_no_chains_no_aibom_ssvc_gate_and_sanitizes_summary() {
        let Ok(tmp) = TempDir::new() else { return };
        let tar_path = tmp.path().join("parity.tar");
        let layer = build_ustar_tar(&[
            (
                "app/Cargo.lock",
                b"version = 3\n\n[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n",
            ),
            (
                "app/package-lock.json",
                br#"{"lockfileVersion":3,"packages":{"node_modules/openai":{"version":"1.55.0"}}}"#,
            ),
        ]);
        let cfg = br#"{"config":{"User":"0","Cmd":["/app"]}}"#;
        let manifest = br#"[{"Config":"cfg.json","RepoTags":["\u001b[31m\u202Eapp:1.0"],"Layers":["l1.tar"]}]"#;
        assert!(
            fs::write(
                &tar_path,
                build_ustar_tar(&[
                    ("l1.tar", &layer),
                    ("cfg.json", cfg),
                    ("manifest.json", manifest),
                ]),
            )
            .is_ok()
        );

        let def_res = execute_image_scan(&test_image_invocation(tar_path.clone(), false));
        assert!(def_res.is_ok());
        if let Ok(def_out) = def_res {
            assert_ne!(def_out.scan.attack_chains, Vec::new());
            assert!(
                def_out
                    .scan
                    .sbom_report
                    .components
                    .iter()
                    .any(|c| { c.properties.iter().any(|p| p.name == "uirapia:aibom_kind") })
            );
            let line = format_image_summary_line(&def_out, 1, "ssvc:act");
            assert!(line.contains("app:1.0"));
            assert!(!line.contains('\x1b'));
            assert!(!line.contains('\u{202E}'));
            assert!(line.contains("1 >= ssvc:act"));
            assert!(line.contains(&format!(
                ", {} attack chain(s))",
                def_out.scan.attack_chains.len()
            )));
        }

        let mut opt_out = test_image_invocation(tar_path.clone(), false);
        opt_out.chains_mode = ChainsMode::Disable;
        opt_out.aibom_mode = AibomMode::Exclude;
        opt_out.fail_on_ssvc = Some(SsvcDecision::Act);
        let off_res = execute_image_scan(&opt_out);
        assert!(off_res.is_ok());
        if let Ok(off_out) = off_res {
            assert_eq!(off_out.scan.attack_chains, Vec::new());
            assert!(
                !off_out
                    .scan
                    .sbom_report
                    .components
                    .iter()
                    .any(|c| { c.properties.iter().any(|p| p.name == "uirapia:aibom_kind") })
            );
            let line = format_image_summary_line(&off_out, 0, "ssvc:act");
            assert!(!line.contains("attack chain"));
        }

        let out_file = tmp.path().join("ssvc.json");
        let ssvc_ok = cmd_image(&owned(&[
            tar_path.to_string_lossy().as_ref(),
            "--format=json",
            "--fail-on-ssvc=act",
            "-o",
            out_file.to_string_lossy().as_ref(),
        ]));
        assert!(ssvc_ok.is_ok_and(|c| c == ExitCode::SUCCESS));
    }
}
