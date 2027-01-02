// SPDX-License-Identifier: Apache-2.0

//! `uirapia advisories sync` subcommand: queries `OSV.dev` for lockfile dependencies and exports
//! a normalized JSON advisory bundle for offline `uirapia scan` execution.

use std::env;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use rayon::prelude::*;
use uirapia_core::{
    DEFAULT_MAX_ADVISORY_AGE_HOURS, DEFAULT_MAX_FILE_BYTES, OsvPrivacyPolicy, ScannedFile,
    UirapiaConfig, WalkConfig, create_dir_all_no_symlink, discover_workspace_candidates,
    discover_workspace_root, load_scanned_file, safe_write_file_atomic_no_symlink,
};
use uirapia_sca::{
    AdvisoryDbStatus, AdvisorySyncOptions, OsvQueryPlan, OsvQueryProvenance,
    inspect_advisory_cache_with_max_age, plan_image_osv_sync, plan_osv_sync,
    sync_image_osv_advisories_with_options, sync_osv_advisories_with_options,
    validate_advisory_sync_urls,
};

use crate::CliError;
use crate::cli_args::{
    TextOrJsonFormat, format_sync_hint_target, format_unknown_option, has_help_flag,
    reject_inline_value, split_option_arg, take_value,
};
use crate::workspace_ctx::{
    DEFAULT_ADVISORY_CACHE_FILENAME, ScanError, classify_oci_image_error,
    load_image_workspace_config, rebase_exclude_prefixes,
};

const ADVISORIES_SYNC_VALUE_FLAGS: &[&str] = &[
    "--image",
    "--output",
    "-o",
    "--format",
    "-f",
    "--api-url",
    "--epss-url",
    "--kev-url",
    "--vulnrichment-url",
    "--exclude-package",
];

pub(crate) const ADVISORIES_SYNC_KNOWN_FLAGS: &[&str] = &[
    "--image",
    "--output",
    "-o",
    "--format",
    "-f",
    "--dry-run",
    "--api-url",
    "--epss-url",
    "--kev-url",
    "--vulnrichment-url",
    "--exclude-package",
    "--only-verified-public",
    "--respect-goprivate",
    "--no-enrich",
    "--help",
    "-h",
];

const ADVISORIES_STATUS_VALUE_FLAGS: &[&str] = &["--advisory-db", "--format", "-f"];

pub(crate) const ADVISORIES_STATUS_KNOWN_FLAGS: &[&str] =
    &["--advisory-db", "--format", "-f", "--help", "-h"];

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
    --api-url <URL>            Override OSV.dev batch query endpoint (loopback HTTP skips default public EPSS/KEV/Vulnrichment feeds unless explicit feed URLs are passed)
    --epss-url <URL>           Override FIRST.org EPSS endpoint
    --kev-url <URL>            Override CISA KEV JSON catalog endpoint
    --vulnrichment-url <URL>   Override CISA Vulnrichment base URL (CVE 5.1) or compact .json/.json.gz index
    --exclude-package <PAT>    Exclude `<ecosystem>:<glob>` from OSV.dev queries (repeatable)
    --only-verified-public     Send only packages with verified public-registry provenance to OSV.dev
    --respect-goprivate        Opt into excluding module prefixes listed in the GOPRIVATE env var
    --dry-run                  Print the offline OSV.dev query plan without network calls or cache writes
    -f, --format <FORMAT>      Output format for --dry-run: text or json (default: text)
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncRunMode {
    Live,
    DryRun,
}

#[derive(Debug)]
struct SyncArgs {
    target: PathBuf,
    image: Option<PathBuf>,
    output: Option<String>,
    api_url: Option<String>,
    epss_url: Option<String>,
    kev_url: Option<String>,
    vulnrichment_url: Option<String>,
    exclude_packages: Vec<String>,
    only_verified_public: bool,
    respect_goprivate: bool,
    no_enrich: bool,
    run_mode: SyncRunMode,
    format: Option<TextOrJsonFormat>,
}

impl SyncArgs {
    fn default_args() -> Self {
        Self {
            target: PathBuf::from("."),
            image: None,
            output: None,
            api_url: None,
            epss_url: None,
            kev_url: None,
            vulnrichment_url: None,
            exclude_packages: Vec::new(),
            only_verified_public: false,
            respect_goprivate: false,
            no_enrich: false,
            run_mode: SyncRunMode::Live,
            format: None,
        }
    }
}

fn apply_sync_flag(
    flag: &str,
    inline: Option<&str>,
    args: &[String],
    idx: &mut usize,
    parsed: &mut SyncArgs,
) -> Result<bool, CliError> {
    match flag {
        "--image" => {
            let val = take_value(args, idx, inline, "--image", "an archive path")?;
            parsed.image = Some(PathBuf::from(val));
        }
        "--output" | "-o" => {
            let val = take_value(args, idx, inline, "--output", "a file path or `-`")?;
            if val.is_empty() {
                return Err(CliError::Usage(
                    "`--output` path cannot be empty".to_string(),
                ));
            }
            parsed.output = Some(val.to_string());
        }
        "--api-url" => {
            parsed.api_url = Some(take_value(args, idx, inline, "--api-url", "a URL")?.to_string());
        }
        "--epss-url" => {
            parsed.epss_url =
                Some(take_value(args, idx, inline, "--epss-url", "a URL")?.to_string());
        }
        "--kev-url" => {
            parsed.kev_url = Some(take_value(args, idx, inline, "--kev-url", "a URL")?.to_string());
        }
        "--vulnrichment-url" => {
            parsed.vulnrichment_url =
                Some(take_value(args, idx, inline, "--vulnrichment-url", "a URL")?.to_string());
        }
        "--exclude-package" => {
            let val = take_value(
                args,
                idx,
                inline,
                "--exclude-package",
                "an `<ecosystem>:<glob>` pattern",
            )?;
            parsed.exclude_packages.push(val.to_string());
        }
        "--only-verified-public" => {
            reject_inline_value(flag, inline)?;
            parsed.only_verified_public = true;
        }
        "--respect-goprivate" => {
            reject_inline_value(flag, inline)?;
            parsed.respect_goprivate = true;
        }
        "--dry-run" => {
            reject_inline_value(flag, inline)?;
            parsed.run_mode = SyncRunMode::DryRun;
        }
        "--format" | "-f" => {
            let val = take_value(args, idx, inline, "--format", "text or json")?;
            parsed.format = Some(TextOrJsonFormat::parse("--format", val)?);
        }
        "--no-enrich" => {
            reject_inline_value(flag, inline)?;
            parsed.no_enrich = true;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn parse_sync_args(args: &[String]) -> Result<SyncArgs, CliError> {
    let mut parsed = SyncArgs::default_args();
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
        if !apply_sync_flag(flag, inline, args, &mut idx, &mut parsed)? {
            if flag.starts_with('-') && flag != "-" {
                return Err(CliError::Usage(format_unknown_option(
                    "`advisories sync` option",
                    flag,
                    ADVISORIES_SYNC_KNOWN_FLAGS,
                )));
            }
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
    if parsed.format.is_some() && parsed.run_mode != SyncRunMode::DryRun {
        return Err(CliError::Usage(
            "`--format` on `uirapia advisories sync` requires `--dry-run`".to_string(),
        ));
    }

    Ok(parsed)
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

fn compute_workspace_advisory_status_with_limit(
    target: &std::path::Path,
    advisory_db_override: Option<&std::path::Path>,
) -> Result<(AdvisoryDbStatus, u64), ScanError> {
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
    let status =
        inspect_advisory_cache_with_max_age(&cache_path, display_path, lockfiles, max_age_hours);
    Ok((status, max_age_hours))
}

/// Computes offline SCA advisory catalog and lockfile freshness telemetry for `target` without
/// performing any network I/O.
pub(crate) fn compute_workspace_advisory_status(
    target: &std::path::Path,
    advisory_db_override: Option<&std::path::Path>,
) -> Result<AdvisoryDbStatus, ScanError> {
    compute_workspace_advisory_status_with_limit(target, advisory_db_override).map(|(st, _)| st)
}

fn format_advisory_status_text(
    status: &AdvisoryDbStatus,
    max_age_hours: u64,
    target: &std::path::Path,
) -> String {
    let max_age_secs = max_age_hours.saturating_mul(3600);
    let cache_state = if !status.cache_present {
        format!("missing (offline built-in catalog only; limit {max_age_hours}h)")
    } else if let Some(age_secs) = status.cache_age_seconds {
        let age_hours = age_secs / 3600;
        if age_secs <= max_age_secs {
            format!(
                "fresh ({} cached record(s), {age_hours}h old, limit {max_age_hours}h)",
                status.cached_advisories_count
            )
        } else if age_hours > max_age_hours {
            format!(
                "stale ({} cached record(s), {age_hours}h old > {max_age_hours}h limit)",
                status.cached_advisories_count
            )
        } else {
            format!(
                "stale ({} cached record(s), >{max_age_hours}h old (limit {max_age_hours}h))",
                status.cached_advisories_count
            )
        }
    } else {
        format!(
            "stale ({} cached record(s), unknown age / future mtime, limit {max_age_hours}h)",
            status.cached_advisories_count
        )
    };
    let clean_path = uirapia_core::sanitize_terminal_text(&status.cache_path);
    let clean_vuln_status = uirapia_core::sanitize_terminal_text(&status.vulnrichment_status);
    let sync_line = if status.sync_recommended {
        format!(
            "true (run 'uirapia advisories sync {}')",
            format_sync_hint_target(target)
        )
    } else {
        "false".to_string()
    };
    format!(
        "Built-in advisories: {}\nCache file ({clean_path}): {cache_state}\nEffective total: {} ({} KEV, {} high-EPSS >= 0.10)\nVulnrichment SSVC: {} ({} complete, {} active exploitation, {} automatable; status: {clean_vuln_status})\nWorkspace lockfiles: {}\nSync recommended: {sync_line}",
        status.builtin_advisories_count,
        status.effective_advisories_count,
        status.kev_advisories_count,
        status.high_epss_advisories_count,
        status.ssvc_advisories_count,
        status.ssvc_complete_count,
        status.ssvc_active_exploitation_count,
        status.ssvc_automatable_count,
        status.workspace_lockfiles_count
    )
}

fn cmd_advisories_status(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, ADVISORIES_STATUS_VALUE_FLAGS) {
        return crate::write_help(ADVISORIES_STATUS_USAGE);
    }
    let parsed = parse_status_args(args)?;
    let (status, max_age_hours) =
        compute_workspace_advisory_status_with_limit(&parsed.target, parsed.advisory_db.as_deref())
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
        let rendered = format_advisory_status_text(&status, max_age_hours, &parsed.target);
        writeln!(stdout, "{rendered}")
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

fn format_enrichment_summary(report: &uirapia_sca::OsvSyncReport) -> String {
    use uirapia_sca::EnrichmentFeedStatus;

    let statuses = [report.epss_status, report.kev_status, report.ssvc_status];
    if statuses
        .iter()
        .all(|s| matches!(s, EnrichmentFeedStatus::SkippedLoopbackDefault))
    {
        return "enrichment skipped: loopback --api-url; pass --epss-url/--kev-url/--vulnrichment-url to enable"
            .to_string();
    }
    if statuses
        .iter()
        .all(|s| matches!(s, EnrichmentFeedStatus::SkippedNoEnrich))
    {
        return "enrichment skipped: --no-enrich".to_string();
    }
    let fmt_one = |label: &str, status: EnrichmentFeedStatus| match status {
        EnrichmentFeedStatus::Queried(n) => format!("{n} {label}"),
        EnrichmentFeedStatus::SkippedLoopbackDefault => {
            format!("{label} skipped (loopback --api-url)")
        }
        EnrichmentFeedStatus::SkippedNoEnrich => format!("{label} skipped (--no-enrich)"),
        _ => format!("{label} skipped"),
    };
    format!(
        "{}, {}, {}",
        fmt_one("EPSS", report.epss_status),
        fmt_one("KEV", report.kev_status),
        fmt_one("SSVC", report.ssvc_status),
    )
}

fn format_skipped_note(skipped_non_public: usize, skipped_by_policy: usize) -> String {
    match (skipped_non_public, skipped_by_policy) {
        (0, 0) => String::new(),
        (n, 0) => format!(" ({n} non-public skipped)"),
        (0, p) => format!(" ({p} excluded by policy skipped)"),
        (n, p) => format!(" ({n} non-public, {p} excluded by policy skipped)"),
    }
}

fn build_privacy_policy_with_goprivate(
    repo_cfg: &UirapiaConfig,
    parsed: &SyncArgs,
    goprivate_os: Option<&std::ffi::OsStr>,
) -> Result<OsvPrivacyPolicy, CliError> {
    let mut policy = OsvPrivacyPolicy::from_advisories_config(&repo_cfg.advisories)
        .map_err(|e| CliError::Usage(e.to_string()))?;
    policy
        .with_extra_excludes(&parsed.exclude_packages)
        .map_err(|e| CliError::Usage(e.to_string()))?;
    if parsed.only_verified_public {
        policy.set_only_verified_public(true);
    }
    if (repo_cfg.advisories.respect_goprivate || parsed.respect_goprivate)
        && let Some(os_val) = goprivate_os
    {
        let Some(raw_goprivate) = os_val.to_str() else {
            return Err(CliError::Usage(
                "invalid `GOPRIVATE` environment variable: contains non-UTF-8 bytes".to_string(),
            ));
        };
        if !raw_goprivate.trim().is_empty() {
            policy
                .with_goprivate(raw_goprivate)
                .map_err(|e| CliError::Usage(e.to_string()))?;
        }
    }
    Ok(policy)
}

fn build_privacy_policy(
    repo_cfg: &UirapiaConfig,
    parsed: &SyncArgs,
) -> Result<OsvPrivacyPolicy, CliError> {
    let goprivate_os = env::var_os("GOPRIVATE");
    build_privacy_policy_with_goprivate(repo_cfg, parsed, goprivate_os.as_deref())
}

fn write_sync_output(
    output: Option<String>,
    ws_root: &std::path::Path,
    report: &uirapia_sca::OsvSyncReport,
    source_label: &str,
) -> Result<(), CliError> {
    let json = serde_json::to_string_pretty(&report.advisories)
        .map_err(|e| CliError::Engine(format!("failed serializing advisories JSON: {e}")))?;
    let skipped_note = format_skipped_note(
        report.skipped_non_public_packages,
        report.skipped_by_policy_packages,
    );
    let enrich_summary = format_enrichment_summary(report);

    if output.as_deref() == Some("-") {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{json}").map_err(|e| CliError::Engine(format!("stdout error: {e}")))?;
        let _ = writeln!(
            io::stderr(),
            "uirapia advisories sync: {} {source_label}, {} package(s){skipped_note} -> {} advisory record(s) ({enrich_summary}) written to stdout",
            report.lockfiles_scanned,
            report.unique_packages_queried,
            report.advisories.len(),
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
            "uirapia advisories sync: {} {source_label}, {} package(s){skipped_note} -> {} advisory record(s) ({enrich_summary}) saved to {}",
            report.lockfiles_scanned,
            report.unique_packages_queried,
            report.advisories.len(),
            dest.display()
        );
    }
    if report.unique_packages_queried == 0 && report.skipped_non_public_packages > 0 {
        let _ = writeln!(io::stderr(), "{MIRROR_HINT_MSG}");
    }
    Ok(())
}

fn load_sync_lockfiles(
    canonical_root: &std::path::Path,
    candidates: Vec<(PathBuf, PathBuf)>,
    max_file_bytes: u64,
) -> Vec<ScannedFile> {
    let lock_candidates: Vec<(PathBuf, PathBuf)> = candidates
        .into_iter()
        .filter(|(_, rel)| uirapia_sca::is_lockfile_path(rel))
        .collect();
    crate::scan_engine::ensure_bounded_rayon_pool();
    lock_candidates
        .into_par_iter()
        .filter_map(|(abs, rel)| load_scanned_file(canonical_root, &abs, rel, max_file_bytes))
        .collect()
}

const MIRROR_HINT_MSG: &str = "uirapia advisories sync: note: all candidate packages were skipped as non-public; if using a corporate proxy/mirror for public packages, configure `[advisories].public_registries` in uirapia.toml";

fn format_dry_run_plan_text(plan: &OsvQueryPlan) -> String {
    let unit = if plan.source_kind == "image" {
        "layer(s)"
    } else {
        "lockfile(s)"
    };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Dry run: {} {unit} (only_verified_public: {})",
        plan.sources_scanned, plan.only_verified_public
    );
    let _ = writeln!(
        out,
        "Would query OSV.dev: {} unique package(s) ({} verified_public, {} unknown_origin)",
        plan.unique_packages_queried, plan.verified_public_queried, plan.unknown_origin_queried
    );
    let _ = writeln!(
        out,
        "Skipped non-public: {} (non_public_origin={}, unlisted_os_distro={}, unknown_origin_only_verified_public={})",
        plan.skipped_non_public_packages,
        plan.skipped_reasons.non_public_origin,
        plan.skipped_reasons.unlisted_os_distro,
        plan.skipped_reasons.unknown_origin_only_verified_public
    );
    let _ = writeln!(
        out,
        "Skipped by policy: {} (excluded_by_policy={})",
        plan.skipped_by_policy_packages, plan.skipped_reasons.excluded_by_policy
    );
    let _ = writeln!(out, "Planned OSV.dev queries:");
    if plan.queries.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for q in &plan.queries {
            let eco = uirapia_core::sanitize_terminal_text(&q.ecosystem);
            let name = uirapia_core::sanitize_terminal_text(&q.name);
            let ver = uirapia_core::sanitize_terminal_text(&q.version);
            let prov = match q.provenance {
                OsvQueryProvenance::VerifiedPublic => "verified_public",
                OsvQueryProvenance::UnknownOrigin => "unknown_origin",
            };
            let _ = writeln!(out, "  {eco}  {name}  {ver}  [{prov}]");
        }
    }
    out
}

fn write_dry_run_output(plan: &OsvQueryPlan, format: TextOrJsonFormat) -> Result<(), CliError> {
    let rendered = match format {
        TextOrJsonFormat::Json => {
            let mut json = serde_json::to_string_pretty(plan)
                .map_err(|e| CliError::Engine(format!("failed serializing dry-run plan: {e}")))?;
            json.push('\n');
            json
        }
        TextOrJsonFormat::Text => format_dry_run_plan_text(plan),
    };
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(rendered.as_bytes())
        .map_err(|e| CliError::Engine(format!("stdout error: {e}")))?;
    if plan.unique_packages_queried == 0 && plan.skipped_non_public_packages > 0 {
        let _ = writeln!(io::stderr(), "{MIRROR_HINT_MSG}");
    }
    Ok(())
}

fn make_sync_options<'a>(
    parsed: &'a SyncArgs,
    privacy_policy: &'a OsvPrivacyPolicy,
) -> AdvisorySyncOptions<'a> {
    AdvisorySyncOptions {
        osv_api_url: parsed.api_url.as_deref(),
        epss_api_url: parsed.epss_url.as_deref(),
        kev_feed_url: parsed.kev_url.as_deref(),
        vulnrichment_url: parsed.vulnrichment_url.as_deref(),
        skip_enrichment: parsed.no_enrich,
        privacy_policy: Some(privacy_policy),
    }
}

fn load_image_sync_context(
    archive_path: &std::path::Path,
    parsed: &SyncArgs,
) -> Result<(PathBuf, OsvPrivacyPolicy), CliError> {
    if !archive_path.is_file() {
        return Err(CliError::Usage(format!(
            "container image archive does not exist: {}",
            archive_path.display()
        )));
    }
    let repo_cfg = load_image_workspace_config(archive_path).map_err(|err| match err {
        ScanError::ConfigOrInput(m) => CliError::Usage(m),
        ScanError::Engine(m) => CliError::Engine(m),
    })?;
    let privacy_policy = build_privacy_policy(&repo_cfg, parsed)?;
    let ws_root = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    Ok((ws_root, privacy_policy))
}

fn load_workspace_sync_context(
    parsed: &SyncArgs,
) -> Result<(PathBuf, OsvPrivacyPolicy, Vec<ScannedFile>), CliError> {
    if !parsed.target.exists() {
        return Err(CliError::Usage(format!(
            "advisories sync path does not exist: {}",
            parsed.target.display()
        )));
    }
    let ws_root = discover_workspace_root(&parsed.target);
    let repo_cfg =
        UirapiaConfig::load_from_root(&ws_root).map_err(|e| CliError::Usage(e.to_string()))?;
    let privacy_policy = build_privacy_policy(&repo_cfg, parsed)?;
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
    let files = load_sync_lockfiles(&canonical_root, candidates, max_file_bytes);
    Ok((ws_root, privacy_policy, files))
}

fn classify_image_sync_err(err: String) -> CliError {
    match classify_sync_error(err) {
        CliError::Usage(m) => CliError::Usage(m),
        CliError::Engine(m) => match classify_oci_image_error(m) {
            ScanError::ConfigOrInput(msg) => CliError::Usage(msg),
            ScanError::Engine(msg) => CliError::Engine(msg),
        },
    }
}

fn cmd_advisories_sync(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, ADVISORIES_SYNC_VALUE_FLAGS) {
        return crate::write_help(ADVISORIES_SYNC_USAGE);
    }
    let parsed = parse_sync_args(args)?;

    if let Some(archive_path) = &parsed.image {
        let (ws_root, privacy_policy) = load_image_sync_context(archive_path, &parsed)?;
        let sync_opts = make_sync_options(&parsed, &privacy_policy);
        if parsed.run_mode == SyncRunMode::DryRun {
            validate_advisory_sync_urls(&sync_opts).map_err(classify_sync_error)?;
            let plan = plan_image_osv_sync(archive_path, Some(&privacy_policy))
                .map_err(classify_image_sync_err)?;
            write_dry_run_output(&plan, parsed.format.unwrap_or(TextOrJsonFormat::Text))?;
            return Ok(ExitCode::SUCCESS);
        }
        let report = sync_image_osv_advisories_with_options(archive_path, &sync_opts)
            .map_err(classify_image_sync_err)?;
        write_sync_output(parsed.output, &ws_root, &report, "layer(s)")?;
        return Ok(ExitCode::SUCCESS);
    }

    let (ws_root, privacy_policy, files) = load_workspace_sync_context(&parsed)?;
    let sync_opts = make_sync_options(&parsed, &privacy_policy);
    if parsed.run_mode == SyncRunMode::DryRun {
        validate_advisory_sync_urls(&sync_opts).map_err(classify_sync_error)?;
        let plan = plan_osv_sync(&files, Some(&privacy_policy));
        write_dry_run_output(&plan, parsed.format.unwrap_or(TextOrJsonFormat::Text))?;
        return Ok(ExitCode::SUCCESS);
    }
    let report =
        sync_osv_advisories_with_options(&files, &sync_opts).map_err(classify_sync_error)?;
    write_sync_output(parsed.output, &ws_root, &report, "lockfile(s)")?;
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
            "--exclude-package=npm:@acme/*",
            "--exclude-package",
            "go:github.com/acme/*",
            "--only-verified-public",
            "--respect-goprivate",
            "--dry-run",
            "--format=JSON",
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
            assert_eq!(
                ok.exclude_packages,
                vec!["npm:@acme/*", "go:github.com/acme/*"]
            );
            assert!(ok.only_verified_public);
            assert!(ok.respect_goprivate);
            assert_eq!(ok.run_mode, SyncRunMode::DryRun);
            assert_eq!(ok.format, Some(TextOrJsonFormat::Json));
            assert!(ok.no_enrich);
            assert_eq!(ok.target, PathBuf::from("."));
        }

        let short_fmt: Vec<String> = ["--dry-run", "-f", "text"]
            .into_iter()
            .map(String::from)
            .collect();
        assert!(parse_sync_args(&short_fmt).is_ok_and(|s| {
            s.run_mode == SyncRunMode::DryRun && s.format == Some(TextOrJsonFormat::Text)
        }));
        let help_val: Vec<String> = ["--format", "-h"].into_iter().map(String::from).collect();
        assert!(!has_help_flag(&help_val, ADVISORIES_SYNC_VALUE_FLAGS));

        for bad in [
            vec!["--image"],
            vec!["--image", "a.tar", "repo"],
            vec!["--output"],
            vec!["--output="],
            vec!["--format"],
            vec!["--format", "json"],
            vec!["--dry-run", "--format", "yaml"],
            vec!["--dry-run=true"],
            vec!["--api-url"],
            vec!["--epss-url"],
            vec!["--kev-url"],
            vec!["--vulnrichment-url"],
            vec!["--exclude-package"],
            vec!["--only-verified-public=true"],
            vec!["--respect-goprivate=true"],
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

    fn base_status(present: bool, age_secs: Option<u64>, sync: bool) -> AdvisoryDbStatus {
        AdvisoryDbStatus {
            builtin_advisories_count: 10,
            cache_path: ".uirapia-advisories.json".to_string(),
            cache_present: present,
            cache_valid: present,
            cache_error: None,
            cached_advisories_count: usize::from(present) * 3,
            effective_advisories_count: 10 + usize::from(present) * 3,
            kev_advisories_count: 2,
            high_epss_advisories_count: 4,
            ssvc_advisories_count: 5,
            ssvc_complete_count: 3,
            ssvc_active_exploitation_count: 1,
            ssvc_automatable_count: 2,
            vulnrichment_status: "fresh".to_string(),
            cache_size_bytes: present.then_some(128),
            cache_modified_utc: present.then(|| "2026-01-01T00:00:00Z".to_string()),
            cache_age_seconds: age_secs,
            ecosystems: std::collections::BTreeMap::new(),
            workspace_lockfiles_count: 1,
            workspace_lockfiles: vec!["Cargo.lock".to_string()],
            sync_recommended: sync,
        }
    }

    #[test]
    fn format_advisory_status_text_reports_freshness_age_deduped_ssvc_and_sync_hint() {
        let missing =
            format_advisory_status_text(&base_status(false, None, true), 168, Path::new("."));
        assert!(missing.contains("missing (offline built-in catalog only; limit 168h)"));
        assert!(missing.contains("Effective total: 10 (2 KEV, 4 high-EPSS >= 0.10)\n"));
        assert!(!missing.contains("SSVC Vulnrichment"));
        assert!(missing.contains(
            "Vulnrichment SSVC: 5 (3 complete, 1 active exploitation, 2 automatable; status: fresh)"
        ));
        assert!(missing.contains("Sync recommended: true (run 'uirapia advisories sync .')"));

        let fresh = format_advisory_status_text(
            &base_status(true, Some(168 * 3600), false),
            168,
            Path::new("app"),
        );
        assert!(fresh.contains("fresh (3 cached record(s), 168h old, limit 168h)"));
        assert!(fresh.contains("Sync recommended: false"));

        let over_min = format_advisory_status_text(
            &base_status(true, Some(168 * 3600 + 60), true),
            168,
            Path::new("app"),
        );
        assert!(over_min.contains("stale (3 cached record(s), >168h old (limit 168h))"));
        assert!(over_min.contains("Sync recommended: true (run 'uirapia advisories sync app')"));

        let over_hr = format_advisory_status_text(
            &base_status(true, Some(200 * 3600), true),
            168,
            Path::new("my app"),
        );
        assert!(over_hr.contains("stale (3 cached record(s), 200h old > 168h limit)"));
        assert!(
            over_hr.contains("Sync recommended: true (run 'uirapia advisories sync \"my app\"')")
        );

        assert!(
            format_advisory_status_text(&base_status(true, None, true), 168, Path::new("."))
                .contains("stale (3 cached record(s), unknown age / future mtime, limit 168h)")
        );
    }

    #[test]
    fn format_skipped_note_covers_all_combinations() {
        assert_eq!(format_skipped_note(0, 0), "");
        assert_eq!(format_skipped_note(3, 0), " (3 non-public skipped)");
        assert_eq!(format_skipped_note(0, 2), " (2 excluded by policy skipped)");
        assert_eq!(
            format_skipped_note(3, 2),
            " (3 non-public, 2 excluded by policy skipped)"
        );
    }

    #[test]
    fn format_enrichment_summary_distinguishes_skipped_from_empty() {
        use uirapia_sca::{EnrichmentFeedStatus, OsvSyncReport};

        let make = |epss, kev, ssvc| OsvSyncReport {
            lockfiles_scanned: 1,
            unique_packages_queried: 1,
            skipped_non_public_packages: 0,
            skipped_by_policy_packages: 0,
            epss_enriched_count: 0,
            kev_enriched_count: 0,
            ssvc_enriched_count: 0,
            epss_status: epss,
            kev_status: kev,
            ssvc_status: ssvc,
            advisories: Vec::new(),
        };
        assert_eq!(
            format_enrichment_summary(&make(
                EnrichmentFeedStatus::SkippedLoopbackDefault,
                EnrichmentFeedStatus::SkippedLoopbackDefault,
                EnrichmentFeedStatus::SkippedLoopbackDefault,
            )),
            "enrichment skipped: loopback --api-url; pass --epss-url/--kev-url/--vulnrichment-url to enable"
        );
        assert_eq!(
            format_enrichment_summary(&make(
                EnrichmentFeedStatus::SkippedNoEnrich,
                EnrichmentFeedStatus::SkippedNoEnrich,
                EnrichmentFeedStatus::SkippedNoEnrich,
            )),
            "enrichment skipped: --no-enrich"
        );
        assert_eq!(
            format_enrichment_summary(&make(
                EnrichmentFeedStatus::SkippedLoopbackDefault,
                EnrichmentFeedStatus::Queried(0),
                EnrichmentFeedStatus::SkippedLoopbackDefault,
            )),
            "EPSS skipped (loopback --api-url), 0 KEV, SSVC skipped (loopback --api-url)"
        );
        assert_eq!(
            format_enrichment_summary(&make(
                EnrichmentFeedStatus::Queried(2),
                EnrichmentFeedStatus::SkippedNoEnrich,
                EnrichmentFeedStatus::SkippedLoopbackDefault,
            )),
            "2 EPSS, KEV skipped (--no-enrich), SSVC skipped (loopback --api-url)"
        );
        assert_eq!(
            format_enrichment_summary(&make(
                EnrichmentFeedStatus::Queried(5),
                EnrichmentFeedStatus::Queried(0),
                EnrichmentFeedStatus::Queried(3),
            )),
            "5 EPSS, 0 KEV, 3 SSVC"
        );
    }

    #[test]
    fn load_sync_lockfiles_filters_non_lockfiles_and_uses_bounded_rayon_pool() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = tmp.path();
        let cargo = root.join("Cargo.lock");
        let npm = root.join("package-lock.json");
        let readme = root.join("README.md");
        assert!(std::fs::write(&cargo, "version = 3\n").is_ok());
        assert!(std::fs::write(&npm, "{\"lockfileVersion\":3,\"packages\":{}}\n").is_ok());
        assert!(std::fs::write(&readme, "# ignore me\n").is_ok());

        let loaded = load_sync_lockfiles(
            root,
            vec![
                (cargo, PathBuf::from("Cargo.lock")),
                (npm, PathBuf::from("package-lock.json")),
                (readme, PathBuf::from("README.md")),
            ],
            1024 * 1024,
        );
        let mut names: Vec<String> = loaded
            .iter()
            .map(|f| f.rel_path.to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["Cargo.lock", "package-lock.json"]);

        let available = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        let expected_cap = crate::scan_engine::resolve_scan_thread_count(
            std::env::var("RAYON_NUM_THREADS").ok().as_deref(),
            available,
        );
        assert!(
            rayon::current_num_threads() <= expected_cap,
            "rayon pool threads ({}) exceeded cap ({expected_cap})",
            rayon::current_num_threads()
        );
    }

    #[test]
    fn format_dry_run_plan_text_renders_sanitized_deterministic_output() {
        use uirapia_sca::{OsvPlannedQuery, OsvSkippedReasons};

        let empty = OsvQueryPlan {
            dry_run: true,
            source_kind: "workspace",
            sources_scanned: 1,
            only_verified_public: true,
            unique_packages_queried: 0,
            verified_public_queried: 0,
            unknown_origin_queried: 0,
            skipped_non_public_packages: 2,
            skipped_by_policy_packages: 1,
            skipped_reasons: OsvSkippedReasons {
                non_public_origin: 1,
                unlisted_os_distro: 0,
                unknown_origin_only_verified_public: 1,
                excluded_by_policy: 1,
            },
            queries: Vec::new(),
        };
        let empty_text = format_dry_run_plan_text(&empty);
        assert!(empty_text.contains("Dry run: 1 lockfile(s) (only_verified_public: true)"));
        assert!(empty_text.contains(
            "Would query OSV.dev: 0 unique package(s) (0 verified_public, 0 unknown_origin)"
        ));
        assert!(empty_text.contains("Skipped non-public: 2 (non_public_origin=1, unlisted_os_distro=0, unknown_origin_only_verified_public=1)"));
        assert!(empty_text.contains("Skipped by policy: 1 (excluded_by_policy=1)"));
        assert!(empty_text.contains("Planned OSV.dev queries:\n  (none)\n"));

        let populated = OsvQueryPlan {
            dry_run: true,
            source_kind: "image",
            sources_scanned: 3,
            only_verified_public: false,
            unique_packages_queried: 2,
            verified_public_queried: 1,
            unknown_origin_queried: 1,
            skipped_non_public_packages: 1,
            skipped_by_policy_packages: 0,
            skipped_reasons: OsvSkippedReasons {
                non_public_origin: 0,
                unlisted_os_distro: 1,
                unknown_origin_only_verified_public: 0,
                excluded_by_policy: 0,
            },
            queries: vec![
                OsvPlannedQuery {
                    ecosystem: "crates.io".to_string(),
                    name: "serde\x1b[31m".to_string(),
                    version: "1.0.200".to_string(),
                    provenance: OsvQueryProvenance::VerifiedPublic,
                },
                OsvPlannedQuery {
                    ecosystem: "npm".to_string(),
                    name: "lodash\u{202E}".to_string(),
                    version: "4.17.21".to_string(),
                    provenance: OsvQueryProvenance::UnknownOrigin,
                },
            ],
        };
        let pop_text = format_dry_run_plan_text(&populated);
        assert!(pop_text.contains("Dry run: 3 layer(s) (only_verified_public: false)"));
        assert!(pop_text.contains("unlisted_os_distro=1"));
        assert!(pop_text.contains("  crates.io  serde  1.0.200  [verified_public]\n"));
        assert!(pop_text.contains("  npm  lodash  4.17.21  [unknown_origin]\n"));
        assert!(!pop_text.contains('\x1b'));
        assert!(!pop_text.contains('\u{202E}'));
    }

    #[cfg(unix)]
    #[test]
    fn build_privacy_policy_fails_closed_on_non_utf8_goprivate() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let raw_bad = OsString::from_vec(vec![b'g', b'i', b't', b'.', b'i', 0xff]);
        let mut cfg = UirapiaConfig::default();
        let mut parsed = SyncArgs::default_args();

        // Ignored when neither config nor CLI opts into GOPRIVATE.
        assert!(build_privacy_policy_with_goprivate(&cfg, &parsed, Some(&raw_bad)).is_ok());

        // Fails closed with CliError::Usage (exit 2) when CLI opts in.
        parsed.respect_goprivate = true;
        let cli_err = build_privacy_policy_with_goprivate(&cfg, &parsed, Some(&raw_bad));
        assert!(matches!(cli_err, Err(CliError::Usage(ref msg)) if msg.contains("GOPRIVATE")));

        // Fails closed with CliError::Usage (exit 2) when config opts in.
        parsed.respect_goprivate = false;
        cfg.advisories.respect_goprivate = true;
        let cfg_err = build_privacy_policy_with_goprivate(&cfg, &parsed, Some(&raw_bad));
        assert!(matches!(cfg_err, Err(CliError::Usage(ref msg)) if msg.contains("GOPRIVATE")));

        // Valid UTF-8 GOPRIVATE still compiles rules as expected.
        let ok_os = OsString::from("github.com/acme");
        let ok_res = build_privacy_policy_with_goprivate(&cfg, &parsed, Some(&ok_os));
        assert!(ok_res.is_ok());
        if let Ok(policy) = ok_res {
            assert!(policy.is_package_excluded("go", "svc", "github.com/acme/svc"));
        }
    }
}
