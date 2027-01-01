// SPDX-License-Identifier: Apache-2.0

//! Automated pre-release parity and verification gate (`cargo xtask release-check`).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

pub(crate) const MAX_RELEASE_BINARY_BYTES: u64 = 20 * 1024 * 1024;
pub(crate) const WARN_RELEASE_BINARY_BYTES: u64 = 18 * 1024 * 1024 + 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BinarySizeVerdict {
    Ok,
    Warn,
}

fn format_mib_parts(size: u64) -> (u64, u64) {
    let scaled_mib = (size.saturating_mul(100)) / (1024 * 1024);
    (scaled_mib / 100, scaled_mib % 100)
}

pub(crate) fn check_release_binary_budget(
    bin_path: &Path,
    size: u64,
) -> Result<BinarySizeVerdict, String> {
    if size == 0 || size >= MAX_RELEASE_BINARY_BYTES {
        return Err(format!(
            "release binary {} size {} bytes violates 0 < size < {} B (< 20.00 MiB) budget",
            bin_path.display(),
            size,
            MAX_RELEASE_BINARY_BYTES
        ));
    }
    if size >= WARN_RELEASE_BINARY_BYTES {
        Ok(BinarySizeVerdict::Warn)
    } else {
        Ok(BinarySizeVerdict::Ok)
    }
}

fn check_binary_size_file(bin_path: &Path, in_gha: bool) -> Result<(), String> {
    let meta = match fs::metadata(bin_path) {
        Ok(m) => m,
        Err(err) => {
            let msg = format!("failed stating {}: {err}", bin_path.display());
            if in_gha {
                let _ = writeln!(io::stderr(), "::error::{msg}");
            }
            return Err(msg);
        }
    };
    if !meta.is_file() {
        let msg = format!(
            "release binary path {} is not a regular file",
            bin_path.display()
        );
        if in_gha {
            let _ = writeln!(io::stderr(), "::error::{msg}");
        }
        return Err(msg);
    }
    let size = meta.len();
    let verdict = match check_release_binary_budget(bin_path, size) {
        Ok(v) => v,
        Err(msg) => {
            if in_gha {
                let _ = writeln!(io::stderr(), "::error::{msg}");
            }
            return Err(msg);
        }
    };
    let (whole_mib, frac_mib) = format_mib_parts(size);
    let _ = writeln!(
        io::stdout(),
        "xtask check-binary-size: {} = {size} B ({whole_mib}.{frac_mib:02} MiB; warn >= 18.50 MiB, hard cap < 20.00 MiB)",
        bin_path.display()
    );
    if verdict == BinarySizeVerdict::Warn {
        let warn_msg = format!(
            "release binary {} ({size} B / {whole_mib}.{frac_mib:02} MiB) exceeds 18.50 MiB ({WARN_RELEASE_BINARY_BYTES} B) early-warning threshold (hard cap: < 20.00 MiB / {MAX_RELEASE_BINARY_BYTES} B)",
            bin_path.display()
        );
        if in_gha {
            let _ = writeln!(io::stderr(), "::warning::{warn_msg}");
        } else {
            let _ = writeln!(io::stderr(), "warning: {warn_msg}");
        }
    }
    Ok(())
}

pub(crate) fn run_check_binary_size(root: &Path, args: &[String]) -> Result<(), String> {
    let rest = args.get(1..).unwrap_or(&[]);
    if rest.is_empty() {
        return Err("usage: cargo xtask check-binary-size <--build | <PATH> [...]>".to_string());
    }
    let in_gha = env::var_os("GITHUB_ACTIONS").is_some();
    if rest.len() == 1 && rest.first().map(String::as_str) == Some("--build") {
        crate::run_cmd(
            root,
            "cargo",
            &["build", "--release", "--locked", "-p", "uirapia"],
        )?;
        let bin_name = if cfg!(windows) {
            "uirapia.exe"
        } else {
            "uirapia"
        };
        let target_root =
            resolve_cargo_target_dir(root, env::var_os("CARGO_TARGET_DIR").as_deref());
        let bin_path = target_root.join("release").join(bin_name);
        return check_binary_size_file(&bin_path, in_gha);
    }
    for raw in rest {
        if raw.starts_with('-') {
            return Err(format!(
                "invalid argument `{raw}` (usage: cargo xtask check-binary-size <--build | <PATH> [...]>)"
            ));
        }
    }
    for raw in rest {
        let candidate = Path::new(raw);
        let bin_path = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            root.join(candidate)
        };
        check_binary_size_file(&bin_path, in_gha)?;
    }
    Ok(())
}

fn normalize_msrv_toolchain(rust_version: &str) -> Result<String, String> {
    let trimmed = rust_version.trim();
    if trimmed.is_empty() {
        return Err("empty MSRV `rust-version` in Cargo.toml".to_string());
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if !matches!(parts.len(), 2 | 3)
        || parts
            .iter()
            .any(|seg| seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(format!(
            "invalid MSRV `rust-version` `{trimmed}` (expected `MAJOR.MINOR` or `MAJOR.MINOR.PATCH`)"
        ));
    }
    if parts.len() == 2 {
        Ok(format!("{trimmed}.0"))
    } else {
        Ok(trimmed.to_string())
    }
}

pub(crate) fn run_check_msrv(root: &Path, args: &[String]) -> Result<(), String> {
    let rest = args.get(1..).unwrap_or(&[]);
    let require = match rest {
        [] => false,
        [flag] if flag == "--require" => true,
        _ => return Err("usage: cargo xtask check-msrv [--require]".to_string()),
    };
    let cargo_toml = read_text(&root.join("Cargo.toml"))?;
    let rust_version = extract_section_value(&cargo_toml, "[workspace.package]", "rust-version")
        .ok_or_else(|| "Cargo.toml missing `[workspace.package].rust-version`".to_string())?;
    let toolchain = normalize_msrv_toolchain(&rust_version)?;
    if !command_succeeds(root, "rustup", &["run", &toolchain, "rustc", "--version"]) {
        if require {
            return Err(format!(
                "MSRV toolchain `{toolchain}` is not installed; install it via `rustup toolchain install {toolchain}`"
            ));
        }
        let _ = writeln!(
            io::stdout(),
            "xtask check-msrv: note: rustup toolchain {toolchain} not installed on this runner; run 'rustup toolchain install {toolchain}' or rely on .github/workflows/ci.yml msrv job"
        );
        return Ok(());
    }
    let plus_toolchain = format!("+{toolchain}");
    crate::run_cmd(
        root,
        "cargo",
        &[
            &plus_toolchain,
            "check",
            "--workspace",
            "--all-targets",
            "--locked",
        ],
    )?;
    crate::run_cmd(
        root,
        "cargo",
        &[
            &plus_toolchain,
            "check",
            "--manifest-path",
            "fuzz/Cargo.toml",
            "--bins",
            "--locked",
        ],
    )?;
    let _ = writeln!(
        io::stdout(),
        "xtask check-msrv: verified workspace and fuzz targets compile on MSRV {toolchain}."
    );
    Ok(())
}

pub(crate) fn run_check_tag(root: &Path, args: &[String]) -> Result<(), String> {
    let rest = args.get(1..).unwrap_or(&[]);
    let mut tag_opt: Option<&str> = None;
    let mut match_workspace = false;
    for arg in rest {
        if arg == "--match-workspace" {
            match_workspace = true;
        } else if arg.starts_with('-') {
            return Err(format!(
                "unknown argument `{arg}` for `check-tag` (usage: cargo xtask check-tag <TAG> [--match-workspace])"
            ));
        } else if tag_opt.is_some() {
            return Err(format!(
                "unexpected duplicate tag argument `{arg}` for `check-tag` (usage: cargo xtask check-tag <TAG> [--match-workspace])"
            ));
        } else {
            tag_opt = Some(arg.as_str());
        }
    }
    let Some(raw_tag) = tag_opt else {
        return Err("usage: cargo xtask check-tag <TAG> [--match-workspace]".to_string());
    };
    let tag = validate_semver_tag(raw_tag)?;
    if match_workspace {
        let cargo_toml = read_text(&root.join("Cargo.toml"))?;
        let workspace_ver = extract_section_value(&cargo_toml, "[workspace.package]", "version")
            .ok_or_else(|| "Cargo.toml missing `[workspace.package].version`".to_string())?;
        let expected_ver = tag.strip_prefix('v').unwrap_or(&tag);
        if workspace_ver != expected_ver {
            return Err(format!(
                "Cargo.toml `[workspace.package].version` ({workspace_ver}) does not match tag `{tag}` (expected `{expected_ver}`)"
            ));
        }
        let _ = writeln!(
            io::stdout(),
            "xtask check-tag: verified `{tag}` matches Cargo.toml [workspace.package].version ({workspace_ver})."
        );
    } else {
        let _ = writeln!(
            io::stdout(),
            "xtask check-tag: verified valid SemVer tag `{tag}`."
        );
    }
    Ok(())
}

pub(crate) fn check_fast_repo_parity(root: &Path) -> Result<(), String> {
    let (_pkg_version, rust_version) = check_cargo_and_version_parity(root, None)?;
    check_docs_navigation(root)?;
    let _ = crate::site_check::check_docs_no_raw_mermaid(&root.join("docs"))?;
    let _ = crate::site_check::check_svg_dir(&root.join("docs/assets"))?;
    let _ = crate::site_check::check_svg_dir(&root.join("site/assets"))?;
    check_defensive_js(root)?;
    check_site_source_hygiene(root)?;
    crate::rules_parity::check_builtin_yaml_files_fast(root)?;
    crate::scorecard::check_scorecard_workflow_concurrency(root)?;
    let _ = check_fuzz_manifest_parity(root, &rust_version)?;
    let _ = writeln!(
        io::stdout(),
        "xtask: verified fast repo parity (Cargo/MSRV, changelog.d, docs links/Mermaid/SVGs, site hygiene, rules/*.yaml, fuzz manifest)."
    );
    Ok(())
}

pub(crate) fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let expected_tag = parse_release_tag_arg(args.get(1..).unwrap_or(&[]))?;

    let _ = writeln!(
        io::stdout(),
        "xtask release-check: [1/7] Cargo.toml & version/MSRV parity"
    );
    let (pkg_version, rust_version) =
        check_cargo_and_version_parity(root, expected_tag.as_deref())?;

    let _ = writeln!(
        io::stdout(),
        "xtask release-check: [2/7] docs/ navigation & link parity"
    );
    check_docs_navigation(root)?;

    let _ = writeln!(
        io::stdout(),
        "xtask release-check: [3/7] building release binary & checking < 20 MiB budget"
    );
    let bin_path = build_and_check_release_binary(root)?;

    let _ = writeln!(
        io::stdout(),
        "xtask release-check: [4/7] rule catalog parity, self-scan & corpus 0-FP gate"
    );
    check_rules_and_corpus_parity(root, &bin_path)?;

    let _ = writeln!(
        io::stdout(),
        "xtask release-check: [5/7] static site + mdBook build & defensive JS audit"
    );
    check_site_and_defensive_js(root)?;

    let _ = writeln!(
        io::stdout(),
        "xtask release-check: [6/7] fuzz harness & SemVer compatibility"
    );
    check_fuzz_harness(root, &rust_version)?;
    check_semver_compatibility(root, &pkg_version, expected_tag.as_deref())?;

    let _ = writeln!(
        io::stdout(),
        "xtask release-check: [7/7] running `cargo xtask verify`"
    );
    crate::verify(root)?;

    let _ = writeln!(
        io::stdout(),
        "xtask release-check: all pre-release gates PASSED."
    );
    Ok(())
}

fn parse_release_tag_arg(rest: &[String]) -> Result<Option<String>, String> {
    match rest {
        [] => Ok(None),
        [flag, tag] if flag == "--tag" => validate_semver_tag(tag).map(Some),
        [flag] if flag == "--tag" => {
            Err("missing version value after `--tag` (expected e.g. v0.2.0)".to_string())
        }
        [other, ..] => Err(format!(
            "unknown argument for `release-check`: {other} (usage: cargo xtask release-check [--tag vX.Y.Z])"
        )),
    }
}

const MAX_SEMVER_TAG_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreId {
    Numeric(u64),
    AlphaNum(String),
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNum(_)) => Ordering::Less,
            (Self::AlphaNum(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNum(a), Self::AlphaNum(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreId>,
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_core_num(segment: &str, version: &str) -> Result<u64, String> {
    if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "release version `{version}` contains non-numeric SemVer component `{segment}`"
        ));
    }
    if segment.len() > 1 && segment.starts_with('0') {
        return Err(format!(
            "release version `{version}` contains leading zero in SemVer component `{segment}`"
        ));
    }
    segment
        .parse::<u64>()
        .map_err(|_| format!("release version `{version}` component `{segment}` overflows u64"))
}

pub(crate) fn parse_semver(version: &str) -> Result<SemVer, String> {
    if version.is_empty() || version.len() > MAX_SEMVER_TAG_LEN {
        return Err(format!(
            "release version `{version}` must be 1..={MAX_SEMVER_TAG_LEN} characters"
        ));
    }
    if !version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(format!(
            "release version `{version}` contains invalid SemVer character (allowed: [0-9A-Za-z.-])"
        ));
    }
    let (core, pre_opt) = match version.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (version, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    let [maj, min, pat] = parts.as_slice() else {
        return Err(format!(
            "release version `{version}` must follow `MAJOR.MINOR.PATCH[-PRERELEASE]`"
        ));
    };
    let major = parse_core_num(maj, version)?;
    let minor = parse_core_num(min, version)?;
    let patch = parse_core_num(pat, version)?;
    let mut pre = Vec::new();
    if let Some(pre_raw) = pre_opt {
        if pre_raw.is_empty() {
            return Err(format!(
                "release version `{version}` has empty pre-release identifier"
            ));
        }
        for ident in pre_raw.split('.') {
            if ident.is_empty() {
                return Err(format!(
                    "release version `{version}` contains empty pre-release identifier"
                ));
            }
            if ident.bytes().all(|b| b.is_ascii_digit()) {
                if ident.len() > 1 && ident.starts_with('0') {
                    return Err(format!(
                        "release version `{version}` contains leading zero in numeric pre-release `{ident}`"
                    ));
                }
                let num = ident.parse::<u64>().map_err(|_| {
                    format!("release version `{version}` pre-release `{ident}` overflows u64")
                })?;
                pre.push(PreId::Numeric(num));
            } else {
                pre.push(PreId::AlphaNum(ident.to_string()));
            }
        }
    }
    Ok(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

pub(crate) fn validate_semver_tag(tag: &str) -> Result<String, String> {
    let version = tag
        .strip_prefix('v')
        .ok_or_else(|| format!("release tag `{tag}` must start with `v` (e.g. `v0.2.0`)"))?;
    let _ = parse_semver(version)?;
    Ok(tag.to_string())
}

pub(crate) fn resolve_cargo_target_dir(root: &Path, env_val: Option<&OsStr>) -> PathBuf {
    if let Some(raw) = env_val.filter(|v| !v.is_empty()) {
        let p = PathBuf::from(raw);
        if p.is_absolute() {
            return p;
        }
        return root.join(p);
    }
    root.join("target")
}

pub(crate) fn extract_section_value(
    toml_text: &str,
    section_header: &str,
    key: &str,
) -> Option<String> {
    let mut in_section = false;
    for raw_line in toml_text.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_section = line == section_header;
            continue;
        }
        if !in_section || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == key
        {
            let value = rhs.trim().trim_matches('"').trim_matches('\'');
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn extract_workspace_internal_versions(cargo_toml: &str) -> Vec<(String, String)> {
    let mut in_deps = false;
    let mut result = Vec::new();
    for raw_line in cargo_toml.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_deps = line == "[workspace.dependencies]";
            continue;
        }
        if !in_deps || !line.contains("crates/uirapia-") {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        if let Some((_, after_ver)) = rhs.split_once("version")
            && let Some((_, quoted)) = after_ver.split_once('"')
            && let Some((ver, _)) = quoted.split_once('"')
        {
            result.push((lhs.trim().to_string(), ver.to_string()));
        }
    }
    result
}

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|err| format!("failed reading {}: {err}", path.display()))
}

fn check_crate_readme_version_parity(
    root: &Path,
    expected_version: &str,
    internal_crates: &[(String, String)],
) -> Result<(), String> {
    let semver = parse_semver(expected_version)?;
    let minor_series = format!("{}.{}", semver.major, semver.minor);
    for (crate_name, _) in internal_crates {
        let rel = format!("crates/{crate_name}/README.md");
        let content = read_text(&root.join(&rel))?;
        let expected_self = format!("{crate_name} = \"{minor_series}\"");
        if !content.contains(&expected_self) {
            return Err(format!(
                "{rel} missing expected dependency snippet `{expected_self}`"
            ));
        }
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.starts_with("uirapia-")
                && let Some((lhs, rhs)) = line.split_once('=')
                && let Some((ver, _)) = rhs.trim().strip_prefix('"').and_then(|s| s.split_once('"'))
                && ver != minor_series
            {
                return Err(format!(
                    "{rel} dependency `{}` pins version `{ver}`, expected `{minor_series}`",
                    lhs.trim()
                ));
            }
            if let Some((_, after_call)) = line.split_once("findings_to_sarif(")
                && let Some((_, quoted)) = after_call.split_once('"')
                && let Some((ver, _)) = quoted.split_once('"')
                && ver != expected_version
            {
                return Err(format!(
                    "{rel} `findings_to_sarif(...)` snippet uses `{ver}`, expected `{expected_version}`"
                ));
            }
        }
    }
    Ok(())
}

fn check_cargo_and_version_parity(
    root: &Path,
    expected_tag: Option<&str>,
) -> Result<(String, String), String> {
    let cargo_toml = read_text(&root.join("Cargo.toml"))?;
    let pkg_version = extract_section_value(&cargo_toml, "[workspace.package]", "version")
        .ok_or_else(|| "Cargo.toml missing `[workspace.package].version`".to_string())?;
    let rust_version = extract_section_value(&cargo_toml, "[workspace.package]", "rust-version")
        .ok_or_else(|| "Cargo.toml missing `[workspace.package].rust-version`".to_string())?;

    let readme = read_text(&root.join("README.md"))?;
    let expected_msrv = format!("Rust `{rust_version}+`");
    if !readme.contains(&expected_msrv) {
        return Err(format!(
            "README.md missing expected MSRV badge `{expected_msrv}` matching Cargo.toml"
        ));
    }

    let internal_crates = extract_workspace_internal_versions(&cargo_toml);
    for (crate_name, dep_ver) in &internal_crates {
        if dep_ver != &pkg_version {
            return Err(format!(
                "Cargo.toml `[workspace.dependencies]` `{crate_name}` has version `{dep_ver}`, expected `{pkg_version}`"
            ));
        }
    }

    let changelog = read_text(&root.join("CHANGELOG.md"))?;
    if !changelog.contains("## [Unreleased]") {
        return Err("CHANGELOG.md missing `## [Unreleased]` heading".to_string());
    }
    crate::changelog::check(root)?;

    if let Some(tag) = expected_tag {
        crate::changelog::ensure_no_pending_fragments(root)?;
        let ver = tag.strip_prefix('v').unwrap_or(tag);
        if pkg_version != ver {
            return Err(format!(
                "Cargo.toml `[workspace.package].version` is `{pkg_version}`, expected `{ver}` for `{tag}`"
            ));
        }
        let changelog_heading = format!("## [{ver}]");
        if !changelog.contains(&changelog_heading) {
            return Err(format!(
                "CHANGELOG.md missing `{changelog_heading}` section"
            ));
        }
        check_crate_readme_version_parity(root, ver, &internal_crates)?;
        let releases_md = read_text(&root.join("docs/reference/releases.md"))?;
        let releases_tag = format!("`{tag}`");
        if !releases_md.contains(&releases_tag) {
            return Err(format!(
                "docs/reference/releases.md missing release entry `{releases_tag}`"
            ));
        }
        let version_badge = format!("<span class=\"logo-version\">{tag}</span>");
        for html_rel in ["site/index.html", "site/404.html"] {
            let html = read_text(&root.join(html_rel))?;
            if !html.contains(&version_badge) {
                return Err(format!(
                    "{html_rel} missing `{version_badge}` matching `{tag}`"
                ));
            }
        }
    }
    Ok((pkg_version, rust_version))
}

fn collect_relative_markdown_files(
    base_dir: &Path,
    dir: &Path,
    out: &mut Vec<String>,
) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed reading {}: {err}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path();
        if path.is_dir() {
            collect_relative_markdown_files(base_dir, &path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "md") {
            let rel = path
                .strip_prefix(base_dir)
                .map_err(|err| err.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            if rel != "README.md" && rel != "SUMMARY.md" {
                out.push(rel);
            }
        }
    }
    Ok(())
}

fn extract_markdown_targets(markdown: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let mut in_fence = false;
    for line in markdown.lines() {
        let trimmed_line = line.trim_start();
        if trimmed_line.starts_with("```") || trimmed_line.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let mut rest = line;
        while let Some((_, after_open)) = rest.split_once("](") {
            let Some((target, after_close)) = after_open.split_once(')') else {
                break;
            };
            let trimmed = target.trim();
            let path_only = trimmed.split('#').next().unwrap_or("");
            if !path_only.is_empty()
                && !path_only.starts_with("http://")
                && !path_only.starts_with("https://")
                && !path_only.starts_with("mailto:")
                && !path_only.starts_with("data:")
            {
                targets.push(path_only.to_string());
            }
            rest = after_close;
        }
    }
    targets
}

fn resolve_docs_relative_target(source_rel: &str, target: &str) -> Result<PathBuf, String> {
    if target.starts_with('/') {
        return Err(format!(
            "docs/{source_rel} uses absolute path `{target}` instead of a docs-relative link"
        ));
    }
    let mut parts: Vec<&str> = Path::new(source_rel)
        .parent()
        .map(|parent| {
            parent
                .iter()
                .filter_map(|os| os.to_str())
                .filter(|seg| !seg.is_empty() && *seg != ".")
                .collect()
        })
        .unwrap_or_default();

    for segment in target.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(format!(
                        "docs/{source_rel} links outside `docs/` via `{target}` (breaks mdBook; use a full repository URL)"
                    ));
                }
            }
            normal => parts.push(normal),
        }
    }
    let mut resolved = PathBuf::new();
    for seg in parts {
        resolved.push(seg);
    }
    Ok(resolved)
}

fn check_docs_navigation(root: &Path) -> Result<(), String> {
    let docs_dir = root.join("docs");
    let readme = read_text(&docs_dir.join("README.md"))?;
    let summary = read_text(&docs_dir.join("SUMMARY.md"))?;

    let mut pages = Vec::new();
    collect_relative_markdown_files(&docs_dir, &docs_dir, &mut pages)?;
    pages.sort();

    for page in &pages {
        if !readme.contains(page) {
            return Err(format!("docs/{page} is not linked in docs/README.md"));
        }
        if !summary.contains(page) {
            return Err(format!("docs/{page} is not registered in docs/SUMMARY.md"));
        }
    }

    let mut all_docs: Vec<(String, String)> = vec![
        ("README.md".to_string(), readme),
        ("SUMMARY.md".to_string(), summary),
    ];
    for page in &pages {
        let content = read_text(&docs_dir.join(page))?;
        all_docs.push((page.clone(), content));
    }

    for (source_rel, content) in &all_docs {
        for target in extract_markdown_targets(content) {
            let resolved = resolve_docs_relative_target(source_rel, &target)?;
            if source_rel != "SUMMARY.md" && resolved == Path::new("README.md") {
                return Err(format!(
                    "docs/{source_rel} links to `README.md` via `{target}` (breaks mdBook, which renders README.md as index.html)"
                ));
            }
            if !docs_dir.join(&resolved).is_file() {
                return Err(format!(
                    "docs/{source_rel} links to missing documentation file `docs/{}` (from `{target}`)",
                    resolved.display()
                ));
            }
        }
    }
    Ok(())
}

fn build_and_check_release_binary(root: &Path) -> Result<PathBuf, String> {
    crate::run_cmd(root, "cargo", &["build", "--release", "-p", "uirapia"])?;
    let bin_name = if cfg!(windows) {
        "uirapia.exe"
    } else {
        "uirapia"
    };
    let target_root = resolve_cargo_target_dir(root, env::var_os("CARGO_TARGET_DIR").as_deref());
    let bin_path = target_root.join("release").join(bin_name);
    let meta = fs::metadata(&bin_path)
        .map_err(|err| format!("failed stating {}: {err}", bin_path.display()))?;
    let size = meta.len();
    let verdict = check_release_binary_budget(&bin_path, size)?;
    let (whole_mib, frac_mib) = format_mib_parts(size);
    if verdict == BinarySizeVerdict::Warn {
        let _ = writeln!(
            io::stderr(),
            "warning: release binary {} ({size} B / {whole_mib}.{frac_mib:02} MiB) exceeds 18.50 MiB ({WARN_RELEASE_BINARY_BYTES} B) early-warning threshold (hard cap: < 20.00 MiB / {MAX_RELEASE_BINARY_BYTES} B)",
            bin_path.display()
        );
    }
    let _ = writeln!(
        io::stdout(),
        "xtask release-check: release binary size = {size} B ({whole_mib}.{frac_mib:02} MiB < 20.00 MiB)"
    );
    Ok(bin_path)
}

fn extract_json_string_fields(json: &str, key: &str) -> Vec<String> {
    let needle = format!("\"{key}\": \"");
    let mut values = Vec::new();
    let mut rest = json;
    while let Some((_, after_key)) = rest.split_once(&needle) {
        let Some((val, tail)) = after_key.split_once('"') else {
            break;
        };
        values.push(val.to_string());
        rest = tail;
    }
    values
}

fn extract_rules_md_table_ids(rules_md: &str) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    for raw_line in rules_md.lines() {
        let line = raw_line.trim();
        if let Some(after_pipe) = line.strip_prefix("| `UIRAPIA-")
            && let Some((suffix, _)) = after_pipe.split_once('`')
            && !suffix.is_empty()
            && suffix
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
        {
            ids.insert(format!("UIRAPIA-{suffix}"));
        }
    }
    ids
}

fn check_rules_and_corpus_parity(root: &Path, bin_path: &Path) -> Result<(), String> {
    let rules_out = Command::new(bin_path)
        .args(["rules", "--format", "json"])
        .current_dir(root)
        .output()
        .map_err(|err| format!("failed spawning `uirapia rules`: {err}"))?;
    if !rules_out.status.success() {
        return Err(format!(
            "`uirapia rules --format json` failed with {}",
            rules_out.status
        ));
    }
    let rules_json = String::from_utf8(rules_out.stdout)
        .map_err(|err| format!("invalid UTF-8 from `uirapia rules`: {err}"))?;
    let rule_ids: BTreeSet<String> = extract_json_string_fields(&rules_json, "id")
        .into_iter()
        .filter(|id| id.starts_with("UIRAPIA-"))
        .collect();
    if rule_ids.is_empty() {
        return Err("`uirapia rules --format json` returned zero UIRAPIA-* rules".to_string());
    }

    let rules_md = read_text(&root.join("docs/reference/rules.md"))?;
    let documented_ids = extract_rules_md_table_ids(&rules_md);
    for id in &rule_ids {
        if !documented_ids.contains(id) {
            return Err(format!(
                "built-in rule `{id}` is missing from docs/reference/rules.md tables"
            ));
        }
    }
    for doc_id in &documented_ids {
        if !rule_ids.contains(doc_id) {
            return Err(format!(
                "phantom rule `{doc_id}` in docs/reference/rules.md does not exist in live `uirapia rules --format json`"
            ));
        }
    }

    let index_html = read_text(&root.join("site/index.html"))?;
    let pill = format!("<strong>{}</strong> built-in rules", rule_ids.len());
    if !index_html.contains(&pill) {
        return Err(format!(
            "site/index.html missing `{pill}` tolerance pill matching live catalog"
        ));
    }

    let self_scan = Command::new(bin_path)
        .args(["scan", ".", "--fail-on", "high"])
        .current_dir(root)
        .output()
        .map_err(|err| format!("failed running self-scan: {err}"))?;
    if !self_scan.status.success() {
        let stderr = String::from_utf8_lossy(&self_scan.stderr);
        return Err(format!(
            "dogfood `uirapia scan . --fail-on high` failed ({}): {stderr}",
            self_scan.status
        ));
    }

    let (rule_count, total_tp) =
        crate::rules_parity::check_rules_yaml_and_corpus_parity(root, bin_path)?;
    let _ = writeln!(
        io::stdout(),
        "xtask release-check: {rule_count}/{} built-in YAML rules verified; corpus = {total_tp} TP / 0 FP.",
        rule_ids.len()
    );
    Ok(())
}

fn check_site_common_html_hygiene(
    index_html: &str,
    not_found_html: &str,
    book_css: &str,
) -> Result<(), String> {
    if !book_css.contains("--mono-font:") {
        return Err(
            "site/mdbook/theme/uirapia-book.css must override `--mono-font:` so JetBrains Mono wins over mdBook's `!important` default"
                .to_string(),
        );
    }
    if not_found_html.contains("href=\"./") || not_found_html.contains("src=\"./") {
        return Err(
            "404.html must use root-scoped `/uirapia/...` paths instead of dot-relative `./` paths that break on nested 404 routes"
                .to_string(),
        );
    }
    if !not_found_html.contains("class=\"skip-link\"")
        || !not_found_html.contains("id=\"main-content\"")
    {
        return Err(
            "404.html missing accessibility skip-link or `#main-content` landmark".to_string(),
        );
    }
    let data_table_count = index_html.matches("<table class=\"data-table\">").count();
    let caption_count = index_html.matches("<caption ").count();
    if data_table_count != caption_count {
        return Err(format!(
            "site/index.html has {data_table_count} `.data-table` elements but {caption_count} `<caption>` elements"
        ));
    }
    let mut rest = index_html;
    while let Some((_, after_dialog)) = rest.split_once("<dialog") {
        let Some((dialog_body, tail)) = after_dialog.split_once("</dialog>") else {
            break;
        };
        if dialog_body.contains("<h1") {
            return Err(
                "site/index.html `<dialog>` contains a duplicate `<h1>` heading (use `<h2>`)"
                    .to_string(),
            );
        }
        rest = tail;
    }
    let mut code_rest = index_html;
    while let Some((_, after_code)) = code_rest.split_once("<code id=\"code-") {
        let Some((code_body, tail)) = after_code.split_once("</code>") else {
            break;
        };
        if code_body.contains("code-ok") || code_body.contains("code-signal") {
            return Err(
                "site/index.html copyable `<code id=\"code-*\">` mixes sample terminal output (`.code-ok`/`.code-signal`) into runnable commands"
                    .to_string(),
            );
        }
        code_rest = tail;
    }
    Ok(())
}

fn check_site_source_html_hygiene(
    index_html: &str,
    not_found_html: &str,
    book_css: &str,
    book_toml: &str,
) -> Result<(), String> {
    check_site_common_html_hygiene(index_html, not_found_html, book_css)?;
    if !index_html.contains("property=\"og:url\"") {
        return Err("site/index.html missing `og:url` metadata".to_string());
    }
    if !not_found_html.contains("name=\"robots\" content=\"noindex\"") {
        return Err(
            "site/404.html missing `<meta name=\"robots\" content=\"noindex\">`".to_string(),
        );
    }
    if !book_toml.contains("site-url = \"/uirapia/docs/\"") {
        return Err(
            "site/mdbook/book.toml missing `site-url = \"/uirapia/docs/\"` required for nested docs/404.html"
                .to_string(),
        );
    }
    if !book_toml.contains("description = \"") {
        return Err("site/mdbook/book.toml missing `[book].description`".to_string());
    }
    if book_toml.contains("edit/main/docs/{path}") {
        return Err(
            "site/mdbook/book.toml `edit-url-template` must use `edit/main/site/mdbook/{path}` (avoids `/edit/main/docs/../../docs/` 404)"
                .to_string(),
        );
    }
    Ok(())
}

fn collect_html_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed reading {}: {err}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|err| err.to_string())?.path();
        if path.is_dir() {
            collect_html_files(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "html") {
            out.push(path);
        }
    }
    Ok(())
}

fn check_single_built_doc_html(
    docs_src: &Path,
    html_path: &Path,
    html: &str,
) -> Result<usize, String> {
    const EDIT_PREFIX: &str = "https://github.com/fike/uirapia/edit/main/docs/";
    let file_name = html_path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if html.contains("\"fonts/fonts") || html.contains("/fonts/fonts") {
        return Err(format!(
            "{} still references unused default mdBook `fonts/fonts*.css`",
            html_path.display()
        ));
    }
    if html.contains("<code class=\"language-mermaid\">") {
        return Err(format!(
            "{} contains an unrendered Mermaid code block",
            html_path.display()
        ));
    }
    for banned in [
        "id=\"mdbook-theme-rust\"",
        "id=\"mdbook-theme-navy\"",
        "id=\"mdbook-theme-ayu\"",
        "id=\"rust\"",
        "id=\"navy\"",
        "id=\"ayu\"",
    ] {
        if html.contains(banned) {
            return Err(format!(
                "{} still contains redundant theme button `{banned}`",
                html_path.display()
            ));
        }
    }
    let mut edit_links_checked = 0usize;
    let mut rest = html;
    while let Some((_, after_a)) = rest.split_once("<a ") {
        let Some((attrs, tail)) = after_a.split_once('>') else {
            break;
        };
        if (attrs.contains("rel=\"edit\"") || attrs.contains("title=\"Suggest an edit\""))
            && let Some((_, after_href)) = attrs
                .strip_prefix("href=\"")
                .map(|r| ("", r))
                .or_else(|| attrs.split_once(" href=\""))
            && let Some((url, _)) = after_href.split_once('"')
        {
            if url.contains("..") {
                return Err(format!(
                    "{} has unnormalized edit URL `{url}`",
                    html_path.display()
                ));
            }
            let Some(rel_doc) = url.strip_prefix(EDIT_PREFIX) else {
                return Err(format!(
                    "{} has unexpected edit URL `{url}` (expected `{EDIT_PREFIX}...`)",
                    html_path.display()
                ));
            };
            if !docs_src.join(rel_doc).is_file() {
                return Err(format!(
                    "{} edit link points to missing source file `docs/{rel_doc}`",
                    html_path.display()
                ));
            }
            edit_links_checked += 1;
        }
        rest = tail;
    }
    if file_name != "toc.html" && file_name != "print.html" {
        if html.matches("<h1").count() > 1 {
            return Err(format!(
                "{} contains multiple `<h1>` headings",
                html_path.display()
            ));
        }
        if !html.contains("class=\"uirapia-skip-link\"") {
            return Err(format!(
                "{} missing `.uirapia-skip-link`",
                html_path.display()
            ));
        }
        if !html.contains("class=\"uirapia-home-link\"") {
            return Err(format!(
                "{} missing zero-JS `.uirapia-home-link`",
                html_path.display()
            ));
        }
    }
    Ok(edit_links_checked)
}

pub(crate) fn check_built_docs_html_parity(root: &Path, docs_dist: &Path) -> Result<(), String> {
    if docs_dist.join("fonts").exists() {
        return Err(
            ".site-dist/docs/fonts must be stripped by `xtask build-site` (avoids shipping 512 KiB of unused default mdBook fonts)"
                .to_string(),
        );
    }
    let docs_src = root.join("docs");
    let mut html_files = Vec::new();
    collect_html_files(docs_dist, &mut html_files)?;
    html_files.sort();
    let mut edit_links_checked = 0usize;
    for path in html_files {
        let html = read_text(&path)?;
        edit_links_checked += check_single_built_doc_html(&docs_src, &path, &html)?;
    }
    if edit_links_checked == 0 {
        return Err(
            ".site-dist/docs/ contains zero validated `rel=\"edit\"` links (check mdbook `output.html` deserialization and `edit-url-template`)"
                .to_string(),
        );
    }
    Ok(())
}

pub(crate) fn check_site_html_hygiene(
    index_html: &str,
    not_found_html: &str,
    docs_not_found_html: &str,
    book_css: &str,
) -> Result<(), String> {
    check_site_common_html_hygiene(index_html, not_found_html, book_css)?;
    if !docs_not_found_html.contains("<base href=\"/uirapia/docs/\">") {
        return Err(
            ".site-dist/docs/404.html missing `<base href=\"/uirapia/docs/\">` (set `site-url = \"/uirapia/docs/\"` in site/mdbook/book.toml)"
                .to_string(),
        );
    }
    Ok(())
}

pub(crate) fn check_defensive_js(root: &Path) -> Result<(), String> {
    for rel_dir in ["site/scripts", "site/mdbook/theme"] {
        let dir = root.join(rel_dir);
        if !dir.is_dir() {
            continue;
        }
        let entries =
            fs::read_dir(&dir).map_err(|err| format!("failed reading {}: {err}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|err| err.to_string())?;
            let path = entry.path();
            if path.extension().is_none_or(|ext| ext != "js") {
                continue;
            }
            let src = read_text(&path)?;
            for banned in [
                ".innerHTML",
                ".outerHTML",
                "eval(",
                "new Function(",
                "https://",
                "http://",
                "@latest",
            ] {
                if src.contains(banned) {
                    return Err(format!(
                        "{} uses forbidden DOM/eval/CDN token `{banned}`",
                        path.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

fn check_site_source_hygiene(root: &Path) -> Result<(), String> {
    let index_html = read_text(&root.join("site/index.html"))?;
    let not_found_html = read_text(&root.join("site/404.html"))?;
    let book_css = read_text(&root.join("site/mdbook/theme/uirapia-book.css"))?;
    let book_toml = read_text(&root.join("site/mdbook/book.toml"))?;
    check_site_source_html_hygiene(&index_html, &not_found_html, &book_css, &book_toml)
}

fn check_site_and_defensive_js(root: &Path) -> Result<(), String> {
    let dist_dir = root.join(".site-dist");
    crate::build_site(
        root,
        &dist_dir,
        crate::site_browser::BrowserCheckMode::Optional,
    )
}

fn extract_fuzz_bin_targets(fuzz_toml: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let mut in_bin = false;
    for raw_line in fuzz_toml.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_bin = line == "[[bin]]";
            continue;
        }
        if !in_bin || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == "name"
        {
            let name = rhs.trim().trim_matches('"').trim_matches('\'');
            if !name.is_empty() {
                targets.push(name.to_string());
            }
        }
    }
    targets
}

fn command_succeeds(root: &Path, program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .current_dir(root)
        .output()
        .is_ok_and(|out| out.status.success())
}

fn extract_fuzz_workflow_targets(
    fuzz_yml: &str,
) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
    let mut matrix_targets = BTreeSet::new();
    let mut case_targets = BTreeSet::new();
    let mut in_matrix = false;
    let mut matrix_indent = 0usize;
    let mut in_target = false;
    let mut target_indent = 0usize;
    let mut in_case = false;

    for raw_line in fuzz_yml.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len().saturating_sub(raw_line.trim_start().len());
        if in_target && indent <= target_indent {
            in_target = false;
        }
        if in_matrix && indent <= matrix_indent {
            in_matrix = false;
            in_target = false;
        }
        if trimmed == "matrix:" {
            in_matrix = true;
            matrix_indent = indent;
            continue;
        }
        if in_matrix && trimmed == "target:" {
            in_target = true;
            target_indent = indent;
            continue;
        }
        if in_target && let Some(item) = trimmed.strip_prefix("- ") {
            let name = item.trim().trim_matches(['"', '\'']);
            if !name.is_empty() && !matrix_targets.insert(name.to_string()) {
                return Err(format!(
                    ".github/workflows/fuzz.yml lists duplicate matrix target `{name}`"
                ));
            }
            continue;
        }
        if trimmed == "case \"$FUZZ_TARGET\" in" {
            in_case = true;
            continue;
        }
        if in_case {
            in_case = false;
            let Some(pattern) = trimmed.strip_suffix(')') else {
                return Err(
                    ".github/workflows/fuzz.yml `case \"$FUZZ_TARGET\" in` missing allowlist pattern ending with `)`"
                        .to_string(),
                );
            };
            for raw_name in pattern.split('|') {
                let name = raw_name.trim();
                if !name.is_empty() && !case_targets.insert(name.to_string()) {
                    return Err(format!(
                        ".github/workflows/fuzz.yml lists duplicate `case` allowlist target `{name}`"
                    ));
                }
            }
        }
    }

    if matrix_targets.is_empty() {
        return Err(
            ".github/workflows/fuzz.yml missing `strategy.matrix.target` entries".to_string(),
        );
    }
    if case_targets.is_empty() {
        return Err(
            ".github/workflows/fuzz.yml missing `case \"$FUZZ_TARGET\" in` allowlist entries"
                .to_string(),
        );
    }
    Ok((matrix_targets, case_targets))
}

fn assert_target_set_eq(
    expected: &BTreeSet<String>,
    actual: &BTreeSet<String>,
    actual_label: &str,
) -> Result<(), String> {
    if expected == actual {
        return Ok(());
    }
    let missing: Vec<&str> = expected.difference(actual).map(String::as_str).collect();
    let extra: Vec<&str> = actual.difference(expected).map(String::as_str).collect();
    Err(format!(
        "fuzz target parity mismatch between fuzz/Cargo.toml and {actual_label} (missing: [{}], extra: [{}])",
        missing.join(", "),
        extra.join(", ")
    ))
}

fn is_dated_nightly_toolchain(val: &str) -> bool {
    let Some(date) = val.strip_prefix("nightly-") else {
        return false;
    };
    let mut parts = date.split('-');
    let (Some(year), Some(month), Some(day), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    year.len() == 4
        && month.len() == 2
        && day.len() == 2
        && year.bytes().all(|b| b.is_ascii_digit())
        && month.bytes().all(|b| b.is_ascii_digit())
        && day.bytes().all(|b| b.is_ascii_digit())
}

fn check_fuzz_workflow_pinned_nightly(fuzz_yml: &str) -> Result<String, String> {
    let mut found: Option<String> = None;
    for raw_line in fuzz_yml.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(after_key) = trimmed.strip_prefix("toolchain:") {
            let without_comment = after_key.split_once('#').map_or(after_key, |(v, _)| v);
            let value = without_comment.trim().trim_matches(['"', '\'']);
            if !is_dated_nightly_toolchain(value) {
                return Err(format!(
                    ".github/workflows/fuzz.yml must pin a dated nightly toolchain (`toolchain: nightly-YYYY-MM-DD`), found `{value}`"
                ));
            }
            found = Some(value.to_string());
        }
    }
    found.ok_or_else(|| {
        ".github/workflows/fuzz.yml missing pinned `toolchain: nightly-YYYY-MM-DD`".to_string()
    })
}

fn check_fuzz_manifest_parity(root: &Path, expected_msrv: &str) -> Result<Vec<String>, String> {
    let fuzz_toml = read_text(&root.join("fuzz/Cargo.toml"))?;
    let fuzz_msrv = extract_section_value(&fuzz_toml, "[package]", "rust-version")
        .ok_or_else(|| "fuzz/Cargo.toml missing `[package].rust-version`".to_string())?;
    if fuzz_msrv != expected_msrv {
        return Err(format!(
            "fuzz/Cargo.toml `rust-version` is `{fuzz_msrv}`, expected `{expected_msrv}`"
        ));
    }

    let targets = extract_fuzz_bin_targets(&fuzz_toml);
    if targets.len() < 6 {
        return Err(format!(
            "fuzz/Cargo.toml defines only {} fuzz target(s); expected at least 6",
            targets.len()
        ));
    }
    let mut manifest_set = BTreeSet::new();
    for name in &targets {
        if !manifest_set.insert(name.clone()) {
            return Err(format!(
                "fuzz/Cargo.toml declares duplicate `[[bin]]` target `{name}`"
            ));
        }
    }

    let fuzz_yml = read_text(&root.join(".github/workflows/fuzz.yml"))?;
    let _pinned_nightly = check_fuzz_workflow_pinned_nightly(&fuzz_yml)?;
    let (matrix_set, case_set) = extract_fuzz_workflow_targets(&fuzz_yml)?;
    assert_target_set_eq(
        &manifest_set,
        &matrix_set,
        ".github/workflows/fuzz.yml strategy.matrix.target",
    )?;
    assert_target_set_eq(
        &manifest_set,
        &case_set,
        ".github/workflows/fuzz.yml case \"$FUZZ_TARGET\" allowlist",
    )?;
    Ok(targets)
}

static SCRATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create_scratch_dir(prefix: &str) -> Result<TempDirGuard, String> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = SCRATCH_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    let dir = env::temp_dir().join(format!("{prefix}-{}-{nanos}-{seq}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|e| format!("failed creating {}: {e}", dir.display()))?;
    Ok(TempDirGuard(dir))
}

fn prepare_scratch_fuzz_target_dir(
    root: &Path,
    scratch_base: &Path,
    target: &str,
) -> Result<(PathBuf, PathBuf), String> {
    if target.is_empty() || target.contains('/') || target.contains('\\') || target.contains("..") {
        return Err(format!("invalid fuzz target name `{target}`"));
    }
    let target_dir = scratch_base.join(target);
    let corpus_dir = target_dir.join("corpus");
    let artifacts_dir = target_dir.join("artifacts");
    fs::create_dir_all(&corpus_dir)
        .map_err(|e| format!("failed creating {}: {e}", corpus_dir.display()))?;
    fs::create_dir_all(&artifacts_dir)
        .map_err(|e| format!("failed creating {}: {e}", artifacts_dir.display()))?;
    let seed_dir = root.join("fuzz/corpus").join(target);
    if seed_dir.is_dir() {
        crate::copy_dir_recursive(&seed_dir, &corpus_dir)?;
    }
    Ok((corpus_dir, artifacts_dir))
}

fn build_fuzz_smoke_args(target: &str, corpus_dir: &Path, artifacts_dir: &Path) -> Vec<String> {
    vec![
        "+nightly".to_string(),
        "fuzz".to_string(),
        "run".to_string(),
        target.to_string(),
        corpus_dir.display().to_string(),
        "--".to_string(),
        "-runs=1000".to_string(),
        "-max_total_time=3".to_string(),
        "-rss_limit_mb=2048".to_string(),
        format!("-artifact_prefix={}/", artifacts_dir.display()),
    ]
}

fn check_fuzz_harness(root: &Path, expected_msrv: &str) -> Result<(), String> {
    let targets = check_fuzz_manifest_parity(root, expected_msrv)?;

    crate::run_cmd(
        root,
        "cargo",
        &[
            "clippy",
            "--manifest-path",
            "fuzz/Cargo.toml",
            "--bins",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
    )?;

    if command_succeeds(root, "cargo", &["fuzz", "--version"])
        && command_succeeds(root, "rustup", &["run", "nightly", "rustc", "--version"])
    {
        let scratch = create_scratch_dir("uirapia-fuzz-smoke")?;
        for target in &targets {
            let (corpus_dir, artifacts_dir) =
                prepare_scratch_fuzz_target_dir(root, scratch.path(), target)?;
            let args = build_fuzz_smoke_args(target, &corpus_dir, &artifacts_dir);
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            crate::run_cmd(root, "cargo", &arg_refs)?;
        }
    } else {
        let _ = writeln!(
            io::stdout(),
            "xtask release-check: note: cargo-fuzz + nightly toolchain not installed locally; verified all {} fuzz targets pass `cargo clippy --manifest-path fuzz/Cargo.toml --bins --locked -- -D warnings`. For deep libFuzzer runs, execute `cargo +nightly fuzz run <target> -- -max_total_time=30`.",
            targets.len()
        );
    }
    Ok(())
}

fn extract_released_versions(changelog: &str) -> Vec<String> {
    let mut versions = Vec::new();
    for raw_line in changelog.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("## [")
            && let Some((ver, _)) = rest.split_once(']')
        {
            let trimmed = ver.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("unreleased") {
                versions.push(trimmed.to_string());
            }
        }
    }
    versions
}

fn check_semver_compatibility(
    root: &Path,
    pkg_version: &str,
    expected_tag: Option<&str>,
) -> Result<(), String> {
    let changelog = read_text(&root.join("CHANGELOG.md"))?;
    let released_versions = extract_released_versions(&changelog);
    let latest_released = released_versions.first().cloned();

    if let Some(tag) = expected_tag {
        let tag_ver = tag.strip_prefix('v').unwrap_or(tag);
        if let Some(prev) = released_versions.iter().find(|v| v.as_str() != tag_ver) {
            let new_ver = parse_semver(tag_ver)?;
            let prev_ver = parse_semver(prev)?;
            if new_ver <= prev_ver {
                return Err(format!(
                    "release tag `{tag}` ({tag_ver}) must be strictly greater than previous release `{prev}` in CHANGELOG.md"
                ));
            }
        }
    }

    if command_succeeds(root, "cargo", &["semver-checks", "--version"]) {
        if expected_tag.is_some() || Some(pkg_version) != latest_released.as_deref() {
            crate::run_cmd(
                root,
                "cargo",
                &[
                    "semver-checks",
                    "check-release",
                    "--workspace",
                    "--exclude",
                    "xtask",
                ],
            )?;
        } else {
            let status = Command::new("cargo")
                .args([
                    "semver-checks",
                    "check-release",
                    "--workspace",
                    "--exclude",
                    "xtask",
                ])
                .current_dir(root)
                .status()
                .map_err(|err| format!("failed spawning `cargo semver-checks`: {err}"))?;
            if status.success() {
                let _ = writeln!(
                    io::stdout(),
                    "xtask release-check: SemVer check: public API is patch-compatible with v{pkg_version}."
                );
            } else {
                let _ = writeln!(
                    io::stdout(),
                    "xtask release-check: SemVer note: breaking public API changes detected since v{pkg_version}; next release tag MUST bump minor/major version (e.g. v0.2.0)."
                );
            }
        }
    } else {
        let _ = writeln!(
            io::stdout(),
            "xtask release-check: note: `cargo-semver-checks` not installed locally; install via `cargo install cargo-semver-checks --locked` to run automated SemVer public API checks."
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        build_fuzz_smoke_args, check_built_docs_html_parity, check_cargo_and_version_parity,
        check_crate_readme_version_parity, check_defensive_js, check_docs_navigation,
        check_fuzz_manifest_parity, check_single_built_doc_html, check_site_html_hygiene,
        check_site_source_html_hygiene, check_site_source_hygiene, create_scratch_dir,
        extract_fuzz_bin_targets, extract_json_string_fields, extract_markdown_targets,
        extract_released_versions, extract_rules_md_table_ids, extract_section_value,
        extract_workspace_internal_versions, parse_release_tag_arg, parse_semver,
        prepare_scratch_fuzz_target_dir, resolve_cargo_target_dir, resolve_docs_relative_target,
        validate_semver_tag,
    };
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};

    #[test]
    fn parses_valid_and_missing_tag_args() -> Result<(), String> {
        assert_eq!(parse_release_tag_arg(&[])?, None);
        assert_eq!(
            parse_release_tag_arg(&["--tag".to_string(), "v0.2.0".to_string()])?,
            Some("v0.2.0".to_string())
        );
        assert!(parse_release_tag_arg(&["--tag".to_string(), "0.2.0".to_string()]).is_err());
        assert!(parse_release_tag_arg(&["--unknown".to_string()]).is_err());
        Ok(())
    }

    #[test]
    fn extracts_workspace_package_and_dependency_versions() {
        let sample = r#"
[workspace.package]
version = "0.2.0"
rust-version = "1.90"

[workspace.dependencies]
uirapia-core = { path = "crates/uirapia-core", version = "0.2.0" }
serde = "1.0.230"
"#;
        assert_eq!(
            extract_section_value(sample, "[workspace.package]", "version").as_deref(),
            Some("0.2.0")
        );
        assert_eq!(
            extract_section_value(sample, "[workspace.package]", "rust-version").as_deref(),
            Some("1.90")
        );
        assert_eq!(
            extract_workspace_internal_versions(sample),
            vec![("uirapia-core".to_string(), "0.2.0".to_string())]
        );
    }

    #[test]
    fn extracts_fuzz_targets_and_checks_semver_progression() -> Result<(), String> {
        let fuzz_toml = r#"
[package]
name = "uirapia-fuzz"
rust-version = "1.90"

[[bin]]
name = "fuzz_core_text_and_paths"
path = "fuzz_targets/fuzz_core_text_and_paths.rs"

[[bin]]
name = "fuzz_iac_and_oci"
path = "fuzz_targets/fuzz_iac_and_oci.rs"
"#;
        assert_eq!(
            extract_fuzz_bin_targets(fuzz_toml),
            vec![
                "fuzz_core_text_and_paths".to_string(),
                "fuzz_iac_and_oci".to_string(),
            ]
        );

        let changelog = "## [Unreleased]\n\n## [0.2.0] - 2026-12-12\n\n## [0.1.0] - 2026-12-06\n";
        assert_eq!(
            extract_released_versions(changelog),
            vec!["0.2.0".to_string(), "0.1.0".to_string()]
        );
        assert!(parse_semver("0.2.0")? > parse_semver("0.1.0")?);
        assert!(parse_semver("0.1.0")? <= parse_semver("0.1.0")?);
        Ok(())
    }

    #[test]
    fn validates_strict_semver_tags_precedence_and_target_dir() -> Result<(), String> {
        for valid in ["v0.4.0", "v0.4.0-rc.1", "v0.4.0-alpha.0", "v1.2.3-beta-1.2"] {
            assert_eq!(validate_semver_tag(valid)?, valid);
        }
        for invalid in [
            "0.4.0",
            "v0.4.0-a/b",
            "v0.4.0-../evil",
            "v0.4.0-rc..1",
            "v0.4.0-",
            "v0.4.0-rc.01",
            "v01.2.3",
            "v0.4.0+meta",
            "v0.4.0\\x",
        ] {
            assert!(
                validate_semver_tag(invalid).is_err(),
                "expected rejection for `{invalid}`"
            );
        }

        let ordered = [
            "0.4.0-alpha",
            "0.4.0-alpha.1",
            "0.4.0-beta.2",
            "0.4.0-beta.10",
            "0.4.0-rc.1",
            "0.4.0",
            "0.4.1",
        ];
        for pair in ordered.windows(2) {
            if let [lhs, rhs] = pair {
                assert!(parse_semver(lhs)? < parse_semver(rhs)?, "{lhs} < {rhs}");
            }
        }

        let root = Path::new("/repo");
        assert_eq!(resolve_cargo_target_dir(root, None), root.join("target"));
        assert_eq!(
            resolve_cargo_target_dir(root, Some(OsStr::new(""))),
            root.join("target")
        );
        assert_eq!(
            resolve_cargo_target_dir(root, Some(OsStr::new("custom-target"))),
            root.join("custom-target")
        );
        assert_eq!(
            resolve_cargo_target_dir(root, Some(OsStr::new("/abs/target"))),
            PathBuf::from("/abs/target")
        );
        Ok(())
    }

    #[test]
    fn extracts_relative_markdown_targets_and_json_fields() -> Result<(), String> {
        let md = "- [CLI](reference/cli.md#flags)\n- [Chart](../assets/benchmark-throughput-memory.svg)\n- [Workflow](../../.github/workflows/release.yml)\n- [External](https://example.com/a.md)\n- [Parent](../reference/rules.md)\n```md\n[Ignored](missing.md)\n```\n";
        assert_eq!(
            extract_markdown_targets(md),
            vec![
                "reference/cli.md".to_string(),
                "../assets/benchmark-throughput-memory.svg".to_string(),
                "../../.github/workflows/release.yml".to_string(),
                "../reference/rules.md".to_string(),
            ]
        );
        assert_eq!(
            resolve_docs_relative_target("explanation/roadmap.md", "../reference/releases.md")?,
            PathBuf::from("reference/releases.md")
        );
        assert_eq!(
            resolve_docs_relative_target(
                "explanation/benchmarks-and-comparison.md",
                "../assets/benchmark-throughput-memory.svg"
            )?,
            PathBuf::from("assets/benchmark-throughput-memory.svg")
        );
        assert!(
            resolve_docs_relative_target("explanation/roadmap.md", "../../SECURITY.md").is_err()
        );
        assert!(
            resolve_docs_relative_target(
                "adr/0013-sumex-osxcross-macos-release-builds.md",
                "../../.github/workflows/release.yml"
            )
            .is_err()
        );

        let rules_md =
            "| `UIRAPIA-PY-001` | Python | `high` |\n| `UIRAPIA-SCA-001` | All | `high` |\n";
        let table_ids = extract_rules_md_table_ids(rules_md);
        assert!(table_ids.contains("UIRAPIA-PY-001"));
        assert!(table_ids.contains("UIRAPIA-SCA-001"));
        assert_eq!(table_ids.len(), 2);

        let json = r#"[{"id": "UIRAPIA-PY-001", "path": "testdata/corpus/python/unsafe.py"}]"#;
        assert_eq!(
            extract_json_string_fields(json, "id"),
            vec!["UIRAPIA-PY-001".to_string()]
        );
        assert_eq!(
            extract_json_string_fields(json, "path"),
            vec!["testdata/corpus/python/unsafe.py".to_string()]
        );
        Ok(())
    }

    #[test]
    fn checks_site_and_built_docs_html_parity() -> Result<(), String> {
        let good_index = r#"<meta property="og:url" content="https://fike.github.io/uirapia/"><table class="data-table"><caption id="c">Cap</caption></table><dialog><h2>Title</h2></dialog><code id="code-a">uirapia scan .</code>"#;
        let good_404 = r##"<meta name="robots" content="noindex"><a class="skip-link" href="#main-content">Skip</a><link href="/uirapia/styles/main.css"><main id="main-content"></main>"##;
        let good_docs_404 = r#"<head><base href="/uirapia/docs/"></head>"#;
        let good_css = ":root { --mono-font: var(--uirapia-font-mono); }";
        check_site_html_hygiene(good_index, good_404, good_docs_404, good_css)?;
        assert!(
            check_site_html_hygiene(
                good_index,
                r#"<link href="./styles/main.css">"#,
                good_docs_404,
                good_css
            )
            .is_err()
        );
        assert!(
            check_site_html_hygiene(
                r#"<code id="code-a"><span class="code-ok">fake</span></code>"#,
                good_404,
                good_docs_404,
                good_css
            )
            .is_err()
        );
        let good_book_toml = "description = \"Docs\"\nsite-url = \"/uirapia/docs/\"\nedit-url-template = \"https://github.com/fike/uirapia/edit/main/site/mdbook/{path}\"\n";
        check_site_source_html_hygiene(good_index, good_404, good_css, good_book_toml)?;
        assert!(
            check_site_source_html_hygiene(
                good_index,
                good_404,
                good_css,
                "title = \"Missing site-url\""
            )
            .is_err()
        );
        assert!(
            check_site_source_html_hygiene(
                good_index,
                good_404,
                good_css,
                "description = \"Docs\"\nsite-url = \"/uirapia/docs/\"\nedit-url-template = \"https://github.com/fike/uirapia/edit/main/docs/{path}\"\n"
            )
            .is_err()
        );
        let tmp_docs = std::env::temp_dir().join(format!("uirapia-rc-docs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_docs);
        std::fs::create_dir_all(tmp_docs.join("docs")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(tmp_docs.join("dist")).map_err(|e| e.to_string())?;
        let docs_src = tmp_docs.join("docs");
        let dist_dir = tmp_docs.join("dist");
        std::fs::write(docs_src.join("README.md"), "# Hub\n").map_err(|e| e.to_string())?;
        let html_path = dist_dir.join("index.html");
        let valid_built = "<link rel=\"preload\" href=\"../assets/fonts/work-sans-latin.woff2\" as=\"font\"><a class=\"uirapia-skip-link\" href=\"#main-content\">Skip</a><a class=\"uirapia-home-link\" href=\"../\">Home</a><a href=\"https://github.com/fike/uirapia/edit/main/docs/README.md\" rel=\"edit\">Edit</a><h1>Hub</h1>";
        assert_eq!(
            check_single_built_doc_html(&docs_src, &html_path, valid_built)?,
            1
        );
        assert!(
            check_single_built_doc_html(
                &docs_src,
                &html_path,
                "<link rel=\"stylesheet\" href=\"../fonts/fonts-9644e21d.css\">"
            )
            .is_err()
        );
        assert!(
            check_single_built_doc_html(
                &docs_src,
                &html_path,
                "<link rel=\"stylesheet\" href=\"fonts/fonts.css\">"
            )
            .is_err()
        );
        assert!(
            check_single_built_doc_html(
                &docs_src,
                &html_path,
                "<code class=\"language-mermaid\">flowchart LR</code>"
            )
            .is_err()
        );
        assert!(
            check_single_built_doc_html(
                &docs_src,
                &html_path,
                "<a href=\"https://github.com/fike/uirapia/edit/main/docs/../../docs/README.md\" rel=\"edit\">Edit</a>"
            )
            .is_err()
        );
        std::fs::write(
            &html_path,
            "<a class=\"uirapia-skip-link\" href=\"#main-content\">Skip</a><a class=\"uirapia-home-link\" href=\"../\">Home</a><h1>Hub</h1>",
        )
        .map_err(|e| e.to_string())?;
        assert!(check_built_docs_html_parity(&tmp_docs, &dist_dir).is_err());
        std::fs::write(&html_path, valid_built).map_err(|e| e.to_string())?;
        check_built_docs_html_parity(&tmp_docs, &dist_dir)?;
        let _ = std::fs::remove_dir_all(&tmp_docs);
        Ok(())
    }

    #[test]
    fn checks_built_docs_edit_links_for_v04_and_v05() -> Result<(), String> {
        let scratch = create_scratch_dir("uirapia-rc-edit")?;
        let tmp_docs = scratch.path();
        write_rel(tmp_docs, "docs/README.md", "# Hub\n")?;
        let docs_src = tmp_docs.join("docs");
        let html_path = tmp_docs.join("index.html");
        let v04_valid = "<a class=\"uirapia-skip-link\" href=\"#main-content\">Skip</a><a class=\"uirapia-home-link\" href=\"../\">Home</a><a href=\"https://github.com/fike/uirapia/edit/main/docs/README.md\" title=\"Suggest an edit\" aria-label=\"Suggest an edit\">Edit</a><h1>Hub</h1>";
        assert_eq!(
            check_single_built_doc_html(&docs_src, &html_path, v04_valid)?,
            1
        );
        let both_attrs = "<a class=\"uirapia-skip-link\" href=\"#main-content\">Skip</a><a class=\"uirapia-home-link\" href=\"../\">Home</a><a href=\"https://github.com/fike/uirapia/edit/main/docs/README.md\" title=\"Suggest an edit\" rel=\"edit\">Edit</a><h1>Hub</h1>";
        assert_eq!(
            check_single_built_doc_html(&docs_src, &html_path, both_attrs)?,
            1
        );
        assert!(
            check_single_built_doc_html(
                &docs_src,
                &html_path,
                "<a href=\"https://github.com/fike/uirapia/edit/main/docs/../../docs/README.md\" title=\"Suggest an edit\">Edit</a>"
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn release_binary_budget_enforces_warn_and_hard_cap() {
        use super::{
            BinarySizeVerdict, MAX_RELEASE_BINARY_BYTES, WARN_RELEASE_BINARY_BYTES,
            check_release_binary_budget,
        };
        use std::path::Path;

        let bin = Path::new("target/release/uirapia");
        assert!(check_release_binary_budget(bin, 0).is_err());
        assert_eq!(
            check_release_binary_budget(bin, WARN_RELEASE_BINARY_BYTES - 1),
            Ok(BinarySizeVerdict::Ok)
        );
        assert_eq!(
            check_release_binary_budget(bin, WARN_RELEASE_BINARY_BYTES),
            Ok(BinarySizeVerdict::Warn)
        );
        assert_eq!(
            check_release_binary_budget(bin, MAX_RELEASE_BINARY_BYTES - 1),
            Ok(BinarySizeVerdict::Warn)
        );
        assert!(check_release_binary_budget(bin, MAX_RELEASE_BINARY_BYTES).is_err());
    }

    fn write_rel(root: &Path, rel: &str, body: &str) -> Result<(), String> {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(&full, body).map_err(|e| e.to_string())
    }

    #[test]
    fn check_cargo_and_version_parity_covers_untagged_tagged_and_failures() -> Result<(), String> {
        let scratch = create_scratch_dir("uirapia-rc-cargo")?;
        let root = scratch.path();
        let cargo_ok = "[workspace.package]\nversion = \"0.4.0\"\nrust-version = \"1.90\"\n\n[workspace.dependencies]\nuirapia-core = { path = \"crates/uirapia-core\", version = \"0.4.0\" }\n";
        write_rel(root, "Cargo.toml", cargo_ok)?;
        write_rel(root, "README.md", "Requires Rust `1.90+`\n")?;
        write_rel(
            root,
            "CHANGELOG.md",
            "## [Unreleased]\n\n## [0.4.0] - 2026-12-26\n",
        )?;
        write_rel(
            root,
            "changelog.d/README.md",
            "<!-- SPDX-License-Identifier: Apache-2.0 -->\n# fragments\n",
        )?;
        write_rel(
            root,
            "crates/uirapia-core/README.md",
            "```toml\n[dependencies]\nuirapia-core = \"0.4\"\n```\n",
        )?;
        write_rel(root, "docs/reference/releases.md", "Release `v0.4.0`\n")?;
        write_rel(
            root,
            "site/index.html",
            "<span class=\"logo-version\">v0.4.0</span>",
        )?;
        write_rel(
            root,
            "site/404.html",
            "<span class=\"logo-version\">v0.4.0</span>",
        )?;

        assert_eq!(
            check_cargo_and_version_parity(root, None)?,
            ("0.4.0".to_string(), "1.90".to_string())
        );
        assert_eq!(
            check_cargo_and_version_parity(root, Some("v0.4.0"))?,
            ("0.4.0".to_string(), "1.90".to_string())
        );

        write_rel(
            root,
            "changelog.d/1.added.md",
            "<!-- SPDX-License-Identifier: Apache-2.0 -->\n- Added thing (`#1`).\n",
        )?;
        assert!(check_cargo_and_version_parity(root, Some("v0.4.0")).is_err());
        let _ = std::fs::remove_file(root.join("changelog.d/1.added.md"));

        write_rel(
            root,
            "crates/uirapia-core/README.md",
            "```toml\n[dependencies]\nuirapia-core = \"0.3\"\n```\n",
        )?;
        assert!(check_cargo_and_version_parity(root, Some("v0.4.0")).is_err());
        write_rel(
            root,
            "crates/uirapia-core/README.md",
            "```toml\n[dependencies]\nuirapia-core = \"0.4\"\n```\n",
        )?;

        write_rel(root, "README.md", "Rust `1.88+`\n")?;
        assert!(check_cargo_and_version_parity(root, None).is_err());
        write_rel(root, "README.md", "Requires Rust `1.90+`\n")?;

        write_rel(
            root,
            "Cargo.toml",
            "[workspace.package]\nversion = \"0.4.0\"\nrust-version = \"1.90\"\n\n[workspace.dependencies]\nuirapia-core = { path = \"crates/uirapia-core\", version = \"0.3.0\" }\n",
        )?;
        assert!(check_cargo_and_version_parity(root, None).is_err());
        write_rel(root, "Cargo.toml", cargo_ok)?;

        write_rel(root, "CHANGELOG.md", "## [0.4.0]\n")?;
        assert!(check_cargo_and_version_parity(root, None).is_err());
        write_rel(root, "CHANGELOG.md", "## [Unreleased]\n\n## [0.4.0]\n")?;

        write_rel(root, "docs/reference/releases.md", "none\n")?;
        assert!(check_cargo_and_version_parity(root, Some("v0.4.0")).is_err());
        write_rel(root, "docs/reference/releases.md", "Release `v0.4.0`\n")?;

        write_rel(
            root,
            "site/404.html",
            "<span class=\"logo-version\">v0.3.0</span>",
        )?;
        assert!(check_cargo_and_version_parity(root, Some("v0.4.0")).is_err());
        Ok(())
    }

    #[test]
    fn check_crate_readme_version_parity_validates_minor_deps_and_sarif_snippet()
    -> Result<(), String> {
        let scratch = create_scratch_dir("uirapia-rc-crate-readmes")?;
        let root = scratch.path();
        let crates = vec![
            ("uirapia-core".to_string(), "0.4.0".to_string()),
            ("uirapia-sast".to_string(), "0.4.0".to_string()),
            ("uirapia-sarif".to_string(), "0.4.0".to_string()),
        ];

        assert!(check_crate_readme_version_parity(root, "not-semver", &crates).is_err());
        assert!(check_crate_readme_version_parity(root, "0.4.0", &crates).is_err());

        let core_ok = "```toml\n[dependencies]\nuirapia-core = \"0.4\"\n```\n";
        let sast_ok = "```toml\n[dependencies]\nuirapia-sast = \"0.4\"\nuirapia-core = \"0.4\"\nserde = \"1.0\"\n```\n";
        let sarif_ok = "```toml\n[dependencies]\nuirapia-sarif = \"0.4\"\nuirapia-core = \"0.4\"\n```\nlet log = findings_to_sarif(&[], &[], \"0.4.0\");\n";
        write_rel(root, "crates/uirapia-core/README.md", core_ok)?;
        write_rel(root, "crates/uirapia-sast/README.md", sast_ok)?;
        write_rel(root, "crates/uirapia-sarif/README.md", sarif_ok)?;
        check_crate_readme_version_parity(root, "0.4.0", &crates)?;

        write_rel(root, "crates/uirapia-core/README.md", "# missing dep\n")?;
        assert!(check_crate_readme_version_parity(root, "0.4.0", &crates).is_err());
        write_rel(root, "crates/uirapia-core/README.md", core_ok)?;

        write_rel(
            root,
            "crates/uirapia-sast/README.md",
            "```toml\n[dependencies]\nuirapia-sast = \"0.4\"\nuirapia-core = \"0.3\"\n```\n",
        )?;
        let dep_err = check_crate_readme_version_parity(root, "0.4.0", &crates)
            .err()
            .unwrap_or_default();
        assert!(dep_err.contains("uirapia-core"), "got: {dep_err}");
        assert!(dep_err.contains("0.3"), "got: {dep_err}");
        assert!(dep_err.contains("0.4"), "got: {dep_err}");
        write_rel(root, "crates/uirapia-sast/README.md", sast_ok)?;

        write_rel(
            root,
            "crates/uirapia-sarif/README.md",
            "```toml\n[dependencies]\nuirapia-sarif = \"0.4\"\nuirapia-core = \"0.4\"\n```\nlet log = findings_to_sarif(&[], &[], \"0.3.0\");\n",
        )?;
        let sarif_err = check_crate_readme_version_parity(root, "0.4.0", &crates)
            .err()
            .unwrap_or_default();
        assert!(sarif_err.contains("findings_to_sarif"), "got: {sarif_err}");
        assert!(sarif_err.contains("0.3.0"), "got: {sarif_err}");
        assert!(sarif_err.contains("0.4.0"), "got: {sarif_err}");
        Ok(())
    }

    #[test]
    fn scratch_fuzz_corpus_copies_seeds_builds_args_and_cleans_up() -> Result<(), String> {
        let root_guard = create_scratch_dir("uirapia-rc-fuzz-root")?;
        let scratch_guard = create_scratch_dir("uirapia-rc-fuzz-scratch")?;
        let root = root_guard.path();
        let scratch = scratch_guard.path();
        assert_ne!(root, scratch);

        for bad_target in ["", "../escape", "a/b", "a\\b"] {
            assert!(
                prepare_scratch_fuzz_target_dir(root, scratch, bad_target).is_err(),
                "expected rejection for `{bad_target}`"
            );
        }

        write_rel(root, "fuzz/corpus/fuzz_a/seed1", "alpha")?;
        write_rel(root, "fuzz/corpus/fuzz_a/sub/seed2", "beta")?;
        let (corpus_a, artifacts_a) = prepare_scratch_fuzz_target_dir(root, scratch, "fuzz_a")?;
        assert_eq!(
            std::fs::read_to_string(corpus_a.join("seed1")).map_err(|e| e.to_string())?,
            "alpha"
        );
        assert_eq!(
            std::fs::read_to_string(corpus_a.join("sub/seed2")).map_err(|e| e.to_string())?,
            "beta"
        );
        assert!(artifacts_a.is_dir());
        assert!(
            std::fs::read_dir(&artifacts_a)
                .map_err(|e| e.to_string())?
                .next()
                .is_none()
        );
        assert_eq!(
            std::fs::read_to_string(root.join("fuzz/corpus/fuzz_a/seed1"))
                .map_err(|e| e.to_string())?,
            "alpha"
        );

        let (corpus_b, artifacts_b) = prepare_scratch_fuzz_target_dir(root, scratch, "fuzz_b")?;
        assert!(corpus_b.is_dir());
        assert!(artifacts_b.is_dir());
        assert!(
            std::fs::read_dir(&corpus_b)
                .map_err(|e| e.to_string())?
                .next()
                .is_none()
        );

        let args = build_fuzz_smoke_args("fuzz_a", &corpus_a, &artifacts_a);
        assert_eq!(
            args,
            vec![
                "+nightly".to_string(),
                "fuzz".to_string(),
                "run".to_string(),
                "fuzz_a".to_string(),
                corpus_a.display().to_string(),
                "--".to_string(),
                "-runs=1000".to_string(),
                "-max_total_time=3".to_string(),
                "-rss_limit_mb=2048".to_string(),
                format!("-artifact_prefix={}/", artifacts_a.display()),
            ]
        );

        let dropped_path = scratch.to_path_buf();
        assert!(dropped_path.is_dir());
        drop(scratch_guard);
        assert!(!dropped_path.exists());
        Ok(())
    }

    #[test]
    fn check_docs_navigation_covers_valid_missing_links_and_readme_guard() -> Result<(), String> {
        let scratch = create_scratch_dir("uirapia-rc-nav")?;
        let root = scratch.path();
        write_rel(root, "docs/README.md", "- [CLI](reference/cli.md)\n")?;
        write_rel(
            root,
            "docs/SUMMARY.md",
            "- [Hub](README.md)\n- [CLI](reference/cli.md)\n",
        )?;
        write_rel(root, "docs/reference/cli.md", "# CLI\n")?;
        check_docs_navigation(root)?;

        write_rel(root, "docs/reference/extra.md", "# Extra\n")?;
        assert!(check_docs_navigation(root).is_err());
        let _ = std::fs::remove_file(root.join("docs/reference/extra.md"));

        write_rel(root, "docs/reference/cli.md", "[Back](../README.md)\n")?;
        assert!(
            check_docs_navigation(root)
                .err()
                .is_some_and(|e| e.contains("renders README.md as index.html"))
        );

        write_rel(root, "docs/reference/cli.md", "[Gone](missing.md)\n")?;
        assert!(
            check_docs_navigation(root)
                .err()
                .is_some_and(|e| e.contains("missing documentation file"))
        );

        write_rel(root, "docs/reference/cli.md", "[Abs](/etc/passwd)\n")?;
        assert!(
            check_docs_navigation(root)
                .err()
                .is_some_and(|e| e.contains("absolute path"))
        );

        write_rel(root, "docs/reference/cli.md", "[Out](../../outside.md)\n")?;
        assert!(
            check_docs_navigation(root)
                .err()
                .is_some_and(|e| e.contains("outside `docs/`"))
        );
        Ok(())
    }

    #[test]
    fn check_defensive_js_site_source_hygiene_and_fuzz_manifest_parity() -> Result<(), String> {
        let scratch = create_scratch_dir("uirapia-rc-hygiene")?;
        let root = scratch.path();
        write_rel(root, "site/scripts/main.js", "console.log('ok');\n")?;
        check_defensive_js(root)?;

        for bad_js in [
            "el.innerHTML = x;",
            "eval('1');",
            "const u = 'https://cdn.example';",
            "const p = 'pkg@latest';",
        ] {
            write_rel(root, "site/scripts/main.js", bad_js)?;
            assert!(
                check_defensive_js(root).is_err(),
                "expected ban for {bad_js}"
            );
        }

        write_rel(
            root,
            "site/index.html",
            r#"<meta property="og:url" content="https://x/"><table class="data-table"><caption id="c">C</caption></table><dialog><h2>T</h2></dialog><code id="code-1">uirapia scan .</code>"#,
        )?;
        write_rel(
            root,
            "site/404.html",
            r##"<meta name="robots" content="noindex"><a class="skip-link" href="#main-content">Skip</a><main id="main-content"></main>"##,
        )?;
        write_rel(
            root,
            "site/mdbook/theme/uirapia-book.css",
            ":root { --mono-font: monospace; }\n",
        )?;
        write_rel(
            root,
            "site/mdbook/book.toml",
            "description = \"Docs\"\nsite-url = \"/uirapia/docs/\"\nedit-url-template = \"https://github.com/fike/uirapia/edit/main/site/mdbook/{path}\"\n",
        )?;
        check_site_source_hygiene(root)?;

        write_rel(
            root,
            "site/index.html",
            r#"<meta property="og:url" content="https://x/"><table class="data-table"></table><dialog><h1>Bad</h1></dialog>"#,
        )?;
        assert!(check_site_source_hygiene(root).is_err());
        Ok(())
    }

    #[test]
    fn check_fuzz_manifest_and_workflow_parity() -> Result<(), String> {
        let scratch = create_scratch_dir("uirapia-rc-fuzz-parity")?;
        let root = scratch.path();
        let mut fuzz_toml = String::from("[package]\nrust-version = \"1.90\"\n");
        let mut matrix_yml =
            String::from("jobs:\n  smoke-fuzz:\n    strategy:\n      matrix:\n        target:\n");
        let mut names = Vec::new();
        for i in 0..6 {
            use std::fmt::Write as _;
            let name = format!("f{i}");
            let _ = write!(fuzz_toml, "[[bin]]\nname = \"{name}\"\n");
            let _ = writeln!(matrix_yml, "          - {name}");
            names.push(name);
        }
        let fuzz_yml_ok = format!(
            "{matrix_yml}    steps:\n      - with:\n          toolchain: nightly-2026-12-28\n      - run: |\n          case \"$FUZZ_TARGET\" in\n            {})\n              ;;\n          esac\n",
            names.join("|")
        );
        write_rel(root, "fuzz/Cargo.toml", &fuzz_toml)?;
        assert!(check_fuzz_manifest_parity(root, "1.90").is_err());

        write_rel(root, ".github/workflows/fuzz.yml", &fuzz_yml_ok)?;
        assert_eq!(check_fuzz_manifest_parity(root, "1.90")?.len(), 6);
        assert!(check_fuzz_manifest_parity(root, "1.89").is_err());

        let floating_nightly =
            fuzz_yml_ok.replace("toolchain: nightly-2026-12-28", "toolchain: nightly");
        write_rel(root, ".github/workflows/fuzz.yml", &floating_nightly)?;
        assert!(
            check_fuzz_manifest_parity(root, "1.90")
                .err()
                .is_some_and(|e| e.contains("nightly-YYYY-MM-DD"))
        );

        let missing_toolchain =
            fuzz_yml_ok.replace("          toolchain: nightly-2026-12-28\n", "");
        write_rel(root, ".github/workflows/fuzz.yml", &missing_toolchain)?;
        assert!(
            check_fuzz_manifest_parity(root, "1.90")
                .err()
                .is_some_and(|e| e.contains("missing pinned"))
        );

        let missing_matrix = fuzz_yml_ok.replace("          - f5\n", "");
        write_rel(root, ".github/workflows/fuzz.yml", &missing_matrix)?;
        assert!(
            check_fuzz_manifest_parity(root, "1.90")
                .err()
                .is_some_and(|e| e.contains("missing: [f5]"))
        );

        let extra_matrix = fuzz_yml_ok.replace(
            "          - f5\n",
            "          - f5\n          - f_phantom\n",
        );
        write_rel(root, ".github/workflows/fuzz.yml", &extra_matrix)?;
        assert!(
            check_fuzz_manifest_parity(root, "1.90")
                .err()
                .is_some_and(|e| e.contains("extra: [f_phantom]"))
        );

        let case_drift = fuzz_yml_ok.replace("|f5)", ")");
        write_rel(root, ".github/workflows/fuzz.yml", &case_drift)?;
        assert!(
            check_fuzz_manifest_parity(root, "1.90")
                .err()
                .is_some_and(|e| e.contains("case \"$FUZZ_TARGET\""))
        );

        write_rel(root, ".github/workflows/fuzz.yml", &fuzz_yml_ok)?;
        let dup_toml = format!("{fuzz_toml}[[bin]]\nname = \"f0\"\n");
        write_rel(root, "fuzz/Cargo.toml", &dup_toml)?;
        assert!(
            check_fuzz_manifest_parity(root, "1.90")
                .err()
                .is_some_and(|e| e.contains("duplicate"))
        );

        write_rel(
            root,
            "fuzz/Cargo.toml",
            "[package]\nrust-version = \"1.90\"\n[[bin]]\nname = \"only_one\"\n",
        )?;
        assert!(check_fuzz_manifest_parity(root, "1.90").is_err());
        Ok(())
    }

    #[test]
    fn check_binary_size_cli_helper_and_nightly_date_guard() -> Result<(), String> {
        use super::{
            MAX_RELEASE_BINARY_BYTES, format_mib_parts, is_dated_nightly_toolchain,
            run_check_binary_size,
        };

        assert_eq!(format_mib_parts(0), (0, 0));
        assert_eq!(format_mib_parts(18 * 1024 * 1024 + 512 * 1024), (18, 50));
        assert_eq!(format_mib_parts(MAX_RELEASE_BINARY_BYTES), (20, 0));

        assert!(is_dated_nightly_toolchain("nightly-2026-12-28"));
        assert!(!is_dated_nightly_toolchain("nightly"));
        assert!(!is_dated_nightly_toolchain("nightly-2026-12"));
        assert!(!is_dated_nightly_toolchain("nightly-2026-12-2x"));
        assert!(!is_dated_nightly_toolchain("1.90.0"));

        let scratch = create_scratch_dir("uirapia-rc-bin-size")?;
        let root = scratch.path();
        write_rel(root, "bin-ok", "abcd")?;
        write_rel(root, "bin-ok-2", "efgh")?;
        write_rel(root, "bin-empty", "")?;

        assert!(run_check_binary_size(root, &["check-binary-size".to_string()]).is_err());
        assert!(
            run_check_binary_size(
                root,
                &["check-binary-size".to_string(), "missing".to_string()]
            )
            .is_err()
        );
        assert!(
            run_check_binary_size(
                root,
                &["check-binary-size".to_string(), "bin-empty".to_string()]
            )
            .is_err()
        );
        assert!(
            run_check_binary_size(root, &["check-binary-size".to_string(), ".".to_string()])
                .is_err()
        );
        assert!(
            run_check_binary_size(
                root,
                &[
                    "check-binary-size".to_string(),
                    "--build".to_string(),
                    "bin-ok".to_string(),
                ]
            )
            .is_err()
        );
        assert!(
            run_check_binary_size(
                root,
                &["check-binary-size".to_string(), "--unknown".to_string()]
            )
            .is_err()
        );
        run_check_binary_size(
            root,
            &[
                "check-binary-size".to_string(),
                "bin-ok".to_string(),
                root.join("bin-ok-2").display().to_string(),
            ],
        )?;
        Ok(())
    }

    #[test]
    fn check_msrv_helper_normalizes_and_enforces_missing_toolchain() -> Result<(), String> {
        use super::{normalize_msrv_toolchain, run_check_msrv};

        assert_eq!(normalize_msrv_toolchain("1.90")?, "1.90.0");
        assert_eq!(normalize_msrv_toolchain("1.90.2")?, "1.90.2");
        assert!(normalize_msrv_toolchain("").is_err());
        assert!(normalize_msrv_toolchain("1").is_err());
        assert!(normalize_msrv_toolchain("1.90.0.1").is_err());
        assert!(normalize_msrv_toolchain("1.90-beta").is_err());

        let scratch = create_scratch_dir("uirapia-rc-msrv")?;
        let root = scratch.path();
        write_rel(
            root,
            "Cargo.toml",
            "[workspace.package]\nrust-version = \"0.0.1\"\n",
        )?;

        assert!(run_check_msrv(root, &["check-msrv".to_string(), "--bad".to_string()]).is_err());
        run_check_msrv(root, &["check-msrv".to_string()])?;
        assert!(
            run_check_msrv(root, &["check-msrv".to_string(), "--require".to_string()])
                .err()
                .is_some_and(|e| e.contains("0.0.1"))
        );
        Ok(())
    }

    #[test]
    fn check_tag_cli_helper_validates_format_and_workspace_parity() -> Result<(), String> {
        use super::run_check_tag;

        let scratch = create_scratch_dir("uirapia-rc-check-tag")?;
        let root = scratch.path();
        write_rel(
            root,
            "Cargo.toml",
            "[workspace.package]\nversion = \"0.4.0\"\n",
        )?;

        assert!(run_check_tag(root, &["check-tag".to_string()]).is_err());
        assert!(run_check_tag(root, &["check-tag".to_string(), "0.4.0".to_string()]).is_err());
        assert!(
            run_check_tag(
                root,
                &[
                    "check-tag".to_string(),
                    "--bogus".to_string(),
                    "v0.4.0".to_string()
                ]
            )
            .is_err()
        );
        assert!(
            run_check_tag(
                root,
                &[
                    "check-tag".to_string(),
                    "v0.4.0".to_string(),
                    "v0.4.1".to_string()
                ]
            )
            .is_err()
        );
        run_check_tag(root, &["check-tag".to_string(), "v0.4.0-rc.1".to_string()])?;
        run_check_tag(
            root,
            &[
                "check-tag".to_string(),
                "v0.4.0".to_string(),
                "--match-workspace".to_string(),
            ],
        )?;
        run_check_tag(
            root,
            &[
                "check-tag".to_string(),
                "--match-workspace".to_string(),
                "v0.4.0".to_string(),
            ],
        )?;
        assert!(
            run_check_tag(
                root,
                &[
                    "check-tag".to_string(),
                    "v0.4.1".to_string(),
                    "--match-workspace".to_string(),
                ]
            )
            .is_err()
        );
        Ok(())
    }
}
