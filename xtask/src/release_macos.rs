// SPDX-License-Identifier: Apache-2.0

//! Cross-compilation, packaging, verification, and GitHub Release upload for macOS
//! release archives (`aarch64-apple-darwin` and `x86_64-apple-darwin`) via `osxcross`
//! (`ADR 0013`).

use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use crate::release_check::{
    BinarySizeVerdict, MAX_RELEASE_BINARY_BYTES, WARN_RELEASE_BINARY_BYTES,
    check_release_binary_budget, extract_section_value, validate_semver_tag,
};

const DEFAULT_OSXCROSS_ROOT: &str = "/opt/osxcross";
const DEFAULT_OUT_REL: &str = "dist/macos";
const DEFAULT_DEPLOYMENT_TARGET: &str = "11.0";
const MANIFEST_FILENAME: &str = "SHA256SUMS.macos.txt";
const SIGSTORE_FILENAME: &str = "SHA256SUMS.macos.txt.sigstore.json";

const USAGE: &str = "usage: cargo xtask release-macos [--tag vX.Y.Z] [--repo <owner/name>] [--target <aarch64-apple-darwin|x86_64-apple-darwin|all>] [--osxcross-root <DIR>] [--sdk-root <DIR>] [--out-dir <DIR>] [--deployment-target <VER>] [--upload | --upload-only] [--sign] [--dry-run]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MacosTarget {
    Aarch64,
    X86_64,
}

impl MacosTarget {
    const ALL: [Self; 2] = [Self::Aarch64, Self::X86_64];

    const fn triple(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64-apple-darwin",
            Self::X86_64 => "x86_64-apple-darwin",
        }
    }

    const fn cc_env_suffix(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64_apple_darwin",
            Self::X86_64 => "x86_64_apple_darwin",
        }
    }

    const fn cargo_linker_env(self) -> &'static str {
        match self {
            Self::Aarch64 => "CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER",
            Self::X86_64 => "CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER",
        }
    }

    const fn macho_cputype(self) -> u32 {
        match self {
            Self::Aarch64 => 0x0100_000c,
            Self::X86_64 => 0x0100_0007,
        }
    }

    fn parse(raw: &str) -> Result<Vec<Self>, String> {
        match raw {
            "all" => Ok(Self::ALL.to_vec()),
            "aarch64-apple-darwin" => Ok(vec![Self::Aarch64]),
            "x86_64-apple-darwin" => Ok(vec![Self::X86_64]),
            other => Err(format!(
                "unsupported macOS target `{other}` (expected `aarch64-apple-darwin`, `x86_64-apple-darwin`, or `all`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReleaseAction {
    BuildOnly,
    BuildAndUpload,
    UploadOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReleaseMacosOptions {
    tag: Option<String>,
    repo: Option<String>,
    targets: Vec<MacosTarget>,
    osxcross_root: Option<PathBuf>,
    sdk_root: Option<PathBuf>,
    out_dir: Option<PathBuf>,
    deployment_target: String,
    action: ReleaseAction,
    sign: bool,
    dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OsxcrossTargetEnv {
    target: MacosTarget,
    bin_dir: PathBuf,
    sdk_root: PathBuf,
    cc: PathBuf,
    cxx: PathBuf,
    ar: PathBuf,
    deployment_target: String,
}

pub(crate) fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let opts = parse_args(args.get(1..).unwrap_or(&[]))?;
    let tag = resolve_release_tag(root, opts.tag.as_deref())?;
    let out_dir = resolve_confined_out_dir(root, opts.out_dir.as_deref())?;

    if opts.action == ReleaseAction::UploadOnly {
        return run_upload_only(root, &opts, &tag, &out_dir);
    }

    let osxcross_root = resolve_osxcross_root(opts.osxcross_root.as_deref());
    let sdk_root = resolve_sdk_root(opts.sdk_root.as_deref(), &osxcross_root)?;

    let mut toolchains = Vec::with_capacity(opts.targets.len());
    for &target in &opts.targets {
        let tc =
            resolve_osxcross_toolchain(target, &osxcross_root, &sdk_root, &opts.deployment_target)?;
        toolchains.push(tc);
    }

    if opts.dry_run {
        print_dry_run(&tag, &out_dir, &toolchains, &opts);
        return Ok(());
    }

    fs::create_dir_all(&out_dir)
        .map_err(|err| format!("failed creating {}: {err}", out_dir.display()))?;

    let mut packaged = Vec::with_capacity(toolchains.len());
    for tc in &toolchains {
        let archive_path = build_and_package_target(root, &tag, &out_dir, tc)?;
        packaged.push(archive_path);
    }

    let manifest_path = write_sha256_manifest(root, &out_dir, &packaged)?;
    let sigstore_path = if opts.sign {
        Some(sign_manifest_cosign(root, &manifest_path)?)
    } else {
        None
    };

    if opts.action == ReleaseAction::BuildAndUpload {
        let gh_repo = resolve_github_repo(root, opts.repo.as_deref())?;
        upload_macos_assets(
            root,
            &tag,
            gh_repo.as_deref(),
            &packaged,
            &manifest_path,
            sigstore_path.as_deref(),
        )?;
    }

    Ok(())
}

fn next_non_empty_path_arg(rest: &[String], idx: usize, flag: &str) -> Result<PathBuf, String> {
    let val = rest
        .get(idx + 1)
        .ok_or_else(|| format!("missing directory after `{flag}`"))?;
    if val.is_empty() {
        return Err(format!("`{flag}` path cannot be empty"));
    }
    Ok(PathBuf::from(val))
}

fn parse_args(rest: &[String]) -> Result<ReleaseMacosOptions, String> {
    let mut opts = ReleaseMacosOptions {
        tag: None,
        repo: None,
        targets: MacosTarget::ALL.to_vec(),
        osxcross_root: None,
        sdk_root: None,
        out_dir: None,
        deployment_target: DEFAULT_DEPLOYMENT_TARGET.to_string(),
        action: ReleaseAction::BuildOnly,
        sign: false,
        dry_run: false,
    };
    let mut saw_upload = false;
    let mut saw_upload_only = false;

    let mut idx = 0usize;
    while let Some(arg) = rest.get(idx) {
        match arg.as_str() {
            "--tag" => {
                let val = rest
                    .get(idx + 1)
                    .ok_or_else(|| "missing tag value after `--tag`".to_string())?;
                opts.tag = Some(validate_semver_tag(val)?);
                idx += 2;
            }
            "--repo" => {
                let val = rest
                    .get(idx + 1)
                    .ok_or_else(|| "missing repository slug after `--repo`".to_string())?;
                opts.repo = Some(validate_github_repo_slug(val)?);
                idx += 2;
            }
            "--target" => {
                let val = rest
                    .get(idx + 1)
                    .ok_or_else(|| "missing target triple after `--target`".to_string())?;
                opts.targets = MacosTarget::parse(val)?;
                idx += 2;
            }
            "--osxcross-root" => {
                opts.osxcross_root = Some(next_non_empty_path_arg(rest, idx, "--osxcross-root")?);
                idx += 2;
            }
            "--sdk-root" => {
                opts.sdk_root = Some(next_non_empty_path_arg(rest, idx, "--sdk-root")?);
                idx += 2;
            }
            "--out-dir" => {
                opts.out_dir = Some(next_non_empty_path_arg(rest, idx, "--out-dir")?);
                idx += 2;
            }
            "--deployment-target" => {
                let val = rest
                    .get(idx + 1)
                    .ok_or_else(|| "missing version after `--deployment-target`".to_string())?;
                validate_deployment_target(val)?;
                opts.deployment_target.clone_from(val);
                idx += 2;
            }
            "--upload" => {
                saw_upload = true;
                opts.action = ReleaseAction::BuildAndUpload;
                idx += 1;
            }
            "--upload-only" => {
                saw_upload_only = true;
                opts.action = ReleaseAction::UploadOnly;
                idx += 1;
            }
            "--sign" => {
                opts.sign = true;
                idx += 1;
            }
            "--dry-run" => {
                opts.dry_run = true;
                idx += 1;
            }
            other => {
                return Err(format!(
                    "unknown argument for `release-macos`: `{other}` ({USAGE})"
                ));
            }
        }
    }

    if saw_upload && saw_upload_only {
        return Err(format!(
            "`--upload` and `--upload-only` cannot be combined ({USAGE})"
        ));
    }

    Ok(opts)
}

fn validate_deployment_target(raw: &str) -> Result<(), String> {
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || raw.starts_with('.')
        || raw.ends_with('.')
    {
        return Err(format!(
            "invalid `--deployment-target` `{raw}` (expected numeric macOS version e.g. `11.0`)"
        ));
    }
    Ok(())
}

fn resolve_release_tag(root: &Path, explicit_tag: Option<&str>) -> Result<String, String> {
    if let Some(tag) = explicit_tag {
        return validate_semver_tag(tag);
    }
    if let Ok(env_tag) = env::var("UIRAPIA_RELEASE_TAG") {
        let trimmed = env_tag.trim();
        if !trimmed.is_empty() {
            return validate_semver_tag(trimmed);
        }
    }
    let cargo_toml = fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|err| format!("failed reading Cargo.toml: {err}"))?;
    let pkg_version = extract_section_value(&cargo_toml, "[workspace.package]", "version")
        .ok_or_else(|| "Cargo.toml missing `[workspace.package].version`".to_string())?;
    let prefixed = format!("v{pkg_version}");
    validate_semver_tag(&prefixed)
}

fn resolve_confined_out_dir(root: &Path, explicit_out: Option<&Path>) -> Result<PathBuf, String> {
    let raw = explicit_out.unwrap_or_else(|| Path::new(DEFAULT_OUT_REL));
    for comp in raw.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "`--out-dir` `{}` must not contain `..` path traversal",
                raw.display()
            ));
        }
    }

    let resolved = if raw.is_absolute() {
        if !raw.starts_with(root) {
            return Err(format!(
                "`--out-dir` `{}` must remain inside workspace root `{}`",
                raw.display(),
                root.display()
            ));
        }
        raw.to_path_buf()
    } else {
        root.join(raw)
    };

    let rel = resolved
        .strip_prefix(root)
        .map_err(|_| "failed stripping workspace root prefix from `--out-dir`".to_string())?;
    let mut cursor = root.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cursor.push(seg);
            if let Ok(meta) = fs::symlink_metadata(&cursor)
                && meta.file_type().is_symlink()
            {
                return Err(format!(
                    "`--out-dir` component `{}` is a symlink (forbidden)",
                    cursor.display()
                ));
            }
        }
    }

    Ok(resolved)
}

fn resolve_osxcross_root(explicit: Option<&Path>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir.to_path_buf();
    }
    if let Ok(env_root) = env::var("OSXCROSS_ROOT") {
        let trimmed = env_root.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from(DEFAULT_OSXCROSS_ROOT)
}

fn parse_sdk_version_key(dir_name: &str) -> Option<(Vec<u64>, String)> {
    let stem = dir_name
        .strip_prefix("MacOSX")
        .and_then(|rest| rest.strip_suffix(".sdk"))?;
    let mut nums = Vec::new();
    for part in stem.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            break;
        }
        if let Ok(val) = part.parse::<u64>() {
            nums.push(val);
        }
    }
    Some((nums, dir_name.to_string()))
}

fn resolve_sdk_root(explicit: Option<&Path>, osxcross_root: &Path) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        if !dir.is_dir() {
            return Err(format!(
                "`--sdk-root` `{}` does not exist or is not a directory",
                dir.display()
            ));
        }
        return Ok(dir.to_path_buf());
    }
    if let Ok(env_sdk) = env::var("SDKROOT") {
        let trimmed = env_sdk.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if !p.is_dir() {
                return Err(format!(
                    "`SDKROOT` `{}` does not exist or is not a directory",
                    p.display()
                ));
            }
            return Ok(p);
        }
    }

    let mut candidates: Vec<(Vec<u64>, String, PathBuf)> = Vec::new();
    for sdk_dir in [osxcross_root.join("target/SDK"), osxcross_root.join("SDK")] {
        if !sdk_dir.is_dir() {
            continue;
        }
        let entries = fs::read_dir(&sdk_dir)
            .map_err(|err| format!("failed reading {}: {err}", sdk_dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|err| err.to_string())?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if let Some((ver, full_name)) = parse_sdk_version_key(&name) {
                candidates.push((ver, full_name, path));
            }
        }
    }

    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    candidates
        .into_iter()
        .next()
        .map(|(_, _, path)| path)
        .ok_or_else(|| {
            format!(
                "no `MacOSX*.sdk` directory found under `{}/target/SDK` or `{}/SDK` (set `--sdk-root` or `SDKROOT`)",
                osxcross_root.display(),
                osxcross_root.display()
            )
        })
}

fn collect_bin_dirs(osxcross_root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut dirs = Vec::new();
    for rel in ["target/bin", "bin"] {
        let candidate = osxcross_root.join(rel);
        if candidate.is_dir() {
            dirs.push(candidate);
        }
    }
    if dirs.is_empty() {
        return Err(format!(
            "missing `osxcross` binary directory under `{}/target/bin` or `{}/bin` (set `--osxcross-root` or `OSXCROSS_ROOT`)",
            osxcross_root.display(),
            osxcross_root.display()
        ));
    }
    Ok(dirs)
}

fn list_dir_file_names(dir: &Path) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed reading {}: {err}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        if entry.path().is_file()
            && let Some(name) = entry.file_name().to_str()
        {
            names.push(name.to_string());
        }
    }
    names.sort();
    Ok(names)
}

fn find_cc_wrapper(
    bin_dirs: &[PathBuf],
    target: MacosTarget,
) -> Result<(PathBuf, PathBuf), String> {
    let (short_cc, triple_prefixes): (&str, &[&str]) = match target {
        MacosTarget::Aarch64 => (
            "oa64-clang",
            &["aarch64-apple-darwin", "arm64-apple-darwin"],
        ),
        MacosTarget::X86_64 => ("o64-clang", &["x86_64-apple-darwin"]),
    };

    for dir in bin_dirs {
        let short_path = dir.join(short_cc);
        if short_path.is_file() {
            return Ok((dir.clone(), short_path));
        }
    }

    for dir in bin_dirs {
        let names = list_dir_file_names(dir)?;
        for name in names {
            if name.ends_with("-clang")
                && !name.ends_with("-clang++")
                && triple_prefixes.iter().any(|p| name.starts_with(p))
            {
                return Ok((dir.clone(), dir.join(name)));
            }
        }
    }

    Err(format!(
        "could not find `osxcross` C compiler wrapper (`{short_cc}` or `{}-*-clang`) in {:?}",
        target.triple(),
        bin_dirs
    ))
}

fn find_ar_tool(bin_dirs: &[PathBuf], target: MacosTarget) -> Result<PathBuf, String> {
    let triple_prefixes: &[&str] = match target {
        MacosTarget::Aarch64 => &["aarch64-apple-darwin", "arm64-apple-darwin"],
        MacosTarget::X86_64 => &["x86_64-apple-darwin"],
    };

    for dir in bin_dirs {
        let names = list_dir_file_names(dir)?;
        for name in names {
            if name.ends_with("-ar") && triple_prefixes.iter().any(|p| name.starts_with(p)) {
                return Ok(dir.join(name));
            }
        }
    }
    for dir in bin_dirs {
        let llvm_ar = dir.join("llvm-ar");
        if llvm_ar.is_file() {
            return Ok(llvm_ar);
        }
    }

    Err(format!(
        "could not find `osxcross` archiver (`*-ar` or `llvm-ar`) for `{}` in {:?}",
        target.triple(),
        bin_dirs
    ))
}

fn resolve_osxcross_toolchain(
    target: MacosTarget,
    osxcross_root: &Path,
    sdk_root: &Path,
    deployment_target: &str,
) -> Result<OsxcrossTargetEnv, String> {
    let bin_dirs = collect_bin_dirs(osxcross_root)?;
    let (bin_dir, cc) = find_cc_wrapper(&bin_dirs, target)?;
    let cc_name = cc
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "invalid UTF-8 compiler wrapper filename".to_string())?;
    let cxx_name = format!("{cc_name}++");
    let cxx = bin_dir.join(&cxx_name);
    if !cxx.is_file() {
        return Err(format!(
            "missing C++ wrapper `{}` next to `{}`",
            cxx.display(),
            cc.display()
        ));
    }
    let ar = find_ar_tool(&bin_dirs, target)?;

    Ok(OsxcrossTargetEnv {
        target,
        bin_dir,
        sdk_root: sdk_root.to_path_buf(),
        cc,
        cxx,
        ar,
        deployment_target: deployment_target.to_string(),
    })
}

fn build_prefixed_path(bin_dir: &Path) -> Result<OsString, String> {
    let mut paths = vec![bin_dir.to_path_buf()];
    if let Some(existing) = env::var_os("PATH")
        && !existing.is_empty()
    {
        paths.extend(env::split_paths(&existing));
    }
    env::join_paths(paths)
        .map_err(|err| format!("failed joining PATH with {}: {err}", bin_dir.display()))
}

fn validate_macho_release_binary(bin_path: &Path, target: MacosTarget) -> Result<u64, String> {
    let meta = fs::symlink_metadata(bin_path)
        .map_err(|err| format!("failed stating {}: {err}", bin_path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "release binary `{}` must be a regular non-symlink file",
            bin_path.display()
        ));
    }
    let size = meta.len();
    if check_release_binary_budget(bin_path, size)? == BinarySizeVerdict::Warn {
        let scaled_mib = (size.saturating_mul(100)) / (1024 * 1024);
        let whole_mib = scaled_mib / 100;
        let frac_mib = scaled_mib % 100;
        let _ = writeln!(
            io::stderr(),
            "warning: release binary {} ({size} B / {whole_mib}.{frac_mib:02} MiB) exceeds 18.50 MiB ({WARN_RELEASE_BINARY_BYTES} B) early-warning threshold (hard cap: < 20.00 MiB / {MAX_RELEASE_BINARY_BYTES} B)",
            bin_path.display()
        );
    }

    let mut file = File::open(bin_path)
        .map_err(|err| format!("failed opening {}: {err}", bin_path.display()))?;
    let mut header = [0u8; 8];
    file.read_exact(&mut header).map_err(|err| {
        format!(
            "failed reading 8-byte Mach-O header from {}: {err}",
            bin_path.display()
        )
    })?;

    let magic = header.get(..4).unwrap_or(&[]);
    if magic == [0x7f, b'E', b'L', b'F'] {
        return Err(format!(
            "ELF binary detected at {} (host binary leaked instead of macOS Mach-O)",
            bin_path.display()
        ));
    }
    if magic == [0xca, 0xfe, 0xba, 0xbe] {
        return Err(format!(
            "ambiguous 0xCAFEBABE magic detected in {} (expected thin 64-bit little-endian Mach-O MH_MAGIC_64)",
            bin_path.display()
        ));
    }
    if magic != [0xcf, 0xfa, 0xed, 0xfe] {
        return Err(format!(
            "invalid Mach-O magic bytes {magic:02x?} in {} (expected MH_MAGIC_64 [cf, fa, ed, fe])",
            bin_path.display()
        ));
    }

    let cpu_slice = header
        .get(4..8)
        .ok_or_else(|| "missing Mach-O cputype bytes".to_string())?;
    let cpu_arr: [u8; 4] = cpu_slice
        .try_into()
        .map_err(|_| "invalid Mach-O cputype length".to_string())?;
    let actual_cpu = u32::from_le_bytes(cpu_arr);
    let expected_cpu = target.macho_cputype();
    if actual_cpu != expected_cpu {
        return Err(format!(
            "Mach-O cputype mismatch in {} for `{}`: got 0x{actual_cpu:08x}, expected 0x{expected_cpu:08x}",
            bin_path.display(),
            target.triple()
        ));
    }

    Ok(size)
}

fn build_and_package_target(
    root: &Path,
    tag: &str,
    out_dir: &Path,
    tc: &OsxcrossTargetEnv,
) -> Result<PathBuf, String> {
    let triple = tc.target.triple();
    let suffix = tc.target.cc_env_suffix();
    let _ = writeln!(
        io::stdout(),
        "xtask release-macos: building `uirapia` for `{triple}` via `{}`",
        tc.cc.display()
    );

    let status = Command::new("cargo")
        .args([
            "build",
            "--release",
            "--locked",
            "-p",
            "uirapia",
            "--target",
            triple,
        ])
        .current_dir(root)
        .env(format!("CC_{suffix}"), &tc.cc)
        .env(format!("CXX_{suffix}"), &tc.cxx)
        .env(format!("AR_{suffix}"), &tc.ar)
        .env(tc.target.cargo_linker_env(), &tc.cc)
        .env("SDKROOT", &tc.sdk_root)
        .env("MACOSX_DEPLOYMENT_TARGET", &tc.deployment_target)
        .env("OSXCROSS_NO_INCLUDE_PATH_WARNINGS", "1")
        .env("PATH", build_prefixed_path(&tc.bin_dir)?)
        .status()
        .map_err(|err| format!("failed spawning `cargo build` for `{triple}`: {err}"))?;
    if !status.success() {
        return Err(format!(
            "`cargo build --release --target {triple}` failed with {status}"
        ));
    }

    let target_root = crate::release_check::resolve_cargo_target_dir(
        root,
        env::var_os("CARGO_TARGET_DIR").as_deref(),
    );
    let bin_path = target_root.join(triple).join("release/uirapia");
    let size = validate_macho_release_binary(&bin_path, tc.target)?;
    let _ = writeln!(
        io::stdout(),
        "xtask release-macos: verified Mach-O `{triple}` binary ({size} B < {MAX_RELEASE_BINARY_BYTES} B)"
    );

    let stage_name = format!("uirapia-{tag}-{triple}");
    let stage_dir = out_dir.join(&stage_name);
    if stage_dir.exists() {
        fs::remove_dir_all(&stage_dir)
            .map_err(|err| format!("failed cleaning {}: {err}", stage_dir.display()))?;
    }
    fs::create_dir_all(&stage_dir)
        .map_err(|err| format!("failed creating {}: {err}", stage_dir.display()))?;

    fs::copy(&bin_path, stage_dir.join("uirapia"))
        .map_err(|err| format!("failed staging binary for `{triple}`: {err}"))?;
    for doc_file in ["LICENSE", "NOTICE", "README.md"] {
        fs::copy(root.join(doc_file), stage_dir.join(doc_file))
            .map_err(|err| format!("failed staging `{doc_file}` for `{triple}`: {err}"))?;
    }

    let archive_result = package_staged_dir_tar_gz(out_dir, &stage_name);
    let _ = fs::remove_dir_all(&stage_dir);
    archive_result
}

fn package_staged_dir_tar_gz(out_dir: &Path, stage_name: &str) -> Result<PathBuf, String> {
    let archive_name = format!("{stage_name}.tar.gz");
    let archive_path = out_dir.join(&archive_name);
    let tar_status = Command::new("tar")
        .env("COPYFILE_DISABLE", "1")
        .arg("-czf")
        .arg(&archive_path)
        .arg("-C")
        .arg(out_dir)
        .arg(stage_name)
        .current_dir(out_dir)
        .status()
        .map_err(|err| format!("failed spawning `tar` for `{archive_name}`: {err}"))?;
    if !tar_status.success() {
        return Err(format!(
            "`tar` failed creating `{}` with {tar_status}",
            archive_path.display()
        ));
    }

    Ok(archive_path)
}

fn compute_sha256_hex(root: &Path, path: &Path) -> Result<String, String> {
    if let Ok(out) = Command::new("sha256sum")
        .arg(path)
        .current_dir(root)
        .output()
        && out.status.success()
    {
        let line = String::from_utf8(out.stdout)
            .map_err(|err| format!("invalid UTF-8 from `sha256sum`: {err}"))?;
        if let Some(hex) = parse_sha256_line(&line) {
            return Ok(hex);
        }
    }

    if let Ok(out) = Command::new("shasum")
        .args(["-a", "256"])
        .arg(path)
        .current_dir(root)
        .output()
        && out.status.success()
    {
        let line = String::from_utf8(out.stdout)
            .map_err(|err| format!("invalid UTF-8 from `shasum`: {err}"))?;
        if let Some(hex) = parse_sha256_line(&line) {
            return Ok(hex);
        }
    }

    Err(format!(
        "neither `sha256sum` nor `shasum -a 256` succeeded for `{}`",
        path.display()
    ))
}

fn parse_sha256_line(line: &str) -> Option<String> {
    let token = line.split_whitespace().next()?;
    if token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

fn format_sha256sums_manifest(entries: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for (filename, sha256) in entries {
        out.push_str(sha256);
        out.push_str("  ");
        out.push_str(filename);
        out.push('\n');
    }
    out
}

fn write_sha256_manifest(
    root: &Path,
    out_dir: &Path,
    archives: &[PathBuf],
) -> Result<PathBuf, String> {
    let mut entries = BTreeMap::new();
    for archive in archives {
        let name = archive
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("non-UTF-8 archive name: {}", archive.display()))?
            .to_string();
        let digest = compute_sha256_hex(root, archive)?;
        entries.insert(name, digest);
    }

    let manifest_body = format_sha256sums_manifest(&entries);
    let manifest_path = out_dir.join(MANIFEST_FILENAME);
    fs::write(&manifest_path, &manifest_body)
        .map_err(|err| format!("failed writing {}: {err}", manifest_path.display()))?;
    let _ = writeln!(
        io::stdout(),
        "xtask release-macos: wrote {}",
        manifest_path.display()
    );
    Ok(manifest_path)
}

fn sign_manifest_cosign(root: &Path, manifest_path: &Path) -> Result<PathBuf, String> {
    let out_dir = manifest_path
        .parent()
        .ok_or_else(|| "manifest path missing parent directory".to_string())?;
    let bundle_path = out_dir.join(SIGSTORE_FILENAME);
    let status = Command::new("cosign")
        .args(["sign-blob", "--yes", "--bundle"])
        .arg(&bundle_path)
        .arg(manifest_path)
        .current_dir(root)
        .status()
        .map_err(|err| format!("failed spawning `cosign`: {err}"))?;
    if !status.success() {
        return Err(format!("`cosign sign-blob` failed with {status}"));
    }
    Ok(bundle_path)
}

fn ensure_regular_non_symlink(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        format!(
            "`--upload-only` missing expected artifact `{}`: {err}",
            path.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "`--upload-only` refuses symlink or non-regular artifact `{}`",
            path.display()
        ));
    }
    Ok(())
}

fn parse_sha256sums_manifest(body: &str) -> Result<BTreeMap<String, String>, String> {
    let mut entries = BTreeMap::new();
    for raw_line in body.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hex) = parts.next() else {
            continue;
        };
        let Some(raw_name) = parts.next() else {
            return Err(format!(
                "malformed SHA256SUMS line (missing filename): `{line}`"
            ));
        };
        if parts.next().is_some() || hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(format!("malformed SHA256SUMS line: `{line}`"));
        }
        let name = raw_name.strip_prefix('*').unwrap_or(raw_name);
        entries.insert(name.to_string(), hex.to_ascii_lowercase());
    }
    Ok(entries)
}

fn verify_upload_only_artifacts(
    root: &Path,
    archives: &[PathBuf],
    manifest_path: &Path,
    sigstore_candidate: &Path,
) -> Result<(), String> {
    for path in archives
        .iter()
        .map(PathBuf::as_path)
        .chain(std::iter::once(manifest_path))
    {
        ensure_regular_non_symlink(path)?;
    }
    if fs::symlink_metadata(sigstore_candidate).is_ok() {
        ensure_regular_non_symlink(sigstore_candidate)?;
    }
    let manifest_body = fs::read_to_string(manifest_path)
        .map_err(|err| format!("failed reading {}: {err}", manifest_path.display()))?;
    let expected = parse_sha256sums_manifest(&manifest_body)?;
    for archive in archives {
        let name = archive
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("non-UTF-8 archive name: {}", archive.display()))?;
        let Some(want) = expected.get(name) else {
            return Err(format!(
                "manifest `{}` missing checksum entry for `{name}`",
                manifest_path.display()
            ));
        };
        let actual = compute_sha256_hex(root, archive)?;
        if actual != *want {
            return Err(format!(
                "SHA-256 mismatch for `{name}`: expected {want}, got {actual}"
            ));
        }
    }
    Ok(())
}

fn validate_github_repo_slug(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(format!(
            "invalid GitHub repository slug `{raw}` (expected `owner/name`)"
        ));
    };
    let valid_part = |part: &str| {
        !part.is_empty()
            && !part.starts_with('-')
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    if !valid_part(owner) || !valid_part(name) || name.contains('/') {
        return Err(format!(
            "invalid GitHub repository slug `{raw}` (expected `owner/name`)"
        ));
    }
    Ok(format!("{owner}/{name}"))
}

fn parse_github_repo_from_url(url: &str) -> Option<String> {
    let stripped = url
        .trim()
        .strip_prefix("https://github.com/")
        .or_else(|| url.trim().strip_prefix("http://github.com/"))
        .or_else(|| url.trim().strip_prefix("git@github.com:"))?;
    let trimmed = stripped
        .trim_end_matches('/')
        .strip_suffix(".git")
        .unwrap_or(stripped.trim_end_matches('/'));
    validate_github_repo_slug(trimmed).ok()
}

fn resolve_github_repo_with_env(
    root: &Path,
    explicit_repo: Option<&str>,
    env_gh_repo: Option<&str>,
) -> Result<Option<String>, String> {
    if let Some(raw) = explicit_repo {
        return validate_github_repo_slug(raw).map(Some);
    }
    if let Some(raw) = env_gh_repo.map(str::trim).filter(|s| !s.is_empty()) {
        return validate_github_repo_slug(raw).map(Some);
    }
    if !root.join(".git").exists()
        && let Ok(cargo_toml) = fs::read_to_string(root.join("Cargo.toml"))
        && let Some(repo_url) =
            extract_section_value(&cargo_toml, "[workspace.package]", "repository")
        && let Some(slug) = parse_github_repo_from_url(&repo_url)
    {
        return Ok(Some(slug));
    }
    Ok(None)
}

fn resolve_github_repo(root: &Path, explicit_repo: Option<&str>) -> Result<Option<String>, String> {
    let env_repo = env::var("GH_REPO").ok();
    resolve_github_repo_with_env(root, explicit_repo, env_repo.as_deref())
}

fn run_upload_only(
    root: &Path,
    opts: &ReleaseMacosOptions,
    tag: &str,
    out_dir: &Path,
) -> Result<(), String> {
    let gh_repo = resolve_github_repo(root, opts.repo.as_deref())?;
    let mut archives = Vec::with_capacity(opts.targets.len());
    for &target in &opts.targets {
        archives.push(out_dir.join(format!("uirapia-{tag}-{}.tar.gz", target.triple())));
    }
    let manifest_path = out_dir.join(MANIFEST_FILENAME);
    let sigstore_candidate = out_dir.join(SIGSTORE_FILENAME);

    if opts.dry_run {
        let _ = writeln!(
            io::stdout(),
            "xtask release-macos --dry-run --upload-only tag={tag} repo={} out_dir={}",
            gh_repo.as_deref().unwrap_or("<git-default>"),
            out_dir.display()
        );
        for a in &archives {
            let _ = writeln!(io::stdout(), "  asset: {}", a.display());
        }
        let _ = writeln!(io::stdout(), "  manifest: {}", manifest_path.display());
        if opts.sign || sigstore_candidate.is_file() {
            let _ = writeln!(io::stdout(), "  sigstore: {}", sigstore_candidate.display());
        }
        return Ok(());
    }

    verify_upload_only_artifacts(root, &archives, &manifest_path, &sigstore_candidate)?;

    let sigstore_path = if opts.sign {
        Some(sign_manifest_cosign(root, &manifest_path)?)
    } else if sigstore_candidate.is_file() {
        Some(sigstore_candidate)
    } else {
        None
    };

    upload_macos_assets(
        root,
        tag,
        gh_repo.as_deref(),
        &archives,
        &manifest_path,
        sigstore_path.as_deref(),
    )
}

fn coordinate_release_upload<V, U, C>(view: V, upload: U, create: C) -> Result<(), String>
where
    V: Fn() -> Result<bool, String>,
    U: Fn() -> Result<(), String>,
    C: Fn() -> Result<(), String>,
{
    if view()? {
        return upload();
    }
    match create() {
        Ok(()) => Ok(()),
        Err(create_err) => {
            if view().unwrap_or(false) {
                upload()
            } else {
                Err(create_err)
            }
        }
    }
}

fn upload_macos_assets(
    root: &Path,
    tag: &str,
    gh_repo: Option<&str>,
    archives: &[PathBuf],
    manifest_path: &Path,
    sigstore_path: Option<&Path>,
) -> Result<(), String> {
    let mut asset_args: Vec<&Path> = archives.iter().map(PathBuf::as_path).collect();
    asset_args.push(manifest_path);
    if let Some(bundle) = sigstore_path {
        asset_args.push(bundle);
    }

    let view = || {
        let mut cmd = Command::new("gh");
        cmd.args(["release", "view", tag]);
        if let Some(repo) = gh_repo {
            cmd.args(["--repo", repo]);
        }
        Ok(cmd
            .current_dir(root)
            .output()
            .map_err(|err| format!("failed spawning `gh release view`: {err}"))?
            .status
            .success())
    };
    let upload = || {
        let mut cmd = Command::new("gh");
        cmd.args(["release", "upload", tag, "--clobber"]);
        if let Some(repo) = gh_repo {
            cmd.args(["--repo", repo]);
        }
        cmd.current_dir(root);
        for asset in &asset_args {
            cmd.arg(asset);
        }
        let status = cmd
            .status()
            .map_err(|err| format!("failed spawning `gh release upload`: {err}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!(
                "`gh release upload` for `{tag}` failed with {status}"
            ))
        }
    };
    let create = || {
        let mut cmd = Command::new("gh");
        cmd.args([
            "release",
            "create",
            tag,
            "--title",
            &format!("Uirapia {tag}"),
            "--generate-notes",
        ]);
        if let Some(repo) = gh_repo {
            cmd.args(["--repo", repo]);
        }
        cmd.current_dir(root);
        for asset in &asset_args {
            cmd.arg(asset);
        }
        let status = cmd
            .status()
            .map_err(|err| format!("failed spawning `gh release create`: {err}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!(
                "`gh release create` for `{tag}` failed with {status}"
            ))
        }
    };

    coordinate_release_upload(view, upload, create)?;
    let _ = writeln!(
        io::stdout(),
        "xtask release-macos: uploaded {} asset(s) to GitHub Release `{tag}`.",
        asset_args.len()
    );
    Ok(())
}

fn print_dry_run(
    tag: &str,
    out_dir: &Path,
    toolchains: &[OsxcrossTargetEnv],
    opts: &ReleaseMacosOptions,
) {
    let _ = writeln!(
        io::stdout(),
        "xtask release-macos --dry-run tag={tag} out_dir={} upload={} sign={}",
        out_dir.display(),
        opts.action != ReleaseAction::BuildOnly,
        opts.sign
    );
    for tc in toolchains {
        let triple = tc.target.triple();
        let suffix = tc.target.cc_env_suffix();
        let archive = out_dir.join(format!("uirapia-{tag}-{triple}.tar.gz"));
        let _ = writeln!(
            io::stdout(),
            "  target={triple}\n    CC_{suffix}={}\n    CXX_{suffix}={}\n    AR_{suffix}={}\n    {}={}\n    SDKROOT={}\n    MACOSX_DEPLOYMENT_TARGET={}\n    archive={}",
            tc.cc.display(),
            tc.cxx.display(),
            tc.ar.display(),
            tc.target.cargo_linker_env(),
            tc.cc.display(),
            tc.sdk_root.display(),
            tc.deployment_target,
            archive.display()
        );
    }
    let _ = writeln!(
        io::stdout(),
        "  manifest={}",
        out_dir.join(MANIFEST_FILENAME).display()
    );
}

#[cfg(test)]
mod tests {
    use super::{
        MacosTarget, ReleaseAction, build_prefixed_path, compute_sha256_hex,
        coordinate_release_upload, format_sha256sums_manifest, package_staged_dir_tar_gz,
        parse_args, parse_sha256_line, parse_sha256sums_manifest, resolve_confined_out_dir,
        resolve_github_repo_with_env, resolve_osxcross_root, resolve_osxcross_toolchain,
        resolve_release_tag, resolve_sdk_root, run, validate_github_repo_slug,
        validate_macho_release_binary, verify_upload_only_artifacts, write_sha256_manifest,
    };
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir_case(label: &str) -> Result<(PathBuf, Cleanup), String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "uirapia-xtask-macos-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok((dir.clone(), Cleanup(dir)))
    }

    #[test]
    fn parse_args_valid_and_invalid() -> Result<(), String> {
        let default_opts = parse_args(&[])?;
        assert_eq!(
            default_opts.targets,
            vec![MacosTarget::Aarch64, MacosTarget::X86_64]
        );
        assert_eq!(default_opts.action, ReleaseAction::BuildOnly);
        assert!(!default_opts.dry_run);

        let custom = parse_args(&[
            "--tag".to_string(),
            "v0.4.0".to_string(),
            "--target".to_string(),
            "aarch64-apple-darwin".to_string(),
            "--osxcross-root".to_string(),
            "/opt/osx".to_string(),
            "--sdk-root".to_string(),
            "/opt/osx/target/SDK/MacOSX15.2.sdk".to_string(),
            "--out-dir".to_string(),
            "dist/macos".to_string(),
            "--deployment-target".to_string(),
            "12.0".to_string(),
            "--upload-only".to_string(),
            "--sign".to_string(),
            "--dry-run".to_string(),
        ])?;
        assert_eq!(custom.tag.as_deref(), Some("v0.4.0"));
        assert_eq!(custom.targets, vec![MacosTarget::Aarch64]);
        assert_eq!(custom.action, ReleaseAction::UploadOnly);
        assert!(custom.sign && custom.dry_run);
        assert_eq!(custom.deployment_target, "12.0");

        assert!(parse_args(&["--tag".to_string(), "v0.4.0-rc.1".to_string()]).is_ok());
        assert!(parse_args(&["--tag".to_string(), "v0.4.0-a/b".to_string()]).is_err());
        assert!(parse_args(&["--tag".to_string(), "v0.4.0-../x".to_string()]).is_err());
        assert!(parse_args(&["--tag".to_string(), "0.4.0".to_string()]).is_err());
        assert!(parse_args(&["--target".to_string(), "unknown".to_string()]).is_err());
        assert!(parse_args(&["--upload".to_string(), "--upload-only".to_string()]).is_err());
        assert!(parse_args(&["--deployment-target".to_string(), "bad!".to_string()]).is_err());
        assert!(parse_args(&["--unknown-flag".to_string()]).is_err());
        Ok(())
    }

    #[test]
    fn resolve_osxcross_toolchain_discovers_wrappers_and_sdk() -> Result<(), String> {
        let (root, _cleanup) = temp_dir_case("toolchain")?;
        let bin_dir = root.join("target/bin");
        let older_sdk = root.join("target/SDK/MacOSX14.5.sdk");
        let newer_sdk = root.join("target/SDK/MacOSX15.2.sdk");
        fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&older_sdk).map_err(|e| e.to_string())?;
        fs::create_dir_all(&newer_sdk).map_err(|e| e.to_string())?;

        for tool in [
            "oa64-clang",
            "oa64-clang++",
            "aarch64-apple-darwin24-ar",
            "o64-clang",
            "o64-clang++",
            "x86_64-apple-darwin24-ar",
        ] {
            fs::write(bin_dir.join(tool), "#!/bin/sh\n").map_err(|e| e.to_string())?;
        }

        let sdk = resolve_sdk_root(None, &root)?;
        assert_eq!(sdk, newer_sdk);

        let arm_tc = resolve_osxcross_toolchain(MacosTarget::Aarch64, &root, &sdk, "11.0")?;
        assert!(arm_tc.cc.ends_with("oa64-clang"));
        assert!(arm_tc.cxx.ends_with("oa64-clang++"));
        assert!(arm_tc.ar.ends_with("aarch64-apple-darwin24-ar"));

        let x64_tc = resolve_osxcross_toolchain(MacosTarget::X86_64, &root, &sdk, "11.0")?;
        assert!(x64_tc.cc.ends_with("o64-clang"));
        assert!(x64_tc.cxx.ends_with("o64-clang++"));
        assert!(x64_tc.ar.ends_with("x86_64-apple-darwin24-ar"));

        assert!(resolve_confined_out_dir(&root, Some(Path::new("../escape"))).is_err());
        assert!(resolve_confined_out_dir(&root, Some(Path::new("/tmp/outside"))).is_err());
        let confined = resolve_confined_out_dir(&root, Some(Path::new("dist/macos")))?;
        assert_eq!(confined, root.join("dist/macos"));
        Ok(())
    }

    #[test]
    fn validate_macho_release_binary_checks_magic_cputype_and_symlinks() -> Result<(), String> {
        let (dir, _cleanup) = temp_dir_case("macho")?;

        let macho_arm = dir.join("uirapia-arm64");
        fs::write(&macho_arm, [0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01])
            .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_macho_release_binary(&macho_arm, MacosTarget::Aarch64)?,
            8
        );
        assert!(validate_macho_release_binary(&macho_arm, MacosTarget::X86_64).is_err());

        let macho_x64 = dir.join("uirapia-x64");
        fs::write(&macho_x64, [0xcf, 0xfa, 0xed, 0xfe, 0x07, 0x00, 0x00, 0x01])
            .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_macho_release_binary(&macho_x64, MacosTarget::X86_64)?,
            8
        );
        assert!(validate_macho_release_binary(&macho_x64, MacosTarget::Aarch64).is_err());

        let java_magic = dir.join("uirapia-cafebabe");
        fs::write(
            &java_magic,
            [0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x02],
        )
        .map_err(|e| e.to_string())?;
        assert!(
            validate_macho_release_binary(&java_magic, MacosTarget::Aarch64)
                .err()
                .is_some_and(|e| e.contains("0xCAFEBABE"))
        );

        let elf_bin = dir.join("uirapia-elf");
        fs::write(&elf_bin, [0x7f, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00])
            .map_err(|e| e.to_string())?;
        assert!(
            validate_macho_release_binary(&elf_bin, MacosTarget::Aarch64)
                .err()
                .is_some_and(|e| e.contains("ELF"))
        );

        let short_bin = dir.join("uirapia-short");
        fs::write(&short_bin, [0xcf, 0xfa, 0xed, 0xfe]).map_err(|e| e.to_string())?;
        assert!(validate_macho_release_binary(&short_bin, MacosTarget::Aarch64).is_err());

        #[cfg(unix)]
        {
            let link = dir.join("uirapia-link");
            std::os::unix::fs::symlink(&macho_arm, &link).map_err(|e| e.to_string())?;
            assert!(validate_macho_release_binary(&link, MacosTarget::Aarch64).is_err());
        }
        Ok(())
    }

    #[test]
    fn verify_upload_artifacts_path_helper_and_race_safe_coordination() -> Result<(), String> {
        let (dir, _cleanup) = temp_dir_case("upload")?;
        let archive = dir.join("uirapia-v0.4.0-aarch64-apple-darwin.tar.gz");
        let manifest = dir.join("SHA256SUMS.macos.txt");
        let sigstore = dir.join("SHA256SUMS.macos.txt.sigstore.json");
        fs::write(&archive, b"archive-bytes").map_err(|e| e.to_string())?;
        let digest = compute_sha256_hex(&dir, &archive)?;
        fs::write(
            &manifest,
            format!("{digest}  uirapia-v0.4.0-aarch64-apple-darwin.tar.gz\n"),
        )
        .map_err(|e| e.to_string())?;
        verify_upload_only_artifacts(&dir, std::slice::from_ref(&archive), &manifest, &sigstore)?;

        fs::write(&archive, b"tampered-bytes").map_err(|e| e.to_string())?;
        assert!(
            verify_upload_only_artifacts(
                &dir,
                std::slice::from_ref(&archive),
                &manifest,
                &sigstore
            )
            .is_err()
        );

        fs::write(&manifest, format!("{digest}  other.tar.gz\n")).map_err(|e| e.to_string())?;
        assert!(
            verify_upload_only_artifacts(
                &dir,
                std::slice::from_ref(&archive),
                &manifest,
                &sigstore
            )
            .is_err()
        );

        #[cfg(unix)]
        {
            let link = dir.join("link.tar.gz");
            std::os::unix::fs::symlink(&archive, &link).map_err(|e| e.to_string())?;
            assert!(verify_upload_only_artifacts(&dir, &[link], &manifest, &sigstore).is_err());
        }

        let joined = build_prefixed_path(&dir)?;
        assert_eq!(std::env::split_paths(&joined).next(), Some(dir));

        let uploads = Cell::new(0u32);
        coordinate_release_upload(
            || Ok(true),
            || {
                uploads.set(uploads.get() + 1);
                Ok(())
            },
            || Err("should not create".to_string()),
        )?;
        assert_eq!(uploads.get(), 1);

        let creates = Cell::new(0u32);
        coordinate_release_upload(
            || Ok(false),
            || Err("should not upload".to_string()),
            || {
                creates.set(creates.get() + 1);
                Ok(())
            },
        )?;
        assert_eq!(creates.get(), 1);

        let race_views = Cell::new(0u32);
        let race_uploads = Cell::new(0u32);
        coordinate_release_upload(
            || {
                let n = race_views.get();
                race_views.set(n + 1);
                Ok(n >= 1)
            },
            || {
                race_uploads.set(race_uploads.get() + 1);
                Ok(())
            },
            || Err("already exists".to_string()),
        )?;
        assert_eq!(race_uploads.get(), 1);

        assert!(
            coordinate_release_upload(
                || Ok(false),
                || Ok(()),
                || Err("permission denied".to_string()),
            )
            .is_err_and(|e| e.contains("permission denied"))
        );
        Ok(())
    }

    #[test]
    fn format_sha256sums_manifest_sorts_deterministically() {
        let mut entries = BTreeMap::new();
        entries.insert(
            "uirapia-v0.4.0-x86_64-apple-darwin.tar.gz".to_string(),
            "b".repeat(64),
        );
        entries.insert(
            "uirapia-v0.4.0-aarch64-apple-darwin.tar.gz".to_string(),
            "a".repeat(64),
        );
        let manifest = format_sha256sums_manifest(&entries);
        let expected = format!(
            "{}  uirapia-v0.4.0-aarch64-apple-darwin.tar.gz\n{}  uirapia-v0.4.0-x86_64-apple-darwin.tar.gz\n",
            "a".repeat(64),
            "b".repeat(64)
        );
        assert_eq!(manifest, expected);

        assert_eq!(
            parse_sha256_line(&format!("{}  file.tar.gz\n", "A".repeat(64))).as_deref(),
            Some("a".repeat(64).as_str())
        );
        assert!(parse_sha256_line("not-a-sha  file.tar.gz").is_none());
    }

    #[test]
    fn dry_run_build_and_upload_only_and_tag_resolution_work() -> Result<(), String> {
        let (root, _cleanup) = temp_dir_case("dry-run")?;
        fs::write(
            root.join("Cargo.toml"),
            "[workspace.package]\nversion = \"0.4.0\"\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(resolve_release_tag(&root, Some("v0.5.0"))?, "v0.5.0");

        let osxcross = root.join("osxcross");
        let bin_dir = osxcross.join("target/bin");
        let sdk_dir = osxcross.join("target/SDK/MacOSX15.2.sdk");
        fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&sdk_dir).map_err(|e| e.to_string())?;
        assert_eq!(resolve_osxcross_root(Some(&osxcross)), osxcross);
        assert!(resolve_sdk_root(Some(&root.join("no-sdk")), &osxcross).is_err());

        for tool in [
            "aarch64-apple-darwin24-clang",
            "aarch64-apple-darwin24-clang++",
            "x86_64-apple-darwin24-clang",
            "x86_64-apple-darwin24-clang++",
            "llvm-ar",
        ] {
            fs::write(bin_dir.join(tool), "#!/bin/sh\n").map_err(|e| e.to_string())?;
        }
        run(
            &root,
            &[
                "release-macos".to_string(),
                "--osxcross-root".to_string(),
                osxcross.to_string_lossy().into_owned(),
                "--dry-run".to_string(),
            ],
        )?;
        run(
            &root,
            &[
                "release-macos".to_string(),
                "--tag".to_string(),
                "v0.4.0".to_string(),
                "--upload-only".to_string(),
                "--sign".to_string(),
                "--dry-run".to_string(),
            ],
        )?;

        let _ = fs::remove_file(bin_dir.join("aarch64-apple-darwin24-clang++"));
        assert!(
            resolve_osxcross_toolchain(MacosTarget::Aarch64, &osxcross, &sdk_dir, "11.0").is_err()
        );
        let empty = root.join("empty-osx");
        fs::create_dir_all(&empty).map_err(|e| e.to_string())?;
        assert!(resolve_sdk_root(None, &empty).is_err());
        assert!(
            resolve_osxcross_toolchain(MacosTarget::Aarch64, &empty, &sdk_dir, "11.0").is_err()
        );
        Ok(())
    }

    #[test]
    fn write_and_parse_sha256_manifest_cover_valid_and_malformed_lines() -> Result<(), String> {
        let (root, _cleanup) = temp_dir_case("sha-manifest")?;
        let out_dir = root.join("dist/macos");
        fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
        let archive = out_dir.join("uirapia-v0.4.0-aarch64-apple-darwin.tar.gz");
        fs::write(&archive, b"archive-bytes").map_err(|e| e.to_string())?;

        let manifest_path = write_sha256_manifest(&root, &out_dir, std::slice::from_ref(&archive))?;
        let body = fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?;
        let parsed = parse_sha256sums_manifest(&body)?;
        assert_eq!(parsed.len(), 1);
        assert!(parsed.contains_key("uirapia-v0.4.0-aarch64-apple-darwin.tar.gz"));

        let bin_mode = format!("{}  *sample.tar.gz\n\n", "A".repeat(64));
        assert_eq!(
            parse_sha256sums_manifest(&bin_mode)?
                .get("sample.tar.gz")
                .map(String::as_str),
            Some("a".repeat(64).as_str())
        );
        for bad in [
            format!("{}\n", "a".repeat(64)),
            "short  sample.tar.gz\n".to_string(),
            format!("{}  sample.tar.gz\n", "z".repeat(64)),
            format!("{}  sample.tar.gz extra\n", "a".repeat(64)),
        ] {
            assert!(
                parse_sha256sums_manifest(&bad).is_err(),
                "expected error for `{bad}`"
            );
        }
        Ok(())
    }

    #[test]
    fn resolve_github_repo_supports_flag_env_cargo_fallback_and_validation() -> Result<(), String> {
        let (root, _cleanup) = temp_dir_case("gh-repo-fallback")?;
        fs::write(
            root.join("Cargo.toml"),
            "[workspace.package]\nversion = \"0.4.0\"\nrepository = \"https://github.com/fike/uirapia.git\"\n",
        )
        .map_err(|e| e.to_string())?;

        // Without `.git`, Cargo.toml fallback resolves owner/name cleanly.
        assert_eq!(
            resolve_github_repo_with_env(&root, None, None)?,
            Some("fike/uirapia".to_string())
        );
        // GH_REPO overrides Cargo.toml fallback.
        assert_eq!(
            resolve_github_repo_with_env(&root, None, Some("acme/override"))?,
            Some("acme/override".to_string())
        );
        // Explicit --repo overrides GH_REPO and Cargo.toml.
        assert_eq!(
            resolve_github_repo_with_env(&root, Some("org/explicit"), Some("acme/override"))?,
            Some("org/explicit".to_string())
        );
        // When `.git` exists and neither flag nor env is set, preserve gh default behavior.
        fs::create_dir_all(root.join(".git")).map_err(|e| e.to_string())?;
        assert_eq!(resolve_github_repo_with_env(&root, None, None)?, None);

        // Invalid slugs fail closed.
        for bad in ["", "no-slash", "-bad/repo", "owner/-bad", "a/b/c", "a/../b"] {
            assert!(
                validate_github_repo_slug(bad).is_err(),
                "expected invalid repo slug `{bad}`"
            );
            assert!(resolve_github_repo_with_env(&root, Some(bad), None).is_err());
        }
        Ok(())
    }

    #[test]
    fn package_staged_dir_tar_gz_writes_archive_inside_out_dir_not_cwd() -> Result<(), String> {
        let (root, _cleanup) = temp_dir_case("tar-out-dir")?;
        let out_dir = root.join("dist/macos");
        let stage_name = "uirapia-v0.4.0-aarch64-apple-darwin";
        let stage_dir = out_dir.join(stage_name);
        fs::create_dir_all(&stage_dir).map_err(|e| e.to_string())?;
        fs::write(stage_dir.join("uirapia"), b"macho-bytes").map_err(|e| e.to_string())?;

        let archive_path = package_staged_dir_tar_gz(&out_dir, stage_name)?;
        let expected_archive = out_dir.join(format!("{stage_name}.tar.gz"));
        assert_eq!(archive_path, expected_archive);
        assert!(expected_archive.is_file());
        assert!(!root.join(format!("{stage_name}.tar.gz")).exists());
        assert_eq!(compute_sha256_hex(&root, &archive_path)?.len(), 64);
        Ok(())
    }
}
