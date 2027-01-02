// SPDX-License-Identifier: Apache-2.0

//! Zero-trust `SHA-256`-verified subprocess plugin host (`uirapia plugin`).

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use serde::{Deserialize, Serialize};
use uirapia_core::{
    ArtifactDigests, Baseline, Finding, SbomExternalReference, SbomHash, SbomProperty, SbomReport,
    SbomToolComponent, Severity, UirapiaConfig, compute_file_artifact_digests,
    discover_workspace_root, open_regular_file_for_read, read_bounded_regular_file,
    safe_write_file_atomic_no_symlink_with_mode, sanitize_snippet, sanitize_terminal_text,
    sha256_file_hex, validate_plugin_name,
};
use uirapia_sarif::{parse_sarif_json, sarif_to_findings};

use crate::cli_args::{
    ColorChoice, TextOrJsonFormat, format_invalid_value, format_unknown_option, has_help_flag,
    split_option_arg, take_value,
};
use crate::io_out::OutputDest;
use crate::scan_engine::{ScanReport, finalize_findings};
use crate::workspace_ctx::{ScanError, all_builtin_rules, resolve_default_baseline};
use crate::{CliError, OutputFormat, write_scan_report};

const PLUGIN_LIST_VALUE_FLAGS: &[&str] = &["--plugin-dir", "--format", "-f"];
pub(crate) const PLUGIN_LIST_KNOWN_FLAGS: &[&str] =
    &["--plugin-dir", "--format", "-f", "--help", "-h"];
const PLUGIN_TRUST_VALUE_FLAGS: &[&str] = &["--name", "--version", "--description", "--plugin-dir"];
pub(crate) const PLUGIN_TRUST_KNOWN_FLAGS: &[&str] = &[
    "--name",
    "--version",
    "--description",
    "--plugin-dir",
    "--help",
    "-h",
];
const PLUGIN_TARGET_VALUE_FLAGS: &[&str] = &["--plugin-dir"];
pub(crate) const PLUGIN_TARGET_KNOWN_FLAGS: &[&str] = &["--plugin-dir", "--help", "-h"];
const PLUGIN_RUN_VALUE_FLAGS: &[&str] = &[
    "--plugin-dir",
    "--format",
    "-f",
    "--fail-on",
    "--baseline",
    "--timeout-secs",
    "--output",
    "-o",
    "--color",
];

const REGISTRY_FILENAME: &str = "plugins.toml";
const DEFAULT_PLUGIN_TIMEOUT_SECS: u64 = 120;
const MAX_PLUGIN_REGISTRY_BYTES: u64 = 1024 * 1024;
const MAX_PLUGIN_STDOUT_BYTES: usize = 32 * 1024 * 1024;
const MAX_PLUGIN_STDERR_BYTES: usize = 64 * 1024;

const PLUGIN_USAGE: &str = "\
Manage and run SHA-256 verified external subprocess plugins.

USAGE:
    uirapia plugin <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
    list                       List registered plugins and verify SHA-256 digests
    trust                      Install a plugin binary and pin its SHA-256 digest
    verify                     Verify pinned SHA-256 digests of registered plugins
    remove                     Remove a registered plugin entry and executable
    run                        Verify SHA-256 and execute a trusted plugin

OPTIONS:
    -h, --help                 Print this help message
";

const PLUGIN_LIST_USAGE: &str = "\
List registered plugins and verify their pinned SHA-256 digests.

USAGE:
    uirapia plugin list [OPTIONS]

OPTIONS:
    --plugin-dir <DIR>         Override trusted plugin directory (default: ~/.uirapia/plugins)
    -f, --format <FORMAT>      Output format: text or json (default: text)
    -h, --help                 Print this help message
";

const PLUGIN_TRUST_USAGE: &str = "\
Install a plugin binary into the trusted directory and pin its SHA-256 digest.

USAGE:
    uirapia plugin trust <BINARY_PATH> [OPTIONS]

OPTIONS:
    --name <NAME>              Override plugin name (inferred from filename by default)
    --version <VER>            Record plugin version metadata in plugins.toml
    --description <DESC>       Record plugin description metadata in plugins.toml
    --plugin-dir <DIR>         Override trusted plugin directory (default: ~/.uirapia/plugins)
    -h, --help                 Print this help message
";

const PLUGIN_VERIFY_USAGE: &str = "\
Verify pinned SHA-256 digests without executing plugin binaries.

USAGE:
    uirapia plugin verify [NAME] [OPTIONS]

OPTIONS:
    --plugin-dir <DIR>         Override trusted plugin directory (default: ~/.uirapia/plugins)
    -h, --help                 Print this help message
";

const PLUGIN_REMOVE_USAGE: &str = "\
Remove a trusted plugin from plugins.toml and delete its executable.

USAGE:
    uirapia plugin remove <NAME> [OPTIONS]

OPTIONS:
    --plugin-dir <DIR>         Override trusted plugin directory (default: ~/.uirapia/plugins)
    -h, --help                 Print this help message
";

const PLUGIN_RUN_USAGE: &str = "\
Verify SHA-256 and execute a trusted external plugin.

USAGE:
    uirapia plugin run <NAME> [OPTIONS] [-- <ARGS...>]

OPTIONS:
    --plugin-dir <DIR>         Override trusted plugin directory (default: ~/.uirapia/plugins)
    -f, --format <FORMAT>      Output format: text, json, or sarif (default: text)
    --fail-on <SEVERITY>       Exit 1 if findings >= info|low|medium|high|critical (default: uirapia.toml or high)
    --baseline <FILE>          Suppress findings via .uirapia-baseline.json or OpenVEX JSON
    --timeout-secs <N>         Plugin execution timeout in seconds (>= 1, default: 120)
    -o, --output <FILE|->      Write rendered output to <FILE> or `-` for stdout
    --color <MODE>             ANSI color output: auto, always, or never (default: auto)
    -h, --help                 Print this help message
";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct PluginRegistry {
    #[serde(default, rename = "plugin")]
    pub(crate) plugins: Vec<TrustedPluginEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TrustedPluginEntry {
    pub(crate) name: String,
    pub(crate) sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct PluginListItem {
    pub(crate) name: String,
    pub(crate) sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<String>,
    pub(crate) status: String,
}

#[derive(Debug, Serialize)]
struct PluginRequestEnvelope<'a> {
    protocol_version: &'static str,
    plugin: &'a str,
    workspace_root: String,
    args: &'a [String],
}

#[derive(Debug, Deserialize)]
struct PluginFindingsEnvelope {
    findings: Vec<Finding>,
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>, String> {
        let Some(child) = self.child.as_mut() else {
            return Err("plugin child handle already consumed".to_string());
        };
        match child.try_wait() {
            Ok(Some(status)) => {
                self.child = None;
                Ok(Some(status))
            }
            Ok(None) => Ok(None),
            Err(err) => Err(format!("failed polling plugin process: {err}")),
        }
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn validate_plugin_dir_path(path: &Path, label: &str) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() {
        return Err(format!("`{label}` cannot be empty"));
    }
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "refusing relative or parent-traversing `{label}` (must be an absolute path without `..`)"
        ));
    }
    Ok(path.to_path_buf())
}

fn validate_plugin_dir_env(raw: &str) -> Result<PathBuf, String> {
    let clean = raw.trim();
    if clean.is_empty() {
        return Err("`UIRAPIA_PLUGIN_DIR` cannot be empty".to_string());
    }
    validate_plugin_dir_path(Path::new(clean), "UIRAPIA_PLUGIN_DIR")
}

pub(crate) fn resolve_trusted_plugin_dir(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        return validate_plugin_dir_path(dir, "--plugin-dir");
    }
    if let Some(env_dir) = env::var_os("UIRAPIA_PLUGIN_DIR") {
        let raw = env_dir.to_string_lossy();
        return validate_plugin_dir_env(&raw);
    }
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .ok_or_else(|| "cannot resolve `$HOME` for `~/.uirapia/plugins`".to_string())?;
    let default_dir = PathBuf::from(home).join(".uirapia").join("plugins");
    validate_plugin_dir_path(&default_dir, "$HOME")
}

fn is_known_os_parent_symlink(path: &Path) -> bool {
    #[cfg(unix)]
    {
        matches!(
            path.to_str(),
            Some("/tmp" | "/var" | "/etc" | "/home" | "/var/run" | "/var/lock")
        )
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn validate_plugin_dir_ancestors(plugin_dir: &Path, allow_missing: bool) -> Result<(), String> {
    if plugin_dir
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "refusing parent-traversing plugin directory `{}`",
            plugin_dir.display()
        ));
    }
    let Some(parent) = plugin_dir.parent() else {
        return Ok(());
    };
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        match comp {
            Component::Prefix(prefix) => cur.push(prefix.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir | Component::ParentDir => {}
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        if !is_known_os_parent_symlink(&cur) {
                            return Err(format!(
                                "refusing symlinked ancestor directory `{}` for plugin directory `{}`",
                                cur.display(),
                                plugin_dir.display()
                            ));
                        }
                    }
                    Ok(meta) if !meta.file_type().is_dir() => {
                        return Err(format!(
                            "plugin directory ancestor `{}` is not a directory",
                            cur.display()
                        ));
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound && allow_missing => {
                        return Ok(());
                    }
                    Err(err) => {
                        return Err(format!(
                            "failed inspecting plugin directory `{}`: {err}",
                            cur.display()
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_existing_plugin_dir(plugin_dir: &Path) -> Result<PathBuf, String> {
    validate_plugin_dir_ancestors(plugin_dir, false)?;
    let meta = fs::symlink_metadata(plugin_dir).map_err(|err| {
        format!(
            "failed inspecting plugin directory `{}`: {err}",
            plugin_dir.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlinked plugin directory `{}`",
            plugin_dir.display()
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(format!(
            "plugin directory `{}` is not a directory",
            plugin_dir.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(format!(
                "refusing group- or world-writable plugin directory `{}` (mode {:04o}; expected owner-only `0o700`)",
                plugin_dir.display(),
                mode & 0o7777
            ));
        }
    }
    fs::canonicalize(plugin_dir).map_err(|err| {
        format!(
            "failed canonicalizing plugin directory `{}`: {err}",
            plugin_dir.display()
        )
    })
}

fn ensure_or_validate_plugin_dir(plugin_dir: &Path) -> Result<PathBuf, String> {
    validate_plugin_dir_ancestors(plugin_dir, true)?;
    let mut cur = PathBuf::new();
    for comp in plugin_dir.components() {
        match comp {
            Component::Prefix(prefix) => cur.push(prefix.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir | Component::ParentDir => {}
            Component::Normal(seg) => {
                cur.push(seg);
                if matches!(
                    fs::symlink_metadata(&cur),
                    Err(ref err) if err.kind() == io::ErrorKind::NotFound
                ) {
                    let mut builder = fs::DirBuilder::new();
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::DirBuilderExt as _;
                        builder.mode(0o700);
                    }
                    builder.create(&cur).map_err(|create_err| {
                        format!(
                            "failed creating plugin directory `{}`: {create_err}",
                            cur.display()
                        )
                    })?;
                }
            }
        }
    }
    validate_existing_plugin_dir(plugin_dir)
}

fn is_valid_env_name(name: &str) -> bool {
    let mut chars = name.bytes();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    chars.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_blocked_plugin_env_name(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "UIRAPIA_PLUGIN_PROTOCOL"
            | "UIRAPIA_PLUGIN_PASS_ENV"
            | "LD_PRELOAD"
            | "LD_LIBRARY_PATH"
            | "DYLD_INSERT_LIBRARIES"
            | "DYLD_LIBRARY_PATH"
    )
}

fn is_default_allowed_plugin_env_name(name: &str) -> bool {
    #[cfg(windows)]
    let normalized = name.to_ascii_uppercase();
    #[cfg(not(windows))]
    let normalized = name.to_string();
    let key = normalized.as_str();
    if matches!(
        key,
        "PATH"
            | "HOME"
            | "USERPROFILE"
            | "TMPDIR"
            | "TEMP"
            | "TMP"
            | "LANG"
            | "TERM"
            | "NO_COLOR"
            | "TZ"
            | "SSL_CERT_FILE"
            | "SSL_CERT_DIR"
            | "SYSTEMROOT"
            | "COMSPEC"
            | "PATHEXT"
    ) {
        return true;
    }
    key.strip_prefix("LC_").is_some_and(|suffix| {
        !suffix.is_empty()
            && suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

fn collect_plugin_child_env(
    parent_vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    let entries: Vec<(std::ffi::OsString, std::ffi::OsString)> = parent_vars.into_iter().collect();
    let mut opt_in: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (k, v) in &entries {
        if k.to_str()
            .is_some_and(|name| name.eq_ignore_ascii_case("UIRAPIA_PLUGIN_PASS_ENV"))
            && let Some(raw_list) = v.to_str()
        {
            for item in raw_list.split(',').map(str::trim) {
                if is_valid_env_name(item) && !is_blocked_plugin_env_name(item) {
                    #[cfg(windows)]
                    opt_in.insert(item.to_ascii_uppercase());
                    #[cfg(not(windows))]
                    opt_in.insert(item.to_string());
                }
            }
        }
    }

    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut out = Vec::new();
    for (k, v) in entries {
        let Some(name) = k.to_str() else {
            continue;
        };
        if is_blocked_plugin_env_name(name) {
            continue;
        }
        #[cfg(windows)]
        let dedup_key = name.to_ascii_uppercase();
        #[cfg(not(windows))]
        let dedup_key = name.to_string();
        if (is_default_allowed_plugin_env_name(name) || opt_in.contains(&dedup_key))
            && seen.insert(dedup_key)
        {
            out.push((k, v));
        }
    }
    out
}

fn plugin_binary_filename(name: &str) -> String {
    format!("uirapia-{name}{}", env::consts::EXE_SUFFIX)
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn load_registry(plugin_dir: &Path) -> Result<PluginRegistry, String> {
    match fs::symlink_metadata(plugin_dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(PluginRegistry::default());
        }
        Err(err) => {
            return Err(format!(
                "failed inspecting plugin directory `{}`: {err}",
                plugin_dir.display()
            ));
        }
        Ok(_) => {
            validate_existing_plugin_dir(plugin_dir)?;
        }
    }
    let reg_path = plugin_dir.join(REGISTRY_FILENAME);
    let meta = match fs::symlink_metadata(&reg_path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(PluginRegistry::default());
        }
        Err(err) => {
            return Err(format!("failed inspecting {}: {err}", reg_path.display()));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlinked plugin registry {}",
            reg_path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "plugin registry `{}` is not a regular file",
            reg_path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(format!(
                "refusing group- or world-writable plugin registry `{}` (mode {:04o}; expected owner-only `0o600`)",
                reg_path.display(),
                mode & 0o7777
            ));
        }
    }
    let bytes = read_bounded_regular_file(&reg_path, MAX_PLUGIN_REGISTRY_BYTES, true)?;
    let raw = String::from_utf8(bytes)
        .map_err(|err| format!("invalid UTF-8 in {}: {err}", reg_path.display()))?;
    toml::from_str(&raw).map_err(|err| format!("invalid TOML in {}: {err}", reg_path.display()))
}

fn save_registry(plugin_dir: &Path, reg: &PluginRegistry) -> Result<(), String> {
    ensure_or_validate_plugin_dir(plugin_dir)?;
    let reg_path = plugin_dir.join(REGISTRY_FILENAME);
    let mut sorted = reg.clone();
    sorted.plugins.sort_by(|a, b| a.name.cmp(&b.name));
    let serialized = toml::to_string_pretty(&sorted)
        .map_err(|err| format!("failed serializing plugin registry: {err}"))?;
    safe_write_file_atomic_no_symlink_with_mode(&reg_path, serialized.as_bytes(), Some(0o600))
        .map_err(String::from)
}

fn verify_plugin_binary_with_digests(
    plugin_dir: &Path,
    entry: &TrustedPluginEntry,
) -> Result<(PathBuf, ArtifactDigests), String> {
    let valid_name = validate_plugin_name(&entry.name)?;
    if !is_valid_sha256_hex(&entry.sha256) {
        return Err(format!(
            "plugin `{valid_name}` has invalid pinned SHA-256 `{}` in {}",
            entry.sha256, REGISTRY_FILENAME
        ));
    }
    let canonical_dir = validate_existing_plugin_dir(plugin_dir)?;
    let candidate = canonical_dir.join(plugin_binary_filename(valid_name));
    let meta = fs::symlink_metadata(&candidate).map_err(|err| {
        format!(
            "missing trusted plugin binary `{}`: {err}",
            candidate.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlinked plugin executable `{}`",
            candidate.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "plugin target `{}` is not a regular file",
            candidate.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(format!(
                "refusing group- or world-writable plugin executable `{}` (mode {:04o}; expected owner-only `0o700`)",
                candidate.display(),
                mode & 0o7777
            ));
        }
    }
    let canonical_bin = fs::canonicalize(&candidate)
        .map_err(|err| format!("failed canonicalizing `{}`: {err}", candidate.display()))?;
    if !canonical_bin.starts_with(&canonical_dir) {
        return Err(format!(
            "plugin binary `{}` escapes trusted directory `{}`",
            canonical_bin.display(),
            canonical_dir.display()
        ));
    }
    let digests = compute_file_artifact_digests(&canonical_bin, None, true)
        .map_err(|err| format!("failed hashing plugin `{valid_name}`: {err}"))?;
    if !digests.sha256.eq_ignore_ascii_case(&entry.sha256) {
        return Err(format!(
            "SHA-256 mismatch for plugin `{valid_name}`: expected {}, got {}",
            entry.sha256.to_ascii_lowercase(),
            digests.sha256
        ));
    }
    Ok((canonical_bin, digests))
}

fn verify_plugin_binary(plugin_dir: &Path, entry: &TrustedPluginEntry) -> Result<PathBuf, String> {
    verify_plugin_binary_with_digests(plugin_dir, entry).map(|(path, _)| path)
}

pub(crate) fn collect_verified_plugin_tool_components(
    plugin_dir: &Path,
    require_dir_exists: bool,
) -> Result<Vec<SbomToolComponent>, String> {
    match fs::symlink_metadata(plugin_dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if require_dir_exists {
                return Err(format!(
                    "plugin directory does not exist: {}",
                    plugin_dir.display()
                ));
            }
            return Ok(Vec::new());
        }
        Err(err) => {
            return Err(format!(
                "failed inspecting plugin directory `{}`: {err}",
                plugin_dir.display()
            ));
        }
        Ok(_) => {
            validate_existing_plugin_dir(plugin_dir)?;
        }
    }
    let reg = load_registry(plugin_dir)?;
    let mut tools = Vec::with_capacity(reg.plugins.len());
    for entry in reg.plugins {
        let (_canonical_bin, digests) = verify_plugin_binary_with_digests(plugin_dir, &entry)?;
        let mut tool = SbomToolComponent::new(entry.name.clone());
        tool.version = entry.version;
        tool.description = entry.description;
        tool.hashes
            .push(SbomHash::new("SHA-256".to_string(), digests.sha256.clone()));
        tool.omnibor_gitoid = Some(digests.omnibor_gitoid.clone());
        let mut ext_ref =
            SbomExternalReference::new("build-meta".to_string(), digests.omnibor_gitoid);
        ext_ref.comment = Some(format!("Verified plugin binary: uirapia-{}", entry.name));
        ext_ref
            .hashes
            .push(SbomHash::new("SHA-256".to_string(), digests.sha256));
        tool.external_references.push(ext_ref);
        tool.properties.push(SbomProperty::new(
            "uirapia:plugin_verified".to_string(),
            "true".to_string(),
        ));
        tools.push(tool);
    }
    tools.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(tools)
}

pub(crate) fn list_registered_plugins(plugin_dir: &Path) -> Result<Vec<PluginListItem>, String> {
    match fs::symlink_metadata(plugin_dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(format!(
                "failed inspecting plugin directory `{}`: {err}",
                plugin_dir.display()
            ));
        }
        Ok(_) => {
            validate_existing_plugin_dir(plugin_dir)?;
        }
    }
    let reg = load_registry(plugin_dir)?;
    let mut items = Vec::with_capacity(reg.plugins.len());
    for entry in reg.plugins {
        let status = match verify_plugin_binary(plugin_dir, &entry) {
            Ok(_) => "verified".to_string(),
            Err(err) => format!("untrusted: {err}"),
        };
        items.push(PluginListItem {
            name: entry.name,
            sha256: entry.sha256.to_ascii_lowercase(),
            version: entry.version,
            description: entry.description,
            status,
        });
    }
    Ok(items)
}

fn sanitize_plugin_stderr(err_bytes: &[u8]) -> String {
    sanitize_snippet(&uirapia_secrets::scrub_secrets(&String::from_utf8_lossy(
        err_bytes,
    )))
}

fn scrub_plugin_string(raw: &str) -> String {
    let scrubbed = uirapia_secrets::scrub_secrets(raw);
    let mut cleaned = sanitize_snippet(&scrubbed);
    uirapia_secrets::scrub_secrets_in_place(&mut cleaned);
    cleaned
}

fn scrub_optional_field(opt: Option<String>) -> Option<String> {
    opt.and_then(|raw| {
        let clean = scrub_plugin_string(&raw);
        (!clean.is_empty()).then_some(clean)
    })
}

fn scrub_plugin_finding(mut f: Finding) -> Finding {
    f.rule_id = scrub_plugin_string(&f.rule_id);
    f.owasp = scrub_optional_field(f.owasp.take());
    f.message = scrub_plugin_string(&f.message);
    if let Some(rem) = f.remediation.take() {
        f.remediation = Some(scrub_plugin_string(&rem));
    }
    let clean_path = scrub_plugin_string(&f.path.to_string_lossy());
    f.path = PathBuf::from(clean_path);
    if let Some(snip) = f.snippet.take() {
        f.snippet = Some(scrub_plugin_string(&snip));
    }
    f.fingerprint = scrub_plugin_string(&f.fingerprint);
    f.legacy_fingerprint = scrub_optional_field(f.legacy_fingerprint.take());
    f.purl = scrub_optional_field(f.purl.take());
    f.vex_status = scrub_optional_field(f.vex_status.take());
    f.vex_provenance = scrub_optional_field(f.vex_provenance.take());
    f.scope = scrub_optional_field(f.scope.take());
    f.vuln_id = scrub_optional_field(f.vuln_id.take());
    f.aliases = f
        .aliases
        .into_iter()
        .filter_map(|alias| scrub_optional_field(Some(alias)))
        .collect();
    f.attack_chains = f
        .attack_chains
        .into_iter()
        .filter_map(|mut chain| {
            chain.attack_chain_id = scrub_plugin_string(&chain.attack_chain_id);
            chain.pattern_id = scrub_plugin_string(&chain.pattern_id);
            chain.related_fingerprints = chain
                .related_fingerprints
                .into_iter()
                .filter_map(|fp| scrub_optional_field(Some(fp)))
                .collect();
            (!chain.attack_chain_id.is_empty() || !chain.pattern_id.is_empty()).then_some(chain)
        })
        .collect();
    f
}

fn parse_plugin_output(stdout_bytes: &[u8]) -> Result<Vec<Finding>, String> {
    let raw_str = String::from_utf8_lossy(stdout_bytes);
    let trimmed = raw_str.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|err| format!("plugin emitted invalid JSON on stdout: {err}"))?;
    let findings = if val
        .get("runs")
        .and_then(serde_json::Value::as_array)
        .is_some()
    {
        let sarif = parse_sarif_json(trimmed)?;
        sarif_to_findings(&sarif)
    } else if val
        .get("findings")
        .and_then(serde_json::Value::as_array)
        .is_some()
    {
        let env: PluginFindingsEnvelope = serde_json::from_str(trimmed)
            .map_err(|err| format!("invalid plugin `findings` envelope: {err}"))?;
        env.findings
    } else if val.is_array() {
        serde_json::from_str::<Vec<Finding>>(trimmed)
            .map_err(|err| format!("invalid plugin `Finding[]` array: {err}"))?
    } else {
        return Err(
            "plugin stdout must be OASIS SARIF 2.1.0, `{findings: [...]}`, or `[...]` JSON"
                .to_string(),
        );
    };
    Ok(findings.into_iter().map(scrub_plugin_finding).collect())
}

fn spawn_bounded_reader<R: Read + Send + 'static>(
    pipe: R,
    limit: usize,
) -> (
    thread::JoinHandle<()>,
    mpsc::Receiver<Result<Vec<u8>, String>>,
) {
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let res = pipe
            .take(u64::try_from(limit + 1).unwrap_or(u64::MAX))
            .read_to_end(&mut buf)
            .map(|_| buf)
            .map_err(|err| format!("failed reading plugin output stream: {err}"));
        let _ = tx.send(res);
    });
    (handle, rx)
}

fn spawn_bounded_stderr_reader<R: Read + Send + 'static>(
    mut pipe: R,
    limit: usize,
) -> (
    thread::JoinHandle<()>,
    mpsc::Receiver<Result<Vec<u8>, String>>,
) {
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let mut retained = Vec::new();
        let mut chunk = [0u8; 8192];
        let res = loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break Ok(retained),
                Ok(n) => {
                    if retained.len() < limit
                        && let Some(slice) = chunk.get(..n)
                    {
                        let remaining = limit - retained.len();
                        let take = remaining.min(slice.len());
                        if let Some(head) = slice.get(..take) {
                            retained.extend_from_slice(head);
                        }
                    }
                }
                Err(err) => {
                    break Err(format!("failed reading plugin stderr stream: {err}"));
                }
            }
        };
        let _ = tx.send(res);
    });
    (handle, rx)
}

fn wait_for_plugin_exit(
    guard: &mut ChildGuard,
    valid_name: &str,
    timeout_secs: u64,
    deadline: Instant,
) -> Result<std::process::ExitStatus, ScanError> {
    loop {
        match guard.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    guard.kill_and_wait();
                    return Err(ScanError::Engine(format!(
                        "plugin `{valid_name}` timed out after {timeout_secs}s"
                    )));
                }
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            Err(err) => {
                guard.kill_and_wait();
                return Err(ScanError::Engine(err));
            }
        }
    }
}

fn read_plugin_stdout_bounded(
    out_rx: &mpsc::Receiver<Result<Vec<u8>, String>>,
    guard: &mut ChildGuard,
    valid_name: &str,
    timeout_secs: u64,
    deadline: Instant,
) -> Result<Vec<u8>, ScanError> {
    let out_bytes = match out_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => {
            guard.kill_and_wait();
            return Err(ScanError::Engine(err));
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            guard.kill_and_wait();
            return Err(ScanError::Engine(format!(
                "plugin `{valid_name}` timed out after {timeout_secs}s"
            )));
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            guard.kill_and_wait();
            return Err(ScanError::Engine(
                "plugin stdout reader disconnected unexpectedly".to_string(),
            ));
        }
    };
    if out_bytes.len() > MAX_PLUGIN_STDOUT_BYTES {
        guard.kill_and_wait();
        return Err(ScanError::Engine(format!(
            "plugin `{valid_name}` stdout exceeded {MAX_PLUGIN_STDOUT_BYTES} byte safety limit"
        )));
    }
    Ok(out_bytes)
}

const ETXTBSY_RETRY_DELAYS_MS: &[u64] = &[2, 5, 10, 20, 40, 80];

fn is_executable_file_busy(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::ExecutableFileBusy
}

fn retry_on_executable_file_busy<T, F>(mut spawn_fn: F) -> io::Result<T>
where
    F: FnMut() -> io::Result<T>,
{
    for &delay_ms in ETXTBSY_RETRY_DELAYS_MS {
        match spawn_fn() {
            Ok(val) => return Ok(val),
            Err(err) if is_executable_file_busy(&err) => {
                thread::sleep(Duration::from_millis(delay_ms));
            }
            Err(err) => return Err(err),
        }
    }
    spawn_fn()
}

fn spawn_verified_plugin_child(
    verified_bin: &Path,
    workspace_root: &Path,
    plugin_args: &[String],
) -> io::Result<std::process::Child> {
    let child_env = collect_plugin_child_env(env::vars_os());
    retry_on_executable_file_busy(|| {
        Command::new(verified_bin)
            .args(plugin_args)
            .current_dir(workspace_root)
            .env_clear()
            .envs(
                child_env
                    .iter()
                    .map(|(k, v)| (k.as_os_str(), v.as_os_str())),
            )
            .env("UIRAPIA_PLUGIN_PROTOCOL", "v1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    })
}

pub(crate) fn execute_verified_plugin(
    plugin_dir: &Path,
    name: &str,
    workspace_root: &Path,
    plugin_args: &[String],
    timeout_secs: u64,
) -> Result<Vec<Finding>, ScanError> {
    const POST_EXIT_STDERR_DRAIN_MIN: Duration = Duration::from_millis(50);
    const POST_EXIT_STDERR_DRAIN_CAP: Duration = Duration::from_millis(250);

    if timeout_secs == 0 {
        return Err(ScanError::ConfigOrInput(
            "`--timeout-secs` must be >= 1".to_string(),
        ));
    }
    let valid_name =
        validate_plugin_name(name).map_err(|e| ScanError::ConfigOrInput(e.to_string()))?;
    let reg = load_registry(plugin_dir).map_err(ScanError::ConfigOrInput)?;
    let entry = reg
        .plugins
        .iter()
        .find(|p| p.name == valid_name)
        .ok_or_else(|| {
            ScanError::ConfigOrInput(format!(
                "plugin `{valid_name}` is not registered in {} (run `uirapia plugin trust <BINARY>` first)",
                plugin_dir.join(REGISTRY_FILENAME).display()
            ))
        })?;
    let verified_bin = verify_plugin_binary(plugin_dir, entry).map_err(ScanError::ConfigOrInput)?;

    let mut child = spawn_verified_plugin_child(&verified_bin, workspace_root, plugin_args)
        .map_err(|err| ScanError::Engine(format!("failed spawning `{valid_name}`: {err}")))?;

    let stdin_pipe = child.stdin.take();
    let Some(stdout_pipe) = child.stdout.take() else {
        return Err(ScanError::Engine(
            "failed capturing plugin stdout".to_string(),
        ));
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        return Err(ScanError::Engine(
            "failed capturing plugin stderr".to_string(),
        ));
    };
    let mut guard = ChildGuard::new(child);

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let (out_handle, out_rx) = spawn_bounded_reader(stdout_pipe, MAX_PLUGIN_STDOUT_BYTES);
    let (err_handle, err_rx) = spawn_bounded_stderr_reader(stderr_pipe, MAX_PLUGIN_STDERR_BYTES);

    // Write request JSON on a dedicated thread so oversized args (> 64 KiB pipe buffer)
    // cannot deadlock before the timeout deadline when a plugin ignores stdin.
    if let Some(mut stdin) = stdin_pipe {
        let req = PluginRequestEnvelope {
            protocol_version: "uirapia-plugin/v1",
            plugin: valid_name,
            workspace_root: workspace_root.to_string_lossy().into_owned(),
            args: plugin_args,
        };
        if let Ok(mut json_req) = serde_json::to_string(&req) {
            json_req.push('\n');
            thread::spawn(move || {
                let _ = stdin.write_all(json_req.as_bytes());
                drop(stdin);
            });
        }
    }

    let out_bytes =
        read_plugin_stdout_bounded(&out_rx, &mut guard, valid_name, timeout_secs, deadline)?;
    let status = wait_for_plugin_exit(&mut guard, valid_name, timeout_secs, deadline)?;

    let err_wait = deadline
        .saturating_duration_since(Instant::now())
        .clamp(POST_EXIT_STDERR_DRAIN_MIN, POST_EXIT_STDERR_DRAIN_CAP);
    let err_bytes = match err_rx.recv_timeout(err_wait) {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(err)) => return Err(ScanError::Engine(err)),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            return Err(ScanError::Engine(format!(
                "plugin `{valid_name}` timed out after {timeout_secs}s"
            )));
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Vec::new(),
    };
    let _ = out_handle.join();
    let _ = err_handle.join();

    let clean_err = sanitize_plugin_stderr(&err_bytes);
    let trimmed_err = clean_err.trim();
    if status.code() == Some(0) {
        return parse_plugin_output(&out_bytes).map_err(ScanError::Engine);
    }
    if status.code() == Some(1) && !String::from_utf8_lossy(&out_bytes).trim().is_empty() {
        return parse_plugin_output(&out_bytes).map_err(ScanError::Engine);
    }

    Err(ScanError::Engine(format!(
        "plugin `{valid_name}` failed with status {status}{}",
        if trimmed_err.is_empty() {
            String::new()
        } else {
            format!(": {trimmed_err}")
        }
    )))
}

fn classify_plugin_error(err: String) -> CliError {
    if err.contains("failed inspecting")
        || err.contains("failed creating")
        || err.contains("failed canonicalizing")
        || err.contains("failed reading")
        || err.contains("failed writing")
        || err.contains("failed removing")
        || err.contains("failed serializing")
        || err.contains("failed installing")
        || err.contains("failed chmod")
    {
        CliError::Engine(err)
    } else {
        CliError::Usage(err)
    }
}

#[derive(Debug)]
struct PluginListArgs {
    plugin_dir: Option<PathBuf>,
    json_fmt: bool,
}

fn parse_plugin_list_args(args: &[String]) -> Result<PluginListArgs, CliError> {
    let mut plugin_dir = None;
    let mut json_fmt = false;
    let mut after_double_dash = false;
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if after_double_dash {
            return Err(CliError::Usage(format!(
                "unexpected `plugin list` argument `{arg}`"
            )));
        }
        if arg == "--" {
            after_double_dash = true;
            idx += 1;
            continue;
        }
        let (flag, inline) = split_option_arg(arg);
        match flag {
            "--plugin-dir" => {
                let val = take_value(args, &mut idx, inline, "--plugin-dir", "a directory path")?;
                plugin_dir = Some(PathBuf::from(val));
            }
            "--format" | "-f" => {
                let val = take_value(args, &mut idx, inline, "--format", "text or json")?;
                json_fmt = TextOrJsonFormat::parse("--format", val)? == TextOrJsonFormat::Json;
            }
            other => {
                return Err(CliError::Usage(format_unknown_option(
                    "`plugin list` option",
                    other,
                    PLUGIN_LIST_KNOWN_FLAGS,
                )));
            }
        }
        idx += 1;
    }
    Ok(PluginListArgs {
        plugin_dir,
        json_fmt,
    })
}

fn cmd_plugin_list(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, PLUGIN_LIST_VALUE_FLAGS) {
        return crate::write_help(PLUGIN_LIST_USAGE);
    }
    let parsed = parse_plugin_list_args(args)?;

    let plugin_dir =
        resolve_trusted_plugin_dir(parsed.plugin_dir.as_deref()).map_err(classify_plugin_error)?;
    let items = list_registered_plugins(&plugin_dir).map_err(classify_plugin_error)?;
    if parsed.json_fmt {
        let mut stdout = io::stdout().lock();
        let json = serde_json::to_string_pretty(&items)
            .map_err(|e| CliError::Engine(format!("JSON error: {e}")))?;
        writeln!(stdout, "{json}").map_err(|e| CliError::Engine(e.to_string()))?;
    } else if items.is_empty() {
        let _ = writeln!(
            io::stderr(),
            "No trusted plugins registered in {}.",
            plugin_dir.display()
        );
    } else {
        let mut stdout = io::stdout().lock();
        for item in &items {
            let ver = sanitize_terminal_text(item.version.as_deref().unwrap_or("-"));
            writeln!(
                stdout,
                "{}\t{ver}\t{}\t{}",
                sanitize_terminal_text(&item.name),
                sanitize_terminal_text(&item.sha256),
                sanitize_terminal_text(&item.status)
            )
            .map_err(|e| CliError::Engine(e.to_string()))?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn infer_plugin_name_from_path(bin_path: &Path) -> Result<String, CliError> {
    let raw_stem = bin_path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| CliError::Usage("invalid plugin binary filename".to_string()))?;
    let trimmed = raw_stem.strip_prefix("uirapia-").unwrap_or(raw_stem);
    Ok(trimmed.to_string())
}

struct PluginTrustArgs {
    source: PathBuf,
    name_override: Option<String>,
    version: Option<String>,
    description: Option<String>,
    plugin_dir: Option<PathBuf>,
}

fn parse_plugin_trust_args(args: &[String]) -> Result<PluginTrustArgs, CliError> {
    let mut source: Option<PathBuf> = None;
    let mut name_override: Option<String> = None;
    let mut version: Option<String> = None;
    let mut description: Option<String> = None;
    let mut plugin_dir: Option<PathBuf> = None;

    let mut after_double_dash = false;
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if after_double_dash {
            if source.is_some() {
                return Err(CliError::Usage(format!(
                    "unexpected extra binary path `{arg}`"
                )));
            }
            source = Some(PathBuf::from(arg));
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
            "--name" => {
                name_override = Some(
                    take_value(args, &mut idx, inline, "--name", "a plugin name")?.to_string(),
                );
            }
            "--version" => {
                version = Some(
                    take_value(args, &mut idx, inline, "--version", "a version string")?
                        .to_string(),
                );
            }
            "--description" => {
                description = Some(
                    take_value(
                        args,
                        &mut idx,
                        inline,
                        "--description",
                        "a description string",
                    )?
                    .to_string(),
                );
            }
            "--plugin-dir" => {
                let val = take_value(args, &mut idx, inline, "--plugin-dir", "a directory path")?;
                plugin_dir = Some(PathBuf::from(val));
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(CliError::Usage(format_unknown_option(
                    "`plugin trust` option",
                    other,
                    PLUGIN_TRUST_KNOWN_FLAGS,
                )));
            }
            _ => {
                if source.is_some() {
                    return Err(CliError::Usage(format!(
                        "unexpected extra binary path `{arg}`"
                    )));
                }
                source = Some(PathBuf::from(arg));
            }
        }
        idx += 1;
    }

    let source = source.ok_or_else(|| {
        CliError::Usage(
            "expected `uirapia plugin trust <BINARY_PATH> [--name <NAME>] [--plugin-dir <DIR>]`"
                .to_string(),
        )
    })?;
    Ok(PluginTrustArgs {
        source,
        name_override,
        version,
        description,
        plugin_dir,
    })
}

fn copy_plugin_binary_atomic_0700(
    src: &Path,
    canonical_dir: &Path,
    dest: &Path,
) -> Result<String, CliError> {
    static PLUGIN_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    let mut src_file =
        open_regular_file_for_read(src, false).map_err(|e| CliError::Usage(e.to_string()))?;
    let pid = std::process::id();
    let subsec = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());

    let mut opened: Option<(fs::File, PathBuf)> = None;
    let mut last_err: Option<io::Error> = None;
    for _ in 0..16 {
        let seq = PLUGIN_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = canonical_dir.join(format!(".uirapia-plugin-tmp-{pid}-{seq}-{subsec}"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o700);
        }
        match opts.open(&tmp_path) {
            Ok(file) => {
                opened = Some((file, tmp_path));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
            }
            Err(err) => {
                return Err(CliError::Engine(format!(
                    "failed creating temporary plugin binary in `{}`: {err}",
                    canonical_dir.display()
                )));
            }
        }
    }

    let Some((mut tmp_file, tmp_path)) = opened else {
        return Err(CliError::Engine(format!(
            "failed creating unique temporary plugin binary in `{}`: {}",
            canonical_dir.display(),
            last_err.map_or_else(|| "AlreadyExists".to_string(), |e| e.to_string())
        )));
    };

    let copy_res = (|| -> io::Result<()> {
        io::copy(&mut src_file, &mut tmp_file)?;
        tmp_file.flush()?;
        tmp_file.sync_all()?;
        Ok(())
    })();
    drop(tmp_file);
    if let Err(err) = copy_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Engine(format!(
            "failed installing plugin `{}`: {err}",
            dest.display()
        )));
    }

    let sha256 = match sha256_file_hex(&tmp_path) {
        Ok(hex) => hex,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(CliError::Engine(err.to_string()));
        }
    };

    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Engine(format!(
            "failed installing plugin `{}`: {err}",
            dest.display()
        )));
    }

    Ok(sha256)
}

fn is_same_trust_file(src: &Path, src_meta: &fs::Metadata, dest: &Path) -> Result<bool, CliError> {
    let dest_meta = match fs::symlink_metadata(dest) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(CliError::Usage(format!(
                    "refusing to overwrite symlink `{}`",
                    dest.display()
                )));
            }
            if !m.file_type().is_file() {
                return Err(CliError::Usage(format!(
                    "plugin destination `{}` is not a regular file",
                    dest.display()
                )));
            }
            Some(m)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(CliError::Engine(format!(
                "failed inspecting destination `{}`: {err}",
                dest.display()
            )));
        }
    };

    let canon_src = fs::canonicalize(src).map_err(|e| {
        CliError::Usage(format!(
            "failed canonicalizing plugin source `{}`: {e}",
            src.display()
        ))
    })?;
    let canon_dest = dest_meta.as_ref().and_then(|_| fs::canonicalize(dest).ok());
    let mut same_file = canon_dest.as_deref() == Some(canon_src.as_path());
    #[cfg(unix)]
    if !same_file && let Some(ref dm) = dest_meta {
        use std::os::unix::fs::MetadataExt as _;
        if (src_meta.dev(), src_meta.ino()) == (dm.dev(), dm.ino()) {
            same_file = true;
        }
    }
    #[cfg(not(unix))]
    let _ = src_meta;
    Ok(same_file)
}

fn cmd_plugin_trust(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, PLUGIN_TRUST_VALUE_FLAGS) {
        return crate::write_help(PLUGIN_TRUST_USAGE);
    }
    let parsed = parse_plugin_trust_args(args)?;
    let src = parsed.source;
    let src_meta = fs::metadata(&src).map_err(|err| {
        CliError::Usage(format!(
            "plugin binary does not exist or is not a file: {} ({err})",
            src.display()
        ))
    })?;
    if !src_meta.file_type().is_file() {
        return Err(CliError::Usage(format!(
            "plugin binary does not exist or is not a file: {}",
            src.display()
        )));
    }
    let raw_name = match parsed.name_override {
        Some(n) => n,
        None => infer_plugin_name_from_path(&src)?,
    };
    let valid_name = validate_plugin_name(&raw_name)
        .map_err(|e| CliError::Usage(e.to_string()))?
        .to_string();
    let plugin_dir =
        resolve_trusted_plugin_dir(parsed.plugin_dir.as_deref()).map_err(classify_plugin_error)?;
    let canonical_dir =
        ensure_or_validate_plugin_dir(&plugin_dir).map_err(classify_plugin_error)?;
    let mut reg = load_registry(&canonical_dir).map_err(classify_plugin_error)?;

    let dest = canonical_dir.join(plugin_binary_filename(&valid_name));
    let same_file = is_same_trust_file(&src, &src_meta, &dest)?;

    let sha256 = if same_file {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dest_file = open_regular_file_for_read(&dest, true)
                .map_err(|e| CliError::Engine(e.to_string()))?;
            let mut perms = dest_file
                .metadata()
                .map_err(|e| CliError::Engine(format!("failed reading permissions: {e}")))?
                .permissions();
            perms.set_mode(0o700);
            dest_file.set_permissions(perms).map_err(|e| {
                CliError::Engine(format!("failed chmod 0700 {}: {e}", dest.display()))
            })?;
        }
        sha256_file_hex(&dest).map_err(|e| CliError::Engine(e.to_string()))?
    } else {
        copy_plugin_binary_atomic_0700(&src, &canonical_dir, &dest)?
    };

    reg.plugins.retain(|p| p.name != valid_name);
    reg.plugins.push(TrustedPluginEntry {
        name: valid_name.clone(),
        sha256: sha256.clone(),
        version: parsed.version,
        description: parsed.description,
    });
    save_registry(&canonical_dir, &reg).map_err(CliError::Engine)?;

    let _ = writeln!(
        io::stderr(),
        "uirapia plugin: trusted `{valid_name}` (sha256: {sha256}) -> {}",
        dest.display()
    );
    Ok(ExitCode::SUCCESS)
}

#[derive(Debug)]
struct PluginTargetArgs {
    target_name: Option<String>,
    plugin_dir: Option<PathBuf>,
}

fn parse_plugin_target_args(args: &[String], subcmd: &str) -> Result<PluginTargetArgs, CliError> {
    let mut target_name: Option<String> = None;
    let mut plugin_dir: Option<PathBuf> = None;
    let mut after_double_dash = false;
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if after_double_dash {
            if target_name.is_some() {
                return Err(CliError::Usage(format!(
                    "unexpected extra argument `{arg}`"
                )));
            }
            target_name = Some(
                validate_plugin_name(arg)
                    .map_err(|e| CliError::Usage(e.to_string()))?
                    .to_string(),
            );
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
            "--plugin-dir" => {
                let val = take_value(args, &mut idx, inline, "--plugin-dir", "a directory path")?;
                plugin_dir = Some(PathBuf::from(val));
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(CliError::Usage(format_unknown_option(
                    &format!("`plugin {subcmd}` option"),
                    other,
                    PLUGIN_TARGET_KNOWN_FLAGS,
                )));
            }
            _ => {
                if target_name.is_some() {
                    return Err(CliError::Usage(format!(
                        "unexpected extra argument `{arg}`"
                    )));
                }
                target_name = Some(
                    validate_plugin_name(arg)
                        .map_err(|e| CliError::Usage(e.to_string()))?
                        .to_string(),
                );
            }
        }
        idx += 1;
    }
    Ok(PluginTargetArgs {
        target_name,
        plugin_dir,
    })
}

fn cmd_plugin_verify(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, PLUGIN_TARGET_VALUE_FLAGS) {
        return crate::write_help(PLUGIN_VERIFY_USAGE);
    }
    let parsed = parse_plugin_target_args(args, "verify")?;
    let target_name = parsed.target_name;

    let plugin_dir =
        resolve_trusted_plugin_dir(parsed.plugin_dir.as_deref()).map_err(classify_plugin_error)?;
    let reg = load_registry(&plugin_dir).map_err(classify_plugin_error)?;
    let entries: Vec<&TrustedPluginEntry> = reg
        .plugins
        .iter()
        .filter(|e| target_name.as_deref().is_none_or(|wanted| e.name == wanted))
        .collect();
    if let Some(wanted) = &target_name
        && entries.is_empty()
    {
        return Err(CliError::Usage(format!(
            "plugin `{wanted}` is not registered in {}",
            plugin_dir.display()
        )));
    }
    if entries.is_empty() {
        let _ = writeln!(
            io::stderr(),
            "No trusted plugins registered in {}.",
            plugin_dir.display()
        );
        return Ok(ExitCode::SUCCESS);
    }

    let mut stdout = io::stdout().lock();
    let mut failed = false;
    for entry in &entries {
        let clean_name = sanitize_terminal_text(&entry.name);
        match verify_plugin_binary(&plugin_dir, entry) {
            Ok(_) => {
                writeln!(
                    stdout,
                    "ok   {clean_name} ({})",
                    sanitize_terminal_text(&entry.sha256)
                )
                .map_err(|e| CliError::Engine(format!("stdout error: {e}")))?;
            }
            Err(err) => {
                failed = true;
                writeln!(
                    stdout,
                    "FAIL {clean_name}: {}",
                    sanitize_terminal_text(&err)
                )
                .map_err(|e| CliError::Engine(format!("stdout error: {e}")))?;
            }
        }
    }
    if failed {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn cmd_plugin_remove(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, PLUGIN_TARGET_VALUE_FLAGS) {
        return crate::write_help(PLUGIN_REMOVE_USAGE);
    }
    let parsed = parse_plugin_target_args(args, "remove")?;
    let name = parsed.target_name.ok_or_else(|| {
        CliError::Usage("expected `uirapia plugin remove <NAME> [--plugin-dir <DIR>]`".to_string())
    })?;
    let plugin_dir =
        resolve_trusted_plugin_dir(parsed.plugin_dir.as_deref()).map_err(classify_plugin_error)?;
    let mut reg = load_registry(&plugin_dir).map_err(classify_plugin_error)?;
    let before = reg.plugins.len();
    reg.plugins.retain(|p| p.name != name);
    if reg.plugins.len() == before {
        return Err(CliError::Usage(format!(
            "plugin `{name}` is not registered in {}",
            plugin_dir.display()
        )));
    }
    save_registry(&plugin_dir, &reg).map_err(CliError::Engine)?;

    let bin_path = plugin_dir.join(plugin_binary_filename(&name));
    match fs::symlink_metadata(&bin_path) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                return Err(CliError::Usage(format!(
                    "refusing to remove directory `{}` as plugin binary",
                    bin_path.display()
                )));
            }
            if meta.file_type().is_file() || meta.file_type().is_symlink() {
                fs::remove_file(&bin_path).map_err(|err| {
                    CliError::Engine(format!(
                        "failed removing plugin binary `{}`: {err}",
                        bin_path.display()
                    ))
                })?;
            } else {
                return Err(CliError::Usage(format!(
                    "refusing to remove non-regular plugin entry `{}`",
                    bin_path.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CliError::Engine(format!(
                "failed inspecting plugin binary `{}`: {err}",
                bin_path.display()
            )));
        }
    }
    let _ = writeln!(io::stderr(), "uirapia plugin: removed `{name}`");
    Ok(ExitCode::SUCCESS)
}

struct PluginRunArgs {
    name: String,
    plugin_dir: Option<PathBuf>,
    fmt: OutputFormat,
    fail_on_override: Option<Severity>,
    baseline: Option<PathBuf>,
    timeout_secs: u64,
    output: OutputDest,
    color: ColorChoice,
    passthrough: Vec<String>,
}

pub(crate) const PLUGIN_RUN_KNOWN_FLAGS: &[&str] = &[
    "--plugin-dir",
    "--format",
    "-f",
    "--fail-on",
    "--baseline",
    "--timeout-secs",
    "--output",
    "-o",
    "--color",
    "--help",
    "-h",
];

fn apply_plugin_run_flag(
    flag: &str,
    inline: Option<&str>,
    args: &[String],
    idx: &mut usize,
    parsed: &mut PluginRunArgs,
) -> Result<(), CliError> {
    match flag {
        "--plugin-dir" => {
            let val = take_value(args, idx, inline, "--plugin-dir", "a directory path")?;
            parsed.plugin_dir = Some(PathBuf::from(val));
        }
        "--format" | "-f" => {
            let val = take_value(args, idx, inline, "--format", "text, json, or sarif")?;
            let parsed_fmt = OutputFormat::parse(val)?;
            if matches!(parsed_fmt, OutputFormat::CycloneDx | OutputFormat::OpenVex) {
                return Err(CliError::Usage(
                    "`plugin run` supports `--format text|json|sarif` (plugins emit findings without SBOM components)".to_string(),
                ));
            }
            parsed.fmt = parsed_fmt;
        }
        "--fail-on" => {
            let val = take_value(args, idx, inline, "--fail-on", "a severity")?;
            let parsed_sev = Severity::parse(val).ok_or_else(|| {
                CliError::Usage(format_invalid_value(
                    "--fail-on",
                    val,
                    &["info", "low", "medium", "high", "critical"],
                ))
            })?;
            parsed.fail_on_override = Some(parsed_sev);
        }
        "--baseline" => {
            let val = take_value(args, idx, inline, "--baseline", "a file path")?;
            parsed.baseline = Some(PathBuf::from(val));
        }
        "--timeout-secs" => {
            let val = take_value(args, idx, inline, "--timeout-secs", "seconds (>= 1)")?;
            let parsed_timeout = val
                .parse::<u64>()
                .map_err(|_| CliError::Usage(format!("invalid --timeout-secs `{val}`")))?;
            if parsed_timeout == 0 {
                return Err(CliError::Usage("`--timeout-secs` must be >= 1".to_string()));
            }
            parsed.timeout_secs = parsed_timeout;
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
                "`plugin run` option",
                other,
                PLUGIN_RUN_KNOWN_FLAGS,
            )));
        }
    }
    Ok(())
}

fn parse_plugin_run_args(args: &[String]) -> Result<PluginRunArgs, CliError> {
    let mut name: Option<String> = None;
    let mut parsed = PluginRunArgs {
        name: String::new(),
        plugin_dir: None,
        fmt: OutputFormat::Text,
        fail_on_override: None,
        baseline: None,
        timeout_secs: DEFAULT_PLUGIN_TIMEOUT_SECS,
        output: OutputDest::Stdout,
        color: ColorChoice::Auto,
        passthrough: Vec::new(),
    };

    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if arg == "--" {
            if let Some(rest) = args.get(idx + 1..) {
                parsed.passthrough.extend(rest.iter().cloned());
            }
            break;
        }
        let (flag, inline) = split_option_arg(arg);
        if flag.starts_with('-') && flag != "-" {
            apply_plugin_run_flag(flag, inline, args, &mut idx, &mut parsed)?;
        } else {
            if name.is_some() {
                return Err(CliError::Usage(format!(
                    "unexpected extra argument `{arg}` (pass plugin flags after `--`)"
                )));
            }
            name = Some(
                validate_plugin_name(arg)
                    .map_err(|e| CliError::Usage(e.to_string()))?
                    .to_string(),
            );
        }
        idx += 1;
    }

    parsed.name = name.ok_or_else(|| {
        CliError::Usage(
            "expected `uirapia plugin run <NAME> [--plugin-dir <DIR>] [-- <ARGS...>]`".to_string(),
        )
    })?;
    Ok(parsed)
}

fn cmd_plugin_run(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, PLUGIN_RUN_VALUE_FLAGS) {
        return crate::write_help(PLUGIN_RUN_USAGE);
    }
    let parsed = parse_plugin_run_args(args)?;
    let plugin_dir =
        resolve_trusted_plugin_dir(parsed.plugin_dir.as_deref()).map_err(classify_plugin_error)?;
    let cwd =
        env::current_dir().map_err(|e| CliError::Engine(format!("failed resolving CWD: {e}")))?;
    let ws_root = discover_workspace_root(&cwd);
    let repo_cfg =
        UirapiaConfig::load_from_root(&ws_root).map_err(|e| CliError::Usage(e.to_string()))?;
    let resolved_bl = resolve_default_baseline(&ws_root, parsed.baseline.as_deref());
    let loaded_baseline = if let Some(bp) = resolved_bl {
        Some(Baseline::load(&bp).map_err(|e| CliError::Usage(e.to_string()))?)
    } else {
        None
    };
    let effective_fail_on = parsed
        .fail_on_override
        .or(repo_cfg.scan.fail_on)
        .unwrap_or(Severity::High);

    let raw_findings = execute_verified_plugin(
        &plugin_dir,
        &parsed.name,
        &ws_root,
        &parsed.passthrough,
        parsed.timeout_secs,
    )
    .map_err(|err| match err {
        ScanError::ConfigOrInput(m) => classify_plugin_error(m),
        ScanError::Engine(m) => CliError::Engine(m),
    })?;

    let finalized = finalize_findings(raw_findings, loaded_baseline.as_ref());

    let vex_policy = loaded_baseline
        .clone()
        .map(|bl| uirapia_core::VexPolicy::from_baseline(bl, uirapia_core::VexAuthority::Local));
    let report = ScanReport {
        findings: finalized.findings,
        attack_chains: Vec::new(),
        suppressed_findings: finalized.suppressed_findings,
        vex_policy,
        files_scanned: 1,
        history_commits_scanned: 0,
        suppressed_count: finalized.suppressed_count,
        effective_fail_on,
        effective_fail_on_ssvc: None,
        asset_context: uirapia_core::ContextSectionConfig::default(),
        workspace_name: parsed.name.clone(),
        sbom_report: SbomReport::default(),
        active_rules: all_builtin_rules(),
        advisories_status: None,
        git_history_ran: false,
        git_history_skipped_note: None,
        effective_max_line_bytes: None,
        skipped_long_line_files: Vec::new(),
        slow_files: Vec::new(),
        rule_policy_audit: uirapia_core::RulePolicyAudit::default(),
    };

    let color = parsed.color.should_color(parsed.output.is_stdout());
    write_scan_report(parsed.fmt, &report, color, &parsed.output)?;

    let blocking = report
        .findings
        .iter()
        .filter(|f| f.severity >= effective_fail_on)
        .count();
    let _ = writeln!(
        io::stderr(),
        "uirapia plugin `{}`: {} finding(s) ({blocking} >= {effective_fail_on}, {} suppressed)",
        parsed.name,
        report.findings.len(),
        report.suppressed_count
    );

    if blocking > 0 {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

pub(crate) fn cmd_plugin(args: &[String]) -> Result<ExitCode, CliError> {
    let Some(subcmd) = args.first().map(String::as_str) else {
        return Err(CliError::Usage(
            "expected `uirapia plugin <list|trust|verify|remove|run>`".to_string(),
        ));
    };
    let rest = args.get(1..).unwrap_or(&[]);
    match subcmd {
        "-h" | "--help" => crate::write_help(PLUGIN_USAGE),
        "help" => match rest {
            [] => crate::write_help(PLUGIN_USAGE),
            [topic] if topic == "list" => crate::write_help(PLUGIN_LIST_USAGE),
            [topic] if topic == "trust" => crate::write_help(PLUGIN_TRUST_USAGE),
            [topic] if topic == "verify" => crate::write_help(PLUGIN_VERIFY_USAGE),
            [topic] if topic == "remove" => crate::write_help(PLUGIN_REMOVE_USAGE),
            [topic] if topic == "run" => crate::write_help(PLUGIN_RUN_USAGE),
            [topic, extra, ..]
                if matches!(
                    topic.as_str(),
                    "list" | "trust" | "verify" | "remove" | "run"
                ) =>
            {
                Err(CliError::Usage(format!(
                    "unexpected help argument `{extra}` for `uirapia plugin help {topic}`"
                )))
            }
            [other, ..] => Err(CliError::Usage(format_unknown_option(
                "`plugin` help topic",
                other,
                &["list", "trust", "verify", "remove", "run"],
            ))),
        },
        "list" => cmd_plugin_list(rest),
        "trust" => cmd_plugin_trust(rest),
        "verify" => cmd_plugin_verify(rest),
        "remove" => cmd_plugin_remove(rest),
        "run" => cmd_plugin_run(rest),
        unknown => Err(CliError::Usage(format!(
            "{} (expected `list`, `trust`, `verify`, `remove`, or `run`)",
            format_unknown_option(
                "`plugin` subcommand",
                unknown,
                &["list", "trust", "verify", "remove", "run"]
            )
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn plugin_parsers_support_double_dash_and_reject_extra_positionals() {
        let list_ok =
            parse_plugin_list_args(&owned(&["--plugin-dir", "pdir", "--format", "json", "--"]));
        assert!(list_ok.is_ok_and(|p| p.json_fmt && p.plugin_dir == Some(PathBuf::from("pdir"))));
        assert!(parse_plugin_list_args(&owned(&["--", "extra"])).is_err());
        assert!(parse_plugin_list_args(&owned(&["extra"])).is_err());

        let trust_ok = parse_plugin_trust_args(&owned(&["--name", "demo", "--", "-tool.bin"]));
        assert!(trust_ok.is_ok_and(|p| {
            p.source.as_path() == Path::new("-tool.bin")
                && p.name_override.as_deref() == Some("demo")
        }));
        assert!(parse_plugin_trust_args(&owned(&["--", "-a.bin", "-b.bin"])).is_err());

        let verify_ok =
            parse_plugin_target_args(&owned(&["--plugin-dir", "pdir", "--", "demo"]), "verify");
        assert!(verify_ok.is_ok_and(|p| p.target_name.as_deref() == Some("demo")));
        assert!(parse_plugin_target_args(&owned(&["--", "-bad"]), "verify").is_err());
        assert!(parse_plugin_target_args(&owned(&["demo", "extra"]), "verify").is_err());

        let remove_ok = parse_plugin_target_args(&owned(&["--", "demo"]), "remove");
        assert!(remove_ok.is_ok_and(|p| p.target_name.as_deref() == Some("demo")));
        assert!(parse_plugin_target_args(&owned(&["--", "demo", "extra"]), "remove").is_err());
    }

    #[test]
    fn sanitize_plugin_stderr_scrubs_secrets_straddling_truncation_boundary() {
        let tok = concat!("gho_", "PluginStderrSecretToken1234567890123");
        let prefix = "e".repeat(225);
        let raw_stderr = format!("{prefix} token={tok} trailing");
        let cleaned = sanitize_plugin_stderr(raw_stderr.as_bytes());
        assert!(!cleaned.contains(tok));
        assert!(!cleaned.contains("PluginStderrSecretToken"));
    }

    #[test]
    fn plugin_dir_env_and_flag_validation_rejects_relative_parent_and_empty() {
        assert!(resolve_trusted_plugin_dir(Some(Path::new(""))).is_err());
        assert_eq!(
            resolve_trusted_plugin_dir(Some(Path::new("/tmp/custom-plugins"))).ok(),
            Some(PathBuf::from("/tmp/custom-plugins"))
        );
        if env::var_os("UIRAPIA_PLUGIN_DIR").is_none() {
            assert!(resolve_trusted_plugin_dir(None).is_ok());
        }

        for bad in [
            "",
            "   ",
            ".",
            "./plugins",
            ".\\plugins",
            "plugins",
            ".uirapia/plugins",
            "../evil",
            "/tmp/../evil",
        ] {
            assert!(
                validate_plugin_dir_env(bad).is_err(),
                "expected validate_plugin_dir_env to reject {bad:?}"
            );
            assert!(
                resolve_trusted_plugin_dir(Some(Path::new(bad))).is_err(),
                "expected resolve_trusted_plugin_dir(--plugin-dir) to reject {bad:?}"
            );
        }
        #[cfg(unix)]
        {
            assert_eq!(
                validate_plugin_dir_env(" /var/lib/uirapia/plugins ").ok(),
                Some(PathBuf::from("/var/lib/uirapia/plugins"))
            );
        }
    }

    #[test]
    fn parse_plugin_run_and_all_cli_parsers_cover_flags_and_errors() {
        let run_ok = parse_plugin_run_args(&owned(&[
            "demo",
            "--plugin-dir=pdir",
            "-f=SARIF",
            "--fail-on=MEDIUM",
            "--baseline=bl.json",
            "--timeout-secs=15",
            "-o=out.sarif",
            "--color=never",
            "--",
            "--region",
            "us-east-1",
        ]));
        assert!(run_ok.is_ok_and(|p| {
            p.name == "demo"
                && p.plugin_dir == Some(PathBuf::from("pdir"))
                && p.fmt == OutputFormat::Sarif
                && p.fail_on_override == Some(Severity::Medium)
                && p.baseline == Some(PathBuf::from("bl.json"))
                && p.timeout_secs == 15
                && p.output == OutputDest::File(PathBuf::from("out.sarif"))
                && p.color == ColorChoice::Never
                && p.passthrough == owned(&["--region", "us-east-1"])
        }));

        for bad in [
            vec![],
            vec!["demo", "--timeout-secs", "0"],
            vec!["demo", "--timeout-secs", "abc"],
            vec!["demo", "--timeout-secs"],
            vec!["demo", "--fail-on", "bogus"],
            vec!["demo", "--format", "xml"],
            vec!["demo", "--format", "cyclonedx"],
            vec!["demo", "--format", "openvex"],
            vec!["demo", "--color=rainbow"],
            vec!["demo", "--output="],
            vec!["demo", "--unknown"],
            vec!["demo", "extra"],
        ] {
            assert!(
                parse_plugin_run_args(&owned(&bad)).is_err(),
                "expected err for {bad:?}"
            );
        }

        assert!(parse_plugin_list_args(&owned(&["--format", "text"])).is_ok());
        assert!(parse_plugin_list_args(&owned(&["--format", "yaml"])).is_err());
        assert!(parse_plugin_list_args(&owned(&["--bogus"])).is_err());

        assert!(
            parse_plugin_trust_args(&owned(&[
                "--version",
                "1.0.0",
                "--description",
                "desc",
                "--plugin-dir",
                "pdir",
                "uirapia-demo",
            ]))
            .is_ok()
        );
        assert!(parse_plugin_trust_args(&owned(&[])).is_err());
        assert!(parse_plugin_trust_args(&owned(&["--bogus", "a"])).is_err());
        assert!(parse_plugin_trust_args(&owned(&["a", "b"])).is_err());

        assert!(parse_plugin_target_args(&owned(&["--bogus"]), "verify").is_err());
        assert_eq!(
            infer_plugin_name_from_path(Path::new("uirapia-aws"))
                .ok()
                .as_deref(),
            Some("aws")
        );
        assert_eq!(
            infer_plugin_name_from_path(Path::new("custom"))
                .ok()
                .as_deref(),
            Some("custom")
        );
    }

    #[test]
    fn scrub_plugin_finding_and_parse_plugin_output_sanitize_all_fields() {
        let tok = concat!("ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
        let mut raw_finding = Finding::new(
            format!("ORG\x1b[31m-\u{202E}-{tok}"),
            uirapia_core::EngineKind::Iac,
            Severity::High,
            uirapia_core::Confidence::High,
            format!("Msg\x1b[31m\u{202E}-{tok}"),
            PathBuf::from(format!("src/\x1b[31m\u{202E}a-{tok}.py")),
            uirapia_core::SourcePosition::one(),
            format!("fp\x1b[31m\u{202E}-{tok}"),
        );
        raw_finding.cwe = uirapia_core::CweId::new(78);
        raw_finding.owasp = Some(format!("A03\x1b[31m\u{202E}-{tok}"));
        raw_finding.remediation = Some(format!("Rem\x1b[31m\u{202E}-{tok}"));
        raw_finding.snippet = Some(format!("Snip\x1b[31m\u{202E}-{tok}"));
        raw_finding.legacy_fingerprint = Some(format!("lfp\x1b[31m\u{202E}-{tok}"));
        raw_finding.purl = Some(format!("pkg:npm/a@1.0.0\x1b[31m\u{202E}-{tok}"));
        raw_finding.vex_status = Some(format!("affected\x1b[31m\u{202E}-{tok}"));
        raw_finding.scope = Some(format!("scope\x1b[31m\u{202E}-{tok}"));
        raw_finding.vuln_id = Some(format!("CVE-2024-1\x1b[31m\u{202E}-{tok}"));
        raw_finding.aliases = vec![
            format!("GHSA-1\x1b[31m\u{202E}-{tok}"),
            "\x1b[31m\u{202E}".to_string(),
        ];
        let clean = scrub_plugin_finding(raw_finding);
        assert_eq!(clean.aliases.len(), 1);
        for val in [
            clean.rule_id.as_str(),
            clean.owasp.as_deref().unwrap_or(""),
            clean.message.as_str(),
            clean.remediation.as_deref().unwrap_or(""),
            &clean.path.to_string_lossy(),
            clean.snippet.as_deref().unwrap_or(""),
            clean.fingerprint.as_str(),
            clean.legacy_fingerprint.as_deref().unwrap_or(""),
            clean.purl.as_deref().unwrap_or(""),
            clean.vex_status.as_deref().unwrap_or(""),
            clean.scope.as_deref().unwrap_or(""),
            clean.vuln_id.as_deref().unwrap_or(""),
            clean.aliases.first().map_or("", String::as_str),
        ] {
            assert_ne!(val, "");
            assert!(!val.contains(tok), "leaked token in sanitized value");
            assert!(!val.contains('\x1b'));
            assert!(!val.contains('\u{202E}'));
        }

        // Empty optional fields collapse to None when stripped completely.
        let mut empty_opt = Finding::new(
            "R1".to_string(),
            uirapia_core::EngineKind::Sast,
            Severity::Low,
            uirapia_core::Confidence::Low,
            "ok".to_string(),
            PathBuf::from("a.py"),
            uirapia_core::SourcePosition::one(),
            "f".repeat(64),
        );
        empty_opt.owasp = Some("\x1b[31m\u{202E}".to_string());
        empty_opt.legacy_fingerprint = Some("\x1b[31m".to_string());
        empty_opt.purl = Some("\u{202E}".to_string());
        empty_opt.vex_status = Some("\x1b[0m".to_string());
        empty_opt.scope = Some("\x1b[31m".to_string());
        empty_opt.vuln_id = Some("\u{202E}".to_string());
        empty_opt.aliases = vec!["\x1b[0m".to_string()];
        empty_opt = scrub_plugin_finding(empty_opt);
        assert!(empty_opt.owasp.is_none());
        assert!(empty_opt.legacy_fingerprint.is_none());
        assert!(empty_opt.purl.is_none());
        assert!(empty_opt.vex_status.is_none());
        assert!(empty_opt.scope.is_none());
        assert!(empty_opt.vuln_id.is_none());
        assert_eq!(empty_opt.aliases, [] as [String; 0]);

        // `parse_plugin_output` formats: empty, array, findings envelope, SARIF, and errors.
        assert!(parse_plugin_output(b"   \n").is_ok_and(|v| v.is_empty()));
        assert!(parse_plugin_output(b"not-json").is_err());
        assert!(parse_plugin_output(b"{}").is_err());
        assert!(parse_plugin_output(b"{\"findings\": [123]}").is_err());
        assert!(parse_plugin_output(b"[123]").is_err());

        let finding_json = serde_json::json!({
            "findings": [{
                "rule_id": format!("R1-{tok}"),
                "engine": "sast",
                "severity": "medium",
                "confidence": "high",
                "cwe": null,
                "owasp": null,
                "message": format!("bad {tok}"),
                "remediation": null,
                "path": "x.py",
                "start": { "line": 1, "column": 1 },
                "snippet": null,
                "fingerprint": "a".repeat(64)
            }]
        });
        let env_res = parse_plugin_output(finding_json.to_string().as_bytes());
        assert!(env_res.is_ok_and(|v| {
            v.len() == 1 && v.first().is_some_and(|f| !f.rule_id.contains(tok))
        }));
    }

    #[test]
    fn scrub_plugin_finding_sanitizes_attack_chains_fields() {
        let tok = concat!("ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
        let mut f = Finding::new(
            "R1".to_string(),
            uirapia_core::EngineKind::Iac,
            Severity::High,
            uirapia_core::Confidence::High,
            "ok".to_string(),
            PathBuf::from("a.yaml"),
            uirapia_core::SourcePosition::one(),
            "f".repeat(64),
        );
        let mk_chain = |chain_id: &str, pat_id: &str, fps: serde_json::Value| {
            serde_json::from_value(serde_json::json!({
                "attack_chain_id": chain_id,
                "pattern_id": pat_id,
                "effective_priority": "critical",
                "role": "credential",
                "chain_steps": 2,
                "related_fingerprints": fps
            }))
        };
        let sanitized_chain = mk_chain(
            &format!("chain\x1b[31m\u{202E}-{tok}"),
            &format!("UIRAPIA-CHAIN-003\x1b[31m\u{202E}-{tok}"),
            serde_json::json!([format!("rfp\x1b[31m\u{202E}-{tok}"), "\x1b[31m\u{202E}"]),
        );
        let empty_chain = mk_chain("\x1b[31m\u{202E}", "\u{202E}", serde_json::json!([]));
        let id_only_chain = mk_chain("CHAIN-1", "", serde_json::json!([]));
        let pattern_only_chain = mk_chain("", "UIRAPIA-CHAIN-001", serde_json::json!([]));
        if let (Ok(c1), Ok(c2), Ok(c3), Ok(c4)) = (
            sanitized_chain,
            empty_chain,
            id_only_chain,
            pattern_only_chain,
        ) {
            f.attack_chains = vec![c1, c2, c3, c4];
        }
        let clean = scrub_plugin_finding(f);
        assert_eq!(clean.attack_chains.len(), 3);
        if let Some(chain) = clean.attack_chains.first() {
            assert_eq!(chain.related_fingerprints.len(), 1);
            for cval in [
                chain.attack_chain_id.as_str(),
                chain.pattern_id.as_str(),
                chain
                    .related_fingerprints
                    .first()
                    .map_or("", String::as_str),
            ] {
                assert_ne!(cval, "");
                assert!(!cval.contains(tok), "leaked token in attack_chains");
                assert!(!cval.contains('\x1b'));
                assert!(!cval.contains('\u{202E}'));
            }
        }
        assert_eq!(
            clean
                .attack_chains
                .get(1)
                .map(|c| (c.attack_chain_id.as_str(), c.pattern_id.as_str())),
            Some(("CHAIN-1", ""))
        );
        assert_eq!(
            clean
                .attack_chains
                .get(2)
                .map(|c| (c.attack_chain_id.as_str(), c.pattern_id.as_str())),
            Some(("", "UIRAPIA-CHAIN-001"))
        );
    }

    #[cfg(unix)]
    fn make_owner_only_dir(path: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt as _;
        if fs::create_dir_all(path).is_err() {
            return false;
        }
        let Ok(meta) = fs::metadata(path) else {
            return false;
        };
        let mut perms = meta.permissions();
        perms.set_mode(0o700);
        fs::set_permissions(path, perms).is_ok()
    }

    #[cfg(unix)]
    #[test]
    fn registry_and_plugin_dir_reject_symlinks_and_writable_modes() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let Ok(dir) = tempfile::tempdir() else {
            return;
        };
        let pdir = dir.path().join("plugins");

        assert!(list_registered_plugins(&pdir).is_ok_and(|v| v.is_empty()));
        assert!(load_registry(&pdir).is_ok_and(|r| r.plugins.is_empty()));
        assert!(!pdir.exists());

        let reg = PluginRegistry {
            plugins: vec![TrustedPluginEntry {
                name: "demo".to_string(),
                sha256: "a".repeat(64),
                version: Some("0.1.0".to_string()),
                description: Some("demo plugin".to_string()),
            }],
        };
        assert!(save_registry(&pdir, &reg).is_ok());
        assert_eq!(
            fs::symlink_metadata(&pdir).map_or(0, |m| m.permissions().mode() & 0o777),
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(pdir.join(REGISTRY_FILENAME))
                .map_or(0, |m| m.permissions().mode() & 0o777),
            0o600
        );
        assert!(list_registered_plugins(&pdir).is_ok_and(|items| {
            items.len() == 1
                && items
                    .first()
                    .is_some_and(|item| item.status.starts_with("untrusted:"))
        }));

        let file_pdir = dir.path().join("file-pdir");
        assert!(fs::write(&file_pdir, b"not a dir").is_ok());
        assert!(validate_existing_plugin_dir(&file_pdir).is_err());

        let link_pdir = dir.path().join("link-pdir");
        assert!(symlink(&pdir, &link_pdir).is_ok());
        assert!(validate_existing_plugin_dir(&link_pdir).is_err());
        assert!(list_registered_plugins(&link_pdir).is_err());
        assert!(save_registry(&link_pdir, &reg).is_err());

        let dangling_pdir = dir.path().join("dangling-pdir");
        assert!(symlink(dir.path().join("missing"), &dangling_pdir).is_ok());
        assert!(validate_existing_plugin_dir(&dangling_pdir).is_err());
        assert!(save_registry(&dangling_pdir, &reg).is_err());

        let open_pdir = dir.path().join("open-pdir");
        assert!(fs::create_dir_all(&open_pdir).is_ok());
        if let Ok(meta) = fs::metadata(&open_pdir) {
            let mut perms = meta.permissions();
            perms.set_mode(0o777);
            assert!(fs::set_permissions(&open_pdir, perms).is_ok());
        }
        assert!(validate_existing_plugin_dir(&open_pdir).is_err());
        assert!(save_registry(&open_pdir, &reg).is_err());
        assert_eq!(
            fs::symlink_metadata(&open_pdir).map_or(0, |m| m.permissions().mode() & 0o777),
            0o777
        );
    }

    #[cfg(unix)]
    #[test]
    fn registry_loader_and_binary_verifier_reject_malformed_oversized_and_writable_inputs() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let Ok(dir) = tempfile::tempdir() else {
            return;
        };
        let pdir = dir.path().join("plugins");
        assert!(make_owner_only_dir(&pdir));
        let reg_entry = TrustedPluginEntry {
            name: "demo".to_string(),
            sha256: "a".repeat(64),
            version: None,
            description: None,
        };
        let reg = PluginRegistry {
            plugins: vec![reg_entry.clone()],
        };

        let bad_hex_entry = TrustedPluginEntry {
            name: "demo".to_string(),
            sha256: "not-hex".to_string(),
            version: None,
            description: None,
        };
        assert!(verify_plugin_binary(&pdir, &bad_hex_entry).is_err());

        let bad_reg_path = pdir.join(REGISTRY_FILENAME);
        assert!(fs::write(&bad_reg_path, b"plugins = []").is_ok());
        if let Ok(meta) = fs::metadata(&bad_reg_path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o666);
            assert!(fs::set_permissions(&bad_reg_path, perms).is_ok());
        }
        assert!(load_registry(&pdir).is_err());
        assert!(fs::remove_file(&bad_reg_path).is_ok());

        assert!(fs::create_dir(&bad_reg_path).is_ok());
        assert!(load_registry(&pdir).is_err());
        assert!(fs::remove_dir(&bad_reg_path).is_ok());

        assert!(fs::write(&bad_reg_path, [0xffu8, 0xfe]).is_ok());
        if let Ok(meta) = fs::metadata(&bad_reg_path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            assert!(fs::set_permissions(&bad_reg_path, perms).is_ok());
        }
        assert!(load_registry(&pdir).is_err());

        assert!(fs::write(&bad_reg_path, "not = [valid").is_ok());
        assert!(load_registry(&pdir).is_err());

        let oversized_len = usize::try_from(MAX_PLUGIN_REGISTRY_BYTES).unwrap_or(1024 * 1024) + 10;
        assert!(fs::write(&bad_reg_path, vec![b' '; oversized_len]).is_ok());
        assert!(load_registry(&pdir).is_err());
        assert!(fs::remove_file(&bad_reg_path).is_ok());

        assert!(symlink(dir.path().join("nowhere"), &bad_reg_path).is_ok());
        assert!(load_registry(&pdir).is_err());
        assert!(save_registry(&pdir, &reg).is_err());

        let bin_dir_path = pdir.join("uirapia-demo");
        assert!(fs::create_dir(&bin_dir_path).is_ok());
        assert!(verify_plugin_binary(&pdir, &reg_entry).is_err());
        assert!(fs::remove_dir(&bin_dir_path).is_ok());

        assert!(fs::write(&bin_dir_path, b"#!/bin/sh\n").is_ok());
        if let Ok(meta) = fs::metadata(&bin_dir_path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o777);
            assert!(fs::set_permissions(&bin_dir_path, perms).is_ok());
        }
        assert!(verify_plugin_binary(&pdir, &reg_entry).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn cmd_plugin_help_and_trust_input_validation_work() {
        let Ok(dir) = tempfile::tempdir() else {
            return;
        };
        let pdir = dir.path().join("pdir");
        let staging = dir.path().join("staging");
        assert!(make_owner_only_dir(&staging));

        for help_args in [
            vec!["-h"],
            vec!["help"],
            vec!["help", "list"],
            vec!["help", "trust"],
            vec!["help", "verify"],
            vec!["help", "remove"],
            vec!["help", "run"],
            vec!["list", "--help"],
            vec!["trust", "--help"],
            vec!["verify", "--help"],
            vec!["remove", "--help"],
            vec!["run", "--help"],
        ] {
            assert!(cmd_plugin(&owned(&help_args)).is_ok());
        }
        assert!(cmd_plugin(&owned(&[])).is_err());
        assert!(cmd_plugin(&owned(&["bogus"])).is_err());

        let pdir_str = pdir.to_string_lossy().into_owned();
        assert!(
            cmd_plugin(&owned(&[
                "trust",
                staging.to_string_lossy().as_ref(),
                "--name",
                "demo",
                "--plugin-dir",
                &pdir_str,
            ]))
            .is_err()
        );
        assert!(
            cmd_plugin(&owned(&[
                "trust",
                &staging.join("missing").to_string_lossy(),
                "--name",
                "demo",
                "--plugin-dir",
                &pdir_str,
            ]))
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn cmd_plugin_lifecycle_self_retrust_and_remove_symlinks_work() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let Ok(dir) = tempfile::tempdir() else {
            return;
        };
        let pdir = dir.path().join("pdir");
        let staging = dir.path().join("staging");
        assert!(make_owner_only_dir(&staging));
        let pdir_str = pdir.to_string_lossy().into_owned();

        let src_bin = staging.join("uirapia-demo");
        let script = "#!/bin/sh\ncat >/dev/null\nprintf '[{\"rule_id\":\"PLUG-1\",\"engine\":\"iac\",\"severity\":\"low\",\"confidence\":\"high\",\"cwe\":null,\"owasp\":null,\"message\":\"hi\",\"remediation\":null,\"path\":\"a.tf\",\"start\":{\"line\":1,\"column\":1},\"snippet\":null,\"fingerprint\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}]\\n'\n";
        assert!(fs::write(&src_bin, script).is_ok());

        assert!(
            cmd_plugin(&owned(&[
                "trust",
                &src_bin.to_string_lossy(),
                "--version",
                "0.2.0",
                "--description",
                "demo",
                "--plugin-dir",
                &pdir_str,
            ]))
            .is_ok()
        );

        let installed = pdir.join("uirapia-demo");
        let orig_len = fs::metadata(&installed).map_or(0, |m| m.len());
        assert!(orig_len > 0);
        assert_eq!(
            fs::metadata(&installed).map_or(0, |m| m.permissions().mode() & 0o777),
            0o700
        );

        assert!(
            cmd_plugin(&owned(&[
                "trust",
                &installed.to_string_lossy(),
                "--plugin-dir",
                &pdir_str,
            ]))
            .is_ok()
        );
        assert_eq!(fs::metadata(&installed).map_or(0, |m| m.len()), orig_len);

        assert!(cmd_plugin(&owned(&["list", "--plugin-dir", &pdir_str])).is_ok());
        assert!(cmd_plugin(&owned(&["list", "-f", "json", "--plugin-dir", &pdir_str])).is_ok());
        assert!(cmd_plugin(&owned(&["verify", "demo", "--plugin-dir", &pdir_str])).is_ok());
        assert!(cmd_plugin(&owned(&["verify", "--plugin-dir", &pdir_str])).is_ok());
        assert!(cmd_plugin(&owned(&["verify", "unknown", "--plugin-dir", &pdir_str])).is_err());

        assert!(
            cmd_plugin(&owned(&[
                "run",
                "demo",
                "--format",
                "json",
                "--plugin-dir",
                &pdir_str,
            ]))
            .is_ok_and(|c| c == ExitCode::SUCCESS)
        );
        assert!(
            cmd_plugin(&owned(&[
                "run",
                "demo",
                "--fail-on",
                "low",
                "--plugin-dir",
                &pdir_str,
            ]))
            .is_ok_and(|c| c == ExitCode::from(1))
        );

        assert!(cmd_plugin(&owned(&["remove", "--plugin-dir", &pdir_str])).is_err());
        assert!(cmd_plugin(&owned(&["remove", "nope", "--plugin-dir", &pdir_str])).is_err());

        let outside = dir.path().join("outside-target");
        assert!(fs::remove_file(&installed).is_ok());
        assert!(symlink(&outside, &installed).is_ok());
        assert!(cmd_plugin(&owned(&["remove", "demo", "--plugin-dir", &pdir_str])).is_ok());
        assert!(
            fs::symlink_metadata(&installed).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
        );
        assert!(cmd_plugin(&owned(&["list", "--plugin-dir", &pdir_str])).is_ok());

        assert!(
            cmd_plugin(&owned(&[
                "trust",
                &src_bin.to_string_lossy(),
                "--plugin-dir",
                &pdir_str,
            ]))
            .is_ok()
        );
        assert!(fs::remove_file(&installed).is_ok());
        assert!(fs::create_dir(&installed).is_ok());
        assert!(cmd_plugin(&owned(&["remove", "demo", "--plugin-dir", &pdir_str])).is_err());
        assert!(installed.is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn execute_verified_plugin_enforces_timeouts_grandchild_pipes_and_stream_caps() {
        let Ok(dir) = tempfile::tempdir() else {
            return;
        };
        let pdir = dir.path().join("pdir");
        let ws = dir.path().join("ws");
        let staging = dir.path().join("staging");
        assert!(make_owner_only_dir(&ws));
        assert!(make_owner_only_dir(&staging));
        let pdir_str = pdir.to_string_lossy().into_owned();

        let trust_script = |name: &str, body: &str| -> bool {
            let p = staging.join(format!("uirapia-{name}"));
            fs::write(&p, body).is_ok()
                && cmd_plugin(&owned(&[
                    "trust",
                    &p.to_string_lossy(),
                    "--name",
                    name,
                    "--plugin-dir",
                    &pdir_str,
                ]))
                .is_ok()
        };

        // 1. `timeout_secs == 0` fails fast with ConfigOrInput.
        assert!(matches!(
            execute_verified_plugin(&pdir, "any", &ws, &[], 0),
            Err(ScanError::ConfigOrInput(_))
        ));

        // 2. Child closes stdout immediately and sleeps holding stderr -> killed at 1s timeout.
        assert!(trust_script(
            "hang-stderr",
            "#!/bin/sh\ncat >/dev/null\nprintf '[]\\n'\nexec 1>&-\nsleep 10\n"
        ));
        let start_hang = Instant::now();
        let hang_res = execute_verified_plugin(&pdir, "hang-stderr", &ws, &[], 1);
        assert!(
            matches!(hang_res, Err(ScanError::Engine(ref m)) if m.contains("timed out")),
            "expected hang-stderr timeout, got {hang_res:?}"
        );
        assert!(start_hang.elapsed() < Duration::from_secs(5));

        // 3. Parent exits 0 after writing stdout, but detached grandchild holds stderr -> times out cleanly without hanging in .join().
        assert!(trust_script(
            "grandchild-err",
            "#!/bin/sh\ncat >/dev/null\n(sleep 5) </dev/null >/dev/null &\nprintf '[]\\n'\nexit 0\n"
        ));
        let start_gc = Instant::now();
        let gc_res = execute_verified_plugin(&pdir, "grandchild-err", &ws, &[], 1);
        assert!(
            matches!(gc_res, Err(ScanError::Engine(ref m)) if m.contains("timed out")),
            "expected grandchild-err timeout, got {gc_res:?}"
        );
        assert!(start_gc.elapsed() < Duration::from_secs(4));

        // 4. Heavy stderr (> 64 KiB) drains completely without deadlock while stdout succeeds.
        assert!(trust_script(
            "noisy-stderr",
            "#!/bin/sh\ncat >/dev/null\nhead -c 131072 /dev/zero | tr '\\0' 'e' >&2\nprintf '[]\\n'\n"
        ));
        assert!(
            execute_verified_plugin(&pdir, "noisy-stderr", &ws, &[], 5).is_ok_and(|v| v.is_empty())
        );

        // 5. Stdout > 32 MiB triggers byte-limit failure and kills child cleanly.
        assert!(trust_script(
            "huge-stdout",
            "#!/bin/sh\ncat >/dev/null\nhead -c 34000000 /dev/zero | tr '\\0' ' '\n"
        ));
        let huge_res = execute_verified_plugin(&pdir, "huge-stdout", &ws, &[], 5);
        assert!(
            matches!(huge_res, Err(ScanError::Engine(ref m)) if m.contains("safety limit")),
            "expected huge-stdout safety limit error, got {huge_res:?}"
        );

        // 6. Non-zero exit (status 2) includes scrubbed stderr.
        let leak = concat!("ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
        let fail_script =
            format!("#!/bin/sh\ncat >/dev/null\nprintf 'failed tok=%s\\n' '{leak}' >&2\nexit 2\n");
        assert!(trust_script("fail-stderr", &fail_script));
        let fail_res = execute_verified_plugin(&pdir, "fail-stderr", &ws, &[], 5);
        assert!(
            matches!(
                fail_res,
                Err(ScanError::Engine(ref m)) if m.contains("failed with status") && !m.contains(leak)
            ),
            "expected fail-stderr redacted error, got {fail_res:?}"
        );

        // 7. Exit status 1 with non-empty findings succeeds.
        assert!(trust_script(
            "exit-one",
            "#!/bin/sh\ncat >/dev/null\nprintf '{\"findings\":[]}\\n'\nexit 1\n"
        ));
        assert!(
            execute_verified_plugin(&pdir, "exit-one", &ws, &[], 5).is_ok_and(|v| v.is_empty())
        );

        // 8. Exit status 2 with non-empty stdout must STILL fail (never fall into exit-1 branch).
        assert!(trust_script(
            "exit-two-stdout",
            "#!/bin/sh\ncat >/dev/null\nprintf '[]\\n'\nexit 2\n"
        ));
        let exit2_res = execute_verified_plugin(&pdir, "exit-two-stdout", &ws, &[], 5);
        assert!(
            matches!(
                exit2_res,
                Err(ScanError::Engine(ref m)) if m.contains("failed with status")
            ),
            "expected exit-two-stdout failure, got {exit2_res:?}"
        );
    }

    #[test]
    fn child_guard_try_wait_observes_exit_then_errors() {
        if let Ok(child) = Command::new("true").spawn() {
            let mut g = ChildGuard::new(child);
            let mut exited = false;
            for _ in 0..200 {
                if g.try_wait().is_ok_and(|s| s.is_some()) {
                    exited = true;
                    break;
                }
                thread::sleep(Duration::from_millis(5));
            }
            assert!(exited, "expected `true` child to exit within 1s");
            assert!(g.try_wait().is_err());
        }
    }

    #[test]
    fn retry_on_executable_file_busy_retries_only_etxtbsy_and_caps_attempts() {
        let mut calls = 0usize;
        let ok_res = retry_on_executable_file_busy(|| {
            calls += 1;
            if calls < 3 {
                Err(io::Error::from(io::ErrorKind::ExecutableFileBusy))
            } else {
                Ok(42usize)
            }
        });
        assert_eq!(ok_res.ok(), Some(42));
        assert_eq!(calls, 3);

        let mut perm_calls = 0usize;
        let perm_res: io::Result<()> = retry_on_executable_file_busy(|| {
            perm_calls += 1;
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        });
        assert_eq!(
            perm_res.err().map(|e| e.kind()),
            Some(io::ErrorKind::PermissionDenied)
        );
        assert_eq!(perm_calls, 1);

        let mut busy_calls = 0usize;
        let busy_res: io::Result<()> = retry_on_executable_file_busy(|| {
            busy_calls += 1;
            Err(io::Error::from(io::ErrorKind::ExecutableFileBusy))
        });
        assert_eq!(
            busy_res.err().map(|e| e.kind()),
            Some(io::ErrorKind::ExecutableFileBusy)
        );
        assert_eq!(busy_calls, ETXTBSY_RETRY_DELAYS_MS.len() + 1);
    }

    #[test]
    fn spawn_bounded_stderr_reader_caps_retained_bytes_across_chunks() {
        struct ChunkedReader {
            chunks: Vec<&'static [u8]>,
            idx: usize,
        }
        impl Read for ChunkedReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let Some(chunk) = self.chunks.get(self.idx) else {
                    return Ok(0);
                };
                self.idx += 1;
                let n = chunk.len().min(buf.len());
                if let (Some(dst), Some(src)) = (buf.get_mut(..n), chunk.get(..n)) {
                    dst.copy_from_slice(src);
                }
                Ok(n)
            }
        }

        let reader = ChunkedReader {
            chunks: vec![b"0123456789", b"abcdefghij", b"ZZZZZZZZZZ"],
            idx: 0,
        };
        let (handle, rx) = spawn_bounded_stderr_reader(reader, 16);
        let res = rx.recv_timeout(Duration::from_secs(2));
        let _ = handle.join();
        assert!(res.is_ok_and(|inner| inner.is_ok_and(|bytes| bytes == b"0123456789abcdef")));
    }

    #[cfg(unix)]
    #[test]
    fn read_plugin_stdout_bounded_accepts_exact_limit_and_rejects_oversize() {
        if let Ok(child) = Command::new("true").spawn() {
            let mut guard = ChildGuard::new(child);
            let (tx_ok, rx_ok) = mpsc::channel();
            let _ = tx_ok.send(Ok(vec![b' '; MAX_PLUGIN_STDOUT_BYTES]));
            let ok_res = read_plugin_stdout_bounded(
                &rx_ok,
                &mut guard,
                "exact",
                5,
                Instant::now() + Duration::from_secs(5),
            );
            assert!(ok_res.is_ok_and(|b| b.len() == MAX_PLUGIN_STDOUT_BYTES));
        }
        if let Ok(child) = Command::new("true").spawn() {
            let mut guard = ChildGuard::new(child);
            let (tx_bad, rx_bad) = mpsc::channel();
            let _ = tx_bad.send(Ok(vec![b' '; MAX_PLUGIN_STDOUT_BYTES + 1]));
            let bad_res = read_plugin_stdout_bounded(
                &rx_bad,
                &mut guard,
                "too-big",
                5,
                Instant::now() + Duration::from_secs(5),
            );
            assert!(matches!(bad_res, Err(ScanError::Engine(ref m)) if m.contains("safety limit")));
        }
    }

    #[cfg(unix)]
    #[test]
    fn registry_and_trust_edge_cases_kill_fail_open_and_overwrite_mutants() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let Ok(dir) = tempfile::tempdir() else {
            return;
        };
        let file_parent = dir.path().join("not-a-dir");
        assert!(fs::write(&file_parent, b"x").is_ok());
        let nested_under_file = file_parent.join("plugins");
        assert!(
            ensure_or_validate_plugin_dir(&nested_under_file)
                .is_err_and(|e| e.contains("is not a directory"))
        );
        assert!(load_registry(&nested_under_file).is_err());

        // `NotFound` vs `PermissionDenied` when inspecting `plugins.toml` inside an unsearchable dir.
        let perm_dir = dir.path().join("perm-pdir");
        assert!(make_owner_only_dir(&perm_dir));
        let is_root = fs::metadata(&perm_dir).is_ok_and(|m| m.uid() == 0);
        if !is_root {
            assert!(fs::set_permissions(&perm_dir, fs::Permissions::from_mode(0o000)).is_ok());
            assert!(load_registry(&perm_dir).is_err());
            assert!(fs::set_permissions(&perm_dir, fs::Permissions::from_mode(0o700)).is_ok());
        }

        // `copy_plugin_binary_atomic_0700` fails with create error when target dir does not exist.
        let staging = dir.path().join("staging");
        assert!(make_owner_only_dir(&staging));
        let src_a = staging.join("uirapia-alpha");
        let src_b = staging.join("uirapia-beta");
        assert!(fs::write(&src_a, b"#!/bin/sh\nprintf '[]\\n'\n").is_ok());
        assert!(fs::write(&src_b, b"#!/bin/sh\nprintf '[]\\n'\n").is_ok());
        let missing_dir = dir.path().join("does-not-exist");
        assert!(matches!(
            copy_plugin_binary_atomic_0700(&src_a, &missing_dir, &missing_dir.join("uirapia-alpha")),
            Err(CliError::Engine(ref m)) if m.contains("failed creating temporary plugin binary")
        ));

        // `is_same_trust_file`: same path, hardlink, distinct file, and permission-denied dest.
        let pdir = dir.path().join("pdir");
        let pdir_str = pdir.to_string_lossy().into_owned();
        assert!(
            cmd_plugin(&owned(&[
                "trust",
                &src_a.to_string_lossy(),
                "--plugin-dir",
                &pdir_str,
            ]))
            .is_ok()
        );
        let installed_a = pdir.join("uirapia-alpha");
        let Ok(inst_meta) = fs::metadata(&installed_a) else {
            return;
        };
        assert!(is_same_trust_file(&installed_a, &inst_meta, &installed_a).is_ok_and(|b| b));

        let hardlink_a = staging.join("uirapia-alpha-hl");
        assert!(fs::hard_link(&installed_a, &hardlink_a).is_ok());
        let Ok(hl_meta) = fs::metadata(&hardlink_a) else {
            return;
        };
        assert!(is_same_trust_file(&hardlink_a, &hl_meta, &installed_a).is_ok_and(|b| b));

        let Ok(src_b_meta) = fs::metadata(&src_b) else {
            return;
        };
        assert!(is_same_trust_file(&src_b, &src_b_meta, &installed_a).is_ok_and(|b| !b));
        if !is_root {
            assert!(fs::set_permissions(&perm_dir, fs::Permissions::from_mode(0o000)).is_ok());
            assert!(
                is_same_trust_file(&src_b, &src_b_meta, &perm_dir.join("uirapia-beta")).is_err()
            );
            assert!(fs::set_permissions(&perm_dir, fs::Permissions::from_mode(0o700)).is_ok());
        }

        // Multi-plugin trust preserves existing registry entries, and `remove` succeeds when binary is already absent.
        assert!(
            cmd_plugin(&owned(&[
                "trust",
                &src_b.to_string_lossy(),
                "--plugin-dir",
                &pdir_str,
            ]))
            .is_ok()
        );
        assert!(list_registered_plugins(&pdir).is_ok_and(|items| {
            items.iter().any(|i| i.name == "alpha") && items.iter().any(|i| i.name == "beta")
        }));

        assert!(fs::remove_file(&installed_a).is_ok());
        assert!(cmd_plugin(&owned(&["remove", "alpha", "--plugin-dir", &pdir_str])).is_ok());
        assert!(list_registered_plugins(&pdir).is_ok_and(|items| {
            !items.iter().any(|i| i.name == "alpha") && items.iter().any(|i| i.name == "beta")
        }));
    }

    #[test]
    fn collect_verified_plugin_tool_components_handles_missing_and_invalid_dirs() {
        let Ok(tmp) = tempfile::TempDir::new() else {
            return;
        };
        let missing = tmp.path().join("does-not-exist");
        assert_eq!(
            collect_verified_plugin_tool_components(&missing, false),
            Ok(Vec::new())
        );
        assert!(
            collect_verified_plugin_tool_components(&missing, true)
                .is_err_and(|msg| msg.contains("plugin directory does not exist"))
        );

        let reg_file = tmp.path().join("regular-file");
        assert!(fs::write(&reg_file, b"not a dir").is_ok());
        let child_under_file = reg_file.join("child");
        assert!(
            collect_verified_plugin_tool_components(&child_under_file, false)
                .is_err_and(|msg| msg.contains("failed inspecting plugin directory"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn execute_verified_plugin_avoids_stdin_deadlock_and_caps_post_exit_stderr_drain() {
        let Ok(dir) = tempfile::tempdir() else {
            return;
        };
        let pdir = dir.path().join("pdir");
        let ws = dir.path().join("ws");
        let staging = dir.path().join("staging");
        assert!(make_owner_only_dir(&ws));
        assert!(make_owner_only_dir(&staging));
        let pdir_str = pdir.to_string_lossy().into_owned();

        let trust_script = |name: &str, body: &str| -> bool {
            let p = staging.join(format!("uirapia-{name}"));
            fs::write(&p, body).is_ok()
                && cmd_plugin(&owned(&[
                    "trust",
                    &p.to_string_lossy(),
                    "--name",
                    name,
                    "--plugin-dir",
                    &pdir_str,
                ]))
                .is_ok()
        };

        // 1. Oversized args (> 128 KiB request JSON) against a plugin that ignores stdin must
        //    time out near the 1s deadline rather than blocking in `stdin.write_all`.
        let large_args = vec!["a".repeat(40_960); 4];
        assert!(trust_script("ignore-stdin-hang", "#!/bin/sh\nsleep 10\n"));
        let start_hang = Instant::now();
        let hang_res = execute_verified_plugin(&pdir, "ignore-stdin-hang", &ws, &large_args, 1);
        assert!(
            matches!(hang_res, Err(ScanError::Engine(ref m)) if m.contains("timed out")),
            "expected ignore-stdin-hang timeout, got {hang_res:?}"
        );
        assert!(
            start_hang.elapsed() < Duration::from_secs(3),
            "stdin write delayed timeout beyond 3s: {:?}",
            start_hang.elapsed()
        );

        // 2. Detached grandchild holding stderr with `timeout_secs = 10` returns well before 10s
        //    because post-exit stderr drain is capped at 250ms.
        assert!(trust_script(
            "grandchild-stderr-cap",
            "#!/bin/sh\ncat >/dev/null\n(sleep 10) </dev/null >/dev/null &\nprintf '[]\\n'\nexit 0\n"
        ));
        let start_cap = Instant::now();
        let cap_res = execute_verified_plugin(&pdir, "grandchild-stderr-cap", &ws, &[], 10);
        assert!(
            matches!(cap_res, Err(ScanError::Engine(ref m)) if m.contains("timed out")),
            "expected grandchild-stderr-cap timeout, got {cap_res:?}"
        );
        assert!(
            start_cap.elapsed() < Duration::from_secs(2),
            "post-exit stderr drain exceeded 2s cap window: {:?}",
            start_cap.elapsed()
        );

        // 3. Happy path: plugin reading the full > 128 KiB JSON request succeeds completely.
        assert!(trust_script(
            "read-large-stdin",
            "#!/bin/sh\nbytes=$(wc -c)\ntest \"$bytes\" -gt 131072 || exit 2\nprintf '[]\\n'\n"
        ));
        let ok_res = execute_verified_plugin(&pdir, "read-large-stdin", &ws, &large_args, 5);
        assert!(
            ok_res.is_ok_and(|findings| findings.is_empty()),
            "expected read-large-stdin to receive full payload and succeed"
        );
    }

    #[test]
    fn collect_plugin_child_env_strips_ambient_secrets_and_honors_safe_opt_in() {
        use std::ffi::OsString;
        let sample = vec![
            ("PATH", "/usr/bin:/bin"),
            ("HOME", "/home/alice"),
            ("TMPDIR", "/tmp"),
            ("LANG", "C.UTF-8"),
            ("LC_ALL", "C"),
            ("LC_BAD-NAME", "skip"),
            ("TERM", "xterm-256color"),
            ("NO_COLOR", "1"),
            ("AWS_SECRET_ACCESS_KEY", "synth-aws-secret"),
            ("GITHUB_TOKEN", "synth-gh-token"),
            ("MY_CUSTOM_OPT_IN", "allowed-val"),
            ("BAD-NAME", "must-not-leak"),
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib"),
            ("UIRAPIA_PLUGIN_PROTOCOL", "spoofed"),
            (
                "UIRAPIA_PLUGIN_PASS_ENV",
                "MY_CUSTOM_OPT_IN, LD_PRELOAD, DYLD_INSERT_LIBRARIES, UIRAPIA_PLUGIN_PROTOCOL, UIRAPIA_PLUGIN_PASS_ENV, BAD-NAME, ",
            ),
        ]
        .into_iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        .collect::<Vec<_>>();

        let filtered: std::collections::BTreeMap<String, String> = collect_plugin_child_env(sample)
            .into_iter()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
            .collect();

        for expected in [
            "PATH",
            "HOME",
            "TMPDIR",
            "LANG",
            "LC_ALL",
            "TERM",
            "NO_COLOR",
            "MY_CUSTOM_OPT_IN",
        ] {
            assert!(filtered.contains_key(expected), "missing {expected}");
        }
        for blocked in [
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "LC_BAD-NAME",
            "BAD-NAME",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "UIRAPIA_PLUGIN_PROTOCOL",
            "UIRAPIA_PLUGIN_PASS_ENV",
        ] {
            assert!(!filtered.contains_key(blocked), "leaked {blocked}");
        }
        assert!(!is_valid_env_name(""));
        assert!(!is_valid_env_name("1BAD"));
        assert!(is_valid_env_name("_OK_1"));
        assert!(is_blocked_plugin_env_name("LD_LIBRARY_PATH"));
        assert!(is_blocked_plugin_env_name("DYLD_LIBRARY_PATH"));
    }

    #[cfg(unix)]
    #[test]
    fn validate_plugin_dir_ancestors_rejects_symlinked_parent_dir() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let Ok(tmp) = tempfile::TempDir::new() else {
            return;
        };
        let real_parent = tmp.path().join("real_parent");
        let link_parent = tmp.path().join("evil_link");
        assert!(fs::create_dir_all(real_parent.join("plugins")).is_ok());
        assert!(std::os::unix::fs::symlink(&real_parent, &link_parent).is_ok());

        let through_link = link_parent.join("plugins");
        assert!(
            validate_existing_plugin_dir(&through_link)
                .is_err_and(|e| e.contains("refusing symlinked ancestor directory"))
        );
        assert!(
            ensure_or_validate_plugin_dir(&link_parent.join("new_plugins"))
                .is_err_and(|e| e.contains("refusing symlinked ancestor directory"))
        );
        assert!(validate_plugin_dir_ancestors(Path::new("/tmp/../evil"), true).is_err());

        assert!(is_known_os_parent_symlink(Path::new("/tmp")));
        assert!(is_known_os_parent_symlink(Path::new("/var")));
        assert!(is_known_os_parent_symlink(Path::new("/var/run")));
        assert!(!is_known_os_parent_symlink(Path::new("/tmp/evil_link")));

        let missing_parent = tmp.path().join("does-not-exist").join("plugins");
        assert!(validate_plugin_dir_ancestors(&missing_parent, false).is_err());
        assert!(validate_plugin_dir_ancestors(&missing_parent, true).is_ok());

        let ro_parent = tmp.path().join("ro_parent");
        assert!(fs::create_dir_all(&ro_parent).is_ok());
        if fs::metadata(&ro_parent).is_ok_and(|m| m.uid() != 0) {
            assert!(fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o555)).is_ok());
            assert!(
                ensure_or_validate_plugin_dir(&ro_parent.join("new_sub"))
                    .is_err_and(|e| e.contains("failed creating"))
            );
            assert!(fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o700)).is_ok());
        }
    }
}
