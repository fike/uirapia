// SPDX-License-Identifier: Apache-2.0

//! Zero-trust `SHA-256`-verified subprocess plugin host (`uirapia plugin`).

use std::env;
use std::fs;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uirapia_core::{
    Baseline, Finding, SbomReport, Severity, discover_workspace_root, sanitize_snippet,
    sha256_file_hex, validate_plugin_name,
};
use uirapia_sarif::{parse_sarif_json, sarif_to_findings};

use crate::image_cmd::resolve_default_baseline;
use crate::pipeline::{ScanError, ScanReport, dedup_and_sort};
use crate::{CliError, OutputFormat, render_scan_report, use_ansi_color};

const REGISTRY_FILENAME: &str = "plugins.toml";
const DEFAULT_PLUGIN_TIMEOUT_SECS: u64 = 120;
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
    -f, --format <FORMAT>      Output format: text, json, sarif, cyclonedx|cdx, openvex|vex (default: text)
    --fail-on <SEVERITY>       Exit 1 if findings >= info|low|medium|high|critical (default: high)
    --baseline <FILE>          Suppress findings via .uirapia-baseline.json or OpenVEX JSON
    --timeout-secs <N>         Plugin execution timeout in seconds (default: 120)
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

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn wait_exit(mut self) -> Result<std::process::ExitStatus, String> {
        let Some(mut child) = self.child.take() else {
            return Err("plugin child handle already consumed".to_string());
        };
        child
            .wait()
            .map_err(|err| format!("failed waiting for plugin process: {err}"))
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

pub(crate) fn resolve_trusted_plugin_dir(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        if dir.as_os_str().is_empty() {
            return Err("`--plugin-dir` cannot be empty".to_string());
        }
        return Ok(dir.to_path_buf());
    }
    if let Some(env_dir) = env::var_os("UIRAPIA_PLUGIN_DIR") {
        let trimmed = env_dir.to_string_lossy();
        let clean = trimmed.trim();
        if !clean.is_empty() {
            if clean == "." || clean.starts_with("./") || clean.starts_with(".\\") {
                return Err(
                    "refusing relative `UIRAPIA_PLUGIN_DIR` inside working directory".to_string(),
                );
            }
            return Ok(PathBuf::from(clean));
        }
    }
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .ok_or_else(|| "cannot resolve `$HOME` for `~/.uirapia/plugins`".to_string())?;
    Ok(PathBuf::from(home).join(".uirapia").join("plugins"))
}

fn plugin_binary_filename(name: &str) -> String {
    format!("uirapia-{name}{}", env::consts::EXE_SUFFIX)
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn load_registry(plugin_dir: &Path) -> Result<PluginRegistry, String> {
    let reg_path = plugin_dir.join(REGISTRY_FILENAME);
    if !reg_path.exists() {
        return Ok(PluginRegistry::default());
    }
    let meta = fs::symlink_metadata(&reg_path)
        .map_err(|err| format!("failed inspecting {}: {err}", reg_path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlinked plugin registry {}",
            reg_path.display()
        ));
    }
    let raw = fs::read_to_string(&reg_path)
        .map_err(|err| format!("failed reading {}: {err}", reg_path.display()))?;
    toml::from_str(&raw).map_err(|err| format!("invalid TOML in {}: {err}", reg_path.display()))
}

fn save_registry(plugin_dir: &Path, reg: &PluginRegistry) -> Result<(), String> {
    fs::create_dir_all(plugin_dir)
        .map_err(|err| format!("failed creating {}: {err}", plugin_dir.display()))?;
    let reg_path = plugin_dir.join(REGISTRY_FILENAME);
    if reg_path.exists()
        && fs::symlink_metadata(&reg_path).is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(format!(
            "refusing to write symlinked registry {}",
            reg_path.display()
        ));
    }
    let mut sorted = reg.clone();
    sorted.plugins.sort_by(|a, b| a.name.cmp(&b.name));
    let serialized = toml::to_string_pretty(&sorted)
        .map_err(|err| format!("failed serializing plugin registry: {err}"))?;
    fs::write(&reg_path, serialized)
        .map_err(|err| format!("failed writing {}: {err}", reg_path.display()))
}

fn verify_plugin_binary(plugin_dir: &Path, entry: &TrustedPluginEntry) -> Result<PathBuf, String> {
    let valid_name = validate_plugin_name(&entry.name)?;
    if !is_valid_sha256_hex(&entry.sha256) {
        return Err(format!(
            "plugin `{valid_name}` has invalid pinned SHA-256 `{}` in {}",
            entry.sha256, REGISTRY_FILENAME
        ));
    }
    let canonical_dir = fs::canonicalize(plugin_dir)
        .map_err(|err| format!("failed canonicalizing {}: {err}", plugin_dir.display()))?;
    let candidate = plugin_dir.join(plugin_binary_filename(valid_name));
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
    if !meta.is_file() {
        return Err(format!(
            "plugin target `{}` is not a regular file",
            candidate.display()
        ));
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
    let actual_sha256 = sha256_file_hex(&canonical_bin)?;
    if !actual_sha256.eq_ignore_ascii_case(&entry.sha256) {
        return Err(format!(
            "SHA-256 mismatch for plugin `{valid_name}`: expected {}, got {actual_sha256}",
            entry.sha256.to_ascii_lowercase()
        ));
    }
    Ok(canonical_bin)
}

pub(crate) fn list_registered_plugins(plugin_dir: &Path) -> Result<Vec<PluginListItem>, String> {
    if !plugin_dir.exists() {
        return Ok(Vec::new());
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

fn scrub_plugin_finding(mut f: Finding) -> Finding {
    f.message = sanitize_snippet(&uirapia_secrets::scrub_secrets(&f.message));
    if let Some(rem) = f.remediation.take() {
        f.remediation = Some(sanitize_snippet(&uirapia_secrets::scrub_secrets(&rem)));
    }
    if let Some(snip) = f.snippet.take() {
        f.snippet = Some(sanitize_snippet(&uirapia_secrets::scrub_secrets(&snip)));
    }
    if let Some(leg) = f.legacy_fingerprint.take() {
        let clean = sanitize_snippet(&leg);
        if !clean.is_empty() {
            f.legacy_fingerprint = Some(clean);
        }
    }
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

pub(crate) fn execute_verified_plugin(
    plugin_dir: &Path,
    name: &str,
    workspace_root: &Path,
    plugin_args: &[String],
    timeout_secs: u64,
) -> Result<Vec<Finding>, ScanError> {
    let valid_name = validate_plugin_name(name).map_err(ScanError::ConfigOrInput)?;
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

    let mut child = Command::new(&verified_bin)
        .args(plugin_args)
        .current_dir(workspace_root)
        .env("UIRAPIA_PLUGIN_PROTOCOL", "v1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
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

    let (out_handle, out_rx) = spawn_bounded_reader(stdout_pipe, MAX_PLUGIN_STDOUT_BYTES);
    let (err_handle, err_rx) = spawn_bounded_reader(stderr_pipe, MAX_PLUGIN_STDERR_BYTES);

    if let Some(mut stdin) = stdin_pipe {
        let req = PluginRequestEnvelope {
            protocol_version: "uirapia-plugin/v1",
            plugin: valid_name,
            workspace_root: workspace_root.to_string_lossy().into_owned(),
            args: plugin_args,
        };
        if let Ok(json_req) = serde_json::to_string(&req) {
            let _ = writeln!(stdin, "{json_req}");
        }
    }

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let out_bytes =
        if let Ok(res) = out_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            res.map_err(ScanError::Engine)?
        } else {
            guard.kill_and_wait();
            let _ = out_handle.join();
            let _ = err_handle.join();
            return Err(ScanError::Engine(format!(
                "plugin `{valid_name}` timed out after {timeout_secs}s"
            )));
        };
    let err_bytes = err_rx
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    let _ = out_handle.join();
    let _ = err_handle.join();
    let status = guard.wait_exit().map_err(ScanError::Engine)?;

    if out_bytes.len() > MAX_PLUGIN_STDOUT_BYTES {
        return Err(ScanError::Engine(format!(
            "plugin `{valid_name}` stdout exceeded {MAX_PLUGIN_STDOUT_BYTES} byte safety limit"
        )));
    }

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

fn take_opt_val(args: &[String], idx: &mut usize, flag: &str) -> Result<String, CliError> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| CliError::Usage(format!("{flag} requires a value")))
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
        match arg.as_str() {
            "--" => after_double_dash = true,
            "--plugin-dir" => {
                plugin_dir = Some(PathBuf::from(take_opt_val(args, &mut idx, "--plugin-dir")?));
            }
            "--format" | "-f" => {
                let val = take_opt_val(args, &mut idx, "--format")?;
                match val.as_str() {
                    "json" => json_fmt = true,
                    "text" => json_fmt = false,
                    other => {
                        return Err(CliError::Usage(format!(
                            "unsupported `plugin list --format` value `{other}`"
                        )));
                    }
                }
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unknown `plugin list` option `{other}`"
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
    if crate::has_help_flag(args) {
        return crate::write_help(PLUGIN_LIST_USAGE);
    }
    let parsed = parse_plugin_list_args(args)?;

    let plugin_dir =
        resolve_trusted_plugin_dir(parsed.plugin_dir.as_deref()).map_err(CliError::Usage)?;
    let items = list_registered_plugins(&plugin_dir).map_err(CliError::Engine)?;
    let mut stdout = io::stdout().lock();
    if parsed.json_fmt {
        let json = serde_json::to_string_pretty(&items)
            .map_err(|e| CliError::Engine(format!("JSON error: {e}")))?;
        writeln!(stdout, "{json}").map_err(|e| CliError::Engine(e.to_string()))?;
    } else if items.is_empty() {
        writeln!(
            stdout,
            "No trusted plugins registered in {}.",
            plugin_dir.display()
        )
        .map_err(|e| CliError::Engine(e.to_string()))?;
    } else {
        for item in &items {
            let ver = item.version.as_deref().unwrap_or("-");
            writeln!(
                stdout,
                "{}\t{ver}\t{}\t{}",
                item.name, item.sha256, item.status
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
        match arg.as_str() {
            "--" => after_double_dash = true,
            "--name" => name_override = Some(take_opt_val(args, &mut idx, "--name")?),
            "--version" => version = Some(take_opt_val(args, &mut idx, "--version")?),
            "--description" => description = Some(take_opt_val(args, &mut idx, "--description")?),
            "--plugin-dir" => {
                plugin_dir = Some(PathBuf::from(take_opt_val(args, &mut idx, "--plugin-dir")?));
            }
            flag if flag.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown `plugin trust` option `{flag}`"
                )));
            }
            positional => {
                if source.is_some() {
                    return Err(CliError::Usage(format!(
                        "unexpected extra binary path `{positional}`"
                    )));
                }
                source = Some(PathBuf::from(positional));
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

fn cmd_plugin_trust(args: &[String]) -> Result<ExitCode, CliError> {
    if crate::has_help_flag(args) {
        return crate::write_help(PLUGIN_TRUST_USAGE);
    }
    let parsed = parse_plugin_trust_args(args)?;
    let src = parsed.source;
    if !src.is_file() {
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
        .map_err(CliError::Usage)?
        .to_string();
    let plugin_dir =
        resolve_trusted_plugin_dir(parsed.plugin_dir.as_deref()).map_err(CliError::Usage)?;
    fs::create_dir_all(&plugin_dir)
        .map_err(|e| CliError::Engine(format!("failed creating {}: {e}", plugin_dir.display())))?;

    let sha256 = sha256_file_hex(&src).map_err(CliError::Engine)?;
    let dest = plugin_dir.join(plugin_binary_filename(&valid_name));
    if dest.exists() && fs::symlink_metadata(&dest).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(CliError::Usage(format!(
            "refusing to overwrite symlink `{}`",
            dest.display()
        )));
    }
    if fs::canonicalize(&src).ok().as_deref() != Some(dest.as_path()) {
        fs::copy(&src, &dest).map_err(|e| {
            CliError::Engine(format!("failed installing plugin {}: {e}", dest.display()))
        })?;
    }
    #[cfg(unix)]
    {
        let mut perms = fs::metadata(&dest)
            .map_err(|e| CliError::Engine(format!("failed reading permissions: {e}")))?
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&dest, perms)
            .map_err(|e| CliError::Engine(format!("failed chmod +x {}: {e}", dest.display())))?;
    }

    let mut reg = load_registry(&plugin_dir).map_err(CliError::Usage)?;
    reg.plugins.retain(|p| p.name != valid_name);
    reg.plugins.push(TrustedPluginEntry {
        name: valid_name.clone(),
        sha256: sha256.clone(),
        version: parsed.version,
        description: parsed.description,
    });
    save_registry(&plugin_dir, &reg).map_err(CliError::Engine)?;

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
                    .map_err(CliError::Usage)?
                    .to_string(),
            );
            idx += 1;
            continue;
        }
        match arg.as_str() {
            "--" => after_double_dash = true,
            "--plugin-dir" => {
                plugin_dir = Some(PathBuf::from(take_opt_val(args, &mut idx, "--plugin-dir")?));
            }
            flag if flag.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown `plugin {subcmd}` option `{flag}`"
                )));
            }
            positional => {
                if target_name.is_some() {
                    return Err(CliError::Usage(format!(
                        "unexpected extra argument `{positional}`"
                    )));
                }
                target_name = Some(
                    validate_plugin_name(positional)
                        .map_err(CliError::Usage)?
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
    if crate::has_help_flag(args) {
        return crate::write_help(PLUGIN_VERIFY_USAGE);
    }
    let parsed = parse_plugin_target_args(args, "verify")?;
    let target_name = parsed.target_name;

    let plugin_dir =
        resolve_trusted_plugin_dir(parsed.plugin_dir.as_deref()).map_err(CliError::Usage)?;
    let reg = load_registry(&plugin_dir).map_err(CliError::Usage)?;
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

    let mut failed = false;
    for entry in &entries {
        match verify_plugin_binary(&plugin_dir, entry) {
            Ok(_) => {
                let _ = writeln!(io::stderr(), "ok   {} ({})", entry.name, entry.sha256);
            }
            Err(err) => {
                failed = true;
                let _ = writeln!(io::stderr(), "FAIL {}: {err}", entry.name);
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
    if crate::has_help_flag(args) {
        return crate::write_help(PLUGIN_REMOVE_USAGE);
    }
    let parsed = parse_plugin_target_args(args, "remove")?;
    let name = parsed.target_name.ok_or_else(|| {
        CliError::Usage("expected `uirapia plugin remove <NAME> [--plugin-dir <DIR>]`".to_string())
    })?;
    let plugin_dir =
        resolve_trusted_plugin_dir(parsed.plugin_dir.as_deref()).map_err(CliError::Usage)?;
    let mut reg = load_registry(&plugin_dir).map_err(CliError::Usage)?;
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
    if bin_path.exists() {
        let _ = fs::remove_file(&bin_path);
    }
    let _ = writeln!(io::stderr(), "uirapia plugin: removed `{name}`");
    Ok(ExitCode::SUCCESS)
}

struct PluginRunArgs {
    name: String,
    plugin_dir: Option<PathBuf>,
    fmt: OutputFormat,
    fail_on: Severity,
    baseline: Option<PathBuf>,
    timeout_secs: u64,
    passthrough: Vec<String>,
}

fn parse_plugin_run_args(args: &[String]) -> Result<PluginRunArgs, CliError> {
    let mut name: Option<String> = None;
    let mut plugin_dir: Option<PathBuf> = None;
    let mut fmt = OutputFormat::Text;
    let mut fail_on = Severity::High;
    let mut baseline: Option<PathBuf> = None;
    let mut timeout_secs = DEFAULT_PLUGIN_TIMEOUT_SECS;
    let mut passthrough = Vec::new();

    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if arg == "--" {
            if let Some(rest) = args.get(idx + 1..) {
                passthrough.extend(rest.iter().cloned());
            }
            break;
        }
        match arg.as_str() {
            "--plugin-dir" => {
                plugin_dir = Some(PathBuf::from(take_opt_val(args, &mut idx, "--plugin-dir")?));
            }
            "--format" | "-f" => {
                let val = take_opt_val(args, &mut idx, "--format")?;
                fmt = OutputFormat::parse(&val)?;
            }
            "--fail-on" => {
                let val = take_opt_val(args, &mut idx, "--fail-on")?;
                fail_on = Severity::parse(&val)
                    .ok_or_else(|| CliError::Usage(format!("invalid --fail-on `{val}`")))?;
            }
            "--baseline" => {
                baseline = Some(PathBuf::from(take_opt_val(args, &mut idx, "--baseline")?));
            }
            "--timeout-secs" => {
                let val = take_opt_val(args, &mut idx, "--timeout-secs")?;
                timeout_secs = val
                    .parse::<u64>()
                    .map_err(|_| CliError::Usage(format!("invalid --timeout-secs `{val}`")))?;
            }
            flag if flag.starts_with('-') => {
                return Err(CliError::Usage(format!(
                    "unknown `plugin run` option `{flag}`"
                )));
            }
            positional => {
                if name.is_some() {
                    return Err(CliError::Usage(format!(
                        "unexpected extra argument `{positional}` (pass plugin flags after `--`)"
                    )));
                }
                name = Some(
                    validate_plugin_name(positional)
                        .map_err(CliError::Usage)?
                        .to_string(),
                );
            }
        }
        idx += 1;
    }

    let name = name.ok_or_else(|| {
        CliError::Usage(
            "expected `uirapia plugin run <NAME> [--plugin-dir <DIR>] [-- <ARGS...>]`".to_string(),
        )
    })?;
    Ok(PluginRunArgs {
        name,
        plugin_dir,
        fmt,
        fail_on,
        baseline,
        timeout_secs,
        passthrough,
    })
}

fn cmd_plugin_run(args: &[String]) -> Result<ExitCode, CliError> {
    if crate::has_help_flag(args) {
        return crate::write_help(PLUGIN_RUN_USAGE);
    }
    let parsed = parse_plugin_run_args(args)?;
    let plugin_dir =
        resolve_trusted_plugin_dir(parsed.plugin_dir.as_deref()).map_err(CliError::Usage)?;
    let cwd =
        env::current_dir().map_err(|e| CliError::Engine(format!("failed resolving CWD: {e}")))?;
    let ws_root = discover_workspace_root(&cwd);

    let raw_findings = execute_verified_plugin(
        &plugin_dir,
        &parsed.name,
        &ws_root,
        &parsed.passthrough,
        parsed.timeout_secs,
    )
    .map_err(|err| match err {
        ScanError::ConfigOrInput(m) => CliError::Usage(m),
        ScanError::Engine(m) => CliError::Engine(m),
    })?;

    let sorted = dedup_and_sort(raw_findings);
    let resolved_bl = resolve_default_baseline(&ws_root, parsed.baseline.as_deref());
    let loaded_baseline = if let Some(bp) = resolved_bl {
        Some(Baseline::load(&bp).map_err(CliError::Usage)?)
    } else {
        None
    };
    let (findings, suppressed_count) = if let Some(bl) = &loaded_baseline {
        bl.filter_findings(sorted)
    } else {
        (sorted, 0)
    };

    let report = ScanReport {
        findings,
        files_scanned: 1,
        history_commits_scanned: 0,
        suppressed_count,
        effective_fail_on: parsed.fail_on,
        workspace_name: parsed.name.clone(),
        sbom_report: SbomReport::default(),
        loaded_baseline,
        active_rules: crate::pipeline::all_builtin_rules(),
        advisories_status: None,
        git_history_ran: false,
        git_history_skipped_note: None,
    };

    let color = use_ansi_color();
    let rendered = render_scan_report(parsed.fmt, &report, color)?;
    if !rendered.is_empty() {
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

    let blocking = report
        .findings
        .iter()
        .filter(|f| f.severity >= parsed.fail_on)
        .count();
    let _ = writeln!(
        io::stderr(),
        "uirapia plugin `{}`: {} finding(s) ({blocking} >= {}, {} suppressed)",
        parsed.name,
        report.findings.len(),
        parsed.fail_on,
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
        "help" => match rest.first().map(String::as_str) {
            Some("list") => crate::write_help(PLUGIN_LIST_USAGE),
            Some("trust") => crate::write_help(PLUGIN_TRUST_USAGE),
            Some("verify") => crate::write_help(PLUGIN_VERIFY_USAGE),
            Some("remove") => crate::write_help(PLUGIN_REMOVE_USAGE),
            Some("run") => crate::write_help(PLUGIN_RUN_USAGE),
            _ => crate::write_help(PLUGIN_USAGE),
        },
        "list" => cmd_plugin_list(rest),
        "trust" => cmd_plugin_trust(rest),
        "verify" => cmd_plugin_verify(rest),
        "remove" => cmd_plugin_remove(rest),
        "run" => cmd_plugin_run(rest),
        unknown => Err(CliError::Usage(format!(
            "unknown `plugin` subcommand `{unknown}` (expected `list`, `trust`, `verify`, `remove`, or `run`)"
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
}
