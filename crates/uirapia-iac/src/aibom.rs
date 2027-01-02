// SPDX-License-Identifier: Apache-2.0

//! Strict allowlist-only, credential-redacted `CycloneDX` 1.6 `AIBOM` extractor for `MCP` configs,
//! agent skills/instructions, declared models (`opencode.json*`, `HuggingFace`, `Ollama`), and
//! local model weight artifacts (`.safetensors`, `.gguf`, `.onnx`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;

use serde_json::{Map, Value};
use uirapia_core::{
    SbomComponent, SbomComponentType, SbomExternalReference, SbomHash, SbomModelCard, SbomProperty,
    SbomService, ScannedFile, compute_artifact_digests_bytes, compute_file_artifact_digests,
    compute_fingerprint, ensure_no_symlink_between, sanitize_snippet,
};

use crate::mcp_audit::{
    detect_unpinned_or_unsafe_exec, extract_command_and_args, is_agent_markdown_path,
    is_codex_toml_mcp_config_path, is_mcp_config_file_path, is_mcp_config_file_path_with_abs,
    is_mcp_server_entry, is_sensitive_env_key, parse_codex_toml_servers,
    strip_jsonc_preserving_lines,
};
use crate::{ends_with_ascii_ci, starts_with_ascii_ci, sumex};

/// Maximum JSON nesting depth permitted before aborting `AIBOM` manifest parsing.
pub const MAX_AIBOM_JSON_DEPTH: usize = 64;

/// Maximum `MCP` server services or declared models extracted from a single file.
pub const MAX_AIBOM_ENTRIES_PER_FILE: usize = 256;

const MAX_FRONTMATTER_BYTES: usize = 4_096;
const MAX_MODEL_ID_CHARS: usize = 128;
const MIN_GENERIC_TOKEN_LEN: usize = 24;
const MIN_OPAQUE_SEGMENT_LEN: usize = 16;
const MIN_SECRET_ENTROPY_BITS: f64 = 3.25;
const HIGH_SECRET_ENTROPY_BITS: f64 = 4.25;
const MIN_SEGMENT_DA_TRANSITIONS: usize = 4;
const MIN_TOTAL_DA_TRANSITIONS: usize = 8;
const MIN_MIXED_CASE_TRANSITIONS: usize = 3;

const SECRET_TOKEN_PREFIXES: &[&str] = &[
    "sk-",
    "ghp_",
    "gho_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "AIza",
    "AKIA",
    "ASIA",
    "eyJ",
    "npm_",
    "pypi-",
];

const INTERNAL_HOST_SUFFIXES: &[&str] = &[
    ".internal",
    ".local",
    ".corp",
    ".lan",
    ".home",
    ".intranet",
    ".private",
];

/// Structured `AIBOM` artifacts extracted from a single workspace manifest or instruction file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AibomExtraction {
    pub components: Vec<SbomComponent>,
    pub services: Vec<SbomService>,
    pub root_external_references: Vec<SbomExternalReference>,
}

fn is_modelfile_path(rel_path: &Path) -> bool {
    rel_path
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| {
            name.eq_ignore_ascii_case("modelfile") || ends_with_ascii_ci(name, ".modelfile")
        })
}

fn is_hf_config_path(rel_path: &Path) -> bool {
    rel_path
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("config.json"))
}

/// Returns `true` when `rel_path` may contain `AIBOM` manifests (`MCP` configs, agent skills,
/// instruction files, `Ollama` `Modelfile`, or `HuggingFace` `config.json`).
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use uirapia_iac::is_aibom_manifest_path;
///
/// assert!(is_aibom_manifest_path(Path::new(".mcp.json")));
/// assert!(is_aibom_manifest_path(Path::new(".agents/skills/demo/SKILL.md")));
/// assert!(is_aibom_manifest_path(Path::new("models/llama/config.json")));
/// assert!(!is_aibom_manifest_path(Path::new("src/main.rs")));
/// ```
#[must_use]
pub fn is_aibom_manifest_path(rel_path: &Path) -> bool {
    is_mcp_config_file_path(rel_path)
        || is_agent_markdown_path(rel_path, None)
        || is_modelfile_path(rel_path)
        || is_hf_config_path(rel_path)
}

/// Returns `true` when `rel_path` has a recognized local binary model weight extension
/// (`.safetensors`, `.gguf`, or `.onnx`, ASCII case-insensitive).
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use uirapia_iac::is_binary_model_weight_path;
///
/// assert!(is_binary_model_weight_path(Path::new("models/weights.safetensors")));
/// assert!(is_binary_model_weight_path(Path::new("models/tiny.ONNX")));
/// assert!(!is_binary_model_weight_path(Path::new("models/config.json")));
/// ```
#[must_use]
pub fn is_binary_model_weight_path(rel_path: &Path) -> bool {
    rel_path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("safetensors")
                || ext.eq_ignore_ascii_case("gguf")
                || ext.eq_ignore_ascii_case("onnx")
        })
}

fn check_json_depth(raw: &str, max_depth: usize) -> bool {
    let bytes = raw.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return false;
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    true
}

fn ascii_shannon_entropy(s: &str) -> f64 {
    let mut counts = [0u32; 128];
    let mut total = 0u32;
    for &byte in s.as_bytes() {
        if let Some(slot) = counts.get_mut(usize::from(byte)) {
            *slot = slot.saturating_add(1);
            total = total.saturating_add(1);
        }
    }
    if total == 0 {
        return 0.0;
    }
    let total_f = f64::from(total);
    let mut entropy = 0.0_f64;
    for count in counts {
        if count > 0 {
            let prob = f64::from(count) / total_f;
            entropy -= prob * prob.log2();
        }
    }
    entropy
}

fn digit_alpha_transitions(s: &str) -> usize {
    s.as_bytes()
        .windows(2)
        .filter(|pair| {
            matches!(
                pair,
                [a, b]
                    if (a.is_ascii_digit() && b.is_ascii_alphabetic())
                        || (a.is_ascii_alphabetic() && b.is_ascii_digit())
            )
        })
        .count()
}

fn lower_to_upper_transitions(s: &str) -> usize {
    s.as_bytes()
        .windows(2)
        .filter(|pair| matches!(pair, [a, b] if a.is_ascii_lowercase() && b.is_ascii_uppercase()))
        .count()
}

fn is_hex_like_token(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_hexdigit() || matches!(b, b'-' | b'_'))
}

fn is_opaque_secret_segment(seg: &str) -> bool {
    if seg.len() < MIN_OPAQUE_SEGMENT_LEN {
        return false;
    }
    let has_digit = seg.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = seg.bytes().any(|b| b.is_ascii_alphabetic());
    if !(has_digit && has_alpha) {
        return false;
    }
    let entropy = ascii_shannon_entropy(seg);
    if entropy < MIN_SECRET_ENTROPY_BITS {
        return false;
    }
    is_hex_like_token(seg)
        || entropy >= HIGH_SECRET_ENTROPY_BITS
        || digit_alpha_transitions(seg) >= MIN_SEGMENT_DA_TRANSITIONS
}

fn looks_like_secret_token(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if SECRET_TOKEN_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        return true;
    }
    if trimmed.len() < MIN_GENERIC_TOKEN_LEN {
        return false;
    }
    let token_chars = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if !token_chars {
        return false;
    }
    let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = trimmed.bytes().any(|b| b.is_ascii_alphabetic());
    if !(has_digit && has_alpha) {
        return false;
    }
    let entropy = ascii_shannon_entropy(trimmed);
    if entropy < MIN_SECRET_ENTROPY_BITS {
        return false;
    }
    if is_hex_like_token(trimmed) {
        return true;
    }
    if trimmed.split(['-', '_', '.']).any(is_opaque_secret_segment) {
        return true;
    }
    digit_alpha_transitions(trimmed) >= MIN_TOTAL_DA_TRANSITIONS
        || (entropy >= HIGH_SECRET_ENTROPY_BITS
            && lower_to_upper_transitions(trimmed) >= MIN_MIXED_CASE_TRANSITIONS)
}

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_loopback() {
        return false;
    }
    let [a, b, _, _] = ip.octets();
    ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || (a == 100 && (64..=127).contains(&b))
}

fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() {
        return false;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_private_ipv4(v4);
    }
    let first = ip.segments()[0];
    ip.is_unspecified() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
}

fn is_private_or_internal_host(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost" {
        return false;
    }
    if let Ok(ip4) = lower.parse::<Ipv4Addr>() {
        return is_private_ipv4(ip4);
    }
    if let Ok(ip6) = lower.parse::<Ipv6Addr>() {
        return is_private_ipv6(ip6);
    }
    INTERNAL_HOST_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

fn split_host_and_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if authority.is_empty() {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let (host, rest) = after_open.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        if rest.is_empty() {
            return Some((host, None));
        }
        let port = rest.strip_prefix(':')?;
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some((host, Some(port)));
    }
    if let Some((host, port)) = authority.rsplit_once(':')
        && !host.contains(':')
    {
        if host.is_empty() || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some((host, Some(port)));
    }
    if authority.contains(':') {
        return None;
    }
    Some((authority, None))
}

/// Sanitizes an `MCP` endpoint URL for `AIBOM` emission, stripping userinfo, query strings,
/// fragments, private/internal hosts, and secret-looking path segments.
///
/// Only `http://`, `https://`, `ws://`, and `wss://` schemes are accepted. Loopback hosts
/// (`localhost`, `127.0.0.1`, `[::1]`) are preserved.
///
/// # Examples
///
/// ```
/// use uirapia_iac::sanitize_aibom_endpoint_url;
///
/// assert_eq!(
///     sanitize_aibom_endpoint_url("https://user:pass@10.0.0.5:8443/mcp/sk-secret123?key=abc#frag"),
///     Some("https://<redacted-private-host>:8443/mcp/<redacted>".to_string())
/// );
/// assert_eq!(
///     sanitize_aibom_endpoint_url("https://[::ffff:169.254.169.254]/mcp"),
///     Some("https://<redacted-private-host>/mcp".to_string())
/// );
/// assert_eq!(
///     sanitize_aibom_endpoint_url("http://127.0.0.1:8080/sse"),
///     Some("http://127.0.0.1:8080/sse".to_string())
/// );
/// assert_eq!(sanitize_aibom_endpoint_url("file:///etc/passwd"), None);
/// ```
#[must_use]
pub fn sanitize_aibom_endpoint_url(raw: &str) -> Option<String> {
    let cleaned = sanitize_snippet(raw.trim());
    if cleaned.is_empty() {
        return None;
    }
    let scheme = if starts_with_ascii_ci(&cleaned, "https://") {
        "https"
    } else if starts_with_ascii_ci(&cleaned, "http://") {
        "http"
    } else if starts_with_ascii_ci(&cleaned, "wss://") {
        "wss"
    } else if starts_with_ascii_ci(&cleaned, "ws://") {
        "ws"
    } else {
        return None;
    };
    let rest = cleaned.get(scheme.len() + 3..)?;
    let no_frag = rest.split_once('#').map_or(rest, |(head, _)| head);
    let no_query = no_frag.split_once('?').map_or(no_frag, |(head, _)| head);
    let (raw_authority, raw_path) = match no_query.find('/') {
        Some(idx) => (no_query.get(..idx)?, no_query.get(idx..)?),
        None => (no_query, ""),
    };
    let host_port = raw_authority
        .rsplit_once('@')
        .map_or(raw_authority, |(_, right)| right);
    let (host, port) = split_host_and_port(host_port)?;
    if host.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let rendered_host = if is_private_or_internal_host(host) {
        "<redacted-private-host>".to_string()
    } else if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let mut out = match port {
        Some(p) => format!("{scheme}://{rendered_host}:{p}"),
        None => format!("{scheme}://{rendered_host}"),
    };
    if !raw_path.is_empty() {
        for seg in raw_path.split('/').skip(1) {
            out.push('/');
            if looks_like_secret_token(seg) {
                out.push_str("<redacted>");
            } else {
                out.push_str(seg);
            }
        }
    }
    Some(out)
}

fn slug_segment(raw: &str) -> String {
    let cleaned = sanitize_snippet(raw.trim());
    let slug: String = cleaned
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "item".to_string()
    } else {
        trimmed.to_string()
    }
}

fn percent_encode_path(raw: &str) -> String {
    let norm = raw.replace('\\', "/");
    let mut out = String::with_capacity(norm.len());
    for byte in norm.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/') {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn build_file_evidence_ref(
    rel_str: &str,
    bytes: &[u8],
    kind: &str,
    label: &str,
) -> (String, String, SbomExternalReference) {
    let digests = compute_artifact_digests_bytes(bytes);
    let mut ext_ref = SbomExternalReference::new(kind.to_string(), digests.omnibor_gitoid.clone());
    ext_ref.comment = Some(format!("{label}: {rel_str}"));
    ext_ref
        .hashes
        .push(SbomHash::new("SHA-256".to_string(), digests.sha256.clone()));
    (digests.sha256, digests.omnibor_gitoid, ext_ref)
}

fn is_safe_model_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    (1..=MAX_MODEL_ID_CHARS).contains(&count)
        && !trimmed.contains("://")
        && !looks_like_secret_token(trimmed)
        && trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'@' | b'-')
        })
}

fn is_safe_package_spec(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 160
        && !trimmed.starts_with('-')
        && !trimmed.contains("://")
        && !looks_like_secret_token(trimmed)
        && trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'@' | b'/' | b'.' | b'_' | b'-' | b'=' | b'+')
        })
}

fn extract_mcp_package_spec(cmd: &str, args: &[&str]) -> Option<String> {
    let base = sumex::bin_basename_lower(cmd);
    if !matches!(base.as_str(), "npx" | "pnpx" | "bunx" | "uvx" | "pipx") {
        return None;
    }
    let mut iter = args.iter().copied();
    while let Some(arg) = iter.next() {
        let trimmed = arg.trim();
        if matches!(trimmed, "--" | "-p" | "--package" | "--from" | "--spec") {
            return iter
                .next()
                .filter(|s| is_safe_package_spec(s))
                .map(str::to_string);
        }
        if let Some(val) = trimmed
            .strip_prefix("--package=")
            .or_else(|| trimmed.strip_prefix("-p="))
            .or_else(|| trimmed.strip_prefix("--from="))
            .or_else(|| trimmed.strip_prefix("--spec="))
        {
            return is_safe_package_spec(val).then(|| val.to_string());
        }
        if (base == "pipx" && matches!(trimmed, "run" | "install"))
            || trimmed.is_empty()
            || trimmed.starts_with('-')
        {
            continue;
        }
        return is_safe_package_spec(trimmed).then(|| trimmed.to_string());
    }
    None
}

fn extract_safe_key_list(obj: &Map<String, Value>) -> Vec<String> {
    let mut keys = BTreeSet::new();
    for key in obj.keys() {
        let clean = sanitize_snippet(key.trim());
        if !clean.is_empty()
            && clean.len() <= 64
            && !looks_like_secret_token(&clean)
            && clean
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            keys.insert(clean);
        }
    }
    keys.into_iter().collect()
}

fn infer_mcp_transport(
    server_obj: &Map<String, Value>,
    has_cmd: bool,
    endpoints: &[String],
) -> &'static str {
    if let Some(raw_type) = server_obj.get("type").and_then(Value::as_str) {
        match raw_type.trim().to_ascii_lowercase().as_str() {
            "stdio" | "local" => return "stdio",
            "sse" => return "sse",
            "http" | "streamable-http" | "streamablehttp" => return "http",
            "remote" => return "remote",
            _ => {}
        }
    }
    if has_cmd {
        "stdio"
    } else if endpoints
        .iter()
        .any(|ep| ep.to_ascii_lowercase().contains("/sse"))
    {
        "sse"
    } else if !endpoints.is_empty() {
        "http"
    } else {
        "unknown"
    }
}

fn append_mcp_auth_and_tool_props(svc: &mut SbomService, server_obj: &Map<String, Value>) {
    let mut has_auth = false;
    let mut env_keys = BTreeSet::new();
    for env_field in ["env", "environment"] {
        if let Some(env_map) = server_obj.get(env_field).and_then(Value::as_object) {
            for key in extract_safe_key_list(env_map) {
                if is_sensitive_env_key(&key) {
                    has_auth = true;
                }
                env_keys.insert(key);
            }
        }
    }
    if !env_keys.is_empty() {
        svc.properties.push(SbomProperty::new(
            "uirapia:mcp_env_keys".to_string(),
            env_keys.into_iter().collect::<Vec<_>>().join(","),
        ));
    }
    for hdr_key in ["headers", "http_headers"] {
        if let Some(headers_map) = server_obj.get(hdr_key).and_then(Value::as_object) {
            let header_names = extract_safe_key_list(headers_map);
            if !headers_map.is_empty() {
                has_auth = true;
            }
            if !header_names.is_empty() {
                svc.properties.push(SbomProperty::new(
                    "uirapia:mcp_header_names".to_string(),
                    header_names.join(","),
                ));
            }
        }
    }
    if server_obj
        .get("bearer_token_env_var")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        has_auth = true;
    }
    if has_auth {
        svc.authenticated = Some(true);
    }
    if let Some(enabled) = server_obj.get("enabled").and_then(Value::as_bool) {
        svc.properties.push(SbomProperty::new(
            "uirapia:mcp_enabled".to_string(),
            enabled.to_string(),
        ));
    }
    if let Some(tools) = server_obj.get("tools").and_then(Value::as_array) {
        let safe_tools: Vec<String> = tools
            .iter()
            .filter_map(Value::as_str)
            .map(|t| sanitize_snippet(t.trim()))
            .filter(|t| {
                !t.is_empty()
                    && t.len() <= 64
                    && !looks_like_secret_token(t)
                    && t.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':')
                    })
            })
            .take(64)
            .collect();
        if !safe_tools.is_empty() {
            svc.properties.push(SbomProperty::new(
                "uirapia:mcp_tools".to_string(),
                safe_tools.join(","),
            ));
        }
    }
}

fn build_mcp_service(
    rel_str: &str,
    server_name: &str,
    server_obj: &Map<String, Value>,
    ext_ref: &SbomExternalReference,
) -> SbomService {
    let clean_name = sanitize_snippet(server_name.trim());
    let fp8 = compute_fingerprint("aibom-mcp", rel_str, server_name);
    let short_fp = fp8.get(..8).unwrap_or(&fp8);
    let bom_ref = format!(
        "urn:uirapia:mcp-service:{}:{}:{short_fp}",
        slug_segment(rel_str),
        slug_segment(&clean_name)
    );
    let mut svc = SbomService::new(bom_ref, clean_name);
    svc.group = Some("mcp".to_string());
    svc.external_references.push(ext_ref.clone());

    let mut endpoints = Vec::new();
    for url_key in ["url", "serverUrl", "httpUrl", "sseUrl"] {
        if let Some(raw_url) = server_obj.get(url_key).and_then(Value::as_str)
            && let Some(clean_url) = sanitize_aibom_endpoint_url(raw_url)
            && !endpoints.contains(&clean_url)
        {
            endpoints.push(clean_url);
        }
    }
    let (cmd, args, _) = extract_command_and_args(server_obj);
    let has_cmd = !cmd.trim().is_empty();
    let transport = infer_mcp_transport(server_obj, has_cmd, &endpoints);
    svc.endpoints = endpoints;
    svc.properties.push(SbomProperty::new(
        "uirapia:mcp_transport".to_string(),
        transport.to_string(),
    ));

    if has_cmd {
        let base = sumex::bin_basename_lower(cmd);
        if !base.is_empty() && !looks_like_secret_token(&base) {
            svc.properties
                .push(SbomProperty::new("uirapia:mcp_command".to_string(), base));
        }
        if let Some(pkg) = extract_mcp_package_spec(cmd, &args) {
            svc.properties
                .push(SbomProperty::new("uirapia:mcp_package".to_string(), pkg));
        }
        let pinned = detect_unpinned_or_unsafe_exec(cmd, &args).is_none();
        svc.properties.push(SbomProperty::new(
            "uirapia:mcp_pinned".to_string(),
            pinned.to_string(),
        ));
        svc.properties.push(SbomProperty::new(
            "uirapia:mcp_arg_count".to_string(),
            args.len().to_string(),
        ));
    }

    append_mcp_auth_and_tool_props(&mut svc, server_obj);
    svc
}

fn push_declared_model(
    models: &mut BTreeMap<String, SbomComponent>,
    rel_str: &str,
    provider: &str,
    raw_model_id: &str,
    ext_ref: &SbomExternalReference,
) {
    if models.len() >= MAX_AIBOM_ENTRIES_PER_FILE || !is_safe_model_id(raw_model_id) {
        return;
    }
    let clean_model = raw_model_id.trim();
    let (group, model_name) = match clean_model.split_once('/') {
        Some((p, m)) if !p.is_empty() && !m.is_empty() => (p.to_string(), m.to_string()),
        _ => (provider.to_string(), clean_model.to_string()),
    };
    let clean_group = slug_segment(&group);
    let purl = format!(
        "pkg:generic/{clean_group}/{}",
        percent_encode_path(&model_name)
    );
    let entry = models.entry(purl.clone()).or_insert_with(|| {
        let mut comp = SbomComponent::new(
            model_name.clone(),
            "declared".to_string(),
            "ai-model".to_string(),
            purl,
            Vec::new(),
        );
        comp.component_type = SbomComponentType::MachineLearningModel;
        comp.group = Some(clean_group.clone());
        let mut card = SbomModelCard::default();
        card.architecture_family = Some(clean_group);
        comp.model_card = Some(card);
        comp.properties.push(SbomProperty::new(
            "uirapia:aibom_kind".to_string(),
            "declared-model".to_string(),
        ));
        comp
    });
    if !entry.manifest_paths.iter().any(|p| p == rel_str) {
        entry.manifest_paths.push(rel_str.to_string());
    }
    if !entry
        .external_references
        .iter()
        .any(|r| r.url == ext_ref.url && r.comment == ext_ref.comment)
    {
        entry.external_references.push(ext_ref.clone());
    }
}

fn extract_codex_toml_aibom(file: &ScannedFile) -> AibomExtraction {
    let rel_str = file.rel_path_str();
    let (_, _, ext_ref) = build_file_evidence_ref(
        &rel_str,
        file.content.as_bytes(),
        "build-meta",
        "AI/MCP config",
    );
    let mut out = AibomExtraction::default();
    for (_, server_name, server_obj) in parse_codex_toml_servers(&file.content) {
        if out.services.len() >= MAX_AIBOM_ENTRIES_PER_FILE {
            break;
        }
        out.services.push(build_mcp_service(
            &rel_str,
            &server_name,
            &server_obj,
            &ext_ref,
        ));
    }
    if !out.services.is_empty() {
        out.root_external_references.push(ext_ref);
    }
    out
}

fn extract_mcp_and_declared_models(file: &ScannedFile) -> AibomExtraction {
    if is_codex_toml_mcp_config_path(&file.rel_path, Some(&file.abs_path)) {
        return extract_codex_toml_aibom(file);
    }
    let cleaned = strip_jsonc_preserving_lines(&file.content);
    if !check_json_depth(&cleaned, MAX_AIBOM_JSON_DEPTH) {
        return AibomExtraction::default();
    }
    let Ok(root) = serde_json::from_str::<Value>(&cleaned) else {
        return AibomExtraction::default();
    };
    let rel_str = file.rel_path_str();
    let (_, _, ext_ref) = build_file_evidence_ref(
        &rel_str,
        file.content.as_bytes(),
        "build-meta",
        "AI/MCP config",
    );
    let mut out = AibomExtraction::default();

    for container_key in ["mcpServers", "servers", "mcp"] {
        let Some(servers) = root.get(container_key).and_then(Value::as_object) else {
            continue;
        };
        for (server_name, server_val) in servers {
            if out.services.len() >= MAX_AIBOM_ENTRIES_PER_FILE {
                break;
            }
            let Some(server_obj) = server_val.as_object() else {
                continue;
            };
            if container_key == "mcp"
                && server_name == "servers"
                && !is_mcp_server_entry(server_obj)
            {
                for (nested_name, nested_val) in server_obj {
                    if out.services.len() >= MAX_AIBOM_ENTRIES_PER_FILE {
                        break;
                    }
                    if let Some(nested_obj) = nested_val.as_object() {
                        out.services.push(build_mcp_service(
                            &rel_str,
                            nested_name,
                            nested_obj,
                            &ext_ref,
                        ));
                    }
                }
            } else {
                out.services.push(build_mcp_service(
                    &rel_str,
                    server_name,
                    server_obj,
                    &ext_ref,
                ));
            }
        }
    }

    let mut models = BTreeMap::new();
    for top_key in ["model", "small_model"] {
        if let Some(raw_model) = root.get(top_key).and_then(Value::as_str) {
            push_declared_model(&mut models, &rel_str, "declared", raw_model, &ext_ref);
        }
    }
    for agent_key in ["agent", "agents"] {
        if let Some(agent_map) = root.get(agent_key).and_then(Value::as_object) {
            for agent_val in agent_map.values() {
                if let Some(raw_model) = agent_val.get("model").and_then(Value::as_str) {
                    push_declared_model(&mut models, &rel_str, "declared", raw_model, &ext_ref);
                }
            }
        }
    }
    if let Some(providers) = root.get("provider").and_then(Value::as_object) {
        for (provider_id, provider_val) in providers {
            if !is_safe_model_id(provider_id) {
                continue;
            }
            if let Some(model_map) = provider_val.get("models").and_then(Value::as_object) {
                for model_id in model_map.keys() {
                    push_declared_model(&mut models, &rel_str, provider_id, model_id, &ext_ref);
                }
            }
        }
    }
    out.components = models.into_values().collect();
    if !out.services.is_empty() || !out.components.is_empty() {
        out.root_external_references.push(ext_ref);
    }
    out
}

fn parse_skill_frontmatter(content: &str) -> (Option<String>, Option<String>) {
    let trimmed = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    let Some(after_open) = trimmed
        .strip_prefix("---\n")
        .or_else(|| trimmed.strip_prefix("---\r\n"))
    else {
        return (None, None);
    };
    let cut = (0..=after_open.len().min(MAX_FRONTMATTER_BYTES))
        .rev()
        .find(|&idx| after_open.is_char_boundary(idx))
        .unwrap_or(0);
    let slice = after_open.get(..cut).unwrap_or("");
    let mut name = None;
    let mut license = None;
    for raw_line in slice.lines() {
        let line = raw_line.trim();
        if line == "---" {
            break;
        }
        if let Some((key, val)) = line.split_once(':') {
            let clean_val = val.trim().trim_matches('"').trim_matches('\'');
            match key.trim() {
                "name"
                    if !clean_val.is_empty()
                        && clean_val.len() <= 80
                        && clean_val.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
                        }) =>
                {
                    name = Some(clean_val.to_string());
                }
                "license"
                    if !clean_val.is_empty()
                        && clean_val.len() <= 64
                        && clean_val.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-')
                        }) =>
                {
                    license = Some(clean_val.to_string());
                }
                _ => {}
            }
        }
    }
    (name, license)
}

fn extract_agent_markdown_component(file: &ScannedFile) -> AibomExtraction {
    let rel_str = file.rel_path_str();
    let is_skill = file
        .file_name_str()
        .is_some_and(|name| name.eq_ignore_ascii_case("skill.md"));
    let group = if is_skill {
        "agent-skill"
    } else {
        "agent-instructions"
    };
    let (sha256, gitoid, ext_ref) = build_file_evidence_ref(
        &rel_str,
        file.content.as_bytes(),
        "evidence",
        "Agent instruction manifest",
    );
    let short_sha = sha256.get(..12).unwrap_or(&sha256);
    let (fm_name, fm_license) = if is_skill {
        parse_skill_frontmatter(&file.content)
    } else {
        (None, None)
    };
    let comp_name =
        fm_name.unwrap_or_else(|| file.file_name_str().unwrap_or("instructions").to_string());
    let purl = format!(
        "pkg:generic/{group}/{}@sha256%3A{short_sha}",
        percent_encode_path(&rel_str)
    );
    let mut comp = SbomComponent::new(
        comp_name,
        format!("sha256:{short_sha}"),
        "agent".to_string(),
        purl,
        vec![rel_str],
    );
    comp.component_type = SbomComponentType::File;
    comp.group = Some(group.to_string());
    comp.hashes
        .push(SbomHash::new("SHA-256".to_string(), sha256));
    comp.omnibor_gitoid = Some(gitoid);
    comp.external_references.push(ext_ref.clone());
    comp.properties.push(SbomProperty::new(
        "uirapia:aibom_kind".to_string(),
        group.to_string(),
    ));
    if let Some(lic) = fm_license {
        comp.properties
            .push(SbomProperty::new("uirapia:license".to_string(), lic));
    }
    AibomExtraction {
        components: vec![comp],
        services: Vec::new(),
        root_external_references: vec![ext_ref],
    }
}

fn extract_modelfile_component(file: &ScannedFile) -> AibomExtraction {
    let rel_str = file.rel_path_str();
    let mut base_model = None;
    let mut adapters = Vec::new();
    for raw_line in file.content.lines() {
        let trimmed = raw_line.trim();
        let mut parts = trimmed.split_whitespace();
        let Some(directive) = parts.next() else {
            continue;
        };
        let Some(arg) = parts.next() else {
            continue;
        };
        if directive.eq_ignore_ascii_case("FROM") && is_safe_model_id(arg) {
            base_model = Some(arg.to_string());
        } else if directive.eq_ignore_ascii_case("ADAPTER") {
            let base = sumex::bin_basename_lower(arg);
            if !base.is_empty() && is_safe_model_id(&base) {
                adapters.push(base);
            }
        }
    }
    let Some(model_id) = base_model else {
        return AibomExtraction::default();
    };
    let (sha256, gitoid, ext_ref) = build_file_evidence_ref(
        &rel_str,
        file.content.as_bytes(),
        "build-meta",
        "Ollama Modelfile",
    );
    let short_sha = sha256.get(..12).unwrap_or(&sha256);
    let purl = format!(
        "pkg:generic/ollama/{}@sha256%3A{short_sha}",
        percent_encode_path(&model_id)
    );
    let mut comp = SbomComponent::new(
        model_id.clone(),
        format!("sha256:{short_sha}"),
        "ollama".to_string(),
        purl,
        vec![rel_str],
    );
    comp.component_type = SbomComponentType::MachineLearningModel;
    comp.group = Some("ollama".to_string());
    comp.hashes
        .push(SbomHash::new("SHA-256".to_string(), sha256));
    comp.omnibor_gitoid = Some(gitoid);
    comp.external_references.push(ext_ref.clone());
    let mut card = SbomModelCard::default();
    card.architecture_family = Some(
        model_id
            .split_once(':')
            .map_or(model_id.as_str(), |(name, _)| name)
            .to_string(),
    );
    comp.model_card = Some(card);
    comp.properties.push(SbomProperty::new(
        "uirapia:aibom_kind".to_string(),
        "ollama-modelfile".to_string(),
    ));
    if !adapters.is_empty() {
        comp.properties.push(SbomProperty::new(
            "uirapia:model_adapters".to_string(),
            adapters.join(","),
        ));
    }
    AibomExtraction {
        components: vec![comp],
        services: Vec::new(),
        root_external_references: vec![ext_ref],
    }
}

fn infer_hf_task(arch: Option<&str>) -> Option<&'static str> {
    let lower = arch?.to_ascii_lowercase();
    if lower.contains("causallm") {
        Some("text-generation")
    } else if lower.contains("sequenceclassification") {
        Some("text-classification")
    } else if lower.contains("tokenclassification") {
        Some("token-classification")
    } else if lower.contains("seq2seq") || lower.contains("conditionalgeneration") {
        Some("text2text-generation")
    } else if lower.contains("questionanswering") {
        Some("question-answering")
    } else if lower.contains("imageclassification") {
        Some("image-classification")
    } else {
        None
    }
}

fn extract_hf_config_component(file: &ScannedFile) -> AibomExtraction {
    if !check_json_depth(&file.content, MAX_AIBOM_JSON_DEPTH) {
        return AibomExtraction::default();
    }
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&file.content) else {
        return AibomExtraction::default();
    };
    let Some(model_type) = obj
        .get("model_type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| is_safe_model_id(s))
    else {
        return AibomExtraction::default();
    };
    let arch = obj
        .get("architectures")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| is_safe_model_id(s));
    let tf_ver = obj
        .get("transformers_version")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| is_safe_model_id(s));
    let has_dims = obj.get("vocab_size").is_some_and(Value::is_u64)
        || obj.get("hidden_size").is_some_and(Value::is_u64);
    if arch.is_none() && tf_ver.is_none() && !has_dims {
        return AibomExtraction::default();
    }

    let rel_str = file.rel_path_str();
    let (sha256, gitoid, ext_ref) = build_file_evidence_ref(
        &rel_str,
        file.content.as_bytes(),
        "build-meta",
        "HuggingFace model config",
    );
    let short_sha = sha256.get(..12).unwrap_or(&sha256);
    let model_name = file
        .rel_path
        .parent()
        .and_then(Path::file_name)
        .and_then(|s| s.to_str())
        .filter(|s| is_safe_model_id(s))
        .unwrap_or(model_type);
    let purl = format!(
        "pkg:generic/huggingface/{}@sha256%3A{short_sha}",
        percent_encode_path(model_name)
    );
    let mut comp = SbomComponent::new(
        model_name.to_string(),
        format!("sha256:{short_sha}"),
        "huggingface".to_string(),
        purl,
        vec![rel_str],
    );
    comp.component_type = SbomComponentType::MachineLearningModel;
    comp.group = Some("huggingface".to_string());
    comp.hashes
        .push(SbomHash::new("SHA-256".to_string(), sha256));
    comp.omnibor_gitoid = Some(gitoid);
    comp.external_references.push(ext_ref.clone());
    let mut card = SbomModelCard::default();
    card.architecture_family = Some(model_type.to_string());
    card.model_architecture = arch.map(str::to_string);
    if let Some(task) = infer_hf_task(arch) {
        card.tasks.push(task.to_string());
    }
    comp.model_card = Some(card);
    comp.properties.push(SbomProperty::new(
        "uirapia:aibom_kind".to_string(),
        "model-config".to_string(),
    ));
    if let Some(ver) = tf_ver {
        comp.properties.push(SbomProperty::new(
            "uirapia:transformers_version".to_string(),
            ver.to_string(),
        ));
    }
    AibomExtraction {
        components: vec![comp],
        services: Vec::new(),
        root_external_references: vec![ext_ref],
    }
}

/// Extracts redacted `AIBOM` components, `MCP` services, and `OmniBOR` artifact evidence from an
/// already-loaded [`ScannedFile`].
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{LineIndex, ScannedFile};
/// use uirapia_iac::extract_aibom_from_file;
///
/// let raw = r#"{"model":"anthropic/claude-sonnet-4-5-20250929","mcpServers":{"demo":{"command":"npx","args":["-y","pkg@1.0.0"],"env":{"API_KEY":"secret-val"}}}}"#;
/// let file = ScannedFile {
///     abs_path: PathBuf::from(".mcp.json"),
///     rel_path: PathBuf::from(".mcp.json"),
///     content: raw.to_string(),
///     line_index: LineIndex::lazy(),
/// };
/// let extracted = extract_aibom_from_file(&file);
/// assert_eq!(extracted.components.len(), 1);
/// assert_eq!(extracted.services.len(), 1);
/// assert!(!format!("{extracted:?}").contains("secret-val"));
/// ```
#[must_use]
pub fn extract_aibom_from_file(file: &ScannedFile) -> AibomExtraction {
    if is_mcp_config_file_path_with_abs(&file.rel_path, Some(&file.abs_path)) {
        extract_mcp_and_declared_models(file)
    } else if is_agent_markdown_path(&file.rel_path, Some(&file.abs_path)) {
        extract_agent_markdown_component(file)
    } else if is_modelfile_path(&file.rel_path) {
        extract_modelfile_component(file)
    } else if is_hf_config_path(&file.rel_path) {
        extract_hf_config_component(file)
    } else {
        AibomExtraction::default()
    }
}

/// Inventories a local binary model weight file (`.safetensors`, `.gguf`, `.onnx`) without
/// loading symlinks or oversized weights (`> max_file_bytes`) into RAM.
#[must_use]
pub fn extract_aibom_from_weight_file(
    canonical_root: &Path,
    abs_path: &Path,
    rel_path: &Path,
    max_file_bytes: u64,
) -> Option<SbomComponent> {
    if !is_binary_model_weight_path(rel_path) {
        return None;
    }
    ensure_no_symlink_between(canonical_root, abs_path, false).ok()?;
    let meta = fs::symlink_metadata(abs_path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let rel_str = rel_path.to_string_lossy().replace('\\', "/");
    let file_name = rel_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("model")
        .to_string();
    let format = rel_path
        .extension()
        .and_then(|s| s.to_str())
        .map_or_else(|| "weights".to_string(), str::to_ascii_lowercase);
    let file_len = meta.len();

    if file_len <= max_file_bytes {
        let digests = compute_file_artifact_digests(abs_path, Some(max_file_bytes), true).ok()?;
        let short_sha = digests.sha256.get(..12).unwrap_or(&digests.sha256);
        let purl = format!(
            "pkg:generic/model-weights/{}@sha256%3A{short_sha}",
            percent_encode_path(&rel_str)
        );
        let mut comp = SbomComponent::new(
            file_name,
            format!("sha256:{short_sha}"),
            format.clone(),
            purl,
            vec![rel_str.clone()],
        );
        comp.component_type = SbomComponentType::MachineLearningModel;
        comp.group = Some("model-weights".to_string());
        comp.hashes
            .push(SbomHash::new("SHA-256".to_string(), digests.sha256.clone()));
        comp.omnibor_gitoid = Some(digests.omnibor_gitoid.clone());
        let mut ext_ref =
            SbomExternalReference::new("build-meta".to_string(), digests.omnibor_gitoid);
        ext_ref.comment = Some(format!("Model weights: {rel_str}"));
        ext_ref
            .hashes
            .push(SbomHash::new("SHA-256".to_string(), digests.sha256));
        comp.external_references.push(ext_ref);
        comp.properties.push(SbomProperty::new(
            "uirapia:aibom_kind".to_string(),
            "model-weights".to_string(),
        ));
        comp.properties.push(SbomProperty::new(
            "uirapia:model_format".to_string(),
            format,
        ));
        comp.properties.push(SbomProperty::new(
            "uirapia:artifact_bytes".to_string(),
            file_len.to_string(),
        ));
        Some(comp)
    } else {
        let purl = format!(
            "pkg:generic/model-weights/{}@unhashed",
            percent_encode_path(&rel_str)
        );
        let mut comp = SbomComponent::new(
            file_name,
            "unhashed".to_string(),
            format.clone(),
            purl,
            vec![rel_str],
        );
        comp.component_type = SbomComponentType::MachineLearningModel;
        comp.group = Some("model-weights".to_string());
        comp.properties.push(SbomProperty::new(
            "uirapia:aibom_kind".to_string(),
            "model-weights".to_string(),
        ));
        comp.properties.push(SbomProperty::new(
            "uirapia:model_format".to_string(),
            format,
        ));
        comp.properties.push(SbomProperty::new(
            "uirapia:hash_skipped".to_string(),
            "exceeds_max_file_bytes".to_string(),
        ));
        comp.properties.push(SbomProperty::new(
            "uirapia:artifact_bytes".to_string(),
            file_len.to_string(),
        ));
        Some(comp)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use uirapia_core::LineIndex;

    use super::*;

    static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Option<Self> {
            let seq = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "uirapia-aibom-test-{label}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).ok()?;
            Some(Self(dir))
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mem_file(rel: &str, content: &str) -> ScannedFile {
        ScannedFile {
            abs_path: PathBuf::from(rel),
            rel_path: PathBuf::from(rel),
            content: content.to_string(),
            line_index: LineIndex::lazy(),
        }
    }

    #[test]
    fn check_json_depth_bounds_and_string_escapes() {
        let depth_64 = format!("{}{}", "{".repeat(64), "}".repeat(64));
        assert!(check_json_depth(&depth_64, MAX_AIBOM_JSON_DEPTH));
        let depth_65 = format!("{}{}", "{".repeat(65), "}".repeat(65));
        assert!(!check_json_depth(&depth_65, MAX_AIBOM_JSON_DEPTH));
        let depth_66 = format!("{}{}", "[".repeat(66), "]".repeat(66));
        assert!(!check_json_depth(&depth_66, MAX_AIBOM_JSON_DEPTH));

        let escaped_quote = format!(r#"{{"s":"\"{}"}}"#, "{".repeat(70));
        assert!(check_json_depth(&escaped_quote, MAX_AIBOM_JSON_DEPTH));

        let escaped_backslash_closes_string = format!(
            r#"{{"a":"\\","b":{}}}"#,
            format_args!("{}{}", "{".repeat(65), "}".repeat(65))
        );
        assert!(!check_json_depth(
            &escaped_backslash_closes_string,
            MAX_AIBOM_JSON_DEPTH
        ));

        let siblings = format!("[{}]", "{},".repeat(80) + "{}");
        assert!(check_json_depth(&siblings, MAX_AIBOM_JSON_DEPTH));
    }

    #[test]
    fn private_ip_and_authority_parsing_edge_cases() {
        for priv_v4 in [
            "10.0.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "100.127.255.254",
        ] {
            let Ok(ip) = priv_v4.parse::<Ipv4Addr>() else {
                return;
            };
            assert!(is_private_ipv4(ip), "expected private: {priv_v4}");
        }
        for pub_v4 in [
            "127.0.0.1",
            "100.63.0.1",
            "100.128.0.1",
            "99.64.0.1",
            "8.8.8.8",
        ] {
            let Ok(ip) = pub_v4.parse::<Ipv4Addr>() else {
                return;
            };
            assert!(!is_private_ipv4(ip), "expected non-private: {pub_v4}");
        }

        for priv_v6 in [
            "::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "febf::1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:172.16.0.1",
            "::ffff:192.168.1.5",
            "::ffff:100.64.0.1",
            "::ffff:0.0.0.0",
            "::ffff:a9fe:a9fe",
        ] {
            let Ok(ip) = priv_v6.parse::<Ipv6Addr>() else {
                return;
            };
            assert!(is_private_ipv6(ip), "expected private: {priv_v6}");
        }
        for pub_v6 in [
            "::1",
            "fe00::1",
            "fec0::1",
            "2001:4860::8888",
            "::ffff:127.0.0.1",
            "::ffff:93.184.216.34",
            "::ffff:8.8.8.8",
        ] {
            let Ok(ip) = pub_v6.parse::<Ipv6Addr>() else {
                return;
            };
            assert!(!is_private_ipv6(ip), "expected non-private: {pub_v6}");
        }

        assert_eq!(split_host_and_port("[::1]:"), None);
        assert_eq!(split_host_and_port("[::1]:abc"), None);
        assert_eq!(
            split_host_and_port("[::1]:8080"),
            Some(("::1", Some("8080")))
        );
        assert_eq!(split_host_and_port(":8080"), None);
        assert_eq!(split_host_and_port("example.com:"), None);
        assert_eq!(split_host_and_port("example.com:abc"), None);
        assert_eq!(
            split_host_and_port("example.com:443"),
            Some(("example.com", Some("443")))
        );
    }

    #[test]
    fn slug_encoding_and_id_validators() {
        assert_eq!(slug_segment("My_Server.v1-Beta!"), "my_server.v1-beta");
        assert_eq!(slug_segment("!!!"), "item");
        assert_eq!(percent_encode_path("dir/a_b-c.d e"), "dir/a_b-c.d%20e");

        assert!(is_safe_model_id("anthropic/claude-3.5_sonnet:2024@v1"));
        let long_model = "a".repeat(129);
        for bad in [
            "",
            long_model.as_str(),
            "https://evil.example/m",
            concat!("sk-", "live1234567890"),
            "bad model!",
        ] {
            assert!(!is_safe_model_id(bad), "expected unsafe model id: {bad}");
        }

        assert!(is_safe_package_spec("@scope/pkg@1.2.3+build=ok_1-a"));
        let long_pkg = "a".repeat(161);
        for bad in [
            "",
            long_pkg.as_str(),
            "--flag",
            "https://evil.example/p",
            concat!("ghp_", "token1234567890"),
            "bad pkg!",
        ] {
            assert!(
                !is_safe_package_spec(bad),
                "expected unsafe pkg spec: {bad}"
            );
        }
    }

    #[test]
    fn secret_token_entropy_and_transition_helpers_kill_boundaries() {
        assert!((ascii_shannon_entropy("") - 0.0).abs() < 1e-9);
        assert!((ascii_shannon_entropy("aaaa") - 0.0).abs() < 1e-9);
        assert!((ascii_shannon_entropy("ab") - 1.0).abs() < 1e-9);
        assert!((ascii_shannon_entropy("0123456789abcdef") - 4.0).abs() < 1e-9);

        assert_eq!(digit_alpha_transitions("a1"), 1);
        assert_eq!(digit_alpha_transitions("1a"), 1);
        assert_eq!(digit_alpha_transitions("ab"), 0);
        assert_eq!(digit_alpha_transitions("12"), 0);
        assert_eq!(digit_alpha_transitions("a-1"), 0);

        assert_eq!(lower_to_upper_transitions("aB"), 1);
        assert_eq!(lower_to_upper_transitions("Ba"), 0);
        assert_eq!(lower_to_upper_transitions("ab"), 0);
        assert_eq!(lower_to_upper_transitions("AB"), 0);

        assert!(is_hex_like_token("09afAF-"));
        assert!(is_hex_like_token("09afAF_"));
        assert!(!is_hex_like_token("09af.1"));
        assert!(!is_hex_like_token("09afg"));

        for benign_seg in [
            "0123456789abcde",
            "0123456789012345",
            "abcdefghijklmnopqrstuvwx",
            "000000000000000a",
            "g1hijkmnpqrstuv2",
            "Qwen2ForSequenceClassification",
        ] {
            assert!(
                !is_opaque_secret_segment(benign_seg),
                "expected non-opaque segment"
            );
        }
        for opaque_seg in [
            "0123456789abcdef",
            "00000000111122223333444456789abc",
            "aabbccddeeffgghhiijjkkll0mnopqrs",
            "g1h2ijkmnpqrstuv",
        ] {
            assert!(
                is_opaque_secret_segment(opaque_seg),
                "expected opaque segment"
            );
        }
    }

    #[test]
    fn looks_like_secret_token_preserves_dated_model_ids_and_rejects_secrets() {
        for model_id in [
            "claude-3-5-sonnet-20241022",
            "claude-sonnet-4-5-20250929",
            "claude-3-7-sonnet-20250219",
            "claude-opus-4-1-20250805",
            "gpt-4o-realtime-preview-2024-12-17",
            "gemini-2.5-pro-preview-05-06",
            "qwen2.5-coder-32b-instruct",
            "Meta-Llama-3.1-405B-Instruct-FP8",
            "mixtral-8x22b-instruct-v0.1-q4_k_m-fp16",
            "anthropic.claude-3-5-sonnet-20241022",
            "Qwen2ForSequenceClassification",
            "MistralForCausalLM20241022",
        ] {
            assert!(
                !looks_like_secret_token(model_id),
                "dated/versioned model ID flagged as secret"
            );
            assert!(
                is_safe_model_id(model_id),
                "dated/versioned model ID rejected by is_safe_model_id"
            );
        }
        for negative in [
            "   ",
            "a1b2c3d4e5f60718293a4b5",
            "a1b2c3d4e5f60718293a4b5c!",
            "012345678901234567890123",
            "abcdefghijklmnopqrstuvwxyz",
            "00000000000000000000000a",
            "g1h2-i3j4-km5-npqrs-tuvwx",
            "aAbBefghij-Cckmnp11-xyefghijkmnp",
            "aAbB-cCef-ghij-efgh-ijef-1111-ef",
        ] {
            assert!(
                !looks_like_secret_token(negative),
                "expected boundary negative to pass filter"
            );
        }
        for rejected in [
            concat!("sk-", "short123"),
            "a1b2c3d4e5f60718293a4b5c",
            "00000000111122223333444456789abc",
            "550e8400-e29b-41d4-a716-446655440000",
            "a9b8c7d6_e5f4a3b2_c1d0e9f8",
            "live-0123456789abcdef0123",
            "live_0123456789abcdef0123",
            "live.0123456789abcdef0123",
            "K7mP2xQ9vL4nR8wT1yB6jF3h",
            "g1h2-i3j4-k5m-npqrs-tuvwx",
            "aAbBefghij-cCkmnp11-xyefghijkmnp",
            "9xK2-mP7q-R4vW-8zL3-nB6t-Y1cF",
            "T01234567-B89ABCDEF-xYz1234567890AbCdEf",
        ] {
            assert!(
                looks_like_secret_token(rejected),
                "expected secret-like token to be rejected"
            );
        }
    }

    #[test]
    fn mcp_package_keys_transport_and_props() {
        assert_eq!(
            extract_mcp_package_spec("npx", &["-y", "--", "@scope/mcp@1.0.0"]).as_deref(),
            Some("@scope/mcp@1.0.0")
        );
        assert_eq!(
            extract_mcp_package_spec("npx", &["-p", "my-mcp@1.0.0"]).as_deref(),
            Some("my-mcp@1.0.0")
        );
        assert_eq!(
            extract_mcp_package_spec("uvx", &["--from=mcp-server==0.2.0"]).as_deref(),
            Some("mcp-server==0.2.0")
        );
        assert_eq!(
            extract_mcp_package_spec("pipx", &["run", "mcp-tool==1.0.0"]).as_deref(),
            Some("mcp-tool==1.0.0")
        );
        assert_eq!(
            extract_mcp_package_spec("npx", &["run", "other"]).as_deref(),
            Some("run")
        );
        assert_eq!(extract_mcp_package_spec("node", &["server.js"]), None);
        assert_eq!(
            extract_mcp_package_spec("npx", &["--", "--bad", "real@1.0.0"]),
            None
        );
        assert_eq!(
            extract_mcp_package_spec("npx", &["-p", "-bad", "real@1.0.0"]),
            None
        );

        let key_json = format!(
            r#"{{"":1,"{}":1,"{}":1,"bad key!":1,"API_KEY":1,"X-Custom.Header":1}}"#,
            "a".repeat(65),
            concat!("sk-", "key123456")
        );
        let Ok(Value::Object(key_map)) = serde_json::from_str::<Value>(&key_json) else {
            return;
        };
        assert_eq!(
            extract_safe_key_list(&key_map),
            vec!["API_KEY".to_string(), "X-Custom.Header".to_string()]
        );

        for (raw_type, expected) in [
            ("stdio", "stdio"),
            ("local", "stdio"),
            ("sse", "sse"),
            ("http", "http"),
            ("streamable-http", "http"),
            ("remote", "remote"),
        ] {
            let Ok(Value::Object(obj)) =
                serde_json::from_str::<Value>(&format!(r#"{{"type":"{raw_type}"}}"#))
            else {
                return;
            };
            assert_eq!(infer_mcp_transport(&obj, false, &[]), expected);
        }
        let empty_obj = Map::new();
        assert_eq!(infer_mcp_transport(&empty_obj, true, &[]), "stdio");
        assert_eq!(
            infer_mcp_transport(&empty_obj, false, &["https://api.example.com/sse".into()]),
            "sse"
        );
        assert_eq!(
            infer_mcp_transport(&empty_obj, false, &["https://api.example.com/mcp".into()]),
            "http"
        );
        assert_eq!(infer_mcp_transport(&empty_obj, false, &[]), "unknown");
    }

    #[test]
    fn mcp_service_auth_tools_and_command_props() {
        let ext_ref = SbomExternalReference::new(
            "build-meta".to_string(),
            format!("gitoid:blob:sha256:{}", "a".repeat(64)),
        );
        let Ok(Value::Object(empty_hdrs)) = serde_json::from_str::<Value>(r#"{"headers":{}}"#)
        else {
            return;
        };
        let mut s_empty = SbomService::new("urn:test:empty".to_string(), "empty".to_string());
        append_mcp_auth_and_tool_props(&mut s_empty, &empty_hdrs);
        assert_eq!(s_empty.authenticated, None);
        assert!(
            !s_empty
                .properties
                .iter()
                .any(|p| p.name == "uirapia:mcp_env_keys" || p.name == "uirapia:mcp_header_names")
        );

        let tool_json = format!(
            r#"{{"headers":{{"X-Api-Key":"val"}},"tools":["","{}","{}","bad tool!","read_file:v1"]}}"#,
            "a".repeat(65),
            concat!("sk-", "toolsecret123")
        );
        let Ok(Value::Object(auth_obj)) = serde_json::from_str::<Value>(&tool_json) else {
            return;
        };
        let mut s_auth = SbomService::new("urn:test:auth".to_string(), "auth".to_string());
        append_mcp_auth_and_tool_props(&mut s_auth, &auth_obj);
        assert_eq!(s_auth.authenticated, Some(true));
        assert!(
            s_auth
                .properties
                .iter()
                .any(|p| p.name == "uirapia:mcp_header_names" && p.value == "X-Api-Key")
        );
        assert!(
            s_auth
                .properties
                .iter()
                .any(|p| p.name == "uirapia:mcp_tools" && p.value == "read_file:v1")
        );

        let Ok(Value::Object(secret_cmd)) = serde_json::from_str::<Value>(&format!(
            r#"{{"command":"{}"}}"#,
            concat!("/usr/bin/sk-", "live1234567890")
        )) else {
            return;
        };
        let svc_secret = build_mcp_service(".mcp.json", "s1", &secret_cmd, &ext_ref);
        assert!(
            !svc_secret
                .properties
                .iter()
                .any(|p| p.name == "uirapia:mcp_command")
        );

        let Ok(Value::Object(slash_cmd)) = serde_json::from_str::<Value>(r#"{"command":"/"}"#)
        else {
            return;
        };
        let svc_slash = build_mcp_service(".mcp.json", "s2", &slash_cmd, &ext_ref);
        assert!(
            !svc_slash
                .properties
                .iter()
                .any(|p| p.name == "uirapia:mcp_command")
        );

        let Ok(Value::Object(npx_cmd)) = serde_json::from_str::<Value>(r#"{"command":"npx"}"#)
        else {
            return;
        };
        let svc_npx = build_mcp_service(".mcp.json", "s3", &npx_cmd, &ext_ref);
        assert!(
            svc_npx
                .properties
                .iter()
                .any(|p| p.name == "uirapia:mcp_command" && p.value == "npx")
        );
    }

    #[test]
    fn declared_models_and_nested_mcp_extraction() {
        let ext1 = SbomExternalReference::new(
            "build-meta".to_string(),
            format!("gitoid:blob:sha256:{}", "1".repeat(64)),
        );
        let mut ext2 = SbomExternalReference::new(
            "build-meta".to_string(),
            format!("gitoid:blob:sha256:{}", "2".repeat(64)),
        );
        ext2.comment = Some("c2".to_string());
        let mut ext3 = ext1.clone();
        ext3.comment = Some("different".to_string());

        let mut models = BTreeMap::new();
        push_declared_model(&mut models, "a.json", "fallback", "openai/gpt-4o", &ext1);
        push_declared_model(&mut models, "a.json", "fallback", "openai/gpt-4o", &ext1);
        push_declared_model(&mut models, "b.json", "fallback", "openai/gpt-4o", &ext2);
        push_declared_model(&mut models, "b.json", "fallback", "openai/gpt-4o", &ext3);
        let first = models.get("pkg:generic/openai/gpt-4o");
        assert_eq!(
            first.map(|c| c.manifest_paths.as_slice()),
            Some(&["a.json".to_string(), "b.json".to_string()][..])
        );
        assert_eq!(
            first.map(|c| c.external_references.as_slice()),
            Some(&[ext1.clone(), ext2, ext3][..])
        );

        push_declared_model(&mut models, "a.json", "fb-lead", "/gpt-x", &ext1);
        push_declared_model(&mut models, "a.json", "fb-trail", "openai/", &ext1);
        assert_eq!(
            models
                .get("pkg:generic/fb-lead//gpt-x")
                .and_then(|c| c.group.as_deref()),
            Some("fb-lead")
        );
        assert_eq!(
            models
                .get("pkg:generic/fb-trail/openai/")
                .and_then(|c| c.group.as_deref()),
            Some("fb-trail")
        );

        let mut capped = BTreeMap::new();
        for i in 0..=MAX_AIBOM_ENTRIES_PER_FILE {
            push_declared_model(&mut capped, "c.json", "prov", &format!("m-{i}"), &ext1);
        }
        assert_eq!(capped.len(), MAX_AIBOM_ENTRIES_PER_FILE);
        push_declared_model(&mut capped, "c.json", "prov", "bad model!", &ext1);
        assert_eq!(capped.len(), MAX_AIBOM_ENTRIES_PER_FILE);

        let nested = extract_mcp_and_declared_models(&mem_file(
            "opencode.json",
            r#"{"mcp":{"servers":{"nested-srv":{"command":"npx","args":["pkg@1.0.0"]}}}}"#,
        ));
        assert_eq!(
            nested.services.first().map(|s| s.name.as_str()),
            Some("nested-srv")
        );
        assert_eq!(nested.root_external_references.len(), 1);

        let direct = extract_mcp_and_declared_models(&mem_file(
            "opencode.json",
            r#"{"mcp":{"servers":{"command":"npx","args":["pkg@1.0.0"]}}}"#,
        ));
        assert_eq!(
            direct.services.first().map(|s| s.name.as_str()),
            Some("servers")
        );

        let mcp_servers = extract_mcp_and_declared_models(&mem_file(
            ".mcp.json",
            r#"{"mcpServers":{"servers":{"nested":{"command":"npx"}}}}"#,
        ));
        assert_eq!(
            mcp_servers.services.first().map(|s| s.name.as_str()),
            Some("servers")
        );

        let other = extract_mcp_and_declared_models(&mem_file(
            "opencode.json",
            r#"{"mcp":{"other":{"nested":{"command":"npx"}}}}"#,
        ));
        assert_eq!(
            other.services.first().map(|s| s.name.as_str()),
            Some("other")
        );

        let model_only = extract_mcp_and_declared_models(&mem_file(
            "opencode.json",
            r#"{"model":"openai/gpt-4o"}"#,
        ));
        assert_eq!(model_only.root_external_references.len(), 1);

        let empty = extract_mcp_and_declared_models(&mem_file("opencode.json", "{}"));
        assert_eq!(empty.root_external_references.len(), 0);
    }

    #[test]
    fn frontmatter_modelfile_hf_and_weights() {
        let valid =
            parse_skill_frontmatter("---\nname: demo_skill.1-a\nlicense: Apache-2.0+MIT\n---\n");
        assert_eq!(
            valid,
            (
                Some("demo_skill.1-a".to_string()),
                Some("Apache-2.0+MIT".to_string())
            )
        );
        let bad_name_len = "a".repeat(81);
        let bad_lic_len = "a".repeat(65);
        for fm in [
            "---\nname: \nlicense: \n---\n".to_string(),
            format!("---\nname: {bad_name_len}\nlicense: {bad_lic_len}\n---\n"),
            "---\nname: bad name!\nlicense: Apache 2.0!\n---\n".to_string(),
        ] {
            assert_eq!(parse_skill_frontmatter(&fm), (None, None));
        }
        let padded = format!(
            "---\nname: utf8-ok\npad: {}€{}\n---\n",
            "x".repeat(4075),
            "y".repeat(20)
        );
        assert_eq!(
            parse_skill_frontmatter(&padded).0.as_deref(),
            Some("utf8-ok")
        );

        let mf = extract_modelfile_component(&mem_file(
            "Modelfile",
            "FROM llama3.2:latest\nADAPTER /path/to/lora.gguf\nADAPTER /\nADAPTER /path/bad!adapter.gguf\n",
        ));
        assert!(mf.components.first().is_some_and(|c| {
            c.properties
                .iter()
                .any(|p| p.name == "uirapia:model_adapters" && p.value == "lora.gguf")
        }));

        for (arch, want) in [
            ("LlamaForCausalLM", Some("text-generation")),
            ("BertForSequenceClassification", Some("text-classification")),
            ("BertForTokenClassification", Some("token-classification")),
            ("T5ForConditionalGeneration", Some("text2text-generation")),
            ("BartForSeq2SeqLM", Some("text2text-generation")),
            ("BertForQuestionAnswering", Some("question-answering")),
            ("ViTForImageClassification", Some("image-classification")),
            ("UnknownArch", None),
        ] {
            assert_eq!(infer_hf_task(Some(arch)), want);
        }

        let bare =
            extract_hf_config_component(&mem_file("m/config.json", r#"{"model_type":"llama"}"#));
        assert_eq!(bare.components.len(), 0);
        for payload in [
            r#"{"model_type":"llama","architectures":["LlamaForCausalLM"]}"#,
            r#"{"model_type":"llama","transformers_version":"4.40.0"}"#,
            r#"{"model_type":"llama","vocab_size":32000}"#,
            r#"{"model_type":"llama","hidden_size":4096}"#,
        ] {
            assert_eq!(
                extract_hf_config_component(&mem_file("m/config.json", payload))
                    .components
                    .len(),
                1
            );
        }
    }

    #[test]
    fn weight_file_hashing_caps_and_rejections() {
        let Some(guard) = TempDirGuard::new("weights") else {
            return;
        };
        let models_dir = guard.0.join("models");
        assert!(fs::create_dir_all(&models_dir).is_ok());
        let tiny = models_dir.join("tiny.safetensors");
        let big = models_dir.join("big.gguf");
        let txt = models_dir.join("readme.txt");
        let dir_onnx = models_dir.join("dir.onnx");
        assert!(fs::write(&tiny, vec![7u8; 16]).is_ok());
        assert!(fs::write(&big, vec![9u8; 32]).is_ok());
        assert!(fs::write(&txt, b"notes").is_ok());
        assert!(fs::create_dir_all(&dir_onnx).is_ok());

        let tiny_c = extract_aibom_from_weight_file(
            &guard.0,
            &tiny,
            Path::new("models/tiny.safetensors"),
            16,
        );
        assert!(tiny_c.is_some_and(|c| c.hashes.len() == 1 && c.omnibor_gitoid.is_some()));
        let big_c =
            extract_aibom_from_weight_file(&guard.0, &big, Path::new("models/big.gguf"), 16);
        assert!(big_c.is_some_and(|c| c.version == "unhashed" && c.hashes.is_empty()));
        assert!(
            extract_aibom_from_weight_file(&guard.0, &txt, Path::new("models/readme.txt"), 16)
                .is_none()
        );
        assert!(
            extract_aibom_from_weight_file(&guard.0, &dir_onnx, Path::new("models/dir.onnx"), 16)
                .is_none()
        );

        #[cfg(unix)]
        {
            let link = models_dir.join("link.onnx");
            assert!(std::os::unix::fs::symlink(&tiny, &link).is_ok());
            assert!(
                extract_aibom_from_weight_file(&guard.0, &link, Path::new("models/link.onnx"), 16)
                    .is_none()
            );
        }
    }

    #[test]
    fn aibom_extracts_and_redacts_codex_gemini_and_cline_mcp_configs() {
        let codex_raw = "\
[mcp_servers.remote]
url = \"https://mcp.example.org/sse?token=codex-secret-q\"
bearer_token_env_var = \"MCP_BEARER\"
[mcp_servers.remote.http_headers]
X-Custom-Auth = \"codex-header-secret-999\"
[mcp_servers.remote.env]
API_KEY = \"codex-env-secret-999\"
";
        let codex = ScannedFile {
            abs_path: PathBuf::from(".codex/config.toml"),
            rel_path: PathBuf::from(".codex/config.toml"),
            content: codex_raw.to_string(),
            line_index: LineIndex::lazy(),
        };
        let ext_codex = extract_aibom_from_file(&codex);
        assert_eq!(ext_codex.services.len(), 1);
        let codex_dbg = format!("{ext_codex:?}");
        assert!(codex_dbg.contains("X-Custom-Auth"));
        assert!(!codex_dbg.contains("codex-header-secret-999"));
        assert!(!codex_dbg.contains("codex-env-secret-999"));
        assert!(!codex_dbg.contains("codex-secret-q"));
        assert_eq!(
            ext_codex.services.first().and_then(|s| s.authenticated),
            Some(true)
        );

        let gemini_raw = r#"{"mcpServers":{"g":{"httpUrl":"https://api.example.org/mcp","headers":{"Authorization":"Bearer gemini-secret-999"}}}}"#;
        let gemini = ScannedFile {
            abs_path: PathBuf::from(".gemini/settings.json"),
            rel_path: PathBuf::from(".gemini/settings.json"),
            content: gemini_raw.to_string(),
            line_index: LineIndex::lazy(),
        };
        let ext_gemini = extract_aibom_from_file(&gemini);
        assert_eq!(ext_gemini.services.len(), 1);
        assert!(!format!("{ext_gemini:?}").contains("gemini-secret-999"));

        let cline_raw = r#"{"mcpServers":{"c":{"sseUrl":"https://cline.example.org/sse","env":{"TOKEN":"cline-secret-999"}}}}"#;
        let cline = ScannedFile {
            abs_path: PathBuf::from("cline_mcp_settings.json"),
            rel_path: PathBuf::from("cline_mcp_settings.json"),
            content: cline_raw.to_string(),
            line_index: LineIndex::lazy(),
        };
        let ext_cline = extract_aibom_from_file(&cline);
        assert_eq!(ext_cline.services.len(), 1);
        assert!(!format!("{ext_cline:?}").contains("cline-secret-999"));

        let blank_bearer = ScannedFile {
            abs_path: PathBuf::from(".codex/config.toml"),
            rel_path: PathBuf::from(".codex/config.toml"),
            content: "[mcp_servers.a]\nurl = \"https://mcp.example.org\"\nbearer_token_env_var = \"   \"\n[mcp_servers.b]\nurl = \"https://mcp.example.org\"\nbearer_token_env_var = \"MY_TOK\"\n".to_string(),
            line_index: LineIndex::lazy(),
        };
        let ext_bearer = extract_aibom_from_file(&blank_bearer);
        assert_eq!(ext_bearer.services.len(), 2);
        let auth_a = ext_bearer
            .services
            .iter()
            .find(|s| s.name == "a")
            .and_then(|s| s.authenticated);
        let auth_b = ext_bearer
            .services
            .iter()
            .find(|s| s.name == "b")
            .and_then(|s| s.authenticated);
        assert_eq!(auth_a, None);
        assert_eq!(auth_b, Some(true));

        let empty_codex = ScannedFile {
            abs_path: PathBuf::from(".codex/config.toml"),
            rel_path: PathBuf::from(".codex/config.toml"),
            content: "model = \"gpt-5\"\n".to_string(),
            line_index: LineIndex::lazy(),
        };
        let ext_empty = extract_aibom_from_file(&empty_codex);
        assert_eq!(ext_empty.services.len(), 0);
        assert_eq!(ext_empty.root_external_references.len(), 0);
    }
}
