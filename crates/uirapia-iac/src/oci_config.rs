// SPDX-License-Identifier: Apache-2.0

//! Security posture auditor for OCI / Docker image configuration JSON blobs
//! (`UIRAPIA-IMG-001`..`UIRAPIA-IMG-003`).

use std::collections::HashSet;
use std::path::Path;

use serde_json::Value;
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, LineIndex, Severity, SourcePosition,
    compute_fingerprint, redact_secret, sanitize_snippet,
};

pub const RULE_IMG_ROOT_USER: &str = "UIRAPIA-IMG-001";
pub const RULE_IMG_BAKED_SECRET: &str = "UIRAPIA-IMG-002";
pub const RULE_IMG_INSECURE_DIRECTIVE: &str = "UIRAPIA-IMG-003";

const KNOWN_SECRET_PREFIXES: &[&str] = &[
    "ghp_",
    "github_pat_",
    "sk-ant-",
    "sk-live-",
    "sk-proj-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
];

const IGNORED_META_KEY_PARTS: &[&str] = &[
    "SHA256",
    "SHA512",
    "SHA1",
    "MD5",
    "CHECKSUM",
    "DIGEST",
    "GPG_KEY",
    "PGP",
    "PUBLIC_KEY",
    "VERSION",
    "PATH",
    "_DIR",
    "_HOME",
    "LOCALE",
    "LANG",
    "CHARSET",
    "_URL",
    "URL_",
];

const CREDENTIAL_KEY_PARTS: &[&str] = &[
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "PRIVATE_KEY",
    "API_KEY",
    "ACCESS_KEY",
    "_TOKEN",
    "AUTH_TOKEN",
];

fn is_root_user_spec(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    let primary = trimmed.split(':').next().unwrap_or("").trim();
    primary.eq_ignore_ascii_case("root") || primary == "0"
}

fn has_non_empty_cmd_or_entrypoint(cfg: &Value) -> bool {
    ["Cmd", "cmd", "Entrypoint", "entrypoint"]
        .iter()
        .any(|key| {
            cfg.get(*key)
                .and_then(Value::as_array)
                .is_some_and(|arr| !arr.is_empty())
        })
}

fn position_for_needle(line_index: &LineIndex, raw_json: &str, needle: &str) -> SourcePosition {
    if !needle.is_empty()
        && let Some(byte_off) = raw_json.find(needle)
    {
        return line_index.position_at_byte(raw_json, byte_off);
    }
    SourcePosition::from_1_based(1, 1)
}

fn is_excluded_metadata_key(upper_key: &str) -> bool {
    IGNORED_META_KEY_PARTS
        .iter()
        .any(|part| upper_key.contains(part))
}

fn is_credential_key(upper_key: &str) -> bool {
    if is_excluded_metadata_key(upper_key) {
        return false;
    }
    CREDENTIAL_KEY_PARTS
        .iter()
        .any(|part| upper_key.contains(part))
}

fn is_placeholder_value(raw_val: &str) -> bool {
    let unquoted = raw_val
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`'));
    if unquoted.len() < 8 {
        return true;
    }
    let lower = unquoted.to_ascii_lowercase();
    if unquoted.starts_with('$')
        || (unquoted.starts_with('<') && unquoted.ends_with('>'))
        || ["changeme", "example", "dummy", "placeholder", "redacted"]
            .iter()
            .any(|p| lower.contains(p))
        || matches!(lower.as_str(), "none" | "null" | "true" | "false" | "empty")
    {
        return true;
    }
    let first = unquoted.as_bytes().first().copied();
    first.is_some_and(|b| unquoted.bytes().all(|cur| cur == b))
}

fn find_known_token_in_text(text: &str) -> Option<&str> {
    if let Some(pos) = text.find("AKIA")
        && let Some(tail) = text.get(pos..)
    {
        let token_len = tail
            .bytes()
            .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            .count();
        if token_len >= 16 {
            return tail.get(..token_len);
        }
    }
    for prefix in KNOWN_SECRET_PREFIXES {
        if let Some(pos) = text.find(prefix)
            && let Some(tail) = text.get(pos..)
        {
            let token_len = tail
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                .count();
            if token_len >= prefix.len() + 10 {
                return tail.get(..token_len);
            }
        }
    }
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return Some("-----BEGIN PRIVATE KEY-----");
    }
    None
}

struct IssueSpec<'a> {
    rule_id: &'a str,
    severity: Severity,
    cwe_num: u32,
    owasp: &'a str,
    message: String,
    remediation: &'a str,
    token_for_fp: &'a str,
    snippet_raw: &'a str,
    pos_needle: &'a str,
}

struct OciScanCtx<'a> {
    out: Vec<Finding>,
    seen_fps: HashSet<String>,
    rel_str: String,
    path: &'a Path,
    line_index: LineIndex,
    raw_json: &'a str,
}

impl<'a> OciScanCtx<'a> {
    fn new(path: &'a Path, raw_json: &'a str) -> Self {
        Self {
            out: Vec::new(),
            seen_fps: HashSet::new(),
            rel_str: path.to_string_lossy().replace('\\', "/"),
            path,
            line_index: LineIndex::new(raw_json),
            raw_json,
        }
    }

    fn push(&mut self, issue: IssueSpec<'_>) {
        let fingerprint = compute_fingerprint(issue.rule_id, &self.rel_str, issue.token_for_fp);
        if !self.seen_fps.insert(fingerprint.clone()) {
            return;
        }
        let start = position_for_needle(&self.line_index, self.raw_json, issue.pos_needle);
        self.out.push(Finding {
            rule_id: issue.rule_id.to_string(),
            engine: EngineKind::Iac,
            severity: issue.severity,
            confidence: Confidence::High,
            cwe: CweId::new(issue.cwe_num),
            owasp: Some(issue.owasp.to_string()),
            message: issue.message,
            remediation: Some(issue.remediation.to_string()),
            path: self.path.to_path_buf(),
            start,
            end_line: Some(start.line),
            snippet: Some(sanitize_snippet(issue.snippet_raw)),
            fingerprint,
            legacy_fingerprint: None,
            reachable: None,
            epss: None,
            epss_percentile: None,
            kev: None,
            purl: None,
            vex_status: None,
        });
    }
}

fn check_env_entry(entry: &str, ctx: &mut OciScanCtx<'_>) {
    let Some((raw_key, raw_val)) = entry.split_once('=') else {
        return;
    };
    let key = raw_key.trim();
    let val = raw_val.trim();
    let upper_key = key.to_ascii_uppercase();

    if upper_key == "LD_PRELOAD" && !val.is_empty() {
        ctx.push(IssueSpec {
            rule_id: RULE_IMG_INSECURE_DIRECTIVE,
            severity: Severity::High,
            cwe_num: 829,
            owasp: "A08:2021-Software and Data Integrity Failures",
            message: format!("OCI image `config.Env` injects `LD_PRELOAD={}`.", sanitize_snippet(val)),
            remediation: "Remove `LD_PRELOAD` overrides from production container image environments.",
            token_for_fp: "ld_preload",
            snippet_raw: entry,
            pos_needle: entry,
        });
    } else if matches!(
        (upper_key.as_str(), val),
        ("NODE_TLS_REJECT_UNAUTHORIZED" | "PYTHONHTTPSVERIFY", "0")
    ) {
        let fp = format!("tls-bypass:{key}");
        ctx.push(IssueSpec {
            rule_id: RULE_IMG_INSECURE_DIRECTIVE,
            severity: Severity::High,
            cwe_num: 829,
            owasp: "A08:2021-Software and Data Integrity Failures",
            message: format!("OCI image `config.Env` disables TLS certificate verification (`{key}=0`)."),
            remediation: "Remove TLS verification bypass environment variables from the container image.",
            token_for_fp: &fp,
            snippet_raw: entry,
            pos_needle: entry,
        });
    }

    if let Some(known) = find_known_token_in_text(val) {
        let masked = redact_secret(known);
        let safe_snip = entry.replace(known, &masked);
        let fp = format!("env:{key}:{masked}");
        ctx.push(IssueSpec {
            rule_id: RULE_IMG_BAKED_SECRET,
            severity: Severity::Critical,
            cwe_num: 798,
            owasp: "A07:2021-Identification and Authentication Failures",
            message: format!("Hardcoded secret detected in OCI `config.Env` `{key}` ({masked})."),
            remediation: "Remove hardcoded credentials from Dockerfile `ENV`/`ARG` instructions and inject secrets at runtime.",
            token_for_fp: &fp,
            snippet_raw: &safe_snip,
            pos_needle: key,
        });
        return;
    }

    if is_credential_key(&upper_key) && !is_placeholder_value(val) {
        let unquoted = val.trim_matches(|c| matches!(c, '"' | '\'' | '`'));
        let masked = redact_secret(unquoted);
        let safe_snip = format!("{key}={masked}");
        let fp = format!("env:{key}:{masked}");
        ctx.push(IssueSpec {
            rule_id: RULE_IMG_BAKED_SECRET,
            severity: Severity::Critical,
            cwe_num: 798,
            owasp: "A07:2021-Identification and Authentication Failures",
            message: format!("Hardcoded credential baked into OCI `config.Env` `{key}` ({masked})."),
            remediation: "Remove credentials from image `ENV` definitions and supply them via runtime secret mounts.",
            token_for_fp: &fp,
            snippet_raw: &safe_snip,
            pos_needle: key,
        });
    }
}

fn check_history_command(cmd: &str, ctx: &mut OciScanCtx<'_>) {
    if let Some(known) = find_known_token_in_text(cmd) {
        let masked = redact_secret(known);
        let safe_snip = cmd.replace(known, &masked);
        let fp = format!("hist-secret:{masked}");
        ctx.push(IssueSpec {
            rule_id: RULE_IMG_BAKED_SECRET,
            severity: Severity::Critical,
            cwe_num: 798,
            owasp: "A07:2021-Identification and Authentication Failures",
            message: format!("Hardcoded secret baked into OCI image layer build history ({masked})."),
            remediation: "Scrub secrets from Dockerfile `ARG`/`ENV`/`RUN` history using BuildKit `--mount=type=secret` and rebuild without cache.",
            token_for_fp: &fp,
            snippet_raw: &safe_snip,
            pos_needle: "history",
        });
    } else {
        for tok in cmd.split_whitespace() {
            let clean_tok = tok.trim_matches(|c| matches!(c, ';' | '&'));
            if let Some((k, v)) = clean_tok.split_once('=')
                && is_credential_key(&k.to_ascii_uppercase())
                && !is_placeholder_value(v)
            {
                let masked = redact_secret(v.trim_matches(|c| matches!(c, '"' | '\'' | '`')));
                let fp = format!("hist-kv:{k}:{masked}");
                let safe_snip = format!("{k}={masked}");
                ctx.push(IssueSpec {
                    rule_id: RULE_IMG_BAKED_SECRET,
                    severity: Severity::Critical,
                    cwe_num: 798,
                    owasp: "A07:2021-Identification and Authentication Failures",
                    message: format!(
                        "Hardcoded credential `{k}` baked into OCI image build history ({masked})."
                    ),
                    remediation: "Use BuildKit `--mount=type=secret` rather than passing credentials in `ARG`/`ENV`/`RUN` layers.",
                    token_for_fp: &fp,
                    snippet_raw: &safe_snip,
                    pos_needle: "history",
                });
            }
        }
    }

    let lower = cmd.to_ascii_lowercase();
    let pipes_remote_to_shell = (lower.contains("curl ") || lower.contains("wget "))
        && [
            "| sh",
            "|sh",
            "| bash",
            "|bash",
            "| ash",
            "| /bin/sh",
            "| /bin/bash",
        ]
        .iter()
        .any(|pat| lower.contains(pat));
    let bypasses_tls = lower.contains("curl -k ")
        || lower.contains("curl --insecure")
        || lower.contains(" --no-check-certificate")
        || lower.contains("pip install --trusted-host")
        || lower.contains("http.sslverify false");

    if pipes_remote_to_shell || bypasses_tls {
        let preview = cmd.chars().take(120).collect::<String>();
        ctx.push(IssueSpec {
            rule_id: RULE_IMG_INSECURE_DIRECTIVE,
            severity: Severity::High,
            cwe_num: 829,
            owasp: "A08:2021-Software and Data Integrity Failures",
            message: "OCI image build history executes unverified remote script (`curl|sh`) or disables TLS verification.".to_string(),
            remediation: "Verify TLS certificates and cryptographic SHA-256 checksums instead of piping unverified remote scripts into a shell.",
            token_for_fp: "history-insecure-exec",
            snippet_raw: &preview,
            pos_needle: "history",
        });
    }
}

/// Audits an OCI / Docker image configuration JSON blob (`UIRAPIA-IMG-001`..`003`).
pub fn scan_oci_image_config(virtual_path: &Path, config_json: &str) -> Vec<Finding> {
    let Ok(root) = serde_json::from_str::<Value>(config_json) else {
        return Vec::new();
    };
    let Some(root_obj) = root.as_object() else {
        return Vec::new();
    };

    let mut ctx = OciScanCtx::new(virtual_path, config_json);

    if let Some(cfg) = root_obj
        .get("config")
        .or_else(|| root_obj.get("Config"))
        .or_else(|| root_obj.get("container_config"))
    {
        if has_non_empty_cmd_or_entrypoint(cfg) {
            let user_raw = cfg
                .get("User")
                .or_else(|| cfg.get("user"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if is_root_user_spec(user_raw) {
                let needle = if user_raw.is_empty() {
                    "\"config\""
                } else {
                    user_raw
                };
                let snip = format!(
                    "User: {:?}",
                    if user_raw.is_empty() {
                        "root (default)"
                    } else {
                        user_raw
                    }
                );
                ctx.push(IssueSpec {
                    rule_id: RULE_IMG_ROOT_USER,
                    severity: Severity::Medium,
                    cwe_num: 250,
                    owasp: "A05:2021-Security Misconfiguration",
                    message: "OCI container image runs as `root` (`User` omitted, `root`, or `0`)."
                        .to_string(),
                    remediation: "Add `USER nonroot` (or numeric non-zero UID such as `USER 65532:65532`) before the final `CMD`/`ENTRYPOINT`.",
                    token_for_fp: "img-root-user",
                    snippet_raw: &snip,
                    pos_needle: needle,
                });
            }
        }

        if let Some(ports) = cfg
            .get("ExposedPorts")
            .or_else(|| cfg.get("exposed_ports"))
            .and_then(Value::as_object)
        {
            for port_key in ports.keys() {
                let port_num = port_key.split('/').next().unwrap_or(port_key).trim();
                if matches!(port_num, "22" | "23" | "2375") {
                    let fp = format!("exposed-port:{port_num}");
                    ctx.push(IssueSpec {
                        rule_id: RULE_IMG_INSECURE_DIRECTIVE,
                        severity: Severity::High,
                        cwe_num: 829,
                        owasp: "A08:2021-Software and Data Integrity Failures",
                        message: format!("OCI container image exposes sensitive unencrypted/admin port `{port_key}`."),
                        remediation: "Remove `EXPOSE` directives for SSH (22), Telnet (23), and unencrypted Docker daemon (2375).",
                        token_for_fp: &fp,
                        snippet_raw: port_key,
                        pos_needle: port_key,
                    });
                }
            }
        }

        if let Some(envs) = cfg
            .get("Env")
            .or_else(|| cfg.get("env"))
            .and_then(Value::as_array)
        {
            for item in envs {
                if let Some(env_str) = item.as_str() {
                    check_env_entry(env_str, &mut ctx);
                }
            }
        }
    }

    if let Some(history) = root_obj.get("history").and_then(Value::as_array) {
        for layer in history {
            if let Some(created_by) = layer.get("created_by").and_then(Value::as_str) {
                check_history_command(created_by, &mut ctx);
            }
        }
    }

    ctx.out
}
