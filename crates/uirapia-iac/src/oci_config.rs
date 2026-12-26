// SPDX-License-Identifier: Apache-2.0

//! Security posture auditor for OCI / Docker image configuration JSON blobs
//! (`UIRAPIA-IMG-001`..`UIRAPIA-IMG-003`).

use std::collections::HashSet;
use std::ops::Range;
use std::path::Path;

use serde_json::Value;
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, LineIndex, Severity, SourcePosition,
    compute_fingerprint, compute_fingerprint_v2, redact_secret, sanitize_snippet,
};

pub const RULE_IMG_ROOT_USER: &str = "UIRAPIA-IMG-001";
pub const RULE_IMG_BAKED_SECRET: &str = "UIRAPIA-IMG-002";
pub const RULE_IMG_INSECURE_DIRECTIVE: &str = "UIRAPIA-IMG-003";

const KNOWN_SECRET_PREFIXES: &[&str] = &[
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "sk-ant-",
    "sk-live-",
    "sk-proj-",
    "sk-svcacct-",
    "sk-admin-",
    "sk_live_",
    "rk_live_",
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

fn is_explicit_root_user_spec(trimmed: &str) -> bool {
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

fn find_pem_block_end(text: &str, header_end: usize) -> usize {
    if let Some(rel_end) = text
        .get(header_end..)
        .and_then(|rest| rest.find("-----END "))
    {
        let end_start = header_end + rel_end;
        if let Some(marker_rel) = text
            .get(end_start..)
            .and_then(|rest| rest.find("PRIVATE KEY-----"))
        {
            return end_start + marker_rel + "PRIVATE KEY-----".len();
        }
    }
    let mut cursor = header_end;
    while let Some(rest) = text.get(cursor..) {
        if rest.starts_with("\\r\\n") || rest.starts_with("\\n") {
            let delim_len = if rest.starts_with("\\r\\n") { 4 } else { 2 };
            let seg_start = cursor + delim_len;
            let Some(after) = text.get(seg_start..) else {
                break;
            };
            let seg_end_rel = after
                .find("\\r\\n")
                .into_iter()
                .chain(after.find("\\n"))
                .chain(after.find(['"', '\'', '\r', '\n']))
                .min()
                .unwrap_or(after.len());
            let Some(seg) = after.get(..seg_end_rel) else {
                break;
            };
            let trimmed = seg.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("Proc-Type:")
                || trimmed.starts_with("DEK-Info:")
                || trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b' '))
            {
                cursor = seg_start + seg_end_rel;
                continue;
            }
            break;
        }
        if rest.starts_with("\r\n") || rest.starts_with('\n') {
            let delim_len = if rest.starts_with("\r\n") { 2 } else { 1 };
            let line_start = cursor + delim_len;
            let Some(after) = text.get(line_start..) else {
                break;
            };
            let line_len = after.find('\n').unwrap_or(after.len());
            let Some(raw_line) = after.get(..line_len) else {
                break;
            };
            let line = raw_line.trim_end_matches('\r');
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("Proc-Type:")
                || trimmed.starts_with("DEK-Info:")
                || trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b' '))
            {
                cursor = line_start + line.len();
                continue;
            }
            break;
        }
        break;
    }
    cursor
}

fn merge_ranges(mut ranges: Vec<Range<usize>>) -> Vec<Range<usize>> {
    ranges.sort_by(|a, b| {
        (a.start, std::cmp::Reverse(a.end)).cmp(&(b.start, std::cmp::Reverse(b.end)))
    });
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if range.is_empty() {
            continue;
        }
        if let Some(last) = merged.last_mut()
            && range.start < last.end
        {
            if range.end > last.end {
                last.end = range.end;
            }
            continue;
        }
        merged.push(range);
    }
    merged
}

fn find_all_known_tokens(text: &str) -> Vec<(Range<usize>, &str)> {
    let mut raw_ranges: Vec<Range<usize>> = Vec::new();

    for aws_prefix in ["AKIA", "ASIA"] {
        let mut offset = 0usize;
        while let Some(rel) = text.get(offset..).and_then(|s| s.find(aws_prefix)) {
            let pos = offset + rel;
            if let Some(tail) = text.get(pos..) {
                let token_len = tail
                    .bytes()
                    .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                    .count();
                if token_len >= 16 {
                    raw_ranges.push(pos..pos + token_len);
                    offset = pos + token_len;
                    continue;
                }
            }
            offset = pos + aws_prefix.len();
        }
    }

    for prefix in KNOWN_SECRET_PREFIXES {
        let mut offset = 0usize;
        while let Some(rel) = text.get(offset..).and_then(|s| s.find(prefix)) {
            let pos = offset + rel;
            if let Some(tail) = text.get(pos..) {
                let token_len = tail
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                    .count();
                if token_len >= prefix.len() + 10 {
                    raw_ranges.push(pos..pos + token_len);
                    offset = pos + token_len;
                    continue;
                }
            }
            offset = pos + prefix.len();
        }
    }

    let mut pem_offset = 0usize;
    while let Some(rel) = text.get(pem_offset..).and_then(|s| s.find("-----BEGIN ")) {
        let pos = pem_offset + rel;
        let Some(tail) = text.get(pos..) else {
            break;
        };
        let header_line_len = tail.find(['\r', '\n']).unwrap_or(tail.len());
        if let Some(header_line) = tail.get(..header_line_len)
            && let Some(pk_rel) = header_line.find("PRIVATE KEY-----")
        {
            let header_end = pos + pk_rel + "PRIVATE KEY-----".len();
            let block_end = find_pem_block_end(text, header_end);
            raw_ranges.push(pos..block_end);
            pem_offset = block_end;
            continue;
        }
        pem_offset = pos + "-----BEGIN ".len();
    }

    merge_ranges(raw_ranges)
        .into_iter()
        .filter_map(|range| text.get(range.clone()).map(|slice| (range, slice)))
        .collect()
}

fn redact_ranges(text: &str, ranges: &[(Range<usize>, &str)]) -> String {
    if ranges.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (range, slice) in ranges {
        if range.start > cursor
            && let Some(prefix) = text.get(cursor..range.start)
        {
            out.push_str(prefix);
        }
        if range.end > cursor {
            out.push_str(&redact_secret(slice));
            cursor = range.end;
        }
    }
    if cursor < text.len()
        && let Some(tail) = text.get(cursor..)
    {
        out.push_str(tail);
    }
    out
}

fn redact_url_userinfo(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while let Some(rel) = text.get(cursor..).and_then(|s| s.find("://")) {
        let authority_start = cursor + rel + 3;
        let Some(after) = text.get(authority_start..) else {
            break;
        };
        let auth_end_rel = after
            .find(['/', '?', '#', ' ', '\t', '"', '\'', ';', '\r', '\n'])
            .unwrap_or(after.len());
        if let Some(authority) = after.get(..auth_end_rel)
            && let Some(at_rel) = authority.rfind('@')
            && let Some(userinfo) = authority.get(..at_rel)
            && userinfo.contains(':')
            && !userinfo.starts_with('$')
            && !userinfo.starts_with('{')
        {
            if let Some(prefix) = text.get(cursor..authority_start) {
                out.push_str(prefix);
            }
            out.push_str("[REDACTED]");
            cursor = authority_start + at_rel;
            continue;
        }
        if let Some(prefix) = text.get(cursor..authority_start) {
            out.push_str(prefix);
        }
        cursor = authority_start;
    }
    if cursor < text.len()
        && let Some(tail) = text.get(cursor..)
    {
        out.push_str(tail);
    }
    out
}

fn redact_auth_scheme_values(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let bytes = text.as_bytes();
    while cursor < bytes.len() {
        let matched = ["bearer", "basic", "token"].iter().find_map(|scheme| {
            let tail = text.get(cursor..)?;
            let head = tail.get(..scheme.len())?;
            if !head.eq_ignore_ascii_case(scheme) {
                return None;
            }
            if cursor > 0
                && bytes
                    .get(cursor - 1)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                return None;
            }
            let after = tail.get(scheme.len()..)?;
            let ws_len = after
                .bytes()
                .take_while(|b| *b == b' ' || *b == b'\t')
                .count();
            if ws_len == 0 {
                return None;
            }
            let val_start = cursor + scheme.len() + ws_len;
            let val_tail = text.get(val_start..)?;
            let val_len = val_tail
                .bytes()
                .take_while(|b| {
                    !matches!(b, b' ' | b'\t' | b'"' | b'\'' | b',' | b';' | b'\r' | b'\n')
                })
                .count();
            if val_len == 0 {
                return None;
            }
            let val = val_tail.get(..val_len)?;
            if is_placeholder_value(val) {
                return None;
            }
            Some((val_start, val_start + val_len, val))
        });

        if let Some((val_start, val_end, val)) = matched {
            if let Some(prefix) = text.get(cursor..val_start) {
                out.push_str(prefix);
            }
            out.push_str(&redact_secret(val));
            cursor = val_end;
            continue;
        }

        if let Some(ch) = text.get(cursor..).and_then(|s| s.chars().next()) {
            out.push(ch);
            cursor += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn redact_inline_auth_in_cmd(cmd: &str) -> String {
    let tokens = find_all_known_tokens(cmd);
    let step1 = redact_ranges(cmd, &tokens);
    let step2 = redact_url_userinfo(&step1);
    let step3 = redact_auth_scheme_values(&step2);

    let mut out = String::with_capacity(step3.len());
    let mut prev_user_flag = false;
    let mut first = true;
    for tok in step3.split_whitespace() {
        if !first {
            out.push(' ');
        }
        first = false;
        if prev_user_flag {
            prev_user_flag = false;
            let unquoted = tok.trim_matches(|c| matches!(c, '"' | '\'' | '`'));
            if !unquoted.is_empty() && !unquoted.starts_with('$') && !unquoted.starts_with('{') {
                out.push_str(&redact_secret(unquoted));
                continue;
            }
        }
        if matches!(tok, "-u" | "--user") {
            prev_user_flag = true;
            out.push_str(tok);
            continue;
        }
        if let Some(val) = tok.strip_prefix("--user=") {
            let unquoted = val.trim_matches(|c| matches!(c, '"' | '\'' | '`'));
            if !unquoted.is_empty() && !unquoted.starts_with('$') && !unquoted.starts_with('{') {
                out.push_str("--user=");
                out.push_str(&redact_secret(unquoted));
                continue;
            }
        }
        let clean_tok = tok.trim_matches(|c| matches!(c, ';' | '&'));
        if let Some((k, v)) = clean_tok.split_once('=')
            && is_credential_key(&k.to_ascii_uppercase())
            && !is_placeholder_value(v)
        {
            let unquoted = v.trim_matches(|c| matches!(c, '"' | '\'' | '`'));
            out.push_str(k);
            out.push('=');
            out.push_str(&redact_secret(unquoted));
            continue;
        }
        out.push_str(tok);
    }
    out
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
        let legacy_v1 = compute_fingerprint(issue.rule_id, &self.rel_str, issue.token_for_fp);
        let fp_v2 = compute_fingerprint_v2(
            issue.rule_id,
            &self.rel_str,
            "oci_config",
            issue.token_for_fp,
            0,
        );
        if !self.seen_fps.insert(fp_v2.clone()) {
            return;
        }
        let start = position_for_needle(&self.line_index, self.raw_json, issue.pos_needle);
        let mut finding = Finding::new(
            issue.rule_id.to_string(),
            EngineKind::Iac,
            issue.severity,
            Confidence::High,
            issue.message,
            self.path.to_path_buf(),
            start,
            fp_v2,
        );
        finding.cwe = CweId::new(issue.cwe_num);
        finding.owasp = Some(issue.owasp.to_string());
        finding.remediation = Some(issue.remediation.to_string());
        finding.end_line = Some(start.line);
        finding.snippet = Some(sanitize_snippet(issue.snippet_raw));
        finding.legacy_fingerprint = Some(legacy_v1);
        let clean_scope = sanitize_snippet(&format!("oci:{}", issue.token_for_fp));
        finding.scope = (!clean_scope.is_empty()).then_some(clean_scope);
        self.out.push(finding);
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
            owasp: "A08:2021",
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
            cwe_num: 295,
            owasp: "A02:2021",
            message: format!("OCI image `config.Env` disables TLS certificate verification (`{key}=0`)."),
            remediation: "Remove TLS verification bypass environment variables from the container image.",
            token_for_fp: &fp,
            snippet_raw: entry,
            pos_needle: entry,
        });
    }

    let known_tokens = find_all_known_tokens(val);
    if !known_tokens.is_empty() {
        let redacted_val = redact_ranges(val, &known_tokens);
        let safe_snip = format!("{key}={redacted_val}");
        for (_, known) in &known_tokens {
            let masked = redact_secret(known);
            let fp = format!("env:{key}:{masked}");
            ctx.push(IssueSpec {
                rule_id: RULE_IMG_BAKED_SECRET,
                severity: Severity::Critical,
                cwe_num: 798,
                owasp: "A07:2021",
                message: format!("Hardcoded secret detected in OCI `config.Env` `{key}` ({masked})."),
                remediation: "Remove hardcoded credentials from Dockerfile `ENV`/`ARG` instructions and inject secrets at runtime.",
                token_for_fp: &fp,
                snippet_raw: &safe_snip,
                pos_needle: key,
            });
        }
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
            owasp: "A07:2021",
            message: format!("Hardcoded credential baked into OCI `config.Env` `{key}` ({masked})."),
            remediation: "Remove credentials from image `ENV` definitions and supply them via runtime secret mounts.",
            token_for_fp: &fp,
            snippet_raw: &safe_snip,
            pos_needle: key,
        });
    }
}

fn check_history_command(cmd: &str, ctx: &mut OciScanCtx<'_>) {
    let redacted_cmd = redact_inline_auth_in_cmd(cmd);
    let redacted_preview = redacted_cmd.chars().take(120).collect::<String>();

    for (_, known) in find_all_known_tokens(cmd) {
        let masked = redact_secret(known);
        let fp = format!("hist-secret:{masked}");
        ctx.push(IssueSpec {
            rule_id: RULE_IMG_BAKED_SECRET,
            severity: Severity::Critical,
            cwe_num: 798,
            owasp: "A07:2021",
            message: format!("Hardcoded secret baked into OCI image layer build history ({masked})."),
            remediation: "Scrub secrets from Dockerfile `ARG`/`ENV`/`RUN` history using BuildKit `--mount=type=secret` and rebuild without cache.",
            token_for_fp: &fp,
            snippet_raw: &redacted_preview,
            pos_needle: "history",
        });
    }

    for tok in cmd.split_whitespace() {
        let clean_tok = tok.trim_matches(|c| matches!(c, ';' | '&'));
        if let Some((k, v)) = clean_tok.split_once('=')
            && is_credential_key(&k.to_ascii_uppercase())
            && !is_placeholder_value(v)
            && find_all_known_tokens(v).is_empty()
        {
            let masked = redact_secret(v.trim_matches(|c| matches!(c, '"' | '\'' | '`')));
            let fp = format!("hist-kv:{k}:{masked}");
            let safe_snip = format!("{k}={masked}");
            ctx.push(IssueSpec {
                rule_id: RULE_IMG_BAKED_SECRET,
                severity: Severity::Critical,
                cwe_num: 798,
                owasp: "A07:2021",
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
        let (cwe_num, owasp) = if pipes_remote_to_shell {
            (829, "A08:2021")
        } else {
            (295, "A02:2021")
        };
        ctx.push(IssueSpec {
            rule_id: RULE_IMG_INSECURE_DIRECTIVE,
            severity: Severity::High,
            cwe_num,
            owasp,
            message: "OCI image build history executes unverified remote script (`curl|sh`) or disables TLS verification.".to_string(),
            remediation: "Verify TLS certificates and cryptographic SHA-256 checksums instead of piping unverified remote scripts into a shell.",
            token_for_fp: "history-insecure-exec",
            snippet_raw: &redacted_preview,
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
        let user_raw = cfg
            .get("User")
            .or_else(|| cfg.get("user"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let user_trimmed = user_raw.trim();
        let runs_as_root = if user_trimmed.is_empty() {
            has_non_empty_cmd_or_entrypoint(cfg)
        } else {
            is_explicit_root_user_spec(user_trimmed)
        };
        if runs_as_root {
            let needle = if user_trimmed.is_empty() {
                "\"config\""
            } else {
                user_raw
            };
            let snip = format!(
                "User: {:?}",
                if user_trimmed.is_empty() {
                    "root (default)"
                } else {
                    user_raw
                }
            );
            ctx.push(IssueSpec {
                rule_id: RULE_IMG_ROOT_USER,
                severity: Severity::Medium,
                cwe_num: 250,
                owasp: "A05:2021",
                message: "OCI container image runs as `root` (`User` omitted, `root`, or `0`)."
                    .to_string(),
                remediation: "Add `USER nonroot` (or numeric non-zero UID such as `USER 65532:65532`) before the final `CMD`/`ENTRYPOINT`.",
                token_for_fp: "img-root-user",
                snippet_raw: &snip,
                pos_needle: needle,
            });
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
                        cwe_num: 284,
                        owasp: "A05:2021",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_inline_auth_masks_credentials_and_preserves_structure_and_placeholders() {
        let bearer = "BearerTokValue9988";
        let url_pw = "UrlPassValue7766";
        let basic_cred = "svcuser:BasicPass5544";
        let flag_cred = "admuser:FlagPass3322";
        let env_pw = "EnvPassValue1100";
        let cmd = format!(
            "curl -k -H \"Authorization: Bearer {bearer}\" -u {basic_cred} --user={flag_cred} PASSWORD={env_pw} https://svc:{url_pw}@registry.example/a"
        );
        let redacted = redact_inline_auth_in_cmd(&cmd);
        for raw in [bearer, url_pw, basic_cred, flag_cred, env_pw] {
            assert!(!redacted.contains(raw), "leaked `{raw}` in `{redacted}`");
        }
        assert!(redacted.contains("curl -k"));
        assert!(redacted.contains("Authorization: Bearer "));
        assert!(redacted.contains("https://[REDACTED]@registry.example/a"));
        assert!(redacted.contains("--user="));
        assert!(redacted.contains("PASSWORD="));

        // Placeholders and word-suffix identifiers remain untouched.
        let safe = "curl -H \"Authorization: Bearer $API_TOK\" -u ${USER_CRED} --user=$U mytoken value123456 https://registry.example/b";
        assert_eq!(redact_inline_auth_in_cmd(safe), safe);

        // `merge_ranges` coalesces overlaps/nested spans while keeping adjacent spans distinct.
        assert_eq!(
            merge_ranges(vec![0..4, 4..8, 10..16, 12..20, 13..15]),
            vec![0..4, 4..8, 10..20]
        );
    }

    #[test]
    fn oci_config_findings_emit_v2_and_legacy_v1_fingerprints_with_scope() {
        use uirapia_core::{Baseline, BaselineEntry};

        let sample_env = format!("{}={}", "APP_PASSWORD", "Val9876543210");
        let cfg = serde_json::json!({
            "config": {
                "User": "0:0",
                "Cmd": ["./app"],
                "Env": [sample_env, "LD_PRELOAD=/tmp/hook.so"],
                "ExposedPorts": { "22/tcp": {} }
            }
        })
        .to_string();
        let findings = scan_oci_image_config(Path::new("config.json"), &cfg);
        assert!(findings.len() >= 3);
        for rule_id in [
            RULE_IMG_ROOT_USER,
            RULE_IMG_BAKED_SECRET,
            RULE_IMG_INSECURE_DIRECTIVE,
        ] {
            assert!(
                findings.iter().any(|f| f.rule_id == rule_id),
                "expected finding for {rule_id}, got {:?}",
                findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
            );
        }
        for f in &findings {
            assert!(
                f.legacy_fingerprint.is_some(),
                "missing legacy_fingerprint on {}",
                f.rule_id
            );
            let Some(legacy) = f.legacy_fingerprint.as_deref() else {
                continue;
            };
            assert_eq!(f.fingerprint.len(), 64);
            assert_eq!(legacy.len(), 64);
            assert_ne!(f.fingerprint, legacy);
            assert!(
                f.scope.as_deref().is_some_and(|s| s.starts_with("oci:")),
                "expected oci: scope on {}",
                f.rule_id
            );
        }
        if let Some(first) = findings.first()
            && let Some(legacy) = first.legacy_fingerprint.clone()
        {
            let mut bl = Baseline::default();
            bl.upsert_entry(BaselineEntry::new(
                legacy,
                first.rule_id.clone(),
                "not_affected".to_string(),
                "Legacy v1 baseline suppression".to_string(),
            ));
            let (_, suppressed) = bl.filter_findings(vec![first.clone()]);
            assert_eq!(suppressed, 1);
        }
    }

    #[test]
    fn oci_img_001_flags_explicit_root_user_without_cmd_while_allowing_data_only_and_nonroot() {
        for user in [
            "root",
            "ROOT",
            "  root  ",
            "0",
            "  0  ",
            "root:root",
            "root:1000",
            "0:0",
            "0:1000",
            "  Root : 1000 ",
        ] {
            for cfg in [
                serde_json::json!({ "config": { "User": user } }),
                serde_json::json!({ "config": { "User": user, "Cmd": [] } }),
                serde_json::json!({ "config": { "user": user } }),
            ] {
                let raw = cfg.to_string();
                let findings = scan_oci_image_config(Path::new("config.json"), &raw);
                let img001: Vec<_> = findings
                    .iter()
                    .filter(|f| f.rule_id == RULE_IMG_ROOT_USER)
                    .collect();
                assert_eq!(img001.len(), 1, "expected IMG-001 for {raw}");
                assert_eq!(img001.first().and_then(|f| f.cwe), CweId::new(250));
                assert_eq!(img001.first().map(|f| f.severity), Some(Severity::Medium));
            }
        }

        for data_only in [
            serde_json::json!({ "config": { "Env": ["RUST_LOG=info"] } }),
            serde_json::json!({ "config": { "User": "" } }),
            serde_json::json!({ "config": { "User": "   " } }),
            serde_json::json!({ "config": { "Cmd": [] } }),
            serde_json::json!({ "config": { "User": "", "Entrypoint": [] } }),
        ] {
            let raw = data_only.to_string();
            let findings = scan_oci_image_config(Path::new("config.json"), &raw);
            assert!(
                !findings.iter().any(|f| f.rule_id == RULE_IMG_ROOT_USER),
                "unexpected IMG-001 on data-only config {raw}: {findings:?}"
            );
        }

        for default_root in [
            serde_json::json!({ "config": { "Cmd": ["/app"] } }),
            serde_json::json!({ "config": { "User": "", "Cmd": ["/app"] } }),
            serde_json::json!({ "config": { "User": "   ", "Entrypoint": ["/app"] } }),
        ] {
            let raw = default_root.to_string();
            let findings = scan_oci_image_config(Path::new("config.json"), &raw);
            let hit = findings.iter().find(|f| f.rule_id == RULE_IMG_ROOT_USER);
            assert!(
                hit.and_then(|f| f.snippet.as_deref())
                    .is_some_and(|s| s.contains("root (default)")),
                "expected default root snippet for {raw}: {findings:?}"
            );
        }

        for nonroot in ["65532:65532", "1000:0", "nonroot", "rootuser"] {
            for cfg in [
                serde_json::json!({ "config": { "User": nonroot } }),
                serde_json::json!({ "config": { "User": nonroot, "Cmd": ["/app"] } }),
            ] {
                let raw = cfg.to_string();
                let findings = scan_oci_image_config(Path::new("config.json"), &raw);
                assert!(
                    !findings.iter().any(|f| f.rule_id == RULE_IMG_ROOT_USER),
                    "unexpected IMG-001 on non-root config {raw}: {findings:?}"
                );
            }
        }
    }
}
