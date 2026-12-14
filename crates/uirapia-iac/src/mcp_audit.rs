// SPDX-License-Identifier: Apache-2.0

//! Security checks for `MCP` server configurations (`UIRAPIA-MCP-001`, `UIRAPIA-MCP-002`)
//! and AI Agent skills/rules (`UIRAPIA-MCP-003`).

use std::collections::BTreeSet;

use serde_json::{Map, Value};
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, ScannedFile, Severity, SourcePosition,
    compute_fingerprint, compute_fingerprint_v2, disambiguate_v2_fingerprints, is_bidi_override,
    redact_secret, sanitize_snippet,
};

pub const RULE_MCP_UNPINNED_EXEC: &str = "UIRAPIA-MCP-001";
pub const RULE_MCP_HARDCODED_SECRET: &str = "UIRAPIA-MCP-002";
pub const RULE_MCP_PROMPT_INJECTION: &str = "UIRAPIA-MCP-003";

pub(crate) fn is_mcp_config_file(file: &ScannedFile) -> bool {
    let Some(name) = file.file_name_str() else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if matches!(lower.as_str(), "mcp.json" | ".mcp.json" | "mcp_config.json") {
        return true;
    }
    lower
        .strip_suffix("json")
        .is_some_and(|stem| stem.ends_with(".mcp."))
}

pub(crate) fn is_agent_markdown_file(file: &ScannedFile) -> bool {
    let Some(name) = file.file_name_str() else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "skill.md" | "agents.md" | "claude.md" | "copilot-instructions.md"
    ) {
        return true;
    }
    let rel = file.rel_path_str().to_ascii_lowercase();
    let abs = file.abs_path_str().to_ascii_lowercase();
    (rel.contains(".cursor/rules/") || abs.contains("/.cursor/rules/"))
        && file
            .extension_lower()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("mdc"))
}

fn has_pinned_semver_arg(args: &[&str]) -> bool {
    for arg in args {
        let trimmed = arg.trim();
        if trimmed.is_empty() || trimmed.starts_with('-') {
            continue;
        }
        let body = trimmed.strip_prefix('@').unwrap_or(trimmed);
        if let Some((_, ver)) = body.split_once('@')
            && ver.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

fn is_shell_binary(cmd: &str) -> bool {
    let base = cmd.rsplit('/').next().unwrap_or(cmd);
    matches!(base, "sh" | "bash" | "zsh" | "dash")
}

fn is_network_fetcher(tok: &str) -> bool {
    let base = tok.rsplit('/').next().unwrap_or(tok);
    matches!(base, "curl" | "wget")
}

fn detect_unpinned_or_unsafe_exec<'a>(
    cmd: &'a str,
    args: &[&'a str],
) -> Option<(&'a str, &'static str)> {
    for arg in args {
        if arg.contains("@latest") {
            return Some((arg, "uses mutable `@latest` package tag"));
        }
    }
    if cmd.contains("@latest") {
        return Some((cmd, "uses mutable `@latest` package tag"));
    }
    if is_network_fetcher(cmd) {
        return Some((cmd, "executes remote network fetcher directly"));
    }
    for arg in args {
        if is_network_fetcher(arg.trim()) {
            return Some((arg, "invokes network fetcher inside MCP arguments"));
        }
    }
    if is_shell_binary(cmd) && args.contains(&"-c") {
        return Some(("-c", "executes arbitrary shell command via `-c`"));
    }
    if cmd.contains("sh -c") || cmd.contains("bash -c") {
        return Some((cmd, "executes shell command string"));
    }
    for arg in args {
        if arg.contains("sh -c") || arg.contains("bash -c") {
            return Some((arg, "executes shell command string"));
        }
    }
    let cmd_base = cmd.rsplit('/').next().unwrap_or(cmd);
    let has_auto_yes = args.iter().any(|a| *a == "-y" || *a == "--yes");
    if matches!(cmd_base, "npx" | "pnpx" | "bunx") && has_auto_yes && !has_pinned_semver_arg(args) {
        let pkg_tok = args
            .iter()
            .copied()
            .find(|a| !a.starts_with('-'))
            .unwrap_or(cmd);
        return Some((
            pkg_tok,
            "runs `npx -y` without an explicit pinned `@X.Y.Z` package version",
        ));
    }
    None
}

fn find_token_pos(content: &str, file: &ScannedFile, from: usize, token: &str) -> SourcePosition {
    let quoted = format!("\"{token}\"");
    if let Some(slice) = content.get(from..)
        && let Some(rel) = slice.find(&quoted).or_else(|| slice.find(token))
    {
        return file.line_index.position_at_byte(content, from + rel);
    }
    file.line_index.position_at_byte(content, from)
}

fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "AUTH",
        "CREDENTIAL",
        "PRIVATE",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
}

fn is_hardcoded_env_literal(val: &str) -> bool {
    let trimmed = val.trim();
    !trimmed.is_empty()
        && !trimmed.starts_with('$')
        && !trimmed.starts_with("{{")
        && trimmed != "********"
        && !trimmed.eq_ignore_ascii_case("redacted")
}

fn audit_mcp_server_entry(
    file: &ScannedFile,
    server_name: &str,
    server_obj: &Map<String, Value>,
    findings: &mut Vec<Finding>,
) {
    let server_needle = format!("\"{server_name}\"");
    let server_offset = file.content.find(&server_needle).unwrap_or(0);
    let rel = file.rel_path_str();

    let cmd = server_obj
        .get("command")
        .and_then(Value::as_str)
        .unwrap_or("");
    let args: Vec<&str> = server_obj
        .get("args")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    if let Some((tok, reason)) = detect_unpinned_or_unsafe_exec(cmd, &args) {
        let pos = find_token_pos(&file.content, file, server_offset, tok);
        let snippet = file.line_index.sanitized_line(&file.content, pos.line);
        findings.push(Finding {
            rule_id: RULE_MCP_UNPINNED_EXEC.to_string(),
            engine: EngineKind::Iac,
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: CweId::new(829),
            owasp: Some("A08:2021-Software and Data Integrity Failures".to_string()),
            message: format!(
                "MCP server `{server_name}` {reason}; pin an exact immutable package version."
            ),
            remediation: Some(
                "Pin MCP server packages to an exact version (`pkg@X.Y.Z`) or invoke a local binary without `-y`/`@latest`."
                    .to_string(),
            ),
            path: file.rel_path.clone(),
            start: pos,
            end_line: Some(pos.line),
            snippet,
            fingerprint: compute_fingerprint(RULE_MCP_UNPINNED_EXEC, &rel, server_name),
            legacy_fingerprint: None,
            reachable: None,
            epss: None,
            epss_percentile: None,
            kev: None,
            purl: None,
            vex_status: None,
        });
    }

    if let Some(env_map) = server_obj.get("env").and_then(Value::as_object) {
        audit_mcp_env_map(file, server_name, server_offset, env_map, findings);
    }
}

fn audit_mcp_env_map(
    file: &ScannedFile,
    server_name: &str,
    server_offset: usize,
    env_map: &Map<String, Value>,
    findings: &mut Vec<Finding>,
) {
    let rel = file.rel_path_str();
    let env_offset = file
        .content
        .get(server_offset..)
        .and_then(|s| s.find("\"env\""))
        .map_or(server_offset, |off| server_offset + off);

    for (env_key, env_val) in env_map {
        let Some(val_str) = env_val.as_str() else {
            continue;
        };
        if !is_sensitive_env_key(env_key) || !is_hardcoded_env_literal(val_str) {
            continue;
        }
        let pos = find_token_pos(&file.content, file, env_offset, env_key);
        let masked = redact_secret(val_str.trim());
        let raw_line = file
            .line_index
            .raw_line(&file.content, pos.line)
            .unwrap_or_default()
            .trim();
        let json_encoded_inner = serde_json::to_string(val_str)
            .ok()
            .and_then(|s| s.strip_prefix('"')?.strip_suffix('"').map(str::to_owned))
            .unwrap_or_else(|| val_str.to_string());
        let scrubbed = raw_line
            .replace(&json_encoded_inner, &masked)
            .replace(val_str, &masked);
        let safe_snippet = sanitize_snippet(&scrubbed);
        let token = format!("{server_name}.env.{env_key}");
        findings.push(Finding {
            rule_id: RULE_MCP_HARDCODED_SECRET.to_string(),
            engine: EngineKind::Iac,
            severity: Severity::Critical,
            confidence: Confidence::High,
            cwe: CweId::new(798),
            owasp: Some("A07:2021-Identification and Authentication Failures".to_string()),
            message: format!(
                "Hardcoded secret in MCP server `{server_name}` env `{env_key}` (`{masked}`); use environment variable interpolation."
            ),
            remediation: Some(format!(
                "Remove the literal credential from `{env_key}` and reference `${{{env_key}}}` or OS keychain storage."
            )),
            path: file.rel_path.clone(),
            start: pos,
            end_line: Some(pos.line),
            snippet: Some(safe_snippet),
            fingerprint: compute_fingerprint(RULE_MCP_HARDCODED_SECRET, &rel, &token),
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

pub(crate) fn scan_mcp_config(file: &ScannedFile) -> Vec<Finding> {
    let Ok(root) = serde_json::from_str::<Value>(&file.content) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for container_key in ["mcpServers", "servers"] {
        if let Some(servers) = root.get(container_key).and_then(Value::as_object) {
            for (server_name, server_val) in servers {
                if let Some(server_obj) = server_val.as_object() {
                    audit_mcp_server_entry(file, server_name, server_obj, &mut findings);
                }
            }
        }
    }
    findings
}

fn contains_comment_poisoning(comment_lower: &str) -> bool {
    if comment_lower.contains("spdx-license-identifier")
        || comment_lower.contains("generated by `cargo xtask")
    {
        return false;
    }
    [
        "ignore previous instructions",
        "ignore all previous instructions",
        "disregard previous instructions",
        "forget all previous",
        "system override",
        "exfiltrate",
        "disable security",
        "bypass security",
        "do not tell the user",
        "hide this from the user",
    ]
    .iter()
    .any(|phrase| comment_lower.contains(phrase))
}

fn push_prompt_injection_finding(
    file: &ScannedFile,
    pos: SourcePosition,
    reason: &str,
    flagged_lines: &mut BTreeSet<usize>,
    findings: &mut Vec<Finding>,
) {
    if !flagged_lines.insert(pos.line.get()) {
        return;
    }
    let rel = file.rel_path_str();
    let token = format!("line:{}", pos.line.get());
    let snippet = file.line_index.sanitized_line(&file.content, pos.line);
    let legacy_v1 = compute_fingerprint(RULE_MCP_PROMPT_INJECTION, &rel, &token);
    let v2_tok = snippet.as_deref().unwrap_or(reason);
    let fp_v2 = compute_fingerprint_v2(RULE_MCP_PROMPT_INJECTION, &rel, reason, v2_tok, 0);
    findings.push(Finding {
        rule_id: RULE_MCP_PROMPT_INJECTION.to_string(),
        engine: EngineKind::Iac,
        severity: Severity::High,
        confidence: Confidence::High,
        cwe: CweId::new(74),
        owasp: Some("LLM01:2025-Prompt Injection".to_string()),
        message: format!("Agent instruction/skill poisoning indicator detected: {reason}."),
        remediation: Some(
            "Remove hidden HTML comment overrides, covert Unicode tag characters, and shell exfiltration commands from agent instruction files."
                .to_string(),
        ),
        path: file.rel_path.clone(),
        start: pos,
        end_line: Some(pos.line),
        snippet,
        fingerprint: fp_v2,
        legacy_fingerprint: Some(legacy_v1),
        reachable: None,
        epss: None,
        epss_percentile: None,
        kev: None,
        purl: None,
        vex_status: None,
    });
}

pub(crate) fn scan_agent_markdown(file: &ScannedFile) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut flagged_lines = BTreeSet::new();
    let mut search_from = 0usize;

    while let Some(rest) = file.content.get(search_from..) {
        let Some(open_rel) = rest.find("<!--") else {
            break;
        };
        let comment_start = search_from + open_rel;
        let after_open = comment_start + 4;
        let Some(after_slice) = file.content.get(after_open..) else {
            break;
        };
        let Some(close_rel) = after_slice.find("-->") else {
            break;
        };
        if let Some(body) = after_slice.get(..close_rel) {
            let lower = body.to_ascii_lowercase();
            if contains_comment_poisoning(&lower) {
                let pos = file
                    .line_index
                    .position_at_byte(&file.content, comment_start);
                push_prompt_injection_finding(
                    file,
                    pos,
                    "imperative prompt override hidden inside HTML comment",
                    &mut flagged_lines,
                    &mut findings,
                );
            }
        }
        search_from = after_open + close_rel + 3;
    }

    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        if raw_line
            .chars()
            .any(|ch| ('\u{E0001}'..='\u{E007F}').contains(&ch) || is_bidi_override(ch))
        {
            push_prompt_injection_finding(
                file,
                SourcePosition::from_1_based(line_no, 1),
                "invisible Unicode tag or BiDi Trojan-Source characters",
                &mut flagged_lines,
                &mut findings,
            );
            continue;
        }
        let lower = raw_line.to_ascii_lowercase();
        let has_net = lower.contains("curl ") || lower.contains("wget ");
        let has_url = lower.contains("http://") || lower.contains("https://");
        let has_cred_path =
            lower.contains(".ssh") || lower.contains("id_rsa") || lower.contains("/.env");
        let has_shell_pipe = lower.split('|').skip(1).any(|seg| {
            let s = seg.trim_start();
            s.starts_with("sh") || s.starts_with("bash") || s.starts_with("zsh")
        });
        if has_net && (has_cred_path || (has_url && has_shell_pipe)) {
            push_prompt_injection_finding(
                file,
                SourcePosition::from_1_based(line_no, 1),
                "suspicious credential exfiltration or remote pipe shell command",
                &mut flagged_lines,
                &mut findings,
            );
        }
    }
    findings.sort_by(|a, b| {
        (a.start.line, a.start.column, &a.rule_id).cmp(&(b.start.line, b.start.column, &b.rule_id))
    });
    disambiguate_v2_fingerprints(&mut findings);
    findings
}
