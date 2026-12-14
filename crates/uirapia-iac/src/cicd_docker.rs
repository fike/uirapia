// SPDX-License-Identifier: Apache-2.0

//! Security checks for `GitHub` Actions workflows (`UIRAPIA-GHA-001`, `UIRAPIA-GHA-002`)
//! and `Dockerfile`s (`UIRAPIA-DOCKER-001`, `UIRAPIA-DOCKER-002`).

use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, ScannedFile, Severity, SourcePosition,
    compute_fingerprint,
};

pub const RULE_GHA_UNPINNED_ACTION: &str = "UIRAPIA-GHA-001";
pub const RULE_GHA_SCRIPT_INJECTION: &str = "UIRAPIA-GHA-002";
pub const RULE_DOCKER_TLS_BYPASS: &str = "UIRAPIA-DOCKER-001";
pub const RULE_DOCKER_ROOT_USER: &str = "UIRAPIA-DOCKER-002";

pub(crate) fn is_github_workflow_file(file: &ScannedFile) -> bool {
    let rel = file.rel_path_str().to_ascii_lowercase();
    let abs = file.abs_path_str().to_ascii_lowercase();
    (rel.contains(".github/workflows/") || abs.contains("/.github/workflows/"))
        && file
            .extension_lower()
            .is_some_and(|ext| ext == "yml" || ext == "yaml")
}

pub(crate) fn is_dockerfile(file: &ScannedFile) -> bool {
    let Some(name) = file.file_name_str() else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if lower == "dockerfile"
        || lower == "containerfile"
        || lower.starts_with("dockerfile.")
        || lower.starts_with("dockerfile_")
        || lower.starts_with("dockerfile-")
        || lower.starts_with("containerfile.")
        || lower.starts_with("containerfile_")
        || lower.starts_with("containerfile-")
    {
        return true;
    }
    file.extension_lower()
        .is_some_and(|ext| ext == "dockerfile" || ext == "containerfile")
}

fn is_safe_gha_scalar_event_ref(tok: &str) -> bool {
    [
        ".number", ".commits", ".id", ".sha", ".after", ".before", ".merged", ".draft",
    ]
    .iter()
    .any(|suf| tok.ends_with(suf))
}

fn expr_has_injectable_gha_ref(expr: &str) -> bool {
    if expr.contains("github.head_ref") {
        return true;
    }
    if !expr.contains("github.event.") {
        return false;
    }
    expr.split(|c: char| {
        c.is_ascii_whitespace() || matches!(c, '|' | '&' | '(' | ')' | '"' | '\'' | ',' | '!')
    })
    .filter(|tok| tok.starts_with("github.event."))
    .any(|tok| !is_safe_gha_scalar_event_ref(tok))
}

fn has_untrusted_gha_event_expr(line: &str) -> bool {
    let mut search_from = 0usize;
    while let Some(rest) = line.get(search_from..) {
        let Some(open_rel) = rest.find("${{") else {
            break;
        };
        let expr_start = search_from + open_rel + 3;
        let Some(after_open) = line.get(expr_start..) else {
            break;
        };
        let Some(close_rel) = after_open.find("}}") else {
            break;
        };
        if let Some(expr) = after_open.get(..close_rel)
            && expr_has_injectable_gha_ref(expr)
        {
            return true;
        }
        search_from = expr_start + close_rel + 2;
    }
    false
}

fn is_gha_step_sibling_key(trimmed: &str) -> bool {
    [
        "name:",
        "id:",
        "if:",
        "env:",
        "with:",
        "uses:",
        "shell:",
        "working-directory:",
        "continue-on-error:",
        "timeout-minutes:",
    ]
    .iter()
    .any(|prefix| trimmed.starts_with(prefix))
}

fn emit_gha_finding(
    file: &ScannedFile,
    rule_id: &str,
    severity: Severity,
    cwe_num: u32,
    line_no: usize,
    message: String,
    remediation: &str,
) -> Finding {
    let pos = SourcePosition::from_1_based(line_no, 1);
    let rel = file.rel_path_str();
    let snippet = file.line_index.sanitized_line(&file.content, pos.line);
    let token = snippet.clone().unwrap_or_else(|| format!("line:{line_no}"));
    let owasp = if cwe_num == 78 {
        "A03:2021-Injection"
    } else {
        "A08:2021-Software and Data Integrity Failures"
    };
    Finding {
        rule_id: rule_id.to_string(),
        engine: EngineKind::Iac,
        severity,
        confidence: Confidence::High,
        cwe: CweId::new(cwe_num),
        owasp: Some(owasp.to_string()),
        message,
        remediation: Some(remediation.to_string()),
        path: file.rel_path.clone(),
        start: pos,
        end_line: Some(pos.line),
        snippet,
        fingerprint: compute_fingerprint(rule_id, &rel, &token),
        reachable: None,
        epss: None,
        epss_percentile: None,
        kev: None,
        purl: None,
        vex_status: None,
    }
}

fn check_gha_uses_line(file: &ScannedFile, step_trimmed: &str, line_no: usize) -> Option<Finding> {
    let rhs = step_trimmed.strip_prefix("uses:")?;
    let clean = rhs
        .split('#')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches(['"', '\'']);
    if clean.starts_with("./") {
        return None;
    }
    let (action_repo, git_ref) = clean.rsplit_once('@')?;
    if matches!(
        git_ref.to_ascii_lowercase().as_str(),
        "main" | "master" | "latest" | "head" | "dev" | "develop" | "trunk"
    ) {
        return Some(emit_gha_finding(
            file,
            RULE_GHA_UNPINNED_ACTION,
            Severity::Medium,
            829,
            line_no,
            format!(
                "GitHub Action `{action_repo}` is referenced by mutable ref `@{git_ref}` instead of a full commit SHA or version tag."
            ),
            "Pin third-party GitHub Actions to a full 40-character commit SHA (or immutable release tag).",
        ));
    }
    None
}

pub(crate) fn scan_github_workflow(file: &ScannedFile) -> Vec<Finding> {
    let mut findings = Vec::new();
    // `(parent_indent, dash_key_indent)` when inside a multi-line `run:` block.
    let mut in_run_block: Option<(usize, Option<usize>)> = None;

    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.chars().take_while(|c| *c == ' ').count();

        if let Some((min_indent, seq_key_indent)) = in_run_block {
            let sibling_exit = seq_key_indent == Some(indent) && is_gha_step_sibling_key(trimmed);
            if indent <= min_indent || sibling_exit {
                in_run_block = None;
            } else {
                if has_untrusted_gha_event_expr(raw_line) {
                    findings.push(emit_gha_finding(
                        file,
                        RULE_GHA_SCRIPT_INJECTION,
                        Severity::High,
                        78,
                        line_no,
                        "Untrusted `${{ github.event.* }}` context interpolated directly inside `run:` shell script.".to_string(),
                        "Bind `${{ github.event.* }}` to a step `env:` variable and reference `\"$ENV_VAR\"` inside `run:`.",
                    ));
                }
                continue;
            }
        }

        let (step_trimmed, is_seq_item) = match trimmed.strip_prefix("- ") {
            Some(rest) => (rest.trim_start(), true),
            None => (trimmed, false),
        };

        if let Some(finding) = check_gha_uses_line(file, step_trimmed, line_no) {
            findings.push(finding);
        } else if let Some(rhs) = step_trimmed.strip_prefix("run:") {
            let inline_script = rhs.trim();
            if has_untrusted_gha_event_expr(inline_script) {
                findings.push(emit_gha_finding(
                    file,
                    RULE_GHA_SCRIPT_INJECTION,
                    Severity::High,
                    78,
                    line_no,
                    "Untrusted `${{ github.event.* }}` context interpolated directly inside `run:` shell command.".to_string(),
                    "Bind `${{ github.event.* }}` to a step `env:` variable and reference `\"$ENV_VAR\"` inside `run:`.",
                ));
            }
            if inline_script.is_empty()
                || inline_script.starts_with('|')
                || inline_script.starts_with('>')
            {
                let min_indent = if is_seq_item { indent + 1 } else { indent };
                let seq_key = if is_seq_item { Some(indent + 2) } else { None };
                in_run_block = Some((min_indent, seq_key));
            }
        }
    }
    findings
}

fn detect_dockerfile_tls_bypass(line: &str) -> Option<&'static str> {
    if let Some((_, after)) = line.split_once("NODE_TLS_REJECT_UNAUTHORIZED") {
        let rest = after
            .trim_start()
            .trim_start_matches('=')
            .trim_start()
            .trim_matches(['"', '\'']);
        if rest.starts_with('0') {
            return Some("disables Node.js TLS verification (`NODE_TLS_REJECT_UNAUTHORIZED=0`)");
        }
    }
    let lower = line.to_ascii_lowercase();
    if lower.contains("--tls-verify=false") || lower.contains("--tls-verify false") {
        return Some("disables container/registry TLS verification (`--tls-verify=false`)");
    }
    if lower.contains("http.sslverify") && lower.contains("false") {
        return Some("disables Git TLS certificate validation (`http.sslVerify false`)");
    }
    if lower.contains("http://registry.") {
        return Some(
            "configures unencrypted plaintext HTTP package registry (`http://registry.*`)",
        );
    }
    None
}

pub(crate) fn scan_dockerfile(file: &ScannedFile) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut last_user: Option<(usize, String)> = None;
    let rel = file.rel_path_str();

    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(reason) = detect_dockerfile_tls_bypass(trimmed) {
            let pos = SourcePosition::from_1_based(line_no, 1);
            let snippet = file.line_index.sanitized_line(&file.content, pos.line);
            findings.push(Finding {
                rule_id: RULE_DOCKER_TLS_BYPASS.to_string(),
                engine: EngineKind::Iac,
                severity: Severity::High,
                confidence: Confidence::High,
                cwe: CweId::new(295),
                owasp: Some("A02:2021-Cryptographic Failures".to_string()),
                message: format!("Dockerfile {reason}."),
                remediation: Some(
                    "Enforce HTTPS with system/custom CA certificates instead of disabling TLS verification."
                        .to_string(),
                ),
                path: file.rel_path.clone(),
                start: pos,
                end_line: Some(pos.line),
                snippet,
                fingerprint: compute_fingerprint(
                    RULE_DOCKER_TLS_BYPASS,
                    &rel,
                    &format!("{line_no}:{reason}"),
                ),
                reachable: None,
                epss: None,
                epss_percentile: None,
                kev: None,
                purl: None,
                vex_status: None,
            });
        }

        let mut tokens = trimmed.split_whitespace();
        let first_kw = tokens.next();
        if first_kw.is_some_and(|kw| kw.eq_ignore_ascii_case("FROM")) {
            last_user = None;
        } else if first_kw.is_some_and(|kw| kw.eq_ignore_ascii_case("USER"))
            && let Some(user_arg) = tokens.next()
        {
            let clean = user_arg.trim_matches(['"', '\'']);
            let user_only = clean.split(':').next().unwrap_or(clean);
            last_user = Some((line_no, user_only.to_string()));
        }
    }

    if let Some((line_no, user_name)) = last_user
        && (user_name.eq_ignore_ascii_case("root") || user_name == "0")
    {
        let pos = SourcePosition::from_1_based(line_no, 1);
        let snippet = file.line_index.sanitized_line(&file.content, pos.line);
        findings.push(Finding {
            rule_id: RULE_DOCKER_ROOT_USER.to_string(),
            engine: EngineKind::Iac,
            severity: Severity::Medium,
            confidence: Confidence::High,
            cwe: CweId::new(250),
            owasp: Some("A05:2021-Security Misconfiguration".to_string()),
            message: format!(
                "Final `USER` directive in Dockerfile explicitly runs container as privileged `{user_name}`."
            ),
            remediation: Some(
                "Create a dedicated unprivileged user (`USER nonroot` or `USER 65532:65532`) for the final runtime stage."
                    .to_string(),
            ),
            path: file.rel_path.clone(),
            start: pos,
            end_line: Some(pos.line),
            snippet,
            fingerprint: compute_fingerprint(
                RULE_DOCKER_ROOT_USER,
                &rel,
                &format!("{line_no}:{user_name}"),
            ),
            reachable: None,
            epss: None,
            epss_percentile: None,
            kev: None,
            purl: None,
            vex_status: None,
        });
    }
    findings
}
