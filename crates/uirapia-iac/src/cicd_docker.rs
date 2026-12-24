// SPDX-License-Identifier: Apache-2.0

//! Security checks for `GitHub` Actions workflows (`UIRAPIA-GHA-001`, `UIRAPIA-GHA-002`)
//! and `Dockerfile`s (`UIRAPIA-DOCKER-001`, `UIRAPIA-DOCKER-002`).

use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, ScannedFile, Severity, SourcePosition,
    compute_fingerprint, compute_fingerprint_v2, disambiguate_v2_fingerprints,
};

use crate::{has_ext_ascii_ci, path_has_parent_segments_ci, starts_with_ascii_ci};

pub const RULE_GHA_UNPINNED_ACTION: &str = "UIRAPIA-GHA-001";
pub const RULE_GHA_SCRIPT_INJECTION: &str = "UIRAPIA-GHA-002";
pub const RULE_DOCKER_TLS_BYPASS: &str = "UIRAPIA-DOCKER-001";
pub const RULE_DOCKER_ROOT_USER: &str = "UIRAPIA-DOCKER-002";

pub(crate) fn is_github_workflow_file(file: &ScannedFile) -> bool {
    (has_ext_ascii_ci(file, "yml") || has_ext_ascii_ci(file, "yaml"))
        && (path_has_parent_segments_ci(&file.rel_path, &[".github", "workflows"])
            || path_has_parent_segments_ci(&file.abs_path, &[".github", "workflows"]))
}

pub(crate) fn is_dockerfile(file: &ScannedFile) -> bool {
    let Some(name) = file.file_name_str() else {
        return false;
    };
    if name.eq_ignore_ascii_case("dockerfile")
        || name.eq_ignore_ascii_case("containerfile")
        || starts_with_ascii_ci(name, "dockerfile.")
        || starts_with_ascii_ci(name, "dockerfile_")
        || starts_with_ascii_ci(name, "dockerfile-")
        || starts_with_ascii_ci(name, "containerfile.")
        || starts_with_ascii_ci(name, "containerfile_")
        || starts_with_ascii_ci(name, "containerfile-")
    {
        return true;
    }
    has_ext_ascii_ci(file, "dockerfile") || has_ext_ascii_ci(file, "containerfile")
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

fn gha_scope(current_job: Option<&str>, current_step_id: Option<&str>) -> String {
    match (current_job, current_step_id) {
        (Some(job), Some(step_id)) => format!("job:{job}/step:{step_id}"),
        (Some(job), None) => format!("job:{job}"),
        (None, Some(step_id)) => format!("workflow/step:{step_id}"),
        (None, None) => "workflow".to_string(),
    }
}

fn parse_gha_job_key(trimmed: &str) -> Option<&str> {
    let before_comment = trimmed.split('#').next().unwrap_or("").trim_end();
    let job_key = before_comment.strip_suffix(':')?;
    let clean = job_key.trim().trim_matches(['"', '\'']);
    (!clean.is_empty() && !clean.contains(char::is_whitespace)).then_some(clean)
}

fn parse_gha_scalar_key<'a>(step_trimmed: &'a str, key_prefix: &str) -> Option<&'a str> {
    let rhs = step_trimmed.strip_prefix(key_prefix)?;
    let clean = rhs
        .split('#')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches(['"', '\'']);
    (!clean.is_empty()).then_some(clean)
}

#[allow(clippy::too_many_arguments)]
fn emit_gha_finding(
    file: &ScannedFile,
    rule_id: &str,
    severity: Severity,
    cwe_num: u32,
    line_no: usize,
    scope: &str,
    message: String,
    remediation: &str,
) -> Finding {
    let pos = SourcePosition::from_1_based(line_no, 1);
    let rel = file.rel_path_str();
    let snippet = file.line_index.sanitized_line(&file.content, pos.line);
    let v1_token = snippet.clone().unwrap_or_else(|| format!("line:{line_no}"));
    let legacy_v1 = compute_fingerprint(rule_id, &rel, &v1_token);
    let v2_tok = snippet.as_deref().unwrap_or(rule_id);
    let fp_v2 = compute_fingerprint_v2(rule_id, &rel, scope, v2_tok, 0);
    let owasp = if cwe_num == 78 {
        "A03:2021-Injection"
    } else {
        "A08:2021-Software and Data Integrity Failures"
    };
    let mut finding = Finding::new(
        rule_id.to_string(),
        EngineKind::Iac,
        severity,
        Confidence::High,
        message,
        file.rel_path.clone(),
        pos,
        fp_v2,
    );
    finding.cwe = CweId::new(cwe_num);
    finding.owasp = Some(owasp.to_string());
    finding.remediation = Some(remediation.to_string());
    finding.end_line = Some(pos.line);
    finding.snippet = snippet;
    finding.legacy_fingerprint = Some(legacy_v1);
    let clean_scope = uirapia_core::sanitize_snippet(scope);
    finding.scope = (!clean_scope.is_empty()).then_some(clean_scope);
    finding
}

fn check_gha_uses_line(
    file: &ScannedFile,
    step_trimmed: &str,
    line_no: usize,
    scope: &str,
) -> Option<Finding> {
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
            scope,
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
    let mut jobs_block_indent: Option<usize> = None;
    let mut job_key_indent: Option<usize> = None;
    let mut current_job: Option<String> = None;
    let mut current_step_id: Option<String> = None;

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
                    let scope = gha_scope(current_job.as_deref(), current_step_id.as_deref());
                    findings.push(emit_gha_finding(
                        file,
                        RULE_GHA_SCRIPT_INJECTION,
                        Severity::High,
                        78,
                        line_no,
                        &scope,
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

        if !is_seq_item {
            if trimmed == "jobs:" {
                jobs_block_indent = Some(indent);
                job_key_indent = None;
                current_job = None;
                current_step_id = None;
            } else if let Some(ji) = jobs_block_indent {
                if indent <= ji {
                    jobs_block_indent = None;
                    job_key_indent = None;
                    current_job = None;
                    current_step_id = None;
                } else if (job_key_indent.is_none() || job_key_indent == Some(indent))
                    && let Some(job_name) = parse_gha_job_key(trimmed)
                    && !is_gha_step_sibling_key(trimmed)
                {
                    job_key_indent = Some(indent);
                    current_job = Some(job_name.to_string());
                    current_step_id = None;
                }
            }
        } else if is_gha_step_sibling_key(step_trimmed) || step_trimmed.starts_with("run:") {
            current_step_id = None;
        }

        if let Some(id_val) = parse_gha_scalar_key(step_trimmed, "id:") {
            current_step_id = Some(id_val.to_string());
        }

        let scope = gha_scope(current_job.as_deref(), current_step_id.as_deref());
        if let Some(finding) = check_gha_uses_line(file, step_trimmed, line_no, &scope) {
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
                    &scope,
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
    disambiguate_v2_fingerprints(&mut findings);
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

fn parse_from_stage_scope<'a>(
    mut tokens: impl Iterator<Item = &'a str>,
    stage_idx: usize,
) -> String {
    let mut stage_alias: Option<&str> = None;
    while let Some(tok) = tokens.next() {
        if tok.eq_ignore_ascii_case("AS")
            && let Some(alias) = tokens.next()
        {
            stage_alias = Some(alias);
            break;
        }
    }
    stage_alias.map_or_else(
        || format!("stage:{stage_idx}"),
        |alias| format!("stage:{alias}"),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_dockerfile_finding(
    file: &ScannedFile,
    rel: &str,
    rule_id: &str,
    severity: Severity,
    cwe_num: u32,
    owasp: &str,
    line_no: usize,
    message: String,
    remediation: &str,
    v1_token: &str,
    stage_scope: &str,
    v2_token: &str,
) -> Finding {
    let pos = SourcePosition::from_1_based(line_no, 1);
    let snippet = file.line_index.sanitized_line(&file.content, pos.line);
    let legacy_v1 = compute_fingerprint(rule_id, rel, v1_token);
    let fp_v2 = compute_fingerprint_v2(rule_id, rel, stage_scope, v2_token, 0);
    let mut finding = Finding::new(
        rule_id.to_string(),
        EngineKind::Iac,
        severity,
        Confidence::High,
        message,
        file.rel_path.clone(),
        pos,
        fp_v2,
    );
    finding.cwe = CweId::new(cwe_num);
    finding.owasp = Some(owasp.to_string());
    finding.remediation = Some(remediation.to_string());
    finding.end_line = Some(pos.line);
    finding.snippet = snippet;
    finding.legacy_fingerprint = Some(legacy_v1);
    let clean_scope = uirapia_core::sanitize_snippet(stage_scope);
    finding.scope = (!clean_scope.is_empty()).then_some(clean_scope);
    finding
}

pub(crate) fn scan_dockerfile(file: &ScannedFile) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut stage_idx: usize = 0;
    let mut current_stage = "stage:0".to_string();
    let mut last_user: Option<(usize, String, String)> = None;
    let rel = file.rel_path_str();

    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(reason) = detect_dockerfile_tls_bypass(trimmed) {
            findings.push(build_dockerfile_finding(
                file,
                &rel,
                RULE_DOCKER_TLS_BYPASS,
                Severity::High,
                295,
                "A02:2021-Cryptographic Failures",
                line_no,
                format!("Dockerfile {reason}."),
                "Enforce HTTPS with system/custom CA certificates instead of disabling TLS verification.",
                &format!("{line_no}:{reason}"),
                &current_stage,
                trimmed,
            ));
        }

        let mut tokens = trimmed.split_whitespace();
        let first_kw = tokens.next();
        if first_kw.is_some_and(|kw| kw.eq_ignore_ascii_case("FROM")) {
            stage_idx += 1;
            current_stage = parse_from_stage_scope(tokens, stage_idx);
            last_user = None;
        } else if first_kw.is_some_and(|kw| kw.eq_ignore_ascii_case("USER"))
            && let Some(user_arg) = tokens.next()
        {
            let clean = user_arg.trim_matches(['"', '\'']);
            let user_only = clean.split(':').next().unwrap_or(clean);
            last_user = Some((line_no, user_only.to_string(), current_stage.clone()));
        }
    }

    if let Some((line_no, user_name, stage_scope)) = last_user
        && (user_name.eq_ignore_ascii_case("root") || user_name == "0")
    {
        findings.push(build_dockerfile_finding(
            file,
            &rel,
            RULE_DOCKER_ROOT_USER,
            Severity::Medium,
            250,
            "A05:2021-Security Misconfiguration",
            line_no,
            format!(
                "Final `USER` directive in Dockerfile explicitly runs container as privileged `{user_name}`."
            ),
            "Create a dedicated unprivileged user (`USER nonroot` or `USER 65532:65532`) for the final runtime stage.",
            &format!("{line_no}:{user_name}"),
            &stage_scope,
            &format!("USER {user_name}"),
        ));
    }
    disambiguate_v2_fingerprints(&mut findings);
    findings
}
