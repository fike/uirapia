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
        ".number", ".id", ".sha", ".after", ".before", ".merged", ".draft",
    ]
    .iter()
    .any(|suf| tok.ends_with(suf))
}

fn normalize_gha_expr_lower(expr: &str) -> String {
    let mut out = String::with_capacity(expr.len());
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'[')
            && let Some(quote @ (b'\'' | b'"')) = bytes.get(i + 1).copied()
            && let Some(rest) = expr.get(i + 2..)
            && let Some(end_rel) = rest.find(quote as char)
            && bytes.get(i + 2 + end_rel + 1) == Some(&b']')
            && let Some(prop) = rest.get(..end_rel)
        {
            out.push('.');
            out.push_str(&prop.to_ascii_lowercase());
            i += 2 + end_rel + 2;
            continue;
        }
        if let Some(ch) = expr.get(i..).and_then(|s| s.chars().next()) {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn expr_has_injectable_gha_ref(expr: &str) -> bool {
    let norm = normalize_gha_expr_lower(expr);
    if norm.contains("github.head_ref") {
        return true;
    }
    if !norm.contains("github.event.") {
        return false;
    }
    norm.split(|c: char| {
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

struct GhaFindingSpec<'a> {
    rule_id: &'a str,
    severity: Severity,
    cwe_num: u32,
    line_no: usize,
    scope: &'a str,
    message: String,
    remediation: &'a str,
}

fn emit_gha_finding(file: &ScannedFile, spec: GhaFindingSpec<'_>) -> Finding {
    let pos = SourcePosition::from_1_based(spec.line_no, 1);
    let rel = file.rel_path_str();
    let snippet = file.line_index.sanitized_line(&file.content, pos.line);
    let v1_token = snippet
        .clone()
        .unwrap_or_else(|| format!("line:{}", spec.line_no));
    let legacy_v1 = compute_fingerprint(spec.rule_id, &rel, &v1_token);
    let v2_tok = snippet.as_deref().unwrap_or(spec.rule_id);
    let fp_v2 = compute_fingerprint_v2(spec.rule_id, &rel, spec.scope, v2_tok, 0);
    let owasp = if spec.cwe_num == 78 {
        "A03:2021"
    } else {
        "A08:2021"
    };
    let mut finding = Finding::new(
        spec.rule_id.to_string(),
        EngineKind::Iac,
        spec.severity,
        Confidence::High,
        spec.message,
        file.rel_path.clone(),
        pos,
        fp_v2,
    );
    finding.cwe = CweId::new(spec.cwe_num);
    finding.owasp = Some(owasp.to_string());
    finding.remediation = Some(spec.remediation.to_string());
    finding.end_line = Some(pos.line);
    finding.snippet = snippet;
    finding.legacy_fingerprint = Some(legacy_v1);
    let clean_scope = uirapia_core::sanitize_snippet(spec.scope);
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
            GhaFindingSpec {
                rule_id: RULE_GHA_UNPINNED_ACTION,
                severity: Severity::Medium,
                cwe_num: 829,
                line_no,
                scope,
                message: format!(
                    "GitHub Action `{action_repo}` is referenced by mutable ref `@{git_ref}` instead of a full commit SHA or version tag."
                ),
                remediation: "Pin third-party GitHub Actions to a full 40-character commit SHA (with an optional version comment, e.g., `@<40-char-sha> # v4`).",
            },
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
        if trimmed.is_empty() {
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
                        GhaFindingSpec {
                            rule_id: RULE_GHA_SCRIPT_INJECTION,
                            severity: Severity::High,
                            cwe_num: 78,
                            line_no,
                            scope: &scope,
                            message: "Untrusted `${{ github.event.* }}` context interpolated directly inside `run:` shell script.".to_string(),
                            remediation: "Bind `${{ github.event.* }}` to a step `env:` variable and reference `\"$ENV_VAR\"` inside `run:`.",
                        },
                    ));
                }
                continue;
            }
        }
        if trimmed.starts_with('#') {
            continue;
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
                    GhaFindingSpec {
                        rule_id: RULE_GHA_SCRIPT_INJECTION,
                        severity: Severity::High,
                        cwe_num: 78,
                        line_no,
                        scope: &scope,
                        message: "Untrusted `${{ github.event.* }}` context interpolated directly inside `run:` shell command.".to_string(),
                        remediation: "Bind `${{ github.event.* }}` to a step `env:` variable and reference `\"$ENV_VAR\"` inside `run:`.",
                    },
                ));
            }
            let min_indent = if is_seq_item { indent + 1 } else { indent };
            let seq_key = if is_seq_item { Some(indent + 2) } else { None };
            in_run_block = Some((min_indent, seq_key));
        }
    }
    disambiguate_v2_fingerprints(&mut findings);
    findings
}

fn logical_dockerfile_lines(content: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut pending: Option<(usize, String)> = None;
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if let Some((start_line, ref mut buf)) = pending {
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !buf.is_empty() && !buf.ends_with(' ') {
                buf.push(' ');
            }
            if let Some(without_bs) = trimmed.strip_suffix('\\') {
                buf.push_str(without_bs.trim_end());
            } else {
                buf.push_str(trimmed);
                let finished = buf.clone();
                pending = None;
                out.push((start_line, finished));
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(without_bs) = trimmed.strip_suffix('\\') {
            pending = Some((line_no, without_bs.trim_end().to_string()));
        } else {
            out.push((line_no, trimmed.to_string()));
        }
    }
    if let Some((start_line, buf)) = pending {
        out.push((start_line, buf));
    }
    out
}

fn env_var_matches_value(line: &str, key: &str, pred: impl Fn(&str) -> bool) -> bool {
    let Some((_, after)) = line.split_once(key) else {
        return false;
    };
    let rest = after
        .trim_start()
        .trim_start_matches('=')
        .trim_start()
        .trim_matches(['"', '\'']);
    let tok = rest
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | '&' | '|'))
        .next()
        .unwrap_or("");
    pred(tok)
}

fn shell_segment_bypasses_tls(seg: &str) -> Option<&'static str> {
    let tokens: Vec<&str> = seg.split_whitespace().collect();
    for (idx, &tok) in tokens.iter().enumerate() {
        let base = tok.rsplit('/').next().unwrap_or(tok);
        if base.eq_ignore_ascii_case("curl") {
            for &arg in tokens.get(idx + 1..).unwrap_or(&[]) {
                let is_short_k = arg.starts_with('-')
                    && !arg.starts_with("--")
                    && arg.len() >= 2
                    && arg.get(1..).is_some_and(|flags| {
                        flags.bytes().all(|b| b.is_ascii_alphabetic())
                            && flags.bytes().any(|b| b == b'k')
                    });
                if arg == "--insecure" || is_short_k {
                    return Some("disables curl TLS verification (`curl -k` / `--insecure`)");
                }
            }
        } else if base.eq_ignore_ascii_case("wget") {
            if tokens
                .get(idx + 1..)
                .unwrap_or(&[])
                .contains(&"--no-check-certificate")
            {
                return Some("disables wget TLS verification (`--no-check-certificate`)");
            }
        } else if matches!(base.to_ascii_lowercase().as_str(), "pip" | "pip3")
            && tokens
                .get(idx + 1..)
                .unwrap_or(&[])
                .iter()
                .any(|&arg| arg == "--trusted-host" || arg.starts_with("--trusted-host="))
        {
            return Some("disables pip TLS host verification (`--trusted-host`)");
        }
    }
    None
}

fn detect_dockerfile_tls_bypass(line: &str) -> Option<&'static str> {
    if env_var_matches_value(line, "NODE_TLS_REJECT_UNAUTHORIZED", |v| v == "0") {
        return Some("disables Node.js TLS verification (`NODE_TLS_REJECT_UNAUTHORIZED=0`)");
    }
    if env_var_matches_value(line, "PYTHONHTTPSVERIFY", |v| v == "0") {
        return Some("disables Python TLS verification (`PYTHONHTTPSVERIFY=0`)");
    }
    if env_var_matches_value(line, "GIT_SSL_NO_VERIFY", |v| {
        v.eq_ignore_ascii_case("true") || v == "1"
    }) {
        return Some("disables Git TLS verification (`GIT_SSL_NO_VERIFY`)");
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
    for seg in line.split([';', '|', '&']) {
        if let Some(reason) = shell_segment_bypasses_tls(seg) {
            return Some(reason);
        }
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

struct DockerfileFindingSpec<'a> {
    rule_id: &'a str,
    severity: Severity,
    cwe_num: u32,
    owasp: &'a str,
    line_no: usize,
    message: String,
    remediation: &'a str,
    v1_token: &'a str,
    stage_scope: &'a str,
    v2_token: &'a str,
}

fn build_dockerfile_finding(
    file: &ScannedFile,
    rel: &str,
    spec: DockerfileFindingSpec<'_>,
) -> Finding {
    let pos = SourcePosition::from_1_based(spec.line_no, 1);
    let snippet = file.line_index.sanitized_line(&file.content, pos.line);
    let legacy_v1 = compute_fingerprint(spec.rule_id, rel, spec.v1_token);
    let fp_v2 = compute_fingerprint_v2(spec.rule_id, rel, spec.stage_scope, spec.v2_token, 0);
    let mut finding = Finding::new(
        spec.rule_id.to_string(),
        EngineKind::Iac,
        spec.severity,
        Confidence::High,
        spec.message,
        file.rel_path.clone(),
        pos,
        fp_v2,
    );
    finding.cwe = CweId::new(spec.cwe_num);
    finding.owasp = Some(spec.owasp.to_string());
    finding.remediation = Some(spec.remediation.to_string());
    finding.end_line = Some(pos.line);
    finding.snippet = snippet;
    finding.legacy_fingerprint = Some(legacy_v1);
    let clean_scope = uirapia_core::sanitize_snippet(spec.stage_scope);
    finding.scope = (!clean_scope.is_empty()).then_some(clean_scope);
    finding
}

pub(crate) fn scan_dockerfile(file: &ScannedFile) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut stage_idx: usize = 0;
    let mut current_stage = "stage:0".to_string();
    let mut last_user: Option<(usize, String, String)> = None;
    let rel = file.rel_path_str();

    for (line_no, logical_line) in logical_dockerfile_lines(&file.content) {
        let trimmed = logical_line.as_str();
        if let Some(reason) = detect_dockerfile_tls_bypass(trimmed) {
            findings.push(build_dockerfile_finding(
                file,
                &rel,
                DockerfileFindingSpec {
                    rule_id: RULE_DOCKER_TLS_BYPASS,
                    severity: Severity::High,
                    cwe_num: 295,
                    owasp: "A02:2021",
                    line_no,
                    message: format!("Dockerfile {reason}."),
                    remediation: "Enforce HTTPS with system/custom CA certificates instead of disabling TLS verification.",
                    v1_token: &format!("{line_no}:{reason}"),
                    stage_scope: &current_stage,
                    v2_token: trimmed,
                },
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
            DockerfileFindingSpec {
                rule_id: RULE_DOCKER_ROOT_USER,
                severity: Severity::Medium,
                cwe_num: 250,
                owasp: "A05:2021",
                line_no,
                message: format!(
                    "Final `USER` directive in Dockerfile explicitly runs container as privileged `{user_name}`."
                ),
                remediation: "Create a dedicated unprivileged user (`USER nonroot` or `USER 65532:65532`) for the final runtime stage.",
                v1_token: &format!("{line_no}:{user_name}"),
                stage_scope: &stage_scope,
                v2_token: &format!("USER {user_name}"),
            },
        ));
    }
    disambiguate_v2_fingerprints(&mut findings);
    findings
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use uirapia_core::LineIndex;

    use super::*;

    fn scan_wf(src: &str) -> Vec<Finding> {
        let file = ScannedFile {
            abs_path: PathBuf::from(".github/workflows/ci.yml"),
            rel_path: PathBuf::from(".github/workflows/ci.yml"),
            content: src.to_string(),
            line_index: LineIndex::new(src),
        };
        scan_github_workflow(&file)
    }

    fn scan_df(src: &str) -> Vec<Finding> {
        let file = ScannedFile {
            abs_path: PathBuf::from("Dockerfile"),
            rel_path: PathBuf::from("Dockerfile"),
            content: src.to_string(),
            line_index: LineIndex::new(src),
        };
        scan_dockerfile(&file)
    }

    #[test]
    fn gha_run_comments_case_insensitive_brackets_commits_and_multiline_scalars() {
        let wf = r#"
name: Test
# ${{ github.event.pull_request.title }}
jobs:
  t:
    runs-on: ubuntu-latest
    steps:
      - name: Comment inside run
        run: |
          # ${{ github.event.pull_request.title }}
          echo ok
      - name: Case and brackets
        run: |
          echo "${{ GitHub.event.pull_request.title }}"
          echo "${{ GitHub.head_ref }}"
          echo "${{ github['event']['issue']['body'] }}"
          echo "${{ GITHUB['HEAD_REF'] }}"
      - name: Commits unsafe vs scalar safe
        run: |
          echo "${{ github.event.commits }}"
          echo "${{ github.event.commits[0].message }}"
          echo "${{ github.event.pull_request.number }}"
          echo "${{ github.event.pull_request.head.sha }}"
      - name: Non-block multiline
        run: echo start &&
          echo "${{ github.event.issue.title }}"
"#;
        let hits = scan_wf(wf);
        let inj_lines: Vec<usize> = hits
            .iter()
            .filter(|f| f.rule_id == RULE_GHA_SCRIPT_INJECTION)
            .map(|f| f.start.line.get())
            .collect();
        assert_eq!(
            inj_lines,
            vec![10, 14, 15, 16, 17, 20, 21, 26],
            "got: {hits:?}"
        );
    }

    #[test]
    fn dockerfile_line_continuations_and_tls_bypass_parity() {
        let bad_df = "\
FROM alpine:3.20
RUN curl \\
  -k \\
  https://example.com/install.sh
RUN curl \\
  # comment in continuation
  --insecure https://example.com/a
ENV PYTHONHTTPSVERIFY=0
ENV GIT_SSL_NO_VERIFY=true
ENV GIT_SSL_NO_VERIFY 1
RUN curl -fsSLk https://example.com/b
RUN wget --no-check-certificate https://example.com/c
RUN pip install --trusted-host pypi.org pkg
RUN pip3 install --trusted-host=pypi.org pkg
USER \\
  root
";
        let hits = scan_df(bad_df);
        let tls_lines: Vec<usize> = hits
            .iter()
            .filter(|f| f.rule_id == RULE_DOCKER_TLS_BYPASS)
            .map(|f| f.start.line.get())
            .collect();
        assert_eq!(
            tls_lines,
            vec![2, 5, 8, 9, 10, 11, 12, 13, 14],
            "got: {hits:?}"
        );
        let root_hits: Vec<usize> = hits
            .iter()
            .filter(|f| f.rule_id == RULE_DOCKER_ROOT_USER)
            .map(|f| f.start.line.get())
            .collect();
        assert_eq!(root_hits, vec![15], "got: {hits:?}");

        let safe_df = "\
FROM alpine:3.20
RUN curl -K /etc/curlrc https://example.com
RUN curl --keepalive-time 60 https://example.com
ENV PYTHONHTTPSVERIFY=1
ENV GIT_SSL_NO_VERIFY=false
USER nonroot
";
        assert_eq!(scan_df(safe_df).len(), 0);
    }

    #[test]
    fn gha_findings_emit_expected_owasp_categories() {
        let wf = "\
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
      - run: echo ${{ github.event.pull_request.title }}
";
        let hits = scan_wf(wf);
        let unpinned = hits.iter().find(|f| f.rule_id == RULE_GHA_UNPINNED_ACTION);
        let injection = hits.iter().find(|f| f.rule_id == RULE_GHA_SCRIPT_INJECTION);
        assert_eq!(
            unpinned.and_then(|f| f.owasp.as_deref()),
            Some("A08:2021"),
            "got: {hits:?}"
        );
        assert_eq!(
            injection.and_then(|f| f.owasp.as_deref()),
            Some("A03:2021"),
            "got: {hits:?}"
        );
    }
}
