// SPDX-License-Identifier: Apache-2.0

//! Security checks for `GitHub` Actions workflows (`UIRAPIA-GHA-001`..`UIRAPIA-GHA-005`)
//! and `Dockerfile`s (`UIRAPIA-DOCKER-001`..`UIRAPIA-DOCKER-004`).

use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, ScannedFile, Severity, SourcePosition,
    compute_fingerprint, compute_fingerprint_v2, disambiguate_v2_fingerprints,
};

use crate::{has_ext_ascii_ci, path_has_parent_segments_ci, starts_with_ascii_ci};

pub const RULE_GHA_UNPINNED_ACTION: &str = "UIRAPIA-GHA-001";
pub const RULE_GHA_SCRIPT_INJECTION: &str = "UIRAPIA-GHA-002";
pub const RULE_GHA_PR_TARGET_CHECKOUT: &str = "UIRAPIA-GHA-003";
pub const RULE_GHA_EXCESSIVE_PERMISSIONS: &str = "UIRAPIA-GHA-004";
pub const RULE_GHA_PERSIST_CREDENTIALS: &str = "UIRAPIA-GHA-005";
pub const RULE_DOCKER_TLS_BYPASS: &str = "UIRAPIA-DOCKER-001";
pub const RULE_DOCKER_ROOT_USER: &str = "UIRAPIA-DOCKER-002";
pub const RULE_DOCKER_UNPINNED_BASE_IMAGE: &str = "UIRAPIA-DOCKER-003";
pub const RULE_DOCKER_UNSAFE_FETCH: &str = "UIRAPIA-DOCKER-004";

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
    let owasp = match spec.cwe_num {
        78 => "A03:2021",
        250 => "A05:2021",
        522 => "A07:2021",
        _ => "A08:2021",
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

#[derive(Default)]
struct GhaTriggers {
    has_pull_request_target: bool,
    has_untrusted_trigger: bool,
}

impl GhaTriggers {
    fn record(&mut self, raw: &str) {
        let name = raw.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
        if name == "pull_request_target" {
            self.has_pull_request_target = true;
            self.has_untrusted_trigger = true;
        } else if matches!(
            name.as_str(),
            "pull_request"
                | "issue_comment"
                | "issues"
                | "discussion"
                | "discussion_comment"
                | "workflow_run"
        ) {
            self.has_untrusted_trigger = true;
        }
    }
}

fn strip_yaml_comment(s: &str) -> &str {
    s.split('#').next().unwrap_or("").trim()
}

fn parse_gha_workflow_triggers(content: &str) -> GhaTriggers {
    let mut triggers = GhaTriggers::default();
    let mut in_on_block = false;
    let mut on_key_indent: Option<usize> = None;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.chars().take_while(|c| *c == ' ').count();

        if in_on_block {
            if indent == 0 {
                in_on_block = false;
                on_key_indent = None;
            } else {
                let target_indent = *on_key_indent.get_or_insert(indent);
                if indent == target_indent {
                    let clean = strip_yaml_comment(trimmed);
                    if let Some(item) = clean.strip_prefix("- ") {
                        triggers.record(item);
                    } else if let Some((key, _)) = clean.split_once(':') {
                        triggers.record(key);
                    }
                }
                continue;
            }
        }

        if indent != 0 {
            continue;
        }
        let clean = strip_yaml_comment(trimmed);
        let Some(rhs) = clean
            .strip_prefix("on:")
            .or_else(|| clean.strip_prefix("'on':"))
            .or_else(|| clean.strip_prefix("\"on\":"))
        else {
            continue;
        };
        let rhs_trimmed = rhs.trim();
        if rhs_trimmed.is_empty() {
            in_on_block = true;
            on_key_indent = None;
        } else if let Some(inner) = rhs_trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        {
            for item in inner.split(',') {
                triggers.record(item);
            }
        } else {
            triggers.record(rhs_trimmed);
        }
    }
    triggers
}

fn parse_gha_uses_target(step_trimmed: &str) -> Option<(&str, &str)> {
    let rhs = step_trimmed.strip_prefix("uses:")?;
    let clean = strip_yaml_comment(rhs).trim_matches(['"', '\'']);
    if clean.starts_with("./") {
        return None;
    }
    clean.rsplit_once('@')
}

fn is_pr_head_ref(ref_val: &str) -> bool {
    let norm = normalize_gha_expr_lower(ref_val);
    norm.contains("github.event.pull_request.head.")
        || norm.contains("github.head_ref")
        || norm.contains("refs/pull/")
}

struct CheckoutStepState {
    line_no: usize,
    step_key_indent: usize,
    scope: String,
    has_pr_head_ref: bool,
    has_persist_credentials_false: bool,
    in_with_block: bool,
    with_indent: usize,
}

fn flush_checkout_step(
    file: &ScannedFile,
    triggers: &GhaTriggers,
    state: &CheckoutStepState,
    findings: &mut Vec<Finding>,
) {
    if triggers.has_pull_request_target && state.has_pr_head_ref {
        findings.push(emit_gha_finding(
            file,
            GhaFindingSpec {
                rule_id: RULE_GHA_PR_TARGET_CHECKOUT,
                severity: Severity::High,
                cwe_num: 829,
                line_no: state.line_no,
                scope: &state.scope,
                message: "Workflow triggered by `pull_request_target` checks out untrusted pull request head ref with repository secrets and write permissions in scope.".to_string(),
                remediation: "Use `on: pull_request` for untrusted builds/tests, or avoid checking out `github.event.pull_request.head.*` / `github.head_ref` / `refs/pull/*` inside `pull_request_target`.",
            },
        ));
    }
    if triggers.has_untrusted_trigger && !state.has_persist_credentials_false {
        findings.push(emit_gha_finding(
            file,
            GhaFindingSpec {
                rule_id: RULE_GHA_PERSIST_CREDENTIALS,
                severity: Severity::Medium,
                cwe_num: 522,
                line_no: state.line_no,
                scope: &state.scope,
                message: "`actions/checkout` on an untrusted workflow trigger omits `persist-credentials: false`, leaving the `GITHUB_TOKEN` in `.git/config`.".to_string(),
                remediation: "Set `with: { persist-credentials: false }` on `actions/checkout` steps whenever the workflow handles pull requests, issues, discussions, or `workflow_run`.",
            },
        ));
    }
}

fn is_permissions_write_all(trimmed: &str) -> bool {
    parse_gha_scalar_key(trimmed, "permissions:")
        .is_some_and(|val| val.eq_ignore_ascii_case("write-all"))
}

fn emit_gha_write_all(
    file: &ScannedFile,
    line_no: usize,
    scope: &str,
    findings: &mut Vec<Finding>,
) {
    findings.push(emit_gha_finding(
        file,
        GhaFindingSpec {
            rule_id: RULE_GHA_EXCESSIVE_PERMISSIONS,
            severity: Severity::Medium,
            cwe_num: 250,
            line_no,
            scope,
            message: "GitHub Actions workflow grants broad `permissions: write-all` instead of least-privilege token scopes.".to_string(),
            remediation: "Declare explicit minimal `permissions:` scopes (such as `permissions: { contents: read }`).",
        },
    ));
}

fn check_gha_uses_line(
    file: &ScannedFile,
    step_trimmed: &str,
    line_no: usize,
    scope: &str,
) -> Option<Finding> {
    let (action_repo, git_ref) = parse_gha_uses_target(step_trimmed)?;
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

#[derive(Default)]
struct GhaJobsState {
    jobs_block_indent: Option<usize>,
    jobs_line: Option<usize>,
    job_key_indent: Option<usize>,
    job_prop_indent: Option<usize>,
    current_job: Option<String>,
    current_job_has_permissions: bool,
    any_job_missing_permissions: bool,
    current_step_id: Option<String>,
    has_top_level_permissions: bool,
}

impl GhaJobsState {
    fn finalize_current_job(&mut self) {
        if self.current_job.take().is_some() && !self.current_job_has_permissions {
            self.any_job_missing_permissions = true;
        }
        self.current_job_has_permissions = false;
        self.job_prop_indent = None;
        self.current_step_id = None;
    }

    fn exit_jobs_block(&mut self) {
        self.finalize_current_job();
        self.jobs_block_indent = None;
        self.job_key_indent = None;
    }
}

fn handle_gha_permissions_and_jobs(
    file: &ScannedFile,
    state: &mut GhaJobsState,
    trimmed: &str,
    indent: usize,
    line_no: usize,
    findings: &mut Vec<Finding>,
) {
    if indent == 0 && trimmed.starts_with("permissions:") {
        state.has_top_level_permissions = true;
        if is_permissions_write_all(trimmed) {
            emit_gha_write_all(file, line_no, "workflow", findings);
        }
    }
    if trimmed == "jobs:" && indent == 0 {
        state.exit_jobs_block();
        state.jobs_block_indent = Some(indent);
        state.jobs_line = Some(line_no);
        return;
    }
    let Some(ji) = state.jobs_block_indent else {
        return;
    };
    if indent <= ji {
        state.exit_jobs_block();
        return;
    }
    if (state.job_key_indent.is_none() || state.job_key_indent == Some(indent))
        && let Some(job_name) = parse_gha_job_key(trimmed)
        && !is_gha_step_sibling_key(trimmed)
    {
        state.finalize_current_job();
        state.job_key_indent = Some(indent);
        state.current_job = Some(job_name.to_string());
    } else if let Some(jki) = state.job_key_indent
        && indent > jki
    {
        let prop_indent = *state.job_prop_indent.get_or_insert(indent);
        if indent == prop_indent && trimmed.starts_with("permissions:") {
            state.current_job_has_permissions = true;
            if is_permissions_write_all(trimmed) {
                let scope = gha_scope(state.current_job.as_deref(), None);
                emit_gha_write_all(file, line_no, &scope, findings);
            }
        }
    }
}

fn advance_checkout_state(
    file: &ScannedFile,
    triggers: &GhaTriggers,
    pending: &mut Option<CheckoutStepState>,
    step_trimmed: &str,
    indent: usize,
    is_seq_item: bool,
    findings: &mut Vec<Finding>,
) {
    let mut should_flush = false;
    if let Some(co) = pending.as_mut() {
        if indent < co.step_key_indent {
            should_flush = true;
        } else if co.in_with_block && indent > co.with_indent {
            if let Some(ref_val) = parse_gha_scalar_key(step_trimmed, "ref:")
                && is_pr_head_ref(ref_val)
            {
                co.has_pr_head_ref = true;
            } else if let Some(pc_val) = parse_gha_scalar_key(step_trimmed, "persist-credentials:")
                && pc_val.eq_ignore_ascii_case("false")
            {
                co.has_persist_credentials_false = true;
            }
        } else {
            co.in_with_block = false;
            if !is_seq_item && indent == co.step_key_indent && step_trimmed == "with:" {
                co.in_with_block = true;
                co.with_indent = indent;
            }
        }
    }
    if should_flush && let Some(done) = pending.take() {
        flush_checkout_step(file, triggers, &done, findings);
    }
}

struct GhaScanCtx<'a> {
    file: &'a ScannedFile,
    triggers: &'a GhaTriggers,
    jobs: GhaJobsState,
    pending_checkout: Option<CheckoutStepState>,
    in_run_block: Option<(usize, Option<usize>)>,
    findings: Vec<Finding>,
}

impl<'a> GhaScanCtx<'a> {
    fn new(file: &'a ScannedFile, triggers: &'a GhaTriggers) -> Self {
        Self {
            file,
            triggers,
            jobs: GhaJobsState::default(),
            pending_checkout: None,
            in_run_block: None,
            findings: Vec::new(),
        }
    }

    fn handle_step_command(
        &mut self,
        step_trimmed: &str,
        indent: usize,
        is_seq_item: bool,
        line_no: usize,
    ) {
        let scope = gha_scope(
            self.jobs.current_job.as_deref(),
            self.jobs.current_step_id.as_deref(),
        );
        if let Some((action_repo, _)) = parse_gha_uses_target(step_trimmed) {
            if let Some(finding) = check_gha_uses_line(self.file, step_trimmed, line_no, &scope) {
                self.findings.push(finding);
            }
            if action_repo.eq_ignore_ascii_case("actions/checkout") {
                if let Some(done) = self.pending_checkout.take() {
                    flush_checkout_step(self.file, self.triggers, &done, &mut self.findings);
                }
                let step_key_indent = if is_seq_item { indent + 2 } else { indent };
                self.pending_checkout = Some(CheckoutStepState {
                    line_no,
                    step_key_indent,
                    scope,
                    has_pr_head_ref: false,
                    has_persist_credentials_false: false,
                    in_with_block: false,
                    with_indent: 0,
                });
            }
        } else if let Some(rhs) = step_trimmed.strip_prefix("run:") {
            if has_untrusted_gha_event_expr(rhs.trim()) {
                self.findings.push(emit_gha_finding(
                    self.file,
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
            self.in_run_block = Some((min_indent, seq_key));
        }
    }

    fn finish(mut self) -> Vec<Finding> {
        if let Some(done) = self.pending_checkout.take() {
            flush_checkout_step(self.file, self.triggers, &done, &mut self.findings);
        }
        self.jobs.finalize_current_job();
        if !self.jobs.has_top_level_permissions
            && self.jobs.any_job_missing_permissions
            && let Some(jobs_line) = self.jobs.jobs_line
        {
            self.findings.push(emit_gha_finding(
                self.file,
                GhaFindingSpec {
                    rule_id: RULE_GHA_EXCESSIVE_PERMISSIONS,
                    severity: Severity::Medium,
                    cwe_num: 250,
                    line_no: jobs_line,
                    scope: "workflow",
                    message: "GitHub Actions workflow omits top-level `permissions:` while at least one job does not declare explicit least-privilege scopes.".to_string(),
                    remediation: "Add a top-level `permissions: { contents: read }` (or `permissions: {}`) block, or declare explicit `permissions:` on every job.",
                },
            ));
        }
        self.findings.sort_by(|a, b| {
            (a.start.line.get(), a.start.column.get(), a.rule_id.as_str()).cmp(&(
                b.start.line.get(),
                b.start.column.get(),
                b.rule_id.as_str(),
            ))
        });
        disambiguate_v2_fingerprints(&mut self.findings);
        self.findings
    }
}

pub(crate) fn scan_github_workflow(file: &ScannedFile) -> Vec<Finding> {
    let triggers = parse_gha_workflow_triggers(&file.content);
    let mut ctx = GhaScanCtx::new(file, &triggers);

    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = raw_line.chars().take_while(|c| *c == ' ').count();

        if let Some((min_indent, seq_key_indent)) = ctx.in_run_block {
            let sibling_exit = seq_key_indent == Some(indent) && is_gha_step_sibling_key(trimmed);
            if indent <= min_indent || sibling_exit {
                ctx.in_run_block = None;
            } else {
                if has_untrusted_gha_event_expr(raw_line) {
                    let scope = gha_scope(
                        ctx.jobs.current_job.as_deref(),
                        ctx.jobs.current_step_id.as_deref(),
                    );
                    ctx.findings.push(emit_gha_finding(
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

        advance_checkout_state(
            file,
            &triggers,
            &mut ctx.pending_checkout,
            step_trimmed,
            indent,
            is_seq_item,
            &mut ctx.findings,
        );

        if !is_seq_item {
            handle_gha_permissions_and_jobs(
                file,
                &mut ctx.jobs,
                trimmed,
                indent,
                line_no,
                &mut ctx.findings,
            );
        } else if is_gha_step_sibling_key(step_trimmed) || step_trimmed.starts_with("run:") {
            ctx.jobs.current_step_id = None;
        }

        if let Some(id_val) = parse_gha_scalar_key(step_trimmed, "id:") {
            ctx.jobs.current_step_id = Some(id_val.to_string());
        }
        ctx.handle_step_command(step_trimmed, indent, is_seq_item, line_no);
    }
    ctx.finish()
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

fn parse_from_directive<'a>(
    tokens: impl Iterator<Item = &'a str>,
    stage_idx: usize,
) -> (Option<&'a str>, Option<&'a str>, String) {
    let mut base_image: Option<&'a str> = None;
    let mut stage_alias: Option<&'a str> = None;
    let mut iter = tokens.peekable();
    while let Some(tok) = iter.next() {
        if base_image.is_none() {
            if tok.starts_with("--") {
                continue;
            }
            base_image = Some(tok);
        } else if tok.eq_ignore_ascii_case("AS")
            && let Some(alias) = iter.next()
        {
            stage_alias = Some(alias);
            break;
        }
    }
    let scope = stage_alias.map_or_else(
        || format!("stage:{stage_idx}"),
        |alias| format!("stage:{alias}"),
    );
    (base_image, stage_alias, scope)
}

fn detect_dockerfile_unpinned_from(
    image: &str,
    declared_stages: &[String],
) -> Option<&'static str> {
    if image.ends_with('@') {
        return Some("omits a digest value after `@`");
    }
    if image.eq_ignore_ascii_case("scratch")
        || image.starts_with('$')
        || image.contains("${")
        || declared_stages
            .iter()
            .any(|s| s.eq_ignore_ascii_case(image))
        || image.contains('@')
    {
        return None;
    }
    let tail = image.rsplit('/').next().unwrap_or(image);
    match tail.split_once(':') {
        None => Some("omits an immutable image tag or digest"),
        Some((_, tag)) if tag.is_empty() || tag.eq_ignore_ascii_case("latest") => Some(
            "references mutable `:latest` tag instead of an immutable version tag or `@sha256:` digest",
        ),
        Some(_) => None,
    }
}

fn skip_leading_docker_flags(rest: &str) -> (bool, &str) {
    let mut has_checksum = false;
    let mut trimmed = rest.trim_start();
    while trimmed.starts_with("--") {
        let end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
        let flag = trimmed.get(..end).unwrap_or("");
        if let Some(val) = flag.strip_prefix("--checksum=")
            && !val.is_empty()
        {
            has_checksum = true;
        }
        trimmed = trimmed.get(end..).unwrap_or("").trim_start();
    }
    (has_checksum, trimmed)
}

fn is_remote_fetch_url(tok: &str) -> bool {
    let clean = tok.trim_matches(['"', '\'']);
    starts_with_ascii_ci(clean, "http://")
        || starts_with_ascii_ci(clean, "https://")
        || starts_with_ascii_ci(clean, "ftp://")
}

fn detect_dockerfile_unsafe_add(trimmed: &str) -> Option<&'static str> {
    let first_kw = trimmed.split_whitespace().next()?;
    if !first_kw.eq_ignore_ascii_case("ADD") {
        return None;
    }
    let rest = trimmed.get(first_kw.len()..)?;
    let (has_checksum, after_flags) = skip_leading_docker_flags(rest);
    if has_checksum {
        return None;
    }
    let has_remote_src = if after_flags.starts_with('[') {
        let elems: Vec<String> = serde_json::from_str(after_flags).ok()?;
        let sources = elems.get(..elems.len().checked_sub(1)?)?;
        sources.iter().any(|s| is_remote_fetch_url(s))
    } else {
        let toks: Vec<&str> = after_flags.split_whitespace().collect();
        let sources = toks.get(..toks.len().checked_sub(1)?)?;
        sources.iter().any(|s| is_remote_fetch_url(s))
    };
    has_remote_src.then_some("downloads unverified remote content via `ADD` without `--checksum=`")
}

fn split_shell_compound(cmd: &str) -> Vec<&str> {
    cmd.split(';')
        .flat_map(|s| s.split("&&"))
        .flat_map(|s| s.split("||"))
        .collect()
}

fn first_shell_cmd_basename(seg: &str) -> Option<String> {
    for raw_tok in seg.split_whitespace() {
        let tok = raw_tok.trim_matches(['"', '\'', '(', ')']);
        if tok.is_empty() || tok.contains('=') && !tok.starts_with('/') {
            continue;
        }
        let base = tok.rsplit('/').next().unwrap_or(tok).to_ascii_lowercase();
        if matches!(base.as_str(), "sudo" | "env") {
            continue;
        }
        return Some(base);
    }
    None
}

fn is_shell_interpreter(base: &str) -> bool {
    matches!(base, "sh" | "bash" | "ash" | "dash" | "zsh" | "ksh")
}

fn has_process_sub_fetch(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    let Some(base) = first_shell_cmd_basename(seg) else {
        return false;
    };
    is_shell_interpreter(&base) && (lower.contains("<(curl") || lower.contains("<(wget"))
}

fn detect_dockerfile_pipe_to_shell(trimmed: &str) -> Option<&'static str> {
    let first_kw = trimmed.split_whitespace().next()?;
    if !first_kw.eq_ignore_ascii_case("RUN") {
        return None;
    }
    let rest = trimmed.get(first_kw.len()..)?;
    let (_, after_flags) = skip_leading_docker_flags(rest);
    let owned_exec;
    let shell_cmd = if after_flags.starts_with('[') {
        let elems: Vec<String> = serde_json::from_str(after_flags).ok()?;
        let c_idx = elems.iter().position(|e| e == "-c")?;
        owned_exec = elems.get(c_idx + 1)?.clone();
        owned_exec.as_str()
    } else {
        after_flags
    };
    for compound in split_shell_compound(shell_cmd) {
        if has_process_sub_fetch(compound) {
            return Some(
                "pipes unverified remote download (`curl`/`wget`) directly into a shell interpreter",
            );
        }
        let mut saw_fetcher = false;
        for stage in compound.split('|') {
            let Some(base) = first_shell_cmd_basename(stage) else {
                continue;
            };
            if matches!(base.as_str(), "curl" | "wget") {
                saw_fetcher = true;
            } else if saw_fetcher && is_shell_interpreter(&base) {
                return Some(
                    "pipes unverified remote download (`curl`/`wget`) directly into a shell interpreter",
                );
            }
        }
    }
    None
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

fn emit_dockerfile_final_root_user(
    file: &ScannedFile,
    rel: &str,
    last_user: Option<(usize, String, String)>,
    findings: &mut Vec<Finding>,
) {
    if let Some((line_no, user_name, stage_scope)) = last_user
        && (user_name.eq_ignore_ascii_case("root") || user_name == "0")
    {
        findings.push(build_dockerfile_finding(
            file,
            rel,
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
}

pub(crate) fn scan_dockerfile(file: &ScannedFile) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut stage_idx: usize = 0;
    let mut current_stage = "stage:0".to_string();
    let mut declared_stages: Vec<String> = Vec::new();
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

        if let Some(reason) = detect_dockerfile_unsafe_add(trimmed)
            .or_else(|| detect_dockerfile_pipe_to_shell(trimmed))
        {
            findings.push(build_dockerfile_finding(
                file,
                &rel,
                DockerfileFindingSpec {
                    rule_id: RULE_DOCKER_UNSAFE_FETCH,
                    severity: Severity::High,
                    cwe_num: 829,
                    owasp: "A08:2021",
                    line_no,
                    message: format!("Dockerfile {reason}."),
                    remediation: "Use `COPY` or `ADD --checksum=sha256:...` for artifacts, and download scripts to a file to verify SHA-256 checksums before executing.",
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
            let (base_image, stage_alias, scope) = parse_from_directive(tokens, stage_idx);
            current_stage = scope;
            last_user = None;
            if let Some(img) = base_image
                && let Some(reason) = detect_dockerfile_unpinned_from(img, &declared_stages)
            {
                findings.push(build_dockerfile_finding(
                    file,
                    &rel,
                    DockerfileFindingSpec {
                        rule_id: RULE_DOCKER_UNPINNED_BASE_IMAGE,
                        severity: Severity::Medium,
                        cwe_num: 829,
                        owasp: "A08:2021",
                        line_no,
                        message: format!("Base image `{img}` {reason}."),
                        remediation: "Pin `FROM` base images to an explicit version tag and `@sha256:<64-hex-digest>`.",
                        v1_token: &format!("{line_no}:{img}"),
                        stage_scope: &current_stage,
                        v2_token: trimmed,
                    },
                ));
            }
            if let Some(alias) = stage_alias {
                declared_stages.push(alias.to_string());
            }
        } else if first_kw.is_some_and(|kw| kw.eq_ignore_ascii_case("USER"))
            && let Some(user_arg) = tokens.next()
        {
            let clean = user_arg.trim_matches(['"', '\'']);
            let user_only = clean.split(':').next().unwrap_or(clean);
            last_user = Some((line_no, user_only.to_string(), current_stage.clone()));
        }
    }

    emit_dockerfile_final_root_user(file, &rel, last_user, &mut findings);
    findings.sort_by(|a, b| {
        (a.start.line.get(), a.start.column.get(), a.rule_id.as_str()).cmp(&(
            b.start.line.get(),
            b.start.column.get(),
            b.rule_id.as_str(),
        ))
    });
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

    #[test]
    fn gha_trigger_parsing_handles_all_yaml_forms() {
        let scalar = parse_gha_workflow_triggers("on: pull_request_target\n");
        assert!(scalar.has_pull_request_target && scalar.has_untrusted_trigger);

        let quoted_key = parse_gha_workflow_triggers("'on': \"issue_comment\"\n");
        assert!(!quoted_key.has_pull_request_target && quoted_key.has_untrusted_trigger);

        let double_quoted_key = parse_gha_workflow_triggers("\"on\": workflow_run\n");
        assert!(
            !double_quoted_key.has_pull_request_target && double_quoted_key.has_untrusted_trigger
        );

        let inline = parse_gha_workflow_triggers("on: [push, pull_request]\n");
        assert!(!inline.has_pull_request_target && inline.has_untrusted_trigger);

        let block_map = parse_gha_workflow_triggers(
            "on:\n  # comment\n  pull_request_target:\n    branches:\n      - main\n    types: [opened]\njobs:\n  a:\n",
        );
        assert!(block_map.has_pull_request_target && block_map.has_untrusted_trigger);

        let block_seq =
            parse_gha_workflow_triggers("on:\n  - push\n  - discussion_comment\njobs:\n");
        assert!(!block_seq.has_pull_request_target && block_seq.has_untrusted_trigger);

        let push_only = parse_gha_workflow_triggers("on:\n  push:\n    branches: [main]\n");
        assert!(!push_only.has_pull_request_target && !push_only.has_untrusted_trigger);
    }

    #[test]
    fn gha_003_flags_pr_head_checkout_only_under_pull_request_target() {
        let bad_sha = "\
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: read
jobs:
  pr:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          ref: ${{ github.head_ref }}
          persist-credentials: false
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          ref: refs/pull/${{ github.event.pull_request.number }}/merge
          persist-credentials: false
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          ref: ${{ github['event']['pull_request']['head']['ref'] }}
          persist-credentials: false
";
        let hits = scan_wf(bad_sha);
        let gha3: Vec<(usize, Option<&str>)> = hits
            .iter()
            .filter(|f| f.rule_id == RULE_GHA_PR_TARGET_CHECKOUT)
            .map(|f| (f.start.line.get(), f.owasp.as_deref()))
            .collect();
        assert_eq!(
            gha3,
            vec![
                (10, Some("A08:2021")),
                (14, Some("A08:2021")),
                (18, Some("A08:2021")),
                (22, Some("A08:2021")),
            ],
            "got: {hits:?}"
        );

        let safe_base_ref = "\
on: pull_request_target
permissions:
  contents: read
jobs:
  pr:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout base
        uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          ref: ${{ github.base_ref }}
          persist-credentials: false
";
        assert_eq!(scan_wf(safe_base_ref).len(), 0);

        let safe_pr = "\
on: pull_request
permissions:
  contents: read
jobs:
  pr:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          persist-credentials: false
";
        assert_eq!(scan_wf(safe_pr).len(), 0);
    }

    #[test]
    fn gha_004_checks_write_all_and_missing_permissions() {
        let write_all_top = "\
on: push
permissions: write-all
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
";
        let hits = scan_wf(write_all_top);
        assert_eq!(hits.len(), 1, "got: {hits:?}");
        assert_eq!(
            hits.first().map(|f| f.rule_id.as_str()),
            Some(RULE_GHA_EXCESSIVE_PERMISSIONS)
        );
        assert_eq!(
            hits.first().and_then(|f| f.owasp.as_deref()),
            Some("A05:2021")
        );
        assert_eq!(hits.first().map(|f| f.start.line.get()), Some(2));

        let write_all_job = "\
on: push
permissions: read-all
jobs:
  a:
    runs-on: ubuntu-latest
    permissions: WRITE-ALL
    steps:
      - run: echo ok
";
        let hits_job = scan_wf(write_all_job);
        assert_eq!(hits_job.len(), 1, "got: {hits_job:?}");
        assert_eq!(hits_job.first().map(|f| f.start.line.get()), Some(6));
        assert_eq!(
            hits_job.first().and_then(|f| f.scope.as_deref()),
            Some("job:a")
        );

        let partial_jobs = "\
on: push
jobs:
  a:
    permissions:
      contents: read
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
  b:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
";
        let hits_partial = scan_wf(partial_jobs);
        assert_eq!(hits_partial.len(), 1, "got: {hits_partial:?}");
        assert_eq!(hits_partial.first().map(|f| f.start.line.get()), Some(2));

        let empty_top = "\
on: push
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
";
        assert_eq!(scan_wf(empty_top).len(), 0);

        let all_jobs_scoped = "\
on: push
jobs:
  a:
    permissions: read-all
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
  b:
    permissions:
      contents: read
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
";
        assert_eq!(scan_wf(all_jobs_scoped).len(), 0);

        let no_jobs = "on: push\n";
        assert_eq!(scan_wf(no_jobs).len(), 0);

        let step_with_permissions_key = "\
on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: example/action@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          permissions: read
";
        let hits_step_key = scan_wf(step_with_permissions_key);
        assert_eq!(hits_step_key.len(), 1, "got: {hits_step_key:?}");
        assert_eq!(hits_step_key.first().map(|f| f.start.line.get()), Some(2));
    }

    #[test]
    fn gha_005_flags_omitted_or_true_persist_credentials_on_untrusted_triggers() {
        let wf = "\
on: [pull_request]
permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - name: Explicit true
        uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          persist-credentials: true
      - name: Safe false quoted
        uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          persist-credentials: 'false'
      - name: Next step
        run: echo done
";
        let hits = scan_wf(wf);
        let gha5: Vec<(usize, Option<&str>)> = hits
            .iter()
            .filter(|f| f.rule_id == RULE_GHA_PERSIST_CREDENTIALS)
            .map(|f| (f.start.line.get(), f.owasp.as_deref()))
            .collect();
        assert_eq!(
            gha5,
            vec![(8, Some("A07:2021")), (10, Some("A07:2021"))],
            "got: {hits:?}"
        );

        let push_wf = "\
on: push
permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
";
        assert_eq!(scan_wf(push_wf).len(), 0);
    }

    #[test]
    fn gha_parser_edge_cases_and_block_boundaries() {
        // Blank line inside `on:` must not terminate trigger parsing.
        let blank_in_on = parse_gha_workflow_triggers(
            "on:\n\n  pull_request_target:\n    branches: [main]\njobs:\n",
        );
        assert!(blank_in_on.has_pull_request_target && blank_in_on.has_untrusted_trigger);

        // Top-level block after `jobs:` must exit `jobs:` so nested keys are not treated as jobs.
        let top_after_jobs = "\
on: push
jobs:
  build:
    permissions:
      contents: read
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
defaults:
  run:
    shell: bash
";
        assert_eq!(scan_wf(top_after_jobs).len(), 0);

        // Nested `jobs:` key inside `with:` must not override `jobs_line` (line 4).
        let nested_jobs_key = "\
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: example/action@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          jobs:
            nested: true
";
        let nested_hits = scan_wf(nested_jobs_key);
        assert_eq!(nested_hits.len(), 1, "got: {nested_hits:?}");
        assert_eq!(nested_hits.first().map(|f| f.start.line.get()), Some(2));

        // Stray non-job key at `job_key_indent` must not hijack `job_prop_indent`.
        let stray_at_jki = "\
on: push
jobs:
  a:
  env: ok
    permissions:
      contents: read
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
";
        assert_eq!(scan_wf(stray_at_jki).len(), 0);

        // `env:` containing `persist-credentials: false` or nested `with:` must not satisfy checkout `with:`.
        let decoy_env = "\
on: pull_request_target
permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        env:
          persist-credentials: false
          ref: ${{ github.head_ref }}
        with:
          fetch-depth: 0
        persist-credentials: false
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        env:
          with:
            persist-credentials: false
";
        let decoy_hits = scan_wf(decoy_env);
        let gha5_lines: Vec<usize> = decoy_hits
            .iter()
            .filter(|f| f.rule_id == RULE_GHA_PERSIST_CREDENTIALS)
            .map(|f| f.start.line.get())
            .collect();
        assert_eq!(gha5_lines, vec![8, 15], "got: {decoy_hits:?}");
        assert!(
            decoy_hits
                .iter()
                .all(|f| f.rule_id != RULE_GHA_PR_TARGET_CHECKOUT),
            "unexpected GHA-003: {decoy_hits:?}"
        );
    }

    #[test]
    fn gha_run_block_exits_and_step_id_resets() {
        // `- run:` block exits cleanly on `indent + 1`, sibling key at `indent + 2`, and resets `step_id`.
        let run_exits = "\
on: push
permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - id: first
        uses: example/ok@b4ffde65f46336ab88eb53be808477a3936bae11
      - run: echo \"${{ github.event.issue.title }}\"
      - run: |
          echo ok
        uses: actions/checkout@main
      - run: |
          echo ok
       echo \"${{ github.event.issue.title }}\"
      - uses: actions/checkout@main
";
        let run_hits = scan_wf(run_exits);
        assert_eq!(
            run_hits
                .iter()
                .find(|f| f.rule_id == RULE_GHA_SCRIPT_INJECTION)
                .and_then(|f| f.scope.as_deref()),
            Some("job:a"),
            "expected step id reset on `- run:`, got: {run_hits:?}"
        );
        let gha1_lines: Vec<usize> = run_hits
            .iter()
            .filter(|f| f.rule_id == RULE_GHA_UNPINNED_ACTION)
            .map(|f| f.start.line.get())
            .collect();
        assert_eq!(gha1_lines, vec![13, 17], "got: {run_hits:?}");
        assert_eq!(
            run_hits
                .iter()
                .filter(|f| f.rule_id == RULE_GHA_SCRIPT_INJECTION)
                .count(),
            1,
            "indent+1 line must exit run block: {run_hits:?}"
        );
    }

    #[test]
    fn docker_003_flags_unpinned_and_latest_while_exempting_safe_bases() {
        let bad = "\
FROM --platform=linux/amd64 alpine:latest AS a
FROM ubuntu:LATEST
FROM registry.corp:5000/app
FROM alpine:
FROM alpine:3.21@
FROM alpine:3.21@sha256:0123456789abcdef AS builder
FROM builder
FROM scratch
FROM ${BASE_IMAGE}
FROM $DYNAMIC_IMG
FROM alpine:3.20
USER 65532:65532
";
        let hits = scan_df(bad);
        let d3: Vec<(usize, Option<&str>, Option<&str>)> = hits
            .iter()
            .filter(|f| f.rule_id == RULE_DOCKER_UNPINNED_BASE_IMAGE)
            .map(|f| (f.start.line.get(), f.owasp.as_deref(), f.scope.as_deref()))
            .collect();
        assert_eq!(
            d3,
            vec![
                (1, Some("A08:2021"), Some("stage:a")),
                (2, Some("A08:2021"), Some("stage:2")),
                (3, Some("A08:2021"), Some("stage:3")),
                (4, Some("A08:2021"), Some("stage:4")),
                (5, Some("A08:2021"), Some("stage:5")),
            ],
            "got: {hits:?}"
        );
    }

    #[test]
    fn docker_004_flags_remote_add_and_pipe_to_shell_without_false_positives() {
        let bad = "\
FROM alpine:3.20
ADD https://example.invalid/app.tar.gz /app/
ADD --chown=1000:1000 http://example.invalid/a.tgz /app/
ADD [\"ftp://example.invalid/b.tgz\", \"/app/\"]
RUN curl -fsSL https://example.invalid/install.sh | sh
RUN wget -qO- https://example.invalid/i.sh | sudo /bin/bash
RUN echo prep; env FOO=1 curl -s https://example.invalid/x.sh || echo ok && bash <(curl -s https://example.invalid/y.sh)
RUN [\"sh\", \"-c\", \"curl -s https://example.invalid/z.sh | ash\"]
RUN \"\" curl -s https://example.invalid/q.sh | /opt/a=b/sh
RUN curl -s https://example.invalid/api.json | jq .id
";
        let hits = scan_df(bad);
        let d4: Vec<(usize, Option<&str>)> = hits
            .iter()
            .filter(|f| f.rule_id == RULE_DOCKER_UNSAFE_FETCH)
            .map(|f| (f.start.line.get(), f.owasp.as_deref()))
            .collect();
        assert_eq!(
            d4,
            vec![
                (2, Some("A08:2021")),
                (3, Some("A08:2021")),
                (4, Some("A08:2021")),
                (5, Some("A08:2021")),
                (6, Some("A08:2021")),
                (7, Some("A08:2021")),
                (8, Some("A08:2021")),
                (9, Some("A08:2021")),
            ],
            "got: {hits:?}"
        );

        let safe = "\
FROM alpine:3.20
COPY app.tar.gz /app/
ADD app.tar.gz /app/
ADD [\"local.tar.gz\", \"/app/\"]
ADD --checksum=sha256:0123456789abcdef https://example.invalid/a.tgz /app/
ADD --checksum= https://example.invalid/b.tgz /app/
ADD https://example.invalid/only-one-arg
RUN --mount=type=cache,target=/var/cache/apk curl -fsSL https://example.invalid/install.sh -o install.sh && echo \"0123  install.sh\" | sha256sum -c - && sh install.sh
RUN [\"echo\", \"safe\"]
";
        let safe_hits = scan_df(safe);
        let safe_d4: Vec<usize> = safe_hits
            .iter()
            .filter(|f| f.rule_id == RULE_DOCKER_UNSAFE_FETCH)
            .map(|f| f.start.line.get())
            .collect();
        // Empty `--checksum=` still flags line 6; all other lines remain clean.
        assert_eq!(safe_d4, vec![6], "got: {safe_hits:?}");
    }
}
