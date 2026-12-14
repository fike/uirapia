// SPDX-License-Identifier: Apache-2.0

//! Zero-allocation streaming scanner for `Kubernetes` manifests and `Helm` charts/values
//! (`UIRAPIA-K8S-001..005`).

use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, ScannedFile, Severity, SourcePosition,
    compute_fingerprint, compute_fingerprint_v2, disambiguate_v2_fingerprints,
};

use crate::cicd_docker::is_github_workflow_file;

pub const RULE_K8S_PRIVILEGED_OR_CAPS: &str = "UIRAPIA-K8S-001";
pub const RULE_K8S_HOST_NAMESPACE_OR_PATH: &str = "UIRAPIA-K8S-002";
pub const RULE_K8S_ROOT_OR_PRIV_ESC: &str = "UIRAPIA-K8S-003";
pub const RULE_K8S_RBAC_WILDCARD_OR_ESC: &str = "UIRAPIA-K8S-004";
pub const RULE_K8S_UNPINNED_IMAGE: &str = "UIRAPIA-K8S-005";

const MAX_YAML_DEPTH: usize = 32;

const PREFILTER_NEEDLES: &[&str] = &[
    "privileged",
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "SYS_MODULE",
    "ALL",
    "hostNetwork",
    "hostPID",
    "hostIPC",
    "hostPath",
    "runAsUser",
    "runAsNonRoot",
    "allowPrivilegeEscalation",
    "ClusterRole",
    "Role",
    "verbs",
    "escalate",
    "impersonate",
    "bind",
    "image:",
];

static K8S_PREFILTER: LazyLock<Option<AhoCorasick>> =
    LazyLock::new(|| AhoCorasick::new(PREFILTER_NEEDLES).ok());

#[derive(Clone, Copy)]
struct YamlFrame<'a> {
    indent: usize,
    key: &'a str,
}

const RBAC_ACTIVE: u8 = 1;
const RBAC_WILD_VERB: u8 = 2;
const RBAC_WILD_RES: u8 = 4;
const RBAC_SECRETS_RES: u8 = 8;

#[derive(Default)]
struct RbacRuleAcc {
    flags: u8,
    rule_indent: usize,
    item_line: usize,
    esc_verb: Option<&'static str>,
}

impl RbacRuleAcc {
    fn is_active(&self) -> bool {
        self.flags & RBAC_ACTIVE != 0
    }

    fn reset_item(&mut self, line_no: usize) {
        self.flags = RBAC_ACTIVE;
        self.item_line = line_no;
        self.esc_verb = None;
    }

    fn flush(&mut self, file: &ScannedFile, doc_scope: &str, findings: &mut Vec<Finding>) {
        if !self.is_active() {
            return;
        }
        let line_no = self.item_line;
        let wild_verb = self.flags & RBAC_WILD_VERB != 0;
        let wild_res = self.flags & RBAC_WILD_RES != 0;
        let secrets_res = self.flags & RBAC_SECRETS_RES != 0;
        if wild_verb && wild_res {
            push_k8s_finding(
                file,
                K8sFindingSpec {
                    rule_id: RULE_K8S_RBAC_WILDCARD_OR_ESC,
                    severity: Severity::High,
                    cwe_num: 269,
                    line_no,
                    scope: doc_scope,
                    v1_detail: "rbac-wildcard",
                    v2_token: "rbac-wildcard",
                    message: "Kubernetes RBAC role grants wildcard verbs (`*`) on wildcard resources (`*`)."
                        .to_string(),
                    remediation: "Scope `rules[*].resources` and `rules[*].verbs` to the minimum required API resources and actions.",
                },
                findings,
            );
        } else if wild_verb && secrets_res {
            push_k8s_finding(
                file,
                K8sFindingSpec {
                    rule_id: RULE_K8S_RBAC_WILDCARD_OR_ESC,
                    severity: Severity::High,
                    cwe_num: 269,
                    line_no,
                    scope: doc_scope,
                    v1_detail: "rbac-secrets-wildcard",
                    v2_token: "rbac-secrets-wildcard",
                    message: "Kubernetes RBAC role grants wildcard verbs (`*`) on `secrets`."
                        .to_string(),
                    remediation: "Restrict Secret access to named `resourceNames` and read-only verbs only where strictly necessary.",
                },
                findings,
            );
        } else if let Some(verb) = self.esc_verb {
            push_k8s_finding(
                file,
                K8sFindingSpec {
                    rule_id: RULE_K8S_RBAC_WILDCARD_OR_ESC,
                    severity: Severity::High,
                    cwe_num: 269,
                    line_no,
                    scope: doc_scope,
                    v1_detail: verb,
                    v2_token: verb,
                    message: format!(
                        "Kubernetes RBAC role grants privilege-escalation verb `{verb}` in `rules`."
                    ),
                    remediation: "Remove `escalate`, `bind`, and `impersonate` verbs from non-cluster-admin RBAC roles.",
                },
                findings,
            );
        }
        self.flags = 0;
    }
}

pub(crate) fn is_k8s_or_helm_yaml_file(file: &ScannedFile) -> bool {
    !is_github_workflow_file(file)
        && file
            .extension_lower()
            .is_some_and(|ext| ext == "yaml" || ext == "yml")
}

fn is_helm_values_file(file: &ScannedFile) -> bool {
    let ext_ok = file
        .extension_lower()
        .is_some_and(|ext| ext == "yaml" || ext == "yml");
    ext_ok
        && file
            .file_name_str()
            .is_some_and(|n| n.to_ascii_lowercase().starts_with("values"))
}

fn is_helm_template_path(file: &ScannedFile) -> bool {
    let rel = file.rel_path_str().to_ascii_lowercase();
    let abs = file.abs_path_str().to_ascii_lowercase();
    rel.contains("/templates/") || rel.starts_with("templates/") || abs.contains("/templates/")
}

fn should_scan_yaml(file: &ScannedFile) -> bool {
    let is_k8s_manifest = file.content.contains("apiVersion:") && file.content.contains("kind:");
    let is_helm = is_helm_values_file(file)
        || (is_helm_template_path(file)
            && (is_k8s_manifest
                || file.content.contains("securityContext:")
                || file.content.contains("containers:")
                || file.content.contains("hostNetwork:")
                || file.content.contains("hostPID:")
                || file.content.contains("hostIPC:")));
    if !is_k8s_manifest && !is_helm {
        return false;
    }
    if let Some(ac) = K8S_PREFILTER.as_ref() {
        return ac.is_match(&file.content);
    }
    true
}

fn strip_inline_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut tmpl_depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if !in_single && !in_double && bytes.get(i..i + 2) == Some(b"{{") {
            tmpl_depth += 1;
            i += 2;
            continue;
        }
        if tmpl_depth > 0 {
            if bytes.get(i..i + 2) == Some(b"}}") {
                tmpl_depth -= 1;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            let escaped = i > 0 && bytes.get(i - 1) == Some(&b'\\');
            if !escaped {
                in_double = !in_double;
            }
        } else if b == b'#'
            && !in_single
            && !in_double
            && (i == 0 || bytes.get(i - 1).is_some_and(u8::is_ascii_whitespace))
        {
            return line.get(..i).unwrap_or(line).trim_end();
        }
        i += 1;
    }
    line.trim_end()
}

fn unquote_yaml_scalar(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        return trimmed.get(1..trimmed.len() - 1).unwrap_or(trimmed).trim();
    }
    trimmed
}

fn is_yaml_doc_marker(trimmed: &str) -> bool {
    (trimmed == "---"
        || trimmed.starts_with("--- ")
        || trimmed.starts_with("---\t")
        || trimmed.starts_with("---#"))
        || (trimmed == "..."
            || trimmed.starts_with("... ")
            || trimmed.starts_with("...\t")
            || trimmed.starts_with("...#"))
}

fn starts_block_scalar(val: &str) -> bool {
    let t = val.trim();
    let Some(first) = t.bytes().next() else {
        return false;
    };
    if first != b'|' && first != b'>' {
        return false;
    }
    t.get(1..).unwrap_or("").bytes().all(|b| {
        matches!(b, b'-' | b'+') || b.is_ascii_digit() || b.is_ascii_whitespace() || b == b'#'
    })
}

fn is_helm_directive_line(trimmed: &str) -> bool {
    trimmed.starts_with("{{") && !trimmed.contains(':')
        || trimmed.starts_with("{{-")
        || trimmed.starts_with("{{ ")
        || trimmed.starts_with("{{/*")
}

fn split_yaml_key_val(text: &str) -> Option<(&str, &str)> {
    let bytes = text.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            let escaped = i > 0 && bytes.get(i - 1) == Some(&b'\\');
            if !escaped {
                in_double = !in_double;
            }
        } else if b == b':' && !in_single && !in_double {
            let after_is_delim = bytes
                .get(i + 1)
                .is_none_or(|&next| next.is_ascii_whitespace());
            if after_is_delim {
                let raw_key = text.get(..i)?.trim();
                if raw_key.is_empty() || raw_key.starts_with('[') || raw_key.starts_with('{') {
                    return None;
                }
                let key = unquote_yaml_scalar(raw_key);
                let val = text.get(i + 1..).unwrap_or("").trim();
                return Some((key, val));
            }
        }
    }
    None
}

fn is_workload_kind(kind: &str) -> bool {
    matches!(
        kind,
        "Pod"
            | "Deployment"
            | "StatefulSet"
            | "DaemonSet"
            | "ReplicaSet"
            | "Job"
            | "CronJob"
            | "ReplicationController"
            | "PodTemplate"
    )
}

fn is_rbac_role_kind(kind: &str) -> bool {
    matches!(kind, "Role" | "ClusterRole")
}

fn is_security_context_key(key: &str) -> bool {
    key == "securityContext" || key.ends_with("SecurityContext")
}

fn path_in_security_context(stack: &[YamlFrame<'_>]) -> bool {
    stack.iter().any(|frame| is_security_context_key(frame.key))
}

fn path_in_container_list(stack: &[YamlFrame<'_>]) -> bool {
    stack.iter().any(|frame| {
        matches!(
            frame.key,
            "containers" | "initContainers" | "ephemeralContainers"
        )
    })
}

fn path_ends_with_caps_add(stack: &[YamlFrame<'_>]) -> bool {
    let Some(last) = stack.last() else {
        return false;
    };
    let Some(prev) = stack.len().checked_sub(2).and_then(|idx| stack.get(idx)) else {
        return false;
    };
    last.key == "add" && prev.key == "capabilities" && path_in_security_context(stack)
}

fn is_dangerous_capability(raw: &str) -> Option<&'static str> {
    let cleaned = unquote_yaml_scalar(raw).trim();
    let cap = cleaned.strip_prefix("CAP_").unwrap_or(cleaned);
    match cap {
        "ALL" => Some("ALL"),
        "SYS_ADMIN" => Some("SYS_ADMIN"),
        "NET_ADMIN" => Some("NET_ADMIN"),
        "SYS_PTRACE" => Some("SYS_PTRACE"),
        "SYS_MODULE" => Some("SYS_MODULE"),
        _ => None,
    }
}

fn is_sensitive_host_path(raw: &str) -> Option<Severity> {
    let path = unquote_yaml_scalar(raw);
    if path.is_empty() || path.contains("{{") || path.contains("${") {
        return None;
    }
    if path == "/"
        || path == "/var/run/docker.sock"
        || path == "/run/docker.sock"
        || path.starts_with("/run/containerd")
        || path.starts_with("/var/lib/kubelet")
    {
        return Some(Severity::Critical);
    }
    if path == "/etc"
        || path.starts_with("/etc/")
        || path == "/proc"
        || path.starts_with("/proc/")
        || path == "/sys"
        || path.starts_with("/sys/")
        || path == "/root"
        || path.starts_with("/root/")
        || path == "/var/run"
        || path == "/run"
    {
        return Some(Severity::High);
    }
    None
}

fn is_unpinned_container_image(raw: &str) -> Option<&'static str> {
    let val = unquote_yaml_scalar(raw);
    if val.is_empty()
        || val.contains("{{")
        || val.contains("${")
        || val.starts_with('[')
        || val.starts_with('{')
        || val.eq_ignore_ascii_case("scratch")
    {
        return None;
    }
    if let Some((_, digest)) = val.split_once("@sha256:")
        && !digest.trim().is_empty()
    {
        return None;
    }
    if let Some((_, digest)) = val.split_once("@sha512:")
        && !digest.trim().is_empty()
    {
        return None;
    }
    let last_segment = val.rsplit('/').next().unwrap_or(val);
    match last_segment.split_once(':') {
        Some((_, tag)) => {
            if tag.is_empty() || tag.eq_ignore_ascii_case("latest") {
                Some("uses mutable `:latest` image tag")
            } else {
                None
            }
        }
        None => Some("omits explicit immutable tag or `@sha256:` digest"),
    }
}

fn pop_to_indent(stack: &mut Vec<YamlFrame<'_>>, indent: usize) {
    while let Some(top) = stack.last() {
        if top.indent >= indent {
            stack.pop();
        } else {
            break;
        }
    }
}

fn push_frame<'a>(stack: &mut Vec<YamlFrame<'a>>, indent: usize, key: &'a str) {
    if stack.len() < MAX_YAML_DEPTH {
        stack.push(YamlFrame { indent, key });
    }
}

struct K8sFindingSpec<'a> {
    rule_id: &'a str,
    severity: Severity,
    cwe_num: u32,
    line_no: usize,
    scope: &'a str,
    v1_detail: &'a str,
    v2_token: &'a str,
    message: String,
    remediation: &'a str,
}

fn push_k8s_finding(file: &ScannedFile, spec: K8sFindingSpec<'_>, findings: &mut Vec<Finding>) {
    let pos = SourcePosition::from_1_based(spec.line_no, 1);
    let rel = file.rel_path_str();
    let snippet = file.line_index.sanitized_line(&file.content, pos.line);
    let v1_token = format!("line:{}:{}", spec.line_no, spec.v1_detail);
    let legacy_v1 = compute_fingerprint(spec.rule_id, &rel, &v1_token);
    let fp_v2 = compute_fingerprint_v2(spec.rule_id, &rel, spec.scope, spec.v2_token, 0);
    let owasp = match spec.cwe_num {
        269 => "A01:2021-Broken Access Control",
        829 => "A08:2021-Software and Data Integrity Failures",
        _ => "A05:2021-Security Misconfiguration",
    };
    findings.push(Finding {
        rule_id: spec.rule_id.to_string(),
        engine: EngineKind::Iac,
        severity: spec.severity,
        confidence: Confidence::High,
        cwe: CweId::new(spec.cwe_num),
        owasp: Some(owasp.to_string()),
        message: spec.message,
        remediation: Some(spec.remediation.to_string()),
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

fn iter_flow_list_items(val: &str) -> impl Iterator<Item = &str> {
    let inner = val
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or("");
    inner
        .split(',')
        .map(unquote_yaml_scalar)
        .filter(|s| !s.is_empty())
}

fn update_rbac_acc_from_scalar(acc: &mut RbacRuleAcc, parent_key: &str, item: &str) {
    let cleaned = unquote_yaml_scalar(item);
    match parent_key {
        "verbs" => {
            if cleaned == "*" {
                acc.flags |= RBAC_WILD_VERB;
            } else if cleaned == "escalate" {
                acc.esc_verb = Some("escalate");
            } else if cleaned == "bind" {
                acc.esc_verb = Some("bind");
            } else if cleaned == "impersonate" {
                acc.esc_verb = Some("impersonate");
            }
        }
        "resources" => {
            if cleaned == "*" {
                acc.flags |= RBAC_WILD_RES;
            } else if cleaned.eq_ignore_ascii_case("secrets") {
                acc.flags |= RBAC_SECRETS_RES;
            }
        }
        _ => {}
    }
}

fn eval_workload_key_value(
    file: &ScannedFile,
    stack: &[YamlFrame<'_>],
    scope: &str,
    key: &str,
    val: &str,
    line_no: usize,
    findings: &mut Vec<Finding>,
) {
    let scalar = unquote_yaml_scalar(val);
    if scalar.contains("{{") || scalar.contains("${") {
        return;
    }
    let in_sec_ctx = path_in_security_context(stack);
    let parent_key = stack.last().map_or("", |f| f.key);

    if in_sec_ctx && key == "privileged" && scalar.eq_ignore_ascii_case("true") {
        push_k8s_finding(
            file,
            K8sFindingSpec {
                rule_id: RULE_K8S_PRIVILEGED_OR_CAPS,
                severity: Severity::Critical,
                cwe_num: 250,
                line_no,
                scope,
                v1_detail: "privileged-true",
                v2_token: "privileged-true",
                message:
                    "Container runs in `privileged: true` mode with full host kernel capabilities."
                        .to_string(),
                remediation: "Set `securityContext.privileged: false` and grant only specific unprivileged capabilities.",
            },
            findings,
        );
    } else if in_sec_ctx && key == "add" && parent_key == "capabilities" && val.starts_with('[') {
        for item in iter_flow_list_items(val) {
            if let Some(cap) = is_dangerous_capability(item) {
                push_k8s_finding(
                    file,
                    K8sFindingSpec {
                        rule_id: RULE_K8S_PRIVILEGED_OR_CAPS,
                        severity: Severity::Critical,
                        cwe_num: 250,
                        line_no,
                        scope,
                        v1_detail: cap,
                        v2_token: cap,
                        message: format!(
                            "Container grants dangerous Linux capability `{cap}` in `securityContext.capabilities.add`."
                        ),
                        remediation: "Drop `ALL` Linux capabilities (`capabilities.drop: [\"ALL\"]`) and avoid `SYS_ADMIN`/`ALL`/`NET_ADMIN`.",
                    },
                    findings,
                );
                break;
            }
        }
    } else if matches!(key, "hostNetwork" | "hostPID" | "hostIPC")
        && scalar.eq_ignore_ascii_case("true")
    {
        push_k8s_finding(
            file,
            K8sFindingSpec {
                rule_id: RULE_K8S_HOST_NAMESPACE_OR_PATH,
                severity: Severity::High,
                cwe_num: 250,
                line_no,
                scope,
                v1_detail: key,
                v2_token: key,
                message: format!(
                    "Kubernetes workload enables host namespace sharing via `{key}: true`."
                ),
                remediation: "Disable `hostNetwork`, `hostPID`, and `hostIPC` unless strictly required for a hardened system DaemonSet.",
            },
            findings,
        );
    } else if key == "path"
        && parent_key == "hostPath"
        && let Some(sev) = is_sensitive_host_path(val)
    {
        let v2_tok = format!("hostPath:{scalar}");
        push_k8s_finding(
            file,
            K8sFindingSpec {
                rule_id: RULE_K8S_HOST_NAMESPACE_OR_PATH,
                severity: sev,
                cwe_num: 250,
                line_no,
                scope,
                v1_detail: "hostPath",
                v2_token: &v2_tok,
                message: format!(
                    "Kubernetes workload mounts sensitive host path `{scalar}` via `hostPath`."
                ),
                remediation: "Avoid mounting host root, Docker/containerd sockets, or `/etc`/`/proc` via `hostPath`; use isolated `emptyDir` or CSI volumes.",
            },
            findings,
        );
    } else {
        eval_sec_ctx_and_image(
            file, stack, scope, in_sec_ctx, key, val, scalar, line_no, findings,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_sec_ctx_and_image(
    file: &ScannedFile,
    stack: &[YamlFrame<'_>],
    scope: &str,
    in_sec_ctx: bool,
    key: &str,
    raw_val: &str,
    scalar: &str,
    line_no: usize,
    findings: &mut Vec<Finding>,
) {
    if in_sec_ctx && key == "runAsUser" && scalar == "0" {
        push_k8s_finding(
            file,
            K8sFindingSpec {
                rule_id: RULE_K8S_ROOT_OR_PRIV_ESC,
                severity: Severity::High,
                cwe_num: 250,
                line_no,
                scope,
                v1_detail: "runAsUser-0",
                v2_token: "runAsUser-0",
                message: "Container `securityContext` explicitly sets `runAsUser: 0` (UID root)."
                    .to_string(),
                remediation: "Run containers as a non-zero UID (`runAsUser: 65532` and `runAsNonRoot: true`).",
            },
            findings,
        );
    } else if in_sec_ctx && key == "runAsNonRoot" && scalar.eq_ignore_ascii_case("false") {
        push_k8s_finding(
            file,
            K8sFindingSpec {
                rule_id: RULE_K8S_ROOT_OR_PRIV_ESC,
                severity: Severity::Medium,
                cwe_num: 250,
                line_no,
                scope,
                v1_detail: "runAsNonRoot-false",
                v2_token: "runAsNonRoot-false",
                message: "Container `securityContext` explicitly disables root enforcement (`runAsNonRoot: false`).".to_string(),
                remediation: "Set `securityContext.runAsNonRoot: true` and specify a non-root user ID.",
            },
            findings,
        );
    } else if in_sec_ctx && key == "allowPrivilegeEscalation" && scalar.eq_ignore_ascii_case("true")
    {
        push_k8s_finding(
            file,
            K8sFindingSpec {
                rule_id: RULE_K8S_ROOT_OR_PRIV_ESC,
                severity: Severity::Medium,
                cwe_num: 250,
                line_no,
                scope,
                v1_detail: "allowPrivilegeEscalation-true",
                v2_token: "allowPrivilegeEscalation-true",
                message: "Container `securityContext` allows privilege escalation (`allowPrivilegeEscalation: true`).".to_string(),
                remediation: "Set `securityContext.allowPrivilegeEscalation: false`.",
            },
            findings,
        );
    } else if key == "image"
        && path_in_container_list(stack)
        && let Some(reason) = is_unpinned_container_image(raw_val)
    {
        let v2_tok = format!("unpinned-image:{scalar}");
        push_k8s_finding(
            file,
            K8sFindingSpec {
                rule_id: RULE_K8S_UNPINNED_IMAGE,
                severity: Severity::Medium,
                cwe_num: 829,
                line_no,
                scope,
                v1_detail: "unpinned-image",
                v2_token: &v2_tok,
                message: format!("Container `image` `{scalar}` {reason}."),
                remediation: "Pin workload container images to an immutable release tag and `@sha256:` digest.",
            },
            findings,
        );
    }
}

struct K8sScanState<'a> {
    is_helm_ctx: bool,
    doc_kind: Option<&'a str>,
    doc_name: Option<&'a str>,
    doc_namespace: Option<&'a str>,
    stack: Vec<YamlFrame<'a>>,
    block_parent_indent: Option<usize>,
    rbac: RbacRuleAcc,
}

impl<'a> K8sScanState<'a> {
    fn new(is_helm_ctx: bool) -> Self {
        Self {
            is_helm_ctx,
            doc_kind: None,
            doc_name: None,
            doc_namespace: None,
            stack: Vec::with_capacity(16),
            block_parent_indent: None,
            rbac: RbacRuleAcc::default(),
        }
    }

    fn doc_header_scope(&self) -> String {
        let kind = self
            .doc_kind
            .unwrap_or(if self.is_helm_ctx { "Helm" } else { "Doc" });
        match (self.doc_namespace, self.doc_name) {
            (Some(ns), Some(name)) => format!("{kind}/{ns}/{name}"),
            (None, Some(name)) => format!("{kind}/{name}"),
            (Some(ns), None) => format!("{kind}/{ns}"),
            (None, None) => kind.to_string(),
        }
    }

    fn current_scope(&self) -> String {
        let header = self.doc_header_scope();
        if self.stack.is_empty() {
            return header;
        }
        let path = self
            .stack
            .iter()
            .map(|f| f.key)
            .collect::<Vec<_>>()
            .join(".");
        format!("{header}:{path}")
    }

    fn rbac_scope(&self) -> String {
        format!("{}:rules", self.doc_header_scope())
    }

    fn reset_doc(&mut self, file: &ScannedFile, findings: &mut Vec<Finding>) {
        let rbac_scope = self.rbac_scope();
        self.rbac.flush(file, &rbac_scope, findings);
        self.doc_kind = None;
        self.doc_name = None;
        self.doc_namespace = None;
        self.stack.clear();
        self.block_parent_indent = None;
    }

    fn is_workload_active(&self) -> bool {
        match self.doc_kind {
            Some(kind) => is_workload_kind(kind),
            None => self.is_helm_ctx,
        }
    }

    fn is_rbac_active(&self) -> bool {
        self.doc_kind.is_some_and(is_rbac_role_kind)
    }

    fn handle_rbac_key_val(&mut self, key: &str, val: &str) {
        if !self.is_rbac_active() || !self.stack.iter().any(|frame| frame.key == "rules") {
            return;
        }
        if val.starts_with('[') && matches!(key, "verbs" | "resources") {
            for item in iter_flow_list_items(val) {
                update_rbac_acc_from_scalar(&mut self.rbac, key, item);
            }
        }
    }

    fn handle_sequence_item(
        &mut self,
        file: &ScannedFile,
        line_no: usize,
        leading: usize,
        after_dash: &str,
        findings: &mut Vec<Finding>,
    ) {
        if self.is_rbac_active() && self.stack.last().is_some_and(|f| f.key == "rules") {
            let rbac_scope = self.rbac_scope();
            self.rbac.flush(file, &rbac_scope, findings);
            self.rbac.rule_indent = leading;
            self.rbac.reset_item(line_no);
        } else if self.is_rbac_active()
            && let Some(parent) = self.stack.last()
            && leading >= parent.indent
        {
            update_rbac_acc_from_scalar(&mut self.rbac, parent.key, after_dash);
        } else if self.is_workload_active()
            && path_ends_with_caps_add(&self.stack)
            && let Some(cap) = is_dangerous_capability(after_dash)
        {
            let scope = self.current_scope();
            push_k8s_finding(
                file,
                K8sFindingSpec {
                    rule_id: RULE_K8S_PRIVILEGED_OR_CAPS,
                    severity: Severity::Critical,
                    cwe_num: 250,
                    line_no,
                    scope: &scope,
                    v1_detail: cap,
                    v2_token: cap,
                    message: format!(
                        "Container grants dangerous Linux capability `{cap}` in `securityContext.capabilities.add`."
                    ),
                    remediation: "Drop `ALL` Linux capabilities (`capabilities.drop: [\"ALL\"]`) and avoid `SYS_ADMIN`/`ALL`/`NET_ADMIN`.",
                },
                findings,
            );
        }
    }

    fn process_line(
        &mut self,
        file: &ScannedFile,
        line_no: usize,
        raw_line: &'a str,
        findings: &mut Vec<Finding>,
    ) {
        let trimmed_raw = raw_line.trim();
        if let Some(parent_indent) = self.block_parent_indent {
            if trimmed_raw.is_empty() {
                return;
            }
            let leading = raw_line.len() - raw_line.trim_start_matches(' ').len();
            if leading > parent_indent && !is_yaml_doc_marker(trimmed_raw) {
                return;
            }
            self.block_parent_indent = None;
        }

        if trimmed_raw.is_empty() || trimmed_raw.starts_with('#') {
            return;
        }
        if is_yaml_doc_marker(trimmed_raw) {
            self.reset_doc(file, findings);
            return;
        }
        if is_helm_directive_line(trimmed_raw) {
            return;
        }

        let cleaned = strip_inline_yaml_comment(raw_line);
        let leading = cleaned.len() - cleaned.trim_start_matches([' ', '\t']).len();
        let trimmed = cleaned.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return;
        }

        if self.rbac.is_active()
            && (leading < self.rbac.rule_indent
                || (leading == self.rbac.rule_indent && !trimmed.starts_with('-')))
        {
            let rbac_scope = self.rbac_scope();
            self.rbac.flush(file, &rbac_scope, findings);
        }

        let (is_seq, after_dash, effective_indent) = if let Some(rest) = trimmed.strip_prefix("- ")
        {
            (true, rest.trim_start(), leading + 2)
        } else if trimmed == "-" {
            (true, "", leading + 2)
        } else {
            (false, trimmed, leading)
        };

        if is_seq {
            self.handle_sequence_item(file, line_no, leading, after_dash, findings);
        }

        let Some((key, val)) = (!after_dash.is_empty())
            .then(|| split_yaml_key_val(after_dash))
            .flatten()
        else {
            return;
        };

        let stack_indent = if is_seq {
            pop_to_indent(&mut self.stack, leading + 1);
            effective_indent
        } else {
            pop_to_indent(&mut self.stack, leading);
            leading
        };

        if leading == 0 && key == "kind" && !val.is_empty() {
            self.doc_kind = Some(unquote_yaml_scalar(val));
        } else if !is_seq
            && self.stack.len() == 1
            && self.stack.first().is_some_and(|f| f.key == "metadata")
            && !val.is_empty()
            && !starts_block_scalar(val)
        {
            if key == "name" {
                self.doc_name = Some(unquote_yaml_scalar(val));
            } else if key == "namespace" {
                self.doc_namespace = Some(unquote_yaml_scalar(val));
            }
        }
        if self.is_workload_active() && !val.is_empty() && !starts_block_scalar(val) {
            let scope = self.current_scope();
            eval_workload_key_value(file, &self.stack, &scope, key, val, line_no, findings);
        }
        if starts_block_scalar(val) {
            self.block_parent_indent = Some(stack_indent);
        } else if val.is_empty() {
            if self.is_rbac_active()
                && self.stack.last().is_some_and(|f| f.key == "rules")
                && is_seq
            {
                self.rbac.reset_item(line_no);
            }
            push_frame(&mut self.stack, stack_indent, key);
        } else {
            self.handle_rbac_key_val(key, val);
        }
    }
}

pub(crate) fn scan_k8s_or_helm_yaml(file: &ScannedFile) -> Vec<Finding> {
    if !should_scan_yaml(file) {
        return Vec::new();
    }
    let is_helm_ctx = is_helm_values_file(file) || is_helm_template_path(file);
    let mut state = K8sScanState::new(is_helm_ctx);
    let mut findings = Vec::new();

    for (idx, line) in file.content.lines().enumerate() {
        state.process_line(file, idx + 1, line, &mut findings);
    }
    state.reset_doc(file, &mut findings);
    findings.sort_by(|a, b| {
        (a.start.line, a.start.column, &a.rule_id).cmp(&(b.start.line, b.start.column, &b.rule_id))
    });
    disambiguate_v2_fingerprints(&mut findings);
    findings
}
