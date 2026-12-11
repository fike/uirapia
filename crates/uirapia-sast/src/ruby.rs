// SPDX-License-Identifier: Apache-2.0

//! Structural `Ruby` and `Ruby on Rails` `SAST` rules powered by `tree-sitter-ruby`
//! (`UIRAPIA-RB-001..004`).

use std::collections::HashSet;
use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use tree_sitter::{Language, Node};
use uirapia_core::{Confidence, Finding, RuleMetadata, ScannedFile, Severity};

use crate::common::{
    MAX_AST_DEPTH, RuleSpec, build_prefilter, make_finding, node_text, prefilter_matches,
    scan_with_optional_custom,
};
use crate::custom_rules::{CustomRuleSet, SastGrammar};

static RUBY_PREFILTER: LazyLock<Option<AhoCorasick>> = LazyLock::new(|| {
    build_prefilter(
        &[
            "`",
            "%x",
            "system",
            "exec",
            "spawn",
            "popen",
            "capture2",
            "capture3",
            "where",
            "_by_sql",
            "order",
            "having",
            "pluck",
            "delete_all",
            "destroy_all",
            "eval",
            "send",
            "constantize",
            "Marshal",
            "YAML",
            "html_safe",
            "raw",
            "skip_before_action",
            "skip_forgery_protection",
        ],
        false,
    )
});

const RB_001: RuleSpec = RuleSpec {
    id: "UIRAPIA-RB-001",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 78,
    owasp: "A03:2021",
    message: "Dynamic shell command executed via single-string `system`/`exec`/`popen` or backtick subshell.",
    remediation: "Pass command and arguments as separate strings (`system('ls', '-la', user_arg)`) to bypass `/bin/sh`.",
};

const RB_002: RuleSpec = RuleSpec {
    id: "UIRAPIA-RB-002",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 89,
    owasp: "A03:2021",
    message: "ActiveRecord / SQL query constructed via string interpolation or concatenation.",
    remediation: "Use hash conditions (`User.where(name: params[:name])`) or `?` placeholders (`User.where('name = ?', val)`).",
};

const RB_003: RuleSpec = RuleSpec {
    id: "UIRAPIA-RB-003",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 94,
    owasp: "A08:2021",
    message: "Dynamic code evaluation (`eval`/`send`/`constantize`) or unsafe deserialization (`Marshal.load`/`YAML.load`).",
    remediation: "Avoid `eval` and `Marshal.load` on untrusted data; use `YAML.safe_load` or `JSON.parse`.",
};

const RB_004: RuleSpec = RuleSpec {
    id: "UIRAPIA-RB-004",
    severity: Severity::Medium,
    confidence: Confidence::High,
    cwe: 79,
    owasp: "A03:2021",
    message: "Unescaped dynamic HTML (`html_safe`/`raw`) or disabled `Rails` CSRF verification.",
    remediation: "Escape dynamic values with `ERB::Util.html_escape` / `sanitize` and keep `verify_authenticity_token` enabled.",
};

pub(crate) fn rules() -> Vec<RuleMetadata> {
    let langs = ["ruby"];
    vec![
        RB_001.to_metadata(&langs, &["https://cwe.mitre.org/data/definitions/78.html"]),
        RB_002.to_metadata(&langs, &["https://cwe.mitre.org/data/definitions/89.html"]),
        RB_003.to_metadata(
            &langs,
            &[
                "https://cwe.mitre.org/data/definitions/94.html",
                "https://cwe.mitre.org/data/definitions/502.html",
            ],
        ),
        RB_004.to_metadata(
            &langs,
            &[
                "https://cwe.mitre.org/data/definitions/79.html",
                "https://cwe.mitre.org/data/definitions/352.html",
            ],
        ),
    ]
}

pub(crate) fn scan(file: &ScannedFile, custom: Option<&CustomRuleSet>) -> Vec<Finding> {
    let run_builtin = prefilter_matches(RUBY_PREFILTER.as_ref(), &file.content);
    let language = Language::from(tree_sitter_ruby::LANGUAGE);
    scan_with_optional_custom(
        file,
        &language,
        SastGrammar::Ruby,
        run_builtin,
        custom,
        |root, findings| {
            let mut tainted_vars = HashSet::new();
            walk_ruby(root, file, &mut tainted_vars, findings, 0);
        },
    )
}

fn walk_ruby(
    node: Node<'_>,
    file: &ScannedFile,
    tainted_vars: &mut HashSet<String>,
    findings: &mut Vec<Finding>,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }

    if matches!(node.kind(), "method" | "singleton_method") {
        let mut method_taint = HashSet::new();
        seed_method_params(node, &file.content, &mut method_taint);
        let mut c = node.walk();
        for child in node.children(&mut c) {
            walk_ruby(child, file, &mut method_taint, findings, depth + 1);
        }
        return;
    }

    record_ruby_taint(node, &file.content, tainted_vars);

    match node.kind() {
        "subshell" => {
            if contains_interpolation(node, 0) {
                findings.push(make_finding(file, &RB_001, node, None, None, None));
            }
        }
        "call" => check_ruby_call(node, file, tainted_vars, findings),
        _ => {}
    }

    let mut c = node.walk();
    for child in node.children(&mut c) {
        walk_ruby(child, file, tainted_vars, findings, depth + 1);
    }
}

fn seed_method_params(method_node: Node<'_>, src: &str, tainted: &mut HashSet<String>) {
    let Some(params) = method_node.child_by_field_name("parameters") else {
        return;
    };
    let mut c = params.walk();
    for p in params.named_children(&mut c) {
        let txt = node_text(p, src)
            .split('=')
            .next()
            .unwrap_or("")
            .trim_matches(['*', '&', ':', ' ']);
        if !txt.is_empty() {
            tainted.insert(txt.to_string());
        }
    }
}

fn record_ruby_taint(node: Node<'_>, src: &str, tainted: &mut HashSet<String>) {
    if !matches!(node.kind(), "assignment" | "operator_assignment") {
        return;
    }
    let (Some(lhs), Some(rhs)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return;
    };
    if lhs.kind() != "identifier" {
        return;
    }
    let name = node_text(lhs, src);
    let is_aug = node.kind() == "operator_assignment" && !is_static_ruby_str(rhs, 0);
    if is_aug || is_dynamic_ruby_expr(rhs, src, tainted, 0) {
        tainted.insert(name.to_string());
    }
}

fn contains_interpolation(node: Node<'_>, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    if node.kind() == "interpolation" {
        return true;
    }
    let mut c = node.walk();
    for child in node.children(&mut c) {
        if contains_interpolation(child, depth + 1) {
            return true;
        }
    }
    false
}

fn is_static_ruby_str(node: Node<'_>, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    match node.kind() {
        "string" | "chained_string" | "bare_string" => !contains_interpolation(node, depth),
        "simple_symbol" | "delimited_symbol" | "bare_symbol" => {
            !contains_interpolation(node, depth)
        }
        "parenthesized_statements" => {
            let mut c = node.walk();
            node.named_children(&mut c)
                .all(|ch| is_static_ruby_str(ch, depth + 1))
        }
        _ => false,
    }
}

fn is_params_or_cookies_access(node: Node<'_>, src: &str) -> bool {
    let txt = node_text(node, src);
    txt.starts_with("params[")
        || txt.starts_with("cookies[")
        || txt.starts_with("request.")
        || txt.starts_with("ENV[")
}

fn is_dynamic_ruby_expr(
    node: Node<'_>,
    src: &str,
    tainted: &HashSet<String>,
    depth: usize,
) -> bool {
    if depth > MAX_AST_DEPTH || is_static_ruby_str(node, depth) {
        return false;
    }
    match node.kind() {
        "string" | "chained_string" => contains_interpolation(node, depth),
        "binary" => {
            let op = node
                .child_by_field_name("operator")
                .map_or("", |o| node_text(o, src));
            if matches!(op, "+" | "%")
                && let (Some(l), Some(r)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                )
            {
                return !(is_static_ruby_str(l, depth + 1) && is_static_ruby_str(r, depth + 1));
            }
            false
        }
        "identifier" => tainted.contains(node_text(node, src)),
        "element_reference" | "call" => {
            if is_params_or_cookies_access(node, src) {
                return true;
            }
            let m = node
                .child_by_field_name("method")
                .map_or("", |n| node_text(n, src));
            matches!(m, "format" | "sprintf" | "%")
        }
        _ => false,
    }
}

fn call_arguments(node: Node<'_>) -> Vec<Node<'_>> {
    let Some(args) = node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut c = args.walk();
    args.named_children(&mut c)
        .filter(|n| !n.kind().contains("comment"))
        .collect()
}

fn check_ruby_call(
    node: Node<'_>,
    file: &ScannedFile,
    tainted: &HashSet<String>,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(method_node) = node.child_by_field_name("method") else {
        return;
    };
    let method = node_text(method_node, src);
    let receiver = node
        .child_by_field_name("receiver")
        .map_or("", |r| node_text(r, src));
    let args = call_arguments(node);

    if check_ruby_cmd_exec(method, receiver, &args, node, file, tainted, findings) {
        return;
    }
    if check_ruby_sql_call(method, &args, node, file, tainted, findings) {
        return;
    }
    if check_ruby_eval_or_deser(method, receiver, &args, node, file, findings) {
        return;
    }
    check_ruby_xss_or_csrf(method, receiver, &args, node, file, findings);
}

fn check_ruby_cmd_exec(
    method: &str,
    receiver: &str,
    args: &[Node<'_>],
    node: Node<'_>,
    file: &ScannedFile,
    tainted: &HashSet<String>,
    findings: &mut Vec<Finding>,
) -> bool {
    let src = &file.content;
    let is_cmd = (receiver.is_empty() || matches!(receiver, "Kernel" | "Process" | "IO" | "Open3"))
        && matches!(
            method,
            "system" | "exec" | "spawn" | "popen" | "capture2" | "capture2e" | "capture3"
        );
    if !is_cmd {
        return false;
    }
    // Single-argument `system("ls #{x}")` runs through `/bin/sh`; multi-argument `system("ls", x)` uses `execvp` safely!
    if args.len() == 1
        && let Some(only) = args.first()
        && (!is_static_ruby_str(*only, 0)
            && (is_dynamic_ruby_expr(*only, src, tainted, 0)
                || contains_interpolation(*only, 0)
                || only.kind() == "identifier"))
    {
        findings.push(make_finding(file, &RB_001, node, None, None, None));
    }
    true
}

fn check_ruby_sql_call(
    method: &str,
    args: &[Node<'_>],
    node: Node<'_>,
    file: &ScannedFile,
    tainted: &HashSet<String>,
    findings: &mut Vec<Finding>,
) -> bool {
    if !matches!(
        method,
        "where"
            | "find_by_sql"
            | "count_by_sql"
            | "order"
            | "reorder"
            | "having"
            | "pluck"
            | "delete_all"
            | "destroy_all"
            | "execute"
            | "exec_query"
    ) {
        return false;
    }
    let src = &file.content;
    if let Some(first) = args.first()
        && is_dynamic_ruby_expr(*first, src, tainted, 0)
    {
        findings.push(make_finding(file, &RB_002, node, None, None, None));
    }
    true
}

fn check_ruby_eval_or_deser(
    method: &str,
    receiver: &str,
    args: &[Node<'_>],
    node: Node<'_>,
    file: &ScannedFile,
    findings: &mut Vec<Finding>,
) -> bool {
    let src = &file.content;
    if matches!(
        method,
        "eval" | "instance_eval" | "class_eval" | "module_eval"
    ) {
        if args
            .first()
            .is_some_and(|a| a.kind() != "block_argument" && !is_static_ruby_str(*a, 0))
        {
            findings.push(make_finding(
                file,
                &RB_003,
                node,
                Some(Severity::Critical),
                Some(94),
                None,
            ));
        }
        return true;
    }
    if matches!(method, "send" | "public_send" | "__send__") {
        if args
            .first()
            .is_some_and(|a| is_params_or_cookies_access(*a, src))
        {
            findings.push(make_finding(file, &RB_003, node, None, Some(94), None));
        }
        return true;
    }
    if method == "constantize" && is_params_or_cookies_access(node, src) {
        findings.push(make_finding(file, &RB_003, node, None, Some(94), None));
        return true;
    }
    if (receiver == "Marshal" && matches!(method, "load" | "restore"))
        || (receiver == "YAML" && matches!(method, "load" | "unsafe_load"))
    {
        if args.first().is_some_and(|a| !is_static_ruby_str(*a, 0)) {
            findings.push(make_finding(
                file,
                &RB_003,
                node,
                Some(Severity::High),
                Some(502),
                Some(
                    "Unsafe `Ruby` deserialization (`Marshal.load` / `YAML.load`) allows arbitrary object instantiation.",
                ),
            ));
        }
        return true;
    }
    false
}

fn is_rails_escaped_call(node: Node<'_>, src: &str) -> bool {
    if node.kind() != "call" {
        return false;
    }
    let m = node
        .child_by_field_name("method")
        .map_or("", |n| node_text(n, src));
    if matches!(m, "json_escape" | "j" | "html_escape" | "h" | "sanitize") {
        return true;
    }
    if matches!(m, "t" | "translate")
        && let Some(first) = call_arguments(node).first()
        && is_static_ruby_str(*first, 0)
    {
        let key = node_text(*first, src).trim_matches(['"', '\'']);
        return key.ends_with("_html") || key.contains(".html");
    }
    false
}

fn check_ruby_xss_or_csrf(
    method: &str,
    receiver: &str,
    args: &[Node<'_>],
    node: Node<'_>,
    file: &ScannedFile,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    if method == "html_safe" && !receiver.is_empty() {
        if let Some(recv_node) = node.child_by_field_name("receiver")
            && !is_static_ruby_str(recv_node, 0)
            && !is_rails_escaped_call(recv_node, src)
        {
            findings.push(make_finding(
                file,
                &RB_004,
                node,
                Some(Severity::High),
                Some(79),
                Some(
                    "`.html_safe` called on a dynamic expression, bypassing `Rails` XSS escaping.",
                ),
            ));
        }
    } else if method == "raw" && receiver.is_empty() {
        if args.first().is_some_and(|a| !is_static_ruby_str(*a, 0)) {
            findings.push(make_finding(
                file,
                &RB_004,
                node,
                Some(Severity::High),
                Some(79),
                Some("`raw()` helper renders unescaped dynamic HTML, enabling XSS."),
            ));
        }
    } else if matches!(method, "skip_before_action" | "skip_forgery_protection") {
        let full = node_text(node, src);
        if method == "skip_forgery_protection" || full.contains("verify_authenticity_token") {
            findings.push(make_finding(
                file,
                &RB_004,
                node,
                Some(Severity::Medium),
                Some(352),
                Some("`Rails` CSRF token verification explicitly skipped on controller actions."),
            ));
        }
    }
}
