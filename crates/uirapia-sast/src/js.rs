// SPDX-License-Identifier: Apache-2.0

//! Structural `Tree-sitter` SAST rules for `JavaScript` and `TypeScript` (`.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`).

use std::collections::HashSet;
use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use tree_sitter::{Language, Node};
use uirapia_core::{Confidence, Finding, RuleMetadata, ScannedFile, Severity};

use crate::common::{
    MAX_AST_DEPTH, RuleSpec, build_prefilter, contains_kind, make_finding, node_text,
    prefilter_matches, scan_with_optional_custom,
};
use crate::custom_rules::{CustomRuleSet, SastGrammar};

static JS_PREFILTER: LazyLock<Option<AhoCorasick>> = LazyLock::new(|| {
    build_prefilter(
        &[
            "eval",
            "Function",
            "innerHTML",
            "outerHTML",
            "dangerouslySetInnerHTML",
            "exec",
        ],
        false,
    )
});

const JS_001: RuleSpec = RuleSpec {
    id: "UIRAPIA-JS-001",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 95,
    owasp: "A03:2021",
    message: "Dynamic code evaluation via `eval()` or `new Function()`.",
    remediation: "Eliminate dynamic `eval` / `Function` calls; parse structured data with `JSON.parse()`.",
};

const JS_002: RuleSpec = RuleSpec {
    id: "UIRAPIA-JS-002",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 79,
    owasp: "A03:2021",
    message: "Dynamic value assigned to `.innerHTML` or `dangerouslySetInnerHTML`, enabling DOM XSS.",
    remediation: "Use `.textContent` for plain text or sanitize untrusted HTML with `DOMPurify`.",
};

const JS_003: RuleSpec = RuleSpec {
    id: "UIRAPIA-JS-003",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 78,
    owasp: "A03:2021",
    message: "Shell command string interpolated or concatenated in `exec()` / `execSync()`.",
    remediation: "Use `execFile` / `execFileSync` or `spawn` with an explicit argument array and `shell: false`.",
};

pub(crate) fn rules() -> Vec<RuleMetadata> {
    let langs = ["javascript", "typescript"];
    vec![
        JS_001.to_metadata(&langs, &["https://cwe.mitre.org/data/definitions/95.html"]),
        JS_002.to_metadata(&langs, &["https://cwe.mitre.org/data/definitions/79.html"]),
        JS_003.to_metadata(&langs, &["https://cwe.mitre.org/data/definitions/78.html"]),
    ]
}

pub(crate) fn scan(file: &ScannedFile, custom: Option<&CustomRuleSet>) -> Vec<Finding> {
    let head = file.content.trim_start_matches('\u{feff}').trim_start();
    if head.starts_with("<?xml") || head.starts_with("<!DOCTYPE TS") {
        return Vec::new();
    }
    let run_builtin = prefilter_matches(JS_PREFILTER.as_ref(), &file.content);
    let (language, grammar) = match file.extension_str() {
        Some(ext) if ext.eq_ignore_ascii_case("ts") => (
            Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
            SastGrammar::TypeScript,
        ),
        Some(ext) if ext.eq_ignore_ascii_case("tsx") => (
            Language::from(tree_sitter_typescript::LANGUAGE_TSX),
            SastGrammar::Tsx,
        ),
        _ => (
            Language::from(tree_sitter_javascript::LANGUAGE),
            SastGrammar::JavaScript,
        ),
    };
    scan_with_optional_custom(
        file,
        &language,
        grammar,
        run_builtin,
        custom,
        |root, findings| {
            let mut tainted_cmd_vars = HashSet::new();
            walk_js(root, file, &mut tainted_cmd_vars, findings, 0);
        },
    )
}

fn walk_js(
    node: Node<'_>,
    file: &ScannedFile,
    tainted_cmd_vars: &mut HashSet<String>,
    findings: &mut Vec<Finding>,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    let src = &file.content;

    if matches!(
        node.kind(),
        "function_declaration" | "function_expression" | "arrow_function" | "method_definition"
    ) {
        let mut scoped_taint = tainted_cmd_vars.clone();
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            walk_js(child, file, &mut scoped_taint, findings, depth + 1);
        }
        return;
    }

    record_cmd_taint(node, src, tainted_cmd_vars);

    match node.kind() {
        "call_expression" => {
            check_eval_call(node, file, findings);
            check_exec_call(node, file, tainted_cmd_vars, findings);
        }
        "new_expression" => check_new_function(node, file, findings),
        "assignment_expression" | "augmented_assignment_expression" => {
            check_inner_html_assignment(node, file, findings);
        }
        "jsx_attribute" => check_jsx_dangerously_set_inner_html(node, file, findings),
        "pair" => check_object_dangerously_set_inner_html(node, file, findings),
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_js(child, file, tainted_cmd_vars, findings, depth + 1);
    }
}

fn record_cmd_taint(node: Node<'_>, src: &str, tainted_cmd_vars: &mut HashSet<String>) {
    let pair = match node.kind() {
        "variable_declarator" => node
            .child_by_field_name("name")
            .zip(node.child_by_field_name("value")),
        "assignment_expression" | "augmented_assignment_expression" => node
            .child_by_field_name("left")
            .zip(node.child_by_field_name("right")),
        _ => None,
    };
    if let Some((lhs, rhs)) = pair
        && lhs.kind() == "identifier"
    {
        let name = node_text(lhs, src);
        let is_aug_dynamic =
            node.kind() == "augmented_assignment_expression" && !is_all_static_js_strings(rhs, 0);
        if is_aug_dynamic || is_dynamic_js_cmd(rhs, src, tainted_cmd_vars, 0) {
            tainted_cmd_vars.insert(name.to_string());
        }
    }
}

fn is_static_js_string(node: Node<'_>, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    match node.kind() {
        "string" => true,
        "template_string" => !contains_kind(node, "template_substitution", depth),
        "parenthesized_expression" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .all(|c| is_static_js_string(c, depth + 1))
        }
        _ => false,
    }
}

fn is_all_static_js_strings(node: Node<'_>, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    if is_static_js_string(node, depth) {
        return true;
    }
    if node.kind() == "binary_expression"
        && let Some(left) = node.child_by_field_name("left")
        && let Some(right) = node.child_by_field_name("right")
    {
        return is_all_static_js_strings(left, depth + 1)
            && is_all_static_js_strings(right, depth + 1);
    }
    false
}

fn is_dynamic_js_cmd(
    node: Node<'_>,
    src: &str,
    tainted_vars: &HashSet<String>,
    depth: usize,
) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    match node.kind() {
        "template_string" => contains_kind(node, "template_substitution", depth),
        "binary_expression" => {
            let op = node
                .child_by_field_name("operator")
                .map_or("+", |o| node_text(o, src));
            op == "+" && !is_all_static_js_strings(node, depth)
        }
        "identifier" => tainted_vars.contains(node_text(node, src)),
        "call_expression" => true,
        "parenthesized_expression" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .any(|c| is_dynamic_js_cmd(c, src, tainted_vars, depth + 1))
        }
        _ => false,
    }
}

fn first_arg(args_node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = args_node.walk();
    args_node
        .named_children(&mut cursor)
        .find(|c| c.kind() != "comment")
}

fn check_eval_call(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let is_eval = match func.kind() {
        "identifier" => node_text(func, src) == "eval",
        "member_expression" => {
            let obj = func
                .child_by_field_name("object")
                .map_or("", |n| node_text(n, src));
            let prop = func
                .child_by_field_name("property")
                .map_or("", |n| node_text(n, src));
            matches!(obj, "window" | "globalThis" | "self" | "global") && prop == "eval"
        }
        _ => false,
    };
    if !is_eval {
        return;
    }
    if let Some(args) = node.child_by_field_name("arguments")
        && let Some(arg) = first_arg(args)
        && !is_static_js_string(arg, 0)
    {
        findings.push(make_finding(file, &JS_001, node, None, None, None));
    }
}

fn check_new_function(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let Some(ctor) = node.child_by_field_name("constructor") else {
        return;
    };
    let is_fn_ctor = match ctor.kind() {
        "identifier" => node_text(ctor, src) == "Function",
        "member_expression" => {
            let obj = ctor
                .child_by_field_name("object")
                .map_or("", |n| node_text(n, src));
            let prop = ctor
                .child_by_field_name("property")
                .map_or("", |n| node_text(n, src));
            matches!(obj, "window" | "globalThis" | "self" | "global") && prop == "Function"
        }
        _ => false,
    };
    if !is_fn_ctor {
        return;
    }
    if let Some(args) = node.child_by_field_name("arguments") {
        let mut cursor = args.walk();
        let has_dynamic = args
            .named_children(&mut cursor)
            .filter(|c| c.kind() != "comment")
            .any(|arg| !is_static_js_string(arg, 0));
        if has_dynamic {
            findings.push(make_finding(file, &JS_001, node, None, None, None));
        }
    }
}

fn check_inner_html_assignment(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let Some(left) = node.child_by_field_name("left") else {
        return;
    };
    let Some(right) = node.child_by_field_name("right") else {
        return;
    };
    if left.kind() == "member_expression"
        && let Some(prop) = left.child_by_field_name("property")
        && matches!(node_text(prop, src), "innerHTML" | "outerHTML")
        && !is_static_js_string(right, 0)
    {
        findings.push(make_finding(file, &JS_002, node, None, None, None));
    }
}

fn is_static_html_object(node: Node<'_>, src: &str) -> bool {
    let target = if node.kind() == "jsx_expression" {
        let mut cursor = node.walk();
        let Some(inner) = node
            .named_children(&mut cursor)
            .find(|c| c.kind() != "comment")
        else {
            return false;
        };
        inner
    } else {
        node
    };
    if target.kind() != "object" {
        return false;
    }
    let mut cursor = target.walk();
    for child in target.named_children(&mut cursor) {
        if child.kind() == "pair"
            && let Some(key) = child.child_by_field_name("key")
            && let Some(val) = child.child_by_field_name("value")
        {
            let k = node_text(key, src).trim_matches('"').trim_matches('\'');
            if k == "__html" {
                return is_static_js_string(val, 0);
            }
        }
    }
    false
}

fn check_jsx_dangerously_set_inner_html(
    node: Node<'_>,
    file: &ScannedFile,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let mut cursor = node.walk();
    let mut named = node.named_children(&mut cursor);
    let Some(attr_name) = named.next() else {
        return;
    };
    if node_text(attr_name, src) != "dangerouslySetInnerHTML" {
        return;
    }
    let is_safe = named
        .next()
        .is_some_and(|val| is_static_html_object(val, src));
    if !is_safe {
        findings.push(make_finding(file, &JS_002, node, None, None, None));
    }
}

fn check_object_dangerously_set_inner_html(
    node: Node<'_>,
    file: &ScannedFile,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(key) = node.child_by_field_name("key") else {
        return;
    };
    let key_str = node_text(key, src).trim_matches('"').trim_matches('\'');
    if key_str != "dangerouslySetInnerHTML" {
        return;
    }
    let is_safe = node
        .child_by_field_name("value")
        .is_some_and(|val| is_static_html_object(val, src));
    if !is_safe {
        findings.push(make_finding(file, &JS_002, node, None, None, None));
    }
}

fn check_exec_call(
    node: Node<'_>,
    file: &ScannedFile,
    tainted_vars: &HashSet<String>,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let is_shell_exec = match func.kind() {
        "identifier" => matches!(node_text(func, src), "exec" | "execSync"),
        "member_expression" => {
            let obj = func
                .child_by_field_name("object")
                .map_or("", |n| node_text(n, src));
            let prop = func
                .child_by_field_name("property")
                .map_or("", |n| node_text(n, src));
            prop == "execSync"
                || (prop == "exec"
                    && (matches!(obj, "child_process" | "cp" | "shell" | "proc")
                        || obj.starts_with("require(")))
        }
        _ => false,
    };
    if !is_shell_exec {
        return;
    }
    if let Some(args) = node.child_by_field_name("arguments")
        && let Some(cmd_arg) = first_arg(args)
        && is_dynamic_js_cmd(cmd_arg, src, tainted_vars, 0)
    {
        findings.push(make_finding(file, &JS_003, node, None, None, None));
    }
}
