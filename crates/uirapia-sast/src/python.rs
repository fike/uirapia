// SPDX-License-Identifier: Apache-2.0

//! Structural `Tree-sitter` SAST rules and local taint tracking for `Python` (`.py`).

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

static PY_PREFILTER: LazyLock<Option<AhoCorasick>> = LazyLock::new(|| {
    build_prefilter(
        &[
            "subprocess",
            "Popen",
            "check_output",
            "check_call",
            "eval",
            "exec",
            "pickle",
            "cPickle",
            "dill",
            "marshal",
            "yaml",
        ],
        false,
    )
});

const PY_001: RuleSpec = RuleSpec {
    id: "UIRAPIA-PY-001",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 78,
    owasp: "A03:2021",
    message: "`subprocess` invoked with `shell=True`, enabling OS command injection.",
    remediation: "Pass an explicit argument sequence (`[\"cmd\", arg]`) with `shell=False`.",
};

const PY_002: RuleSpec = RuleSpec {
    id: "UIRAPIA-PY-002",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 89,
    owasp: "A03:2021",
    message: "SQL query constructed dynamically inside `.execute()` / `.executemany()`.",
    remediation: "Use parameterized placeholders (e.g., `cursor.execute(\"SELECT ... WHERE id = %s\", (uid,))`).",
};

const PY_003: RuleSpec = RuleSpec {
    id: "UIRAPIA-PY-003",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 95,
    owasp: "A03:2021",
    message: "Unsafe code evaluation or untrusted deserialization (`eval`/`exec`/`pickle`/`yaml.load`).",
    remediation: "Avoid `eval`/`exec` and `pickle` on untrusted data; use `yaml.safe_load()` or `SafeLoader`.",
};

pub(crate) fn rules() -> Vec<RuleMetadata> {
    vec![
        PY_001.to_metadata(
            &["python"],
            &["https://cwe.mitre.org/data/definitions/78.html"],
        ),
        PY_002.to_metadata(
            &["python"],
            &["https://cwe.mitre.org/data/definitions/89.html"],
        ),
        PY_003.to_metadata(
            &["python"],
            &[
                "https://cwe.mitre.org/data/definitions/95.html",
                "https://cwe.mitre.org/data/definitions/502.html",
            ],
        ),
    ]
}

pub(crate) fn scan(file: &ScannedFile, custom: Option<&CustomRuleSet>) -> Vec<Finding> {
    let run_builtin = prefilter_matches(PY_PREFILTER.as_ref(), &file.content);
    let language = Language::from(tree_sitter_python::LANGUAGE);
    scan_with_optional_custom(
        file,
        &language,
        SastGrammar::Python,
        run_builtin,
        custom,
        |root, findings| {
            let mut tainted_sql_vars = HashSet::new();
            walk_py(root, file, &mut tainted_sql_vars, findings, 0);
        },
    )
}

fn walk_py(
    node: Node<'_>,
    file: &ScannedFile,
    tainted_sql_vars: &mut HashSet<String>,
    findings: &mut Vec<Finding>,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    let src = &file.content;

    if node.kind() == "function_definition" {
        let mut scoped_taint = tainted_sql_vars.clone();
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            walk_py(child, file, &mut scoped_taint, findings, depth + 1);
        }
        return;
    }

    if matches!(node.kind(), "assignment" | "augmented_assignment")
        && let Some(left) = node.child_by_field_name("left")
        && left.kind() == "identifier"
        && let Some(right) = node.child_by_field_name("right")
    {
        let var_name = node_text(left, src);
        let is_aug_dynamic =
            node.kind() == "augmented_assignment" && !is_static_py_string(right, 0);
        if is_aug_dynamic || is_dynamic_sql_expr(right, src, tainted_sql_vars, 0) {
            tainted_sql_vars.insert(var_name.to_string());
        }
    }

    if node.kind() == "call" {
        check_subprocess_call(node, file, findings);
        check_sql_execute_call(node, file, tainted_sql_vars, findings);
        check_eval_or_deser_call(node, file, findings);
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_py(child, file, tainted_sql_vars, findings, depth + 1);
    }
}

fn is_static_py_string(node: Node<'_>, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    match node.kind() {
        "string" | "concatenated_string" => !contains_kind(node, "interpolation", depth),
        _ => false,
    }
}

fn is_static_py_cmd(node: Node<'_>, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    if is_static_py_string(node, depth) {
        return true;
    }
    if matches!(node.kind(), "list" | "tuple") {
        let mut cursor = node.walk();
        return node
            .named_children(&mut cursor)
            .filter(|c| c.kind() != "comment")
            .all(|c| is_static_py_string(c, depth + 1));
    }
    false
}

fn is_all_static_strings(node: Node<'_>, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    if is_static_py_string(node, depth) {
        return true;
    }
    if node.kind() == "parenthesized_expression" {
        let mut cursor = node.walk();
        return node
            .named_children(&mut cursor)
            .filter(|c| c.kind() != "comment")
            .all(|c| is_all_static_strings(c, depth + 1));
    }
    if node.kind() == "binary_operator"
        && let Some(left) = node.child_by_field_name("left")
        && let Some(right) = node.child_by_field_name("right")
    {
        return is_all_static_strings(left, depth + 1) && is_all_static_strings(right, depth + 1);
    }
    false
}

fn is_dynamic_sql_expr(
    node: Node<'_>,
    src: &str,
    tainted_vars: &HashSet<String>,
    depth: usize,
) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    match node.kind() {
        "string" | "concatenated_string" => contains_kind(node, "interpolation", depth),
        "binary_operator" => !is_all_static_strings(node, depth),
        "call" => node.child_by_field_name("function").is_some_and(|func| {
            func.kind() == "attribute"
                && func
                    .child_by_field_name("attribute")
                    .is_some_and(|attr| node_text(attr, src) == "format")
        }),
        "identifier" => tainted_vars.contains(node_text(node, src)),
        "parenthesized_expression" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .any(|c| is_dynamic_sql_expr(c, src, tainted_vars, depth + 1))
        }
        _ => false,
    }
}

fn positional_and_kwargs(args_node: Node<'_>) -> (Vec<Node<'_>>, Vec<Node<'_>>) {
    let mut positional = Vec::new();
    let mut kwargs = Vec::new();
    let mut cursor = args_node.walk();
    for child in args_node.named_children(&mut cursor) {
        match child.kind() {
            "comment" => {}
            "keyword_argument" => kwargs.push(child),
            _ => positional.push(child),
        }
    }
    (positional, kwargs)
}

fn check_subprocess_call(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let is_subproc = match func.kind() {
        "attribute" => {
            let obj = func
                .child_by_field_name("object")
                .map_or("", |n| node_text(n, src));
            let attr = func
                .child_by_field_name("attribute")
                .map_or("", |n| node_text(n, src));
            obj == "subprocess"
                && matches!(
                    attr,
                    "call" | "run" | "Popen" | "check_output" | "check_call"
                )
        }
        "identifier" => matches!(
            node_text(func, src),
            "Popen" | "check_output" | "check_call"
        ),
        _ => false,
    };
    if !is_subproc {
        return;
    }
    let Some(args_node) = node.child_by_field_name("arguments") else {
        return;
    };
    let (positional, kwargs) = positional_and_kwargs(args_node);
    let has_shell_true = kwargs.iter().any(|kw| {
        let name = kw
            .child_by_field_name("name")
            .map_or("", |n| node_text(n, src));
        let val = kw
            .child_by_field_name("value")
            .map_or("", |v| node_text(v, src));
        name == "shell" && val == "True"
    });
    if !has_shell_true {
        return;
    }
    let is_static = positional
        .first()
        .is_some_and(|first| is_static_py_cmd(*first, 0));
    let sev = if is_static {
        Severity::Medium
    } else {
        Severity::High
    };
    findings.push(make_finding(file, &PY_001, node, Some(sev), None, None));
}

fn check_sql_execute_call(
    node: Node<'_>,
    file: &ScannedFile,
    tainted_vars: &HashSet<String>,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    if func.kind() != "attribute" {
        return;
    }
    let attr = func
        .child_by_field_name("attribute")
        .map_or("", |n| node_text(n, src));
    if !matches!(attr, "execute" | "executemany") {
        return;
    }
    let Some(args_node) = node.child_by_field_name("arguments") else {
        return;
    };
    let (positional, _) = positional_and_kwargs(args_node);
    if let Some(sql_arg) = positional.first()
        && is_dynamic_sql_expr(*sql_arg, src, tainted_vars, 0)
    {
        findings.push(make_finding(file, &PY_002, node, None, None, None));
    }
}

fn check_eval_or_deser_call(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let Some(args_node) = node.child_by_field_name("arguments") else {
        return;
    };
    let (positional, kwargs) = positional_and_kwargs(args_node);

    if func.kind() == "identifier" && matches!(node_text(func, src), "eval" | "exec") {
        if positional
            .first()
            .is_some_and(|first| !is_static_py_string(*first, 0))
        {
            findings.push(make_finding(
                file,
                &PY_003,
                node,
                None,
                Some(95),
                Some("Dynamic argument passed to `eval()` / `exec()` allows code injection."),
            ));
        }
        return;
    }

    if func.kind() == "attribute" {
        let obj = func
            .child_by_field_name("object")
            .map_or("", |n| node_text(n, src));
        let attr = func
            .child_by_field_name("attribute")
            .map_or("", |n| node_text(n, src));

        if matches!(obj, "pickle" | "_pickle" | "cPickle" | "dill" | "marshal")
            && matches!(attr, "loads" | "load")
        {
            findings.push(make_finding(
                file,
                &PY_003,
                node,
                None,
                Some(502),
                Some("Untrusted deserialization via `pickle.load` / `pickle.loads`."),
            ));
        } else if obj == "yaml"
            && attr == "load"
            && !has_safe_yaml_loader(&positional, &kwargs, src)
        {
            findings.push(make_finding(
                file,
                &PY_003,
                node,
                None,
                Some(502),
                Some("`yaml.load()` invoked without `SafeLoader`, allowing arbitrary object instantiation."),
            ));
        }
    }
}

fn has_safe_yaml_loader(positional: &[Node<'_>], kwargs: &[Node<'_>], src: &str) -> bool {
    let kw_safe = kwargs.iter().any(|kw| {
        let name = kw
            .child_by_field_name("name")
            .map_or("", |n| node_text(n, src));
        let val = kw
            .child_by_field_name("value")
            .map_or("", |v| node_text(v, src));
        name == "Loader" && (val.ends_with("SafeLoader") || val.ends_with("CSafeLoader"))
    });
    let pos_safe = positional.get(1).is_some_and(|arg| {
        let val = node_text(*arg, src);
        val.ends_with("SafeLoader") || val.ends_with("CSafeLoader")
    });
    kw_safe || pos_safe
}
