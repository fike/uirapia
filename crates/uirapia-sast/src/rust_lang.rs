// SPDX-License-Identifier: Apache-2.0

//! Structural `Tree-sitter` SAST rules for `Rust` (`.rs`).

use tree_sitter::{Language, Node};
use uirapia_core::{Confidence, Finding, RuleMetadata, ScannedFile, Severity};

use crate::common::{MAX_AST_DEPTH, RuleSpec, make_finding, node_text, scan_with_optional_custom};
use crate::custom_rules::{CustomRuleSet, SastGrammar};

const RS_001: RuleSpec = RuleSpec {
    id: "UIRAPIA-RS-001",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 78,
    owasp: "A03:2021",
    message: "`Command::new(\"sh\" | \"bash\")` chained with `-c` and a non-literal command string.",
    remediation: "Invoke the target binary directly via `Command::new(program).args([...])` without a shell.",
};

pub(crate) fn rules() -> Vec<RuleMetadata> {
    vec![RS_001.to_metadata(
        &["rust"],
        &["https://cwe.mitre.org/data/definitions/78.html"],
    )]
}

pub(crate) fn scan(file: &ScannedFile, custom: Option<&CustomRuleSet>) -> Vec<Finding> {
    let run_builtin = file.content.contains("Command") && file.content.contains("\"-c\"");
    let language = Language::from(tree_sitter_rust::LANGUAGE);
    scan_with_optional_custom(
        file,
        &language,
        SastGrammar::Rust,
        run_builtin,
        custom,
        |root, findings| {
            walk_rust(root, file, findings, 0);
        },
    )
}

fn walk_rust(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>, depth: usize) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    if node.kind() == "call_expression" {
        check_shell_command_chain(node, file, findings);
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_rust(child, file, findings, depth + 1);
    }
}

fn is_static_rust_string(node: Node<'_>) -> bool {
    matches!(node.kind(), "string_literal" | "raw_string_literal")
}

fn unquote_rust_string<'a>(node: Node<'_>, src: &'a str) -> Option<&'a str> {
    if node.kind() != "string_literal" {
        return None;
    }
    node_text(node, src)
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
}

fn first_call_arg(call_node: Node<'_>) -> Option<Node<'_>> {
    let args = call_node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .find(|c| !matches!(c.kind(), "line_comment" | "block_comment"))
}

fn is_shell_command_new(call_node: Node<'_>, src: &str) -> bool {
    if call_node.kind() != "call_expression" {
        return false;
    }
    let Some(func) = call_node.child_by_field_name("function") else {
        return false;
    };
    let is_cmd_new = func.kind() == "scoped_identifier" && {
        let path = func
            .child_by_field_name("path")
            .map_or("", |p| node_text(p, src));
        let name = func
            .child_by_field_name("name")
            .map_or("", |n| node_text(n, src));
        name == "new" && (path == "Command" || path.ends_with("::Command"))
    };
    if !is_cmd_new {
        return false;
    }
    first_call_arg(call_node)
        .and_then(|arg| unquote_rust_string(arg, src))
        .is_some_and(|s| matches!(s, "sh" | "/bin/sh" | "bash" | "/bin/bash"))
}

fn chain_has_dash_c_and_shell_root(receiver: Node<'_>, src: &str) -> bool {
    let mut current = receiver;
    let mut saw_dash_c = false;
    let mut saw_other_arg_before_dash_c = false;

    for _ in 0..MAX_AST_DEPTH {
        if is_shell_command_new(current, src) {
            return saw_dash_c && !saw_other_arg_before_dash_c;
        }
        if current.kind() != "call_expression" {
            return false;
        }
        let Some(func) = current.child_by_field_name("function") else {
            return false;
        };
        if func.kind() != "field_expression" {
            return false;
        }
        let method = func
            .child_by_field_name("field")
            .map_or("", |f| node_text(f, src));
        if method == "arg" {
            let is_dash_c =
                first_call_arg(current).and_then(|a| unquote_rust_string(a, src)) == Some("-c");
            if is_dash_c && !saw_dash_c {
                saw_dash_c = true;
            } else if !saw_dash_c {
                saw_other_arg_before_dash_c = true;
            }
        }
        let Some(prev) = func.child_by_field_name("value") else {
            return false;
        };
        current = prev;
    }
    false
}

fn chain_starts_with_shell_new(receiver: Node<'_>, src: &str) -> bool {
    let mut current = receiver;
    for _ in 0..MAX_AST_DEPTH {
        if is_shell_command_new(current, src) {
            return true;
        }
        if current.kind() != "call_expression" {
            return false;
        }
        let Some(func) = current.child_by_field_name("function") else {
            return false;
        };
        if func.kind() != "field_expression" {
            return false;
        }
        let Some(prev) = func.child_by_field_name("value") else {
            return false;
        };
        current = prev;
    }
    false
}

fn has_dynamic_dash_c_slice(arg_node: Node<'_>, src: &str) -> bool {
    let array_node = if arg_node.kind() == "reference_expression" {
        let Some(inner) = arg_node.child_by_field_name("value") else {
            return false;
        };
        inner
    } else {
        arg_node
    };
    if array_node.kind() != "array_expression" {
        return false;
    }
    let mut cursor = array_node.walk();
    let elems: Vec<Node<'_>> = array_node
        .named_children(&mut cursor)
        .filter(|c| !matches!(c.kind(), "line_comment" | "block_comment"))
        .collect();
    let first_is_dash_c = elems.first().and_then(|n| unquote_rust_string(*n, src)) == Some("-c");
    let second_is_dynamic = elems.get(1).is_some_and(|n| !is_static_rust_string(*n));
    first_is_dash_c && second_is_dynamic
}

fn check_shell_command_chain(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    if func.kind() != "field_expression" {
        return;
    }
    let Some(receiver) = func.child_by_field_name("value") else {
        return;
    };
    let method = func
        .child_by_field_name("field")
        .map_or("", |f| node_text(f, src));
    let Some(arg) = first_call_arg(node) else {
        return;
    };

    let matched = match method {
        "arg" => !is_static_rust_string(arg) && chain_has_dash_c_and_shell_root(receiver, src),
        "args" => has_dynamic_dash_c_slice(arg, src) && chain_starts_with_shell_new(receiver, src),
        _ => false,
    };
    if matched {
        findings.push(make_finding(file, &RS_001, node, None, None, None));
    }
}
