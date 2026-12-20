// SPDX-License-Identifier: Apache-2.0

//! Structural `Tree-sitter` SAST rules for `Rust` (`.rs`).

use std::path::{Component, Path};
use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use tree_sitter::{Language, Node};
use uirapia_core::{Confidence, Finding, RuleMetadata, ScannedFile, Severity};

use crate::common::{
    MAX_AST_DEPTH, RuleSpec, build_prefilter, make_finding, node_text, prefilter_matches,
    scan_with_optional_custom,
};
use crate::custom_rules::{CustomRuleSet, SastGrammar};

static RUST_PREFILTER: LazyLock<Option<AhoCorasick>> = LazyLock::new(|| {
    build_prefilter(
        &[
            "Command",
            "danger_accept_invalid_certs",
            "danger_accept_invalid_hostnames",
            "SslVerifyMode",
            "ssl_verify_peer",
            "ssl_verify_host",
        ],
        false,
    )
});

const RS_001: RuleSpec = RuleSpec {
    id: "UIRAPIA-RS-001",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 78,
    owasp: "A03:2021",
    message: "`Command::new(\"sh\" | \"bash\")` chained with `-c` and a non-literal command string.",
    remediation: "Invoke the target binary directly via `Command::new(program).args([...])` without a shell.",
};

const RS_002: RuleSpec = RuleSpec {
    id: "UIRAPIA-RS-002",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 295,
    owasp: "A07:2021",
    message: "`TLS` certificate or hostname verification disabled in Rust HTTP/TLS client.",
    remediation: "Remove `danger_accept_invalid_certs(true)`, `danger_accept_invalid_hostnames(true)`, `SslVerifyMode::NONE`, or `ssl_verify_peer(false)` / `ssl_verify_host(false)` and configure a trusted CA bundle instead.",
};

pub(crate) fn rules() -> Vec<RuleMetadata> {
    vec![
        RS_001.to_metadata(
            &["rust"],
            &["https://cwe.mitre.org/data/definitions/78.html"],
        ),
        RS_002.to_metadata(
            &["rust"],
            &[
                "https://cwe.mitre.org/data/definitions/295.html",
                "https://docs.rs/reqwest/latest/reqwest/struct.ClientBuilder.html#method.danger_accept_invalid_certs",
            ],
        ),
    ]
}

pub(crate) fn scan(file: &ScannedFile, custom: Option<&CustomRuleSet>) -> Vec<Finding> {
    let run_builtin = prefilter_matches(RUST_PREFILTER.as_ref(), &file.content);
    let language = Language::from(tree_sitter_rust::LANGUAGE);
    scan_with_optional_custom(
        file,
        &language,
        SastGrammar::Rust,
        run_builtin,
        custom,
        |root, findings| {
            let file_is_test = is_test_or_fuzz_path(&file.rel_path)
                || container_has_inner_test_attribute(root, &file.content);
            walk_rust(root, file, findings, file_is_test, 0);
        },
    )
}

fn walk_rust(
    node: Node<'_>,
    file: &ScannedFile,
    findings: &mut Vec<Finding>,
    in_test_ctx: bool,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    if node.kind() == "call_expression" {
        check_shell_command_chain(node, file, findings);
        if !in_test_ctx {
            check_tls_bypass(node, file, findings);
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        let child_in_test = in_test_ctx
            || has_test_outer_attribute(child, &file.content)
            || (matches!(child.kind(), "declaration_list" | "block")
                && container_has_inner_test_attribute(child, &file.content));
        walk_rust(child, file, findings, child_in_test, depth + 1);
    }
}

fn is_test_or_fuzz_path(path: &Path) -> bool {
    for component in path.components() {
        if let Component::Normal(os_str) = component
            && let Some(segment) = os_str.to_str()
            && (segment.eq_ignore_ascii_case("tests")
                || segment.eq_ignore_ascii_case("benches")
                || segment.eq_ignore_ascii_case("fuzz")
                || segment.eq_ignore_ascii_case("fuzz_targets"))
        {
            return true;
        }
    }
    path.file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|stem| {
            let lower = stem.to_ascii_lowercase();
            lower.ends_with("_test") || lower.ends_with("_tests")
        })
}

fn has_test_outer_attribute(node: Node<'_>, src: &str) -> bool {
    let mut sib = node.prev_named_sibling();
    for _ in 0..MAX_AST_DEPTH {
        let Some(prev) = sib else {
            break;
        };
        match prev.kind() {
            "line_comment" | "block_comment" => {}
            "attribute_item" => {
                if is_test_attribute_item(prev, src) {
                    return true;
                }
            }
            _ => break,
        }
        sib = prev.prev_named_sibling();
    }
    false
}

fn container_has_inner_test_attribute(node: Node<'_>, src: &str) -> bool {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "inner_attribute_item" && is_test_attribute_item(child, src) {
            return true;
        }
    }
    false
}

fn is_test_attribute_item(attr_item: Node<'_>, src: &str) -> bool {
    let mut item_cursor = attr_item.walk();
    let Some(attr) = attr_item
        .named_children(&mut item_cursor)
        .find(|c| c.kind() == "attribute")
    else {
        return false;
    };
    let mut attr_cursor = attr.walk();
    let Some(path_node) = attr
        .named_children(&mut attr_cursor)
        .find(|c| matches!(c.kind(), "identifier" | "scoped_identifier"))
    else {
        return false;
    };
    let path_text = node_text(path_node, src);
    if matches!(path_text, "test" | "rstest" | "bench")
        || path_text.ends_with("::test")
        || path_text.ends_with("::rstest")
        || path_text.ends_with("::bench")
    {
        return true;
    }
    if matches!(path_text, "cfg" | "cfg_attr")
        && let Some(args) = attr.child_by_field_name("arguments")
    {
        return token_tree_enables_test(args, src, path_text == "cfg_attr", 0);
    }
    false
}

fn token_tree_enables_test(tt: Node<'_>, src: &str, stop_at_comma: bool, depth: usize) -> bool {
    if depth > 16 {
        return false;
    }
    let mut cursor = tt.walk();
    let mut prev_was_not = false;
    for child in tt.children(&mut cursor) {
        if stop_at_comma && child.kind() == "," {
            break;
        }
        match child.kind() {
            "identifier" => {
                let text = node_text(child, src);
                if text == "test" {
                    return true;
                }
                prev_was_not = text == "not";
            }
            "token_tree" => {
                if !prev_was_not && token_tree_enables_test(child, src, false, depth + 1) {
                    return true;
                }
                prev_was_not = false;
            }
            "(" | ")" | "line_comment" | "block_comment" => {}
            _ => {
                prev_was_not = false;
            }
        }
    }
    false
}

fn unwrap_parens(mut node: Node<'_>) -> Node<'_> {
    for _ in 0..MAX_AST_DEPTH {
        if node.kind() != "parenthesized_expression" {
            break;
        }
        let mut cursor = node.walk();
        let next = node
            .named_children(&mut cursor)
            .find(|c| !matches!(c.kind(), "line_comment" | "block_comment"));
        let Some(inner) = next else {
            break;
        };
        node = inner;
    }
    node
}

fn unwrap_generic_function(node: Node<'_>) -> Node<'_> {
    if node.kind() == "generic_function" {
        node.child_by_field_name("function").unwrap_or(node)
    } else {
        node
    }
}

fn is_bool_literal(node: Node<'_>, src: &str, expected: bool) -> bool {
    node.kind() == "boolean_literal"
        && node_text(node, src) == if expected { "true" } else { "false" }
}

fn is_ssl_verify_mode_none(node: Node<'_>, src: &str) -> bool {
    if node.kind() != "scoped_identifier" {
        return false;
    }
    let name = node
        .child_by_field_name("name")
        .map_or("", |n| node_text(n, src));
    let path = node
        .child_by_field_name("path")
        .map_or("", |p| node_text(p, src));
    name == "NONE" && (path == "SslVerifyMode" || path.ends_with("::SslVerifyMode"))
}

fn check_tls_bypass(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let Some(raw_func) = node.child_by_field_name("function") else {
        return;
    };
    let func = unwrap_generic_function(raw_func);
    if func.kind() != "field_expression" {
        return;
    }
    let Some(field_node) = func.child_by_field_name("field") else {
        return;
    };
    let method = node_text(field_node, src);
    let Some(first_arg) = first_call_arg(node) else {
        return;
    };
    let arg = unwrap_parens(first_arg);

    let msg = match method {
        "danger_accept_invalid_certs" if is_bool_literal(arg, src, true) => {
            "`TLS` certificate verification disabled via `.danger_accept_invalid_certs(true)`."
        }
        "danger_accept_invalid_hostnames" if is_bool_literal(arg, src, true) => {
            "`TLS` hostname verification disabled via `.danger_accept_invalid_hostnames(true)`."
        }
        "set_verify" if is_ssl_verify_mode_none(arg, src) => {
            "`OpenSSL` TLS peer verification disabled via `.set_verify(SslVerifyMode::NONE)`."
        }
        "ssl_verify_peer" if is_bool_literal(arg, src, false) => {
            "`curl` TLS peer certificate verification disabled via `.ssl_verify_peer(false)`."
        }
        "ssl_verify_host" if is_bool_literal(arg, src, false) => {
            "`curl` TLS hostname verification disabled via `.ssl_verify_host(false)`."
        }
        _ => return,
    };

    findings.push(make_finding(
        file,
        &RS_002,
        field_node,
        None,
        None,
        Some(msg),
    ));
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
