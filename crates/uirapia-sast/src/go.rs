// SPDX-License-Identifier: Apache-2.0

//! Structural `Tree-sitter` SAST rules for `Go` (`.go`).

use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use tree_sitter::{Language, Node};
use uirapia_core::{Confidence, Finding, RuleMetadata, ScannedFile, Severity};

use crate::common::{
    MAX_AST_DEPTH, RuleSpec, build_prefilter, make_finding, node_text, prefilter_matches,
    scan_with_optional_custom,
};
use crate::custom_rules::{CustomRuleSet, SastGrammar};

static GO_PREFILTER: LazyLock<Option<AhoCorasick>> = LazyLock::new(|| {
    build_prefilter(
        &[
            "Command",
            "InsecureSkipVerify",
            "md5",
            "sha1",
            "MD5",
            "SHA1",
        ],
        false,
    )
});

const GO_001: RuleSpec = RuleSpec {
    id: "UIRAPIA-GO-001",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 78,
    owasp: "A03:2021",
    message: "`exec.Command` invokes `sh -c` / `bash -c` with a dynamic command string.",
    remediation: "Invoke the target binary directly with discrete arguments (`exec.Command(\"bin\", arg1, arg2)`).",
};

const GO_002: RuleSpec = RuleSpec {
    id: "UIRAPIA-GO-002",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 295,
    owasp: "A02:2021",
    message: "`TLS` certificate verification disabled via `InsecureSkipVerify: true`.",
    remediation: "Remove `InsecureSkipVerify: true` and configure a trusted `RootCAs` `x509.CertPool`.",
};

const GO_003: RuleSpec = RuleSpec {
    id: "UIRAPIA-GO-003",
    severity: Severity::Medium,
    confidence: Confidence::High,
    cwe: 327,
    owasp: "A02:2021",
    message: "Use of cryptographically weak hash function (`MD5` or `SHA-1`).",
    remediation: "Replace `crypto/md5` and `crypto/sha1` with `crypto/sha256` or `crypto/sha512`.",
};

pub(crate) fn rules() -> Vec<RuleMetadata> {
    vec![
        GO_001.to_metadata(
            &["go"],
            &[
                "https://cwe.mitre.org/data/definitions/78.html",
                "https://pkg.go.dev/os/exec#Command",
            ],
        ),
        GO_002.to_metadata(
            &["go"],
            &[
                "https://cwe.mitre.org/data/definitions/295.html",
                "https://pkg.go.dev/crypto/tls#Config",
            ],
        ),
        GO_003.to_metadata(
            &["go"],
            &[
                "https://cwe.mitre.org/data/definitions/327.html",
                "https://pkg.go.dev/crypto/sha256",
            ],
        ),
    ]
}

pub(crate) fn scan(file: &ScannedFile, custom: Option<&CustomRuleSet>) -> Vec<Finding> {
    let run_builtin = prefilter_matches(GO_PREFILTER.as_ref(), &file.content);
    let language = Language::from(tree_sitter_go::LANGUAGE);
    scan_with_optional_custom(
        file,
        &language,
        SastGrammar::Go,
        run_builtin,
        custom,
        |root, findings| {
            walk_go(root, file, findings, 0);
        },
    )
}

fn walk_go(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>, depth: usize) {
    if depth > MAX_AST_DEPTH {
        return;
    }

    match node.kind() {
        "call_expression" => {
            check_exec_command(node, file, findings);
            check_weak_hash(node, file, findings);
        }
        "keyed_element" => check_tls_keyed_element(node, file, findings),
        "assignment_statement" => check_tls_assignment(node, file, findings),
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_go(child, file, findings, depth + 1);
    }
}

fn is_static_go_string(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "interpreted_string_literal" | "raw_string_literal"
    )
}

fn unquote_go_string<'a>(node: Node<'_>, src: &'a str) -> Option<&'a str> {
    if !is_static_go_string(node) {
        return None;
    }
    let raw = node_text(node, src);
    raw.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| raw.strip_prefix('`').and_then(|s| s.strip_suffix('`')))
}

fn check_exec_command(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    if func.kind() != "selector_expression" {
        return;
    }
    let operand = func
        .child_by_field_name("operand")
        .map_or("", |n| node_text(n, src));
    let field = func
        .child_by_field_name("field")
        .map_or("", |n| node_text(n, src));
    if operand != "exec" || !matches!(field, "Command" | "CommandContext") {
        return;
    }
    let Some(args_node) = node.child_by_field_name("arguments") else {
        return;
    };
    let mut cursor = args_node.walk();
    let args: Vec<Node<'_>> = args_node
        .named_children(&mut cursor)
        .filter(|c| c.kind() != "comment")
        .collect();

    let offset = usize::from(field == "CommandContext");
    let Some(shell_node) = args.get(offset) else {
        return;
    };
    let Some(flag_node) = args.get(offset + 1) else {
        return;
    };
    let Some(cmd_node) = args.get(offset + 2) else {
        return;
    };

    let is_shell = unquote_go_string(*shell_node, src)
        .is_some_and(|s| matches!(s, "sh" | "/bin/sh" | "bash" | "/bin/bash"));
    let is_dash_c = unquote_go_string(*flag_node, src) == Some("-c");

    if is_shell && is_dash_c && !is_static_go_string(*cmd_node) {
        findings.push(make_finding(file, &GO_001, node, None, None, None));
    }
}

fn check_tls_keyed_element(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let mut cursor = node.walk();
    let mut named = node
        .named_children(&mut cursor)
        .filter(|c| c.kind() != "comment");
    let Some(key_node) = named.next() else {
        return;
    };
    let Some(val_node) = named.next() else {
        return;
    };
    if node_text(key_node, src).trim() == "InsecureSkipVerify"
        && node_text(val_node, src).trim() == "true"
    {
        findings.push(make_finding(file, &GO_002, node, None, None, None));
    }
}

fn check_tls_assignment(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let Some(left) = node.child_by_field_name("left") else {
        return;
    };
    let Some(right) = node.child_by_field_name("right") else {
        return;
    };
    if node_text(left, src).trim().ends_with(".InsecureSkipVerify")
        && node_text(right, src).trim() == "true"
    {
        findings.push(make_finding(file, &GO_002, node, None, None, None));
    }
}

fn check_weak_hash(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    if func.kind() != "selector_expression" {
        return;
    }
    let Some(operand_node) = func.child_by_field_name("operand") else {
        return;
    };
    let operand = node_text(operand_node, src);
    let field = func
        .child_by_field_name("field")
        .map_or("", |n| node_text(n, src));
    let is_direct_weak = matches!(operand, "md5" | "sha1") && matches!(field, "New" | "Sum");
    let is_crypto_enum_weak = field == "New"
        && operand_node.kind() == "selector_expression"
        && operand_node
            .child_by_field_name("operand")
            .is_some_and(|op| node_text(op, src) == "crypto")
        && operand_node
            .child_by_field_name("field")
            .is_some_and(|f| matches!(node_text(f, src), "MD5" | "SHA1"));
    if is_direct_weak || is_crypto_enum_weak {
        findings.push(make_finding(file, &GO_003, node, None, None, None));
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use uirapia_core::LineIndex;

    use super::*;

    fn scan_go(src: &str) -> Vec<Finding> {
        let file = ScannedFile {
            abs_path: PathBuf::from("main.go"),
            rel_path: PathBuf::from("main.go"),
            content: src.to_string(),
            line_index: LineIndex::new(src),
        };
        scan(&file, None)
    }

    #[test]
    fn crypto_md5_and_sha1_uppercase_new_detected_and_sha256_clean() {
        let bad = r#"
package main
import (
    "context"
    "crypto"
    "crypto/sha1"
    "crypto/tls"
    "os/exec"
)
func vuln(ctx context.Context, cmd string, data []byte, cfg *tls.Config) {
    _ = crypto.MD5.New()
    _ = crypto.SHA1.New()
    _ = sha1.Sum(data)
    _ = exec.CommandContext(ctx, "bash", "-c", cmd)
    cfg.InsecureSkipVerify = true
}
"#;
        let hits = scan_go(bad);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-GO-003")
                .count(),
            3,
            "expected 3 GO-003 hits, got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-GO-001")
                .count(),
            1,
            "expected 1 GO-001 hit, got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-GO-002")
                .count(),
            1,
            "expected 1 GO-002 hit, got: {hits:?}"
        );

        let safe = r#"
package main
import (
    "context"
    "crypto"
    "os/exec"
)
func safe(ctx context.Context) {
    _ = crypto.SHA256.New()
    _ = crypto.SHA512.New()
    _ = exec.CommandContext(ctx, "sh", "-c", "echo ok")
}
"#;
        let safe_hits = scan_go(safe);
        assert_eq!(safe_hits.len(), 0, "unexpected FPs: {safe_hits:?}");
    }
}
