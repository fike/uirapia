// SPDX-License-Identifier: Apache-2.0

//! Structural `C` and `C++` `SAST` rules powered by `tree-sitter-c` and `tree-sitter-cpp`
//! (`UIRAPIA-CPP-001..004`).

use std::collections::HashSet;
use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use tree_sitter::{Language, Node};
use uirapia_core::{Confidence, Finding, RuleMetadata, ScannedFile, Severity};

use crate::common::{
    MAX_AST_DEPTH, RuleSpec, build_prefilter, make_finding, node_text, scan_with_optional_custom,
};
use crate::custom_rules::{CustomRuleSet, SastGrammar};

static CPP_PREFILTER: LazyLock<Option<AhoCorasick>> = LazyLock::new(|| {
    build_prefilter(
        &[
            "delete",
            "free",
            "gets",
            "_gets",
            "strcpy",
            "wcscpy",
            "strcat",
            "wcscat",
            "sprintf",
            "vsprintf",
            "scanf",
            "fscanf",
            "sscanf",
            "printf",
            "vprintf",
            "fprintf",
            "vfprintf",
            "syslog",
            "snprintf",
            "vsnprintf",
            "system",
            "_wsystem",
            "popen",
            "_popen",
            "mktemp",
            "_mktemp",
            "tmpnam",
            "tempnam",
        ],
        false,
    )
});

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn cpp_has_candidate_sink(content: &str, is_cpp: bool) -> bool {
    let Some(matcher) = CPP_PREFILTER.as_ref() else {
        return true;
    };
    let bytes = content.as_bytes();
    for mat in matcher.find_iter(content) {
        let start = mat.start();
        let end = mat.end();
        if start > 0 && bytes.get(start - 1).is_some_and(|&b| is_ident_byte(b)) {
            continue;
        }
        if bytes.get(end).is_some_and(|&b| is_ident_byte(b)) {
            continue;
        }
        if mat.pattern().as_usize() == 0 {
            if is_cpp {
                return true;
            }
            continue;
        }
        let mut i = end;
        while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        if matches!(bytes.get(i), Some(b'(' | b')' | b'/' | b'\\')) {
            return true;
        }
    }
    false
}

const CPP_001: RuleSpec = RuleSpec {
    id: "UIRAPIA-CPP-001",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 120,
    owasp: "A03:2021",
    message: "Unbounded buffer copy or formatted write (`gets`, `strcpy`, `strcat`, `sprintf`, unbounded `scanf %s`).",
    remediation: "Replace with bounded alternatives (`fgets`, `snprintf`, `strncpy`/safe C++ `std::string`, width-bounded `scanf`).",
};

const CPP_002: RuleSpec = RuleSpec {
    id: "UIRAPIA-CPP-002",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 134,
    owasp: "A03:2021",
    message: "Non-literal format string passed to `printf`/`fprintf`/`snprintf`/`syslog` enables format-string exploitation.",
    remediation: "Always pass a compile-time constant format string (e.g., `printf(\"%s\", untrusted)`).",
};

const CPP_003: RuleSpec = RuleSpec {
    id: "UIRAPIA-CPP-003",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 78,
    owasp: "A03:2021",
    message: "Dynamic command string passed to `system()`, `popen()`, or shell `exec*()`.",
    remediation: "Use `execve`/`posix_spawn` with an explicit argument array and avoid shell interpretation.",
};

const CPP_004: RuleSpec = RuleSpec {
    id: "UIRAPIA-CPP-004",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 416,
    owasp: "A06:2021",
    message: "Use-after-free, double-free (`CWE-415`), or insecure temporary file creation (`mktemp`/`tmpnam`).",
    remediation: "Use RAII smart pointers (`std::unique_ptr`), null out freed C pointers, and replace `mktemp`/`tmpnam` with `mkstemp`.",
};

pub(crate) fn rules() -> Vec<RuleMetadata> {
    let langs = ["c", "cpp"];
    vec![
        CPP_001.to_metadata(
            &langs,
            &[
                "https://cwe.mitre.org/data/definitions/120.html",
                "https://cwe.mitre.org/data/definitions/242.html",
            ],
        ),
        CPP_002.to_metadata(&langs, &["https://cwe.mitre.org/data/definitions/134.html"]),
        CPP_003.to_metadata(&langs, &["https://cwe.mitre.org/data/definitions/78.html"]),
        CPP_004.to_metadata(
            &langs,
            &[
                "https://cwe.mitre.org/data/definitions/416.html",
                "https://cwe.mitre.org/data/definitions/415.html",
                "https://cwe.mitre.org/data/definitions/377.html",
            ],
        ),
    ]
}

pub(crate) fn scan(
    file: &ScannedFile,
    is_cpp: bool,
    custom: Option<&CustomRuleSet>,
) -> Vec<Finding> {
    let run_builtin = cpp_has_candidate_sink(&file.content, is_cpp);
    let (language, grammar) = if is_cpp {
        (Language::from(tree_sitter_cpp::LANGUAGE), SastGrammar::Cpp)
    } else {
        (Language::from(tree_sitter_c::LANGUAGE), SastGrammar::C)
    };
    scan_with_optional_custom(
        file,
        &language,
        grammar,
        run_builtin,
        custom,
        |root, findings| {
            let mut freed_ptrs = HashSet::new();
            walk_c_cpp(root, file, &mut freed_ptrs, findings, 0);
        },
    )
}

fn walk_c_cpp(
    node: Node<'_>,
    file: &ScannedFile,
    freed_ptrs: &mut HashSet<String>,
    findings: &mut Vec<Finding>,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }

    if node.kind() == "function_definition" {
        let mut local_freed = HashSet::new();
        let mut c = node.walk();
        for child in node.children(&mut c) {
            walk_c_cpp(child, file, &mut local_freed, findings, depth + 1);
        }
        return;
    }

    // Clear linear freed-pointer state across control-flow branches/loops/returns to prevent false positives.
    if matches!(
        node.kind(),
        "if_statement"
            | "switch_statement"
            | "for_statement"
            | "for_range_loop"
            | "while_statement"
            | "do_statement"
            | "goto_statement"
    ) {
        let mut c = node.walk();
        for child in node.children(&mut c) {
            let mut branch_freed = freed_ptrs.clone();
            walk_c_cpp(child, file, &mut branch_freed, findings, depth + 1);
        }
        freed_ptrs.clear();
        return;
    }
    if node.kind() == "return_statement" {
        check_uaf_in_subtree(node, file, freed_ptrs, findings, 0);
        freed_ptrs.clear();
        return;
    }

    if handle_lifetime_statements(node, file, freed_ptrs, findings) {
        return;
    }

    if node.kind() == "call_expression" {
        check_call_sinks(node, file, freed_ptrs, findings);
    }

    let mut c = node.walk();
    for child in node.children(&mut c) {
        walk_c_cpp(child, file, freed_ptrs, findings, depth + 1);
    }
}

fn handle_lifetime_statements(
    node: Node<'_>,
    file: &ScannedFile,
    freed_ptrs: &mut HashSet<String>,
    findings: &mut Vec<Finding>,
) -> bool {
    let src = &file.content;
    match node.kind() {
        "assignment_expression" => {
            if let Some(rhs) = node.child_by_field_name("right") {
                check_uaf_in_subtree(rhs, file, freed_ptrs, findings, 0);
            }
            if let Some(lhs) = node.child_by_field_name("left") {
                if lhs.kind() == "identifier" {
                    freed_ptrs.remove(node_text(lhs, src));
                } else {
                    check_uaf_in_subtree(lhs, file, freed_ptrs, findings, 0);
                }
            }
            true
        }
        "delete_expression" => {
            let mut c = node.walk();
            if let Some(target) = node
                .named_children(&mut c)
                .find(|n| n.kind() == "identifier")
            {
                let name = node_text(target, src);
                if !freed_ptrs.insert(name.to_string()) {
                    findings.push(make_finding(
                        file,
                        &CPP_004,
                        node,
                        Some(Severity::High),
                        Some(415),
                        Some("Double `delete` of already freed pointer."),
                    ));
                }
            }
            true
        }
        "pointer_expression" | "field_expression" | "subscript_expression" => {
            check_uaf_deref(node, file, freed_ptrs, findings);
            false
        }
        _ => false,
    }
}

fn check_uaf_deref(
    node: Node<'_>,
    file: &ScannedFile,
    freed_ptrs: &HashSet<String>,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let base_opt = match node.kind() {
        "pointer_expression" => {
            let txt = node_text(node, src).trim_start();
            if !txt.starts_with('*') {
                return;
            }
            node.child_by_field_name("argument")
        }
        "field_expression" => {
            if !node_text(node, src).contains("->") {
                return;
            }
            node.child_by_field_name("argument")
        }
        "subscript_expression" => node.child_by_field_name("argument"),
        _ => None,
    };
    if let Some(base) = base_opt
        && base.kind() == "identifier"
        && freed_ptrs.contains(node_text(base, src))
    {
        findings.push(make_finding(
            file,
            &CPP_004,
            node,
            Some(Severity::High),
            Some(416),
            Some("Pointer dereferenced after `free()` / `delete` (Use-After-Free)."),
        ));
    }
}

fn check_uaf_in_subtree(
    node: Node<'_>,
    file: &ScannedFile,
    freed_ptrs: &HashSet<String>,
    findings: &mut Vec<Finding>,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH || freed_ptrs.is_empty() {
        return;
    }
    if matches!(
        node.kind(),
        "pointer_expression" | "field_expression" | "subscript_expression"
    ) {
        check_uaf_deref(node, file, freed_ptrs, findings);
    }
    let mut c = node.walk();
    for child in node.children(&mut c) {
        check_uaf_in_subtree(child, file, freed_ptrs, findings, depth + 1);
    }
}

fn callee_base_name<'a>(fn_node: Node<'_>, src: &'a str) -> &'a str {
    let raw = node_text(fn_node, src).trim();
    let after_ns = raw.rsplit("::").next().unwrap_or(raw);
    after_ns
        .rsplit(['.', '>'])
        .next()
        .unwrap_or(after_ns)
        .trim()
}

fn call_args(node: Node<'_>) -> Vec<Node<'_>> {
    let Some(args) = node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut c = args.walk();
    args.named_children(&mut c)
        .filter(|n| !n.kind().contains("comment"))
        .collect()
}

fn is_static_c_string(node: Node<'_>, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    match node.kind() {
        "string_literal" | "concatenated_string" | "raw_string_literal" => true,
        "parenthesized_expression" => {
            let mut c = node.walk();
            node.named_children(&mut c)
                .all(|ch| is_static_c_string(ch, depth + 1))
        }
        _ => false,
    }
}

fn has_unbounded_percent_s(fmt_lit: &str) -> bool {
    let bytes = fmt_lit.as_bytes();
    let mut i = 0usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            if bytes.get(i + 1) == Some(&b'%') {
                i += 2;
                continue;
            }
            let mut j = i + 1;
            if bytes.get(j) == Some(&b'*') {
                return false;
            }
            let mut has_width = false;
            while let Some(&d) = bytes.get(j) {
                if d.is_ascii_digit() {
                    has_width = true;
                    j += 1;
                } else {
                    break;
                }
            }
            if matches!(bytes.get(j), Some(b'l' | b'h')) {
                j += 1;
            }
            if bytes.get(j) == Some(&b's') && !has_width {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn check_call_sinks(
    node: Node<'_>,
    file: &ScannedFile,
    freed_ptrs: &mut HashSet<String>,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(fn_node) = node.child_by_field_name("function") else {
        return;
    };
    let name = callee_base_name(fn_node, src);
    let args = call_args(node);

    if name == "free" {
        if let Some(first) = args.first()
            && first.kind() == "identifier"
        {
            let ptr_name = node_text(*first, src);
            if !freed_ptrs.insert(ptr_name.to_string()) {
                findings.push(make_finding(
                    file,
                    &CPP_004,
                    node,
                    Some(Severity::High),
                    Some(415),
                    Some("Double `free()` of already freed pointer."),
                ));
            }
        }
        return;
    }

    check_buffer_and_format_calls(name, &args, node, file, findings);
    check_cmd_and_tmp_calls(name, &args, node, file, findings);
}

fn check_buffer_and_format_calls(
    name: &str,
    args: &[Node<'_>],
    node: Node<'_>,
    file: &ScannedFile,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    match name {
        "gets" | "_gets" => {
            findings.push(make_finding(
                file,
                &CPP_001,
                node,
                Some(Severity::Critical),
                Some(242),
                Some(
                    "`gets()` performs unbounded stdin reads with guaranteed buffer overflow risk.",
                ),
            ));
        }
        "strcpy" | "wcscpy" | "strcat" | "wcscat"
            if args.get(1).is_some_and(|s| !is_static_c_string(*s, 0)) =>
        {
            findings.push(make_finding(file, &CPP_001, node, None, None, None));
        }
        "sprintf" | "vsprintf" => {
            findings.push(make_finding(file, &CPP_001, node, None, None, None));
        }
        "scanf" | "fscanf" | "sscanf" => {
            let fmt_idx = usize::from(name != "scanf");
            if let Some(fmt_arg) = args.get(fmt_idx)
                && has_unbounded_percent_s(node_text(*fmt_arg, src))
            {
                findings.push(make_finding(file, &CPP_001, node, None, None, None));
            }
        }
        "printf" | "vprintf" if args.first().is_some_and(|f| !is_static_c_string(*f, 0)) => {
            findings.push(make_finding(file, &CPP_002, node, None, None, None));
        }
        "fprintf" | "vfprintf" | "syslog"
            if args.get(1).is_some_and(|f| !is_static_c_string(*f, 0)) =>
        {
            findings.push(make_finding(file, &CPP_002, node, None, None, None));
        }
        "snprintf" | "vsnprintf" if args.get(2).is_some_and(|f| !is_static_c_string(*f, 0)) => {
            findings.push(make_finding(file, &CPP_002, node, None, None, None));
        }
        _ => {}
    }
}

fn check_cmd_and_tmp_calls(
    name: &str,
    args: &[Node<'_>],
    node: Node<'_>,
    file: &ScannedFile,
    findings: &mut Vec<Finding>,
) {
    match name {
        "system" | "_wsystem" | "popen" | "_popen"
            if args.first().is_some_and(|c| !is_static_c_string(*c, 0)) =>
        {
            findings.push(make_finding(file, &CPP_003, node, None, None, None));
        }
        "mktemp" | "_mktemp" | "tmpnam" | "tempnam" => {
            findings.push(make_finding(
                file,
                &CPP_004,
                node,
                Some(Severity::Medium),
                Some(377),
                Some("Insecure temporary file function (`mktemp`/`tmpnam`) vulnerable to symlink race conditions."),
            ));
        }
        _ => {}
    }
}
