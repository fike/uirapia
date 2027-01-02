// SPDX-License-Identifier: Apache-2.0

//! Structural `C` and `C++` `SAST` rules powered by `tree-sitter-c` and `tree-sitter-cpp`
//! (`UIRAPIA-CPP-001..005`).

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
            "execl",
            "execlp",
            "execle",
            "execv",
            "execvp",
            "execvpe",
            "execve",
            "_execl",
            "_execlp",
            "_execle",
            "_execv",
            "_execvp",
            "_execvpe",
            "_execve",
            "mktemp",
            "_mktemp",
            "tmpnam",
            "tempnam",
            "curl_easy_setopt",
            "SSL_CTX_set_verify",
            "SSL_set_verify",
            "MD5",
            "MD5_Init",
            "SHA1",
            "SHA1_Init",
            "EVP_md5",
            "EVP_sha1",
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
    remediation: "Replace with bounded alternatives (`fgets`, `snprintf`, safe C++ `std::string`, width-bounded `scanf`).",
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
    owasp: "A04:2021",
    message: "Use-after-free, double-free (`CWE-415`), or insecure temporary file creation (`mktemp`/`tmpnam`).",
    remediation: "Use RAII smart pointers (`std::unique_ptr`), null out freed C pointers, and replace `mktemp`/`tmpnam` with `mkstemp`.",
};

const CPP_005: RuleSpec = RuleSpec {
    id: "UIRAPIA-CPP-005",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 295,
    owasp: "A02:2021",
    message: "Disabled `TLS` certificate verification (`CURLOPT_SSL_VERIFYPEER=0`, `SSL_VERIFY_NONE`) or weak hash (`MD5`/`SHA-1`).",
    remediation: "Keep `libcurl` / `OpenSSL` peer and hostname verification enabled, and replace `MD5`/`SHA-1`/`EVP_md5`/`EVP_sha1` with `EVP_sha256()`.",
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
        CPP_005.to_metadata(
            &langs,
            &[
                "https://cwe.mitre.org/data/definitions/295.html",
                "https://cwe.mitre.org/data/definitions/327.html",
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
        let mut c = node.walk();
        for child in node.children(&mut c) {
            walk_c_cpp(child, file, freed_ptrs, findings, depth + 1);
        }
        freed_ptrs.clear();
        return;
    }

    match node.kind() {
        "assignment_expression" => {
            if let Some(rhs) = node.child_by_field_name("right") {
                walk_c_cpp(rhs, file, freed_ptrs, findings, depth + 1);
            }
            if let Some(lhs) = node.child_by_field_name("left") {
                if lhs.kind() == "identifier" {
                    freed_ptrs.remove(node_text(lhs, &file.content));
                } else {
                    walk_c_cpp(lhs, file, freed_ptrs, findings, depth + 1);
                }
            }
            return;
        }
        "delete_expression" => {
            let mut c = node.walk();
            for child in node.children(&mut c) {
                walk_c_cpp(child, file, freed_ptrs, findings, depth + 1);
            }
            let mut c2 = node.walk();
            if let Some(target) = node
                .named_children(&mut c2)
                .find(|n| n.kind() == "identifier")
            {
                let name = node_text(target, &file.content);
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
            return;
        }
        "pointer_expression" | "field_expression" | "subscript_expression" => {
            check_uaf_deref(node, file, freed_ptrs, findings);
        }
        "call_expression" => {
            check_call_sinks(node, file, freed_ptrs, findings);
        }
        _ => {}
    }

    let mut c = node.walk();
    for child in node.children(&mut c) {
        walk_c_cpp(child, file, freed_ptrs, findings, depth + 1);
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
                i = j + 1;
                continue;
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
            i = j.max(i + 1);
            continue;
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
    check_cpp_tls_and_hash_call(name, &args, node, file, findings);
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

fn strip_c_string_quotes(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner;
    }
    trimmed
}

fn is_null_c_expr(node: Node<'_>, src: &str) -> bool {
    let compact: String = node_text(node, src)
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    matches!(
        compact.as_str(),
        "NULL" | "nullptr" | "0" | "(void*)0" | "((void*)0)"
    )
}

fn is_shell_exec_literal(arg: Node<'_>, src: &str) -> bool {
    if !is_static_c_string(arg, 0) {
        return false;
    }
    let unquoted = strip_c_string_quotes(node_text(arg, src));
    let base = unquoted.rsplit(['/', '\\']).next().unwrap_or(unquoted);
    matches!(
        base.to_ascii_lowercase().as_str(),
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "ksh"
            | "ash"
            | "csh"
            | "tcsh"
            | "cmd"
            | "cmd.exe"
            | "powershell"
            | "powershell.exe"
            | "pwsh"
    )
}

fn is_unsafe_exec_call(name: &str, args: &[Node<'_>], src: &str) -> bool {
    let Some(exec_path) = args.first() else {
        return false;
    };
    if !is_static_c_string(*exec_path, 0) {
        return true;
    }
    if !is_shell_exec_literal(*exec_path, src) {
        return false;
    }
    if matches!(
        name,
        "execv" | "execvp" | "execvpe" | "execve" | "_execv" | "_execvp" | "_execvpe" | "_execve"
    ) {
        return args.get(1).is_some();
    }
    for arg in args.iter().skip(2) {
        if is_null_c_expr(*arg, src) {
            break;
        }
        if !is_static_c_string(*arg, 0) {
            return true;
        }
    }
    false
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
        "execl" | "execlp" | "execle" | "execv" | "execvp" | "execvpe" | "execve" | "_execl"
        | "_execlp" | "_execle" | "_execv" | "_execvp" | "_execvpe" | "_execve"
            if is_unsafe_exec_call(name, args, &file.content) =>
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

fn is_c_zero_or_false(node: Node<'_>, src: &str) -> bool {
    matches!(
        node_text(node, src).trim(),
        "0" | "0L" | "0l" | "0UL" | "false" | "NULL"
    )
}

fn check_cpp_tls_and_hash_call(
    name: &str,
    args: &[Node<'_>],
    node: Node<'_>,
    file: &ScannedFile,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    match name {
        "curl_easy_setopt" => {
            if let (Some(opt), Some(val)) = (args.get(1), args.get(2))
                && matches!(
                    node_text(*opt, src).trim(),
                    "CURLOPT_SSL_VERIFYPEER" | "CURLOPT_SSL_VERIFYHOST"
                )
                && is_c_zero_or_false(*val, src)
            {
                findings.push(make_finding(file, &CPP_005, node, None, None, None));
            }
        }
        "SSL_CTX_set_verify" | "SSL_set_verify" => {
            if let Some(mode) = args.get(1)
                && node_text(*mode, src).trim() == "SSL_VERIFY_NONE"
            {
                findings.push(make_finding(file, &CPP_005, node, None, None, None));
            }
        }
        "MD5" | "MD5_Init" | "SHA1" | "SHA1_Init" | "EVP_md5" | "EVP_sha1" => {
            findings.push(make_finding(
                file,
                &CPP_005,
                node,
                Some(Severity::Medium),
                Some(327),
                Some("Use of cryptographically weak hash function (`MD5` or `SHA-1`)."),
            ));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use uirapia_core::LineIndex;

    use super::*;

    fn scan_c(src: &str) -> Vec<Finding> {
        let file = ScannedFile {
            abs_path: PathBuf::from("sample.c"),
            rel_path: PathBuf::from("sample.c"),
            content: src.to_string(),
            line_index: LineIndex::new(src),
        };
        scan(&file, false, None)
    }

    fn scan_cpp(src: &str) -> Vec<Finding> {
        let file = ScannedFile {
            abs_path: PathBuf::from("sample.cpp"),
            rel_path: PathBuf::from("sample.cpp"),
            content: src.to_string(),
            line_index: LineIndex::new(src),
        };
        scan(&file, true, None)
    }

    #[test]
    fn assignment_and_return_sinks_fire_while_preserving_uaf_tracking() {
        let code = r"
#include <cstdio>
#include <cstdlib>
#include <cstring>
int f(char* dst, const char* src, const char* fmt, const char* cmd) {
    int rc;
    char* p;
    int n;
    rc = system(cmd);
    p = strcpy(dst, src);
    n = printf(fmt);
    (void)rc; (void)p; (void)n;
    return system(cmd);
}
int uaf_use(void) {
    int* p = (int*)malloc(sizeof(int));
    free(p);
    *p = 1;
    return *p;
}
int uaf_reassigned(void) {
    int* p = (int*)malloc(sizeof(int));
    free(p);
    p = (int*)malloc(sizeof(int));
    *p = 1;
    return *p;
}
";
        let findings = scan_c(code);
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-CPP-003")
                .count(),
            2,
            "expected system() in assignment and return, got: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "UIRAPIA-CPP-001" && f.start.line.get() == 10),
            "expected strcpy() in assignment, got: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "UIRAPIA-CPP-002" && f.start.line.get() == 11),
            "expected printf() in assignment, got: {findings:?}"
        );
        let uaf_lines: Vec<usize> = findings
            .iter()
            .filter(|f| f.rule_id == "UIRAPIA-CPP-004")
            .map(|f| f.start.line.get())
            .collect();
        assert_eq!(uaf_lines, vec![18, 19]);
    }

    #[test]
    fn scanf_suppressed_star_does_not_skip_later_unbounded_percent_s() {
        let code = r#"
#include <cstdio>
void f(const char* in, char* buf) {
    scanf("%*d %s", buf);
    sscanf(in, "%*[^:]:%s", buf);
    scanf("%*s");
    scanf("%*d %15s", buf);
}
"#;
        let lines: Vec<usize> = scan_c(code)
            .into_iter()
            .filter(|f| f.rule_id == "UIRAPIA-CPP-001")
            .map(|f| f.start.line.get())
            .collect();
        assert_eq!(lines, vec![4, 5]);
    }

    #[test]
    fn exec_family_flags_dynamic_and_shell_exec_but_allows_direct_static_binaries() {
        let bad = r#"
#include <unistd.h>
void run_bad(const char* user_cmd, char* const argv[], char* const envp[]) {
    execl("/bin/sh", "sh", "-c", user_cmd, NULL);
    execle("/bin/bash", "bash", "-c", user_cmd, NULL, envp);
    execvp(user_cmd, argv);
    execvp("/bin/sh", argv);
    execve(user_cmd, argv, envp);
    execve("/bin/sh", argv, envp);
}
"#;
        let bad_lines: Vec<usize> = scan_c(bad)
            .into_iter()
            .filter(|f| f.rule_id == "UIRAPIA-CPP-003")
            .map(|f| f.start.line.get())
            .collect();
        assert_eq!(bad_lines, vec![4, 5, 6, 7, 8, 9]);

        let safe = r#"
#include <unistd.h>
void run_safe(const char* user_dir, char* const argv[], char* const envp[]) {
    execl("/usr/bin/ls", "ls", "-la", user_dir, NULL);
    execve("/usr/bin/git", argv, envp);
    execl("/bin/sh", "sh", "-c", "echo ok", NULL);
}
"#;
        assert_eq!(scan_cpp(safe).len(), 0);
    }

    #[test]
    fn buffer_format_tmp_double_free_delete_and_branch_clearing_work() {
        let code = r#"
#include <cstdio>
#include <cstdlib>
#include <cstring>
void sinks(char* buf, const char* fmt, const char* cmd, int flag) {
    gets(buf);
    sprintf(buf, "%s", fmt);
    fprintf(stderr, fmt);
    snprintf(buf, 32, fmt);
    popen(cmd, "r");
    mktemp(buf);
    tmpnam(buf);
    scanf("%%s %s", buf);
    char* a = (char*)malloc(8);
    free(a);
    free(a);
    int* b = new int(1);
    delete b;
    delete b;
    char* c = (char*)malloc(8);
    free(c);
    char ch = c[0];
    (void)ch;
    char* d = (char*)malloc(8);
    if (flag) {
        free(d);
    }
    d[0] = 'x';
}
"#;
        let findings = scan_cpp(code);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "UIRAPIA-CPP-001" && f.cwe == uirapia_core::CweId::new(242))
        );
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-CPP-002")
                .count(),
            2
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "UIRAPIA-CPP-003" && f.start.line.get() == 10)
        );
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-CPP-004"
                    && f.cwe == uirapia_core::CweId::new(377))
                .count(),
            2
        );
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-CPP-004"
                    && f.cwe == uirapia_core::CweId::new(415))
                .count(),
            2
        );
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-CPP-004"
                    && f.cwe == uirapia_core::CweId::new(416))
                .count(),
            1
        );
    }

    #[test]
    fn cpp_005_detects_tls_bypass_and_weak_hashes_with_guards() {
        let bad = r"
void f(CURL* c, SSL_CTX* ctx, SSL* ssl, const unsigned char* d, size_t n, unsigned char* out) {
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 0);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 0l);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 0UL);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, false);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, NULL);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_set_verify(ssl, SSL_VERIFY_NONE, NULL);
    MD5(d, n, out);
    MD5_Init(NULL);
    SHA1(d, n, out);
    SHA1_Init(NULL);
    EVP_md5();
    EVP_sha1();
}
";
        let hits = scan_c(bad);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-CPP-005" && f.cwe == uirapia_core::CweId::new(295))
                .count(),
            8,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-CPP-005" && f.cwe == uirapia_core::CweId::new(327))
                .count(),
            6,
            "got: {hits:?}"
        );

        let safe = r"
void ok(CURL* c, SSL_CTX* ctx) {
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 0);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    EVP_sha256();
}
";
        assert_eq!(scan_cpp(safe).len(), 0);
    }
}
