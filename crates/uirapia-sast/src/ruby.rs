// SPDX-License-Identifier: Apache-2.0

//! Structural `Ruby` and `Ruby on Rails` `SAST` rules powered by `tree-sitter-ruby`
//! (`UIRAPIA-RB-001..005`).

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
            "Psych",
            "html_safe",
            "raw",
            "skip_before_action",
            "skip_forgery_protection",
            "verify_mode",
            "VERIFY_NONE",
            "MD5",
            "SHA1",
            "Digest",
            "HMAC",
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

const RB_005: RuleSpec = RuleSpec {
    id: "UIRAPIA-RB-005",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 295,
    owasp: "A02:2021",
    message: "Disabled `TLS` certificate verification (`VERIFY_NONE`) or weak hash (`MD5`/`SHA-1`).",
    remediation: "Use `OpenSSL::SSL::VERIFY_PEER` with a trusted CA store, and replace `MD5`/`SHA-1` digests with `SHA256`.",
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
        RB_005.to_metadata(
            &langs,
            &[
                "https://cwe.mitre.org/data/definitions/295.html",
                "https://cwe.mitre.org/data/definitions/327.html",
            ],
        ),
    ]
}

#[derive(Default, Clone)]
struct RubyScope {
    tainted: HashSet<String>,
    static_str_vars: HashSet<String>,
    safe_html_vars: HashSet<String>,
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
            let mut scope = RubyScope::default();
            walk_ruby(root, file, &mut scope, findings, 0);
        },
    )
}

fn walk_ruby(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &mut RubyScope,
    findings: &mut Vec<Finding>,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }

    if matches!(node.kind(), "method" | "singleton_method") {
        let mut method_scope = RubyScope::default();
        let mut c = node.walk();
        for child in node.children(&mut c) {
            walk_ruby(child, file, &mut method_scope, findings, depth + 1);
        }
        return;
    }

    record_ruby_taint(node, &file.content, scope);

    match node.kind() {
        "subshell" => {
            if contains_interpolation(node, 0) {
                findings.push(make_finding(file, &RB_001, node, None, None, None));
            }
        }
        "assignment" => check_ruby_tls_assignment(node, file, findings),
        "pair" => check_ruby_tls_pair(node, file, findings),
        "call" => {
            check_ruby_call(node, file, scope, findings);
            check_ruby_weak_hash_call(node, file, findings);
        }
        "identifier"
            if node_text(node, &file.content) == "skip_forgery_protection"
                && node
                    .parent()
                    .is_some_and(|p| matches!(p.kind(), "body_statement" | "program")) =>
        {
            findings.push(make_finding(
                file,
                &RB_004,
                node,
                Some(Severity::Medium),
                Some(352),
                Some("`Rails` CSRF token verification explicitly skipped on controller actions."),
            ));
        }
        _ => {}
    }

    let mut c = node.walk();
    for child in node.children(&mut c) {
        walk_ruby(child, file, scope, findings, depth + 1);
    }
}

fn record_ruby_taint(node: Node<'_>, src: &str, scope: &mut RubyScope) {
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
    if node.kind() == "operator_assignment" {
        if !is_all_static_ruby_strings(rhs, src, 0)
            || is_dynamic_ruby_expr(rhs, src, &scope.tainted, 0)
        {
            scope.tainted.insert(name.to_string());
            scope.static_str_vars.remove(name);
            scope.safe_html_vars.remove(name);
        }
        return;
    }
    if is_dynamic_ruby_expr(rhs, src, &scope.tainted, 0) {
        scope.tainted.insert(name.to_string());
        scope.static_str_vars.remove(name);
        scope.safe_html_vars.remove(name);
        return;
    }
    scope.tainted.remove(name);
    if is_all_static_ruby_strings(rhs, src, 0) {
        scope.static_str_vars.insert(name.to_string());
        scope.safe_html_vars.insert(name.to_string());
    } else if is_rails_escaped_call(rhs, src) {
        scope.static_str_vars.remove(name);
        scope.safe_html_vars.insert(name.to_string());
    } else {
        scope.static_str_vars.remove(name);
        scope.safe_html_vars.remove(name);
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

fn is_all_static_ruby_strings(node: Node<'_>, src: &str, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    if is_static_ruby_str(node, depth) {
        return true;
    }
    match node.kind() {
        "parenthesized_statements" => {
            let mut c = node.walk();
            node.named_children(&mut c)
                .all(|ch| is_all_static_ruby_strings(ch, src, depth + 1))
        }
        "binary" => {
            let op = node
                .child_by_field_name("operator")
                .map_or("", |o| node_text(o, src));
            if op == "+"
                && let (Some(l), Some(r)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                )
            {
                return is_all_static_ruby_strings(l, src, depth + 1)
                    && is_all_static_ruby_strings(r, src, depth + 1);
            }
            false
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
    if depth > MAX_AST_DEPTH || is_all_static_ruby_strings(node, src, depth) {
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
                return !(is_all_static_ruby_strings(l, src, depth + 1)
                    && is_all_static_ruby_strings(r, src, depth + 1));
            }
            false
        }
        "identifier" => tainted.contains(node_text(node, src)),
        "element_reference" | "call" => {
            let m = node
                .child_by_field_name("method")
                .map_or("", |n| node_text(n, src));
            if matches!(
                m,
                "to_i" | "to_f" | "present?" | "blank?" | "nil?" | "empty?"
            ) {
                return false;
            }
            if is_params_or_cookies_access(node, src) {
                return true;
            }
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
    scope: &RubyScope,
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

    if check_ruby_cmd_exec(method, receiver, &args, node, file, scope, findings) {
        return;
    }
    if check_ruby_sql_call(method, &args, node, file, &scope.tainted, findings) {
        return;
    }
    if check_ruby_eval_or_deser(method, receiver, &args, node, file, scope, findings) {
        return;
    }
    check_ruby_xss_or_csrf(method, receiver, &args, node, file, scope, findings);
}

fn is_static_ruby_or_var(node: Node<'_>, src: &str, scope: &RubyScope) -> bool {
    is_all_static_ruby_strings(node, src, 0)
        || (node.kind() == "identifier" && scope.static_str_vars.contains(node_text(node, src)))
}

fn check_ruby_cmd_exec(
    method: &str,
    receiver: &str,
    args: &[Node<'_>],
    node: Node<'_>,
    file: &ScannedFile,
    scope: &RubyScope,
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
    let cmd_args: Vec<Node<'_>> = args
        .iter()
        .copied()
        .filter(|a| !matches!(a.kind(), "pair" | "hash" | "hash_splat_argument"))
        .collect();
    if method == "popen"
        && let Some(first) = cmd_args.first()
        && first.kind() != "array"
        && !is_static_ruby_or_var(*first, src, scope)
    {
        findings.push(make_finding(file, &RB_001, node, None, None, None));
        return true;
    }
    // Single-argument `system("ls #{x}")` runs through `/bin/sh`; multi-argument `system("ls", x)` uses `execvp` safely.
    if cmd_args.len() == 1
        && let Some(only) = cmd_args.first()
        && !is_static_ruby_or_var(*only, src, scope)
        && (is_dynamic_ruby_expr(*only, src, &scope.tainted, 0)
            || contains_interpolation(*only, 0)
            || only.kind() == "identifier")
    {
        findings.push(make_finding(file, &RB_001, node, None, None, None));
    } else if cmd_args.len() >= 3
        && let (Some(sh), Some(flag), Some(cmd)) =
            (cmd_args.first(), cmd_args.get(1), cmd_args.get(2))
    {
        let sh_s = node_text(*sh, src).trim_matches(['"', '\'']);
        let flag_s = node_text(*flag, src).trim_matches(['"', '\'']);
        if matches!(sh_s, "sh" | "/bin/sh" | "bash" | "/bin/bash")
            && flag_s == "-c"
            && !is_static_ruby_or_var(*cmd, src, scope)
        {
            findings.push(make_finding(file, &RB_001, node, None, None, None));
        }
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
    scope: &RubyScope,
    findings: &mut Vec<Finding>,
) -> bool {
    let src = &file.content;
    if matches!(
        method,
        "eval" | "instance_eval" | "class_eval" | "module_eval"
    ) {
        if args
            .first()
            .is_some_and(|a| a.kind() != "block_argument" && !is_static_ruby_or_var(*a, src, scope))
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
            .is_some_and(|a| is_dynamic_ruby_expr(*a, src, &scope.tainted, 0))
        {
            findings.push(make_finding(file, &RB_003, node, None, Some(94), None));
        }
        return true;
    }
    if matches!(method, "constantize" | "safe_constantize")
        && node.child_by_field_name("receiver").is_some_and(|r| {
            is_dynamic_ruby_expr(r, src, &scope.tainted, 0) || is_params_or_cookies_access(r, src)
        })
    {
        findings.push(make_finding(file, &RB_003, node, None, Some(94), None));
        return true;
    }
    let norm_recv = receiver.trim_start_matches("::");
    if (norm_recv == "Marshal" && matches!(method, "load" | "restore"))
        || (matches!(norm_recv, "YAML" | "Psych")
            && matches!(method, "load" | "unsafe_load" | "load_stream"))
    {
        if args
            .first()
            .is_some_and(|a| !is_static_ruby_or_var(*a, src, scope))
        {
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

fn is_safe_ruby_html(node: Node<'_>, src: &str, scope: &RubyScope) -> bool {
    is_all_static_ruby_strings(node, src, 0)
        || is_rails_escaped_call(node, src)
        || (node.kind() == "identifier" && scope.safe_html_vars.contains(node_text(node, src)))
}

fn check_ruby_xss_or_csrf(
    method: &str,
    receiver: &str,
    args: &[Node<'_>],
    node: Node<'_>,
    file: &ScannedFile,
    scope: &RubyScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    if method == "html_safe" && !receiver.is_empty() {
        if let Some(recv_node) = node.child_by_field_name("receiver")
            && !is_safe_ruby_html(recv_node, src, scope)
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
        if args
            .first()
            .is_some_and(|a| !is_safe_ruby_html(*a, src, scope))
        {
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

fn is_verify_none(txt: &str) -> bool {
    let clean = txt.trim();
    clean == "VERIFY_NONE" || clean.ends_with("::VERIFY_NONE")
}

fn is_weak_hash_alg_rb(raw: &str) -> bool {
    let alg = raw
        .trim_matches(|c| matches!(c, '"' | '\'' | ':'))
        .to_ascii_uppercase();
    matches!(alg.as_str(), "MD5" | "SHA1" | "SHA-1")
}

fn check_ruby_tls_assignment(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return;
    };
    let is_verify_mode = left.kind() == "call"
        && left
            .child_by_field_name("method")
            .is_some_and(|m| node_text(m, src) == "verify_mode");
    if is_verify_mode && is_verify_none(node_text(right, src)) {
        findings.push(make_finding(
            file,
            &RB_005,
            node,
            Some(Severity::High),
            Some(295),
            Some("`TLS` peer verification disabled via `verify_mode = OpenSSL::SSL::VERIFY_NONE`."),
        ));
    }
}

fn check_ruby_tls_pair(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let (Some(key), Some(val)) = (
        node.child_by_field_name("key"),
        node.child_by_field_name("value"),
    ) else {
        return;
    };
    let key_name = node_text(key, src)
        .trim()
        .trim_matches(|c| matches!(c, ':' | '"' | '\''));
    if matches!(key_name, "verify_mode" | "ssl_verify_mode") && is_verify_none(node_text(val, src))
    {
        findings.push(make_finding(
            file,
            &RB_005,
            node,
            Some(Severity::High),
            Some(295),
            Some("`TLS` peer verification disabled via `VERIFY_NONE` option."),
        ));
    }
}

fn check_ruby_weak_hash_call(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let (Some(receiver), Some(method_node)) = (
        node.child_by_field_name("receiver"),
        node.child_by_field_name("method"),
    ) else {
        return;
    };
    let recv_txt = node_text(receiver, src).trim_start_matches("::");
    let method = node_text(method_node, src);
    let direct = matches!(
        recv_txt,
        "Digest::MD5" | "Digest::SHA1" | "OpenSSL::Digest::MD5" | "OpenSSL::Digest::SHA1"
    );
    let first_arg_weak = node.child_by_field_name("arguments").is_some_and(|args| {
        let mut c = args.walk();
        args.named_children(&mut c)
            .find(|n| n.kind() != "comment")
            .is_some_and(|a| is_weak_hash_alg_rb(node_text(a, src)))
    });
    let dynamic_weak = (recv_txt == "OpenSSL::Digest" && method == "new" && first_arg_weak)
        || (recv_txt == "OpenSSL::HMAC"
            && matches!(method, "hexdigest" | "digest")
            && first_arg_weak);
    if direct || dynamic_weak {
        findings.push(make_finding(
            file,
            &RB_005,
            node,
            Some(Severity::Medium),
            Some(327),
            Some("Use of cryptographically weak hash function (`MD5` or `SHA-1`)."),
        ));
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use uirapia_core::LineIndex;

    use super::*;

    fn scan_rb(src: &str) -> Vec<Finding> {
        let file = ScannedFile {
            abs_path: PathBuf::from("app.rb"),
            rel_path: PathBuf::from("app.rb"),
            content: src.to_string(),
            line_index: LineIndex::new(src),
        };
        scan(&file, None)
    }

    #[test]
    fn cmd_with_kwargs_tainted_send_constantize_marshal_psych_static_concat_where_and_taint_kill() {
        let bad = r#"
class DemoController
  skip_forgery_protection

  def run(host, code, bio, blob, obj)
    system("ping #{host}", chdir: "/tmp")
    system({"A" => "1"}, "ping #{host}")
    `ping #{host}`
    action = params[:action]
    obj.send(action)
    obj.public_send(action)
    klass = params[:model]
    klass.constantize
    ::Marshal.load(blob)
    Psych.load(blob)
    ::Psych.unsafe_load(blob)
    eval(code)
    raw(bio)
  end
end
"#;
        let hits = scan_rb(bad);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-RB-001")
                .count(),
            3,
            "expected 3 RB-001 hits, got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-RB-003")
                .count(),
            7,
            "expected 7 RB-003 hits, got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-RB-004")
                .count(),
            2,
            "expected 2 RB-004 hits, got: {hits:?}"
        );

        let safe = r#"
class SafeController
  def find_users(filters)
    User.where(filters)
  end

  def helper(m, k, obj, host, blob, x)
    User.where("a" + "b" + "c")
    ("<b>" + "ok" + "</b>").html_safe
    system("ping", "-c", "1", host, chdir: "/tmp")
    Psych.safe_load(blob)
    obj.send(m)
    k.constantize
    sanitize(params[:bio]).html_safe
    t("welcome_html").html_safe
    sql = "a = '#{x}'"
    sql = "a = 1"
    User.where(sql)
    cmd = "ping #{host}"
    cmd = "ls"
    system(cmd)
    action = params[:a]
    action = :safe
    obj.send(action)
    bio = params[:bio]
    bio = sanitize(bio)
    bio.html_safe
  end
end
"#;
        let safe_hits = scan_rb(safe);
        assert_eq!(safe_hits.len(), 0, "unexpected FPs: {safe_hits:?}");
    }

    #[test]
    fn rb_005_detects_tls_bypass_and_weak_hashes_with_guards() {
        let bad = r#"
http.verify_mode = OpenSSL::SSL::VERIFY_NONE
http.verify_mode = VERIFY_NONE
opts = { verify_mode: VERIFY_NONE, "ssl_verify_mode" => OpenSSL::SSL::VERIFY_NONE }
::Digest::MD5.hexdigest(d)
Digest::SHA1.digest(d)
OpenSSL::Digest::MD5.new
OpenSSL::Digest::SHA1.new
OpenSSL::Digest.new("md5")
OpenSSL::HMAC.hexdigest("SHA1", k, d)
OpenSSL::HMAC.digest(:md5, k, d)
"#;
        let hits = scan_rb(bad);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-RB-005" && f.cwe == uirapia_core::CweId::new(295))
                .count(),
            4,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-RB-005" && f.cwe == uirapia_core::CweId::new(327))
                .count(),
            7,
            "got: {hits:?}"
        );

        let safe = r#"
http.verify_mode = OpenSSL::SSL::VERIFY_PEER
http.other = VERIFY_NONE
opts = { verify_mode: OpenSSL::SSL::VERIFY_PEER, other: VERIFY_NONE }
Digest::SHA256.hexdigest(d)
OpenSSL::Digest.new("SHA256")
OpenSSL::HMAC.other("SHA1", k, d)
http.verify_mode = OTHER_VERIFY_NONE
"#;
        assert_eq!(scan_rb(safe).len(), 0);
    }
}
