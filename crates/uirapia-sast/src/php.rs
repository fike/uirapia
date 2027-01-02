// SPDX-License-Identifier: Apache-2.0

//! Structural `PHP` `SAST` rules powered by `tree-sitter-php` (`UIRAPIA-PHP-001..006`),
//! including transitive superglobal taint tracking (`$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`).

use std::collections::HashSet;
use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use tree_sitter::{Language, Node};
use uirapia_core::{Confidence, Finding, RuleMetadata, ScannedFile, Severity, redact_secret};

use crate::common::{
    MAX_AST_DEPTH, RuleSpec, build_prefilter, make_finding, node_text, scan_with_optional_custom,
};
use crate::custom_rules::{CustomRuleSet, SastGrammar};

static PHP_PREFILTER: LazyLock<Option<AhoCorasick>> = LazyLock::new(|| {
    build_prefilter(
        &[
            "`",
            "include",
            "require",
            "exec",
            "system",
            "passthru",
            "popen",
            "proc_open",
            "query",
            "define",
            "eval",
            "assert",
            "create_function",
            "unserialize",
            "preg_replace",
            "prepare",
            "raw",
            "_get",
            "_post",
            "_request",
            "_cookie",
            "http_get_vars",
            "http_post_vars",
            "curl_setopt",
            "CURLOPT_SSL_VERIFYPEER",
            "CURLOPT_SSL_VERIFYHOST",
            "verify_peer",
            "verify_peer_name",
            "md5",
            "sha1",
            "md5_file",
            "sha1_file",
            "hash",
            "hash_hmac",
            "hash_init",
        ],
        true,
    )
});

fn php_has_candidate_sink(content: &str) -> bool {
    let Some(matcher) = PHP_PREFILTER.as_ref() else {
        return true;
    };
    let bytes = content.as_bytes();
    for mat in matcher.find_iter(content) {
        if mat.pattern().as_usize() < 3 {
            return true;
        }
        if !bytes
            .get(mat.end())
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            return true;
        }
    }
    false
}

const PHP_001: RuleSpec = RuleSpec {
    id: "UIRAPIA-PHP-001",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 78,
    owasp: "A03:2021",
    message: "Dynamic OS command executed via `PHP` shell function or backtick operator.",
    remediation: "Avoid shell wrappers; validate allowlisted arguments and escape tokens with `escapeshellarg()`.",
};

const PHP_002: RuleSpec = RuleSpec {
    id: "UIRAPIA-PHP-002",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 89,
    owasp: "A03:2021",
    message: "SQL query constructed via string concatenation or variable interpolation.",
    remediation: "Use `PDO::prepare()` or `mysqli_prepare()` with bound placeholders (`?` or `:name`).",
};

const PHP_003: RuleSpec = RuleSpec {
    id: "UIRAPIA-PHP-003",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 79,
    owasp: "A03:2021",
    message: "Unescaped user input (`$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE`) output directly via `echo`/`print`.",
    remediation: "Encode untrusted output with `htmlspecialchars($val, ENT_QUOTES, 'UTF-8')` before rendering.",
};

const PHP_004: RuleSpec = RuleSpec {
    id: "UIRAPIA-PHP-004",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 94,
    owasp: "A03:2021",
    message: "Dynamic code evaluation (`eval`/`assert`/`preg_replace /e`), unsafe `unserialize()`, or dynamic file inclusion.",
    remediation: "Remove `eval`/dynamic `include` paths; pass `['allowed_classes' => false]` to `unserialize()` or use `json_decode()`.",
};

const PHP_005: RuleSpec = RuleSpec {
    id: "UIRAPIA-PHP-005",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 798,
    owasp: "A07:2021",
    message: "Hardcoded credential constant defined via `PHP` `define()`.",
    remediation: "Read secrets from `getenv()` / `$_ENV` instead of hardcoding literals in configuration files.",
};

const PHP_006: RuleSpec = RuleSpec {
    id: "UIRAPIA-PHP-006",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 295,
    owasp: "A02:2021",
    message: "Disabled `TLS` certificate verification (`CURLOPT_SSL_VERIFYPEER`, `verify_peer`) or weak hash (`md5`/`sha1`).",
    remediation: "Keep `CURLOPT_SSL_VERIFYPEER=true` / `CURLOPT_SSL_VERIFYHOST=2` and `verify_peer=true`, and use `hash('sha256', ...)` or `password_hash()`.",
};

pub(crate) fn rules() -> Vec<RuleMetadata> {
    let langs = ["php"];
    vec![
        PHP_001.to_metadata(&langs, &["https://cwe.mitre.org/data/definitions/78.html"]),
        PHP_002.to_metadata(&langs, &["https://cwe.mitre.org/data/definitions/89.html"]),
        PHP_003.to_metadata(&langs, &["https://cwe.mitre.org/data/definitions/79.html"]),
        PHP_004.to_metadata(
            &langs,
            &[
                "https://cwe.mitre.org/data/definitions/94.html",
                "https://cwe.mitre.org/data/definitions/502.html",
                "https://cwe.mitre.org/data/definitions/98.html",
            ],
        ),
        PHP_005.to_metadata(&langs, &["https://cwe.mitre.org/data/definitions/798.html"]),
        PHP_006.to_metadata(
            &langs,
            &[
                "https://cwe.mitre.org/data/definitions/295.html",
                "https://cwe.mitre.org/data/definitions/327.html",
            ],
        ),
    ]
}

#[derive(Default, Clone)]
struct PhpScope {
    /// Variables tainted by HTTP superglobals (`$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`).
    user_tainted: HashSet<String>,
    /// Variables holding dynamically concatenated/interpolated strings (e.g. `$sql = "SELECT " . $x`).
    dynamic_str_vars: HashSet<String>,
    /// Variables proven to hold only compile-time static string/path expressions.
    static_str_vars: HashSet<String>,
    /// Variables proven to be escaped specifically for shell sinks (`escapeshellarg`/`escapeshellcmd`).
    shell_escaped_vars: HashSet<String>,
}

pub(crate) fn scan(file: &ScannedFile, custom: Option<&CustomRuleSet>) -> Vec<Finding> {
    let run_builtin = php_has_candidate_sink(&file.content);
    let language = Language::from(tree_sitter_php::LANGUAGE_PHP);
    scan_with_optional_custom(
        file,
        &language,
        SastGrammar::Php,
        run_builtin,
        custom,
        |root, findings| {
            let mut scope = PhpScope::default();
            walk_php(root, file, &mut scope, findings, 0);
        },
    )
}

fn walk_php(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &mut PhpScope,
    findings: &mut Vec<Finding>,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }

    if matches!(
        node.kind(),
        "function_definition" | "method_declaration" | "anonymous_function" | "arrow_function"
    ) {
        let mut child_scope = PhpScope::default();
        seed_function_params(node, &file.content, &mut child_scope);
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            walk_php(child, file, &mut child_scope, findings, depth + 1);
        }
        return;
    }

    record_php_assignment(node, &file.content, scope);

    match node.kind() {
        "shell_command_expression" => {
            if !is_static_template_literal(node) {
                findings.push(make_finding(file, &PHP_001, node, None, None, None));
            }
        }
        "function_call_expression" => {
            check_php_function_call(node, file, scope, findings);
            check_php_tls_and_hash_call(node, file, findings);
        }
        "array_element_initializer" => check_php_tls_array_entry(node, file, findings),
        "member_call_expression" | "nullsafe_member_call_expression" | "scoped_call_expression" => {
            check_php_method_call(node, file, scope, findings);
        }
        "echo_statement" | "print_intrinsic" => check_echo_or_print(node, file, scope, findings),
        "include_expression"
        | "include_once_expression"
        | "require_expression"
        | "require_once_expression" => check_file_inclusion(node, file, scope, findings),
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_php(child, file, scope, findings, depth + 1);
    }
}

fn seed_function_params(fn_node: Node<'_>, src: &str, scope: &mut PhpScope) {
    let Some(params) = fn_node.child_by_field_name("parameters") else {
        return;
    };
    let mut c = params.walk();
    for p in params.named_children(&mut c) {
        if let Some(name) = p.child_by_field_name("name") {
            let var = node_text(name, src).trim_start_matches('$');
            if !var.is_empty() {
                scope.dynamic_str_vars.insert(var.to_string());
            }
        }
    }
}

fn is_superglobal_name(var_txt: &str) -> bool {
    matches!(
        var_txt.trim_start_matches('$'),
        "_GET" | "_POST" | "_REQUEST" | "_COOKIE" | "HTTP_GET_VARS" | "HTTP_POST_VARS"
    )
}

fn is_safe_path_constant(txt: &str) -> bool {
    matches!(
        txt.trim(),
        "__DIR__" | "__FILE__" | "ABSPATH" | "BASEPATH" | "APPPATH"
    )
}

fn record_php_assignment(node: Node<'_>, src: &str, scope: &mut PhpScope) {
    if !matches!(
        node.kind(),
        "assignment_expression"
            | "augmented_assignment_expression"
            | "reference_assignment_expression"
    ) {
        return;
    }
    let (Some(lhs), Some(rhs)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return;
    };
    if lhs.kind() != "variable_name" {
        return;
    }
    let var_name = node_text(lhs, src).trim_start_matches('$');
    if var_name.is_empty() || is_superglobal_name(var_name) {
        return;
    }
    let rhs_tainted = expr_has_user_taint(rhs, src, scope, 0);
    let rhs_static = is_static_php_expr_with_scope(rhs, src, Some(scope), 0);
    let rhs_shell_safe = is_shell_safe_php_expr(rhs, src, scope, 0);
    if node.kind() == "augmented_assignment_expression" {
        let prev_static = scope.static_str_vars.contains(var_name);
        let prev_shell_safe = prev_static || scope.shell_escaped_vars.contains(var_name);
        if rhs_tainted {
            scope.user_tainted.insert(var_name.to_string());
        }
        if prev_static && rhs_static {
            scope.static_str_vars.insert(var_name.to_string());
            scope.shell_escaped_vars.remove(var_name);
        } else {
            scope.static_str_vars.remove(var_name);
            scope.dynamic_str_vars.insert(var_name.to_string());
            if prev_shell_safe && rhs_shell_safe {
                scope.shell_escaped_vars.insert(var_name.to_string());
            } else {
                scope.shell_escaped_vars.remove(var_name);
            }
        }
        return;
    }

    if rhs_tainted {
        scope.user_tainted.insert(var_name.to_string());
        scope.dynamic_str_vars.insert(var_name.to_string());
        scope.static_str_vars.remove(var_name);
        if rhs_shell_safe {
            scope.shell_escaped_vars.insert(var_name.to_string());
        } else {
            scope.shell_escaped_vars.remove(var_name);
        }
    } else if rhs_static {
        scope.static_str_vars.insert(var_name.to_string());
        scope.user_tainted.remove(var_name);
        scope.dynamic_str_vars.remove(var_name);
        scope.shell_escaped_vars.remove(var_name);
    } else {
        scope.dynamic_str_vars.insert(var_name.to_string());
        scope.user_tainted.remove(var_name);
        scope.static_str_vars.remove(var_name);
        if rhs_shell_safe {
            scope.shell_escaped_vars.insert(var_name.to_string());
        } else {
            scope.shell_escaped_vars.remove(var_name);
        }
    }
}

fn is_static_template_literal(node: Node<'_>) -> bool {
    let mut c = node.walk();
    node.named_children(&mut c)
        .all(|ch| matches!(ch.kind(), "string_content" | "escape_sequence"))
}

fn is_static_php_expr_with_scope(
    node: Node<'_>,
    src: &str,
    scope: Option<&PhpScope>,
    depth: usize,
) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    match node.kind() {
        "string" | "nowdoc_string" | "integer" | "float" | "boolean" | "null" => true,
        "name" => is_safe_path_constant(node_text(node, src)),
        "variable_name" => {
            let var = node_text(node, src).trim_start_matches('$');
            scope.is_some_and(|s| s.static_str_vars.contains(var))
        }
        "encapsed_string" => is_static_template_literal(node),
        "binary_expression" => {
            if let (Some(l), Some(r)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                is_static_php_expr_with_scope(l, src, scope, depth + 1)
                    && is_static_php_expr_with_scope(r, src, scope, depth + 1)
            } else {
                false
            }
        }
        "parenthesized_expression" => {
            let mut c = node.walk();
            node.named_children(&mut c)
                .all(|ch| is_static_php_expr_with_scope(ch, src, scope, depth + 1))
        }
        "function_call_expression" => {
            let fn_name = node
                .child_by_field_name("function")
                .map_or("", |f| node_text(f, src))
                .trim_start_matches('\\');
            if fn_name.eq_ignore_ascii_case("intval") || fn_name.eq_ignore_ascii_case("floatval") {
                return true;
            }
            if fn_name.eq_ignore_ascii_case("dirname")
                && let Some(args) = node.child_by_field_name("arguments")
            {
                let mut c = args.walk();
                return args
                    .named_children(&mut c)
                    .all(|a| is_static_php_expr_with_scope(prune_arg(a), src, scope, depth + 1));
            }
            false
        }
        _ => false,
    }
}

fn is_shell_safe_php_expr(node: Node<'_>, src: &str, scope: &PhpScope, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    if is_static_php_expr_with_scope(node, src, Some(scope), depth) {
        return true;
    }
    match node.kind() {
        "variable_name" => {
            let var = node_text(node, src).trim_start_matches('$');
            scope.shell_escaped_vars.contains(var)
        }
        "encapsed_string" => {
            let mut c = node.walk();
            node.named_children(&mut c).all(|ch| {
                matches!(ch.kind(), "string_content" | "escape_sequence")
                    || is_shell_safe_php_expr(ch, src, scope, depth + 1)
            })
        }
        "binary_expression" => {
            if let (Some(l), Some(r)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                is_shell_safe_php_expr(l, src, scope, depth + 1)
                    && is_shell_safe_php_expr(r, src, scope, depth + 1)
            } else {
                false
            }
        }
        "parenthesized_expression" => {
            let mut c = node.walk();
            node.named_children(&mut c)
                .all(|ch| is_shell_safe_php_expr(ch, src, scope, depth + 1))
        }
        "function_call_expression" => {
            let fn_name = node
                .child_by_field_name("function")
                .map_or("", |f| node_text(f, src))
                .trim_start_matches('\\');
            fn_name.eq_ignore_ascii_case("escapeshellarg")
                || fn_name.eq_ignore_ascii_case("escapeshellcmd")
        }
        _ => false,
    }
}

fn prune_arg(node: Node<'_>) -> Node<'_> {
    if node.kind() == "argument" {
        let mut c = node.walk();
        if let Some(inner) = node
            .named_children(&mut c)
            .find(|ch| !ch.kind().contains("comment") && ch.kind() != "name")
        {
            return inner;
        }
        let mut c2 = node.walk();
        if let Some(first) = node.named_children(&mut c2).next() {
            return first;
        }
    }
    node
}

fn call_args(node: Node<'_>) -> Vec<Node<'_>> {
    let Some(args) = node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut c = args.walk();
    args.named_children(&mut c)
        .filter(|n| !n.kind().contains("comment"))
        .map(prune_arg)
        .collect()
}

fn is_xss_sanitizer_call(node: Node<'_>, src: &str) -> bool {
    if node.kind() == "cast_expression" {
        let txt = node_text(node, src).to_ascii_lowercase();
        return txt.starts_with("(int)")
            || txt.starts_with("(integer)")
            || txt.starts_with("(float)")
            || txt.starts_with("(bool)");
    }
    if node.kind() != "function_call_expression" {
        return false;
    }
    let fn_name = node
        .child_by_field_name("function")
        .map_or("", |f| node_text(f, src))
        .trim_start_matches('\\')
        .to_ascii_lowercase();
    matches!(
        fn_name.as_str(),
        "htmlspecialchars"
            | "htmlentities"
            | "urlencode"
            | "rawurlencode"
            | "intval"
            | "floatval"
            | "json_encode"
            | "esc_html"
            | "esc_attr"
    )
}

fn expr_has_user_taint(node: Node<'_>, src: &str, scope: &PhpScope, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH || is_xss_sanitizer_call(node, src) {
        return false;
    }
    if node.kind() == "variable_name" {
        let name = node_text(node, src).trim_start_matches('$');
        return is_superglobal_name(name) || scope.user_tainted.contains(name);
    }
    let mut c = node.walk();
    for child in node.children(&mut c) {
        if expr_has_user_taint(child, src, scope, depth + 1) {
            return true;
        }
    }
    false
}

fn is_dynamic_for_shell(node: Node<'_>, src: &str, scope: &PhpScope) -> bool {
    !is_shell_safe_php_expr(node, src, scope, 0)
}

fn is_dynamic_for_sql(node: Node<'_>, src: &str, scope: &PhpScope) -> bool {
    !is_static_php_expr_with_scope(node, src, Some(scope), 0)
}

fn check_php_function_call(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &PhpScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(fn_node) = node.child_by_field_name("function") else {
        return;
    };
    let fn_name = node_text(fn_node, src)
        .trim_start_matches('\\')
        .to_ascii_lowercase();
    let args = call_args(node);

    if matches!(
        fn_name.as_str(),
        "exec" | "shell_exec" | "system" | "passthru" | "popen" | "proc_open" | "pcntl_exec"
    ) {
        if args
            .first()
            .is_some_and(|a| is_dynamic_for_shell(*a, src, scope))
        {
            findings.push(make_finding(file, &PHP_001, node, None, None, None));
        }
        return;
    }

    if matches!(
        fn_name.as_str(),
        "mysql_query" | "pg_query" | "sqlite_query" | "db_query"
    ) {
        if args
            .first()
            .is_some_and(|q| is_dynamic_for_sql(*q, src, scope))
        {
            findings.push(make_finding(file, &PHP_002, node, None, None, None));
        }
        return;
    }

    if matches!(
        fn_name.as_str(),
        "mysqli_query" | "mysqli_real_query" | "mysqli_multi_query"
    ) {
        let query_arg = args.get(1).or_else(|| args.first());
        if query_arg.is_some_and(|q| is_dynamic_for_sql(*q, src, scope)) {
            findings.push(make_finding(file, &PHP_002, node, None, None, None));
        }
        return;
    }

    if fn_name == "define" {
        check_php_define_secret(&args, node, file, findings);
        return;
    }

    check_php_eval_deser_preg(&fn_name, &args, node, file, scope, findings);
}

fn check_php_define_secret(
    args: &[Node<'_>],
    node: Node<'_>,
    file: &ScannedFile,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let (Some(key_node), Some(val_node)) = (args.first(), args.get(1)) else {
        return;
    };
    if !matches!(val_node.kind(), "string" | "encapsed_string") {
        return;
    }
    let key = node_text(*key_node, src)
        .trim_matches(['"', '\''])
        .to_ascii_uppercase();
    let is_cred_key = matches!(
        key.as_str(),
        "DB_PASSWORD"
            | "DB_PASS"
            | "DATABASE_PASSWORD"
            | "API_KEY"
            | "SECRET_KEY"
            | "JWT_SECRET"
            | "AWS_SECRET_KEY"
            | "AUTH_KEY"
            | "SECURE_AUTH_KEY"
            | "LOGGED_IN_KEY"
            | "NONCE_KEY"
    );
    if !is_cred_key {
        return;
    }
    let val = node_text(*val_node, src).trim_matches(['"', '\'']).trim();
    let lower = val.to_ascii_lowercase();
    if val.len() < 4
        || lower.contains("unique phrase here")
        || lower.contains("password_here")
        || lower.contains("changeme")
        || lower.contains("your_")
        || lower.starts_with('$')
    {
        return;
    }
    let masked = redact_secret(val);
    let mut f = make_finding(
        file,
        &PHP_005,
        node,
        None,
        None,
        Some(&format!(
            "Hardcoded credential in `define('{key}', '{masked}')`; load from `getenv()` instead."
        )),
    );
    f.snippet = Some(uirapia_core::sanitize_snippet(&format!(
        "define('{key}', '{masked}')"
    )));
    findings.push(f);
}

fn strip_php_string_quotes(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return inner;
    }
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner;
    }
    trimmed
}

fn preg_pattern_has_eval_modifier(pat: Node<'_>, src: &str) -> bool {
    if !matches!(pat.kind(), "string" | "encapsed_string") {
        return false;
    }
    let unquoted = strip_php_string_quotes(node_text(pat, src));
    let Some(delim) = unquoted.chars().next() else {
        return false;
    };
    if delim.is_alphanumeric() || delim == '\\' || delim.is_whitespace() {
        return false;
    }
    let close_delim = match delim {
        '(' => ')',
        '{' => '}',
        '[' => ']',
        '<' => '>',
        other => other,
    };
    let Some(rest) = unquoted.get(delim.len_utf8()..) else {
        return false;
    };
    let Some((_, flags)) = rest.rsplit_once(close_delim) else {
        return false;
    };
    !flags.is_empty() && flags.bytes().all(|b| b.is_ascii_alphabetic()) && flags.contains('e')
}

fn is_static_allowed_classes_list(arr: Node<'_>) -> bool {
    let mut c = arr.walk();
    for elem in arr.named_children(&mut c) {
        if elem.kind() != "array_element_initializer" {
            return false;
        }
        let mut ec = elem.walk();
        let vals: Vec<Node<'_>> = elem
            .named_children(&mut ec)
            .filter(|ch| !ch.kind().contains("comment"))
            .collect();
        let Some(val) = vals.last() else {
            return false;
        };
        let is_static_class = match val.kind() {
            "string" | "class_constant_access_expression" => true,
            "encapsed_string" => is_static_template_literal(*val),
            _ => false,
        };
        if !is_static_class {
            return false;
        }
    }
    true
}

fn has_safe_unserialize_options(opts: Node<'_>, src: &str) -> bool {
    if opts.kind() != "array_creation_expression" {
        return false;
    }
    let mut c = opts.walk();
    for elem in opts.named_children(&mut c) {
        if elem.kind() != "array_element_initializer" {
            continue;
        }
        let mut ec = elem.walk();
        let parts: Vec<Node<'_>> = elem
            .named_children(&mut ec)
            .filter(|ch| !ch.kind().contains("comment"))
            .collect();
        let (Some(key), Some(val)) = (parts.first(), parts.get(1)) else {
            continue;
        };
        if strip_php_string_quotes(node_text(*key, src)).eq_ignore_ascii_case("allowed_classes") {
            if val.kind() == "boolean" && node_text(*val, src).trim().eq_ignore_ascii_case("false")
            {
                return true;
            }
            if val.kind() == "array_creation_expression" {
                return is_static_allowed_classes_list(*val);
            }
            return false;
        }
    }
    false
}

fn check_php_eval_deser_preg(
    fn_name: &str,
    args: &[Node<'_>],
    node: Node<'_>,
    file: &ScannedFile,
    scope: &PhpScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    if matches!(fn_name, "eval" | "assert" | "create_function") {
        let target_arg = if fn_name == "create_function" {
            args.get(1).or_else(|| args.first())
        } else {
            args.first()
        };
        if target_arg.is_some_and(|a| !is_static_php_expr_with_scope(*a, src, Some(scope), 0)) {
            findings.push(make_finding(file, &PHP_004, node, None, Some(94), None));
        }
    } else if fn_name == "unserialize" {
        if let Some(first) = args.first()
            && !is_static_php_expr_with_scope(*first, src, Some(scope), 0)
            && !args
                .get(1)
                .is_some_and(|opts| has_safe_unserialize_options(*opts, src))
        {
            findings.push(make_finding(
                file,
                &PHP_004,
                node,
                None,
                Some(502),
                Some("`unserialize()` called without `allowed_classes` restriction on dynamic input."),
            ));
        }
    } else if fn_name == "preg_replace"
        && let Some(pat) = args.first()
        && preg_pattern_has_eval_modifier(*pat, src)
    {
        findings.push(make_finding(
            file,
            &PHP_004,
            node,
            None,
            Some(94),
            Some("`preg_replace()` uses deprecated `/e` code-evaluation modifier."),
        ));
    }
}

fn check_php_method_call(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &PhpScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(name_node) = node.child_by_field_name("name") else {
        return;
    };
    let method = node_text(name_node, src).to_ascii_lowercase();
    if !matches!(
        method.as_str(),
        "query"
            | "exec"
            | "prepare"
            | "raw"
            | "whereraw"
            | "orwhereraw"
            | "selectraw"
            | "orderbyraw"
            | "havingraw"
            | "orhavingraw"
            | "groupbyraw"
    ) {
        return;
    }
    let recv_lower = node
        .child_by_field_name("object")
        .or_else(|| node.child_by_field_name("scope"))
        .map_or("", |r| node_text(r, src))
        .trim_start_matches(['\\', '$'])
        .to_ascii_lowercase();
    if method == "query" && (recv_lower.ends_with("request") || recv_lower.ends_with("input")) {
        return;
    }
    if method == "raw"
        && !(recv_lower == "db"
            || recv_lower.ends_with("\\db")
            || recv_lower.ends_with("db")
            || recv_lower.ends_with("connection")
            || recv_lower.ends_with("query")
            || recv_lower.ends_with("builder"))
    {
        return;
    }
    let args = call_args(node);
    if let Some(q) = args.first()
        && !matches!(
            q.kind(),
            "array_creation_expression"
                | "closure_creation_expression"
                | "anonymous_function"
                | "arrow_function"
        )
        && is_dynamic_for_sql(*q, src, scope)
    {
        findings.push(make_finding(file, &PHP_002, node, None, None, None));
    }
}

fn check_echo_or_print(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &PhpScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let mut c = node.walk();
    let tainted = node
        .named_children(&mut c)
        .filter(|ch| !ch.kind().contains("comment"))
        .any(|expr| expr_has_user_taint(expr, src, scope, 0));
    if tainted {
        findings.push(make_finding(file, &PHP_003, node, None, None, None));
    }
}

fn check_file_inclusion(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &PhpScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let mut c = node.walk();
    let Some(arg) = node
        .named_children(&mut c)
        .find(|ch| !ch.kind().contains("comment"))
    else {
        return;
    };
    if !is_static_php_expr_with_scope(arg, src, Some(scope), 0) {
        findings.push(make_finding(
            file,
            &PHP_004,
            node,
            None,
            Some(98),
            Some("Dynamic path passed to `include`/`require` allows Local/Remote File Inclusion (`LFI`/`RFI`)."),
        ));
    }
}

fn is_php_false_or_zero(node: Node<'_>, src: &str) -> bool {
    let txt = node_text(node, src).trim();
    txt.eq_ignore_ascii_case("false") || matches!(txt, "0" | "'0'" | "\"0\"")
}

fn check_php_tls_array_entry(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let mut c = node.walk();
    let mut parts = node
        .named_children(&mut c)
        .filter(|n| !n.kind().contains("comment"));
    let (Some(key), Some(val)) = (parts.next(), parts.next()) else {
        return;
    };
    let key_txt = node_text(key, src)
        .trim()
        .trim_matches(|ch| matches!(ch, '"' | '\''));
    if matches!(
        key_txt,
        "CURLOPT_SSL_VERIFYPEER" | "CURLOPT_SSL_VERIFYHOST" | "verify_peer" | "verify_peer_name"
    ) && is_php_false_or_zero(val, src)
    {
        findings.push(make_finding(
            file,
            &PHP_006,
            node,
            Some(Severity::High),
            Some(295),
            Some("`TLS` certificate verification disabled in PHP cURL/stream options."),
        ));
    }
}

fn check_php_tls_and_hash_call(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let name = node_text(func, src)
        .trim_start_matches('\\')
        .to_ascii_lowercase();
    let Some(args_node) = node.child_by_field_name("arguments") else {
        return;
    };
    let mut c = args_node.walk();
    let args: Vec<Node<'_>> = args_node
        .named_children(&mut c)
        .filter(|n| !n.kind().contains("comment"))
        .map(prune_arg)
        .collect();

    if name == "curl_setopt"
        && let (Some(opt), Some(val)) = (args.get(1), args.get(2))
        && matches!(
            node_text(*opt, src).trim(),
            "CURLOPT_SSL_VERIFYPEER" | "CURLOPT_SSL_VERIFYHOST"
        )
        && is_php_false_or_zero(*val, src)
    {
        findings.push(make_finding(
            file,
            &PHP_006,
            node,
            Some(Severity::High),
            Some(295),
            Some("`TLS` certificate verification disabled via `curl_setopt()`."),
        ));
        return;
    }

    let is_direct_weak = matches!(name.as_str(), "md5" | "sha1" | "md5_file" | "sha1_file");
    let is_hash_weak = matches!(name.as_str(), "hash" | "hash_hmac" | "hash_init")
        && args.first().is_some_and(|a| {
            let alg = node_text(*a, src)
                .trim_matches(|ch| matches!(ch, '"' | '\''))
                .to_ascii_lowercase();
            matches!(alg.as_str(), "md5" | "sha1")
        });
    if is_direct_weak || is_hash_weak {
        findings.push(make_finding(
            file,
            &PHP_006,
            node,
            Some(Severity::Medium),
            Some(327),
            Some("Use of cryptographically weak hash function (`md5` or `sha1`)."),
        ));
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use uirapia_core::{CweId, LineIndex};

    use super::*;

    fn scan_php(src: &str) -> Vec<Finding> {
        let file = ScannedFile {
            abs_path: PathBuf::from("sample.php"),
            rel_path: PathBuf::from("sample.php"),
            content: src.to_string(),
            line_index: LineIndex::new(src),
        };
        scan(&file, None)
    }

    #[test]
    fn encapsed_string_detects_method_nullsafe_and_scoped_calls() {
        let bad = r#"<?php
$pdo->query("SELECT * FROM u WHERE id = {$req->get('id')}");
exec("ping {$user->getHost()}");
$pdo->query("SELECT {$user?->id}");
$pdo->query("SELECT {$user?->getId()}");
exec("cmd " . "{${Foo::bar()}}");
"#;
        let findings = scan_php(bad);
        assert_eq!(findings.len(), 5, "got: {findings:?}");
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-PHP-002")
                .count(),
            3
        );
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-PHP-001")
                .count(),
            2
        );

        let safe = "<?php\n$pdo->query(\"SELECT 1\");\n";
        assert_eq!(scan_php(safe).len(), 0);
    }

    #[test]
    fn preg_replace_handles_paired_delimiters_without_false_positives() {
        let safe = r"<?php
preg_replace('(hello)', 'hi', $input);
preg_replace('{echo}', 'x', $input);
preg_replace('[a-z]+', 'x', $input);
preg_replace('<test>', 'x', $input);
preg_replace($regex, 'x', $input);
";
        assert_eq!(scan_php(safe).len(), 0);

        let bad = r"<?php
preg_replace('(hello)e', 'hi', $input);
preg_replace('{foo}ie', 'bar', $input);
preg_replace('[a-z]e', 'x', $input);
preg_replace('<foo>e', 'x', $input);
preg_replace('/foo/ie', 'bar', $input);
";
        let findings = scan_php(bad);
        assert_eq!(findings.len(), 5, "got: {findings:?}");
        assert!(
            findings
                .iter()
                .all(|f| f.rule_id == "UIRAPIA-PHP-004" && f.cwe == CweId::new(94))
        );
    }

    #[test]
    fn backtick_allows_static_commands_but_flags_dynamic_and_keeps_output_dynamic() {
        let safe = "<?php\n`ls -la`;\n";
        assert_eq!(scan_php(safe).len(), 0);

        let bad = r"<?php
`ping $host`;
`ping {$user->getHost()}`;
$out = `ls -la`;
$pdo->query($out);
";
        let findings = scan_php(bad);
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-PHP-001")
                .count(),
            2,
            "got: {findings:?}"
        );
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-PHP-002")
                .count(),
            1,
            "command output must stay dynamic for SQL sink, got: {findings:?}"
        );
    }

    #[test]
    fn unserialize_validates_allowed_classes_option() {
        let bad = r"<?php
unserialize($x);
unserialize($x, ['allowed_classes' => true]);
unserialize($x, []);
unserialize($x, ['max_depth' => 5]);
unserialize($x, $opts);
unserialize($x, ['allowed_classes' => [$cls]]);
";
        let findings = scan_php(bad);
        assert_eq!(findings.len(), 6, "got: {findings:?}");
        assert!(
            findings
                .iter()
                .all(|f| f.rule_id == "UIRAPIA-PHP-004" && f.cwe == CweId::new(502))
        );

        let safe = r"<?php
unserialize($x, ['allowed_classes' => false]);
unserialize($x, array('allowed_classes' => false));
unserialize($x, ['allowed_classes' => []]);
unserialize($x, ['allowed_classes' => [SafeDto::class]]);
";
        assert_eq!(scan_php(safe).len(), 0);
    }

    #[test]
    fn escapeshellarg_only_sanitizes_shell_sinks() {
        let bad = r#"<?php
$pdo->query("SELECT * FROM u WHERE id = " . escapeshellarg($_GET['id']));
mysqli_query($c, escapeshellarg($q));
include escapeshellarg($_GET['page']);
eval(escapeshellarg($_GET['code']));
$s = escapeshellarg($_GET['x']);
$pdo->query($s);
include $s;
"#;
        let findings = scan_php(bad);
        assert_eq!(findings.len(), 6, "got: {findings:?}");
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-PHP-002")
                .count(),
            3
        );
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-PHP-004" && f.cwe == CweId::new(98))
                .count(),
            2
        );
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-PHP-004" && f.cwe == CweId::new(94))
                .count(),
            1
        );

        let safe = r#"<?php
exec("ping -c 1 " . escapeshellarg($_GET['host']));
$s = escapeshellarg($_GET['host']);
exec("ping " . $s);
"#;
        assert_eq!(scan_php(safe).len(), 0);
    }

    #[test]
    fn laravel_raw_methods_and_scope_aware_file_inclusion() {
        let bad_sql = r#"<?php
$q->orderByRaw("name " . $dir);
$q->orWhereRaw("age > " . $_GET['a']);
$q->havingRaw("c > " . $min);
$q->orHavingRaw("c > " . $min);
$q->groupByRaw($col);
"#;
        let sql_findings = scan_php(bad_sql);
        assert_eq!(sql_findings.len(), 5, "got: {sql_findings:?}");
        assert!(sql_findings.iter().all(|f| f.rule_id == "UIRAPIA-PHP-002"));

        let safe_sql = r#"<?php
$q->orderByRaw("created_at DESC");
$q->orWhereRaw("age > ?", [$a]);
"#;
        assert_eq!(scan_php(safe_sql).len(), 0);

        let safe_inc = r"<?php
$cfg = __DIR__ . '/config.php';
require_once $cfg;
$dir = __DIR__ . '/inc';
require_once $dir . '/boot.php';
$p = __DIR__;
$p .= '/a.php';
require_once $p;
";
        assert_eq!(scan_php(safe_inc).len(), 0);

        let bad_inc = r"<?php
$p = $_GET['p'];
require_once $p;
require_once $unknown;
$q = __DIR__ . '/a.php';
$q = $_GET['p'];
require_once $q;
";
        let inc_findings = scan_php(bad_inc);
        assert_eq!(inc_findings.len(), 3, "got: {inc_findings:?}");
        assert!(
            inc_findings
                .iter()
                .all(|f| f.rule_id == "UIRAPIA-PHP-004" && f.cwe == CweId::new(98))
        );
    }

    #[test]
    fn define_xss_eval_dirname_and_receiver_exclusions_work() {
        let dyn_secret = concat!("DbPass", "Value987654321");
        let code = format!(
            r#"<?php
define('DB_PASSWORD', '{dyn_secret}');
define('DB_PASSWORD', 'changeme_placeholder');
define('APP_TITLE', 'HelloWorld');
$id = $_GET['id'];
echo $id;
print htmlspecialchars($id, ENT_QUOTES, 'UTF-8');
print (int)$id;
mysqli_query($conn, "SELECT * FROM t WHERE id = $id");
mysql_query("SELECT * FROM t WHERE id = $id");
eval($id);
assert($id);
create_function('$x', $id);
$request->query('page');
DB::raw("COUNT(*) + $id");
require_once dirname(__DIR__) . '/init.php';
function helper($param) {{
    $pdo->query("SELECT " . $param);
}}
"#
        );
        let findings = scan_php(&code);
        let php005: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "UIRAPIA-PHP-005")
            .collect();
        assert_eq!(php005.len(), 1);
        assert!(
            php005
                .first()
                .is_some_and(|f| !f.message.contains(dyn_secret)
                    && !f.snippet.as_deref().unwrap_or("").contains(dyn_secret))
        );
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-PHP-003")
                .count(),
            1
        );
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-PHP-002")
                .count(),
            4
        );
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-PHP-004" && f.cwe == CweId::new(94))
                .count(),
            3
        );
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-PHP-004" && f.cwe == CweId::new(98))
                .count(),
            0
        );
    }

    #[test]
    fn taint_kill_on_static_and_sanitized_reassignment() {
        let safe = r#"<?php
$q = $_GET['q'];
$q = "SELECT 1";
$pdo->query($q);
$bio = $_GET['bio'];
$bio = htmlspecialchars($bio, ENT_QUOTES, 'UTF-8');
echo $bio;
"#;
        assert_eq!(scan_php(safe).len(), 0);
    }

    #[test]
    fn php_006_detects_tls_bypass_and_weak_hashes_with_guards() {
        let bad = r#"<?php
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
\curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
$opts = [
    CURLOPT_SSL_VERIFYPEER => FALSE,
    CURLOPT_SSL_VERIFYHOST => 0,
    'verify_peer' => "0",
    "verify_peer_name" => '0',
];
MD5($x);
sha1($x);
md5_file($p);
sha1_file($p);
hash("md5", $x);
hash(algo: "sha1", data: $x);
hash_hmac('sha1', $x, $k);
hash_init("SHA1");
"#;
        let hits = scan_php(bad);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PHP-006" && f.cwe == uirapia_core::CweId::new(295))
                .count(),
            6,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PHP-006" && f.cwe == uirapia_core::CweId::new(327))
                .count(),
            8,
            "got: {hits:?}"
        );

        let safe = r#"<?php
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
curl_setopt($ch, CURLOPT_TIMEOUT, 0);
$opts = [
    'verify_peer' => true,
    'other' => false,
];
hash("sha256", $x);
hash_hmac($alg, $x, $k);
"#;
        assert_eq!(scan_php(safe).len(), 0);
    }
}
