// SPDX-License-Identifier: Apache-2.0

//! Structural `PHP` `SAST` rules powered by `tree-sitter-php` (`UIRAPIA-PHP-001..004`),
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
    ]
}

#[derive(Default, Clone)]
struct PhpScope {
    /// Variables tainted by HTTP superglobals (`$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`).
    user_tainted: HashSet<String>,
    /// Variables holding dynamically concatenated/interpolated strings (e.g. `$sql = "SELECT " . $x`).
    dynamic_str_vars: HashSet<String>,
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
            if !is_static_php_expr(node, &file.content, 0) {
                findings.push(make_finding(file, &PHP_001, node, None, None, None));
            }
        }
        "function_call_expression" => check_php_function_call(node, file, scope, findings),
        "member_call_expression" | "nullsafe_member_call_expression" | "scoped_call_expression" => {
            check_php_method_call(node, file, scope, findings);
        }
        "echo_statement" | "print_intrinsic" => check_echo_or_print(node, file, scope, findings),
        "include_expression"
        | "include_once_expression"
        | "require_expression"
        | "require_once_expression" => check_file_inclusion(node, file, findings),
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
    if expr_has_user_taint(rhs, src, scope, 0) {
        scope.user_tainted.insert(var_name.to_string());
        scope.dynamic_str_vars.insert(var_name.to_string());
    } else if !is_static_php_expr(rhs, src, 0) {
        scope.dynamic_str_vars.insert(var_name.to_string());
    }
}

fn is_static_php_expr(node: Node<'_>, src: &str, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    match node.kind() {
        "string" | "nowdoc_string" | "integer" | "float" | "boolean" | "null" => true,
        "name" => is_safe_path_constant(node_text(node, src)),
        "encapsed_string" => {
            let mut c = node.walk();
            !node.named_children(&mut c).any(|ch| {
                matches!(
                    ch.kind(),
                    "variable_name"
                        | "dynamic_variable_name"
                        | "subscript_expression"
                        | "member_access_expression"
                        | "function_call_expression"
                )
            })
        }
        "binary_expression" => {
            if let (Some(l), Some(r)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                is_static_php_expr(l, src, depth + 1) && is_static_php_expr(r, src, depth + 1)
            } else {
                false
            }
        }
        "parenthesized_expression" => {
            let mut c = node.walk();
            node.named_children(&mut c)
                .all(|ch| is_static_php_expr(ch, src, depth + 1))
        }
        "function_call_expression" => {
            let fn_name = node
                .child_by_field_name("function")
                .map_or("", |f| node_text(f, src))
                .trim_start_matches('\\');
            if fn_name.eq_ignore_ascii_case("escapeshellarg")
                || fn_name.eq_ignore_ascii_case("intval")
                || fn_name.eq_ignore_ascii_case("floatval")
            {
                return true;
            }
            if fn_name.eq_ignore_ascii_case("dirname")
                && let Some(args) = node.child_by_field_name("arguments")
            {
                let mut c = args.walk();
                return args
                    .named_children(&mut c)
                    .all(|a| is_static_php_expr(prune_arg(a), src, depth + 1));
            }
            false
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

fn is_dynamic_sql_or_cmd(node: Node<'_>, src: &str, scope: &PhpScope) -> bool {
    if is_static_php_expr(node, src, 0) {
        return false;
    }
    if node.kind() == "function_call_expression" {
        let fn_name = node
            .child_by_field_name("function")
            .map_or("", |f| node_text(f, src))
            .trim_start_matches('\\')
            .to_ascii_lowercase();
        if matches!(
            fn_name.as_str(),
            "escapeshellarg" | "escapeshellcmd" | "intval"
        ) {
            return false;
        }
    }
    if node.kind() == "variable_name" {
        let var = node_text(node, src).trim_start_matches('$');
        return is_superglobal_name(var)
            || scope.user_tainted.contains(var)
            || scope.dynamic_str_vars.contains(var);
    }
    true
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
        if args.first().is_some_and(|a| {
            !is_static_php_expr(*a, src, 0) && is_dynamic_sql_or_cmd(*a, src, scope)
        }) {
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
            .is_some_and(|q| is_dynamic_sql_or_cmd(*q, src, scope))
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
        if query_arg.is_some_and(|q| is_dynamic_sql_or_cmd(*q, src, scope)) {
            findings.push(make_finding(file, &PHP_002, node, None, None, None));
        }
        return;
    }

    if fn_name == "define" {
        check_php_define_secret(&args, node, file, findings);
        return;
    }

    check_php_eval_deser_preg(&fn_name, &args, node, file, findings);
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

fn check_php_eval_deser_preg(
    fn_name: &str,
    args: &[Node<'_>],
    node: Node<'_>,
    file: &ScannedFile,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    if matches!(fn_name, "eval" | "assert" | "create_function") {
        let target_arg = if fn_name == "create_function" {
            args.get(1).or_else(|| args.first())
        } else {
            args.first()
        };
        if target_arg.is_some_and(|a| !is_static_php_expr(*a, src, 0)) {
            findings.push(make_finding(file, &PHP_004, node, None, Some(94), None));
        }
    } else if fn_name == "unserialize" {
        if let Some(first) = args.first()
            && !is_static_php_expr(*first, src, 0)
            && args.len() < 2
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
    {
        let pat_txt = node_text(*pat, src).trim_matches(['"', '\'']);
        if let Some(delim) = pat_txt.chars().next()
            && !delim.is_alphanumeric()
            && let Some((_, flags)) = pat_txt.rsplit_once(delim)
            && flags.contains('e')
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
        "query" | "exec" | "prepare" | "raw" | "whereraw" | "selectraw" | "orderraw"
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
        && is_dynamic_sql_or_cmd(*q, src, scope)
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

fn check_file_inclusion(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let mut c = node.walk();
    let Some(arg) = node
        .named_children(&mut c)
        .find(|ch| !ch.kind().contains("comment"))
    else {
        return;
    };
    if !is_static_php_expr(arg, src, 0) {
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
