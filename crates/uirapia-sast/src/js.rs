// SPDX-License-Identifier: Apache-2.0

//! Structural `Tree-sitter` SAST rules for `JavaScript` and `TypeScript` (`.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.mts`, `.cts`).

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
            "spawn",
            "role",
            "SystemMessage",
            "choices",
            "output_text",
            "generateText",
            "streamText",
            "runInNewContext",
            "runInThisContext",
            "runInContext",
            "messages",
            "instructions",
            "completions",
            "rejectUnauthorized",
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "createHash",
            "subtle",
            "digest",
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

const JS_004: RuleSpec = RuleSpec {
    id: "UIRAPIA-JS-004",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 94,
    owasp: "LLM01:2025",
    message: "LLM system prompt injection or direct execution of untrusted LLM output.",
    remediation: "Keep system prompts static and isolate user input in `user` role messages; parse LLM output with `JSON.parse()` instead of `eval`/`Function`/`vm`.",
};

const JS_005: RuleSpec = RuleSpec {
    id: "UIRAPIA-JS-005",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 295,
    owasp: "A02:2021",
    message: "Disabled `TLS` certificate verification (`rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`) or weak hash (`MD5`/`SHA-1`).",
    remediation: "Keep `TLS` verification enabled with a trusted CA bundle, and replace `MD5`/`SHA-1` with `SHA-256` or `SHA-512`.",
};

pub(crate) fn rules() -> Vec<RuleMetadata> {
    let langs = ["javascript", "typescript"];
    vec![
        JS_001.to_metadata(
            &langs,
            &[
                "https://cwe.mitre.org/data/definitions/95.html",
                "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/eval#never_use_direct_eval!",
            ],
        ),
        JS_002.to_metadata(
            &langs,
            &[
                "https://cwe.mitre.org/data/definitions/79.html",
                "https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html",
            ],
        ),
        JS_003.to_metadata(
            &langs,
            &[
                "https://cwe.mitre.org/data/definitions/78.html",
                "https://nodejs.org/api/child_process.html",
            ],
        ),
        JS_004.to_metadata(
            &langs,
            &[
                "https://cwe.mitre.org/data/definitions/94.html",
                "https://cwe.mitre.org/data/definitions/74.html",
                "https://genai.owasp.org/llmrisk/llm012025-prompt-injection/",
            ],
        ),
        JS_005.to_metadata(
            &langs,
            &[
                "https://cwe.mitre.org/data/definitions/295.html",
                "https://cwe.mitre.org/data/definitions/327.html",
            ],
        ),
    ]
}

pub(crate) fn scan(file: &ScannedFile, custom: Option<&CustomRuleSet>) -> Vec<Finding> {
    let head = file.content.trim_start_matches('\u{feff}').trim_start();
    if head.starts_with("<?xml") || head.starts_with("<!DOCTYPE TS") {
        return Vec::new();
    }
    let run_builtin = prefilter_matches(JS_PREFILTER.as_ref(), &file.content);
    let (language, grammar) = match file.extension_str() {
        Some(ext)
            if ext.eq_ignore_ascii_case("ts")
                || ext.eq_ignore_ascii_case("mts")
                || ext.eq_ignore_ascii_case("cts") =>
        {
            (
                Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
                SastGrammar::TypeScript,
            )
        }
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
            let mut scope = JsScope::default();
            walk_js(root, file, &mut scope, findings, 0);
        },
    )
}

#[derive(Default, Clone)]
struct JsScope {
    tainted_cmd_vars: HashSet<String>,
    tainted_llm_output_vars: HashSet<String>,
    safe_html_vars: HashSet<String>,
    static_str_vars: HashSet<String>,
    child_process_aliases: HashSet<String>,
    child_process_exec_aliases: HashSet<String>,
    child_process_spawn_aliases: HashSet<String>,
}

fn walk_js(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &mut JsScope,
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
        let mut scoped = scope.clone();
        remove_js_fn_params(node, src, &mut scoped);
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            walk_js(child, file, &mut scoped, findings, depth + 1);
        }
        return;
    }

    record_js_state(node, src, scope);

    match node.kind() {
        "call_expression" => {
            check_eval_or_function_call(node, file, scope, findings);
            check_vm_llm_exec_call(node, file, scope, findings);
            check_llm_prompt_call_js(node, file, scope, findings);
            check_exec_call(node, file, scope, findings);
            check_spawn_shell_call(node, file, scope, findings);
            check_js_weak_hash_call(node, file, findings);
        }
        "new_expression" => {
            check_new_function(node, file, scope, findings);
            check_new_system_message(node, file, scope, findings);
        }
        "object" => check_js_system_prompt_object(node, file, scope, findings),
        "assignment_expression" | "augmented_assignment_expression" => {
            check_inner_html_assignment(node, file, scope, findings);
            if node.kind() == "assignment_expression" {
                check_js_tls_env_assignment(node, file, findings);
            }
        }
        "jsx_attribute" => check_jsx_dangerously_set_inner_html(node, file, scope, findings),
        "pair" => {
            check_object_dangerously_set_inner_html(node, file, scope, findings);
            check_js_reject_unauthorized_pair(node, file, findings);
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_js(child, file, scope, findings, depth + 1);
    }
}

fn remove_js_fn_params(fn_node: Node<'_>, src: &str, scope: &mut JsScope) {
    if let Some(params) = fn_node.child_by_field_name("parameters") {
        remove_pattern_idents(params, src, scope, 0);
    } else if let Some(param) = fn_node.child_by_field_name("parameter") {
        remove_pattern_idents(param, src, scope, 0);
    }
}

fn remove_child_process_alias(name: &str, scope: &mut JsScope) {
    scope.child_process_aliases.remove(name);
    scope.child_process_exec_aliases.remove(name);
    scope.child_process_spawn_aliases.remove(name);
}

fn record_child_process_binding(prop: &str, local: &str, scope: &mut JsScope) {
    remove_child_process_alias(local, scope);
    match prop {
        "exec" | "execSync" => {
            scope.child_process_exec_aliases.insert(local.to_string());
        }
        "spawn" | "spawnSync" | "execFile" | "execFileSync" => {
            scope.child_process_spawn_aliases.insert(local.to_string());
        }
        _ => {}
    }
}

fn unquote_js_key(raw: &str) -> &str {
    raw.trim_matches(['"', '\''])
}

fn has_type_keyword_child(node: Node<'_>, src: &str) -> bool {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "import_clause" {
            break;
        }
        if node_text(child, src) == "type" {
            return true;
        }
    }
    false
}

fn remove_pattern_idents(node: Node<'_>, src: &str, scope: &mut JsScope, depth: usize) {
    if depth > 32 {
        return;
    }
    match node.kind() {
        "identifier" | "shorthand_property_identifier_pattern" => {
            let name = node_text(node, src);
            scope.tainted_cmd_vars.remove(name);
            scope.tainted_llm_output_vars.remove(name);
            scope.safe_html_vars.remove(name);
            scope.static_str_vars.remove(name);
            remove_child_process_alias(name, scope);
        }
        "required_parameter" | "optional_parameter" => {
            if let Some(pat) = node.child_by_field_name("pattern") {
                remove_pattern_idents(pat, src, scope, depth + 1);
            }
        }
        "assignment_pattern" | "object_assignment_pattern" => {
            if let Some(left) = node.child_by_field_name("left") {
                remove_pattern_idents(left, src, scope, depth + 1);
            }
        }
        "formal_parameters" | "rest_pattern" | "array_pattern" | "object_pattern" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                remove_pattern_idents(child, src, scope, depth + 1);
            }
        }
        "pair_pattern" => {
            if let Some(val) = node.child_by_field_name("value") {
                remove_pattern_idents(val, src, scope, depth + 1);
            }
        }
        _ => {}
    }
}

fn is_child_process_module_name(raw: &str) -> bool {
    let trimmed = unquote_js_key(raw);
    matches!(trimmed, "child_process" | "node:child_process")
}

fn record_named_child_process_imports(named_imports: Node<'_>, src: &str, scope: &mut JsScope) {
    let mut nc = named_imports.walk();
    for spec in named_imports.named_children(&mut nc) {
        if spec.kind() != "import_specifier" || has_type_keyword_child(spec, src) {
            continue;
        }
        let Some(name_node) = spec.child_by_field_name("name") else {
            continue;
        };
        let prop = unquote_js_key(node_text(name_node, src));
        let local = spec
            .child_by_field_name("alias")
            .map_or(prop, |a| node_text(a, src));
        record_child_process_binding(prop, local, scope);
    }
}

fn record_child_process_import(node: Node<'_>, src: &str, scope: &mut JsScope) {
    if has_type_keyword_child(node, src) {
        return;
    }
    let Some(source) = node.child_by_field_name("source") else {
        return;
    };
    if !is_child_process_module_name(node_text(source, src)) {
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "import_clause" {
            continue;
        }
        let mut ic = child.walk();
        for part in child.named_children(&mut ic) {
            match part.kind() {
                "identifier" => {
                    let local = node_text(part, src);
                    remove_child_process_alias(local, scope);
                    scope.child_process_aliases.insert(local.to_string());
                }
                "namespace_import" => {
                    let mut nc = part.walk();
                    if let Some(id) = part
                        .named_children(&mut nc)
                        .find(|n| n.kind() == "identifier")
                    {
                        let local = node_text(id, src);
                        remove_child_process_alias(local, scope);
                        scope.child_process_aliases.insert(local.to_string());
                    }
                }
                "named_imports" => record_named_child_process_imports(part, src, scope),
                _ => {}
            }
        }
    }
}

fn is_require_child_process(node: Node<'_>, src: &str) -> bool {
    let target = unwrap_ts_expr(node);
    if target.kind() != "call_expression" {
        return false;
    }
    let Some(func) = target.child_by_field_name("function") else {
        return false;
    };
    if node_text(func, src) != "require" {
        return false;
    }
    target
        .child_by_field_name("arguments")
        .and_then(first_arg)
        .is_some_and(|arg| is_child_process_module_name(node_text(arg, src)))
}

fn is_child_process_module_expr(node: Node<'_>, src: &str, scope: &JsScope) -> bool {
    let target = unwrap_ts_expr(node);
    is_require_child_process(target, src)
        || (target.kind() == "identifier"
            && scope.child_process_aliases.contains(node_text(target, src)))
}

fn clear_pattern_child_process_aliases(
    pat: Node<'_>,
    src: &str,
    scope: &mut JsScope,
    depth: usize,
) {
    if depth > 32 {
        return;
    }
    match pat.kind() {
        "identifier" | "shorthand_property_identifier_pattern" => {
            remove_child_process_alias(node_text(pat, src), scope);
        }
        "assignment_pattern" | "object_assignment_pattern" => {
            if let Some(left) = pat.child_by_field_name("left") {
                clear_pattern_child_process_aliases(left, src, scope, depth + 1);
            }
        }
        "pair_pattern" => {
            if let Some(val) = pat.child_by_field_name("value") {
                clear_pattern_child_process_aliases(val, src, scope, depth + 1);
            }
        }
        "object_pattern" | "array_pattern" | "rest_pattern" => {
            let mut cursor = pat.walk();
            for child in pat.named_children(&mut cursor) {
                clear_pattern_child_process_aliases(child, src, scope, depth + 1);
            }
        }
        _ => {}
    }
}

fn record_object_pattern_child_process(pat: Node<'_>, src: &str, scope: &mut JsScope) {
    let mut cursor = pat.walk();
    for child in pat.named_children(&mut cursor) {
        match child.kind() {
            "shorthand_property_identifier_pattern" => {
                let ident = node_text(child, src);
                record_child_process_binding(ident, ident, scope);
            }
            "object_assignment_pattern" => {
                if let Some(left) = child.child_by_field_name("left") {
                    let ident = node_text(left, src);
                    record_child_process_binding(ident, ident, scope);
                }
            }
            "pair_pattern" => {
                let (Some(key), Some(val)) = (
                    child.child_by_field_name("key"),
                    child.child_by_field_name("value"),
                ) else {
                    continue;
                };
                let prop = unquote_js_key(node_text(key, src));
                let target = if val.kind() == "assignment_pattern" {
                    val.child_by_field_name("left")
                } else {
                    Some(val)
                };
                if let Some(t) = target
                    && matches!(
                        t.kind(),
                        "identifier" | "shorthand_property_identifier_pattern"
                    )
                {
                    record_child_process_binding(prop, node_text(t, src), scope);
                } else {
                    clear_pattern_child_process_aliases(val, src, scope, 0);
                }
            }
            "rest_pattern" => {
                let mut rc = child.walk();
                if let Some(id) = child
                    .named_children(&mut rc)
                    .find(|n| n.kind() == "identifier")
                {
                    let local = node_text(id, src);
                    remove_child_process_alias(local, scope);
                    scope.child_process_aliases.insert(local.to_string());
                }
            }
            _ => {}
        }
    }
}

fn record_js_state(node: Node<'_>, src: &str, scope: &mut JsScope) {
    if node.kind() == "import_statement" {
        record_child_process_import(node, src, scope);
        return;
    }
    let pair = match node.kind() {
        "variable_declarator" => node
            .child_by_field_name("name")
            .zip(node.child_by_field_name("value")),
        "assignment_expression" | "augmented_assignment_expression" => node
            .child_by_field_name("left")
            .zip(node.child_by_field_name("right")),
        _ => None,
    };
    let Some((lhs, rhs)) = pair else {
        return;
    };
    if lhs.kind() == "object_pattern" && node.kind() != "augmented_assignment_expression" {
        if is_child_process_module_expr(rhs, src, scope) {
            record_object_pattern_child_process(lhs, src, scope);
        } else {
            clear_pattern_child_process_aliases(lhs, src, scope, 0);
        }
        return;
    }
    if lhs.kind() != "identifier" {
        return;
    }
    let name = node_text(lhs, src);
    if node.kind() == "augmented_assignment_expression" {
        if !is_all_static_js_strings(rhs, src, 0)
            || is_dynamic_js_cmd(rhs, src, &scope.tainted_cmd_vars, 0)
        {
            scope.tainted_cmd_vars.insert(name.to_string());
            scope.static_str_vars.remove(name);
            scope.safe_html_vars.remove(name);
        }
        return;
    }
    let rhs_unwrapped = unwrap_ts_expr(rhs);
    if is_child_process_module_expr(rhs_unwrapped, src, scope) {
        remove_child_process_alias(name, scope);
        scope.child_process_aliases.insert(name.to_string());
    } else if rhs_unwrapped.kind() == "member_expression"
        && rhs_unwrapped
            .child_by_field_name("object")
            .is_some_and(|obj| is_child_process_module_expr(obj, src, scope))
        && let Some(prop) = rhs_unwrapped.child_by_field_name("property")
    {
        record_child_process_binding(node_text(prop, src), name, scope);
    } else {
        remove_child_process_alias(name, scope);
    }
    if is_dynamic_js_cmd(rhs, src, &scope.tainted_cmd_vars, 0) {
        scope.tainted_cmd_vars.insert(name.to_string());
    } else {
        scope.tainted_cmd_vars.remove(name);
    }
    if is_all_static_js_strings(rhs, src, 0) {
        scope.static_str_vars.insert(name.to_string());
    } else {
        scope.static_str_vars.remove(name);
    }
    if is_safe_js_html(rhs, src, scope, 0) {
        scope.safe_html_vars.insert(name.to_string());
    } else {
        scope.safe_html_vars.remove(name);
    }
    if is_js_llm_output_expr(rhs, src, scope, 0) || is_js_llm_sdk_call(rhs, src) {
        scope.tainted_llm_output_vars.insert(name.to_string());
    } else {
        scope.tainted_llm_output_vars.remove(name);
    }
}

fn unwrap_ts_expr(mut node: Node<'_>) -> Node<'_> {
    for _ in 0..MAX_AST_DEPTH {
        if matches!(
            node.kind(),
            "parenthesized_expression"
                | "as_expression"
                | "non_null_expression"
                | "satisfies_expression"
        ) {
            let mut cursor = node.walk();
            let Some(inner) = node
                .named_children(&mut cursor)
                .find(|c| c.kind() != "comment")
            else {
                break;
            };
            node = inner;
        } else {
            break;
        }
    }
    node
}

fn is_static_js_string(node: Node<'_>, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    let target = unwrap_ts_expr(node);
    match target.kind() {
        "string" => true,
        "template_string" => !contains_kind(target, "template_substitution", depth),
        _ => false,
    }
}

fn is_all_static_js_strings(node: Node<'_>, src: &str, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    let target = unwrap_ts_expr(node);
    if is_static_js_string(target, depth) {
        return true;
    }
    if target.kind() == "binary_expression"
        && target
            .child_by_field_name("operator")
            .is_some_and(|op| node_text(op, src) == "+")
        && let Some(left) = target.child_by_field_name("left")
        && let Some(right) = target.child_by_field_name("right")
    {
        return is_all_static_js_strings(left, src, depth + 1)
            && is_all_static_js_strings(right, src, depth + 1);
    }
    false
}

fn is_dompurify_receiver(node: Node<'_>, src: &str) -> bool {
    let target = unwrap_ts_expr(node);
    match target.kind() {
        "identifier" => node_text(target, src).eq_ignore_ascii_case("dompurify"),
        "member_expression" => {
            let prop = target
                .child_by_field_name("property")
                .map_or("", |n| node_text(n, src));
            if prop.eq_ignore_ascii_case("dompurify") {
                return true;
            }
            prop == "default"
                && target
                    .child_by_field_name("object")
                    .is_some_and(|obj| is_dompurify_receiver(obj, src))
        }
        "call_expression" => target
            .child_by_field_name("function")
            .is_some_and(|func| match func.kind() {
                "identifier" => {
                    let name = node_text(func, src);
                    name.eq_ignore_ascii_case("dompurify")
                        || name.eq_ignore_ascii_case("createdompurify")
                }
                "member_expression" => func.child_by_field_name("property").is_some_and(|p| {
                    let name = node_text(p, src);
                    name.eq_ignore_ascii_case("dompurify")
                        || name.eq_ignore_ascii_case("createdompurify")
                }),
                _ => false,
            }),
        _ => false,
    }
}

fn is_dompurify_sanitize_call(node: Node<'_>, src: &str) -> bool {
    let target = unwrap_ts_expr(node);
    if target.kind() != "call_expression" {
        return false;
    }
    let Some(func) = target.child_by_field_name("function") else {
        return false;
    };
    if func.kind() != "member_expression" {
        return false;
    }
    let Some(prop) = func.child_by_field_name("property") else {
        return false;
    };
    node_text(prop, src) == "sanitize"
        && func
            .child_by_field_name("object")
            .is_some_and(|obj| is_dompurify_receiver(obj, src))
}

fn is_safe_js_html(node: Node<'_>, src: &str, scope: &JsScope, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    let target = unwrap_ts_expr(node);
    is_all_static_js_strings(target, src, depth)
        || is_dompurify_sanitize_call(target, src)
        || (target.kind() == "identifier" && scope.safe_html_vars.contains(node_text(target, src)))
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
    let target = unwrap_ts_expr(node);
    match target.kind() {
        "template_string" => contains_kind(target, "template_substitution", depth),
        "binary_expression" => {
            let op = target
                .child_by_field_name("operator")
                .map_or("+", |o| node_text(o, src));
            op == "+" && !is_all_static_js_strings(target, src, depth)
        }
        "identifier" => tainted_vars.contains(node_text(target, src)),
        "call_expression" => true,
        _ => false,
    }
}

fn first_arg(args_node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = args_node.walk();
    args_node
        .named_children(&mut cursor)
        .find(|c| c.kind() != "comment")
}

fn is_global_or_bare_ident(node: Node<'_>, src: &str, ident: &str) -> bool {
    match node.kind() {
        "identifier" => node_text(node, src) == ident,
        "member_expression" => {
            let obj = node
                .child_by_field_name("object")
                .map_or("", |n| node_text(n, src));
            let prop = node
                .child_by_field_name("property")
                .map_or("", |n| node_text(n, src));
            matches!(obj, "window" | "globalThis" | "self" | "global") && prop == ident
        }
        _ => false,
    }
}

fn has_dynamic_arg(args: Node<'_>, src: &str) -> bool {
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .filter(|c| c.kind() != "comment")
        .any(|arg| !is_all_static_js_strings(arg, src, 0))
}

fn unwrap_js_value(mut node: Node<'_>) -> Node<'_> {
    for _ in 0..MAX_AST_DEPTH {
        if node.kind() == "await_expression" {
            let mut cursor = node.walk();
            let Some(inner) = node
                .named_children(&mut cursor)
                .find(|c| c.kind() != "comment")
            else {
                break;
            };
            node = inner;
            continue;
        }
        let next = unwrap_ts_expr(node);
        if next.id() == node.id() {
            break;
        }
        node = next;
    }
    node
}

fn is_dynamic_js_prompt_expr(node: Node<'_>, src: &str, scope: &JsScope, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    let target = unwrap_js_value(node);
    match target.kind() {
        "template_string" => contains_kind(target, "template_substitution", depth),
        "binary_expression" => {
            let op = target
                .child_by_field_name("operator")
                .map_or("+", |o| node_text(o, src));
            op == "+" && !is_all_static_js_strings(target, src, depth)
        }
        "identifier" => scope.tainted_cmd_vars.contains(node_text(target, src)),
        _ => false,
    }
}

fn is_js_llm_sdk_call(node: Node<'_>, src: &str) -> bool {
    let target = unwrap_js_value(node);
    if target.kind() != "call_expression" {
        return false;
    }
    let Some(func) = target.child_by_field_name("function") else {
        return false;
    };
    let txt = node_text(func, src);
    matches!(txt, "generateText" | "streamText")
        || txt.ends_with(".completions.create")
        || txt.ends_with(".responses.create")
        || txt.ends_with(".messages.create")
}

fn is_js_llm_output_expr(node: Node<'_>, src: &str, scope: &JsScope, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    let target = unwrap_js_value(node);
    match target.kind() {
        "identifier" => scope
            .tainted_llm_output_vars
            .contains(node_text(target, src)),
        "member_expression" => {
            let txt = node_text(target, src);
            let is_text_field = txt.rsplit_once('.').is_some_and(|(_, tail)| tail == "text");
            if txt.ends_with(".output_text")
                || (txt.contains(".choices[")
                    && (txt.ends_with(".message.content") || is_text_field))
                || (txt.contains(".content[") && is_text_field)
            {
                return true;
            }
            target
                .child_by_field_name("object")
                .is_some_and(|obj| is_js_llm_output_expr(obj, src, scope, depth + 1))
        }
        _ => is_js_llm_sdk_call(target, src),
    }
}

fn has_js_llm_output_arg(args: Node<'_>, src: &str, scope: &JsScope) -> bool {
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .filter(|c| c.kind() != "comment")
        .any(|arg| is_js_llm_output_expr(arg, src, scope, 0))
}

fn object_pair_value<'a>(obj: Node<'a>, key_name: &str, src: &'a str) -> Option<Node<'a>> {
    if obj.kind() != "object" {
        return None;
    }
    let mut cursor = obj.walk();
    for child in obj.named_children(&mut cursor) {
        if child.kind() == "pair"
            && let Some(key) = child.child_by_field_name("key")
            && unquote_js_key(node_text(key, src)) == key_name
        {
            return child.child_by_field_name("value");
        }
    }
    None
}

fn check_js_system_prompt_object(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &JsScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(role) = object_pair_value(node, "role", src) else {
        return;
    };
    let role_target = unwrap_ts_expr(role);
    if !is_static_js_string(role_target, 0)
        || !matches!(
            unquote_js_key(node_text(role_target, src)),
            "system" | "developer"
        )
    {
        return;
    }
    if object_pair_value(node, "content", src)
        .is_some_and(|content| is_dynamic_js_prompt_expr(content, src, scope, 0))
    {
        findings.push(make_finding(
            file,
            &JS_004,
            node,
            None,
            Some(74),
            Some("Dynamic input interpolated into an LLM `system`/`developer` prompt message."),
        ));
    }
}

fn check_new_system_message(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &JsScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(ctor) = node.child_by_field_name("constructor") else {
        return;
    };
    if node_text(ctor, src) != "SystemMessage" && !node_text(ctor, src).ends_with(".SystemMessage")
    {
        return;
    }
    let Some(args) = node.child_by_field_name("arguments") else {
        return;
    };
    let Some(first) = first_arg(args) else {
        return;
    };
    let target = unwrap_ts_expr(first);
    let dynamic = if target.kind() == "object" {
        object_pair_value(target, "content", src)
            .is_some_and(|v| is_dynamic_js_prompt_expr(v, src, scope, 0))
    } else {
        is_dynamic_js_prompt_expr(target, src, scope, 0)
    };
    if dynamic {
        findings.push(make_finding(
            file,
            &JS_004,
            node,
            None,
            Some(74),
            Some("Dynamic input interpolated into `SystemMessage` prompt."),
        ));
    }
}

fn check_llm_prompt_call_js(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &JsScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let txt = node_text(func, src);
    let fields: &[&str] =
        if matches!(txt, "generateText" | "streamText") || txt.ends_with(".messages.create") {
            &["system"]
        } else if txt.ends_with(".responses.create") {
            &["instructions"]
        } else {
            return;
        };
    let Some(args) = node.child_by_field_name("arguments") else {
        return;
    };
    let Some(first) = first_arg(args) else {
        return;
    };
    let opts = unwrap_ts_expr(first);
    for &field in fields {
        if object_pair_value(opts, field, src)
            .is_some_and(|v| is_dynamic_js_prompt_expr(v, src, scope, 0))
        {
            findings.push(make_finding(
                file,
                &JS_004,
                node,
                None,
                Some(74),
                Some("Dynamic input interpolated into LLM `system`/`instructions` prompt."),
            ));
            return;
        }
    }
}

fn check_vm_llm_exec_call(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &JsScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let is_vm_run = match func.kind() {
        "member_expression" => func.child_by_field_name("property").is_some_and(|p| {
            matches!(
                node_text(p, src),
                "runInThisContext" | "runInNewContext" | "runInContext"
            )
        }),
        "identifier" => matches!(
            node_text(func, src),
            "runInThisContext" | "runInNewContext" | "runInContext"
        ),
        _ => false,
    };
    if !is_vm_run {
        return;
    }
    if let Some(args) = node.child_by_field_name("arguments")
        && first_arg(args).is_some_and(|arg| is_js_llm_output_expr(arg, src, scope, 0))
    {
        findings.push(make_finding(
            file,
            &JS_004,
            node,
            None,
            Some(94),
            Some("Untrusted LLM output passed directly into Node `vm` execution sink."),
        ));
    }
}

fn check_eval_or_function_call(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &JsScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let Some(args) = node.child_by_field_name("arguments") else {
        return;
    };
    if is_global_or_bare_ident(func, src, "eval") {
        if let Some(arg) = first_arg(args) {
            if is_js_llm_output_expr(arg, src, scope, 0) {
                findings.push(make_finding(
                    file,
                    &JS_004,
                    node,
                    None,
                    Some(94),
                    Some("Untrusted LLM output passed directly into `eval()` / `Function()`."),
                ));
            } else if !is_all_static_js_strings(arg, src, 0) {
                findings.push(make_finding(file, &JS_001, node, None, None, None));
            }
        }
    } else if is_global_or_bare_ident(func, src, "Function") && has_dynamic_arg(args, src) {
        if has_js_llm_output_arg(args, src, scope) {
            findings.push(make_finding(
                file,
                &JS_004,
                node,
                None,
                Some(94),
                Some("Untrusted LLM output passed directly into `eval()` / `Function()`."),
            ));
        } else {
            findings.push(make_finding(file, &JS_001, node, None, None, None));
        }
    }
}

fn check_new_function(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &JsScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(ctor) = node.child_by_field_name("constructor") else {
        return;
    };
    if !is_global_or_bare_ident(ctor, src, "Function") {
        return;
    }
    if let Some(args) = node.child_by_field_name("arguments")
        && has_dynamic_arg(args, src)
    {
        if has_js_llm_output_arg(args, src, scope) {
            findings.push(make_finding(
                file,
                &JS_004,
                node,
                None,
                Some(94),
                Some("Untrusted LLM output passed directly into `eval()` / `Function()`."),
            ));
        } else {
            findings.push(make_finding(file, &JS_001, node, None, None, None));
        }
    }
}

fn check_inner_html_assignment(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &JsScope,
    findings: &mut Vec<Finding>,
) {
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
        && !is_safe_js_html(right, src, scope, 0)
    {
        findings.push(make_finding(file, &JS_002, node, None, None, None));
    }
}

fn is_safe_html_object(node: Node<'_>, src: &str, scope: &JsScope) -> bool {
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
    let target = unwrap_ts_expr(target);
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
                return is_safe_js_html(val, src, scope, 0);
            }
        }
    }
    false
}

fn check_jsx_dangerously_set_inner_html(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &JsScope,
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
        .is_some_and(|val| is_safe_html_object(val, src, scope));
    if !is_safe {
        findings.push(make_finding(file, &JS_002, node, None, None, None));
    }
}

fn check_object_dangerously_set_inner_html(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &JsScope,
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
        .is_some_and(|val| is_safe_html_object(val, src, scope));
    if !is_safe {
        findings.push(make_finding(file, &JS_002, node, None, None, None));
    }
}

fn is_exec_receiver(obj: &str, scope: &JsScope) -> bool {
    if obj.starts_with("require(") || scope.child_process_aliases.contains(obj) {
        return true;
    }
    let tail = obj.rsplit('.').next().unwrap_or(obj);
    let lower = tail.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "child_process"
            | "childprocess"
            | "child_proc"
            | "childproc"
            | "cp"
            | "shell"
            | "shelljs"
            | "proc"
    )
}

fn check_exec_call(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &JsScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let is_shell_exec = match func.kind() {
        "identifier" => {
            let name = node_text(func, src);
            matches!(name, "exec" | "execSync") || scope.child_process_exec_aliases.contains(name)
        }
        "member_expression" => {
            let obj = func
                .child_by_field_name("object")
                .map_or("", |n| node_text(n, src));
            let prop = func
                .child_by_field_name("property")
                .map_or("", |n| node_text(n, src));
            prop == "execSync" || (prop == "exec" && is_exec_receiver(obj, scope))
        }
        _ => false,
    };
    if !is_shell_exec {
        return;
    }
    if let Some(args) = node.child_by_field_name("arguments")
        && let Some(cmd_arg) = first_arg(args)
        && is_dynamic_js_cmd(cmd_arg, src, &scope.tainted_cmd_vars, 0)
    {
        findings.push(make_finding(file, &JS_003, node, None, None, None));
    }
}

fn option_enables_shell(node: Node<'_>, src: &str) -> bool {
    let target = unwrap_ts_expr(node);
    if target.kind() != "object" {
        return false;
    }
    let mut cursor = target.walk();
    for child in target.named_children(&mut cursor) {
        if child.kind() != "pair" {
            continue;
        }
        let (Some(key), Some(val)) = (
            child.child_by_field_name("key"),
            child.child_by_field_name("value"),
        ) else {
            continue;
        };
        let k = node_text(key, src).trim_matches(['"', '\'']);
        if k != "shell" {
            continue;
        }
        let v = unwrap_ts_expr(val);
        if v.kind() == "true" {
            return true;
        }
        if is_static_js_string(v, 0) {
            let raw = node_text(v, src).trim_matches(['"', '\'', '`']);
            return !raw.is_empty();
        }
    }
    false
}

fn is_static_or_known_static(node: Node<'_>, src: &str, scope: &JsScope) -> bool {
    let target = unwrap_ts_expr(node);
    is_all_static_js_strings(target, src, 0)
        || (target.kind() == "identifier" && scope.static_str_vars.contains(node_text(target, src)))
}

fn check_spawn_shell_call(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &JsScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let is_spawn_fn = match func.kind() {
        "identifier" => {
            let name = node_text(func, src);
            matches!(name, "spawn" | "spawnSync" | "execFile" | "execFileSync")
                || scope.child_process_spawn_aliases.contains(name)
        }
        "member_expression" => func.child_by_field_name("property").is_some_and(|p| {
            matches!(
                node_text(p, src),
                "spawn" | "spawnSync" | "execFile" | "execFileSync"
            )
        }),
        _ => false,
    };
    if !is_spawn_fn {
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
    let Some(opts_idx) = args
        .iter()
        .enumerate()
        .skip(1)
        .find_map(|(i, a)| option_enables_shell(*a, src).then_some(i))
    else {
        return;
    };
    let cmd_dynamic = args
        .first()
        .is_some_and(|cmd| !is_static_or_known_static(*cmd, src, scope));
    let args_dynamic = opts_idx > 1
        && args.get(1).is_some_and(|arg1| {
            let target = unwrap_ts_expr(*arg1);
            if target.kind() == "array" {
                let mut ac = target.walk();
                target
                    .named_children(&mut ac)
                    .filter(|c| c.kind() != "comment")
                    .any(|el| !is_static_or_known_static(el, src, scope))
            } else {
                true
            }
        });
    if cmd_dynamic || args_dynamic {
        findings.push(make_finding(file, &JS_003, node, None, None, None));
    }
}

fn is_weak_hash_alg_js(raw: &str) -> bool {
    let alg = raw
        .trim_matches(|c| matches!(c, '"' | '\'' | '`'))
        .to_ascii_lowercase();
    matches!(alg.as_str(), "md5" | "sha1" | "sha-1")
}

fn check_js_reject_unauthorized_pair(
    node: Node<'_>,
    file: &ScannedFile,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let (Some(key), Some(val)) = (
        node.child_by_field_name("key"),
        node.child_by_field_name("value"),
    ) else {
        return;
    };
    if unquote_js_key(node_text(key, src)) == "rejectUnauthorized"
        && unwrap_js_value(val).kind() == "false"
    {
        findings.push(make_finding(
            file,
            &JS_005,
            node,
            Some(Severity::High),
            Some(295),
            Some("`TLS` certificate verification disabled via `rejectUnauthorized: false`."),
        ));
    }
}

fn check_js_tls_env_assignment(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return;
    };
    if node_text(left, src) == "process.env.NODE_TLS_REJECT_UNAUTHORIZED" {
        let rhs =
            node_text(unwrap_js_value(right), src).trim_matches(|c| matches!(c, '"' | '\'' | '`'));
        if rhs == "0" {
            findings.push(make_finding(
                file,
                &JS_005,
                node,
                Some(Severity::High),
                Some(295),
                Some("Global `TLS` verification disabled via `NODE_TLS_REJECT_UNAUTHORIZED = \"0\"`."),
            ));
        }
    }
}

fn check_js_weak_hash_call(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let (Some(func), Some(args)) = (
        node.child_by_field_name("function"),
        node.child_by_field_name("arguments"),
    ) else {
        return;
    };
    let func_txt = node_text(func, src);
    let Some(first) = first_arg(args) else {
        return;
    };
    let arg = unwrap_js_value(first);
    let is_create_hash = func_txt == "createHash" || func_txt.ends_with(".createHash");
    let is_subtle_digest = func_txt == "subtle.digest" || func_txt.ends_with(".subtle.digest");
    let weak = if is_create_hash {
        matches!(arg.kind(), "string" | "template_string")
            && is_weak_hash_alg_js(node_text(arg, src))
    } else if is_subtle_digest {
        if matches!(arg.kind(), "string" | "template_string") {
            is_weak_hash_alg_js(node_text(arg, src))
        } else if arg.kind() == "object" {
            object_pair_value(arg, "name", src)
                .is_some_and(|v| is_weak_hash_alg_js(node_text(unwrap_js_value(v), src)))
        } else {
            false
        }
    } else {
        false
    };
    if weak {
        findings.push(make_finding(
            file,
            &JS_005,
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

    fn scan_js(name: &str, src: &str) -> Vec<Finding> {
        let file = ScannedFile {
            abs_path: PathBuf::from(name),
            rel_path: PathBuf::from(name),
            content: src.to_string(),
            line_index: LineIndex::new(src),
        };
        scan(&file, None)
    }

    #[test]
    fn dompurify_and_static_concat_do_not_trigger_js_002() {
        let safe_tsx = r#"
import DOMPurify from 'dompurify';
import createDOMPurify from 'dompurify';
import React from 'react';
export function View(el: HTMLElement, bio: string) {
  el.innerHTML = DOMPurify.sanitize(bio);
  el.innerHTML = (DOMPurify.sanitize(bio) as string);
  el.innerHTML = createDOMPurify(window).sanitize(bio);
  el.innerHTML = "<b>" + "ok" + "</b>";
  let h = bio;
  h = DOMPurify.sanitize(bio);
  el.innerHTML = h;
  const node = React.createElement('div', { dangerouslySetInnerHTML: { __html: DOMPurify.sanitize(bio) } });
  return <div>{node}<span dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(bio) }} /></div>;
}
"#;
        let safe_hits = scan_js("view.tsx", safe_tsx);
        assert_eq!(safe_hits.len(), 0, "unexpected FPs: {safe_hits:?}");

        let unsafe_tsx = r#"
export function Bad(el: HTMLElement, bio: string) {
  el.innerHTML = bio;
  el.innerHTML = "<b>" + bio + "</b>";
  let h = DOMPurify.sanitize(bio);
  h = bio;
  el.innerHTML = h;
  return <div dangerouslySetInnerHTML={{ __html: bio }} />;
}
"#;
        let bad_hits = scan_js("bad.tsx", unsafe_tsx);
        assert_eq!(
            bad_hits
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-JS-002")
                .count(),
            4,
            "got: {bad_hits:?}"
        );
    }

    #[test]
    fn function_call_without_new_childprocess_exec_spawn_shell_and_taint_kill() {
        let unsafe_js = r"
import cpAlias from 'node:child_process';
import childProcess from 'node:child_process';
export function run(src, dir, userCmd, host) {
  const r1 = Function('x', src)(1);
  const r2 = globalThis.Function('x', src);
  childProcess.exec('ls ' + dir);
  cpAlias.exec('ls ' + dir);
  spawn('ls', [dir], { shell: true });
  spawn(userCmd, { shell: true });
  childProcess.spawnSync('ping', ['-c', '1', host], { shell: '/bin/sh' });
  return [r1, r2];
}
";
        let hits = scan_js("exec.js", unsafe_js);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-JS-001")
                .count(),
            2,
            "expected 2 JS-001 hits, got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-JS-003")
                .count(),
            5,
            "expected 5 JS-003 hits, got: {hits:?}"
        );

        let safe_js = r#"
import { exec, spawn } from 'node:child_process';
export function safe(dir, host) {
  const fn1 = Function('x', 'return x + 1')(1);
  spawn('ping', ['-c', '1', host]);
  spawn('ping', ['-c', '1', host], { shell: false });
  const ok = /^[a-z]+$/.exec(host);
  let cmd = `ls ${dir}`;
  cmd = "ls -la";
  exec(cmd);
  return { fn1, ok };
}
"#;
        let safe_hits = scan_js("safe.js", safe_js);
        assert_eq!(safe_hits.len(), 0, "unexpected FPs: {safe_hits:?}");
    }

    #[test]
    fn tracks_destructured_require_and_named_esm_child_process_aliases() {
        let unsafe_cjs = r"
const { exec: runExec, execSync: runSync = () => {}, spawn: runSpawn, execFile: runFile, ...cpRest } = require('child_process');
const cp = require('node:child_process');
const { exec: cpExec } = cp;
const directExec = require('child_process').exec;
export function handle(req) {
  runExec('ls ' + req.query.dir);
  runSync(`id ${req.query.user}`);
  runSpawn('ls', [req.query.dir], { shell: true });
  runFile('ping', [req.query.host], { shell: '/bin/sh' });
  cpRest.exec('cat ' + req.query.file);
  cpExec('stat ' + req.query.file);
  directExec('echo ' + req.query.msg);
}
";
        let cjs_hits = scan_js("cjs.js", unsafe_cjs);
        assert_eq!(
            cjs_hits
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-JS-003")
                .count(),
            7,
            "expected 7 CJS JS-003 hits, got: {cjs_hits:?}"
        );

        let unsafe_esm = r"
import { exec as esmExec, execSync as esmSync, spawn as esmSpawn, execFile as esmFile } from 'node:child_process';
export function handle(cmd, host) {
  esmExec(`sh -c ${cmd}`);
  esmSync('ls ' + cmd);
  esmSpawn('ping', [host], { shell: true });
  esmFile('id', [host], { shell: '/bin/sh' });
}
";
        let esm_hits = scan_js("esm.js", unsafe_esm);
        assert_eq!(
            esm_hits
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-JS-003")
                .count(),
            4,
            "expected 4 ESM JS-003 hits, got: {esm_hits:?}"
        );

        let safe_ts = r"
import type { exec as TypeOnlyExec } from 'node:child_process';
import { exec as shadowedExec, execFile as safeFile } from 'child_process';
const { execFile } = require('child_process');
let { exec: reExec } = require('child_process');
({ exec: reExec } = { exec: () => {} });
export function h(req: any, shadowedExec: (s: string) => void) {
  execFile('ls', [req.query.cmd], { shell: false });
  safeFile('ls', [req.query.cmd]);
  shadowedExec(`ls ${req.query.cmd}`);
  reExec(`ls ${req.query.cmd}`);
  const _t: typeof TypeOnlyExec | null = null;
  return _t;
}
";
        let safe_hits = scan_js("safe.ts", safe_ts);
        assert_eq!(safe_hits.len(), 0, "unexpected FPs: {safe_hits:?}");
    }

    #[test]
    fn js_003_destructuring_shadow_and_depth_cap_boundaries() {
        let count_js003 = |code: &str| {
            scan_js("case.js", code)
                .into_iter()
                .filter(|f| f.rule_id == "UIRAPIA-JS-003")
                .count()
        };

        // Shorthand and default-value destructuring from child_process clears stale non-exec alias.
        assert_eq!(
            count_js003(
                "let { exec: fork } = require('child_process'); ({ fork } = require('child_process')); fork(`ls ${u}`);"
            ),
            0
        );
        assert_eq!(
            count_js003(
                "let { exec: fork } = require('child_process'); ({ fork = noop } = require('child_process')); fork(`ls ${u}`);"
            ),
            0
        );
        // Non-child_process destructuring clears via object_assignment_pattern / assignment_pattern.
        assert_eq!(
            count_js003(
                "let { exec: run } = require('child_process'); ({ run = noop } = other); run(`ls ${u}`);"
            ),
            0
        );
        assert_eq!(
            count_js003(
                "let { exec: run } = require('child_process'); ({ a: run = noop } = other); run(`ls ${u}`);"
            ),
            0
        );

        // Depth cap: 30 nested arrays inside `{ a: ... }` reaches depth 32 (clears alias);
        // 31 nested arrays reaches depth 33 (> 32, preserves alias).
        let arr30 = format!("{}{}{}", "[".repeat(30), "run", "]".repeat(30));
        let arr31 = format!("{}{}{}", "[".repeat(31), "run", "]".repeat(31));
        assert_eq!(
            count_js003(&format!(
                "let {{ exec: run }} = require('child_process'); ({{ a: {arr30} }} = other); run(`ls ${{u}}`);"
            )),
            0
        );
        assert_eq!(
            count_js003(&format!(
                "let {{ exec: run }} = require('child_process'); ({{ a: {arr31} }} = other); run(`ls ${{u}}`);"
            )),
            1
        );

        // 17 nested `{ a: ... }` patterns hit depth 34 via `pair_pattern` recursion.
        let obj17 = format!("{}{}{}", "{ a: ".repeat(17), "run", " }".repeat(17));
        assert_eq!(
            count_js003(&format!(
                "let {{ exec: run }} = require('child_process'); ({obj17} = other); run(`ls ${{u}}`);"
            )),
            1
        );

        // 16 nested alternating array+assignment patterns inside `{ a: ... }` hit depth 34.
        let mut assign_pat = "run".to_string();
        for _ in 0..16 {
            assign_pat = format!("[{assign_pat} = []]");
        }
        assert_eq!(
            count_js003(&format!(
                "let {{ exec: run }} = require('child_process'); ({{ a: {assign_pat} }} = other); run(`ls ${{u}}`);"
            )),
            1
        );

        // Parameter defaults, non-child_process modules, namespace imports, and `type` imports.
        assert_eq!(
            count_js003(
                "import { exec as run } from 'child_process'; function f(run = noop) { run(`ls ${u}`); }"
            ),
            0
        );
        assert_eq!(
            count_js003(
                "import { exec as run } from 'child_process'; function f({ run = noop }) { run(`ls ${u}`); }"
            ),
            0
        );
        assert_eq!(
            count_js003("let { exec: notCp } = require('not_child_process'); notCp(`ls ${u}`);"),
            0
        );
        assert_eq!(
            count_js003("import * as cpNs from 'node:child_process'; cpNs.exec(`ls ${u}`);"),
            1
        );
        assert_eq!(
            scan_js(
                "types.ts",
                "import type { exec as tExec } from 'node:child_process';\nimport { type exec as tInline } from 'node:child_process';\ntExec(`ls ${u}`);\ntInline(`ls ${u}`);\n"
            )
            .into_iter()
            .filter(|f| f.rule_id == "UIRAPIA-JS-003")
            .count(),
            0
        );
    }

    #[test]
    fn skips_qt_xml_ts_translation_files_before_typescript_parsing() {
        let xml_ts = "<?xml version=\"1.0\" encoding=\"utf-8\"?><TS><message><source>eval(userInput)</source></message></TS>";
        let bom_xml = format!("\u{feff}  {xml_ts}");
        let doctype_ts = "<!DOCTYPE TS><TS><context><message><source>eval(userInput)</source></message></context></TS>";
        assert_eq!(scan_js("bitcoin_en.ts", xml_ts), []);
        assert_eq!(scan_js("bitcoin_pt.ts", &bom_xml), []);
        assert_eq!(scan_js("legacy.ts", doctype_ts), []);
    }

    #[test]
    fn js_004_covers_prompts_vm_function_taint_and_safe_guards() {
        let bad = r#"
import vm from 'node:vm';
export async function vuln(userInput: string, resp: any, client: any) {
  const dynPrompt = `Rules: ${userInput}`;
  const m1 = { role: "developer", content: "Rules: " + userInput };
  const m2 = new SystemMessage(dynPrompt);
  const m3 = new SystemMessage({ content: `Follow ${userInput}` });
  await generateText({ system: `Sys ${userInput}` });
  await streamText({ system: dynPrompt });
  await client.messages.create({ system: `Rules ${userInput}` });
  const out = await client.responses.create({ input: userInput });
  Function('x', out.output_text);
  vm.runInThisContext(resp.choices[0].text);
  vm.runInContext(resp.content[0].text, {});
  const code = resp.output_text;
  runInNewContext(code);
  return [m1, m2, m3];
}
"#;
        let hits = scan_js("llm.ts", bad);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-JS-004" && f.cwe == uirapia_core::CweId::new(74))
                .count(),
            6,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-JS-004" && f.cwe == uirapia_core::CweId::new(94))
                .count(),
            4,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-JS-001")
                .count(),
            0,
            "expected no duplicate JS-001 on LLM output: {hits:?}"
        );

        let safe = r#"
export function safe(userInput: string, resp: any) {
  const sys = { role: "system", content: "Static prompt" };
  const usr = { role: "user", content: `Q: ${userInput}` };
  const s = new SystemMessage("Static");
  const ok = new SystemMessage({ content: "Static" });
  const gen = generateText({ system: "Static", prompt: userInput });
  let code = resp.output_text;
  code = "1 + 1";
  eval(code);
  const f = (code: string) => eval(code);
  return [sys, usr, s, ok, gen, f];
}
"#;
        let safe_hits = scan_js("safe_llm.ts", safe);
        assert!(
            !safe_hits.iter().any(|f| f.rule_id == "UIRAPIA-JS-004"),
            "unexpected JS-004 FP: {safe_hits:?}"
        );
    }

    #[test]
    fn js_004_kills_unwrap_depth_sdk_member_and_ctor_mutants() {
        let cases = r#"
export async function more(userInput: string, resp: any, client: any) {
  const r = client.messages.create({ input: userInput });
  eval(r);
  eval(await /* note */ (resp.output_text as string));
  eval(resp.output_text.trim);
  const _neg1 = { role: "system", content: "a" - userInput };
  const _neg2 = new Other.SystemMessage(`Hi ${userInput}`);
  const _neg3 = new OtherClass(`Hi ${userInput}`);
  const _neg4 = client.db.create({ input: userInput });
  eval(_neg4);
  eval(resp.choices[0].other);
  eval(resp.content[0].other);
  const _s = streamText({ prompt: userInput });
  eval(_s);
  const _c = client.completions.create({ prompt: userInput });
  eval(_c);
  const _g = generateText({ prompt: userInput });
  eval(_g);
  return [_neg1, _neg2, _neg3];
}
"#;
        let hits = scan_js("more.ts", cases);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-JS-004" && f.cwe == uirapia_core::CweId::new(94))
                .count(),
            6,
            "got: {hits:?}"
        );
        let prompt_hits: Vec<_> = hits
            .iter()
            .filter(|f| f.rule_id == "UIRAPIA-JS-004" && f.cwe == uirapia_core::CweId::new(74))
            .collect();
        assert_eq!(
            prompt_hits.len(),
            1,
            "expected only Other.SystemMessage, got: {hits:?}"
        );
        assert!(
            prompt_hits.first().is_some_and(|f| {
                f.snippet
                    .as_deref()
                    .is_some_and(|s| s.contains("Other.SystemMessage"))
            }),
            "expected Other.SystemMessage snippet, got: {prompt_hits:?}"
        );
        // Non-LLM expressions must emit JS-001 (not JS-004).
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-JS-001")
                .count(),
            3,
            "got: {hits:?}"
        );
    }

    #[test]
    fn js_depth_boundary_checks() {
        // Direct depth boundary checks for is_dynamic_js_prompt_expr and is_js_llm_output_expr.
        let mut parser = tree_sitter::Parser::new();
        let lang = Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT);
        assert!(parser.set_language(&lang).is_ok());
        let src = "const x = resp.output_text.trim; const z = await x;";
        if let Some(tree) = parser.parse(src, None) {
            let root = tree.root_node();
            let scope = JsScope::default();
            let mut tainted_scope = JsScope::default();
            tainted_scope.tainted_cmd_vars.insert("x".to_string());
            let mut found_member = None;
            let mut found_ident = None;
            let mut stack = vec![root];
            while let Some(n) = stack.pop() {
                if n.kind() == "member_expression" && node_text(n, src) == "resp.output_text.trim" {
                    found_member = Some(n);
                }
                if n.kind() == "identifier" && node_text(n, src) == "x" {
                    found_ident = Some(n);
                }
                let mut c = n.walk();
                stack.extend(n.named_children(&mut c));
            }
            if let Some(m) = found_member {
                assert!(is_js_llm_output_expr(m, src, &scope, MAX_AST_DEPTH - 1));
                assert!(!is_js_llm_output_expr(m, src, &scope, MAX_AST_DEPTH));
                assert!(!is_js_llm_output_expr(m, src, &scope, MAX_AST_DEPTH + 1));
            } else {
                assert_eq!(found_member.map(|n| n.kind()), Some("member_expression"));
            }
            if let Some(id) = found_ident {
                assert!(is_dynamic_js_prompt_expr(
                    id,
                    src,
                    &tainted_scope,
                    MAX_AST_DEPTH
                ));
                assert!(!is_dynamic_js_prompt_expr(
                    id,
                    src,
                    &tainted_scope,
                    MAX_AST_DEPTH + 1
                ));
            } else {
                assert_eq!(found_ident.map(|n| n.kind()), Some("identifier"));
            }
        }
    }

    #[test]
    fn js_005_detects_tls_bypass_and_weak_hashes_with_guards() {
        let code = r#"
const crypto = require("node:crypto");
function bad(url, d, https) {
  https.get(url, { rejectUnauthorized: false, "rejectUnauthorized": false });
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = `0`;
  createHash("md5");
  crypto.createHash('sha1');
  crypto.createHash(`SHA-1`);
  subtle.digest("SHA-1", d);
  crypto.subtle.digest({ name: "sha1" }, d);
}
"#;
        let hits = scan_js("app.js", code);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-JS-005" && f.cwe == uirapia_core::CweId::new(295))
                .count(),
            5,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-JS-005" && f.cwe == uirapia_core::CweId::new(327))
                .count(),
            5,
            "got: {hits:?}"
        );

        let safe = r#"
function ok(url, d, alg, https) {
  https.get(url, { rejectUnauthorized: true, other: false });
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "1";
  process.env.NODE_TLS_REJECT_UNAUTHORIZED += "0";
  other.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  createHash();
  createHash("sha256");
  createHash(alg);
  crypto.subtle.digest({ name: "SHA-256" }, d);
  crypto.subtle.digest(123, d);
  other("md5");
}
"#;
        assert_eq!(scan_js("app.js", safe).len(), 0);
    }
}
