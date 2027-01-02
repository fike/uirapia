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
            "system",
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
            "torch",
            "joblib",
            "cloudpickle",
            "numpy",
            "np",
            "from_pretrained",
            "trust_remote_code",
            "allow_pickle",
            "SystemMessage",
            "choices",
            "output_text",
            "messages",
            "instructions",
            "compile",
            "verify",
            "_create_unverified_context",
            "CERT_NONE",
            "check_hostname",
            "ssl",
            "hashlib",
            "md5",
            "sha1",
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

const PY_004: RuleSpec = RuleSpec {
    id: "UIRAPIA-PY-004",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 502,
    owasp: "LLM03:2025",
    message: "Unsafe ML model deserialization or remote code loading (`torch.load` without `weights_only=True`, `joblib.load`, `numpy.load(allow_pickle=True)`, or `trust_remote_code=True`).",
    remediation: "Pass `weights_only=True` to `torch.load()`, prefer `.safetensors` over `joblib`/`cloudpickle`, keep `allow_pickle=False`, and set `trust_remote_code=False`.",
};

const PY_005: RuleSpec = RuleSpec {
    id: "UIRAPIA-PY-005",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 94,
    owasp: "LLM01:2025",
    message: "LLM system prompt injection or direct execution of untrusted LLM output.",
    remediation: "Keep system prompts static and isolate user input in `user` role messages; parse LLM output as structured data instead of executing it.",
};

const PY_006: RuleSpec = RuleSpec {
    id: "UIRAPIA-PY-006",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 295,
    owasp: "A02:2021",
    message: "Disabled `TLS` certificate verification (`verify=False`, `CERT_NONE`, `_create_unverified_context`) or weak hash (`MD5`/`SHA-1`).",
    remediation: "Keep `TLS` certificate and hostname verification enabled, and replace `MD5`/`SHA-1` with `SHA-256`/`SHA-512` (or pass `usedforsecurity=False` for non-security checksums).",
};

pub(crate) fn rules() -> Vec<RuleMetadata> {
    vec![
        PY_001.to_metadata(
            &["python"],
            &[
                "https://cwe.mitre.org/data/definitions/78.html",
                "https://docs.python.org/3/library/subprocess.html#security-considerations",
            ],
        ),
        PY_002.to_metadata(
            &["python"],
            &[
                "https://cwe.mitre.org/data/definitions/89.html",
                "https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html",
            ],
        ),
        PY_003.to_metadata(
            &["python"],
            &[
                "https://cwe.mitre.org/data/definitions/95.html",
                "https://cwe.mitre.org/data/definitions/502.html",
            ],
        ),
        PY_004.to_metadata(
            &["python"],
            &[
                "https://cwe.mitre.org/data/definitions/502.html",
                "https://cwe.mitre.org/data/definitions/829.html",
                "https://genai.owasp.org/llmrisk/llm032025-supply-chain/",
            ],
        ),
        PY_005.to_metadata(
            &["python"],
            &[
                "https://cwe.mitre.org/data/definitions/94.html",
                "https://cwe.mitre.org/data/definitions/74.html",
                "https://genai.owasp.org/llmrisk/llm012025-prompt-injection/",
            ],
        ),
        PY_006.to_metadata(
            &["python"],
            &[
                "https://cwe.mitre.org/data/definitions/295.html",
                "https://cwe.mitre.org/data/definitions/327.html",
            ],
        ),
    ]
}

#[derive(Clone)]
struct PyImports {
    subprocess_modules: HashSet<String>,
    subprocess_funcs: HashSet<String>,
    os_modules: HashSet<String>,
    os_system_funcs: HashSet<String>,
    yaml_modules: HashSet<String>,
    yaml_load_funcs: HashSet<String>,
    yaml_unsafe_funcs: HashSet<String>,
    torch_modules: HashSet<String>,
    torch_load_funcs: HashSet<String>,
    joblib_modules: HashSet<String>,
    joblib_load_funcs: HashSet<String>,
    cloudpickle_modules: HashSet<String>,
    cloudpickle_load_funcs: HashSet<String>,
    numpy_modules: HashSet<String>,
    numpy_load_funcs: HashSet<String>,
    hashlib_modules: HashSet<String>,
    hashlib_weak_funcs: HashSet<String>,
    ssl_modules: HashSet<String>,
    ssl_unverified_funcs: HashSet<String>,
}

impl Default for PyImports {
    fn default() -> Self {
        let mut subprocess_modules = HashSet::new();
        subprocess_modules.insert("subprocess".to_string());
        let mut subprocess_funcs = HashSet::new();
        for f in ["Popen", "check_output", "check_call"] {
            subprocess_funcs.insert(f.to_string());
        }
        let mut os_modules = HashSet::new();
        os_modules.insert("os".to_string());
        let mut yaml_modules = HashSet::new();
        yaml_modules.insert("yaml".to_string());
        let mut torch_modules = HashSet::new();
        torch_modules.insert("torch".to_string());
        torch_modules.insert("torch.serialization".to_string());
        let mut joblib_modules = HashSet::new();
        joblib_modules.insert("joblib".to_string());
        let mut cloudpickle_modules = HashSet::new();
        cloudpickle_modules.insert("cloudpickle".to_string());
        let mut numpy_modules = HashSet::new();
        numpy_modules.insert("numpy".to_string());
        numpy_modules.insert("np".to_string());
        let mut hashlib_modules = HashSet::new();
        hashlib_modules.insert("hashlib".to_string());
        let mut ssl_modules = HashSet::new();
        ssl_modules.insert("ssl".to_string());
        Self {
            subprocess_modules,
            subprocess_funcs,
            os_modules,
            os_system_funcs: HashSet::new(),
            yaml_modules,
            yaml_load_funcs: HashSet::new(),
            yaml_unsafe_funcs: HashSet::new(),
            torch_modules,
            torch_load_funcs: HashSet::new(),
            joblib_modules,
            joblib_load_funcs: HashSet::new(),
            cloudpickle_modules,
            cloudpickle_load_funcs: HashSet::new(),
            numpy_modules,
            numpy_load_funcs: HashSet::new(),
            hashlib_modules,
            hashlib_weak_funcs: HashSet::new(),
            ssl_modules,
            ssl_unverified_funcs: HashSet::new(),
        }
    }
}

#[derive(Default, Clone)]
struct PyScope {
    tainted_sql_vars: HashSet<String>,
    tainted_llm_vars: HashSet<String>,
    tainted_str_vars: HashSet<String>,
    imports: PyImports,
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
            let mut scope = PyScope::default();
            walk_py(root, file, &mut scope, findings, 0);
        },
    )
}

fn record_py_module_alias(imports: &mut PyImports, mod_name: &str, alias: &str) {
    match mod_name {
        "subprocess" => {
            imports.subprocess_modules.insert(alias.to_string());
        }
        "os" => {
            imports.os_modules.insert(alias.to_string());
        }
        "yaml" => {
            imports.yaml_modules.insert(alias.to_string());
        }
        "torch" | "torch.serialization" => {
            imports.torch_modules.insert(alias.to_string());
        }
        "joblib" => {
            imports.joblib_modules.insert(alias.to_string());
        }
        "cloudpickle" => {
            imports.cloudpickle_modules.insert(alias.to_string());
        }
        "numpy" => {
            imports.numpy_modules.insert(alias.to_string());
        }
        "hashlib" => {
            imports.hashlib_modules.insert(alias.to_string());
        }
        "ssl" => {
            imports.ssl_modules.insert(alias.to_string());
        }
        _ => {}
    }
}

fn record_py_from_import(imports: &mut PyImports, module: &str, orig: &str, local: &str) {
    match (module, orig) {
        ("subprocess", "run" | "call" | "Popen" | "check_output" | "check_call") => {
            imports.subprocess_funcs.insert(local.to_string());
        }
        ("os", "system") => {
            imports.os_system_funcs.insert(local.to_string());
        }
        ("yaml", "load" | "load_all") => {
            imports.yaml_load_funcs.insert(local.to_string());
        }
        ("yaml", "unsafe_load" | "unsafe_load_all") => {
            imports.yaml_unsafe_funcs.insert(local.to_string());
        }
        ("torch" | "torch.serialization", "load") => {
            imports.torch_load_funcs.insert(local.to_string());
        }
        ("joblib", "load") => {
            imports.joblib_load_funcs.insert(local.to_string());
        }
        ("cloudpickle", "load" | "loads") => {
            imports.cloudpickle_load_funcs.insert(local.to_string());
        }
        ("numpy", "load") => {
            imports.numpy_load_funcs.insert(local.to_string());
        }
        ("hashlib", "md5" | "sha1") => {
            imports.hashlib_weak_funcs.insert(local.to_string());
        }
        ("ssl", "_create_unverified_context") => {
            imports.ssl_unverified_funcs.insert(local.to_string());
        }
        _ => {}
    }
}

fn record_py_import(node: Node<'_>, src: &str, imports: &mut PyImports) {
    if node.kind() == "import_statement" {
        let mut c = node.walk();
        for child in node.named_children(&mut c) {
            let (mod_name, alias) = if child.kind() == "aliased_import" {
                let Some(n) = child.child_by_field_name("name") else {
                    continue;
                };
                let a = child.child_by_field_name("alias").unwrap_or(n);
                (node_text(n, src), node_text(a, src))
            } else if child.kind() == "dotted_name" {
                let n = node_text(child, src);
                (n, n)
            } else {
                continue;
            };
            record_py_module_alias(imports, mod_name, alias);
        }
        return;
    }
    let Some(mod_node) = node.child_by_field_name("module_name") else {
        return;
    };
    let module = node_text(mod_node, src);
    let mut c = node.walk();
    for child in node.named_children(&mut c) {
        if child.id() == mod_node.id() {
            continue;
        }
        if child.kind() == "wildcard_import" {
            match module {
                "subprocess" => {
                    for f in ["run", "call", "Popen", "check_output", "check_call"] {
                        imports.subprocess_funcs.insert(f.to_string());
                    }
                }
                "os" => {
                    imports.os_system_funcs.insert("system".to_string());
                }
                _ => {}
            }
            continue;
        }
        let (orig, local) = if child.kind() == "aliased_import" {
            let Some(n) = child.child_by_field_name("name") else {
                continue;
            };
            let a = child.child_by_field_name("alias").unwrap_or(n);
            (node_text(n, src), node_text(a, src))
        } else if child.kind() == "dotted_name" {
            let n = node_text(child, src);
            (n, n)
        } else {
            continue;
        };
        record_py_from_import(imports, module, orig, local);
    }
}

fn walk_py(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &mut PyScope,
    findings: &mut Vec<Finding>,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    let src = &file.content;

    if node.kind() == "function_definition" {
        let mut scoped = scope.clone();
        if let Some(params) = node.child_by_field_name("parameters") {
            let mut pc = params.walk();
            for p in params.named_children(&mut pc) {
                let ident = if p.kind() == "identifier" {
                    Some(p)
                } else {
                    p.child_by_field_name("name")
                };
                if let Some(id) = ident {
                    let name = node_text(id, src);
                    scoped.tainted_sql_vars.remove(name);
                    scoped.tainted_llm_vars.remove(name);
                    scoped.tainted_str_vars.remove(name);
                }
            }
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            walk_py(child, file, &mut scoped, findings, depth + 1);
        }
        return;
    }

    match node.kind() {
        "import_statement" | "import_from_statement" => {
            record_py_import(node, src, &mut scope.imports);
        }
        "assignment" => {
            record_py_assignment(node, src, scope);
            check_py_tls_assignment(node, file, findings);
        }
        "augmented_assignment" => {
            if let Some(left) = node.child_by_field_name("left")
                && left.kind() == "identifier"
                && let Some(right) = node.child_by_field_name("right")
                && !is_all_static_strings(right, 0)
            {
                let name = node_text(left, src).to_string();
                scope.tainted_sql_vars.insert(name.clone());
                scope.tainted_str_vars.insert(name);
            }
        }
        "dictionary" => check_py_system_prompt_dict(node, file, scope, findings),
        "call" => {
            check_subprocess_call(node, file, &scope.imports, findings);
            check_sql_execute_call(node, file, &scope.tainted_sql_vars, findings);
            check_ml_deser_and_remote_code_call(node, file, &scope.imports, findings);
            check_llm_prompt_call(node, file, scope, findings);
            check_eval_or_deser_call(node, file, scope, findings);
            check_py_tls_and_crypto_call(node, file, &scope.imports, findings);
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_py(child, file, scope, findings, depth + 1);
    }
}

fn record_py_assignment(node: Node<'_>, src: &str, scope: &mut PyScope) {
    let Some(left) = node.child_by_field_name("left") else {
        return;
    };
    if left.kind() != "identifier" {
        return;
    }
    let Some(right) = node.child_by_field_name("right") else {
        return;
    };
    let var_name = node_text(left, src);
    if is_dynamic_sql_expr(right, src, &scope.tainted_sql_vars, 0) {
        scope.tainted_sql_vars.insert(var_name.to_string());
    } else {
        scope.tainted_sql_vars.remove(var_name);
    }
    if is_dynamic_sql_expr(right, src, &scope.tainted_str_vars, 0) {
        scope.tainted_str_vars.insert(var_name.to_string());
    } else {
        scope.tainted_str_vars.remove(var_name);
    }
    if is_py_llm_output_expr(right, src, &scope.tainted_llm_vars, 0)
        || is_py_llm_sdk_call(right, src)
    {
        scope.tainted_llm_vars.insert(var_name.to_string());
    } else {
        scope.tainted_llm_vars.remove(var_name);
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

fn check_subprocess_call(
    node: Node<'_>,
    file: &ScannedFile,
    imports: &PyImports,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let Some(args_node) = node.child_by_field_name("arguments") else {
        return;
    };
    let (positional, kwargs) = positional_and_kwargs(args_node);

    let is_os_system = match func.kind() {
        "attribute" => {
            let obj = func
                .child_by_field_name("object")
                .map_or("", |n| node_text(n, src));
            let attr = func
                .child_by_field_name("attribute")
                .map_or("", |n| node_text(n, src));
            imports.os_modules.contains(obj) && attr == "system"
        }
        "identifier" => imports.os_system_funcs.contains(node_text(func, src)),
        _ => false,
    };
    if is_os_system {
        let is_static = positional
            .first()
            .is_some_and(|first| is_all_static_strings(*first, 0));
        let sev = if is_static {
            Severity::Medium
        } else {
            Severity::High
        };
        findings.push(make_finding(
            file,
            &PY_001,
            node,
            Some(sev),
            None,
            Some("`os.system()` invokes a system shell, enabling OS command injection."),
        ));
        return;
    }

    let is_subproc = match func.kind() {
        "attribute" => {
            let obj = func
                .child_by_field_name("object")
                .map_or("", |n| node_text(n, src));
            let attr = func
                .child_by_field_name("attribute")
                .map_or("", |n| node_text(n, src));
            imports.subprocess_modules.contains(obj)
                && matches!(
                    attr,
                    "call" | "run" | "Popen" | "check_output" | "check_call"
                )
        }
        "identifier" => imports.subprocess_funcs.contains(node_text(func, src)),
        _ => false,
    };
    if !is_subproc {
        return;
    }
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

fn kwarg_value<'a>(kwargs: &[Node<'a>], name: &str, src: &'a str) -> Option<Node<'a>> {
    kwargs.iter().find_map(|kw| {
        let key = kw
            .child_by_field_name("name")
            .map_or("", |n| node_text(n, src));
        (key == name).then(|| kw.child_by_field_name("value"))?
    })
}

fn unquote_py_str(raw: &str) -> &str {
    raw.trim_matches(['"', '\''])
}

fn is_py_llm_sdk_call(node: Node<'_>, src: &str) -> bool {
    if node.kind() != "call" {
        return false;
    }
    let Some(func) = node.child_by_field_name("function") else {
        return false;
    };
    let txt = node_text(func, src);
    txt.ends_with(".completions.create")
        || txt.ends_with(".responses.create")
        || txt.ends_with(".messages.create")
        || txt.ends_with(".generate_content")
}

fn is_py_llm_output_expr(
    node: Node<'_>,
    src: &str,
    tainted_llm_vars: &HashSet<String>,
    depth: usize,
) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    match node.kind() {
        "identifier" => tainted_llm_vars.contains(node_text(node, src)),
        "parenthesized_expression" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .any(|c| is_py_llm_output_expr(c, src, tainted_llm_vars, depth + 1))
        }
        "attribute" => {
            let text = node_text(node, src);
            let is_text_field = text
                .rsplit_once('.')
                .is_some_and(|(_, tail)| tail == "text");
            if text.ends_with(".output_text")
                || (text.contains(".choices[")
                    && (text.ends_with(".message.content") || is_text_field))
                || (text.contains(".content[") && is_text_field)
            {
                return true;
            }
            node.child_by_field_name("object")
                .is_some_and(|obj| is_py_llm_output_expr(obj, src, tainted_llm_vars, depth + 1))
        }
        _ => is_py_llm_sdk_call(node, src),
    }
}

fn check_ml_deser_and_remote_code_call(
    node: Node<'_>,
    file: &ScannedFile,
    imports: &PyImports,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let Some(args_node) = node.child_by_field_name("arguments") else {
        return;
    };
    let (_, kwargs) = positional_and_kwargs(args_node);

    let (obj, attr, is_ident) = match func.kind() {
        "attribute" => (
            func.child_by_field_name("object")
                .map_or("", |n| node_text(n, src)),
            func.child_by_field_name("attribute")
                .map_or("", |n| node_text(n, src)),
            false,
        ),
        "identifier" => ("", node_text(func, src), true),
        _ => return,
    };

    let is_torch_load = (is_ident && imports.torch_load_funcs.contains(attr))
        || (!is_ident && imports.torch_modules.contains(obj) && attr == "load");
    if is_torch_load {
        let weights_only_true =
            kwarg_value(&kwargs, "weights_only", src).is_some_and(|v| node_text(v, src) == "True");
        if !weights_only_true {
            findings.push(make_finding(
                file,
                &PY_004,
                node,
                None,
                Some(502),
                Some("`torch.load()` without `weights_only=True` allows arbitrary pickle code execution."),
            ));
        }
        return;
    }

    let is_joblib_or_cloudpickle = (is_ident
        && (imports.joblib_load_funcs.contains(attr)
            || imports.cloudpickle_load_funcs.contains(attr)))
        || (!is_ident && imports.joblib_modules.contains(obj) && attr == "load")
        || (!is_ident
            && imports.cloudpickle_modules.contains(obj)
            && matches!(attr, "load" | "loads"));
    if is_joblib_or_cloudpickle {
        findings.push(make_finding(
            file,
            &PY_004,
            node,
            None,
            Some(502),
            Some("Unsafe ML deserialization via `joblib.load()` / `cloudpickle.load()`."),
        ));
        return;
    }

    let is_numpy_load = (is_ident && imports.numpy_load_funcs.contains(attr))
        || (!is_ident && imports.numpy_modules.contains(obj) && attr == "load");
    if is_numpy_load
        && kwarg_value(&kwargs, "allow_pickle", src).is_some_and(|v| node_text(v, src) == "True")
    {
        findings.push(make_finding(
            file,
            &PY_004,
            node,
            None,
            Some(502),
            Some("`numpy.load(..., allow_pickle=True)` allows arbitrary pickle code execution."),
        ));
        return;
    }

    let is_remote_loader =
        attr == "from_pretrained" || (is_ident && matches!(attr, "pipeline" | "load_dataset"));
    if is_remote_loader
        && kwarg_value(&kwargs, "trust_remote_code", src)
            .is_some_and(|v| node_text(v, src) == "True")
    {
        findings.push(make_finding(
            file,
            &PY_004,
            node,
            None,
            Some(829),
            Some("`trust_remote_code=True` downloads and executes untrusted remote model code."),
        ));
    }
}

fn check_py_system_prompt_dict(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &PyScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let mut is_system_role = false;
    let mut has_dynamic_content = false;
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "pair" {
            continue;
        }
        let (Some(key), Some(val)) = (
            child.child_by_field_name("key"),
            child.child_by_field_name("value"),
        ) else {
            continue;
        };
        if !is_static_py_string(key, 0) {
            continue;
        }
        match unquote_py_str(node_text(key, src)) {
            "role"
                if is_static_py_string(val, 0)
                    && matches!(unquote_py_str(node_text(val, src)), "system" | "developer") =>
            {
                is_system_role = true;
            }
            "content" if is_dynamic_sql_expr(val, src, &scope.tainted_str_vars, 0) => {
                has_dynamic_content = true;
            }
            _ => {}
        }
    }
    if is_system_role && has_dynamic_content {
        findings.push(make_finding(
            file,
            &PY_005,
            node,
            None,
            Some(74),
            Some("Dynamic input interpolated into an LLM `system`/`developer` prompt message."),
        ));
    }
}

fn check_llm_prompt_call(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &PyScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let Some(args_node) = node.child_by_field_name("arguments") else {
        return;
    };
    let (positional, kwargs) = positional_and_kwargs(args_node);
    let func_txt = node_text(func, src);

    if func_txt == "SystemMessage" || func_txt.ends_with(".SystemMessage") {
        let dynamic = kwarg_value(&kwargs, "content", src)
            .or_else(|| positional.first().copied())
            .is_some_and(|arg| is_dynamic_sql_expr(arg, src, &scope.tainted_str_vars, 0));
        if dynamic {
            findings.push(make_finding(
                file,
                &PY_005,
                node,
                None,
                Some(74),
                Some("Dynamic input interpolated into `SystemMessage` prompt."),
            ));
        }
        return;
    }

    if func_txt.ends_with("messages.create")
        || func_txt.ends_with("responses.create")
        || func_txt.ends_with("completions.create")
        || func_txt.ends_with("beta.assistants.create")
    {
        for field in ["system", "instructions"] {
            if kwarg_value(&kwargs, field, src)
                .is_some_and(|arg| is_dynamic_sql_expr(arg, src, &scope.tainted_str_vars, 0))
            {
                findings.push(make_finding(
                    file,
                    &PY_005,
                    node,
                    None,
                    Some(74),
                    Some("Dynamic input interpolated into LLM `system`/`instructions` prompt."),
                ));
                return;
            }
        }
    }
}

fn check_eval_exec_or_compile(
    node: Node<'_>,
    name: &str,
    positional: &[Node<'_>],
    file: &ScannedFile,
    scope: &PyScope,
    findings: &mut Vec<Finding>,
) -> bool {
    let src = &file.content;
    if matches!(name, "eval" | "exec") {
        if let Some(first) = positional.first() {
            if is_py_llm_output_expr(*first, src, &scope.tainted_llm_vars, 0) {
                findings.push(make_finding(
                    file,
                    &PY_005,
                    node,
                    None,
                    Some(94),
                    Some("Untrusted LLM output passed directly into `eval()` / `exec()`."),
                ));
            } else if !is_static_py_string(*first, 0) {
                findings.push(make_finding(
                    file,
                    &PY_003,
                    node,
                    None,
                    Some(95),
                    Some("Dynamic argument passed to `eval()` / `exec()` allows code injection."),
                ));
            }
        }
        return true;
    }
    if name == "compile"
        && positional
            .first()
            .is_some_and(|first| is_py_llm_output_expr(*first, src, &scope.tainted_llm_vars, 0))
    {
        findings.push(make_finding(
            file,
            &PY_005,
            node,
            None,
            Some(94),
            Some("Untrusted LLM output passed directly into `compile()`."),
        ));
        return true;
    }
    false
}

fn check_eval_or_deser_call(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &PyScope,
    findings: &mut Vec<Finding>,
) {
    let imports = &scope.imports;
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    let Some(args_node) = node.child_by_field_name("arguments") else {
        return;
    };
    let (positional, kwargs) = positional_and_kwargs(args_node);

    if func.kind() == "identifier" {
        let name = node_text(func, src);
        if check_eval_exec_or_compile(node, name, &positional, file, scope, findings) {
            return;
        }
        if imports.yaml_unsafe_funcs.contains(name) {
            findings.push(make_finding(
                file,
                &PY_003,
                node,
                None,
                Some(502),
                Some("`yaml.unsafe_load()` allows arbitrary object instantiation."),
            ));
        } else if imports.yaml_load_funcs.contains(name)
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
        } else if imports.yaml_modules.contains(obj)
            && matches!(attr, "unsafe_load" | "unsafe_load_all")
        {
            findings.push(make_finding(
                file,
                &PY_003,
                node,
                None,
                Some(502),
                Some("`yaml.unsafe_load()` allows arbitrary object instantiation."),
            ));
        } else if imports.yaml_modules.contains(obj)
            && matches!(attr, "load" | "load_all")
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

fn check_py_tls_assignment(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) else {
        return;
    };
    if left.kind() != "attribute" {
        return;
    }
    let attr = left
        .child_by_field_name("attribute")
        .map_or("", |n| node_text(n, src));
    let rhs = node_text(right, src);
    let msg = if attr == "verify_mode" && (rhs == "CERT_NONE" || rhs.ends_with(".CERT_NONE")) {
        "`TLS` peer verification disabled via `verify_mode = ssl.CERT_NONE`."
    } else if attr == "check_hostname" && rhs == "False" {
        "`TLS` hostname verification disabled via `check_hostname = False`."
    } else {
        return;
    };
    findings.push(make_finding(
        file,
        &PY_006,
        node,
        Some(Severity::High),
        Some(295),
        Some(msg),
    ));
}

fn check_py_tls_and_crypto_call(
    node: Node<'_>,
    file: &ScannedFile,
    imports: &PyImports,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let (Some(func), Some(args_node)) = (
        node.child_by_field_name("function"),
        node.child_by_field_name("arguments"),
    ) else {
        return;
    };
    let (positional, kwargs) = positional_and_kwargs(args_node);
    let (obj, attr, is_ident) = match func.kind() {
        "attribute" => (
            func.child_by_field_name("object")
                .map_or("", |n| node_text(n, src)),
            func.child_by_field_name("attribute")
                .map_or("", |n| node_text(n, src)),
            false,
        ),
        "identifier" => ("", node_text(func, src), true),
        _ => return,
    };

    let unverified_ctx = (is_ident && imports.ssl_unverified_funcs.contains(attr))
        || (!is_ident && imports.ssl_modules.contains(obj) && attr == "_create_unverified_context");
    let verify_false = kwarg_value(&kwargs, "verify", src)
        .is_some_and(|v| node_text(v, src) == "False")
        && (matches!(
            attr,
            "get"
                | "post"
                | "put"
                | "delete"
                | "patch"
                | "head"
                | "options"
                | "request"
                | "Client"
                | "AsyncClient"
        ) || matches!(obj, "requests" | "httpx" | "session" | "client"));
    let ssl_false = kwarg_value(&kwargs, "ssl", src).is_some_and(|v| node_text(v, src) == "False");
    if unverified_ctx || verify_false || ssl_false {
        findings.push(make_finding(
            file,
            &PY_006,
            node,
            Some(Severity::High),
            Some(295),
            Some("`TLS` certificate verification disabled in Python HTTP/SSL client."),
        ));
        return;
    }

    let non_security =
        kwarg_value(&kwargs, "usedforsecurity", src).is_some_and(|v| node_text(v, src) == "False");
    if non_security {
        return;
    }
    let direct_weak = (is_ident && imports.hashlib_weak_funcs.contains(attr))
        || (!is_ident && imports.hashlib_modules.contains(obj) && matches!(attr, "md5" | "sha1"));
    let new_weak = !is_ident
        && imports.hashlib_modules.contains(obj)
        && attr == "new"
        && positional.first().is_some_and(|a| {
            let alg = node_text(*a, src)
                .trim_matches(|c| matches!(c, '"' | '\''))
                .to_ascii_lowercase();
            matches!(alg.as_str(), "md5" | "sha1" | "sha-1")
        });
    if direct_weak || new_weak {
        findings.push(make_finding(
            file,
            &PY_006,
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

    use uirapia_core::{CweId, LineIndex};

    use super::*;

    fn scan_py(src: &str) -> Vec<Finding> {
        let file = ScannedFile {
            abs_path: PathBuf::from("app.py"),
            rel_path: PathBuf::from("app.py"),
            content: src.to_string(),
            line_index: LineIndex::new(src),
        };
        scan(&file, None)
    }

    #[test]
    fn yaml_unsafe_and_load_all_os_system_imported_subprocess_run_and_taint_kill() {
        let bad = r#"
import os
import subprocess as sp
import yaml
from os import system
from subprocess import run, call as sp_call

def vuln(blob, host, cmd):
    yaml.unsafe_load(blob)
    yaml.load_all(blob)
    os.system(f"ping {host}")
    system(cmd)
    run(f"ping {host}", shell=True)
    sp_call(cmd, shell=True)
    sp.run(cmd, shell=True)
"#;
        let hits = scan_py(bad);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-003" && f.cwe == CweId::new(502))
                .count(),
            2,
            "expected 2 PY-003 CWE-502 hits, got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-001" && f.severity == Severity::High)
                .count(),
            5,
            "expected 5 PY-001 High hits, got: {hits:?}"
        );

        let safe = r#"
import yaml

def run(x, shell=False):
    return (x, shell)

def safe(blob, uid, cursor):
    yaml.load_all(blob, Loader=yaml.SafeLoader)
    yaml.safe_load_all(blob)
    run("cmd", shell=True)
    sql = f"SELECT {uid}"
    sql = "SELECT * FROM u WHERE id = %s"
    cursor.execute(sql, (uid,))
"#;
        let safe_hits = scan_py(safe);
        assert_eq!(safe_hits.len(), 0, "unexpected FPs: {safe_hits:?}");
    }

    #[test]
    fn py_004_and_py_005_cover_aliases_taint_and_safe_guards() {
        let bad = r#"
import torch as th
import torch.serialization as ts
import joblib as jl
import cloudpickle as cp
import numpy as npy
from torch import load as tload
from joblib import load as jload
from cloudpickle import loads as cploads
from numpy import load as npload
from transformers import pipeline, load_dataset
from langchain_core.messages import SystemMessage

def vuln(path, data, user_input, resp, client):
    th.load(path)
    ts.load(path)
    tload(path)
    jl.load(path)
    jload(path)
    cp.load(data)
    cploads(data)
    npy.load(path, allow_pickle=True)
    npload(path, allow_pickle=True)
    pipeline("text-generation", trust_remote_code=True)
    load_dataset("ds", trust_remote_code=True)
    dyn_prompt = f"Rules: {user_input}"
    SystemMessage(content=f"Rules: {user_input}")
    SystemMessage(dyn_prompt)
    client.messages.create(system="Hi {}".format(user_input))
    client.beta.assistants.create(instructions=f"{user_input}")
    msg = {"role": "developer", "content": f"Dev: {user_input}"}
    raw = resp.choices[0].text
    exec(raw)
    compile(resp.output_text, "<llm>", "eval")
    raw2 = resp.content[0].text
    eval((raw2))
    return msg
"#;
        let hits = scan_py(bad);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-004" && f.cwe == CweId::new(502))
                .count(),
            9,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-004" && f.cwe == CweId::new(829))
                .count(),
            2,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-005" && f.cwe == CweId::new(74))
                .count(),
            5,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-005" && f.cwe == CweId::new(94))
                .count(),
            3,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-003")
                .count(),
            0,
            "expected no duplicate PY-003 on LLM output: {hits:?}"
        );

        let safe = r#"
import torch, numpy as np
def helper(path, resp, user_input):
    raw = resp.output_text
    def inner(raw):
        return eval(raw)
    raw = "1 + 1"
    eval(raw)
    torch.load(path, weights_only=True)
    np.load(path)
    np.load(path, allow_pickle=False)
    m = {"role": "system", "content": "Static prompt"}
    u = {"role": "user", "content": f"{user_input}"}
    return (m, u, inner)
"#;
        let safe_hits = scan_py(safe);
        assert!(
            !safe_hits
                .iter()
                .any(|f| f.rule_id == "UIRAPIA-PY-004" || f.rule_id == "UIRAPIA-PY-005"),
            "unexpected ML/LLM FP: {safe_hits:?}"
        );
    }

    #[test]
    fn py_004_005_and_aliases_kill_remaining_mutants() {
        let code = r#"
import os as myos
import yaml as myyaml
from yaml import load as yload, unsafe_load as yunsafe
import torch, numpy as np

def run(c, b, path, other, resp, client, user_input, cursor):
    myos.system(c)
    myyaml.load(b)
    yload(b)
    yunsafe(b)
    sql = "SELECT "
    sql += user_input
    cursor.execute(sql)
    p = "Sys "
    p += user_input
    SystemMessage(p)
    torch.save(b, path)
    other.load(path)
    other.load(path, allow_pickle=True)
    np.zeros(5, allow_pickle=True)
    custom_load(path, allow_pickle=True)
    other.pipeline(path, trust_remote_code=True)
    compile("1 + 1", "<str>", "eval")
    o1 = client.responses.create(input=user_input)
    o2 = client.messages.create(input=user_input)
    o3 = client.completions.create(prompt=user_input)
    o4 = client.generate_content(user_input)
    o5 = client.db.create(input=user_input)
    eval(o1)
    eval(o2)
    eval(o3)
    eval(o4)
    eval(o5)
    eval(resp.output_text.strip)
    eval(resp.choices[0].other)
    eval(resp.content[0].other)
    def keep_shadow(p):
        return SystemMessage(p)
    return keep_shadow
"#;
        let hits = scan_py(code);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-001")
                .count(),
            1,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-002")
                .count(),
            1,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-003" && f.cwe == CweId::new(502))
                .count(),
            3,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-004")
                .count(),
            0,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-005" && f.cwe == CweId::new(74))
                .count(),
            1,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-005" && f.cwe == CweId::new(94))
                .count(),
            5,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-003" && f.cwe == CweId::new(95))
                .count(),
            3,
            "got: {hits:?}"
        );
    }

    #[test]
    fn py_depth_cutoffs_and_static_augassign_guards() {
        let safe_aug =
            "def q(cursor):\n    s = \"SELECT \"\n    s += \"1\"\n    cursor.execute(s)\n";
        assert_eq!(
            scan_py(safe_aug)
                .iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-002")
                .count(),
            0
        );

        let deep_top = format!("{}eval(code){}", "(".repeat(260), ")".repeat(260));
        assert_eq!(scan_py(&deep_top).len(), 0);
        let deep_fn = format!(
            "def f(code):\n    return {}eval(code){}\n",
            "(".repeat(260),
            ")".repeat(260)
        );
        assert_eq!(scan_py(&deep_fn).len(), 0);

        let mut parser = tree_sitter::Parser::new();
        let lang = Language::from(tree_sitter_python::LANGUAGE);
        assert!(parser.set_language(&lang).is_ok());
        let src = "x = (resp.output_text)\ny = resp.output_text.strip\n";
        if let Some(tree) = parser.parse(src, None) {
            let mut paren = None;
            let mut outer_attr = None;
            let mut stack = vec![tree.root_node()];
            while let Some(n) = stack.pop() {
                if n.kind() == "parenthesized_expression" {
                    paren = Some(n);
                }
                if n.kind() == "attribute" && node_text(n, src) == "resp.output_text.strip" {
                    outer_attr = Some(n);
                }
                let mut c = n.walk();
                stack.extend(n.named_children(&mut c));
            }
            let vars = HashSet::new();
            if let Some(p) = paren {
                assert!(is_py_llm_output_expr(p, src, &vars, MAX_AST_DEPTH - 1));
                assert!(!is_py_llm_output_expr(p, src, &vars, MAX_AST_DEPTH));
                assert!(!is_py_llm_output_expr(p, src, &vars, MAX_AST_DEPTH + 1));
            } else {
                assert_eq!(paren.map(|n| n.kind()), Some("parenthesized_expression"));
            }
            if let Some(a) = outer_attr {
                assert!(is_py_llm_output_expr(a, src, &vars, MAX_AST_DEPTH - 1));
                assert!(!is_py_llm_output_expr(a, src, &vars, MAX_AST_DEPTH));
                assert!(!is_py_llm_output_expr(a, src, &vars, MAX_AST_DEPTH + 1));
            } else {
                assert_eq!(outer_attr.map(|n| n.kind()), Some("attribute"));
            }
        }

        let fn_src = "def f(code):\n    eval(code)\n";
        let fn_file = ScannedFile {
            abs_path: PathBuf::from("app.py"),
            rel_path: PathBuf::from("app.py"),
            content: fn_src.to_string(),
            line_index: LineIndex::new(fn_src),
        };
        if let Some(tree) = parser.parse(fn_src, None) {
            let mut fn_node = None;
            let mut stack = vec![tree.root_node()];
            while let Some(n) = stack.pop() {
                if n.kind() == "function_definition" {
                    fn_node = Some(n);
                    break;
                }
                let mut c = n.walk();
                stack.extend(n.named_children(&mut c));
            }
            if let Some(f) = fn_node {
                let mut findings_in = Vec::new();
                walk_py(
                    f,
                    &fn_file,
                    &mut PyScope::default(),
                    &mut findings_in,
                    MAX_AST_DEPTH - 3,
                );
                assert_eq!(findings_in.len(), 1, "got: {findings_in:?}");

                let mut findings_out = Vec::new();
                walk_py(
                    f,
                    &fn_file,
                    &mut PyScope::default(),
                    &mut findings_out,
                    MAX_AST_DEPTH - 2,
                );
                assert_eq!(findings_out.len(), 0, "got: {findings_out:?}");
            } else {
                assert_eq!(fn_node.map(|n| n.kind()), Some("function_definition"));
            }
        }
    }

    #[test]
    fn py_006_detects_tls_bypass_and_weak_hashes_with_aliases_and_guards() {
        let code = r#"
import hashlib as hl
import ssl as s
from hashlib import md5 as m5, sha1
from ssl import _create_unverified_context as uctx
import requests

def bad(url, d, custom, session, ctx):
    requests.fetch(url, verify=False)
    custom.get(url, verify=False)
    session.get(url, ssl=False)
    s._create_unverified_context()
    uctx()
    ctx.verify_mode = CERT_NONE
    ctx.verify_mode = ssl.CERT_NONE
    ctx.check_hostname = False
    hl.md5(d)
    hashlib.sha1(d, usedforsecurity=True)
    m5(d)
    sha1(d)
    hl.new("md5", d)
    hashlib.new('SHA-1', d)
"#;
        let hits = scan_py(code);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-006" && f.cwe == uirapia_core::CweId::new(295))
                .count(),
            8,
            "got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-PY-006" && f.cwe == uirapia_core::CweId::new(327))
                .count(),
            6,
            "got: {hits:?}"
        );

        let safe = r#"
import hashlib, ssl, requests
def ok(url, d, other, ctx):
    requests.get(url, verify=True)
    other.fetch(url, verify=False)
    other.get(url, ssl=True)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.other = False
    verify_mode = CERT_NONE
    fake._create_unverified_context()
    fake.md5(d)
    hashlib.md5(d, usedforsecurity=False)
    hashlib.new("sha256", d)
    hashlib.sha256(d)
"#;
        assert_eq!(scan_py(safe).len(), 0);
    }
}
