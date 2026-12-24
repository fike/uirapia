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
        Self {
            subprocess_modules,
            subprocess_funcs,
            os_modules,
            os_system_funcs: HashSet::new(),
            yaml_modules,
            yaml_load_funcs: HashSet::new(),
            yaml_unsafe_funcs: HashSet::new(),
        }
    }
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
            let mut tainted_sql_vars = HashSet::new();
            let mut imports = PyImports::default();
            walk_py(root, file, &mut tainted_sql_vars, &mut imports, findings, 0);
        },
    )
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
                _ => {}
            }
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
            _ => {}
        }
    }
}

fn walk_py(
    node: Node<'_>,
    file: &ScannedFile,
    tainted_sql_vars: &mut HashSet<String>,
    imports: &mut PyImports,
    findings: &mut Vec<Finding>,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    let src = &file.content;

    if node.kind() == "function_definition" {
        let mut scoped_taint = tainted_sql_vars.clone();
        let mut scoped_imports = imports.clone();
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            walk_py(
                child,
                file,
                &mut scoped_taint,
                &mut scoped_imports,
                findings,
                depth + 1,
            );
        }
        return;
    }

    match node.kind() {
        "import_statement" | "import_from_statement" => record_py_import(node, src, imports),
        "assignment" => {
            if let Some(left) = node.child_by_field_name("left")
                && left.kind() == "identifier"
                && let Some(right) = node.child_by_field_name("right")
            {
                let var_name = node_text(left, src);
                if is_dynamic_sql_expr(right, src, tainted_sql_vars, 0) {
                    tainted_sql_vars.insert(var_name.to_string());
                } else {
                    tainted_sql_vars.remove(var_name);
                }
            }
        }
        "augmented_assignment" => {
            if let Some(left) = node.child_by_field_name("left")
                && left.kind() == "identifier"
                && let Some(right) = node.child_by_field_name("right")
                && (!is_all_static_strings(right, 0)
                    || is_dynamic_sql_expr(right, src, tainted_sql_vars, 0))
            {
                tainted_sql_vars.insert(node_text(left, src).to_string());
            }
        }
        "call" => {
            check_subprocess_call(node, file, imports, findings);
            check_sql_execute_call(node, file, tainted_sql_vars, findings);
            check_eval_or_deser_call(node, file, imports, findings);
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_py(child, file, tainted_sql_vars, imports, findings, depth + 1);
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

fn check_eval_or_deser_call(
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

    if func.kind() == "identifier" {
        let name = node_text(func, src);
        if matches!(name, "eval" | "exec") {
            if positional
                .first()
                .is_some_and(|first| !is_static_py_string(*first, 0))
            {
                findings.push(make_finding(
                    file,
                    &PY_003,
                    node,
                    None,
                    Some(95),
                    Some("Dynamic argument passed to `eval()` / `exec()` allows code injection."),
                ));
            }
        } else if imports.yaml_unsafe_funcs.contains(name) {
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
}
