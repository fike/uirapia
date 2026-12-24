// SPDX-License-Identifier: Apache-2.0

//! Structural `Java` `SAST` rules powered by `tree-sitter-java` (`UIRAPIA-JAVA-001..004`).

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

static JAVA_PREFILTER: LazyLock<Option<AhoCorasick>> = LazyLock::new(|| {
    build_prefilter(
        &[
            "exec",
            "ProcessBuilder",
            "prepareStatement",
            "prepareCall",
            "createQuery",
            "createNativeQuery",
            "X509TrustManager",
            "X509ExtendedTrustManager",
            "NoopHostnameVerifier",
            "ALLOW_ALL_HOSTNAME_VERIFIER",
            "XMLDecoder",
            "getInstance",
            "readObject",
            "readUnshared",
        ],
        false,
    )
});

const JAVA_001: RuleSpec = RuleSpec {
    id: "UIRAPIA-JAVA-001",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 78,
    owasp: "A03:2021",
    message: "Dynamic OS command passed to `Runtime.exec()` or shell `ProcessBuilder`.",
    remediation: "Pass a fixed executable and explicit argument list to `ProcessBuilder` without shell wrappers.",
};

const JAVA_002: RuleSpec = RuleSpec {
    id: "UIRAPIA-JAVA-002",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 89,
    owasp: "A03:2021",
    message: "SQL or JPQL query constructed via dynamic string concatenation or formatting.",
    remediation: "Use `PreparedStatement` with `?` bind parameters instead of concatenating values.",
};

const JAVA_003: RuleSpec = RuleSpec {
    id: "UIRAPIA-JAVA-003",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 295,
    owasp: "A02:2021",
    message: "Broken `TLS` certificate validation (`X509TrustManager` / `NoopHostnameVerifier`) or weak cryptographic primitive.",
    remediation: "Use platform default `TrustManagerFactory` and modern primitives (`SHA-256`, `AES/GCM/NoPadding`).",
};

const JAVA_004: RuleSpec = RuleSpec {
    id: "UIRAPIA-JAVA-004",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 502,
    owasp: "A08:2021",
    message: "Unsafe `Java` object deserialization via `ObjectInputStream.readObject()` or `XMLDecoder`.",
    remediation: "Avoid deserializing untrusted bytecode streams; use structured formats (`JSON`) or strict `ObjectInputFilter` allowlists.",
};

pub(crate) fn rules() -> Vec<RuleMetadata> {
    let langs = ["java"];
    vec![
        JAVA_001.to_metadata(&langs, &["https://cwe.mitre.org/data/definitions/78.html"]),
        JAVA_002.to_metadata(&langs, &["https://cwe.mitre.org/data/definitions/89.html"]),
        JAVA_003.to_metadata(
            &langs,
            &[
                "https://cwe.mitre.org/data/definitions/295.html",
                "https://cwe.mitre.org/data/definitions/327.html",
            ],
        ),
        JAVA_004.to_metadata(&langs, &["https://cwe.mitre.org/data/definitions/502.html"]),
    ]
}

#[derive(Default)]
struct MethodScope {
    tainted_sql_vars: HashSet<String>,
    ois_vars: HashSet<String>,
}

pub(crate) fn scan(file: &ScannedFile, custom: Option<&CustomRuleSet>) -> Vec<Finding> {
    let run_builtin = prefilter_matches(JAVA_PREFILTER.as_ref(), &file.content);
    let language = Language::from(tree_sitter_java::LANGUAGE);
    scan_with_optional_custom(
        file,
        &language,
        SastGrammar::Java,
        run_builtin,
        custom,
        |root, findings| {
            let mut scope = MethodScope::default();
            walk_java(root, file, &mut scope, findings, 0);
        },
    )
}

fn walk_java(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &mut MethodScope,
    findings: &mut Vec<Finding>,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }

    if matches!(
        node.kind(),
        "method_declaration" | "constructor_declaration"
    ) {
        let mut method_scope = MethodScope::default();
        record_ois_params(node, &file.content, &mut method_scope);
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            walk_java(child, file, &mut method_scope, findings, depth + 1);
        }
        return;
    }

    record_method_state(node, &file.content, scope);

    match node.kind() {
        "class_declaration" => check_trust_manager_class(node, file, findings),
        "object_creation_expression" => {
            check_process_builder(node, file, findings);
            check_object_creation_sinks(node, file, findings);
        }
        "method_invocation" => {
            check_runtime_exec(node, file, findings);
            check_sql_sink(node, file, scope, findings);
            check_weak_crypto_call(node, file, findings);
            check_deser_read_object(node, file, scope, findings);
        }
        "field_access" | "identifier" => check_noop_hostname_verifier(node, file, findings),
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        walk_java(child, file, scope, findings, depth + 1);
    }
}

fn record_ois_params(method_node: Node<'_>, src: &str, scope: &mut MethodScope) {
    let Some(params) = method_node.child_by_field_name("parameters") else {
        return;
    };
    let mut cursor = params.walk();
    for param in params.named_children(&mut cursor) {
        if param.kind() == "formal_parameter"
            && let Some(ty) = param.child_by_field_name("type")
            && node_text(ty, src).ends_with("ObjectInputStream")
            && let Some(name) = param.child_by_field_name("name")
        {
            scope.ois_vars.insert(node_text(name, src).to_string());
        }
    }
}

fn record_method_state(node: Node<'_>, src: &str, scope: &mut MethodScope) {
    match node.kind() {
        "variable_declarator" | "resource" => {
            let (Some(name_node), Some(val_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("value"),
            ) else {
                return;
            };
            let var_name = node_text(name_node, src);
            if is_dynamic_java_sql(val_node, src, &scope.tainted_sql_vars, 0) {
                scope.tainted_sql_vars.insert(var_name.to_string());
            } else {
                scope.tainted_sql_vars.remove(var_name);
            }
            if is_ois_creation(val_node, src) {
                scope.ois_vars.insert(var_name.to_string());
            } else {
                scope.ois_vars.remove(var_name);
            }
        }
        "assignment_expression" => {
            let (Some(lhs), Some(rhs)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) else {
                return;
            };
            if lhs.kind() != "identifier" {
                return;
            }
            let var_name = node_text(lhs, src);
            let op = node
                .child_by_field_name("operator")
                .map_or("", |o| node_text(o, src));
            if op == "+=" {
                if !is_static_java_str(rhs, 0)
                    || is_dynamic_java_sql(rhs, src, &scope.tainted_sql_vars, 0)
                {
                    scope.tainted_sql_vars.insert(var_name.to_string());
                }
            } else if op == "=" {
                if is_dynamic_java_sql(rhs, src, &scope.tainted_sql_vars, 0) {
                    scope.tainted_sql_vars.insert(var_name.to_string());
                } else {
                    scope.tainted_sql_vars.remove(var_name);
                }
                let rhs_is_ois = is_ois_creation(rhs, src)
                    || (rhs.kind() == "identifier" && scope.ois_vars.contains(node_text(rhs, src)));
                if rhs_is_ois {
                    scope.ois_vars.insert(var_name.to_string());
                } else {
                    scope.ois_vars.remove(var_name);
                }
            }
        }
        _ => {}
    }
}

fn is_static_java_str(node: Node<'_>, depth: usize) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    match node.kind() {
        "string_literal" => {
            // Java 21+ string templates contain `template_expression` / `interpolation`; plain literals do not.
            let mut c = node.walk();
            !node
                .named_children(&mut c)
                .any(|ch| ch.kind().contains("interpolation"))
        }
        "binary_expression" => {
            if let (Some(l), Some(r)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            ) {
                is_static_java_str(l, depth + 1) && is_static_java_str(r, depth + 1)
            } else {
                false
            }
        }
        "parenthesized_expression" => {
            let mut c = node.walk();
            node.named_children(&mut c)
                .all(|ch| is_static_java_str(ch, depth + 1))
        }
        _ => false,
    }
}

fn is_dynamic_java_sql(
    node: Node<'_>,
    src: &str,
    tainted_vars: &HashSet<String>,
    depth: usize,
) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    match node.kind() {
        "binary_expression" => !is_static_java_str(node, depth),
        "identifier" => tainted_vars.contains(node_text(node, src)),
        "method_invocation" => {
            let name = node
                .child_by_field_name("name")
                .map_or("", |n| node_text(n, src));
            matches!(name, "format" | "formatted" | "concat" | "toString")
        }
        "parenthesized_expression" => {
            let mut c = node.walk();
            node.named_children(&mut c)
                .any(|ch| is_dynamic_java_sql(ch, src, tainted_vars, depth + 1))
        }
        _ => false,
    }
}

fn first_arg(args: Node<'_>) -> Option<Node<'_>> {
    let mut c = args.walk();
    args.named_children(&mut c)
        .find(|n| !n.kind().contains("comment"))
}

fn check_runtime_exec(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let Some(name) = node.child_by_field_name("name") else {
        return;
    };
    if node_text(name, src) != "exec" {
        return;
    }
    let Some(obj) = node.child_by_field_name("object") else {
        return;
    };
    let obj_txt = node_text(obj, src);
    if !obj_txt.contains("Runtime") && !obj_txt.contains("runtime") {
        return;
    }
    if let Some(args) = node.child_by_field_name("arguments")
        && let Some(cmd_arg) = first_arg(args)
        && !is_static_java_str(cmd_arg, 0)
    {
        findings.push(make_finding(file, &JAVA_001, node, None, None, None));
    }
}

fn extract_process_builder_elems<'a>(arg_nodes: &[Node<'a>], src: &str) -> Vec<Node<'a>> {
    if arg_nodes.len() >= 2 {
        return arg_nodes.to_vec();
    }
    let Some(only) = arg_nodes.first() else {
        return Vec::new();
    };
    match only.kind() {
        "method_invocation" => {
            let obj = only
                .child_by_field_name("object")
                .map_or("", |n| node_text(n, src));
            let name = only
                .child_by_field_name("name")
                .map_or("", |n| node_text(n, src));
            let is_list_factory = (obj.ends_with("List") && name == "of")
                || (obj.ends_with("Arrays") && name == "asList");
            if !is_list_factory {
                return Vec::new();
            }
            let Some(args) = only.child_by_field_name("arguments") else {
                return Vec::new();
            };
            let mut c = args.walk();
            args.named_children(&mut c)
                .filter(|n| !n.kind().contains("comment"))
                .collect()
        }
        "array_creation_expression" => {
            let Some(init) = only.child_by_field_name("value") else {
                return Vec::new();
            };
            let mut c = init.walk();
            init.named_children(&mut c)
                .filter(|n| !n.kind().contains("comment"))
                .collect()
        }
        _ => Vec::new(),
    }
}

fn check_process_builder(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let Some(ty) = node.child_by_field_name("type") else {
        return;
    };
    if !node_text(ty, src).ends_with("ProcessBuilder") {
        return;
    }
    let Some(args) = node.child_by_field_name("arguments") else {
        return;
    };
    let mut c = args.walk();
    let arg_nodes: Vec<Node<'_>> = args
        .named_children(&mut c)
        .filter(|n| !n.kind().contains("comment"))
        .collect();
    let cmd_elems = extract_process_builder_elems(&arg_nodes, src);
    let (Some(first), Some(second), Some(third)) =
        (cmd_elems.first(), cmd_elems.get(1), cmd_elems.get(2))
    else {
        return;
    };
    if first.kind() != "string_literal" || second.kind() != "string_literal" {
        return;
    }
    let first_s = node_text(*first, src).trim_matches('"');
    let sec_s = node_text(*second, src).trim_matches('"');
    let invokes_shell = matches!(
        first_s,
        "sh" | "/bin/sh" | "bash" | "/bin/bash" | "cmd" | "cmd.exe"
    ) && matches!(sec_s, "-c" | "/c");
    if invokes_shell && !is_static_java_str(*third, 0) {
        findings.push(make_finding(file, &JAVA_001, node, None, None, None));
    }
}

fn check_sql_sink(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &MethodScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(name) = node.child_by_field_name("name") else {
        return;
    };
    if !matches!(
        node_text(name, src),
        "executeQuery"
            | "executeUpdate"
            | "execute"
            | "prepareStatement"
            | "prepareCall"
            | "createQuery"
            | "createNativeQuery"
    ) {
        return;
    }
    if let Some(args) = node.child_by_field_name("arguments")
        && let Some(query_arg) = first_arg(args)
        && is_dynamic_java_sql(query_arg, src, &scope.tainted_sql_vars, 0)
    {
        findings.push(make_finding(file, &JAVA_002, node, None, None, None));
    }
}

fn has_empty_check_server_trusted<'a>(class_body: Node<'a>, src: &str) -> Option<Node<'a>> {
    let mut c = class_body.walk();
    for member in class_body.named_children(&mut c) {
        if member.kind() == "method_declaration"
            && let Some(mname) = member.child_by_field_name("name")
            && node_text(mname, src) == "checkServerTrusted"
            && let Some(body) = member.child_by_field_name("body")
        {
            let mut bc = body.walk();
            let has_stmt = body
                .named_children(&mut bc)
                .any(|stmt| !stmt.kind().contains("comment"));
            if !has_stmt {
                return Some(member);
            }
        }
    }
    None
}

fn check_trust_manager_class(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let implements_tm = node
        .child_by_field_name("interfaces")
        .is_some_and(|ifaces| node_text(ifaces, src).contains("X509TrustManager"));
    let extends_tm = node
        .child_by_field_name("superclass")
        .is_some_and(|sup| node_text(sup, src).contains("X509ExtendedTrustManager"));
    if !implements_tm && !extends_tm {
        return;
    }
    if let Some(body) = node.child_by_field_name("body")
        && let Some(empty_method) = has_empty_check_server_trusted(body, src)
    {
        findings.push(make_finding(
            file,
            &JAVA_003,
            empty_method,
            Some(Severity::High),
            Some(295),
            Some(
                "`X509TrustManager.checkServerTrusted` has an empty body, accepting any forged `TLS` certificate.",
            ),
        ));
    }
}

fn check_object_creation_sinks(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let Some(ty) = node.child_by_field_name("type") else {
        return;
    };
    let ty_txt = node_text(ty, src);
    if ty_txt.ends_with("X509TrustManager") || ty_txt.ends_with("X509ExtendedTrustManager") {
        let mut c = node.walk();
        if let Some(body) = node
            .named_children(&mut c)
            .find(|n| n.kind() == "class_body")
            && let Some(empty_method) = has_empty_check_server_trusted(body, src)
        {
            findings.push(make_finding(
                file,
                &JAVA_003,
                empty_method,
                Some(Severity::High),
                Some(295),
                Some(
                    "Anonymous `X509TrustManager` leaves `checkServerTrusted` empty, disabling `TLS` validation.",
                ),
            ));
        }
    } else if ty_txt.ends_with("NoopHostnameVerifier") {
        findings.push(make_finding(
            file,
            &JAVA_003,
            node,
            Some(Severity::High),
            Some(295),
            Some("`NoopHostnameVerifier` disables `TLS` hostname verification."),
        ));
    } else if ty_txt.ends_with("XMLDecoder") {
        findings.push(make_finding(file, &JAVA_004, node, None, None, None));
    }
}

fn check_noop_hostname_verifier(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    if node.parent().is_some_and(|p| p.kind() == "field_access") {
        return;
    }
    let txt = node_text(node, &file.content);
    if txt.ends_with("ALLOW_ALL_HOSTNAME_VERIFIER")
        || txt == "NoopHostnameVerifier.INSTANCE"
        || txt.ends_with(".NoopHostnameVerifier.INSTANCE")
    {
        findings.push(make_finding(
            file,
            &JAVA_003,
            node,
            Some(Severity::High),
            Some(295),
            Some("`ALLOW_ALL_HOSTNAME_VERIFIER` / `NoopHostnameVerifier` disables `TLS` hostname verification."),
        ));
    }
}

fn check_weak_crypto_call(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let (Some(obj), Some(name), Some(args)) = (
        node.child_by_field_name("object"),
        node.child_by_field_name("name"),
        node.child_by_field_name("arguments"),
    ) else {
        return;
    };
    if node_text(name, src) != "getInstance" {
        return;
    }
    let Some(alg_node) = first_arg(args) else {
        return;
    };
    if alg_node.kind() != "string_literal" {
        return;
    }
    let alg = node_text(alg_node, src)
        .trim_matches('"')
        .to_ascii_uppercase();
    let obj_txt = node_text(obj, src);
    let weak = (obj_txt.ends_with("MessageDigest")
        && matches!(alg.as_str(), "MD2" | "MD5" | "SHA-1" | "SHA1"))
        || (obj_txt.ends_with("Cipher")
            && (alg == "DES"
                || alg.starts_with("DES/")
                || alg.starts_with("DESEDE")
                || alg.starts_with("RC2")
                || alg.starts_with("RC4")
                || alg.contains("/ECB/")
                || alg == "AES"));
    if weak {
        findings.push(make_finding(
            file,
            &JAVA_003,
            node,
            Some(Severity::Medium),
            Some(327),
            Some("Weak or insecure cryptographic algorithm passed to `getInstance()`."),
        ));
    }
}

fn is_ois_creation(node: Node<'_>, src: &str) -> bool {
    node.kind() == "object_creation_expression"
        && node
            .child_by_field_name("type")
            .is_some_and(|t| node_text(t, src).ends_with("ObjectInputStream"))
}

fn check_deser_read_object(
    node: Node<'_>,
    file: &ScannedFile,
    scope: &MethodScope,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(name) = node.child_by_field_name("name") else {
        return;
    };
    if !matches!(node_text(name, src), "readObject" | "readUnshared") {
        return;
    }
    let Some(obj) = node.child_by_field_name("object") else {
        return;
    };
    let is_ois = is_ois_creation(obj, src)
        || (obj.kind() == "identifier" && scope.ois_vars.contains(node_text(obj, src)));
    if is_ois {
        findings.push(make_finding(file, &JAVA_004, node, None, None, None));
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use uirapia_core::LineIndex;

    use super::*;

    fn scan_java(src: &str) -> Vec<Finding> {
        let file = ScannedFile {
            abs_path: PathBuf::from("Test.java"),
            rel_path: PathBuf::from("Test.java"),
            content: src.to_string(),
            line_index: LineIndex::new(src),
        };
        scan(&file, None)
    }

    #[test]
    fn process_builder_list_and_var_are_clean_while_shell_wrappers_fire() {
        let safe = r#"
import java.util.List;
class Safe {
    void run(String host, List<String> cmd) throws Exception {
        new ProcessBuilder(List.of("ping", "-c", "1", host)).start();
        new ProcessBuilder(cmd).start();
        new ProcessBuilder("sh", "-c", "echo ok").start();
    }
}
"#;
        let safe_hits = scan_java(safe);
        assert_eq!(safe_hits.len(), 0, "unexpected FPs: {safe_hits:?}");

        let bad = r#"
import java.util.Arrays;
import java.util.List;
class Bad {
    void run(String userCmd, String host) throws Exception {
        new ProcessBuilder("sh", "-c", userCmd).start();
        new ProcessBuilder(List.of("sh", "-c", userCmd)).start();
        new ProcessBuilder(Arrays.asList("/bin/bash", "-c", "ping " + host)).start();
        new ProcessBuilder(new String[]{"cmd.exe", "/c", userCmd}).start();
    }
}
"#;
        let hits = scan_java(bad);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-JAVA-001")
                .count(),
            4,
            "got: {hits:?}"
        );
    }

    #[test]
    fn sql_taint_kill_structural_plus_eq_ois_reassignment_extended_tm_and_fqn_noop() {
        let safe = r#"
import java.net.Socket;
import java.security.cert.X509Certificate;
import java.sql.Statement;
import javax.net.ssl.X509ExtendedTrustManager;
class SafeSql {
    void run(Statement stmt, String u) throws Exception {
        String sql = "SELECT " + u;
        sql = "SELECT * FROM users WHERE id = ?";
        stmt.executeQuery(sql);
        String opSql = "SELECT * FROM t WHERE op = '+='";
        stmt.executeQuery(opSql);
        opSql = buildSafe("a += b");
        stmt.executeQuery(opSql);
    }
    String buildSafe(String x) { return x; }
}
class GoodTm extends X509ExtendedTrustManager {
    public void checkServerTrusted(X509Certificate[] c, String a, Socket s) {
        if (c == null) throw new IllegalArgumentException();
    }
}
"#;
        let safe_hits = scan_java(safe);
        assert_eq!(safe_hits.len(), 0, "unexpected FPs: {safe_hits:?}");

        let bad = r#"
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.net.Socket;
import java.security.cert.X509Certificate;
import java.sql.Statement;
import javax.net.ssl.X509ExtendedTrustManager;
class Bad {
    void run(InputStream in, Statement stmt, String user) throws Exception {
        ObjectInputStream ois = null;
        ois = new ObjectInputStream(in);
        ois.readObject();
        try (ObjectInputStream ois2 = new ObjectInputStream(in)) {
            ois2.readObject();
        }
        String sql = "SELECT * FROM u WHERE id = ";
        sql += user;
        stmt.executeQuery(sql);
        Object hv = org.apache.http.conn.ssl.NoopHostnameVerifier.INSTANCE;
        X509ExtendedTrustManager anon = new X509ExtendedTrustManager() {
            public void checkServerTrusted(X509Certificate[] c, String a, Socket s) {}
        };
    }
}
class BadTm extends X509ExtendedTrustManager {
    public void checkServerTrusted(X509Certificate[] c, String a, Socket s) {}
}
"#;
        let hits = scan_java(bad);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-JAVA-004")
                .count(),
            2,
            "expected 2 JAVA-004 hits, got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-JAVA-002")
                .count(),
            1,
            "expected 1 JAVA-002 hit, got: {hits:?}"
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-JAVA-003")
                .count(),
            3,
            "expected 3 JAVA-003 hits, got: {hits:?}"
        );
    }
}
