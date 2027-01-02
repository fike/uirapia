// SPDX-License-Identifier: Apache-2.0

//! Structural `Tree-sitter` SAST rules for `Rust` (`.rs`).

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path};
use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use tree_sitter::{Language, Node};
use uirapia_core::{Confidence, Finding, RuleMetadata, ScannedFile, Severity};

use crate::common::{
    MAX_AST_DEPTH, RuleSpec, build_prefilter, make_finding, node_text, prefilter_matches,
    scan_with_optional_custom,
};
use crate::custom_rules::{CustomRuleSet, SastGrammar};

static RUST_PREFILTER: LazyLock<Option<AhoCorasick>> = LazyLock::new(|| {
    build_prefilter(
        &[
            "Command",
            "danger_accept_invalid_certs",
            "danger_accept_invalid_hostnames",
            "SslVerifyMode",
            "ssl_verify_peer",
            "ssl_verify_host",
            "aes_gcm",
            "aes_gcm_siv",
            "chacha20poly1305",
            "aead",
            "ring",
            "aws_lc_rs",
            "hmac",
            "cipher",
            "cbc",
            "ctr",
            "gcm",
            "orion",
            "Aes128",
            "Aes192",
            "Aes256",
            "md5",
            "sha1",
            "Md5",
            "Sha1",
            "MessageDigest",
            "SHA1_FOR_LEGACY_USE_ONLY",
        ],
        false,
    )
});

const CRYPTO_CRATES: &[&str] = &[
    "aes_gcm",
    "aes_gcm_siv",
    "chacha20poly1305",
    "aead",
    "ring",
    "aws_lc_rs",
    "aes",
    "hmac",
    "cipher",
    "cbc",
    "ctr",
    "gcm",
    "orion",
];

const KNOWN_WILDCARD_CRYPTO_TYPES: &[&str] = &[
    "Nonce",
    "XNonce",
    "Aes128Gcm",
    "Aes256Gcm",
    "Aes128GcmSiv",
    "Aes256GcmSiv",
    "ChaCha20Poly1305",
    "XChaCha20Poly1305",
    "Aes128",
    "Aes192",
    "Aes256",
    "Hmac",
    "SimpleHmac",
    "UnboundKey",
    "LessSafeKey",
    "Key",
    "SecretKey",
    "Encryptor",
    "Decryptor",
];

const RS_001: RuleSpec = RuleSpec {
    id: "UIRAPIA-RS-001",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 78,
    owasp: "A03:2021",
    message: "`Command::new(\"sh\" | \"bash\")` chained with `-c` and a non-literal command string.",
    remediation: "Invoke the target binary directly via `Command::new(program).args([...])` without a shell.",
};

const RS_002: RuleSpec = RuleSpec {
    id: "UIRAPIA-RS-002",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 295,
    owasp: "A02:2021",
    message: "`TLS` certificate or hostname verification disabled in Rust HTTP/TLS client.",
    remediation: "Remove `danger_accept_invalid_certs(true)`, `danger_accept_invalid_hostnames(true)`, `SslVerifyMode::NONE`, or `ssl_verify_peer(false)` / `ssl_verify_host(false)` and configure a trusted CA bundle instead.",
};

const RS_003: RuleSpec = RuleSpec {
    id: "UIRAPIA-RS-003",
    severity: Severity::High,
    confidence: Confidence::High,
    cwe: 321,
    owasp: "A02:2021",
    message: "Hardcoded cryptographic key, nonce, or IV passed to a Rust cryptography primitive.",
    remediation: "Generate keys and nonces/IVs dynamically with a CSPRNG (`OsRng`, `getrandom`, `ring::rand::SystemRandom`) or load key material from a secret manager/environment.",
};

const RS_004: RuleSpec = RuleSpec {
    id: "UIRAPIA-RS-004",
    severity: Severity::Medium,
    confidence: Confidence::High,
    cwe: 327,
    owasp: "A02:2021",
    message: "Use of cryptographically weak hash function (`MD5` or `SHA-1`).",
    remediation: "Replace `md5`, `sha1`, `MessageDigest::{md5,sha1}`, and `SHA1_FOR_LEGACY_USE_ONLY` with `SHA-256` (`sha2::Sha256`, `ring::digest::SHA256`) or `BLAKE3`.",
};

pub(crate) fn rules() -> Vec<RuleMetadata> {
    vec![
        RS_001.to_metadata(
            &["rust"],
            &[
                "https://cwe.mitre.org/data/definitions/78.html",
                "https://doc.rust-lang.org/std/process/struct.Command.html",
            ],
        ),
        RS_002.to_metadata(
            &["rust"],
            &[
                "https://cwe.mitre.org/data/definitions/295.html",
                "https://docs.rs/reqwest/latest/reqwest/struct.ClientBuilder.html#method.danger_accept_invalid_certs",
            ],
        ),
        RS_003.to_metadata(
            &["rust"],
            &[
                "https://cwe.mitre.org/data/definitions/321.html",
                "https://cwe.mitre.org/data/definitions/1204.html",
            ],
        ),
        RS_004.to_metadata(
            &["rust"],
            &[
                "https://cwe.mitre.org/data/definitions/327.html",
                "https://cwe.mitre.org/data/definitions/328.html",
            ],
        ),
    ]
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShellCmdState {
    New,
    ExpectingCmd,
    Done,
}

#[derive(Clone, Default)]
struct CryptoImports {
    imported_symbols: HashMap<String, String>,
    wildcard_prefixes: Vec<String>,
    weak_hash_symbols: HashMap<String, String>,
}

pub(crate) fn scan(file: &ScannedFile, custom: Option<&CustomRuleSet>) -> Vec<Finding> {
    let run_builtin = prefilter_matches(RUST_PREFILTER.as_ref(), &file.content);
    let language = Language::from(tree_sitter_rust::LANGUAGE);
    scan_with_optional_custom(
        file,
        &language,
        SastGrammar::Rust,
        run_builtin,
        custom,
        |root, findings| {
            let file_is_test = is_test_or_fuzz_path(&file.rel_path)
                || container_has_inner_test_attribute(root, &file.content);
            let mut imports = CryptoImports::default();
            let mut const_bindings = HashSet::new();
            let mut shell_cmds = HashMap::new();
            collect_scope_context(root, &file.content, &mut imports, &mut const_bindings);
            let mut ctx = WalkCtx {
                file,
                findings,
                in_test_ctx: file_is_test,
                imports: &imports,
                const_bindings: &mut const_bindings,
                shell_cmds: &mut shell_cmds,
            };
            walk_rust(root, &mut ctx, 0);
        },
    )
}

struct WalkCtx<'a> {
    file: &'a ScannedFile,
    findings: &'a mut Vec<Finding>,
    in_test_ctx: bool,
    imports: &'a CryptoImports,
    const_bindings: &'a mut HashSet<String>,
    shell_cmds: &'a mut HashMap<String, ShellCmdState>,
}

fn walk_rust(node: Node<'_>, ctx: &mut WalkCtx<'_>, depth: usize) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    let src = &ctx.file.content;
    match node.kind() {
        "call_expression" => {
            if !ctx.in_test_ctx {
                check_tls_bypass(node, ctx.file, ctx.findings);
                check_hardcoded_crypto(
                    node,
                    ctx.file,
                    ctx.imports,
                    ctx.const_bindings,
                    ctx.findings,
                );
                check_weak_hash_call(node, ctx.file, ctx.imports, ctx.findings);
            }
            walk_children(node, ctx, depth);
            check_shell_command_call(node, ctx.file, ctx.shell_cmds, ctx.findings);
            kill_mutating_method_receiver(node, src, ctx.const_bindings);
        }
        "scoped_identifier" | "identifier" => {
            if !ctx.in_test_ctx {
                check_legacy_sha1_const(node, ctx.file, ctx.imports, ctx.findings);
            }
            walk_children(node, ctx, depth);
        }
        "let_declaration" => {
            if let Some(val) = node.child_by_field_name("value") {
                walk_rust(val, ctx, depth + 1);
            }
            if let Some(alt) = node.child_by_field_name("alternative") {
                walk_rust(alt, ctx, depth + 1);
            }
            update_let_bindings(node, src, ctx.const_bindings, ctx.shell_cmds);
        }
        "assignment_expression" | "compound_assignment_expr" => {
            if let Some(right) = node.child_by_field_name("right") {
                walk_rust(right, ctx, depth + 1);
            }
            update_assignment_binding(node, src, ctx.const_bindings, ctx.shell_cmds);
        }
        "reference_expression" => {
            walk_children(node, ctx, depth);
            if has_mutable_specifier(node)
                && let Some(inner) = node.child_by_field_name("value")
                && let Some(root_ident) = extract_root_ident(inner, src)
            {
                ctx.const_bindings.remove(root_ident);
            }
        }
        "function_item" | "closure_expression" => {
            let mut fn_consts = ctx.const_bindings.clone();
            let mut fn_shells = HashMap::new();
            remove_parameter_bindings(node, src, &mut fn_consts);
            let mut child_ctx = WalkCtx {
                file: ctx.file,
                findings: ctx.findings,
                in_test_ctx: ctx.in_test_ctx,
                imports: ctx.imports,
                const_bindings: &mut fn_consts,
                shell_cmds: &mut fn_shells,
            };
            walk_children(node, &mut child_ctx, depth);
        }
        "declaration_list" if depth > 0 => {
            let mut mod_imports = ctx.imports.clone();
            let mut mod_consts = ctx.const_bindings.clone();
            let mut mod_shells = HashMap::new();
            collect_scope_context(node, src, &mut mod_imports, &mut mod_consts);
            let mut child_ctx = WalkCtx {
                file: ctx.file,
                findings: ctx.findings,
                in_test_ctx: ctx.in_test_ctx,
                imports: &mod_imports,
                const_bindings: &mut mod_consts,
                shell_cmds: &mut mod_shells,
            };
            walk_children(node, &mut child_ctx, depth);
        }
        "block" => walk_block(node, ctx, depth),
        _ => walk_children(node, ctx, depth),
    }
}

fn walk_block(node: Node<'_>, ctx: &mut WalkCtx<'_>, depth: usize) {
    let mut block_imports;
    let active_imports = if has_direct_use_declaration(node) {
        block_imports = ctx.imports.clone();
        collect_direct_use_declarations(node, &ctx.file.content, &mut block_imports);
        &block_imports
    } else {
        ctx.imports
    };
    let outer_snapshot = ctx.const_bindings.clone();
    let outer_shells: HashSet<String> = ctx.shell_cmds.keys().cloned().collect();
    let mut child_ctx = WalkCtx {
        file: ctx.file,
        findings: ctx.findings,
        in_test_ctx: ctx.in_test_ctx,
        imports: active_imports,
        const_bindings: ctx.const_bindings,
        shell_cmds: ctx.shell_cmds,
    };
    walk_children(node, &mut child_ctx, depth);
    ctx.const_bindings.retain(|k| outer_snapshot.contains(k));
    ctx.shell_cmds.retain(|k, _| outer_shells.contains(k));
}

fn walk_children(node: Node<'_>, ctx: &mut WalkCtx<'_>, depth: usize) {
    let mut cursor = node.walk();
    let prev_test = ctx.in_test_ctx;
    for child in node.children(&mut cursor) {
        ctx.in_test_ctx = prev_test
            || has_test_outer_attribute(child, &ctx.file.content)
            || (matches!(child.kind(), "declaration_list" | "block")
                && container_has_inner_test_attribute(child, &ctx.file.content));
        walk_rust(child, ctx, depth + 1);
    }
    ctx.in_test_ctx = prev_test;
}

fn is_test_or_fuzz_path(path: &Path) -> bool {
    for component in path.components() {
        if let Component::Normal(os_str) = component
            && let Some(segment) = os_str.to_str()
            && (segment.eq_ignore_ascii_case("tests")
                || segment.eq_ignore_ascii_case("benches")
                || segment.eq_ignore_ascii_case("fuzz")
                || segment.eq_ignore_ascii_case("fuzz_targets"))
        {
            return true;
        }
    }
    path.file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|stem| {
            let lower = stem.to_ascii_lowercase();
            lower.ends_with("_test") || lower.ends_with("_tests")
        })
}

fn has_test_outer_attribute(node: Node<'_>, src: &str) -> bool {
    let mut sib = node.prev_named_sibling();
    for _ in 0..MAX_AST_DEPTH {
        let Some(prev) = sib else {
            break;
        };
        match prev.kind() {
            "line_comment" | "block_comment" => {}
            "attribute_item" => {
                if is_test_attribute_item(prev, src) {
                    return true;
                }
            }
            _ => break,
        }
        sib = prev.prev_named_sibling();
    }
    false
}

fn container_has_inner_test_attribute(node: Node<'_>, src: &str) -> bool {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() == "inner_attribute_item" && is_test_attribute_item(child, src) {
            return true;
        }
    }
    false
}

fn is_test_attribute_item(attr_item: Node<'_>, src: &str) -> bool {
    let mut item_cursor = attr_item.walk();
    let Some(attr) = attr_item
        .named_children(&mut item_cursor)
        .find(|c| c.kind() == "attribute")
    else {
        return false;
    };
    let mut attr_cursor = attr.walk();
    let Some(path_node) = attr
        .named_children(&mut attr_cursor)
        .find(|c| matches!(c.kind(), "identifier" | "scoped_identifier"))
    else {
        return false;
    };
    let path_text = node_text(path_node, src);
    if matches!(path_text, "test" | "rstest" | "bench")
        || path_text.ends_with("::test")
        || path_text.ends_with("::rstest")
        || path_text.ends_with("::bench")
    {
        return true;
    }
    if matches!(path_text, "cfg" | "cfg_attr")
        && let Some(args) = attr.child_by_field_name("arguments")
    {
        return token_tree_enables_test(args, src, path_text == "cfg_attr", 0);
    }
    false
}

fn token_tree_enables_test(tt: Node<'_>, src: &str, stop_at_comma: bool, depth: usize) -> bool {
    if depth > 16 {
        return false;
    }
    let mut cursor = tt.walk();
    let mut prev_was_not = false;
    for child in tt.children(&mut cursor) {
        if stop_at_comma && child.kind() == "," {
            break;
        }
        match child.kind() {
            "identifier" => {
                let text = node_text(child, src);
                if text == "test" {
                    return true;
                }
                prev_was_not = text == "not";
            }
            "token_tree" => {
                if !prev_was_not && token_tree_enables_test(child, src, false, depth + 1) {
                    return true;
                }
                prev_was_not = false;
            }
            "(" | ")" | "line_comment" | "block_comment" => {}
            _ => {
                prev_was_not = false;
            }
        }
    }
    false
}

fn unwrap_parens(mut node: Node<'_>) -> Node<'_> {
    for _ in 0..MAX_AST_DEPTH {
        if node.kind() != "parenthesized_expression" {
            break;
        }
        let mut cursor = node.walk();
        let next = node
            .named_children(&mut cursor)
            .find(|c| !matches!(c.kind(), "line_comment" | "block_comment"));
        let Some(inner) = next else {
            break;
        };
        node = inner;
    }
    node
}

fn unwrap_generic_function(node: Node<'_>) -> Node<'_> {
    if node.kind() == "generic_function" {
        node.child_by_field_name("function").unwrap_or(node)
    } else {
        node
    }
}

fn is_bool_literal(node: Node<'_>, src: &str, expected: bool) -> bool {
    node.kind() == "boolean_literal"
        && node_text(node, src) == if expected { "true" } else { "false" }
}

fn is_ssl_verify_mode_none(node: Node<'_>, src: &str) -> bool {
    if node.kind() != "scoped_identifier" {
        return false;
    }
    let name = node
        .child_by_field_name("name")
        .map_or("", |n| node_text(n, src));
    let path = node
        .child_by_field_name("path")
        .map_or("", |p| node_text(p, src));
    name == "NONE" && (path == "SslVerifyMode" || path.ends_with("::SslVerifyMode"))
}

fn is_weak_hash_import_path(full: &str) -> bool {
    let clean = full.strip_prefix("::").unwrap_or(full);
    matches!(root_crate_of(clean), "md5" | "sha1") || clean.ends_with("::SHA1_FOR_LEGACY_USE_ONLY")
}

fn check_weak_hash_call(
    node: Node<'_>,
    file: &ScannedFile,
    imports: &CryptoImports,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(raw_func) = node.child_by_field_name("function") else {
        return;
    };
    let func_txt = node_text(unwrap_generic_function(raw_func), src).trim_start_matches("::");
    let direct = matches!(
        func_txt,
        "md5::compute"
            | "md5::Md5::new"
            | "md5::Md5::digest"
            | "sha1::Sha1::new"
            | "sha1::Sha1::digest"
    ) || func_txt.ends_with("::MessageDigest::md5")
        || func_txt.ends_with("::MessageDigest::sha1")
        || matches!(func_txt, "MessageDigest::md5" | "MessageDigest::sha1");
    let imported = func_txt.rsplit_once("::").is_some_and(|(ty, method)| {
        matches!(method, "new" | "digest")
            && imports
                .weak_hash_symbols
                .get(ty)
                .is_some_and(|full| matches!(full.as_str(), "md5::Md5" | "sha1::Sha1"))
    }) || imports
        .weak_hash_symbols
        .get(func_txt)
        .is_some_and(|full| full == "md5::compute");
    if direct || imported {
        findings.push(make_finding(file, &RS_004, node, None, None, None));
    }
}

fn check_legacy_sha1_const(
    node: Node<'_>,
    file: &ScannedFile,
    imports: &CryptoImports,
    findings: &mut Vec<Finding>,
) {
    if node.parent().is_some_and(|p| {
        matches!(
            p.kind(),
            "scoped_identifier"
                | "use_declaration"
                | "scoped_use_list"
                | "use_list"
                | "use_as_clause"
                | "attribute_item"
        )
    }) {
        return;
    }
    let txt = node_text(node, &file.content).trim_start_matches("::");
    let is_legacy = (node.kind() == "scoped_identifier"
        && matches!(
            txt,
            "ring::digest::SHA1_FOR_LEGACY_USE_ONLY"
                | "aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY"
                | "digest::SHA1_FOR_LEGACY_USE_ONLY"
        ))
        || (node.kind() == "identifier"
            && imports
                .weak_hash_symbols
                .get(txt)
                .is_some_and(|full| full.ends_with("::SHA1_FOR_LEGACY_USE_ONLY")));
    if is_legacy {
        findings.push(make_finding(
            file,
            &RS_004,
            node,
            None,
            None,
            Some("Use of broken legacy `SHA-1` digest (`SHA1_FOR_LEGACY_USE_ONLY`)."),
        ));
    }
}

fn check_tls_bypass(node: Node<'_>, file: &ScannedFile, findings: &mut Vec<Finding>) {
    let src = &file.content;
    let Some(raw_func) = node.child_by_field_name("function") else {
        return;
    };
    let func = unwrap_generic_function(raw_func);
    if func.kind() != "field_expression" {
        return;
    }
    let Some(field_node) = func.child_by_field_name("field") else {
        return;
    };
    let method = node_text(field_node, src);
    let Some(first_arg) = first_call_arg(node) else {
        return;
    };
    let arg = unwrap_parens(first_arg);

    let msg = match method {
        "danger_accept_invalid_certs" if is_bool_literal(arg, src, true) => {
            "`TLS` certificate verification disabled via `.danger_accept_invalid_certs(true)`."
        }
        "danger_accept_invalid_hostnames" if is_bool_literal(arg, src, true) => {
            "`TLS` hostname verification disabled via `.danger_accept_invalid_hostnames(true)`."
        }
        "set_verify" if is_ssl_verify_mode_none(arg, src) => {
            "`OpenSSL` TLS peer verification disabled via `.set_verify(SslVerifyMode::NONE)`."
        }
        "ssl_verify_peer" if is_bool_literal(arg, src, false) => {
            "`curl` TLS peer certificate verification disabled via `.ssl_verify_peer(false)`."
        }
        "ssl_verify_host" if is_bool_literal(arg, src, false) => {
            "`curl` TLS hostname verification disabled via `.ssl_verify_host(false)`."
        }
        _ => return,
    };

    findings.push(make_finding(
        file,
        &RS_002,
        field_node,
        None,
        None,
        Some(msg),
    ));
}

fn is_crypto_crate(name: &str) -> bool {
    CRYPTO_CRATES.contains(&name)
}

fn join_use_path(prefix: &str, segment: &str) -> String {
    let clean = segment.strip_prefix("::").unwrap_or(segment);
    if prefix.is_empty() {
        clean.to_string()
    } else if clean.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}::{clean}")
    }
}

fn root_crate_of(path: &str) -> &str {
    let clean = path.strip_prefix("::").unwrap_or(path);
    clean.split("::").next().unwrap_or("")
}

fn collect_scope_context(
    container: Node<'_>,
    src: &str,
    imports: &mut CryptoImports,
    const_bindings: &mut HashSet<String>,
) {
    let mut const_items = Vec::new();
    let mut cursor = container.walk();
    for child in container.named_children(&mut cursor) {
        if has_test_outer_attribute(child, src) {
            continue;
        }
        match child.kind() {
            "use_declaration" => {
                if let Some(arg) = child.child_by_field_name("argument") {
                    collect_use_tree(arg, "", src, imports, 0);
                }
            }
            "const_item" => const_items.push(child),
            "static_item" if !has_mutable_specifier(child) => const_items.push(child),
            _ => {}
        }
    }
    // Two bounded passes allow `const B: u8 = 0x42; const KEY: [u8; 32] = [B; 32];` and forward refs.
    for _ in 0..2 {
        for item in &const_items {
            if let Some(name_node) = item.child_by_field_name("name")
                && let Some(val_node) = item.child_by_field_name("value")
                && is_const_crypto_expr(val_node, src, const_bindings, 0)
            {
                const_bindings.insert(node_text(name_node, src).to_string());
            }
        }
    }
}

fn has_direct_use_declaration(block: Node<'_>) -> bool {
    let mut cursor = block.walk();
    block
        .named_children(&mut cursor)
        .any(|c| c.kind() == "use_declaration")
}

fn collect_direct_use_declarations(block: Node<'_>, src: &str, imports: &mut CryptoImports) {
    let mut cursor = block.walk();
    for child in block.named_children(&mut cursor) {
        if child.kind() == "use_declaration"
            && !has_test_outer_attribute(child, src)
            && let Some(arg) = child.child_by_field_name("argument")
        {
            collect_use_tree(arg, "", src, imports, 0);
        }
    }
}

fn collect_use_tree(
    node: Node<'_>,
    prefix: &str,
    src: &str,
    imports: &mut CryptoImports,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    match node.kind() {
        "scoped_identifier" | "identifier" => {
            let full = join_use_path(prefix, node_text(node, src));
            if let Some(local) = full.rsplit("::").next()
                && !local.is_empty()
            {
                if is_crypto_crate(root_crate_of(&full)) {
                    imports
                        .imported_symbols
                        .insert(local.to_string(), full.clone());
                }
                if is_weak_hash_import_path(&full) {
                    imports.weak_hash_symbols.insert(local.to_string(), full);
                }
            }
        }
        "self" => {
            let clean_prefix = prefix.strip_prefix("::").unwrap_or(prefix);
            if is_crypto_crate(root_crate_of(clean_prefix))
                && let Some(local) = clean_prefix.rsplit("::").next()
                && !local.is_empty()
            {
                imports
                    .imported_symbols
                    .insert(local.to_string(), clean_prefix.to_string());
            }
        }
        "use_as_clause" => {
            if let Some(path_node) = node.child_by_field_name("path")
                && let Some(alias_node) = node.child_by_field_name("alias")
            {
                let full = join_use_path(prefix, node_text(path_node, src));
                let alias = node_text(alias_node, src);
                if !alias.is_empty() && alias != "_" {
                    if is_crypto_crate(root_crate_of(&full)) {
                        imports
                            .imported_symbols
                            .insert(alias.to_string(), full.clone());
                    }
                    if is_weak_hash_import_path(&full) {
                        imports.weak_hash_symbols.insert(alias.to_string(), full);
                    }
                }
            }
        }
        "scoped_use_list" => {
            let next_prefix = node.child_by_field_name("path").map_or_else(
                || prefix.to_string(),
                |p| join_use_path(prefix, node_text(p, src)),
            );
            if let Some(list) = node.child_by_field_name("list") {
                collect_use_tree(list, &next_prefix, src, imports, depth + 1);
            }
        }
        "use_list" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if !matches!(child.kind(), "line_comment" | "block_comment") {
                    collect_use_tree(child, prefix, src, imports, depth + 1);
                }
            }
        }
        "use_wildcard" => {
            let mut cursor = node.walk();
            let base = node
                .named_children(&mut cursor)
                .find(|c| !matches!(c.kind(), "line_comment" | "block_comment"))
                .map_or_else(
                    || prefix.to_string(),
                    |p| join_use_path(prefix, node_text(p, src)),
                );
            let clean = base.strip_prefix("::").unwrap_or(&base);
            if is_crypto_crate(root_crate_of(clean)) {
                imports.wildcard_prefixes.push(clean.to_string());
            }
        }
        _ => {}
    }
}

fn has_mutable_specifier(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .any(|c| c.kind() == "mutable_specifier")
}

fn extract_pattern_idents(node: Node<'_>, src: &str, out: &mut Vec<String>, depth: usize) {
    if depth > 32 {
        return;
    }
    match node.kind() {
        "identifier" => {
            let name = node_text(node, src);
            if !name.is_empty() && name != "_" {
                out.push(name.to_string());
            }
        }
        "mut_pattern" | "ref_pattern" | "reference_pattern" | "tuple_pattern" | "slice_pattern"
        | "or_pattern" | "captured_pattern" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() != "mutable_specifier" {
                    extract_pattern_idents(child, src, out, depth + 1);
                }
            }
        }
        "field_pattern" => {
            if let Some(pat) = node.child_by_field_name("pattern") {
                extract_pattern_idents(pat, src, out, depth + 1);
            } else if let Some(name) = node.child_by_field_name("name") {
                let text = node_text(name, src);
                if !text.is_empty() && text != "_" {
                    out.push(text.to_string());
                }
            }
        }
        _ => {}
    }
}

fn extract_root_ident<'a>(mut node: Node<'a>, src: &'a str) -> Option<&'a str> {
    for _ in 0..MAX_AST_DEPTH {
        match node.kind() {
            "identifier" => return Some(node_text(node, src)),
            "parenthesized_expression" | "index_expression" | "try_expression" => {
                let mut cursor = node.walk();
                node = node
                    .named_children(&mut cursor)
                    .find(|c| !matches!(c.kind(), "line_comment" | "block_comment"))?;
            }
            "field_expression" | "reference_expression" | "type_cast_expression" => {
                node = node.child_by_field_name("value")?;
            }
            _ => return None,
        }
    }
    None
}

fn remove_parameter_bindings(fn_node: Node<'_>, src: &str, const_bindings: &mut HashSet<String>) {
    let Some(params) = fn_node.child_by_field_name("parameters") else {
        return;
    };
    let mut idents = Vec::new();
    let mut cursor = params.walk();
    for param in params.named_children(&mut cursor) {
        if param.kind() == "parameter" {
            if let Some(pat) = param.child_by_field_name("pattern") {
                extract_pattern_idents(pat, src, &mut idents, 0);
            }
        } else {
            extract_pattern_idents(param, src, &mut idents, 0);
        }
    }
    for ident in idents {
        const_bindings.remove(&ident);
    }
}

fn update_let_bindings(
    node: Node<'_>,
    src: &str,
    const_bindings: &mut HashSet<String>,
    shell_cmds: &mut HashMap<String, ShellCmdState>,
) {
    let Some(pattern) = node.child_by_field_name("pattern") else {
        return;
    };
    let val_node = node.child_by_field_name("value");
    let is_const = val_node.is_some_and(|v| is_const_crypto_expr(v, src, const_bindings, 0));
    let shell_state = val_node.and_then(|v| eval_shell_cmd_init(v, src));
    let mut idents = Vec::new();
    extract_pattern_idents(pattern, src, &mut idents, 0);
    if pattern.kind() == "identifier" || (pattern.kind() == "mut_pattern" && idents.len() == 1) {
        if let Some(name) = idents.into_iter().next() {
            if is_const {
                const_bindings.insert(name.clone());
            } else {
                const_bindings.remove(&name);
            }
            if let Some(st) = shell_state {
                shell_cmds.insert(name, st);
            } else {
                shell_cmds.remove(&name);
            }
        }
    } else {
        for name in idents {
            const_bindings.remove(&name);
            shell_cmds.remove(&name);
        }
    }
}

fn update_assignment_binding(
    node: Node<'_>,
    src: &str,
    const_bindings: &mut HashSet<String>,
    shell_cmds: &mut HashMap<String, ShellCmdState>,
) {
    let Some(left) = node.child_by_field_name("left") else {
        return;
    };
    if node.kind() == "assignment_expression"
        && left.kind() == "identifier"
        && let Some(right) = node.child_by_field_name("right")
    {
        let name = node_text(left, src);
        if is_const_crypto_expr(right, src, const_bindings, 0) {
            const_bindings.insert(name.to_string());
        } else {
            const_bindings.remove(name);
        }
        if let Some(st) = eval_shell_cmd_init(right, src) {
            shell_cmds.insert(name.to_string(), st);
        } else {
            shell_cmds.remove(name);
        }
    } else if let Some(root_ident) = extract_root_ident(left, src) {
        const_bindings.remove(root_ident);
        shell_cmds.remove(root_ident);
    }
}

fn kill_mutating_method_receiver(
    call_node: Node<'_>,
    src: &str,
    const_bindings: &mut HashSet<String>,
) {
    let Some(raw_func) = call_node.child_by_field_name("function") else {
        return;
    };
    let func = unwrap_generic_function(raw_func);
    if func.kind() != "field_expression" {
        return;
    }
    let method = func
        .child_by_field_name("field")
        .map_or("", |f| node_text(f, src));
    if matches!(
        method,
        "as_mut"
            | "as_mut_slice"
            | "fill"
            | "fill_with"
            | "copy_from_slice"
            | "clone_from_slice"
            | "swap_with_slice"
            | "extend_from_slice"
            | "push"
            | "clear"
    ) && let Some(recv) = func.child_by_field_name("value")
        && let Some(root_ident) = extract_root_ident(recv, src)
    {
        const_bindings.remove(root_ident);
    }
}

fn extract_type_path(node: Node<'_>, src: &str, depth: usize) -> Option<String> {
    if depth > 32 {
        return None;
    }
    match node.kind() {
        "identifier" | "type_identifier" => Some(node_text(node, src).to_string()),
        "scoped_identifier" | "scoped_type_identifier" => {
            let name = node_text(node.child_by_field_name("name")?, src);
            let path = extract_type_path(node.child_by_field_name("path")?, src, depth + 1)?;
            Some(format!("{path}::{name}"))
        }
        "generic_type" | "generic_type_with_turbofish" => {
            extract_type_path(node.child_by_field_name("type")?, src, depth + 1)
        }
        "bracketed_type" => {
            let mut cursor = node.walk();
            let qual = node
                .named_children(&mut cursor)
                .find(|c| c.kind() == "qualified_type")?;
            extract_type_path(qual.child_by_field_name("type")?, src, depth + 1)
        }
        _ => None,
    }
}

fn is_const_crypto_expr(
    node: Node<'_>,
    src: &str,
    const_bindings: &HashSet<String>,
    depth: usize,
) -> bool {
    if depth > MAX_AST_DEPTH {
        return false;
    }
    match node.kind() {
        "string_literal" | "raw_string_literal" | "char_literal" | "integer_literal"
        | "negative_literal" | "boolean_literal" => true,
        "identifier" => const_bindings.contains(node_text(node, src)),
        "array_expression" => {
            let mut cursor = node.walk();
            let mut saw_elem = false;
            for child in node.named_children(&mut cursor) {
                if matches!(
                    child.kind(),
                    "attribute_item" | "line_comment" | "block_comment"
                ) {
                    continue;
                }
                saw_elem = true;
                if !is_const_crypto_expr(child, src, const_bindings, depth + 1) {
                    return false;
                }
            }
            saw_elem
        }
        "reference_expression" | "type_cast_expression" => node
            .child_by_field_name("value")
            .is_some_and(|inner| is_const_crypto_expr(inner, src, const_bindings, depth + 1)),
        "parenthesized_expression" | "try_expression" | "unary_expression" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .find(|c| !matches!(c.kind(), "line_comment" | "block_comment"))
                .is_some_and(|inner| is_const_crypto_expr(inner, src, const_bindings, depth + 1))
        }
        "call_expression" => is_const_wrapper_call(node, src, const_bindings, depth + 1),
        _ => false,
    }
}

fn is_const_wrapper_call(
    call_node: Node<'_>,
    src: &str,
    const_bindings: &HashSet<String>,
    depth: usize,
) -> bool {
    let Some(raw_func) = call_node.child_by_field_name("function") else {
        return false;
    };
    let func = unwrap_generic_function(raw_func);
    match func.kind() {
        "field_expression" => {
            let method = func
                .child_by_field_name("field")
                .map_or("", |f| node_text(f, src));
            matches!(
                method,
                "as_bytes" | "as_slice" | "into" | "to_vec" | "to_owned" | "clone" | "as_ref"
            ) && func
                .child_by_field_name("value")
                .is_some_and(|recv| is_const_crypto_expr(recv, src, const_bindings, depth))
        }
        "scoped_identifier" => {
            let method = func
                .child_by_field_name("name")
                .map_or("", |n| node_text(n, src));
            if !matches!(method, "from_slice" | "clone_from_slice" | "from") {
                return false;
            }
            let Some(path_node) = func.child_by_field_name("path") else {
                return false;
            };
            let Some(type_path) = extract_type_path(path_node, src, 0) else {
                return false;
            };
            let type_name = type_path.rsplit("::").next().unwrap_or("");
            matches!(type_name, "Key" | "GenericArray" | "Array" | "From")
                && first_call_arg(call_node)
                    .is_some_and(|arg| is_const_crypto_expr(arg, src, const_bindings, depth))
        }
        _ => false,
    }
}

fn resolve_crypto_type(type_path: &str, imports: &CryptoImports) -> Option<(String, String)> {
    let clean = type_path.strip_prefix("::").unwrap_or(type_path);
    if clean.contains("::") {
        let (first, rest) = clean.split_once("::")?;
        if let Some(mapped) = imports.imported_symbols.get(first) {
            let full = format!("{mapped}::{rest}");
            let ty = full.rsplit("::").next()?.to_string();
            return Some((full, ty));
        }
        if is_crypto_crate(root_crate_of(clean)) {
            let ty = clean.rsplit("::").next()?.to_string();
            return Some((clean.to_string(), ty));
        }
        return None;
    }
    if let Some(mapped) = imports.imported_symbols.get(clean) {
        let ty = mapped.rsplit("::").next()?.to_string();
        return Some((mapped.clone(), ty));
    }
    if KNOWN_WILDCARD_CRYPTO_TYPES.contains(&clean)
        && let Some(prefix) = imports.wildcard_prefixes.first()
    {
        return Some((format!("{prefix}::{clean}"), clean.to_string()));
    }
    None
}

fn collect_call_args(call_node: Node<'_>) -> Vec<Node<'_>> {
    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut cursor = args_node.walk();
    args_node
        .named_children(&mut cursor)
        .filter(|c| !matches!(c.kind(), "line_comment" | "block_comment"))
        .collect()
}

fn emit_crypto_finding(file: &ScannedFile, anchor: Node<'_>, is_nonce: bool) -> Finding {
    if is_nonce {
        make_finding(
            file,
            &RS_003,
            anchor,
            None,
            Some(1204),
            Some("Hardcoded nonce or IV passed to a Rust cryptography primitive."),
        )
    } else {
        make_finding(
            file,
            &RS_003,
            anchor,
            None,
            None,
            Some("Hardcoded cryptographic key passed to a Rust cryptography primitive."),
        )
    }
}

fn is_nonce_sink(root: &str, canonical_type: &str, method: &str) -> bool {
    (matches!(canonical_type, "Nonce" | "XNonce")
        && matches!(method, "from_slice" | "from")
        && matches!(
            root,
            "aes_gcm" | "aes_gcm_siv" | "chacha20poly1305" | "aead" | "orion"
        ))
        || (canonical_type == "Nonce"
            && matches!(
                method,
                "assume_unique_for_key" | "try_assume_unique_for_key"
            )
            && matches!(root, "ring" | "aws_lc_rs"))
}

fn key_arg_index_for_sink(
    root: &str,
    canonical_full: &str,
    canonical_type: &str,
    method: &str,
) -> Option<usize> {
    let is_cipher_key = matches!(
        canonical_type,
        "Aes128Gcm"
            | "Aes256Gcm"
            | "Aes128GcmSiv"
            | "Aes256GcmSiv"
            | "ChaCha20Poly1305"
            | "XChaCha20Poly1305"
            | "Aes128"
            | "Aes192"
            | "Aes256"
    ) && matches!(method, "new_from_slice" | "new");
    let is_hmac_key = matches!(canonical_type, "Hmac" | "SimpleHmac") && method == "new_from_slice";
    let is_orion_key = root == "orion" && canonical_type == "SecretKey" && method == "from_slice";
    if is_cipher_key || is_hmac_key || is_orion_key {
        return Some(0);
    }
    let is_ring_unbound =
        canonical_type == "UnboundKey" && method == "new" && matches!(root, "ring" | "aws_lc_rs");
    let is_ring_hmac = canonical_type == "Key"
        && method == "new"
        && matches!(root, "ring" | "aws_lc_rs")
        && canonical_full.contains("::hmac::");
    (is_ring_unbound || is_ring_hmac).then_some(1)
}

fn check_hardcoded_crypto(
    node: Node<'_>,
    file: &ScannedFile,
    imports: &CryptoImports,
    const_bindings: &HashSet<String>,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(raw_func) = node.child_by_field_name("function") else {
        return;
    };
    let func = unwrap_generic_function(raw_func);
    if func.kind() != "scoped_identifier" {
        return;
    }
    let Some(method_node) = func.child_by_field_name("name") else {
        return;
    };
    let Some(path_node) = func.child_by_field_name("path") else {
        return;
    };
    let Some(type_path) = extract_type_path(path_node, src, 0) else {
        return;
    };
    let Some((canonical_full, canonical_type)) = resolve_crypto_type(&type_path, imports) else {
        return;
    };
    let method = node_text(method_node, src);
    let root = root_crate_of(&canonical_full);
    let args = collect_call_args(node);

    if is_nonce_sink(root, &canonical_type, method) {
        if args
            .first()
            .is_some_and(|a| is_const_crypto_expr(*a, src, const_bindings, 0))
        {
            findings.push(emit_crypto_finding(file, node, true));
        }
        return;
    }
    if method == "new_from_slices" {
        if let Some(key_arg) = args.first()
            && is_const_crypto_expr(*key_arg, src, const_bindings, 0)
        {
            findings.push(emit_crypto_finding(file, *key_arg, false));
        }
        if let Some(iv_arg) = args.get(1)
            && is_const_crypto_expr(*iv_arg, src, const_bindings, 0)
        {
            findings.push(emit_crypto_finding(file, *iv_arg, true));
        }
        return;
    }
    if let Some(key_idx) = key_arg_index_for_sink(root, &canonical_full, &canonical_type, method)
        && args
            .get(key_idx)
            .is_some_and(|a| is_const_crypto_expr(*a, src, const_bindings, 0))
    {
        findings.push(emit_crypto_finding(file, node, false));
    }
}

fn is_static_rust_string(node: Node<'_>) -> bool {
    matches!(node.kind(), "string_literal" | "raw_string_literal")
}

fn unquote_rust_string<'a>(node: Node<'_>, src: &'a str) -> Option<&'a str> {
    let raw = node_text(node, src);
    match node.kind() {
        "string_literal" => raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')),
        "raw_string_literal" => {
            let after_r = raw.strip_prefix('r')?;
            let hashes = after_r.bytes().take_while(|&b| b == b'#').count();
            let content_start = hashes.checked_add(1)?;
            let content_end = after_r.len().checked_sub(hashes.checked_add(1)?)?;
            if after_r.as_bytes().get(hashes) != Some(&b'"')
                || after_r.as_bytes().get(content_end) != Some(&b'"')
            {
                return None;
            }
            after_r.get(content_start..content_end)
        }
        _ => None,
    }
}

fn first_call_arg(call_node: Node<'_>) -> Option<Node<'_>> {
    let args = call_node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .find(|c| !matches!(c.kind(), "line_comment" | "block_comment"))
}

fn is_shell_command_new(call_node: Node<'_>, src: &str) -> bool {
    if call_node.kind() != "call_expression" {
        return false;
    }
    let Some(func) = call_node.child_by_field_name("function") else {
        return false;
    };
    let is_cmd_new = func.kind() == "scoped_identifier" && {
        let path = func
            .child_by_field_name("path")
            .map_or("", |p| node_text(p, src));
        let name = func
            .child_by_field_name("name")
            .map_or("", |n| node_text(n, src));
        name == "new" && (path == "Command" || path.ends_with("::Command"))
    };
    if !is_cmd_new {
        return false;
    }
    first_call_arg(call_node)
        .and_then(|arg| unquote_rust_string(arg, src))
        .is_some_and(|s| matches!(s, "sh" | "/bin/sh" | "bash" | "/bin/bash"))
}

fn advance_shell_state(
    state: ShellCmdState,
    arg_node: Node<'_>,
    src: &str,
) -> (ShellCmdState, bool) {
    match state {
        ShellCmdState::New => {
            if unquote_rust_string(arg_node, src) == Some("-c") {
                (ShellCmdState::ExpectingCmd, false)
            } else {
                (ShellCmdState::New, false)
            }
        }
        ShellCmdState::ExpectingCmd => {
            let emit = !is_static_rust_string(arg_node);
            (ShellCmdState::Done, emit)
        }
        ShellCmdState::Done => (ShellCmdState::Done, false),
    }
}

fn advance_shell_state_for_call(
    mut state: ShellCmdState,
    method: &str,
    call_node: Node<'_>,
    src: &str,
) -> (ShellCmdState, bool) {
    let Some(arg) = first_call_arg(call_node) else {
        return (state, false);
    };
    match method {
        "arg" => advance_shell_state(state, arg, src),
        "args" => {
            let array_node = if arg.kind() == "reference_expression" {
                let Some(inner) = arg.child_by_field_name("value") else {
                    return (state, false);
                };
                inner
            } else {
                arg
            };
            if array_node.kind() != "array_expression" {
                return (state, false);
            }
            let mut emitted = false;
            let mut cursor = array_node.walk();
            for elem in array_node
                .named_children(&mut cursor)
                .filter(|c| !matches!(c.kind(), "line_comment" | "block_comment"))
            {
                let (next, hit) = advance_shell_state(state, elem, src);
                state = next;
                emitted |= hit;
            }
            (state, emitted)
        }
        _ => (state, false),
    }
}

fn collect_chain_from_node<'a>(
    mut current: Node<'a>,
    src: &'a str,
) -> (Option<Node<'a>>, Vec<(&'a str, Node<'a>)>) {
    let mut steps = Vec::new();
    for _ in 0..MAX_AST_DEPTH {
        if is_shell_command_new(current, src) || current.kind() == "identifier" {
            steps.reverse();
            return (Some(current), steps);
        }
        if current.kind() != "call_expression" {
            return (None, Vec::new());
        }
        let Some(func) = current.child_by_field_name("function") else {
            return (None, Vec::new());
        };
        if func.kind() != "field_expression" {
            return (None, Vec::new());
        }
        let method = func
            .child_by_field_name("field")
            .map_or("", |f| node_text(f, src));
        steps.push((method, current));
        let Some(prev) = func.child_by_field_name("value") else {
            return (None, Vec::new());
        };
        current = prev;
    }
    (None, Vec::new())
}

fn eval_shell_cmd_init(node: Node<'_>, src: &str) -> Option<ShellCmdState> {
    let (Some(root), steps) = collect_chain_from_node(node, src) else {
        return None;
    };
    if !is_shell_command_new(root, src) {
        return None;
    }
    let mut state = ShellCmdState::New;
    for (method, call_node) in steps {
        (state, _) = advance_shell_state_for_call(state, method, call_node, src);
    }
    Some(state)
}

fn check_shell_command_call(
    node: Node<'_>,
    file: &ScannedFile,
    shell_cmds: &mut HashMap<String, ShellCmdState>,
    findings: &mut Vec<Finding>,
) {
    let src = &file.content;
    let Some(func) = node.child_by_field_name("function") else {
        return;
    };
    if func.kind() != "field_expression" {
        return;
    }
    let Some(receiver) = func.child_by_field_name("value") else {
        return;
    };
    let method = func
        .child_by_field_name("field")
        .map_or("", |f| node_text(f, src));
    if !matches!(method, "arg" | "args") {
        return;
    }

    let (Some(root), prior_steps) = collect_chain_from_node(receiver, src) else {
        return;
    };
    let emit = if root.kind() == "identifier" {
        let name = node_text(root, src);
        let Some(&cur_state) = shell_cmds.get(name) else {
            return;
        };
        let (next_state, hit) = advance_shell_state_for_call(cur_state, method, node, src);
        shell_cmds.insert(name.to_string(), next_state);
        hit
    } else if is_shell_command_new(root, src) {
        let mut state = ShellCmdState::New;
        for (m, call_node) in prior_steps {
            (state, _) = advance_shell_state_for_call(state, m, call_node, src);
        }
        let (_, hit) = advance_shell_state_for_call(state, method, node, src);
        hit
    } else {
        false
    };
    if emit {
        findings.push(make_finding(file, &RS_001, node, None, None, None));
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use uirapia_core::LineIndex;

    use super::*;

    fn scan_rs(src: &str) -> Vec<Finding> {
        let file = ScannedFile {
            abs_path: PathBuf::from("src/app.rs"),
            rel_path: PathBuf::from("src/app.rs"),
            content: src.to_string(),
            line_index: LineIndex::new(src),
        };
        scan(&file, None)
    }

    #[test]
    fn shell_command_multi_statement_raw_strings_args_slices_and_reassignment_kill() {
        let bad = r##"
use std::process::Command;
fn vuln(u: &str) {
    let mut c1 = Command::new("sh");
    c1.arg("-c").arg(u);
    let mut c2 = Command::new("sh");
    c2.arg("-c");
    c2.arg(u);
    let _ = Command::new(r"sh").arg(r"-c").arg(u).status();
    let _ = Command::new(r#"/bin/bash"#).arg(r#"-c"#).arg(u).status();
    let _ = Command::new("sh").args(["-e", "-c", u]).status();
    let _ = Command::new("sh").args(&["-c", u]).status();
    let mut c3 = Command::new("sh");
    c3.args(["-e", "-c"]);
    c3.arg(u);
}
"##;
        let hits = scan_rs(bad);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-RS-001")
                .count(),
            7,
            "expected 7 RS-001 hits, got: {hits:?}"
        );

        let safe = r#"
use std::process::Command;
fn safe(u: &str) {
    let mut c1 = Command::new("sh");
    c1.arg("-c");
    c1.arg("echo \"$1\"");
    c1.arg("sh");
    c1.arg(u);
    let mut c2 = Command::new("sh");
    c2 = Command::new("ping");
    c2.arg("-c").arg(u);
    let _ = Command::new("sh").args(&["-c", "echo \"$1\"", "sh", u]).status();
}
"#;
        let safe_hits = scan_rs(safe);
        assert_eq!(safe_hits.len(), 0, "unexpected FPs: {safe_hits:?}");
    }

    #[test]
    fn rust_crypto_imports_aliases_wildcards_static_and_mutation_kill_branches() {
        let code = r#"
use aes_gcm::{self, Aes256Gcm as MyGcm, KeyInit};
use orion::aead::SecretKey;
static KEY_BYTES: [u8; 32] = [0x11; 32];
fn crypto_cases(dyn_buf: &mut [u8]) {
    {
        use aes_gcm::*;
        let _ = Nonce::from_slice(b"0123456789ab");
    }
    let _ = MyGcm::new_from_slice(&KEY_BYTES);
    let _ = SecretKey::from_slice(&KEY_BYTES);
    let _ = cbc::Encryptor::<aes::Aes128>::new_from_slices(b"0123456789abcdef", b"abcdef0123456789");
    let mut buf = [0u8; 32];
    buf.copy_from_slice(dyn_buf);
    let _ = MyGcm::new_from_slice(&buf);
    let mut wrapped = [0u8; 12];
    let _ = (&mut wrapped);
    let _ = aes_gcm::Nonce::from_slice(&wrapped);
}
"#;
        let hits = scan_rs(code);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-RS-003")
                .count(),
            5,
            "expected 5 RS-003 hits, got: {hits:?}"
        );
    }

    #[test]
    fn rs_004_detects_weak_hashes_and_aliases_while_ignoring_tests() {
        let code = r#"
use md5::Md5;
use ::md5::compute as md5_c;
use sha1::Sha1 as S1;
use ring::digest::SHA1_FOR_LEGACY_USE_ONLY as L1;
use sha2::Sha256;

pub fn bad(d: &[u8]) {
    let _ = md5::compute(d);
    let _ = md5::Md5::new();
    let _ = md5::Md5::digest(d);
    let _ = sha1::Sha1::new();
    let _ = sha1::Sha1::digest(d);
    let _ = openssl::hash::MessageDigest::md5();
    let _ = MessageDigest::sha1();
    let _ = md5_c(d);
    let _ = Md5::new();
    let _ = S1::digest(d);
    let _ = &ring::digest::SHA1_FOR_LEGACY_USE_ONLY;
    let _ = &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY;
    let _ = &digest::SHA1_FOR_LEGACY_USE_ONLY;
    let _ = &L1;
    let _ = Sha256::digest(d);
    let _ = Other::digest(d);
}

#[cfg(test)]
mod tests {
    #[test]
    fn ok() {
        let _ = md5::compute(b"x");
        let _ = &ring::digest::SHA1_FOR_LEGACY_USE_ONLY;
    }
}
"#;
        let hits = scan_rs(code);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == "UIRAPIA-RS-004")
                .count(),
            14,
            "expected 14 RS-004 hits, got: {hits:?}"
        );
        assert!(is_weak_hash_import_path("md5::Md5"));
        assert!(is_weak_hash_import_path("::sha1::Sha1"));
        assert!(is_weak_hash_import_path(
            "ring::digest::SHA1_FOR_LEGACY_USE_ONLY"
        ));
        assert!(!is_weak_hash_import_path("sha2::Sha256"));
        let mut parser = tree_sitter::Parser::new();
        assert!(
            parser
                .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
                .is_ok()
        );
        let import_src = "use md5::Md5 as _; use aes_gcm::Aes256Gcm as _;";
        if let Some(tree) = parser.parse(import_src, None) {
            let mut imports = CryptoImports::default();
            let mut c = tree.root_node().walk();
            for child in tree.root_node().named_children(&mut c) {
                if let Some(arg) = child.child_by_field_name("argument") {
                    collect_use_tree(arg, "", import_src, &mut imports, 0);
                }
            }
            assert!(!imports.weak_hash_symbols.contains_key("_"));
            assert!(!imports.imported_symbols.contains_key("_"));
            assert_eq!(imports.weak_hash_symbols.len(), 0);
            assert_eq!(imports.imported_symbols.len(), 0);
        }
    }
}
