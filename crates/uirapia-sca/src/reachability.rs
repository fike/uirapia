// SPDX-License-Identifier: Apache-2.0

//! Workspace source import reachability analyzer across Rust, Python, `JavaScript`/`TypeScript`,
//! Go, Java, PHP, C/C++, and Ruby application files.

use std::collections::BTreeSet;

use uirapia_core::ScannedFile;

use crate::lockfiles::is_lockfile;

pub(crate) fn normalize_pkg_ident(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace('-', "_")
}

/// Extracts normalized imported package identifiers from a single non-lockfile source file.
pub fn record_file_imports(file: &ScannedFile, imported: &mut BTreeSet<String>) {
    if is_lockfile(file) {
        return;
    }
    let Some(ext) = file.extension_str() else {
        return;
    };
    if ext.len() > 8 || !ext.is_ascii() {
        return;
    }
    let mut lower = [0u8; 8];
    for (dst, &src) in lower.iter_mut().zip(ext.as_bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    match lower.get(..ext.len()).unwrap_or(&[]) {
        b"rs" => scan_rust_imports(&file.content, imported),
        b"py" => scan_python_imports(&file.content, imported),
        b"js" | b"ts" | b"tsx" | b"jsx" | b"mjs" | b"cjs" => {
            scan_js_ts_imports(&file.content, imported);
        }
        b"go" => scan_go_imports(&file.content, imported),
        b"java" => scan_java_imports(&file.content, imported),
        b"php" | b"phtml" | b"php5" | b"inc" => scan_php_imports(&file.content, imported),
        b"c" | b"h" | b"cc" | b"cpp" | b"cxx" | b"hpp" | b"hh" | b"hxx" => {
            scan_cpp_includes(&file.content, imported);
        }
        b"rb" | b"rake" | b"ru" => {
            if file
                .file_name_str()
                .is_some_and(|n| n.eq_ignore_ascii_case("puma.rb"))
            {
                imported.insert("puma".to_string());
            }
            scan_ruby_imports(&file.content, imported);
        }
        _ => {}
    }
}

/// Collects normalized package identifiers imported across non-lockfile workspace sources.
pub(crate) fn collect_imported_packages(files: &[ScannedFile]) -> BTreeSet<String> {
    let mut imported = BTreeSet::new();
    for file in files {
        record_file_imports(file, &mut imported);
    }
    imported
}

pub(crate) fn is_package_reachable(pkg_name: &str, imported: &BTreeSet<String>) -> bool {
    let norm = normalize_pkg_ident(pkg_name);
    if imported.contains(&norm) {
        return true;
    }
    if let Some((_, unscoped)) = pkg_name.rsplit_once('/') {
        return imported.contains(&normalize_pkg_ident(unscoped));
    }
    false
}

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn insert_rust_root(seg: &str, out: &mut BTreeSet<String>) {
    let clean = seg.trim().trim_start_matches("::");
    let root = clean
        .split([':', ';', ' ', '{', '*'])
        .next()
        .unwrap_or("")
        .trim();
    if !root.is_empty()
        && !matches!(root, "std" | "core" | "alloc" | "crate" | "self" | "super")
        && root.chars().all(is_ident_char)
    {
        out.insert(normalize_pkg_ident(root));
    }
}

fn scan_rust_imports(content: &str, out: &mut BTreeSet<String>) {
    for raw_line in content.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let stripped = line
            .strip_prefix("pub(crate) ")
            .or_else(|| line.strip_prefix("pub "))
            .unwrap_or(line);
        if let Some(rest) = stripped.strip_prefix("use ") {
            insert_rust_root(rest, out);
        } else if let Some(rest) = stripped.strip_prefix("extern crate ") {
            insert_rust_root(rest, out);
        }
        let mut rest = line;
        while let Some((before, after)) = rest.split_once("::") {
            let ident: String = before
                .chars()
                .rev()
                .take_while(|c| is_ident_char(*c))
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            if !ident.is_empty() {
                insert_rust_root(&ident, out);
            }
            rest = after;
        }
    }
}

fn insert_python_module(mod_spec: &str, out: &mut BTreeSet<String>) {
    let trimmed = mod_spec.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') {
        return;
    }
    let first_tok = trimmed.split_whitespace().next().unwrap_or("");
    let root = first_tok.split('.').next().unwrap_or("");
    if !root.is_empty() && root.chars().all(is_ident_char) {
        let norm = normalize_pkg_ident(root);
        if norm == "yaml" {
            out.insert("pyyaml".to_string());
        }
        if norm == "pil" {
            out.insert("pillow".to_string());
        }
        out.insert(norm);
    }
}

fn scan_python_imports(content: &str, out: &mut BTreeSet<String>) {
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if let Some(rest) = line.strip_prefix("import ") {
            for item in rest.split(',') {
                insert_python_module(item, out);
            }
        } else if let Some(rest) = line.strip_prefix("from ")
            && let Some((mod_part, _)) = rest.split_once(" import ")
        {
            insert_python_module(mod_part, out);
        }
    }
}

fn record_js_specifier(spec: &str, out: &mut BTreeSet<String>) {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') || trimmed.starts_with('/') {
        return;
    }
    let clean = trimmed.strip_prefix("node:").unwrap_or(trimmed);
    if clean.starts_with('@') {
        let mut segs = clean.split('/');
        if let (Some(scope), Some(pkg)) = (segs.next(), segs.next()) {
            out.insert(normalize_pkg_ident(&format!("{scope}/{pkg}")));
            out.insert(normalize_pkg_ident(pkg));
        }
    } else if let Some(root) = clean.split('/').next() {
        out.insert(normalize_pkg_ident(root));
    }
}

fn extract_quoted_literals(line: &str, quote: char, out: &mut BTreeSet<String>) {
    let mut parts = line.split(quote);
    let _ = parts.next();
    while let Some(lit) = parts.next() {
        record_js_specifier(lit, out);
        let _ = parts.next();
    }
}

fn scan_js_ts_imports(content: &str, out: &mut BTreeSet<String>) {
    for raw_line in content.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.contains("import ")
            || line.contains("import(")
            || line.contains("from ")
            || line.contains("require(")
        {
            extract_quoted_literals(line, '\'', out);
            extract_quoted_literals(line, '"', out);
        }
    }
}

fn scan_go_imports(content: &str, out: &mut BTreeSet<String>) {
    let mut in_import_block = false;
    for raw_line in content.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.starts_with("import (") || line == "import(" {
            in_import_block = true;
            continue;
        }
        if in_import_block && line == ")" {
            in_import_block = false;
            continue;
        }
        if !in_import_block && !line.starts_with("import ") {
            continue;
        }
        let mut parts = line.split('"');
        let _ = parts.next();
        if let Some(import_path) = parts.next() {
            for seg in import_path.split('/') {
                if !seg.is_empty() && !seg.contains('.') {
                    out.insert(normalize_pkg_ident(seg));
                }
            }
        }
    }
}

fn scan_java_imports(content: &str, out: &mut BTreeSet<String>) {
    for raw_line in content.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        let Some(rest) = line.strip_prefix("import ") else {
            continue;
        };
        let path = rest
            .strip_prefix("static ")
            .unwrap_or(rest)
            .trim_end_matches(';')
            .trim();
        if path.starts_with("java.") || path.starts_with("javax.") {
            continue;
        }
        let lower = path.to_ascii_lowercase();
        if lower.contains("org.apache.logging.log4j") {
            out.insert("log4j_core".to_string());
            out.insert("log4j_api".to_string());
        }
        if lower.contains("org.yaml.snakeyaml") {
            out.insert("snakeyaml".to_string());
        }
        if lower.contains("com.fasterxml.jackson.databind") {
            out.insert("jackson_databind".to_string());
        }
        if lower.contains("org.apache.commons.text") {
            out.insert("commons_text".to_string());
        }
        if lower.contains("org.springframework") {
            out.insert("spring_beans".to_string());
            out.insert("spring_webmvc".to_string());
        }
        for seg in lower.split('.') {
            if !seg.is_empty()
                && !matches!(seg, "com" | "org" | "net" | "io" | "br" | "*")
                && seg.chars().all(is_ident_char)
            {
                out.insert(normalize_pkg_ident(seg));
            }
        }
    }
}

fn scan_php_imports(content: &str, out: &mut BTreeSet<String>) {
    for raw_line in content.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        let Some(rest) = line.strip_prefix("use ") else {
            continue;
        };
        let ns = rest
            .strip_prefix("function ")
            .or_else(|| rest.strip_prefix("const "))
            .unwrap_or(rest)
            .split(" as ")
            .next()
            .unwrap_or("")
            .trim_end_matches(';')
            .trim_start_matches('\\')
            .trim()
            .to_ascii_lowercase();
        if ns.starts_with("guzzlehttp\\") {
            out.insert(normalize_pkg_ident("guzzlehttp/guzzle"));
            out.insert("guzzle".to_string());
        }
        if ns.starts_with("firebase\\jwt") {
            out.insert(normalize_pkg_ident("firebase/php-jwt"));
            out.insert("php_jwt".to_string());
        }
        if ns.starts_with("twig\\") {
            out.insert(normalize_pkg_ident("twig/twig"));
            out.insert("twig".to_string());
        }
        if ns.starts_with("symfony\\component\\httpkernel") {
            out.insert(normalize_pkg_ident("symfony/http-kernel"));
            out.insert("http_kernel".to_string());
        }
        if ns.starts_with("facade\\ignition") {
            out.insert(normalize_pkg_ident("facade/ignition"));
            out.insert("ignition".to_string());
        }
        let mut segs = ns.split('\\');
        if let (Some(vendor), Some(pkg)) = (segs.next(), segs.next()) {
            out.insert(normalize_pkg_ident(&format!("{vendor}/{pkg}")));
            out.insert(normalize_pkg_ident(pkg));
        }
    }
}

fn scan_cpp_includes(content: &str, out: &mut BTreeSet<String>) {
    for raw_line in content.lines() {
        let trimmed = raw_line.trim_start();
        let Some(after_hash) = trimmed.strip_prefix('#') else {
            continue;
        };
        let Some(rest) = after_hash.trim_start().strip_prefix("include") else {
            continue;
        };
        let header_spec = rest.trim();
        let inner = header_spec
            .strip_prefix('<')
            .and_then(|s| s.split('>').next())
            .or_else(|| {
                header_spec
                    .strip_prefix('"')
                    .and_then(|s| s.split('"').next())
            });
        let Some(hdr) = inner else {
            continue;
        };
        let lower = hdr.trim().to_ascii_lowercase();
        let first_seg = lower.split('/').next().unwrap_or(&lower);
        let stem = first_seg
            .strip_suffix(".hpp")
            .or_else(|| first_seg.strip_suffix(".hxx"))
            .or_else(|| first_seg.strip_suffix(".hh"))
            .or_else(|| first_seg.strip_suffix(".h"))
            .unwrap_or(first_seg);
        if stem == "webp" {
            out.insert("libwebp".to_string());
        }
        if !stem.is_empty() && stem.chars().all(is_ident_char) {
            out.insert(normalize_pkg_ident(stem));
            out.insert(format!("lib{}", normalize_pkg_ident(stem)));
        }
    }
}

fn record_ruby_require(spec: &str, out: &mut BTreeSet<String>) {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') || trimmed.starts_with('/') {
        return;
    }
    let root = trimmed.split('/').next().unwrap_or(trimmed);
    let norm = normalize_pkg_ident(root);
    if norm == "zip" {
        out.insert("rubyzip".to_string());
    }
    if norm == "active_support" {
        out.insert("activesupport".to_string());
    }
    if norm == "action_controller" || norm == "action_dispatch" {
        out.insert("actionpack".to_string());
    }
    if norm == "active_record" {
        out.insert("activerecord".to_string());
    }
    if !norm.is_empty() {
        out.insert(norm);
    }
}

fn scan_ruby_imports(content: &str, out: &mut BTreeSet<String>) {
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("require ") || line.starts_with("require(") {
            for quote in ['\'', '"'] {
                let mut parts = line.split(quote);
                let _ = parts.next();
                if let Some(lit) = parts.next() {
                    record_ruby_require(lit, out);
                }
            }
        }
        if line.contains("ActionController::") || line.contains("ActionDispatch::") {
            out.insert("actionpack".to_string());
            out.insert("rack".to_string());
            out.insert("rails".to_string());
        }
        if line.contains("ActiveRecord::") {
            out.insert("activerecord".to_string());
            out.insert("rails".to_string());
        }
        if line.contains("Nokogiri::") {
            out.insert("nokogiri".to_string());
        }
        if line.contains("Zip::") {
            out.insert("rubyzip".to_string());
        }
    }
}
