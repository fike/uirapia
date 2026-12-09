// SPDX-License-Identifier: Apache-2.0

//! Workspace source import reachability analyzer across Rust, Python, `JavaScript`/`TypeScript`,
//! Go, Java, PHP, C/C++, and Ruby application files.

use std::collections::BTreeSet;

use uirapia_core::ScannedFile;

use crate::lockfiles::is_lockfile;

pub(crate) const ECO_CARGO: u8 = 1 << 0;
pub(crate) const ECO_PYPI: u8 = 1 << 1;
pub(crate) const ECO_NPM: u8 = 1 << 2;
pub(crate) const ECO_GO: u8 = 1 << 3;
pub(crate) const ECO_MAVEN: u8 = 1 << 4;
pub(crate) const ECO_PACKAGIST: u8 = 1 << 5;
pub(crate) const ECO_CPP: u8 = 1 << 6;
pub(crate) const ECO_RUBYGEMS: u8 = 1 << 7;
pub(crate) const ECO_ALL: u8 = u8::MAX;

pub(crate) fn ecosystem_mask_bit(ecosystem: &str) -> u8 {
    if ecosystem.eq_ignore_ascii_case("cargo") {
        ECO_CARGO
    } else if ecosystem.eq_ignore_ascii_case("pypi") {
        ECO_PYPI
    } else if ecosystem.eq_ignore_ascii_case("npm") {
        ECO_NPM
    } else if ecosystem.eq_ignore_ascii_case("go") {
        ECO_GO
    } else if ecosystem.eq_ignore_ascii_case("maven") {
        ECO_MAVEN
    } else if ecosystem.eq_ignore_ascii_case("packagist") {
        ECO_PACKAGIST
    } else if ecosystem.eq_ignore_ascii_case("cpp") {
        ECO_CPP
    } else if ecosystem.eq_ignore_ascii_case("rubygems") {
        ECO_RUBYGEMS
    } else {
        ECO_ALL
    }
}

pub(crate) fn normalize_pkg_ident(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace('-', "_")
}

fn emit_normalized<F: FnMut(&str)>(raw: &str, emit: &mut F) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    if trimmed.is_ascii() && trimmed.len() <= 128 {
        let mut buf = [0u8; 128];
        for (dst, &src) in buf.iter_mut().zip(trimmed.as_bytes()) {
            *dst = if src == b'-' {
                b'_'
            } else {
                src.to_ascii_lowercase()
            };
        }
        if let Some(slice) = buf.get(..trimmed.len())
            && let Ok(norm) = std::str::from_utf8(slice)
        {
            emit(norm);
            return;
        }
    }
    let norm = normalize_pkg_ident(trimmed);
    emit(&norm);
}

fn emit_joined_normalized<F: FnMut(&str)>(prefix: &str, sep: &str, suffix: &str, emit: &mut F) {
    let total = prefix.len() + sep.len() + suffix.len();
    if prefix.is_ascii() && sep.is_ascii() && suffix.is_ascii() && total <= 128 {
        let mut buf = [0u8; 128];
        for (dst, &src) in buf.iter_mut().zip(
            prefix
                .as_bytes()
                .iter()
                .chain(sep.as_bytes())
                .chain(suffix.as_bytes()),
        ) {
            *dst = if src == b'-' {
                b'_'
            } else {
                src.to_ascii_lowercase()
            };
        }
        if let Some(slice) = buf.get(..total)
            && let Ok(norm) = std::str::from_utf8(slice)
        {
            emit(norm);
            return;
        }
    }
    let norm = normalize_pkg_ident(&format!("{prefix}{sep}{suffix}"));
    emit(&norm);
}

/// Visits normalized imported package identifiers from `file` when its language matches
/// `active_ecosystems_mask`.
pub(crate) fn visit_file_imports<F: FnMut(&str)>(
    file: &ScannedFile,
    active_ecosystems_mask: u8,
    emit: &mut F,
) {
    if active_ecosystems_mask == 0 || is_lockfile(file) {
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
        b"rs" if (active_ecosystems_mask & ECO_CARGO) != 0 => {
            scan_rust_imports(&file.content, emit);
        }
        b"py" if (active_ecosystems_mask & ECO_PYPI) != 0 => {
            scan_python_imports(&file.content, emit);
        }
        b"js" | b"ts" | b"tsx" | b"jsx" | b"mjs" | b"cjs"
            if (active_ecosystems_mask & ECO_NPM) != 0 =>
        {
            scan_js_ts_imports(&file.content, emit);
        }
        b"go" if (active_ecosystems_mask & ECO_GO) != 0 => {
            scan_go_imports(&file.content, emit);
        }
        b"java" if (active_ecosystems_mask & ECO_MAVEN) != 0 => {
            scan_java_imports(&file.content, emit);
        }
        b"php" | b"phtml" | b"php5" | b"inc" if (active_ecosystems_mask & ECO_PACKAGIST) != 0 => {
            scan_php_imports(&file.content, emit);
        }
        b"c" | b"h" | b"cc" | b"cpp" | b"cxx" | b"hpp" | b"hh" | b"hxx"
            if (active_ecosystems_mask & ECO_CPP) != 0 =>
        {
            scan_cpp_includes(&file.content, emit);
        }
        b"rb" | b"rake" | b"ru" if (active_ecosystems_mask & ECO_RUBYGEMS) != 0 => {
            if file
                .file_name_str()
                .is_some_and(|n| n.eq_ignore_ascii_case("puma.rb"))
            {
                emit("puma");
            }
            scan_ruby_imports(&file.content, emit);
        }
        _ => {}
    }
}

/// Extracts normalized imported package identifiers from a single non-lockfile source file.
pub fn record_file_imports(file: &ScannedFile, imported: &mut BTreeSet<String>) {
    visit_file_imports(file, ECO_ALL, &mut |ident| {
        imported.insert(ident.to_string());
    });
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

fn insert_rust_root<F: FnMut(&str)>(seg: &str, emit: &mut F) {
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
        emit_normalized(root, emit);
    }
}

fn scan_rust_imports<F: FnMut(&str)>(content: &str, emit: &mut F) {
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
            insert_rust_root(rest, emit);
        } else if let Some(rest) = stripped.strip_prefix("extern crate ") {
            insert_rust_root(rest, emit);
        }
        let mut rest = line;
        while let Some((before, after)) = rest.split_once("::") {
            let bytes = before.as_bytes();
            let mut start = bytes.len();
            while start > 0
                && bytes
                    .get(start - 1)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                start -= 1;
            }
            if let Some(ident) = before.get(start..)
                && !ident.is_empty()
            {
                insert_rust_root(ident, emit);
            }
            rest = after;
        }
    }
}

fn insert_python_module<F: FnMut(&str)>(mod_spec: &str, emit: &mut F) {
    let trimmed = mod_spec.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') {
        return;
    }
    let first_tok = trimmed.split_whitespace().next().unwrap_or("");
    let root = first_tok.split('.').next().unwrap_or("");
    if !root.is_empty() && root.chars().all(is_ident_char) {
        if root.eq_ignore_ascii_case("yaml") {
            emit("pyyaml");
        }
        if root.eq_ignore_ascii_case("pil") {
            emit("pillow");
        }
        emit_normalized(root, emit);
    }
}

fn scan_python_imports<F: FnMut(&str)>(content: &str, emit: &mut F) {
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if let Some(rest) = line.strip_prefix("import ") {
            for item in rest.split(',') {
                insert_python_module(item, emit);
            }
        } else if let Some(rest) = line.strip_prefix("from ")
            && let Some((mod_part, _)) = rest.split_once(" import ")
        {
            insert_python_module(mod_part, emit);
        }
    }
}

fn record_js_specifier<F: FnMut(&str)>(spec: &str, emit: &mut F) {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') || trimmed.starts_with('/') {
        return;
    }
    let clean = trimmed.strip_prefix("node:").unwrap_or(trimmed);
    if clean.starts_with('@') {
        let mut segs = clean.split('/');
        if let (Some(scope), Some(pkg)) = (segs.next(), segs.next()) {
            emit_joined_normalized(scope, "/", pkg, emit);
            emit_normalized(pkg, emit);
        }
    } else if let Some(root) = clean.split('/').next() {
        emit_normalized(root, emit);
    }
}

fn extract_quoted_literals<F: FnMut(&str)>(line: &str, quote: char, emit: &mut F) {
    let mut parts = line.split(quote);
    let _ = parts.next();
    while let Some(lit) = parts.next() {
        record_js_specifier(lit, emit);
        let _ = parts.next();
    }
}

fn scan_js_ts_imports<F: FnMut(&str)>(content: &str, emit: &mut F) {
    for raw_line in content.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.contains("import ")
            || line.contains("import(")
            || line.contains("from ")
            || line.contains("require(")
        {
            extract_quoted_literals(line, '\'', emit);
            extract_quoted_literals(line, '"', emit);
        }
    }
}

fn scan_go_imports<F: FnMut(&str)>(content: &str, emit: &mut F) {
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
                    emit_normalized(seg, emit);
                }
            }
        }
    }
}

fn scan_java_imports<F: FnMut(&str)>(content: &str, emit: &mut F) {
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
            emit("log4j_core");
            emit("log4j_api");
        }
        if lower.contains("org.yaml.snakeyaml") {
            emit("snakeyaml");
        }
        if lower.contains("com.fasterxml.jackson.databind") {
            emit("jackson_databind");
        }
        if lower.contains("org.apache.commons.text") {
            emit("commons_text");
        }
        if lower.contains("org.springframework") {
            emit("spring_beans");
            emit("spring_webmvc");
        }
        for seg in lower.split('.') {
            if !seg.is_empty()
                && !matches!(seg, "com" | "org" | "net" | "io" | "br" | "*")
                && seg.chars().all(is_ident_char)
            {
                emit_normalized(seg, emit);
            }
        }
    }
}

fn scan_php_imports<F: FnMut(&str)>(content: &str, emit: &mut F) {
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
            emit("guzzlehttp/guzzle");
            emit("guzzle");
        }
        if ns.starts_with("firebase\\jwt") {
            emit("firebase/php_jwt");
            emit("php_jwt");
        }
        if ns.starts_with("twig\\") {
            emit("twig/twig");
            emit("twig");
        }
        if ns.starts_with("symfony\\component\\httpkernel") {
            emit("symfony/http_kernel");
            emit("http_kernel");
        }
        if ns.starts_with("facade\\ignition") {
            emit("facade/ignition");
            emit("ignition");
        }
        let mut segs = ns.split('\\');
        if let (Some(vendor), Some(pkg)) = (segs.next(), segs.next()) {
            emit_joined_normalized(vendor, "/", pkg, emit);
            emit_normalized(pkg, emit);
        }
    }
}

fn scan_cpp_includes<F: FnMut(&str)>(content: &str, emit: &mut F) {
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
            emit("libwebp");
        }
        if !stem.is_empty() && stem.chars().all(is_ident_char) {
            emit_normalized(stem, emit);
            emit_joined_normalized("lib", "", stem, emit);
        }
    }
}

fn record_ruby_require<F: FnMut(&str)>(spec: &str, emit: &mut F) {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') || trimmed.starts_with('/') {
        return;
    }
    let root = trimmed.split('/').next().unwrap_or(trimmed);
    if root.eq_ignore_ascii_case("zip") {
        emit("rubyzip");
    }
    if root.eq_ignore_ascii_case("active_support") {
        emit("activesupport");
    }
    if root.eq_ignore_ascii_case("action_controller")
        || root.eq_ignore_ascii_case("action_dispatch")
    {
        emit("actionpack");
    }
    if root.eq_ignore_ascii_case("active_record") {
        emit("activerecord");
    }
    if !root.is_empty() {
        emit_normalized(root, emit);
    }
}

fn scan_ruby_imports<F: FnMut(&str)>(content: &str, emit: &mut F) {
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
                    record_ruby_require(lit, emit);
                }
            }
        }
        if line.contains("ActionController::") || line.contains("ActionDispatch::") {
            emit("actionpack");
            emit("rack");
            emit("rails");
        }
        if line.contains("ActiveRecord::") {
            emit("activerecord");
            emit("rails");
        }
        if line.contains("Nokogiri::") {
            emit("nokogiri");
        }
        if line.contains("Zip::") {
            emit("rubyzip");
        }
    }
}
