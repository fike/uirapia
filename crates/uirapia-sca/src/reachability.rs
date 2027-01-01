// SPDX-License-Identifier: Apache-2.0

//! Workspace source import reachability analyzer across Rust, Python, `JavaScript`/`TypeScript`,
//! Go, Java, PHP, C/C++, and Ruby application files.

use std::collections::BTreeSet;
use std::path::Path;

use uirapia_core::ScannedFile;

use crate::advisories::normalize_pep503_name;
use crate::lockfiles::{ParsedDependency, is_lockfile};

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

pub(crate) fn normalize_watch_ident(ecosystem: &str, raw: &str) -> String {
    if ecosystem.eq_ignore_ascii_case("pypi") {
        return normalize_pep503_name(raw).replace('-', "_");
    }
    normalize_pkg_ident(raw)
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

fn extension_ecosystem_bit(ext: &str) -> u8 {
    if ext.len() > 8 || !ext.is_ascii() {
        return 0;
    }
    let mut lower = [0u8; 8];
    for (dst, &src) in lower.iter_mut().zip(ext.as_bytes()) {
        *dst = src.to_ascii_lowercase();
    }
    match lower.get(..ext.len()).unwrap_or(&[]) {
        b"rs" => ECO_CARGO,
        b"py" => ECO_PYPI,
        b"js" | b"ts" | b"tsx" | b"jsx" | b"mjs" | b"cjs" | b"mts" | b"cts" => ECO_NPM,
        b"go" => ECO_GO,
        b"java" | b"kt" | b"kts" | b"scala" | b"groovy" => ECO_MAVEN,
        b"php" | b"phtml" | b"php5" | b"inc" => ECO_PACKAGIST,
        b"c" | b"h" | b"cc" | b"cpp" | b"cxx" | b"hpp" | b"hh" | b"hxx" => ECO_CPP,
        b"rb" | b"rake" | b"ru" => ECO_RUBYGEMS,
        _ => 0,
    }
}

pub(crate) fn path_ecosystem_bit(rel_path: &Path) -> u8 {
    rel_path
        .extension()
        .and_then(|s| s.to_str())
        .map_or(0, extension_ecosystem_bit)
}

/// Visits `(ecosystem_bit, normalized_ident)` pairs from `file` when its language matches
/// `active_ecosystems_mask`.
pub(crate) fn visit_file_imports_scoped<F: FnMut(u8, &str)>(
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
    let bit = extension_ecosystem_bit(ext);
    if (active_ecosystems_mask & bit) == 0 {
        return;
    }
    let mut scoped = |ident: &str| emit(bit, ident);
    match bit {
        ECO_CARGO => scan_rust_imports(&file.content, &mut scoped),
        ECO_PYPI => scan_python_imports(&file.content, &mut scoped),
        ECO_NPM => scan_js_ts_imports(&file.content, &mut scoped),
        ECO_GO => scan_go_imports(&file.content, &mut scoped),
        ECO_MAVEN => scan_java_imports(&file.content, &mut scoped),
        ECO_PACKAGIST => scan_php_imports(&file.content, &mut scoped),
        ECO_CPP => scan_cpp_includes(&file.content, &mut scoped),
        ECO_RUBYGEMS => {
            if file
                .file_name_str()
                .is_some_and(|n| n.eq_ignore_ascii_case("puma.rb"))
            {
                scoped("puma");
            }
            scan_ruby_imports(&file.content, &mut scoped);
        }
        _ => {}
    }
}

/// Extracts normalized imported package identifiers from a single non-lockfile source file.
pub fn record_file_imports(file: &ScannedFile, imported: &mut BTreeSet<String>) {
    visit_file_imports_scoped(file, ECO_ALL, &mut |_, ident| {
        imported.insert(ident.to_string());
    });
}

/// Collects ecosystem-scoped normalized package identifiers across non-lockfile workspace sources.
pub(crate) fn collect_scoped_imported_packages(files: &[ScannedFile]) -> BTreeSet<(u8, String)> {
    let mut imported = BTreeSet::new();
    for file in files {
        visit_file_imports_scoped(file, ECO_ALL, &mut |bit, ident| {
            imported.insert((bit, ident.to_string()));
        });
    }
    imported
}

pub(crate) fn watch_key_for_name(ecosystem: &str, name: &str) -> (u8, String) {
    let bit = ecosystem_mask_bit(ecosystem);
    (bit, normalize_watch_ident(ecosystem, name))
}

pub(crate) fn dependency_watch_key(dep: &ParsedDependency) -> (u8, String) {
    let primary = if dep.ecosystem.eq_ignore_ascii_case("go") {
        dep.osv_package.as_deref().unwrap_or(&dep.name)
    } else {
        dep.name.as_str()
    };
    watch_key_for_name(dep.ecosystem, primary)
}

pub(crate) fn is_dependency_reachable(
    dep: &ParsedDependency,
    imported: &BTreeSet<(u8, String)>,
) -> bool {
    imported.contains(&dependency_watch_key(dep))
}

pub(crate) fn is_package_reachable(dep: &ParsedDependency, imported: &BTreeSet<String>) -> bool {
    let (_, norm) = dependency_watch_key(dep);
    imported.contains(&norm)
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

fn insert_python_module<F: FnMut(&str)>(mod_spec: &str, emit: &mut F) -> Option<String> {
    let trimmed = mod_spec.trim();
    if trimmed.is_empty() || trimmed.starts_with('.') {
        return None;
    }
    let first_tok = trimmed.split_whitespace().next().unwrap_or("");
    let mut prefix = String::new();
    let mut root_out = None;
    for (idx, seg) in first_tok.split('.').take(4).enumerate() {
        if seg.is_empty() || !seg.chars().all(is_ident_char) {
            break;
        }
        if idx == 0 {
            if seg.eq_ignore_ascii_case("yaml") {
                emit("pyyaml");
            }
            if seg.eq_ignore_ascii_case("pil") {
                emit("pillow");
            }
            root_out = Some(seg.to_ascii_lowercase());
            prefix.push_str(&seg.to_ascii_lowercase());
        } else {
            prefix.push('_');
            prefix.push_str(&seg.to_ascii_lowercase());
        }
        emit_normalized(&prefix, emit);
    }
    root_out.map(|_| prefix)
}

fn emit_python_from_items<F: FnMut(&str)>(mod_prefix: &str, items: &str, emit: &mut F) {
    for raw_item in items.split(',') {
        let item = raw_item
            .trim()
            .trim_end_matches(')')
            .split_whitespace()
            .next()
            .unwrap_or("");
        if !item.is_empty() && item != "*" && item.chars().all(is_ident_char) {
            emit_joined_normalized(mod_prefix, "_", item, emit);
        }
    }
}

fn scan_python_imports<F: FnMut(&str)>(content: &str, emit: &mut F) {
    let mut pending_from_mod: Option<String> = None;
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(mod_prefix) = pending_from_mod.clone() {
            emit_python_from_items(&mod_prefix, line, emit);
            if line.contains(')') {
                pending_from_mod = None;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("import ") {
            for item in rest.split(',') {
                let _ = insert_python_module(item, emit);
            }
        } else if let Some(rest) = line.strip_prefix("from ")
            && let Some((mod_part, items_part)) = rest.split_once(" import ")
            && let Some(mod_prefix) = insert_python_module(mod_part, emit)
        {
            let trimmed_items = items_part.trim();
            if let Some(after_open) = trimmed_items.strip_prefix('(') {
                emit_python_from_items(&mod_prefix, after_open, emit);
                if !after_open.contains(')') {
                    pending_from_mod = Some(mod_prefix);
                }
            } else {
                emit_python_from_items(&mod_prefix, trimmed_items, emit);
            }
        }
    }
}

fn record_js_specifier<F: FnMut(&str)>(spec: &str, emit: &mut F) {
    let trimmed = spec.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.starts_with('/')
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return;
    }
    let clean = trimmed.strip_prefix("node:").unwrap_or(trimmed);
    if clean.starts_with('@') {
        let mut segs = clean.split('/');
        if let (Some(scope), Some(pkg)) = (segs.next(), segs.next())
            && scope.len() > 1
            && !pkg.is_empty()
        {
            emit_joined_normalized(scope, "/", pkg, emit);
        }
    } else if let Some(root) = clean.split('/').next()
        && !root.is_empty()
    {
        emit_normalized(root, emit);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsTok<'a> {
    Ident(&'a str),
    Str(&'a str),
    LParen,
    RParen,
    LBrace,
    RBrace,
    Star,
    Dot,
    Comma,
    Colon,
    Semi,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsScanState {
    Idle,
    AfterImport,
    ImportClause { brace_depth: u32 },
    AfterExport,
    AfterExportType,
    ExportReexportClause { brace_depth: u32, expect_from: bool },
    AfterExportStarAs,
    ExpectFromSpecifier,
    ExpectCallArgSpecifier,
    AfterRequire,
    AfterRequireDot,
    AfterRequireResolve,
    AfterDynamicImport,
}

fn is_js_ident_start_ascii(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn is_js_ident_continue_ascii(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn is_js_ident_start_unicode(ch: char) -> bool {
    ch == '_' || ch == '$' || ch.is_alphabetic()
}

fn is_js_ident_continue_unicode(ch: char) -> bool {
    ch == '_' || ch == '$' || ch.is_alphanumeric()
}

fn ident_allows_following_regex(ident: &str) -> bool {
    matches!(
        ident,
        "return"
            | "case"
            | "throw"
            | "yield"
            | "await"
            | "in"
            | "of"
            | "typeof"
            | "void"
            | "delete"
            | "new"
            | "else"
            | "do"
            | "default"
            | "instanceof"
    )
}

fn is_js_statement_boundary_ident(ident: &str) -> bool {
    matches!(
        ident,
        "import"
            | "export"
            | "require"
            | "const"
            | "let"
            | "var"
            | "function"
            | "class"
            | "return"
            | "throw"
            | "if"
            | "else"
            | "for"
            | "while"
            | "switch"
            | "try"
            | "catch"
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BraceContext {
    Block,
    DeclHeader,
    Expr,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LexerHint {
    None,
    Dot,
    RParen,
    CondKw,
}

struct JsLexer<'a> {
    src: &'a str,
    pos: usize,
    regex_allowed: bool,
    saw_newline: bool,
    in_ternary: bool,
    hint: LexerHint,
    brace_ctx: BraceContext,
    last_rbrace_ctx: BraceContext,
    template_depths: [u32; 32],
    template_len: usize,
    brace_is_block: [bool; 64],
    brace_len: usize,
    brace_overflow: usize,
    cond_parens: [bool; 64],
    cond_paren_len: usize,
    cond_paren_overflow: usize,
}

impl<'a> JsLexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            regex_allowed: true,
            saw_newline: false,
            in_ternary: false,
            hint: LexerHint::None,
            brace_ctx: BraceContext::Block,
            last_rbrace_ctx: BraceContext::Expr,
            template_depths: [0; 32],
            template_len: 0,
            brace_is_block: [false; 64],
            brace_len: 0,
            brace_overflow: 0,
            cond_parens: [false; 64],
            cond_paren_len: 0,
            cond_paren_overflow: 0,
        }
    }

    fn push_brace(&mut self, is_block: bool) {
        if let Some(slot) = self.brace_is_block.get_mut(self.brace_len) {
            *slot = is_block;
            self.brace_len += 1;
        } else {
            self.brace_overflow += 1;
        }
    }

    fn pop_brace(&mut self) -> bool {
        if self.brace_overflow > 0 {
            self.brace_overflow -= 1;
            true
        } else if self.brace_len > 0 {
            self.brace_len -= 1;
            self.brace_is_block
                .get(self.brace_len)
                .copied()
                .unwrap_or(true)
        } else {
            true
        }
    }

    fn push_paren(&mut self, is_cond: bool) {
        if let Some(slot) = self.cond_parens.get_mut(self.cond_paren_len) {
            *slot = is_cond;
            self.cond_paren_len += 1;
        } else {
            self.cond_paren_overflow += 1;
        }
    }

    fn pop_paren(&mut self) -> bool {
        if self.cond_paren_overflow > 0 {
            self.cond_paren_overflow -= 1;
            false
        } else if self.cond_paren_len > 0 {
            self.cond_paren_len -= 1;
            self.cond_parens
                .get(self.cond_paren_len)
                .copied()
                .unwrap_or(false)
        } else {
            false
        }
    }

    fn byte_at(&self, idx: usize) -> Option<u8> {
        self.src.as_bytes().get(idx).copied()
    }

    fn advance_one_char(&mut self) {
        if let Some(ch) = self.src.get(self.pos..).and_then(|s| s.chars().next()) {
            self.pos += ch.len_utf8();
        }
    }

    fn skip_ws_and_comments(&mut self) {
        while let Some(b) = self.byte_at(self.pos) {
            if b.is_ascii_whitespace() {
                if b == b'\n' {
                    self.saw_newline = true;
                }
                self.pos += 1;
                continue;
            }
            if b == b'/' && self.byte_at(self.pos + 1) == Some(b'/') {
                self.pos += 2;
                while let Some(c) = self.byte_at(self.pos) {
                    if c == b'\n' {
                        self.saw_newline = true;
                        break;
                    }
                    if c < 0x80 {
                        self.pos += 1;
                    } else {
                        self.advance_one_char();
                    }
                }
                continue;
            }
            if b == b'/' && self.byte_at(self.pos + 1) == Some(b'*') {
                self.pos += 2;
                while let Some(c) = self.byte_at(self.pos) {
                    if c == b'\n' {
                        self.saw_newline = true;
                    }
                    if c == b'*' && self.byte_at(self.pos + 1) == Some(b'/') {
                        self.pos += 2;
                        break;
                    }
                    if c < 0x80 {
                        self.pos += 1;
                    } else {
                        self.advance_one_char();
                    }
                }
                continue;
            }
            break;
        }
    }

    fn lex_quoted(&mut self, quote: u8) -> JsTok<'a> {
        self.hint = LexerHint::None;
        self.brace_ctx = BraceContext::Expr;
        self.pos += 1;
        let start = self.pos;
        while let Some(b) = self.byte_at(self.pos) {
            if b == quote {
                let end = self.pos;
                self.pos += 1;
                self.regex_allowed = false;
                return JsTok::Str(self.src.get(start..end).unwrap_or(""));
            }
            if b == b'\\' {
                self.pos += 1;
                if self.byte_at(self.pos) == Some(b'\r')
                    && self.byte_at(self.pos + 1) == Some(b'\n')
                {
                    self.pos += 2;
                } else {
                    self.advance_one_char();
                }
                continue;
            }
            if b == b'\n' || b == b'\r' {
                self.regex_allowed = false;
                return JsTok::Other;
            }
            if b < 0x80 {
                self.pos += 1;
            } else {
                self.advance_one_char();
            }
        }
        self.regex_allowed = false;
        JsTok::Other
    }

    fn lex_template_segment(&mut self, from_open_tick: bool) -> JsTok<'a> {
        self.hint = LexerHint::None;
        self.brace_ctx = BraceContext::Expr;
        let start = self.pos;
        while let Some(b) = self.byte_at(self.pos) {
            if b == b'`' {
                let end = self.pos;
                self.pos += 1;
                self.regex_allowed = false;
                if from_open_tick {
                    return JsTok::Str(self.src.get(start..end).unwrap_or(""));
                }
                return JsTok::Other;
            }
            if b == b'$' && self.byte_at(self.pos + 1) == Some(b'{') {
                self.pos += 2;
                if let Some(slot) = self.template_depths.get_mut(self.template_len) {
                    *slot = 0;
                    self.template_len += 1;
                }
                self.regex_allowed = true;
                return JsTok::Other;
            }
            if b == b'\\' {
                self.pos += 1;
                self.advance_one_char();
                continue;
            }
            if b < 0x80 {
                self.pos += 1;
            } else {
                self.advance_one_char();
            }
        }
        self.regex_allowed = false;
        JsTok::Other
    }

    fn skip_regex_literal(&mut self) -> JsTok<'a> {
        self.hint = LexerHint::None;
        self.brace_ctx = BraceContext::Expr;
        self.pos += 1;
        let mut in_class = false;
        while let Some(b) = self.byte_at(self.pos) {
            if b == b'\n' || b == b'\r' {
                break;
            }
            if b == b'\\' {
                self.pos += 1;
                if !matches!(self.byte_at(self.pos), None | Some(b'\n' | b'\r')) {
                    self.advance_one_char();
                }
                continue;
            }
            if b == b'[' {
                in_class = true;
                self.pos += 1;
                continue;
            }
            if b == b']' {
                in_class = false;
                self.pos += 1;
                continue;
            }
            if b == b'/' && !in_class {
                self.pos += 1;
                while self
                    .byte_at(self.pos)
                    .is_some_and(|c| c.is_ascii_alphabetic())
                {
                    self.pos += 1;
                }
                break;
            }
            if b < 0x80 {
                self.pos += 1;
            } else {
                self.advance_one_char();
            }
        }
        self.regex_allowed = false;
        JsTok::Other
    }

    fn lex_ascii_symbol(&mut self, b: u8) -> JsTok<'a> {
        if b.is_ascii_digit() {
            while self
                .byte_at(self.pos)
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_'))
            {
                self.pos += 1;
            }
            self.regex_allowed = false;
            return JsTok::Other;
        }
        if matches!(b, b'+' | b'-') && self.byte_at(self.pos + 1) == Some(b) {
            self.pos += 2;
            // Keep `regex_allowed = false` after postfix `++` / `--` so trailing `/ divisor` stays division.
            return JsTok::Other;
        }
        if b == b'!' {
            self.pos += 1;
            if self.byte_at(self.pos) == Some(b'=') {
                self.pos += 1;
                self.regex_allowed = true;
            } else if self.saw_newline {
                self.regex_allowed = true;
            }
            // Otherwise keep current `regex_allowed` (preserves `false` after TypeScript `expr!`).
            return JsTok::Other;
        }
        if b == b'=' && self.byte_at(self.pos + 1) == Some(b'>') {
            self.pos += 2;
            self.regex_allowed = true;
            self.in_ternary = false;
            self.brace_ctx = BraceContext::Block;
            return JsTok::Other;
        }
        if b == b'<' {
            self.pos += 1;
            // Only suppress regex after `<` when `</tag` or `</>` looks like a JSX closing tag.
            let is_jsx_close_tag = self.byte_at(self.pos) == Some(b'/')
                && self
                    .byte_at(self.pos + 1)
                    .is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, b'>' | b'_' | b'$'));
            self.regex_allowed = !is_jsx_close_tag;
            return JsTok::Other;
        }
        if b == b'?' && self.brace_ctx != BraceContext::DeclHeader && self.cond_paren_len == 0 {
            self.in_ternary = true;
        }
        self.pos += 1;
        self.regex_allowed = !matches!(b, b']');
        JsTok::Other
    }

    fn lex_ident_or_other(&mut self) -> JsTok<'a> {
        let was_dot = self.hint == LexerHint::Dot;
        let was_cond_kw = self.hint == LexerHint::CondKw;
        self.hint = LexerHint::None;
        let start = self.pos;
        if let Some(b) = self.byte_at(self.pos)
            && b < 0x80
        {
            if !is_js_ident_start_ascii(b) {
                if self.brace_ctx != BraceContext::DeclHeader || matches!(b, b';' | b'?') {
                    if b == b';' {
                        self.in_ternary = false;
                    }
                    self.brace_ctx = BraceContext::Expr;
                }
                return self.lex_ascii_symbol(b);
            }
            self.pos += 1;
        } else if let Some(ch) = self.src.get(self.pos..).and_then(|s| s.chars().next()) {
            self.pos += ch.len_utf8();
            if !is_js_ident_start_unicode(ch) {
                self.regex_allowed = true;
                self.brace_ctx = BraceContext::Expr;
                return JsTok::Other;
            }
        } else {
            return JsTok::Other;
        }

        while let Some(b) = self.byte_at(self.pos) {
            if b < 0x80 {
                if is_js_ident_continue_ascii(b) {
                    self.pos += 1;
                } else {
                    break;
                }
            } else if let Some(ch) = self.src.get(self.pos..).and_then(|s| s.chars().next())
                && is_js_ident_continue_unicode(ch)
            {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        let ident = self.src.get(start..self.pos).unwrap_or("");
        self.regex_allowed = !was_dot && ident_allows_following_regex(ident);
        if !was_dot
            && (matches!(ident, "if" | "while" | "for" | "with")
                || (was_cond_kw && ident == "await"))
        {
            // Preserve condition header state across `for await (...)`.
            self.hint = LexerHint::CondKw;
        }
        if !was_dot
            && matches!(
                ident,
                "else" | "try" | "finally" | "do" | "static" | "catch"
            )
        {
            self.brace_ctx = BraceContext::Block;
        } else if !was_dot
            && matches!(
                ident,
                "class" | "interface" | "namespace" | "enum" | "function"
            )
        {
            self.brace_ctx = BraceContext::DeclHeader;
        } else if self.brace_ctx != BraceContext::DeclHeader {
            self.brace_ctx = BraceContext::Expr;
        }
        JsTok::Ident(ident)
    }

    fn lex_lbrace(&mut self) -> JsTok<'a> {
        self.pos += 1;
        if self.template_len > 0
            && let Some(top) = self.template_depths.get_mut(self.template_len - 1)
        {
            *top = top.saturating_add(1);
        }
        let is_block = matches!(
            self.brace_ctx,
            BraceContext::Block | BraceContext::DeclHeader
        );
        self.push_brace(is_block);
        self.hint = LexerHint::None;
        self.in_ternary = false;
        self.brace_ctx = if is_block {
            BraceContext::Block
        } else {
            BraceContext::Expr
        };
        self.regex_allowed = true;
        JsTok::LBrace
    }

    fn lex_rbrace(&mut self) -> JsTok<'a> {
        self.pos += 1;
        if self.template_len > 0
            && let Some(top) = self.template_depths.get_mut(self.template_len - 1)
        {
            if *top == 0 {
                self.template_len -= 1;
                self.last_rbrace_ctx = BraceContext::Expr;
                return self.lex_template_segment(false);
            }
            *top -= 1;
        }
        let is_block = self.pop_brace();
        let ctx = if is_block {
            BraceContext::Block
        } else {
            BraceContext::Expr
        };
        self.last_rbrace_ctx = ctx;
        self.brace_ctx = ctx;
        self.regex_allowed = is_block;
        self.hint = LexerHint::None;
        JsTok::RBrace
    }

    fn lex_dot(&mut self) -> JsTok<'a> {
        if self.byte_at(self.pos + 1) == Some(b'.') && self.byte_at(self.pos + 2) == Some(b'.') {
            self.pos += 3;
            self.regex_allowed = true;
            self.hint = LexerHint::None;
            self.brace_ctx = BraceContext::Expr;
            return JsTok::Other;
        }
        self.pos += 1;
        self.regex_allowed = false;
        self.hint = LexerHint::Dot;
        self.brace_ctx = BraceContext::Expr;
        JsTok::Dot
    }

    fn lex_comma_or_colon(&mut self, b: u8) -> JsTok<'a> {
        self.pos += 1;
        self.regex_allowed = true;
        let was_rparen = self.hint == LexerHint::RParen;
        self.hint = LexerHint::None;
        if b == b':'
            && (was_rparen && !self.in_ternary || self.brace_ctx == BraceContext::DeclHeader)
        {
            self.brace_ctx = BraceContext::DeclHeader;
        } else {
            if b == b':' {
                self.in_ternary = false;
            }
            self.brace_ctx = BraceContext::Expr;
        }
        if b == b',' {
            JsTok::Comma
        } else {
            JsTok::Colon
        }
    }

    fn next_token(&mut self) -> Option<JsTok<'a>> {
        self.saw_newline = false;
        self.skip_ws_and_comments();
        let b = self.byte_at(self.pos)?;
        match b {
            b'\'' | b'"' => Some(self.lex_quoted(b)),
            b'`' => {
                self.pos += 1;
                Some(self.lex_template_segment(true))
            }
            b'/' if self.regex_allowed => Some(self.skip_regex_literal()),
            b'(' => {
                self.pos += 1;
                let is_cond = self.hint == LexerHint::CondKw;
                self.push_paren(is_cond);
                self.hint = LexerHint::None;
                self.regex_allowed = true;
                self.brace_ctx = BraceContext::Expr;
                Some(JsTok::LParen)
            }
            b')' => {
                self.pos += 1;
                let is_cond = self.pop_paren();
                self.regex_allowed = is_cond;
                self.hint = LexerHint::RParen;
                self.brace_ctx = BraceContext::Block;
                Some(JsTok::RParen)
            }
            b'{' => Some(self.lex_lbrace()),
            b'}' => Some(self.lex_rbrace()),
            b'*' => {
                self.pos += 1;
                self.regex_allowed = true;
                self.hint = LexerHint::None;
                self.brace_ctx = BraceContext::Expr;
                Some(JsTok::Star)
            }
            b'.' => Some(self.lex_dot()),
            b',' | b':' => Some(self.lex_comma_or_colon(b)),
            b';' => {
                self.pos += 1;
                self.regex_allowed = true;
                self.hint = LexerHint::None;
                self.in_ternary = false;
                self.brace_ctx = BraceContext::Block;
                Some(JsTok::Semi)
            }
            _ => Some(self.lex_ident_or_other()),
        }
    }
}

fn dispatch_idle(tok: JsTok<'_>, prev_was_dot: bool, at_stmt_start: bool) -> JsScanState {
    if prev_was_dot {
        return JsScanState::Idle;
    }
    match tok {
        JsTok::Ident("import") => {
            if at_stmt_start {
                JsScanState::AfterImport
            } else {
                JsScanState::AfterDynamicImport
            }
        }
        JsTok::Ident("export") if at_stmt_start => JsScanState::AfterExport,
        JsTok::Ident("require") => JsScanState::AfterRequire,
        _ => JsScanState::Idle,
    }
}

fn step_export_state(
    state: JsScanState,
    tok: JsTok<'_>,
    prev_was_dot: bool,
    at_stmt_start: bool,
) -> JsScanState {
    match state {
        JsScanState::AfterExport => match tok {
            JsTok::Ident("type") => JsScanState::AfterExportType,
            JsTok::LBrace => JsScanState::ExportReexportClause {
                brace_depth: 1,
                expect_from: false,
            },
            JsTok::Star => JsScanState::ExportReexportClause {
                brace_depth: 0,
                expect_from: false,
            },
            other => dispatch_idle(other, prev_was_dot, at_stmt_start),
        },
        JsScanState::AfterExportType => match tok {
            JsTok::LBrace => JsScanState::ExportReexportClause {
                brace_depth: 1,
                expect_from: false,
            },
            JsTok::Star => JsScanState::ExportReexportClause {
                brace_depth: 0,
                expect_from: false,
            },
            other => dispatch_idle(other, prev_was_dot, at_stmt_start),
        },
        JsScanState::ExportReexportClause { brace_depth: d, .. } if d > 0 => match tok {
            JsTok::LBrace => JsScanState::ExportReexportClause {
                brace_depth: d.saturating_add(1),
                expect_from: false,
            },
            JsTok::RBrace => {
                let next_depth = d - 1;
                JsScanState::ExportReexportClause {
                    brace_depth: next_depth,
                    expect_from: next_depth == 0,
                }
            }
            JsTok::Ident(_) | JsTok::Str(_) | JsTok::Comma => JsScanState::ExportReexportClause {
                brace_depth: d,
                expect_from: false,
            },
            other => dispatch_idle(other, prev_was_dot, at_stmt_start),
        },
        JsScanState::ExportReexportClause {
            expect_from: true, ..
        } => match tok {
            JsTok::Ident("from") => JsScanState::ExpectFromSpecifier,
            other => dispatch_idle(other, prev_was_dot, at_stmt_start),
        },
        JsScanState::ExportReexportClause {
            expect_from: false, ..
        } => match tok {
            JsTok::Ident("from") => JsScanState::ExpectFromSpecifier,
            JsTok::Ident("as") => JsScanState::AfterExportStarAs,
            other => dispatch_idle(other, prev_was_dot, at_stmt_start),
        },
        JsScanState::AfterExportStarAs => match tok {
            JsTok::Ident(_) | JsTok::Str(_) => JsScanState::ExportReexportClause {
                brace_depth: 0,
                expect_from: true,
            },
            other => dispatch_idle(other, prev_was_dot, at_stmt_start),
        },
        _ => JsScanState::Idle,
    }
}

fn step_js_import_state<F: FnMut(&str)>(
    state: JsScanState,
    tok: JsTok<'_>,
    prev_was_dot: bool,
    at_stmt_start: bool,
    emit: &mut F,
) -> JsScanState {
    match state {
        JsScanState::Idle => dispatch_idle(tok, prev_was_dot, at_stmt_start),
        JsScanState::AfterImport => match tok {
            JsTok::Str(spec) => {
                record_js_specifier(spec, emit);
                JsScanState::Idle
            }
            JsTok::LParen => JsScanState::ExpectCallArgSpecifier,
            JsTok::LBrace => JsScanState::ImportClause { brace_depth: 1 },
            JsTok::Ident(_) | JsTok::Star => JsScanState::ImportClause { brace_depth: 0 },
            other => dispatch_idle(other, prev_was_dot, at_stmt_start),
        },
        JsScanState::AfterDynamicImport | JsScanState::AfterRequireResolve => match tok {
            JsTok::LParen => JsScanState::ExpectCallArgSpecifier,
            other => dispatch_idle(other, prev_was_dot, at_stmt_start),
        },
        JsScanState::ImportClause { brace_depth: d } if d > 0 => match tok {
            JsTok::LBrace => JsScanState::ImportClause {
                brace_depth: d.saturating_add(1),
            },
            JsTok::RBrace => JsScanState::ImportClause { brace_depth: d - 1 },
            JsTok::Ident(_) | JsTok::Star | JsTok::Comma | JsTok::Str(_) => {
                JsScanState::ImportClause { brace_depth: d }
            }
            other => dispatch_idle(other, prev_was_dot, at_stmt_start),
        },
        JsScanState::ImportClause { .. } => match tok {
            JsTok::Ident("from") => JsScanState::ExpectFromSpecifier,
            JsTok::LBrace => JsScanState::ImportClause { brace_depth: 1 },
            JsTok::Star | JsTok::Comma => JsScanState::ImportClause { brace_depth: 0 },
            JsTok::Ident(id) if !is_js_statement_boundary_ident(id) => {
                JsScanState::ImportClause { brace_depth: 0 }
            }
            other => dispatch_idle(other, prev_was_dot, at_stmt_start),
        },
        JsScanState::AfterExport
        | JsScanState::AfterExportType
        | JsScanState::ExportReexportClause { .. }
        | JsScanState::AfterExportStarAs => {
            step_export_state(state, tok, prev_was_dot, at_stmt_start)
        }
        JsScanState::ExpectFromSpecifier | JsScanState::ExpectCallArgSpecifier => match tok {
            JsTok::Str(spec) => {
                record_js_specifier(spec, emit);
                JsScanState::Idle
            }
            other => dispatch_idle(other, prev_was_dot, at_stmt_start),
        },
        JsScanState::AfterRequire => match tok {
            JsTok::LParen => JsScanState::ExpectCallArgSpecifier,
            JsTok::Dot => JsScanState::AfterRequireDot,
            other => dispatch_idle(other, prev_was_dot, at_stmt_start),
        },
        JsScanState::AfterRequireDot => match tok {
            JsTok::Ident("resolve") => JsScanState::AfterRequireResolve,
            other => dispatch_idle(other, prev_was_dot, at_stmt_start),
        },
    }
}

fn scan_js_ts_imports<F: FnMut(&str)>(content: &str, emit: &mut F) {
    let mut lexer = JsLexer::new(content);
    let mut state = JsScanState::Idle;
    let mut prev_was_dot = false;
    let mut at_stmt_start = true;
    while let Some(tok) = lexer.next_token() {
        let stmt_start = at_stmt_start || lexer.saw_newline;
        state = step_js_import_state(state, tok, prev_was_dot, stmt_start, emit);
        prev_was_dot = matches!(tok, JsTok::Dot);
        at_stmt_start = matches!(tok, JsTok::Semi | JsTok::LBrace)
            || (matches!(tok, JsTok::RBrace) && lexer.last_rbrace_ctx == BraceContext::Block);
    }
}

/// Bounded fuzz entry point exercising anchored `JavaScript`/`TypeScript` import reachability
/// scanning across untrusted UTF-8 inputs.
#[doc(hidden)]
pub fn fuzz_js_ts_imports(content: &str) {
    scan_js_ts_imports(content, &mut |_| {});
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
            let trimmed = import_path.trim().trim_matches('/');
            if trimmed.is_empty() {
                continue;
            }
            let mut prefix = String::new();
            for (idx, seg) in trimmed.split('/').enumerate() {
                if seg.is_empty() {
                    continue;
                }
                if idx > 0 {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                emit_normalized(&prefix, emit);
            }
        }
    }
}

fn jvm_matches_pkg(lower: &str, prefix: &str) -> bool {
    lower
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

fn is_jvm_stdlib_prefix(no_alias: &str) -> bool {
    [
        "java.", "javax.", "jakarta.", "kotlin.", "scala.", "sun.", "com.sun.",
    ]
    .iter()
    .any(|prefix| no_alias.starts_with(prefix))
}

fn emit_jvm_explicit_mappings<F: FnMut(&str)>(lower: &str, emit: &mut F) {
    const MAPPINGS: &[(&str, &[&str])] = &[
        ("org.apache.logging.log4j", &["log4j_core", "log4j_api"]),
        ("org.yaml.snakeyaml", &["snakeyaml"]),
        ("com.fasterxml.jackson.databind", &["jackson_databind"]),
        ("com.fasterxml.jackson.core", &["jackson_core"]),
        ("org.apache.commons.text", &["commons_text"]),
        ("org.apache.commons.io", &["commons_io"]),
        ("org.apache.commons.lang3", &["commons_lang3"]),
        ("org.apache.commons.collections4", &["commons_collections4"]),
        ("org.apache.commons.collections", &["commons_collections"]),
        ("org.apache.commons.compress", &["commons_compress"]),
        (
            "org.springframework.web",
            &["spring_webmvc", "spring_web", "spring_beans"],
        ),
        (
            "org.springframework.http",
            &["spring_webmvc", "spring_web", "spring_beans"],
        ),
        (
            "org.springframework.stereotype",
            &["spring_webmvc", "spring_web", "spring_beans"],
        ),
        ("org.springframework.beans", &["spring_beans"]),
        ("org.springframework.context", &["spring_beans"]),
        ("org.springframework.core", &["spring_core"]),
        (
            "org.springframework.security",
            &["spring_security_core", "spring_security_web"],
        ),
        (
            "org.springframework.boot",
            &["spring_boot", "spring_boot_starter_web"],
        ),
    ];
    for &(prefix, idents) in MAPPINGS {
        if jvm_matches_pkg(lower, prefix) {
            for &ident in idents {
                emit(ident);
            }
        }
    }
}

fn is_jvm_tld_or_vendor(seg: &str) -> bool {
    matches!(
        seg,
        "com"
            | "org"
            | "net"
            | "io"
            | "br"
            | "de"
            | "uk"
            | "fr"
            | "jp"
            | "edu"
            | "gov"
            | "dev"
            | "app"
            | "www"
            | "apache"
            | "google"
            | "github"
            | "eclipse"
            | "redhat"
            | "jboss"
            | "oracle"
            | "sun"
            | "ibm"
            | "microsoft"
            | "amazon"
            | "springframework"
            | "fasterxml"
            | "codehaus"
            | "sonatype"
    )
}

const JVM_GENERIC_STOPWORDS: &[&str] = &[
    "adapter",
    "annotation",
    "annotations",
    "api",
    "async",
    "auth",
    "base",
    "batch",
    "beans",
    "boot",
    "buffer",
    "builder",
    "cache",
    "cert",
    "channel",
    "cipher",
    "client",
    "cloud",
    "codec",
    "common",
    "commons",
    "component",
    "components",
    "concurrent",
    "config",
    "configuration",
    "connection",
    "connector",
    "console",
    "context",
    "converter",
    "cookie",
    "core",
    "crypto",
    "cursor",
    "data",
    "date",
    "decode",
    "deserializer",
    "digest",
    "domain",
    "driver",
    "email",
    "encode",
    "encoding",
    "engine",
    "entities",
    "entity",
    "error",
    "errors",
    "event",
    "events",
    "exception",
    "exceptions",
    "extension",
    "extensions",
    "factory",
    "file",
    "files",
    "filter",
    "format",
    "formatter",
    "frame",
    "framework",
    "graphql",
    "handler",
    "helper",
    "helpers",
    "html",
    "http",
    "https",
    "impl",
    "index",
    "internal",
    "jdbc",
    "json",
    "lang",
    "library",
    "libs",
    "log",
    "logger",
    "logging",
    "mail",
    "manager",
    "mapper",
    "math",
    "message",
    "messages",
    "messaging",
    "metrics",
    "mock",
    "model",
    "models",
    "module",
    "modules",
    "network",
    "packet",
    "parser",
    "path",
    "platform",
    "plugin",
    "plugins",
    "pool",
    "protocol",
    "provider",
    "proxy",
    "query",
    "queue",
    "reader",
    "reflect",
    "reflection",
    "registry",
    "render",
    "repo",
    "repository",
    "resolver",
    "rest",
    "runtime",
    "schedule",
    "scheduler",
    "schema",
    "search",
    "security",
    "serializer",
    "server",
    "service",
    "services",
    "servlet",
    "session",
    "shared",
    "soap",
    "socket",
    "spi",
    "sql",
    "starter",
    "storage",
    "store",
    "stream",
    "streams",
    "support",
    "task",
    "tasks",
    "telemetry",
    "template",
    "templates",
    "test",
    "testing",
    "text",
    "time",
    "tool",
    "tools",
    "trace",
    "tracing",
    "transport",
    "type",
    "types",
    "util",
    "utils",
    "validation",
    "validator",
    "value",
    "values",
    "view",
    "web",
    "writer",
    "xml",
    "yaml",
];

fn is_jvm_generic_stopword(seg: &str) -> bool {
    JVM_GENERIC_STOPWORDS.binary_search(&seg).is_ok()
}

fn emit_jvm_import_path<F: FnMut(&str)>(raw_path: &str, emit: &mut F) {
    let no_alias = raw_path
        .split(" as ")
        .next()
        .unwrap_or(raw_path)
        .trim_end_matches(';')
        .trim();
    if no_alias.is_empty() || is_jvm_stdlib_prefix(no_alias) {
        return;
    }
    let lower = no_alias.to_ascii_lowercase();
    emit_jvm_explicit_mappings(&lower, emit);

    let mut pkg_segs: Vec<String> = Vec::new();
    for seg in no_alias.split('.') {
        if seg.is_empty()
            || matches!(seg, "*" | "_")
            || seg.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
            || !seg.chars().all(is_ident_char)
        {
            break;
        }
        pkg_segs.push(seg.to_ascii_lowercase());
    }
    for pair in pkg_segs.windows(2) {
        if let [a, b] = pair
            && !is_jvm_tld_or_vendor(a)
            && (a == "commons" || !is_jvm_generic_stopword(a) || !is_jvm_generic_stopword(b))
        {
            emit_joined_normalized(a, "_", b, emit);
        }
    }
    for seg in &pkg_segs {
        if seg.len() >= 4 && !is_jvm_tld_or_vendor(seg) && !is_jvm_generic_stopword(seg) {
            emit_normalized(seg, emit);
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
        if let Some((prefix, tail)) = path.split_once('{') {
            let clean_prefix = prefix.trim().trim_end_matches('.');
            let body = tail.split('}').next().unwrap_or(tail);
            for item in body.split(',') {
                let member = item.trim();
                if !member.is_empty() {
                    emit_jvm_import_path(&format!("{clean_prefix}.{member}"), emit);
                }
            }
        } else {
            emit_jvm_import_path(path, emit);
        }
    }
}

fn emit_php_namespace<F: FnMut(&str)>(raw_ns: &str, emit: &mut F) {
    let ns = raw_ns
        .trim()
        .strip_prefix("function ")
        .or_else(|| raw_ns.trim().strip_prefix("const "))
        .unwrap_or(raw_ns.trim())
        .split(" as ")
        .next()
        .unwrap_or("")
        .trim_end_matches(';')
        .trim_start_matches('\\')
        .trim()
        .to_ascii_lowercase();
    if ns.is_empty() {
        return;
    }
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

fn emit_php_group_members<F: FnMut(&str)>(prefix: &str, members: &str, emit: &mut F) {
    let body = members.split('}').next().unwrap_or(members);
    for item in body.split(',') {
        let member = item.trim().trim_start_matches('\\');
        if !member.is_empty() {
            emit_php_namespace(&format!("{prefix}{member}"), emit);
        }
    }
}

fn scan_php_imports<F: FnMut(&str)>(content: &str, emit: &mut F) {
    let mut pending_prefix: Option<String> = None;
    for raw_line in content.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(prefix) = pending_prefix.clone() {
            emit_php_group_members(&prefix, line, emit);
            if line.contains('}') {
                pending_prefix = None;
            }
            continue;
        }
        let Some(rest) = line.strip_prefix("use ") else {
            continue;
        };
        if let Some((prefix_raw, tail)) = rest.split_once('{') {
            let prefix = prefix_raw.trim_start_matches('\\').trim();
            emit_php_group_members(prefix, tail, emit);
            if !tail.contains('}') {
                pending_prefix = Some(prefix.to_string());
            }
        } else {
            for item in rest.split(',') {
                emit_php_namespace(item, emit);
            }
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
        if !stem.is_empty()
            && stem.chars().all(|c| is_ident_char(c) || c == '-')
            && stem.chars().any(|c| c.is_ascii_alphanumeric())
        {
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use uirapia_core::{Confidence, LineIndex, ScannedFile};

    use super::*;

    fn collect_js_ts(content: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        scan_js_ts_imports(content, &mut |ident| {
            out.insert(ident.to_string());
        });
        out
    }

    #[test]
    fn js_ts_imports_extracts_multiline_esm_reexports_dynamic_and_cjs() {
        let src = r#"
            import {
                get,
                post as sendPost,
                "str-member" as strMember,
            } from "axios";
            import "dotenv/config";
            import type { ClientConfig } from "@scope/pkg/subpath";
            import DefaultPkg, * as ns from "combo-pkg";
            import from from "from-pkg";
            import { from as renamedFrom } from "brace-from";
            export * from "@scope/reexport";
            export * as starNs from "star-ns";
            export {
                alpha,
                beta as renamedBeta,
            } from "reexport-named";
            export type { ExportedType } from "type-reexport";
            async function load() {
                const m = await import(/* webpackChunkName: "c" */ "dyn-pkg/sub", { with: { type: "json" } });
                const tpl = await import(`tpl-pkg`);
                const cjs = require("cjs-pkg");
                const resolved = require.resolve("resolve-pkg", { paths: ["ws"] });
                return { ...require("spread-pkg"), msg: `${require("interp-pkg")}`, m, tpl, cjs, resolved };
            }
            import tsEq = require("ts-eq-pkg");
            import "./local-module";
            import "../parent-module";
            import "/abs-path";
        "#;
        let imports = collect_js_ts(src);
        for expected in [
            "axios",
            "dotenv",
            "@scope/pkg",
            "combo_pkg",
            "from_pkg",
            "brace_from",
            "@scope/reexport",
            "star_ns",
            "reexport_named",
            "type_reexport",
            "dyn_pkg",
            "tpl_pkg",
            "cjs_pkg",
            "resolve_pkg",
            "spread_pkg",
            "interp_pkg",
            "ts_eq_pkg",
        ] {
            assert!(
                imports.contains(expected),
                "expected `{expected}` in {imports:?}"
            );
        }
        for unexpected in [
            "pkg",
            "reexport",
            "json",
            "ws",
            "str_member",
            "local_module",
            "abs_path",
        ] {
            assert!(
                !imports.contains(unexpected),
                "unexpected `{unexpected}` in {imports:?}"
            );
        }
    }

    #[test]
    fn js_ts_imports_ignores_prose_comments_objects_methods_regex_and_non_reexports() {
        let src = r#"
            const notice = renderNotice("Loaded from cache", "ws");
            const label = t("error_loading", "Failed reading from cache", "chalk");
            throw new Error("Cannot import CSV: " + "debug");
            // import foo from "comment-line"
            /* export * from "comment-block" */
            const obj = { import: "obj-imp", from: "obj-from", require: "obj-req" };
            const m1 = loader.import("method-imp");
            const m2 = obj.require("method-req");
            const m3 = obj?.require.resolve("opt-req");
            const meta = import.meta.resolve("meta-pkg");
            const dyn1 = require(dynamicName, "second-arg");
            const dyn2 = import(loaderName, "dyn-second");
            export const msg = "Loaded from cache";
            const afterExport = "ms";
            export { localOnly }
            const afterAsiExport = "tar";
            export type LocalType = { from: "type-prop" };
            const sql = `SELECT * from users WHERE pkg = "ws"`;
            const re = /import "regex-pkg"/g;
            const jsx = <p>Don't import from "jsx-prose"</p>;
            const jsxNoApostrophe = <p>Please import data from "axios"</p>;
            const jsxInterp = <p>{count} import items from "jsx-interp"</p>;
            if (ok) { run(); } /import "block-regex"/g.test(s);
            const ltRegex = n < /require("lt-regex")/.source.length;
            export default /require("default-regex")/;
        "#;
        let imports = collect_js_ts(src);
        assert_eq!(imports.len(), 0, "expected zero imports, got {imports:?}");

        let jsx_closing = r#"
            const el1 = <span>ok</span>; const a = require("axios");
            const el2 = <b>hi</b>; import("lodash");
            const r1 = count++ / total; const c1 = require("semver");
            const r2 = value! / total; const c2 = require("debug");
            const r3 = obj.return / 2; const c3 = require("chalk");
            const objDiv = { a: 1 } / 2; const c4 = require("ms");
        "#;
        let extracted = collect_js_ts(jsx_closing);
        for pkg in ["axios", "lodash", "semver", "debug", "chalk", "ms"] {
            assert!(extracted.contains(pkg), "expected `{pkg}` in {extracted:?}");
        }
    }

    #[test]
    fn js_ts_return_types_asi_cond_parens_jsx_dollar_and_mutants() {
        // 1. TS return types & generic class defaults preserve Block `}` context (both FN & regex FP).
        let ts_blocks = r#"
            function f(): void {}
            import "ts-void-fn";
            class A<T = string> {}
            import "ts-generic-class";
            function g(): number {} /require("after-return-fn")/.test(s);
            const ok = { m(): void {} }; import "after-method-ret";
        "#;
        let ts_imp = collect_js_ts(ts_blocks);
        assert!(ts_imp.contains("ts_void_fn"), "got: {ts_imp:?}");
        assert!(ts_imp.contains("ts_generic_class"), "got: {ts_imp:?}");
        assert!(ts_imp.contains("after_method_ret"), "got: {ts_imp:?}");
        assert!(!ts_imp.contains("after_return_fn"), "got: {ts_imp:?}");

        // 2. ASI unary `!` after newline resets `regex_allowed = true` while `value! / 2` stays div.
        let asi_bang = "\
            const a = value! / 2; require(\"after-ts-nonnull\");\n\
            const b = prevExpr\n!/require(\"asi-bang-rx\")/.test(s);\n";
        let asi_imp = collect_js_ts(asi_bang);
        assert!(asi_imp.contains("after_ts_nonnull"));
        assert!(!asi_imp.contains("asi_bang_rx"));

        // 3. `if` / `while` / `for` / `with` condition closing `)` allows regex literal.
        let cond_rx = r#"
            if (ok) /a`b/.test(s); import "after-cond-tpl-rx";
            if (ok) !/require("cond-bang-rx")/.test(s);
            while (more) /require("while-rx")/.test(s);
            for (const x of arr) /require("for-rx")/.test(s);
            const dv = fnCall(a) / 2; require("after-call-div");
        "#;
        let cond_imp = collect_js_ts(cond_rx);
        assert!(cond_imp.contains("after_cond_tpl_rx"));
        assert!(cond_imp.contains("after_call_div"));
        assert!(!cond_imp.contains("cond_bang_rx"));
        assert!(!cond_imp.contains("while_rx"));
        assert!(!cond_imp.contains("for_rx"));

        // 4. JSX closing tag `</$Box>` and >64 nested braces remain synchronized.
        let deep_open = "{".repeat(70);
        let deep_close = "}".repeat(70);
        let jsx_and_deep = format!(
            "const el = <$Box>ok</$Box>; const p = require(\"after-dollar-jsx\");\n\
             const nested = {deep_open} a: 1 {deep_close} / 2; require(\"after-deep-obj\");\n"
        );
        let deep_imp = collect_js_ts(&jsx_and_deep);
        assert!(deep_imp.contains("after_dollar_jsx"));
        assert!(deep_imp.contains("after_deep_obj"));

        // 5. Targeted mutant killers (`pop_brace`, `!=`, `=> /rx/`, `</*c*/ /rx/`, `[] / 2`, `dot`, `${ {} }`, `)` & `;`, `last_rbrace_ctx`).
        let mutant_src = r#"
            if (ok) { run(); } /require("block-rx")/.test(s);
            {{ const o = { a: 1 }; }} /require("nested-block-rx")/.test(s);
            const neq = a != /require("neq-rx")/.source;
            const arrFn = () => /require("arrow-rx")/.source;
            const ltCmt = n </*c*/ /require("lt-cmt-rx")/.source;
            const bracketDiv = a[0] / 2; require("after-bracket-div");
            const dotKeys = obj.else / 2; require("after-dot-else");
            const dotCls = obj.class / 2; require("after-dot-class");
            class Ext extends Base {} /require("after-ext-class-rx")/.test(s);
            const tplObj = `pre ${ { a: 1 } } suf`; require("after-tpl-nested-obj");
            const parenDiv = (x) / 2; require("after-rparen-div");
            foo; /import("after-semi-rx")/.test(s);
            function prevBlock() { return 1; } tag(x, import from "mutant-1028-fp");
        "#;
        let m_imp = collect_js_ts(mutant_src);
        for req in [
            "after_bracket_div",
            "after_dot_else",
            "after_dot_class",
            "after_tpl_nested_obj",
            "after_rparen_div",
        ] {
            assert!(m_imp.contains(req), "expected `{req}` in {m_imp:?}");
        }
        for fp in [
            "block_rx",
            "nested_block_rx",
            "neq_rx",
            "arrow_rx",
            "lt_cmt_rx",
            "after_ext_class_rx",
            "after_semi_rx",
            "mutant_1028_fp",
        ] {
            assert!(!m_imp.contains(fp), "unexpected FP `{fp}` in {m_imp:?}");
        }
    }

    #[test]
    fn sca_workspace_reachability_resists_prose_false_positives() {
        let lock = "{\n  \"name\": \"ui\",\n  \"packages\": {\n    \"node_modules/axios\": { \"version\": \"0.27.2\" }\n  }\n}\n";
        let prose_only = ScannedFile {
            abs_path: PathBuf::from("src/notice.ts"),
            rel_path: PathBuf::from("src/notice.ts"),
            content: "export function warn() { return renderNotice(\"Loaded from cache\", \"axios\"); }\n".to_string(),
            line_index: LineIndex::new("export function warn() { return renderNotice(\"Loaded from cache\", \"axios\"); }\n"),
        };
        let lock_file = ScannedFile {
            abs_path: PathBuf::from("package-lock.json"),
            rel_path: PathBuf::from("package-lock.json"),
            content: lock.to_string(),
            line_index: LineIndex::new(lock),
        };
        let res_prose = crate::scan_workspace(&[lock_file.clone(), prose_only], None);
        assert!(res_prose.is_ok());
        let prose_findings = res_prose.unwrap_or_default();
        assert_eq!(prose_findings.len(), 1);
        if let Some(f) = prose_findings.first() {
            assert_eq!(f.reachable, Some(false));
            assert_eq!(f.confidence, Confidence::Low);
        }

        let real_import = ScannedFile {
            abs_path: PathBuf::from("src/client.ts"),
            rel_path: PathBuf::from("src/client.ts"),
            content: "import {\n  get,\n} from \"axios\";\nexport const g = get;\n".to_string(),
            line_index: LineIndex::new(
                "import {\n  get,\n} from \"axios\";\nexport const g = get;\n",
            ),
        };
        let res_real = crate::scan_workspace(&[lock_file, real_import], None);
        assert!(res_real.is_ok());
        let real_findings = res_real.unwrap_or_default();
        assert_eq!(real_findings.len(), 1);
        if let Some(f) = real_findings.first() {
            assert_eq!(f.reachable, Some(true));
            assert_eq!(f.confidence, Confidence::High);
        }
    }

    #[test]
    fn ecosystem_scoped_reachability_and_new_extensions_and_syntaxes() {
        // 1. Missing extensions: .mts, .cts, .kt, .kts, .scala, .groovy
        assert_eq!(path_ecosystem_bit(Path::new("src/app.mts")), ECO_NPM);
        assert_eq!(path_ecosystem_bit(Path::new("src/app.cts")), ECO_NPM);
        assert_eq!(path_ecosystem_bit(Path::new("src/App.kt")), ECO_MAVEN);
        assert_eq!(path_ecosystem_bit(Path::new("build.kts")), ECO_MAVEN);
        assert_eq!(path_ecosystem_bit(Path::new("src/Main.scala")), ECO_MAVEN);
        assert_eq!(path_ecosystem_bit(Path::new("src/App.groovy")), ECO_MAVEN);

        // 2. Scoped npm import must NOT emit bare package tail
        let scoped = collect_js_ts("import * as grpc from '@grpc/grpc-js';\n");
        assert!(scoped.contains("@grpc/grpc_js"), "got: {scoped:?}");
        assert!(!scoped.contains("grpc_js"), "bare tail leaked: {scoped:?}");

        // 3. C/C++ hyphenated header
        let mut cpp_imps = BTreeSet::new();
        scan_cpp_includes("#include <json-c/json.h>\n", &mut |s| {
            cpp_imps.insert(s.to_string());
        });
        assert!(cpp_imps.contains("json_c"), "got: {cpp_imps:?}");

        // 4. Python dotted module & parenthesized from-import
        let mut py_imps = BTreeSet::new();
        scan_python_imports(
            "import zope.interface\nfrom ruamel import (\n  yaml,\n)\n",
            &mut |s| {
                py_imps.insert(s.to_string());
            },
        );
        assert!(py_imps.contains("zope_interface"), "got: {py_imps:?}");
        assert!(py_imps.contains("ruamel_yaml"), "got: {py_imps:?}");

        // 5. PHP group `use` (single-line and multi-line)
        let mut php_imps = BTreeSet::new();
        scan_php_imports(
            "<?php\nuse Symfony\\Component\\{\n    HttpKernel\\Kernel,\n    Routing\\Route as R,\n};\n",
            &mut |s| {
                php_imps.insert(s.to_string());
            },
        );
        assert!(
            php_imps.contains("symfony/http_kernel"),
            "got: {php_imps:?}"
        );

        // 6. Kotlin/Scala imports
        let mut jvm_imps = BTreeSet::new();
        scan_java_imports(
            "import org.apache.logging.log4j.LogManager as LM\nimport org.yaml.snakeyaml.{Yaml, DumperOptions}\n",
            &mut |s| {
                jvm_imps.insert(s.to_string());
            },
        );
        assert!(jvm_imps.contains("log4j_core"), "got: {jvm_imps:?}");
        assert!(jvm_imps.contains("snakeyaml"), "got: {jvm_imps:?}");

        // 7. Polyglot collision guard: Go grpc import must NOT mark npm/python package reachable
        let files = vec![
            ScannedFile {
                abs_path: PathBuf::from("package-lock.json"),
                rel_path: PathBuf::from("package-lock.json"),
                content: "{\"packages\":{\"node_modules/@grpc/grpc-js\":{\"version\":\"1.14.0\"}}}"
                    .to_string(),
                line_index: LineIndex::lazy(),
            },
            ScannedFile {
                abs_path: PathBuf::from("main.go"),
                rel_path: PathBuf::from("main.go"),
                content: "package main\nimport \"google.golang.org/grpc\"\n".to_string(),
                line_index: LineIndex::lazy(),
            },
        ];
        let findings = crate::scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings.first().and_then(|f| f.reachable), Some(false));
    }

    #[test]
    fn java_import_reachability_filters_generic_segments_and_keeps_real_artifacts() {
        let mut imps = BTreeSet::new();
        for stmt in [
            "import org.apache.logging.log4j.LogManager;\n",
            "import org.apache.commons.text.StringSubstitutor;\n",
            "import com.fasterxml.jackson.databind.ObjectMapper;\n",
            "import org.yaml.snakeyaml.{Yaml, DumperOptions};\n",
            "import org.springframework.web.servlet.DispatcherServlet;\n",
            "import org.apache.commons.util.Foo;\n",
            "import jakarta.servlet.http.HttpServlet;\n",
            "import kotlin.collections.List;\n",
        ] {
            scan_java_imports(stmt, &mut |s| {
                imps.insert(s.to_string());
            });
        }
        for expected in [
            "log4j_core",
            "commons_text",
            "jackson_databind",
            "snakeyaml",
            "spring_webmvc",
        ] {
            assert!(imps.contains(expected), "expected `{expected}` in {imps:?}");
        }
        for noise in [
            "apache",
            "logging",
            "util",
            "core",
            "client",
            "api",
            "common",
            "commons",
            "internal",
            "logmanager",
            "foo",
            "servlet",
            "jakarta",
            "kotlin",
        ] {
            assert!(
                !imps.contains(noise),
                "generic token `{noise}` must not be emitted: {imps:?}"
            );
        }

        let adv_json = r#"[
            {"package":"apache","ecosystem":"maven","fixed_version":"2.0.0","cve":"CVE-2026-0001","severity":"high","epss":0.1,"kev":false,"summary":"test"},
            {"package":"util","ecosystem":"maven","fixed_version":"2.0.0","cve":"CVE-2026-0002","severity":"high","epss":0.1,"kev":false,"summary":"test"},
            {"package":"core","ecosystem":"maven","fixed_version":"2.0.0","cve":"CVE-2026-0003","severity":"high","epss":0.1,"kev":false,"summary":"test"},
            {"package":"client","ecosystem":"maven","fixed_version":"2.0.0","cve":"CVE-2026-0004","severity":"high","epss":0.1,"kev":false,"summary":"test"},
            {"package":"commons-text","ecosystem":"maven","fixed_version":"1.10.0","cve":"CVE-2022-42889","severity":"critical","epss":0.1,"kev":false,"summary":"test"}
        ]"#;
        let Ok(mut tmp) = tempfile::NamedTempFile::new() else {
            return;
        };
        assert!(std::io::Write::write_all(&mut tmp, adv_json.as_bytes()).is_ok());

        let pom = r"
<project><dependencies>
  <dependency><groupId>com.example</groupId><artifactId>apache</artifactId><version>1.0.0</version></dependency>
  <dependency><groupId>com.example</groupId><artifactId>util</artifactId><version>1.0.0</version></dependency>
  <dependency><groupId>com.example</groupId><artifactId>core</artifactId><version>1.0.0</version></dependency>
  <dependency><groupId>com.example</groupId><artifactId>client</artifactId><version>1.0.0</version></dependency>
  <dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency>
</dependencies></project>
";
        let files = vec![
            ScannedFile {
                abs_path: PathBuf::from("pom.xml"),
                rel_path: PathBuf::from("pom.xml"),
                content: pom.to_string(),
                line_index: LineIndex::lazy(),
            },
            ScannedFile {
                abs_path: PathBuf::from("App.java"),
                rel_path: PathBuf::from("App.java"),
                content: "import org.apache.commons.util.Foo;\n".to_string(),
                line_index: LineIndex::lazy(),
            },
        ];
        let res = crate::scan_workspace(&files, Some(tmp.path()));
        assert!(res.is_ok(), "scan_workspace failed: {res:?}");
        let findings = res.unwrap_or_default();
        assert_eq!(findings.len(), 5, "got: {findings:?}");
        for f in &findings {
            assert_eq!(
                f.reachable,
                Some(false),
                "unrelated artifact must not be marked reachable: {f:?}"
            );
        }
    }

    #[test]
    fn emit_jvm_import_path_applies_tld_stopword_length_and_segment_guards() {
        let collect = |path: &str| {
            let mut out = BTreeSet::new();
            emit_jvm_import_path(path, &mut |tok| {
                out.insert(tok.to_string());
            });
            out
        };

        let generic = collect("com.acme.guava.util.ImmutableList");
        for expected in ["acme", "guava", "acme_guava", "guava_util"] {
            assert!(
                generic.contains(expected),
                "missing `{expected}` in {generic:?}"
            );
        }
        for rejected in ["com", "com_acme", "util"] {
            assert!(
                !generic.contains(rejected),
                "unexpected `{rejected}` in {generic:?}"
            );
        }

        let short_seg = collect("org.acme.foo.Bar");
        assert!(short_seg.contains("acme"));
        assert!(short_seg.contains("acme_foo"));
        assert!(!short_seg.contains("foo"));

        let commons_pair = collect("org.apache.commons.util.StrUtil");
        assert!(
            commons_pair.contains("commons_util"),
            "got {commons_pair:?}"
        );

        let mixed_stops = collect("com.acme.client.util.Helper");
        assert!(mixed_stops.contains("acme_client"), "got {mixed_stops:?}");
        assert!(!mixed_stops.contains("client_util"), "got {mixed_stops:?}");

        let stop_then_pkg = collect("com.client.acme.Helper");
        assert!(
            stop_then_pkg.contains("client_acme"),
            "got {stop_then_pkg:?}"
        );

        for stopped in [
            "org.acme.*.guava.Foo",
            "org.acme._.guava.Foo",
            "org.acme..guava.Foo",
            "org.acme.bad-seg.guava.Foo",
        ] {
            let tokens = collect(stopped);
            assert!(
                tokens.contains("acme"),
                "missing `acme` for `{stopped}`: {tokens:?}"
            );
            assert!(
                !tokens.contains("guava"),
                "leaked `guava` for `{stopped}`: {tokens:?}"
            );
        }
    }
}
