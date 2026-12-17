// SPDX-License-Identifier: Apache-2.0

//! Workspace source import reachability analyzer across Rust, Python, `JavaScript`/`TypeScript`,
//! Go, Java, PHP, C/C++, and Ruby application files.

use std::collections::BTreeSet;
use std::path::Path;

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
        b"js" | b"ts" | b"tsx" | b"jsx" | b"mjs" | b"cjs" => ECO_NPM,
        b"go" => ECO_GO,
        b"java" => ECO_MAVEN,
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
    let bit = extension_ecosystem_bit(ext);
    if (active_ecosystems_mask & bit) == 0 {
        return;
    }
    match bit {
        ECO_CARGO => scan_rust_imports(&file.content, emit),
        ECO_PYPI => scan_python_imports(&file.content, emit),
        ECO_NPM => scan_js_ts_imports(&file.content, emit),
        ECO_GO => scan_go_imports(&file.content, emit),
        ECO_MAVEN => scan_java_imports(&file.content, emit),
        ECO_PACKAGIST => scan_php_imports(&file.content, emit),
        ECO_CPP => scan_cpp_includes(&file.content, emit),
        ECO_RUBYGEMS => {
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
            emit_normalized(pkg, emit);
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
            "pkg",
            "combo_pkg",
            "from_pkg",
            "brace_from",
            "@scope/reexport",
            "reexport",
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
        for unexpected in ["json", "ws", "str_member", "local_module", "abs_path"] {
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
}
