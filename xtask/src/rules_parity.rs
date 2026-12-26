// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency built-in YAML rule descriptor validation, RFC 8259 JSON parsing, and
//! exact `testdata/corpus/` ground-truth manifest parity checks for `xtask`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct YamlRuleDescriptor {
    pub(crate) id: String,
    pub(crate) license: String,
    pub(crate) engine: String,
    pub(crate) languages: Vec<String>,
    pub(crate) severity: String,
    pub(crate) confidence: String,
    pub(crate) cwe: String,
    pub(crate) owasp: Option<String>,
    pub(crate) message: String,
    pub(crate) remediation: String,
    pub(crate) references: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum JsonVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(crate) fn as_arr(&self) -> Option<&[Self]> {
        match self {
            Self::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub(crate) fn as_obj(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Obj(o) => Some(o),
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Num(n) if n.is_finite() && *n >= 0.0 && n.fract() == 0.0 => {
                // Use integer parse fallback safely via format check.
                let s = format!("{n:.0}");
                s.parse::<u64>().ok()
            }
            _ => None,
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&Self> {
        self.as_obj()?.get(key)
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self
            .bytes
            .get(self.pos)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > 64 {
            return Err("JSON nesting depth limit exceeded".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b't') => self.expect_lit(b"true", JsonVal::Bool(true)),
            Some(b'f') => self.expect_lit(b"false", JsonVal::Bool(false)),
            Some(b'n') => self.expect_lit(b"null", JsonVal::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b) => Err(format!("unexpected JSON byte `0x{b:02x}` at {}", self.pos)),
            None => Err("unexpected end of JSON input".to_string()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid JSON literal at byte {}", self.pos))
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "truncated \\u escape".to_string())?;
        let text = std::str::from_utf8(slice).map_err(|_| "invalid \\u escape".to_string())?;
        let code = u32::from_str_radix(text, 16).map_err(|_| "invalid hex in \\u".to_string())?;
        self.pos += 4;
        Ok(code)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected `\"` in JSON string".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| "truncated JSON escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        let ch = char::from_u32(code).unwrap_or('\u{FFFD}');
                        out.push(ch);
                    }
                    other => return Err(format!("invalid JSON escape `\\{}`", char::from(other))),
                }
            } else if b < 0x80 {
                out.push(char::from(b));
                self.pos += 1;
            } else {
                let tail = std::str::from_utf8(self.bytes.get(self.pos..).unwrap_or(&[]))
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                let ch = tail
                    .chars()
                    .next()
                    .ok_or_else(|| "unexpected EOF in JSON UTF-8".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
        {
            self.pos += 1;
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| "invalid JSON number slice".to_string())?;
        let text = std::str::from_utf8(slice).map_err(|_| "invalid JSON number".to_string())?;
        let num = text
            .parse::<f64>()
            .map_err(|_| format!("invalid JSON number `{text}`"))?;
        Ok(JsonVal::Num(num))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err(format!("expected `,` or `]` in JSON array at {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` after JSON key `{key}`"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => {
                    return Err(format!(
                        "expected `,` or `}}` in JSON object at {}",
                        self.pos
                    ));
                }
            }
        }
    }
}

pub(crate) fn parse_json(raw: &str) -> Result<JsonVal, String> {
    let mut parser = JsonParser::new(raw);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing JSON content at byte {}", parser.pos));
    }
    Ok(val)
}

fn parse_yaml_double_quoted(raw: &str, origin: &Path, line_no: usize) -> Result<String, String> {
    let inner = raw
        .strip_prefix('"')
        .ok_or_else(|| format!("{}:{line_no}: expected opening `\"`", origin.display()))?;
    let mut out = String::new();
    let mut chars = inner.chars();
    let mut closed = false;
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let esc = chars
                .next()
                .ok_or_else(|| format!("{}:{line_no}: truncated escape", origin.display()))?;
            match esc {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                        format!(
                            "{}:{line_no}: invalid \\u escape `\\u{hex}`",
                            origin.display()
                        )
                    })?;
                    out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                }
                other => {
                    return Err(format!(
                        "{}:{line_no}: unsupported escape `\\{other}` in YAML string",
                        origin.display()
                    ));
                }
            }
        } else if ch == '"' {
            let tail: String = chars.collect();
            let trimmed = tail.trim_start();
            if !tail.is_empty()
                && !(tail.starts_with([' ', '\t'])
                    && (trimmed.is_empty() || trimmed.starts_with('#')))
            {
                return Err(format!(
                    "{}:{line_no}: unexpected trailing content after closing `\"` (unescaped inner quote?): `{tail}`",
                    origin.display()
                ));
            }
            closed = true;
            break;
        } else {
            out.push(ch);
        }
    }
    if !closed {
        return Err(format!(
            "{}:{line_no}: unterminated `\"` string",
            origin.display()
        ));
    }
    Ok(out)
}

fn parse_yaml_single_quoted(raw: &str, origin: &Path, line_no: usize) -> Result<String, String> {
    let inner = raw
        .strip_prefix('\'')
        .ok_or_else(|| format!("{}:{line_no}: expected opening `'`", origin.display()))?;
    let mut out = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            if chars.peek() == Some(&'\'') {
                let _ = chars.next();
                out.push('\'');
            } else {
                let tail: String = chars.collect();
                let trimmed = tail.trim_start();
                if !tail.is_empty()
                    && !(tail.starts_with([' ', '\t'])
                        && (trimmed.is_empty() || trimmed.starts_with('#')))
                {
                    return Err(format!(
                        "{}:{line_no}: unexpected trailing content after closing `'`",
                        origin.display()
                    ));
                }
                return Ok(out);
            }
        } else {
            out.push(ch);
        }
    }
    Err(format!(
        "{}:{line_no}: unterminated `'` string",
        origin.display()
    ))
}

fn parse_yaml_scalar(raw: &str, origin: &Path, line_no: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('"') {
        parse_yaml_double_quoted(trimmed, origin, line_no)
    } else if trimmed.starts_with('\'') {
        parse_yaml_single_quoted(trimmed, origin, line_no)
    } else {
        Ok(trimmed.to_string())
    }
}

struct YamlParseState {
    fields: BTreeMap<String, String>,
    lists: BTreeMap<String, Vec<String>>,
    active_list: Option<String>,
    in_ast_matcher: bool,
}

impl YamlParseState {
    fn new() -> Self {
        Self {
            fields: BTreeMap::new(),
            lists: BTreeMap::new(),
            active_list: None,
            in_ast_matcher: false,
        }
    }

    fn apply_line(&mut self, line: &str, origin: &Path, line_no: usize) -> Result<(), String> {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Ok(());
        }
        if line.starts_with(' ') {
            if self.in_ast_matcher {
                return Ok(());
            }
            if let Some(list_key) = self.active_list.as_deref()
                && let Some(item_raw) = trimmed.strip_prefix("- ")
            {
                let item = parse_yaml_scalar(item_raw, origin, line_no)?;
                self.lists
                    .entry(list_key.to_string())
                    .or_default()
                    .push(item);
                return Ok(());
            }
            return Err(format!(
                "{}:{line_no}: unexpected indented line `{trimmed}`",
                origin.display()
            ));
        }
        self.in_ast_matcher = false;
        self.active_list = None;
        let Some((key_raw, val_raw)) = trimmed.split_once(':') else {
            return Err(format!(
                "{}:{line_no}: expected `key: value` mapping",
                origin.display()
            ));
        };
        let key = key_raw.trim();
        let val = val_raw.trim();
        match key {
            "id"
            | "license"
            | "engine"
            | "severity"
            | "confidence"
            | "cwe"
            | "owasp"
            | "message"
            | "remediation"
            | "pattern"
            | "min_shannon_entropy"
            | "redact_output" => {
                self.fields
                    .insert(key.to_string(), parse_yaml_scalar(val, origin, line_no)?);
            }
            "languages" | "prefilters" | "references" => {
                if !val.is_empty() {
                    return Err(format!(
                        "{}:{line_no}: expected block sequence for `{key}`",
                        origin.display()
                    ));
                }
                self.active_list = Some(key.to_string());
                self.lists.entry(key.to_string()).or_default();
            }
            "ast_matcher" => self.in_ast_matcher = true,
            other => {
                return Err(format!(
                    "{}:{line_no}: unknown top-level rule descriptor key `{other}`",
                    origin.display()
                ));
            }
        }
        Ok(())
    }
}

pub(crate) fn parse_builtin_rule_yaml(
    raw: &str,
    origin: &Path,
) -> Result<YamlRuleDescriptor, String> {
    if !raw.starts_with("# SPDX-License-Identifier: Apache-2.0\n")
        && !raw.starts_with("# SPDX-License-Identifier: Apache-2.0\r\n")
    {
        return Err(format!(
            "{}: missing leading `# SPDX-License-Identifier: Apache-2.0` header",
            origin.display()
        ));
    }
    let mut state = YamlParseState::new();
    for (idx, line) in raw.lines().enumerate() {
        state.apply_line(line, origin, idx + 1)?;
    }

    let req = |k: &str| -> Result<String, String> {
        state
            .fields
            .get(k)
            .cloned()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("{}: missing required field `{k}`", origin.display()))
    };
    let license = req("license")?;
    if license != "Apache-2.0" {
        return Err(format!(
            "{}: `license` must be `Apache-2.0`, got `{license}`",
            origin.display()
        ));
    }
    let languages = state.lists.remove("languages").unwrap_or_default();
    if languages.is_empty() {
        return Err(format!(
            "{}: `languages` must not be empty",
            origin.display()
        ));
    }
    let id = req("id")?;
    let engine = req("engine")?;
    let severity = req("severity")?;
    let confidence = req("confidence")?;
    let cwe = req("cwe")?;
    let message = req("message")?;
    let remediation = req("remediation")?;
    Ok(YamlRuleDescriptor {
        id,
        license,
        engine,
        languages,
        severity,
        confidence,
        cwe,
        owasp: state.fields.remove("owasp"),
        message,
        remediation,
        references: state.lists.remove("references").unwrap_or_default(),
    })
}

fn collect_files_with_ext(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.is_dir() {
            collect_files_with_ext(&path, ext, out)?;
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case(ext))
        {
            out.push(path);
        }
    }
    Ok(())
}

fn collect_manifests(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.is_dir() {
            collect_manifests(&path, out)?;
        } else if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "expected.findings.json")
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Returns `true` when `path` represents a negative/safe corpus fixture (either its file name
/// starts with `safe` or any directory component equals `safe`, ASCII case-insensitively).
pub(crate) fn is_safe_corpus_path(path: &Path) -> bool {
    if path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        n.get(..4)
            .is_some_and(|head| head.eq_ignore_ascii_case("safe"))
    }) {
        return true;
    }
    path.components().any(|comp| {
        matches!(comp, Component::Normal(seg) if seg.to_str().is_some_and(|s| s.eq_ignore_ascii_case("safe")))
    })
}

pub(crate) fn load_builtin_yaml_descriptors(
    root: &Path,
) -> Result<BTreeMap<String, YamlRuleDescriptor>, String> {
    let rules_dir = root.join("rules");
    let mut yaml_paths = Vec::new();
    collect_files_with_ext(&rules_dir, "yaml", &mut yaml_paths)?;
    yaml_paths.sort();
    let mut by_id = BTreeMap::new();
    for path in yaml_paths {
        let raw = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let desc = parse_builtin_rule_yaml(&raw, &path)?;
        if by_id.insert(desc.id.clone(), desc).is_some() {
            return Err(format!(
                "duplicate built-in YAML rule id in {}",
                path.display()
            ));
        }
    }
    if by_id.is_empty() {
        return Err("no built-in YAML descriptors found under rules/".to_string());
    }
    Ok(by_id)
}

pub(crate) fn check_builtin_yaml_files_fast(root: &Path) -> Result<(), String> {
    let _ = load_builtin_yaml_descriptors(root)?;
    Ok(())
}

fn write_tar_header(buf: &mut Vec<u8>, name: &str, size: usize) -> Result<(), String> {
    let mut hdr = [0u8; 512];
    let name_bytes = name.as_bytes();
    if name_bytes.len() > 100 {
        return Err(format!("tar entry name too long: {name}"));
    }
    if let Some(dst) = hdr.get_mut(..name_bytes.len()) {
        dst.copy_from_slice(name_bytes);
    }
    for (offset, val) in [
        (100usize, b"0000644\0".as_slice()),
        (108, b"0000000\0"),
        (116, b"0000000\0"),
        (136, b"00000000000\0"),
        (148, b"        "),
        (156, b"0"),
        (257, b"ustar\0"),
        (263, b"00"),
    ] {
        if let Some(dst) = hdr.get_mut(offset..offset + val.len()) {
            dst.copy_from_slice(val);
        }
    }
    let size_oct = format!("{size:011o}\0");
    if let Some(dst) = hdr.get_mut(124..136) {
        dst.copy_from_slice(size_oct.as_bytes());
    }
    let checksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let ck_str = format!("{checksum:06o}\0 ");
    if let Some(dst) = hdr.get_mut(148..156) {
        dst.copy_from_slice(ck_str.as_bytes());
    }
    buf.extend_from_slice(&hdr);
    Ok(())
}

fn write_temp_oci_tar(cfg_name: &str, cfg_bytes: &[u8]) -> Result<PathBuf, String> {
    let manifest = format!(r#"[{{"Config":"{cfg_name}","RepoTags":["corpus:test"],"Layers":[]}}]"#);
    let mut tar = Vec::new();
    for (name, data) in [
        ("manifest.json", manifest.as_bytes()),
        (cfg_name, cfg_bytes),
    ] {
        write_tar_header(&mut tar, name, data.len())?;
        tar.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            tar.resize(tar.len() + (512 - rem), 0);
        }
    }
    tar.resize(tar.len() + 1024, 0);
    let path = std::env::temp_dir().join(format!(
        "uirapia-xtask-oci-{}-{cfg_name}.tar",
        std::process::id()
    ));
    fs::write(&path, &tar).map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(path)
}

type FindingKey = (String, String, u64, u64, String, String);

fn json_string_vec(val: &JsonVal, key: &str) -> Vec<String> {
    val.get(key)
        .and_then(JsonVal::as_arr)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

fn verify_live_rules_match_yaml(root: &Path, bin_path: &Path) -> Result<BTreeSet<String>, String> {
    let yaml_by_id = load_builtin_yaml_descriptors(root)?;
    let out = Command::new(bin_path)
        .args(["rules", "--format", "json"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("failed running `uirapia rules`: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "`uirapia rules --format json` failed: {}",
            out.status
        ));
    }
    let raw = String::from_utf8(out.stdout).map_err(|e| e.to_string())?;
    let parsed = parse_json(&raw)?;
    let items = parsed
        .as_arr()
        .ok_or_else(|| "expected JSON array from `uirapia rules`".to_string())?;
    let mut live_ids = BTreeSet::new();
    for item in items {
        let id = item
            .get("id")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| "live rule missing `id`".to_string())?;
        live_ids.insert(id.to_string());
        let y = yaml_by_id
            .get(id)
            .ok_or_else(|| format!("missing YAML descriptor for live rule `{id}`"))?;
        let eq_opt = |k: &str, want: Option<&str>| item.get(k).and_then(JsonVal::as_str) == want;
        let eq_str = |k: &str, want: &str| eq_opt(k, Some(want));
        if !eq_str("engine", &y.engine)
            || json_string_vec(item, "languages") != y.languages
            || !eq_str("severity", &y.severity)
            || !eq_str("confidence", &y.confidence)
            || !eq_str("cwe", &y.cwe)
            || !eq_opt("owasp", y.owasp.as_deref())
            || !eq_str("message", &y.message)
            || !eq_str("remediation", &y.remediation)
            || json_string_vec(item, "references") != y.references
        {
            return Err(format!(
                "YAML↔Rust metadata mismatch for `{id}` (run `uirapia rules --format json` vs rules/)"
            ));
        }
    }
    if live_ids.len() != yaml_by_id.len() {
        return Err(format!(
            "YAML rule count ({}) != live rule count ({})",
            yaml_by_id.len(),
            live_ids.len()
        ));
    }
    Ok(live_ids)
}

fn finding_tuple(f: &JsonVal, strip_prefix: Option<&str>) -> FindingKey {
    let raw_path = f.get("path").and_then(JsonVal::as_str).unwrap_or("");
    let norm = raw_path.replace('\\', "/");
    let path = strip_prefix
        .and_then(|p| norm.strip_prefix(p))
        .unwrap_or(&norm)
        .to_string();
    let rule = f
        .get("rule_id")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .to_string();
    let line = f
        .get("start")
        .and_then(|s| s.get("line"))
        .and_then(JsonVal::as_u64)
        .unwrap_or(0);
    let col = f
        .get("start")
        .and_then(|s| s.get("column"))
        .and_then(JsonVal::as_u64)
        .unwrap_or(0);
    let cwe = f
        .get("cwe")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .to_string();
    let sev = f
        .get("severity")
        .and_then(JsonVal::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    (path, rule, line, col, cwe, sev)
}

fn manifest_expected_tuples(manifest: &JsonVal) -> Result<Vec<FindingKey>, String> {
    let arr = manifest
        .get("expected_findings")
        .and_then(JsonVal::as_arr)
        .ok_or_else(|| "manifest missing `expected_findings` array".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let file = item
            .get("file")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| "manifest entry missing `file`".to_string())?;
        let rule = item
            .get("rule_id")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| "manifest entry missing `rule_id`".to_string())?;
        let line = item
            .get("line")
            .and_then(JsonVal::as_u64)
            .ok_or_else(|| "manifest entry missing `line`".to_string())?;
        let col = item
            .get("column")
            .and_then(JsonVal::as_u64)
            .ok_or_else(|| "manifest entry missing `column`".to_string())?;
        let cwe = item
            .get("cwe")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| "manifest entry missing `cwe`".to_string())?;
        let sev = item
            .get("severity")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| "manifest entry missing `severity`".to_string())?;
        out.push((
            file.to_string(),
            rule.to_string(),
            line,
            col,
            cwe.to_string(),
            sev.to_ascii_lowercase(),
        ));
    }
    out.sort();
    Ok(out)
}

fn scan_oci_manifest_dir(
    bin_path: &Path,
    dir: &Path,
    manifest: &JsonVal,
    covered_rules: &mut BTreeSet<String>,
) -> Result<usize, String> {
    let mut got = Vec::new();
    for clean_name in json_string_vec(manifest, "must_be_clean_files") {
        let cfg_bytes =
            fs::read(dir.join(&clean_name)).map_err(|e| format!("read clean {clean_name}: {e}"))?;
        let tar = write_temp_oci_tar(&clean_name, &cfg_bytes)?;
        let out = Command::new(bin_path)
            .args(["image", &tar.to_string_lossy(), "--format", "json"])
            .output()
            .map_err(|e| e.to_string())?;
        let _ = fs::remove_file(&tar);
        let parsed = parse_json(&String::from_utf8(out.stdout).map_err(|e| e.to_string())?)?;
        if parsed.as_arr().is_some_and(|a| !a.is_empty()) {
            return Err(format!("false positive on safe OCI fixture `{clean_name}`"));
        }
    }
    let want = manifest_expected_tuples(manifest)?;
    let unique_files: BTreeSet<&str> = want.iter().map(|t| t.0.as_str()).collect();
    for cfg_name in unique_files {
        let cfg_bytes =
            fs::read(dir.join(cfg_name)).map_err(|e| format!("read {cfg_name}: {e}"))?;
        let tar = write_temp_oci_tar(cfg_name, &cfg_bytes)?;
        let out = Command::new(bin_path)
            .args(["image", &tar.to_string_lossy(), "--format", "json"])
            .output()
            .map_err(|e| e.to_string())?;
        let _ = fs::remove_file(&tar);
        let parsed = parse_json(&String::from_utf8(out.stdout).map_err(|e| e.to_string())?)?;
        for f in parsed.as_arr().into_iter().flatten() {
            let tup = finding_tuple(f, None);
            covered_rules.insert(tup.1.clone());
            got.push(tup);
        }
    }
    got.sort();
    if got != want {
        return Err(format!("OCI manifest mismatch in {}", dir.display()));
    }
    Ok(got.len())
}

fn assemble_pem_template(raw: &str) -> String {
    const PK_KIND: &str = "PRIVATE KEY";
    let begin_enc = format!("-----BEGIN ENCRYPTED {PK_KIND}-----");
    let end_enc = format!("-----END ENCRYPTED {PK_KIND}-----");
    let begin_rsa = format!("-----BEGIN RSA {PK_KIND}-----");
    let end_rsa = format!("-----END RSA {PK_KIND}-----");
    raw.replace("{{PEM_BEGIN_ENCRYPTED}}", &begin_enc)
        .replace("{{PEM_END_ENCRYPTED}}", &end_enc)
        .replace("{{PEM_BEGIN_RSA}}", &begin_rsa)
        .replace("{{PEM_END_RSA}}", &end_rsa)
}

fn scan_assembled_pem_inner(
    bin_path: &Path,
    dir: &Path,
    tmp_dir: &Path,
    manifest: &JsonVal,
    covered_rules: &mut BTreeSet<String>,
) -> Result<usize, String> {
    let want = manifest_expected_tuples(manifest)?;
    let mut all_files: BTreeSet<String> = json_string_vec(manifest, "must_be_clean_files")
        .into_iter()
        .collect();
    for entry in &want {
        all_files.insert(entry.0.clone());
    }
    for name in all_files {
        let raw = fs::read_to_string(dir.join(&name))
            .map_err(|e| format!("read template {name}: {e}"))?;
        let dst = tmp_dir.join(&name);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create_dir_all {}: {e}", parent.display()))?;
        }
        fs::write(&dst, assemble_pem_template(&raw))
            .map_err(|e| format!("write {}: {e}", dst.display()))?;
    }
    let out = Command::new(bin_path)
        .args(["scan", "--format", "json"])
        .arg(tmp_dir)
        .output()
        .map_err(|e| format!("failed scanning assembled PEM fixture: {e}"))?;
    if !matches!(out.status.code(), Some(0 | 1)) {
        return Err(format!("assembled PEM scan errored: {}", out.status));
    }
    let parsed = parse_json(&String::from_utf8(out.stdout).map_err(|e| e.to_string())?)?;
    let mut got = Vec::new();
    for f in parsed.as_arr().into_iter().flatten() {
        let path_str = f.get("path").and_then(JsonVal::as_str).unwrap_or("");
        if is_safe_corpus_path(Path::new(path_str)) {
            return Err(format!(
                "false positive on safe assembled PEM fixture: `{path_str}`"
            ));
        }
        let tup = finding_tuple(f, None);
        covered_rules.insert(tup.1.clone());
        got.push(tup);
    }
    got.sort();
    if got != want {
        return Err(format!(
            "assembled PEM manifest mismatch in {} (got {got:?} vs want {want:?})",
            dir.display()
        ));
    }
    Ok(got.len())
}

fn scan_assembled_pem_manifest_dir(
    bin_path: &Path,
    dir: &Path,
    manifest: &JsonVal,
    covered_rules: &mut BTreeSet<String>,
) -> Result<usize, String> {
    let tmp_dir = std::env::temp_dir().join(format!("uirapia-xtask-pem-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("create_dir_all {}: {e}", tmp_dir.display()))?;
    let res = scan_assembled_pem_inner(bin_path, dir, &tmp_dir, manifest, covered_rules);
    let _ = fs::remove_dir_all(&tmp_dir);
    res
}

fn copy_lockfile_case_tree(src_root: &Path, cur: &Path, dst_root: &Path) -> Result<(), String> {
    let entries = fs::read_dir(cur).map_err(|e| format!("read_dir {}: {e}", cur.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path
            .file_name()
            .is_some_and(|n| n == "expected.findings.json")
        {
            continue;
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("symlink_metadata {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing symlink in lockfile fixture tree: {}",
                path.display()
            ));
        }
        if meta.is_dir() {
            copy_lockfile_case_tree(src_root, &path, dst_root)?;
            continue;
        }
        let rel = path
            .strip_prefix(src_root)
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        let virtual_rel = rel.strip_suffix(".tmpl").unwrap_or(&rel);
        let dst = dst_root.join(virtual_rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create_dir_all {}: {e}", parent.display()))?;
        }
        fs::copy(&path, &dst).map_err(|e| {
            format!(
                "failed copying {} to {}: {e}",
                path.display(),
                dst.display()
            )
        })?;
    }
    Ok(())
}

fn scan_assembled_lockfile_inner(
    bin_path: &Path,
    dir: &Path,
    tmp_dir: &Path,
    manifest: &JsonVal,
    covered_rules: &mut BTreeSet<String>,
) -> Result<usize, String> {
    let mut want = manifest_expected_tuples(manifest)?;
    for clean in json_string_vec(manifest, "must_be_clean_files") {
        if !dir.join(&clean).is_file() {
            return Err(format!(
                "missing clean fixture `{clean}` referenced in {}",
                dir.display()
            ));
        }
    }
    for entry in &mut want {
        if !dir.join(&entry.0).is_file() {
            return Err(format!(
                "missing expected fixture `{}` referenced in {}",
                entry.0,
                dir.display()
            ));
        }
        if let Some(stripped) = entry.0.strip_suffix(".tmpl") {
            entry.0 = stripped.to_string();
        }
    }
    want.sort();
    copy_lockfile_case_tree(dir, dir, tmp_dir)?;
    let out = Command::new(bin_path)
        .args(["scan", "--format", "json"])
        .arg(tmp_dir)
        .output()
        .map_err(|e| format!("failed scanning assembled lockfile fixture: {e}"))?;
    if !matches!(out.status.code(), Some(0 | 1)) {
        return Err(format!("assembled lockfile scan errored: {}", out.status));
    }
    let parsed = parse_json(&String::from_utf8(out.stdout).map_err(|e| e.to_string())?)?;
    let mut got = Vec::new();
    for f in parsed.as_arr().into_iter().flatten() {
        let path_str = f.get("path").and_then(JsonVal::as_str).unwrap_or("");
        if is_safe_corpus_path(Path::new(path_str)) {
            return Err(format!(
                "false positive on safe assembled lockfile fixture: `{path_str}`"
            ));
        }
        let tup = finding_tuple(f, None);
        covered_rules.insert(tup.1.clone());
        got.push(tup);
    }
    got.sort();
    if got != want {
        return Err(format!(
            "assembled lockfile manifest mismatch in {} (got {got:?} vs want {want:?})",
            dir.display()
        ));
    }
    Ok(got.len())
}

fn scan_assembled_lockfile_manifest_dir(
    bin_path: &Path,
    dir: &Path,
    manifest: &JsonVal,
    covered_rules: &mut BTreeSet<String>,
) -> Result<usize, String> {
    let tmp_dir =
        std::env::temp_dir().join(format!("uirapia-xtask-lockfile-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("create_dir_all {}: {e}", tmp_dir.display()))?;
    let res = scan_assembled_lockfile_inner(bin_path, dir, &tmp_dir, manifest, covered_rules);
    let _ = fs::remove_dir_all(&tmp_dir);
    res
}

fn verify_single_manifest(
    bin_path: &Path,
    corpus_dir: &Path,
    m_path: &Path,
    fs_items: &[JsonVal],
    covered_rules: &mut BTreeSet<String>,
) -> Result<usize, String> {
    let m_raw = fs::read_to_string(m_path).map_err(|e| e.to_string())?;
    let manifest = parse_json(&m_raw)?;
    let parent = m_path
        .parent()
        .ok_or_else(|| format!("missing parent for {}", m_path.display()))?;
    match manifest.get("scan_mode").and_then(JsonVal::as_str) {
        Some("oci_config") => {
            return scan_oci_manifest_dir(bin_path, parent, &manifest, covered_rules);
        }
        Some("assembled_pem") => {
            return scan_assembled_pem_manifest_dir(bin_path, parent, &manifest, covered_rules);
        }
        Some("assembled_lockfile") => {
            return scan_assembled_lockfile_manifest_dir(
                bin_path,
                parent,
                &manifest,
                covered_rules,
            );
        }
        Some(other) => {
            return Err(format!(
                "unsupported scan_mode `{other}` in {}",
                m_path.display()
            ));
        }
        None => {}
    }
    for clean in json_string_vec(&manifest, "must_be_clean_files") {
        if !parent.join(&clean).is_file() {
            return Err(format!(
                "missing clean fixture `{clean}` referenced by {}",
                m_path.display()
            ));
        }
    }
    let rel_prefix = parent
        .strip_prefix(corpus_dir)
        .map_err(|e| e.to_string())?
        .to_string_lossy()
        .replace('\\', "/")
        + "/";
    let mut got: Vec<FindingKey> = fs_items
        .iter()
        .filter(|f| {
            f.get("path")
                .and_then(JsonVal::as_str)
                .is_some_and(|p| p.replace('\\', "/").starts_with(&rel_prefix))
        })
        .map(|f| finding_tuple(f, Some(&rel_prefix)))
        .collect();
    got.sort();
    let want = manifest_expected_tuples(&manifest)?;
    if got != want {
        return Err(format!(
            "manifest mismatch in {} (got {} vs want {})",
            m_path.display(),
            got.len(),
            want.len()
        ));
    }
    Ok(got.len())
}

pub(crate) fn check_rules_yaml_and_corpus_parity(
    root: &Path,
    bin_path: &Path,
) -> Result<(usize, usize), String> {
    let live_ids = verify_live_rules_match_yaml(root, bin_path)?;
    let corpus_dir = root.join("testdata/corpus");
    let out = Command::new(bin_path)
        .args(["scan", "testdata/corpus", "--format", "json"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("failed scanning testdata/corpus: {e}"))?;
    if !matches!(out.status.code(), Some(0 | 1)) {
        return Err(format!("corpus scan errored: {}", out.status));
    }
    let raw = String::from_utf8(out.stdout).map_err(|e| e.to_string())?;
    let parsed = parse_json(&raw)?;
    let fs_items = parsed
        .as_arr()
        .ok_or_else(|| "expected JSON array from corpus scan".to_string())?;
    if fs_items.is_empty() {
        return Err("`uirapia scan testdata/corpus` produced 0 findings".to_string());
    }

    let mut covered_rules = BTreeSet::new();
    for item in fs_items {
        let path_str = item.get("path").and_then(JsonVal::as_str).unwrap_or("");
        if is_safe_corpus_path(Path::new(path_str)) {
            return Err(format!(
                "false positive on safe corpus fixture: `{path_str}`"
            ));
        }
        if let Some(rid) = item.get("rule_id").and_then(JsonVal::as_str) {
            covered_rules.insert(rid.to_string());
        }
    }

    let mut manifests = Vec::new();
    collect_manifests(&corpus_dir, &mut manifests)?;
    manifests.sort();
    let mut total_tp = 0usize;
    for m_path in manifests {
        total_tp +=
            verify_single_manifest(bin_path, &corpus_dir, &m_path, fs_items, &mut covered_rules)?;
    }

    let uncovered: Vec<&String> = live_ids.difference(&covered_rules).collect();
    if !uncovered.is_empty() {
        return Err(format!("uncovered built-in rules in corpus: {uncovered:?}"));
    }
    Ok((live_ids.len(), total_tp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_safe_corpus_path_detects_filenames_and_safe_dir_components() {
        assert!(is_safe_corpus_path(Path::new(
            "testdata/corpus/iac/mcp-jsonc-opencode/safe/opencode.jsonc"
        )));
        assert!(is_safe_corpus_path(Path::new(
            "testdata/corpus/iac/mcp-jsonc-opencode/safe/.vscode/mcp.json"
        )));
        assert!(is_safe_corpus_path(Path::new("java/SafeApp.java")));
        assert!(!is_safe_corpus_path(Path::new("python/unsafe.py")));
        assert!(!is_safe_corpus_path(Path::new(
            "iac/mcp-jsonc-opencode/unsafe/opencode.jsonc"
        )));
    }

    #[test]
    fn parse_builtin_rule_yaml_rejects_unescaped_quotes_and_unknown_keys() {
        let bad_quote = "\
# SPDX-License-Identifier: Apache-2.0
id: UIRAPIA-CPP-002
license: Apache-2.0
engine: sast
languages:
  - c
severity: high
confidence: high
cwe: CWE-134
message: \"Bad format string.\"
remediation: \"e.g., `printf(\"%s\", x)`.\"
";
        assert!(parse_builtin_rule_yaml(bad_quote, Path::new("bad.yaml")).is_err());

        let unknown_key = "\
# SPDX-License-Identifier: Apache-2.0
id: UIRAPIA-CPP-002
license: Apache-2.0
engine: sast
languages:
  - c
severity: high
confidence: high
cwe: CWE-134
message: \"Bad format string.\"
remediation: \"Pass a constant format string.\"
extra_bogus: true
";
        assert!(parse_builtin_rule_yaml(unknown_key, Path::new("unk.yaml")).is_err());

        let good = "\
# SPDX-License-Identifier: Apache-2.0
id: UIRAPIA-CPP-002
license: Apache-2.0
engine: sast
languages:
  - c
severity: high
confidence: high
cwe: CWE-134
owasp: \"A03:2021\"
message: \"Bad format string.\"
remediation: \"Pass a constant format string (e.g., `printf(\\\"%s\\\", x)`).\"
references:
  - \"https://cwe.mitre.org/data/definitions/134.html\"
";
        let parsed = parse_builtin_rule_yaml(good, Path::new("good.yaml"));
        assert!(parsed.is_ok());
    }

    #[test]
    fn assemble_pem_template_expands_placeholders() {
        const PK_KIND: &str = "PRIVATE KEY";
        let input =
            "{{PEM_BEGIN_ENCRYPTED}}\n{{PEM_END_ENCRYPTED}}\n{{PEM_BEGIN_RSA}}\n{{PEM_END_RSA}}";
        let out = assemble_pem_template(input);
        assert!(!out.contains("{{PEM_"));
        assert!(out.contains(&format!("-----BEGIN ENCRYPTED {PK_KIND}-----")));
        assert!(out.contains(&format!("-----END ENCRYPTED {PK_KIND}-----")));
        assert!(out.contains(&format!("-----BEGIN RSA {PK_KIND}-----")));
        assert!(out.contains(&format!("-----END RSA {PK_KIND}-----")));
    }

    #[test]
    fn copy_lockfile_case_tree_strips_tmpl_and_skips_manifest() -> Result<(), String> {
        let base = std::env::temp_dir().join(format!(
            "uirapia-xtask-lockfile-test-{}",
            std::process::id()
        ));
        let src = base.join("src");
        let dst = base.join("dst");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(src.join("unsafe/src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(src.join("safe/src")).map_err(|e| e.to_string())?;
        fs::create_dir_all(&dst).map_err(|e| e.to_string())?;
        fs::write(src.join("expected.findings.json"), "{}").map_err(|e| e.to_string())?;
        fs::write(src.join("unsafe/Cargo.lock.tmpl"), "version = 3\n")
            .map_err(|e| e.to_string())?;
        fs::write(src.join("unsafe/src/lib.rs"), "pub fn a() {}\n").map_err(|e| e.to_string())?;
        fs::write(src.join("safe/Cargo.lock.tmpl"), "version = 3\n").map_err(|e| e.to_string())?;
        fs::write(src.join("safe/src/lib.rs"), "pub fn b() {}\n").map_err(|e| e.to_string())?;

        let res = copy_lockfile_case_tree(&src, &src, &dst);
        let ok = res.is_ok()
            && !dst.join("expected.findings.json").exists()
            && dst.join("unsafe/Cargo.lock").is_file()
            && !dst.join("unsafe/Cargo.lock.tmpl").exists()
            && dst.join("unsafe/src/lib.rs").is_file()
            && dst.join("safe/Cargo.lock").is_file()
            && !dst.join("safe/Cargo.lock.tmpl").exists()
            && dst.join("safe/src/lib.rs").is_file();
        let _ = fs::remove_dir_all(&base);
        res?;
        assert!(ok, "unexpected lockfile case tree output");
        Ok(())
    }

    #[test]
    fn parse_json_covers_all_types_escapes_and_error_cases() -> Result<(), String> {
        let parsed = parse_json(
            r#"{"s":"a\"b\\c\/d\b\f\n\r\t\u0041🦀","arr":[1,2.5,-3,true,false,null],"obj":{"k":42}}"#,
        )?;
        assert_eq!(
            parsed.get("s").and_then(JsonVal::as_str),
            Some("a\"b\\c/d\u{0008}\u{000C}\n\r\tA🦀")
        );
        let arr = parsed
            .get("arr")
            .and_then(JsonVal::as_arr)
            .ok_or_else(|| "missing arr".to_string())?;
        assert_eq!(arr.len(), 6);
        assert_eq!(arr.first().and_then(JsonVal::as_u64), Some(1));
        assert_eq!(arr.get(1).and_then(JsonVal::as_u64), None);
        assert_eq!(arr.get(2).and_then(JsonVal::as_u64), None);
        assert_eq!(
            parsed
                .get("obj")
                .and_then(|o| o.get("k"))
                .and_then(JsonVal::as_u64),
            Some(42)
        );
        assert_eq!(parse_json("[]")?.as_arr(), Some(&[][..]));
        assert_eq!(parse_json("{}")?.as_obj().map(BTreeMap::len), Some(0));

        let deep = format!("{}{}", "[".repeat(66), "]".repeat(66));
        for bad in [
            "",
            "123 trailing",
            "\"unterminated",
            "\"\\x\"",
            "tru",
            "{\"a\" 1}",
            "[1 2]",
            "{\"a\":1,}",
            &deep,
        ] {
            assert!(parse_json(bad).is_err(), "expected JSON error for `{bad}`");
        }
        Ok(())
    }

    #[test]
    fn parse_builtin_rule_yaml_and_loader_cover_escapes_blocks_and_duplicates() -> Result<(), String>
    {
        let valid_full = "\
# SPDX-License-Identifier: Apache-2.0
# header comment
id: UIRAPIA-TEST-001
license: Apache-2.0
engine: sast
languages:
  - 'it''s'
severity: high
confidence: high
cwe: CWE-79
owasp: \"A03:2021\" # trailing comment
message: \"Unicode \\u0041\\n\\r\\t\\\\\"
remediation: 'Fix it' # trailing comment
ast_matcher:
  kind: call_expression
prefilters:
  - eval
references:
  - \"https://example.com\"
";
        let desc = parse_builtin_rule_yaml(valid_full, Path::new("valid.yaml"))?;
        assert_eq!(desc.id, "UIRAPIA-TEST-001");
        assert_eq!(desc.languages, vec!["it's"]);
        assert_eq!(desc.message, "Unicode A\n\r\t\\");
        assert_eq!(desc.owasp.as_deref(), Some("A03:2021"));

        for bad in [
            "id: X\n",
            "# SPDX-License-Identifier: Apache-2.0\nid: X\nlicense: MIT\nlanguages:\n  - rs\n",
            "# SPDX-License-Identifier: Apache-2.0\nid: X\nlicense: Apache-2.0\n",
            "# SPDX-License-Identifier: Apache-2.0\nlicense: Apache-2.0\nengine: sast\nlanguages:\n  - rs\nseverity: high\nconfidence: high\ncwe: CWE-1\nmessage: m\nremediation: r\n",
            "# SPDX-License-Identifier: Apache-2.0\n  orphan: 1\n",
            "# SPDX-License-Identifier: Apache-2.0\nnot_a_mapping\n",
            "# SPDX-License-Identifier: Apache-2.0\nlanguages: [rs]\n",
            "# SPDX-License-Identifier: Apache-2.0\nmessage: \"unterminated\n",
            "# SPDX-License-Identifier: Apache-2.0\nmessage: 'bad' trailing\n",
        ] {
            assert!(
                parse_builtin_rule_yaml(bad, Path::new("bad.yaml")).is_err(),
                "expected YAML error for:\n{bad}"
            );
        }

        let base =
            std::env::temp_dir().join(format!("uirapia-xtask-yaml-loader-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("rules")).map_err(|e| e.to_string())?;
        assert!(load_builtin_yaml_descriptors(&base).is_err());

        fs::write(base.join("rules/a.yaml"), valid_full).map_err(|e| e.to_string())?;
        check_builtin_yaml_files_fast(&base)?;
        fs::write(base.join("rules/b.yaml"), valid_full).map_err(|e| e.to_string())?;
        let dup_res = load_builtin_yaml_descriptors(&base);
        let _ = fs::remove_dir_all(&base);
        assert!(dup_res.err().is_some_and(|e| e.contains("duplicate")));
        Ok(())
    }

    #[test]
    fn tar_header_finding_tuple_and_single_manifest_verification() -> Result<(), String> {
        let mut tar_buf = Vec::new();
        assert!(write_tar_header(&mut tar_buf, &"a".repeat(101), 0).is_err());
        write_tar_header(&mut tar_buf, "manifest.json", 2)?;
        assert_eq!(tar_buf.len(), 512);

        let oci_tar = write_temp_oci_tar("cfg.json", b"{}")?;
        let tar_len = fs::metadata(&oci_tar).map_err(|e| e.to_string())?.len();
        let _ = fs::remove_file(&oci_tar);
        assert_eq!(tar_len % 512, 0);

        let f_json = parse_json(
            r#"{"path":"dir\\sub\\a.py","rule_id":"R-1","start":{"line":4,"column":2},"cwe":"CWE-78","severity":"HIGH"}"#,
        )?;
        let tup = finding_tuple(&f_json, Some("dir/"));
        assert_eq!(
            tup,
            (
                "sub/a.py".to_string(),
                "R-1".to_string(),
                4,
                2,
                "CWE-78".to_string(),
                "high".to_string()
            )
        );

        let bad_manifest = parse_json(r#"{"expected_findings":[{"file":"a.py"}]}"#)?;
        assert!(manifest_expected_tuples(&bad_manifest).is_err());

        let base =
            std::env::temp_dir().join(format!("uirapia-xtask-manifest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let case_dir = base.join("python/case");
        fs::create_dir_all(&case_dir).map_err(|e| e.to_string())?;
        let m_path = case_dir.join("expected.findings.json");
        fs::write(&m_path, r#"{"scan_mode":"bogus","expected_findings":[]}"#)
            .map_err(|e| e.to_string())?;
        let mut covered = BTreeSet::new();
        assert!(
            verify_single_manifest(&PathBuf::from("uirapia"), &base, &m_path, &[], &mut covered)
                .is_err()
        );

        fs::write(
            &m_path,
            r#"{"must_be_clean_files":["safe.py"],"expected_findings":[{"file":"unsafe.py","rule_id":"R-1","line":4,"column":2,"cwe":"CWE-78","severity":"high"}]}"#,
        )
        .map_err(|e| e.to_string())?;
        assert!(
            verify_single_manifest(&PathBuf::from("uirapia"), &base, &m_path, &[], &mut covered)
                .is_err()
        );

        fs::write(case_dir.join("safe.py"), "ok\n").map_err(|e| e.to_string())?;
        let fs_item = parse_json(
            r#"{"path":"python/case/unsafe.py","rule_id":"R-1","start":{"line":4,"column":2},"cwe":"CWE-78","severity":"HIGH"}"#,
        )?;
        let ok_res = verify_single_manifest(
            &PathBuf::from("uirapia"),
            &base,
            &m_path,
            std::slice::from_ref(&fs_item),
            &mut covered,
        );
        let mismatch_res =
            verify_single_manifest(&PathBuf::from("uirapia"), &base, &m_path, &[], &mut covered);
        let _ = fs::remove_dir_all(&base);
        assert_eq!(ok_res?, 1);
        assert!(mismatch_res.is_err());
        Ok(())
    }
}
