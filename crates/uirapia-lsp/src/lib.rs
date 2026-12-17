// SPDX-License-Identifier: Apache-2.0

//! Built-in Language Server Protocol (`LSP`) engine over `Content-Length` framed `JSON-RPC` 2.0
//! for real-time editor diagnostics.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use serde_json::{Value, json};
use uirapia_core::{
    DEFAULT_MAX_FILE_BYTES, Finding, UirapiaConfig, apply_lsp_utf16_change,
    discover_workspace_root, load_scanned_file, normalize_rel_path,
};

/// Maximum accepted `Content-Length` frame size (`16 MiB`) to prevent OOM on malformed streams.
const MAX_LSP_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// Returns the canonical identifier of the `lsp` subsystem.
pub const fn subsystem_name() -> &'static str {
    "uirapia-lsp"
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn has_windows_drive_prefix(decoded: &str) -> bool {
    decoded.starts_with('/')
        && decoded.get(1..3).is_some_and(|drv| {
            drv.ends_with(':') && drv.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        })
}

/// Converts a `file://` document URI into a decoded local [`PathBuf`].
pub fn file_uri_to_path(uri: &str) -> Option<PathBuf> {
    let rest = uri.trim().strip_prefix("file://")?;
    let normalized_authority = if let Some(after_local) = rest.strip_prefix("localhost/") {
        format!("/{after_local}")
    } else if rest.starts_with('/') {
        rest.to_string()
    } else {
        return None;
    };
    let raw_path = normalized_authority.as_str();
    let mut bytes = Vec::with_capacity(raw_path.len());
    let mut iter = raw_path.as_bytes().iter().copied();
    while let Some(b) = iter.next() {
        if b == b'%' {
            let (Some(hi), Some(lo)) = (iter.next(), iter.next()) else {
                bytes.push(b);
                continue;
            };
            if let (Some(h), Some(l)) = (hex_nibble(hi), hex_nibble(lo)) {
                bytes.push((h << 4) | l);
            } else {
                bytes.extend_from_slice(&[b, hi, lo]);
            }
        } else {
            bytes.push(b);
        }
    }
    let decoded = String::from_utf8(bytes).ok()?;
    if has_windows_drive_prefix(&decoded)
        && let Some(win_path) = decoded.get(1..)
    {
        return Some(PathBuf::from(win_path));
    }
    Some(PathBuf::from(decoded))
}

fn read_lsp_frame<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>, String> {
    const MAX_HEADER_LINE_BYTES: u64 = 8192;
    const MAX_HEADERS: usize = 32;
    const INITIAL_BODY_CAPACITY_BYTES: usize = 64 * 1024;
    let mut content_length: Option<usize> = None;
    let mut saw_header = false;
    let mut header_count = 0usize;
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader
            .take(MAX_HEADER_LINE_BYTES + 1)
            .read_line(&mut line)
            .map_err(|err| format!("failed reading LSP header: {err}"))?;
        if line.len() as u64 > MAX_HEADER_LINE_BYTES {
            return Err("LSP header line exceeds 8 KiB limit".to_string());
        }
        if n == 0 {
            if !saw_header {
                return Ok(None);
            }
            return Err("unexpected EOF while reading LSP headers".to_string());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if !saw_header {
                continue;
            }
            break;
        }
        saw_header = true;
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err("LSP frame exceeded maximum header count".to_string());
        }
        if let Some((name, val)) = trimmed.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            let parsed = val
                .trim()
                .parse::<usize>()
                .map_err(|err| format!("invalid Content-Length `{}`: {err}", val.trim()))?;
            if parsed > MAX_LSP_MESSAGE_BYTES {
                return Err(format!(
                    "LSP Content-Length {parsed} exceeds {MAX_LSP_MESSAGE_BYTES} byte limit"
                ));
            }
            content_length = Some(parsed);
        }
    }

    let len = content_length.ok_or_else(|| "missing LSP Content-Length header".to_string())?;
    let mut body = Vec::with_capacity(len.min(INITIAL_BODY_CAPACITY_BYTES));
    let len_u64 = u64::try_from(len).unwrap_or(u64::MAX);
    let read_bytes = reader
        .take(len_u64)
        .read_to_end(&mut body)
        .map_err(|err| format!("failed reading LSP frame body: {err}"))?;
    if read_bytes != len {
        return Err(format!(
            "failed reading LSP frame body: expected {len} bytes, got {read_bytes}"
        ));
    }
    Ok(Some(body))
}

fn write_lsp_frame<W: Write>(writer: &mut W, payload: &Value) -> Result<(), String> {
    let body = serde_json::to_vec(payload)
        .map_err(|err| format!("failed serializing LSP message: {err}"))?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len())
        .map_err(|err| format!("failed writing LSP frame header: {err}"))?;
    writer
        .write_all(&body)
        .map_err(|err| format!("failed writing LSP frame body: {err}"))?;
    writer
        .flush()
        .map_err(|err| format!("failed flushing LSP output: {err}"))
}

fn finding_to_diagnostic(finding: &Finding, doc_lines: &[&str]) -> Value {
    let start_line = finding.start.line.get().saturating_sub(1);
    let char_offset = finding.start.column.get().saturating_sub(1);
    let start_utf16 = doc_lines.get(start_line).map_or(char_offset, |ln| {
        ln.chars().take(char_offset).map(char::len_utf16).sum()
    });
    let end_line = finding
        .end_line
        .map_or(start_line, |el| el.get().saturating_sub(1))
        .max(start_line);
    let end_utf16 = doc_lines.get(end_line).map_or(start_utf16 + 1, |ln| {
        ln.encode_utf16().count().max(start_utf16 + 1)
    });

    json!({
        "range": {
            "start": { "line": start_line, "character": start_utf16 },
            "end": { "line": end_line, "character": end_utf16 }
        },
        "severity": finding.severity.as_lsp_severity(),
        "code": finding.rule_id,
        "source": "uirapia",
        "message": finding.message
    })
}

fn publish_diagnostics_for_doc<W: Write, F>(
    writer: &mut W,
    uri: &str,
    text: &str,
    scan_text: &F,
) -> Result<(), String>
where
    F: Fn(&Path, &str) -> Vec<Finding>,
{
    let path = file_uri_to_path(uri).unwrap_or_else(|| PathBuf::from(uri));
    let findings = scan_text(&path, text);
    let doc_lines: Vec<&str> = text.lines().collect();
    let diagnostics: Vec<Value> = findings
        .iter()
        .map(|f| finding_to_diagnostic(f, &doc_lines))
        .collect();

    write_publish_diagnostics(writer, uri, &diagnostics)
}

fn write_publish_diagnostics<W: Write>(
    writer: &mut W,
    uri: &str,
    diagnostics: &[Value],
) -> Result<(), String> {
    let notification = json!({
        "jsonrpc": "2.0",
        "method": "textDocument/publishDiagnostics",
        "params": {
            "uri": uri,
            "diagnostics": diagnostics
        }
    });
    write_lsp_frame(writer, &notification)
}

#[derive(Debug, PartialEq, Eq)]
enum ConfinedDocRead {
    Content(String),
    SkippedOversizedOrBinary,
    OutOfScopeOrInvalid,
}

fn resolve_config_root(canonical_file: &Path, matching_root: &Path) -> PathBuf {
    let discovered = discover_workspace_root(canonical_file);
    if discovered.starts_with(matching_root) && discovered.join("uirapia.toml").is_file() {
        return discovered;
    }
    for ancestor in canonical_file.ancestors() {
        if !ancestor.starts_with(matching_root) {
            break;
        }
        if ancestor.join("uirapia.toml").is_file() {
            return ancestor.to_path_buf();
        }
        if ancestor == matching_root {
            break;
        }
    }
    matching_root.to_path_buf()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConfigFileStamp {
    MissingOrInvalid,
    File {
        len: u64,
        modified: Option<SystemTime>,
    },
}

impl ConfigFileStamp {
    fn capture(config_root: &Path) -> Self {
        let cfg_path = config_root.join("uirapia.toml");
        match fs::symlink_metadata(&cfg_path) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => Self::File {
                len: meta.len(),
                modified: meta.modified().ok(),
            },
            _ => Self::MissingOrInvalid,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedLspConfig {
    stamp: ConfigFileStamp,
    max_file_bytes: u64,
}

const MAX_LSP_CONFIG_CACHE_ENTRIES: usize = 64;

struct LspSessionState {
    open_docs: HashMap<String, String>,
    workspace_roots: Vec<PathBuf>,
    roots_from_init: bool,
    config_cache: HashMap<PathBuf, CachedLspConfig>,
    #[cfg(test)]
    config_reloads: usize,
    #[cfg(test)]
    config_hits: usize,
}

impl LspSessionState {
    fn new() -> Self {
        Self {
            open_docs: HashMap::new(),
            workspace_roots: Vec::new(),
            roots_from_init: false,
            config_cache: HashMap::new(),
            #[cfg(test)]
            config_reloads: 0,
            #[cfg(test)]
            config_hits: 0,
        }
    }

    fn cached_max_file_bytes(&mut self, config_root: &Path) -> u64 {
        let stamp = ConfigFileStamp::capture(config_root);
        if let Some(entry) = self.config_cache.get(config_root)
            && entry.stamp == stamp
        {
            #[cfg(test)]
            {
                self.config_hits += 1;
            }
            return entry.max_file_bytes;
        }
        let max_file_bytes = match stamp {
            ConfigFileStamp::MissingOrInvalid => DEFAULT_MAX_FILE_BYTES,
            ConfigFileStamp::File { .. } => UirapiaConfig::load_from_root(config_root)
                .ok()
                .and_then(|cfg| cfg.scan.max_file_bytes)
                .unwrap_or(DEFAULT_MAX_FILE_BYTES),
        };
        if self.config_cache.len() >= MAX_LSP_CONFIG_CACHE_ENTRIES
            && !self.config_cache.contains_key(config_root)
        {
            self.config_cache.clear();
        }
        self.config_cache.insert(
            config_root.to_path_buf(),
            CachedLspConfig {
                stamp,
                max_file_bytes,
            },
        );
        #[cfg(test)]
        {
            self.config_reloads += 1;
        }
        max_file_bytes
    }

    fn push_root_candidate(&mut self, candidate: &Path) {
        if let Ok(canonical) = fs::canonicalize(candidate)
            && canonical.is_dir()
            && !self.workspace_roots.contains(&canonical)
        {
            self.workspace_roots.push(canonical);
        }
    }

    fn configure_roots_from_initialize(&mut self, params: Option<&Value>) {
        let Some(p) = params else {
            return;
        };
        let has_folders = p.get("workspaceFolders").is_some_and(|v| !v.is_null());
        let has_root_uri = p.get("rootUri").is_some_and(|v| !v.is_null());
        let has_root_path = p.get("rootPath").is_some_and(|v| !v.is_null());
        if !(has_folders || has_root_uri || has_root_path) {
            return;
        }

        self.roots_from_init = true;
        self.workspace_roots.clear();
        if let Some(folders) = p.get("workspaceFolders").and_then(Value::as_array) {
            for folder in folders {
                if let Some(uri) = folder.get("uri").and_then(Value::as_str)
                    && let Some(path) = file_uri_to_path(uri)
                {
                    self.push_root_candidate(&path);
                }
            }
        }
        if let Some(uri) = p.get("rootUri").and_then(Value::as_str)
            && let Some(path) = file_uri_to_path(uri)
        {
            self.push_root_candidate(&path);
        }
        if let Some(root_path) = p.get("rootPath").and_then(Value::as_str) {
            self.push_root_candidate(Path::new(root_path));
        }
    }

    fn effective_workspace_roots(&self) -> Vec<PathBuf> {
        if self.roots_from_init {
            return self.workspace_roots.clone();
        }
        env::current_dir()
            .ok()
            .and_then(|cwd| fs::canonicalize(discover_workspace_root(&cwd)).ok())
            .into_iter()
            .collect()
    }

    fn read_confined_document(&mut self, uri: &str) -> ConfinedDocRead {
        let Some(raw_path) = file_uri_to_path(uri) else {
            return ConfinedDocRead::OutOfScopeOrInvalid;
        };
        if !raw_path.is_absolute()
            || raw_path
                .components()
                .any(|comp| matches!(comp, Component::ParentDir))
        {
            return ConfinedDocRead::OutOfScopeOrInvalid;
        }
        let Ok(symlink_meta) = fs::symlink_metadata(&raw_path) else {
            return ConfinedDocRead::OutOfScopeOrInvalid;
        };
        if symlink_meta.file_type().is_symlink() || !symlink_meta.is_file() {
            return ConfinedDocRead::OutOfScopeOrInvalid;
        }
        let Ok(canonical_file) = fs::canonicalize(&raw_path) else {
            return ConfinedDocRead::OutOfScopeOrInvalid;
        };
        let roots = self.effective_workspace_roots();
        let Some(matching_root) = roots.iter().find(|root| canonical_file.starts_with(root)) else {
            return ConfinedDocRead::OutOfScopeOrInvalid;
        };
        if has_symlink_inside_root(matching_root, &raw_path) {
            return ConfinedDocRead::OutOfScopeOrInvalid;
        }
        let Some(rel_path) = normalize_rel_path(matching_root, &canonical_file) else {
            return ConfinedDocRead::OutOfScopeOrInvalid;
        };
        let config_root = resolve_config_root(&canonical_file, matching_root);
        let max_file_bytes = self.cached_max_file_bytes(&config_root);
        match load_scanned_file(matching_root, &canonical_file, rel_path, max_file_bytes) {
            Some(scanned) => ConfinedDocRead::Content(scanned.content),
            None => ConfinedDocRead::SkippedOversizedOrBinary,
        }
    }
}

fn has_symlink_inside_root(canonical_root: &Path, raw_path: &Path) -> bool {
    let mut cur = raw_path.to_path_buf();
    loop {
        if fs::canonicalize(&cur).ok().as_deref() == Some(canonical_root) {
            return false;
        }
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return true;
        };
        if meta.file_type().is_symlink() {
            return true;
        }
        let Some(parent) = cur.parent() else {
            return true;
        };
        cur = parent.to_path_buf();
    }
}

fn parse_lsp_usize(val: Option<&Value>) -> Option<usize> {
    let raw = val?.as_u64()?;
    usize::try_from(raw).ok()
}

fn apply_did_change_content_changes(initial: Option<&str>, changes: &[Value]) -> Option<String> {
    if changes.is_empty() {
        return None;
    }
    let mut working: Option<String> = initial.map(str::to_owned);
    let mut applied_any = false;
    for item in changes {
        let text = item.get("text").and_then(Value::as_str)?;
        match item.get("range") {
            None | Some(Value::Null) => {
                working = Some(text.to_string());
                applied_any = true;
            }
            Some(range_val) => {
                let current = working.as_deref()?;
                let start_line = parse_lsp_usize(range_val.pointer("/start/line"))?;
                let start_char = parse_lsp_usize(range_val.pointer("/start/character"))?;
                let end_line = parse_lsp_usize(range_val.pointer("/end/line"))?;
                let end_char = parse_lsp_usize(range_val.pointer("/end/character"))?;
                let next = apply_lsp_utf16_change(
                    current, start_line, start_char, end_line, end_char, text,
                )?;
                working = Some(next);
                applied_any = true;
            }
        }
    }
    if applied_any { working } else { None }
}

fn handle_text_doc_notification<W: Write, F>(
    writer: &mut W,
    state: &mut LspSessionState,
    method: &str,
    params: Option<&Value>,
    scan_text: &F,
) -> Result<(), String>
where
    F: Fn(&Path, &str) -> Vec<Finding>,
{
    let Some(uri) = params
        .and_then(|p| p.pointer("/textDocument/uri"))
        .and_then(Value::as_str)
    else {
        return Ok(());
    };
    match method {
        "textDocument/didOpen" => {
            if let Some(text) = params
                .and_then(|p| p.pointer("/textDocument/text"))
                .and_then(Value::as_str)
            {
                state.open_docs.insert(uri.to_string(), text.to_string());
                publish_diagnostics_for_doc(writer, uri, text, scan_text)?;
            }
        }
        "textDocument/didChange" => {
            if let Some(changes) = params
                .and_then(|p| p.get("contentChanges"))
                .and_then(Value::as_array)
                && let Some(updated) = apply_did_change_content_changes(
                    state.open_docs.get(uri).map(String::as_str),
                    changes,
                )
            {
                state.open_docs.insert(uri.to_string(), updated.clone());
                publish_diagnostics_for_doc(writer, uri, &updated, scan_text)?;
            }
        }
        "textDocument/didSave" => {
            if let Some(text) = params.and_then(|p| p.get("text")).and_then(Value::as_str) {
                if let Some(cached) = state.open_docs.get_mut(uri) {
                    *cached = text.to_string();
                }
                publish_diagnostics_for_doc(writer, uri, text, scan_text)?;
            } else if let Some(cached) = state.open_docs.get(uri).cloned() {
                publish_diagnostics_for_doc(writer, uri, &cached, scan_text)?;
            } else {
                match state.read_confined_document(uri) {
                    ConfinedDocRead::Content(disk_text) => {
                        publish_diagnostics_for_doc(writer, uri, &disk_text, scan_text)?;
                    }
                    ConfinedDocRead::SkippedOversizedOrBinary => {
                        write_publish_diagnostics(writer, uri, &[])?;
                    }
                    ConfinedDocRead::OutOfScopeOrInvalid => {}
                }
            }
        }
        "textDocument/didClose" => {
            state.open_docs.remove(uri);
            write_publish_diagnostics(writer, uri, &[])?;
        }
        _ => {}
    }
    Ok(())
}

fn handle_lsp_message<W: Write, F>(
    writer: &mut W,
    state: &mut LspSessionState,
    msg: &Value,
    scan_text: &F,
    server_version: &str,
) -> Result<bool, String>
where
    F: Fn(&Path, &str) -> Vec<Finding>,
{
    let id_opt = msg.get("id").cloned();
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        return Ok(false);
    };
    match method {
        "initialize" => {
            state.configure_roots_from_initialize(msg.get("params"));
            if let Some(req_id) = id_opt {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "capabilities": {
                            "textDocumentSync": {
                                "openClose": true,
                                "change": 2,
                                "save": { "includeText": true }
                            }
                        },
                        "serverInfo": { "name": "uirapia", "version": server_version }
                    }
                });
                write_lsp_frame(writer, &resp)?;
            }
        }
        "initialized" => {}
        "textDocument/didOpen"
        | "textDocument/didChange"
        | "textDocument/didSave"
        | "textDocument/didClose" => {
            handle_text_doc_notification(writer, state, method, msg.get("params"), scan_text)?;
        }
        "shutdown" => {
            if let Some(req_id) = id_opt {
                let resp = json!({ "jsonrpc": "2.0", "id": req_id, "result": Value::Null });
                write_lsp_frame(writer, &resp)?;
            }
        }
        "exit" => return Ok(true),
        _ => {
            if let Some(req_id) = id_opt {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32601, "message": format!("Method not found: {method}") }
                });
                write_lsp_frame(writer, &err_resp)?;
            }
        }
    }
    Ok(false)
}

/// Runs the synchronous `Content-Length` framed `LSP` server loop over `reader` and `writer`.
pub fn run_lsp_loop<R: BufRead, W: Write, F>(
    mut reader: R,
    mut writer: W,
    scan_text: F,
    server_version: &str,
) -> Result<(), String>
where
    F: Fn(&Path, &str) -> Vec<Finding>,
{
    let mut state = LspSessionState::new();
    while let Some(frame_bytes) = read_lsp_frame(&mut reader)? {
        let Ok(msg) = serde_json::from_slice::<Value>(&frame_bytes) else {
            let parse_err = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "Parse error" }
            });
            write_lsp_frame(&mut writer, &parse_err)?;
            continue;
        };
        if handle_lsp_message(&mut writer, &mut state, &msg, &scan_text, server_version)? {
            break;
        }
    }
    Ok(())
}

/// Serves the `LSP` server over process `stdin` and `stdout`.
pub fn serve_stdio<F>(scan_text: F, server_version: &str) -> Result<(), String>
where
    F: Fn(&Path, &str) -> Vec<Finding>,
{
    let stdin = io::stdin();
    let stdout = io::stdout();
    run_lsp_loop(stdin.lock(), stdout.lock(), scan_text, server_version)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use uirapia_core::{
        Confidence, CweId, EngineKind, Severity, SourcePosition, compute_fingerprint,
    };

    use super::*;

    fn encode_frame(msg: &Value) -> Vec<u8> {
        let body = serde_json::to_vec(msg).unwrap_or_default();
        let mut out = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
        out.extend_from_slice(&body);
        out
    }

    fn decode_all_frames(raw: &[u8]) -> Vec<Value> {
        let mut reader = Cursor::new(raw);
        let mut frames = Vec::new();
        while let Ok(Some(body)) = read_lsp_frame(&mut reader) {
            if let Ok(val) = serde_json::from_slice::<Value>(&body) {
                frames.push(val);
            }
        }
        frames
    }

    fn build_session_stream() -> Vec<u8> {
        let messages = [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "capabilities": {} }
            }),
            json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": "file:///repo/Dockerfile",
                        "languageId": "dockerfile",
                        "version": 1,
                        "text": "FROM node:20\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": { "uri": "file:///repo/Dockerfile", "version": 2 },
                    "contentChanges": [{ "text": "FROM node:20\nUSER nonroot\n" }]
                }
            }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown" }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ];
        let mut stream = Vec::new();
        for msg in &messages {
            stream.extend(encode_frame(msg));
        }
        stream
    }

    fn mock_scanner(path: &Path, text: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for (idx, line) in text.lines().enumerate() {
            if line.contains("NODE_TLS_REJECT_UNAUTHORIZED=0") {
                out.push(Finding {
                    rule_id: "UIRAPIA-DOCKER-001".to_string(),
                    engine: EngineKind::Iac,
                    severity: Severity::High,
                    confidence: Confidence::High,
                    cwe: CweId::new(295),
                    owasp: None,
                    message: "TLS verification disabled".to_string(),
                    remediation: None,
                    path: path.to_path_buf(),
                    start: SourcePosition::from_1_based(idx + 1, 5),
                    end_line: None,
                    snippet: None,
                    fingerprint: compute_fingerprint("UIRAPIA-DOCKER-001", "Dockerfile", "tls"),
                    legacy_fingerprint: None,
                    reachable: None,
                    epss: None,
                    epss_percentile: None,
                    kev: None,
                    purl: None,
                    vex_status: None,
                });
            }
        }
        out
    }

    #[test]
    fn file_uri_to_path_decodes_percent_encoding_and_unix_paths() {
        assert_eq!(
            file_uri_to_path("file:///workspace/my%20app/src/main.rs"),
            Some(PathBuf::from("/workspace/my app/src/main.rs"))
        );
        assert_eq!(file_uri_to_path("https://example.com/a.rs"), None);
    }

    #[test]
    fn lsp_loop_handles_framing_initialize_diagnostics_and_shutdown_exit() {
        let input = build_session_stream();
        let mut output = Vec::new();
        let res = run_lsp_loop(Cursor::new(input), &mut output, mock_scanner, "0.1.0");
        assert!(res.is_ok());

        let responses = decode_all_frames(&output);
        assert_eq!(responses.len(), 4);

        if let Some(init_resp) = responses.first() {
            assert_eq!(
                init_resp.pointer("/result/capabilities/textDocumentSync"),
                Some(&json!({
                    "openClose": true,
                    "change": 2,
                    "save": { "includeText": true }
                }))
            );
        }

        if let Some(diag_open) = responses.get(1) {
            assert_eq!(
                diag_open.get("method").and_then(Value::as_str),
                Some("textDocument/publishDiagnostics")
            );
            assert_eq!(
                diag_open.pointer("/params/diagnostics/0/range/start/line"),
                Some(&json!(1))
            );
            assert_eq!(
                diag_open.pointer("/params/diagnostics/0/range/start/character"),
                Some(&json!(4))
            );
            assert_eq!(
                diag_open.pointer("/params/diagnostics/0/severity"),
                Some(&json!(1))
            );
            assert_eq!(
                diag_open.pointer("/params/diagnostics/0/code"),
                Some(&json!("UIRAPIA-DOCKER-001"))
            );
            assert_eq!(
                diag_open.pointer("/params/diagnostics/0/source"),
                Some(&json!("uirapia"))
            );
        }

        if let Some(diag_change) = responses.get(2) {
            let empty_len = diag_change
                .pointer("/params/diagnostics")
                .and_then(Value::as_array)
                .map_or(99, Vec::len);
            assert_eq!(empty_len, 0);
        }

        if let Some(shutdown_resp) = responses.get(3) {
            assert_eq!(shutdown_resp.get("id"), Some(&json!(2)));
            assert_eq!(shutdown_resp.get("result"), Some(&Value::Null));
        }
    }

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(label: &str) -> Option<Self> {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "uirapia-lsp-test-{label}-{}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).ok()?;
            Some(Self { path: dir })
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn path_to_file_uri(path: &Path) -> String {
        let raw = path.to_string_lossy().replace('\\', "/");
        if raw.starts_with('/') {
            format!("file://{raw}")
        } else {
            format!("file:///{raw}")
        }
    }

    fn utf16_mock_scanner(path: &Path, text: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for (idx, line) in text.lines().enumerate() {
            if let Some(byte_idx) = line.find("NODE_TLS_REJECT_UNAUTHORIZED=0") {
                let char_col = line.get(..byte_idx).map_or(0, |s| s.chars().count()) + 1;
                out.push(Finding {
                    rule_id: "UIRAPIA-DOCKER-001".to_string(),
                    engine: EngineKind::Iac,
                    severity: Severity::High,
                    confidence: Confidence::High,
                    cwe: CweId::new(295),
                    owasp: None,
                    message: "TLS verification disabled".to_string(),
                    remediation: None,
                    path: path.to_path_buf(),
                    start: SourcePosition::from_1_based(idx + 1, char_col),
                    end_line: None,
                    snippet: None,
                    fingerprint: compute_fingerprint("UIRAPIA-DOCKER-001", "Dockerfile", "tls"),
                    legacy_fingerprint: None,
                    reachable: None,
                    epss: None,
                    epss_percentile: None,
                    kev: None,
                    purl: None,
                    vex_status: None,
                });
            }
        }
        out
    }

    #[test]
    fn lsp_didsave_republishes_utf16_diagnostics_from_text_and_cache() {
        let Some(ws) = TestTempDir::new("ws-cache") else {
            return;
        };
        let root_uri = path_to_file_uri(&ws.path);
        let virtual_uri = path_to_file_uri(&ws.path.join("virtual.Dockerfile"));
        let messages = [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "rootUri": root_uri, "capabilities": {} }
            }),
            json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": virtual_uri,
                        "languageId": "dockerfile",
                        "version": 1,
                        "text": "FROM node:20\nUSER nonroot\n"
                    }
                }
            }),
            // didSave WITH params.text containing non-BMP '🦀' (2 UTF-16 code units!)
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didSave",
                "params": {
                    "textDocument": { "uri": virtual_uri },
                    "text": "FROM node:20\n# 🦀 NODE_TLS_REJECT_UNAUTHORIZED=0\n"
                }
            }),
            // didSave WITHOUT params.text -> uses cached text updated by previous didSave
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didSave",
                "params": { "textDocument": { "uri": virtual_uri } }
            }),
            // didChange then didSave WITHOUT params.text -> uses updated cached text
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": { "uri": virtual_uri, "version": 2 },
                    "contentChanges": [{ "text": "FROM node:20\nUSER safe\n" }]
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didSave",
                "params": { "textDocument": { "uri": virtual_uri } }
            }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown" }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ];

        let mut stream = Vec::new();
        for msg in &messages {
            stream.extend(encode_frame(msg));
        }
        let mut output = Vec::new();
        assert!(
            run_lsp_loop(
                Cursor::new(stream),
                &mut output,
                utf16_mock_scanner,
                "0.2.1"
            )
            .is_ok()
        );

        let responses = decode_all_frames(&output);
        assert_eq!(responses.len(), 7);
        // "# 🦀 " -> '#' (1) + ' ' (1) + '🦀' (2 UTF-16 units) + ' ' (1) = 5
        assert_eq!(
            responses
                .get(2)
                .and_then(|v| v.pointer("/params/diagnostics/0/range/start/character")),
            Some(&json!(5))
        );
        assert_eq!(
            responses
                .get(3)
                .and_then(|v| v.pointer("/params/diagnostics/0/range/start/character")),
            Some(&json!(5))
        );
        assert_eq!(
            responses
                .get(5)
                .and_then(|v| v.pointer("/params/diagnostics"))
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0)
        );
        assert_eq!(responses.get(6).and_then(|v| v.get("id")), Some(&json!(2)));
    }

    #[test]
    fn lsp_didsave_reads_confined_disk_file_and_blocks_escapes_and_symlinks() {
        let Some(ws) = TestTempDir::new("ws-disk") else {
            return;
        };
        let Some(outside) = TestTempDir::new("outside-disk") else {
            return;
        };
        let disk_file = ws.path.join("saved.Dockerfile");
        let outside_file = outside.path.join("secret.Dockerfile");
        assert!(
            std::fs::write(
                &disk_file,
                "FROM alpine\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n"
            )
            .is_ok()
        );
        assert!(
            std::fs::write(
                &outside_file,
                "FROM alpine\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n"
            )
            .is_ok()
        );
        #[cfg(unix)]
        let symlink_file = {
            let link = ws.path.join("escape.Dockerfile");
            let _ = std::os::unix::fs::symlink(&outside_file, &link);
            link
        };

        let root_uri = path_to_file_uri(&ws.path);
        let disk_uri = path_to_file_uri(&disk_file);
        let outside_uri = path_to_file_uri(&outside_file);

        let mut messages = vec![
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "rootUri": root_uri, "capabilities": {} }
            }),
            json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didSave",
                "params": { "textDocument": { "uri": disk_uri } }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didSave",
                "params": { "textDocument": { "uri": outside_uri } }
            }),
        ];
        #[cfg(unix)]
        messages.push(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didSave",
            "params": { "textDocument": { "uri": path_to_file_uri(&symlink_file) } }
        }));
        messages.push(json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown" }));
        messages.push(json!({ "jsonrpc": "2.0", "method": "exit" }));

        let mut stream = Vec::new();
        for msg in &messages {
            stream.extend(encode_frame(msg));
        }
        let mut output = Vec::new();
        assert!(
            run_lsp_loop(
                Cursor::new(stream),
                &mut output,
                utf16_mock_scanner,
                "0.2.1"
            )
            .is_ok()
        );

        let responses = decode_all_frames(&output);
        // [0] initialize, [1] disk_uri publishDiagnostics, [2] shutdown
        assert_eq!(responses.len(), 3);
        assert_eq!(
            responses
                .get(1)
                .and_then(|v| v.pointer("/params/uri"))
                .and_then(Value::as_str),
            Some(disk_uri.as_str())
        );
        assert_eq!(
            responses
                .get(1)
                .and_then(|v| v.pointer("/params/diagnostics"))
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(1)
        );
        assert_eq!(responses.get(2).and_then(|v| v.get("id")), Some(&json!(2)));
    }

    #[test]
    fn lsp_frame_reader_avoids_eager_alloc_on_truncated_large_length_and_preserves_framing() {
        let mut truncated = Cursor::new(b"Content-Length: 16777216\r\n\r\n{\"jsonrpc\":\"2.0\"}");
        let err = read_lsp_frame(&mut truncated);
        assert!(err.is_err());

        let first = json!({ "jsonrpc": "2.0", "id": 1, "method": "shutdown" });
        let second = json!({ "jsonrpc": "2.0", "method": "exit" });
        let mut two = encode_frame(&first);
        two.extend(encode_frame(&second));
        let mut reader = Cursor::new(two);
        let decoded_first = read_lsp_frame(&mut reader)
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        let decoded_second = read_lsp_frame(&mut reader)
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok());
        assert_eq!(decoded_first.as_ref(), Some(&first));
        assert_eq!(decoded_second.as_ref(), Some(&second));
        assert!(read_lsp_frame(&mut reader).is_ok_and(|f| f.is_none()));
    }

    fn run_didsave_session(root_uri: &str, target_uri: &str) -> Vec<Value> {
        let mut stream = Vec::new();
        for msg in [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "rootUri": root_uri, "capabilities": {} }
            }),
            json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didSave",
                "params": { "textDocument": { "uri": target_uri } }
            }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown" }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ] {
            stream.extend(encode_frame(&msg));
        }
        let mut output = Vec::new();
        assert!(
            run_lsp_loop(
                Cursor::new(stream),
                &mut output,
                utf16_mock_scanner,
                "0.3.0"
            )
            .is_ok()
        );
        decode_all_frames(&output)
    }

    #[test]
    fn lsp_didsave_uses_subworkspace_config_and_clears_stale_diagnostics_when_oversized() {
        let Some(ws) = TestTempDir::new("ws-sub-oversize") else {
            return;
        };
        let root_cfg = ws.path.join("uirapia.toml");
        let sub_dir = ws.path.join("packages").join("sub");
        assert!(std::fs::create_dir_all(&sub_dir).is_ok());
        assert!(std::fs::write(&root_cfg, "[scan]\nmax_file_bytes = 8192\n").is_ok());
        assert!(
            std::fs::write(
                sub_dir.join("uirapia.toml"),
                "[scan]\nmax_file_bytes = 128\n"
            )
            .is_ok()
        );
        let target_file = sub_dir.join("Dockerfile");
        assert!(
            std::fs::write(
                &target_file,
                "FROM alpine\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n"
            )
            .is_ok()
        );

        let root_uri = path_to_file_uri(&ws.path);
        let target_uri = path_to_file_uri(&target_file);

        // Step 1: initial confined didSave triggers finding under sub-workspace 128-byte cap.
        let res1 = run_didsave_session(&root_uri, &target_uri);
        assert_eq!(res1.len(), 3);
        assert_eq!(
            res1.get(1)
                .and_then(|v| v.pointer("/params/diagnostics"))
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(1)
        );

        // Step 2: file grows past sub-workspace 128-byte cap -> didSave clears stale diagnostics.
        let oversized = format!(
            "FROM alpine\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n# {}\n",
            "x".repeat(200)
        );
        assert!(std::fs::write(&target_file, oversized).is_ok());

        let res2 = run_didsave_session(&root_uri, &target_uri);
        assert_eq!(res2.len(), 3);
        assert_eq!(
            res2.get(1)
                .and_then(|v| v.pointer("/params/uri"))
                .and_then(Value::as_str),
            Some(target_uri.as_str())
        );
        assert_eq!(
            res2.get(1)
                .and_then(|v| v.pointer("/params/diagnostics"))
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0)
        );
    }

    fn run_utf16_lsp_messages(messages: &[Value]) -> Vec<Value> {
        let mut stream = Vec::new();
        for msg in messages {
            stream.extend(encode_frame(msg));
        }
        let mut output = Vec::new();
        assert!(
            run_lsp_loop(
                Cursor::new(stream),
                &mut output,
                utf16_mock_scanner,
                "0.2.1"
            )
            .is_ok()
        );
        decode_all_frames(&output)
    }

    fn ranged_change(sl: i64, sc: i64, el: i64, ec: i64, text: &str) -> Value {
        json!({
            "range": {
                "start": { "line": sl, "character": sc },
                "end": { "line": el, "character": ec }
            },
            "text": text
        })
    }

    #[test]
    fn lsp_didchange_applies_sequential_ranged_utf16_edits_across_emoji_and_crlf() {
        let uri = "file:///repo/Dockerfile";
        let messages = [
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "capabilities": {} } }),
            json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": uri,
                        "languageId": "dockerfile",
                        "version": 1,
                        "text": "FROM node:20\r\n# 🦀 safe\r\nUSER nonroot\r\n"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": { "uri": uri, "version": 2 },
                    "contentChanges": [
                        ranged_change(1, 5, 1, 9, "ENV NODE_TLS_REJECT_UNAUTHORIZED=0"),
                        ranged_change(0, 10, 0, 12, "22")
                    ]
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didSave",
                "params": { "textDocument": { "uri": uri } }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": { "uri": uri, "version": 3 },
                    "contentChanges": [ranged_change(1, 5, 1, 39, "ok")]
                }
            }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown" }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ];

        let responses = run_utf16_lsp_messages(&messages);
        // [0] init, [1] didOpen (0), [2] didChange (1 at 1:9), [3] didSave (1 at 1:9), [4] didChange (0), [5] shutdown
        assert_eq!(responses.len(), 6);
        assert_eq!(
            responses
                .get(1)
                .and_then(|v| v.pointer("/params/diagnostics"))
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0)
        );
        assert_eq!(
            responses
                .get(2)
                .and_then(|v| v.pointer("/params/diagnostics/0/range/start/line")),
            Some(&json!(1))
        );
        assert_eq!(
            responses
                .get(2)
                .and_then(|v| v.pointer("/params/diagnostics/0/range/start/character")),
            Some(&json!(9))
        );
        assert_eq!(
            responses
                .get(3)
                .and_then(|v| v.pointer("/params/diagnostics/0/range/start/character")),
            Some(&json!(9))
        );
        assert_eq!(
            responses
                .get(4)
                .and_then(|v| v.pointer("/params/diagnostics"))
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0)
        );
        assert_eq!(responses.get(5).and_then(|v| v.get("id")), Some(&json!(2)));
    }

    #[test]
    fn lsp_didchange_supports_mixed_edits_and_ignores_invalid_or_unopened_ranged_events() {
        let opened_uri = "file:///repo/Dockerfile";
        let unopened_uri = "file:///repo/unopened.Dockerfile";
        let messages = [
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "capabilities": {} } }),
            json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
            // Unopened ranged edit must be ignored safely.
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": { "uri": unopened_uri, "version": 1 },
                    "contentChanges": [ranged_change(0, 0, 0, 0, "ENV NODE_TLS_REJECT_UNAUTHORIZED=0\n")]
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": opened_uri,
                        "languageId": "dockerfile",
                        "version": 1,
                        "text": "FROM node:20\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n"
                    }
                }
            }),
            // Inverted range & negative coords must be ignored without overwriting open_docs.
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": { "uri": opened_uri, "version": 2 },
                    "contentChanges": [ranged_change(3, 0, 1, 0, "PARTIAL_SAFE_FRAGMENT")]
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": { "uri": opened_uri, "version": 3 },
                    "contentChanges": [ranged_change(-1, 0, 0, 1, "PARTIAL_SAFE_FRAGMENT")]
                }
            }),
            // didSave without text proves original open_docs content survived intact.
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didSave",
                "params": { "textDocument": { "uri": opened_uri } }
            }),
            // Mixed full replacement + ranged edit in a single didChange event.
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": { "uri": opened_uri, "version": 4 },
                    "contentChanges": [
                        { "range": Value::Null, "text": "FROM node:20\n# 🦀 safe\n" },
                        ranged_change(1, 5, 1, 9, "ENV NODE_TLS_REJECT_UNAUTHORIZED=0")
                    ]
                }
            }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown" }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ];

        let responses = run_utf16_lsp_messages(&messages);
        // [0] init, [1] didOpen (1 at 1:4), [2] didSave (still 1 at 1:4), [3] mixed didChange (1 at 1:9), [4] shutdown
        assert_eq!(responses.len(), 5);
        assert_eq!(
            responses
                .get(1)
                .and_then(|v| v.pointer("/params/diagnostics/0/range/start/character")),
            Some(&json!(4))
        );
        assert_eq!(
            responses
                .get(2)
                .and_then(|v| v.pointer("/params/diagnostics/0/range/start/character")),
            Some(&json!(4))
        );
        assert_eq!(
            responses
                .get(3)
                .and_then(|v| v.pointer("/params/diagnostics/0/range/start/character")),
            Some(&json!(9))
        );
        assert_eq!(responses.get(4).and_then(|v| v.get("id")), Some(&json!(2)));
    }

    #[test]
    fn lsp_frame_reader_enforces_header_and_body_limits_and_skips_blank_lines() {
        let max_val_len = 8192 - "X-Pad: ".len() - 2;
        let max_hdr = format!(
            "X-Pad: {}\r\nContent-Length: 2\r\n\r\n{{}}",
            "a".repeat(max_val_len)
        );
        let mut ok_reader = Cursor::new(format!("\r\n\r\n{max_hdr}").into_bytes());
        assert_eq!(
            read_lsp_frame(&mut ok_reader).ok().flatten().as_deref(),
            Some(b"{}".as_slice())
        );

        let over_hdr = format!(
            "X-Pad: {}\r\nContent-Length: 2\r\n\r\n{{}}",
            "a".repeat(max_val_len + 1)
        );
        assert!(read_lsp_frame(&mut Cursor::new(over_hdr.into_bytes())).is_err());

        let mut ok_32 = String::new();
        for _ in 0..31 {
            ok_32.push_str("X-H: 1\r\n");
        }
        ok_32.push_str("Content-Length: 2\r\n\r\n{}");
        assert!(read_lsp_frame(&mut Cursor::new(ok_32.into_bytes())).is_ok_and(|f| f.is_some()));

        let mut too_many = String::from("X-Extra: 1\r\n");
        for _ in 0..31 {
            too_many.push_str("X-H: 1\r\n");
        }
        too_many.push_str("Content-Length: 2\r\n\r\n{}");
        assert!(read_lsp_frame(&mut Cursor::new(too_many.into_bytes())).is_err());

        let over_len = b"Content-Length: 16777217\r\n\r\n{}";
        assert!(read_lsp_frame(&mut Cursor::new(over_len)).is_err());
    }

    #[test]
    fn lsp_resolve_config_root_handles_submodules_and_never_escapes_matching_root() {
        let Some(ws) = TestTempDir::new("ws-cfg-root") else {
            return;
        };
        let outer = ws.path.canonicalize().unwrap_or_else(|_| ws.path.clone());
        assert!(
            std::fs::write(outer.join("uirapia.toml"), "[scan]\nmax_file_bytes = 999\n").is_ok()
        );

        let repo_root = outer.join("super");
        let sub_dir = repo_root.join("vendor").join("submod");
        assert!(std::fs::create_dir_all(repo_root.join(".git")).is_ok());
        assert!(std::fs::create_dir_all(&sub_dir).is_ok());
        assert!(
            std::fs::write(
                repo_root.join("uirapia.toml"),
                "[scan]\nmax_file_bytes = 2048\n"
            )
            .is_ok()
        );
        assert!(
            std::fs::write(sub_dir.join(".git"), "gitdir: ../../.git/modules/submod\n").is_ok()
        );
        let sub_file = sub_dir.join("app.py");
        assert!(std::fs::write(&sub_file, "x = 1\n").is_ok());
        assert_eq!(resolve_config_root(&sub_file, &repo_root), repo_root);

        let plain_root = outer.join("plain");
        assert!(std::fs::create_dir_all(plain_root.join(".git")).is_ok());
        assert!(std::fs::create_dir_all(plain_root.join("sub")).is_ok());
        let plain_file = plain_root.join("sub").join("app.py");
        assert!(std::fs::write(&plain_file, "x = 1\n").is_ok());
        assert_eq!(resolve_config_root(&plain_file, &plain_root), plain_root);
    }

    #[test]
    fn lsp_session_caches_config_rejects_dir_uri_and_clears_open_docs_on_didclose() {
        let Some(ws) = TestTempDir::new("ws-state-mutants") else {
            return;
        };
        let root = ws.path.canonicalize().unwrap_or_else(|_| ws.path.clone());
        let cfg_path = root.join("uirapia.toml");
        assert!(std::fs::write(&cfg_path, "[scan]\nmax_file_bytes = 128\n").is_ok());
        let doc = root.join("saved.Dockerfile");
        let safe = "FROM node:20\nUSER nonroot\n";
        assert!(std::fs::write(&doc, safe).is_ok());

        let mut state = LspSessionState::new();
        state.configure_roots_from_initialize(Some(&json!({
            "rootUri": path_to_file_uri(&root)
        })));
        let doc_uri = path_to_file_uri(&doc);
        assert!(matches!(
            state.read_confined_document(&doc_uri),
            ConfinedDocRead::Content(_)
        ));
        assert!(matches!(
            state.read_confined_document(&doc_uri),
            ConfinedDocRead::Content(_)
        ));
        assert_eq!((state.config_reloads, state.config_hits), (1, 1));

        assert!(std::fs::write(&cfg_path, "[scan]\nmax_file_bytes = 10\n").is_ok());
        assert_eq!(
            state.read_confined_document(&doc_uri),
            ConfinedDocRead::SkippedOversizedOrBinary
        );
        assert_eq!(state.config_reloads, 2);

        let dir_uri = path_to_file_uri(&root);
        assert_eq!(
            state.read_confined_document(&dir_uri),
            ConfinedDocRead::OutOfScopeOrInvalid
        );

        let stream = [
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "rootUri": path_to_file_uri(&root), "capabilities": {} } }),
            json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
            json!({ "jsonrpc": "2.0", "method": "textDocument/didOpen", "params": { "textDocument": { "uri": doc_uri, "languageId": "dockerfile", "version": 1, "text": "FROM node:20\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n" } } }),
            json!({ "jsonrpc": "2.0", "method": "textDocument/didClose", "params": { "textDocument": { "uri": doc_uri } } }),
            json!({ "jsonrpc": "2.0", "method": "textDocument/didSave", "params": { "textDocument": { "uri": doc_uri } } }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown" }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ];
        assert!(std::fs::remove_file(&cfg_path).is_ok());
        let mut raw = Vec::new();
        for msg in &stream {
            raw.extend(encode_frame(msg));
        }
        let mut out = Vec::new();
        assert!(run_lsp_loop(Cursor::new(raw), &mut out, utf16_mock_scanner, "0.3.0").is_ok());
        let responses = decode_all_frames(&out);
        assert_eq!(responses.len(), 5);
        assert_eq!(
            responses
                .get(3)
                .and_then(|v| v.pointer("/params/diagnostics"))
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0)
        );
    }
}
