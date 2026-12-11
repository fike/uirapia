// SPDX-License-Identifier: Apache-2.0

//! Built-in Language Server Protocol (`LSP`) engine over `Content-Length` framed `JSON-RPC` 2.0
//! for real-time editor diagnostics.

use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use uirapia_core::Finding;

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
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .map_err(|err| format!("failed reading LSP frame body: {err}"))?;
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

fn handle_text_doc_notification<W: Write, F>(
    writer: &mut W,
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
                publish_diagnostics_for_doc(writer, uri, text, scan_text)?;
            }
        }
        "textDocument/didChange" => {
            if let Some(text) = params
                .and_then(|p| p.get("contentChanges"))
                .and_then(Value::as_array)
                .and_then(|arr| arr.last())
                .and_then(|item| item.get("text"))
                .and_then(Value::as_str)
            {
                publish_diagnostics_for_doc(writer, uri, text, scan_text)?;
            }
        }
        "textDocument/didClose" => {
            let clear = json!({
                "jsonrpc": "2.0",
                "method": "textDocument/publishDiagnostics",
                "params": { "uri": uri, "diagnostics": [] }
            });
            write_lsp_frame(writer, &clear)?;
        }
        _ => {}
    }
    Ok(())
}

fn handle_lsp_message<W: Write, F>(
    writer: &mut W,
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
            if let Some(req_id) = id_opt {
                let resp = json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "capabilities": { "textDocumentSync": 1 },
                        "serverInfo": { "name": "uirapia", "version": server_version }
                    }
                });
                write_lsp_frame(writer, &resp)?;
            }
        }
        "initialized" => {}
        "textDocument/didOpen" | "textDocument/didChange" | "textDocument/didClose" => {
            handle_text_doc_notification(writer, method, msg.get("params"), scan_text)?;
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
        if handle_lsp_message(&mut writer, &msg, &scan_text, server_version)? {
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
                    reachable: None,
                    epss: None,
                    epss_percentile: None,
                    kev: None,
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
                Some(&json!(1))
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
}
