// SPDX-License-Identifier: Apache-2.0

//! Built-in Language Server Protocol (`LSP` 3.17) engine over `Content-Length` framed
//! `JSON-RPC` 2.0 for real-time editor diagnostics.

use std::collections::{BTreeSet, HashMap};
use std::env;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use serde_json::{Map, Value, json};
use uirapia_core::{
    CoreError, DEFAULT_MAX_FILE_BYTES, Finding, UirapiaConfig, apply_lsp_utf16_change,
    discover_workspace_root, ensure_no_symlink_between, is_path_excluded, load_scanned_file,
    normalize_rel_path, read_bounded_regular_file, sanitize_metadata_field, sanitize_terminal_text,
};

/// Maximum accepted `Content-Length` frame size (`16 MiB`) to prevent OOM on malformed streams.
const MAX_LSP_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of concurrently cached open editor buffers.
const MAX_OPEN_DOCS: usize = 512;
/// Maximum cumulative byte size retained across all open editor buffers (`64 MiB`).
const MAX_OPEN_DOCS_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Maximum number of incremental `contentChanges` entries accepted in a single `didChange`.
const MAX_CONTENT_CHANGES_PER_EVENT: usize = 1_024;
/// Maximum number of cached workspace `uirapia.toml` size entries.
const MAX_LSP_CONFIG_CACHE_ENTRIES: usize = 64;
/// Maximum size of `uirapia.toml` hashed for same-tick invalidation (`256 KiB`).
const MAX_CONFIG_HASH_BYTES: u64 = 256 * 1024;

/// Maximum number of cached hover entries retained per open document.
const MAX_CACHED_HOVER_DIAGNOSTICS_PER_DOC: usize = 512;
/// Maximum number of overlapping diagnostic sections rendered in a single `textDocument/hover`.
const MAX_HOVER_SECTIONS: usize = 8;
/// Maximum number of attack-chain summary lines rendered inside a single hover section.
const MAX_HOVER_CHAINS: usize = 4;

const RULES_DOCS_URL: &str = "https://fike.github.io/uirapia/docs/reference/rules.html";

/// Output returned by a context-aware `LSP` document scanner callback.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct LspScanOutput {
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
}

impl LspScanOutput {
    /// Creates an [`LspScanOutput`] with findings and no warnings.
    #[must_use]
    pub const fn new(findings: Vec<Finding>) -> Self {
        Self {
            findings,
            warnings: Vec::new(),
        }
    }

    /// Creates an [`LspScanOutput`] carrying findings alongside diagnostic warnings destined for
    /// `window/logMessage`.
    #[must_use]
    pub const fn with_warnings(findings: Vec<Finding>, warnings: Vec<String>) -> Self {
        Self { findings, warnings }
    }
}

/// Process exit outcome produced by the `LSP` 3.17 `shutdown`/`exit` lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LspExitStatus {
    /// `exit` arrived after a `shutdown` request (exit code `0`), or input closed cleanly.
    Clean,
    /// `exit` arrived before any `shutdown` request (exit code `1` per LSP 3.17 §3.1).
    PrematureExit,
}

impl LspExitStatus {
    /// Returns the LSP 3.17 process exit code (`0` clean, `1` premature exit).
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Clean => 0,
            Self::PrematureExit => 1,
        }
    }
}

/// Returns the canonical identifier of the `lsp` subsystem.
#[must_use]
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
///
/// Matches `file://` and `localhost/` case-insensitively, strips `?query` and `#fragment`
/// suffixes, preserves truncated `%X` tails, and rejects raw or percent-encoded NUL bytes.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_lsp::file_uri_to_path;
///
/// assert_eq!(
///     file_uri_to_path("file:///workspace/app.py"),
///     Some(PathBuf::from("/workspace/app.py"))
/// );
/// assert_eq!(file_uri_to_path("https://example.com"), None);
/// ```
#[must_use]
pub fn file_uri_to_path(uri: &str) -> Option<PathBuf> {
    let trimmed = uri.trim();
    if !trimmed
        .get(..7)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("file://"))
    {
        return None;
    }
    let rest = trimmed.get(7..)?;
    let without_qf = rest.split(['?', '#']).next()?;
    let normalized_authority = if without_qf
        .get(..10)
        .is_some_and(|auth| auth.eq_ignore_ascii_case("localhost/"))
    {
        format!("/{}", without_qf.get(10..).unwrap_or(""))
    } else if without_qf.starts_with('/') {
        without_qf.to_string()
    } else {
        return None;
    };
    let mut bytes = Vec::with_capacity(normalized_authority.len());
    let mut iter = normalized_authority.as_bytes().iter().copied();
    while let Some(b) = iter.next() {
        if b == 0 {
            return None;
        }
        if b == b'%' {
            let Some(hi) = iter.next() else {
                bytes.push(b);
                break;
            };
            let Some(lo) = iter.next() else {
                bytes.push(b);
                bytes.push(hi);
                break;
            };
            if let (Some(h), Some(l)) = (hex_nibble(hi), hex_nibble(lo)) {
                let decoded_byte = (h << 4) | l;
                if decoded_byte == 0 {
                    return None;
                }
                bytes.push(decoded_byte);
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
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(format!(
                    "conflicting duplicate LSP Content-Length headers ({prev} vs {parsed})"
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

fn build_diagnostic_message(finding: &Finding) -> String {
    use std::fmt::Write as _;

    let sev_label = finding.severity.as_str().to_ascii_uppercase();
    let clean_msg = sanitize_terminal_text(&finding.message);
    let mut out = format!("[{sev_label}] {clean_msg}");
    if let Some(cwe) = finding.cwe {
        let cwe_str = cwe.to_string();
        if !clean_msg.contains(&cwe_str) {
            let _ = write!(out, " ({cwe_str})");
        }
    }
    if let Some(vex) = finding.vex_status.as_deref() {
        let clean_vex = sanitize_terminal_text(vex);
        if !clean_vex.is_empty() {
            let _ = write!(out, " [vex: {clean_vex}]");
        }
    }
    match (finding.ssvc_decision, finding.bod_26_04_sla) {
        (Some(decision), Some(sla)) => {
            let _ = write!(
                out,
                " [ssvc: {} | SLA: {}]",
                decision.as_cli_label(),
                sla.as_str()
            );
        }
        (Some(decision), None) => {
            let _ = write!(out, " [ssvc: {}]", decision.as_cli_label());
        }
        (None, Some(sla)) => {
            let _ = write!(out, " [SLA: {}]", sla.as_str());
        }
        (None, None) => {}
    }
    if let Some(chain) = finding.attack_chains.first() {
        let clean_pat = sanitize_terminal_text(&chain.pattern_id);
        if !clean_pat.is_empty() {
            let _ = write!(out, " [chain: {clean_pat} -> {}]", chain.effective_priority);
        }
    }
    if let Some(rem) = finding.remediation.as_deref() {
        let clean_rem = sanitize_terminal_text(rem);
        if !clean_rem.is_empty() {
            let _ = write!(out, "\nRemediation: {clean_rem}");
        }
    }
    out
}

fn build_diagnostic_data(finding: &Finding) -> Value {
    let mut data = Map::new();
    data.insert("fingerprint".to_string(), json!(finding.fingerprint));
    data.insert("severity".to_string(), json!(finding.severity.as_str()));
    data.insert("confidence".to_string(), json!(finding.confidence));
    data.insert("engine".to_string(), json!(finding.engine));
    if let Some(cwe) = finding.cwe {
        data.insert("cwe".to_string(), json!(cwe.to_string()));
    }
    if let Some(owasp) = &finding.owasp {
        data.insert("owasp".to_string(), json!(sanitize_terminal_text(owasp)));
    }
    if let Some(rem) = &finding.remediation {
        data.insert(
            "remediation".to_string(),
            json!(sanitize_terminal_text(rem)),
        );
    }
    if let Some(vex) = &finding.vex_status {
        data.insert("vex_status".to_string(), json!(sanitize_terminal_text(vex)));
    }
    if let Some(prov) = &finding.vex_provenance {
        let clean_prov = sanitize_terminal_text(prov);
        if !clean_prov.is_empty() {
            data.insert("vex_provenance".to_string(), json!(clean_prov));
        }
    }
    if let Some(purl) = &finding.purl {
        data.insert("purl".to_string(), json!(sanitize_terminal_text(purl)));
    }
    if let Some(vuln_id) = &finding.vuln_id {
        let clean_vid = sanitize_terminal_text(vuln_id);
        if !clean_vid.is_empty() {
            data.insert("vuln_id".to_string(), json!(clean_vid));
        }
    }
    if let Some(reachable) = finding.reachable {
        data.insert("reachable".to_string(), json!(reachable));
    }
    if let Some(kev) = finding.kev {
        data.insert("kev".to_string(), json!(kev));
    }
    if let Some(epss) = finding.epss {
        data.insert("epss".to_string(), json!(epss));
    }
    if let Some(epss_pct) = finding.epss_percentile {
        data.insert("epss_percentile".to_string(), json!(epss_pct));
    }
    if let Some(ssvc) = finding.ssvc {
        data.insert("ssvc".to_string(), json!(ssvc));
    }
    if let Some(decision) = finding.ssvc_decision {
        data.insert("ssvc_decision".to_string(), json!(decision));
    }
    if let Some(sla) = finding.bod_26_04_sla {
        data.insert("bod_26_04_sla".to_string(), json!(sla));
    }
    if !finding.attack_chains.is_empty() {
        let chains: Vec<Value> = finding
            .attack_chains
            .iter()
            .map(|c| {
                let related: Vec<Value> = c
                    .related_fingerprints
                    .iter()
                    .map(|fp| json!(sanitize_terminal_text(fp)))
                    .collect();
                json!({
                    "attack_chain_id": sanitize_terminal_text(&c.attack_chain_id),
                    "pattern_id": sanitize_terminal_text(&c.pattern_id),
                    "effective_priority": c.effective_priority,
                    "role": c.role,
                    "chain_steps": c.chain_steps,
                    "related_fingerprints": related
                })
            })
            .collect();
        data.insert("attack_chains".to_string(), Value::Array(chains));
    }
    Value::Object(data)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Utf16Range {
    start_line: usize,
    start_char: usize,
    end_line: usize,
    end_char: usize,
}

impl Utf16Range {
    fn contains(&self, line: usize, character: usize) -> bool {
        let pos = (line, character);
        pos >= (self.start_line, self.start_char) && pos < (self.end_line, self.end_char)
    }

    fn to_json(self) -> Value {
        json!({
            "start": { "line": self.start_line, "character": self.start_char },
            "end": { "line": self.end_line, "character": self.end_char }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedHoverDiagnostic {
    range: Utf16Range,
    markdown: String,
}

fn finding_utf16_range(finding: &Finding, doc_lines: &[&str]) -> Utf16Range {
    let start_line = finding.start.line.get().saturating_sub(1);
    let char_offset = finding.start.column.get().saturating_sub(1);
    let start_char = doc_lines.get(start_line).map_or(char_offset, |ln| {
        ln.chars().take(char_offset).map(char::len_utf16).sum()
    });
    let raw_end_line = finding
        .end_line
        .map_or(start_line, |el| el.get().saturating_sub(1))
        .max(start_line);
    let end_line = if doc_lines.is_empty() {
        raw_end_line
    } else {
        raw_end_line
            .min(doc_lines.len().saturating_sub(1))
            .max(start_line)
    };
    let end_char = if end_line == start_line {
        doc_lines.get(end_line).map_or(start_char + 1, |ln| {
            ln.encode_utf16().count().max(start_char + 1)
        })
    } else {
        doc_lines
            .get(end_line)
            .map_or(0, |ln| ln.encode_utf16().count())
    };
    Utf16Range {
        start_line,
        start_char,
        end_line,
        end_char,
    }
}

fn escape_hover_markdown(raw: &str) -> String {
    sanitize_metadata_field(raw)
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn append_hover_ssvc_line(out: &mut String, finding: &Finding) {
    use std::fmt::Write as _;

    match (finding.ssvc_decision, finding.bod_26_04_sla) {
        (Some(decision), Some(sla)) => {
            let _ = writeln!(
                out,
                "- **SSVC v2.1:** `{}` | **BOD 26-04 SLA:** {}",
                decision.as_cli_label(),
                sla.as_str()
            );
        }
        (Some(decision), None) => {
            let _ = writeln!(out, "- **SSVC v2.1:** `{}`", decision.as_cli_label());
        }
        (None, Some(sla)) => {
            let _ = writeln!(out, "- **BOD 26-04 SLA:** {}", sla.as_str());
        }
        (None, None) => {}
    }
}

fn append_hover_sca_and_vex_lines(out: &mut String, finding: &Finding) {
    use std::fmt::Write as _;

    let mut ctx_parts: Vec<String> = Vec::new();
    if let Some(vid) = finding.vuln_id.as_deref() {
        let clean = escape_hover_markdown(vid);
        if !clean.is_empty() {
            ctx_parts.push(format!("**Advisory:** `{clean}`"));
        }
    }
    if let Some(purl) = finding.purl.as_deref() {
        let clean = escape_hover_markdown(purl);
        if !clean.is_empty() {
            ctx_parts.push(format!("**Package:** `{clean}`"));
        }
    }
    if let Some(reachable) = finding.reachable {
        let label = if reachable {
            "direct"
        } else {
            "not directly imported"
        };
        ctx_parts.push(format!("**Reachable:** {label}"));
    }
    if let Some(kev) = finding.kev {
        ctx_parts.push(format!("**KEV:** {}", if kev { "yes" } else { "no" }));
    }
    if let Some(epss) = finding.epss {
        if let Some(pct) = finding.epss_percentile {
            ctx_parts.push(format!(
                "**EPSS:** {:.1}% (p{:.1})",
                epss * 100.0,
                pct * 100.0
            ));
        } else {
            ctx_parts.push(format!("**EPSS:** {:.1}%", epss * 100.0));
        }
    }
    if !ctx_parts.is_empty() {
        let _ = writeln!(out, "- {}", ctx_parts.join(" | "));
    }
    if let Some(vex) = finding.vex_status.as_deref() {
        let clean_vex = escape_hover_markdown(vex);
        if !clean_vex.is_empty() {
            if let Some(prov) = finding.vex_provenance.as_deref() {
                let clean_prov = escape_hover_markdown(prov);
                if clean_prov.is_empty() {
                    let _ = writeln!(out, "- **VEX:** `{clean_vex}`");
                } else {
                    let _ = writeln!(out, "- **VEX:** `{clean_vex}` (`{clean_prov}`)");
                }
            } else {
                let _ = writeln!(out, "- **VEX:** `{clean_vex}`");
            }
        }
    }
}

fn build_hover_markdown(finding: &Finding) -> String {
    use std::fmt::Write as _;

    let sev_label = finding.severity.as_str().to_ascii_uppercase();
    let rule_id = escape_hover_markdown(&finding.rule_id);
    let msg = escape_hover_markdown(&finding.message);
    let mut out = format!("### [{sev_label}] {rule_id} — {msg}\n");

    if let Some(cwe) = finding.cwe {
        let num = cwe.number();
        let _ = writeln!(
            out,
            "- **CWE:** [CWE-{num}](https://cwe.mitre.org/data/definitions/{num}.html)"
        );
    }
    if let Some(owasp) = finding.owasp.as_deref() {
        let clean_owasp = escape_hover_markdown(owasp);
        if !clean_owasp.is_empty() {
            let _ = writeln!(out, "- **OWASP:** {clean_owasp}");
        }
    }
    append_hover_ssvc_line(&mut out, finding);
    append_hover_sca_and_vex_lines(&mut out, finding);
    for chain in finding.attack_chains.iter().take(MAX_HOVER_CHAINS) {
        let pat = escape_hover_markdown(&chain.pattern_id);
        let role = chain.role.as_str();
        let _ = writeln!(
            out,
            "- **Attack Chain:** `{pat}` -> `{}` ({role}, {} steps)",
            chain.effective_priority, chain.chain_steps
        );
    }
    if let Some(rem) = finding.remediation.as_deref() {
        let clean_rem = escape_hover_markdown(rem);
        if !clean_rem.is_empty() {
            let _ = write!(out, "\n**Remediation:** {clean_rem}");
        }
    }
    out.trim_end().to_string()
}

fn build_cached_hovers(findings: &[Finding], text: &str) -> Vec<CachedHoverDiagnostic> {
    let doc_lines: Vec<&str> = text.lines().collect();
    findings
        .iter()
        .take(MAX_CACHED_HOVER_DIAGNOSTICS_PER_DOC)
        .map(|f| CachedHoverDiagnostic {
            range: finding_utf16_range(f, &doc_lines),
            markdown: build_hover_markdown(f),
        })
        .collect()
}

fn finding_to_diagnostic(finding: &Finding, doc_lines: &[&str]) -> Value {
    let range = finding_utf16_range(finding, doc_lines);
    let href = finding.cwe.map_or_else(
        || RULES_DOCS_URL.to_string(),
        |cwe| {
            format!(
                "https://cwe.mitre.org/data/definitions/{}.html",
                cwe.number()
            )
        },
    );

    json!({
        "range": range.to_json(),
        "severity": finding.severity.as_lsp_severity(),
        "code": sanitize_terminal_text(&finding.rule_id),
        "codeDescription": { "href": href },
        "source": "uirapia",
        "message": build_diagnostic_message(finding),
        "data": build_diagnostic_data(finding)
    })
}

fn findings_to_diagnostics(findings: &[Finding], text: &str) -> Vec<Value> {
    let doc_lines: Vec<&str> = text.lines().collect();
    findings
        .iter()
        .map(|f| finding_to_diagnostic(f, &doc_lines))
        .collect()
}

fn write_publish_diagnostics<W: Write>(
    writer: &mut W,
    uri: &str,
    diagnostics: &[Value],
) -> Result<(), String> {
    write_lsp_frame(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "diagnostics": diagnostics
            }
        }),
    )
}

fn write_log_message<W: Write>(writer: &mut W, msg_type: u8, message: &str) -> Result<(), String> {
    write_lsp_frame(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "method": "window/logMessage",
            "params": {
                "type": msg_type,
                "message": sanitize_terminal_text(message)
            }
        }),
    )
}

fn sync_root_warnings<W: Write>(
    writer: &mut W,
    emitted_warnings: &mut HashMap<PathBuf, Vec<String>>,
    matching_root: &Path,
    warnings: Vec<String>,
) -> Result<(), String> {
    if warnings.is_empty() {
        emitted_warnings.remove(matching_root);
        return Ok(());
    }
    if emitted_warnings.get(matching_root) == Some(&warnings) {
        return Ok(());
    }
    for msg in &warnings {
        write_log_message(writer, 2, msg)?;
    }
    emitted_warnings.insert(matching_root.to_path_buf(), warnings);
    Ok(())
}

fn is_workspace_policy_path(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && matches!(
            name,
            "uirapia.toml" | ".uirapia-baseline.json" | ".uirapia-advisories.json"
        )
    {
        return true;
    }
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
}

fn fnv1a_bytes(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConfigFileStamp {
    MissingOrInvalid,
    File {
        len: u64,
        modified: Option<SystemTime>,
        #[cfg(unix)]
        dev: u64,
        #[cfg(unix)]
        ino: u64,
        #[cfg(unix)]
        ctime: i64,
        #[cfg(unix)]
        ctime_nsec: i64,
        content_hash: Option<u64>,
    },
}

impl ConfigFileStamp {
    fn capture(config_root: &Path) -> Self {
        let cfg_path = config_root.join("uirapia.toml");
        match fs::symlink_metadata(&cfg_path) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {
                let len = meta.len();
                let content_hash = if len <= MAX_CONFIG_HASH_BYTES {
                    match read_bounded_regular_file(&cfg_path, MAX_CONFIG_HASH_BYTES, true) {
                        Ok(bytes) => Some(fnv1a_bytes(&bytes)),
                        Err(CoreError::SymlinkRejected(_) | CoreError::PathPolicy(_)) => {
                            return Self::MissingOrInvalid;
                        }
                        Err(_) => None,
                    }
                } else {
                    None
                };
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    Self::File {
                        len,
                        modified: meta.modified().ok(),
                        dev: meta.dev(),
                        ino: meta.ino(),
                        ctime: meta.ctime(),
                        ctime_nsec: meta.ctime_nsec(),
                        content_hash,
                    }
                }
                #[cfg(not(unix))]
                {
                    Self::File {
                        len,
                        modified: meta.modified().ok(),
                        content_hash,
                    }
                }
            }
            _ => Self::MissingOrInvalid,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedLspConfig {
    stamp: ConfigFileStamp,
    max_file_bytes: u64,
    exclude: Vec<String>,
}

#[derive(Debug)]
struct OpenDocEntry {
    text: String,
    matching_root: PathBuf,
    resolved_path: PathBuf,
    cached_hovers: Vec<CachedHoverDiagnostic>,
    last_used_tick: u64,
}

#[derive(Debug)]
enum ConfinedDocRead {
    Content {
        matching_root: PathBuf,
        resolved_path: PathBuf,
        text: String,
    },
    SkippedOversized {
        matching_root: PathBuf,
        rel_path: PathBuf,
        file_bytes: u64,
        max_file_bytes: u64,
    },
    SkippedBinaryOrExcluded,
    OutOfScopeOrInvalid,
}

fn has_config_entry(dir: &Path) -> bool {
    !matches!(
        fs::symlink_metadata(dir.join("uirapia.toml")),
        Err(ref err) if err.kind() == std::io::ErrorKind::NotFound
    )
}

fn resolve_config_root(canonical_file: &Path, matching_root: &Path) -> PathBuf {
    let discovered = discover_workspace_root(canonical_file);
    if discovered.starts_with(matching_root) && has_config_entry(&discovered) {
        return discovered;
    }
    for ancestor in canonical_file
        .parent()
        .into_iter()
        .flat_map(Path::ancestors)
    {
        if !ancestor.starts_with(matching_root) {
            break;
        }
        if has_config_entry(ancestor) {
            return ancestor.to_path_buf();
        }
        if ancestor == matching_root {
            break;
        }
    }
    matching_root.to_path_buf()
}

fn find_deepest_existing_with_tail(raw_path: &Path) -> Option<(PathBuf, Vec<std::ffi::OsString>)> {
    let mut tail_rev = Vec::new();
    let mut cursor = raw_path;
    loop {
        if cursor.exists() || fs::symlink_metadata(cursor).is_ok() {
            return Some((cursor.to_path_buf(), tail_rev.into_iter().rev().collect()));
        }
        let name = cursor.file_name()?;
        tail_rev.push(name.to_os_string());
        cursor = cursor.parent()?;
    }
}

struct LspSessionState {
    open_docs: HashMap<String, OpenDocEntry>,
    open_docs_bytes: usize,
    doc_clock: u64,
    workspace_roots: Vec<PathBuf>,
    roots_from_init: bool,
    config_cache: HashMap<PathBuf, CachedLspConfig>,
    emitted_warnings: HashMap<PathBuf, Vec<String>>,
    initialized: bool,
    shutdown_requested: bool,
    #[cfg(test)]
    config_reloads: usize,
    #[cfg(test)]
    config_hits: usize,
}

impl LspSessionState {
    fn new() -> Self {
        Self {
            open_docs: HashMap::new(),
            open_docs_bytes: 0,
            doc_clock: 0,
            workspace_roots: Vec::new(),
            roots_from_init: false,
            config_cache: HashMap::new(),
            emitted_warnings: HashMap::new(),
            initialized: false,
            shutdown_requested: false,
            #[cfg(test)]
            config_reloads: 0,
            #[cfg(test)]
            config_hits: 0,
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.doc_clock = self.doc_clock.wrapping_add(1);
        self.doc_clock
    }

    fn upsert_open_doc(
        &mut self,
        uri: String,
        matching_root: PathBuf,
        resolved_path: PathBuf,
        text: String,
        cached_hovers: Vec<CachedHoverDiagnostic>,
    ) -> bool {
        let new_len = text.len();
        if new_len > MAX_LSP_MESSAGE_BYTES || new_len > MAX_OPEN_DOCS_TOTAL_BYTES {
            return false;
        }
        if let Some(prev) = self.open_docs.remove(&uri) {
            self.open_docs_bytes = self.open_docs_bytes.saturating_sub(prev.text.len());
        }
        while self.open_docs.len() >= MAX_OPEN_DOCS
            || self.open_docs_bytes.saturating_add(new_len) > MAX_OPEN_DOCS_TOTAL_BYTES
        {
            let Some(lru_uri) = self
                .open_docs
                .iter()
                .min_by_key(|(_, entry)| entry.last_used_tick)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            if let Some(evicted) = self.open_docs.remove(&lru_uri) {
                self.open_docs_bytes = self.open_docs_bytes.saturating_sub(evicted.text.len());
            }
        }
        let tick = self.next_tick();
        self.open_docs_bytes = self.open_docs_bytes.saturating_add(new_len);
        self.open_docs.insert(
            uri,
            OpenDocEntry {
                text,
                matching_root,
                resolved_path,
                cached_hovers,
                last_used_tick: tick,
            },
        );
        true
    }

    fn remove_open_doc(&mut self, uri: &str) {
        if let Some(removed) = self.open_docs.remove(uri) {
            self.open_docs_bytes = self.open_docs_bytes.saturating_sub(removed.text.len());
        }
    }

    fn cached_scan_policy(&mut self, config_root: &Path) -> (u64, Vec<String>) {
        let stamp = ConfigFileStamp::capture(config_root);
        if let Some(entry) = self.config_cache.get(config_root)
            && entry.stamp == stamp
        {
            #[cfg(test)]
            {
                self.config_hits += 1;
            }
            return (entry.max_file_bytes, entry.exclude.clone());
        }
        let (max_file_bytes, exclude) = match stamp {
            ConfigFileStamp::MissingOrInvalid => (DEFAULT_MAX_FILE_BYTES, Vec::new()),
            ConfigFileStamp::File { .. } => {
                UirapiaConfig::load_from_root(config_root).ok().map_or_else(
                    || (DEFAULT_MAX_FILE_BYTES, Vec::new()),
                    |cfg| {
                        (
                            cfg.scan.max_file_bytes.unwrap_or(DEFAULT_MAX_FILE_BYTES),
                            cfg.scan.exclude,
                        )
                    },
                )
            }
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
                exclude: exclude.clone(),
            },
        );
        #[cfg(test)]
        {
            self.config_reloads += 1;
        }
        (max_file_bytes, exclude)
    }

    #[cfg(test)]
    fn cached_max_file_bytes(&mut self, config_root: &Path) -> u64 {
        self.cached_scan_policy(config_root).0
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

    fn resolve_confined_doc_target(&self, uri: &str) -> Option<(PathBuf, PathBuf)> {
        let raw_path = file_uri_to_path(uri)?;
        if !raw_path.is_absolute()
            || raw_path
                .components()
                .any(|comp| matches!(comp, Component::ParentDir))
        {
            return None;
        }
        let (deepest_existing, tail) = find_deepest_existing_with_tail(&raw_path)?;
        if tail.is_empty() {
            let meta = fs::symlink_metadata(&raw_path).ok()?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return None;
            }
        }
        let mut resolved_path = fs::canonicalize(&deepest_existing).ok()?;
        for seg in &tail {
            resolved_path.push(seg);
        }
        let roots = self.effective_workspace_roots();
        if let Some(matching_root) = roots.iter().find(|root| resolved_path.starts_with(root)) {
            if ensure_no_symlink_between(matching_root, &deepest_existing, false).is_err() {
                return None;
            }
            return Some((matching_root.clone(), resolved_path));
        }
        None
    }

    fn resolve_open_target(&self, uri: &str) -> Option<(PathBuf, PathBuf)> {
        if let Some(confined) = self.resolve_confined_doc_target(uri) {
            return Some(confined);
        }
        if self.roots_from_init {
            return None;
        }
        let raw_path = file_uri_to_path(uri)?;
        if !raw_path.is_absolute()
            || raw_path
                .components()
                .any(|comp| matches!(comp, Component::ParentDir))
            || raw_path.exists()
            || fs::symlink_metadata(&raw_path).is_ok()
            || raw_path
                .parent()
                .is_some_and(|p| p.exists() || fs::symlink_metadata(p).is_ok())
        {
            return None;
        }
        Some((raw_path.clone(), raw_path))
    }

    fn resolve_confined_policy_root(&self, uri: &str) -> Option<PathBuf> {
        let raw_path = file_uri_to_path(uri)?;
        if !raw_path.is_absolute()
            || raw_path
                .components()
                .any(|comp| matches!(comp, Component::ParentDir))
            || !is_workspace_policy_path(&raw_path)
        {
            return None;
        }
        let (deepest_existing, tail) = find_deepest_existing_with_tail(&raw_path)?;
        let mut resolved = fs::canonicalize(&deepest_existing).ok()?;
        for seg in &tail {
            resolved.push(seg);
        }
        let roots = self.effective_workspace_roots();
        let matching_root = roots.iter().find(|root| resolved.starts_with(root))?;
        if ensure_no_symlink_between(matching_root, &deepest_existing, false).is_err() {
            return None;
        }
        Some(matching_root.clone())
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
        let Some(matching_root) = roots
            .iter()
            .find(|root| canonical_file.starts_with(root))
            .cloned()
        else {
            return ConfinedDocRead::OutOfScopeOrInvalid;
        };
        if ensure_no_symlink_between(&matching_root, &raw_path, false).is_err() {
            return ConfinedDocRead::OutOfScopeOrInvalid;
        }
        let Some(rel_path) = normalize_rel_path(&matching_root, &canonical_file) else {
            return ConfinedDocRead::OutOfScopeOrInvalid;
        };
        let config_root = resolve_config_root(&canonical_file, &matching_root);
        let config_rel_path =
            normalize_rel_path(&config_root, &canonical_file).unwrap_or_else(|| rel_path.clone());
        let (max_file_bytes, exclude) = self.cached_scan_policy(&config_root);
        if is_path_excluded(&config_rel_path, &exclude) {
            return ConfinedDocRead::SkippedBinaryOrExcluded;
        }
        let file_bytes = symlink_meta.len();
        if file_bytes > max_file_bytes {
            return ConfinedDocRead::SkippedOversized {
                matching_root,
                rel_path: config_rel_path,
                file_bytes,
                max_file_bytes,
            };
        }
        match load_scanned_file(&matching_root, &canonical_file, rel_path, max_file_bytes) {
            Some(scanned) => ConfinedDocRead::Content {
                matching_root,
                resolved_path: canonical_file,
                text: scanned.content,
            },
            None => ConfinedDocRead::SkippedBinaryOrExcluded,
        }
    }
}

fn parse_lsp_usize(val: Option<&Value>) -> Option<usize> {
    let raw = val?.as_u64()?;
    usize::try_from(raw).ok()
}

enum DidChangeResult {
    Updated(String),
    Ignored,
    TooManyChanges(usize),
    Oversized,
}

fn apply_did_change_content_changes(initial: Option<&str>, changes: &[Value]) -> DidChangeResult {
    if changes.is_empty() {
        return DidChangeResult::Ignored;
    }
    if changes.len() > MAX_CONTENT_CHANGES_PER_EVENT {
        return DidChangeResult::TooManyChanges(changes.len());
    }
    let mut working: Option<String> = initial.map(str::to_owned);
    let mut applied_any = false;
    for item in changes {
        let Some(text) = item.get("text").and_then(Value::as_str) else {
            return DidChangeResult::Ignored;
        };
        if text.len() > MAX_LSP_MESSAGE_BYTES {
            return DidChangeResult::Oversized;
        }
        match item.get("range") {
            None | Some(Value::Null) => {
                working = Some(text.to_string());
                applied_any = true;
            }
            Some(range_val) => {
                let Some(current) = working.as_deref() else {
                    return DidChangeResult::Ignored;
                };
                let (Some(start_line), Some(start_char), Some(end_line), Some(end_char)) = (
                    parse_lsp_usize(range_val.pointer("/start/line")),
                    parse_lsp_usize(range_val.pointer("/start/character")),
                    parse_lsp_usize(range_val.pointer("/end/line")),
                    parse_lsp_usize(range_val.pointer("/end/character")),
                ) else {
                    return DidChangeResult::Ignored;
                };
                let Some(next) = apply_lsp_utf16_change(
                    current, start_line, start_char, end_line, end_char, text,
                ) else {
                    return DidChangeResult::Ignored;
                };
                if next.len() > MAX_LSP_MESSAGE_BYTES {
                    return DidChangeResult::Oversized;
                }
                working = Some(next);
                applied_any = true;
            }
        }
    }
    match working {
        Some(text) if applied_any => DidChangeResult::Updated(text),
        _ => DidChangeResult::Ignored,
    }
}

fn republish_open_docs_for_root<W: Write, F>(
    writer: &mut W,
    state: &mut LspSessionState,
    target_root: &Path,
    skip_uri: Option<&str>,
    scan_doc: &F,
) -> Result<(), String>
where
    F: Fn(&Path, &Path, &str) -> LspScanOutput,
{
    let mut uris: Vec<String> = state
        .open_docs
        .iter()
        .filter(|(doc_uri, entry)| {
            entry.matching_root == target_root && Some(doc_uri.as_str()) != skip_uri
        })
        .map(|(doc_uri, _)| doc_uri.clone())
        .collect();
    uris.sort();
    for doc_uri in uris {
        let Some((diags, warnings)) = state.open_docs.get_mut(&doc_uri).map(|entry| {
            let output = scan_doc(&entry.matching_root, &entry.resolved_path, &entry.text);
            entry.cached_hovers = build_cached_hovers(&output.findings, &entry.text);
            (
                findings_to_diagnostics(&output.findings, &entry.text),
                output.warnings,
            )
        }) else {
            continue;
        };
        write_publish_diagnostics(writer, &doc_uri, &diags)?;
        sync_root_warnings(writer, &mut state.emitted_warnings, target_root, warnings)?;
    }
    Ok(())
}

fn handle_did_open<W: Write, F>(
    writer: &mut W,
    state: &mut LspSessionState,
    uri: &str,
    params: Option<&Value>,
    scan_doc: &F,
) -> Result<(), String>
where
    F: Fn(&Path, &Path, &str) -> LspScanOutput,
{
    let Some(text) = params
        .and_then(|p| p.pointer("/textDocument/text"))
        .and_then(Value::as_str)
    else {
        return Ok(());
    };
    let Some((matching_root, resolved_path)) = state.resolve_open_target(uri) else {
        return Ok(());
    };
    if text.len() > MAX_LSP_MESSAGE_BYTES {
        write_log_message(
            writer,
            2,
            &format!("uirapia lsp: ignoring oversized document `{uri}`"),
        )?;
        return Ok(());
    }
    let output = scan_doc(&matching_root, &resolved_path, text);
    let diagnostics = findings_to_diagnostics(&output.findings, text);
    let cached_hovers = build_cached_hovers(&output.findings, text);
    let _ = state.upsert_open_doc(
        uri.to_string(),
        matching_root.clone(),
        resolved_path,
        text.to_string(),
        cached_hovers,
    );
    write_publish_diagnostics(writer, uri, &diagnostics)?;
    sync_root_warnings(
        writer,
        &mut state.emitted_warnings,
        &matching_root,
        output.warnings,
    )
}

fn handle_did_change<W: Write, F>(
    writer: &mut W,
    state: &mut LspSessionState,
    uri: &str,
    params: Option<&Value>,
    scan_doc: &F,
) -> Result<(), String>
where
    F: Fn(&Path, &Path, &str) -> LspScanOutput,
{
    let Some(changes) = params
        .and_then(|p| p.get("contentChanges"))
        .and_then(Value::as_array)
    else {
        return Ok(());
    };
    let target = if let Some(entry) = state.open_docs.get(uri) {
        (entry.matching_root.clone(), entry.resolved_path.clone())
    } else {
        let Some(resolved) = state.resolve_open_target(uri) else {
            return Ok(());
        };
        resolved
    };
    let result = apply_did_change_content_changes(
        state.open_docs.get(uri).map(|e| e.text.as_str()),
        changes,
    );
    let updated = match result {
        DidChangeResult::Updated(text) => text,
        DidChangeResult::Ignored => return Ok(()),
        DidChangeResult::TooManyChanges(count) => {
            return write_log_message(
                writer,
                2,
                &format!(
                    "uirapia lsp: ignored didChange for `{uri}` ({count} edits exceeds limit {MAX_CONTENT_CHANGES_PER_EVENT})"
                ),
            );
        }
        DidChangeResult::Oversized => {
            return write_log_message(
                writer,
                2,
                &format!(
                    "uirapia lsp: ignored didChange for `{uri}` (buffer exceeds {MAX_LSP_MESSAGE_BYTES} byte limit)"
                ),
            );
        }
    };
    let (matching_root, resolved_path) = target;
    let output = scan_doc(&matching_root, &resolved_path, &updated);
    let diagnostics = findings_to_diagnostics(&output.findings, &updated);
    let cached_hovers = build_cached_hovers(&output.findings, &updated);
    let _ = state.upsert_open_doc(
        uri.to_string(),
        matching_root.clone(),
        resolved_path,
        updated,
        cached_hovers,
    );
    write_publish_diagnostics(writer, uri, &diagnostics)?;
    sync_root_warnings(
        writer,
        &mut state.emitted_warnings,
        &matching_root,
        output.warnings,
    )
}

fn handle_did_save_from_disk<W: Write, F>(
    writer: &mut W,
    state: &mut LspSessionState,
    uri: &str,
    scan_doc: &F,
) -> Result<Option<PathBuf>, String>
where
    F: Fn(&Path, &Path, &str) -> LspScanOutput,
{
    match state.read_confined_document(uri) {
        ConfinedDocRead::Content {
            matching_root,
            resolved_path,
            text,
        } => {
            let output = scan_doc(&matching_root, &resolved_path, &text);
            let diagnostics = findings_to_diagnostics(&output.findings, &text);
            let is_policy = is_workspace_policy_path(&resolved_path);
            write_publish_diagnostics(writer, uri, &diagnostics)?;
            sync_root_warnings(
                writer,
                &mut state.emitted_warnings,
                &matching_root,
                output.warnings,
            )?;
            Ok(is_policy.then_some(matching_root))
        }
        ConfinedDocRead::SkippedOversized {
            matching_root,
            rel_path,
            file_bytes,
            max_file_bytes,
        } => {
            write_publish_diagnostics(writer, uri, &[])?;
            let clean_path = sanitize_terminal_text(&rel_path.to_string_lossy().replace('\\', "/"));
            let warning = format!(
                "uirapia lsp: skipped `{clean_path}` (file size {file_bytes} bytes exceeds [scan].max_file_bytes = {max_file_bytes})"
            );
            sync_root_warnings(
                writer,
                &mut state.emitted_warnings,
                &matching_root,
                vec![warning],
            )?;
            Ok(None)
        }
        ConfinedDocRead::SkippedBinaryOrExcluded => {
            write_publish_diagnostics(writer, uri, &[])?;
            Ok(None)
        }
        ConfinedDocRead::OutOfScopeOrInvalid => Ok(None),
    }
}

fn handle_did_save<W: Write, F>(
    writer: &mut W,
    state: &mut LspSessionState,
    uri: &str,
    params: Option<&Value>,
    scan_doc: &F,
) -> Result<(), String>
where
    F: Fn(&Path, &Path, &str) -> LspScanOutput,
{
    let policy_root = if let Some(text) = params.and_then(|p| p.get("text")).and_then(Value::as_str)
    {
        if text.len() > MAX_LSP_MESSAGE_BYTES {
            write_log_message(
                writer,
                2,
                &format!("uirapia lsp: ignoring oversized didSave text for `{uri}`"),
            )?;
            return Ok(());
        }
        let target = if let Some(entry) = state.open_docs.get(uri) {
            (
                entry.matching_root.clone(),
                entry.resolved_path.clone(),
                true,
            )
        } else {
            let Some((root, path)) = state.resolve_open_target(uri) else {
                return Ok(());
            };
            (root, path, false)
        };
        let (matching_root, resolved_path, was_open) = target;
        let output = scan_doc(&matching_root, &resolved_path, text);
        let diagnostics = findings_to_diagnostics(&output.findings, text);
        let cached_hovers = build_cached_hovers(&output.findings, text);
        let is_policy = is_workspace_policy_path(&resolved_path);
        if was_open {
            let _ = state.upsert_open_doc(
                uri.to_string(),
                matching_root.clone(),
                resolved_path,
                text.to_string(),
                cached_hovers,
            );
        }
        write_publish_diagnostics(writer, uri, &diagnostics)?;
        sync_root_warnings(
            writer,
            &mut state.emitted_warnings,
            &matching_root,
            output.warnings,
        )?;
        is_policy.then_some(matching_root)
    } else if state.open_docs.contains_key(uri) {
        let Some((matching_root, is_policy, diagnostics, warnings)) =
            state.open_docs.get_mut(uri).map(|entry| {
                let output = scan_doc(&entry.matching_root, &entry.resolved_path, &entry.text);
                entry.cached_hovers = build_cached_hovers(&output.findings, &entry.text);
                (
                    entry.matching_root.clone(),
                    is_workspace_policy_path(&entry.resolved_path),
                    findings_to_diagnostics(&output.findings, &entry.text),
                    output.warnings,
                )
            })
        else {
            return Ok(());
        };
        write_publish_diagnostics(writer, uri, &diagnostics)?;
        sync_root_warnings(
            writer,
            &mut state.emitted_warnings,
            &matching_root,
            warnings,
        )?;
        is_policy.then_some(matching_root)
    } else {
        handle_did_save_from_disk(writer, state, uri, scan_doc)?
    };

    if let Some(root) = policy_root {
        republish_open_docs_for_root(writer, state, &root, Some(uri), scan_doc)?;
    }
    Ok(())
}

fn handle_change_workspace_folders<W: Write>(
    writer: &mut W,
    state: &mut LspSessionState,
    params: Option<&Value>,
) -> Result<(), String> {
    let Some(event) = params.and_then(|p| p.get("event")) else {
        return Ok(());
    };
    let mut removed_roots = Vec::new();
    if let Some(removed) = event.get("removed").and_then(Value::as_array) {
        for folder in removed {
            if let Some(uri) = folder.get("uri").and_then(Value::as_str)
                && let Some(raw_path) = file_uri_to_path(uri)
            {
                let canon = fs::canonicalize(&raw_path).unwrap_or(raw_path);
                removed_roots.push(canon);
            }
        }
    }
    if !removed_roots.is_empty() {
        state.roots_from_init = true;
        state
            .workspace_roots
            .retain(|root| !removed_roots.contains(root));
        for rem in &removed_roots {
            state.config_cache.remove(rem);
            state.emitted_warnings.remove(rem);
        }
    }
    if let Some(added) = event.get("added").and_then(Value::as_array) {
        state.roots_from_init = true;
        for folder in added {
            if let Some(uri) = folder.get("uri").and_then(Value::as_str)
                && let Some(path) = file_uri_to_path(uri)
            {
                state.push_root_candidate(&path);
            }
        }
    }
    if !removed_roots.is_empty() {
        let mut stale_uris: Vec<String> = state
            .open_docs
            .iter()
            .filter(|(_, entry)| !state.workspace_roots.contains(&entry.matching_root))
            .map(|(uri, _)| uri.clone())
            .collect();
        stale_uris.sort();
        for uri in stale_uris {
            state.remove_open_doc(&uri);
            write_publish_diagnostics(writer, &uri, &[])?;
        }
    }
    Ok(())
}

fn handle_change_watched_files<W: Write, F>(
    writer: &mut W,
    state: &mut LspSessionState,
    params: Option<&Value>,
    scan_doc: &F,
) -> Result<(), String>
where
    F: Fn(&Path, &Path, &str) -> LspScanOutput,
{
    let Some(changes) = params
        .and_then(|p| p.get("changes"))
        .and_then(Value::as_array)
    else {
        return Ok(());
    };
    let mut dirty_roots = BTreeSet::new();
    for change in changes {
        if let Some(uri) = change.get("uri").and_then(Value::as_str)
            && let Some(root) = state.resolve_confined_policy_root(uri)
        {
            dirty_roots.insert(root);
        }
    }
    for root in dirty_roots {
        republish_open_docs_for_root(writer, state, &root, None, scan_doc)?;
    }
    Ok(())
}

fn write_error_response<W: Write>(
    writer: &mut W,
    id: &Value,
    code: i64,
    message: &str,
) -> Result<(), String> {
    write_lsp_frame(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message }
        }),
    )
}

fn write_initialize_response<W: Write>(
    writer: &mut W,
    req_id: &Value,
    server_version: &str,
) -> Result<(), String> {
    write_lsp_frame(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "capabilities": {
                    "textDocumentSync": {
                        "openClose": true,
                        "change": 2,
                        "save": { "includeText": true }
                    },
                    "hoverProvider": true,
                    "workspace": {
                        "workspaceFolders": {
                            "supported": true,
                            "changeNotifications": true
                        }
                    }
                },
                "serverInfo": { "name": "uirapia", "version": server_version }
            }
        }),
    )
}

fn handle_hover<W: Write>(
    writer: &mut W,
    state: &LspSessionState,
    req_id: &Value,
    params: Option<&Value>,
) -> Result<(), String> {
    let Some(uri) = params
        .and_then(|p| p.pointer("/textDocument/uri"))
        .and_then(Value::as_str)
    else {
        return write_error_response(
            writer,
            req_id,
            -32602,
            "Invalid params: missing textDocument.uri or position",
        );
    };
    let (Some(line), Some(character)) = (
        parse_lsp_usize(params.and_then(|p| p.pointer("/position/line"))),
        parse_lsp_usize(params.and_then(|p| p.pointer("/position/character"))),
    ) else {
        return write_error_response(
            writer,
            req_id,
            -32602,
            "Invalid params: missing textDocument.uri or position",
        );
    };

    let Some(entry) = state.open_docs.get(uri) else {
        return write_lsp_frame(
            writer,
            &json!({ "jsonrpc": "2.0", "id": req_id, "result": Value::Null }),
        );
    };
    let matches: Vec<&CachedHoverDiagnostic> = entry
        .cached_hovers
        .iter()
        .filter(|h| h.range.contains(line, character))
        .collect();
    let Some(first) = matches.first() else {
        return write_lsp_frame(
            writer,
            &json!({ "jsonrpc": "2.0", "id": req_id, "result": Value::Null }),
        );
    };

    let mut sections: Vec<&str> = matches
        .iter()
        .take(MAX_HOVER_SECTIONS)
        .map(|h| h.markdown.as_str())
        .collect();
    let extra_note: Option<String> = (matches.len() > MAX_HOVER_SECTIONS).then(|| {
        format!(
            "_...and {} more finding(s) at this position._",
            matches.len() - MAX_HOVER_SECTIONS
        )
    });
    if let Some(note) = extra_note.as_deref() {
        sections.push(note);
    }
    let markdown = sections.join("\n\n---\n\n");
    write_lsp_frame(
        writer,
        &json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "contents": {
                    "kind": "markdown",
                    "value": markdown
                },
                "range": first.range.to_json()
            }
        }),
    )
}

fn dispatch_text_document_notification<W: Write, F>(
    writer: &mut W,
    state: &mut LspSessionState,
    method: &str,
    params: Option<&Value>,
    scan_doc: &F,
) -> Result<(), String>
where
    F: Fn(&Path, &Path, &str) -> LspScanOutput,
{
    let Some(uri) = params
        .and_then(|p| p.pointer("/textDocument/uri"))
        .and_then(Value::as_str)
    else {
        return Ok(());
    };
    match method {
        "textDocument/didOpen" => handle_did_open(writer, state, uri, params, scan_doc),
        "textDocument/didChange" => handle_did_change(writer, state, uri, params, scan_doc),
        "textDocument/didSave" => handle_did_save(writer, state, uri, params, scan_doc),
        "textDocument/didClose" => {
            state.remove_open_doc(uri);
            write_publish_diagnostics(writer, uri, &[])
        }
        _ => Ok(()),
    }
}

fn handle_lsp_message<W: Write, F>(
    writer: &mut W,
    state: &mut LspSessionState,
    msg: &Value,
    scan_doc: &F,
    server_version: &str,
) -> Result<Option<LspExitStatus>, String>
where
    F: Fn(&Path, &Path, &str) -> LspScanOutput,
{
    if !msg.is_object() {
        write_error_response(writer, &Value::Null, -32600, "Invalid Request")?;
        return Ok(None);
    }
    let id_opt = msg.get("id");
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        let is_client_response =
            id_opt.is_some() && (msg.get("result").is_some() || msg.get("error").is_some());
        if !is_client_response && let Some(req_id) = id_opt {
            write_error_response(
                writer,
                req_id,
                -32600,
                "Invalid Request: missing or non-string method",
            )?;
        }
        return Ok(None);
    };

    if method == "exit" {
        return Ok(Some(if state.shutdown_requested {
            LspExitStatus::Clean
        } else {
            LspExitStatus::PrematureExit
        }));
    }
    if state.shutdown_requested {
        if let Some(req_id) = id_opt {
            write_error_response(
                writer,
                req_id,
                -32600,
                "Invalid Request: server is shutting down",
            )?;
        }
        return Ok(None);
    }

    match method {
        "initialize" => {
            state.initialized = true;
            state.configure_roots_from_initialize(msg.get("params"));
            if let Some(req_id) = id_opt {
                write_initialize_response(writer, req_id, server_version)?;
            }
        }
        "initialized" => {}
        "shutdown" => {
            state.shutdown_requested = true;
            if let Some(req_id) = id_opt {
                write_lsp_frame(
                    writer,
                    &json!({ "jsonrpc": "2.0", "id": req_id, "result": Value::Null }),
                )?;
            }
        }
        _ if !state.initialized => {
            if let Some(req_id) = id_opt {
                write_error_response(writer, req_id, -32002, "Server not initialized")?;
            }
        }
        "textDocument/didOpen"
        | "textDocument/didChange"
        | "textDocument/didSave"
        | "textDocument/didClose" => {
            dispatch_text_document_notification(
                writer,
                state,
                method,
                msg.get("params"),
                scan_doc,
            )?;
        }
        "textDocument/hover" => {
            if let Some(req_id) = id_opt {
                handle_hover(writer, state, req_id, msg.get("params"))?;
            }
        }
        "workspace/didChangeWorkspaceFolders" => {
            handle_change_workspace_folders(writer, state, msg.get("params"))?;
        }
        "workspace/didChangeWatchedFiles" => {
            handle_change_watched_files(writer, state, msg.get("params"), scan_doc)?;
        }
        _ => {
            if let Some(req_id) = id_opt {
                write_error_response(
                    writer,
                    req_id,
                    -32601,
                    &format!("Method not found: {method}"),
                )?;
            }
        }
    }
    Ok(None)
}

/// Runs the synchronous `Content-Length` framed `LSP` 3.17 server loop with workspace-confined
/// `matching_root` context and warning forwarding to `window/logMessage`.
pub fn run_lsp_loop_with_context<R: BufRead, W: Write, F>(
    mut reader: R,
    mut writer: W,
    scan_doc: F,
    server_version: &str,
) -> Result<LspExitStatus, String>
where
    F: Fn(&Path, &Path, &str) -> LspScanOutput,
{
    let mut state = LspSessionState::new();
    while let Some(frame_bytes) = read_lsp_frame(&mut reader)? {
        let Ok(msg) = serde_json::from_slice::<Value>(&frame_bytes) else {
            write_error_response(&mut writer, &Value::Null, -32700, "Parse error")?;
            continue;
        };
        if let Some(status) =
            handle_lsp_message(&mut writer, &mut state, &msg, &scan_doc, server_version)?
        {
            return Ok(status);
        }
    }
    Ok(LspExitStatus::Clean)
}

/// Runs the synchronous `Content-Length` framed `LSP` server loop over `reader` and `writer`.
///
/// # Examples
///
/// ```
/// use std::io::Cursor;
/// use uirapia_lsp::run_lsp_loop;
///
/// fn frame(msg: &str) -> String {
///     format!("Content-Length: {}\r\n\r\n{msg}", msg.len())
/// }
///
/// let input = [
///     frame(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{}}}"#),
///     frame(r#"{"jsonrpc":"2.0","id":2,"method":"shutdown"}"#),
///     frame(r#"{"jsonrpc":"2.0","method":"exit"}"#),
/// ]
/// .concat();
/// let mut out = Vec::new();
/// run_lsp_loop(Cursor::new(input.as_bytes()), &mut out, |_path, _text| Vec::new(), "0.3.0")
///     .expect("run lsp loop");
/// let text = String::from_utf8(out).expect("utf-8 response");
/// assert!(text.contains("\"capabilities\""));
/// ```
pub fn run_lsp_loop<R: BufRead, W: Write, F>(
    reader: R,
    writer: W,
    scan_text: F,
    server_version: &str,
) -> Result<(), String>
where
    F: Fn(&Path, &str) -> Vec<Finding>,
{
    run_lsp_loop_with_context(
        reader,
        writer,
        |_root, path, text| LspScanOutput::new(scan_text(path, text)),
        server_version,
    )
    .map(|_| ())
}

/// Serves the context-aware `LSP` 3.17 server over process `stdin` and `stdout`, returning
/// [`LspExitStatus`] so premature `exit` notifications exit with code `1`.
pub fn serve_stdio_with_context<F>(
    scan_doc: F,
    server_version: &str,
) -> Result<LspExitStatus, String>
where
    F: Fn(&Path, &Path, &str) -> LspScanOutput,
{
    let stdin = io::stdin();
    let stdout = io::stdout();
    run_lsp_loop_with_context(stdin.lock(), stdout.lock(), scan_doc, server_version)
}

/// Serves the `LSP` server over process `stdin` and `stdout`.
pub fn serve_stdio<F>(scan_text: F, server_version: &str) -> Result<(), String>
where
    F: Fn(&Path, &str) -> Vec<Finding>,
{
    serve_stdio_with_context(
        |_root, path, text| LspScanOutput::new(scan_text(path, text)),
        server_version,
    )
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::num::NonZeroUsize;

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

    fn path_to_file_uri(path: &Path) -> String {
        let raw = path.to_string_lossy().replace('\\', "/");
        if raw.starts_with('/') {
            format!("file://{raw}")
        } else {
            format!("file:///{raw}")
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
            fs::create_dir_all(&dir).ok()?;
            Some(Self { path: dir })
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn utf16_mock_scanner(path: &Path, text: &str) -> Vec<Finding> {
        let mut out = Vec::new();
        for (idx, line) in text.lines().enumerate() {
            if let Some(byte_idx) = line.find("NODE_TLS_REJECT_UNAUTHORIZED=0") {
                let char_col = line.get(..byte_idx).map_or(0, |s| s.chars().count()) + 1;
                let mut f = Finding::new(
                    "UIRAPIA-DOCKER-001".to_string(),
                    EngineKind::Iac,
                    Severity::High,
                    Confidence::High,
                    "TLS verification disabled".to_string(),
                    path.to_path_buf(),
                    SourcePosition::from_1_based(idx + 1, char_col),
                    compute_fingerprint("UIRAPIA-DOCKER-001", "Dockerfile", "tls"),
                );
                f.cwe = CweId::new(295);
                f.remediation = Some("Remove TLS bypass.".to_string());
                out.push(f);
            }
        }
        out
    }

    fn run_msgs(messages: &[Value]) -> (LspExitStatus, Vec<Value>) {
        let mut stream = Vec::new();
        for msg in messages {
            stream.extend(encode_frame(msg));
        }
        let mut output = Vec::new();
        let status = run_lsp_loop_with_context(
            Cursor::new(stream),
            &mut output,
            |_root, path, text| LspScanOutput::new(utf16_mock_scanner(path, text)),
            "0.3.0",
        )
        .unwrap_or(LspExitStatus::PrematureExit);
        (status, decode_all_frames(&output))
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
    fn file_uri_to_path_handles_case_query_fragment_nul_and_truncated_escapes() {
        assert_eq!(
            file_uri_to_path("file:///workspace/my%20app/src/main.rs"),
            Some(PathBuf::from("/workspace/my app/src/main.rs"))
        );
        assert_eq!(
            file_uri_to_path("FILE://LOCALHOST/workspace/a.rs?v=1#frag"),
            Some(PathBuf::from("/workspace/a.rs"))
        );
        assert_eq!(
            file_uri_to_path("file:///C%3A/repo/app.rs"),
            Some(PathBuf::from("C:/repo/app.rs"))
        );
        assert_eq!(
            file_uri_to_path("file:///repo/bad%2"),
            Some(PathBuf::from("/repo/bad%2"))
        );
        assert_eq!(
            file_uri_to_path("file:///repo/bad%"),
            Some(PathBuf::from("/repo/bad%"))
        );
        assert_eq!(file_uri_to_path("file:///repo/a%00b.rs"), None);
        assert_eq!(file_uri_to_path("file:///repo/a\0b.rs"), None);
        assert_eq!(file_uri_to_path("https://example.com/a.rs"), None);
    }

    #[test]
    fn read_lsp_frame_rejects_conflicting_duplicate_content_length_and_enforces_limits() {
        let conflicting = b"Content-Length: 2\r\nContent-Length: 4\r\n\r\n{}";
        assert!(read_lsp_frame(&mut Cursor::new(conflicting)).is_err());

        let identical = b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(
            read_lsp_frame(&mut Cursor::new(identical))
                .ok()
                .flatten()
                .as_deref(),
            Some(b"{}".as_slice())
        );

        let truncated = b"Content-Length: 16777216\r\n\r\n{\"jsonrpc\":\"2.0\"}";
        assert!(read_lsp_frame(&mut Cursor::new(truncated)).is_err());

        let over_len = b"Content-Length: 16777217\r\n\r\n{}";
        assert!(read_lsp_frame(&mut Cursor::new(over_len)).is_err());
    }

    #[test]
    fn finding_to_diagnostic_fixes_multiline_end_and_enriches_metadata() {
        let mut f = Finding::new(
            "UIRAPIA-PY-001".to_string(),
            EngineKind::Sast,
            Severity::Critical,
            Confidence::High,
            "Command injection".to_string(),
            PathBuf::from("app.py"),
            SourcePosition::from_1_based(1, 20),
            "a".repeat(64),
        );
        f.cwe = CweId::new(78);
        f.end_line = NonZeroUsize::new(2);
        f.vex_status = Some("under_investigation".to_string());
        f.remediation = Some("Pass argv slice.".to_string());
        let lines = ["very_long_first_line_with_sink(", "  arg)"];
        let diag = finding_to_diagnostic(&f, &lines);
        assert_eq!(diag.pointer("/range/start/character"), Some(&json!(19)));
        assert_eq!(diag.pointer("/range/end/line"), Some(&json!(1)));
        assert_eq!(diag.pointer("/range/end/character"), Some(&json!(6)));
        assert_eq!(diag.pointer("/severity"), Some(&json!(1)));
        assert_eq!(
            diag.pointer("/codeDescription/href"),
            Some(&json!("https://cwe.mitre.org/data/definitions/78.html"))
        );
        assert_eq!(
            diag.pointer("/data/fingerprint"),
            Some(&json!("a".repeat(64)))
        );
        assert_eq!(diag.pointer("/data/severity"), Some(&json!("critical")));
        let msg = diag.get("message").and_then(Value::as_str).unwrap_or("");
        assert!(
            msg.starts_with("[CRITICAL] Command injection (CWE-78) [vex: under_investigation]")
        );
        assert!(msg.contains("Remediation: Pass argv slice."));

        let info_f = Finding::new(
            "ORG-INFO-001".to_string(),
            EngineKind::Iac,
            Severity::Info,
            Confidence::Low,
            "Info hint".to_string(),
            PathBuf::from("a.tf"),
            SourcePosition::from_1_based(1, 5),
            "b".repeat(64),
        );
        let info_diag = finding_to_diagnostic(&info_f, &["abc"]);
        assert_eq!(info_diag.pointer("/severity"), Some(&json!(4)));
        assert_eq!(
            info_diag.pointer("/codeDescription/href"),
            Some(&json!(RULES_DOCS_URL))
        );
        assert_eq!(info_diag.pointer("/range/start/character"), Some(&json!(3)));
        assert_eq!(info_diag.pointer("/range/end/character"), Some(&json!(4)));
    }

    #[test]
    fn lsp_lifecycle_enforces_shutdown_exit_and_invalid_request_errors() {
        let (premature, _) = run_msgs(&[json!({ "jsonrpc": "2.0", "method": "exit" })]);
        assert_eq!(premature, LspExitStatus::PrematureExit);
        assert_eq!(premature.exit_code(), 1);

        let (clean, responses) = run_msgs(&[
            json!(42),
            json!({ "jsonrpc": "2.0", "id": 1 }),
            json!({ "jsonrpc": "2.0", "id": 2, "result": null }),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "unknown/beforeInit" }),
            json!({ "jsonrpc": "2.0", "id": 4, "method": "initialize", "params": { "capabilities": {} } }),
            json!({ "jsonrpc": "2.0", "id": 5, "method": "shutdown" }),
            json!({ "jsonrpc": "2.0", "id": 6, "method": "unknown/afterShutdown" }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ]);
        assert_eq!(clean, LspExitStatus::Clean);
        assert_eq!(clean.exit_code(), 0);
        assert_eq!(
            responses.first().and_then(|v| v.pointer("/error/code")),
            Some(&json!(-32600))
        );
        assert_eq!(
            responses.get(1).and_then(|v| v.pointer("/error/code")),
            Some(&json!(-32600))
        );
        assert_eq!(
            responses.get(2).and_then(|v| v.pointer("/error/code")),
            Some(&json!(-32002))
        );
        assert_eq!(responses.get(3).and_then(|v| v.get("id")), Some(&json!(4)));
        assert_eq!(responses.get(4).and_then(|v| v.get("id")), Some(&json!(5)));
        assert_eq!(
            responses.get(5).and_then(|v| v.pointer("/error/code")),
            Some(&json!(-32600))
        );
    }

    #[test]
    fn lsp_didchange_enforces_edit_count_cap_and_handles_utf16_edits() {
        let uri = "file:///repo/Dockerfile";
        let too_many: Vec<Value> = (0..=MAX_CONTENT_CHANGES_PER_EVENT)
            .map(|_| ranged_change(0, 0, 0, 0, ""))
            .collect();
        let (_, responses) = run_msgs(&[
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
                        "text": "FROM node:20\r\n# 🦀 safe\r\n"
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": { "uri": uri, "version": 2 },
                    "contentChanges": too_many
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": { "uri": uri, "version": 3 },
                    "contentChanges": [ranged_change(1, 5, 1, 9, "ENV NODE_TLS_REJECT_UNAUTHORIZED=0")]
                }
            }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown" }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ]);
        assert_eq!(
            responses.get(2).and_then(|v| v.get("method")),
            Some(&json!("window/logMessage"))
        );
        assert_eq!(
            responses
                .get(3)
                .and_then(|v| v.pointer("/params/diagnostics/0/range/start/character")),
            Some(&json!(9))
        );
    }

    #[test]
    fn lsp_open_docs_enforces_count_and_total_byte_caps() {
        let mut state = LspSessionState::new();
        for idx in 0..=MAX_OPEN_DOCS {
            assert!(state.upsert_open_doc(
                format!("file:///repo/f{idx}.py"),
                PathBuf::from("/repo"),
                PathBuf::from(format!("/repo/f{idx}.py")),
                "x".to_string(),
                Vec::new(),
            ));
        }
        assert_eq!(state.open_docs.len(), MAX_OPEN_DOCS);
        assert!(!state.open_docs.contains_key("file:///repo/f0.py"));

        let mut byte_state = LspSessionState::new();
        let big = "a".repeat(MAX_LSP_MESSAGE_BYTES);
        for idx in 0..5 {
            assert!(byte_state.upsert_open_doc(
                format!("file:///repo/b{idx}.py"),
                PathBuf::from("/repo"),
                PathBuf::from(format!("/repo/b{idx}.py")),
                big.clone(),
                Vec::new(),
            ));
        }
        assert!(byte_state.open_docs_bytes <= MAX_OPEN_DOCS_TOTAL_BYTES);
        assert_eq!(byte_state.open_docs.len(), 4);
        assert!(!byte_state.upsert_open_doc(
            "file:///repo/huge.py".to_string(),
            PathBuf::from("/repo"),
            PathBuf::from("/repo/huge.py"),
            "a".repeat(MAX_LSP_MESSAGE_BYTES + 1),
            Vec::new(),
        ));
    }

    #[test]
    fn lsp_confinement_blocks_out_of_root_and_self_referential_symlink_docs() {
        let Some(ws) = TestTempDir::new("confinement") else {
            return;
        };
        let Some(outside) = TestTempDir::new("outside-confine") else {
            return;
        };
        let root = ws.path.canonicalize().unwrap_or_else(|_| ws.path.clone());
        let inside_file = root.join("ok.Dockerfile");
        let outside_file = outside.path.join("evil.Dockerfile");
        assert!(
            fs::write(
                &inside_file,
                "FROM alpine\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n"
            )
            .is_ok()
        );
        assert!(
            fs::write(
                &outside_file,
                "FROM alpine\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n"
            )
            .is_ok()
        );

        #[cfg(unix)]
        let loop_uri = {
            let link = root.join("loop");
            let _ = std::os::unix::fs::symlink(&root, &link);
            path_to_file_uri(&link.join("ok.Dockerfile"))
        };

        let mut messages = vec![
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "rootUri": path_to_file_uri(&root) } }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": { "textDocument": { "uri": path_to_file_uri(&outside_file), "text": "ENV NODE_TLS_REJECT_UNAUTHORIZED=0\n" } }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": { "textDocument": { "uri": path_to_file_uri(&inside_file), "text": "ENV NODE_TLS_REJECT_UNAUTHORIZED=0\n" } }
            }),
        ];
        #[cfg(unix)]
        messages.push(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didSave",
            "params": { "textDocument": { "uri": loop_uri } }
        }));
        messages.push(json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown" }));
        messages.push(json!({ "jsonrpc": "2.0", "method": "exit" }));

        let (status, responses) = run_msgs(&messages);
        assert_eq!(status, LspExitStatus::Clean);
        assert_eq!(responses.len(), 3);
        assert_eq!(
            responses
                .get(1)
                .and_then(|v| v.pointer("/params/uri"))
                .and_then(Value::as_str),
            Some(path_to_file_uri(&inside_file).as_str())
        );
    }

    #[test]
    fn lsp_workspace_folders_and_watched_policy_files_republish_open_docs() {
        let Some(ws1) = TestTempDir::new("ws1") else {
            return;
        };
        let Some(ws2) = TestTempDir::new("ws2") else {
            return;
        };
        let r1 = ws1.path.canonicalize().unwrap_or_else(|_| ws1.path.clone());
        let r2 = ws2.path.canonicalize().unwrap_or_else(|_| ws2.path.clone());
        let doc1 = r1.join("a.Dockerfile");
        let doc2 = r2.join("b.Dockerfile");
        let cfg1 = r1.join("uirapia.toml");
        assert!(fs::write(&doc1, "FROM alpine\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n").is_ok());
        assert!(fs::write(&doc2, "FROM alpine\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n").is_ok());
        assert!(fs::write(&cfg1, "[scan]\nfail_on = \"high\"\n").is_ok());

        let (_, responses) = run_msgs(&[
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "workspaceFolders": [{ "uri": path_to_file_uri(&r1), "name": "r1" }] } }),
            json!({ "jsonrpc": "2.0", "method": "textDocument/didOpen", "params": { "textDocument": { "uri": path_to_file_uri(&doc1), "text": "ENV NODE_TLS_REJECT_UNAUTHORIZED=0\n" } } }),
            json!({ "jsonrpc": "2.0", "method": "workspace/didChangeWatchedFiles", "params": { "changes": [{ "uri": path_to_file_uri(&cfg1), "type": 2 }] } }),
            json!({ "jsonrpc": "2.0", "method": "workspace/didChangeWorkspaceFolders", "params": { "event": { "added": [{ "uri": path_to_file_uri(&r2), "name": "r2" }], "removed": [{ "uri": path_to_file_uri(&r1), "name": "r1" }] } } }),
            json!({ "jsonrpc": "2.0", "method": "textDocument/didOpen", "params": { "textDocument": { "uri": path_to_file_uri(&doc2), "text": "ENV NODE_TLS_REJECT_UNAUTHORIZED=0\n" } } }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown" }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ]);
        // [0] init, [1] doc1 open, [2] doc1 republish on watched cfg1, [3] doc1 cleared on remove, [4] doc2 open, [5] shutdown
        assert_eq!(responses.len(), 6);
        assert_eq!(
            responses
                .get(2)
                .and_then(|v| v.pointer("/params/uri"))
                .and_then(Value::as_str),
            Some(path_to_file_uri(&doc1).as_str())
        );
        assert_eq!(
            responses
                .get(3)
                .and_then(|v| v.pointer("/params/diagnostics"))
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(0)
        );
        assert_eq!(
            responses
                .get(4)
                .and_then(|v| v.pointer("/params/uri"))
                .and_then(Value::as_str),
            Some(path_to_file_uri(&doc2).as_str())
        );
    }

    #[test]
    fn lsp_warnings_deduplicate_and_same_length_config_edit_invalidates_cache() {
        let Some(ws) = TestTempDir::new("warn-stamp") else {
            return;
        };
        let root = ws.path.canonicalize().unwrap_or_else(|_| ws.path.clone());
        let cfg = root.join("uirapia.toml");
        assert!(fs::write(&cfg, "[scan]\nmax_file_bytes = 100\n").is_ok());
        let mut state = LspSessionState::new();
        assert_eq!(state.cached_max_file_bytes(&root), 100);
        assert_eq!(state.cached_max_file_bytes(&root), 100);
        assert_eq!((state.config_reloads, state.config_hits), (1, 1));
        assert!(fs::write(&cfg, "[scan]\nmax_file_bytes = 200\n").is_ok());
        assert_eq!(state.cached_max_file_bytes(&root), 200);
        assert_eq!(state.config_reloads, 2);

        let mut out = Vec::new();
        let warn_list = vec!["bad config".to_string()];
        assert!(
            sync_root_warnings(
                &mut out,
                &mut state.emitted_warnings,
                &root,
                warn_list.clone()
            )
            .is_ok()
        );
        assert!(
            sync_root_warnings(&mut out, &mut state.emitted_warnings, &root, warn_list).is_ok()
        );
        assert_eq!(decode_all_frames(&out).len(), 1);
        assert!(
            sync_root_warnings(&mut out, &mut state.emitted_warnings, &root, Vec::new()).is_ok()
        );
        assert!(
            sync_root_warnings(
                &mut out,
                &mut state.emitted_warnings,
                &root,
                vec!["bad again".to_string()]
            )
            .is_ok()
        );
        assert_eq!(decode_all_frames(&out).len(), 2);

        assert_eq!(resolve_config_root(&root.join("a.py"), &root), root);
    }

    #[test]
    fn finding_to_diagnostic_exposes_ssvc_sla_vex_provenance_vuln_id_epss_pct_and_chains() {
        use uirapia_core::{
            AttackChainRole, Bod2604Sla, FindingChainSummary, SsvcAutomatable, SsvcDecision,
            SsvcExploitation, SsvcSignals, SsvcTechnicalImpact,
        };

        let mut f = Finding::new(
            "UIRAPIA-SCA-001".to_string(),
            EngineKind::Sca,
            Severity::Critical,
            Confidence::High,
            "Vulnerable dependency".to_string(),
            PathBuf::from("Cargo.lock"),
            SourcePosition::from_1_based(1, 1),
            "c".repeat(64),
        );
        f.vex_provenance = Some("local_openvex\x1b[31m".to_string());
        f.epss_percentile = Some(0.97);
        f.vuln_id = Some("CVE-2026-1234\u{202E}".to_string());
        f.ssvc = SsvcSignals::new(
            Some(SsvcExploitation::Active),
            Some(SsvcAutomatable::Yes),
            Some(SsvcTechnicalImpact::Total),
        );
        f.ssvc_decision = Some(SsvcDecision::Act);
        f.bod_26_04_sla = Some(Bod2604Sla::Days3ForensicTriage);
        f.attack_chains.push(FindingChainSummary::new(
            "UIRAPIA-CHAIN-003:abc\x1b[31m".to_string(),
            "UIRAPIA-CHAIN-003\u{202E}".to_string(),
            Severity::Critical,
            AttackChainRole::Credential,
            2,
            vec!["f\x1b[32m".to_string()],
        ));
        let diag = finding_to_diagnostic(&f, &["name = \"openssl\""]);
        let msg = diag.get("message").and_then(Value::as_str).unwrap_or("");
        assert!(msg.contains("[ssvc: Act | SLA: 3 days & forensic triage]"));
        assert!(msg.contains("[chain: UIRAPIA-CHAIN-003 -> critical]"));
        assert!(!msg.contains('\x1b') && !msg.contains('\u{202E}'));
        assert_eq!(
            diag.pointer("/data/vex_provenance"),
            Some(&json!("local_openvex"))
        );
        assert_eq!(diag.pointer("/data/epss_percentile"), Some(&json!(0.97)));
        assert_eq!(diag.pointer("/data/vuln_id"), Some(&json!("CVE-2026-1234")));
        assert_eq!(diag.pointer("/data/ssvc_decision"), Some(&json!("act")));
        assert_eq!(
            diag.pointer("/data/bod_26_04_sla"),
            Some(&json!("3 days & forensic triage"))
        );
        assert_eq!(
            diag.pointer("/data/ssvc/exploitation"),
            Some(&json!("active"))
        );
        assert_eq!(
            diag.pointer("/data/attack_chains/0"),
            Some(&json!({
                "attack_chain_id": "UIRAPIA-CHAIN-003:abc",
                "pattern_id": "UIRAPIA-CHAIN-003",
                "effective_priority": "critical",
                "role": "credential",
                "chain_steps": 2,
                "related_fingerprints": ["f"]
            }))
        );
    }

    #[test]
    fn finding_to_diagnostic_handles_partial_ssvc_sla_and_control_char_only_fields() {
        use uirapia_core::{AttackChainRole, Bod2604Sla, FindingChainSummary, SsvcDecision};

        let mut ssvc_only = Finding::new(
            "UIRAPIA-PY-001".to_string(),
            EngineKind::Sast,
            Severity::High,
            Confidence::High,
            "Sink".to_string(),
            PathBuf::from("a.py"),
            SourcePosition::from_1_based(1, 1),
            "d".repeat(64),
        );
        ssvc_only.ssvc_decision = Some(SsvcDecision::Attend);
        ssvc_only.vex_provenance = Some("\x1b[31m\u{202E}".to_string());
        ssvc_only.vuln_id = Some("\x1b[0m".to_string());
        ssvc_only.attack_chains.push(FindingChainSummary::new(
            "id".to_string(),
            "\x1b[31m".to_string(),
            Severity::High,
            AttackChainRole::Sink,
            2,
            Vec::new(),
        ));
        let ssvc_diag = finding_to_diagnostic(&ssvc_only, &["x()"]);
        let ssvc_msg = ssvc_diag
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(ssvc_msg.contains("[ssvc: Attend]") && !ssvc_msg.contains("SLA:"));
        assert!(!ssvc_msg.contains("[chain:"));
        assert!(ssvc_diag.pointer("/data/vex_provenance").is_none());
        assert!(ssvc_diag.pointer("/data/vuln_id").is_none());

        let mut sla_only = Finding::new(
            "UIRAPIA-PY-002".to_string(),
            EngineKind::Sast,
            Severity::Medium,
            Confidence::Medium,
            "Issue".to_string(),
            PathBuf::from("b.py"),
            SourcePosition::from_1_based(1, 1),
            "e".repeat(64),
        );
        sla_only.bod_26_04_sla = Some(Bod2604Sla::Days14);
        let sla_diag = finding_to_diagnostic(&sla_only, &["y()"]);
        let sla_msg = sla_diag
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(sla_msg.contains("[SLA: 14 days]") && !sla_msg.contains("[ssvc:"));
        assert!(sla_diag.pointer("/data/attack_chains").is_none());
    }

    #[test]
    fn lsp_didsave_from_disk_logs_max_file_bytes_warning_and_respects_boundary_and_exclude() {
        let Some(ws) = TestTempDir::new("didsave-max-bytes") else {
            return;
        };
        let root = ws.path.canonicalize().unwrap_or_else(|_| ws.path.clone());
        let cfg = root.join("uirapia.toml");
        let toml_text = "[scan]\nmax_file_bytes = 64\nexclude = [\"ignored.Dockerfile\"]\n";
        assert!(fs::write(&cfg, toml_text).is_ok());
        let base = "ENV NODE_TLS_REJECT_UNAUTHORIZED=0\n";
        let exact = format!(
            "{}\n{base}",
            "#".repeat(64usize.saturating_sub(base.len() + 1))
        );
        let over = format!("{exact}x");
        let ignored = format!("{over}#ignored-padding");
        let (exact_file, over_file, ignored_file) = (
            root.join("exact.Dockerfile"),
            root.join("over.Dockerfile"),
            root.join("ignored.Dockerfile"),
        );
        assert!(fs::write(&exact_file, &exact).is_ok());
        assert!(fs::write(&over_file, &over).is_ok());
        assert!(fs::write(&ignored_file, &ignored).is_ok());
        assert_eq!((exact.len(), over.len()), (64, 65));

        let (exact_uri, over_uri, ignored_uri, cfg_uri) = (
            path_to_file_uri(&exact_file),
            path_to_file_uri(&over_file),
            path_to_file_uri(&ignored_file),
            path_to_file_uri(&cfg),
        );
        let save_msg = |u: &str| json!({ "jsonrpc": "2.0", "method": "textDocument/didSave", "params": { "textDocument": { "uri": u } } });
        let (status, responses) = run_msgs(&[
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "rootUri": path_to_file_uri(&root) } }),
            save_msg(&exact_uri),
            save_msg(&over_uri),
            save_msg(&ignored_uri),
            save_msg(&path_to_file_uri(&root.join("missing.Dockerfile"))),
            json!({ "jsonrpc": "2.0", "method": "textDocument/didOpen", "params": { "textDocument": { "uri": exact_uri, "text": exact } } }),
            save_msg(&cfg_uri),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown" }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ]);
        assert_eq!((status, responses.len()), (LspExitStatus::Clean, 9));
        let count_diags = |idx: usize| {
            responses
                .get(idx)
                .and_then(|v| v.pointer("/params/diagnostics"))
                .and_then(Value::as_array)
                .map(Vec::len)
        };
        assert_eq!(
            (count_diags(1), count_diags(2), count_diags(4)),
            (Some(1), Some(0), Some(0))
        );
        assert_eq!(
            responses.get(3).and_then(|v| v.get("method")),
            Some(&json!("window/logMessage"))
        );
        assert_eq!(
            responses.get(3).and_then(|v| v.pointer("/params/type")),
            Some(&json!(2))
        );
        assert!(
            responses
                .get(3)
                .and_then(|v| v.pointer("/params/message"))
                .and_then(Value::as_str)
                .is_some_and(|m| m.contains("uirapia lsp: skipped `over.Dockerfile`")
                    && m.contains("[scan].max_file_bytes = 64"))
        );
        assert_eq!(
            responses.get(4).and_then(|v| v.pointer("/params/uri")),
            Some(&json!(ignored_uri))
        );
        assert_eq!(
            responses.get(6).and_then(|v| v.pointer("/params/uri")),
            Some(&json!(cfg_uri))
        );
        assert_eq!(
            responses.get(7).and_then(|v| v.pointer("/params/uri")),
            Some(&json!(exact_uri))
        );
    }

    #[test]
    fn config_stamp_rejects_symlink_and_virtual_root_is_single_file_bounded() {
        let state = LspSessionState::new();
        assert!(!state.roots_from_init);
        let root_parent_uri = if cfg!(windows) {
            "file:///C:/nonexistent-uirapia-lsp-test.py"
        } else {
            "file:///etc/nonexistent-uirapia-lsp-test.py"
        };
        if Path::new(if cfg!(windows) { "C:/" } else { "/etc" }).exists() {
            assert_eq!(state.resolve_open_target(root_parent_uri), None);
        }
        let virtual_path = if cfg!(windows) {
            PathBuf::from("C:/nonexistent-virtual-dir-uirapia/app.py")
        } else {
            PathBuf::from("/nonexistent-virtual-dir-uirapia/app.py")
        };
        let virtual_uri = path_to_file_uri(&virtual_path);
        assert_eq!(
            state.resolve_open_target(&virtual_uri),
            Some((virtual_path.clone(), virtual_path))
        );

        let Some(cfg_a) = TestTempDir::new("lsp-stamp-hash-a") else {
            return;
        };
        let Some(cfg_b) = TestTempDir::new("lsp-stamp-hash-b") else {
            return;
        };
        let body_a = "fail_on = \"high\"\n";
        let body_b = "fail_on = \"none\"\n";
        assert_eq!(body_a.len(), body_b.len());
        assert!(fs::write(cfg_a.path.join("uirapia.toml"), body_a).is_ok());
        assert!(fs::write(cfg_b.path.join("uirapia.toml"), body_b).is_ok());
        let (stamp_a, stamp_b) = (
            ConfigFileStamp::capture(&cfg_a.path),
            ConfigFileStamp::capture(&cfg_b.path),
        );
        let hash_of = |stamp: &ConfigFileStamp| match stamp {
            ConfigFileStamp::File { content_hash, .. } => *content_hash,
            ConfigFileStamp::MissingOrInvalid => None,
        };
        let (Some(hash_a), Some(hash_b)) = (hash_of(&stamp_a), hash_of(&stamp_b)) else {
            assert!(
                hash_of(&stamp_a).is_some() && hash_of(&stamp_b).is_some(),
                "expected Some(content_hash) for small configs"
            );
            return;
        };
        assert_ne!(hash_a, hash_b);

        #[cfg(unix)]
        {
            let Some(tmp) = TestTempDir::new("lsp-stamp-symlink") else {
                return;
            };
            let target = tmp.path.join("real.toml");
            assert!(fs::write(&target, "[scan]\nmax_file_bytes = 128\n").is_ok());
            let link = tmp.path.join("uirapia.toml");
            assert!(std::os::unix::fs::symlink(&target, &link).is_ok());
            assert_eq!(
                ConfigFileStamp::capture(&tmp.path),
                ConfigFileStamp::MissingOrInvalid
            );
            let dangling_dir = tmp.path.join("dangling_dir");
            assert!(
                std::os::unix::fs::symlink("/nonexistent-uirapia-dangling-target", &dangling_dir)
                    .is_ok()
            );
            assert!(!dangling_dir.exists());
            assert!(fs::symlink_metadata(&dangling_dir).is_ok());
            let dangling_child_uri = path_to_file_uri(&dangling_dir.join("new.rs"));
            assert_eq!(state.resolve_open_target(&dangling_child_uri), None);
        }
    }

    #[test]
    fn resolve_config_root_stops_at_non_regular_or_broken_symlink_config() {
        let Some(ws) = TestTempDir::new("resolve-config-root-failclosed") else {
            return;
        };
        let root = ws.path.canonicalize().unwrap_or_else(|_| ws.path.clone());
        assert!(fs::write(root.join("uirapia.toml"), "[scan]\nmax_file_bytes = 64\n").is_ok());

        let dir_sub = root.join("dir_sub");
        let dir_nested = dir_sub.join("nested");
        assert!(fs::create_dir_all(&dir_nested).is_ok());
        assert!(fs::create_dir(dir_sub.join("uirapia.toml")).is_ok());
        let dir_file = dir_nested.join("app.py");
        assert!(fs::write(&dir_file, "x = 1\n").is_ok());
        assert_eq!(resolve_config_root(&dir_file, &root), dir_sub);
        assert_eq!(
            ConfigFileStamp::capture(&dir_sub),
            ConfigFileStamp::MissingOrInvalid
        );

        #[cfg(unix)]
        {
            let link_sub = root.join("link_sub");
            let link_nested = link_sub.join("nested");
            assert!(fs::create_dir_all(&link_nested).is_ok());
            assert!(
                std::os::unix::fs::symlink(
                    "/nonexistent-uirapia-lsp-broken-config",
                    link_sub.join("uirapia.toml")
                )
                .is_ok()
            );
            let link_file = link_nested.join("app.py");
            assert!(fs::write(&link_file, "x = 1\n").is_ok());
            assert_eq!(resolve_config_root(&link_file, &root), link_sub);
            assert_eq!(
                ConfigFileStamp::capture(&link_sub),
                ConfigFileStamp::MissingOrInvalid
            );
        }
    }

    #[test]
    fn resolve_config_root_fallback_skips_file_and_stays_confined_to_workspace() {
        let Some(ws) = TestTempDir::new("resolve-config-root-fallback") else {
            return;
        };
        let root = ws.path.canonicalize().unwrap_or_else(|_| ws.path.clone());

        // Scenario A: nested `.git` without `uirapia.toml` falls back across directories
        // (never probing `app.py/uirapia.toml` -> ENOTDIR) to `outer_cfg`, distinct from both
        // `root` and `git_sub`.
        let outer_cfg = root.join("outer_cfg");
        let git_sub = outer_cfg.join("git_sub");
        let nested = git_sub.join("nested");
        assert!(fs::create_dir_all(git_sub.join(".git")).is_ok());
        assert!(fs::create_dir_all(&nested).is_ok());
        assert!(
            fs::write(
                outer_cfg.join("uirapia.toml"),
                "[scan]\nmax_file_bytes = 128\n"
            )
            .is_ok()
        );
        let nested_file = nested.join("app.py");
        assert!(fs::write(&nested_file, "x = 1\n").is_ok());
        assert_eq!(resolve_config_root(&nested_file, &root), outer_cfg);

        // Scenario B: `discovered` lies outside `matching_root` even though it has `uirapia.toml`;
        // confinement must reject it and fall back to `matching_root`.
        let outer = root.join("outer_parent");
        let workspace = outer.join("workspace");
        let ws_nested = workspace.join("nested");
        assert!(fs::create_dir_all(&ws_nested).is_ok());
        assert!(fs::write(outer.join("uirapia.toml"), "[scan]\nmax_file_bytes = 64\n").is_ok());
        let ws_file = ws_nested.join("app.py");
        assert!(fs::write(&ws_file, "x = 1\n").is_ok());
        assert_eq!(resolve_config_root(&ws_file, &workspace), workspace);
    }

    fn rich_hover_finding(path: &Path) -> Finding {
        use uirapia_core::{AttackChainRole, Bod2604Sla, FindingChainSummary, SsvcDecision};

        let mut f = Finding::new(
            "UIRAPIA-SCA-001".to_string(),
            EngineKind::Sca,
            Severity::Critical,
            Confidence::High,
            "Unsafe <script>alert(1)</script> \x1b[31m\u{202E}pkg".to_string(),
            path.to_path_buf(),
            SourcePosition::from_1_based(1, 5),
            compute_fingerprint("UIRAPIA-SCA-001", "app.py", "rich"),
        );
        f.cwe = CweId::new(1395);
        f.owasp = Some("A06:2021".to_string());
        f.ssvc_decision = Some(SsvcDecision::Act);
        f.bod_26_04_sla = Some(Bod2604Sla::Days3ForensicTriage);
        f.vuln_id = Some("CVE-2026-0001".to_string());
        f.purl = Some("pkg:npm/demo@1.0.0".to_string());
        f.reachable = Some(true);
        f.kev = Some(true);
        f.epss = Some(0.912);
        f.epss_percentile = Some(0.985);
        f.vex_status = Some("affected".to_string());
        f.vex_provenance = Some("local_openvex".to_string());
        f.attack_chains.push(FindingChainSummary::new(
            "chain-1".to_string(),
            "UIRAPIA-CHAIN-001".to_string(),
            Severity::Critical,
            AttackChainRole::Exposure,
            3,
            vec!["a".repeat(64)],
        ));
        f.remediation = Some("Upgrade <img src=x> to 2.0.0.".to_string());
        f
    }

    #[test]
    fn hover_utf16_boundaries_capabilities_and_lifecycle() {
        let Some(ws) = TestTempDir::new("hover-utf16") else {
            return;
        };
        let root = ws.path.canonicalize().unwrap_or_else(|_| ws.path.clone());
        let doc = root.join("Dockerfile");
        let content = "# 🚀 ok NODE_TLS_REJECT_UNAUTHORIZED=0\n";
        assert!(fs::write(&doc, content).is_ok());
        let uri = path_to_file_uri(&doc);
        let root_uri = path_to_file_uri(&root);
        // `# 🚀 ok ` is 1+1+2+1+2+1 = 8 UTF-16 code units; line length is 38 UTF-16 units.
        let msgs = vec![
            json!({ "jsonrpc": "2.0", "id": 1, "method": "textDocument/hover", "params": { "textDocument": { "uri": &uri }, "position": { "line": 0, "character": 8 } } }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize", "params": { "workspaceFolders": [{ "uri": &root_uri, "name": "ws" }] } }),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "textDocument/hover", "params": { "position": { "line": 0, "character": 8 } } }),
            json!({ "jsonrpc": "2.0", "id": 4, "method": "textDocument/hover", "params": { "textDocument": { "uri": &uri } } }),
            json!({ "jsonrpc": "2.0", "id": 5, "method": "textDocument/hover", "params": { "textDocument": { "uri": &uri }, "position": { "line": 0, "character": 8 } } }),
            json!({ "jsonrpc": "2.0", "method": "textDocument/didOpen", "params": { "textDocument": { "uri": &uri, "languageId": "dockerfile", "version": 1, "text": content } } }),
            json!({ "jsonrpc": "2.0", "id": 6, "method": "textDocument/hover", "params": { "textDocument": { "uri": &uri }, "position": { "line": 0, "character": 7 } } }),
            json!({ "jsonrpc": "2.0", "id": 7, "method": "textDocument/hover", "params": { "textDocument": { "uri": &uri }, "position": { "line": 0, "character": 8 } } }),
            json!({ "jsonrpc": "2.0", "id": 8, "method": "textDocument/hover", "params": { "textDocument": { "uri": &uri }, "position": { "line": 0, "character": 37 } } }),
            json!({ "jsonrpc": "2.0", "id": 9, "method": "textDocument/hover", "params": { "textDocument": { "uri": &uri }, "position": { "line": 0, "character": 38 } } }),
            json!({ "jsonrpc": "2.0", "method": "textDocument/hover", "params": { "textDocument": { "uri": &uri }, "position": { "line": 0, "character": 8 } } }),
            json!({ "jsonrpc": "2.0", "method": "textDocument/didChange", "params": { "textDocument": { "uri": &uri, "version": 2 }, "contentChanges": [{ "text": "FROM alpine:3.20\n" }] } }),
            json!({ "jsonrpc": "2.0", "id": 10, "method": "textDocument/hover", "params": { "textDocument": { "uri": &uri }, "position": { "line": 0, "character": 8 } } }),
            json!({ "jsonrpc": "2.0", "method": "textDocument/didSave", "params": { "textDocument": { "uri": &uri }, "text": content } }),
            json!({ "jsonrpc": "2.0", "id": 11, "method": "textDocument/hover", "params": { "textDocument": { "uri": &uri }, "position": { "line": 0, "character": 8 } } }),
            json!({ "jsonrpc": "2.0", "method": "textDocument/didClose", "params": { "textDocument": { "uri": &uri } } }),
            json!({ "jsonrpc": "2.0", "id": 12, "method": "textDocument/hover", "params": { "textDocument": { "uri": &uri }, "position": { "line": 0, "character": 8 } } }),
            json!({ "jsonrpc": "2.0", "id": 13, "method": "shutdown" }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ];
        let (status, frames) = run_msgs(&msgs);
        assert_eq!(status, LspExitStatus::Clean);
        let by_id = |id: u64| frames.iter().find(|f| f.get("id") == Some(&json!(id)));
        assert_eq!(
            by_id(1).and_then(|v| v.pointer("/error/code")),
            Some(&json!(-32002))
        );
        assert_eq!(
            by_id(2).and_then(|v| v.pointer("/result/capabilities/hoverProvider")),
            Some(&json!(true))
        );
        assert_eq!(
            by_id(3).and_then(|v| v.pointer("/error/code")),
            Some(&json!(-32602))
        );
        assert_eq!(
            by_id(4).and_then(|v| v.pointer("/error/code")),
            Some(&json!(-32602))
        );
        assert_eq!(by_id(5).and_then(|v| v.get("result")), Some(&Value::Null));
        assert_eq!(by_id(6).and_then(|v| v.get("result")), Some(&Value::Null));
        assert_eq!(
            by_id(7).and_then(|v| v.pointer("/result/contents/kind")),
            Some(&json!("markdown"))
        );
        assert!(
            by_id(7)
                .and_then(|v| v.pointer("/result/contents/value"))
                .and_then(Value::as_str)
                .is_some_and(|md| md.contains("CWE-295") && md.contains("Remove TLS bypass."))
        );
        assert_eq!(
            by_id(7).and_then(|v| v.pointer("/result/range/start/character")),
            Some(&json!(8))
        );
        assert_eq!(
            by_id(8).and_then(|v| v.pointer("/result/contents/kind")),
            Some(&json!("markdown"))
        );
        assert_eq!(by_id(9).and_then(|v| v.get("result")), Some(&Value::Null));
        assert_eq!(by_id(10).and_then(|v| v.get("result")), Some(&Value::Null));
        assert_eq!(
            by_id(11).and_then(|v| v.pointer("/result/contents/kind")),
            Some(&json!("markdown"))
        );
        assert_eq!(by_id(12).and_then(|v| v.get("result")), Some(&Value::Null));
    }

    #[test]
    fn hover_markdown_escaping_variants_and_overlap_capping() {
        use uirapia_core::Bod2604Sla;

        let rich = rich_hover_finding(Path::new("app.py"));
        let md = build_hover_markdown(&rich);
        for needle in [
            "### [CRITICAL] UIRAPIA-SCA-001",
            "&lt;script&gt;alert(1)&lt;/script&gt;",
            "[CWE-1395](https://cwe.mitre.org/data/definitions/1395.html)",
            "**OWASP:** A06:2021",
            "**SSVC v2.1:** `Act` | **BOD 26-04 SLA:** 3 days & forensic triage",
            "**Advisory:** `CVE-2026-0001`",
            "**Package:** `pkg:npm/demo@1.0.0`",
            "**Reachable:** direct",
            "**KEV:** yes",
            "**EPSS:** 91.2% (p98.5)",
            "**VEX:** `affected` (`local_openvex`)",
            "**Attack Chain:** `UIRAPIA-CHAIN-001` -> `critical` (exposure, 3 steps)",
            "**Remediation:** Upgrade &lt;img src=x&gt; to 2.0.0.",
        ] {
            assert!(md.contains(needle), "missing `{needle}` in:\n{md}");
        }
        assert!(!md.contains("<script>") && !md.contains("<img") && !md.contains('\x1b'));
        assert!(!md.contains('\u{202E}'));

        let mut ssvc_only = rich.clone();
        ssvc_only.bod_26_04_sla = None;
        ssvc_only.reachable = Some(false);
        ssvc_only.kev = Some(false);
        ssvc_only.epss_percentile = None;
        ssvc_only.vex_provenance = None;
        let md_ssvc = build_hover_markdown(&ssvc_only);
        assert!(md_ssvc.contains("**SSVC v2.1:** `Act`"));
        assert!(!md_ssvc.contains("BOD 26-04 SLA"));
        assert!(md_ssvc.contains("**Reachable:** not directly imported"));
        assert!(md_ssvc.contains("**KEV:** no"));
        assert!(md_ssvc.contains("**EPSS:** 91.2%"));
        assert!(!md_ssvc.contains("(p98.5)"));
        assert!(md_ssvc.contains("**VEX:** `affected`"));

        let mut sla_only = rich.clone();
        sla_only.ssvc_decision = None;
        sla_only.bod_26_04_sla = Some(Bod2604Sla::Days14);
        let md_sla = build_hover_markdown(&sla_only);
        assert!(md_sla.contains("**BOD 26-04 SLA:** 14 days"));
        assert!(!md_sla.contains("SSVC v2.1"));
    }

    #[test]
    fn hover_overlap_capping_and_empty_doc_range() {
        use uirapia_core::SsvcDecision;

        let rich = rich_hover_finding(Path::new("app.py"));
        let mut state = LspSessionState::new();
        let exact_empty = finding_utf16_range(&rich, &[]);
        assert_eq!(exact_empty.start_char, 4);
        assert_eq!(exact_empty.end_char, 5);

        let exact_many: Vec<Finding> = (0..MAX_HOVER_SECTIONS).map(|_| rich.clone()).collect();
        let exact_uri = "file:///ws/exact.py".to_string();
        assert!(state.upsert_open_doc(
            exact_uri.clone(),
            PathBuf::from("/ws"),
            PathBuf::from("/ws/exact.py"),
            "abcd_target_line\n".to_string(),
            build_cached_hovers(&exact_many, "abcd_target_line\n"),
        ));
        let mut exact_out = Vec::new();
        assert!(
            handle_hover(
                &mut exact_out,
                &state,
                &json!(1),
                Some(&json!({ "textDocument": { "uri": exact_uri }, "position": { "line": 0, "character": 4 } })),
            )
            .is_ok()
        );
        let exact_frames = decode_all_frames(&exact_out);
        let exact_val = exact_frames
            .first()
            .and_then(|v| v.pointer("/result/contents/value"))
            .and_then(Value::as_str)
            .unwrap_or("");
        assert_eq!(
            exact_val.matches("\n\n---\n\n").count(),
            MAX_HOVER_SECTIONS - 1
        );
        assert!(!exact_val.contains("_...and "));

        let uri = "file:///ws/overlap.py".to_string();
        let many: Vec<Finding> = (0..(MAX_HOVER_SECTIONS + 2))
            .map(|_| {
                let mut f = rich.clone();
                f.ssvc_decision = Some(SsvcDecision::Attend);
                f
            })
            .collect();
        let hovers = build_cached_hovers(&many, "abcd_target_line\nnext_line\n");
        assert!(state.upsert_open_doc(
            uri.clone(),
            PathBuf::from("/ws"),
            PathBuf::from("/ws/overlap.py"),
            "abcd_target_line\nnext_line\n".to_string(),
            hovers,
        ));
        let mut out = Vec::new();
        let ok = handle_hover(
            &mut out,
            &state,
            &json!(1),
            Some(
                &json!({ "textDocument": { "uri": uri }, "position": { "line": 0, "character": 4 } }),
            ),
        );
        assert!(ok.is_ok());
        let frames = decode_all_frames(&out);
        let val = frames
            .first()
            .and_then(|v| v.pointer("/result/contents/value"))
            .and_then(Value::as_str)
            .unwrap_or("");
        assert_eq!(val.matches("\n\n---\n\n").count(), MAX_HOVER_SECTIONS);
        assert!(val.contains("_...and 2 more finding(s) at this position._"));
    }

    #[test]
    fn hover_refreshes_on_watched_files_and_cached_did_save() {
        let Some(ws) = TestTempDir::new("hover-refresh") else {
            return;
        };
        let root = ws.path.canonicalize().unwrap_or_else(|_| ws.path.clone());
        let doc = root.join("app.py");
        assert!(fs::write(&doc, "x = 1\n").is_ok());
        let cfg = root.join("uirapia.toml");
        assert!(fs::write(&cfg, "").is_ok());
        let doc_uri = path_to_file_uri(&doc);
        let cfg_uri = path_to_file_uri(&cfg);
        let root_uri = path_to_file_uri(&root);

        let toggle = std::sync::atomic::AtomicBool::new(false);
        let msgs = vec![
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "workspaceFolders": [{ "uri": &root_uri, "name": "ws" }] } }),
            json!({ "jsonrpc": "2.0", "method": "textDocument/didOpen", "params": { "textDocument": { "uri": &doc_uri, "languageId": "python", "version": 1, "text": "x = 1\n" } } }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "textDocument/hover", "params": { "textDocument": { "uri": &doc_uri }, "position": { "line": 0, "character": 1 } } }),
            json!({ "jsonrpc": "2.0", "method": "workspace/didChangeWatchedFiles", "params": { "changes": [{ "uri": &cfg_uri, "type": 2 }] } }),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "textDocument/hover", "params": { "textDocument": { "uri": &doc_uri }, "position": { "line": 0, "character": 1 } } }),
            json!({ "jsonrpc": "2.0", "method": "textDocument/didSave", "params": { "textDocument": { "uri": &doc_uri } } }),
            json!({ "jsonrpc": "2.0", "id": 4, "method": "textDocument/hover", "params": { "textDocument": { "uri": &doc_uri }, "position": { "line": 0, "character": 1 } } }),
            json!({ "jsonrpc": "2.0", "id": 5, "method": "shutdown" }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ];
        let mut stream = Vec::new();
        for msg in &msgs {
            stream.extend(encode_frame(msg));
        }
        let mut output = Vec::new();
        let res = run_lsp_loop_with_context(
            Cursor::new(stream),
            &mut output,
            |_r, path, _text| {
                let first = toggle.swap(true, std::sync::atomic::Ordering::SeqCst);
                if first {
                    let mut f = Finding::new(
                        "UIRAPIA-REFRESH-001".to_string(),
                        EngineKind::Sast,
                        Severity::Medium,
                        Confidence::High,
                        "Refreshed finding".to_string(),
                        path.to_path_buf(),
                        SourcePosition::from_1_based(1, 1),
                        compute_fingerprint("UIRAPIA-REFRESH-001", "app.py", "r"),
                    );
                    f.end_line = std::num::NonZeroUsize::new(1);
                    LspScanOutput::new(vec![f])
                } else {
                    LspScanOutput::new(Vec::new())
                }
            },
            "0.3.0",
        );
        assert_eq!(res.ok(), Some(LspExitStatus::Clean));
        let frames = decode_all_frames(&output);
        let by_id = |id: u64| frames.iter().find(|f| f.get("id") == Some(&json!(id)));
        assert_eq!(by_id(2).and_then(|v| v.get("result")), Some(&Value::Null));
        assert!(
            by_id(3)
                .and_then(|v| v.pointer("/result/contents/value"))
                .and_then(Value::as_str)
                .is_some_and(|md| md.contains("UIRAPIA-REFRESH-001"))
        );
        assert!(
            by_id(4)
                .and_then(|v| v.pointer("/result/contents/value"))
                .and_then(Value::as_str)
                .is_some_and(|md| md.contains("UIRAPIA-REFRESH-001"))
        );
    }
}
