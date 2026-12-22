// SPDX-License-Identifier: Apache-2.0

//! Core domain model, single-pass workspace walker, UTF-8/UTF-16 `LineIndex`, `uirapia.toml`
//! configuration loader, secret redaction, snippet sanitization, and `OpenVEX` baseline filtering.

mod sbom;

use std::collections::{HashMap, HashSet};
use std::env;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::num::NonZeroUsize;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use ignore::WalkBuilder;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use sbom::{
    OpenVexRule, ParsedPurl, SbomComponent, SbomReport, SbomVulnerability, build_purl,
    current_utc_rfc3339, format_unix_utc_rfc3339, parse_purl,
};

/// Default maximum file size read into memory during a scan (`4 MiB`).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum baseline or `OpenVEX` file size accepted across core, CLI, LSP, and MCP (`32 MiB`).
pub const MAX_BASELINE_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum individual `SARIF` input file size accepted by `uirapia merge` (`64 MiB`).
pub const MAX_SARIF_INPUT_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum age in hours before `.uirapia-advisories.json` is considered stale (`7 days`).
pub const DEFAULT_MAX_ADVISORY_AGE_HOURS: u64 = 168;

const ONE: NonZeroUsize = NonZeroUsize::MIN;

/// Normalized vulnerability severity aligned with CVSS and SARIF 2.1.0 levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub const fn as_sarif_level(self) -> &'static str {
        match self {
            Self::Info | Self::Low => "note",
            Self::Medium => "warning",
            Self::High | Self::Critical => "error",
        }
    }

    /// Maps severity to LSP `DiagnosticSeverity` (`1` Error, `2` Warning, `3` Information).
    pub const fn as_lsp_severity(self) -> u8 {
        match self {
            Self::Critical | Self::High => 1,
            Self::Medium => 2,
            Self::Low | Self::Info => 3,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Detection confidence used alongside reachability, EPSS, and KEV for triage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            _ => None,
        }
    }
}

/// Validated Common Weakness Enumeration identifier (e.g., `CWE-89`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CweId(u32);

impl CweId {
    pub const fn new(number: u32) -> Option<Self> {
        if number == 0 {
            None
        } else {
            Some(Self(number))
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let digits = trimmed
            .strip_prefix("CWE-")
            .or_else(|| trimmed.strip_prefix("cwe-"))
            .unwrap_or(trimmed);
        digits.parse::<u32>().ok().and_then(Self::new)
    }

    pub const fn number(self) -> u32 {
        self.0
    }
}

impl fmt::Display for CweId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CWE-{}", self.0)
    }
}

impl Serialize for CweId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for CweId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid CWE identifier: {raw}")))
    }
}

/// 1-based UTF-8 source location.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SourcePosition {
    pub line: NonZeroUsize,
    pub column: NonZeroUsize,
}

impl SourcePosition {
    pub const fn new(line: NonZeroUsize, column: NonZeroUsize) -> Self {
        Self { line, column }
    }

    pub const fn one() -> Self {
        Self {
            line: ONE,
            column: ONE,
        }
    }

    pub fn from_1_based(line: usize, column: usize) -> Self {
        Self {
            line: NonZeroUsize::new(line).unwrap_or(ONE),
            column: NonZeroUsize::new(column).unwrap_or(ONE),
        }
    }
}

/// Engine category that produced a [`Finding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngineKind {
    Sast,
    Secrets,
    Sca,
    Iac,
}

impl EngineKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sast" => Some(Self::Sast),
            "secrets" => Some(Self::Secrets),
            "sca" => Some(Self::Sca),
            "iac" => Some(Self::Iac),
            _ => None,
        }
    }
}

/// Rule descriptor exported to CLI listings, MCP explanations, and SARIF `driver.rules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleMetadata {
    pub id: String,
    pub engine: EngineKind,
    pub languages: Vec<String>,
    pub severity: Severity,
    pub confidence: Confidence,
    pub cwe: Option<CweId>,
    pub owasp: Option<String>,
    pub message: String,
    pub remediation: String,
    pub references: Vec<String>,
}

/// Canonical security finding emitted by any Uirapia engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub engine: EngineKind,
    pub severity: Severity,
    pub confidence: Confidence,
    pub cwe: Option<CweId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owasp: Option<String>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    pub path: PathBuf,
    pub start: SourcePosition,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_line: Option<NonZeroUsize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reachable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epss: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_percentile: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kev: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vex_status: Option<String>,
}

/// Sorts security findings deterministically severity-first (`Critical` down to `Info`), then by
/// path, 1-based source position, rule ID, message, and fingerprint.
pub fn sort_findings_deterministic(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.start.line.cmp(&b.start.line))
            .then_with(|| a.start.column.cmp(&b.start.column))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.message.cmp(&b.message))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
}

/// Lazy line-offset table materialized on first position or snippet lookup (`u32` offsets).
#[derive(Debug, Clone)]
pub struct LineIndex {
    line_starts: OnceLock<Box<[u32]>>,
}

impl LineIndex {
    /// Creates an unmaterialized [`LineIndex`] (zero heap allocation until queried).
    pub const fn lazy() -> Self {
        Self {
            line_starts: OnceLock::new(),
        }
    }

    pub fn new(_content: &str) -> Self {
        Self::lazy()
    }

    fn offsets(&self, content: &str) -> &[u32] {
        self.line_starts.get_or_init(|| {
            let mut line_starts = vec![0u32];
            for (idx, byte) in content.bytes().enumerate() {
                if byte == b'\n' {
                    line_starts.push(u32::try_from(idx + 1).unwrap_or(u32::MAX));
                }
            }
            line_starts.into_boxed_slice()
        })
    }

    /// Maps a byte offset in `content` to a 1-based `(line, utf8_char_column)` position.
    pub fn position_at_byte(&self, content: &str, byte_offset: usize) -> SourcePosition {
        let clamped = byte_offset.min(content.len());
        let needle = u32::try_from(clamped).unwrap_or(u32::MAX);
        let starts = self.offsets(content);
        let line_idx = match starts.binary_search(&needle) {
            Ok(exact) => exact,
            Err(insert_pos) => insert_pos.saturating_sub(1),
        };
        let line_start = starts.get(line_idx).map_or(0, |&v| v as usize);
        let col_chars = content
            .get(line_start..clamped)
            .map_or(0, |slice| slice.chars().count());
        SourcePosition::from_1_based(line_idx + 1, col_chars + 1)
    }

    /// Converts a 1-based [`SourcePosition`] (UTF-8 scalar column) into 0-based `(line, utf16_col)`
    /// required by `LSP` 3.17 default `UTF-16` position encoding.
    pub fn to_lsp_utf16(&self, content: &str, pos: SourcePosition) -> (usize, usize) {
        let line_idx = pos.line.get().saturating_sub(1);
        let char_offset = pos.column.get().saturating_sub(1);
        let starts = self.offsets(content);
        let Some(&start_u32) = starts.get(line_idx) else {
            return (line_idx, char_offset);
        };
        let start = start_u32 as usize;
        let end = starts
            .get(line_idx + 1)
            .map_or(content.len(), |&next| (next as usize).saturating_sub(1));
        let Some(line_str) = content.get(start..end) else {
            return (line_idx, char_offset);
        };
        let utf16_col: usize = line_str
            .chars()
            .take(char_offset)
            .map(char::len_utf16)
            .sum();
        (line_idx, utf16_col)
    }

    /// Returns the raw untrimmed slice for 1-based `line` (without trailing `\r`/`\n`).
    pub fn raw_line<'a>(&self, content: &'a str, line: NonZeroUsize) -> Option<&'a str> {
        let idx = line.get() - 1;
        let starts = self.offsets(content);
        let start = *starts.get(idx)? as usize;
        let end = starts
            .get(idx + 1)
            .map_or(content.len(), |&next| (next as usize).saturating_sub(1));
        content.get(start..end).map(|s| s.trim_end_matches('\r'))
    }

    /// Extracts a sanitized single-line preview for a 1-based `line`.
    pub fn sanitized_line(&self, content: &str, line: NonZeroUsize) -> Option<String> {
        self.raw_line(content, line)
            .map(|raw| sanitize_snippet(raw.trim()))
    }
}

/// Maximum resulting document size accepted by [`apply_lsp_utf16_change`] (`16 MiB`).
const MAX_LSP_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;

fn line_utf16_col_to_byte(line_content: &str, target_utf16: usize) -> usize {
    let mut utf16_acc = 0usize;
    for (byte_idx, ch) in line_content.char_indices() {
        if utf16_acc >= target_utf16 {
            return byte_idx;
        }
        let next_utf16 = utf16_acc.saturating_add(ch.len_utf16());
        if next_utf16 > target_utf16 {
            // `target_utf16` landed inside a UTF-16 surrogate pair; snap to the scalar boundary.
            return byte_idx;
        }
        utf16_acc = next_utf16;
    }
    line_content.len()
}

fn lsp_utf16_pos_to_byte(text: &str, target_line: usize, target_utf16: usize) -> usize {
    let mut current_line = 0usize;
    let mut line_start = 0usize;
    for (idx, byte) in text.bytes().enumerate() {
        if byte == b'\n' {
            if current_line == target_line {
                let raw_line = text.get(line_start..idx).unwrap_or("");
                let content = raw_line.strip_suffix('\r').unwrap_or(raw_line);
                return line_start + line_utf16_col_to_byte(content, target_utf16);
            }
            current_line += 1;
            line_start = idx + 1;
        }
    }
    if current_line == target_line {
        let raw_line = text.get(line_start..).unwrap_or("");
        return line_start + line_utf16_col_to_byte(raw_line, target_utf16);
    }
    text.len()
}

/// Applies an `LSP` 0-based `UTF-16` ranged text edit (`start..end` replaced with `replacement`).
///
/// Out-of-bounds lines clamp to `text.len()`, out-of-bounds `utf16` columns clamp to the end of
/// the line content (excluding trailing `\r`/`\n`), and mid-surrogate-pair offsets snap cleanly to
/// the scalar boundary. Returns `None` for inverted ranges or if the resulting buffer exceeds
/// `16 MiB`.
pub fn apply_lsp_utf16_change(
    text: &str,
    start_line: usize,
    start_utf16: usize,
    end_line: usize,
    end_utf16: usize,
    replacement: &str,
) -> Option<String> {
    if start_line > end_line || (start_line == end_line && start_utf16 > end_utf16) {
        return None;
    }
    let start_byte = lsp_utf16_pos_to_byte(text, start_line, start_utf16);
    let end_byte = lsp_utf16_pos_to_byte(text, end_line, end_utf16);
    if start_byte > end_byte {
        return None;
    }
    let suffix_len = text.len().checked_sub(end_byte)?;
    let new_len = start_byte
        .checked_add(replacement.len())?
        .checked_add(suffix_len)?;
    if new_len > MAX_LSP_DOCUMENT_BYTES {
        return None;
    }
    let prefix = text.get(..start_byte)?;
    let suffix = text.get(end_byte..)?;
    let mut out = String::with_capacity(new_len);
    out.push_str(prefix);
    out.push_str(replacement);
    out.push_str(suffix);
    Some(out)
}

fn sha256_to_hex(digest: impl AsRef<[u8]>) -> String {
    let bytes = digest.as_ref();
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Computes a deterministic `uirapia/v1` `SHA-256` hex fingerprint for deduplication and `OpenVEX` baselines.
pub fn compute_fingerprint(rule_id: &str, rel_path: &str, structural_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b":");
    hasher.update(rel_path.as_bytes());
    hasher.update(b":");
    hasher.update(structural_token.trim().as_bytes());
    sha256_to_hex(hasher.finalize())
}

/// Computes an irreversible, collision-free `uirapia/v2` `SHA-256` hex fingerprint for detected
/// secrets without storing or exposing plaintext secret material.
pub fn compute_secret_fingerprint_v2(rule_id: &str, rel_path: &str, raw_secret: &str) -> String {
    let mut inner = Sha256::new();
    inner.update(b"uirapia-secret-fp-v2:");
    inner.update(raw_secret.as_bytes());
    let secret_digest = sha256_to_hex(inner.finalize());

    let mut outer = Sha256::new();
    outer.update(b"uirapia/v2:secret\0");
    outer.update(rule_id.as_bytes());
    outer.update(b"\0");
    outer.update(rel_path.as_bytes());
    outer.update(b"\0");
    outer.update(secret_digest.as_bytes());
    sha256_to_hex(outer.finalize())
}

/// Normalizes structural AST/IaC text for `uirapia/v2` fingerprints by collapsing whitespace runs
/// into single spaces and capping output length cleanly at a UTF-8 boundary (`<= 512` bytes).
pub fn normalize_structural_token(raw: &str) -> String {
    const MAX_TOKEN_BYTES: usize = 512;
    let mut out = String::new();
    for part in raw.split_whitespace() {
        let sep_len = usize::from(!out.is_empty());
        if out.len() + sep_len >= MAX_TOKEN_BYTES {
            break;
        }
        let remaining = MAX_TOKEN_BYTES.saturating_sub(out.len() + sep_len);
        let chunk = if part.len() <= remaining {
            part
        } else {
            let mut cut = remaining;
            while cut > 0 && !part.is_char_boundary(cut) {
                cut -= 1;
            }
            part.get(..cut).unwrap_or("")
        };
        if chunk.is_empty() {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(chunk);
        if chunk.len() < part.len() {
            break;
        }
    }
    out
}

/// Computes a line-shift-resilient `uirapia/v2` `SHA-256` hex fingerprint anchored on enclosing
/// scope, normalized structural token text, and deterministic within-scope occurrence ordinal.
pub fn compute_fingerprint_v2(
    rule_id: &str,
    rel_path: &str,
    scope: &str,
    structural_token: &str,
    occurrence_ordinal: usize,
) -> String {
    let norm_scope = normalize_structural_token(scope);
    let norm_tok = normalize_structural_token(structural_token);
    let mut hasher = Sha256::new();
    hasher.update(b"uirapia/v2\0");
    hasher.update(rule_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(rel_path.as_bytes());
    hasher.update(b"\0");
    hasher.update(norm_scope.as_bytes());
    hasher.update(b"\0");
    hasher.update(norm_tok.as_bytes());
    hasher.update(b"\0");
    hasher.update(occurrence_ordinal.to_string().as_bytes());
    sha256_to_hex(hasher.finalize())
}

/// Disambiguates duplicate identical `uirapia/v2` fingerprints within the same file/scope using
/// deterministic source-order occurrence ordinals while leaving distinct findings untouched.
pub fn disambiguate_v2_fingerprints(findings: &mut [Finding]) {
    let mut seen_counts: HashMap<String, usize> = HashMap::with_capacity(findings.len());
    for finding in findings {
        let base_fp = finding.fingerprint.clone();
        let entry = seen_counts.entry(base_fp).or_insert(0);
        let ordinal = *entry;
        *entry += 1;
        if ordinal > 0 {
            let mut hasher = Sha256::new();
            hasher.update(b"uirapia/v2:ord\0");
            hasher.update(finding.fingerprint.as_bytes());
            hasher.update(b"\0");
            hasher.update(ordinal.to_string().as_bytes());
            finding.fingerprint = sha256_to_hex(hasher.finalize());
        }
    }
}

#[cfg(unix)]
const fn unix_o_nonblock_flag() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o4_000
    }
    #[cfg(all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64")))]
    {
        0o200
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0o40_000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x4
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "m68k",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        )
    ))]
    {
        0o400_000
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o100_000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x100
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "m68k",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

fn open_regular_file_checked(
    path: &Path,
    max_bytes: Option<u64>,
    reject_symlink: bool,
) -> Result<(fs::File, fs::Metadata), String> {
    let lstat = fs::symlink_metadata(path)
        .map_err(|err| format!("failed inspecting `{}`: {err}", path.display()))?;
    if reject_symlink && lstat.file_type().is_symlink() {
        return Err(format!("refusing symlinked file `{}`", path.display()));
    }
    let pre_meta = if reject_symlink {
        lstat
    } else {
        fs::metadata(path)
            .map_err(|err| format!("failed inspecting `{}`: {err}", path.display()))?
    };
    if !pre_meta.file_type().is_file() {
        return Err(format!("path `{}` is not a regular file", path.display()));
    }
    if let Some(limit) = max_bytes
        && pre_meta.len() > limit
    {
        return Err(format!(
            "file `{}` exceeds {limit} byte limit",
            path.display()
        ));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut flags = unix_o_nonblock_flag();
        if reject_symlink {
            flags |= unix_o_nofollow_flag();
        }
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    let file = opts
        .open(path)
        .map_err(|err| format!("failed opening `{}`: {err}", path.display()))?;
    let fd_meta = file
        .metadata()
        .map_err(|err| format!("failed inspecting opened `{}`: {err}", path.display()))?;
    if !fd_meta.file_type().is_file() {
        return Err(format!("path `{}` is not a regular file", path.display()));
    }
    if let Some(limit) = max_bytes
        && fd_meta.len() > limit
    {
        return Err(format!(
            "file `{}` exceeds {limit} byte limit",
            path.display()
        ));
    }
    #[cfg(unix)]
    if reject_symlink {
        use std::os::unix::fs::MetadataExt as _;
        if (fd_meta.dev(), fd_meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return Err(format!(
                "refusing concurrent replacement of `{}`",
                path.display()
            ));
        }
    }
    Ok((file, fd_meta))
}

/// Opens a verified regular file for streaming reads with `O_NONBLOCK` (and `O_NOFOLLOW` plus
/// `(dev, ino)` verification on Unix when `reject_symlink` is `true`).
///
/// # Examples
///
/// ```
/// # use std::io::Read as _;
/// let dir = tempfile::tempdir().unwrap();
/// let file_path = dir.path().join("sample.txt");
/// std::fs::write(&file_path, b"hello").unwrap();
///
/// let mut file = uirapia_core::open_regular_file_for_read(&file_path, true).unwrap();
/// let mut out = String::new();
/// file.read_to_string(&mut out).unwrap();
/// assert_eq!(out, "hello");
/// ```
pub fn open_regular_file_for_read(path: &Path, reject_symlink: bool) -> Result<fs::File, String> {
    let (file, _) = open_regular_file_checked(path, None, reject_symlink)?;
    Ok(file)
}

/// Reads up to `max_bytes` from a verified regular file without following symlinks (when
/// `reject_symlink` is `true`) or blocking on Unix FIFOs (`O_NONBLOCK`), verifying `is_file()`,
/// `(dev, ino)` identity, and exact `max_bytes + 1` read bounds.
///
/// # Examples
///
/// ```
/// let dir = tempfile::tempdir().unwrap();
/// let file_path = dir.path().join("data.txt");
/// std::fs::write(&file_path, b"abcd").unwrap();
///
/// assert_eq!(
///     uirapia_core::read_bounded_regular_file(&file_path, 4, true).unwrap(),
///     b"abcd"
/// );
/// assert!(uirapia_core::read_bounded_regular_file(&file_path, 3, true).is_err());
/// ```
pub fn read_bounded_regular_file(
    path: &Path,
    max_bytes: u64,
    reject_symlink: bool,
) -> Result<Vec<u8>, String> {
    let (file, fd_meta) = open_regular_file_checked(path, Some(max_bytes), reject_symlink)?;
    let cap = usize::try_from(fd_meta.len()).unwrap_or(0).min(1024 * 1024);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| format!("failed reading `{}`: {err}", path.display()))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(format!(
            "file `{}` exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    Ok(buf)
}

/// Atomically writes `bytes` to `path` via a unique sibling temporary file and `rename`, rejecting
/// both live and dangling symlinks as well as non-regular targets.
///
/// # Examples
///
/// ```
/// let dir = tempfile::tempdir().unwrap();
/// let target = dir.path().join("config.json");
/// uirapia_core::safe_write_file_atomic_no_symlink(&target, b"{\"ok\":true}\n").unwrap();
/// assert_eq!(std::fs::read(&target).unwrap(), b"{\"ok\":true}\n");
/// ```
pub fn safe_write_file_atomic_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), String> {
    safe_write_file_atomic_no_symlink_with_mode(path, bytes, None)
}

/// Atomically writes `bytes` to `path` with optional Unix file permissions applied at temp-file
/// creation time (`O_CREAT | O_EXCL`), rejecting live/dangling symlinks and non-regular targets.
///
/// # Examples
///
/// ```
/// let dir = tempfile::tempdir().unwrap();
/// let target = dir.path().join("state.toml");
/// uirapia_core::safe_write_file_atomic_no_symlink_with_mode(
///     &target,
///     b"key = \"value\"\n",
///     Some(0o600),
/// ).unwrap();
/// assert_eq!(std::fs::read(&target).unwrap(), b"key = \"value\"\n");
/// ```
pub fn safe_write_file_atomic_no_symlink_with_mode(
    path: &Path,
    bytes: &[u8],
    unix_mode: Option<u32>,
) -> Result<(), String> {
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    let Some(file_name) = path.file_name().filter(|n| !n.is_empty()) else {
        return Err(format!("target path `{}` has no file name", path.display()));
    };
    let _ = file_name;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlinked target `{}`", path.display()));
            }
            if !meta.file_type().is_file() {
                return Err(format!("target `{}` is not a regular file", path.display()));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(format!(
                "failed inspecting target `{}`: {err}",
                path.display()
            ));
        }
    }

    let pid = std::process::id();
    let subsec = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());

    let mut opened: Option<(fs::File, PathBuf)> = None;
    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..16 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".uirapia-tmp-{pid}-{seq}-{subsec}"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = unix_mode;
        match opts.open(&tmp_path) {
            Ok(file) => {
                opened = Some((file, tmp_path));
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(err);
            }
            Err(err) => {
                return Err(format!(
                    "failed creating temporary file in `{}`: {err}",
                    parent.display()
                ));
            }
        }
    }

    let Some((mut file, tmp_path)) = opened else {
        return Err(format!(
            "failed creating unique temporary file in `{}`: {}",
            parent.display(),
            last_err.map_or_else(|| "AlreadyExists".to_string(), |e| e.to_string())
        ));
    };

    let write_res = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed writing temporary file `{}`: {err}",
            tmp_path.display()
        ));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed replacing target `{}`: {err}",
            path.display()
        ));
    }
    Ok(())
}

/// Streams `path` in `16 KiB` chunks into `SHA-256` after verifying it is a non-symlinked regular
/// file (`O_NOFOLLOW` + `O_NONBLOCK` on Unix) and returns its lowercase 64-char hex digest.
pub fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut file = open_regular_file_for_read(path, true).map_err(|err| {
        format!(
            "failed opening {} for SHA-256 verification: {err}",
            path.display()
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| format!("failed reading {}: {err}", path.display()))?;
        if n == 0 {
            break;
        }
        if let Some(chunk) = buf.get(..n) {
            hasher.update(chunk);
        }
    }
    Ok(sha256_to_hex(hasher.finalize()))
}

/// Validates a Uirapia external plugin name (`1..=48` chars of `[a-z0-9_-]`, starting with `[a-z0-9]`).
pub fn validate_plugin_name(raw: &str) -> Result<&str, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 48 {
        return Err(format!(
            "invalid plugin name `{raw}` (expected 1..=48 `[a-z0-9_-]` characters)"
        ));
    }
    let mut bytes = trimmed.bytes();
    let Some(first) = bytes.next() else {
        return Err(format!("invalid plugin name `{raw}`"));
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(format!(
            "invalid plugin name `{raw}` (must start with lowercase ASCII letter or digit)"
        ));
    }
    if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
        return Err(format!(
            "invalid plugin name `{raw}` (allowed characters: `a-z`, `0-9`, `-`, `_`)"
        ));
    }
    if matches!(
        trimmed,
        "scan"
            | "image"
            | "sbom"
            | "advisories"
            | "rules"
            | "merge"
            | "mcp"
            | "lsp"
            | "init"
            | "plugin"
            | "version"
            | "help"
    ) {
        return Err(format!(
            "plugin name `{trimmed}` collides with a built-in Uirapia subcommand"
        ));
    }
    Ok(trimmed)
}

/// Redacts a raw secret string so credentials are never leaked in SARIF, logs, or MCP payloads.
///
/// Short credentials (`<= 12` chars) are completely masked; medium (`13..=15`) keep only a 3-char
/// prefix; longer tokens (`>= 16`) keep at most 4 prefix + 2 suffix characters.
pub fn redact_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 12 {
        return "********".to_string();
    }
    if chars.len() < 16 {
        let prefix: String = chars.iter().take(3).collect();
        return format!("{prefix}****");
    }
    let prefix: String = chars.iter().take(4).collect();
    let suffix: String = chars.iter().skip(chars.len() - 2).collect();
    format!("{prefix}****{suffix}")
}

/// Strips ANSI escape sequences and ASCII/Unicode control characters from untrusted code snippets,
/// capping output length at 240 characters.
pub fn sanitize_snippet(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(240));
    let mut char_count = 0usize;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if char_count >= 240 {
            cleaned.push_str("...");
            break;
        }
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                let _ = chars.next();
                for esc_ch in chars.by_ref() {
                    if ('@'..='~').contains(&esc_ch) {
                        break;
                    }
                }
            }
            continue;
        }
        if ch == '\t' {
            cleaned.push(' ');
            char_count += 1;
        } else if !ch.is_control() && !is_bidi_override(ch) {
            cleaned.push(ch);
            char_count += 1;
        }
    }
    cleaned
}

/// Detects Unicode `BiDi` Trojan-Source control characters (`CVE-2021-42574`).
pub const fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{061C}'
    )
}

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const MACHO_MAGIC_64: [u8; 4] = [0xCF, 0xFA, 0xED, 0xFE];
const WASM_MAGIC: [u8; 4] = [0x00, b'a', b's', b'm'];
const PDF_MAGIC: [u8; 4] = *b"%PDF";
const ZIP_MAGIC: [u8; 4] = [b'P', b'K', 0x03, 0x04];
const UTF32_LE_BOM: [u8; 4] = [0xFF, 0xFE, 0x00, 0x00];
const UTF32_BE_BOM: [u8; 4] = [0x00, 0x00, 0xFE, 0xFF];
const PE_MZ_MAGIC: [u8; 2] = *b"MZ";

/// Safely inspects up to the first 8 KiB of `bytes` to classify binary blobs without panicking.
pub fn is_probably_binary(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if let Some(head4) = bytes.get(..4)
        && (head4 == ELF_MAGIC
            || head4 == MACHO_MAGIC_64
            || head4 == WASM_MAGIC
            || head4 == PDF_MAGIC
            || head4 == ZIP_MAGIC
            || head4 == UTF32_LE_BOM
            || head4 == UTF32_BE_BOM)
    {
        return true;
    }
    if bytes.get(..2) == Some(&PE_MZ_MAGIC) {
        return true;
    }
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return false;
    }
    let sample_len = bytes.len().min(8192);
    bytes
        .get(..sample_len)
        .is_some_and(|window| window.contains(&0))
}

/// Safely decodes `UTF-8` or `UTF-16` text bytes into a [`String`], rejecting binary payloads.
pub fn decode_text_bytes(bytes: &[u8]) -> Option<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        if rest.len() % 2 != 0 {
            return None;
        }
        let (chunks, _) = rest.as_chunks::<2>();
        let u16s: Vec<u16> = chunks.iter().copied().map(u16::from_le_bytes).collect();
        return String::from_utf16(&u16s)
            .ok()
            .map(|s| s.strip_prefix('\u{FEFF}').map_or(s.clone(), str::to_owned));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        if rest.len() % 2 != 0 {
            return None;
        }
        let (chunks, _) = rest.as_chunks::<2>();
        let u16s: Vec<u16> = chunks.iter().copied().map(u16::from_be_bytes).collect();
        return String::from_utf16(&u16s)
            .ok()
            .map(|s| s.strip_prefix('\u{FEFF}').map_or(s.clone(), str::to_owned));
    }
    let utf8_slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    std::str::from_utf8(utf8_slice).ok().map(str::to_owned)
}

fn decode_text_owned(mut bytes: Vec<u8>) -> Option<String> {
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return decode_text_bytes(&bytes);
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        bytes.drain(..3);
    }
    String::from_utf8(bytes).ok()
}

fn normalize_lexical_components(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push(comp);
                }
            }
            Component::Normal(seg) => {
                out.push(seg);
                if fs::symlink_metadata(&out).is_ok_and(|m| m.file_type().is_symlink())
                    && let Ok(canon) = fs::canonicalize(&out)
                {
                    out = canon;
                }
            }
            other => out.push(other),
        }
    }
    if out.as_os_str().is_empty() && !path.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn absolutize_for_root_discovery(initial: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(initial) {
        return canonical;
    }
    let joined = if initial.as_os_str().is_empty() {
        env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    } else if initial.is_relative() {
        env::current_dir().map_or_else(|_| initial.to_path_buf(), |cwd| cwd.join(initial))
    } else {
        initial.to_path_buf()
    };
    let candidate = normalize_lexical_components(&joined);
    let mut tail: Vec<OsString> = Vec::new();
    let mut cursor = Some(candidate.as_path());
    while let Some(path) = cursor {
        if let Ok(canonical) = fs::canonicalize(path) {
            let mut resolved = canonical;
            for segment in tail.into_iter().rev() {
                resolved.push(segment);
            }
            return resolved;
        }
        let Some(name) = path.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        cursor = path.parent();
    }
    candidate
}

/// Discovers the repository or workspace root starting from `start`.
///
/// Walks upward from the canonical path (resolving non-existent relative tails against CWD)
/// until a directory containing `.git` or `uirapia.toml` is found.
pub fn discover_workspace_root(start: &Path) -> PathBuf {
    let initial = if start.is_file() {
        start
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    } else {
        start
    };
    let canonical = absolutize_for_root_discovery(initial);
    for ancestor in canonical.ancestors() {
        if ancestor.join(".git").exists() || ancestor.join("uirapia.toml").is_file() {
            return ancestor.to_path_buf();
        }
    }
    canonical
}

/// Normalizes a path relative to `root` using forward slashes, rejecting parent (`..`) escapes.
pub fn normalize_rel_path(root: &Path, full_path: &Path) -> Option<PathBuf> {
    let stripped = full_path.strip_prefix(root).unwrap_or(full_path);
    let mut parts = Vec::new();
    for comp in stripped.components() {
        match comp {
            Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        return full_path
            .file_name()
            .map(|n| PathBuf::from(n.to_string_lossy().into_owned()));
    }
    Some(PathBuf::from(parts.join("/")))
}

/// Parses `raw` as a `uirapia.toml` [`UirapiaConfig`] document (for fuzz targets and external
/// callers without direct `toml` dependency coupling), rejecting unknown fields and invalid values.
pub fn parse_uirapia_config_toml(raw: &str) -> Result<UirapiaConfig, String> {
    let cfg: UirapiaConfig = toml::from_str(raw).map_err(|err| format!("invalid TOML: {err}"))?;
    cfg.validate()?;
    Ok(cfg)
}

/// Controls how `.git` commit history secret scanning behaves when `.git` metadata is absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum GitHistoryMode {
    #[default]
    Never,
    Auto,
    Always,
}

impl GitHistoryMode {
    /// Parses `"never" | "auto" | "always"` (plus boolean aliases `"true"`/`"false"`/`"on"`/`"off"`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "never" | "false" | "off" => Some(Self::Never),
            "auto" => Some(Self::Auto),
            "always" | "true" | "on" => Some(Self::Always),
            _ => None,
        }
    }

    /// Returns `true` when commit history scanning is requested (`Auto` or `Always`).
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Never)
    }
}

impl<'de> Deserialize<'de> for GitHistoryMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct GitHistoryModeVisitor;

        impl serde::de::Visitor<'_> for GitHistoryModeVisitor {
            type Value = GitHistoryMode;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("`never`, `auto`, `always`, or a boolean")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(if v {
                    GitHistoryMode::Always
                } else {
                    GitHistoryMode::Never
                })
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                GitHistoryMode::parse(v).ok_or_else(|| {
                    E::invalid_value(serde::de::Unexpected::Str(v), &"never|auto|always")
                })
            }
        }

        deserializer.deserialize_any(GitHistoryModeVisitor)
    }
}

/// Offline `SCA` advisory cache freshness telemetry surfaced alongside scan results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanAdvisoriesStatus {
    /// `"missing"`, `"stale"`, `"fresh"`, or `"invalid"`.
    pub cache_state: String,
    pub effective_advisories: usize,
    pub workspace_lockfiles: usize,
    pub sync_recommended: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_age_hours: Option<u64>,
    pub max_age_hours: u64,
}

/// Parsed `uirapia.toml` workspace configuration.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UirapiaConfig {
    #[serde(default)]
    pub scan: ScanSectionConfig,
    #[serde(default)]
    pub rules: RulesSectionConfig,
    #[serde(default)]
    pub advisories: AdvisoriesSectionConfig,
}

/// Workspace `[scan]` configuration section inside `uirapia.toml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanSectionConfig {
    pub fail_on: Option<Severity>,
    pub max_file_bytes: Option<u64>,
    pub max_history_commits: Option<usize>,
    #[serde(default)]
    pub git_history: Option<GitHistoryMode>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

/// Custom declarative rule directory configuration (`[rules]` section in `uirapia.toml`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesSectionConfig {
    #[serde(default)]
    pub dirs: Vec<String>,
}

/// Offline `OSV` advisory freshness gate configuration (`[advisories]` section in `uirapia.toml`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoriesSectionConfig {
    #[serde(default)]
    pub require_fresh: bool,
    pub max_age_hours: Option<u64>,
}

impl UirapiaConfig {
    /// Validates semantic invariants on a parsed [`UirapiaConfig`] (for example, `scan.max_file_bytes > 0`).
    pub fn validate(&self) -> Result<(), String> {
        if self.scan.max_file_bytes == Some(0) {
            return Err("invalid `scan.max_file_bytes`: must be greater than 0".to_string());
        }
        Ok(())
    }

    /// Loads `<workspace_root>/uirapia.toml` if present; returns `Ok(default)` when absent, or
    /// `Err` if the TOML file is symlinked, non-regular, oversized, malformed, contains unknown
    /// keys, or violates [`UirapiaConfig::validate`].
    pub fn load_from_root(workspace_root: &Path) -> Result<Self, String> {
        const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
        let cfg_path = workspace_root.join("uirapia.toml");
        if let Err(err) = fs::symlink_metadata(&cfg_path)
            && err.kind() == std::io::ErrorKind::NotFound
        {
            return Ok(Self::default());
        }
        let buf = read_bounded_regular_file(&cfg_path, MAX_CONFIG_BYTES, true).map_err(|err| {
            if err.contains("refusing symlinked file") {
                format!("refusing symlinked config file `{}`", cfg_path.display())
            } else {
                err
            }
        })?;
        let raw = String::from_utf8(buf)
            .map_err(|err| format!("failed reading {}: {err}", cfg_path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .map_err(|err| format!("invalid TOML in {}: {err}", cfg_path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }
}

/// Pre-loaded text file produced once per scan and shared across all engines.
#[derive(Debug, Clone)]
pub struct ScannedFile {
    pub abs_path: PathBuf,
    pub rel_path: PathBuf,
    pub content: String,
    pub line_index: LineIndex,
}

impl ScannedFile {
    pub fn rel_path_str(&self) -> String {
        self.rel_path.to_string_lossy().replace('\\', "/")
    }

    pub fn abs_path_str(&self) -> String {
        self.abs_path.to_string_lossy().replace('\\', "/")
    }

    pub fn extension_str(&self) -> Option<&str> {
        self.rel_path.extension().and_then(|s| s.to_str())
    }

    pub fn extension_lower(&self) -> Option<String> {
        self.extension_str().map(str::to_ascii_lowercase)
    }

    pub fn file_name_str(&self) -> Option<&str> {
        self.rel_path.file_name().and_then(|s| s.to_str())
    }
}

/// Configuration for [`collect_workspace_files`].
#[derive(Debug, Clone)]
pub struct WalkConfig {
    pub max_file_bytes: u64,
    pub git_diff_ref: Option<String>,
    pub exclude_prefixes: Vec<String>,
}

impl Default for WalkConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            git_diff_ref: None,
            exclude_prefixes: Vec::new(),
        }
    }
}

fn should_skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "target"
            | "node_modules"
            | "vendor"
            | "dist"
            | ".horusec"
            | ".venv"
            | "venv"
            | "__pycache__"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
            | ".next"
            | ".beads"
            | "coverage"
    )
}

/// Returns `true` when `rel_path` matches any configured exclude path prefix.
pub fn is_path_excluded(rel_path: &Path, exclude_prefixes: &[String]) -> bool {
    let rel_str = rel_path.to_string_lossy().replace('\\', "/");
    exclude_prefixes.iter().any(|prefix| {
        let clean = prefix.trim().trim_matches('/');
        !clean.is_empty()
            && (rel_str == clean
                || rel_str
                    .strip_prefix(clean)
                    .is_some_and(|rest| rest.starts_with('/')))
    })
}

/// Validates a user- or tool-supplied Git revision expression before passing it to `git`.
pub fn validate_git_ref(git_ref: &str) -> Result<&str, String> {
    let trimmed = git_ref.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.chars().any(char::is_control) {
        return Err(format!("invalid git ref `{git_ref}`"));
    }
    Ok(trimmed)
}

fn parse_git_nul_paths(stdout: &[u8], out: &mut HashSet<PathBuf>) {
    for raw in stdout.split(|&b| b == b'\0') {
        if raw.is_empty() {
            continue;
        }
        out.insert(PathBuf::from(String::from_utf8_lossy(raw).into_owned()));
    }
}

/// Queries tracked changes (`git diff -z --name-only --relative <git_ref>`) unioned with untracked
/// non-ignored working-tree files (`git ls-files -z --others --exclude-standard`) safely.
pub fn git_changed_rel_paths(scan_dir: &Path, git_ref: &str) -> Result<HashSet<PathBuf>, String> {
    let trimmed_ref = validate_git_ref(git_ref)?;
    let diff_out = Command::new("git")
        .env("LC_ALL", "C")
        .args([
            "--no-pager",
            "-c",
            "core.quotepath=false",
            "-c",
            "core.fsmonitor=false",
            "diff",
            "-z",
            "--name-only",
            "--relative",
            trimmed_ref,
            "--",
        ])
        .current_dir(scan_dir)
        .output()
        .map_err(|err| format!("failed invoking `git diff`: {err}"))?;
    if !diff_out.status.success() {
        let stderr = String::from_utf8_lossy(&diff_out.stderr);
        return Err(format!("`git diff` failed: {}", stderr.trim()));
    }
    let mut set = HashSet::new();
    parse_git_nul_paths(&diff_out.stdout, &mut set);

    let untracked_out = Command::new("git")
        .env("LC_ALL", "C")
        .args([
            "--no-pager",
            "-c",
            "core.quotepath=false",
            "-c",
            "core.fsmonitor=false",
            "ls-files",
            "-z",
            "--others",
            "--exclude-standard",
            "--",
        ])
        .current_dir(scan_dir)
        .output()
        .map_err(|err| format!("failed invoking `git ls-files`: {err}"))?;
    if !untracked_out.status.success() {
        let stderr = String::from_utf8_lossy(&untracked_out.stderr);
        return Err(format!("`git ls-files` failed: {}", stderr.trim()));
    }
    parse_git_nul_paths(&untracked_out.stdout, &mut set);
    Ok(set)
}

fn resolve_confined_rel(root: &Path, target: &Path) -> Option<(PathBuf, PathBuf)> {
    if let Ok(rel) = target.strip_prefix(root) {
        return Some((root.to_path_buf(), rel.to_path_buf()));
    }
    if root == Path::new(".") && target.is_relative() {
        return Some((PathBuf::from("."), target.to_path_buf()));
    }
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    if let Ok(rel) = target.strip_prefix(&canon_root) {
        return Some((canon_root, rel.to_path_buf()));
    }
    let ancestors: Vec<&Path> = target.ancestors().collect();
    for anc in ancestors.into_iter().rev() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        if fs::canonicalize(anc).ok().as_ref() == Some(&canon_root)
            && let Ok(rel) = target.strip_prefix(anc)
        {
            return Some((anc.to_path_buf(), rel.to_path_buf()));
        }
    }
    None
}

fn ensure_or_create_dir_no_symlink(cur: &Path) -> Result<(), String> {
    match fs::symlink_metadata(cur) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlinked directory `{}`", cur.display()));
            }
            if !meta.file_type().is_dir() {
                return Err(format!("path `{}` is not a directory", cur.display()));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => match fs::create_dir(cur) {
            Ok(()) => Ok(()),
            Err(create_err) if create_err.kind() == std::io::ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(cur)
                    .map_err(|e| format!("failed inspecting directory `{}`: {e}", cur.display()))?;
                if meta.file_type().is_symlink() {
                    return Err(format!("refusing symlinked directory `{}`", cur.display()));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!("path `{}` is not a directory", cur.display()));
                }
                Ok(())
            }
            Err(create_err) => Err(format!(
                "failed creating directory `{}`: {create_err}",
                cur.display()
            )),
        },
        Err(err) => Err(format!(
            "failed inspecting directory `{}`: {err}",
            cur.display()
        )),
    }
}

/// Verifies that no symlinked or escaping path component exists between `root` and `target`.
///
/// Anchors `target` on the shortest ancestor that canonicalizes to `root` (so OS ancestor
/// symlinks above `root`, such as `/tmp -> /private/tmp`, remain supported), rejects `..` escapes
/// above the anchored root, and allows a missing final leaf component only when
/// `allow_missing_leaf` is `true`.
///
/// # Examples
///
/// ```
/// let dir = tempfile::tempdir().unwrap();
/// let nested = dir.path().join("sub");
/// std::fs::create_dir_all(&nested).unwrap();
/// let target = nested.join("new.json");
///
/// assert!(uirapia_core::ensure_no_symlink_between(dir.path(), &target, true).is_ok());
/// assert!(uirapia_core::ensure_no_symlink_between(dir.path(), &target, false).is_err());
/// ```
pub fn ensure_no_symlink_between(
    root: &Path,
    target: &Path,
    allow_missing_leaf: bool,
) -> Result<(), String> {
    let Some((base_dir, rel)) = resolve_confined_rel(root, target) else {
        return Err(format!(
            "path `{}` is outside workspace root `{}`",
            target.display(),
            root.display()
        ));
    };
    let comps: Vec<Component<'_>> = rel.components().collect();
    let mut cur = base_dir;
    let mut depth = 0usize;
    for (idx, comp) in comps.iter().enumerate() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if depth > 0 {
                    cur.pop();
                    depth -= 1;
                } else {
                    return Err(format!(
                        "path `{}` escapes workspace root `{}`",
                        target.display(),
                        root.display()
                    ));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "path `{}` escapes workspace root `{}`",
                    target.display(),
                    root.display()
                ));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                depth += 1;
                let is_last = comps
                    .get(idx + 1..)
                    .is_none_or(|rest| rest.iter().all(|c| matches!(c, Component::CurDir)));
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(format!(
                            "refusing symlinked path component `{}`",
                            cur.display()
                        ));
                    }
                    Ok(_) => {}
                    Err(err)
                        if err.kind() == std::io::ErrorKind::NotFound
                            && allow_missing_leaf
                            && is_last =>
                    {
                        return Ok(());
                    }
                    Err(err) => {
                        return Err(format!(
                            "failed inspecting path component `{}`: {err}",
                            cur.display()
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Returns `true` if any component between `root` and `target` is missing, escapes `root`, or is
/// a symlink.
///
/// # Examples
///
/// ```
/// let dir = tempfile::tempdir().unwrap();
/// let sub = dir.path().join("sub");
/// std::fs::create_dir_all(&sub).unwrap();
/// let file = sub.join("ok.txt");
/// std::fs::write(&file, b"ok").unwrap();
///
/// assert!(!uirapia_core::has_symlink_between(dir.path(), &file));
/// assert!(uirapia_core::has_symlink_between(dir.path(), &sub.join("missing.txt")));
/// ```
pub fn has_symlink_between(root: &Path, target: &Path) -> bool {
    ensure_no_symlink_between(root, target, false).is_err()
}

fn create_dir_all_confined_no_symlink(root_dir: &Path, dir: &Path) -> Result<(), String> {
    let Some((base_dir, rel)) = resolve_confined_rel(root_dir, dir) else {
        return Err(format!(
            "directory `{}` escapes workspace root `{}`",
            dir.display(),
            root_dir.display()
        ));
    };
    let mut cur = base_dir;
    let mut depth = 0usize;
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if depth > 0 {
                    cur.pop();
                    depth -= 1;
                } else {
                    return Err(format!(
                        "directory `{}` escapes workspace root `{}`",
                        dir.display(),
                        root_dir.display()
                    ));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "directory `{}` escapes workspace root `{}`",
                    dir.display(),
                    root_dir.display()
                ));
            }
            Component::Normal(seg) => {
                cur.push(seg);
                depth += 1;
                ensure_or_create_dir_no_symlink(&cur)?;
            }
        }
    }
    Ok(())
}

fn create_dir_all_unconfined_no_symlink(dir: &Path) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Err("directory path cannot be empty".to_string());
    }
    let mut cursor = dir;
    let mut missing_tail: Vec<OsString> = Vec::new();
    let mut cur = loop {
        match fs::symlink_metadata(cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing symlinked directory `{}`",
                        cursor.display()
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!("path `{}` is not a directory", cursor.display()));
                }
                break cursor.to_path_buf();
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = cursor.file_name() else {
                    return Err(format!(
                        "failed inspecting directory `{}`: {err}",
                        cursor.display()
                    ));
                };
                missing_tail.push(name.to_os_string());
                match cursor.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => cursor = parent,
                    _ => {
                        let dot = Path::new(".");
                        let dot_meta = fs::symlink_metadata(dot).map_err(|e| {
                            format!("failed inspecting directory `{}`: {e}", dot.display())
                        })?;
                        if dot_meta.file_type().is_symlink() {
                            return Err(format!(
                                "refusing symlinked directory `{}`",
                                dot.display()
                            ));
                        }
                        if !dot_meta.file_type().is_dir() {
                            return Err(format!("path `{}` is not a directory", dot.display()));
                        }
                        break dot.to_path_buf();
                    }
                }
            }
            Err(err) => {
                return Err(format!(
                    "failed inspecting directory `{}`: {err}",
                    cursor.display()
                ));
            }
        }
    };
    for seg in missing_tail.into_iter().rev() {
        cur.push(seg);
        ensure_or_create_dir_no_symlink(&cur)?;
    }
    Ok(())
}

/// Safely creates directory `dir` (and any missing intermediate directories) one level at a time
/// without following symlinks.
///
/// When `root` is `Some(root)`, confines traversal and creation strictly under `root` (supporting
/// OS parent symlinks above `root` via canonical-root matching). When `root` is `None`, validates
/// the deepest existing ancestor via `symlink_metadata` (rejecting symlinks and non-directories)
/// before creating each missing tail segment.
///
/// # Examples
///
/// ```
/// let dir = tempfile::tempdir().unwrap();
/// let nested = dir.path().join(".agents/skills/demo");
/// uirapia_core::create_dir_all_no_symlink(Some(dir.path()), &nested).unwrap();
/// assert!(nested.is_dir());
/// ```
pub fn create_dir_all_no_symlink(root: Option<&Path>, dir: &Path) -> Result<(), String> {
    match root {
        Some(root_dir) => create_dir_all_confined_no_symlink(root_dir, dir),
        None => create_dir_all_unconfined_no_symlink(dir),
    }
}

/// Safely loads a single candidate file into a [`ScannedFile`] if it stays contained inside
/// `canonical_root`, fits within `max_bytes`, and decodes as non-binary text.
pub fn load_scanned_file(
    canonical_root: &Path,
    abs_path: &Path,
    rel_path: PathBuf,
    max_bytes: u64,
) -> Option<ScannedFile> {
    let real = fs::canonicalize(abs_path).ok()?;
    if !real.starts_with(canonical_root) {
        return None;
    }
    let bytes = read_bounded_regular_file(&real, max_bytes, false).ok()?;
    if is_probably_binary(&bytes) {
        return None;
    }
    let content = decode_text_owned(bytes)?;
    Some(ScannedFile {
        abs_path: real,
        rel_path,
        content,
        line_index: LineIndex::lazy(),
    })
}

/// Discovers sorted `(abs_path, rel_path)` workspace candidates without eagerly reading contents.
pub fn discover_workspace_candidates(
    target: &Path,
    cfg: &WalkConfig,
) -> Result<(PathBuf, Vec<(PathBuf, PathBuf)>), String> {
    if !target.exists() {
        return Err(format!("scan path does not exist: {}", target.display()));
    }
    if target.is_file() {
        let ws_root = discover_workspace_root(target);
        let abs_input = if target.is_absolute() {
            target.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| format!("failed resolving CWD: {e}"))?
                .join(target)
        };
        if has_symlink_between(&ws_root, &abs_input) {
            return Ok((ws_root, Vec::new()));
        }
        let real = fs::canonicalize(&abs_input)
            .map_err(|err| format!("failed canonicalizing {}: {err}", target.display()))?;
        if !real.starts_with(&ws_root) {
            return Ok((ws_root, Vec::new()));
        }
        let Some(rel_to_ws) = normalize_rel_path(&ws_root, &real) else {
            return Ok((ws_root, Vec::new()));
        };
        if let Some(git_ref) = &cfg.git_diff_ref {
            let changed = git_changed_rel_paths(&ws_root, git_ref)?;
            if !changed.contains(&rel_to_ws) {
                return Ok((ws_root, Vec::new()));
            }
        }
        return Ok((ws_root, vec![(real, rel_to_ws)]));
    }

    let canonical_root = fs::canonicalize(target)
        .map_err(|err| format!("failed to canonicalize {}: {err}", target.display()))?;

    let diff_filter = if let Some(git_ref) = &cfg.git_diff_ref {
        Some(git_changed_rel_paths(&canonical_root, git_ref)?)
    } else {
        None
    };

    let mut candidate_paths = Vec::new();
    let mut builder = WalkBuilder::new(&canonical_root);
    builder
        .follow_links(false)
        .hidden(false)
        .max_filesize(Some(cfg.max_file_bytes))
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            if entry.file_type().is_some_and(|ft| ft.is_dir())
                && let Some(name) = entry.file_name().to_str()
            {
                return !should_skip_dir(name);
            }
            true
        });

    for result in builder.build() {
        let Ok(entry) = result else {
            continue;
        };
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let path = entry.into_path();
        let Some(rel_path) = normalize_rel_path(&canonical_root, &path) else {
            continue;
        };
        if is_path_excluded(&rel_path, &cfg.exclude_prefixes) {
            continue;
        }
        if let Some(allowed) = &diff_filter
            && !allowed.contains(&rel_path)
        {
            continue;
        }
        candidate_paths.push((path, rel_path));
    }

    candidate_paths.sort_by(|a, b| a.1.cmp(&b.1));
    Ok((canonical_root, candidate_paths))
}

/// Walks `target` once, enforcing workspace containment (`follow_links(false)`), size caps,
/// binary filtering, and parallel UTF-8/UTF-16 decoding with lazy [`LineIndex`] construction.
pub fn collect_workspace_files(
    target: &Path,
    cfg: &WalkConfig,
) -> Result<Vec<ScannedFile>, String> {
    let (canonical_root, candidate_paths) = discover_workspace_candidates(target, cfg)?;
    let max_bytes = cfg.max_file_bytes;
    let loaded: Vec<ScannedFile> = candidate_paths
        .into_par_iter()
        .filter_map(|(abs_path, rel_path)| {
            load_scanned_file(&canonical_root, &abs_path, rel_path, max_bytes)
        })
        .collect();

    Ok(loaded)
}

/// Audit/triage baseline (`.uirapia-baseline.json` or standard `OpenVEX` v0.2.0 `JSON-LD`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    #[serde(default)]
    pub entries: Vec<BaselineEntry>,
    #[serde(skip)]
    pub vex_rules: Vec<OpenVexRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineEntry {
    pub fingerprint: String,
    pub rule_id: String,
    pub status: String,
    pub justification: String,
    #[serde(skip)]
    pub statement_ordinal: Option<usize>,
}

pub(crate) fn prefer_entry_over_rule(entry_ord: Option<usize>, rule_ord: Option<usize>) -> bool {
    match (entry_ord, rule_ord) {
        (Some(e), Some(r)) => e >= r,
        _ => true,
    }
}

fn is_suppressing_vex_status(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "not_affected"
            | "fixed"
            | "resolved"
            | "resolved_with_pedigree"
            | "false_positive"
            | "suppressed"
            | "risk_accepted"
    )
}

fn canonical_active_vex_status(status: &str) -> Option<&'static str> {
    match status.trim().to_ascii_lowercase().as_str() {
        "under_investigation" | "in_triage" => Some("under_investigation"),
        "affected" | "exploitable" => Some("affected"),
        _ => None,
    }
}

impl Baseline {
    /// Parses either Uirapia's native `.uirapia-baseline.json` or a standard `OpenVEX` v0.2.0
    /// document from JSON text.
    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let root: serde_json::Value =
            serde_json::from_str(raw).map_err(|err| format!("invalid baseline JSON: {err}"))?;
        if let Some(statements) = root.get("statements").and_then(serde_json::Value::as_array) {
            let (entries, vex_rules) = sbom::parse_openvex_statements(statements)?;
            return Ok(Self { entries, vex_rules });
        }
        serde_json::from_value(root).map_err(|err| format!("invalid baseline JSON: {err}"))
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let buf = read_bounded_regular_file(path, MAX_BASELINE_BYTES, true).map_err(|err| {
            if err.contains("refusing symlinked file") {
                format!("refusing symlinked baseline file `{}`", path.display())
            } else {
                err
            }
        })?;
        let raw = String::from_utf8(buf)
            .map_err(|err| format!("failed reading baseline {}: {err}", path.display()))?;
        Self::from_json_str(&raw)
            .map_err(|err| format!("invalid baseline JSON {}: {err}", path.display()))
    }

    pub fn filter_findings(&self, findings: Vec<Finding>) -> (Vec<Finding>, usize) {
        let mut entry_by_fp: HashMap<&str, &BaselineEntry> =
            HashMap::with_capacity(self.entries.len());
        for entry in &self.entries {
            entry_by_fp.insert(entry.fingerprint.as_str(), entry);
        }
        let before = findings.len();
        let active: Vec<Finding> = findings
            .into_iter()
            .filter_map(|mut f| {
                let matched_entry =
                    entry_by_fp
                        .get(f.fingerprint.as_str())
                        .copied()
                        .or_else(|| {
                            f.legacy_fingerprint
                                .as_deref()
                                .and_then(|legacy| entry_by_fp.get(legacy).copied())
                        });
                let last_matched_rule = self
                    .vex_rules
                    .iter()
                    .rev()
                    .find(|rule| sbom::sca_finding_matches_vex_rule(&f, rule));

                let chosen_status = match (matched_entry, last_matched_rule) {
                    (Some(entry), Some(rule)) => {
                        if prefer_entry_over_rule(entry.statement_ordinal, rule.statement_ordinal) {
                            Some(entry.status.as_str())
                        } else {
                            Some(rule.status.as_str())
                        }
                    }
                    (Some(entry), None) => Some(entry.status.as_str()),
                    (None, Some(rule)) => Some(rule.status.as_str()),
                    (None, None) => None,
                };

                if let Some(status_raw) = chosen_status {
                    if is_suppressing_vex_status(status_raw) {
                        return None;
                    }
                    if let Some(status) = canonical_active_vex_status(status_raw) {
                        f.vex_status = Some(status.to_string());
                    }
                }
                Some(f)
            })
            .collect();
        let suppressed_count = before.saturating_sub(active.len());
        (active, suppressed_count)
    }

    /// Inserts or updates a [`BaselineEntry`] matched by `fingerprint`, returning `"inserted"` or
    /// `"updated"`.
    pub fn upsert_entry(&mut self, entry: BaselineEntry) -> &'static str {
        let before = self.entries.len();
        self.entries.retain(|e| e.fingerprint != entry.fingerprint);
        let existed = self.entries.len() < before;
        self.entries.push(entry);
        if existed { "updated" } else { "inserted" }
    }
}

/// Validates and normalizes a canonical 64-character lowercase `SHA-256` hex finding fingerprint.
pub fn validate_finding_fingerprint(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid finding fingerprint `{raw}` (expected 64 hexadecimal SHA-256 characters)"
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_detection_never_panics_on_tiny_or_empty_inputs() {
        assert!(!is_probably_binary(b""));
        assert!(!is_probably_binary(b"a"));
        assert!(!is_probably_binary(b"ab"));
        assert!(!is_probably_binary(b"abc"));
        assert!(!is_probably_binary(b"fn main() {}"));
    }

    #[test]
    fn binary_detection_identifies_elf_pe_utf32_and_preserves_utf16_bom() {
        assert!(is_probably_binary(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0]));
        assert!(is_probably_binary(b"MZ\x90\x00"));
        assert!(is_probably_binary(&[0xFF, 0xFE, 0x00, 0x00]));
        assert!(is_probably_binary(b"text with embedded \0 nul"));
        assert!(!is_probably_binary(&[0xFF, 0xFE, b'h', 0x00, b'i', 0x00]));
        assert!(!is_probably_binary(&[0xFE, 0xFF, 0x00, b'h', 0x00, b'i']));
        assert_eq!(
            decode_text_bytes(b"\xEF\xBB\xBF{\"ok\":true}").as_deref(),
            Some("{\"ok\":true}")
        );
    }

    #[test]
    fn line_index_handles_missing_trailing_newline_multibyte_utf8_and_utf16_lsp() {
        let src = "first\n🦀 = 1";
        let idx = LineIndex::new(src);
        let eq_offset = src.find('=').unwrap_or(0);
        let pos = idx.position_at_byte(src, eq_offset);
        assert_eq!(pos.line.get(), 2);
        // '🦀' (1 scalar, 2 UTF-16 code units) + ' ' (1) -> '=' is char col 3, LSP UTF-16 col 3!
        assert_eq!(pos.column.get(), 3);
        assert_eq!(idx.to_lsp_utf16(src, pos), (1, 3));
    }

    #[test]
    fn sanitize_snippet_strips_ansi_bidi_and_redact_masks_secrets() {
        let hostile = "let x = \"\x1b[31mPWNED\u{202E}\x1b[0m\x07\";";
        assert_eq!(sanitize_snippet(hostile), "let x = \"PWNED\";");
        assert_eq!(redact_secret("short12chars"), "********");
        let sample_tok = concat!("sk-live-", "1234567890abcdef");
        assert_eq!(redact_secret(sample_tok), "sk-l****ef");
    }

    #[test]
    fn utc_rfc3339_and_purl_builders_handle_all_ecosystems() {
        assert_eq!(format_unix_utc_rfc3339(0), "1970-01-01T00:00:00Z");
        // 2024-02-29T12:34:56Z -> 19782 days * 86400 + 12*3600 + 34*60 + 56
        assert_eq!(
            format_unix_utc_rfc3339(19_782 * 86_400 + 45_296),
            "2024-02-29T12:34:56Z"
        );
        let (_, _, cargo_purl) = build_purl("cargo", "openssl", None, "0.10.50", "Cargo.lock");
        assert_eq!(cargo_purl, "pkg:cargo/openssl@0.10.50");

        let (npm_grp, npm_name, npm_purl) =
            build_purl("npm", "@grpc/grpc-js", None, "1.14.0", "package-lock.json");
        assert_eq!(npm_grp.as_deref(), Some("@grpc"));
        assert_eq!(npm_name, "grpc-js");
        assert_eq!(npm_purl, "pkg:npm/%40grpc/grpc-js@1.14.0");

        let (_, _, pypi_purl) =
            build_purl("pypi", "Py_YAML.Core", None, "5.3.1", "requirements.txt");
        assert_eq!(pypi_purl, "pkg:pypi/py-yaml-core@5.3.1");

        let (go_grp, go_name, go_purl) = build_purl(
            "go",
            "gin",
            Some("github.com/gin-gonic/gin"),
            "v1.9.1",
            "go.mod",
        );
        assert_eq!(go_grp.as_deref(), Some("github.com/gin-gonic"));
        assert_eq!(go_name, "gin");
        assert_eq!(go_purl, "pkg:golang/github.com/gin-gonic/gin@v1.9.1");

        let (mvn_grp, mvn_name, mvn_purl) = build_purl(
            "maven",
            "log4j-core",
            Some("org.apache.logging.log4j:log4j-core"),
            "2.14.1",
            "pom.xml",
        );
        assert_eq!(mvn_grp.as_deref(), Some("org.apache.logging.log4j"));
        assert_eq!(mvn_name, "log4j-core");
        assert_eq!(
            mvn_purl,
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
        );

        let (_, _, php_purl) = build_purl(
            "packagist",
            "guzzlehttp/guzzle",
            None,
            "v7.4.1",
            "composer.lock",
        );
        assert_eq!(php_purl, "pkg:composer/guzzlehttp/guzzle@7.4.1");

        let (apk_grp, apk_name, apk_purl) = build_purl(
            "apk",
            "busybox",
            Some("alpine"),
            "1.36.1-r29",
            "lib/apk/db/installed",
        );
        assert_eq!(apk_grp.as_deref(), Some("alpine"));
        assert_eq!(apk_name, "busybox");
        assert_eq!(apk_purl, "pkg:apk/alpine/busybox@1.36.1-r29");

        let (deb_grp, deb_name, deb_purl) = build_purl(
            "deb",
            "openssl",
            Some("debian"),
            "3.0.13-1~deb12u1",
            "var/lib/dpkg/status",
        );
        assert_eq!(deb_grp.as_deref(), Some("debian"));
        assert_eq!(deb_name, "openssl");
        assert_eq!(deb_purl, "pkg:deb/debian/openssl@3.0.13-1~deb12u1");
    }

    #[test]
    fn openvex_baseline_suppresses_not_affected_and_fixed_but_keeps_affected() {
        let openvex = r#"{
          "@context": "https://openvex.dev/ns/v0.2.0",
          "statements": [
            {
              "vulnerability": { "name": "CVE-2021-23337" },
              "products": [{ "@id": "pkg:npm/lodash@4.17.20" }],
              "status": "not_affected",
              "justification": "vulnerable_code_not_in_execute_path"
            },
            {
              "vulnerability": { "name": "CVE-2023-2650" },
              "products": [{ "@id": "pkg:cargo/openssl@0.10.50" }],
              "status": "affected",
              "action_statement": "Upgrade openssl"
            }
          ]
        }"#;
        let baseline = Baseline::from_json_str(openvex);
        assert!(baseline.is_ok());
        let Ok(bl) = baseline else { return };

        let lodash = Finding {
            rule_id: "UIRAPIA-SCA-001".to_string(),
            engine: EngineKind::Sca,
            severity: Severity::High,
            confidence: Confidence::Low,
            cwe: CweId::new(1395),
            owasp: None,
            message: "Vulnerable dependency `lodash@4.17.20` (CVE-2021-23337: ...; unreachable)"
                .to_string(),
            remediation: None,
            path: PathBuf::from("package-lock.json"),
            start: SourcePosition::one(),
            end_line: None,
            snippet: None,
            fingerprint: compute_fingerprint("UIRAPIA-SCA-001", "package-lock.json", "lodash"),
            legacy_fingerprint: None,
            reachable: Some(false),
            epss: Some(0.1),
            epss_percentile: None,
            kev: Some(false),
            purl: Some("pkg:npm/lodash@4.17.20".to_string()),
            vex_status: None,
        };
        let openssl = Finding {
            rule_id: "UIRAPIA-SCA-001".to_string(),
            engine: EngineKind::Sca,
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: CweId::new(1395),
            owasp: None,
            message: "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ...; reachable)"
                .to_string(),
            remediation: None,
            path: PathBuf::from("Cargo.lock"),
            start: SourcePosition::one(),
            end_line: None,
            snippet: None,
            fingerprint: compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "openssl"),
            legacy_fingerprint: None,
            reachable: Some(true),
            epss: Some(0.1),
            epss_percentile: None,
            kev: Some(false),
            purl: Some("pkg:cargo/openssl@0.10.50".to_string()),
            vex_status: None,
        };
        let (kept, suppressed) = bl.filter_findings(vec![lodash, openssl]);
        assert_eq!(suppressed, 1);
        assert_eq!(kept.len(), 1);
        assert!(kept.first().is_some_and(|f| f.message.contains("openssl")));
        assert_eq!(
            kept.first().and_then(|f| f.vex_status.as_deref()),
            Some("affected")
        );
    }

    fn make_test_finding(
        rule_id: &str,
        msg: &str,
        path: &str,
        fp: String,
        purl: Option<&str>,
    ) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            engine: if purl.is_some() {
                EngineKind::Sca
            } else {
                EngineKind::Sast
            },
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: CweId::new(1395),
            owasp: None,
            message: msg.to_string(),
            remediation: None,
            path: PathBuf::from(path),
            start: SourcePosition::one(),
            end_line: None,
            snippet: None,
            fingerprint: fp,
            legacy_fingerprint: None,
            reachable: Some(true),
            epss: None,
            epss_percentile: None,
            kev: None,
            purl: purl.map(str::to_owned),
            vex_status: None,
        }
    }

    #[test]
    fn baseline_entries_do_not_suppress_under_investigation_and_annotate_status() {
        let fp_inv = compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "openssl");
        let fp_triage = compute_fingerprint("UIRAPIA-PY-001", "app.py", "1");
        let fp_fixed = compute_fingerprint("UIRAPIA-PY-001", "app.py", "2");
        let fp_resolved = compute_fingerprint("UIRAPIA-PY-001", "app.py", "3");

        let baseline = Baseline {
            entries: vec![
                BaselineEntry {
                    fingerprint: fp_inv.clone(),
                    rule_id: "UIRAPIA-SCA-001".to_string(),
                    status: "under_investigation".to_string(),
                    justification: "Investigating ASN.1 parser call graph".to_string(),
                    statement_ordinal: None,
                },
                BaselineEntry {
                    fingerprint: fp_triage.clone(),
                    rule_id: "UIRAPIA-PY-001".to_string(),
                    status: "in_triage".to_string(),
                    justification: "Queued for triage".to_string(),
                    statement_ordinal: None,
                },
                BaselineEntry {
                    fingerprint: fp_fixed.clone(),
                    rule_id: "UIRAPIA-PY-001".to_string(),
                    status: "fixed".to_string(),
                    justification: "Patched".to_string(),
                    statement_ordinal: None,
                },
                BaselineEntry {
                    fingerprint: fp_resolved.clone(),
                    rule_id: "UIRAPIA-PY-001".to_string(),
                    status: "resolved".to_string(),
                    justification: "Resolved upstream".to_string(),
                    statement_ordinal: None,
                },
            ],
            vex_rules: vec![OpenVexRule {
                vuln_id: "CVE-2023-2650".to_string(),
                purl_type: Some("cargo".to_string()),
                pkg_namespace: None,
                pkg_name: Some("openssl".to_string()),
                pkg_version: Some("0.10.50".to_string()),
                status: "not_affected".to_string(),
                justification: "Stale product rule".to_string(),
                statement_ordinal: None,
            }],
        };

        let findings = vec![
            make_test_finding(
                "UIRAPIA-SCA-001",
                "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ...)",
                "Cargo.lock",
                fp_inv,
                Some("pkg:cargo/openssl@0.10.50"),
            ),
            make_test_finding("UIRAPIA-PY-001", "shell=True", "app.py", fp_triage, None),
            make_test_finding("UIRAPIA-PY-001", "shell=True", "app.py", fp_fixed, None),
            make_test_finding("UIRAPIA-PY-001", "shell=True", "app.py", fp_resolved, None),
        ];
        let (kept, suppressed) = baseline.filter_findings(findings);
        assert_eq!(suppressed, 2);
        assert_eq!(kept.len(), 2);
        assert!(
            kept.iter()
                .all(|f| f.vex_status.as_deref() == Some("under_investigation"))
        );
    }

    #[test]
    fn openvex_product_under_investigation_stays_active_and_annotated() {
        let openvex_raw = r#"{
          "@context": "https://openvex.dev/ns/v0.2.0",
          "statements": [
            {
              "vulnerability": { "name": "CVE-2023-2650" },
              "products": [{ "@id": "pkg:cargo/openssl@0.10.50" }],
              "status": "under_investigation",
              "status_notes": "Analyzing exploit path"
            }
          ]
        }"#;
        let bl_res = Baseline::from_json_str(openvex_raw);
        assert!(bl_res.is_ok());
        let Ok(bl) = bl_res else { return };
        let fp = compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "openssl");
        let f = make_test_finding(
            "UIRAPIA-SCA-001",
            "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ...)",
            "Cargo.lock",
            fp,
            Some("pkg:cargo/openssl@0.10.50"),
        );
        let (kept, suppressed) = bl.filter_findings(vec![f]);
        assert_eq!(suppressed, 0);
        assert_eq!(kept.len(), 1);
        assert_eq!(
            kept.first().and_then(|item| item.vex_status.as_deref()),
            Some("under_investigation")
        );
    }

    #[test]
    fn parse_purl_preserves_scoped_and_rejects_malformed_inputs() {
        assert_eq!(
            parse_purl("pkg:npm/%40scope/pkg"),
            Some(ParsedPurl {
                purl_type: "npm".to_string(),
                namespace: Some("@scope".to_string()),
                name: "pkg".to_string(),
                version: None,
            })
        );
        assert_eq!(parse_purl("pkg:cargo/"), None);
        assert_eq!(parse_purl("pkg:"), None);
    }

    #[test]
    fn openvex_purl_matching_isolates_ecosystems_namespaces_and_malformed_purls() {
        let openvex_raw = r#"{
          "@context": "https://openvex.dev/ns/v0.2.0",
          "statements": [
            { "vulnerability": { "name": "CVE-2023-2650" }, "products": [{ "@id": "pkg:cargo/openssl@0.10.50" }], "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path" },
            { "vulnerability": { "name": "CVE-2024-1111" }, "products": [{ "@id": "pkg:golang/org-a/pkg@v1.0.0" }], "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path" },
            { "vulnerability": { "name": "CVE-2024-2222" }, "products": [{ "@id": "pkg:npm/%40scope/pkg" }], "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path" },
            { "vulnerability": { "name": "CVE-2024-3333" }, "products": [{ "@id": "pkg:cargo/" }, { "@id": "pkg:" }], "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path" }
          ]
        }"#;
        let Ok(bl) = Baseline::from_json_str(openvex_raw) else {
            return;
        };

        let cases = [
            (
                "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ...)",
                Some("pkg:cargo/openssl@0.10.50"),
            ),
            (
                "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ...)",
                Some("pkg:deb/debian/openssl@0.10.50"),
            ),
            (
                "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ...)",
                Some("pkg:apk/alpine/openssl@0.10.50"),
            ),
            (
                "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ...)",
                None,
            ),
            (
                "Vulnerable dependency `org-a/pkg@v1.0.0` (CVE-2024-1111: ...)",
                Some("pkg:golang/org-a/pkg@v1.0.0"),
            ),
            (
                "Vulnerable dependency `org-b/pkg@v1.0.0` (CVE-2024-1111: ...)",
                Some("pkg:golang/org-b/pkg@v1.0.0"),
            ),
            (
                "Vulnerable dependency `@scope/pkg@1.0.0` (CVE-2024-2222: ...)",
                Some("pkg:npm/@scope/pkg@1.0.0"),
            ),
            (
                "Vulnerable dependency `pkg@1.0.0` (CVE-2024-2222: ...)",
                Some("pkg:npm/pkg@1.0.0"),
            ),
            (
                "Vulnerable dependency `@other/pkg@1.0.0` (CVE-2024-2222: ...)",
                Some("pkg:npm/%40other/pkg@1.0.0"),
            ),
            (
                "Vulnerable dependency `serde@1.0.0` (CVE-2024-3333: ...)",
                Some("pkg:cargo/serde@1.0.0"),
            ),
        ];
        let findings: Vec<Finding> = cases
            .into_iter()
            .map(|(msg, purl)| {
                let fp = compute_fingerprint("UIRAPIA-SCA-001", msg, purl.unwrap_or("none"));
                make_test_finding("UIRAPIA-SCA-001", msg, "lock", fp, purl)
            })
            .collect();

        let (kept, suppressed) = bl.filter_findings(findings);
        assert_eq!(suppressed, 3);
        let kept_purls: Vec<Option<&str>> = kept.iter().map(|f| f.purl.as_deref()).collect();
        assert_eq!(
            kept_purls,
            vec![
                Some("pkg:deb/debian/openssl@0.10.50"),
                Some("pkg:apk/alpine/openssl@0.10.50"),
                None,
                Some("pkg:golang/org-b/pkg@v1.0.0"),
                Some("pkg:npm/pkg@1.0.0"),
                Some("pkg:npm/%40other/pkg@1.0.0"),
                Some("pkg:cargo/serde@1.0.0"),
            ]
        );
    }

    #[test]
    fn sha256_file_hex_and_validate_plugin_name_enforce_zero_trust_bounds() {
        assert_eq!(validate_plugin_name("aws-cspm_v2"), Ok("aws-cspm_v2"));
        assert!(validate_plugin_name("").is_err());
        assert!(validate_plugin_name("-evil").is_err());
        assert!(validate_plugin_name("../escape").is_err());
        assert!(validate_plugin_name("BadCase").is_err());
        assert!(validate_plugin_name("scan").is_err());
        assert!(validate_plugin_name("plugin").is_err());

        let tmp_dir = std::env::temp_dir();
        let probe = tmp_dir.join(format!("uirapia-sha-test-{}.bin", std::process::id()));
        assert!(fs::write(&probe, b"abc").is_ok());
        let digest = sha256_file_hex(&probe);
        let _ = fs::remove_file(&probe);
        assert_eq!(
            digest.as_deref(),
            Ok("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }

    #[test]
    fn validate_fingerprint_and_baseline_upsert_deduplicate_entries() {
        let fp = "A".repeat(64);
        assert_eq!(
            validate_finding_fingerprint(&fp).as_deref(),
            Ok("a".repeat(64).as_str())
        );
        assert!(validate_finding_fingerprint("short").is_err());
        assert!(validate_finding_fingerprint(&"g".repeat(64)).is_err());

        let mut bl = Baseline::default();
        let first = bl.upsert_entry(BaselineEntry {
            fingerprint: "a".repeat(64),
            rule_id: "UIRAPIA-PY-001".to_string(),
            status: "under_investigation".to_string(),
            justification: "Initial triage queued".to_string(),
            statement_ordinal: None,
        });
        assert_eq!(first, "inserted");
        let second = bl.upsert_entry(BaselineEntry {
            fingerprint: "a".repeat(64),
            rule_id: "UIRAPIA-PY-001".to_string(),
            status: "not_affected".to_string(),
            justification: "Confirmed unreachable via unit test".to_string(),
            statement_ordinal: None,
        });
        assert_eq!(second, "updated");
        assert_eq!(bl.entries.len(), 1);
        assert_eq!(
            bl.entries.first().map(|e| e.status.as_str()),
            Some("not_affected")
        );
    }

    #[test]
    fn uirapia_config_deserializes_rules_section_and_defaults() {
        let with_rules: Result<UirapiaConfig, _> = toml::from_str(
            r#"
[scan]
fail_on = "medium"

[rules]
dirs = ["rules/custom", "policies/sast.yaml"]
"#,
        );
        assert!(with_rules.is_ok());
        if let Ok(cfg) = with_rules {
            assert_eq!(cfg.scan.fail_on, Some(Severity::Medium));
            assert_eq!(cfg.rules.dirs, vec!["rules/custom", "policies/sast.yaml"]);
        }

        let without_rules: Result<UirapiaConfig, _> =
            toml::from_str("[scan]\nfail_on = \"high\"\n");
        assert!(without_rules.is_ok());
        if let Ok(cfg) = without_rules {
            assert_eq!(cfg.rules.dirs, Vec::<String>::new());
        }
    }

    #[test]
    fn fingerprint_v2_normalization_domain_separation_and_disambiguation() {
        let collapsed = normalize_structural_token("  eval(\n\t  user_input  ) \r\n");
        assert_eq!(collapsed, "eval( user_input )");

        let with_emoji = format!("{}🦀trailing", "a".repeat(510));
        let capped = normalize_structural_token(&with_emoji);
        assert!(capped.len() <= 512);
        assert_eq!(capped, "a".repeat(510));
        assert!(!capped.ends_with(' '));

        let v1 = compute_fingerprint("UIRAPIA-PY-003", "app.py", "10:eval(a, b)");
        let v2_a = compute_fingerprint_v2("UIRAPIA-PY-003", "app.py", "handle", "eval(a, b)", 0);
        let v2_ws = compute_fingerprint_v2(
            "UIRAPIA-PY-003",
            "app.py",
            "  handle  ",
            "eval(a,\n\t   b)",
            0,
        );
        let v2_other_scope =
            compute_fingerprint_v2("UIRAPIA-PY-003", "app.py", "other", "eval(a, b)", 0);
        let v2_ord1 = compute_fingerprint_v2("UIRAPIA-PY-003", "app.py", "handle", "eval(a, b)", 1);

        assert_eq!(v2_a.len(), 64);
        assert!(
            v2_a.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_eq!(v2_a, v2_ws);
        assert_ne!(v2_a, v1);
        assert_ne!(v2_a, v2_other_scope);
        assert_ne!(v2_a, v2_ord1);

        let mut dup_list = vec![
            make_test_finding("UIRAPIA-PY-003", "first", "app.py", v2_a.clone(), None),
            make_test_finding("UIRAPIA-PY-003", "second", "app.py", v2_a.clone(), None),
            make_test_finding("UIRAPIA-PY-003", "third", "app.py", v2_a.clone(), None),
            make_test_finding(
                "UIRAPIA-PY-003",
                "other",
                "app.py",
                v2_other_scope.clone(),
                None,
            ),
        ];
        disambiguate_v2_fingerprints(&mut dup_list);
        let fps: Vec<&str> = dup_list.iter().map(|f| f.fingerprint.as_str()).collect();
        assert_eq!(fps.first().copied(), Some(v2_a.as_str()));
        assert_eq!(fps.get(3).copied(), Some(v2_other_scope.as_str()));
        assert_ne!(fps.first(), fps.get(1));
        assert_ne!(fps.get(1), fps.get(2));
        assert_ne!(fps.first(), fps.get(2));
    }

    #[test]
    fn baseline_v2_primary_and_v1_legacy_fallback_work_across_json_and_openvex() {
        let v2_suppressed =
            compute_fingerprint_v2("UIRAPIA-PY-003", "app.py", "fn_a", "eval(x)", 0);
        let v1_suppressed = compute_fingerprint("UIRAPIA-PY-003", "app.py", "5:eval(x)");
        let v2_prec = compute_fingerprint_v2("UIRAPIA-PY-003", "app.py", "fn_b", "eval(y)", 0);
        let v1_prec = compute_fingerprint("UIRAPIA-PY-003", "app.py", "12:eval(y)");

        let json_bl = Baseline {
            entries: vec![
                BaselineEntry {
                    fingerprint: v1_suppressed.clone(),
                    rule_id: "UIRAPIA-PY-003".to_string(),
                    status: "not_affected".to_string(),
                    justification: "Legacy v1 entry".to_string(),
                    statement_ordinal: None,
                },
                BaselineEntry {
                    fingerprint: v1_prec.clone(),
                    rule_id: "UIRAPIA-PY-003".to_string(),
                    status: "not_affected".to_string(),
                    justification: "Stale v1 suppression".to_string(),
                    statement_ordinal: None,
                },
                BaselineEntry {
                    fingerprint: v2_prec.clone(),
                    rule_id: "UIRAPIA-PY-003".to_string(),
                    status: "under_investigation".to_string(),
                    justification: "Re-opened under v2".to_string(),
                    statement_ordinal: None,
                },
            ],
            vex_rules: Vec::new(),
        };

        let mut f_legacy_hit =
            make_test_finding("UIRAPIA-PY-003", "a", "app.py", v2_suppressed.clone(), None);
        f_legacy_hit.legacy_fingerprint = Some(v1_suppressed.clone());

        let mut f_precedence =
            make_test_finding("UIRAPIA-PY-003", "b", "app.py", v2_prec.clone(), None);
        f_precedence.legacy_fingerprint = Some(v1_prec);

        let (kept, suppressed) = json_bl.filter_findings(vec![f_legacy_hit.clone(), f_precedence]);
        assert_eq!(suppressed, 1);
        assert_eq!(kept.len(), 1);
        assert_eq!(
            kept.first().and_then(|f| f.vex_status.as_deref()),
            Some("under_investigation")
        );

        let vex_doc = serde_json::json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [{
                "vulnerability": { "name": "UIRAPIA-PY-003" },
                "status": "fixed",
                "status_notes": format!("Legacy remediation (uirapia fingerprint: {v1_suppressed})")
            }]
        });
        let vex_bl = Baseline::from_json_str(&vex_doc.to_string());
        assert!(vex_bl.is_ok());
        if let Ok(bl) = vex_bl {
            let (vex_kept, vex_suppressed) = bl.filter_findings(vec![f_legacy_hit]);
            assert_eq!(vex_suppressed, 1);
            assert_eq!(vex_kept.len(), 0);
        }
    }

    fn run_isolated_git(dir: &Path, args: &[&str]) {
        let null_cfg = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let out = Command::new("git")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", null_cfg)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
            .args(args)
            .current_dir(dir)
            .output();
        assert!(
            out.as_ref().is_ok_and(|o| o.status.success()),
            "git {args:?} failed: {out:?}"
        );
    }

    #[test]
    fn git_changed_rel_paths_includes_untracked_files_and_respects_gitignore() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = tmp.path();
        run_isolated_git(root, &["init", "-q"]);
        run_isolated_git(root, &["config", "user.email", "ci@uirapia.dev"]);
        run_isolated_git(root, &["config", "user.name", "Uirapia CI"]);

        assert!(fs::create_dir_all(root.join("apps/api")).is_ok());
        assert!(fs::create_dir_all(root.join("ignored_dir")).is_ok());
        assert!(fs::write(root.join(".gitignore"), "ignored.py\nignored_dir/\n").is_ok());
        assert!(fs::write(root.join("README.md"), "# docs\n").is_ok());
        assert!(fs::write(root.join("apps/api/existing.py"), "x = 1\n").is_ok());
        run_isolated_git(root, &["add", "."]);
        run_isolated_git(root, &["commit", "-q", "-m", "chore: initial commit"]);

        assert!(fs::write(root.join("apps/api/existing.py"), "x = 2\n").is_ok());
        assert!(fs::write(root.join("new_root.py"), "eval(user_input)\n").is_ok());
        assert!(fs::write(root.join("apps/api/new_nested.py"), "eval(user_input)\n").is_ok());
        assert!(fs::write(root.join("ignored.py"), "eval(user_input)\n").is_ok());
        assert!(fs::write(root.join("ignored_dir/secret.py"), "eval(user_input)\n").is_ok());

        let changed = git_changed_rel_paths(root, "HEAD");
        assert!(changed.is_ok(), "git_changed_rel_paths failed: {changed:?}");
        if let Ok(paths) = changed {
            assert!(paths.contains(&PathBuf::from("apps/api/existing.py")));
            assert!(paths.contains(&PathBuf::from("new_root.py")));
            assert!(paths.contains(&PathBuf::from("apps/api/new_nested.py")));
            assert!(!paths.contains(&PathBuf::from("README.md")));
            assert!(!paths.contains(&PathBuf::from("ignored.py")));
            assert!(!paths.contains(&PathBuf::from("ignored_dir/secret.py")));
        }

        let sub = git_changed_rel_paths(&root.join("apps/api"), "HEAD");
        assert!(sub.is_ok(), "sub git_changed_rel_paths failed: {sub:?}");
        if let Ok(paths) = sub {
            assert!(paths.contains(&PathBuf::from("existing.py")));
            assert!(paths.contains(&PathBuf::from("new_nested.py")));
            assert!(!paths.contains(&PathBuf::from("new_root.py")));
        }
    }

    #[test]
    fn uirapia_config_parses_advisories_and_git_history_modes() {
        let auto_toml: Result<UirapiaConfig, _> = toml::from_str(
            r#"
[scan]
fail_on = "medium"
git_history = "auto"

[advisories]
require_fresh = true
max_age_hours = 24
"#,
        );
        assert!(auto_toml.is_ok());
        if let Ok(cfg) = auto_toml {
            assert_eq!(cfg.scan.git_history, Some(GitHistoryMode::Auto));
            assert!(cfg.advisories.require_fresh);
            assert_eq!(cfg.advisories.max_age_hours, Some(24));
        }

        let bool_toml: Result<UirapiaConfig, _> = toml::from_str("[scan]\ngit_history = true\n");
        assert!(bool_toml.is_ok());
        if let Ok(cfg) = bool_toml {
            assert_eq!(cfg.scan.git_history, Some(GitHistoryMode::Always));
        }

        let false_toml: Result<UirapiaConfig, _> = toml::from_str("[scan]\ngit_history = false\n");
        assert!(false_toml.is_ok());
        if let Ok(cfg) = false_toml {
            assert_eq!(cfg.scan.git_history, Some(GitHistoryMode::Never));
        }

        let bad_toml: Result<UirapiaConfig, _> =
            toml::from_str("[scan]\ngit_history = \"bogus\"\n");
        assert!(bad_toml.is_err());

        assert_eq!(GitHistoryMode::parse("auto"), Some(GitHistoryMode::Auto));
        assert_eq!(
            GitHistoryMode::parse("always"),
            Some(GitHistoryMode::Always)
        );
        assert_eq!(GitHistoryMode::parse("never"), Some(GitHistoryMode::Never));
        assert_eq!(GitHistoryMode::parse("invalid"), None);
        assert!(GitHistoryMode::Auto.is_enabled());
        assert!(GitHistoryMode::Always.is_enabled());
        assert!(!GitHistoryMode::Never.is_enabled());
    }

    #[test]
    fn baseline_load_rejects_symlinks_non_regular_files_and_oversized_inputs() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = tmp.path();
        assert!(Baseline::load(root).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real_bl = root.join("real.json");
            assert!(fs::write(&real_bl, r#"{"entries":[]}"#).is_ok());
            let link = root.join("link.json");
            assert!(symlink(&real_bl, &link).is_ok());
            let res = Baseline::load(&link);
            assert!(res.is_err());
            assert!(
                res.err()
                    .is_some_and(|m| m.contains("refusing symlinked baseline file"))
            );
        }
    }

    #[test]
    fn uirapia_config_rejects_unknown_fields_and_zero_max_file_bytes() {
        for bad_toml in [
            "unknown_top = 1\n",
            "[unknown]\nkey = true\n",
            "[scan]\nmax_commits = 10\n",
            "[scan]\nfail-on = \"high\"\n",
            "[scan]\nexcludes = [\"dist\"]\n",
            "[rules]\ndir = [\"rules\"]\n",
            "[advisories]\nrequire_fresh_advisories = true\n",
            "[scan]\nmax_file_bytes = 0\n",
        ] {
            assert!(
                parse_uirapia_config_toml(bad_toml).is_err(),
                "expected config rejection for:\n{bad_toml}"
            );
        }

        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        assert!(
            fs::write(
                tmp.path().join("uirapia.toml"),
                "[scan]\nmax_file_bytes = 0\n"
            )
            .is_ok()
        );
        let zero_res = UirapiaConfig::load_from_root(tmp.path());
        assert!(zero_res.is_err());

        assert!(
            fs::write(
                tmp.path().join("uirapia.toml"),
                "[scan]\nmax_commits = 100\n"
            )
            .is_ok()
        );
        let unknown_res = UirapiaConfig::load_from_root(tmp.path());
        assert!(unknown_res.is_err());
    }

    #[test]
    fn read_bounded_regular_file_enforces_exact_bounds_symlinks_dirs_and_fifos() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = tmp.path();
        let file = root.join("exact.bin");
        assert!(fs::write(&file, b"12345").is_ok());

        assert_eq!(
            read_bounded_regular_file(&file, 5, true).ok(),
            Some(b"12345".to_vec())
        );
        assert!(read_bounded_regular_file(&file, 4, true).is_err());
        assert!(read_bounded_regular_file(root, 1024, true).is_err());

        let zero_file = root.join("empty.bin");
        assert!(fs::write(&zero_file, b"").is_ok());
        assert_eq!(
            read_bounded_regular_file(&zero_file, 0, true).ok(),
            Some(Vec::new())
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let live_link = root.join("live.bin");
            assert!(symlink(&file, &live_link).is_ok());
            assert!(read_bounded_regular_file(&live_link, 1024, true).is_err());
            assert_eq!(
                read_bounded_regular_file(&live_link, 1024, false).ok(),
                Some(b"12345".to_vec())
            );

            let dangling = root.join("dangling.bin");
            assert!(symlink(root.join("missing.bin"), &dangling).is_ok());
            assert!(read_bounded_regular_file(&dangling, 1024, true).is_err());
            assert!(read_bounded_regular_file(&dangling, 1024, false).is_err());

            let fifo = root.join("pipe.fifo");
            if let Ok(out) = Command::new("mkfifo").arg(&fifo).output()
                && out.status.success()
            {
                assert!(read_bounded_regular_file(&fifo, 1024, true).is_err());
                assert!(read_bounded_regular_file(&fifo, 1024, false).is_err());
            }
        }
    }

    #[test]
    fn safe_write_file_atomic_no_symlink_rejects_symlinks_and_leaves_no_temp_files() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = tmp.path();
        let target = root.join("out.json");
        assert!(safe_write_file_atomic_no_symlink(&target, b"first").is_ok());
        assert_eq!(fs::read(&target).ok(), Some(b"first".to_vec()));

        assert!(safe_write_file_atomic_no_symlink(&target, b"second").is_ok());
        assert_eq!(fs::read(&target).ok(), Some(b"second".to_vec()));

        // Reject writing to a directory target.
        assert!(safe_write_file_atomic_no_symlink(root, b"bad").is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt as _, symlink};
            let secret_mode_target = root.join("mode.toml");
            assert!(
                safe_write_file_atomic_no_symlink_with_mode(
                    &secret_mode_target,
                    b"key = 1\n",
                    Some(0o600),
                )
                .is_ok()
            );
            if let Ok(meta) = fs::metadata(&secret_mode_target) {
                assert_eq!(meta.permissions().mode() & 0o077, 0);
            }

            let outside = root.join("outside.txt");
            assert!(fs::write(&outside, b"keep-me").is_ok());
            let live_link = root.join("live-link.txt");
            assert!(symlink(&outside, &live_link).is_ok());
            assert!(safe_write_file_atomic_no_symlink(&live_link, b"pwned").is_err());
            assert_eq!(fs::read(&outside).ok(), Some(b"keep-me".to_vec()));

            let dangling_target = root.join("dangling-target.txt");
            let dangling_link = root.join("dangling-link.txt");
            assert!(symlink(&dangling_target, &dangling_link).is_ok());
            assert!(safe_write_file_atomic_no_symlink(&dangling_link, b"pwned").is_err());
            assert!(!dangling_target.exists());
        }

        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                assert!(
                    !name.starts_with(".uirapia-tmp-"),
                    "leftover temp file `{name}`"
                );
            }
        }
    }

    #[test]
    fn has_symlink_between_and_create_dir_all_handle_parent_aliases_and_interior_symlinks() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let real_parent = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());
        let ws_root = real_parent.join("ws");
        assert!(fs::create_dir_all(ws_root.join("sub")).is_ok());
        let real_file = ws_root.join("sub/ok.py");
        assert!(fs::write(&real_file, "x = 1\n").is_ok());
        assert!(!has_symlink_between(&ws_root, &real_file));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // Parent symlink alias above `ws_root` (models `/tmp` -> `/private/tmp`).
            let alias_parent = real_parent.join("alias_parent");
            assert!(symlink(&real_parent, &alias_parent).is_ok());
            let aliased_file = alias_parent.join("ws/sub/ok.py");
            assert!(!has_symlink_between(&ws_root, &aliased_file));
            assert!(
                ensure_no_symlink_between(&ws_root, &alias_parent.join("ws/sub/new.json"), true)
                    .is_ok()
            );

            // Workspace-interior symlink pointing back to `ws_root` must still be caught!
            let loop_link = ws_root.join("loop_back");
            assert!(symlink(&ws_root, &loop_link).is_ok());
            assert!(has_symlink_between(&ws_root, &loop_link.join("sub/ok.py")));
            assert!(has_symlink_between(
                &ws_root,
                &alias_parent.join("ws/loop_back/sub/ok.py")
            ));

            // `create_dir_all_no_symlink` rejects symlinked interior segments and creates clean dirs.
            let linked_dir = ws_root.join("linked_dir");
            assert!(symlink(ws_root.join("sub"), &linked_dir).is_ok());
            assert!(create_dir_all_no_symlink(Some(&ws_root), &linked_dir.join("child")).is_err());
            assert!(create_dir_all_no_symlink(None, &linked_dir).is_err());
            assert!(create_dir_all_no_symlink(None, &linked_dir.join("child")).is_err());
            assert!(
                create_dir_all_no_symlink(
                    Some(&ws_root),
                    &alias_parent.join("ws/.agents/skills/demo")
                )
                .is_ok()
            );
            assert!(ws_root.join(".agents/skills/demo").is_dir());
        }
    }

    #[test]
    fn ensure_no_symlink_between_enforces_depth_bounds_and_relative_root_confinement() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let real_parent = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());
        let ws_root = real_parent.join("ws");
        assert!(fs::create_dir_all(ws_root.join("sub/nested")).is_ok());
        assert!(fs::write(ws_root.join("sub/ok.py"), "x = 1\n").is_ok());
        assert!(fs::write(real_parent.join("outside.py"), "x = 2\n").is_ok());

        // Valid in-workspace `..` traversal must succeed when depth remains >= 0.
        assert!(
            ensure_no_symlink_between(&ws_root, &ws_root.join("sub/../sub/ok.py"), false).is_ok()
        );
        assert!(
            ensure_no_symlink_between(&ws_root, &ws_root.join("sub/nested/../../sub/ok.py"), false)
                .is_ok()
        );

        // Escaping `..` above `ws_root` must fail even if the escaped target exists on disk.
        assert!(
            ensure_no_symlink_between(&ws_root, &ws_root.join("../outside.py"), false).is_err()
        );
        assert!(
            ensure_no_symlink_between(&ws_root, &ws_root.join("sub/../../outside.py"), false)
                .is_err()
        );
        assert!(
            ensure_no_symlink_between(
                &ws_root,
                &ws_root.join("sub/nested/../../../outside.py"),
                false
            )
            .is_err()
        );

        // Relative paths are accepted only when `root == "."`, never when `root` is another dir.
        assert!(ensure_no_symlink_between(Path::new("."), Path::new("Cargo.toml"), false).is_ok());
        assert!(
            ensure_no_symlink_between(Path::new("."), Path::new("../outside.py"), false).is_err()
        );
        assert!(ensure_no_symlink_between(&ws_root, Path::new("Cargo.toml"), false).is_err());

        // Missing parent / non-directory parent error paths in `safe_write_file_atomic_no_symlink`.
        let missing_parent_err =
            safe_write_file_atomic_no_symlink(&ws_root.join("missing_dir/out.json"), b"x");
        assert!(
            missing_parent_err
                .as_ref()
                .is_err_and(|msg| msg.contains("failed creating temporary file")),
            "unexpected missing-parent result: {missing_parent_err:?}"
        );
        let non_dir_parent_err =
            safe_write_file_atomic_no_symlink(&ws_root.join("sub/ok.py/child.json"), b"x");
        assert!(
            non_dir_parent_err
                .as_ref()
                .is_err_and(|msg| msg.contains("failed inspecting target")),
            "unexpected non-dir-parent result: {non_dir_parent_err:?}"
        );
    }

    #[test]
    fn baseline_deserialization_rejects_unknown_fields_on_root_and_entries() {
        let valid = r#"{
          "entries": [
            {
              "fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "rule_id": "UIRAPIA-PY-001",
              "status": "not_affected",
              "justification": "Validated sanitizer blocks shell input"
            }
          ]
        }"#;
        let ok = Baseline::from_json_str(valid);
        assert!(ok.is_ok());
        if let Ok(bl) = ok {
            assert_eq!(bl.entries.len(), 1);
        }

        let extra_root = r#"{"entries":[],"extra":1}"#;
        assert!(Baseline::from_json_str(extra_root).is_err());

        let package_json = r#"{"name":"app","version":"1.0.0"}"#;
        assert!(Baseline::from_json_str(package_json).is_err());

        let skipped_root = r#"{"entries":[],"vex_rules":[]}"#;
        assert!(Baseline::from_json_str(skipped_root).is_err());

        let extra_entry = r#"{
          "entries": [
            {
              "fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "rule_id": "UIRAPIA-PY-001",
              "status": "not_affected",
              "justification": "Validated sanitizer blocks shell input",
              "unexpected": true
            }
          ]
        }"#;
        assert!(Baseline::from_json_str(extra_entry).is_err());

        let skipped_entry = r#"{
          "entries": [
            {
              "fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "rule_id": "UIRAPIA-PY-001",
              "status": "not_affected",
              "justification": "Validated sanitizer blocks shell input",
              "statement_ordinal": 0
            }
          ]
        }"#;
        assert!(Baseline::from_json_str(skipped_entry).is_err());
    }
}
