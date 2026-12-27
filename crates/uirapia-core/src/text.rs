// SPDX-License-Identifier: Apache-2.0

//! Lazy UTF-8/UTF-16 line indexing, `LSP` ranged edit application, binary blob classification,
//! and UTF-8/UTF-16 BOM text decoding.

use std::num::NonZeroUsize;
use std::sync::OnceLock;

use crate::model::SourcePosition;
use crate::sanitize::sanitize_snippet;

/// Lazy line-offset table materialized on first position or snippet lookup (`u32` offsets).
#[derive(Debug, Clone)]
pub struct LineIndex {
    line_starts: OnceLock<Box<[u32]>>,
}

impl LineIndex {
    /// Creates an unmaterialized [`LineIndex`] (zero heap allocation until queried).
    #[must_use]
    pub const fn lazy() -> Self {
        Self {
            line_starts: OnceLock::new(),
        }
    }

    #[must_use]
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
    ///
    /// # Examples
    ///
    /// ```
    /// use uirapia_core::LineIndex;
    ///
    /// let content = "alpha\nbeta";
    /// let index = LineIndex::new(content);
    /// let pos = index.position_at_byte(content, 6);
    /// assert_eq!((pos.line.get(), pos.column.get()), (2, 1));
    /// ```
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
#[must_use]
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

/// Returns the byte length of the first line in `content` (excluding trailing `\r`/`\n`
/// terminators) that strictly exceeds `max_line_bytes`, or `None` when every line fits
/// within `max_line_bytes`.
///
/// Performs a single zero-allocation `O(n)` byte scan with immediate early exit.
///
/// # Examples
///
/// ```
/// use uirapia_core::first_line_exceeding_bytes;
///
/// assert_eq!(first_line_exceeding_bytes("short\r\nok\n", 5), None);
/// assert_eq!(first_line_exceeding_bytes("ok\nminified_line\n", 5), Some(13));
/// ```
#[must_use]
pub fn first_line_exceeding_bytes(content: &str, max_line_bytes: u64) -> Option<usize> {
    let Ok(limit) = usize::try_from(max_line_bytes) else {
        return None;
    };
    for raw_line in content.as_bytes().split(|&b| b == b'\n') {
        let trimmed = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if trimmed.len() > limit {
            return Some(trimmed.len());
        }
    }
    None
}

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const MACHO_MAGIC_64: [u8; 4] = [0xCF, 0xFA, 0xED, 0xFE];
const WASM_MAGIC: [u8; 4] = [0x00, b'a', b's', b'm'];
const PDF_MAGIC: [u8; 4] = *b"%PDF";
const ZIP_MAGIC: [u8; 4] = [b'P', b'K', 0x03, 0x04];
const UTF32_LE_BOM: [u8; 4] = [0xFF, 0xFE, 0x00, 0x00];
const UTF32_BE_BOM: [u8; 4] = [0x00, 0x00, 0xFE, 0xFF];

/// Safely inspects up to the first 8 KiB of `bytes` to classify binary blobs without panicking.
///
/// # Examples
///
/// ```
/// use uirapia_core::is_probably_binary;
///
/// assert!(!is_probably_binary(b"MZ_API_KEY=demo\n"));
/// assert!(is_probably_binary(b"MZ\x90\x00"));
/// assert!(is_probably_binary(b"\x7fELF"));
/// ```
#[must_use]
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

pub(crate) fn decode_text_owned(mut bytes: Vec<u8>) -> Option<String> {
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return decode_text_bytes(&bytes);
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        bytes.drain(..3);
    }
    String::from_utf8(bytes).ok()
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
        assert!(is_probably_binary(&MACHO_MAGIC_64));
        assert!(is_probably_binary(&PDF_MAGIC));
        assert!(is_probably_binary(&ZIP_MAGIC));
        assert!(is_probably_binary(&UTF32_BE_BOM));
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
    fn binary_detection_preserves_mz_plaintext_while_detecting_real_pe_binaries() {
        for plaintext in [
            b"MZ".as_slice(),
            b"MZ_API_KEY=demo_value\n",
            b"MZ = 42\n",
            b"MZ_CONFIG:\n  enabled: true\n",
        ] {
            assert!(!is_probably_binary(plaintext));
        }

        let mut pe_header = Vec::with_capacity(68);
        pe_header.extend_from_slice(b"MZ");
        pe_header.resize(60, 0);
        pe_header.extend_from_slice(&64u32.to_le_bytes());
        pe_header.extend_from_slice(b"PE\0\0");
        assert!(is_probably_binary(b"MZ\x90\x00"));
        assert!(is_probably_binary(&pe_header));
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
    fn first_line_exceeding_bytes_enforces_exact_byte_and_crlf_boundaries() {
        assert_eq!(first_line_exceeding_bytes("", 0), None);
        assert_eq!(first_line_exceeding_bytes("", 1), None);
        assert_eq!(first_line_exceeding_bytes("abcde", 5), None);
        assert_eq!(first_line_exceeding_bytes("abcde", 4), Some(5));
        assert_eq!(first_line_exceeding_bytes("abcde", 3), Some(5));
        assert_eq!(first_line_exceeding_bytes("abcde\r\nxyz\r\n", 5), None);
        assert_eq!(first_line_exceeding_bytes("abcdef\r\n", 5), Some(6));
        assert_eq!(first_line_exceeding_bytes("abcd\nefgh\nijkl", 4), None);
        assert_eq!(
            first_line_exceeding_bytes("ok\n123456\n1234567890", 4),
            Some(6)
        );
        assert_eq!(first_line_exceeding_bytes("🦀", 3), Some(4));
        assert_eq!(first_line_exceeding_bytes("🦀", 4), None);
        assert_eq!(first_line_exceeding_bytes("abc", u64::MAX), None);
    }
}
