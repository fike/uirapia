// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::num::NonZeroUsize;
use std::path::PathBuf;

use libfuzzer_sys::fuzz_target;
use uirapia_core::{
    LineIndex, ScannedFile, compute_secret_fingerprint_v2, decode_text_bytes, is_probably_binary,
    redact_secret, sanitize_snippet, validate_finding_fingerprint, validate_git_ref,
    validate_plugin_name,
};
use uirapia_secrets::{scan_file, scrub_secrets};

fuzz_target!(|data: &[u8]| {
    let _ = is_probably_binary(data);
    if data.len() > 65_536 {
        return;
    }
    if let Some(decoded) = decode_text_bytes(data) {
        let index = LineIndex::lazy();
        let probe_offset = data.first().map_or(0, |b| usize::from(*b));
        let pos = index.position_at_byte(&decoded, probe_offset);
        let _ = index.to_lsp_utf16(&decoded, pos);
        if let Some(line_one) = NonZeroUsize::new(1) {
            let _ = index.sanitized_line(&decoded, line_one);
        }
        let _ = sanitize_snippet(&decoded);
        let _ = redact_secret(&decoded);
        let _ = scrub_secrets(&decoded);
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = validate_plugin_name(text);
        let _ = validate_git_ref(text);
        let _ = validate_finding_fingerprint(text);
        let _ = compute_secret_fingerprint_v2("UIRAPIA-SEC-004", "fuzz.env", text);
        let file = ScannedFile {
            abs_path: PathBuf::from("fuzz.env"),
            rel_path: PathBuf::from("fuzz.env"),
            content: text.to_string(),
            line_index: LineIndex::lazy(),
        };
        let _ = scan_file(&file);
    }
});
