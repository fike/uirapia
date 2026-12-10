// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::num::NonZeroUsize;

use libfuzzer_sys::fuzz_target;
use uirapia_core::{
    LineIndex, decode_text_bytes, is_probably_binary, redact_secret, sanitize_snippet,
    validate_finding_fingerprint, validate_git_ref, validate_plugin_name,
};

fuzz_target!(|data: &[u8]| {
    let _ = is_probably_binary(data);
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
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = validate_plugin_name(text);
        let _ = validate_git_ref(text);
        let _ = validate_finding_fingerprint(text);
    }
});
