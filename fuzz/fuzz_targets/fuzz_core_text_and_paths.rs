// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use libfuzzer_sys::fuzz_target;
use uirapia_core::{
    Bod2604Sla, LineIndex, MissionImpact, PackageExcludeRule, PublicRegistryPrefix, ScannedFile,
    SsvcDecision, apply_lsp_utf16_change, compute_secret_fingerprint_v2, decode_text_bytes,
    discover_workspace_root, first_line_exceeding_bytes, is_probably_binary, match_package_glob,
    normalize_rel_path, parse_goprivate_patterns, parse_https_url_host_port_path,
    parse_uirapia_config_toml, redact_secret, sanitize_snippet, validate_finding_fingerprint,
    validate_git_ref, validate_plugin_name,
};
use uirapia_secrets::{scan_file, scrub_secrets};

fuzz_target!(|data: &[u8]| {
    let _ = is_probably_binary(data);
    if data.len() > 65_536 {
        return;
    }
    uirapia_secrets::fuzz_git_history_diff(data);
    if let Some(decoded) = decode_text_bytes(data) {
        let index = LineIndex::lazy();
        let probe_offset = data.first().map_or(0, |b| usize::from(*b));
        let pos = index.position_at_byte(&decoded, probe_offset);
        let _ = index.to_lsp_utf16(&decoded, pos);
        let _ = first_line_exceeding_bytes(&decoded, u64::from(data.first().copied().unwrap_or(0)));
        if let Some(line_one) = NonZeroUsize::new(1) {
            let _ = index.sanitized_line(&decoded, line_one);
        }
        let sl = data.first().copied().map_or(0, usize::from);
        let sc = data.get(1).copied().map_or(0, usize::from);
        let el = data.get(2).copied().map_or(0, usize::from);
        let ec = data.get(3).copied().map_or(0, usize::from);
        let split_byte = decoded
            .char_indices()
            .nth(decoded.chars().count() / 2)
            .map_or(0, |(idx, _)| idx);
        let target_text = decoded.get(split_byte..).unwrap_or(&decoded);
        let replacement = decoded.get(..split_byte).unwrap_or("");
        let _ = apply_lsp_utf16_change(target_text, sl, sc, el, ec, replacement);
        let _ = apply_lsp_utf16_change(&decoded, sl % 8, sc % 16, el % 8, ec % 16, replacement);
        let _ = sanitize_snippet(&decoded);
        let _ = redact_secret(&decoded);
        let _ = scrub_secrets(&decoded);
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = validate_plugin_name(text);
        let _ = validate_git_ref(text);
        let _ = validate_finding_fingerprint(text);
        let probe_path = Path::new(text);
        let _ = discover_workspace_root(probe_path);
        let _ = normalize_rel_path(Path::new("."), probe_path);
        let _ = parse_uirapia_config_toml(text);
        let _ = PackageExcludeRule::parse(text);
        let _ = PublicRegistryPrefix::parse(text);
        let _ = parse_goprivate_patterns(text);
        let _ = parse_https_url_host_port_path(text);
        let short: String = text.chars().take(128).collect();
        let _ = match_package_glob(&short, &short);
        let _ = SsvcDecision::parse(text);
        let _ = SsvcDecision::parse_fail_on_threshold(text);
        let _ = Bod2604Sla::parse(text);
        let _ = MissionImpact::parse(text);
        let _ = first_line_exceeding_bytes(text, 64);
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
