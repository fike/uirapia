// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::path::PathBuf;

use libfuzzer_sys::fuzz_target;
use uirapia_core::{LineIndex, ScannedFile};
use uirapia_sca::{
    collect_lockfile_components, compare_ecosystem_versions, fuzz_advisory_entries_json,
    fuzz_js_ts_imports, fuzz_osv_vuln_json, fuzz_tar_stream_bytes, parse_cvss_base_score,
    parse_semver_tuple,
};

fuzz_target!(|data: &[u8]| {
    let _ = fuzz_tar_stream_bytes(data);

    if data.len() > 65_536 {
        return;
    }
    let Ok(content) = std::str::from_utf8(data) else {
        return;
    };

    let _ = parse_semver_tuple(content);
    let _ = parse_cvss_base_score(content);
    let _ = parse_cvss_base_score(&format!("CVSS:3.1/{content}"));
    let _ = parse_cvss_base_score(&format!("CVSS:4.0/{content}"));
    let _ = compare_ecosystem_versions("deb", content, "1:1.2.11.dfsg-4");
    let _ = compare_ecosystem_versions("apk", content, "1.0_git20250101-r0");
    let _ = compare_ecosystem_versions("apk", content, "1.0_rc1-r0");
    fuzz_osv_vuln_json(content);
    fuzz_advisory_entries_json(content);
    fuzz_js_ts_imports(content);

    let files: Vec<ScannedFile> = [
        "Cargo.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "requirements.txt",
        "go.mod",
        "Gemfile.lock",
        "composer.lock",
    ]
    .into_iter()
    .map(|name| ScannedFile {
        abs_path: PathBuf::from(name),
        rel_path: PathBuf::from(name),
        content: content.to_string(),
        line_index: LineIndex::lazy(),
    })
    .collect();

    let _ = collect_lockfile_components(&files);
});
