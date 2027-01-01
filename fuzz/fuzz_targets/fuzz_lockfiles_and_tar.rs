// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::path::PathBuf;

use libfuzzer_sys::fuzz_target;
use uirapia_core::{LineIndex, ScannedFile};
use uirapia_sca::{
    AdvisoryVersionRange, collect_lockfile_components, compare_ecosystem_versions,
    fuzz_advisory_entries_json, fuzz_js_ts_imports, fuzz_oci_provenance_inputs,
    fuzz_osv_vuln_json, fuzz_tar_stream_bytes, fuzz_vulnrichment_payload,
    is_ecosystem_version_vulnerable, parse_cvss_base_score, parse_semver_tuple,
};

fuzz_target!(|data: &[u8]| {
    let _ = fuzz_tar_stream_bytes(data);
    fuzz_vulnrichment_payload(data);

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
    let _ = compare_ecosystem_versions("npm", content, "2.0.0-alpha.1");
    let _ = compare_ecosystem_versions("cargo", content, "1.0.0-rc.1+build.2");
    let _ = compare_ecosystem_versions("pypi", content, "2.0.0a1");
    let _ = is_ecosystem_version_vulnerable("npm", content, "1.2.3-beta.1");
    let range = AdvisoryVersionRange {
        introduced: Some("0".to_string()),
        fixed: None,
        last_affected: None,
        limit: None,
    };
    let _ = range.contains_version("npm", content);
    fuzz_osv_vuln_json(content);
    let limit_token: String = content
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '*'))
        .take(32)
        .collect();
    let bounded_range = AdvisoryVersionRange {
        introduced: Some("0".to_string()),
        fixed: None,
        last_affected: None,
        limit: Some(limit_token.clone()),
    };
    let _ = bounded_range.contains_version("npm", content);
    let synthetic_osv = format!(
        "{{\"id\":\"GHSA-fuzz-0001\",\"affected\":[{{\"package\":{{\"ecosystem\":\"npm\",\"name\":\"demo\"}},\"ranges\":[{{\"type\":\"SEMVER\",\"events\":[{{\"introduced\":\"0\"}},{{\"limit\":\"{limit_token}\"}}]}}]}}]}}"
    );
    fuzz_osv_vuln_json(&synthetic_osv);
    fuzz_advisory_entries_json(content);
    fuzz_js_ts_imports(content);

    let files: Vec<ScannedFile> = [
        "Cargo.lock",
        "poetry.lock",
        "uv.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "requirements.txt",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "composer.lock",
        "conanfile.txt",
        "vcpkg.json",
        "Gemfile.lock",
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

    let prefixed_python: Vec<ScannedFile> = [
        (
            "poetry.lock",
            format!("[[package]]\nname = \"a\"\nversion = \"1.0\"\n[package.source]\n{content}"),
        ),
        (
            "uv.lock",
            format!("[[package]]\nname = \"a\"\nversion = \"1.0\"\nsource = {{{content}"),
        ),
        ("requirements-dev.txt", format!("--index-url {content}")),
        ("requirements-dev.txt", format!("--find-links {content}")),
        ("requirements-dev.txt", format!("--trusted-host {content}")),
    ]
    .into_iter()
    .map(|(name, body)| ScannedFile {
        abs_path: PathBuf::from(name),
        rel_path: PathBuf::from(name),
        content: body,
        line_index: LineIndex::lazy(),
    })
    .collect();

    let _ = collect_lockfile_components(&prefixed_python);

    let prefixed_js: Vec<ScannedFile> = [
        (
            "package-lock.json",
            format!(
                "{{\"packages\":{{\"node_modules/a\":{{\"version\":\"1.0.0\",\"resolved\":\"{content}\"}},\"node_modules/a/node_modules/b\":{{\"version\":\"1.0.0\",\"inBundle\":true}}}}}}"
            ),
        ),
        (
            "pnpm-lock.yaml",
            format!("packages:\n  a@1.0.0:\n    resolution: {{{content}}}\n"),
        ),
        (
            "pnpm-lock.yaml",
            format!("packages:\n  a@1.0.0:\n    resolution:\n      {content}\n"),
        ),
        (
            "yarn.lock",
            format!("\"a@patch:a@{content}#p\":\n  version: 1.0.0\n  resolution: \"a@patch:a@{content}#p\"\n"),
        ),
        (
            "bun.lock",
            format!("{{\"packages\":{{\"a\":[\"a@1.0.0\",\"{content}\",{{}},\"\"]}}}}"),
        ),
    ]
    .into_iter()
    .map(|(name, body)| ScannedFile {
        abs_path: PathBuf::from(name),
        rel_path: PathBuf::from(name),
        content: body,
        line_index: LineIndex::lazy(),
    })
    .collect();

    let _ = collect_lockfile_components(&prefixed_js);

    let prefixed_polyglot: Vec<ScannedFile> = [
        (
            "Cargo.lock",
            format!("[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"{content}\"\n"),
        ),
        (
            "Gemfile.lock",
            format!("GEM\n  remote: {content}\n  specs:\n    rack (2.2.8)\n"),
        ),
        (
            "composer.lock",
            format!(
                "{{\"packages\":[{{\"name\":\"v/p\",\"version\":\"1.0.0\",\"notification-url\":\"{content}\",\"dist\":{{\"type\":\"{content}\",\"url\":\"{content}\"}}}}]}}"
            ),
        ),
        (
            "pom.xml",
            format!(
                "<project><dependencies><dependency><groupId>{content}</groupId><artifactId>a</artifactId><version>{content}</version><scope>{content}</scope></dependency></dependencies></project>"
            ),
        ),
        (
            "build.gradle",
            format!("dependencies {{\n  implementation 'com.acme:a:{content}'\n}}\n"),
        ),
        (
            "go.mod",
            format!("module demo\nrequire {content} v1.0.0\nreplace {content} => {content}\n"),
        ),
    ]
    .into_iter()
    .map(|(name, body)| ScannedFile {
        abs_path: PathBuf::from(name),
        rel_path: PathBuf::from(name),
        content: body,
        line_index: LineIndex::lazy(),
    })
    .collect();

    let _ = collect_lockfile_components(&prefixed_polyglot);
    fuzz_oci_provenance_inputs(content);
});
