// SPDX-License-Identifier: Apache-2.0

//! Property-based (`proptest`) and STRIDE adversarial boundary tests for `uirapia-core`.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs as unix_fs;

use proptest::prelude::*;
use tempfile::TempDir;
use uirapia_core::{
    Baseline, Confidence, CweId, EngineKind, Finding, LineIndex, Severity, SourcePosition,
    WalkConfig, collect_workspace_files, compute_fingerprint, is_probably_binary, parse_purl,
    redact_secret, sanitize_snippet,
};

proptest! {
    #[test]
    fn prop_binary_classifier_never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..1024)) {
        let _ = is_probably_binary(&bytes);
    }

    #[test]
    fn prop_mz_prefixed_ascii_text_is_never_classified_as_binary(suffix in "[ -~\r\n\t]{0,200}") {
        let text = format!("MZ{suffix}");
        prop_assert!(!is_probably_binary(text.as_bytes()));
    }

    #[test]
    fn prop_line_index_never_panics_and_returns_valid_1_based_coords(
        text in ".*",
        extra_offset in 0usize..64usize,
    ) {
        let idx = LineIndex::new(&text);
        for probe in [0, text.len() / 2, text.len(), text.len().saturating_add(extra_offset)] {
            let pos = idx.position_at_byte(&text, probe);
            prop_assert!(pos.line.get() >= 1);
            prop_assert!(pos.column.get() >= 1);
            let _ = idx.sanitized_line(&text, pos.line);
        }
    }

    #[test]
    fn prop_sanitize_snippet_removes_all_control_and_ansi_bytes(raw in "[\\x00-\\x7f]{0,400}") {
        let clean = sanitize_snippet(&raw);
        prop_assert!(!clean.chars().any(char::is_control));
        prop_assert!(clean.chars().count() <= 243);
    }

    #[test]
    fn prop_redact_secret_never_exposes_full_secret(secret in "[A-Za-z0-9_-]{1,80}") {
        let masked = redact_secret(&secret);
        prop_assert!(masked.contains("****"));
        prop_assert_ne!(masked, secret);
    }

    #[test]
    fn prop_parse_purl_never_panics_on_arbitrary_strings(raw in ".*") {
        if let Some(parsed) = parse_purl(&raw) {
            prop_assert!(!parsed.purl_type.is_empty());
            prop_assert!(!parsed.name.is_empty());
        }
    }

    #[test]
    fn prop_openvex_rule_isolates_distinct_ecosystems_and_namespaces(
        ns_a in "[a-z][a-z0-9-]{1,12}",
        ns_b in "[a-z][a-z0-9-]{1,12}",
        pkg in "[a-z][a-z0-9-]{1,12}",
        ver in "[0-9]{1,2}\\.[0-9]{1,2}\\.[0-9]{1,2}",
    ) {
        prop_assume!(ns_a != ns_b);
        let rule_purl = format!("pkg:golang/{ns_a}/{pkg}@{ver}");
        let same_purl = format!("pkg:golang/{ns_a}/{pkg}@{ver}");
        let other_ns_purl = format!("pkg:golang/{ns_b}/{pkg}@{ver}");
        let other_eco_purl = format!("pkg:cargo/{pkg}@{ver}");

        let openvex = serde_json::json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [{
                "vulnerability": { "name": "CVE-2025-0001" },
                "products": [{ "@id": rule_purl }],
                "status": "not_affected",
                "justification": "vulnerable_code_not_in_execute_path"
            }]
        });
        let Ok(bl) = Baseline::from_json_str(&openvex.to_string()) else {
            return Err(TestCaseError::fail("valid openvex json must parse"));
        };

        let mk = |purl: &str| {
            let mut f = Finding::new(
                "UIRAPIA-SCA-001".to_string(),
                EngineKind::Sca,
                Severity::High,
                Confidence::High,
                format!("Vulnerable dependency `{pkg}@{ver}` (CVE-2025-0001: test)"),
                std::path::PathBuf::from("go.mod"),
                SourcePosition::one(),
                compute_fingerprint("UIRAPIA-SCA-001", "go.mod", purl),
            );
            f.cwe = CweId::new(1395);
            f.reachable = Some(true);
            f.purl = Some(purl.to_string());
            f
        };

        let (kept_same, sup_same) = bl.filter_findings(vec![mk(&same_purl)]);
        prop_assert_eq!(sup_same, 1);
        prop_assert!(kept_same.is_empty());

        let (kept_diff, sup_diff) = bl.filter_findings(vec![mk(&other_ns_purl), mk(&other_eco_purl)]);
        prop_assert_eq!(sup_diff, 0);
        prop_assert_eq!(kept_diff.len(), 2);
    }
}

#[cfg(unix)]
#[test]
fn adversarial_symlink_outside_workspace_is_blocked() {
    let outside = TempDir::new();
    let workspace = TempDir::new();
    assert!(outside.is_ok() && workspace.is_ok());
    let (Ok(out_dir), Ok(ws_dir)) = (outside, workspace) else {
        return;
    };

    let outside_secret = out_dir.path().join("outside_secret.txt");
    assert!(fs::write(&outside_secret, "sensitive_outside_data").is_ok());

    let inside_ok = ws_dir.path().join("inside.py");
    assert!(fs::write(&inside_ok, "x = 1\n").is_ok());

    let escape_link = ws_dir.path().join("escape.txt");
    assert!(unix_fs::symlink(&outside_secret, &escape_link).is_ok());

    let scanned = collect_workspace_files(ws_dir.path(), &WalkConfig::default());
    assert!(scanned.is_ok());
    if let Ok(files) = scanned {
        assert_eq!(files.len(), 1);
        assert_eq!(
            files.first().map(uirapia_core::ScannedFile::rel_path_str),
            Some("inside.py".to_string())
        );
    }
}

#[test]
fn adversarial_tiny_binary_and_utf16_files_scan_safely() {
    let workspace = TempDir::new();
    assert!(workspace.is_ok());
    let Ok(ws) = workspace else {
        return;
    };

    assert!(fs::write(ws.path().join("empty.py"), b"").is_ok());
    assert!(fs::write(ws.path().join("one.py"), b"x").is_ok());
    assert!(fs::write(ws.path().join("two.js"), b"12").is_ok());
    assert!(fs::write(ws.path().join("three.go"), b"abc").is_ok());
    assert!(fs::write(ws.path().join("tiny.elf"), [0x7F, b'E', b'L', b'F']).is_ok());
    assert!(fs::write(ws.path().join("tiny.pe"), b"MZ\x90\x00").is_ok());
    assert!(fs::write(ws.path().join("mz.env"), b"MZ_API_KEY=example\n").is_ok());
    assert!(fs::write(ws.path().join("mz.py"), b"MZ = 1\n").is_ok());
    // UTF-16 LE with BOM: "a = 1"
    assert!(
        fs::write(
            ws.path().join("utf16.py"),
            [0xFF, 0xFE, b'a', 0, b' ', 0, b'=', 0, b' ', 0, b'1', 0]
        )
        .is_ok()
    );

    let scanned = collect_workspace_files(ws.path(), &WalkConfig::default());
    assert!(scanned.is_ok());
    if let Ok(files) = scanned {
        // 7 text files (empty, 1B, 2B, 3B, mz.env, mz.py, utf16); 2 binary files skipped!
        assert_eq!(files.len(), 7);
        assert!(files.iter().any(|f| f.rel_path_str() == "mz.env"));
        assert!(files.iter().any(|f| f.rel_path_str() == "mz.py"));
    }
}
