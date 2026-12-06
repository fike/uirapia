// SPDX-License-Identifier: Apache-2.0

//! Property-based (`proptest`) and STRIDE adversarial boundary tests for `uirapia-core`.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs as unix_fs;

use proptest::prelude::*;
use tempfile::TempDir;
use uirapia_core::{
    LineIndex, WalkConfig, collect_workspace_files, is_probably_binary, redact_secret,
    sanitize_snippet,
};

proptest! {
    #[test]
    fn prop_binary_classifier_never_panics_on_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..1024)) {
        let _ = is_probably_binary(&bytes);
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
    assert!(fs::write(ws.path().join("tiny.pe"), b"MZ").is_ok());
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
        // 5 text files (empty, 1B, 2B, 3B, utf16); 2 binary files skipped!
        assert_eq!(files.len(), 5);
    }
}
