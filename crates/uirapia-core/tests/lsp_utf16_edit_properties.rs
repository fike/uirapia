// SPDX-License-Identifier: Apache-2.0

//! Property-based (`proptest`) and boundary tests for [`uirapia_core::apply_lsp_utf16_change`].

use proptest::prelude::*;
use uirapia_core::apply_lsp_utf16_change;

fn mixed_utf16_line_strategy() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        prop_oneof![
            Just("a"),
            Just(" "),
            Just("eval("),
            Just("x)"),
            Just("日本語"),
            Just("中文"),
            Just("🦀"),
            Just("🚀"),
            Just("🧪"),
        ],
        0..8,
    )
    .prop_map(|parts| parts.concat())
}

fn mixed_utf16_doc_strategy() -> impl Strategy<Value = String> {
    (
        proptest::collection::vec(mixed_utf16_line_strategy(), 1..6),
        prop_oneof![Just("\n"), Just("\r\n")],
        prop_oneof![Just(""), Just("\n"), Just("\r\n"), Just("\r")],
    )
        .prop_map(|(lines, eol, trailing_eof)| {
            let mut joined = lines.join(eol);
            joined.push_str(trailing_eof);
            joined
        })
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

proptest! {
    #[test]
    fn prop_apply_lsp_utf16_change_never_panics_on_arbitrary_coords(
        text in ".*",
        start_line in 0usize..12usize,
        start_utf16 in 0usize..24usize,
        end_line in 0usize..12usize,
        end_utf16 in 0usize..24usize,
        replacement in ".*",
    ) {
        let res = apply_lsp_utf16_change(
            &text,
            start_line,
            start_utf16,
            end_line,
            end_utf16,
            &replacement,
        );
        if start_line > end_line || (start_line == end_line && start_utf16 > end_utf16) {
            prop_assert!(res.is_none());
        } else if let Some(updated) = res {
            prop_assert!(updated.len() <= 16 * 1024 * 1024);
        }
    }

    #[test]
    fn prop_insert_then_delete_roundtrips_across_emoji_cjk_and_crlf(
        doc in mixed_utf16_doc_strategy(),
        target_line_seed in 0usize..8usize,
        target_char_seed in 0usize..32usize,
        insert_lines in proptest::collection::vec(mixed_utf16_line_strategy(), 1..4),
        insert_eol in prop_oneof![Just("\n"), Just("\r\n")],
    ) {
        let raw_lines: Vec<&str> = doc.split('\n').collect();
        let line_idx = target_line_seed % raw_lines.len();
        let line_content = raw_lines
            .get(line_idx)
            .map_or("", |l| l.trim_end_matches('\r'));
        let char_count = line_content.chars().count();
        let char_pos = if char_count == 0 {
            0
        } else {
            target_char_seed % (char_count + 1)
        };
        let start_utf16: usize = line_content
            .chars()
            .take(char_pos)
            .map(char::len_utf16)
            .sum();

        let inserted = insert_lines.join(insert_eol);
        let after_insert = apply_lsp_utf16_change(
            &doc,
            line_idx,
            start_utf16,
            line_idx,
            start_utf16,
            &inserted,
        );
        prop_assert!(after_insert.is_some());
        let Some(after_insert) = after_insert else {
            return Ok(());
        };

        let newline_count = inserted.bytes().filter(|&b| b == b'\n').count();
        let (end_line, end_utf16) = if newline_count == 0 {
            (line_idx, start_utf16 + utf16_len(&inserted))
        } else {
            let tail = inserted.rsplit('\n').next().unwrap_or("");
            (line_idx + newline_count, utf16_len(tail))
        };

        let after_delete = apply_lsp_utf16_change(
            &after_insert,
            line_idx,
            start_utf16,
            end_line,
            end_utf16,
            "",
        );
        prop_assert_eq!(after_delete.as_deref(), Some(doc.as_str()));
    }

    #[test]
    fn prop_inverted_ranges_always_return_none(
        doc in mixed_utf16_doc_strategy(),
        b_line in 0usize..10usize,
        b_col in 0usize..20usize,
        line_delta in 0usize..10usize,
        extra_col in 0usize..20usize,
        replacement in mixed_utf16_line_strategy(),
    ) {
        let (a_line, a_col) = if line_delta == 0 {
            (b_line, b_col + extra_col + 1)
        } else {
            (b_line + line_delta, extra_col)
        };
        prop_assert!(
            apply_lsp_utf16_change(&doc, a_line, a_col, b_line, b_col, &replacement).is_none()
        );
    }

    #[test]
    fn prop_out_of_bounds_clamps_to_line_content_and_eof(
        doc in mixed_utf16_doc_strategy(),
        suffix in mixed_utf16_line_strategy(),
    ) {
        let line_count = doc.bytes().filter(|&b| b == b'\n').count() + 1;
        let appended = apply_lsp_utf16_change(
            &doc,
            line_count + 5,
            99,
            line_count + 8,
            120,
            &suffix,
        );
        let expected_appended = format!("{doc}{suffix}");
        prop_assert_eq!(appended.as_deref(), Some(expected_appended.as_str()));

        let first_line_clamped = apply_lsp_utf16_change(&doc, 0, 500, 0, 900, &suffix);
        prop_assert!(first_line_clamped.is_some());
        if let Some(updated) = first_line_clamped {
            let orig_eol_count = doc.bytes().filter(|&b| b == b'\n').count();
            let new_eol_count = updated.bytes().filter(|&b| b == b'\n').count();
            prop_assert_eq!(orig_eol_count, new_eol_count);
        }
    }
}

#[test]
fn surrogate_pair_and_cjk_crlf_and_max_cap_boundaries() {
    // Replace exact surrogate pair '🦀' (UTF-16 units 1..3) with '🚀🧪'.
    let emoji = "a🦀b";
    assert_eq!(
        apply_lsp_utf16_change(emoji, 0, 1, 0, 3, "🚀🧪").as_deref(),
        Some("a🚀🧪b")
    );

    // Mid-surrogate offset (2 inside 1..3 '🦀') snaps cleanly to scalar boundary without panicking.
    let mid_insert = apply_lsp_utf16_change(emoji, 0, 1, 0, 1, "X");
    assert_eq!(mid_insert.as_deref(), Some("aX🦀b"));
    assert_eq!(
        apply_lsp_utf16_change(emoji, 0, 2, 0, 2, "Z").as_deref(),
        Some("aZ🦀b")
    );
    assert_eq!(
        apply_lsp_utf16_change(emoji, 0, 1, 0, 3, "Y").as_deref(),
        Some("aYb")
    );

    // CRLF + CJK multi-line edit preserves \r\n line endings.
    let crlf = "first 日本語\r\n🦀 second\r\n";
    assert_eq!(
        apply_lsp_utf16_change(crlf, 0, 6, 1, 3, "updated ").as_deref(),
        Some("first updated second\r\n")
    );

    // Resulting length cap > 16 MiB returns None.
    let max_bytes = 16 * 1024 * 1024;
    let exact = "a".repeat(max_bytes);
    assert!(apply_lsp_utf16_change(&exact, 0, 0, 0, 0, "").is_some());
    assert!(apply_lsp_utf16_change(&exact, 0, 0, 0, 0, "b").is_none());

    // Bare trailing '\r' at EOF (without '\n') remains editable, while '\r\n' line endings stay preserved.
    assert_eq!(
        apply_lsp_utf16_change("abc\r", 0, 3, 0, 4, "").as_deref(),
        Some("abc")
    );
    assert_eq!(
        apply_lsp_utf16_change("\r", 0, 0, 0, 1, "").as_deref(),
        Some("")
    );
    assert_eq!(
        apply_lsp_utf16_change("abc\r\n", 0, 3, 0, 3, "!").as_deref(),
        Some("abc!\r\n")
    );
}
