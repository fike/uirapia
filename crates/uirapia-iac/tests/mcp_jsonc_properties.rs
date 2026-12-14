// SPDX-License-Identifier: Apache-2.0

//! Property-based invariants for `JSONC` stripping and line-number preservation (`#81`).

use std::path::PathBuf;

use proptest::prelude::*;
use uirapia_core::{LineIndex, ScannedFile};
use uirapia_iac::{RULE_MCP_UNPINNED_EXEC, scan_file, strip_jsonc_preserving_lines};

fn mem_file(rel_path: &str, content: &str) -> ScannedFile {
    ScannedFile {
        abs_path: PathBuf::from(rel_path),
        rel_path: PathBuf::from(rel_path),
        content: content.to_string(),
        line_index: LineIndex::new(content),
    }
}

#[test]
fn short_crlf_bom_and_unterminated_inputs_never_panic() {
    for sample in [
        "",
        "/",
        "//",
        "/*",
        "\"",
        "\\",
        "\"\\",
        "\r\n",
        "\u{FEFF}{\"mcp\":{}}",
        "/* unclosed\nsecond line",
        "\"unterminated\n// not stripped",
        "// café 🚀\r\n{\"a\": \"// /* */ ,} ,] \\\"//\\\" \\\\\\\\/*\",}\r\n",
    ] {
        let cleaned = strip_jsonc_preserving_lines(sample);
        assert_eq!(
            cleaned.bytes().filter(|&b| b == b'\n').count(),
            sample.bytes().filter(|&b| b == b'\n').count()
        );
        assert_eq!(
            cleaned.bytes().filter(|&b| b == b'\r').count(),
            sample.bytes().filter(|&b| b == b'\r').count()
        );
        assert_eq!(cleaned.len(), sample.len());
        let _ = scan_file(&mem_file(".vscode/mcp.json", sample));
    }

    let utf8_comment_doc = "// café 🚀\r\n{\"a\": \"// /* */ ,} ,] \\\"//\\\" \\\\\\\\/*\",}\r\n";
    let utf8_cleaned = strip_jsonc_preserving_lines(utf8_comment_doc);
    let parsed: Result<serde_json::Value, _> = serde_json::from_str(&utf8_cleaned);
    assert!(parsed.is_ok());
}

proptest! {
    #[test]
    fn prop_strip_jsonc_preserves_newlines_length_and_never_panics(input in ".*") {
        let cleaned = strip_jsonc_preserving_lines(&input);
        prop_assert_eq!(
            cleaned.bytes().filter(|&b| b == b'\n').count(),
            input.bytes().filter(|&b| b == b'\n').count()
        );
        prop_assert_eq!(
            cleaned.bytes().filter(|&b| b == b'\r').count(),
            input.bytes().filter(|&b| b == b'\r').count()
        );
        prop_assert_eq!(cleaned.len(), input.len());
        let _ = scan_file(&mem_file("opencode.jsonc", &input));
    }

    #[test]
    fn prop_strip_jsonc_preserves_string_literals_and_exact_finding_line(
        comment_text in "[a-zA-Z0-9 _,.:\\-]{0,30}",
        literal_kind in 0usize..7usize,
        extra_header_lines in 0usize..8usize,
    ) {
        let (json_escaped, expected_decoded) = match literal_kind {
            0 => ("//", "//"),
            1 => ("/*", "/*"),
            2 => ("*/", "*/"),
            3 => (",}", ",}"),
            4 => (",]", ",]"),
            5 => (r#"\"//\""#, "\"//\""),
            _ => (r"\\/*", "\\/*"),
        };
        let header = "// header comment\n".repeat(extra_header_lines);
        let doc = format!(
            "{header}{{\n  // {comment_text}\n  /* {comment_text}\n     line two */\n  \"servers\": {{\n    \"srv\": {{\n      \"command\": \"npx\",\n      \"args\": [\n        \"-y\",\n        \"{json_escaped}\",\n        \"evil@latest\",\n      ],\n    }},\n  }},\n}}\n"
        );
        let cleaned = strip_jsonc_preserving_lines(&doc);
        prop_assert_eq!(
            cleaned.bytes().filter(|&b| b == b'\n').count(),
            doc.bytes().filter(|&b| b == b'\n').count()
        );
        prop_assert_eq!(cleaned.len(), doc.len());

        let parsed: serde_json::Value = serde_json::from_str(&cleaned)
            .map_err(|e| TestCaseError::fail(format!("JSONC parse failed: {e}")))?;
        let preserved = parsed
            .get("servers")
            .and_then(|s| s.get("srv"))
            .and_then(|s| s.get("args"))
            .and_then(|a| a.get(1))
            .and_then(serde_json::Value::as_str);
        prop_assert_eq!(preserved, Some(expected_decoded));

        let findings = scan_file(&mem_file(".vscode/mcp.json", &doc));
        prop_assert_eq!(findings.len(), 1);
        let expected_line = extra_header_lines + 11;
        prop_assert!(
            findings
                .iter()
                .any(|f| f.rule_id == RULE_MCP_UNPINNED_EXEC && f.start.line.get() == expected_line)
        );
    }
}
