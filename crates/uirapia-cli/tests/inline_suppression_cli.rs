// SPDX-License-Identifier: Apache-2.0

//! End-to-end CLI tests for audited `uirapia:ignore <RULE_ID> -- <reason>` inline suppressions
//! and SARIF 2.1.0 `suppressions[]` (`kind: "inSource"`) export.

use std::fs;
use std::process::Command;

use tempfile::TempDir;

fn uirapia_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_uirapia"))
}

fn synthetic_token() -> String {
    ["ghp", "_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat()
}

fn write_custom_rule(dir: &std::path::Path) {
    let rules_dir = dir.join("custom-rules");
    assert!(fs::create_dir_all(&rules_dir).is_ok());
    let yaml = "\
# SPDX-License-Identifier: Apache-2.0
id: ACME-PY-901
license: Apache-2.0
engine: sast
languages: [python]
severity: high
confidence: high
cwe: CWE-94
message: \"Banned helper invoked\"
remediation: \"Use safe_call() instead.\"
prefilters:
  - banned_helper
query: |
  (call
    function: (identifier) @finding
    (#eq? @finding \"banned_helper\"))
";
    assert!(fs::write(rules_dir.join("acme.yaml"), yaml).is_ok());
}

fn setup_inline_fixture() -> Option<TempDir> {
    let tmp = TempDir::new().ok()?;
    let root = tmp.path();
    write_custom_rule(root);
    let token = synthetic_token();

    assert!(
        fs::write(
            root.join("app.js"),
            "// uirapia:ignore UIRAPIA-JS-001 -- audited constant sandbox\neval(code);\n"
        )
        .is_ok()
    );
    assert!(
        fs::write(
            root.join("svc.py"),
            "# uirapia:ignore ACME-PY-901 -- approved legacy wrapper\nbanned_helper(x)\n"
        )
        .is_ok()
    );
    assert!(
        fs::write(
            root.join("Dockerfile"),
            "# uirapia:ignore UIRAPIA-DOCKER-002 -- root required in init stage\nUSER root\n"
        )
        .is_ok()
    );
    assert!(
        fs::write(
            root.join("cfg.env"),
            format!("API_TOKEN={token} # uirapia:ignore UIRAPIA-SEC-001 -- test stub {token}\n")
        )
        .is_ok()
    );
    Some(tmp)
}

#[test]
fn inline_suppression_covers_sast_secrets_iac_and_custom_rules_with_insource_sarif() {
    let Some(tmp) = setup_inline_fixture() else {
        return;
    };
    let root = tmp.path();
    let token = synthetic_token();

    let out = uirapia_cmd()
        .args([
            "scan",
            root.to_str().unwrap_or("."),
            "--rules",
            root.join("custom-rules").to_str().unwrap_or("."),
            "--format",
            "sarif",
            "--fail-on",
            "low",
            "--no-chains",
        ])
        .output();
    assert!(out.is_ok(), "failed running uirapia: {out:?}");
    let Ok(res) = out else {
        return;
    };
    assert_eq!(
        res.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(
        stderr.contains("5 suppressed (5 inline)"),
        "expected inline suppression count on stderr, got: {stderr}"
    );
    let stdout = String::from_utf8_lossy(&res.stdout);
    assert!(
        !stdout.contains(&token),
        "raw token leaked into SARIF output"
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or(serde_json::Value::Null);
    let results = parsed
        .pointer("/runs/0/results")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(results.len(), 5, "got results: {results:?}");
    for r in &results {
        assert_eq!(
            r.pointer("/suppressions/0/kind")
                .and_then(serde_json::Value::as_str),
            Some("inSource"),
            "missing inSource suppression on {r:?}"
        );
        assert_eq!(
            r.pointer("/suppressions/0/status")
                .and_then(serde_json::Value::as_str),
            Some("accepted")
        );
        assert_eq!(
            r.pointer("/suppressions/0/properties/suppression_source")
                .and_then(serde_json::Value::as_str),
            Some("inline_comment")
        );
    }

    // JSON active findings output must be empty while strict mode restores all 4.
    let json_out = uirapia_cmd()
        .args([
            "scan",
            root.to_str().unwrap_or("."),
            "--rules",
            root.join("custom-rules").to_str().unwrap_or("."),
            "--format",
            "json",
            "--fail-on",
            "low",
            "--no-chains",
        ])
        .output();
    assert!(json_out.is_ok());
    if let Ok(jr) = json_out {
        assert_eq!(jr.status.code(), Some(0));
        assert_eq!(String::from_utf8_lossy(&jr.stdout).trim(), "[]");
    }
}

#[test]
fn inline_suppression_strict_flag_restores_all_findings() {
    let Some(tmp) = setup_inline_fixture() else {
        return;
    };
    let root = tmp.path();

    let strict_out = uirapia_cmd()
        .args([
            "scan",
            root.to_str().unwrap_or("."),
            "--rules",
            root.join("custom-rules").to_str().unwrap_or("."),
            "--ignore-inline-suppressions",
            "--format",
            "json",
            "--fail-on",
            "low",
            "--no-chains",
        ])
        .output();
    assert!(strict_out.is_ok());
    if let Ok(sr) = strict_out {
        assert_eq!(sr.status.code(), Some(1));
        let arr: serde_json::Value =
            serde_json::from_slice(&sr.stdout).unwrap_or(serde_json::Value::Null);
        assert_eq!(arr.as_array().map(Vec::len), Some(5));
        let s_err = String::from_utf8_lossy(&sr.stderr);
        assert!(
            s_err.contains("0 suppressed") && !s_err.contains("inline"),
            "got stderr: {s_err}"
        );
    }
}

#[test]
fn inline_suppression_fails_safe_on_blanket_missing_reason_and_inline_flag_value() {
    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();
    let token = synthetic_token();
    assert!(
        fs::write(
            root.join("bad.js"),
            "// uirapia:ignore\neval(a);\n// uirapia:ignore * -- wildcard\neval(b);\n// uirapia:ignore UIRAPIA-JS-001\neval(c);\n"
        )
        .is_ok()
    );
    assert!(
        fs::write(
            root.join("secret.env"),
            format!("# uirapia:ignore UIRAPIA-JS-001 -- wrong rule id\nAPI_TOKEN={token}\n")
        )
        .is_ok()
    );

    let out = uirapia_cmd()
        .args([
            "scan",
            root.to_str().unwrap_or("."),
            "--format",
            "json",
            "--fail-on",
            "low",
            "--no-chains",
        ])
        .output();
    assert!(out.is_ok());
    if let Ok(res) = out {
        assert_eq!(res.status.code(), Some(1));
        let arr: serde_json::Value =
            serde_json::from_slice(&res.stdout).unwrap_or(serde_json::Value::Null);
        assert_eq!(arr.as_array().map(Vec::len), Some(4), "got: {arr:?}");
        assert!(String::from_utf8_lossy(&res.stderr).contains("0 suppressed"));
    }

    let bad_flag = uirapia_cmd()
        .args(["scan", "--ignore-inline-suppressions=true"])
        .output();
    assert!(bad_flag.is_ok());
    if let Ok(br) = bad_flag {
        assert_eq!(br.status.code(), Some(2));
        assert_eq!(br.stdout.len(), 0);
    }
}
