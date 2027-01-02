// SPDX-License-Identifier: Apache-2.0

//! End-to-end integration tests for `uirapia diff <OLD.sarif> <NEW.sarif>`.

use std::fs;
use std::process::Command;

use tempfile::TempDir;

fn uirapia_bin() -> &'static str {
    env!("CARGO_BIN_EXE_uirapia")
}

fn sarif_doc(results_json: &str) -> String {
    format!(
        r#"{{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {{
      "tool": {{
        "driver": {{
          "name": "Uirapia",
          "version": "0.4.0",
          "rules": [
            {{ "id": "UIRAPIA-PY-001" }},
            {{ "id": "UIRAPIA-JS-001" }}
          ]
        }}
      }},
      "results": [{results_json}]
    }}
  ]
}}"#
    )
}

fn result_entry(rule_id: &str, uri: &str, line: usize, msg: &str, fps_json: &str) -> String {
    format!(
        r#"{{
      "ruleId": "{rule_id}",
      "level": "error",
      "message": {{ "text": "{msg}" }},
      "locations": [{{ "physicalLocation": {{ "artifactLocation": {{ "uri": "{uri}" }}, "region": {{ "startLine": {line}, "startColumn": 1 }} }} }}],
      "partialFingerprints": {{{fps_json}}}
    }}"#
    )
}

#[test]
fn diff_unchanged_line_shift_v1_fallback_and_fail_on_gating() {
    let dir = TempDir::new();
    assert!(dir.is_ok());
    let Ok(tmp) = dir else {
        return;
    };
    let v2_a = "1".repeat(64);
    let v1_a = "2".repeat(64);
    let v2_b = "3".repeat(64);

    let old_path = tmp.path().join("old.sarif");
    let shifted_path = tmp.path().join("shifted.sarif");
    let v1_old_path = tmp.path().join("old-v1.sarif");
    let new_path = tmp.path().join("new.sarif");

    let old_r = result_entry(
        "UIRAPIA-PY-001",
        "app.py",
        10,
        "Unsafe shell call",
        &format!(r#""uirapia/v2": "{v2_a}", "uirapia/v1": "{v1_a}""#),
    );
    let shifted_r = result_entry(
        "UIRAPIA-PY-001",
        "app.py",
        55,
        "Unsafe shell call",
        &format!(r#""uirapia/v2": "{v2_a}""#),
    );
    let v1_only_r = result_entry(
        "UIRAPIA-PY-001",
        "app.py",
        10,
        "Unsafe shell call",
        &format!(r#""uirapia/v1": "{v1_a}""#),
    );
    let new_r = result_entry(
        "UIRAPIA-JS-001",
        "web.js",
        8,
        "Unsafe eval\\u001b[31m\\u202e",
        &format!(r#""uirapia/v2": "{v2_b}""#),
    );

    assert!(fs::write(&old_path, sarif_doc(&old_r)).is_ok());
    assert!(fs::write(&shifted_path, sarif_doc(&shifted_r)).is_ok());
    assert!(fs::write(&v1_old_path, sarif_doc(&v1_only_r)).is_ok());
    assert!(fs::write(&new_path, sarif_doc(&format!("{old_r},{new_r}"))).is_ok());

    // Shifted v2 finding -> exit 0, 1 unchanged
    let out_shift = Command::new(uirapia_bin())
        .args(["diff"])
        .arg(&old_path)
        .arg(&shifted_path)
        .output();
    assert!(out_shift.is_ok());
    if let Ok(res) = out_shift {
        assert_eq!(res.status.code(), Some(0));
        assert_eq!(res.stdout.len(), 0);
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            stderr.contains("0 new, 0 resolved, 1 unchanged"),
            "{stderr}"
        );
    }

    // Legacy v1-only old vs v2+v1 new -> exit 0, 1 new (`new_r`) gated by --fail-on critical -> 0
    let out_v1_crit = Command::new(uirapia_bin())
        .args(["diff", "--fail-on", "critical", "--format", "json"])
        .arg(&v1_old_path)
        .arg(&new_path)
        .output();
    assert!(out_v1_crit.is_ok());
    if let Ok(res) = out_v1_crit {
        assert_eq!(res.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&res.stdout);
        assert!(stdout.contains("\"unchanged_count\": 1"), "{stdout}");
        assert!(stdout.contains("\"new_count\": 1"), "{stdout}");
        assert!(stdout.contains("UIRAPIA-JS-001"), "{stdout}");
    }

    assert_new_high_text_and_sarif_output(tmp.path(), &old_path, &new_path);
}

fn assert_new_high_text_and_sarif_output(
    dir: &std::path::Path,
    old_path: &std::path::Path,
    new_path: &std::path::Path,
) {
    // New high finding -> exit 1 in text with default `--color=auto` (piped stdout disables ANSI)
    let out_text = Command::new(uirapia_bin())
        .args(["diff"])
        .arg(old_path)
        .arg(new_path)
        .output();
    assert!(out_text.is_ok());
    if let Ok(res) = out_text {
        assert_eq!(res.status.code(), Some(1));
        let stdout = String::from_utf8_lossy(&res.stdout);
        assert!(stdout.contains("UIRAPIA-JS-001"), "{stdout}");
        assert!(!stdout.contains('\x1b'), "ANSI leaked: {stdout:?}");
        assert!(!stdout.contains('\u{202e}'), "BiDi leaked: {stdout:?}");
        assert!(String::from_utf8_lossy(&res.stderr).contains("1 new, 0 resolved, 1 unchanged"));
    }

    let sarif_out = dir.join("delta.sarif");
    let out_sarif = Command::new(uirapia_bin())
        .args(["diff", "-f", "sarif", "-o"])
        .arg(&sarif_out)
        .arg(old_path)
        .arg(new_path)
        .output();
    assert!(out_sarif.is_ok());
    if let Ok(res) = out_sarif {
        assert_eq!(res.status.code(), Some(1));
        assert_eq!(res.stdout.len(), 0);
        let written = fs::read_to_string(&sarif_out).unwrap_or_default();
        let parsed: serde_json::Value =
            serde_json::from_str(&written).unwrap_or(serde_json::Value::Null);
        let results = parsed
            .get("runs")
            .and_then(|runs| runs.get(0))
            .and_then(|run| run.get("results"))
            .and_then(serde_json::Value::as_array);
        assert_eq!(results.map(Vec::len), Some(1), "{written}");
        assert_eq!(
            results
                .and_then(|r| r.first())
                .and_then(|r| r.get("ruleId"))
                .and_then(serde_json::Value::as_str),
            Some("UIRAPIA-JS-001"),
            "{written}"
        );
    }
}

#[test]
fn diff_include_resolved_double_dash_help_and_error_exits() {
    let dir = TempDir::new();
    assert!(dir.is_ok());
    let Ok(tmp) = dir else {
        return;
    };
    let old_path = tmp.path().join("-old.sarif");
    let new_path = tmp.path().join("new.sarif");
    let bad_path = tmp.path().join("bad.sarif");
    let link_path = tmp.path().join("link.sarif");

    let r_old = result_entry(
        "UIRAPIA-PY-001",
        "old.py",
        3,
        "Resolved issue",
        &format!(r#""uirapia/v2": "{}""#, "a".repeat(64)),
    );
    assert!(fs::write(&old_path, sarif_doc(&r_old)).is_ok());
    assert!(fs::write(&new_path, sarif_doc("")).is_ok());
    assert!(fs::write(&bad_path, "{not json").is_ok());
    #[cfg(unix)]
    assert!(std::os::unix::fs::symlink(&old_path, &link_path).is_ok());

    let out_res = Command::new(uirapia_bin())
        .args(["diff", "--include-resolved", "--format", "json", "--"])
        .arg(&old_path)
        .arg(&new_path)
        .output();
    assert!(out_res.is_ok());
    if let Ok(res) = out_res {
        assert_eq!(res.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&res.stdout);
        assert!(stdout.contains("\"resolved_count\": 1"), "{stdout}");
        assert!(stdout.contains("\"resolved_findings\""), "{stdout}");
        assert!(stdout.contains("UIRAPIA-PY-001"), "{stdout}");
    }

    for help_args in [&["diff", "--help"][..], &["help", "diff"][..]] {
        let out = Command::new(uirapia_bin()).args(help_args).output();
        assert!(out.is_ok());
        if let Ok(res) = out {
            assert_eq!(res.status.code(), Some(0));
            assert!(String::from_utf8_lossy(&res.stdout).contains("USAGE:"));
            assert_eq!(res.stderr.len(), 0);
        }
    }

    // Missing, malformed, and symlinked inputs must fail closed (exit 2, empty stdout).
    let missing = tmp.path().join("does-not-exist.sarif");
    let mut bad_inputs = vec![missing, bad_path];
    #[cfg(unix)]
    bad_inputs.push(link_path);
    for bad in bad_inputs {
        let out = Command::new(uirapia_bin())
            .args(["diff"])
            .arg(&bad)
            .arg(&new_path)
            .output();
        assert!(out.is_ok());
        if let Ok(res) = out {
            assert_eq!(res.status.code(), Some(2), "expected exit 2 for {bad:?}");
            assert_eq!(res.stdout.len(), 0, "expected empty stdout for {bad:?}");
            assert!(String::from_utf8_lossy(&res.stderr).contains("uirapia error:"));
        }
    }
}
