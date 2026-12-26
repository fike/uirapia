// SPDX-License-Identifier: Apache-2.0

//! Black-box CLI integration tests for `[scan].max_line_bytes` / `--max-line-bytes` and
//! `--slow-files-ms`, including strict `stdout`/`stderr` separation and fail-closed validation.

use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;

fn uirapia_bin() -> &'static str {
    env!("CARGO_BIN_EXE_uirapia")
}

fn isolated_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(uirapia_bin());
    cmd.env("HOME", home).env("NO_COLOR", "1");
    cmd
}

#[test]
fn max_line_bytes_config_and_cli_skip_minified_files_with_stderr_warning_and_clean_stdout() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());

    assert!(
        fs::write(
            ws.join("normal.py"),
            "import subprocess\nsubprocess.run(user_cmd, shell=True)\n"
        )
        .is_ok()
    );
    let minified = format!("const pad = \"{}\"; eval(req.query.cmd);", "x".repeat(520));
    assert!(fs::write(ws.join("bundle.min.js"), minified).is_ok());

    // Default scan (max_line_bytes unset): both files scanned and both findings reported.
    let default_out = isolated_cmd(&home)
        .args(["scan", "--format", "json"])
        .arg(&ws)
        .output();
    assert!(default_out.is_ok());
    if let Ok(res) = default_out {
        assert_eq!(res.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(stderr.contains("scanned 2 file(s)"), "stderr={stderr}");
        assert!(!stderr.contains("max_line_bytes"), "stderr={stderr}");
        let parsed: Result<Vec<serde_json::Value>, _> = serde_json::from_slice(&res.stdout);
        assert!(parsed.is_ok(), "stdout must be valid JSON");
        if let Ok(findings) = parsed {
            assert!(
                findings
                    .iter()
                    .any(|f| f.get("rule_id").and_then(serde_json::Value::as_str)
                        == Some("UIRAPIA-PY-001"))
            );
            assert!(
                findings
                    .iter()
                    .any(|f| f.get("rule_id").and_then(serde_json::Value::as_str)
                        == Some("UIRAPIA-JS-001"))
            );
        }
    }

    // With [scan].max_line_bytes = 256: minified bundle skipped with explicit stderr warning.
    assert!(fs::write(ws.join("uirapia.toml"), "[scan]\nmax_line_bytes = 256\n").is_ok());
    let json_out = isolated_cmd(&home)
        .args(["scan", "--format", "json"])
        .arg(&ws)
        .output();
    assert!(json_out.is_ok());
    if let Ok(res) = json_out {
        assert_eq!(res.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            stderr.contains(
                "uirapia warning: skipped 1 file(s) with lines exceeding max_line_bytes (256 B): bundle.min.js"
            ),
            "stderr={stderr}"
        );
        assert!(stderr.contains("scanned 2 file(s)"), "stderr={stderr}");
        assert!(
            stderr.contains("1 skipped (max_line_bytes)"),
            "stderr={stderr}"
        );
        let parsed: Result<Vec<serde_json::Value>, _> = serde_json::from_slice(&res.stdout);
        assert!(parsed.is_ok(), "JSON stdout must remain strictly parseable");
        if let Ok(findings) = parsed {
            assert!(
                findings
                    .iter()
                    .any(|f| f.get("rule_id").and_then(serde_json::Value::as_str)
                        == Some("UIRAPIA-PY-001"))
            );
            assert!(
                findings
                    .iter()
                    .all(|f| f.get("rule_id").and_then(serde_json::Value::as_str)
                        != Some("UIRAPIA-JS-001"))
            );
        }
    }
}

#[test]
fn max_line_bytes_sarif_and_cli_override_preserve_stream_separation() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());
    assert!(
        fs::write(
            ws.join("normal.py"),
            "import subprocess\nsubprocess.run(user_cmd, shell=True)\n"
        )
        .is_ok()
    );
    let minified = format!("const pad = \"{}\"; eval(req.query.cmd);", "x".repeat(520));
    assert!(fs::write(ws.join("bundle.min.js"), minified).is_ok());
    assert!(fs::write(ws.join("uirapia.toml"), "[scan]\nmax_line_bytes = 256\n").is_ok());

    // SARIF stdout stays strictly valid while warning goes to stderr only.
    let sarif_out = isolated_cmd(&home)
        .args(["scan", "--format", "sarif"])
        .arg(&ws)
        .output();
    assert!(sarif_out.is_ok());
    if let Ok(res) = sarif_out {
        assert_eq!(res.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            stderr.contains("uirapia warning: skipped 1 file(s)"),
            "stderr={stderr}"
        );
        let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&res.stdout);
        assert!(parsed.is_ok(), "SARIF stdout must remain valid JSON");
        if let Ok(doc) = parsed {
            assert_eq!(
                doc.get("version").and_then(serde_json::Value::as_str),
                Some("2.1.0")
            );
        }
    }

    // CLI --max-line-bytes overrides uirapia.toml.
    let override_out = isolated_cmd(&home)
        .args(["scan", "--format", "json", "--max-line-bytes=4096"])
        .arg(&ws)
        .output();
    assert!(override_out.is_ok());
    if let Ok(res) = override_out {
        assert_eq!(res.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(stderr.contains("scanned 3 file(s)"), "stderr={stderr}");
        assert!(
            !stderr.contains("uirapia warning: skipped"),
            "stderr={stderr}"
        );
        let parsed: Result<Vec<serde_json::Value>, _> = serde_json::from_slice(&res.stdout);
        assert!(parsed.is_ok());
        if let Ok(findings) = parsed {
            assert!(
                findings
                    .iter()
                    .any(|f| f.get("rule_id").and_then(serde_json::Value::as_str)
                        == Some("UIRAPIA-JS-001"))
            );
        }
    }
}

#[test]
fn max_line_bytes_and_slow_files_invalid_values_fail_closed_with_exit_two() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());
    assert!(fs::write(ws.join("app.py"), "print(\"ok\")\n").is_ok());

    assert!(fs::write(ws.join("uirapia.toml"), "[scan]\nmax_line_bytes = 0\n").is_ok());
    let cfg_zero = isolated_cmd(&home).arg("scan").arg(&ws).output();
    assert!(cfg_zero.is_ok_and(|res| {
        res.status.code() == Some(2)
            && res.stdout.is_empty()
            && !String::from_utf8_lossy(&res.stderr).trim().is_empty()
    }));

    assert!(fs::remove_file(ws.join("uirapia.toml")).is_ok());
    let invalid_invocations: &[&[&str]] = &[
        &["scan", "--max-line-bytes", "0"],
        &["scan", "--max-line-bytes=0"],
        &["scan", "--max-line-bytes=abc"],
        &["scan", "--max-line-bytes"],
        &["scan", "--slow-files-ms=abc"],
        &["scan", "--slow-files-ms=-1"],
        &["scan", "--slow-files-ms"],
    ];
    for args in invalid_invocations {
        let mut cmd = isolated_cmd(&home);
        cmd.args(*args);
        if *args.last().unwrap_or(&"") != "--max-line-bytes"
            && *args.last().unwrap_or(&"") != "--slow-files-ms"
        {
            cmd.arg(&ws);
        }
        let out = cmd.output();
        assert!(out.is_ok(), "failed invoking uirapia with {args:?}");
        if let Ok(res) = out {
            let stderr = String::from_utf8_lossy(&res.stderr);
            assert_eq!(
                res.status.code(),
                Some(2),
                "expected exit 2 for {args:?}, got {:?}, stderr={stderr}",
                res.status.code()
            );
            assert!(res.stdout.is_empty(), "expected empty stdout for {args:?}");
            assert!(!stderr.trim().is_empty(), "expected stderr for {args:?}");
        }
    }
}

#[test]
fn slow_files_ms_prints_to_stderr_only_and_keeps_structured_stdout_valid() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());
    assert!(fs::write(ws.join("sample.py"), "x = 1\n").is_ok());

    let json_zero = isolated_cmd(&home)
        .args(["scan", "--slow-files-ms=0", "--format", "json"])
        .arg(&ws)
        .output();
    assert!(json_zero.is_ok());
    if let Ok(res) = json_zero {
        assert_eq!(res.status.code(), Some(0));
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(stderr.contains("uirapia slow-files:"), "stderr={stderr}");
        assert!(stderr.contains("sample.py"), "stderr={stderr}");
        assert!(stderr.contains(" ms  "), "stderr={stderr}");
        let parsed: Result<Vec<serde_json::Value>, _> = serde_json::from_slice(&res.stdout);
        assert!(parsed.is_ok(), "JSON stdout must remain valid");
    }

    let sarif_zero = isolated_cmd(&home)
        .args(["scan", "--slow-files-ms", "0", "--format", "sarif"])
        .arg(&ws)
        .output();
    assert!(sarif_zero.is_ok());
    if let Ok(res) = sarif_zero {
        assert_eq!(res.status.code(), Some(0));
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(stderr.contains("uirapia slow-files:"), "stderr={stderr}");
        let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&res.stdout);
        assert!(parsed.is_ok(), "SARIF stdout must remain valid");
        if let Ok(doc) = parsed {
            assert_eq!(
                doc.get("version").and_then(serde_json::Value::as_str),
                Some("2.1.0")
            );
        }
    }

    let high_threshold = isolated_cmd(&home)
        .args(["scan", "--slow-files-ms", "600000", "--format", "json"])
        .arg(&ws)
        .output();
    assert!(high_threshold.is_ok());
    if let Ok(res) = high_threshold {
        assert_eq!(res.status.code(), Some(0));
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(!stderr.contains("uirapia slow-files:"), "stderr={stderr}");
        let parsed: Result<Vec<serde_json::Value>, _> = serde_json::from_slice(&res.stdout);
        assert!(parsed.is_ok());
    }

    let disabled = isolated_cmd(&home)
        .args(["scan", "--format", "json"])
        .arg(&ws)
        .output();
    assert!(disabled.is_ok());
    if let Ok(res) = disabled {
        assert_eq!(res.status.code(), Some(0));
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(!stderr.contains("uirapia slow-files:"), "stderr={stderr}");
    }
}
