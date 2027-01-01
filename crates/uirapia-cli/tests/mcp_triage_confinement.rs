// SPDX-License-Identifier: Apache-2.0

//! Black-box MCP CLI integration tests for Issue `#242`: strict `Baseline`/`OpenVEX` schema
//! validation in `uirapia_triage_vex`, case-insensitive & IDE/agent reserved directory blocking,
//! cross-platform root-alias vs. interior-symlink confinement, and atomic preservation.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use tempfile::TempDir;

fn uirapia_bin() -> &'static str {
    env!("CARGO_BIN_EXE_uirapia")
}

fn call_mcp_triage(
    home: &Path,
    cwd: &Path,
    calls: &[serde_json::Value],
) -> Option<Vec<serde_json::Value>> {
    let mut child = Command::new(uirapia_bin())
        .arg("mcp")
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;

    let mut payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    })
    .to_string();
    payload.push('\n');

    for (idx, args) in calls.iter().enumerate() {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": idx + 2,
            "method": "tools/call",
            "params": {
                "name": "uirapia_triage_vex",
                "arguments": args
            }
        });
        payload.push_str(&req.to_string());
        payload.push('\n');
    }

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload.as_bytes());
    }
    let out = child.wait_with_output().ok()?;
    assert!(
        out.status.success(),
        "uirapia mcp exited with {:?}, stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    let parsed: Vec<serde_json::Value> = stdout_str
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .collect();
    assert_eq!(parsed.len(), calls.len() + 1);
    Some(parsed.into_iter().skip(1).collect())
}

fn is_mcp_tool_error(resp: &serde_json::Value) -> bool {
    resp.get("error").is_some()
        || resp
            .pointer("/result/isError")
            .and_then(serde_json::Value::as_bool)
            == Some(true)
}

fn tool_text(resp: &serde_json::Value) -> &str {
    resp.pointer("/result/content/0/text")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
}

fn has_temp_artifacts(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.filter_map(Result::ok).any(|entry| {
        entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(".uirapia-tmp-"))
    })
}

fn sample_triage_args(baseline_path: &str) -> serde_json::Value {
    serde_json::json!({
        "fingerprint": "c".repeat(64),
        "rule_id": "UIRAPIA-PY-001",
        "status": "not_affected",
        "vex_justification": "vulnerable_code_cannot_be_controlled_by_adversary",
        "justification": "Verified sanitizer blocks untrusted shell input",
        "baseline_path": baseline_path
    })
}

#[test]
fn triage_vex_refuses_to_overwrite_non_triage_or_unknown_field_json_files() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());

    let cases: &[(&str, &str)] = &[
        (
            "package.json",
            "{\"name\":\"demo\",\"version\":\"1.0.0\"}\n",
        ),
        ("tsconfig.json", "{\"compilerOptions\":{\"strict\":true}}\n"),
        (".mcp.json", "{\"mcpServers\":{}}\n"),
        (".vscode/mcp.json", "{\"servers\":{}}\n"),
        (".claude/settings.json", "{\"permissions\":{}}\n"),
        ("empty.json", "{}\n"),
        ("unknown-field.json", "{\"entries\":[],\"extra\":1}\n"),
    ];

    let mut calls = Vec::with_capacity(cases.len());
    for (rel, body) in cases {
        let full = ws.join(rel);
        if let Some(parent) = full.parent() {
            assert!(fs::create_dir_all(parent).is_ok());
        }
        assert!(fs::write(&full, body).is_ok());
        calls.push(sample_triage_args(rel));
    }

    let Some(responses) = call_mcp_triage(&home, &ws, &calls) else {
        return;
    };

    for ((rel, orig_body), resp) in cases.iter().zip(responses.iter()) {
        assert!(
            is_mcp_tool_error(resp),
            "expected uirapia_triage_vex to reject `{rel}`, got: {}",
            tool_text(resp)
        );
        let full = ws.join(rel);
        assert_eq!(
            fs::read_to_string(&full).ok().as_deref(),
            Some(*orig_body),
            "original bytes mutated for `{rel}`"
        );
        if let Some(parent) = full.parent() {
            assert!(!has_temp_artifacts(parent));
        }
    }
    assert!(!has_temp_artifacts(&ws));
}

#[test]
fn triage_vex_rejects_case_insensitive_and_ide_agent_reserved_directories() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());

    let reserved_targets = [
        ".GIT/triage.json",
        "TARGET/triage.json",
        "Node_Modules/triage.json",
        ".vscode/triage.json",
        ".VSCODE/triage.json",
        ".claude/triage.json",
        ".cursor/triage.json",
        ".github/triage.json",
        ".agents/triage.json",
    ];

    let mut calls = Vec::with_capacity(reserved_targets.len());
    for rel in reserved_targets {
        let full = ws.join(rel);
        if let Some(parent) = full.parent() {
            assert!(fs::create_dir_all(parent).is_ok());
        }
        calls.push(sample_triage_args(rel));
    }

    let Some(responses) = call_mcp_triage(&home, &ws, &calls) else {
        return;
    };

    for (rel, resp) in reserved_targets.iter().zip(responses.iter()) {
        assert!(
            is_mcp_tool_error(resp),
            "expected reserved dir rejection for `{rel}`, got: {}",
            tool_text(resp)
        );
        let full = ws.join(rel);
        assert!(
            fs::symlink_metadata(&full).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "unexpected file created at reserved target `{rel}`"
        );
        if let Some(parent) = full.parent() {
            assert!(!has_temp_artifacts(parent));
        }
    }
}

#[cfg(unix)]
#[test]
fn triage_vex_allows_symlinked_root_alias_but_rejects_interior_workspace_symlink() {
    use std::os::unix::fs::symlink;

    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let raw_real = dir.path().join("real");
    let outside = dir.path().join("outside");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&raw_real).is_ok());
    assert!(fs::create_dir_all(&outside).is_ok());

    let Ok(real_root) = fs::canonicalize(&raw_real) else {
        return;
    };
    let alias_root = dir.path().join("alias");
    assert!(symlink(&real_root, &alias_root).is_ok());

    let interior_link = real_root.join("ws_link");
    assert!(symlink(&outside, &interior_link).is_ok());

    let valid_alias_target = alias_root.join("triage.json");
    let bad_interior_target = alias_root.join("ws_link/triage.json");

    let calls = [
        sample_triage_args(&valid_alias_target.to_string_lossy()),
        sample_triage_args(&bad_interior_target.to_string_lossy()),
    ];
    let Some(responses) = call_mcp_triage(&home, &real_root, &calls) else {
        return;
    };

    if let Some(ok_resp) = responses.first() {
        let body = tool_text(ok_resp);
        assert!(
            !is_mcp_tool_error(ok_resp),
            "expected symlinked root alias target to succeed, got: {body}"
        );
        let summary: serde_json::Value =
            serde_json::from_str(body).unwrap_or(serde_json::Value::Null);
        assert_eq!(
            summary
                .get("baseline_path")
                .and_then(serde_json::Value::as_str),
            Some("triage.json")
        );
        assert!(real_root.join("triage.json").is_file());
    }

    if let Some(err_resp) = responses.get(1) {
        assert!(
            is_mcp_tool_error(err_resp),
            "expected interior symlink target to be rejected, got: {}",
            tool_text(err_resp)
        );
        assert!(
            fs::symlink_metadata(outside.join("triage.json"))
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        );
    }

    assert!(!has_temp_artifacts(&real_root));
    assert!(!has_temp_artifacts(&outside));
}

#[test]
fn triage_vex_updates_valid_baseline_and_openvex_atomically_and_preserves_on_error() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());

    let baseline_file = ws.join(".uirapia-baseline.json");
    let openvex_file = ws.join("triage.openvex.json");
    let initial_baseline = "{\"entries\":[]}\n";
    let initial_openvex = serde_json::json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "urn:uuid:00000000-0000-0000-0000-000000000001",
        "author": "Security Team",
        "role": "reviewer",
        "timestamp": "2026-12-22T00:00:00Z",
        "version": 1,
        "tooling": "uirapia/0.3.0",
        "statements": []
    })
    .to_string();
    assert!(fs::write(&baseline_file, initial_baseline).is_ok());
    assert!(fs::write(&openvex_file, format!("{initial_openvex}\n")).is_ok());

    // 1. Failing format mismatch must leave valid `.uirapia-baseline.json` untouched.
    let mismatch_call = serde_json::json!({
        "fingerprint": "d".repeat(64),
        "rule_id": "UIRAPIA-PY-001",
        "status": "not_affected",
        "vex_justification": "vulnerable_code_cannot_be_controlled_by_adversary",
        "justification": "Attempted OpenVEX write over native baseline",
        "format": "openvex",
        "baseline_path": ".uirapia-baseline.json"
    });
    let Some(err_resps) = call_mcp_triage(&home, &ws, &[mismatch_call]) else {
        return;
    };
    assert!(err_resps.first().is_some_and(is_mcp_tool_error));
    assert_eq!(
        fs::read_to_string(&baseline_file).ok().as_deref(),
        Some(initial_baseline)
    );
    assert!(!has_temp_artifacts(&ws));

    // 2. Valid native Baseline and valid OpenVEX update cleanly with zero temp leftovers.
    let ok_calls = [
        sample_triage_args(".uirapia-baseline.json"),
        sample_triage_args("triage.openvex.json"),
    ];
    let Some(ok_resps) = call_mcp_triage(&home, &ws, &ok_calls) else {
        return;
    };

    if let Some(bl_resp) = ok_resps.first() {
        assert!(!is_mcp_tool_error(bl_resp), "{}", tool_text(bl_resp));
        let summary: serde_json::Value =
            serde_json::from_str(tool_text(bl_resp)).unwrap_or(serde_json::Value::Null);
        assert_eq!(
            summary.get("format").and_then(serde_json::Value::as_str),
            Some("baseline")
        );
        assert_eq!(summary.get("total_entries"), Some(&serde_json::json!(1)));
    }
    if let Some(vex_resp) = ok_resps.get(1) {
        assert!(!is_mcp_tool_error(vex_resp), "{}", tool_text(vex_resp));
        let summary: serde_json::Value =
            serde_json::from_str(tool_text(vex_resp)).unwrap_or(serde_json::Value::Null);
        assert_eq!(
            summary.get("format").and_then(serde_json::Value::as_str),
            Some("openvex")
        );
        assert_eq!(summary.get("total_entries"), Some(&serde_json::json!(1)));
    }
    assert!(!has_temp_artifacts(&ws));
}

#[test]
fn triage_vex_fails_closed_on_corrupt_config_and_omitted_or_downgraded_ssvc() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws_ok = dir.path().join("ws_ok");
    let ws_bad = dir.path().join("ws_bad");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws_ok).is_ok());
    assert!(fs::create_dir_all(&ws_bad).is_ok());

    assert!(
        fs::write(
            ws_ok.join("uirapia.toml"),
            "[context]\ninternet_exposed = true\nmission_impact = \"high\"\n"
        )
        .is_ok()
    );
    let fp = "a".repeat(64);
    let calls_ok = [
        serde_json::json!({
            "fingerprint": fp,
            "rule_id": "UIRAPIA-SCA-001",
            "status": "not_affected",
            "justification": "Attempt omit ssvc_decision without vex code"
        }),
        serde_json::json!({
            "fingerprint": fp,
            "rule_id": "UIRAPIA-SCA-001",
            "status": "not_affected",
            "ssvc_decision": "track",
            "justification": "Attempt downgrade ssvc_decision without vex code"
        }),
        serde_json::json!({
            "fingerprint": fp,
            "rule_id": "UIRAPIA-SCA-001",
            "status": "not_affected",
            "vex_justification": "vulnerable_code_not_in_execute_path",
            "justification": "Verified unreachable in isolated test fixture"
        }),
    ];
    let Some(resps_ok) = call_mcp_triage(&home, &ws_ok, &calls_ok) else {
        return;
    };
    for idx in [0usize, 1usize] {
        let Some(resp) = resps_ok.get(idx) else {
            return;
        };
        assert!(is_mcp_tool_error(resp));
        assert!(tool_text(resp).contains("vex_justification"));
    }
    if let Some(resp) = resps_ok.get(2) {
        assert!(!is_mcp_tool_error(resp), "{}", tool_text(resp));
    }
    assert!(ws_ok.join(".uirapia-baseline.json").is_file());

    assert!(
        fs::write(
            ws_bad.join("uirapia.toml"),
            "[context]\nunknown_key = true\n"
        )
        .is_ok()
    );
    let bad_call = [sample_triage_args(".uirapia-baseline.json")];
    let Some(resps_bad) = call_mcp_triage(&home, &ws_bad, &bad_call) else {
        return;
    };
    if let Some(resp) = resps_bad.first() {
        assert!(is_mcp_tool_error(resp));
    }
    assert!(!ws_bad.join(".uirapia-baseline.json").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let ws_sym = dir.path().join("ws_sym");
        assert!(fs::create_dir_all(&ws_sym).is_ok());
        let outside_cfg = dir.path().join("outside-uirapia.toml");
        assert!(fs::write(&outside_cfg, "[context]\ninternet_exposed = false\n").is_ok());
        assert!(symlink(&outside_cfg, ws_sym.join("uirapia.toml")).is_ok());

        let Some(resps_sym) = call_mcp_triage(&home, &ws_sym, &bad_call) else {
            return;
        };
        if let Some(resp) = resps_sym.first() {
            assert!(is_mcp_tool_error(resp));
            assert!(tool_text(resp).contains("symlink"));
        }
        assert!(!ws_sym.join(".uirapia-baseline.json").exists());
    }
}

#[test]
fn triage_vex_requires_verifiable_fix_evidence_for_status_fixed() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());
    assert!(
        fs::write(
            ws.join("uirapia.toml"),
            "[context]\ninternet_exposed = true\nmission_impact = \"high\"\n"
        )
        .is_ok()
    );

    let fp = "a".repeat(64);
    let bad = [serde_json::json!({
        "fingerprint": fp,
        "rule_id": "UIRAPIA-PY-001",
        "status": "fixed",
        "justification": "fixed it ok"
    })];
    let Some(resps_bad) = call_mcp_triage(&home, &ws, &bad) else {
        return;
    };
    if let Some(resp) = resps_bad.first() {
        assert!(is_mcp_tool_error(resp));
        assert!(tool_text(resp).contains("remediation evidence"));
    }
    assert!(!ws.join(".uirapia-baseline.json").exists());

    let good = [serde_json::json!({
        "fingerprint": fp,
        "rule_id": "UIRAPIA-PY-001",
        "status": "fixed",
        "justification": "Fixed in commit a1b2c3d (upgraded to 2.3.1)"
    })];
    let Some(resps_good) = call_mcp_triage(&home, &ws, &good) else {
        return;
    };
    if let Some(resp) = resps_good.first() {
        assert!(!is_mcp_tool_error(resp), "{}", tool_text(resp));
    }
    assert!(ws.join(".uirapia-baseline.json").is_file());
}

#[test]
fn triage_vex_scrubs_secret_tokens_in_baseline_and_openvex_outputs() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());

    let gh = format!("{}{}", "ghp_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
    let aws = format!("{}{}", "AKIA", "Q9X7M2L5P3R6K8T4");
    let fp = "b".repeat(64);
    let calls = [
        serde_json::json!({
            "fingerprint": fp,
            "rule_id": "UIRAPIA-SEC-001",
            "status": "under_investigation",
            "format": "baseline",
            "baseline_path": ".uirapia-baseline.json",
            "justification": format!("Rotating leaked token {gh} and {aws}")
        }),
        serde_json::json!({
            "fingerprint": fp,
            "rule_id": "UIRAPIA-SEC-001",
            "status": "under_investigation",
            "format": "openvex",
            "baseline_path": "triage.openvex.json",
            "justification": format!("Rotating leaked token {gh} and {aws}")
        }),
    ];
    let Some(resps) = call_mcp_triage(&home, &ws, &calls) else {
        return;
    };
    for resp in &resps {
        assert!(!is_mcp_tool_error(resp), "{}", tool_text(resp));
        let txt = tool_text(resp);
        assert!(!txt.contains(&gh), "{txt}");
        assert!(!txt.contains(&aws), "{txt}");
    }
    let baseline_raw = fs::read_to_string(ws.join(".uirapia-baseline.json")).unwrap_or_default();
    let vex_raw = fs::read_to_string(ws.join("triage.openvex.json")).unwrap_or_default();
    assert!(!baseline_raw.contains(&gh) && !baseline_raw.contains(&aws));
    assert!(!vex_raw.contains(&gh) && !vex_raw.contains(&aws));
}
