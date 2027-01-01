// SPDX-License-Identifier: Apache-2.0

//! Black-box E2E contract tests for `uirapia mcp` (`#261`): strict `inputSchema` + tool
//! `annotations`, invalid UTF-8 `-32700` recovery, unified `-32602` validation errors,
//! `rules_dir`/metadata filters on rule tools, sanitized `uirapia_sbom` boundary framing, and
//! baseline parity + pagination on `uirapia_run_plugin`.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

fn uirapia_bin() -> &'static str {
    env!("CARGO_BIN_EXE_uirapia")
}

fn run_mcp_raw(home: &Path, cwd: &Path, plugin_dir: Option<&Path>, raw: &[u8]) -> Vec<Value> {
    let mut cmd = Command::new(uirapia_bin());
    cmd.arg("mcp")
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(pdir) = plugin_dir {
        cmd.env("UIRAPIA_PLUGIN_DIR", pdir);
    } else {
        cmd.env_remove("UIRAPIA_PLUGIN_DIR");
    }
    let Ok(mut child) = cmd.spawn() else {
        return Vec::new();
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(raw);
    }
    let Ok(out) = child.wait_with_output() else {
        return Vec::new();
    };
    assert!(
        out.status.success(),
        "uirapia mcp exited with {:?}, stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .collect()
}

fn parse_inner_json(resp: &Value) -> Value {
    let text = resp
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or("{}");
    serde_json::from_str(text).unwrap_or(Value::Null)
}

#[test]
fn mcp_tools_list_exposes_strict_schemas_and_annotations() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let req = format!(
        "{}\n",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })
    );
    let resps = run_mcp_raw(dir.path(), dir.path(), None, req.as_bytes());
    assert_eq!(resps.len(), 1);
    let tools = resps
        .first()
        .and_then(|v| v.pointer("/result/tools"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(tools.len(), 9);
    let image_tool = tools
        .iter()
        .find(|t| t.get("name").and_then(Value::as_str) == Some("uirapia_image_scan"));
    assert_eq!(
        image_tool.and_then(|t| t.pointer("/inputSchema/properties/include_chains/type")),
        Some(&json!("boolean"))
    );
    for tool in &tools {
        let name = tool.get("name").and_then(Value::as_str).unwrap_or("");
        assert_eq!(
            tool.pointer("/inputSchema/additionalProperties"),
            Some(&json!(false)),
            "{name} missing additionalProperties: false"
        );
        for hint in [
            "readOnlyHint",
            "destructiveHint",
            "idempotentHint",
            "openWorldHint",
        ] {
            assert!(
                tool.pointer(&format!("/annotations/{hint}"))
                    .is_some_and(Value::is_boolean),
                "{name} missing boolean annotation {hint}"
            );
        }
    }
}

#[test]
fn mcp_recovers_from_invalid_utf8_and_enforces_strict_validation_errors() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let mut payload = Vec::new();
    payload.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"bad\":\xff\xfe}\n");
    for req in [
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "uirapia_scan", "arguments": "not-an-object" }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "uirapia_scan", "arguments": { "diff_ref": "HEAD" } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "uirapia_sbom", "arguments": { "with_vex": "true" } }
        }),
        json!({ "jsonrpc": "2.0", "id": 5, "method": "ping" }),
    ] {
        payload.extend_from_slice(req.to_string().as_bytes());
        payload.push(b'\n');
    }

    let resps = run_mcp_raw(dir.path(), dir.path(), None, &payload);
    assert_eq!(resps.len(), 5);
    assert_eq!(
        resps.first().and_then(|v| v.pointer("/error/code")),
        Some(&json!(-32700))
    );
    assert_eq!(
        resps.get(1).and_then(|v| v.pointer("/error/code")),
        Some(&json!(-32602))
    );
    assert_eq!(
        resps.get(2).and_then(|v| v.pointer("/error/code")),
        Some(&json!(-32602))
    );
    assert!(
        resps
            .get(2)
            .and_then(|v| v.pointer("/error/message"))
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains("did you mean `diff`"))
    );
    assert_eq!(
        resps.get(3).and_then(|v| v.pointer("/error/code")),
        Some(&json!(-32602))
    );
    assert_eq!(resps.get(4).and_then(|v| v.get("id")), Some(&json!(5)));
    assert_eq!(resps.get(4).and_then(|v| v.get("result")), Some(&json!({})));
}

#[test]
fn mcp_rule_tools_support_confined_rules_dir_filters_and_block_escape() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let ws = dir.path().join("ws");
    let extra = ws.join("extra-rules");
    let outside = dir.path().join("outside");
    assert!(fs::create_dir_all(&extra).is_ok());
    assert!(fs::create_dir_all(&outside).is_ok());
    let yaml = "\
# SPDX-License-Identifier: Apache-2.0
id: ACME-CONTRACT-001
license: Apache-2.0
engine: sast
languages: [python]
severity: medium
confidence: high
cwe: CWE-327
message: \"Banned custom helper\"
remediation: \"Use safe_helper().\"
prefilters:
  - banned_helper
query: |
  (call
    function: (identifier) @finding
    (#eq? @finding \"banned_helper\"))
";
    assert!(fs::write(extra.join("acme.yaml"), yaml).is_ok());

    let mut payload = String::new();
    for req in [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "uirapia_list_rules",
                "arguments": {
                    "rules_dir": "extra-rules",
                    "engine": "sast",
                    "severity": "medium",
                    "language": "py"
                }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "uirapia_explain_rule",
                "arguments": { "rule_id": "ACME-CONTRACT-001", "rules_dir": "extra-rules" }
            }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "uirapia_list_rules",
                "arguments": { "rules_dir": "../outside" }
            }
        }),
    ] {
        payload.push_str(&req.to_string());
        payload.push('\n');
    }

    let resps = run_mcp_raw(dir.path(), &ws, None, payload.as_bytes());
    assert_eq!(resps.len(), 3);
    let listed = resps.first().map_or(Value::Null, parse_inner_json);
    assert!(
        listed
            .get("rules")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr
                .iter()
                .any(|r| r.get("id") == Some(&json!("ACME-CONTRACT-001"))))
    );
    let explained = resps.get(1).map_or(Value::Null, parse_inner_json);
    assert_eq!(explained.get("id"), Some(&json!("ACME-CONTRACT-001")));
    assert_eq!(
        resps.get(2).and_then(|v| v.pointer("/result/isError")),
        Some(&json!(true))
    );
}

#[test]
fn mcp_sbom_emits_sanitized_json_and_security_boundary_note() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let ws = dir.path().join("ws");
    assert!(fs::create_dir_all(&ws).is_ok());
    assert!(
        fs::write(
            ws.join("Cargo.lock"),
            "version = 3\n[[package]]\nname = \"clean-pkg\"\nversion = \"1.0.0\"\n"
        )
        .is_ok()
    );
    let req = format!(
        "{}\n",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "uirapia_sbom", "arguments": { "path": ".", "format": "cyclonedx" } }
        })
    );
    let resps = run_mcp_raw(dir.path(), &ws, None, req.as_bytes());
    assert_eq!(resps.len(), 1);
    assert_eq!(
        resps.first().and_then(|v| v.pointer("/result/isError")),
        Some(&json!(false))
    );
    let parsed = resps.first().map_or(Value::Null, parse_inner_json);
    assert_eq!(parsed.get("bomFormat"), Some(&json!("CycloneDX")));
    assert!(
        resps
            .first()
            .and_then(|v| v.pointer("/result/content/1/text"))
            .and_then(Value::as_str)
            .is_some_and(|note| note.contains("SECURITY BOUNDARY"))
    );
}

#[cfg(unix)]
fn write_and_trust_demo_plugin(root: &Path, home: &Path, pdir: &Path, fp_high: &str) {
    use std::os::unix::fs::PermissionsExt;

    let findings = json!([
        {
            "rule_id": "EXT-LOW-1", "engine": "iac", "severity": "low", "confidence": "high",
            "message": "Low finding", "path": "a.tf", "start": { "line": 1, "column": 1 },
            "fingerprint": "3".repeat(64)
        },
        {
            "rule_id": "EXT-HIGH-1", "engine": "iac", "severity": "high", "confidence": "high",
            "message": "High finding", "path": "b.tf", "start": { "line": 1, "column": 1 },
            "fingerprint": fp_high
        },
        {
            "rule_id": "EXT-CRIT-1", "engine": "iac", "severity": "critical", "confidence": "high",
            "message": "Critical finding", "path": "c.tf", "start": { "line": 1, "column": 1 },
            "fingerprint": "1".repeat(64)
        }
    ]);
    let src_bin = root.join("uirapia-demo");
    let script = format!("#!/bin/sh\nprintf '%s\\n' '{findings}'\n");
    assert!(fs::write(&src_bin, script).is_ok());
    if let Ok(meta) = fs::metadata(&src_bin) {
        let mut perms = meta.permissions();
        perms.set_mode(0o700);
        assert!(fs::set_permissions(&src_bin, perms).is_ok());
    }
    let trust = Command::new(uirapia_bin())
        .args(["plugin", "trust"])
        .arg(&src_bin)
        .args(["--plugin-dir"])
        .arg(pdir)
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .output();
    assert!(
        trust.as_ref().is_ok_and(|o| o.status.success()),
        "plugin trust failed: {:?}",
        trust
            .as_ref()
            .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
    );
}

#[cfg(unix)]
#[test]
fn mcp_run_plugin_applies_workspace_baseline_and_paginates_severity_first() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    let pdir = dir.path().join("plugins");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());

    let fp_high = "2".repeat(64);
    write_and_trust_demo_plugin(dir.path(), &home, &pdir, &fp_high);

    let baseline = json!({
        "entries": [{
            "fingerprint": fp_high,
            "rule_id": "EXT-HIGH-1",
            "status": "not_affected",
            "justification": "Suppressed in contract test"
        }]
    });
    assert!(fs::write(ws.join(".uirapia-baseline.json"), baseline.to_string()).is_ok());

    let mut payload = String::new();
    for (id, offset) in [(1, 0), (2, 1)] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": "uirapia_run_plugin",
                "arguments": { "name": "demo", "max_findings": 1, "offset": offset }
            }
        });
        payload.push_str(&req.to_string());
        payload.push('\n');
    }

    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "uirapia_list_plugins", "arguments": {} }
    });
    payload.push_str(&list_req.to_string());
    payload.push('\n');

    let resps = run_mcp_raw(&home, &ws, Some(&pdir), payload.as_bytes());
    assert_eq!(resps.len(), 3);
    let page1 = resps.first().map_or(Value::Null, parse_inner_json);
    assert_eq!(page1.get("total_findings"), Some(&json!(2)));
    assert_eq!(page1.get("truncated"), Some(&json!(true)));
    assert_eq!(
        page1.pointer("/findings/0/rule_id"),
        Some(&json!("EXT-CRIT-1"))
    );

    let page2 = resps.get(1).map_or(Value::Null, parse_inner_json);
    assert_eq!(page2.get("total_findings"), Some(&json!(2)));
    assert_eq!(page2.get("truncated"), Some(&json!(false)));
    assert_eq!(
        page2.pointer("/findings/0/rule_id"),
        Some(&json!("EXT-LOW-1"))
    );
    assert!(
        resps
            .get(2)
            .and_then(|v| v.pointer("/result/content/0/text"))
            .and_then(Value::as_str)
            .is_some_and(|text| text.contains("demo"))
    );
}

#[cfg(unix)]
#[test]
fn mcp_run_plugin_scrubs_secrets_and_escapes_in_attack_chains() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    let pdir = dir.path().join("plugins");
    let staging = dir.path().join("staging");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());
    assert!(fs::create_dir_all(&staging).is_ok());

    let tok = concat!("ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
    let findings_json = json!([{
        "rule_id": "EXT-CHAIN-1",
        "engine": "iac",
        "severity": "high",
        "confidence": "high",
        "message": "plugin finding",
        "path": "a.yaml",
        "start": { "line": 1, "column": 1 },
        "fingerprint": "3".repeat(64),
        "attack_chains": [{
            "attack_chain_id": format!("cid\x1b[31m\u{202E}-{tok}"),
            "pattern_id": format!("PAT\x1b[31m\u{202E}-{tok}"),
            "effective_priority": "critical",
            "role": "credential",
            "chain_steps": 2,
            "related_fingerprints": [format!("rfp\x1b[31m\u{202E}-{tok}")]
        }]
    }]);
    let data_path = staging.join("findings.json");
    assert!(fs::write(&data_path, findings_json.to_string()).is_ok());
    let script_path = staging.join("uirapia-chainscrub");
    assert!(
        fs::write(
            &script_path,
            format!("#!/bin/sh\ncat >/dev/null\ncat '{}'\n", data_path.display())
        )
        .is_ok()
    );
    let trust = Command::new(uirapia_bin())
        .env("HOME", &home)
        .args(["plugin", "trust"])
        .arg(&script_path)
        .args(["--name", "chainscrub", "--plugin-dir"])
        .arg(&pdir)
        .output();
    assert!(trust.is_ok_and(|o| o.status.success()));

    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "uirapia_run_plugin", "arguments": { "name": "chainscrub" } }
    });
    let resps = run_mcp_raw(&home, &ws, Some(&pdir), format!("{req}\n").as_bytes());
    let raw = resps
        .first()
        .and_then(|v| v.pointer("/result/content/0/text"))
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(raw.contains("attack_chains"), "{raw}");
    assert!(!raw.contains(tok), "{raw}");
    assert!(!raw.contains('\x1b'), "{raw}");
    assert!(!raw.contains('\u{202E}'), "{raw}");
}

fn build_contract_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, data) in entries {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        let nlen = nb.len().min(100);
        if let (Some(d), Some(s)) = (hdr.get_mut(..nlen), nb.get(..nlen)) {
            d.copy_from_slice(s);
        }
        if let Some(slot) = hdr.get_mut(100..108) {
            slot.copy_from_slice(b"0000644\0");
        }
        let sz = format!("{:011o}\0", data.len());
        if let Some(slot) = hdr.get_mut(124..136) {
            slot.copy_from_slice(sz.as_bytes());
        }
        if let Some(slot) = hdr.get_mut(148..156) {
            slot.copy_from_slice(b"        ");
        }
        if let Some(slot) = hdr.get_mut(156) {
            *slot = b'0';
        }
        if let Some(slot) = hdr.get_mut(257..263) {
            slot.copy_from_slice(b"ustar\0");
        }
        if let Some(slot) = hdr.get_mut(263..265) {
            slot.copy_from_slice(b"00");
        }
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let sum_s = format!("{sum:06o}\0 ");
        if let Some(slot) = hdr.get_mut(148..156) {
            slot.copy_from_slice(sum_s.as_bytes());
        }
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
    }
    out.resize(out.len() + 1024, 0);
    out
}

#[test]
fn mcp_image_scan_forwards_include_chains_and_returns_attack_chains_and_context() {
    let Ok(dir) = TempDir::new() else { return };
    let root = dir.path();
    let layer = build_contract_tar(&[
        (
            "app/Cargo.lock",
            b"version = 3\n\n[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n",
        ),
        (
            "app/package-lock.json",
            br#"{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#,
        ),
    ]);
    let cfg = br#"{"config":{"User":"0","Cmd":["/app"]}}"#;
    let manifest = br#"[{"Config":"cfg.json","RepoTags":["img:1.0"],"Layers":["l1.tar"]}]"#;
    assert!(
        fs::write(
            root.join("app.tar"),
            build_contract_tar(&[
                ("l1.tar", &layer),
                ("cfg.json", cfg),
                ("manifest.json", manifest),
            ]),
        )
        .is_ok()
    );
    let vex = json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [{
            "vulnerability": { "name": "CVE-2021-23337" },
            "products": [{ "@id": "pkg:npm/lodash@4.17.20" }],
            "status": "not_affected",
            "justification": "vulnerable_code_not_present"
        }]
    });
    assert!(fs::write(root.join("vex.json"), vex.to_string()).is_ok());

    let mut payload = String::new();
    for req in [
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "uirapia_image_scan", "arguments": { "path": "app.tar", "include_chains": "yes" } }
        }),
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "uirapia_image_scan", "arguments": { "path": "app.tar", "vex_paths": ["vex.json"] } }
        }),
        json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": { "name": "uirapia_image_scan", "arguments": { "path": "app.tar", "vex_paths": ["vex.json"], "include_chains": false } }
        }),
    ] {
        payload.push_str(&req.to_string());
        payload.push('\n');
    }

    let resps = run_mcp_raw(root, root, None, payload.as_bytes());
    assert_eq!(resps.len(), 3);
    assert_eq!(
        resps.first().and_then(|v| v.pointer("/error/code")),
        Some(&json!(-32602))
    );
    let on = resps.get(1).map_or(Value::Null, parse_inner_json);
    assert!(
        on.get("attack_chains")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
    );
    assert!(on.get("asset_context").is_some());
    assert_eq!(
        on.pointer("/vex_suppressions/external_openvex"),
        Some(&json!(1))
    );
    let off = resps.get(2).map_or(Value::Null, parse_inner_json);
    assert!(off.get("attack_chains").is_none());
    assert!(off.get("asset_context").is_some());
}

#[test]
fn mcp_oversized_line_emits_jsonrpc_error_and_exits_two() {
    use std::io::Write as _;
    use std::process::Stdio;

    let Ok(dir) = TempDir::new() else {
        return;
    };
    let mut cmd = Command::new(uirapia_bin());
    cmd.arg("mcp")
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let Ok(mut child) = cmd.spawn() else {
        return;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let len = usize::try_from(uirapia_mcp::MAX_MCP_LINE_BYTES).unwrap_or(4 * 1024 * 1024) + 100;
        let mut payload = vec![b'A'; len];
        payload.push(b'\n');
        let _ = stdin.write_all(&payload);
    }
    let Ok(out) = child.wait_with_output() else {
        return;
    };
    assert_eq!(out.status.code(), Some(2));
    let parsed: Result<Value, _> = serde_json::from_slice(&out.stdout);
    assert!(
        parsed.is_ok(),
        "expected JSON-RPC error on stdout, got {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    if let Ok(frame) = parsed {
        assert_eq!(frame.get("id"), Some(&Value::Null));
        assert_eq!(frame.pointer("/error/code"), Some(&json!(-32600)));
        assert!(
            frame
                .pointer("/error/message")
                .and_then(Value::as_str)
                .is_some_and(|m| m.contains("4 MiB"))
        );
    }
}
