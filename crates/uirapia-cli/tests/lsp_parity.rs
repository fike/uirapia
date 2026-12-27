// SPDX-License-Identifier: Apache-2.0

//! End-to-end stdio integration tests for `uirapia lsp` parity (`[scan].exclude`, `max_file_bytes`,
//! `.uirapia-baseline.json` hot-reload, lockfile SCA diagnostics, and UTF-16 ranged `didChange`).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use tempfile::TempDir;

fn uirapia_bin() -> &'static str {
    env!("CARGO_BIN_EXE_uirapia")
}

fn path_to_file_uri(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    if raw.starts_with('/') {
        format!("file://{raw}")
    } else {
        format!("file:///{raw}")
    }
}

fn send_lsp_frame<W: Write>(writer: &mut W, msg: &Value) -> bool {
    let Ok(body) = serde_json::to_vec(msg) else {
        return false;
    };
    let header = format!("Content-Length: {}\r\n\r\n", body.len());
    writer.write_all(header.as_bytes()).is_ok()
        && writer.write_all(&body).is_ok()
        && writer.flush().is_ok()
}

fn read_lsp_frame<R: BufRead>(reader: &mut R) -> Option<Value> {
    let mut content_length: Option<usize> = None;
    let mut saw_header = false;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 {
            return None;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if !saw_header {
                continue;
            }
            break;
        }
        saw_header = true;
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse::<usize>().ok();
        }
    }
    let len = content_length?;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).ok()?;
    serde_json::from_slice(&body).ok()
}

fn bump_mtime_future(path: &Path, secs: u64) {
    if let Ok(file) = fs::OpenOptions::new().write(true).open(path) {
        let _ = file.set_modified(SystemTime::now() + Duration::from_secs(secs));
    }
}

fn start_lsp_session(root: &Path) -> Option<(Child, ChildStdin, BufReader<ChildStdout>)> {
    let mut child = Command::new(uirapia_bin())
        .arg("lsp")
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    let stdout = child.stdout.take()?;
    let mut reader = BufReader::new(stdout);

    assert!(send_lsp_frame(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "rootUri": path_to_file_uri(root), "capabilities": {} }
        }),
    ));
    let init_resp = read_lsp_frame(&mut reader);
    assert_eq!(
        init_resp
            .as_ref()
            .and_then(|v| v.pointer("/result/capabilities/textDocumentSync")),
        Some(&json!({
            "openClose": true,
            "change": 2,
            "save": { "includeText": true }
        }))
    );
    assert!(send_lsp_frame(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
    ));
    Some((child, stdin, reader))
}

fn read_non_log_frame<R: BufRead>(reader: &mut R, logs: &mut Vec<Value>) -> Option<Value> {
    loop {
        let frame = read_lsp_frame(reader)?;
        if frame.get("method").and_then(Value::as_str) == Some("window/logMessage") {
            logs.push(frame);
            continue;
        }
        return Some(frame);
    }
}

fn finish_lsp_session(mut child: Child, mut stdin: ChildStdin, mut reader: BufReader<ChildStdout>) {
    let mut logs = Vec::new();
    assert!(send_lsp_frame(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "id": 99, "method": "shutdown" }),
    ));
    let shutdown_resp = read_non_log_frame(&mut reader, &mut logs);
    assert_eq!(
        shutdown_resp.as_ref().and_then(|v| v.get("id")),
        Some(&json!(99))
    );
    assert!(send_lsp_frame(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "method": "exit" }),
    ));
    drop(stdin);
    assert!(child.wait().is_ok_and(|s| s.success()));
}

fn did_open_and_read(
    stdin: &mut ChildStdin,
    reader: &mut BufReader<ChildStdout>,
    uri: &str,
    lang: &str,
    text: &str,
) -> Option<Value> {
    assert!(send_lsp_frame(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": { "uri": uri, "languageId": lang, "version": 1, "text": text }
            }
        }),
    ));
    let mut logs = Vec::new();
    read_non_log_frame(reader, &mut logs)
}

fn did_save_and_read(
    stdin: &mut ChildStdin,
    reader: &mut BufReader<ChildStdout>,
    uri: &str,
) -> Option<Value> {
    assert!(send_lsp_frame(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didSave",
            "params": { "textDocument": { "uri": uri } }
        }),
    ));
    let mut logs = Vec::new();
    read_non_log_frame(reader, &mut logs)
}

fn did_change_ranged(stdin: &mut ChildStdin, uri: &str, version: u64, changes: &[Value]) {
    assert!(send_lsp_frame(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": { "uri": uri, "version": version },
                "contentChanges": changes
            }
        }),
    ));
}

fn range_edit(sl: usize, sc: usize, el: usize, ec: usize, text: &str) -> Value {
    json!({
        "range": {
            "start": { "line": sl, "character": sc },
            "end": { "line": el, "character": ec }
        },
        "text": text
    })
}

fn diag_len(frame: Option<&Value>) -> Option<usize> {
    frame?
        .pointer("/params/diagnostics")
        .and_then(Value::as_array)
        .map(Vec::len)
}

fn has_sca_cve(frame: Option<&Value>, needle: &str) -> bool {
    frame
        .and_then(|v| v.pointer("/params/diagnostics"))
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|d| {
                d.get("code").and_then(Value::as_str) == Some("UIRAPIA-SCA-001")
                    && d.get("message")
                        .and_then(Value::as_str)
                        .is_some_and(|m| m.contains(needle))
            })
        })
}

fn triage_not_affected_via_mcp(root: &Path, fp: &str, rule_id: &str) {
    let mcp_payload = format!(
        "{}\n{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "uirapia_triage_vex",
                "arguments": {
                    "fingerprint": fp,
                    "rule_id": rule_id,
                    "status": "not_affected",
                    "vex_justification": "vulnerable_code_not_in_execute_path",
                    "justification": "Verified unreachable in live LSP parity test"
                }
            }
        }),
    );
    let Ok(mut mcp_child) = Command::new(uirapia_bin())
        .arg("mcp")
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    else {
        return;
    };
    if let Some(mut mcp_in) = mcp_child.stdin.take() {
        let _ = mcp_in.write_all(mcp_payload.as_bytes());
    }
    assert!(
        mcp_child
            .wait_with_output()
            .is_ok_and(|o| o.status.success())
    );
}

#[test]
fn lsp_stdio_didsave_uses_subworkspace_config_and_clears_oversized_diagnostics() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let root = dir.path();
    let sub_root = root.join("services").join("api");
    assert!(fs::create_dir_all(&sub_root).is_ok());
    assert!(
        fs::write(
            root.join("uirapia.toml"),
            "[scan]\nmax_file_bytes = 65536\n"
        )
        .is_ok()
    );
    assert!(
        fs::write(
            sub_root.join("uirapia.toml"),
            "[scan]\nmax_file_bytes = 512\n"
        )
        .is_ok()
    );

    let sub_app = sub_root.join("app.py");
    assert!(fs::write(&sub_app, "eval(user_input)\n").is_ok());

    let Some((child, mut stdin, mut reader)) = start_lsp_session(root) else {
        return;
    };

    let sub_uri = path_to_file_uri(&sub_app);
    let initial_diag = did_save_and_read(&mut stdin, &mut reader, &sub_uri);
    assert_eq!(diag_len(initial_diag.as_ref()), Some(1));
    assert_eq!(
        initial_diag
            .as_ref()
            .and_then(|v| v.pointer("/params/diagnostics/0/code"))
            .and_then(Value::as_str),
        Some("UIRAPIA-PY-003")
    );

    let oversized = format!("{}eval(user_input)\n", "x = 1\n".repeat(95));
    assert!(fs::write(&sub_app, oversized).is_ok());

    let cleared_diag = did_save_and_read(&mut stdin, &mut reader, &sub_uri);
    assert_eq!(
        cleared_diag
            .as_ref()
            .and_then(|v| v.pointer("/params/uri"))
            .and_then(Value::as_str),
        Some(sub_uri.as_str())
    );
    assert_eq!(diag_len(cleared_diag.as_ref()), Some(0));

    finish_lsp_session(child, stdin, reader);
}

#[test]
fn lsp_stdio_enforces_exclude_max_bytes_and_baseline_hot_reload_via_triage_vex() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let root = dir.path();
    assert!(fs::create_dir_all(root.join("vendor")).is_ok());
    assert!(
        fs::write(
            root.join("uirapia.toml"),
            "[scan]\nexclude = [\"vendor\", \"ignored.py\"]\nmax_file_bytes = 256\n"
        )
        .is_ok()
    );

    let app_py = root.join("app.py");
    let vendor_py = root.join("vendor/excluded.py");
    let ignored_py = root.join("ignored.py");
    let big_py = root.join("big.py");
    let vuln_code = "eval(user_input)\n";
    let big_code = format!("{}eval(user_input)\n", "x = 1\n".repeat(60));
    assert!(fs::write(&app_py, vuln_code).is_ok());
    assert!(fs::write(&vendor_py, vuln_code).is_ok());
    assert!(fs::write(&ignored_py, vuln_code).is_ok());
    assert!(fs::write(&big_py, &big_code).is_ok());

    let Some((child, mut stdin, mut reader)) = start_lsp_session(root) else {
        return;
    };

    for excluded in [&vendor_py, &ignored_py] {
        let diag = did_open_and_read(
            &mut stdin,
            &mut reader,
            &path_to_file_uri(excluded),
            "python",
            vuln_code,
        );
        assert_eq!(diag_len(diag.as_ref()), Some(0));
    }
    let big_diag = did_open_and_read(
        &mut stdin,
        &mut reader,
        &path_to_file_uri(&big_py),
        "python",
        &big_code,
    );
    assert_eq!(diag_len(big_diag.as_ref()), Some(0));

    let app_uri = path_to_file_uri(&app_py);
    let open_diag = did_open_and_read(&mut stdin, &mut reader, &app_uri, "python", vuln_code);
    assert_eq!(
        open_diag
            .as_ref()
            .and_then(|v| v.pointer("/params/diagnostics/0/code"))
            .and_then(Value::as_str),
        Some("UIRAPIA-PY-003")
    );

    let scan_out = Command::new(uirapia_bin())
        .args(["scan", "--format", "json"])
        .arg(root)
        .output();
    assert!(scan_out.as_ref().is_ok_and(|o| o.status.code() == Some(1)));
    let Ok(scan_res) = scan_out else { return };
    let findings: Vec<Value> = serde_json::from_slice(&scan_res.stdout).unwrap_or_default();
    let Some(app_fp) = findings
        .iter()
        .find(|f| f.get("rule_id").and_then(Value::as_str) == Some("UIRAPIA-PY-003"))
        .and_then(|f| f.get("fingerprint"))
        .and_then(Value::as_str)
    else {
        return;
    };

    triage_not_affected_via_mcp(root, app_fp, "UIRAPIA-PY-003");
    let baseline_file = root.join(".uirapia-baseline.json");
    assert!(baseline_file.is_file());
    bump_mtime_future(&baseline_file, 2);

    let save_diag = did_save_and_read(&mut stdin, &mut reader, &app_uri);
    assert_eq!(diag_len(save_diag.as_ref()), Some(0));

    did_change_ranged(
        &mut stdin,
        &app_uri,
        2,
        &[range_edit(0, 0, 0, 0, "# comment\n")],
    );
    let change_diag = read_lsp_frame(&mut reader);
    assert_eq!(diag_len(change_diag.as_ref()), Some(0));

    finish_lsp_session(child, stdin, reader);
}

#[test]
fn lsp_stdio_scans_lockfiles_with_builtin_cached_advisories_and_openvex() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let root = dir.path();
    assert!(fs::write(root.join("uirapia.toml"), "[scan]\nfail_on = \"high\"\n").is_ok());
    let advisories_json = r#"[{
        "package": "acme-lsp-custom",
        "ecosystem": "npm",
        "fixed_version": "2.0.0",
        "cve": "CVE-2026-9797",
        "severity": "critical",
        "epss": 0.92,
        "kev": true,
        "summary": "Custom cached advisory in LSP"
    }]"#;
    assert!(fs::write(root.join(".uirapia-advisories.json"), advisories_json).is_ok());

    let cargo_lock = root.join("Cargo.lock");
    let cargo_text = "[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n";
    let pkg_lock = root.join("package-lock.json");
    let pkg_text = "{\n  \"packages\": {\n    \"node_modules/lodash\": { \"version\": \"4.17.20\" },\n    \"node_modules/acme-lsp-custom\": { \"version\": \"1.0.0\" }\n  }\n}\n";
    let bun_lock = root.join("bun.lock");
    let bun_text = "{\n  \"lockfileVersion\": 1,\n  \"packages\": {\n    \"@grpc/grpc-js\": [\"@grpc/grpc-js@1.14.0\", \"\", {}, \"\"]\n  }\n}\n";
    assert!(fs::write(&cargo_lock, cargo_text).is_ok());
    assert!(fs::write(&pkg_lock, pkg_text).is_ok());
    assert!(fs::write(&bun_lock, bun_text).is_ok());

    let Some((child, mut stdin, mut reader)) = start_lsp_session(root) else {
        return;
    };

    let cargo_uri = path_to_file_uri(&cargo_lock);
    let cargo_diag = did_open_and_read(&mut stdin, &mut reader, &cargo_uri, "toml", cargo_text);
    assert!(has_sca_cve(cargo_diag.as_ref(), "CVE-2023-2650"));

    let pkg_diag = did_open_and_read(
        &mut stdin,
        &mut reader,
        &path_to_file_uri(&pkg_lock),
        "json",
        pkg_text,
    );
    assert!(has_sca_cve(pkg_diag.as_ref(), "lodash"));
    assert!(has_sca_cve(pkg_diag.as_ref(), "CVE-2026-9797"));

    let bun_diag = did_open_and_read(
        &mut stdin,
        &mut reader,
        &path_to_file_uri(&bun_lock),
        "jsonc",
        bun_text,
    );
    assert!(has_sca_cve(bun_diag.as_ref(), "CVE-2026-48068"));

    let openvex_bl = json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [{
            "vulnerability": { "name": "CVE-2023-2650" },
            "products": [{ "@id": "pkg:cargo/openssl@0.10.50" }],
            "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path"
        }]
    });
    let bl_path = root.join(".uirapia-baseline.json");
    assert!(fs::write(&bl_path, openvex_bl.to_string()).is_ok());
    bump_mtime_future(&bl_path, 2);

    let suppressed = did_save_and_read(&mut stdin, &mut reader, &cargo_uri);
    assert_eq!(diag_len(suppressed.as_ref()), Some(0));

    finish_lsp_session(child, stdin, reader);
}

#[test]
fn lsp_stdio_applies_ranged_utf16_didchange_without_corrupting_cached_buffer() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let root = dir.path();
    assert!(fs::write(root.join("uirapia.toml"), "[scan]\nfail_on = \"high\"\n").is_ok());

    let Some((child, mut stdin, mut reader)) = start_lsp_session(root) else {
        return;
    };

    let editor_uri = path_to_file_uri(&root.join("editor.py"));
    let edit_open = did_open_and_read(
        &mut stdin,
        &mut reader,
        &editor_uri,
        "python",
        "# 🦀 header\r\nx = eval(user_input)\r\n",
    );
    assert_eq!(
        edit_open
            .as_ref()
            .and_then(|v| v.pointer("/params/diagnostics/0/code"))
            .and_then(Value::as_str),
        Some("UIRAPIA-PY-003")
    );
    assert_eq!(
        edit_open
            .as_ref()
            .and_then(|v| v.pointer("/params/diagnostics/0/range/start/line")),
        Some(&json!(1))
    );
    assert_eq!(
        edit_open
            .as_ref()
            .and_then(|v| v.pointer("/params/diagnostics/0/range/start/character")),
        Some(&json!(4))
    );

    did_change_ranged(
        &mut stdin,
        &editor_uri,
        2,
        &[
            range_edit(0, 2, 0, 4, "🚀🧪"),
            range_edit(1, 4, 1, 8, "len"),
        ],
    );
    let edit_fixed = read_lsp_frame(&mut reader);
    assert_eq!(diag_len(edit_fixed.as_ref()), Some(0));

    did_change_ranged(
        &mut stdin,
        &editor_uri,
        3,
        &[range_edit(1, 0, 1, 19, "x = '🦀'; eval(user_input)")],
    );
    let edit_reopened = read_lsp_frame(&mut reader);
    assert_eq!(
        edit_reopened
            .as_ref()
            .and_then(|v| v.pointer("/params/diagnostics/0/range/start/character")),
        Some(&json!(10))
    );

    // Invalid inverted range edit must be ignored without corrupting open_docs.
    did_change_ranged(
        &mut stdin,
        &editor_uri,
        4,
        &[range_edit(5, 0, 1, 0, "CORRUPTED_PARTIAL_LINE")],
    );
    let after_invalid = did_save_and_read(&mut stdin, &mut reader, &editor_uri);
    assert_eq!(
        after_invalid
            .as_ref()
            .and_then(|v| v.pointer("/params/diagnostics/0/code"))
            .and_then(Value::as_str),
        Some("UIRAPIA-PY-003")
    );
    assert_eq!(
        after_invalid
            .as_ref()
            .and_then(|v| v.pointer("/params/diagnostics/0/range/start/character")),
        Some(&json!(10))
    );

    finish_lsp_session(child, stdin, reader);
}

#[test]
fn lsp_stdio_didsave_honors_custom_max_file_bytes_above_4mib() {
    // Verify didSave without prior didOpen honors raised [scan].max_file_bytes (> 4 MiB).
    let Ok(big_dir) = TempDir::new() else {
        return;
    };
    let big_root = big_dir.path();
    assert!(
        fs::write(
            big_root.join("uirapia.toml"),
            "[scan]\nfail_on = \"high\"\nmax_file_bytes = 5242880\n"
        )
        .is_ok()
    );
    let mut big_py = "# padding comment\n".repeat(250_000);
    big_py.push_str("eval(user_input)\n");
    assert!(big_py.len() > 4 * 1024 * 1024 && big_py.len() < 5_242_880);
    let big_path = big_root.join("large.py");
    assert!(fs::write(&big_path, &big_py).is_ok());
    let Some((big_child, mut big_in, mut big_out)) = start_lsp_session(big_root) else {
        return;
    };
    let big_uri = path_to_file_uri(&big_path);
    let big_diag = did_save_and_read(&mut big_in, &mut big_out, &big_uri);
    assert_eq!(
        big_diag
            .as_ref()
            .and_then(|v| v.pointer("/params/diagnostics/0/code"))
            .and_then(Value::as_str),
        Some("UIRAPIA-PY-003")
    );
    finish_lsp_session(big_child, big_in, big_out);
}

#[test]
fn lsp_stdio_didsave_clears_binary_diagnostics_ignores_symlink_config_and_matches_submodule_cli() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let root = dir.path();
    assert!(fs::create_dir_all(root.join(".git")).is_ok());

    // 1. Symlinked uirapia.toml must NOT raise max_file_bytes above 4 MiB default.
    #[cfg(unix)]
    {
        let outside = dir.path().join("outside-cfg.toml");
        assert!(fs::write(&outside, "[scan]\nmax_file_bytes = 5242880\n").is_ok());
        let sym_dir = root.join("symws");
        assert!(fs::create_dir_all(&sym_dir).is_ok());
        if std::os::unix::fs::symlink(&outside, sym_dir.join("uirapia.toml")).is_ok() {
            let mut pad = "# padding comment\n".repeat(250_000);
            pad.push_str("eval(user_input)\n");
            let big = sym_dir.join("big.py");
            assert!(fs::write(&big, &pad).is_ok());
            if let Some((c, mut i, mut o)) = start_lsp_session(&sym_dir) {
                let diag = did_save_and_read(&mut i, &mut o, &path_to_file_uri(&big));
                assert_eq!(diag_len(diag.as_ref()), Some(0));
                finish_lsp_session(c, i, o);
            }
        }
    }

    // 2. Superproject uirapia.toml exclusion applies equally across CLI scan and LSP for .git submodule file.
    assert!(
        fs::write(
            root.join("uirapia.toml"),
            "[scan]\nexclude = [\"vendor/submod/\"]\n"
        )
        .is_ok()
    );
    let submod = root.join("vendor").join("submod");
    assert!(fs::create_dir_all(&submod).is_ok());
    assert!(fs::write(submod.join(".git"), "gitdir: ../../.git/modules/submod\n").is_ok());
    let sub_py = submod.join("app.py");
    assert!(fs::write(&sub_py, "eval(user_input)\n").is_ok());
    if let Ok(cli_out) = Command::new(uirapia_bin())
        .args(["scan", "--format", "json"])
        .arg(root)
        .output()
    {
        assert!(cli_out.status.success());
        let parsed: Value = serde_json::from_slice(&cli_out.stdout).unwrap_or(Value::Null);
        assert_eq!(parsed.as_array().map(Vec::len), Some(0));
    }

    let Some((child, mut stdin, mut reader)) = start_lsp_session(root) else {
        return;
    };
    let sub_uri = path_to_file_uri(&sub_py);
    let sub_open = did_open_and_read(&mut stdin, &mut reader, &sub_uri, "python", "eval(x)\n");
    assert_eq!(diag_len(sub_open.as_ref()), Some(0));

    // 3. After didClose, didSave of an overwritten binary file clears diagnostics to 0.
    let bin_py = root.join("binary.py");
    assert!(fs::write(&bin_py, "eval(user_input)\n").is_ok());
    let bin_uri = path_to_file_uri(&bin_py);
    let open_diag = did_open_and_read(&mut stdin, &mut reader, &bin_uri, "python", "eval(x)\n");
    assert_eq!(diag_len(open_diag.as_ref()), Some(1));
    assert!(send_lsp_frame(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "method": "textDocument/didClose", "params": { "textDocument": { "uri": bin_uri } } })
    ));
    let _ = read_lsp_frame(&mut reader);
    assert!(fs::write(&bin_py, b"\x00\xffeval(user_input)\n").is_ok());
    let bin_diag = did_save_and_read(&mut stdin, &mut reader, &bin_uri);
    assert_eq!(diag_len(bin_diag.as_ref()), Some(0));
    finish_lsp_session(child, stdin, reader);
}

#[test]
fn lsp_stdio_blocks_out_of_workspace_didopen_and_didchange() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let ws = dir.path().join("ws");
    let other = dir.path().join("other");
    assert!(fs::create_dir_all(&ws).is_ok() && fs::create_dir_all(&other).is_ok());
    let outside_py = other.join("outside.py");
    assert!(fs::write(&outside_py, "eval(user_input)\n").is_ok());
    let inside_py = ws.join("inside.py");
    assert!(fs::write(&inside_py, "x = 1\n").is_ok());

    let Some((child, mut stdin, mut reader)) = start_lsp_session(&ws) else {
        return;
    };
    let outside_uri = path_to_file_uri(&outside_py);
    assert!(send_lsp_frame(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": { "textDocument": { "uri": outside_uri, "languageId": "python", "version": 1, "text": "eval(x)\n" } }
        })
    ));
    did_change_ranged(
        &mut stdin,
        &outside_uri,
        2,
        &[json!({ "text": "eval(y)\n" })],
    );
    // Sentinel inside_uri proves neither outside didOpen nor didChange emitted diagnostics.
    let sentinel = did_open_and_read(
        &mut stdin,
        &mut reader,
        &path_to_file_uri(&inside_py),
        "python",
        "eval(z)\n",
    );
    assert_eq!(
        sentinel
            .as_ref()
            .and_then(|v| v.pointer("/params/uri"))
            .and_then(Value::as_str),
        Some(path_to_file_uri(&inside_py).as_str())
    );
    finish_lsp_session(child, stdin, reader);
}

#[test]
fn lsp_stdio_logs_warnings_and_republishes_open_docs_on_config_save() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let root = dir.path();
    let cfg_path = root.join("uirapia.toml");
    let app_py = root.join("app.py");
    assert!(fs::write(&cfg_path, "[scan]\nunknown_key = true\n").is_ok());
    assert!(fs::write(&app_py, "eval(user_input)\n").is_ok());

    let Some((child, mut stdin, mut reader)) = start_lsp_session(root) else {
        return;
    };
    let app_uri = path_to_file_uri(&app_py);
    assert!(send_lsp_frame(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": { "textDocument": { "uri": app_uri, "languageId": "python", "version": 1, "text": "eval(user_input)\n" } }
        })
    ));
    let open_diag = read_lsp_frame(&mut reader);
    assert_eq!(diag_len(open_diag.as_ref()), Some(1));
    let log_warn = read_lsp_frame(&mut reader);
    assert_eq!(
        log_warn.as_ref().and_then(|v| v.get("method")),
        Some(&json!("window/logMessage"))
    );
    assert!(
        log_warn
            .as_ref()
            .and_then(|v| v.pointer("/params/message"))
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains("uirapia.toml"))
    );

    // Fix uirapia.toml to exclude app.py and save it -> open app.py republishes with 0 diagnostics!
    assert!(fs::write(&cfg_path, "[scan]\nexclude = [\"app.py\"]\n").is_ok());
    bump_mtime_future(&cfg_path, 2);
    assert!(send_lsp_frame(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "method": "textDocument/didSave", "params": { "textDocument": { "uri": path_to_file_uri(&cfg_path) } } })
    ));
    let _cfg_diag = read_lsp_frame(&mut reader);
    let republished = read_lsp_frame(&mut reader);
    assert_eq!(
        republished
            .as_ref()
            .and_then(|v| v.pointer("/params/uri"))
            .and_then(Value::as_str),
        Some(app_uri.as_str())
    );
    assert_eq!(diag_len(republished.as_ref()), Some(0));
    finish_lsp_session(child, stdin, reader);
}

#[test]
fn lsp_stdio_emits_enriched_diagnostics_with_code_description_and_data() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let root = dir.path();
    let app_py = root.join("app.py");
    assert!(fs::write(&app_py, "eval(user_input)\n").is_ok());

    let Some((child, mut stdin, mut reader)) = start_lsp_session(root) else {
        return;
    };
    let diag_msg = did_open_and_read(
        &mut stdin,
        &mut reader,
        &path_to_file_uri(&app_py),
        "python",
        "eval(user_input)\n",
    );
    let first = diag_msg
        .as_ref()
        .and_then(|v| v.pointer("/params/diagnostics/0"));
    assert!(first.is_some_and(|d| {
        d.pointer("/codeDescription/href")
            .and_then(Value::as_str)
            .is_some_and(|h| h.starts_with("https://cwe.mitre.org/data/definitions/"))
            && d.pointer("/data/fingerprint")
                .and_then(Value::as_str)
                .is_some_and(|fp| fp.len() == 64)
            && d.pointer("/data/severity").and_then(Value::as_str) == Some("high")
            && d.pointer("/data/remediation")
                .and_then(Value::as_str)
                .is_some_and(|r| !r.is_empty())
            && d.get("message")
                .and_then(Value::as_str)
                .is_some_and(|m| m.starts_with("[HIGH] ") && m.contains("\nRemediation: "))
    }));
    finish_lsp_session(child, stdin, reader);
}

#[test]
fn lsp_stdio_enforces_premature_exit_code_one_and_invalid_request_error() {
    let Ok(mut premature) = Command::new(uirapia_bin())
        .arg("lsp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    else {
        return;
    };
    if let Some(mut stdin) = premature.stdin.take() {
        assert!(send_lsp_frame(
            &mut stdin,
            &json!({ "jsonrpc": "2.0", "method": "exit" })
        ));
    }
    assert!(premature.wait().is_ok_and(|s| s.code() == Some(1)));

    let Ok(dir) = TempDir::new() else {
        return;
    };
    let Some((child, mut stdin, mut reader)) = start_lsp_session(dir.path()) else {
        return;
    };
    assert!(send_lsp_frame(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "id": 77 })
    ));
    let err_resp = read_lsp_frame(&mut reader);
    assert_eq!(
        err_resp.as_ref().and_then(|v| v.get("id")),
        Some(&json!(77))
    );
    assert_eq!(
        err_resp.as_ref().and_then(|v| v.pointer("/error/code")),
        Some(&json!(-32600))
    );
    finish_lsp_session(child, stdin, reader);
}

#[test]
fn lsp_stdio_handles_dynamic_didchange_workspace_folders() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let ws1 = dir.path().join("ws1");
    let ws2 = dir.path().join("ws2");
    assert!(fs::create_dir_all(&ws1).is_ok() && fs::create_dir_all(&ws2).is_ok());
    let doc2 = ws2.join("added.py");
    assert!(fs::write(&doc2, "eval(user_input)\n").is_ok());

    let Some((child, mut stdin, mut reader)) = start_lsp_session(&ws1) else {
        return;
    };
    assert!(send_lsp_frame(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "workspace/didChangeWorkspaceFolders",
            "params": {
                "event": {
                    "added": [{ "uri": path_to_file_uri(&ws2), "name": "ws2" }],
                    "removed": []
                }
            }
        })
    ));
    let doc2_uri = path_to_file_uri(&doc2);
    let added_diag = did_open_and_read(&mut stdin, &mut reader, &doc2_uri, "python", "eval(x)\n");
    assert_eq!(diag_len(added_diag.as_ref()), Some(1));

    assert!(send_lsp_frame(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "workspace/didChangeWorkspaceFolders",
            "params": {
                "event": {
                    "added": [],
                    "removed": [{ "uri": path_to_file_uri(&ws2), "name": "ws2" }]
                }
            }
        })
    ));
    let cleared = read_lsp_frame(&mut reader);
    assert_eq!(
        cleared
            .as_ref()
            .and_then(|v| v.pointer("/params/uri"))
            .and_then(Value::as_str),
        Some(doc2_uri.as_str())
    );
    assert_eq!(diag_len(cleared.as_ref()), Some(0));
    finish_lsp_session(child, stdin, reader);
}

fn setup_ssvc_chain_workspace(root: &Path) -> Option<(String, String, String)> {
    assert!(
        fs::write(
            root.join("uirapia.toml"),
            "[scan]\nmax_file_bytes = 512\n[context]\ninternet_exposed = true\nmission_impact = \"high\"\n"
        )
        .is_ok()
    );
    let adv_json = r#"[{
        "package": "acme-ssvc-lsp", "ecosystem": "npm", "fixed_version": "2.0.0",
        "cve": "CVE-2026-9898", "severity": "critical", "epss": 0.92, "epss_percentile": 0.98,
        "kev": true,
        "ssvc": { "exploitation": "active", "automatable": "yes", "technical_impact": "total" },
        "summary": "Custom SSVC advisory"
    }]"#;
    assert!(fs::write(root.join(".uirapia-advisories.json"), adv_json).is_ok());

    let app_py = root.join("app.py");
    let app_text = "eval(user_input)\n".to_string();
    assert!(fs::write(&app_py, &app_text).is_ok());
    let scan_res = Command::new(uirapia_bin())
        .args(["scan", "--format", "json"])
        .arg(&app_py)
        .output()
        .ok()?;
    assert_eq!(scan_res.status.code(), Some(1));
    let parsed_scan: Vec<Value> = serde_json::from_slice(&scan_res.stdout).unwrap_or_default();
    let app_fp = parsed_scan
        .iter()
        .find(|f| f.get("rule_id").and_then(Value::as_str) == Some("UIRAPIA-PY-003"))
        .and_then(|f| f.get("fingerprint"))
        .and_then(Value::as_str)?;
    let bl_json = json!({
        "entries": [{
            "fingerprint": app_fp,
            "rule_id": "UIRAPIA-PY-003",
            "status": "under_investigation",
            "justification": "Reviewing in LSP parity test"
        }]
    });
    assert!(fs::write(root.join(".uirapia-baseline.json"), bl_json.to_string()).is_ok());

    let pkg_text =
        "{\n  \"packages\": {\n    \"node_modules/acme-ssvc-lsp\": { \"version\": \"1.0.0\" }\n  }\n}\n"
            .to_string();
    let deploy_text = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      containers:\n        - name: app\n          image: nginx:1.25\n          securityContext:\n            privileged: true\n".to_string();
    assert!(
        fs::write(root.join("package-lock.json"), &pkg_text).is_ok()
            && fs::write(root.join("deploy.yaml"), &deploy_text).is_ok()
    );
    Some((app_text, pkg_text, deploy_text))
}

#[test]
fn lsp_stdio_exposes_ssvc_sla_vex_provenance_and_single_file_chains() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let root = dir.path();
    let Some((app_text, pkg_text, deploy_text)) = setup_ssvc_chain_workspace(root) else {
        return;
    };
    let (app_py, pkg_lock, deploy_yaml) = (
        root.join("app.py"),
        root.join("package-lock.json"),
        root.join("deploy.yaml"),
    );
    let Some((child, mut stdin, mut reader)) = start_lsp_session(root) else {
        return;
    };
    let pkg_frame = did_open_and_read(
        &mut stdin,
        &mut reader,
        &path_to_file_uri(&pkg_lock),
        "json",
        &pkg_text,
    );
    let pkg_diag = pkg_frame
        .as_ref()
        .and_then(|v| v.pointer("/params/diagnostics/0"));
    assert_eq!(
        pkg_diag.and_then(|d| d.pointer("/data/ssvc_decision")),
        Some(&json!("track*")),
        "pkg_frame={pkg_frame:?}"
    );
    assert_eq!(
        pkg_diag.and_then(|d| d.pointer("/data/bod_26_04_sla")),
        Some(&json!("60 days"))
    );
    assert_eq!(
        pkg_diag.and_then(|d| d.pointer("/data/vex_provenance")),
        Some(&json!("ast_unreachable"))
    );
    assert_eq!(
        pkg_diag.and_then(|d| d.pointer("/data/ssvc/exploitation")),
        Some(&json!("active"))
    );
    assert_eq!(
        pkg_diag.and_then(|d| d.pointer("/data/epss_percentile")),
        Some(&json!(0.98))
    );
    assert_eq!(
        pkg_diag.and_then(|d| d.pointer("/data/vuln_id")),
        Some(&json!("CVE-2026-9898"))
    );
    assert!(
        pkg_diag
            .and_then(|d| d.get("message"))
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains("[ssvc: Track* | SLA: 60 days]"))
    );
    let app_frame = did_open_and_read(
        &mut stdin,
        &mut reader,
        &path_to_file_uri(&app_py),
        "python",
        &app_text,
    );
    assert!(
        app_frame
            .as_ref()
            .and_then(|v| v.pointer("/params/diagnostics/0"))
            .is_some_and(|d| {
                d.pointer("/data/vex_status").and_then(Value::as_str) == Some("under_investigation")
                    && d.pointer("/data/vex_provenance")
                        .and_then(Value::as_str)
                        .is_some_and(|p| !p.is_empty())
                    && d.pointer("/data/ssvc_decision").and_then(Value::as_str) == Some("attend")
                    && d.pointer("/data/bod_26_04_sla").and_then(Value::as_str) == Some("14 days")
            })
    );
    let dep_frame = did_open_and_read(
        &mut stdin,
        &mut reader,
        &path_to_file_uri(&deploy_yaml),
        "yaml",
        &deploy_text,
    );
    assert!(
        dep_frame
            .as_ref()
            .and_then(|v| v.pointer("/params/diagnostics/0"))
            .is_some_and(|d| {
                d.get("message")
                    .and_then(Value::as_str)
                    .is_some_and(|m| m.contains("[chain: UIRAPIA-CHAIN-005 -> critical]"))
                    && d.pointer("/data/attack_chains/0/pattern_id")
                        .and_then(Value::as_str)
                        == Some("UIRAPIA-CHAIN-005")
            })
    );
    finish_lsp_session(child, stdin, reader);
}

#[test]
fn lsp_stdio_logs_max_file_bytes_warnings_on_didopen_and_didsave() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let root = dir.path();
    assert!(fs::write(root.join("uirapia.toml"), "[scan]\nmax_file_bytes = 512\n").is_ok());
    let big_code = format!("{}eval(user_input)\n", "x = 1\n".repeat(100));
    let big_open = root.join("big_open.py");
    let big_save = root.join("big_save.py");
    assert!(fs::write(&big_open, &big_code).is_ok() && fs::write(&big_save, &big_code).is_ok());

    let Some((child, mut stdin, mut reader)) = start_lsp_session(root) else {
        return;
    };
    assert!(send_lsp_frame(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": { "textDocument": { "uri": path_to_file_uri(&big_open), "languageId": "python", "version": 1, "text": big_code } }
        })
    ));
    assert_eq!(diag_len(read_lsp_frame(&mut reader).as_ref()), Some(0));
    let open_log = read_lsp_frame(&mut reader);
    assert_eq!(
        open_log.as_ref().and_then(|v| v.get("method")),
        Some(&json!("window/logMessage"))
    );
    assert_eq!(
        open_log.as_ref().and_then(|v| v.pointer("/params/type")),
        Some(&json!(2))
    );
    assert!(
        open_log
            .as_ref()
            .and_then(|v| v.pointer("/params/message"))
            .and_then(Value::as_str)
            .is_some_and(|m| {
                m.contains("uirapia lsp: skipped `big_open.py`")
                    && m.contains("[scan].max_file_bytes = 512")
            })
    );

    assert!(send_lsp_frame(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "method": "textDocument/didSave", "params": { "textDocument": { "uri": path_to_file_uri(&big_save) } } })
    ));
    assert_eq!(diag_len(read_lsp_frame(&mut reader).as_ref()), Some(0));
    let save_log = read_lsp_frame(&mut reader);
    assert_eq!(
        save_log.as_ref().and_then(|v| v.get("method")),
        Some(&json!("window/logMessage"))
    );
    assert_eq!(
        save_log.as_ref().and_then(|v| v.pointer("/params/type")),
        Some(&json!(2))
    );
    assert!(
        save_log
            .as_ref()
            .and_then(|v| v.pointer("/params/message"))
            .and_then(Value::as_str)
            .is_some_and(|m| {
                m.contains("uirapia lsp: skipped `big_save.py`")
                    && m.contains("[scan].max_file_bytes = 512")
            })
    );

    finish_lsp_session(child, stdin, reader);
}
