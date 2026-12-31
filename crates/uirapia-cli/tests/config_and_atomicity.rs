// SPDX-License-Identifier: Apache-2.0

//! Black-box CLI integration tests for Issue `#244`: strict `uirapia.toml` validation, atomic
//! no-symlink writes (`advisories sync`, `init --agents`), bounded regular-file `merge`, and
//! `4 MiB..=32 MiB` baseline consistency across `scan`, `lsp`, and `mcp` (`uirapia_triage_vex`).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use tempfile::TempDir;

fn uirapia_bin() -> &'static str {
    env!("CARGO_BIN_EXE_uirapia")
}

fn isolated_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(uirapia_bin());
    cmd.env("HOME", home).env("NO_COLOR", "1");
    cmd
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

fn spawn_mock_osv_server() -> Option<(SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").ok()?;
    let addr = listener.local_addr().ok()?;
    listener.set_nonblocking(true).ok()?;
    let done = Arc::new(AtomicBool::new(false));
    let done_flag = Arc::clone(&done);

    let handle = thread::spawn(move || {
        while !done_flag.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                    let body = if req.starts_with("POST /v1/querybatch") {
                        r#"{"results":[{"vulns":[{"id":"RUSTSEC-2099-0001"}]}]}"#
                    } else {
                        r#"{"id":"RUSTSEC-2099-0001","aliases":["CVE-2099-1234"],"summary":"Demo overflow","database_specific":{"severity":"HIGH","cwe_ids":["CWE-787"]},"affected":[{"ranges":[{"events":[{"fixed":"2.0.0"}]}]}]}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    Some((addr, done, handle))
}

fn encode_lsp_frame(msg: &serde_json::Value) -> Vec<u8> {
    let body = serde_json::to_vec(msg).unwrap_or_default();
    let mut out = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
    out.extend_from_slice(&body);
    out
}

fn decode_lsp_frames(mut raw: &[u8]) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    while let Some(sep_idx) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        let header = String::from_utf8_lossy(raw.get(..sep_idx).unwrap_or(&[]));
        let len = header
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        let body_start = sep_idx + 4;
        let Some(body_end) = body_start.checked_add(len) else {
            break;
        };
        let Some(body) = raw.get(body_start..body_end) else {
            break;
        };
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
            out.push(val);
        }
        raw = raw.get(body_end..).unwrap_or(&[]);
    }
    out
}

#[test]
fn uirapia_toml_unknown_keys_and_zero_max_file_bytes_fail_closed_with_exit_two() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());
    assert!(fs::write(ws.join("app.py"), "print(\"ok\")\n").is_ok());

    let invalid_configs: &[(&str, &str)] = &[
        ("scan_max_commits", "[scan]\nmax_commits = 10\n"),
        ("scan_fail_on_hyphen", "[scan]\nfail-on = \"high\"\n"),
        ("scan_excludes", "[scan]\nexcludes = [\"vendor/\"]\n"),
        (
            "advisories_require_fresh_advisories",
            "[advisories]\nrequire_fresh_advisories = true\n",
        ),
        ("top_level_unknown_section", "[unknown]\nenabled = true\n"),
        ("scan_max_file_bytes_zero", "[scan]\nmax_file_bytes = 0\n"),
    ];

    for (label, toml_body) in invalid_configs {
        assert!(fs::write(ws.join("uirapia.toml"), toml_body).is_ok());
        let out = isolated_cmd(&home).arg("scan").arg(&ws).output();
        assert!(out.is_ok(), "failed invoking uirapia scan for {label}");
        if let Ok(res) = out {
            let stderr = String::from_utf8_lossy(&res.stderr);
            assert_eq!(
                res.status.code(),
                Some(2),
                "expected exit 2 for {label}, got {:?}, stderr={stderr}",
                res.status.code()
            );
            assert_eq!(res.stdout.len(), 0, "expected empty stdout for {label}");
            assert!(
                !stderr.trim().is_empty(),
                "expected diagnostic on stderr for {label}"
            );
        }
    }

    // Even when workspace contains a real vulnerability, `max_file_bytes = 0` must fail closed
    // with exit 2 rather than skipping files and reporting 0 findings.
    assert!(
        fs::write(
            ws.join("app.py"),
            "import subprocess\nsubprocess.run(user_cmd, shell=True)\n"
        )
        .is_ok()
    );
    assert!(fs::write(ws.join("uirapia.toml"), "[scan]\nmax_file_bytes = 0\n").is_ok());
    let zero_out = isolated_cmd(&home).arg("scan").arg(&ws).output();
    assert!(zero_out.is_ok_and(|res| {
        res.status.code() == Some(2)
            && res.stdout.is_empty()
            && !String::from_utf8_lossy(&res.stderr).trim().is_empty()
    }));
}

#[test]
fn advisories_sync_normal_write_leaves_no_temp_files() {
    let Some((addr, done, server)) = spawn_mock_osv_server() else {
        return;
    };
    let Ok(dir) = TempDir::new() else {
        done.store(true, Ordering::Release);
        let _ = server.join();
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());
    assert!(
        fs::write(
            ws.join("Cargo.lock"),
            "[[package]]\nname = \"demo-net\"\nversion = \"1.4.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
        )
        .is_ok()
    );

    let api_url = format!("http://{addr}/v1");
    let out_dir = dir.path().join("nested/out");
    let normal_out = out_dir.join("advisories.json");
    let ok_sync = isolated_cmd(&home)
        .args([
            "advisories",
            "sync",
            "--no-enrich",
            "--api-url",
            &api_url,
            "-o",
        ])
        .arg(&normal_out)
        .arg(&ws)
        .output();
    done.store(true, Ordering::Release);
    let _ = server.join();

    assert!(ok_sync.is_ok());
    if let Ok(res) = ok_sync {
        assert!(
            res.status.success(),
            "normal advisories sync failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        assert!(normal_out.is_file());
        let raw = fs::read_to_string(&normal_out).unwrap_or_default();
        let parsed: Result<serde_json::Value, _> = serde_json::from_str(&raw);
        assert!(parsed.is_ok_and(|v| v.is_array()));
        assert!(!has_temp_artifacts(&out_dir));
        assert!(!has_temp_artifacts(&ws));
    }
}

#[cfg(unix)]
#[test]
fn advisories_sync_rejects_dangling_and_live_symlinks_without_touching_targets() {
    use std::os::unix::fs::symlink;

    let Some((addr, done, server)) = spawn_mock_osv_server() else {
        return;
    };
    let Ok(dir) = TempDir::new() else {
        done.store(true, Ordering::Release);
        let _ = server.join();
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    let outside = dir.path().join("outside");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());
    assert!(fs::create_dir_all(&outside).is_ok());
    assert!(
        fs::write(
            ws.join("Cargo.lock"),
            "[[package]]\nname = \"demo-net\"\nversion = \"1.4.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
        )
        .is_ok()
    );

    let api_url = format!("http://{addr}/v1");

    // 1. Dangling symlink at `-o`.
    let dangling_target = outside.join("should-not-exist.json");
    let dangling_link = dir.path().join("dangling-adv.json");
    assert!(symlink(&dangling_target, &dangling_link).is_ok());
    let dangling_sync = isolated_cmd(&home)
        .args([
            "advisories",
            "sync",
            "--no-enrich",
            "--api-url",
            &api_url,
            "-o",
        ])
        .arg(&dangling_link)
        .arg(&ws)
        .output();
    assert!(dangling_sync.is_ok());
    if let Ok(res) = dangling_sync {
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            !res.status.success() && matches!(res.status.code(), Some(2 | 3)),
            "expected failure for dangling symlink output, stderr={stderr}"
        );
        assert!(
            stderr.to_ascii_lowercase().contains("symlink")
                || stderr.to_ascii_lowercase().contains("refusing"),
            "expected symlink diagnostic on stderr: {stderr}"
        );
        assert!(
            fs::symlink_metadata(&dangling_target)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        );
    }

    // 2. Live symlink at `-o`.
    let live_target = outside.join("preserve.json");
    assert!(fs::write(&live_target, "PRESERVE_ME\n").is_ok());
    let live_link = dir.path().join("live-adv.json");
    assert!(symlink(&live_target, &live_link).is_ok());
    let live_sync = isolated_cmd(&home)
        .args([
            "advisories",
            "sync",
            "--no-enrich",
            "--api-url",
            &api_url,
            "-o",
        ])
        .arg(&live_link)
        .arg(&ws)
        .output();
    assert!(live_sync.is_ok_and(|res| !res.status.success()));
    assert_eq!(
        fs::read_to_string(&live_target).ok().as_deref(),
        Some("PRESERVE_ME\n")
    );
    assert!(!has_temp_artifacts(dir.path()));
    assert!(!has_temp_artifacts(&outside));

    done.store(true, Ordering::Release);
    let _ = server.join();
}

#[cfg(unix)]
#[test]
fn init_agents_rejects_dangling_toml_and_symlinked_agent_dirs() {
    use std::os::unix::fs::symlink;

    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    assert!(fs::create_dir_all(&home).is_ok());

    // 1. Dangling symlink at `uirapia.toml`.
    let ws1 = dir.path().join("ws-dangling-toml");
    let out1 = dir.path().join("outside-1");
    assert!(fs::create_dir_all(&ws1).is_ok());
    assert!(fs::create_dir_all(&out1).is_ok());
    let outside_toml = out1.join("pwned.toml");
    assert!(symlink(&outside_toml, ws1.join("uirapia.toml")).is_ok());
    let res1 = isolated_cmd(&home)
        .args(["init", "--agents"])
        .arg(&ws1)
        .output();
    assert!(res1.is_ok_and(|o| {
        !o.status.success()
            && o.stdout.is_empty()
            && String::from_utf8_lossy(&o.stderr)
                .to_ascii_lowercase()
                .contains("symlink")
    }));
    assert!(
        fs::symlink_metadata(&outside_toml)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    );
    assert!(!has_temp_artifacts(&ws1));

    // 2. Symlinked `.agents` directory.
    let ws2 = dir.path().join("ws-sym-agents");
    let out2 = dir.path().join("outside-agents-dir");
    assert!(fs::create_dir_all(&ws2).is_ok());
    assert!(fs::create_dir_all(&out2).is_ok());
    assert!(symlink(&out2, ws2.join(".agents")).is_ok());
    let res2 = isolated_cmd(&home)
        .args(["init", "--agents"])
        .arg(&ws2)
        .output();
    assert!(res2.is_ok_and(|o| !o.status.success() && o.stdout.is_empty()));
    assert!(fs::read_dir(&out2).is_ok_and(|mut it| it.next().is_none()));
    assert!(!has_temp_artifacts(&out2));

    // 3. Symlinked `.agents/skills` directory.
    let ws3 = dir.path().join("ws-sym-skills");
    let out3 = dir.path().join("outside-skills-dir");
    assert!(fs::create_dir_all(ws3.join(".agents")).is_ok());
    assert!(fs::create_dir_all(&out3).is_ok());
    assert!(symlink(&out3, ws3.join(".agents/skills")).is_ok());
    let res3 = isolated_cmd(&home)
        .args(["init", "--agents"])
        .arg(&ws3)
        .output();
    assert!(res3.is_ok_and(|o| !o.status.success() && o.stdout.is_empty()));
    assert!(fs::read_dir(&out3).is_ok_and(|mut it| it.next().is_none()));
    assert!(!has_temp_artifacts(&out3));
}

#[cfg(unix)]
#[test]
fn init_agents_rejects_symlinked_skill_and_subagent_files_without_mutating_targets() {
    use std::os::unix::fs::symlink;

    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    assert!(fs::create_dir_all(&home).is_ok());

    // 1. Symlinked `SKILL.md`.
    let ws_skill = dir.path().join("ws-sym-skill-md");
    let skill_dir = ws_skill.join(".agents/skills/uirapia-scan-guard");
    let out_skill = dir.path().join("outside-skill");
    assert!(fs::create_dir_all(&skill_dir).is_ok());
    assert!(fs::create_dir_all(&out_skill).is_ok());
    let target_skill = out_skill.join("SKILL.md");
    assert!(fs::write(&target_skill, "ORIGINAL_SKILL\n").is_ok());
    assert!(symlink(&target_skill, skill_dir.join("SKILL.md")).is_ok());
    let res_skill = isolated_cmd(&home)
        .args(["init", "--agents"])
        .arg(&ws_skill)
        .output();
    assert!(res_skill.is_ok_and(|o| !o.status.success() && o.stdout.is_empty()));
    assert_eq!(
        fs::read_to_string(&target_skill).ok().as_deref(),
        Some("ORIGINAL_SKILL\n")
    );
    assert!(!has_temp_artifacts(&skill_dir));
    assert!(!has_temp_artifacts(&out_skill));

    // 2. Symlinked `uirapia-appsec-reviewer.md`.
    let ws_sub = dir.path().join("ws-sym-subagent");
    let sub_dir = ws_sub.join(".agents/subagents");
    let out_sub = dir.path().join("outside-subagent");
    assert!(fs::create_dir_all(&sub_dir).is_ok());
    assert!(fs::create_dir_all(&out_sub).is_ok());
    let target_sub = out_sub.join("uirapia-appsec-reviewer.md");
    assert!(fs::write(&target_sub, "ORIGINAL_SUBAGENT\n").is_ok());
    assert!(symlink(&target_sub, sub_dir.join("uirapia-appsec-reviewer.md")).is_ok());
    let res_sub = isolated_cmd(&home)
        .args(["init", "--agents"])
        .arg(&ws_sub)
        .output();
    assert!(res_sub.is_ok_and(|o| !o.status.success() && o.stdout.is_empty()));
    assert_eq!(
        fs::read_to_string(&target_sub).ok().as_deref(),
        Some("ORIGINAL_SUBAGENT\n")
    );
    assert!(!has_temp_artifacts(&sub_dir));
    assert!(!has_temp_artifacts(&out_sub));
}

#[test]
fn merge_rejects_invalid_and_oversized_sarif_with_exit_two() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    assert!(fs::create_dir_all(&home).is_ok());

    let invalid_sarif = dir.path().join("invalid.sarif");
    assert!(fs::write(&invalid_sarif, "{not valid sarif").is_ok());
    let invalid_out = isolated_cmd(&home)
        .arg("merge")
        .arg(&invalid_sarif)
        .output();
    assert!(invalid_out.is_ok_and(|o| {
        o.status.code() == Some(2)
            && o.stdout.is_empty()
            && !String::from_utf8_lossy(&o.stderr).trim().is_empty()
    }));

    let oversized_sarif = dir.path().join("oversized.sarif");
    let created = File::create(&oversized_sarif);
    assert!(created.is_ok());
    if let Ok(file) = created {
        assert!(file.set_len(64 * 1024 * 1024 + 1).is_ok());
    }
    let oversized_out = isolated_cmd(&home)
        .arg("merge")
        .arg(&oversized_sarif)
        .output();
    assert!(oversized_out.is_ok_and(|o| {
        o.status.code() == Some(2)
            && o.stdout.is_empty()
            && !String::from_utf8_lossy(&o.stderr).trim().is_empty()
    }));
}

#[cfg(unix)]
#[test]
fn merge_rejects_symlink_and_fifo_without_hanging() {
    use std::os::unix::fs::symlink;
    use std::time::Instant;

    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    assert!(fs::create_dir_all(&home).is_ok());

    let valid_sarif = dir.path().join("valid.sarif");
    assert!(
        fs::write(
            &valid_sarif,
            r#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Test"}},"results":[]}]}"#
        )
        .is_ok()
    );

    let sym_sarif = dir.path().join("sym.sarif");
    assert!(symlink(&valid_sarif, &sym_sarif).is_ok());
    let sym_out = isolated_cmd(&home).arg("merge").arg(&sym_sarif).output();
    assert!(sym_out.is_ok_and(|o| {
        o.status.code() == Some(2)
            && o.stdout.is_empty()
            && String::from_utf8_lossy(&o.stderr)
                .to_ascii_lowercase()
                .contains("symlink")
    }));

    let fifo_sarif = dir.path().join("pipe.sarif");
    let mkfifo_status = Command::new("mkfifo").arg(&fifo_sarif).status();
    if mkfifo_status.is_ok_and(|s| s.success()) {
        let child_res = isolated_cmd(&home)
            .arg("merge")
            .arg(&fifo_sarif)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        assert!(child_res.is_ok());
        if let Ok(mut child) = child_res {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut exited = None;
            while Instant::now() < deadline {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        exited = Some(status);
                        break;
                    }
                    Ok(None) => thread::sleep(Duration::from_millis(20)),
                    Err(_) => break,
                }
            }
            if exited.is_none() {
                let _ = child.kill();
            }
            let output = child.wait_with_output();
            assert!(
                exited.is_some(),
                "uirapia merge hung on FIFO input instead of failing fast"
            );
            assert!(output.is_ok_and(|o| {
                o.status.code() == Some(2)
                    && o.stdout.is_empty()
                    && !String::from_utf8_lossy(&o.stderr).trim().is_empty()
            }));
        }
    }
}

fn assert_lsp_suppresses_with_large_baseline(home: &Path, ws: &Path) {
    let app_py = ws.join("app.py");
    let root_uri = format!("file://{}", ws.to_string_lossy().replace('\\', "/"));
    let app_uri = format!("file://{}", app_py.to_string_lossy().replace('\\', "/"));
    let lsp_frames = [
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "rootUri": root_uri, "capabilities": {} }
        }),
        serde_json::json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didSave",
            "params": { "textDocument": { "uri": app_uri } }
        }),
        serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown" }),
        serde_json::json!({ "jsonrpc": "2.0", "method": "exit" }),
    ];
    let lsp_child = isolated_cmd(home)
        .arg("lsp")
        .current_dir(ws)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn();
    assert!(lsp_child.is_ok());
    if let Ok(mut child) = lsp_child {
        if let Some(mut stdin) = child.stdin.take() {
            for frame in &lsp_frames {
                let _ = stdin.write_all(&encode_lsp_frame(frame));
            }
        }
        let lsp_out = child.wait_with_output();
        assert!(lsp_out.is_ok());
        if let Ok(out) = lsp_out {
            assert!(out.status.success());
            let responses = decode_lsp_frames(&out.stdout);
            let diag_msg = responses.iter().find(|msg| {
                msg.get("method").and_then(serde_json::Value::as_str)
                    == Some("textDocument/publishDiagnostics")
            });
            assert!(diag_msg.is_some(), "missing publishDiagnostics from LSP");
            assert!(diag_msg.is_some_and(|msg| {
                msg.pointer("/params/diagnostics")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(Vec::is_empty)
            }));
        }
    }
}

fn assert_mcp_triage_updates_large_baseline(home: &Path, ws: &Path) {
    let mcp_child = isolated_cmd(home)
        .arg("mcp")
        .current_dir(ws)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn();
    assert!(mcp_child.is_ok());
    if let Ok(mut child) = mcp_child {
        let extra_fp = "a".repeat(64);
        let init_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        });
        let triage_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "uirapia_triage_vex",
                "arguments": {
                    "fingerprint": extra_fp,
                    "rule_id": "UIRAPIA-PY-003",
                    "status": "not_affected",
                    "vex_justification": "vulnerable_code_cannot_be_controlled_by_adversary",
                    "justification": "Verified safe over 4.1 MiB baseline"
                }
            }
        });
        let reqs = format!("{init_req}\n{triage_req}\n");
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(reqs.as_bytes());
        }
        let mcp_out = child.wait_with_output();
        assert!(mcp_out.is_ok());
        if let Ok(out) = mcp_out {
            assert!(out.status.success());
            let stdout_str = String::from_utf8_lossy(&out.stdout);
            let lines: Vec<&str> = stdout_str.lines().collect();
            assert_eq!(lines.len(), 2);
            let triage_line = lines.get(1).copied().unwrap_or("");
            assert!(
                !triage_line.contains("\"isError\":true"),
                "uirapia_triage_vex failed on >4 MiB baseline: {triage_line}"
            );
            assert!(triage_line.contains("inserted"));
            assert!(triage_line.contains("total_entries"));
            assert!(triage_line.contains('3'));
        }
    }
}

#[test]
fn baseline_over_four_mib_works_consistently_across_scan_lsp_and_triage_vex() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());
    assert!(fs::write(ws.join("uirapia.toml"), "[scan]\nfail_on = \"high\"\n").is_ok());
    assert!(
        fs::write(
            ws.join("app.py"),
            "import subprocess\nsubprocess.run(user_cmd, shell=True)\n"
        )
        .is_ok()
    );

    let initial_scan = isolated_cmd(&home)
        .args(["scan", "--format", "json"])
        .arg(&ws)
        .output();
    let Ok(scan_res) = initial_scan else {
        return;
    };
    assert_eq!(scan_res.status.code(), Some(1));
    let findings: Vec<serde_json::Value> =
        serde_json::from_slice(&scan_res.stdout).unwrap_or_default();
    assert_eq!(findings.len(), 1);
    let fp = findings
        .first()
        .and_then(|f| f.get("fingerprint"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();
    assert_eq!(fp.len(), 64);

    // Construct a valid `.uirapia-baseline.json` > 4 MiB + 1 KiB (4,195,328 bytes) and < 32 MiB.
    let padding_justification = "p".repeat(4 * 1024 * 1024 + 4096);
    let baseline_json = serde_json::json!({
        "entries": [
            {
                "fingerprint": fp,
                "rule_id": "UIRAPIA-PY-001",
                "status": "not_affected",
                "justification": "Suppressed in 4.1 MiB baseline consistency test"
            },
            {
                "fingerprint": "b".repeat(64),
                "rule_id": "UIRAPIA-PY-002",
                "status": "not_affected",
                "justification": padding_justification
            }
        ]
    });
    let baseline_path = ws.join(".uirapia-baseline.json");
    assert!(fs::write(&baseline_path, baseline_json.to_string()).is_ok());
    let bl_len = fs::metadata(&baseline_path).map_or(0, |m| m.len());
    assert!(
        bl_len > 4 * 1024 * 1024 + 1024,
        "expected baseline > 4 MiB + 1 KiB, got {bl_len}"
    );

    let scan_suppressed = isolated_cmd(&home).arg("scan").arg(&ws).output();
    assert!(scan_suppressed.is_ok_and(|o| {
        o.status.code() == Some(0) && String::from_utf8_lossy(&o.stderr).contains("1 suppressed")
    }));

    assert_lsp_suppresses_with_large_baseline(&home, &ws);
    assert_mcp_triage_updates_large_baseline(&home, &ws);

    let post_triage_scan = isolated_cmd(&home).arg("scan").arg(&ws).output();
    assert!(post_triage_scan.is_ok_and(|o| {
        o.status.code() == Some(0) && String::from_utf8_lossy(&o.stderr).contains("1 suppressed")
    }));
    assert!(!has_temp_artifacts(&ws));
}
