// SPDX-License-Identifier: Apache-2.0

//! Black-box CLI integration tests for Issue `#243`: `UIRAPIA_PLUGIN_DIR` confinement,
//! `--timeout-secs` enforcement and stdout/stderr deadlock prevention, symlink & Unix mode
//! hardening, relative self-retrust without truncation, and full `Finding` sanitization.

use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;

fn uirapia_bin() -> &'static str {
    env!("CARGO_BIN_EXE_uirapia")
}

fn isolated_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(uirapia_bin());
    cmd.env("HOME", home)
        .env("NO_COLOR", "1")
        .env_remove("UIRAPIA_PLUGIN_DIR");
    cmd
}

#[test]
fn plugin_dir_rejects_relative_parent_and_empty_values_without_running_local_plugins() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    let marker = dir.path().join("executed.marker");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(ws.join("plugins")).is_ok());
    assert!(fs::create_dir_all(ws.join(".uirapia/plugins")).is_ok());

    // Place decoy plugins inside repo-local relative directories; none must ever execute.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for rel in ["plugins", ".uirapia/plugins"] {
            let decoy_dir = ws.join(rel);
            let decoy_bin = decoy_dir.join("uirapia-demo");
            let script = format!("#!/bin/sh\ntouch '{}'\nprintf '[]\\n'\n", marker.display());
            assert!(fs::write(&decoy_bin, script).is_ok());
            if let Ok(meta) = fs::metadata(&decoy_bin) {
                let mut perms = meta.permissions();
                perms.set_mode(0o700);
                let _ = fs::set_permissions(&decoy_bin, perms);
            }
            assert!(
                fs::write(
                    decoy_dir.join("plugins.toml"),
                    "[[plugin]]\nname = \"demo\"\nsha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n"
                )
                .is_ok()
            );
        }
    }

    for bad_env in ["plugins", ".uirapia/plugins", "../evil", ""] {
        let list_out = isolated_cmd(&home)
            .args(["plugin", "list"])
            .env("UIRAPIA_PLUGIN_DIR", bad_env)
            .current_dir(&ws)
            .output();
        assert!(list_out.is_ok());
        if let Ok(res) = list_out {
            assert!(
                !res.status.success(),
                "expected `plugin list` to fail for UIRAPIA_PLUGIN_DIR={bad_env:?}"
            );
            assert_eq!(res.stdout, [] as [u8; 0]);
        }

        let run_out = isolated_cmd(&home)
            .args(["plugin", "run", "demo"])
            .env("UIRAPIA_PLUGIN_DIR", bad_env)
            .current_dir(&ws)
            .output();
        assert!(run_out.is_ok());
        if let Ok(res) = run_out {
            assert!(
                !res.status.success(),
                "expected `plugin run` to fail for UIRAPIA_PLUGIN_DIR={bad_env:?}"
            );
            assert_eq!(res.stdout, [] as [u8; 0]);
        }
    }

    let empty_flag_out = isolated_cmd(&home)
        .args(["plugin", "list", "--plugin-dir", ""])
        .current_dir(&ws)
        .output();
    assert!(empty_flag_out.is_ok_and(|o| o.status.code() == Some(2) && o.stdout.is_empty()));
    assert!(!marker.exists(), "repo-local decoy plugin must not execute");
}

#[test]
fn plugin_run_timeout_zero_fails_closed_with_exit_two() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let pdir = dir.path().join("plugins");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&pdir).is_ok());

    let out = isolated_cmd(&home)
        .args(["plugin", "run", "demo", "--plugin-dir"])
        .arg(&pdir)
        .args(["--timeout-secs", "0"])
        .output();
    assert!(out.is_ok());
    if let Ok(res) = out {
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert_eq!(res.status.code(), Some(2), "stderr={stderr}");
        assert_eq!(res.stdout, [] as [u8; 0]);
        assert_ne!(stderr.trim(), "");
    }
}

#[cfg(unix)]
#[test]
fn plugin_run_kills_process_closing_stdout_early_while_holding_stderr_open() {
    use std::process::Stdio;
    use std::thread;
    use std::time::{Duration, Instant};

    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let pdir = dir.path().join("pdir");
    let staging = dir.path().join("staging");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&staging).is_ok());

    let script_path = staging.join("uirapia-sleeper");
    let script = "#!/bin/sh\ncat >/dev/null\nprintf '[]\\n'\nexec 1>&-\nsleep 10\n";
    assert!(fs::write(&script_path, script).is_ok());

    let trust_out = isolated_cmd(&home)
        .args(["plugin", "trust"])
        .arg(&script_path)
        .args(["--name", "sleeper", "--plugin-dir"])
        .arg(&pdir)
        .output();
    assert!(trust_out.is_ok_and(|o| o.status.success()));

    let child_res = isolated_cmd(&home)
        .args(["plugin", "run", "sleeper", "--plugin-dir"])
        .arg(&pdir)
        .args(["--timeout-secs", "1"])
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
            "uirapia plugin run hung when plugin closed stdout early and held stderr open"
        );
        assert!(output.is_ok_and(|o| {
            !o.status.success()
                && o.stdout.is_empty()
                && String::from_utf8_lossy(&o.stderr)
                    .to_ascii_lowercase()
                    .contains("timed out")
        }));
    }
}

#[cfg(unix)]
#[test]
fn plugin_enforces_strict_modes_and_rejects_world_writable_dir_or_binary() {
    use std::os::unix::fs::PermissionsExt;

    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let staging = dir.path().join("staging");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&staging).is_ok());

    let src_bin = staging.join("uirapia-demo");
    assert!(fs::write(&src_bin, "#!/bin/sh\ncat >/dev/null\nprintf '[]\\n'\n").is_ok());

    // 1. Fresh trust sets `0o700` on plugin binary and `0o600` on `plugins.toml`.
    let clean_pdir = dir.path().join("clean-pdir");
    let trust_ok = isolated_cmd(&home)
        .args(["plugin", "trust"])
        .arg(&src_bin)
        .args(["--name", "demo", "--plugin-dir"])
        .arg(&clean_pdir)
        .output();
    assert!(trust_ok.is_ok_and(|o| o.status.success()));
    let bin_mode =
        fs::metadata(clean_pdir.join("uirapia-demo")).map_or(0, |m| m.permissions().mode() & 0o777);
    let reg_mode =
        fs::metadata(clean_pdir.join("plugins.toml")).map_or(0, |m| m.permissions().mode() & 0o777);
    assert_eq!(bin_mode, 0o700, "expected 0o700 on installed plugin binary");
    assert_eq!(reg_mode, 0o600, "expected 0o600 on plugins.toml");

    // 2. Reject `0o777` binary on `run` and `0o777` `plugin_dir` on `list`/`trust`/`run`.
    if let Ok(meta) = fs::metadata(clean_pdir.join("uirapia-demo")) {
        let mut perms = meta.permissions();
        perms.set_mode(0o777);
        assert!(fs::set_permissions(clean_pdir.join("uirapia-demo"), perms).is_ok());
    }
    let run_writable_bin = isolated_cmd(&home)
        .args(["plugin", "run", "demo", "--plugin-dir"])
        .arg(&clean_pdir)
        .output();
    assert!(run_writable_bin.is_ok_and(|o| !o.status.success() && o.stdout.is_empty()));

    if let Ok(meta) = fs::metadata(&clean_pdir) {
        let mut perms = meta.permissions();
        perms.set_mode(0o777);
        assert!(fs::set_permissions(&clean_pdir, perms).is_ok());
    }
    let dir_cmds: &[&[&str]] = &[&["plugin", "list"], &["plugin", "run", "demo"]];
    for args in dir_cmds {
        let out = isolated_cmd(&home)
            .args(*args)
            .arg("--plugin-dir")
            .arg(&clean_pdir)
            .output();
        assert!(out.is_ok_and(|o| !o.status.success() && o.stdout.is_empty()));
    }
    let trust_writable_dir = isolated_cmd(&home)
        .args(["plugin", "trust"])
        .arg(&src_bin)
        .args(["--name", "other", "--plugin-dir"])
        .arg(&clean_pdir)
        .output();
    assert!(trust_writable_dir.is_ok_and(|o| !o.status.success() && o.stdout.is_empty()));
}

#[cfg(unix)]
#[test]
fn plugin_rejects_dangling_symlinks_at_registry_and_binary() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let staging = dir.path().join("staging");
    let outside = dir.path().join("outside");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&staging).is_ok());
    assert!(fs::create_dir_all(&outside).is_ok());

    let src_bin = staging.join("uirapia-demo");
    assert!(fs::write(&src_bin, "#!/bin/sh\ncat >/dev/null\nprintf '[]\\n'\n").is_ok());

    // 1. Dangling symlink at `plugins.toml`.
    let sym_reg_pdir = dir.path().join("sym-reg-pdir");
    assert!(fs::create_dir_all(&sym_reg_pdir).is_ok());
    assert!(fs::set_permissions(&sym_reg_pdir, fs::Permissions::from_mode(0o700)).is_ok());
    let missing_toml = outside.join("missing-plugins.toml");
    assert!(symlink(&missing_toml, sym_reg_pdir.join("plugins.toml")).is_ok());
    let reg_cmds: &[&[&str]] = &[&["plugin", "list"], &["plugin", "run", "demo"]];
    for sub_args in reg_cmds {
        let out = isolated_cmd(&home)
            .args(*sub_args)
            .arg("--plugin-dir")
            .arg(&sym_reg_pdir)
            .output();
        assert!(out.is_ok_and(|o| {
            !o.status.success()
                && o.stdout.is_empty()
                && String::from_utf8_lossy(&o.stderr)
                    .to_ascii_lowercase()
                    .contains("symlink")
        }));
    }
    let trust_sym_reg = isolated_cmd(&home)
        .args(["plugin", "trust"])
        .arg(&src_bin)
        .args(["--name", "demo", "--plugin-dir"])
        .arg(&sym_reg_pdir)
        .output();
    assert!(trust_sym_reg.is_ok_and(|o| {
        !o.status.success()
            && o.stdout.is_empty()
            && String::from_utf8_lossy(&o.stderr)
                .to_ascii_lowercase()
                .contains("symlink")
    }));
    assert!(
        fs::symlink_metadata(&missing_toml)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    );

    // 2. Dangling symlink at `uirapia-demo`.
    let sym_bin_pdir = dir.path().join("sym-bin-pdir");
    assert!(fs::create_dir_all(&sym_bin_pdir).is_ok());
    assert!(fs::set_permissions(&sym_bin_pdir, fs::Permissions::from_mode(0o700)).is_ok());
    let missing_bin = outside.join("missing-bin");
    assert!(symlink(&missing_bin, sym_bin_pdir.join("uirapia-demo")).is_ok());
    let trust_sym_bin = isolated_cmd(&home)
        .args(["plugin", "trust"])
        .arg(&src_bin)
        .args(["--name", "demo", "--plugin-dir"])
        .arg(&sym_bin_pdir)
        .output();
    assert!(trust_sym_bin.is_ok_and(|o| {
        !o.status.success()
            && o.stdout.is_empty()
            && String::from_utf8_lossy(&o.stderr)
                .to_ascii_lowercase()
                .contains("symlink")
    }));
    assert!(
        fs::symlink_metadata(&missing_bin).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    );
}

#[cfg(unix)]
#[test]
fn plugin_self_retrust_via_relative_binary_path_preserves_binary_and_runs_cleanly() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    let pdir = ws.join("rel-pdir");
    let staging = dir.path().join("staging");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());
    assert!(fs::create_dir_all(&staging).is_ok());

    let src_bin = staging.join("uirapia-demo");
    let script = "#!/bin/sh\ncat >/dev/null\nprintf '[]\\n'\n";
    assert!(fs::write(&src_bin, script).is_ok());

    let initial_trust = isolated_cmd(&home)
        .args(["plugin", "trust"])
        .arg(&src_bin)
        .args(["--name", "demo", "--plugin-dir"])
        .arg(&pdir)
        .current_dir(&ws)
        .output();
    assert!(initial_trust.is_ok_and(|o| o.status.success()));

    let installed = ws.join("rel-pdir/uirapia-demo");
    let orig_len = fs::metadata(&installed).map_or(0, |m| m.len());
    assert!(orig_len > 0);

    // Self-retrust `./rel-pdir/uirapia-demo` into absolute `--plugin-dir <ws>/rel-pdir` must not truncate.
    let self_retrust = isolated_cmd(&home)
        .args(["plugin", "trust", "./rel-pdir/uirapia-demo", "--plugin-dir"])
        .arg(&pdir)
        .current_dir(&ws)
        .output();
    assert!(self_retrust.is_ok_and(|o| o.status.success()));
    let after_len = fs::metadata(&installed).map_or(0, |m| m.len());
    assert_eq!(after_len, orig_len, "self-retrust truncated plugin binary");

    let verify_out = isolated_cmd(&home)
        .args(["plugin", "verify", "demo", "--plugin-dir"])
        .arg(&pdir)
        .current_dir(&ws)
        .output();
    assert!(verify_out.is_ok_and(|o| o.status.success()));

    let run_out = isolated_cmd(&home)
        .args(["plugin", "run", "demo", "--plugin-dir"])
        .arg(&pdir)
        .current_dir(&ws)
        .output();
    assert!(run_out.is_ok_and(|o| o.status.code() == Some(0)));
}

#[cfg(unix)]
#[test]
fn plugin_run_sanitizes_ansi_bidi_and_tokens_across_all_finding_fields() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let pdir = dir.path().join("pdir");
    let staging = dir.path().join("staging");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&staging).is_ok());

    let synth_tok = concat!("ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
    let finding_payload = serde_json::json!([{
        "rule_id": format!("ACME\x1b[31m-1-\u{202E}-{synth_tok}"),
        "engine": "iac",
        "severity": "high",
        "confidence": "high",
        "cwe": "CWE-78",
        "owasp": format!("A03\x1b[31m-\u{202E}-{synth_tok}"),
        "message": format!("Bad\x1b[31m-\u{202E}-{synth_tok}"),
        "remediation": format!("Fix\x1b[31m-\u{202E}-{synth_tok}"),
        "path": format!("src/\x1b[31m\u{202E}app-{synth_tok}.py"),
        "start": { "line": 4, "column": 2 },
        "snippet": format!("tok = '{synth_tok}'\x1b[31m\u{202E}"),
        "fingerprint": format!("{}\x1b[31m\u{202E}{synth_tok}", "a".repeat(32)),
        "legacy_fingerprint": format!("{}\x1b[31m\u{202E}{synth_tok}", "b".repeat(32)),
        "purl": format!("pkg:npm/demo@1.0.0\x1b[31m\u{202E}-{synth_tok}"),
        "vex_status": format!("affected\x1b[31m\u{202E}-{synth_tok}")
    }]);
    let payload_path = staging.join("findings.json");
    assert!(fs::write(&payload_path, finding_payload.to_string()).is_ok());

    let script_path = staging.join("uirapia-sanitizer");
    let script = format!(
        "#!/bin/sh\ncat >/dev/null\ncat '{}'\n",
        payload_path.display()
    );
    assert!(fs::write(&script_path, script).is_ok());

    let trust_out = isolated_cmd(&home)
        .args(["plugin", "trust"])
        .arg(&script_path)
        .args(["--name", "sanitizer", "--plugin-dir"])
        .arg(&pdir)
        .output();
    assert!(trust_out.is_ok_and(|o| o.status.success()));

    let run_out = isolated_cmd(&home)
        .args([
            "plugin",
            "run",
            "sanitizer",
            "--format",
            "json",
            "--fail-on",
            "info",
            "--plugin-dir",
        ])
        .arg(&pdir)
        .output();
    assert!(run_out.is_ok());
    let Ok(res) = run_out else {
        return;
    };
    assert_eq!(res.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&res.stdout);
    assert!(
        !stdout.contains(synth_tok),
        "raw token value leaked into plugin JSON output"
    );
    assert!(!stdout.contains('\x1b'), "ANSI escape leaked into output");
    assert!(
        !stdout.contains('\u{202E}'),
        "BiDi override leaked into output"
    );

    let parsed: Vec<serde_json::Value> = serde_json::from_slice(&res.stdout).unwrap_or_default();
    assert_eq!(parsed.len(), 1);
    if let Some(item) = parsed.first() {
        for field in [
            "rule_id",
            "path",
            "owasp",
            "fingerprint",
            "legacy_fingerprint",
            "purl",
            "vex_status",
            "message",
            "remediation",
            "snippet",
        ] {
            let val = item
                .get(field)
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            assert!(
                !val.is_empty(),
                "expected non-empty sanitized field `{field}`"
            );
            assert!(!val.contains(synth_tok), "raw token leaked in `{field}`");
            assert!(!val.contains('\x1b'), "ANSI leaked in `{field}`");
            assert!(!val.contains('\u{202E}'), "BiDi leaked in `{field}`");
        }
    }
}

#[cfg(unix)]
#[test]
fn plugin_run_sanitizes_attack_chains_secrets_and_escapes() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let pdir = dir.path().join("plugins");
    let staging = dir.path().join("staging");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&staging).is_ok());
    let tok = concat!("ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
    let payload = serde_json::json!([{
        "rule_id": "ACME-1",
        "engine": "iac",
        "severity": "high",
        "confidence": "high",
        "message": "ok",
        "path": "a.yaml",
        "start": { "line": 1, "column": 1 },
        "fingerprint": "a".repeat(64),
        "attack_chains": [{
            "attack_chain_id": format!("cid\x1b[31m\u{202E}-{tok}"),
            "pattern_id": format!("UIRAPIA-CHAIN-003\x1b[31m\u{202E}-{tok}"),
            "effective_priority": "critical",
            "role": "credential",
            "chain_steps": 2,
            "related_fingerprints": [format!("rfp\x1b[31m\u{202E}-{tok}"), "\x1b[31m\u{202E}"]
        }]
    }]);
    let data = staging.join("findings.json");
    let script = staging.join("uirapia-chaincli");
    assert!(fs::write(&data, payload.to_string()).is_ok());
    assert!(
        fs::write(
            &script,
            format!("#!/bin/sh\ncat >/dev/null\ncat '{}'\n", data.display())
        )
        .is_ok()
    );
    assert!(
        isolated_cmd(&home)
            .args(["plugin", "trust"])
            .arg(&script)
            .args(["--name", "chaincli", "--plugin-dir"])
            .arg(&pdir)
            .output()
            .is_ok_and(|o| o.status.success())
    );
    let Ok(out) = isolated_cmd(&home)
        .args([
            "plugin",
            "run",
            "chaincli",
            "--format",
            "json",
            "--fail-on",
            "info",
            "--plugin-dir",
        ])
        .arg(&pdir)
        .output()
    else {
        return;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains(tok) && !stdout.contains('\x1b') && !stdout.contains('\u{202E}'));
    let parsed: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout).unwrap_or_default();
    assert_eq!(
        parsed
            .first()
            .and_then(|v| v.pointer("/attack_chains/0/related_fingerprints"))
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(1)
    );
}

#[cfg(unix)]
#[test]
fn plugin_dir_flag_enforces_abs_no_parent_ancestor_symlink_and_child_env_isolation() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let real_parent = dir.path().join("real_parent");
    let link_parent = dir.path().join("link_parent");
    let pdir = dir.path().join("pdir");
    let staging = dir.path().join("staging");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(real_parent.join("plugins")).is_ok());
    assert!(fs::create_dir_all(&staging).is_ok());
    assert!(std::os::unix::fs::symlink(&real_parent, &link_parent).is_ok());

    for bad in ["./rel-pdir", "/tmp/../evil"] {
        let out = isolated_cmd(&home)
            .args(["plugin", "list", "--plugin-dir", bad])
            .output();
        assert!(out.is_ok_and(|o| o.status.code() == Some(2)), "bad={bad}");
    }
    let sym_anc = isolated_cmd(&home)
        .args(["plugin", "list", "--plugin-dir"])
        .arg(link_parent.join("plugins"))
        .output();
    assert!(sym_anc.is_ok_and(|o| o.status.code() == Some(2)));

    let script = staging.join("uirapia-envcheck");
    let body = concat!(
        "#!/bin/sh\n",
        "cat >/dev/null\n",
        "test \"$UIRAPIA_PLUGIN_PROTOCOL\" = \"v1\" || exit 3\n",
        "test \"$NO_COLOR\" = \"1\" || exit 4\n",
        "test -z \"${AWS_SECRET_ACCESS_KEY:-}\" || exit 5\n",
        "test -z \"${OPENAI_API_KEY:-}\" || exit 6\n",
        "printf '[]\\n'\n"
    );
    assert!(fs::write(&script, body).is_ok());
    assert!(
        isolated_cmd(&home)
            .args(["plugin", "trust"])
            .arg(&script)
            .args(["--name", "envcheck", "--plugin-dir"])
            .arg(&pdir)
            .output()
            .is_ok_and(|o| o.status.success())
    );
    let stripped = isolated_cmd(&home)
        .args(["plugin", "run", "envcheck", "--plugin-dir"])
        .arg(&pdir)
        .env("AWS_SECRET_ACCESS_KEY", "synth-aws")
        .env("OPENAI_API_KEY", "synth-openai")
        .output();
    assert!(stripped.is_ok_and(|o| o.status.code() == Some(0)));

    let opt_in_script = staging.join("uirapia-optin");
    let opt_in_body = concat!(
        "#!/bin/sh\n",
        "cat >/dev/null\n",
        "test \"$OPENAI_API_KEY\" = \"opt-in-val\" || exit 7\n",
        "test -z \"${AWS_SECRET_ACCESS_KEY:-}\" || exit 8\n",
        "printf '[]\\n'\n"
    );
    assert!(fs::write(&opt_in_script, opt_in_body).is_ok());
    assert!(
        isolated_cmd(&home)
            .args(["plugin", "trust"])
            .arg(&opt_in_script)
            .args(["--name", "optin", "--plugin-dir"])
            .arg(&pdir)
            .output()
            .is_ok_and(|o| o.status.success())
    );
    let forwarded = isolated_cmd(&home)
        .args(["plugin", "run", "optin", "--plugin-dir"])
        .arg(&pdir)
        .env("AWS_SECRET_ACCESS_KEY", "synth-aws")
        .env("OPENAI_API_KEY", "opt-in-val")
        .env("UIRAPIA_PLUGIN_PASS_ENV", "OPENAI_API_KEY")
        .output();
    assert!(forwarded.is_ok_and(|o| o.status.code() == Some(0)));
}
