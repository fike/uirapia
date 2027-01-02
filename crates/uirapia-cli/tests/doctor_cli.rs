// SPDX-License-Identifier: Apache-2.0

//! End-to-end integration tests for `uirapia doctor`.

use std::fs;
use std::process::Command;

use tempfile::TempDir;

fn uirapia_bin() -> &'static str {
    env!("CARGO_BIN_EXE_uirapia")
}

#[test]
fn doctor_reports_healthy_workspace_in_text_and_json() {
    let Ok(ws) = TempDir::new() else {
        return;
    };
    let Ok(pdir) = TempDir::new() else {
        return;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert!(fs::set_permissions(pdir.path(), fs::Permissions::from_mode(0o700)).is_ok());
    }

    let out_json = Command::new(uirapia_bin())
        .args(["doctor", "--format", "json", "--plugin-dir"])
        .arg(pdir.path())
        .arg(ws.path())
        .output();
    assert!(out_json.is_ok());
    if let Ok(res) = out_json {
        assert_eq!(
            res.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        let stdout = String::from_utf8_lossy(&res.stdout);
        let parsed: serde_json::Value =
            serde_json::from_str(&stdout).unwrap_or(serde_json::Value::Null);
        assert_eq!(
            parsed
                .get("overall_status")
                .and_then(serde_json::Value::as_str),
            Some("ok"),
            "{stdout}"
        );
        assert_eq!(
            parsed
                .get("checks")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(5),
            "{stdout}"
        );
        assert!(String::from_utf8_lossy(&res.stderr).contains("uirapia doctor:"));
    }

    let out_file = ws.path().join("doctor.txt");
    let out_text = Command::new(uirapia_bin())
        .args(["doctor", "--plugin-dir"])
        .arg(pdir.path())
        .arg("-o")
        .arg(&out_file)
        .arg("--")
        .arg(ws.path())
        .output();
    assert!(out_text.is_ok());
    if let Ok(res) = out_text {
        assert_eq!(res.status.code(), Some(0));
        assert_eq!(res.stdout.len(), 0);
        let written = fs::read_to_string(&out_file).unwrap_or_default();
        assert!(written.contains("[OK]"), "{written}");
        assert!(written.contains("config"), "{written}");
    }
}

#[test]
fn doctor_handles_warnings_strict_and_config_or_cache_errors() {
    let Ok(ws) = TempDir::new() else {
        return;
    };
    let Ok(pdir) = TempDir::new() else {
        return;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert!(fs::set_permissions(pdir.path(), fs::Permissions::from_mode(0o700)).is_ok());
    }
    assert!(fs::write(ws.path().join("Cargo.lock"), "version = 3\n").is_ok());

    let out_warn = Command::new(uirapia_bin())
        .args(["doctor", "--plugin-dir"])
        .arg(pdir.path())
        .arg(ws.path())
        .output();
    assert!(out_warn.is_ok());
    if let Ok(res) = out_warn {
        assert_eq!(res.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&res.stdout).contains("[WARN]"));
    }

    let out_strict = Command::new(uirapia_bin())
        .args(["doctor", "--strict", "--plugin-dir"])
        .arg(pdir.path())
        .arg(ws.path())
        .output();
    assert!(out_strict.is_ok());
    if let Ok(res) = out_strict {
        assert_eq!(res.status.code(), Some(1));
    }

    // Corrupt advisory cache and missing explicit --advisory-db -> exit 1
    assert!(fs::write(ws.path().join(".uirapia-advisories.json"), "{bad").is_ok());
    let out_bad_cache = Command::new(uirapia_bin())
        .args(["doctor", "--plugin-dir"])
        .arg(pdir.path())
        .arg(ws.path())
        .output();
    assert!(out_bad_cache.is_ok());
    if let Ok(res) = out_bad_cache {
        assert_eq!(res.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&res.stdout).contains("advisories"));
    }

    let out_missing_db = Command::new(uirapia_bin())
        .args(["doctor", "--plugin-dir"])
        .arg(pdir.path())
        .arg("--advisory-db")
        .arg(ws.path().join("absent.json"))
        .arg(ws.path())
        .output();
    assert!(out_missing_db.is_ok());
    if let Ok(res) = out_missing_db {
        assert_eq!(res.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&res.stdout).contains("explicit --advisory-db"));
    }

    // Corrupt uirapia.toml -> exit 1
    assert!(fs::write(ws.path().join("uirapia.toml"), "bogus_key = 1\n").is_ok());
    let out_bad_cfg = Command::new(uirapia_bin())
        .args(["doctor", "--plugin-dir"])
        .arg(pdir.path())
        .arg(ws.path())
        .output();
    assert!(out_bad_cfg.is_ok());
    if let Ok(res) = out_bad_cfg {
        assert_eq!(res.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&res.stdout).contains("[ERROR] config"));
    }
}

#[test]
fn doctor_detects_git_always_tampered_plugin_and_failed_git() {
    let Ok(ws) = TempDir::new() else {
        return;
    };
    let Ok(pdir) = TempDir::new() else {
        return;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert!(fs::set_permissions(pdir.path(), fs::Permissions::from_mode(0o700)).is_ok());
    }
    // `git_history = "always"` without `.git` warns.
    assert!(
        fs::write(
            ws.path().join("uirapia.toml"),
            "[scan]\ngit_history = \"always\"\n"
        )
        .is_ok()
    );
    let out_git_always = Command::new(uirapia_bin())
        .args(["doctor", "--plugin-dir"])
        .arg(pdir.path())
        .arg(ws.path())
        .output();
    assert!(out_git_always.is_ok());
    if let Ok(res) = out_git_always {
        assert_eq!(res.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&res.stdout).contains("[WARN] git"));
    }

    // Tampered trusted plugin binary -> exit 1 with `[ERROR] plugins`
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let src_bin = ws.path().join("uirapia-tamper");
        assert!(fs::write(&src_bin, "#!/bin/sh\necho ok\n").is_ok());
        assert!(fs::set_permissions(&src_bin, fs::Permissions::from_mode(0o700)).is_ok());
        let trust_out = Command::new(uirapia_bin())
            .args(["plugin", "trust"])
            .arg(&src_bin)
            .arg("--plugin-dir")
            .arg(pdir.path())
            .output();
        assert!(trust_out.is_ok_and(|r| r.status.success()));
        let installed = pdir.path().join("uirapia-tamper");
        assert!(fs::write(&installed, "#!/bin/sh\necho hacked\n").is_ok());
        assert!(fs::set_permissions(&installed, fs::Permissions::from_mode(0o700)).is_ok());
        let out_tamper = Command::new(uirapia_bin())
            .args(["doctor", "--plugin-dir"])
            .arg(pdir.path())
            .arg(ws.path())
            .output();
        assert!(out_tamper.is_ok());
        if let Ok(res) = out_tamper {
            assert_eq!(res.status.code(), Some(1));
            assert!(String::from_utf8_lossy(&res.stdout).contains("[ERROR] plugins"));
        }

        // Non-zero `git --version` exit -> `[WARN] git`
        let Ok(fake_bin) = TempDir::new() else {
            return;
        };
        let fake_git = fake_bin.path().join("git");
        assert!(fs::write(&fake_git, "#!/bin/sh\nexit 1\n").is_ok());
        assert!(fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o700)).is_ok());
        let out_bad_git = Command::new(uirapia_bin())
            .env("PATH", fake_bin.path())
            .args(["doctor", "--plugin-dir"])
            .arg(pdir.path())
            .arg(ws.path())
            .output();
        assert!(out_bad_git.is_ok());
        if let Ok(res) = out_bad_git {
            assert!(
                String::from_utf8_lossy(&res.stdout).contains("git binary not available"),
                "{}",
                String::from_utf8_lossy(&res.stdout)
            );
        }
    }
}

#[test]
fn doctor_handles_invalid_plugin_dir_help_and_usage_errors() {
    let Ok(ws) = TempDir::new() else {
        return;
    };
    let out_rel_plugin = Command::new(uirapia_bin())
        .args(["doctor", "--plugin-dir", "relative/dir"])
        .arg(ws.path())
        .output();
    assert!(out_rel_plugin.is_ok());
    if let Ok(res) = out_rel_plugin {
        assert_eq!(res.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&res.stdout).contains("[ERROR] plugins"));
    }

    for help_args in [&["doctor", "--help"][..], &["help", "doctor"][..]] {
        let out = Command::new(uirapia_bin()).args(help_args).output();
        assert!(out.is_ok());
        if let Ok(res) = out {
            assert_eq!(res.status.code(), Some(0));
            assert!(String::from_utf8_lossy(&res.stdout).contains("USAGE:"));
            assert_eq!(res.stderr.len(), 0);
        }
    }

    let file_target = ws.path().join("plain.txt");
    assert!(fs::write(&file_target, "x").is_ok());
    for bad in [
        vec!["doctor".to_string(), "--bogus".to_string()],
        vec![
            "doctor".to_string(),
            file_target.to_string_lossy().to_string(),
        ],
        vec![
            "doctor".to_string(),
            ws.path().join("missing-dir").to_string_lossy().to_string(),
        ],
    ] {
        let out = Command::new(uirapia_bin()).args(&bad).output();
        assert!(out.is_ok());
        if let Ok(res) = out {
            assert_eq!(res.status.code(), Some(2), "expected exit 2 for {bad:?}");
            assert_eq!(res.stdout.len(), 0);
            assert!(String::from_utf8_lossy(&res.stderr).contains("uirapia error:"));
        }
    }
}
