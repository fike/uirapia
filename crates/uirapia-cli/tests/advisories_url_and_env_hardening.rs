// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Black-box CLI acceptance tests for sync URL credential redaction and non-UTF-8 `GOPRIVATE`
//! fail-closed handling (`#531`, `Refs #509`).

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
        .env_remove("GOPRIVATE");
    cmd
}

#[cfg(unix)]
#[test]
fn advisories_sync_respect_goprivate_fails_closed_on_non_utf8_bytes() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());
    assert!(
        fs::write(
            ws.join("go.mod"),
            "module example.org/app\n\nrequire golang.org/x/crypto v0.25.0\n"
        )
        .is_ok()
    );

    let bad_goprivate = OsStr::from_bytes(b"github.com/acme/\xff");
    let out = isolated_cmd(&home)
        .args(["advisories", "sync"])
        .arg(&ws)
        .args(["--dry-run", "--respect-goprivate"])
        .env("GOPRIVATE", bad_goprivate)
        .output();
    assert!(out.is_ok());
    if let Ok(res) = out {
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert_eq!(
            res.status.code(),
            Some(2),
            "expected exit 2 on non-UTF-8 GOPRIVATE, got {:?}, stderr={stderr}",
            res.status.code()
        );
        assert_eq!(res.stdout.len(), 0);
        assert!(stderr.contains("GOPRIVATE"), "unexpected stderr: {stderr}");
    }
}

#[test]
fn advisories_sync_rejects_userinfo_url_without_leaking_credentials_on_stderr() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());
    assert!(
        fs::write(
            ws.join("Cargo.lock"),
            "[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
        )
        .is_ok()
    );

    let marker_a = concat!("demo", "-user");
    let marker_b = concat!("demo", "-token");
    let url_with_userinfo = format!("https://{marker_a}:{marker_b}@127.0.0.1:9/v1");

    for extra_args in [&[][..], &["--dry-run"][..]] {
        let out = isolated_cmd(&home)
            .args(["advisories", "sync"])
            .arg(&ws)
            .args(["--api-url", &url_with_userinfo])
            .args(extra_args)
            .output();
        assert!(out.is_ok(), "command invocation failed");
        if let Ok(res) = out {
            let stderr = String::from_utf8_lossy(&res.stderr);
            assert_eq!(
                res.status.code(),
                Some(2),
                "expected exit code 2 for rejected authority"
            );
            assert!(res.stdout.is_empty(), "expected empty stdout on exit 2");
            assert!(
                stderr.contains("[REDACTED]@"),
                "expected redacted authority placeholder in diagnostic"
            );
            assert!(
                !stderr.contains(marker_a) && !stderr.contains(marker_b),
                "diagnostic retained embedded authority component"
            );
        }
    }
}
