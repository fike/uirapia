// SPDX-License-Identifier: Apache-2.0

//! End-to-end tests for `uirapia completions <bash|zsh|fish|powershell|elvish>`.

use std::path::Path;
use std::process::Command;

fn uirapia_bin() -> &'static str {
    env!("CARGO_BIN_EXE_uirapia")
}

#[test]
fn completions_emits_all_five_shells_cleanly_to_stdout() {
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let out = Command::new(uirapia_bin())
            .args(["completions", shell])
            .output();
        assert!(out.is_ok(), "failed spawning completions for {shell}");
        let Ok(res) = out else {
            return;
        };
        assert_eq!(res.status.code(), Some(0), "non-zero exit for {shell}");
        assert_eq!(
            res.stderr.len(),
            0,
            "unexpected stderr for {shell}: {}",
            String::from_utf8_lossy(&res.stderr)
        );
        let stdout = String::from_utf8_lossy(&res.stdout);
        let fail_flag = if shell == "fish" {
            "-l fail-on"
        } else {
            "--fail-on"
        };
        assert!(
            stdout.contains("uirapia") && stdout.contains("scan") && stdout.contains(fail_flag),
            "incomplete script for {shell}: {stdout}"
        );
    }

    let dd_bash = Command::new(uirapia_bin())
        .args(["completions", "--", "bash"])
        .output();
    assert!(dd_bash.is_ok());
    if let Ok(res) = dd_bash {
        assert_eq!(res.status.code(), Some(0));
        assert_eq!(res.stderr.len(), 0);
        if Path::new("/bin/bash").is_file() {
            let child = Command::new("/bin/bash")
                .arg("-n")
                .stdin(std::process::Stdio::piped())
                .spawn();
            assert!(child.is_ok());
            if let Ok(mut proc) = child {
                if let Some(mut stdin) = proc.stdin.take() {
                    use std::io::Write as _;
                    let _ = stdin.write_all(&res.stdout);
                }
                let status = proc.wait();
                assert!(status.is_ok_and(|s| s.success()), "bash -n rejected output");
            }
        }
    }
}

#[test]
fn completions_help_and_error_exit_codes() {
    let top_help = Command::new(uirapia_bin()).arg("--help").output();
    assert!(top_help.is_ok());
    if let Ok(res) = top_help {
        assert_eq!(res.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&res.stdout).contains("completions <SHELL>"));
    }

    for args in [
        &["completions", "--help"][..],
        &["completions", "-h"][..],
        &["help", "completions"][..],
    ] {
        let out = Command::new(uirapia_bin()).args(args).output();
        assert!(out.is_ok());
        if let Ok(res) = out {
            assert_eq!(res.status.code(), Some(0));
            assert!(String::from_utf8_lossy(&res.stdout).contains("USAGE:"));
            assert_eq!(res.stderr.len(), 0);
        }
    }

    for bad in [
        &["completions"][..],
        &["completions", "tcsh"][..],
        &["completions", "bsh"][..],
        &["completions", "--bogus"][..],
        &["completions", "bash", "zsh"][..],
    ] {
        let out = Command::new(uirapia_bin()).args(bad).output();
        assert!(out.is_ok());
        if let Ok(res) = out {
            assert_eq!(res.status.code(), Some(2), "expected exit 2 for {bad:?}");
            assert_eq!(res.stdout.len(), 0, "expected empty stdout for {bad:?}");
            let stderr = String::from_utf8_lossy(&res.stderr);
            assert!(stderr.contains("uirapia error:"), "stderr: {stderr}");
            if bad == ["completions", "bsh"] {
                assert!(stderr.contains("did you mean"), "stderr: {stderr}");
            }
        }
    }
}
