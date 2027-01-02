// SPDX-License-Identifier: Apache-2.0

//! End-to-end integration tests for `uirapia.toml` `[rules]` policy overrides (`#474`).

use std::fs;
use std::process::Command;

use tempfile::TempDir;

fn uirapia_bin() -> &'static str {
    env!("CARGO_BIN_EXE_uirapia")
}

#[test]
fn rules_disable_severity_override_and_path_overrides_work_end_to_end() {
    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();
    assert!(fs::create_dir_all(root.join("src")).is_ok());
    assert!(fs::create_dir_all(root.join("tests/unit")).is_ok());

    let vuln_py = "import subprocess\nsubprocess.run(cmd, shell=True)\n";
    assert!(fs::write(root.join("src/app.py"), vuln_py).is_ok());
    assert!(fs::write(root.join("tests/unit/test_app.py"), vuln_py).is_ok());

    // 1. Global disable -> exit 0 + explicit stderr audit count
    assert!(
        fs::write(
            root.join("uirapia.toml"),
            "[rules]\ndisable = [\"UIRAPIA-PY-001\"]\n"
        )
        .is_ok()
    );
    let out_dis = Command::new(uirapia_bin())
        .args(["scan", "--fail-on", "low"])
        .arg(root)
        .output();
    assert!(out_dis.is_ok());
    if let Ok(res) = out_dis {
        assert_eq!(res.status.code(), Some(0));
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            stderr.contains(
                "uirapia policy: disabled 2 finding(s), overrode severity on 0 finding(s)"
            ),
            "{stderr}"
        );
    }

    // 2. Global severity_override downgrade high -> low -> exit 0 on --fail-on high, JSON reflects low
    assert!(
        fs::write(
            root.join("uirapia.toml"),
            "[rules]\nseverity_override = { UIRAPIA-PY-001 = \"low\" }\n"
        )
        .is_ok()
    );
    let out_down = Command::new(uirapia_bin())
        .args(["scan", "--format", "json", "--fail-on", "high"])
        .arg(root)
        .output();
    assert!(out_down.is_ok());
    if let Ok(res) = out_down {
        assert_eq!(res.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&res.stdout);
        assert!(stdout.contains("\"severity\": \"low\""), "{stdout}");
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            stderr.contains("overrode severity on 2 finding(s)"),
            "{stderr}"
        );
    }

    // 3. Upgrade high -> critical -> blocks --fail-on critical (exit 1)
    assert!(
        fs::write(
            root.join("uirapia.toml"),
            "[rules]\nseverity_override = { UIRAPIA-PY-001 = \"critical\" }\n"
        )
        .is_ok()
    );
    let out_up = Command::new(uirapia_bin())
        .args(["scan", "--fail-on", "critical"])
        .arg(root)
        .output();
    assert!(out_up.is_ok());
    if let Ok(res) = out_up {
        assert_eq!(res.status.code(), Some(1));
    }

    // 4. Path-scoped override disables only tests/** while src/ remains blocking (exit 1)
    assert!(
        fs::write(
            root.join("uirapia.toml"),
            "[[rules.overrides]]\npaths = [\"tests/**\"]\ndisable = [\"UIRAPIA-PY-001\"]\n"
        )
        .is_ok()
    );
    let out_scoped = Command::new(uirapia_bin())
        .args(["scan", "--format", "json", "--fail-on", "high"])
        .arg(root)
        .output();
    assert!(out_scoped.is_ok());
    if let Ok(res) = out_scoped {
        assert_eq!(res.status.code(), Some(1));
        let stdout = String::from_utf8_lossy(&res.stdout);
        assert!(stdout.contains("src/app.py"), "{stdout}");
        assert!(!stdout.contains("tests/unit/test_app.py"), "{stdout}");
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(stderr.contains("disabled 1 finding(s)"), "{stderr}");
    }
}

#[test]
fn rules_policy_fails_closed_on_unknown_ids_critical_secrets_and_bad_paths() {
    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();
    assert!(fs::write(root.join("a.py"), "x = 1\n").is_ok());

    for (cfg, expected) in [
        (
            "[rules]\ndisable = [\"UIRAPIA-PY-01\"]\n",
            "did you mean `UIRAPIA-PY-001`",
        ),
        (
            "[rules]\nseverity_override = { UIRAPIA-NOPE-999 = \"low\" }\n",
            "unknown rule ID",
        ),
        (
            "[rules]\ndisable = [\"UIRAPIA-SEC-001\"]\n",
            "allow_disable_critical_secrets",
        ),
        (
            "[[rules.overrides]]\npaths = [\"../escape\"]\ndisable = [\"UIRAPIA-PY-001\"]\n",
            "parent traversal",
        ),
        ("[[rules.overrides]]\npaths = [\"tests\"]\n", "must specify"),
        ("[rules]\nunknown_key = true\n", "unknown field"),
    ] {
        assert!(fs::write(root.join("uirapia.toml"), cfg).is_ok());
        let out = Command::new(uirapia_bin())
            .args(["scan"])
            .arg(root)
            .output();
        assert!(out.is_ok());
        if let Ok(res) = out {
            assert_eq!(res.status.code(), Some(2), "cfg: {cfg}");
            assert_eq!(res.stdout.len(), 0, "cfg: {cfg}");
            let stderr = String::from_utf8_lossy(&res.stderr);
            assert!(stderr.contains(expected), "cfg: {cfg}, stderr: {stderr}");
        }
    }

    // Explicit opt-in allows disabling UIRAPIA-SEC-001 cleanly
    assert!(
        fs::write(
            root.join("uirapia.toml"),
            "[rules]\nallow_disable_critical_secrets = true\ndisable = [\"UIRAPIA-SEC-001\"]\n"
        )
        .is_ok()
    );
    let out_opt_in = Command::new(uirapia_bin())
        .args(["scan"])
        .arg(root)
        .output();
    assert!(out_opt_in.is_ok());
    if let Ok(res) = out_opt_in {
        assert_eq!(res.status.code(), Some(0));
        assert!(
            !String::from_utf8_lossy(&res.stderr).contains("uirapia policy:"),
            "unexpected policy line when 0 findings matched: {}",
            String::from_utf8_lossy(&res.stderr)
        );
    }
}
