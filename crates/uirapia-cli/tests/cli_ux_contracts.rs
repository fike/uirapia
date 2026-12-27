// SPDX-License-Identifier: Apache-2.0

//! Black-box CLI UX, stream-separation, exit-code, terminal-sanitization, `rules explain`/filter,
//! `init --force`, and subdirectory `[scan].exclude` integration contract tests (`#259`).

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;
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

fn build_ustar_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, data) in entries {
        let mut hdr = [0u8; 512];
        let name_bytes = name.as_bytes();
        let copy_len = name_bytes.len().min(100);
        if let (Some(dst), Some(src)) = (hdr.get_mut(..copy_len), name_bytes.get(..copy_len)) {
            dst.copy_from_slice(src);
        }
        if let Some(slot) = hdr.get_mut(100..108) {
            slot.copy_from_slice(b"0000644\0");
        }
        let size_str = format!("{:011o}\0", data.len());
        if let Some(slot) = hdr.get_mut(124..136) {
            slot.copy_from_slice(size_str.as_bytes());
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
        let sum_str = format!("{sum:06o}\0 ");
        if let Some(slot) = hdr.get_mut(148..156) {
            slot.copy_from_slice(sum_str.as_bytes());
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

fn write_sample_image(path: &Path, user: &str) {
    let layer = build_ustar_tar(&[("etc/os-release", b"ID=alpine\nVERSION_ID=3.18.0\n")]);
    let cfg = format!("{{\"config\":{{\"User\":\"{user}\",\"Cmd\":[\"/app\"]}}}}");
    let manifest = br#"[{"Config":"cfg.json","RepoTags":["demo:1.0"],"Layers":["l1.tar"]}]"#;
    let archive = build_ustar_tar(&[
        ("l1.tar", &layer),
        ("cfg.json", cfg.as_bytes()),
        ("manifest.json", manifest),
    ]);
    let _ = fs::write(path, archive);
}

#[test]
fn cli_supports_inline_flags_case_insensitive_formats_and_output_dash() {
    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();
    let home = root.join("home");
    let ws = root.join("ws");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());
    assert!(fs::write(ws.join("app.py"), "x = 1\n").is_ok());
    assert!(
        fs::write(
            ws.join("Cargo.lock"),
            "[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n"
        )
        .is_ok()
    );

    let scan_nested = root.join("nested/scan/out.json");
    let scan_out = isolated_cmd(&home)
        .args([
            "scan",
            "--format=JSON",
            "--git-history",
            "auto",
            "-o",
            scan_nested.to_string_lossy().as_ref(),
            ws.to_string_lossy().as_ref(),
        ])
        .output();
    assert!(scan_out.is_ok_and(|o| o.status.code() == Some(0) && o.stdout.is_empty()));
    assert!(scan_nested.is_file());

    let scan_dash = isolated_cmd(&home)
        .current_dir(&ws)
        .args(["scan", "-f=SARIF", "-o=-", "--git-history", "--", "."])
        .output();
    assert!(scan_dash.is_ok_and(|o| {
        let txt = String::from_utf8_lossy(&o.stdout);
        o.status.code() == Some(2) || (o.status.code() == Some(0) && txt.contains("2.1.0"))
    }));
    assert!(!ws.join("-").exists());

    let tar_path = root.join("app.tar");
    write_sample_image(&tar_path, "65532");
    let img_out = isolated_cmd(&home)
        .current_dir(&ws)
        .args([
            "image",
            "--format=JSON",
            "-o=-",
            tar_path.to_string_lossy().as_ref(),
        ])
        .output();
    assert!(img_out.is_ok_and(|o| o.status.code() == Some(0) && !o.stdout.is_empty()));
    assert!(!ws.join("-").exists());

    let sbom_nested = root.join("nested/sbom/bom.json");
    let sbom_out = isolated_cmd(&home)
        .args([
            "sbom",
            "--format=CycloneDX",
            "-o",
            sbom_nested.to_string_lossy().as_ref(),
            ws.to_string_lossy().as_ref(),
        ])
        .output();
    assert!(sbom_out.is_ok_and(|o| o.status.code() == Some(0)));
    assert!(sbom_nested.is_file());

    let merge_nested = root.join("nested/merge/m.sarif");
    let sarif_in = root.join("in.sarif");
    assert!(
        fs::write(
            &sarif_in,
            "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"T\"}},\"results\":[]}]}"
        )
        .is_ok()
    );
    let merge_out = isolated_cmd(&home)
        .args([
            "merge",
            &format!("-o={}", merge_nested.to_string_lossy()),
            sarif_in.to_string_lossy().as_ref(),
        ])
        .output();
    assert!(merge_out.is_ok_and(|o| o.status.code() == Some(0)));
    assert!(merge_nested.is_file());
}

#[test]
fn cli_rejects_flag_conflicts_bad_help_topics_and_late_baseline() {
    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();
    let home = root.join("home");
    assert!(fs::create_dir_all(&home).is_ok());
    let tar_path = root.join("app.tar");
    write_sample_image(&tar_path, "65532");

    let cases: Vec<Vec<String>> = vec![
        vec![
            "sbom".into(),
            ".".into(),
            "--image".into(),
            tar_path.to_string_lossy().into(),
        ],
        vec![
            "advisories".into(),
            "sync".into(),
            ".".into(),
            "--image".into(),
            tar_path.to_string_lossy().into(),
        ],
        vec!["sbom".into(), "--advisory-db".into(), "adv.json".into()],
        vec!["sbom".into(), "--baseline".into(), "bl.json".into()],
        vec![
            "scan".into(),
            "--baseline".into(),
            root.join("missing.json").to_string_lossy().into(),
            root.to_string_lossy().into(),
        ],
        vec!["advisories".into(), "help".into(), "bogus".into()],
        vec!["plugin".into(), "help".into(), "bogus".into()],
        vec!["rules".into(), "help".into(), "bogus".into()],
        vec!["help".into(), "advisories".into(), "bogus".into()],
        vec!["help".into(), "plugin".into(), "bogus".into()],
        vec!["help".into(), "rules".into(), "bogus".into()],
        vec!["init".into(), tar_path.to_string_lossy().into()],
    ];
    for args in cases {
        let out = isolated_cmd(&home).args(&args).output();
        assert!(
            out.as_ref()
                .is_ok_and(|o| o.status.code() == Some(2) && o.stdout.is_empty()),
            "expected exit 2 and empty stdout for {args:?}, got {out:?}"
        );
    }

    let missing_adv = root.join("missing-adv.json");
    let status_missing = isolated_cmd(&home)
        .args([
            "advisories",
            "status",
            "--advisory-db",
            missing_adv.to_string_lossy().as_ref(),
        ])
        .arg(root)
        .output();
    assert!(status_missing.is_ok_and(|o| o.status.code() == Some(2) && o.stdout.is_empty()));

    assert!(fs::write(root.join(".uirapia-advisories.json"), "{bad").is_ok());
    let status_corrupt = isolated_cmd(&home)
        .args(["advisories", "status", "--format=json"])
        .arg(root)
        .output();
    assert!(status_corrupt.is_ok_and(|o| o.status.code() == Some(2) && o.stdout.is_empty()));
}

#[cfg(unix)]
#[test]
fn plugin_stream_contracts_fail_on_config_format_guard_and_help_skip() {
    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();
    let home = root.join("home");
    let ws = root.join("ws");
    let pdir = root.join("pdir");
    let marker = root.join("executed.marker");
    assert!(fs::create_dir_all(&home).is_ok() && fs::create_dir_all(&ws).is_ok());
    let pdir_s = pdir.to_string_lossy().into_owned();

    let empty = isolated_cmd(&home)
        .args(["plugin", "list", "--plugin-dir", &pdir_s])
        .output();
    assert!(empty.is_ok_and(|o| {
        o.status.code() == Some(0)
            && o.stdout.is_empty()
            && String::from_utf8_lossy(&o.stderr).contains("No trusted plugins")
    }));

    let script = root.join("uirapia-demo");
    let body = format!(
        "#!/bin/sh\ntouch '{}'\ncat >/dev/null\nprintf '[{{\"rule_id\":\"P-1\",\"engine\":\"iac\",\"severity\":\"low\",\"confidence\":\"high\",\"cwe\":null,\"owasp\":null,\"message\":\"msg\",\"remediation\":null,\"path\":\"a.tf\",\"start\":{{\"line\":1,\"column\":1}},\"snippet\":null,\"fingerprint\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}]\\n'\n",
        marker.display()
    );
    assert!(fs::write(&script, body).is_ok());
    let trust = isolated_cmd(&home)
        .args([
            "plugin",
            "trust",
            &script.to_string_lossy(),
            "--description",
            "-h",
            "--plugin-dir",
            &pdir_s,
        ])
        .output();
    assert!(trust.is_ok_and(|o| o.status.code() == Some(0) && o.stdout.is_empty()));

    let verify = isolated_cmd(&home)
        .args(["plugin", "verify", "--plugin-dir", &pdir_s])
        .output();
    assert!(verify.is_ok_and(|o| {
        o.status.code() == Some(0)
            && String::from_utf8_lossy(&o.stdout).contains("ok   demo")
            && o.stderr.is_empty()
    }));

    for unsupported in ["cyclonedx", "openvex"] {
        let bad_fmt = isolated_cmd(&home)
            .args([
                "plugin",
                "run",
                "demo",
                &format!("--format={unsupported}"),
                "--plugin-dir",
                &pdir_s,
            ])
            .output();
        assert!(bad_fmt.is_ok_and(|o| o.status.code() == Some(2) && o.stdout.is_empty()));
    }

    let missing_bl = isolated_cmd(&home)
        .current_dir(&ws)
        .args([
            "plugin",
            "run",
            "demo",
            "--baseline",
            &root.join("missing-bl.json").to_string_lossy(),
            "--plugin-dir",
            &pdir_s,
        ])
        .output();
    assert!(missing_bl.is_ok_and(|o| o.status.code() == Some(2)));
    assert!(
        !marker.exists(),
        "plugin must not execute on invalid --baseline"
    );

    assert!(fs::write(ws.join("uirapia.toml"), "[scan]\nfail_on = \"low\"\n").is_ok());
    let run_out = isolated_cmd(&home)
        .current_dir(&ws)
        .args([
            "plugin",
            "run",
            "demo",
            "--format=JSON",
            "-o=-",
            "--plugin-dir",
            &pdir_s,
        ])
        .output();
    assert!(run_out.is_ok_and(|o| {
        o.status.code() == Some(1) && String::from_utf8_lossy(&o.stdout).contains("P-1")
    }));
    assert!(marker.exists() && !ws.join("-").exists());
}

#[test]
fn cli_terminal_sanitization_color_policy_and_rules_explain_work() {
    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();
    let home = root.join("home");
    let ws = root.join("ws");
    assert!(fs::create_dir_all(&home).is_ok() && fs::create_dir_all(&ws).is_ok());

    #[cfg(unix)]
    {
        let hostile_name = "bad\x1b[31m\x1b]8;;evil.example\x07\u{202E}.py";
        assert!(
            fs::write(
                ws.join(hostile_name),
                "import subprocess\nsubprocess.run(user_cmd, shell=True)\n"
            )
            .is_ok()
        );
        let plain = isolated_cmd(&home)
            .args(["scan", "--format=text", &ws.to_string_lossy()])
            .output();
        assert!(plain.is_ok_and(|o| {
            let stdout = String::from_utf8_lossy(&o.stdout);
            o.status.code() == Some(1)
                && stdout.contains("bad.py")
                && !stdout.contains('\x1b')
                && !stdout.contains('\u{202E}')
        }));

        let forced_color = Command::new(uirapia_bin())
            .env("HOME", &home)
            .env("NO_COLOR", "1")
            .args(["scan", "--color=always", &ws.to_string_lossy()])
            .output();
        assert!(forced_color.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("\x1b[")));

        let dumb = Command::new(uirapia_bin())
            .env("HOME", &home)
            .env("TERM", "DUMB")
            .args(["scan", &ws.to_string_lossy()])
            .output();
        assert!(dumb.is_ok_and(|o| !String::from_utf8_lossy(&o.stdout).contains('\x1b')));
    }

    let explain_json = isolated_cmd(&home)
        .args(["rules", "explain", "uirapia-py-001", "--format=JSON"])
        .output();
    assert!(explain_json.is_ok_and(|o| {
        let val: Value = serde_json::from_slice(&o.stdout).unwrap_or(Value::Null);
        o.status.code() == Some(0)
            && val.get("id").and_then(Value::as_str) == Some("UIRAPIA-PY-001")
    }));
    let explain_txt = isolated_cmd(&home)
        .args(["rules", "explain", "UIRAPIA-PY-001"])
        .output();
    assert!(explain_txt.is_ok_and(|o| {
        let txt = String::from_utf8_lossy(&o.stdout);
        o.status.code() == Some(0) && txt.contains("Rule:") && txt.contains("Remediation:")
    }));
    let explain_typo = isolated_cmd(&home)
        .args(["rules", "explain", "UIRAPIA-PY-000"])
        .output();
    assert!(explain_typo.is_ok_and(|o| {
        o.status.code() == Some(2) && String::from_utf8_lossy(&o.stderr).contains("did you mean")
    }));

    let filtered = isolated_cmd(&home)
        .args([
            "rules",
            "--engine=SAST",
            "--severity=high",
            "--language=py",
            "-f=json",
        ])
        .output();
    assert!(filtered.is_ok_and(|o| {
        let arr: Vec<Value> = serde_json::from_slice(&o.stdout).unwrap_or_default();
        o.status.code() == Some(0)
            && !arr.is_empty()
            && arr.iter().all(|r| {
                r.get("engine").and_then(Value::as_str) == Some("sast")
                    && r.get("severity").and_then(Value::as_str) == Some("high")
            })
    }));
}

#[test]
fn cli_init_idempotence_and_force_overwrite_work() {
    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();
    let home = root.join("home");
    let init_ws = root.join("init-ws");
    assert!(fs::create_dir_all(&home).is_ok());

    assert!(
        isolated_cmd(&home)
            .args(["init", "--agents", &init_ws.to_string_lossy()])
            .output()
            .is_ok_and(|o| o.status.code() == Some(0))
    );
    let cfg = init_ws.join("uirapia.toml");
    let skill = init_ws.join(".agents/skills/uirapia-scan-guard/SKILL.md");
    assert!(fs::write(&cfg, "# custom\n").is_ok());
    assert!(fs::write(&skill, "# custom skill\n").is_ok());

    let skipped = isolated_cmd(&home)
        .args(["init", "--agents", &init_ws.to_string_lossy()])
        .output();
    assert!(skipped.is_ok_and(|o| {
        let stderr = String::from_utf8_lossy(&o.stderr);
        o.status.code() == Some(0)
            && stderr.contains("skipped existing")
            && stderr.contains("--force")
    }));
    assert_eq!(fs::read_to_string(&cfg).ok().as_deref(), Some("# custom\n"));
    assert_eq!(
        fs::read_to_string(&skill).ok().as_deref(),
        Some("# custom skill\n")
    );

    assert!(
        isolated_cmd(&home)
            .args(["init", "--agents", "--force", &init_ws.to_string_lossy()])
            .output()
            .is_ok_and(|o| {
                o.status.code() == Some(0)
                    && String::from_utf8_lossy(&o.stderr).contains("overwritten")
            })
    );
    assert_ne!(fs::read_to_string(&cfg).ok().as_deref(), Some("# custom\n"));
    assert_ne!(
        fs::read_to_string(&skill).ok().as_deref(),
        Some("# custom skill\n")
    );
}

#[test]
fn subdir_exclude_rebasing_and_windows_backslashes_match_across_scan_and_advisories() {
    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();
    let home = root.join("home");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(root.join("apps/api/gen")).is_ok());
    assert!(
        fs::write(
            root.join("uirapia.toml"),
            "[scan]\nexclude = [\"apps\\\\api\\\\gen\", \"api\"]\n"
        )
        .is_ok()
    );
    assert!(
        fs::write(
            root.join("apps/api/main.py"),
            "import subprocess\nsubprocess.run(user_cmd, shell=True)\n"
        )
        .is_ok()
    );
    assert!(
        fs::write(
            root.join("apps/api/gen/ignored.py"),
            "import subprocess\nsubprocess.run(user_cmd, shell=True)\n"
        )
        .is_ok()
    );
    assert!(
        fs::write(
            root.join("apps/api/gen/Cargo.lock"),
            "[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n"
        )
        .is_ok()
    );

    let apps_scan = isolated_cmd(&home)
        .args([
            "scan",
            "--format=json",
            root.join("apps").to_string_lossy().as_ref(),
        ])
        .output();
    assert!(apps_scan.is_ok_and(|o| {
        let stdout = String::from_utf8_lossy(&o.stdout);
        o.status.code() == Some(1) && stdout.contains("main.py") && !stdout.contains("ignored.py")
    }));

    let apps_status = isolated_cmd(&home)
        .args([
            "advisories",
            "status",
            "--format=json",
            root.join("apps").to_string_lossy().as_ref(),
        ])
        .output();
    assert!(apps_status.is_ok_and(|o| {
        let val: Value = serde_json::from_slice(&o.stdout).unwrap_or(Value::Null);
        o.status.code() == Some(0)
            && val.get("workspace_lockfiles_count").and_then(Value::as_u64) == Some(0)
    }));

    let gen_scan = isolated_cmd(&home)
        .args([
            "scan",
            "--format=json",
            root.join("apps/api/gen").to_string_lossy().as_ref(),
        ])
        .output();
    assert!(gen_scan.is_ok_and(|o| {
        let stdout = String::from_utf8_lossy(&o.stdout);
        o.status.code() == Some(1) && stdout.contains("ignored.py")
    }));
}

#[test]
fn cli_rules_explain_attack_chains_stale_advisories_text_and_stderr_sanitization() {
    let Ok(tmp) = TempDir::new() else { return };
    let root = tmp.path();
    let home = root.join("home");
    assert!(fs::create_dir_all(&home).is_ok());

    for id in [
        "UIRAPIA-CHAIN-001",
        "UIRAPIA-CHAIN-002",
        "UIRAPIA-CHAIN-003",
        "UIRAPIA-CHAIN-004",
        "UIRAPIA-CHAIN-005",
    ] {
        let out = isolated_cmd(&home)
            .args(["rules", "explain", id, "--format=json"])
            .output();
        assert!(out.is_ok_and(|o| {
            let val: Value = serde_json::from_slice(&o.stdout).unwrap_or(Value::Null);
            o.status.code() == Some(0) && val.get("id").and_then(Value::as_str) == Some(id)
        }));
    }
    let text_explain = isolated_cmd(&home)
        .args(["rules", "explain", "UIRAPIA-CHAIN-001"])
        .output();
    assert!(text_explain.is_ok_and(|o| {
        let txt = String::from_utf8_lossy(&o.stdout);
        o.status.code() == Some(0) && txt.contains("Rule:        UIRAPIA-CHAIN-001")
    }));
    let chain_typo = isolated_cmd(&home)
        .args(["rules", "explain", "UIRAPIA-CHAIN-009"])
        .output();
    assert!(chain_typo.is_ok_and(|o| {
        let err = String::from_utf8_lossy(&o.stderr);
        o.status.code() == Some(2) && err.contains("did you mean `UIRAPIA-CHAIN-001`?")
    }));

    assert!(
        fs::write(
            root.join("Cargo.lock"),
            "[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n"
        )
        .is_ok()
    );
    let cache = root.join(".uirapia-advisories.json");
    assert!(fs::write(&cache, "[]").is_ok());
    if let Ok(file) = fs::OpenOptions::new().write(true).open(&cache) {
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(200 * 3600);
        let _ = file.set_modified(old);
    }
    let stale = isolated_cmd(&home)
        .args(["advisories", "status"])
        .arg(root)
        .output();
    assert!(stale.is_ok_and(|o| {
        let txt = String::from_utf8_lossy(&o.stdout);
        o.status.code() == Some(0)
            && txt.contains("stale (0 cached record(s), 200h old > 168h limit)")
            && !txt.contains("SSVC Vulnrichment")
            && txt.contains("Vulnrichment SSVC:")
            && txt.contains("Sync recommended: true (run 'uirapia advisories sync ")
    }));

    let bad_path = "missing-\x1b[31m\u{202E}file";
    for args in [
        vec!["scan", bad_path],
        vec!["advisories", "status", bad_path],
    ] {
        let out = isolated_cmd(&home).args(&args).output();
        assert!(out.is_ok_and(|o| {
            let err = String::from_utf8_lossy(&o.stderr);
            o.status.code() == Some(2)
                && o.stdout.is_empty()
                && !err.contains('\x1b')
                && !err.contains('\u{202E}')
        }));
    }
}

#[test]
fn cli_sbom_supports_vex_and_ignore_vendor_vex_end_to_end() {
    let Ok(tmp) = TempDir::new() else { return };
    let root = tmp.path();
    let home = root.join("home");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(
        fs::write(
            root.join("Cargo.lock"),
            "[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n"
        )
        .is_ok()
    );
    assert!(fs::create_dir_all(root.join("src")).is_ok());
    assert!(
        fs::write(
            root.join("src/lib.rs"),
            "use openssl::ssl::SslConnector;\npub fn f() {}\n"
        )
        .is_ok()
    );
    let vendor_vex = root.join("vendor.openvex.json");
    assert!(
        fs::write(
            &vendor_vex,
            r#"{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://vendor.example/vex/1","author":"vendor","timestamp":"2026-01-01T00:00:00Z","version":1,"statements":[{"vulnerability":{"name":"CVE-2023-2650"},"products":[{"@id":"pkg:cargo/openssl@0.10.50"}],"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}]}"#
        )
        .is_ok()
    );
    let root_s = root.to_string_lossy();
    let vex_s = vendor_vex.to_string_lossy();

    let reject_bare = isolated_cmd(&home)
        .args(["sbom", root_s.as_ref(), "--vex", vex_s.as_ref()])
        .output();
    assert!(reject_bare.is_ok_and(|o| o.status.code() == Some(2) && o.stdout.is_empty()));

    let with_vex = isolated_cmd(&home)
        .args([
            "sbom",
            root_s.as_ref(),
            "--with-vex",
            "--vex",
            vex_s.as_ref(),
        ])
        .output();
    assert!(with_vex.is_ok_and(|o| {
        o.status.code() == Some(0)
            && String::from_utf8_lossy(&o.stdout).contains("\"state\": \"not_affected\"")
    }));

    let ignored = isolated_cmd(&home)
        .args([
            "sbom",
            root_s.as_ref(),
            "--with-vex",
            "--vex",
            vex_s.as_ref(),
            "--ignore-vendor-vex",
        ])
        .output();
    assert!(ignored.is_ok_and(|o| {
        o.status.code() == Some(0)
            && !String::from_utf8_lossy(&o.stdout).contains("\"state\": \"not_affected\"")
    }));
}
