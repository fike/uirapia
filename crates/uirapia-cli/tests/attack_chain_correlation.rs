// SPDX-License-Identifier: Apache-2.0

//! End-to-end CLI, SARIF, `uirapia.toml`, baseline, `uirapia image`, and `uirapia mcp`
//! integration tests for deterministic multi-domain attack-chain correlation (`ADR 0018`).

#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

fn uirapia_bin() -> &'static str {
    env!("CARGO_BIN_EXE_uirapia")
}

fn create_multi_domain_workspace() -> Option<TempDir> {
    let dir = TempDir::new().ok()?;
    let root = dir.path();
    fs::create_dir_all(root.join("k8s")).ok()?;
    fs::create_dir_all(root.join("services/isolated")).ok()?;
    fs::write(
        root.join("k8s/deploy.yaml"),
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: nginx:1.25\n          securityContext:\n            runAsNonRoot: false\n",
    )
    .ok()?;
    fs::write(
        root.join("app.rb"),
        "def render_name(name)\n  name.html_safe\nend\n",
    )
    .ok()?;
    fs::write(
        root.join(".mcp.json"),
        r#"{"mcpServers":{"demo":{"command":"npx","args":["-y","unpinned-mcp@latest"]}}}"#,
    )
    .ok()?;
    fs::write(
        root.join("services/isolated/hash.go"),
        "package iso\nimport \"crypto/md5\"\nfunc h(b []byte) [16]byte { return md5.Sum(b) }\n",
    )
    .ok()?;
    Some(dir)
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
        let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let cksum_str = format!("{cksum:06o}\0 ");
        if let Some(slot) = hdr.get_mut(148..156) {
            slot.copy_from_slice(cksum_str.as_bytes());
        }
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.extend_from_slice(&vec![0u8; 512 - rem]);
        }
    }
    out.extend_from_slice(&vec![0u8; 1024]);
    out
}

fn call_mcp_scan(root: &Path, args: &Value) -> Option<Value> {
    let mut child = Command::new(uirapia_bin())
        .arg("mcp")
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}});
        let call = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"uirapia_scan","arguments":args}});
        let _ = writeln!(stdin, "{init}");
        let _ = writeln!(stdin, "{call}");
    }
    let out = child.wait_with_output().ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout.lines().nth(1)?;
    let resp: Value = serde_json::from_str(line).ok()?;
    let text = resp.pointer("/result/content/0/text")?.as_str()?;
    serde_json::from_str(text).ok()
}

#[test]
fn cli_scan_emits_chains_in_text_json_sarif_and_supports_opt_out() {
    let Some(dir) = create_multi_domain_workspace() else {
        return;
    };
    let root = dir.path();

    // Text output with chains enabled.
    let text_out = Command::new(uirapia_bin())
        .args(["scan", "--fail-on", "medium"])
        .arg(root)
        .env("NO_COLOR", "1")
        .output();
    assert!(text_out.is_ok());
    if let Ok(out) = text_out {
        assert_eq!(out.status.code(), Some(1));
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stdout.contains("Attack Chains Detected"),
            "stdout: {stdout}"
        );
        assert!(stdout.contains("UIRAPIA-CHAIN-001"), "stdout: {stdout}");
        assert!(stdout.contains("UIRAPIA-CHAIN-002"), "stdout: {stdout}");
        assert!(stderr.contains("attack chain(s)"), "stderr: {stderr}");
    }

    // JSON output preserves isolated finding without escalation or chains.
    let json_out = Command::new(uirapia_bin())
        .args(["scan", "--format", "json"])
        .arg(root)
        .output();
    assert!(json_out.is_ok());
    if let Ok(out) = json_out {
        let parsed: Result<Value, _> = serde_json::from_slice(&out.stdout);
        assert!(parsed.is_ok());
        if let Ok(Value::Array(items)) = parsed {
            let iso = items
                .iter()
                .find(|v| v.get("rule_id").and_then(Value::as_str) == Some("UIRAPIA-GO-003"));
            assert!(iso.is_some());
            assert_eq!(
                iso.and_then(|v| v.get("severity")).and_then(Value::as_str),
                Some("medium")
            );
            assert!(iso.and_then(|v| v.get("attack_chains")).is_none());
            let k8s = items
                .iter()
                .find(|v| v.get("rule_id").and_then(Value::as_str) == Some("UIRAPIA-K8S-003"));
            assert_eq!(
                k8s.and_then(|v| v.get("severity")).and_then(Value::as_str),
                Some("medium")
            );
            assert!(
                k8s.and_then(|v| v.get("attack_chains"))
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
            );
        }
    }

    // SARIF output emits relatedLocations & run.properties.attack_chains and survives `uirapia merge`.
    let sarif_path = root.join("scan.sarif");
    let sarif_out = Command::new(uirapia_bin())
        .args(["scan", "--format", "sarif", "-o"])
        .arg(&sarif_path)
        .arg(root)
        .output();
    assert!(sarif_out.is_ok());
    let sarif_raw = fs::read_to_string(&sarif_path).unwrap_or_default();
    let sarif_val: Value = serde_json::from_str(&sarif_raw).unwrap_or(Value::Null);
    assert!(
        sarif_val
            .pointer("/runs/0/properties/attack_chains")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
    );
    assert!(
        sarif_val
            .pointer("/runs/0/results")
            .and_then(Value::as_array)
            .is_some_and(|rs| rs.iter().any(|r| {
                r.get("relatedLocations")
                    .and_then(Value::as_array)
                    .is_some_and(|locs| !locs.is_empty())
            }))
    );
    let merge_out = Command::new(uirapia_bin())
        .args(["merge"])
        .arg(&sarif_path)
        .output();
    assert!(
        merge_out.is_ok_and(|o| o.status.success()
            && String::from_utf8_lossy(&o.stdout).contains("relatedLocations"))
    );

    // `--no-chains` omits attack chains cleanly.
    let no_chains = Command::new(uirapia_bin())
        .args(["scan", "--no-chains", "--format", "text"])
        .arg(root)
        .env("NO_COLOR", "1")
        .output();
    assert!(no_chains.is_ok());
    if let Ok(out) = no_chains {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stdout.contains("Attack Chains Detected"));
        assert!(!stderr.contains("attack chain(s)"));
    }
}

#[test]
fn config_baseline_mcp_and_image_attack_chain_behaviors() {
    let Some(dir) = create_multi_domain_workspace() else {
        return;
    };
    let root = dir.path();

    // `[chains] enabled = false` suppresses chain emission.
    assert!(fs::write(root.join("uirapia.toml"), "[chains]\nenabled = false\n").is_ok());
    let cfg_off = Command::new(uirapia_bin())
        .args(["scan", "--format", "text"])
        .arg(root)
        .env("NO_COLOR", "1")
        .output();
    assert!(
        cfg_off.is_ok_and(|o| {
            !String::from_utf8_lossy(&o.stdout).contains("Attack Chains Detected")
        })
    );

    // Invalid `[chains].max_chains = 0` fails closed with exit 2.
    assert!(fs::write(root.join("uirapia.toml"), "[chains]\nmax_chains = 0\n").is_ok());
    let cfg_bad = Command::new(uirapia_bin()).arg("scan").arg(root).output();
    assert!(cfg_bad.is_ok_and(|o| o.status.code() == Some(2)));

    // Restore default config and verify MCP `include_chains`.
    assert!(fs::write(root.join("uirapia.toml"), "[chains]\nenabled = true\n").is_ok());
    let mcp_on = call_mcp_scan(root, &json!({ "path": "." }));
    assert!(
        mcp_on
            .and_then(|v| v.get("attack_chains").and_then(Value::as_array).cloned())
            .is_some_and(|a| !a.is_empty())
    );
    let mcp_off = call_mcp_scan(root, &json!({ "path": ".", "include_chains": false }));
    assert!(mcp_off.is_some_and(|v| v.get("attack_chains").is_none()));

    // Suppressing UIRAPIA-RB-004 via baseline breaks CHAIN-001 and CHAIN-002.
    let raw_json = Command::new(uirapia_bin())
        .args(["scan", "--format", "json"])
        .arg(root)
        .output();
    let rb_fp = raw_json
        .ok()
        .and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
        .and_then(|v| v.as_array().cloned())
        .and_then(|items| {
            items.into_iter().find_map(|item| {
                (item.get("rule_id").and_then(Value::as_str) == Some("UIRAPIA-RB-004"))
                    .then(|| {
                        item.get("fingerprint")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .flatten()
            })
        })
        .unwrap_or_default();
    assert_eq!(rb_fp.len(), 64);
    let baseline = json!({
        "version": 1,
        "suppressions": [{
            "fingerprint": rb_fp,
            "rule_id": "UIRAPIA-RB-004",
            "status": "not_affected",
            "justification": "Test fixture suppression breaks chain"
        }]
    });
    let bl_path = root.join(".uirapia-baseline.json");
    assert!(fs::write(&bl_path, baseline.to_string()).is_ok());
    let after_bl = Command::new(uirapia_bin())
        .args(["scan", "--format", "sarif", "--baseline"])
        .arg(&bl_path)
        .arg(root)
        .output();
    assert!(after_bl.is_ok());
    if let Ok(out) = after_bl {
        let s = String::from_utf8_lossy(&out.stdout);
        assert!(
            !s.contains("UIRAPIA-CHAIN-001"),
            "suppressed sink must break CHAIN-001"
        );
        assert!(
            !s.contains("UIRAPIA-CHAIN-002"),
            "suppressed sink must break CHAIN-002"
        );
    }
}

#[test]
fn image_scan_emits_single_workload_report() {
    let Ok(dir) = TempDir::new() else { return };
    let root = dir.path();

    // `uirapia image` correlates single-workload chains (IMG-001 root + vulnerable SCA dep).
    let layer = build_ustar_tar(&[(
        "app/Cargo.lock",
        b"version = 3\n\n[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n",
    )]);
    let cfg = br#"{"config":{"User":"0","Cmd":["/app/server"]}}"#;
    let manifest = br#"[{"Config":"cfg.json","RepoTags":["chain:1.0"],"Layers":["l1.tar"]}]"#;
    let tar_path = root.join("chain.tar");
    assert!(
        fs::write(
            &tar_path,
            build_ustar_tar(&[
                ("l1.tar", &layer),
                ("cfg.json", cfg),
                ("manifest.json", manifest)
            ]),
        )
        .is_ok()
    );
    let img_out = Command::new(uirapia_bin())
        .args(["image", "--format", "sarif"])
        .arg(&tar_path)
        .output();
    assert!(img_out.is_ok());
    if let Ok(out) = img_out {
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        let results = parsed.pointer("/runs/0/results").and_then(Value::as_array);
        assert!(results.is_some_and(|rs| {
            rs.iter()
                .any(|r| r.get("ruleId").and_then(Value::as_str) == Some("UIRAPIA-IMG-001"))
                && rs
                    .iter()
                    .any(|r| r.get("ruleId").and_then(Value::as_str) == Some("UIRAPIA-SCA-001"))
                && rs.iter().any(|r| {
                    r.get("relatedLocations")
                        .and_then(Value::as_array)
                        .is_some_and(|locs| !locs.is_empty())
                })
        }));
        assert!(
            parsed
                .pointer("/runs/0/properties/attack_chains")
                .and_then(Value::as_array)
                .is_some_and(|cs| cs.iter().any(|c| {
                    c.get("pattern_id").and_then(Value::as_str) == Some("UIRAPIA-CHAIN-001")
                }))
        );
    }
}

fn create_chain_service_workspace(tag: &str) -> Option<TempDir> {
    let dir = TempDir::new().ok()?;
    let root = dir.path();
    fs::create_dir_all(root.join("k8s")).ok()?;
    fs::write(
        root.join(format!("k8s/deploy-{tag}.yaml")),
        format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web-{tag}\nspec:\n  template:\n    spec:\n      containers:\n        - name: app-{tag}\n          image: nginx:1.25\n          securityContext:\n            runAsNonRoot: false\n"
        ),
    )
    .ok()?;
    fs::write(
        root.join(format!("app_{tag}.rb")),
        "def render_name(name)\n  name.html_safe\nend\n",
    )
    .ok()?;
    Some(dir)
}

fn extract_chain_ids(sarif_val: &Value) -> Vec<String> {
    sarif_val
        .pointer("/runs/0/properties/attack_chains")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|c| c.get("attack_chain_id").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn cli_merge_combines_and_deduplicates_attack_chains_across_multiple_sarif_logs() {
    let (Some(svc_a), Some(svc_b), Some(out_dir)) = (
        create_chain_service_workspace("a"),
        create_chain_service_workspace("b"),
        TempDir::new().ok(),
    ) else {
        return;
    };
    let sarif_a = out_dir.path().join("svc-a.sarif");
    let sarif_b = out_dir.path().join("svc-b.sarif");
    assert!(
        Command::new(uirapia_bin())
            .args(["scan", "--format", "sarif", "-o"])
            .arg(&sarif_a)
            .arg(svc_a.path())
            .output()
            .is_ok()
    );
    assert!(
        Command::new(uirapia_bin())
            .args(["scan", "--format", "sarif", "-o"])
            .arg(&sarif_b)
            .arg(svc_b.path())
            .output()
            .is_ok()
    );

    let val_a: Value =
        serde_json::from_str(&fs::read_to_string(&sarif_a).unwrap_or_default()).unwrap_or_default();
    let val_b: Value =
        serde_json::from_str(&fs::read_to_string(&sarif_b).unwrap_or_default()).unwrap_or_default();
    let ids_a = extract_chain_ids(&val_a);
    let ids_b = extract_chain_ids(&val_b);
    assert_ne!(ids_a, Vec::<String>::new());
    assert_ne!(ids_b, Vec::<String>::new());
    assert!(ids_a.iter().all(|id| !ids_b.contains(id)));

    let merge_out = Command::new(uirapia_bin())
        .args(["merge"])
        .arg(&sarif_a)
        .arg(&sarif_b)
        .arg(&sarif_a)
        .output();
    assert!(merge_out.is_ok());
    if let Ok(out) = merge_out {
        assert_eq!(out.status.code(), Some(0));
        let merged: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        assert_eq!(
            merged.get("runs").and_then(Value::as_array).map(Vec::len),
            Some(1)
        );
        let merged_ids = extract_chain_ids(&merged);
        let mut expected = ids_a;
        expected.extend(ids_b);
        assert_eq!(merged_ids, expected);
    }
}

#[test]
fn cli_image_supports_no_chains_no_aibom_fail_on_ssvc_and_sanitized_stderr() {
    let Ok(dir) = TempDir::new() else { return };
    let root = dir.path();
    let layer = build_ustar_tar(&[
        (
            "app/Cargo.lock",
            b"version = 3\n\n[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n",
        ),
        (
            "app/package-lock.json",
            br#"{"lockfileVersion":3,"packages":{"node_modules/openai":{"version":"1.55.0"}}}"#,
        ),
    ]);
    let cfg = br#"{"config":{"User":"0","Cmd":["/app"]}}"#;
    let manifest =
        br#"[{"Config":"cfg.json","RepoTags":["\u001b[31m\u202Echain-img:1.0"],"Layers":["l1.tar"]}]"#;
    let tar_path = root.join("parity.tar");
    assert!(
        fs::write(
            &tar_path,
            build_ustar_tar(&[
                ("l1.tar", &layer),
                ("cfg.json", cfg),
                ("manifest.json", manifest),
            ]),
        )
        .is_ok()
    );

    let def_out = Command::new(uirapia_bin())
        .args(["image", "--format", "sarif"])
        .arg(&tar_path)
        .output();
    assert!(def_out.is_ok());
    if let Ok(out) = def_out {
        assert_eq!(out.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("chain-img:1.0"));
        assert!(!stderr.contains('\x1b'));
        assert!(!stderr.contains('\u{202E}'));
        assert!(stderr.contains("attack chain(s)"));
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        assert!(parsed.pointer("/runs/0/properties/attack_chains").is_some());
    }

    let no_chains = Command::new(uirapia_bin())
        .args(["image", "--no-chains", "--format", "sarif"])
        .arg(&tar_path)
        .output();
    assert!(no_chains.is_ok());
    if let Ok(out) = no_chains {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("attack chain"));
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        assert!(parsed.pointer("/runs/0/properties/attack_chains").is_none());
    }

    let no_aibom = Command::new(uirapia_bin())
        .args(["image", "--no-aibom", "--format", "cyclonedx"])
        .arg(&tar_path)
        .output();
    assert!(no_aibom.is_ok());
    if let Ok(out) = no_aibom {
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout.contains("uirapia:aibom_kind"));
    }

    let ssvc_ok = Command::new(uirapia_bin())
        .args(["image", "--fail-on-ssvc", "act", "--format", "json"])
        .arg(&tar_path)
        .output();
    assert!(ssvc_ok.is_ok_and(|o| o.status.code() == Some(0)));

    let ssvc_bad = Command::new(uirapia_bin())
        .args(["image", "--fail-on-ssvc", "track"])
        .arg(&tar_path)
        .output();
    assert!(ssvc_bad.is_ok_and(|o| o.status.code() == Some(2)));
}

#[test]
fn cli_scan_excludes_vendor_example_and_doc_credentials_from_chain_003() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let root = dir.path();
    assert!(fs::create_dir_all(root.join("pkg/docs")).is_ok());
    assert!(fs::create_dir_all(root.join("pkg/ui")).is_ok());
    let aws_example = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    assert!(fs::write(root.join("pkg/docs/x.md"), format!("id: {aws_example}\n")).is_ok());
    assert!(
        fs::write(
            root.join("pkg/ui/c.js"),
            "export const s = (e, v) => { e.innerHTML = v; };\n",
        )
        .is_ok()
    );

    let out = Command::new(uirapia_bin())
        .args(["scan", "--format", "sarif"])
        .arg(root)
        .output();
    assert!(out.is_ok());
    if let Ok(res) = out {
        let parsed: Value = serde_json::from_slice(&res.stdout).unwrap_or(Value::Null);
        let results = parsed
            .pointer("/runs/0/results")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert!(
            !results
                .iter()
                .any(|r| r.get("ruleId").and_then(Value::as_str) == Some("UIRAPIA-SEC-001")),
            "{parsed}"
        );
        assert!(
            parsed.pointer("/runs/0/properties/attack_chains").is_none(),
            "{parsed}"
        );
    }

    // Real synthetic AKIA key in Markdown stays visible at low confidence without chaining.
    let synth_akia = format!("{}{}", "AKIA", "Q9X7M2L5P3R6K8T4");
    assert!(fs::write(root.join("pkg/docs/x.md"), format!("id: {synth_akia}\n")).is_ok());
    let doc_out = Command::new(uirapia_bin())
        .args(["scan", "--format", "sarif"])
        .arg(root)
        .output();
    assert!(doc_out.is_ok());
    if let Ok(res) = doc_out {
        let parsed: Value = serde_json::from_slice(&res.stdout).unwrap_or(Value::Null);
        let results = parsed
            .pointer("/runs/0/results")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let sec = results
            .iter()
            .find(|r| r.get("ruleId").and_then(Value::as_str) == Some("UIRAPIA-SEC-001"));
        assert!(sec.is_some(), "{parsed}");
        assert_eq!(
            sec.and_then(|r| r.pointer("/properties/confidence"))
                .and_then(Value::as_str),
            Some("low")
        );
        assert!(
            parsed.pointer("/runs/0/properties/attack_chains").is_none(),
            "{parsed}"
        );
    }

    // Real synthetic AKIA key in production code retains high confidence and forms CHAIN-003.
    assert!(fs::create_dir_all(root.join("pkg/src")).is_ok());
    assert!(
        fs::write(
            root.join("pkg/src/auth.rs"),
            format!("const K: &str = \"{synth_akia}\";\n")
        )
        .is_ok()
    );
    let prod_out = Command::new(uirapia_bin())
        .args(["scan", "--format", "sarif"])
        .arg(root)
        .output();
    assert!(prod_out.is_ok());
    if let Ok(res) = prod_out {
        let parsed: Value = serde_json::from_slice(&res.stdout).unwrap_or(Value::Null);
        let chains = parsed
            .pointer("/runs/0/properties/attack_chains")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        assert!(
            chains
                .iter()
                .any(|c| c.get("pattern_id").and_then(Value::as_str) == Some("UIRAPIA-CHAIN-003")),
            "{parsed}"
        );
    }
}
