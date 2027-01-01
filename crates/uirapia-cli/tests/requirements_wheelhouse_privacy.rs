// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Black-box CLI acceptance tests for `requirements*.txt` `--find-links` / `-f` / `--trusted-host`
//! withholding from `OSV.dev` while retaining entries in local `CycloneDX` SBOMs (`#533`, `Refs #509`).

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

#[test]
fn requirements_find_links_and_trusted_host_withhold_from_osv_but_retain_in_sbom() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    assert!(fs::create_dir_all(&home).is_ok());

    let cases: &[(&str, &str)] = &[
        (
            "find_links_and_trusted_host",
            "--index-url https://pypi.org/simple\n--find-links ./wheels\n--trusted-host internal.example\nacme-wheel==1.2.3\ninternal-helper==0.4.0\n",
        ),
        (
            "short_f_inline_and_find_links",
            "--index-url https://pypi.org/simple\n-f./wheels\nacme-wheel==1.2.3\ninternal-helper==0.4.0\n",
        ),
        (
            "trusted_host_equals",
            "--index-url https://pypi.org/simple\n--trusted-host=internal.example\nacme-wheel==1.2.3\ninternal-helper==0.4.0\n",
        ),
    ];

    for (label, req_txt) in cases {
        let ws = dir.path().join(label);
        assert!(fs::create_dir_all(&ws).is_ok());
        assert!(fs::write(ws.join(".git"), "").is_ok());
        assert!(fs::write(ws.join("requirements.txt"), req_txt).is_ok());

        let dry_run = isolated_cmd(&home)
            .args(["advisories", "sync"])
            .arg(&ws)
            .args(["--dry-run", "--format", "json"])
            .output();
        assert!(dry_run.is_ok(), "failed dry-run for {label}");
        if let Ok(res) = dry_run {
            assert_eq!(
                res.status.code(),
                Some(0),
                "dry-run failed for {label}: {}",
                String::from_utf8_lossy(&res.stderr)
            );
            let plan: serde_json::Value =
                serde_json::from_slice(&res.stdout).unwrap_or(serde_json::Value::Null);
            assert_eq!(
                plan.pointer("/unique_packages_queried")
                    .and_then(serde_json::Value::as_u64),
                Some(0),
                "expected 0 planned queries for {label}, got: {plan}"
            );
            assert_eq!(
                plan.pointer("/skipped_non_public_packages")
                    .and_then(serde_json::Value::as_u64),
                Some(2),
                "expected 2 skipped non-public packages for {label}, got: {plan}"
            );
            assert_eq!(
                plan.pointer("/skipped_reasons/non_public_origin")
                    .and_then(serde_json::Value::as_u64),
                Some(2),
                "expected non_public_origin=2 for {label}, got: {plan}"
            );
            assert!(
                plan.pointer("/queries")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(Vec::is_empty),
                "expected empty planned queries for {label}, got: {plan}"
            );
        }

        let sbom = isolated_cmd(&home).arg("sbom").arg(&ws).output();
        assert!(sbom.is_ok(), "failed sbom for {label}");
        if let Ok(res) = sbom {
            assert_eq!(res.status.code(), Some(0));
            let cdx: serde_json::Value =
                serde_json::from_slice(&res.stdout).unwrap_or(serde_json::Value::Null);
            assert_eq!(
                cdx.get("bomFormat").and_then(serde_json::Value::as_str),
                Some("CycloneDX")
            );
            let names: Vec<&str> = cdx
                .get("components")
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|c| c.get("name").and_then(serde_json::Value::as_str))
                        .collect()
                })
                .unwrap_or_default();
            assert!(
                names.contains(&"acme-wheel") && names.contains(&"internal-helper"),
                "expected both requirements retained in SBOM for {label}, got: {names:?}"
            );
        }
    }
}
