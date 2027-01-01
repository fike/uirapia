// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Black-box CLI acceptance tests for fail-closed `uirapia.toml`, `.uirapia-baseline.json`,
//! `.uirapia-advisories.json`, and `uirapia sbom --image` discovery parity (`#532`, `Refs #509`).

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

fn push_ustar_entry(dst: &mut Vec<u8>, path: &str, data: &[u8]) {
    let mut hdr = [0u8; 512];
    let nb = path.as_bytes();
    let clen = nb.len().min(100);
    if let (Some(d), Some(s)) = (hdr.get_mut(..clen), nb.get(..clen)) {
        d.copy_from_slice(s);
    }
    if let Some(m) = hdr.get_mut(100..108) {
        m.copy_from_slice(b"0000644\0");
    }
    if let Some(u) = hdr.get_mut(108..116) {
        u.copy_from_slice(b"0000000\0");
    }
    if let Some(g) = hdr.get_mut(116..124) {
        g.copy_from_slice(b"0000000\0");
    }
    let sz_str = format!("{:011o}\0", data.len());
    if let Some(sz) = hdr.get_mut(124..136) {
        sz.copy_from_slice(sz_str.as_bytes());
    }
    if let Some(mt) = hdr.get_mut(136..148) {
        mt.copy_from_slice(b"00000000000\0");
    }
    if let Some(ck) = hdr.get_mut(148..156) {
        ck.fill(b' ');
    }
    if let Some(tf) = hdr.get_mut(156) {
        *tf = b'0';
    }
    if let Some(mg) = hdr.get_mut(257..263) {
        mg.copy_from_slice(b"ustar\0");
    }
    if let Some(v) = hdr.get_mut(263..265) {
        v.copy_from_slice(b"00");
    }
    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let ck_str = format!("{sum:06o}\0 ");
    if let Some(ck) = hdr.get_mut(148..156) {
        ck.copy_from_slice(ck_str.as_bytes());
    }
    dst.extend_from_slice(&hdr);
    if !data.is_empty() {
        dst.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        dst.resize(dst.len() + pad, 0);
    }
}

fn build_ustar_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut dst = Vec::new();
    for (path, data) in entries {
        push_ustar_entry(&mut dst, path, data);
    }
    dst.resize(dst.len() + 1024, 0);
    dst
}

fn build_minimal_oci_archive() -> Vec<u8> {
    let layer = build_ustar_tar(&[
        ("etc/os-release", b"ID=alpine\nVERSION_ID=3.20.0\n"),
        ("lib/apk/db/installed", b"P:openssl\nV:3.0.13-r0\n\n"),
    ]);
    let cfg = br#"{"config":{"User":"65532","Cmd":["/app"]}}"#;
    let manifest = br#"[{"Config":"cfg.json","RepoTags":["demo:1.0"],"Layers":["l1.tar"]}]"#;
    build_ustar_tar(&[
        ("l1.tar", &layer),
        ("cfg.json", cfg),
        ("manifest.json", manifest),
    ])
}

#[test]
fn sbom_image_fails_closed_when_workspace_config_is_malformed() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    let ws = dir.path().join("ws");
    assert!(fs::create_dir_all(&home).is_ok());
    assert!(fs::create_dir_all(&ws).is_ok());

    let archive = ws.join("app.tar");
    assert!(fs::write(&archive, build_minimal_oci_archive()).is_ok());

    for (label, cfg_body) in [
        ("unknown_key", "[unknown]\nenabled = true\n"),
        ("invalid_toml", "[scan\nfail_on = \"high\"\n"),
        ("zero_max_file_bytes", "[scan]\nmax_file_bytes = 0\n"),
    ] {
        assert!(fs::write(ws.join("uirapia.toml"), cfg_body).is_ok());
        let out = isolated_cmd(&home)
            .args(["sbom", "--image"])
            .arg(&archive)
            .output();
        assert!(out.is_ok(), "failed invoking sbom --image for {label}");
        if let Ok(res) = out {
            let stderr = String::from_utf8_lossy(&res.stderr);
            assert_eq!(
                res.status.code(),
                Some(2),
                "expected exit 2 for {label}, got {:?}, stderr={stderr}",
                res.status.code()
            );
            assert!(res.stdout.is_empty(), "expected empty stdout for {label}");
            assert!(
                !stderr.trim().is_empty(),
                "expected diagnostic on stderr for {label}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn sbom_image_fails_closed_when_workspace_config_is_a_symlink() {
    use std::os::unix::fs::symlink;

    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    assert!(fs::create_dir_all(&home).is_ok());
    let archive_bytes = build_minimal_oci_archive();

    let ws_broken = dir.path().join("ws-broken");
    assert!(fs::create_dir_all(&ws_broken).is_ok());
    let archive_broken = ws_broken.join("app.tar");
    assert!(fs::write(&archive_broken, &archive_bytes).is_ok());
    assert!(
        symlink(
            ws_broken.join("missing.toml"),
            ws_broken.join("uirapia.toml")
        )
        .is_ok()
    );

    let broken_out = isolated_cmd(&home)
        .args(["sbom", "--image"])
        .arg(&archive_broken)
        .output();
    assert!(broken_out.is_ok_and(|res| {
        res.status.code() == Some(2)
            && res.stdout.is_empty()
            && !String::from_utf8_lossy(&res.stderr).trim().is_empty()
    }));

    let ws_live = dir.path().join("ws-live");
    assert!(fs::create_dir_all(&ws_live).is_ok());
    let archive_live = ws_live.join("app.tar");
    let real_cfg = dir.path().join("real.toml");
    assert!(fs::write(&archive_live, &archive_bytes).is_ok());
    assert!(fs::write(&real_cfg, "[scan]\nfail_on = \"high\"\n").is_ok());
    assert!(symlink(&real_cfg, ws_live.join("uirapia.toml")).is_ok());

    let live_out = isolated_cmd(&home)
        .args(["sbom", "--image"])
        .arg(&archive_live)
        .output();
    assert!(live_out.is_ok_and(|res| {
        res.status.code() == Some(2)
            && res.stdout.is_empty()
            && String::from_utf8_lossy(&res.stderr)
                .to_ascii_lowercase()
                .contains("symlink")
    }));
}

#[cfg(unix)]
#[test]
fn broken_symlinks_on_baseline_advisories_and_gitless_nested_config_fail_closed() {
    use std::os::unix::fs::symlink;

    let Ok(dir) = TempDir::new() else {
        return;
    };
    let home = dir.path().join("home");
    assert!(fs::create_dir_all(&home).is_ok());

    let ws_bl = dir.path().join("ws-baseline");
    assert!(fs::create_dir_all(&ws_bl).is_ok());
    assert!(fs::write(ws_bl.join(".git"), "").is_ok());
    assert!(fs::write(ws_bl.join("app.py"), "print(\"ok\")\n").is_ok());
    assert!(
        symlink(
            ws_bl.join("missing-bl.json"),
            ws_bl.join(".uirapia-baseline.json")
        )
        .is_ok()
    );

    let scan_bl = isolated_cmd(&home).arg("scan").arg(&ws_bl).output();
    assert!(scan_bl.is_ok_and(|res| {
        res.status.code() == Some(2)
            && res.stdout.is_empty()
            && !String::from_utf8_lossy(&res.stderr).trim().is_empty()
    }));

    let ws_adv = dir.path().join("ws-advisories");
    assert!(fs::create_dir_all(&ws_adv).is_ok());
    assert!(fs::write(ws_adv.join(".git"), "").is_ok());
    assert!(fs::write(ws_adv.join("requirements.txt"), "requests==2.32.3\n").is_ok());
    assert!(
        symlink(
            ws_adv.join("missing-adv.json"),
            ws_adv.join(".uirapia-advisories.json")
        )
        .is_ok()
    );

    let scan_adv = isolated_cmd(&home).arg("scan").arg(&ws_adv).output();
    assert!(scan_adv.is_ok_and(|res| {
        res.status.code() == Some(2)
            && res.stdout.is_empty()
            && !String::from_utf8_lossy(&res.stderr).trim().is_empty()
    }));

    let outer_repo = dir.path().join("outer-git-repo");
    let nested_pkg = outer_repo.join("packages/sub");
    assert!(fs::create_dir_all(&nested_pkg).is_ok());
    assert!(fs::write(outer_repo.join(".git"), "").is_ok());
    assert!(
        fs::write(
            outer_repo.join("uirapia.toml"),
            "[scan]\nfail_on = \"high\"\n"
        )
        .is_ok()
    );
    assert!(fs::write(nested_pkg.join("app.py"), "print(\"ok\")\n").is_ok());
    assert!(fs::write(nested_pkg.join("requirements.txt"), "requests==2.32.3\n").is_ok());
    assert!(
        symlink(
            nested_pkg.join("missing-cfg.toml"),
            nested_pkg.join("uirapia.toml")
        )
        .is_ok()
    );

    let scan_nested = isolated_cmd(&home).arg("scan").arg(&nested_pkg).output();
    assert!(scan_nested.is_ok_and(|res| {
        res.status.code() == Some(2)
            && res.stdout.is_empty()
            && !String::from_utf8_lossy(&res.stderr).trim().is_empty()
    }));

    let sync_nested = isolated_cmd(&home)
        .args(["advisories", "sync"])
        .arg(&nested_pkg)
        .arg("--dry-run")
        .output();
    assert!(sync_nested.is_ok_and(|res| {
        res.status.code() == Some(2)
            && res.stdout.is_empty()
            && !String::from_utf8_lossy(&res.stderr).trim().is_empty()
    }));
}
