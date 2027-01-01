// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use tempfile::TempDir;

const fn uirapia_bin() -> &'static str {
    env!("CARGO_BIN_EXE_uirapia")
}

fn accept_with_timeout(
    listener: &std::net::TcpListener,
    timeout: Duration,
) -> Option<std::net::TcpStream> {
    let _ = listener.set_nonblocking(true);
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(timeout));
                return Some(stream);
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return None,
        }
    }
}

fn run_isolated_git(dir: &Path, args: &[&str]) {
    let null_cfg = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let out = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null_cfg)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .output();
    assert!(
        out.as_ref().is_ok_and(|o| o.status.success()),
        "git {args:?} failed: {out:?}"
    );
}

fn call_mcp_scan(cwd: &Path, arguments: &Value) -> Value {
    let requests = [
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "uirapia_scan", "arguments": arguments }
        }),
    ];
    let mut payload = String::new();
    for msg in &requests {
        payload.push_str(&msg.to_string());
        payload.push('\n');
    }

    let child = Command::new(uirapia_bin())
        .arg("mcp")
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    assert!(child.is_ok(), "failed spawning uirapia mcp: {child:?}");
    let Ok(mut proc) = child else {
        return Value::Null;
    };
    if let Some(mut stdin) = proc.stdin.take() {
        let _ = stdin.write_all(payload.as_bytes());
    }
    let out = proc.wait_with_output();
    assert!(out.is_ok());
    let Ok(output) = out else {
        return Value::Null;
    };
    assert!(
        output.status.success(),
        "uirapia mcp exited with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let second_line = stdout.lines().nth(1).unwrap_or("{}");
    serde_json::from_str(second_line).unwrap_or(Value::Null)
}

fn extract_mcp_inner(resp: &Value) -> Value {
    serde_json::from_str(
        resp.pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap_or("{}"),
    )
    .unwrap_or(Value::Null)
}

fn write_clean_lockfiles(root: &Path) {
    assert!(
        fs::write(
            root.join("Cargo.lock"),
            "version = 3\n[[package]]\nname = \"clean-crate\"\nversion = \"1.0.0\"\n"
        )
        .is_ok()
    );
    assert!(
        fs::write(
            root.join("package-lock.json"),
            "{\"lockfileVersion\":3,\"packages\":{\"node_modules/clean-pkg\":{\"version\":\"1.0.0\"}}}\n"
        )
        .is_ok()
    );
}

#[test]
fn cli_and_mcp_surface_missing_advisory_cache_and_require_fresh_gate() {
    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();
    write_clean_lockfiles(root);

    let missing_scan = Command::new(uirapia_bin())
        .args(["scan", "--format", "json"])
        .arg(root)
        .output();
    assert!(
        missing_scan
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(0))
    );
    if let Ok(output) = &missing_scan {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let parsed: Value = serde_json::from_str(&stdout).unwrap_or(Value::Null);
        assert!(parsed.is_array(), "expected JSON array stdout: {stdout}");
        let expected_hint = format!("uirapia advisories sync {}", root.display());
        assert!(
            stderr.contains("uirapia note: 2 lockfile(s) scanned with built-in catalog only")
                && stderr.contains(&expected_hint),
            "expected advisory cache notice on stderr, got: {stderr}"
        );
    }

    let mcp_missing = call_mcp_scan(root, &json!({ "path": "." }));
    assert_eq!(mcp_missing.pointer("/result/isError"), Some(&json!(false)));
    let inner_missing = extract_mcp_inner(&mcp_missing);
    assert_eq!(
        inner_missing.pointer("/advisories_status/cache_state"),
        Some(&json!("missing"))
    );
    assert_eq!(
        inner_missing.pointer("/advisories_status/workspace_lockfiles"),
        Some(&json!(2))
    );
    assert_eq!(
        inner_missing.pointer("/advisories_status/sync_recommended"),
        Some(&json!(true))
    );

    let blocked_flag = Command::new(uirapia_bin())
        .args(["scan", "--require-fresh-advisories"])
        .arg(root)
        .output();
    assert!(
        blocked_flag
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(2))
    );
    if let Ok(output) = &blocked_flag {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let expected_hint = format!("uirapia advisories sync {}", root.display());
        assert!(stderr.contains("stale/missing advisory cache"));
        assert!(stderr.contains(&expected_hint));
    }

    assert!(
        fs::write(
            root.join("uirapia.toml"),
            "[advisories]\nrequire_fresh = true\nmax_age_hours = 168\n"
        )
        .is_ok()
    );
    let blocked_cfg = Command::new(uirapia_bin()).arg("scan").arg(root).output();
    assert!(
        blocked_cfg
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(2))
    );
}

#[test]
fn cli_and_mcp_handle_stale_and_fresh_advisory_caches_and_zero_lockfiles() {
    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();
    write_clean_lockfiles(root);
    assert!(
        fs::write(
            root.join("uirapia.toml"),
            "[advisories]\nmax_age_hours = 168\n"
        )
        .is_ok()
    );

    let cache_path = root.join(".uirapia-advisories.json");
    assert!(fs::write(&cache_path, "[]\n").is_ok());
    if let Ok(file) = fs::OpenOptions::new().write(true).open(&cache_path) {
        let old = SystemTime::now()
            .checked_sub(Duration::from_secs(200 * 3600))
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let _ = file.set_modified(old);
    }

    let stale_notice = Command::new(uirapia_bin()).arg("scan").arg(root).output();
    assert!(
        stale_notice
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(0))
    );
    assert!(
        stale_notice
            .as_ref()
            .is_ok_and(|o| { String::from_utf8_lossy(&o.stderr).contains("stale advisory cache") })
    );

    let mcp_stale = call_mcp_scan(root, &json!({ "path": "." }));
    assert_eq!(mcp_stale.pointer("/result/isError"), Some(&json!(false)));
    let inner_stale = extract_mcp_inner(&mcp_stale);
    assert_eq!(
        inner_stale.pointer("/advisories_status/cache_state"),
        Some(&json!("stale"))
    );
    assert_eq!(
        inner_stale.pointer("/advisories_status/sync_recommended"),
        Some(&json!(true))
    );

    assert!(
        fs::write(
            root.join("uirapia.toml"),
            "[advisories]\nrequire_fresh = true\nmax_age_hours = 168\n"
        )
        .is_ok()
    );
    let stale_blocked = Command::new(uirapia_bin()).arg("scan").arg(root).output();
    assert!(
        stale_blocked
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(2))
    );
    let mcp_stale_gated = call_mcp_scan(root, &json!({ "path": "." }));
    assert_eq!(
        mcp_stale_gated.pointer("/result/isError"),
        Some(&json!(true))
    );
    assert!(
        mcp_stale_gated
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("stale advisory cache"))
    );

    let stale_relaxed = Command::new(uirapia_bin())
        .args(["scan", "--max-advisory-age-hours", "500"])
        .arg(root)
        .output();
    assert!(
        stale_relaxed
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(0))
    );

    assert!(fs::write(&cache_path, "[]\n").is_ok());
    let fresh_ok = Command::new(uirapia_bin())
        .args(["scan", "--require-fresh-advisories"])
        .arg(root)
        .output();
    assert!(fresh_ok.as_ref().is_ok_and(|o| o.status.code() == Some(0)));
    if let Ok(output) = &fresh_ok {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("uirapia note:"),
            "unexpected note: {stderr}"
        );
    }

    let mcp_fresh = call_mcp_scan(root, &json!({ "path": "." }));
    let inner_fresh = extract_mcp_inner(&mcp_fresh);
    assert_eq!(
        inner_fresh.pointer("/advisories_status/cache_state"),
        Some(&json!("fresh"))
    );
    assert_eq!(
        inner_fresh.pointer("/advisories_status/sync_recommended"),
        Some(&json!(false))
    );
}

#[test]
fn cli_ignores_require_fresh_when_zero_lockfiles() {
    let Ok(no_lock_tmp) = TempDir::new() else {
        return;
    };
    assert!(
        fs::write(
            no_lock_tmp.path().join("uirapia.toml"),
            "[advisories]\nrequire_fresh = true\n"
        )
        .is_ok()
    );
    assert!(fs::write(no_lock_tmp.path().join("app.py"), "x = 1 + 2\n").is_ok());
    let zero_lock = Command::new(uirapia_bin())
        .args(["scan", "--require-fresh-advisories"])
        .arg(no_lock_tmp.path())
        .output();
    assert!(zero_lock.as_ref().is_ok_and(|o| o.status.code() == Some(0)));
}

#[test]
fn cli_and_mcp_handle_git_history_auto_in_cas_sandboxes() {
    let Ok(sandbox) = TempDir::new() else {
        return;
    };
    let sroot = sandbox.path();
    assert!(fs::write(sroot.join("clean.py"), "print('hello')\n").is_ok());

    let strict_bare = Command::new(uirapia_bin())
        .args(["scan", "--git-history"])
        .arg(sroot)
        .output();
    assert!(
        strict_bare
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(2))
    );

    let strict_always = Command::new(uirapia_bin())
        .args(["scan", "--git-history=always"])
        .arg(sroot)
        .output();
    assert!(
        strict_always
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(2))
    );

    let auto_clean = Command::new(uirapia_bin())
        .args(["scan", "--git-history=auto"])
        .arg(sroot)
        .output();
    assert!(
        auto_clean
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(0))
    );
    if let Ok(output) = &auto_clean {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("skipping --git-history: no .git repository in sandbox"));
    }

    assert!(
        fs::write(
            sroot.join("uirapia.toml"),
            "[scan]\ngit_history = \"auto\"\n"
        )
        .is_ok()
    );
    assert!(
        fs::write(
            sroot.join("vuln.py"),
            "import subprocess\nsubprocess.run(user_cmd, shell=True)\n"
        )
        .is_ok()
    );
    let auto_cfg_vuln = Command::new(uirapia_bin())
        .args(["scan"])
        .arg(sroot)
        .output();
    assert!(
        auto_cfg_vuln
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(1))
    );
    if let Ok(output) = &auto_cfg_vuln {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stdout.contains("UIRAPIA-PY-001"));
        assert!(stderr.contains("skipping --git-history: no .git repository in sandbox"));
    }

    let mcp_true = call_mcp_scan(sroot, &json!({ "path": ".", "git_history": true }));
    assert_eq!(mcp_true.pointer("/result/isError"), Some(&json!(false)));
    let inner_true = extract_mcp_inner(&mcp_true);
    assert_eq!(inner_true.get("git_history_skipped"), Some(&json!(true)));
    assert!(
        inner_true
            .get("git_history_note")
            .and_then(Value::as_str)
            .is_some_and(|n| n.contains("no .git repository"))
    );

    let mcp_always = call_mcp_scan(sroot, &json!({ "path": ".", "git_history": "always" }));
    assert_eq!(mcp_always.pointer("/result/isError"), Some(&json!(true)));
}

#[test]
fn cli_handles_git_history_auto_and_never_override_in_git_repo() {
    let Ok(git_tmp) = TempDir::new() else {
        return;
    };
    let groot = git_tmp.path();
    run_isolated_git(groot, &["init", "-q"]);
    run_isolated_git(groot, &["config", "user.email", "ci@uirapia.dev"]);
    run_isolated_git(groot, &["config", "user.name", "Uirapia CI"]);

    let leaked_tok = concat!("AKIA", "9K7M3P5R2T8V4X6Z");
    assert!(fs::write(groot.join(".env"), format!("AWS_KEY=\"{leaked_tok}\"\n")).is_ok());
    run_isolated_git(groot, &["add", ".env"]);
    run_isolated_git(groot, &["commit", "-q", "-m", "feat: add temporary key"]);

    assert!(fs::write(groot.join(".env"), "AWS_KEY=\"${AWS_KEY}\"\n").is_ok());
    assert!(
        fs::write(
            groot.join("uirapia.toml"),
            "[scan]\ngit_history = \"auto\"\n"
        )
        .is_ok()
    );
    run_isolated_git(groot, &["add", ".env", "uirapia.toml"]);
    run_isolated_git(
        groot,
        &["commit", "-q", "-m", "chore: scrub key and enable auto"],
    );

    let repo_auto = Command::new(uirapia_bin())
        .args(["scan", "--git-history=auto", "--format", "json"])
        .arg(groot)
        .output();
    assert!(repo_auto.as_ref().is_ok_and(|o| o.status.code() == Some(1)));
    if let Ok(output) = &repo_auto {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stdout.contains("UIRAPIA-SEC-001"));
        assert!(!stdout.contains(leaked_tok));
        assert!(!stderr.contains("skipping --git-history"));
        assert!(stderr.contains("2 commit(s)"));
    }

    let repo_never_override = Command::new(uirapia_bin())
        .args(["scan", "--git-history=never"])
        .arg(groot)
        .output();
    assert!(
        repo_never_override
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(0))
    );
}

#[test]
fn cli_honors_double_dash_single_file_diff_excludes_and_boundary_staleness_wording() {
    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();
    run_isolated_git(root, &["init", "-q"]);
    run_isolated_git(root, &["config", "user.email", "ci@uirapia.dev"]);
    run_isolated_git(root, &["config", "user.name", "Uirapia CI"]);

    assert!(fs::create_dir_all(root.join("excluded_fixtures")).is_ok());
    assert!(
        fs::write(
            root.join("uirapia.toml"),
            "[scan]\nexclude = [\"excluded_fixtures\"]\ngit_history = \"auto\"\n"
        )
        .is_ok()
    );
    assert!(
        fs::write(
            root.join("package-lock.json"),
            "{\"lockfileVersion\":3,\"packages\":{\"node_modules/lodash\":{\"version\":\"4.17.20\"}}}\n"
        )
        .is_ok()
    );
    assert!(
        fs::write(
            root.join("excluded_fixtures/demo.ts"),
            "import _ from \"lodash\";\nexport const x = _.merge({}, {});\n"
        )
        .is_ok()
    );
    run_isolated_git(root, &["add", "."]);
    run_isolated_git(root, &["commit", "-q", "-m", "initial"]);

    // Modify only package-lock.json so single-file `--diff HEAD` triggers workspace reachability.
    assert!(
        fs::write(
            root.join("package-lock.json"),
            "{\"lockfileVersion\":3,\"packages\":{\"node_modules/lodash\":{\"version\":\"4.17.20\",\"dev\":false}}}\n"
        )
        .is_ok()
    );

    let single_diff = Command::new(uirapia_bin())
        .args([
            "scan",
            "--diff",
            "HEAD",
            "--git-history=auto",
            "--format",
            "json",
            "--",
            "./package-lock.json",
        ])
        .current_dir(root)
        .output();
    assert!(
        single_diff
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(1))
    );
    if let Ok(output) = &single_diff {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let parsed: Value = serde_json::from_str(&stdout).unwrap_or(Value::Null);
        assert_eq!(
            parsed
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(|f| f.get("reachable")),
            Some(&json!(false)),
            "excluded_fixtures import must not mark lodash reachable: {stdout}"
        );
        assert!(
            stderr.contains("and 0 commit(s)"),
            "TOML/auto git_history summary must report commits scanned cleanly: {stderr}"
        );
    }
}

#[test]
fn cli_handles_boundary_staleness_wording_and_merge_double_dash() {
    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();

    // Boundary-hour staleness message (`max_age_hours = 0` on 5s-old cache with a workspace lockfile)
    // must exercise both non-strict `>0h old (limit 0h)` note and `--require-fresh-advisories` gate.
    assert!(
        fs::write(
            root.join("package-lock.json"),
            "{\"name\":\"t\",\"lockfileVersion\":3,\"packages\":{\"\":{\"name\":\"t\",\"version\":\"1.0.0\"}}}\n"
        )
        .is_ok()
    );
    assert!(
        fs::write(
            root.join("uirapia.toml"),
            "[advisories]\nmax_age_hours = 0\n"
        )
        .is_ok()
    );
    assert!(fs::write(root.join(".uirapia-advisories.json"), "[]\n").is_ok());
    let boundary_cache = root.join(".uirapia-advisories.json");
    if let Ok(file) = fs::OpenOptions::new().write(true).open(&boundary_cache) {
        let five_secs_ago = SystemTime::now()
            .checked_sub(Duration::from_secs(5))
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let _ = file.set_modified(five_secs_ago);
    }
    let boundary_note = Command::new(uirapia_bin())
        .args(["scan", "--format", "json", "--"])
        .arg(root)
        .output();
    assert!(boundary_note.as_ref().is_ok_and(|o| o.status.success()));
    if let Ok(output) = &boundary_note {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("0h old > 0h limit"), "got: {stderr}");
        assert!(stderr.contains(">0h old (limit 0h)"), "got: {stderr}");
    }

    let boundary_strict = Command::new(uirapia_bin())
        .args([
            "scan",
            "--require-fresh-advisories",
            "--format",
            "json",
            "--",
        ])
        .arg(root)
        .output();
    assert!(
        boundary_strict
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(2))
    );
    if let Ok(output) = &boundary_strict {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("exceeds `max_age_hours = 0` (0h+ old"),
            "got: {stderr}"
        );
    }

    // `merge -- <file>` ignores `--` separator rather than trying to read a file literally named `--`.
    let sarif_file = root.join("in.sarif");
    assert!(
        fs::write(
            &sarif_file,
            "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"Test\"}},\"results\":[]}]}"
        )
        .is_ok()
    );
    let merge_dd = Command::new(uirapia_bin())
        .args(["merge", "--"])
        .arg(&sarif_file)
        .output();
    assert!(merge_dd.as_ref().is_ok_and(|o| o.status.success()));
}

fn commit_test_file(root: &Path, rel: &str, content: &str, msg: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        assert!(fs::create_dir_all(parent).is_ok());
    }
    assert!(fs::write(&full, content).is_ok());
    run_isolated_git(root, &["add", "--", rel]);
    run_isolated_git(root, &["commit", "-q", "-m", msg]);
}

fn setup_hostile_evil_merge_repo(root: &Path, tokens: [&str; 5], cquoted_rel: &str) {
    let [
        vendor_tok,
        branch_tok,
        merge_api_key,
        evil_stripe,
        cquote_tok,
    ] = tokens;
    let null_cfg = if cfg!(windows) { "NUL" } else { "/dev/null" };

    run_isolated_git(root, &["init", "-q"]);
    run_isolated_git(root, &["config", "user.email", "ci@uirapia.dev"]);
    run_isolated_git(root, &["config", "user.name", "Uirapia CI"]);

    commit_test_file(
        root,
        "uirapia.toml",
        "[scan]\nexclude = [\"vendor\"]\n",
        "cfg",
    );
    commit_test_file(
        root,
        "vendor/ignored.env",
        &format!("AWS=\"{vendor_tok}\"\n"),
        "vendor",
    );
    commit_test_file(root, "shared.txt", "base\n", "base");

    run_isolated_git(root, &["checkout", "-q", "-b", "feat"]);
    commit_test_file(
        root,
        "feat.env",
        &format!("GH=\"{branch_tok}\"\n"),
        "feat secret",
    );
    commit_test_file(root, "shared.txt", "base\nfeat_line\n", "feat shared");
    commit_test_file(root, "feat.env", "GH=\"${GH}\"\n", "scrub feat");

    run_isolated_git(root, &["checkout", "-q", "-"]);
    commit_test_file(root, "shared.txt", "base\nmain_line\n", "main shared");

    let _ = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null_cfg)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .args([
            "-c",
            "commit.gpgsign=false",
            "merge",
            "--no-commit",
            "--no-ff",
            "feat",
        ])
        .current_dir(root)
        .output();
    assert!(
        fs::write(
            root.join("shared.txt"),
            format!("base\nmain_line\nAPI_KEY={merge_api_key}\n"),
        )
        .is_ok()
    );
    assert!(
        fs::write(
            root.join("evil_merge.env"),
            format!("STRIPE=\"{evil_stripe}\"\n"),
        )
        .is_ok()
    );
    run_isolated_git(root, &["add", "--", "shared.txt", "evil_merge.env"]);
    run_isolated_git(root, &["commit", "-q", "-m", "evil merge"]);
    assert!(fs::write(root.join("shared.txt"), "base\nmain_line\n").is_ok());
    assert!(fs::write(root.join("evil_merge.env"), "STRIPE=\"${STRIPE}\"\n").is_ok());
    run_isolated_git(root, &["add", "--", "shared.txt", "evil_merge.env"]);
    run_isolated_git(root, &["commit", "-q", "-m", "scrub evil merge"]);

    if cfg!(unix) {
        commit_test_file(
            root,
            cquoted_rel,
            &format!("GHO=\"{cquote_tok}\"\n"),
            "c-quoted",
        );
        commit_test_file(root, cquoted_rel, "GHO=\"${GHO}\"\n", "scrub c-quoted");
    }

    for (key, val) in [
        ("diff.dstPrefix", "evil/"),
        ("diff.srcPrefix", "old/"),
        ("diff.mnemonicPrefix", "true"),
        ("diff.noprefix", "true"),
        ("diff.submodule", "log"),
        ("log.showSignature", "true"),
        ("gpg.program", "nonexistent_probe_bin"),
    ] {
        run_isolated_git(root, &["config", key, val]);
    }
}

#[test]
fn cli_git_history_catches_evil_merge_and_c_quoted_paths_under_hostile_config() {
    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();
    let tokens = [
        concat!("AKIA", "7X9Z2M4P6R8T1V3W5Y7Q"),
        concat!("ghp_", "K1l2M3n4O5p6Q7r8S9t0U1v2W3x4Y5z6A7b8"),
        concat!("m8Qp3Vx7", "Ln2Kt9Rw4Zb6Cd1Ef5Gh0Jk3"),
        concat!("sk_live_", "51CliEvilMergeHostileConfig1234"),
        concat!("gho_", "B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9"),
    ];
    let cquoted_rel = "sub/\"q\"\tfile.env";
    setup_hostile_evil_merge_repo(root, tokens, cquoted_rel);

    let null_cfg = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let out = Command::new(uirapia_bin())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null_cfg)
        .env("GIT_DIR", "/nonexistent/git-dir")
        .env("GIT_WORK_TREE", "/nonexistent/work-tree")
        .env("GIT_EXTERNAL_DIFF", "false")
        .env("GIT_PAGER", "false")
        .env("GIT_SSH_COMMAND", "false")
        .args(["scan", "--git-history", "--format", "json"])
        .arg(root)
        .output();
    assert!(out.is_ok(), "failed running uirapia scan: {out:?}");
    let Ok(res) = out else {
        return;
    };
    assert_eq!(
        res.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );

    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    for raw in tokens {
        assert!(!stdout.contains(raw), "raw secret leaked to stdout");
        assert!(!stderr.contains(raw), "raw secret leaked to stderr");
    }

    let parsed: Value = serde_json::from_str(&stdout).unwrap_or(Value::Null);
    let Some(findings) = parsed.as_array() else {
        assert!(parsed.is_array(), "expected JSON array stdout: {stdout}");
        return;
    };

    let expected_count = if cfg!(unix) { 4 } else { 3 };
    assert_eq!(
        findings.len(),
        expected_count,
        "unexpected findings count (duplicates or misses): {stdout}"
    );
    assert!(
        !findings.iter().any(|f| {
            f.get("path")
                .and_then(Value::as_str)
                .is_some_and(|p| p.contains("vendor/ignored.env"))
        }),
        "excluded vendor path must not be reported: {stdout}"
    );
    for (path, rule_id, line) in [
        ("shared.txt", "UIRAPIA-SEC-004", Some(3u64)),
        ("feat.env", "UIRAPIA-SEC-001", None),
        ("evil_merge.env", "UIRAPIA-SEC-002", None),
    ] {
        assert!(
            findings.iter().any(|f| {
                f.get("path").and_then(Value::as_str) == Some(path)
                    && f.get("rule_id").and_then(Value::as_str) == Some(rule_id)
                    && line.is_none_or(|ln| {
                        f.pointer("/start/line").and_then(Value::as_u64) == Some(ln)
                    })
            }),
            "missing finding for {path} ({rule_id}): {stdout}"
        );
    }
    if cfg!(unix) {
        assert!(
            findings.iter().any(|f| {
                f.get("path").and_then(Value::as_str) == Some(cquoted_rel)
                    && f.get("rule_id").and_then(Value::as_str) == Some("UIRAPIA-SEC-001")
            }),
            "missing unquoted C-escaped finding for {cquoted_rel}: {stdout}"
        );
    }
}

fn run_advisories_status_json(root: &Path) -> Value {
    let out = Command::new(uirapia_bin())
        .args(["advisories", "status", "--format", "json"])
        .arg(root)
        .output();
    assert!(out.as_ref().is_ok_and(|o| o.status.code() == Some(0)));
    let stdout = out
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    serde_json::from_str(&stdout).unwrap_or(Value::Null)
}

#[test]
fn cli_and_advisories_status_fail_closed_on_future_mtime() {
    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();
    write_clean_lockfiles(root);

    let cache_path = root.join(".uirapia-advisories.json");
    assert!(fs::write(&cache_path, "[]\n").is_ok());

    if let Ok(file) = fs::OpenOptions::new().write(true).open(&cache_path) {
        let future = SystemTime::now() + Duration::from_secs(3600);
        assert!(file.set_modified(future).is_ok());
    }

    let future_scan = Command::new(uirapia_bin()).arg("scan").arg(root).output();
    assert!(
        future_scan
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(0))
    );
    if let Ok(output) = &future_scan {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("stale advisory cache") && stderr.contains("unknown cache age"),
            "expected stale/unknown-age note on future mtime, got: {stderr}"
        );
    }

    let future_strict = Command::new(uirapia_bin())
        .args(["scan", "--require-fresh-advisories"])
        .arg(root)
        .output();
    assert!(
        future_strict
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(2))
    );
    if let Ok(output) = &future_strict {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("unverified modification time"),
            "expected unverified modification time message, got: {stderr}"
        );
    }

    let parsed = run_advisories_status_json(root);
    assert_eq!(parsed.get("cache_valid"), Some(&json!(true)));
    assert!(
        parsed.get("cache_age_seconds").is_none(),
        "future mtime must omit cache_age_seconds: {parsed}"
    );
    assert_eq!(parsed.get("sync_recommended"), Some(&json!(true)));
}

#[test]
fn cli_and_advisories_status_honor_168h_default_and_max_age_hours() {
    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();
    write_clean_lockfiles(root);

    let cache_path = root.join(".uirapia-advisories.json");
    assert!(fs::write(&cache_path, "[]\n").is_ok());
    if let Ok(file) = fs::OpenOptions::new().write(true).open(&cache_path) {
        let age_48h = SystemTime::now()
            .checked_sub(Duration::from_secs(48 * 3600))
            .unwrap_or(SystemTime::UNIX_EPOCH);
        assert!(file.set_modified(age_48h).is_ok());
    }

    let default_status = run_advisories_status_json(root);
    assert_eq!(
        default_status.get("sync_recommended"),
        Some(&json!(false)),
        "48h cache should be fresh under 168h default: {default_status}"
    );

    let default_scan_strict = Command::new(uirapia_bin())
        .args(["scan", "--require-fresh-advisories"])
        .arg(root)
        .output();
    assert!(
        default_scan_strict
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(0))
    );
    if let Ok(output) = &default_scan_strict {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("uirapia note:"),
            "unexpected note: {stderr}"
        );
    }

    assert!(
        fs::write(
            root.join("uirapia.toml"),
            "[advisories]\nmax_age_hours = 24\n"
        )
        .is_ok()
    );
    let custom_status = run_advisories_status_json(root);
    assert_eq!(
        custom_status.get("sync_recommended"),
        Some(&json!(true)),
        "48h cache must trigger sync_recommended with max_age_hours = 24: {custom_status}"
    );

    let custom_scan_strict = Command::new(uirapia_bin())
        .args(["scan", "--require-fresh-advisories"])
        .arg(root)
        .output();
    assert!(
        custom_scan_strict
            .as_ref()
            .is_ok_and(|o| o.status.code() == Some(2))
    );
}

#[test]
fn cli_advisories_sync_rejects_ssrf_urls_and_http_redirects() {
    use std::io::Read as _;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    let Ok(tmp) = TempDir::new() else {
        return;
    };
    let root = tmp.path();
    write_clean_lockfiles(root);
    let cache_path = root.join(".uirapia-advisories.json");

    for (flag, url) in [
        ("--api-url", "http://localhost./v1"),
        ("--api-url", "http://localhost.evil.com/v1"),
        ("--api-url", "http://127.0.0.1@evil.com/v1"),
        ("--api-url", "https://user:pass@api.osv.dev/v1"),
        ("--epss-url", "http://localhost./epss"),
        ("--epss-url", "http://user@127.0.0.1/epss"),
        ("--kev-url", "http://localhost.evil.com/kev.json"),
    ] {
        let out = Command::new(uirapia_bin())
            .args(["advisories", "sync", "--no-enrich", flag, url])
            .arg(root)
            .output();
        assert!(
            out.as_ref().is_ok_and(|o| o.status.code() == Some(2)
                && String::from_utf8_lossy(&o.stderr).contains("refusing")),
            "expected exit code 2 and refusal message for {flag} {url}: {out:?}"
        );
        assert!(
            !cache_path.exists(),
            "cache file must not be created on rejected URL {url}"
        );
    }

    let Ok(redir_listener) = TcpListener::bind("127.0.0.1:0") else {
        return;
    };
    let Ok(redir_addr) = redir_listener.local_addr() else {
        return;
    };
    let Ok(trap_listener) = TcpListener::bind("127.0.0.1:0") else {
        return;
    };
    let Ok(trap_addr) = trap_listener.local_addr() else {
        return;
    };
    let _ = trap_listener.set_nonblocking(true);

    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_hits_srv = Arc::clone(&trap_hits);
    let redir_srv = thread::spawn(move || {
        if let Some(mut stream) =
            accept_with_timeout(&redir_listener, std::time::Duration::from_secs(2))
        {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{trap_addr}/trap\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        if trap_listener.accept().is_ok() {
            trap_hits_srv.fetch_add(1, Ordering::SeqCst);
        }
    });

    let api_url = format!("http://{redir_addr}/v1");
    let redir_out = Command::new(uirapia_bin())
        .args(["advisories", "sync", "--no-enrich", "--api-url", &api_url])
        .arg(root)
        .output();
    let _ = redir_srv.join();
    assert!(
        redir_out.as_ref().is_ok_and(|o| o.status.code() == Some(3)),
        "expected exit code 3 on HTTP redirect: {redir_out:?}"
    );
    if let Ok(output) = &redir_out {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("redirect"),
            "expected redirect refusal on stderr, got: {stderr}"
        );
    }
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "redirect trap listener must receive 0 connections"
    );
    assert!(!cache_path.exists());
}
