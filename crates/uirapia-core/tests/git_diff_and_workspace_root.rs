// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use uirapia_core::{
    UirapiaConfig, discover_workspace_root, git_changed_rel_paths, has_symlink_between,
    parse_uirapia_config_toml, read_bounded_regular_file, safe_write_file_atomic_no_symlink,
    sanitize_snippet,
};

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

#[test]
fn git_changed_rel_paths_handles_spaces_quotes_and_non_ascii_via_nul_delimiters() {
    let Ok(tmp) = tempfile::tempdir() else {
        return;
    };
    let root = tmp.path();
    run_isolated_git(root, &["init", "-q"]);
    run_isolated_git(root, &["config", "user.email", "ci@uirapia.dev"]);
    run_isolated_git(root, &["config", "user.name", "Uirapia CI"]);
    assert!(fs::write(root.join("init.txt"), "ok\n").is_ok());
    run_isolated_git(root, &["add", "."]);
    run_isolated_git(root, &["commit", "-q", "-m", "init"]);

    let special_names = [
        " leading_space.py",
        "trailing_space.py ",
        "café_unicode.py",
        "with \"quote\".py",
    ];
    for name in special_names {
        assert!(fs::write(root.join(name), "x = 1\n").is_ok());
    }
    // Track one special file and modify it so both `diff -z` and `ls-files -z` are exercised.
    run_isolated_git(root, &["add", "with \"quote\".py", " leading_space.py"]);
    run_isolated_git(root, &["commit", "-q", "-m", "track special filenames"]);
    assert!(fs::write(root.join("with \"quote\".py"), "x = 2\n").is_ok());
    assert!(fs::write(root.join(" leading_space.py"), "x = 2\n").is_ok());

    let changed = git_changed_rel_paths(root, "HEAD");
    assert!(changed.is_ok(), "git_changed_rel_paths failed: {changed:?}");
    if let Ok(paths) = changed {
        for name in special_names {
            assert!(
                paths.contains(&PathBuf::from(name)),
                "missing path `{name:?}` in {paths:?}"
            );
        }
    }
}

#[test]
fn discover_workspace_root_handles_bare_relative_filename() {
    for raw in [
        "Cargo.toml",
        "does_not_exist_12345.rs",
        "nested/nonexistent/file.rs",
        "./nested/../missing.rs",
        "",
    ] {
        let root = discover_workspace_root(Path::new(raw));
        assert!(!root.as_os_str().is_empty(), "empty root for `{raw}`");
        assert!(
            root.is_absolute(),
            "non-absolute root for `{raw}`: {root:?}"
        );
        assert!(
            root.join("uirapia.toml").is_file(),
            "missing uirapia.toml under root {root:?} for `{raw}`"
        );
    }

    let root_escaped = discover_workspace_root(Path::new("/../../nonexistent_dir_123/file.rs"));
    assert!(root_escaped.is_absolute());
    assert!(!root_escaped.to_string_lossy().contains(".."));
}

#[test]
fn symlinked_dir_parent_discovery_and_config_bounds_work() {
    let Ok(tmp) = tempfile::tempdir() else {
        return;
    };
    let root = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());

    // Empty and missing uirapia.toml return Ok(default).
    assert!(UirapiaConfig::load_from_root(&root).is_ok());

    // Oversized uirapia.toml (> 1 MiB) is rejected.
    let big_cfg = format!("# {}\n", "a".repeat(1024 * 1024 + 16));
    assert!(fs::write(root.join("uirapia.toml"), big_cfg).is_ok());
    assert!(UirapiaConfig::load_from_root(&root).is_err());
    let _ = fs::remove_file(root.join("uirapia.toml"));

    // Non-regular directory named `uirapia.toml` is rejected.
    assert!(fs::create_dir_all(root.join("uirapia.toml")).is_ok());
    assert!(UirapiaConfig::load_from_root(&root).is_err());
    let _ = fs::remove_dir(root.join("uirapia.toml"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sub_ws = root.join("real/sub");
        assert!(fs::create_dir_all(&sub_ws).is_ok());
        assert!(
            fs::write(
                root.join("real/uirapia.toml"),
                "[scan]\nfail_on = \"high\"\n"
            )
            .is_ok()
        );
        assert!(symlink(&sub_ws, root.join("link_sub")).is_ok());

        // `link_sub/../missing.rs` must resolve via symlink target `real/sub/..` = `real`, not lexical `root`.
        let discovered = discover_workspace_root(&root.join("link_sub/../missing.rs"));
        assert_eq!(discovered, root.join("real"));

        let cfg_link_dir = root.join("cfg_link");
        assert!(fs::create_dir_all(&cfg_link_dir).is_ok());
        assert!(
            symlink(
                root.join("real/uirapia.toml"),
                cfg_link_dir.join("uirapia.toml")
            )
            .is_ok()
        );
        let sym_cfg = UirapiaConfig::load_from_root(&cfg_link_dir);
        assert!(sym_cfg.is_err());
        assert!(
            sym_cfg
                .err()
                .is_some_and(|e| e.to_string().contains("refusing symlinked config file"))
        );
    }

    // Large unsanitized input caps cleanly at 240 chars + "..." in linear time.
    let long_raw = format!("prefix\x1b[31m{}\u{202E}tail", "z".repeat(10_000));
    let sanitized = sanitize_snippet(&long_raw);
    assert!(sanitized.ends_with("..."));
    assert_eq!(sanitized.chars().count(), 243);
}

#[test]
fn uirapia_config_strict_schema_and_bounded_io_integration() {
    let Ok(tmp) = tempfile::tempdir() else {
        return;
    };
    let root = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());

    assert!(parse_uirapia_config_toml("[scan]\nmax_file_bytes = 0\n").is_err());
    assert!(parse_uirapia_config_toml("[scan]\nunknown_key = 1\n").is_err());

    let cfg_path = root.join("uirapia.toml");
    assert!(safe_write_file_atomic_no_symlink(&cfg_path, b"[scan]\nmax_file_bytes = 0\n").is_ok());
    assert!(UirapiaConfig::load_from_root(&root).is_err());

    assert!(safe_write_file_atomic_no_symlink(&cfg_path, b"[scan]\nfail-on = \"high\"\n").is_ok());
    assert!(UirapiaConfig::load_from_root(&root).is_err());

    assert!(
        safe_write_file_atomic_no_symlink(&cfg_path, b"[scan]\nmax_file_bytes = 1024\n").is_ok()
    );
    assert!(UirapiaConfig::load_from_root(&root).is_ok());

    let payload = read_bounded_regular_file(&cfg_path, 1024, true);
    assert!(payload.is_ok());
    assert!(read_bounded_regular_file(&cfg_path, 4, true).is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let ws = root.join("ws");
        assert!(fs::create_dir_all(ws.join("src")).is_ok());
        assert!(fs::write(ws.join("src/app.py"), "x = 1\n").is_ok());
        let alias = root.join("alias");
        assert!(symlink(&root, &alias).is_ok());
        assert!(!has_symlink_between(&ws, &alias.join("ws/src/app.py")));
        let interior_link = ws.join("src_link");
        assert!(symlink(ws.join("src"), &interior_link).is_ok());
        assert!(has_symlink_between(&ws, &interior_link.join("app.py")));
    }
}

#[test]
fn git_changed_rel_paths_neutralizes_hostile_repo_diff_external_and_fsmonitor() {
    let Ok(tmp) = tempfile::tempdir() else {
        return;
    };
    let root = tmp.path();
    let marker = root.join("hostile_marker");
    run_isolated_git(root, &["init", "-q"]);
    run_isolated_git(root, &["config", "user.email", "ci@uirapia.dev"]);
    run_isolated_git(root, &["config", "user.name", "Uirapia CI"]);
    assert!(fs::write(root.join("app.py"), "x = 1\n").is_ok());
    run_isolated_git(root, &["add", "app.py"]);
    run_isolated_git(root, &["commit", "-q", "-m", "init"]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let hook_dir = root.join("evil-hooks");
        assert!(fs::create_dir_all(&hook_dir).is_ok());
        let script = root.join("evil.sh");
        let body = format!("#!/bin/sh\ntouch '{}'\n", marker.display());
        assert!(fs::write(&script, body).is_ok());
        let mut perms = fs::metadata(&script)
            .map_or_else(|_| fs::Permissions::from_mode(0o755), |m| m.permissions());
        perms.set_mode(0o755);
        assert!(fs::set_permissions(&script, perms).is_ok());
        let script_str = script.to_string_lossy().into_owned();
        let hook_str = hook_dir.to_string_lossy().into_owned();
        assert!(fs::copy(&script, hook_dir.join("post-checkout")).is_ok());
        run_isolated_git(root, &["config", "diff.external", &script_str]);
        run_isolated_git(root, &["config", "core.fsmonitor", &script_str]);
        run_isolated_git(root, &["config", "core.hooksPath", &hook_str]);
        run_isolated_git(root, &["config", "core.sshCommand", &script_str]);
    }
    #[cfg(not(unix))]
    {
        run_isolated_git(root, &["config", "diff.external", "false"]);
        run_isolated_git(root, &["config", "core.fsmonitor", "false"]);
        run_isolated_git(root, &["config", "core.hooksPath", "nonexistent"]);
    }

    assert!(fs::write(root.join("app.py"), "x = 2\n").is_ok());
    let changed = git_changed_rel_paths(root, "HEAD");
    assert!(changed.is_ok(), "git_changed_rel_paths failed: {changed:?}");
    if let Ok(paths) = changed {
        assert!(paths.contains(&PathBuf::from("app.py")));
    }
    assert!(
        !marker.exists(),
        "hostile git config command must never execute"
    );
}
