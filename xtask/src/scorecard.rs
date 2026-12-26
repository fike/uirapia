// SPDX-License-Identifier: Apache-2.0

//! Local `OpenSSF` Scorecard snapshot audit (`cargo xtask scorecard-local`).

use std::collections::BTreeSet;
use std::collections::hash_map::RandomState;
use std::fs::{self, DirBuilder};
use std::hash::BuildHasher;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs as unix_fs;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const SCORECARD_IMAGE: &str = "ghcr.io/ossf/scorecard@sha256:70b14bcf41b0a1dda48742257a95bf284f81a6dca866e5c96e3f533bb102666f";

const REQUIRED_MINS: &[(&str, i64)] = &[
    ("Binary-Artifacts", 10),
    ("Dangerous-Workflow", 10),
    ("Dependency-Update-Tool", 10),
    ("Fuzzing", 10),
    ("License", 9),
    ("Packaging", 10),
    ("Pinned-Dependencies", 10),
    ("SAST", 10),
    ("Security-Policy", 10),
    ("Token-Permissions", 10),
    ("Vulnerabilities", 10),
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct ScorecardCheck {
    name: String,
    score: i64,
    reason: String,
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn validate_scorecard_workflow_concurrency(yaml: &str) -> Result<(), String> {
    let mut in_concurrency = false;
    let mut found_cancel = false;
    for raw_line in yaml.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len().saturating_sub(raw_line.trim_start().len());
        if indent == 0 {
            in_concurrency = trimmed == "concurrency:" || trimmed.starts_with("concurrency:");
            continue;
        }
        if !in_concurrency {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("cancel-in-progress:") {
            let value = rest.trim();
            found_cancel = true;
            if value.eq_ignore_ascii_case("true") {
                return Err(
                    ".github/workflows/scorecard.yml must not unconditionally set `cancel-in-progress: true` (cancels pushes on `main`)"
                        .to_string(),
                );
            }
            let safe = value.eq_ignore_ascii_case("false")
                || value.contains("refs/heads/main")
                || value.contains("github.event_name == 'pull_request'");
            if !safe {
                return Err(format!(
                    ".github/workflows/scorecard.yml `cancel-in-progress: {value}` must protect `refs/heads/main` from cancellation"
                ));
            }
        }
    }
    if !found_cancel {
        return Err(
            ".github/workflows/scorecard.yml missing `concurrency.cancel-in-progress` guardrail protecting `refs/heads/main`"
                .to_string(),
        );
    }
    Ok(())
}

pub(crate) fn check_scorecard_workflow_concurrency(root: &Path) -> Result<(), String> {
    let path = root.join(".github/workflows/scorecard.yml");
    let yaml = fs::read_to_string(&path)
        .map_err(|err| format!("failed reading {}: {err}", path.display()))?;
    validate_scorecard_workflow_concurrency(&yaml)
}

pub(crate) fn run(root: &Path) -> Result<(), String> {
    if !Command::new("docker")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
    {
        return Err(
            "`docker` binary not found or unreachable; install Docker to run `cargo xtask scorecard-local`"
                .to_string(),
        );
    }

    let tmp_root = create_private_temp_dir(&env_temp_dir())?;
    let _guard = TempDirGuard(tmp_root.clone());

    let snap_dir = tmp_root.join("repo");
    fs::create_dir_all(&snap_dir)
        .map_err(|err| format!("failed creating {}: {err}", snap_dir.display()))?;

    stage_clean_snapshot(root, &snap_dir)?;
    make_world_readable(&snap_dir)?;

    let mount_arg = format!("{}:/repo:ro", snap_dir.display());
    let _ = writeln!(
        io::stdout(),
        "xtask scorecard-local: running OpenSSF Scorecard ({SCORECARD_IMAGE})..."
    );
    let output = Command::new("docker")
        .args([
            "run",
            "--rm",
            "-v",
            &mount_arg,
            SCORECARD_IMAGE,
            "--local=/repo",
            "--format=json",
        ])
        .output()
        .map_err(|err| format!("failed spawning `docker run`: {err}"))?;

    let json = check_docker_output(&output)?;
    let checks = parse_scorecard_checks(&json)?;
    if checks.is_empty() {
        return Err("OpenSSF Scorecard JSON contained zero checks".to_string());
    }

    for chk in &checks {
        let _ = writeln!(
            io::stdout(),
            "  - {:<24} {:>2}/10 | {}",
            chk.name,
            chk.score,
            chk.reason
        );
    }

    evaluate_required_checks(&checks)?;
    let _ = writeln!(
        io::stdout(),
        "xtask scorecard-local: all {} required OpenSSF Scorecard checks PASSED.",
        REQUIRED_MINS.len()
    );
    Ok(())
}

fn env_temp_dir() -> PathBuf {
    std::env::temp_dir()
}

fn create_private_temp_dir(base: &Path) -> Result<PathBuf, String> {
    for attempt in 0u32..16 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let nonce = RandomState::new().hash_one((std::process::id(), nanos, attempt));
        let candidate = base.join(format!(
            "uirapia-scorecard-{}-{nonce:016x}-{attempt}",
            std::process::id()
        ));
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(format!(
                    "failed creating private temp dir {}: {err}",
                    candidate.display()
                ));
            }
        }
    }
    Err("failed allocating unique private temp dir for scorecard-local".to_string())
}

fn check_docker_output(output: &Output) -> Result<String, String> {
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout_full = String::from_utf8_lossy(&output.stdout);
        let stdout_head: String = stdout_full.chars().take(240).collect();
        return Err(format!(
            "OpenSSF Scorecard container failed ({}): stderr={stderr} stdout={stdout_head}",
            output.status
        ));
    }
    if output.stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "OpenSSF Scorecard container produced empty output ({}): {stderr}",
            output.status
        ));
    }
    String::from_utf8(output.stdout.clone())
        .map_err(|err| format!("invalid UTF-8 from OpenSSF Scorecard: {err}"))
}

fn stage_clean_snapshot(root: &Path, snap_dir: &Path) -> Result<(), String> {
    let mut rel_paths = BTreeSet::new();
    if root.join(".git").exists() {
        let out = Command::new("git")
            .args(["-c", "core.fsmonitor=false", "ls-files", "-z", "--cached"])
            .current_dir(root)
            .output()
            .map_err(|err| format!("failed running `git ls-files`: {err}"))?;
        if !out.status.success() {
            return Err(format!("`git ls-files` failed with {}", out.status));
        }
        for raw in out.stdout.split(|&b| b == 0) {
            if raw.is_empty() {
                continue;
            }
            let rel = String::from_utf8(raw.to_vec())
                .map_err(|err| format!("non-UTF-8 path in git index: {err}"))?;
            rel_paths.insert(rel);
        }
        // Include untracked `.sumex/`, `.github/`, and `fuzz/corpus/` when testing pre-commit edits.
        for overlay in [".sumex", ".github", "fuzz/corpus"] {
            let dir = root.join(overlay);
            if dir.is_dir() {
                collect_dir_rel_paths(root, &dir, &mut rel_paths)?;
            }
        }
    } else {
        collect_dir_rel_paths(root, root, &mut rel_paths)?;
    }

    for rel in rel_paths {
        let src = root.join(&rel);
        let dst = snap_dir.join(&rel);
        let Ok(meta) = fs::symlink_metadata(&src) else {
            continue;
        };
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("failed creating {}: {err}", parent.display()))?;
        }
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&src)
                .map_err(|err| format!("failed reading symlink {}: {err}", src.display()))?;
            create_symlink(&target, &dst)?;
        } else if meta.is_file() {
            fs::copy(&src, &dst).map_err(|err| {
                format!(
                    "failed copying {} to {}: {err}",
                    src.display(),
                    dst.display()
                )
            })?;
        }
    }
    Ok(())
}

fn collect_dir_rel_paths(
    root: &Path,
    dir: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed reading {}: {err}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git" | "target" | ".site-dist" | "node_modules"
        ) || name_str.starts_with(".sumex-data")
            || name_str.starts_with("mutants.out")
        {
            continue;
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| format!("failed stating {}: {err}", path.display()))?;
        if meta.is_dir() && !meta.file_type().is_symlink() {
            collect_dir_rel_paths(root, &path, out)?;
        } else {
            let rel = path
                .strip_prefix(root)
                .map_err(|err| err.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(rel);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn create_symlink(target: &Path, dst: &Path) -> Result<(), String> {
    unix_fs::symlink(target, dst)
        .map_err(|err| format!("failed symlinking {}: {err}", dst.display()))
}

#[cfg(not(unix))]
fn create_symlink(_target: &Path, _dst: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn make_world_readable(dir: &Path) -> Result<(), String> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let meta = fs::symlink_metadata(&cur)
            .map_err(|err| format!("failed stating {}: {err}", cur.display()))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            fs::set_permissions(&cur, fs::Permissions::from_mode(0o755))
                .map_err(|err| format!("failed chmod {}: {err}", cur.display()))?;
            let entries = fs::read_dir(&cur)
                .map_err(|err| format!("failed reading {}: {err}", cur.display()))?;
            for entry in entries {
                let entry = entry.map_err(|err| err.to_string())?;
                stack.push(entry.path());
            }
        } else {
            let mode = meta.permissions().mode() | 0o444;
            fs::set_permissions(&cur, fs::Permissions::from_mode(mode))
                .map_err(|err| format!("failed chmod {}: {err}", cur.display()))?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn make_world_readable(_dir: &Path) -> Result<(), String> {
    Ok(())
}

fn parse_scorecard_checks(json: &str) -> Result<Vec<ScorecardCheck>, String> {
    let val_start = find_top_level_value_start(json, "checks")
        .ok_or_else(|| "missing top-level `\"checks\"` array in Scorecard JSON".to_string())?;
    let array_slice = json
        .get(val_start..)
        .map(str::trim_start)
        .filter(|s| s.starts_with('['))
        .ok_or_else(|| "malformed top-level `\"checks\"` array in Scorecard JSON".to_string())?;

    let mut checks = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    let mut obj_depth = 0usize;
    let mut obj_start: Option<usize> = None;

    for (idx, ch) in array_slice.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => {
                if obj_depth == 0 {
                    obj_start = Some(idx);
                }
                obj_depth += 1;
            }
            '}' => {
                if obj_depth == 0 {
                    return Err("unbalanced `}` in Scorecard JSON".to_string());
                }
                obj_depth -= 1;
                if obj_depth == 0
                    && let Some(start) = obj_start.take()
                {
                    let end = idx + ch.len_utf8();
                    let obj_str = array_slice
                        .get(start..end)
                        .ok_or_else(|| "failed slicing Scorecard check object".to_string())?;
                    checks.push(parse_single_check_object(obj_str)?);
                }
            }
            ']' if obj_depth == 0 => break,
            _ => {}
        }
    }

    Ok(checks)
}

fn parse_single_check_object(obj: &str) -> Result<ScorecardCheck, String> {
    let name = extract_top_level_json_string(obj, "name")
        .ok_or_else(|| format!("Scorecard check missing `name`: {obj}"))?;
    let score = extract_top_level_json_int(obj, "score")
        .ok_or_else(|| format!("Scorecard check `{name}` missing integer `score`"))?;
    let reason = extract_top_level_json_string(obj, "reason").unwrap_or_default();
    Ok(ScorecardCheck {
        name,
        score,
        reason,
    })
}

fn find_top_level_value_start(obj: &str, target_key: &str) -> Option<usize> {
    let mut in_string = false;
    let mut escaped = false;
    let mut depth = 0usize;
    let mut str_start: Option<usize> = None;
    let mut last_key_at_depth1: Option<(String, usize)> = None;

    for (idx, ch) in obj.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '"' {
                in_string = false;
                if depth == 1
                    && let Some(start) = str_start.take()
                    && let Some(raw_key) = obj.get(start..idx)
                {
                    last_key_at_depth1 = Some((raw_key.to_string(), idx + 1));
                }
            }
            continue;
        }
        match ch {
            '"' => {
                in_string = true;
                if depth == 1 {
                    str_start = Some(idx + 1);
                }
            }
            '{' | '[' => {
                depth += 1;
                last_key_at_depth1 = None;
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                last_key_at_depth1 = None;
            }
            ':' if depth == 1 => {
                if let Some((key, end_idx)) = last_key_at_depth1.take()
                    && idx >= end_idx
                    && key == target_key
                {
                    return Some(idx + 1);
                }
            }
            ',' if depth == 1 => {
                last_key_at_depth1 = None;
            }
            _ => {}
        }
    }
    None
}

fn extract_top_level_json_string(obj: &str, key: &str) -> Option<String> {
    let val_start = find_top_level_value_start(obj, key)?;
    let tail = obj.get(val_start..)?.trim_start();
    let after_open = tail.strip_prefix('"')?;
    let mut out = String::new();
    let mut escaped = false;
    for ch in after_open.chars() {
        if escaped {
            out.push(match ch {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                other => other,
            });
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            return Some(out);
        }
        out.push(ch);
    }
    None
}

fn extract_top_level_json_int(obj: &str, key: &str) -> Option<i64> {
    let val_start = find_top_level_value_start(obj, key)?;
    let tail = obj.get(val_start..)?.trim_start();
    let mut end = 0usize;
    for (idx, ch) in tail.char_indices() {
        if ch.is_ascii_digit() || (idx == 0 && ch == '-') {
            end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    tail.get(..end)?.parse::<i64>().ok()
}

fn evaluate_required_checks(checks: &[ScorecardCheck]) -> Result<(), String> {
    let mut failed = Vec::new();
    for &(name, minimum) in REQUIRED_MINS {
        let actual = checks
            .iter()
            .find(|c| c.name == name)
            .map_or(-1, |c| c.score);
        if actual < minimum {
            failed.push(format!("{name} ({actual} < {minimum})"));
        }
    }
    if !failed.is_empty() {
        return Err(format!(
            "required OpenSSF Scorecard checks below threshold: {}",
            failed.join(", ")
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::make_world_readable;
    use super::{
        ScorecardCheck, TempDirGuard, check_docker_output, create_private_temp_dir,
        evaluate_required_checks, parse_scorecard_checks, stage_clean_snapshot,
    };
    use std::fs;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Output};

    #[test]
    fn parses_scorecard_checks_and_enforces_thresholds() -> Result<(), String> {
        let sample = r#"{
          "meta": { "note": "decoy \"checks\": [{\"name\":\"fake\",\"score\":0}]", "checks": [] },
          "score": 10.0,
          "checks": [
            {"details":null,"score":10,"reason":"no binaries found","name":"Binary-Artifacts","documentation":{"url":"https://example.invalid","short":"desc"}},
            {"details":["Warn: example \"quote\""],"score":10,"reason":"pinned","name":"Pinned-Dependencies"},
            {"score":9,"reason":"license file detected","name":"License"},
            {"score":10,"reason":"ok","name":"Dangerous-Workflow"},
            {"score":10,"reason":"ok","name":"Dependency-Update-Tool"},
            {"score":10,"reason":"ok","name":"Fuzzing"},
            {"score":10,"reason":"ok","name":"Packaging"},
            {"score":10,"reason":"ok","name":"SAST"},
            {"score":10,"reason":"ok","name":"Security-Policy"},
            {"score":10,"reason":"ok","name":"Token-Permissions"},
            {"score":10,"reason":"ok","name":"Vulnerabilities"}
          ]
        }"#;

        let checks = parse_scorecard_checks(sample)?;
        assert_eq!(checks.len(), 11);
        let first = checks
            .first()
            .ok_or_else(|| "expected first check".to_string())?;
        assert_eq!(
            first,
            &ScorecardCheck {
                name: "Binary-Artifacts".to_string(),
                score: 10,
                reason: "no binaries found".to_string(),
            }
        );
        evaluate_required_checks(&checks)?;

        let mut degraded = checks;
        let second = degraded
            .get_mut(1)
            .ok_or_else(|| "expected second check".to_string())?;
        second.score = 7;
        let err = evaluate_required_checks(&degraded)
            .err()
            .ok_or_else(|| "expected threshold failure".to_string())?;
        assert!(err.contains("Pinned-Dependencies (7 < 10)"));
        Ok(())
    }

    #[test]
    fn scorecard_private_temp_docker_exit_and_github_staging() -> Result<(), String> {
        let tmp_a = create_private_temp_dir(&std::env::temp_dir())?;
        let _guard_a = TempDirGuard(tmp_a.clone());
        let tmp_b = create_private_temp_dir(&std::env::temp_dir())?;
        let _guard_b = TempDirGuard(tmp_b.clone());
        assert_ne!(tmp_a, tmp_b);
        #[cfg(unix)]
        {
            let mode = fs::metadata(&tmp_a)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }

        let fail_status = Command::new("false").status().map_err(|e| e.to_string())?;
        let bad_out = Output {
            status: fail_status,
            stdout: br#"{"checks":[]}"#.to_vec(),
            stderr: b"boom".to_vec(),
        };
        assert!(check_docker_output(&bad_out).is_err());

        let repo = tmp_a.join("repo");
        let snap = tmp_a.join("snap");
        fs::create_dir_all(repo.join(".github/workflows")).map_err(|e| e.to_string())?;
        fs::create_dir_all(repo.join(".sumex")).map_err(|e| e.to_string())?;
        fs::create_dir_all(&snap).map_err(|e| e.to_string())?;
        let init_ok = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .is_ok_and(|s| s.success());
        if init_ok {
            fs::write(repo.join("tracked.txt"), "ok").map_err(|e| e.to_string())?;
            let _ = Command::new("git")
                .args(["add", "tracked.txt"])
                .current_dir(&repo)
                .status();
            fs::write(repo.join(".github/workflows/new.yml"), "name: new\n")
                .map_err(|e| e.to_string())?;
            fs::write(repo.join(".sumex/pipeline.ts"), "export default {};\n")
                .map_err(|e| e.to_string())?;
            fs::create_dir_all(repo.join("fuzz/corpus/demo")).map_err(|e| e.to_string())?;
            fs::write(repo.join("fuzz/corpus/demo/seed"), "raw").map_err(|e| e.to_string())?;
            fs::write(repo.join("untracked.tmp"), "ignore").map_err(|e| e.to_string())?;

            stage_clean_snapshot(&repo, &snap)?;
            assert!(snap.join("tracked.txt").is_file());
            assert!(snap.join(".github/workflows/new.yml").is_file());
            assert!(snap.join(".sumex/pipeline.ts").is_file());
            assert!(snap.join("fuzz/corpus/demo/seed").is_file());
            assert!(!snap.join("untracked.tmp").exists());
        }
        Ok(())
    }

    #[test]
    fn scorecard_non_git_staging_world_readable_and_error_paths() -> Result<(), String> {
        let tmp = create_private_temp_dir(&std::env::temp_dir())?;
        let _guard = TempDirGuard(tmp.clone());
        let src = tmp.join("non-git");
        let snap = tmp.join("snap");
        fs::create_dir_all(src.join("sub")).map_err(|e| e.to_string())?;
        fs::create_dir_all(&snap).map_err(|e| e.to_string())?;
        fs::write(src.join("sub/ok.txt"), "ok").map_err(|e| e.to_string())?;
        for ignored in [
            "target/a",
            ".site-dist/b",
            "node_modules/c",
            ".sumex-data-1/d",
            "mutants.out/e",
        ] {
            let p = src.join(ignored);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(&p, "skip").map_err(|e| e.to_string())?;
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink("sub/ok.txt", src.join("link.txt"))
            .map_err(|e| e.to_string())?;

        stage_clean_snapshot(&src, &snap)?;
        assert!(snap.join("sub/ok.txt").is_file());
        assert!(!snap.join("target/a").exists());
        assert!(!snap.join(".site-dist/b").exists());
        assert!(!snap.join("node_modules/c").exists());
        assert!(!snap.join(".sumex-data-1/d").exists());
        assert!(!snap.join("mutants.out/e").exists());
        #[cfg(unix)]
        {
            assert!(
                fs::symlink_metadata(snap.join("link.txt"))
                    .map_err(|e| e.to_string())?
                    .file_type()
                    .is_symlink()
            );
            make_world_readable(&snap)?;
            let mode = fs::metadata(snap.join("sub/ok.txt"))
                .map_err(|e| e.to_string())?
                .permissions()
                .mode();
            assert_eq!(mode & 0o444, 0o444);
        }

        let ok_status = Command::new("true").status().map_err(|e| e.to_string())?;
        assert_eq!(
            check_docker_output(&Output {
                status: ok_status,
                stdout: b"{\"checks\":[]}".to_vec(),
                stderr: Vec::new(),
            })?,
            "{\"checks\":[]}"
        );
        assert!(
            check_docker_output(&Output {
                status: ok_status,
                stdout: Vec::new(),
                stderr: b"empty".to_vec(),
            })
            .is_err()
        );
        assert!(
            check_docker_output(&Output {
                status: ok_status,
                stdout: vec![0xff],
                stderr: Vec::new(),
            })
            .is_err()
        );

        let escaped = parse_scorecard_checks(
            r#"{"checks":[{"name":"License","score":10,"reason":"a\nb\rc\t\"ok\""}]}"#,
        )?;
        assert_eq!(
            escaped.first().map(|c| c.reason.as_str()),
            Some("a\nb\rc\t\"ok\"")
        );
        for bad in [
            r#"{"other":[]}"#,
            r#"{"checks":[}]}"#,
            r#"{"checks":[{"score":10}]}"#,
            r#"{"checks":[{"name":"X"}]}"#,
        ] {
            assert!(
                parse_scorecard_checks(bad).is_err(),
                "expected scorecard parse error for `{bad}`"
            );
        }
        Ok(())
    }

    #[test]
    fn validate_scorecard_workflow_concurrency_guards_main_pushes() -> Result<(), String> {
        use super::validate_scorecard_workflow_concurrency;

        let main_safe = "name: Scorecard\nconcurrency:\n  group: x\n  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}\npermissions: {}\n";
        validate_scorecard_workflow_concurrency(main_safe)?;

        let always_queue =
            "name: Scorecard\nconcurrency:\n  group: x\n  cancel-in-progress: false\n";
        validate_scorecard_workflow_concurrency(always_queue)?;

        let pr_only = "name: Scorecard\nconcurrency:\n  group: x\n  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\n";
        validate_scorecard_workflow_concurrency(pr_only)?;

        assert!(
            validate_scorecard_workflow_concurrency(
                "name: Scorecard\nconcurrency:\n  group: x\n  cancel-in-progress: true\n"
            )
            .is_err()
        );
        assert!(
            validate_scorecard_workflow_concurrency(
                "name: Scorecard\nconcurrency:\n  group: x\n  cancel-in-progress: ${{ github.actor != 'bot' }}\n"
            )
            .is_err()
        );
        assert!(validate_scorecard_workflow_concurrency("name: Scorecard\non: push\n").is_err());
        Ok(())
    }
}
