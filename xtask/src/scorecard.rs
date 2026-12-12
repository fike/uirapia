// SPDX-License-Identifier: Apache-2.0

//! Local `OpenSSF` Scorecard snapshot audit (`cargo xtask scorecard-local`).

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs as unix_fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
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

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_root = env_temp_dir().join(format!("uirapia-scorecard-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&tmp_root)
        .map_err(|err| format!("failed creating {}: {err}", tmp_root.display()))?;
    let _guard = TempDirGuard(tmp_root.clone());

    let snap_dir = tmp_root.join("repo");
    fs::create_dir_all(&snap_dir)
        .map_err(|err| format!("failed creating {}: {err}", snap_dir.display()))?;

    stage_clean_snapshot(root, &snap_dir)?;
    make_world_readable(&tmp_root)?;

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

    if output.stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "OpenSSF Scorecard container produced empty output ({}): {stderr}",
            output.status
        ));
    }

    let json = String::from_utf8(output.stdout)
        .map_err(|err| format!("invalid UTF-8 from OpenSSF Scorecard: {err}"))?;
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
        // Include untracked `.sumex/` pipeline definitions when testing pre-commit edits.
        let sumex_dir = root.join(".sumex");
        if sumex_dir.is_dir() {
            collect_dir_rel_paths(root, &sumex_dir, &mut rel_paths)?;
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
    let Some((_, after_key)) = json.split_once("\"checks\"") else {
        return Err("missing `\"checks\"` array in Scorecard JSON".to_string());
    };
    let Some(arr_start) = after_key.find('[') else {
        return Err("malformed `\"checks\"` array in Scorecard JSON".to_string());
    };
    let array_slice = after_key
        .get(arr_start..)
        .ok_or_else(|| "failed slicing `\"checks\"` array".to_string())?;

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
    use super::{ScorecardCheck, evaluate_required_checks, parse_scorecard_checks};

    #[test]
    fn parses_scorecard_checks_and_enforces_thresholds() -> Result<(), String> {
        let sample = r#"{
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
}
