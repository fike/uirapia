// SPDX-License-Identifier: Apache-2.0

//! Workspace-confined persistence for `uirapia_triage_vex` (`OpenVEX` v0.2.0 & `.uirapia-baseline.json`).

use std::fs;
use std::path::{Component, Path, PathBuf};

use serde_json::{Value, json};
use uirapia_core::{
    Baseline, BaselineEntry, DEFAULT_MAX_FILE_BYTES, is_bidi_override, normalize_rel_path,
    sanitize_snippet, validate_finding_fingerprint,
};
use uirapia_mcp::TriageVexRequest;
use uirapia_sarif::{
    VexTriageInput, parse_openvex_json, to_openvex_json_pretty, upsert_openvex_triage,
    validate_openvex_justification, validate_openvex_status,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetFormat {
    Baseline,
    OpenVex,
}

impl TargetFormat {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::OpenVex => "openvex",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "baseline" => Ok(Self::Baseline),
            "openvex" => Ok(Self::OpenVex),
            _ => Err(format!(
                "invalid triage format `{raw}` (expected `baseline` or `openvex`)"
            )),
        }
    }
}

fn validate_rule_id(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed
            .chars()
            .any(|c| c.is_control() || is_bidi_override(c))
    {
        return Err(format!(
            "invalid rule_id `{raw}` (expected 1..=128 non-control characters)"
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_optional_purl(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !trimmed.starts_with("pkg:")
        || trimmed.len() > 512
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_bidi_override(c))
    {
        return Err(format!(
            "invalid purl `{trimmed}` (expected valid `pkg:` URI <= 512 chars without whitespace)"
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn validate_triage_rationale(
    raw: &str,
    status: &str,
    vex_justification: Option<&str>,
) -> Result<(String, Option<&'static str>), String> {
    let validated_vj = match vex_justification {
        Some(vj) => {
            if status != "not_affected" {
                return Err(
                    "`vex_justification` is only valid when `status` is `not_affected`".to_string(),
                );
            }
            Some(validate_openvex_justification(vj)?)
        }
        None => None,
    };

    let cleaned = sanitize_snippet(raw).trim().to_string();
    if cleaned.chars().count() < 8 {
        return Err(
            "invalid `justification`: provide at least 8 descriptive non-control characters"
                .to_string(),
        );
    }

    let formatted = match validated_vj {
        Some(vj) if !cleaned.to_ascii_lowercase().contains(vj) => format!("{vj}: {cleaned}"),
        _ => cleaned,
    };
    Ok((formatted, validated_vj))
}

fn ensure_no_symlink_components(root: &Path, target: &Path) -> Result<(), String> {
    let rel = target.strip_prefix(root).map_err(|_| {
        format!(
            "baseline path `{}` escapes workspace root `{}`",
            target.display(),
            root.display()
        )
    })?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "refusing symlinked path component `{}` inside baseline path",
                    cur.display()
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!("failed inspecting `{}`: {err}", cur.display()));
            }
        }
    }
    Ok(())
}

fn resolve_confined_baseline_target(
    allowed_root: &Path,
    raw_path: Option<&str>,
) -> Result<PathBuf, String> {
    let requested = raw_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(".uirapia-baseline.json");
    let req_path = Path::new(requested);
    let candidate = if req_path.is_absolute() {
        req_path.to_path_buf()
    } else {
        allowed_root.join(req_path)
    };

    for comp in req_path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "invalid baseline_path `{requested}`: parent directory `..` is forbidden"
            ));
        }
        if let Component::Normal(seg) = comp {
            let s = seg.to_string_lossy();
            if matches!(s.as_ref(), ".git" | "target" | "node_modules") {
                return Err(format!(
                    "invalid baseline_path `{requested}`: refuses reserved directory `{s}`"
                ));
            }
        }
    }

    let is_json = req_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    if !is_json {
        return Err(format!(
            "invalid baseline_path `{requested}`: target file must end with `.json`"
        ));
    }

    let Some(file_name) = candidate.file_name() else {
        return Err(format!(
            "invalid baseline_path `{requested}`: missing file name"
        ));
    };
    let Some(parent) = candidate.parent() else {
        return Err(format!(
            "invalid baseline_path `{requested}`: missing parent directory"
        ));
    };
    ensure_no_symlink_components(allowed_root, &candidate)?;

    let canonical_parent = fs::canonicalize(parent).map_err(|err| {
        format!(
            "baseline parent directory for `{requested}` does not exist or cannot be resolved: {err}"
        )
    })?;
    let rel_canonical_parent = canonical_parent.strip_prefix(allowed_root).map_err(|_| {
        format!(
            "baseline_path `{requested}` escapes allowed MCP workspace root `{}`",
            allowed_root.display()
        )
    })?;
    for comp in rel_canonical_parent.components() {
        if let Component::Normal(seg) = comp {
            let s = seg.to_string_lossy();
            if matches!(s.as_ref(), ".git" | "target" | "node_modules") {
                return Err(format!(
                    "invalid baseline_path `{requested}`: refuses reserved directory `{s}`"
                ));
            }
        }
    }

    let resolved = canonical_parent.join(file_name);
    ensure_no_symlink_components(allowed_root, &resolved)?;
    Ok(resolved)
}

fn read_existing_triage_file(target: &Path) -> Result<Option<String>, String> {
    match fs::symlink_metadata(target) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("failed inspecting `{}`: {err}", target.display())),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlinked baseline file `{}`",
                    target.display()
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "baseline target `{}` is not a regular file",
                    target.display()
                ));
            }
            if meta.len() > DEFAULT_MAX_FILE_BYTES {
                return Err(format!(
                    "baseline file `{}` exceeds {} byte limit",
                    target.display(),
                    DEFAULT_MAX_FILE_BYTES
                ));
            }
            let raw = fs::read_to_string(target)
                .map_err(|err| format!("failed reading `{}`: {err}", target.display()))?;
            Ok(Some(raw))
        }
    }
}

fn detect_format_and_validate(
    existing_raw: Option<&str>,
    requested_fmt: Option<TargetFormat>,
) -> Result<TargetFormat, String> {
    let Some(raw) = existing_raw else {
        return Ok(requested_fmt.unwrap_or(TargetFormat::Baseline));
    };
    let root: Value = serde_json::from_str(raw)
        .map_err(|err| format!("existing baseline JSON invalid: {err}"))?;
    let detected = if root.get("statements").and_then(Value::as_array).is_some() {
        TargetFormat::OpenVex
    } else {
        TargetFormat::Baseline
    };
    if let Some(req_fmt) = requested_fmt
        && req_fmt != detected
    {
        return Err(format!(
            "format mismatch: target file uses `{}` schema, cannot overwrite as `{}`",
            detected.as_str(),
            req_fmt.as_str()
        ));
    }
    Ok(detected)
}

/// Validates and persists an audited `OpenVEX` v0.2.0 or `.uirapia-baseline.json` decision within
/// `allowed_root`, returning a concise JSON confirmation payload.
pub(crate) fn record_confined_triage(
    allowed_root: &Path,
    req: &TriageVexRequest,
) -> Result<String, String> {
    let fingerprint = validate_finding_fingerprint(&req.fingerprint)?;
    let rule_id = validate_rule_id(&req.rule_id)?;
    let status = validate_openvex_status(&req.status)?;
    let purl = validate_optional_purl(req.purl.as_deref())?;
    let (justification, vex_justification) =
        validate_triage_rationale(&req.justification, status, req.vex_justification.as_deref())?;
    let requested_fmt = req.format.as_deref().map(TargetFormat::parse).transpose()?;

    let target = resolve_confined_baseline_target(allowed_root, req.baseline_path.as_deref())?;
    let existing_raw = read_existing_triage_file(&target)?;
    let effective_fmt = detect_format_and_validate(existing_raw.as_deref(), requested_fmt)?;

    let workspace_name = allowed_root.file_name().map_or_else(
        || "workspace".to_string(),
        |n| n.to_string_lossy().into_owned(),
    );

    let (serialized, action, total_entries) = match effective_fmt {
        TargetFormat::Baseline => {
            let mut baseline = match existing_raw {
                Some(raw) => Baseline::from_json_str(&raw)?,
                None => Baseline::default(),
            };
            let action = baseline.upsert_entry(BaselineEntry {
                fingerprint: fingerprint.clone(),
                rule_id: rule_id.clone(),
                status: status.to_string(),
                justification: justification.clone(),
                statement_ordinal: None,
            });
            let json_out = serde_json::to_string_pretty(&baseline)
                .map_err(|err| format!("failed serializing baseline JSON: {err}"))?;
            (json_out, action, baseline.entries.len())
        }
        TargetFormat::OpenVex => {
            let existing_doc = existing_raw
                .as_deref()
                .map(parse_openvex_json)
                .transpose()?;
            let input = VexTriageInput {
                fingerprint: &fingerprint,
                rule_id: &rule_id,
                status,
                vex_justification,
                justification: &justification,
                purl: purl.as_deref(),
                workspace_name: &workspace_name,
                tool_version: crate::VERSION,
            };
            let (doc, action) = upsert_openvex_triage(existing_doc, &input);
            let total = doc.statements.len();
            let json_out = to_openvex_json_pretty(&doc)?;
            (json_out, action, total)
        }
    };

    fs::write(&target, format!("{serialized}\n"))
        .map_err(|err| format!("failed writing `{}`: {err}", target.display()))?;

    let rel_display = normalize_rel_path(allowed_root, &target)
        .map_or_else(|| target.display().to_string(), |p| p.display().to_string());
    let summary = json!({
        "action": action,
        "format": effective_fmt.as_str(),
        "baseline_path": rel_display,
        "total_entries": total_entries,
        "entry": {
            "fingerprint": fingerprint,
            "rule_id": rule_id,
            "status": status,
            "vex_justification": vex_justification,
            "justification": justification,
            "purl": purl
        }
    });
    serde_json::to_string_pretty(&summary)
        .map_err(|err| format!("failed serializing triage summary: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_req() -> TriageVexRequest {
        TriageVexRequest {
            fingerprint: "c".repeat(64),
            rule_id: "UIRAPIA-PY-001".to_string(),
            status: "not_affected".to_string(),
            vex_justification: Some("vulnerable_code_not_in_execute_path".to_string()),
            justification: "Unit-tested sanitizer blocks shell metacharacters".to_string(),
            purl: None,
            format: None,
            baseline_path: None,
        }
    }

    #[test]
    fn record_confined_triage_blocks_escapes_symlinks_and_non_json() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let Ok(outside) = tempfile::tempdir() else {
            return;
        };
        let root = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());

        let mut traversal = valid_req();
        traversal.baseline_path = Some("../evil.json".to_string());
        assert!(record_confined_triage(&root, &traversal).is_err());

        let mut git_target = valid_req();
        git_target.baseline_path = Some(".git/hooks.json".to_string());
        assert!(record_confined_triage(&root, &git_target).is_err());

        let mut non_json = valid_req();
        non_json.baseline_path = Some("src/main.rs".to_string());
        assert!(record_confined_triage(&root, &non_json).is_err());

        let mut short_just = valid_req();
        short_just.justification = "nope".to_string();
        assert!(record_confined_triage(&root, &short_just).is_err());

        let mut bad_vj = valid_req();
        bad_vj.status = "affected".to_string();
        assert!(record_confined_triage(&root, &bad_vj).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside_file = outside.path().join("escaped.json");
            assert!(fs::write(&outside_file, "{}").is_ok());
            let link = root.join("link-baseline.json");
            assert!(symlink(&outside_file, &link).is_ok());

            let mut symlinked = valid_req();
            symlinked.baseline_path = Some("link-baseline.json".to_string());
            assert!(record_confined_triage(&root, &symlinked).is_err());

            let dot_git = root.join(".git");
            assert!(fs::create_dir_all(&dot_git).is_ok());
            let sub_link = root.join("sub");
            assert!(symlink(&dot_git, &sub_link).is_ok());
            let mut dot_git_bypass = valid_req();
            dot_git_bypass.baseline_path = Some("sub/hook.json".to_string());
            assert!(record_confined_triage(&root, &dot_git_bypass).is_err());
            assert!(!dot_git.join("hook.json").exists());
        }
    }

    #[test]
    fn record_confined_triage_roundtrips_baseline_and_openvex_updates() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());

        let first = record_confined_triage(&root, &valid_req());
        assert!(first.is_ok());
        assert!(first.unwrap_or_default().contains("\"inserted\""));

        let mut update = valid_req();
        update.status = "under_investigation".to_string();
        update.vex_justification = None;
        update.justification = "Re-checking input validation across CLI routes".to_string();
        let second = record_confined_triage(&root, &update);
        assert!(second.is_ok());
        assert!(second.unwrap_or_default().contains("\"updated\""));

        // Schema mismatch protection refuses overwriting baseline JSON as OpenVEX.
        let mut mismatch = valid_req();
        mismatch.format = Some("openvex".to_string());
        assert!(record_confined_triage(&root, &mismatch).is_err());

        // Writing OpenVEX to a dedicated file works cleanly and roundtrips Baseline::load.
        let mut vex_req = valid_req();
        vex_req.format = Some("openvex".to_string());
        vex_req.baseline_path = Some("triage.openvex.json".to_string());
        vex_req.purl = Some("pkg:pypi/requests@2.30.0".to_string());
        let vex_out = record_confined_triage(&root, &vex_req);
        assert!(vex_out.is_ok());
        let parsed = Baseline::load(&root.join("triage.openvex.json"));
        assert!(parsed.is_ok());
        if let Ok(bl) = parsed {
            assert_eq!(bl.entries.len(), 1);
            assert_eq!(
                bl.entries.first().map(|e| e.fingerprint.as_str()),
                Some(valid_req().fingerprint.as_str())
            );
        }
    }
}
