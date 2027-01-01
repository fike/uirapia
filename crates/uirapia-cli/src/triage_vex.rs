// SPDX-License-Identifier: Apache-2.0

//! Workspace-confined persistence for `uirapia_triage_vex` (`OpenVEX` v0.2.0 & `.uirapia-baseline.json`).

use std::fs;
use std::path::{Component, Path, PathBuf};

use serde_json::{Value, json};
use uirapia_core::{
    Baseline, BaselineEntry, CoreError, MAX_BASELINE_BYTES, MissionImpact, SsvcDecision,
    UirapiaConfig, ensure_no_symlink_between, is_bidi_override, normalize_rel_path, parse_purl,
    read_bounded_regular_file, safe_write_file_atomic_no_symlink, sanitize_snippet,
    validate_finding_fingerprint,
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
        || parse_purl(trimmed).is_none()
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

    let scrubbed = uirapia_secrets::scrub_secrets(raw);
    let mut cleaned = sanitize_snippet(&scrubbed).trim().to_string();
    uirapia_secrets::scrub_secrets_in_place(&mut cleaned);
    let cleaned = cleaned.trim().to_string();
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

fn is_reserved_triage_dir(seg: &str) -> bool {
    seg.eq_ignore_ascii_case(".git")
        || seg.eq_ignore_ascii_case("target")
        || seg.eq_ignore_ascii_case("node_modules")
        || seg.eq_ignore_ascii_case(".vscode")
        || seg.eq_ignore_ascii_case(".claude")
        || seg.eq_ignore_ascii_case(".cursor")
        || seg.eq_ignore_ascii_case(".github")
        || seg.eq_ignore_ascii_case(".agents")
}

fn check_reserved_dirs_in_rel(rel: &Path, requested: &str) -> Result<(), String> {
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            let s = seg.to_string_lossy();
            if is_reserved_triage_dir(&s) {
                return Err(format!(
                    "invalid baseline_path `{requested}`: refuses reserved directory `{s}`"
                ));
            }
        }
    }
    Ok(())
}

fn resolve_confined_baseline_target(
    allowed_root: &Path,
    raw_path: Option<&str>,
) -> Result<(PathBuf, PathBuf), String> {
    let canon_root = fs::canonicalize(allowed_root).unwrap_or_else(|_| allowed_root.to_path_buf());
    let requested = raw_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(".uirapia-baseline.json");
    if requested.ends_with('/') || requested.ends_with('\\') {
        return Err(format!(
            "invalid baseline_path `{requested}`: target must be a `.json` file, not a directory"
        ));
    }
    let req_path = Path::new(requested);

    for comp in req_path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "invalid baseline_path `{requested}`: parent directory `..` is forbidden"
            ));
        }
    }
    if !req_path.is_absolute() {
        check_reserved_dirs_in_rel(req_path, requested)?;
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

    let candidate = if req_path.is_absolute() {
        req_path.to_path_buf()
    } else {
        canon_root.join(req_path)
    };

    if let Ok(rel_candidate) = candidate
        .strip_prefix(&canon_root)
        .or_else(|_| candidate.strip_prefix(allowed_root))
    {
        check_reserved_dirs_in_rel(rel_candidate, requested)?;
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

    ensure_no_symlink_between(&canon_root, &candidate, true).map_err(|err| match err {
        CoreError::PathPolicy(_) => format!(
            "baseline_path `{requested}` escapes allowed MCP workspace root `{}`",
            canon_root.display()
        ),
        other => other.to_string(),
    })?;

    let canonical_parent = fs::canonicalize(parent).map_err(|err| {
        format!(
            "baseline parent directory for `{requested}` does not exist or cannot be resolved: {err}"
        )
    })?;
    let rel_canonical_parent = canonical_parent.strip_prefix(&canon_root).map_err(|_| {
        format!(
            "baseline_path `{requested}` escapes allowed MCP workspace root `{}`",
            canon_root.display()
        )
    })?;
    check_reserved_dirs_in_rel(rel_canonical_parent, requested)?;

    let resolved = canonical_parent.join(file_name);
    ensure_no_symlink_between(&canon_root, &resolved, true)?;
    Ok((canon_root, resolved))
}

fn read_existing_triage_file(target: &Path) -> Result<Option<String>, String> {
    if let Err(err) = fs::symlink_metadata(target)
        && err.kind() == std::io::ErrorKind::NotFound
    {
        return Ok(None);
    }
    let bytes =
        read_bounded_regular_file(target, MAX_BASELINE_BYTES, true).map_err(|err| match err {
            CoreError::SymlinkRejected(_) => {
                format!("refusing symlinked baseline file `{}`", target.display())
            }
            other => other.to_string(),
        })?;
    let raw = String::from_utf8(bytes)
        .map_err(|err| format!("failed reading `{}` as UTF-8: {err}", target.display()))?;
    Ok(Some(raw))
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
    let Some(obj) = root.as_object() else {
        return Err(
            "refusing to overwrite existing JSON file lacking Uirapia `entries` or OpenVEX `statements` schema"
                .to_string(),
        );
    };
    let detected = if obj.get("statements").and_then(Value::as_array).is_some() {
        parse_openvex_json(raw)?;
        TargetFormat::OpenVex
    } else if obj.get("entries").and_then(Value::as_array).is_some() {
        Baseline::from_json_str(raw)?;
        TargetFormat::Baseline
    } else {
        return Err(
            "refusing to overwrite existing JSON file lacking Uirapia `entries` or OpenVEX `statements` schema"
                .to_string(),
        );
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

fn is_hex_sha_token(tok: &str) -> bool {
    let trimmed = tok
        .strip_prefix("sha:")
        .or_else(|| tok.strip_prefix("rev:"))
        .unwrap_or(tok);
    (7..=40).contains(&trimmed.len())
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        && trimmed.bytes().any(|b| b.is_ascii_digit())
        && trimmed
            .bytes()
            .any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F'))
}

fn is_issue_or_advisory_ref(tok: &str) -> bool {
    if let Some(rest) = tok.strip_prefix('#') {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    let upper = tok.to_ascii_uppercase();
    if let Some(rest) = upper.strip_prefix("CVE-") {
        let mut parts = rest.split('-');
        return parts
            .next()
            .is_some_and(|y| y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()))
            && parts
                .next()
                .is_some_and(|n| n.len() >= 4 && n.bytes().all(|b| b.is_ascii_digit()))
            && parts.next().is_none();
    }
    if let Some(rest) = upper.strip_prefix("GHSA-") {
        return rest.len() >= 4 && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    }
    if let Some((prefix, num)) = tok.split_once('-') {
        return (2..=10).contains(&prefix.len())
            && prefix.bytes().all(|b| b.is_ascii_uppercase())
            && !num.is_empty()
            && num.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn is_version_token(tok: &str) -> bool {
    let s = tok
        .strip_prefix('v')
        .or_else(|| tok.strip_prefix('V'))
        .unwrap_or(tok);
    let mut parts = s.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let has_v_prefix = tok.starts_with(['v', 'V']);
    let patch_ok = match parts.next() {
        Some(patch) => {
            !patch.is_empty()
                && patch.bytes().take_while(u8::is_ascii_digit).count() > 0
                && (parts.next().is_none())
        }
        None => has_v_prefix,
    };
    !major.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && !minor.is_empty()
        && minor.bytes().all(|b| b.is_ascii_digit())
        && patch_ok
}

fn has_verifiable_fix_evidence(justification: &str) -> bool {
    justification
        .split(|c: char| {
            c.is_ascii_whitespace() || matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | '"' | '\'')
        })
        .map(|tok| tok.trim_end_matches(['.', '!']))
        .filter(|tok| !tok.is_empty())
        .any(|tok| is_hex_sha_token(tok) || is_issue_or_advisory_ref(tok) || is_version_token(tok))
}

fn resolve_triage_ssvc_decision(
    requested: Option<&str>,
    status: &str,
    vex_justification: Option<&str>,
    justification: &str,
    asset_context: uirapia_core::ContextSectionConfig,
) -> Result<SsvcDecision, String> {
    let ssvc_decision = match requested {
        Some(raw) => SsvcDecision::parse(raw).ok_or_else(|| {
            format!(
                "invalid ssvc_decision `{raw}` (expected `track`, `track*`, `attend`, or `act`)"
            )
        })?,
        None => match status {
            "not_affected" | "fixed" => SsvcDecision::Track,
            "under_investigation" => SsvcDecision::TrackStar,
            _ if asset_context.internet_exposed
                && asset_context.mission_impact == MissionImpact::High =>
            {
                SsvcDecision::Act
            }
            _ => SsvcDecision::Attend,
        },
    };
    if status == "not_affected" && vex_justification.is_none() {
        return Err(
            "refusing to suppress a finding as `not_affected` without an explicit OpenVEX `vex_justification` code (required to prevent bypassing SSVC `Act` triage guards, e.g. `vulnerable_code_not_in_execute_path`)"
                .to_string(),
        );
    }
    if status == "fixed" && !has_verifiable_fix_evidence(justification) {
        return Err(
            "refusing to suppress a finding as `fixed` without verifiable remediation evidence in `justification` (include a commit SHA, PR/issue ID like `#123`, advisory ID, or patched version like `v1.2.3` to prevent bypassing SSVC `Act` triage guards)"
                .to_string(),
        );
    }
    Ok(ssvc_decision)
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

    let (canon_root, target) =
        resolve_confined_baseline_target(allowed_root, req.baseline_path.as_deref())?;
    let asset_context = UirapiaConfig::load_from_root(&canon_root)
        .map_err(|err| err.to_string())?
        .context;
    let ssvc_decision = resolve_triage_ssvc_decision(
        req.ssvc_decision.as_deref(),
        status,
        vex_justification,
        &justification,
        asset_context,
    )?;
    let bod_26_04_sla = ssvc_decision.bod_26_04_sla();

    let existing_raw = read_existing_triage_file(&target)?;
    let effective_fmt = detect_format_and_validate(existing_raw.as_deref(), requested_fmt)?;

    let workspace_name = canon_root.file_name().map_or_else(
        || "workspace".to_string(),
        |n| n.to_string_lossy().into_owned(),
    );

    let (serialized, action, total_entries) = match effective_fmt {
        TargetFormat::Baseline => {
            let mut baseline = match existing_raw {
                Some(raw) => Baseline::from_json_str(&raw)?,
                None => Baseline::default(),
            };
            let action = baseline.upsert_entry(BaselineEntry::new(
                fingerprint.clone(),
                rule_id.clone(),
                status.to_string(),
                justification.clone(),
            ));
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

    safe_write_file_atomic_no_symlink(&target, format!("{serialized}\n").as_bytes())?;

    let rel_display = normalize_rel_path(&canon_root, &target)
        .map_or_else(|| target.display().to_string(), |p| p.display().to_string());
    let summary = json!({
        "action": action,
        "format": effective_fmt.as_str(),
        "baseline_path": rel_display,
        "total_entries": total_entries,
        "ssvc_decision": ssvc_decision.as_str(),
        "bod_26_04_sla": bod_26_04_sla.as_str(),
        "vex_provenance": uirapia_core::VexAuthority::Local.provenance_label(),
        "asset_context": asset_context,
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
        let mut req = TriageVexRequest::new(
            "c".repeat(64),
            "UIRAPIA-PY-001".to_string(),
            "not_affected".to_string(),
            "Unit-tested sanitizer blocks shell metacharacters".to_string(),
        );
        req.vex_justification = Some("vulnerable_code_not_in_execute_path".to_string());
        req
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

        let mut outside_abs = valid_req();
        outside_abs.baseline_path = Some(outside.path().join("escaped.json").display().to_string());
        let outside_res = record_confined_triage(&root, &outside_abs);
        assert!(
            outside_res
                .as_ref()
                .is_err_and(|msg| msg.contains("escapes allowed MCP workspace root")),
            "expected confinement escape error, got: {outside_res:?}"
        );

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

    #[test]
    fn record_confined_triage_refuses_overwriting_arbitrary_workspace_json_files() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());

        let arbitrary_files = [
            ("package.json", r#"{"name":"demo","version":"1.0.0"}"#),
            ("tsconfig.json", r#"{"compilerOptions":{"strict":true}}"#),
            (".mcp.json", r#"{"mcpServers":{}}"#),
            ("empty.json", "{}"),
            ("array.json", "[]"),
            ("bad-entries.json", r#"{"entries":"not-an-array"}"#),
            ("extra-root.json", r#"{"entries":[],"extra":1}"#),
            (
                "extra-entry.json",
                r#"{"entries":[{"fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","rule_id":"UIRAPIA-PY-001","status":"not_affected","justification":"verified safe","extra":1}]}"#,
            ),
            ("fake-statements.json", r#"{"statements":[],"extra":1}"#),
        ];

        for (rel, original) in arbitrary_files {
            let file_path = root.join(rel);
            assert!(fs::write(&file_path, original).is_ok());
            let mut req = valid_req();
            req.baseline_path = Some(rel.to_string());
            let res = record_confined_triage(&root, &req);
            assert!(res.is_err(), "expected rejection for `{rel}`: {res:?}");
            assert_eq!(
                fs::read_to_string(&file_path).ok().as_deref(),
                Some(original),
                "existing `{rel}` content must remain untouched"
            );
        }
    }

    #[test]
    fn record_confined_triage_blocks_case_insensitive_and_ide_agent_reserved_dirs() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());

        for reserved in [
            ".GIT/triage.json",
            "TARGET/triage.json",
            "Node_Modules/triage.json",
            ".vscode/mcp.json",
            ".VSCODE/triage.json",
            ".claude/settings.json",
            ".cursor/triage.json",
            ".github/triage.json",
            ".agents/triage.json",
        ] {
            let full = root.join(reserved);
            if let Some(parent) = full.parent() {
                assert!(fs::create_dir_all(parent).is_ok());
            }
            assert!(fs::write(&full, r#"{"entries":[]}"#).is_ok());

            let mut req = valid_req();
            req.baseline_path = Some(reserved.to_string());
            let res = record_confined_triage(&root, &req);
            assert!(
                res.is_err(),
                "expected reserved directory rejection for `{reserved}`"
            );
            assert_eq!(
                fs::read_to_string(&full).ok().as_deref(),
                Some(r#"{"entries":[]}"#)
            );

            // Absolute path targeting a reserved directory must also be blocked.
            req.baseline_path = Some(full.display().to_string());
            assert!(record_confined_triage(&root, &req).is_err());
        }

        // Non-existent reserved directory paths must fail closed as well.
        for missing_reserved in [".CLAUDE/new.json", ".CURSOR/new.json", ".GITHUB/new.json"] {
            let mut req = valid_req();
            req.baseline_path = Some(missing_reserved.to_string());
            assert!(record_confined_triage(&root, &req).is_err());
        }
    }

    #[test]
    fn record_confined_triage_handles_parent_alias_and_blocks_dangling_symlinks_and_temp_leftovers()
    {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let real_base = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());
        // Ancestor above `allowed_root` named `target` must not falsely trigger reserved-dir check.
        let real_root = real_base.join("target/my-workspace");
        assert!(fs::create_dir_all(&real_root).is_ok());

        // Absolute path under `real_root` when workspace itself sits inside an ancestor named `target`.
        let abs_ok = real_root.join("triage.json");
        let mut abs_req = valid_req();
        abs_req.baseline_path = Some(abs_ok.display().to_string());
        let abs_outcome = record_confined_triage(&real_root, &abs_req);
        assert!(abs_outcome.is_ok(), "unexpected error: {abs_outcome:?}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let alias_root = real_base.join("alias_ws");
            assert!(symlink(&real_root, &alias_root).is_ok());

            // Absolute workspace-interior path via symlinked parent alias (models /var -> /private/var).
            let mut via_alias = valid_req();
            via_alias.baseline_path = Some(alias_root.join("aliased.json").display().to_string());
            let alias_res = record_confined_triage(&real_root, &via_alias);
            assert!(
                alias_res.is_ok(),
                "parent alias confinement failed: {alias_res:?}"
            );
            if let Ok(summary_raw) = alias_res {
                let summary: Value = serde_json::from_str(&summary_raw).unwrap_or(Value::Null);
                assert_eq!(
                    summary.get("baseline_path").and_then(Value::as_str),
                    Some("aliased.json")
                );
            }

            // Passing uncanonicalized `alias_root` as `allowed_root` must still produce relative `baseline_path`.
            let mut openvex_alias = valid_req();
            openvex_alias.format = Some("openvex".to_string());
            openvex_alias.baseline_path = Some("via-alias.openvex.json".to_string());
            let ov_res = record_confined_triage(&alias_root, &openvex_alias);
            assert!(ov_res.is_ok(), "alias allowed_root failed: {ov_res:?}");
            if let Ok(summary_raw) = ov_res {
                let summary: Value = serde_json::from_str(&summary_raw).unwrap_or(Value::Null);
                assert_eq!(
                    summary.get("baseline_path").and_then(Value::as_str),
                    Some("via-alias.openvex.json")
                );
            }

            // Interior symlink inside `real_root` accessed through `alias_root` must be rejected.
            let sub_dir = real_root.join("real_sub");
            assert!(fs::create_dir_all(&sub_dir).is_ok());
            let ws_link = real_root.join("ws_link");
            assert!(symlink(&sub_dir, &ws_link).is_ok());
            let mut interior_link_req = valid_req();
            interior_link_req.baseline_path =
                Some(alias_root.join("ws_link/triage.json").display().to_string());
            assert!(record_confined_triage(&real_root, &interior_link_req).is_err());

            // Loopback symlink pointing to `real_root` accessed through `alias_root` must be rejected.
            let loop_link = real_root.join("loop_root");
            assert!(symlink(&real_root, &loop_link).is_ok());
            let mut loop_req = valid_req();
            loop_req.baseline_path = Some(
                alias_root
                    .join("loop_root/triage.json")
                    .display()
                    .to_string(),
            );
            assert!(record_confined_triage(&real_root, &loop_req).is_err());

            // Dangling symlink at target must be refused without creating target.
            let dangling_target = real_base.join("outside_dangling.json");
            let dangling_link = real_root.join("dangling.json");
            assert!(symlink(&dangling_target, &dangling_link).is_ok());
            let mut dangling_req = valid_req();
            dangling_req.baseline_path = Some("dangling.json".to_string());
            assert!(record_confined_triage(&real_root, &dangling_req).is_err());
            assert!(!dangling_target.exists());
        }

        // Trailing slash directory-like path must be rejected.
        let mut trailing_slash = valid_req();
        trailing_slash.baseline_path = Some("triage.json/".to_string());
        assert!(record_confined_triage(&real_root, &trailing_slash).is_err());

        // Valid baseline must be preserved when an invalid format-mismatch update fails, with no temp leftovers.
        let before = fs::read_to_string(real_root.join("triage.json")).ok();
        let mut bad_update = valid_req();
        bad_update.baseline_path = Some("triage.json".to_string());
        bad_update.format = Some("openvex".to_string());
        assert!(record_confined_triage(&real_root, &bad_update).is_err());
        assert_eq!(
            fs::read_to_string(real_root.join("triage.json")).ok(),
            before
        );

        if let Ok(entries) = fs::read_dir(&real_root) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                assert!(
                    !name.starts_with(".uirapia-tmp-"),
                    "leftover temp file `{name}`"
                );
            }
        }
    }

    #[test]
    fn validate_optional_purl_uses_full_purl_parser() {
        for bad in [
            "pkg:",
            "pkg:cargo/",
            "pkg:cargo/openssl@",
            "pkg:/foo",
            "pkg:cargo",
        ] {
            assert!(
                validate_optional_purl(Some(bad)).is_err(),
                "expected malformed purl `{bad}` to be rejected"
            );
        }
        assert_eq!(
            validate_optional_purl(Some("pkg:cargo/openssl@0.10.50")),
            Ok(Some("pkg:cargo/openssl@0.10.50".to_string()))
        );
        assert_eq!(
            validate_optional_purl(Some("pkg:npm/%40scope/pkg@1.0.0")),
            Ok(Some("pkg:npm/%40scope/pkg@1.0.0".to_string()))
        );
        assert_eq!(validate_optional_purl(None), Ok(None));
        assert_eq!(validate_optional_purl(Some("   ")), Ok(None));
    }

    #[test]
    fn triage_vex_emits_ssvc_sla_context_and_guards_act_suppression() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());
        assert!(
            fs::write(
                root.join("uirapia.toml"),
                "[context]\ninternet_exposed = true\nmission_impact = \"high\"\n"
            )
            .is_ok()
        );

        let mut act_no_vj = TriageVexRequest::new(
            "d".repeat(64),
            "UIRAPIA-SCA-001".to_string(),
            "not_affected".to_string(),
            "Attempted suppression without justification code".to_string(),
        );
        act_no_vj.ssvc_decision = Some("act".to_string());
        let refused = record_confined_triage(&root, &act_no_vj);
        assert!(
            refused
                .as_ref()
                .is_err_and(|m| m.contains("vex_justification")),
            "expected refusal for Act without vex_justification, got: {refused:?}"
        );

        let mut act_with_vj = act_no_vj;
        act_with_vj.vex_justification = Some("vulnerable_code_not_in_execute_path".to_string());
        let ok = record_confined_triage(&root, &act_with_vj);
        assert!(
            ok.is_ok(),
            "expected success with vex_justification: {ok:?}"
        );
        if let Ok(raw) = ok {
            let parsed: Value = serde_json::from_str(&raw).unwrap_or_default();
            assert_eq!(
                parsed.get("ssvc_decision").and_then(Value::as_str),
                Some("act")
            );
            assert_eq!(
                parsed.get("bod_26_04_sla").and_then(Value::as_str),
                Some("3 days & forensic triage")
            );
            assert_eq!(
                parsed
                    .pointer("/asset_context/internet_exposed")
                    .and_then(Value::as_bool),
                Some(true)
            );
            assert_eq!(
                parsed
                    .pointer("/asset_context/mission_impact")
                    .and_then(Value::as_str),
                Some("high")
            );
        }

        // Omitted ssvc_decision on `affected` derives `act` under exposed + high mission context.
        let affected_req = TriageVexRequest::new(
            "e".repeat(64),
            "UIRAPIA-SCA-001".to_string(),
            "affected".to_string(),
            "Confirmed actively reachable vulnerable dependency".to_string(),
        );
        let aff_res = record_confined_triage(&root, &affected_req);
        assert!(aff_res.is_ok());
        if let Ok(raw) = aff_res {
            let parsed: Value = serde_json::from_str(&raw).unwrap_or_default();
            assert_eq!(
                parsed.get("ssvc_decision").and_then(Value::as_str),
                Some("act")
            );
            assert_eq!(
                parsed.get("bod_26_04_sla").and_then(Value::as_str),
                Some("3 days & forensic triage")
            );
        }
    }

    #[test]
    fn resolve_triage_ssvc_decision_covers_all_fallback_and_guard_branches() {
        let exposed_high = uirapia_core::ContextSectionConfig {
            internet_exposed: true,
            mission_impact: MissionImpact::High,
        };
        let exposed_med = uirapia_core::ContextSectionConfig {
            internet_exposed: true,
            mission_impact: MissionImpact::Medium,
        };
        let internal_high = uirapia_core::ContextSectionConfig {
            internet_exposed: false,
            mission_impact: MissionImpact::High,
        };
        let internal_med = uirapia_core::ContextSectionConfig::default();

        let f = resolve_triage_ssvc_decision;
        assert!(f(None, "not_affected", None, "vague note", exposed_high).is_err());
        assert!(
            f(
                Some("track"),
                "not_affected",
                None,
                "vague note",
                exposed_high
            )
            .is_err()
        );
        assert!(f(None, "not_affected", None, "vague note", internal_med).is_err());
        let vj = Some("vulnerable_code_not_in_execute_path");
        assert_eq!(
            f(None, "not_affected", vj, "unused code path", exposed_high),
            Ok(SsvcDecision::Track)
        );
        assert_eq!(
            f(
                Some("track"),
                "not_affected",
                vj,
                "unused path",
                exposed_high
            ),
            Ok(SsvcDecision::Track)
        );
        assert_eq!(
            f(
                None,
                "under_investigation",
                None,
                "investigating",
                exposed_high
            ),
            Ok(SsvcDecision::TrackStar)
        );
        assert_eq!(
            f(None, "affected", None, "confirmed", exposed_high),
            Ok(SsvcDecision::Act)
        );
        assert_eq!(
            f(None, "affected", None, "confirmed", exposed_med),
            Ok(SsvcDecision::Attend)
        );
        assert_eq!(
            f(None, "affected", None, "confirmed", internal_high),
            Ok(SsvcDecision::Attend)
        );
        assert_eq!(
            f(None, "affected", None, "confirmed", internal_med),
            Ok(SsvcDecision::Attend)
        );
        assert!(f(Some("bogus"), "affected", None, "confirmed", internal_med).is_err());
        assert!(
            f(
                Some("act"),
                "not_affected",
                None,
                "vague note",
                internal_med
            )
            .is_err()
        );
        assert_eq!(
            f(Some("act"), "not_affected", vj, "unused path", internal_med),
            Ok(SsvcDecision::Act)
        );
    }

    #[test]
    fn resolve_triage_ssvc_decision_guards_status_fixed() {
        let exposed_high = uirapia_core::ContextSectionConfig {
            internet_exposed: true,
            mission_impact: MissionImpact::High,
        };
        assert!(
            resolve_triage_ssvc_decision(None, "fixed", None, "fixed it ok", exposed_high).is_err()
        );
        assert!(
            resolve_triage_ssvc_decision(Some("track"), "fixed", None, "fixed it ok", exposed_high)
                .is_err()
        );
        assert_eq!(
            resolve_triage_ssvc_decision(
                None,
                "fixed",
                None,
                "Fixed in commit a1b2c3d (upgraded to 2.3.1)",
                exposed_high
            ),
            Ok(SsvcDecision::Track)
        );
        assert_eq!(
            resolve_triage_ssvc_decision(None, "fixed", None, "Patched in PR #42", exposed_high),
            Ok(SsvcDecision::Track)
        );
    }

    #[test]
    fn record_confined_triage_fails_closed_on_bad_config_and_unjustified_not_affected() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let Ok(outside) = tempfile::tempdir() else {
            return;
        };
        let root = fs::canonicalize(tmp.path()).unwrap_or_else(|_| tmp.path().to_path_buf());
        let cfg_path = root.join("uirapia.toml");
        let baseline_path = root.join(".uirapia-baseline.json");

        assert!(
            fs::write(
                &cfg_path,
                "[context]\ninternet_exposed = true\nmission_impact = \"high\"\n"
            )
            .is_ok()
        );
        let mut omitted = TriageVexRequest::new(
            "f".repeat(64),
            "UIRAPIA-SCA-001".to_string(),
            "not_affected".to_string(),
            "Attempt suppression with omitted ssvc_decision".to_string(),
        );
        assert!(
            record_confined_triage(&root, &omitted).is_err_and(|m| m.contains("vex_justification"))
        );
        omitted.ssvc_decision = Some("track".to_string());
        assert!(
            record_confined_triage(&root, &omitted).is_err_and(|m| m.contains("vex_justification"))
        );
        assert!(!baseline_path.exists());

        assert!(fs::write(&cfg_path, "[context\nbroken = ").is_ok());
        assert!(
            record_confined_triage(&root, &valid_req()).is_err_and(|m| m.contains("invalid TOML"))
        );
        assert!(!baseline_path.exists());

        assert!(fs::write(&cfg_path, "[context]\nunknown_key = true\n").is_ok());
        assert!(record_confined_triage(&root, &valid_req()).is_err());
        assert!(!baseline_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside_cfg = outside.path().join("uirapia.toml");
            assert!(fs::write(&outside_cfg, "[context]\ninternet_exposed = false\n").is_ok());
            assert!(fs::remove_file(&cfg_path).is_ok());
            assert!(symlink(&outside_cfg, &cfg_path).is_ok());
            assert!(
                record_confined_triage(&root, &valid_req()).is_err_and(|m| m.contains("symlink"))
            );
            assert!(!baseline_path.exists());
        }
    }

    #[test]
    fn fix_evidence_token_matchers_cover_all_boundaries() {
        let max_sha = "a1".repeat(20);
        let too_long_sha = "a".repeat(40) + "1";
        for valid in [
            "deadbe0",
            "a1b2c3d",
            "ABCDEF0",
            "sha:deadbe0",
            "rev:012345a",
            max_sha.as_str(),
        ] {
            assert!(is_hex_sha_token(valid), "expected sha `{valid}`");
        }
        for invalid in [
            "1234567",
            "abcdefa",
            "abc123",
            too_long_sha.as_str(),
            "xyz1234",
            "123456z",
        ] {
            assert!(!is_hex_sha_token(invalid), "rejected sha `{invalid}`");
        }

        for valid in [
            "#1",
            "#422",
            "CVE-2025-1234",
            "cve-2025-12345",
            "GHSA-abcd",
            "GHSA-abcd-1234-ef56",
            "AB-1",
            "SEC-42",
            "ABCDEFGHIJ-99",
        ] {
            assert!(is_issue_or_advisory_ref(valid), "expected ref `{valid}`");
        }
        for invalid in [
            "#",
            "#12a",
            "CVE-2025",
            "CVE-2025-1234-1",
            "CVE-202-1234",
            "CVE-202a-1234",
            "CVE-2025-123",
            "CVE-2025-123a",
            "GHSA-abc",
            "GHSA-ab_d-1234",
            "A-1",
            "ABCDEFGHIJK-1",
            "A1-1",
            "SEC-",
            "SEC-12a",
        ] {
            assert!(
                !is_issue_or_advisory_ref(invalid),
                "rejected ref `{invalid}`"
            );
        }

        for valid in ["1.2.3", "v1.2", "V2.0", "1.2.3-rc1", "v2.0.0+build"] {
            assert!(is_version_token(valid), "expected version `{valid}`");
        }
        for invalid in [
            "1.2", "v1", "1.2.", ".1.2", "v.2", "v1.", "1..2", "1a.2.3", "v1a.2", "1.2b.3",
            "v1.2b", "1.2.a", "1.2.3.4", "v1.2.3.4",
        ] {
            assert!(!is_version_token(invalid), "rejected version `{invalid}`");
        }
    }

    #[test]
    fn validate_triage_rationale_scrubs_secrets_and_ansi_split_tokens() {
        let gh = format!("{}{}", "ghp_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        let aws = format!("{}{}", "AKIA", "Q9X7M2L5P3R6K8T4");
        let ansi_gh = format!(
            "{}\x1b[0m{}",
            "ghp_", "z9Y8x7W6v5U4t3S2r1Q0p9O8n7M6l5K4j3I2"
        );
        let raw = format!("Rotated credentials {gh}, {aws}, and {ansi_gh} during audit");
        let (cleaned, vj) = validate_triage_rationale(
            &raw,
            "not_affected",
            Some("inline_mitigations_already_exist"),
        )
        .unwrap_or_default();
        assert_eq!(vj, Some("inline_mitigations_already_exist"));
        assert!(!cleaned.contains(&gh), "{cleaned}");
        assert!(!cleaned.contains(&aws), "{cleaned}");
        assert!(
            !cleaned.contains("z9Y8x7W6v5U4t3S2r1Q0p9O8n7M6l5K4j3I2"),
            "{cleaned}"
        );
    }

    #[test]
    fn validate_rule_id_purl_and_rationale_boundaries() {
        assert_eq!(
            validate_rule_id("  UIRAPIA-PY-001  "),
            Ok("UIRAPIA-PY-001".to_string())
        );
        assert!(validate_rule_id("").is_err());
        assert!(validate_rule_id("   ").is_err());
        let rule_128 = "A".repeat(128);
        assert_eq!(validate_rule_id(&rule_128), Ok(rule_128));
        assert!(validate_rule_id(&"A".repeat(129)).is_err());
        assert!(validate_rule_id(&"A".repeat(130)).is_err());
        assert!(validate_rule_id("UIRAPIA-\n001").is_err());
        assert!(validate_rule_id("UIRAPIA-\u{202E}001").is_err());

        assert!(validate_optional_purl(Some("cargo:openssl@1.0")).is_err());
        let prefix = "pkg:cargo/";
        let suffix = "@1.0.0";
        let max_purl = format!(
            "{prefix}{}{suffix}",
            "a".repeat(512 - prefix.len() - suffix.len())
        );
        assert_eq!(max_purl.len(), 512);
        assert_eq!(validate_optional_purl(Some(&max_purl)), Ok(Some(max_purl)));
        let purl_513 = format!(
            "{prefix}{}{suffix}",
            "a".repeat(513 - prefix.len() - suffix.len())
        );
        let purl_514 = format!(
            "{prefix}{}{suffix}",
            "a".repeat(514 - prefix.len() - suffix.len())
        );
        assert!(validate_optional_purl(Some(&purl_513)).is_err());
        assert!(validate_optional_purl(Some(&purl_514)).is_err());
        assert!(validate_optional_purl(Some("pkg:cargo/open ssl@1.0")).is_err());
        assert!(validate_optional_purl(Some("pkg:cargo/open\nssl@1.0")).is_err());
        assert!(validate_optional_purl(Some("pkg:cargo/open\u{202E}ssl@1.0")).is_err());

        assert!(
            validate_triage_rationale(
                "1234567",
                "not_affected",
                Some("vulnerable_code_not_in_execute_path")
            )
            .is_err()
        );
        assert_eq!(
            validate_triage_rationale(
                "12345678",
                "not_affected",
                Some("vulnerable_code_not_in_execute_path")
            ),
            Ok((
                "vulnerable_code_not_in_execute_path: 12345678".to_string(),
                Some("vulnerable_code_not_in_execute_path")
            ))
        );
        let already = "Verified VULNERABLE_CODE_NOT_IN_EXECUTE_PATH in handler";
        assert_eq!(
            validate_triage_rationale(
                already,
                "not_affected",
                Some("vulnerable_code_not_in_execute_path")
            ),
            Ok((
                already.to_string(),
                Some("vulnerable_code_not_in_execute_path")
            ))
        );
    }
}
