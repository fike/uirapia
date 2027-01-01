// SPDX-License-Identifier: Apache-2.0

//! Strict JSON Schema definitions and MCP tool annotations for all 9 `uirapia-mcp` tools.

use serde_json::{Value, json};

use crate::{MAX_FINDINGS_PAGE_LIMIT, MAX_PLUGIN_ARG_BYTES, MAX_PLUGIN_ARGS};

#[derive(Debug, Clone, Copy)]
enum ToolProfile {
    ReadOnlyLocal,
    WorkspaceWriteIdempotent,
    PluginExec,
}

impl ToolProfile {
    fn to_annotations(self) -> Value {
        let (read_only, destructive, idempotent, open_world) = match self {
            Self::ReadOnlyLocal => (true, false, true, false),
            Self::WorkspaceWriteIdempotent => (false, false, true, false),
            Self::PluginExec => (false, false, false, true),
        };
        json!({
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": idempotent,
            "openWorldHint": open_world
        })
    }
}

fn tool_def(
    name: &str,
    description: &str,
    properties: &Value,
    required: &[&str],
    profile: ToolProfile,
) -> Value {
    let mut schema = json!({
        "type": "object",
        "properties": properties,
        "additionalProperties": false
    });
    if !required.is_empty()
        && let Some(obj) = schema.as_object_mut()
    {
        obj.insert("required".to_string(), json!(required));
    }
    json!({
        "name": name,
        "description": description,
        "inputSchema": schema,
        "annotations": profile.to_annotations()
    })
}

fn scan_and_rule_tools() -> Vec<Value> {
    vec![
        tool_def(
            "uirapia_scan",
            "Scan a file or workspace directory with Uirapia (SAST, Secrets, Reachable SCA, IaC/MCP), apply optional multi-source VEX overlays (OASIS CSAF 2.0, OpenVEX v0.2.0, CycloneDX 1.6 VEX), evaluate CISA SSVC v2.1 + BOD 26-04 decisions using `[context]` in `uirapia.toml`, and correlate deterministic multi-domain attack chains.",
            &json!({
                "path": { "type": "string", "minLength": 1, "description": "Workspace-confined target path to scan (defaults to `.`)." },
                "diff": { "type": "string", "minLength": 1, "description": "Optional Git revision for `--diff` incremental scanning." },
                "git_history": {
                    "oneOf": [
                        { "type": "boolean" },
                        { "type": "string", "enum": ["never", "auto", "always"] }
                    ],
                    "description": "Stream `.git` commit history diffs. In MCP, boolean `true` maps to `auto` (safely skipping `.git`-less sandboxes, unlike CLI `--git-history` and TOML `git_history = true`, which default to `always`); pass `\"always\"` to fail closed when `.git` is absent."
                },
                "max_commits": { "type": "integer", "minimum": 0, "description": "Maximum commits to inspect when `git_history` is enabled (default 500; 0 scans full history)." },
                "rules_dir": { "type": "string", "minLength": 1, "description": "Optional workspace-confined directory or file containing declarative YAML SAST rules." },
                "vex_paths": {
                    "type": "array",
                    "maxItems": 32,
                    "items": { "type": "string", "minLength": 1, "maxLength": 1024 },
                    "description": "Optional workspace-confined VEX JSON file(s) or directory(ies) (OASIS CSAF 2.0 `csaf_vex`, OpenVEX v0.2.0, or CycloneDX 1.6 VEX)."
                },
                "ignore_vendor_vex": {
                    "type": "boolean",
                    "description": "Validate `vex_paths` fail-closed while ignoring upstream vendor/external VEX suppressions (local `.uirapia-baseline.json` still applies)."
                },
                "include_chains": {
                    "type": "boolean",
                    "description": "Correlate deterministic multi-domain attack chains across active post-VEX findings (defaults to true)."
                },
                "max_findings": { "type": "integer", "minimum": 0, "maximum": MAX_FINDINGS_PAGE_LIMIT, "description": "Maximum severity-sorted findings to return (default 200, max 1000; 0 returns summary metadata only)." },
                "offset": { "type": "integer", "minimum": 0, "description": "0-based offset into severity-sorted findings for pagination (defaults to 0)." }
            }),
            &[],
            ToolProfile::ReadOnlyLocal,
        ),
        tool_def(
            "uirapia_explain_rule",
            "Explain a Uirapia security rule including CWE, OWASP mapping, and remediation guidance.",
            &json!({
                "rule_id": { "type": "string", "minLength": 1, "maxLength": 128, "description": "Uirapia rule identifier (e.g. `UIRAPIA-MCP-001`)." },
                "rules_dir": { "type": "string", "minLength": 1, "description": "Optional workspace-confined directory or file containing declarative YAML SAST rules." }
            }),
            &["rule_id"],
            ToolProfile::ReadOnlyLocal,
        ),
        tool_def(
            "uirapia_list_rules",
            "List active Uirapia security rules with optional custom rule pack and metadata filters.",
            &json!({
                "rules_dir": { "type": "string", "minLength": 1, "description": "Optional workspace-confined directory or file containing declarative YAML SAST rules." },
                "engine": { "type": "string", "enum": ["sast", "secrets", "sca", "iac"], "description": "Optional engine filter." },
                "severity": { "type": "string", "enum": ["info", "low", "medium", "high", "critical"], "description": "Optional exact severity filter." },
                "language": { "type": "string", "minLength": 1, "maxLength": 64, "description": "Optional language filter (supports aliases such as `py`, `js`, `ts`, `rs`, `rb`, `tf`)." }
            }),
            &[],
            ToolProfile::ReadOnlyLocal,
        ),
        tool_def(
            "uirapia_image_scan",
            "Scan a local OCI or Docker container image archive (.tar, .tar.gz, .tar.zst) in streaming mode without Docker, optionally applying multi-source VEX overlays, evaluating CISA SSVC v2.1 + BOD 26-04 decisions, and correlating deterministic single-workload attack chains.",
            &json!({
                "path": { "type": "string", "minLength": 1, "description": "Workspace-confined path to the container archive tarball." },
                "vex_paths": {
                    "type": "array",
                    "maxItems": 32,
                    "items": { "type": "string", "minLength": 1, "maxLength": 1024 },
                    "description": "Optional workspace-confined VEX JSON file(s) or directory(ies) (OASIS CSAF 2.0 `csaf_vex`, OpenVEX v0.2.0, or CycloneDX 1.6 VEX)."
                },
                "ignore_vendor_vex": {
                    "type": "boolean",
                    "description": "Validate `vex_paths` fail-closed while ignoring upstream vendor/external VEX suppressions."
                },
                "include_chains": {
                    "type": "boolean",
                    "description": "Correlate deterministic single-workload attack chains across active post-VEX image findings (defaults to true)."
                },
                "max_findings": { "type": "integer", "minimum": 0, "maximum": MAX_FINDINGS_PAGE_LIMIT, "description": "Maximum severity-sorted findings to return (default 200, max 1000; 0 returns summary metadata only)." },
                "offset": { "type": "integer", "minimum": 0, "description": "0-based offset into severity-sorted findings for pagination (defaults to 0)." }
            }),
            &["path"],
            ToolProfile::ReadOnlyLocal,
        ),
    ]
}

fn supply_chain_and_plugin_tools() -> Vec<Value> {
    vec![
        tool_def(
            "uirapia_sbom",
            "Generate a native CycloneDX 1.6 SBOM/AIBOM (with OmniBOR gitoid:blob:sha256 hashes) or OpenVEX v0.2.0 vulnerability document from workspace lockfiles and AI/MCP manifests.",
            &json!({
                "path": { "type": "string", "minLength": 1, "description": "Workspace-confined target path (defaults to `.`)." },
                "format": { "type": "string", "enum": ["cyclonedx", "openvex"], "description": "BOM/VEX output format (defaults to `cyclonedx`)." },
                "with_vex": { "type": "boolean", "description": "Include reachable SCA vulnerability triage statements (default `false` for CycloneDX inventory, always enabled for OpenVEX)." },
                "include_aibom": { "type": "boolean", "description": "Include redacted AI models, MCP services, agent skills, and AI/ML SDK tags (defaults to `true`)." }
            }),
            &[],
            ToolProfile::ReadOnlyLocal,
        ),
        tool_def(
            "uirapia_advisories_status",
            "Inspect offline SCA advisory database coverage, CISA KEV/EPSS/Vulnrichment SSVC counts, and `.uirapia-advisories.json` freshness for workspace lockfiles without making network calls.",
            &json!({
                "path": { "type": "string", "minLength": 1, "description": "Workspace-confined target directory or file (defaults to `.`)." },
                "advisory_db": { "type": "string", "minLength": 1, "description": "Optional workspace-confined path to a custom advisory JSON file." }
            }),
            &[],
            ToolProfile::ReadOnlyLocal,
        ),
        tool_def(
            "uirapia_triage_vex",
            "Record or update an audited OpenVEX v0.2.0 or `.uirapia-baseline.json` triage decision bound to a 64-hex finding fingerprint, returning CISA SSVC v2.1 & BOD 26-04 SLA context (`not_affected` requires `vex_justification` and `fixed` requires verifiable remediation evidence such as a commit SHA, PR/issue ID, or patched version in `justification` to prevent bypassing SSVC `act` guards; `uirapia.toml` loads fail-closed).",
            &json!({
                "fingerprint": { "type": "string", "minLength": 64, "maxLength": 64, "pattern": "^[0-9a-fA-F]{64}$", "description": "Canonical 64-char SHA-256 hex finding fingerprint." },
                "rule_id": { "type": "string", "minLength": 1, "maxLength": 128, "description": "Uirapia rule ID or CVE/GHSA identifier associated with the finding." },
                "status": { "type": "string", "enum": ["not_affected", "under_investigation", "fixed", "affected"], "description": "OpenVEX v0.2.0 triage status (`fixed` does not accept `vex_justification` and requires verifiable remediation evidence in `justification`)." },
                "vex_justification": {
                    "type": "string",
                    "enum": [
                        "component_not_present",
                        "vulnerable_code_not_present",
                        "vulnerable_code_not_in_execute_path",
                        "vulnerable_code_cannot_be_controlled_by_adversary",
                        "inline_mitigations_already_exist"
                    ],
                    "description": "OpenVEX v0.2.0 `not_affected` justification code (only valid with `status: \"not_affected\"`, and required whenever suppressing as `not_affected` to prevent bypassing SSVC `act` guards)."
                },
                "justification": { "type": "string", "minLength": 8, "description": "Human-auditable technical rationale (>= 8 chars; when `status` is `fixed`, include a commit SHA, PR/issue ID like `#123`, advisory ID, or patched version like `v1.2.3`)." },
                "purl": { "type": "string", "minLength": 5, "maxLength": 512, "pattern": "^pkg:", "description": "Optional `pkg:` Package URL identifying an SCA component." },
                "format": { "type": "string", "enum": ["baseline", "openvex"], "description": "Target persistence format (auto-detected from existing file, defaults to `baseline`)." },
                "baseline_path": { "type": "string", "minLength": 1, "description": "Optional workspace-confined `.json` path (defaults to `.uirapia-baseline.json`)." },
                "ssvc_decision": { "type": "string", "enum": ["track", "track*", "track-star", "attend", "act"], "description": "Optional SSVC v2.1 decision associated with the finding (defaults from triage status and workspace `[context]`)." }
            }),
            &["fingerprint", "rule_id", "status", "justification"],
            ToolProfile::WorkspaceWriteIdempotent,
        ),
        tool_def(
            "uirapia_list_plugins",
            "List SHA-256 pinned Uirapia subprocess plugins from the user's trusted plugin registry.",
            &json!({}),
            &[],
            ToolProfile::ReadOnlyLocal,
        ),
        tool_def(
            "uirapia_run_plugin",
            "Execute an already SHA-256-verified Uirapia plugin in isolated mode and return sanitized findings.",
            &json!({
                "name": { "type": "string", "minLength": 1, "maxLength": 48, "pattern": "^[a-z0-9][a-z0-9_-]{0,47}$", "description": "Registered plugin name (e.g. `aws-cspm`)." },
                "args": {
                    "type": "array",
                    "maxItems": MAX_PLUGIN_ARGS,
                    "items": { "type": "string", "maxLength": MAX_PLUGIN_ARG_BYTES },
                    "description": "Optional CLI argument list passed to the plugin (max 64 items, 4096 bytes each)."
                },
                "max_findings": { "type": "integer", "minimum": 0, "maximum": MAX_FINDINGS_PAGE_LIMIT, "description": "Maximum severity-sorted findings to return (default 200, max 1000; 0 returns summary metadata only)." },
                "offset": { "type": "integer", "minimum": 0, "description": "0-based offset into severity-sorted findings for pagination (defaults to 0)." }
            }),
            &["name"],
            ToolProfile::PluginExec,
        ),
    ]
}

pub(crate) fn tools_manifest() -> Value {
    let mut all = scan_and_rule_tools();
    all.extend(supply_chain_and_plugin_tools());
    Value::Array(all)
}
