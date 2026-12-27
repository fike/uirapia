// SPDX-License-Identifier: Apache-2.0

//! Deterministic stable-Rust replay suite exercising curated `fuzz/corpus/<target>/` seeds
//! and synthetic archive bombs across all 6 `fuzz/fuzz_targets/` boundaries during
//! `cargo test --workspace`.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::io::Cursor;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use serde_json::{Value, json};
use uirapia_core::{
    Baseline, Bod2604Sla, ChainCorrelationConfig, Confidence, CweId, EngineKind, Finding,
    GitHistoryMode, LineIndex, MissionImpact, RuleMetadata, SbomComponent, SbomComponentType,
    SbomExternalReference, SbomHash, SbomModelCard, SbomProperty, SbomReport, SbomService,
    SbomToolComponent, SbomVulnerability, ScanAdvisoriesStatus, ScannedFile, Severity,
    SourcePosition, SsvcDecision, apply_lsp_utf16_change, compute_artifact_digests_bytes,
    compute_fingerprint, compute_fingerprint_v2, compute_secret_fingerprint_v2,
    correlate_attack_chains, decode_text_bytes, derive_workload_scope, discover_workspace_root,
    first_line_exceeding_bytes, is_probably_binary, is_valid_omnibor_gitoid, normalize_rel_path,
    normalize_structural_token, parse_cpe23, parse_purl, parse_uirapia_config_toml, redact_secret,
    sanitize_metadata_field, sanitize_snippet, validate_finding_fingerprint, validate_git_ref,
    validate_plugin_name,
};
use uirapia_iac::{
    extract_aibom_from_file, sanitize_aibom_endpoint_url, scan_file as scan_iac_file,
    scan_oci_image_config, strip_jsonc_preserving_lines,
};
use uirapia_lsp::{LspScanOutput, file_uri_to_path, run_lsp_loop, run_lsp_loop_with_context};
use uirapia_mcp::{
    McpBackend, McpSbomRequest, McpScanOutcome, McpScanRequest, TriageVexRequest, run_mcp_loop,
    wrap_untrusted_snippet,
};
use uirapia_sarif::{
    build_cyclonedx_bom_with_baseline, build_openvex_document, findings_to_sarif_with_chains,
    merge_sarif_logs, parse_csaf_vex_json, parse_cyclonedx_json, parse_cyclonedx_vex_json_scoped,
    parse_openvex_json, parse_sarif_json, parse_vex_document_auto, sarif_to_findings,
    to_cyclonedx_json_pretty,
};
use uirapia_sast::{CustomRuleSet, scan_file as scan_sast_file, scan_file_with_custom};
use uirapia_sca::{
    AdvisoryVersionRange, collect_lockfile_components, compare_ecosystem_versions,
    fuzz_advisory_entries_json, fuzz_js_ts_imports, fuzz_osv_vuln_json, fuzz_tar_stream_bytes,
    fuzz_vulnrichment_payload, is_ecosystem_version_vulnerable, parse_cvss_base_score,
    parse_semver_tuple,
};
use uirapia_secrets::{fuzz_git_history_diff, scan_file as scan_secrets_file, scrub_secrets};

const KNOWN_TARGETS: &[&str] = &[
    "fuzz_core_text_and_paths",
    "fuzz_sarif_vex_sbom",
    "fuzz_lockfiles_and_tar",
    "fuzz_iac_and_oci",
    "fuzz_lsp_and_mcp",
    "fuzz_sast_tree_sitter",
];

const ALL_LANG_PATHS: &[&str] = &[
    "fuzz.py",
    "fuzz.js",
    "fuzz.ts",
    "fuzz.tsx",
    "fuzz.go",
    "fuzz.rs",
    "fuzz.java",
    "fuzz.php",
    "fuzz.c",
    "fuzz.cpp",
    "fuzz.rb",
];

const CUSTOM_RULES_YAML: &str = "\
# SPDX-License-Identifier: Apache-2.0
id: FUZZ-CUSTOM-001
license: Apache-2.0
engine: sast
languages: [python, javascript, typescript, go, rust, java, c, cpp, ruby]
severity: medium
confidence: low
cwe: CWE-20
message: \"Fuzz custom identifier rule.\"
remediation: \"Keep fuzz inputs bounded.\"
prefilters:
  - sink
query: |
  (identifier) @finding
---
# SPDX-License-Identifier: Apache-2.0
id: FUZZ-CUSTOM-PHP-001
license: Apache-2.0
engine: sast
languages: [php]
severity: medium
confidence: low
cwe: CWE-20
message: \"Fuzz custom PHP rule.\"
remediation: \"Keep fuzz inputs bounded.\"
prefilters:
  - sink
query: |
  (name) @finding
";

static FUZZ_CUSTOM_RULES: LazyLock<Option<CustomRuleSet>> =
    LazyLock::new(|| CustomRuleSet::from_yaml_str(CUSTOM_RULES_YAML, Path::new("fuzz.yaml")).ok());

fn repo_root() -> Result<PathBuf, String> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "failed resolving workspace root from CARGO_MANIFEST_DIR".to_string())
}

fn mem_file(rel: &str, content: String) -> ScannedFile {
    ScannedFile {
        abs_path: PathBuf::from(rel),
        rel_path: PathBuf::from(rel),
        content,
        line_index: LineIndex::lazy(),
    }
}

fn load_target_corpus(target: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let dir = repo_root()?.join("fuzz/corpus").join(target);
    let entries = fs::read_dir(&dir)
        .map_err(|err| format!("failed reading corpus dir {}: {err}", dir.display()))?;
    let mut seeds = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("non-UTF-8 seed name: {}", path.display()))?
            .to_string();
        let bytes =
            fs::read(&path).map_err(|err| format!("failed reading {}: {err}", path.display()))?;
        seeds.push((name, bytes));
    }
    seeds.sort_by(|left, right| left.0.cmp(&right.0));
    if seeds.len() < 4 {
        return Err(format!(
            "corpus dir {} has only {} seed(s); expected at least 4",
            dir.display(),
            seeds.len()
        ));
    }
    Ok(seeds)
}

fn extract_fuzz_bin_names(cargo_toml: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut in_bin = false;
    for raw_line in cargo_toml.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_bin = line == "[[bin]]";
            continue;
        }
        if in_bin
            && let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == "name"
        {
            let name = rhs.trim().trim_matches('"').trim_matches('\'');
            if !name.is_empty() {
                names.insert(name.to_string());
            }
        }
    }
    names
}

fn replay_core_text_and_paths(data: &[u8]) {
    let _ = is_probably_binary(data);
    if data.len() > 65_536 {
        return;
    }
    fuzz_git_history_diff(data);
    if let Some(decoded) = decode_text_bytes(data) {
        let index = LineIndex::lazy();
        let probe_offset = data.first().map_or(0, |b| usize::from(*b));
        let pos = index.position_at_byte(&decoded, probe_offset);
        let _ = index.to_lsp_utf16(&decoded, pos);
        let _ = first_line_exceeding_bytes(&decoded, u64::from(data.first().copied().unwrap_or(0)));
        if let Some(line_one) = NonZeroUsize::new(1) {
            let _ = index.sanitized_line(&decoded, line_one);
        }
        let start_line = data.first().copied().map_or(0, usize::from);
        let start_col = data.get(1).copied().map_or(0, usize::from);
        let end_line = data.get(2).copied().map_or(0, usize::from);
        let end_col = data.get(3).copied().map_or(0, usize::from);
        let split_byte = decoded
            .char_indices()
            .nth(decoded.chars().count() / 2)
            .map_or(0, |(idx, _)| idx);
        let target_text = decoded.get(split_byte..).unwrap_or(&decoded);
        let replacement = decoded.get(..split_byte).unwrap_or("");
        let _ = apply_lsp_utf16_change(
            target_text,
            start_line,
            start_col,
            end_line,
            end_col,
            replacement,
        );
        let _ = apply_lsp_utf16_change(
            &decoded,
            start_line % 8,
            start_col % 16,
            end_line % 8,
            end_col % 16,
            replacement,
        );
        let _ = sanitize_snippet(&decoded);
        let _ = redact_secret(&decoded);
        let _ = scrub_secrets(&decoded);
    }

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = validate_plugin_name(text);
        let _ = validate_git_ref(text);
        let _ = validate_finding_fingerprint(text);
        let probe_path = Path::new(text);
        let _ = discover_workspace_root(probe_path);
        let _ = normalize_rel_path(Path::new("."), probe_path);
        let _ = parse_uirapia_config_toml(text);
        let _ = SsvcDecision::parse(text);
        let _ = SsvcDecision::parse_fail_on_threshold(text);
        let _ = Bod2604Sla::parse(text);
        let _ = MissionImpact::parse(text);
        let _ = first_line_exceeding_bytes(text, 64);
        let _ = compute_secret_fingerprint_v2("UIRAPIA-SEC-004", "fuzz.env", text);
        let _ = scan_secrets_file(&mem_file("fuzz.env", text.to_string()));
    }
}

fn replay_sarif_vex_sbom(data: &[u8]) {
    if data.len() > 256 * 1024 {
        return;
    }
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(log) = parse_sarif_json(raw) {
        let _ = sarif_to_findings(&log);
        let _ = merge_sarif_logs(&[log.clone(), log], "0.3.0");
    }
    let _ = parse_cyclonedx_json(raw);
    let _ = parse_cyclonedx_vex_json_scoped(raw, None);
    let _ = parse_csaf_vex_json(raw);
    let _ = parse_vex_document_auto(raw, None);
    let _ = parse_openvex_json(raw);
    let _ = parse_purl(raw);
    let _ = parse_cpe23(raw);
    let digests = compute_artifact_digests_bytes(data);
    let _ = is_valid_omnibor_gitoid(&digests.omnibor_gitoid);
    let _ = is_valid_omnibor_gitoid(raw);
    let _ = normalize_structural_token(raw);
    let _ = derive_workload_scope(Path::new(raw));
    let _ = compute_fingerprint_v2("UIRAPIA-PY-001", "app.py", raw, raw, 0);
    if let Ok(log) = parse_sarif_json(raw) {
        let mut parsed_findings = sarif_to_findings(&log);
        let chains =
            correlate_attack_chains(&mut parsed_findings, ChainCorrelationConfig::default());
        let _ = findings_to_sarif_with_chains(&parsed_findings, &[], &chains, &[], "0.3.0");
    }

    if let Ok(baseline) = Baseline::from_json_str(raw) {
        replay_baseline_sbom_matrix(&baseline, data);
    }
}

fn replay_baseline_sbom_matrix(baseline: &Baseline, data: &[u8]) {
    for rule in &baseline.vex_rules {
        for probe in [
            "pkg:cargo/openssl@0.10.50",
            "pkg:deb/debian/openssl@0.10.50",
            "pkg:golang/org-a/auth@v1.0.0",
            "pkg:npm/%40scope/pkg@1.0.0",
        ] {
            let _ = rule.matches_purl(probe);
        }
    }
    let mut sample = Finding::new(
        "UIRAPIA-SCA-001".to_string(),
        EngineKind::Sca,
        Severity::High,
        Confidence::High,
        "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: test)".to_string(),
        PathBuf::from("Cargo.lock"),
        SourcePosition::one(),
        compute_fingerprint_v2("UIRAPIA-SCA-001", "Cargo.lock", "Cargo.lock", "openssl", 0),
    );
    sample.cwe = CweId::new(1395);
    sample.legacy_fingerprint = Some(compute_fingerprint(
        "UIRAPIA-SCA-001",
        "Cargo.lock",
        "openssl",
    ));
    sample.reachable = Some(true);
    sample.purl = Some("pkg:cargo/openssl@0.10.50".to_string());
    let sample_fp = sample.fingerprint.clone();
    let _ = baseline.filter_findings(vec![sample]);

    let mut comp_auth = SbomComponent::new(
        "auth".to_string(),
        "v1.0.0".to_string(),
        "go".to_string(),
        "pkg:golang/org-a/auth@v1.0.0".to_string(),
        vec!["go.mod".to_string()],
    );
    comp_auth.group = Some("org-a".to_string());
    let mut vuln_openssl = SbomVulnerability::new(
        "CVE-2023-2650".to_string(),
        "pkg:cargo/openssl@0.10.50".to_string(),
        "openssl".to_string(),
        "0.10.50".to_string(),
        "0.10.55".to_string(),
        "cargo".to_string(),
        "Cargo.lock".to_string(),
        Severity::High,
        "test".to_string(),
        true,
        0.05,
        false,
        sample_fp,
    );
    vuln_openssl.cwe = CweId::new(1395);
    vuln_openssl.epss_percentile = Some(0.8);
    let digests = compute_artifact_digests_bytes(data);
    let mut report = SbomReport::new(
        vec![
            SbomComponent::new(
                "openssl".to_string(),
                "0.10.50".to_string(),
                "cargo".to_string(),
                "pkg:cargo/openssl@0.10.50".to_string(),
                vec!["Cargo.lock".to_string()],
            ),
            comp_auth,
        ],
        vec![vuln_openssl],
    );
    attach_fuzz_aibom_metadata(&mut report, &digests);
    let bom = build_cyclonedx_bom_with_baseline(
        "fuzz",
        &report,
        true,
        Some(baseline),
        "0.3.0",
        Some("2026-12-14T00:00:00Z"),
    );
    let _ = to_cyclonedx_json_pretty(&bom);
    let _ = build_openvex_document(
        "fuzz",
        &report,
        Some(baseline),
        "0.3.0",
        Some("2026-12-14T00:00:00Z"),
    );
}

fn attach_fuzz_aibom_metadata(report: &mut SbomReport, digests: &uirapia_core::ArtifactDigests) {
    let mut model = SbomComponent::new(
        "demo-model".to_string(),
        "sha256:000000000000".to_string(),
        "huggingface".to_string(),
        "pkg:generic/huggingface/demo-model".to_string(),
        vec!["models/config.json".to_string()],
    );
    model.component_type = SbomComponentType::MachineLearningModel;
    model
        .hashes
        .push(SbomHash::new("SHA-256".to_string(), digests.sha256.clone()));
    model.omnibor_gitoid = Some(digests.omnibor_gitoid.clone());
    let mut card = SbomModelCard::default();
    card.architecture_family = Some("llama".to_string());
    model.model_card = Some(card);
    model.properties.push(SbomProperty::new(
        "uirapia:aibom_kind".to_string(),
        "model-config".to_string(),
    ));
    let mut ext_ref =
        SbomExternalReference::new("build-meta".to_string(), digests.omnibor_gitoid.clone());
    ext_ref
        .hashes
        .push(SbomHash::new("SHA-256".to_string(), digests.sha256.clone()));
    model.external_references.push(ext_ref.clone());
    report.components.push(model);
    let mut svc = SbomService::new(
        "urn:uirapia:mcp-service:mcp:demo:01020304".to_string(),
        "demo".to_string(),
    );
    svc.external_references.push(ext_ref.clone());
    report.services.push(svc);
    report.root_external_references.push(ext_ref);
    let mut tool = SbomToolComponent::new("demo-plugin".to_string());
    tool.omnibor_gitoid = Some(digests.omnibor_gitoid.clone());
    report.tool_components.push(tool);
}

fn replay_lockfiles_and_tar(data: &[u8]) {
    let _ = fuzz_tar_stream_bytes(data);
    fuzz_vulnrichment_payload(data);
    if data.len() > 65_536 {
        return;
    }
    let Ok(content) = std::str::from_utf8(data) else {
        return;
    };
    let _ = parse_semver_tuple(content);
    let _ = parse_cvss_base_score(content);
    let _ = parse_cvss_base_score(&format!("CVSS:3.1/{content}"));
    let _ = parse_cvss_base_score(&format!("CVSS:4.0/{content}"));
    let _ = compare_ecosystem_versions("deb", content, "1:1.2.11.dfsg-4");
    let _ = compare_ecosystem_versions("apk", content, "1.0_git20250101-r0");
    let _ = compare_ecosystem_versions("apk", content, "1.0_rc1-r0");
    let _ = compare_ecosystem_versions("npm", content, "2.0.0-alpha.1");
    let _ = compare_ecosystem_versions("cargo", content, "1.0.0-rc.1+build.2");
    let _ = compare_ecosystem_versions("pypi", content, "2.0.0a1");
    let _ = is_ecosystem_version_vulnerable("npm", content, "1.2.3-beta.1");
    let range = AdvisoryVersionRange {
        introduced: Some("0".to_string()),
        fixed: None,
        last_affected: None,
        limit: None,
    };
    let _ = range.contains_version("npm", content);
    fuzz_osv_vuln_json(content);
    fuzz_advisory_entries_json(content);
    fuzz_js_ts_imports(content);

    let files: Vec<ScannedFile> = [
        "Cargo.lock",
        "poetry.lock",
        "uv.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "requirements.txt",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "composer.lock",
        "conanfile.txt",
        "vcpkg.json",
        "Gemfile.lock",
    ]
    .into_iter()
    .map(|name| mem_file(name, content.to_string()))
    .collect();
    let _ = collect_lockfile_components(&files);
}

fn replay_iac_and_oci(data: &[u8]) {
    if data.len() > 65_536 {
        return;
    }
    let Ok(content) = std::str::from_utf8(data) else {
        return;
    };
    let _ = scan_oci_image_config(Path::new("config.json"), content);
    let _ = strip_jsonc_preserving_lines(content);
    let _ = sanitize_aibom_endpoint_url(content);
    let _ = CustomRuleSet::from_yaml_str(content, Path::new("fuzz.yaml"));
    for rel in [
        "deployment.yaml",
        "charts/app/templates/deployment.yaml",
        "templates/rbac.yaml",
        "charts/app/Chart.yaml",
        "charts/app/values.yaml",
        "main.tf",
        "Dockerfile",
        ".github/workflows/ci.yml",
        "mcp.json",
        ".vscode/mcp.json",
        ".mcp.jsonc",
        "opencode.jsonc",
        "claude_desktop_config.json",
        "SKILL.md",
        "AGENTS.md",
        "CLAUDE.md",
        ".cursorrules",
        ".cursor/rules/agent.mdc",
        ".github/copilot-instructions.md",
        "Modelfile",
        "models/demo/config.json",
        ".sumex/pipeline.ts",
    ] {
        let file = mem_file(rel, content.to_string());
        let _ = scan_iac_file(&file);
        let _ = extract_aibom_from_file(&file);
    }
}

fn mock_findings_for(path: &Path, text: &str) -> Vec<Finding> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut finding = Finding::new(
        "UIRAPIA-FUZZ-001".to_string(),
        EngineKind::Sast,
        Severity::High,
        Confidence::High,
        text.chars().take(128).collect(),
        path.to_path_buf(),
        SourcePosition::from_1_based(1, 1),
        "a".repeat(64),
    );
    finding.cwe = CweId::new(78);
    finding.remediation = Some("Avoid untrusted sink".to_string());
    finding.end_line = NonZeroUsize::new(1);
    finding.snippet = Some(text.chars().take(256).collect());
    finding.reachable = Some(true);
    vec![finding]
}

struct MockFuzzBackend;

impl McpBackend for MockFuzzBackend {
    fn scan(&self, req: &McpScanRequest) -> Result<McpScanOutcome, String> {
        let mut outcome = McpScanOutcome::new(mock_findings_for(Path::new(&req.path), &req.path));
        outcome.advisories_status = Some(ScanAdvisoriesStatus {
            cache_state: "missing".to_string(),
            effective_advisories: 41,
            workspace_lockfiles: 1,
            sync_recommended: true,
            cache_age_hours: None,
            max_age_hours: 168,
        });
        if req.git_history_mode == Some(GitHistoryMode::Auto) {
            outcome.git_history_skipped = true;
            outcome.git_history_note = Some("no .git repository in replay sandbox".to_string());
        }
        Ok(outcome)
    }

    fn sbom(&self, req: &McpSbomRequest) -> Result<String, String> {
        Ok(json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "format": req.format,
            "with_vex": req.with_vex,
            "target": req.path,
            "components": []
        })
        .to_string())
    }

    fn scan_image(&self, path: &str) -> Result<Vec<Finding>, String> {
        Ok(mock_findings_for(Path::new(path), path))
    }

    fn list_plugins(&self) -> Result<String, String> {
        Ok(r#"[{"name":"fuzz-plugin","sha256":"00","status":"verified"}]"#.to_string())
    }

    fn run_plugin(&self, name: &str, args: &[String]) -> Result<Vec<Finding>, String> {
        Ok(mock_findings_for(Path::new(name), &args.join(" ")))
    }

    fn triage_vex(&self, req: &TriageVexRequest) -> Result<String, String> {
        Ok(json!({
            "action": "inserted",
            "rule_id": req.rule_id,
            "status": req.status,
            "fingerprint": req.fingerprint
        })
        .to_string())
    }

    fn advisories_status(&self, path: &str, advisory_db: Option<&str>) -> Result<String, String> {
        Ok(json!({
            "target": path,
            "cache_path": advisory_db.unwrap_or(".uirapia-advisories.json"),
            "cache_present": false
        })
        .to_string())
    }

    fn rules(&self) -> Vec<RuleMetadata> {
        vec![RuleMetadata {
            id: "UIRAPIA-FUZZ-001".to_string(),
            engine: EngineKind::Sast,
            languages: vec!["python".to_string()],
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: CweId::new(78),
            owasp: None,
            message: "Mock fuzz rule".to_string(),
            remediation: "Remediate safely".to_string(),
            references: Vec::new(),
        }]
    }
}

fn push_lsp_frame(out: &mut Vec<u8>, msg: &Value) {
    let body = msg.to_string();
    let header = format!("Content-Length: {}\r\n\r\n", body.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(body.as_bytes());
}

fn build_lsp_session(text: &str, data: &[u8]) -> Vec<u8> {
    let probe: String = text.chars().take(256).collect();
    let sl = usize::from(data.first().copied().unwrap_or(0)) % 4;
    let sc = usize::from(data.get(1).copied().unwrap_or(0)) % 16;
    let el = sl + (usize::from(data.get(2).copied().unwrap_or(0)) % 2);
    let ec = sc + (usize::from(data.get(3).copied().unwrap_or(0)) % 8);
    let uri = "file:///ws/app.py";
    let mut out = Vec::with_capacity(2048);
    for msg in [
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "workspaceFolders": [{ "uri": "file:///ws", "name": "ws" }] }
        }),
        json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
        json!({
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": { "textDocument": { "uri": uri, "languageId": "python", "version": 1, "text": &probe } }
        }),
        json!({
            "jsonrpc": "2.0", "method": "textDocument/didChange",
            "params": {
                "textDocument": { "uri": uri, "version": 2 },
                "contentChanges": [{
                    "range": { "start": { "line": sl, "character": sc }, "end": { "line": el, "character": ec } },
                    "text": &probe
                }]
            }
        }),
        json!({
            "jsonrpc": "2.0", "method": "textDocument/didSave",
            "params": { "textDocument": { "uri": uri }, "text": &probe }
        }),
        json!({ "jsonrpc": "2.0", "method": "textDocument/didClose", "params": { "textDocument": { "uri": uri } } }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown" }),
        json!({ "jsonrpc": "2.0", "method": "exit" }),
    ] {
        push_lsp_frame(&mut out, &msg);
    }
    out
}

fn build_mcp_session(text: &str, data: &[u8]) -> Vec<u8> {
    let probe: String = text.chars().take(256).collect();
    let non_empty = if probe.trim().is_empty() {
        ".".to_string()
    } else {
        probe.clone()
    };
    let max_f = usize::from(data.first().copied().unwrap_or(5)) % 8;
    let fp = "a".repeat(64);
    let mut out = Vec::with_capacity(2048);
    for msg in [
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
        json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "uirapia_scan", "arguments": { "path": &non_empty, "git_history": true, "max_findings": max_f } } }),
        json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": { "name": "uirapia_triage_vex", "arguments": { "fingerprint": fp, "rule_id": "UIRAPIA-FUZZ-001", "status": "not_affected", "justification": "Replay isolated verification note" } } }),
        json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": { "name": "uirapia_scan", "arguments": { "unknown_key": &probe } } }),
    ] {
        out.extend_from_slice(msg.to_string().as_bytes());
        out.push(b'\n');
    }
    out
}

fn replay_lsp_and_mcp(data: &[u8]) {
    if data.len() > 65_536 {
        return;
    }
    let _ = run_lsp_loop(
        Cursor::new(data),
        Vec::new(),
        mock_findings_for,
        "0.0.0-replay",
    );
    let mut framed = format!("Content-Length: {}\r\n\r\n", data.len()).into_bytes();
    framed.extend_from_slice(data);
    let _ = run_lsp_loop_with_context(
        Cursor::new(framed.as_slice()),
        Vec::new(),
        |_root, path, text| {
            let mut findings = mock_findings_for(path, text);
            if let Some(first) = findings.first_mut() {
                first.end_line = NonZeroUsize::new(2);
            }
            LspScanOutput::with_warnings(findings, vec!["replay warning".to_string()])
        },
        "0.0.0-replay",
    );
    let _ = run_mcp_loop(
        Cursor::new(data),
        Vec::new(),
        &MockFuzzBackend,
        "0.0.0-replay",
    );
    if let Ok(text) = std::str::from_utf8(data) {
        let lsp_session = build_lsp_session(text, data);
        let _ = run_lsp_loop_with_context(
            Cursor::new(lsp_session.as_slice()),
            Vec::new(),
            |_root, path, content| {
                LspScanOutput::with_warnings(mock_findings_for(path, content), Vec::new())
            },
            "0.0.0-replay",
        );
        let mcp_session = build_mcp_session(text, data);
        let _ = run_mcp_loop(
            Cursor::new(mcp_session.as_slice()),
            Vec::new(),
            &MockFuzzBackend,
            "0.0.0-replay",
        );
        let _ = file_uri_to_path(text);
        let _ = wrap_untrusted_snippet(text);
        let _ = sanitize_metadata_field(text);
    }
}

fn replay_sast_tree_sitter(data: &[u8]) {
    if data.len() > 32_768 {
        return;
    }
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let Some(content) = decode_text_bytes(rest) else {
        return;
    };
    let idx = usize::from(selector) % (ALL_LANG_PATHS.len() + 1);
    if let Some(&rel) = ALL_LANG_PATHS.get(idx) {
        let _ = scan_file_with_custom(&mem_file(rel, content), FUZZ_CUSTOM_RULES.as_ref());
    } else {
        let short: String = content.chars().take(2_048).collect();
        for &rel in ALL_LANG_PATHS {
            let _ = scan_sast_file(&mem_file(rel, short.clone()));
        }
    }
}

fn push_zstd_raw_frame(out: &mut Vec<u8>, payload: &[u8]) {
    out.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00]);
    let block_header = (u32::try_from(payload.len()).unwrap_or(0) << 3) | 0x01;
    let [b0, b1, b2, _] = block_header.to_le_bytes();
    out.extend_from_slice(&[b0, b1, b2]);
    out.extend_from_slice(payload);
}

fn build_zstd_rle_bomb(blocks: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(blocks * 4 + 8);
    out.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x00]);
    for idx in 0..blocks {
        let last_flag = u32::from(idx + 1 == blocks);
        // RFC 8878 block type 1 (RLE), 128 KiB repeated zero byte per block.
        let header = (131_072_u32 << 3) | (1_u32 << 1) | last_flag;
        let [b0, b1, b2, _] = header.to_le_bytes();
        out.extend_from_slice(&[b0, b1, b2, 0x00]);
    }
    out
}

fn build_truncated_ustar_header(name: &[u8], octal_size: &[u8]) -> Vec<u8> {
    let mut hdr = [0u8; 512];
    if let Some(dst) = hdr.get_mut(..name.len().min(100)) {
        dst.copy_from_slice(name.get(..dst.len()).unwrap_or(&[]));
    }
    if let Some(dst) = hdr.get_mut(100..108) {
        dst.copy_from_slice(b"0000644\0");
    }
    if let Some(dst) = hdr.get_mut(124..124 + octal_size.len().min(12)) {
        dst.copy_from_slice(octal_size.get(..dst.len()).unwrap_or(&[]));
    }
    if let Some(dst) = hdr.get_mut(148..156) {
        dst.copy_from_slice(b"        ");
    }
    if let Some(dst) = hdr.get_mut(156..157) {
        dst.copy_from_slice(b"0");
    }
    if let Some(dst) = hdr.get_mut(257..263) {
        dst.copy_from_slice(b"ustar\0");
    }
    if let Some(dst) = hdr.get_mut(263..265) {
        dst.copy_from_slice(b"00");
    }
    let checksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let chk_text = format!("{checksum:06o}\0 ");
    if let Some(dst) = hdr.get_mut(148..156) {
        dst.copy_from_slice(chk_text.as_bytes());
    }
    let mut out = hdr.to_vec();
    out.extend_from_slice(b"truncated-member");
    out
}

#[test]
fn every_fuzz_target_in_manifest_has_curated_corpus_seeds() -> Result<(), String> {
    let root = repo_root()?;
    let manifest = fs::read_to_string(root.join("fuzz/Cargo.toml"))
        .map_err(|err| format!("failed reading fuzz/Cargo.toml: {err}"))?;
    let targets = extract_fuzz_bin_names(&manifest);
    let known: BTreeSet<String> = KNOWN_TARGETS.iter().map(|s| (*s).to_string()).collect();
    assert_eq!(targets, known);
    for target in KNOWN_TARGETS {
        let seeds = load_target_corpus(target)?;
        assert!(seeds.len() >= 4, "expected >= 4 seeds for {target}");
    }
    Ok(())
}

#[test]
fn replay_fuzz_core_text_and_paths() -> Result<(), String> {
    for (_name, bytes) in load_target_corpus("fuzz_core_text_and_paths")? {
        replay_core_text_and_paths(&bytes);
    }
    Ok(())
}

#[test]
fn replay_fuzz_sarif_vex_sbom() -> Result<(), String> {
    for (_name, bytes) in load_target_corpus("fuzz_sarif_vex_sbom")? {
        replay_sarif_vex_sbom(&bytes);
    }
    Ok(())
}

#[test]
fn replay_fuzz_lockfiles_and_tar() -> Result<(), String> {
    for (_name, bytes) in load_target_corpus("fuzz_lockfiles_and_tar")? {
        replay_lockfiles_and_tar(&bytes);
    }
    Ok(())
}

#[test]
fn replay_fuzz_iac_and_oci() -> Result<(), String> {
    for (_name, bytes) in load_target_corpus("fuzz_iac_and_oci")? {
        replay_iac_and_oci(&bytes);
    }
    Ok(())
}

#[test]
fn replay_fuzz_lsp_and_mcp() -> Result<(), String> {
    for (_name, bytes) in load_target_corpus("fuzz_lsp_and_mcp")? {
        replay_lsp_and_mcp(&bytes);
    }
    Ok(())
}

#[test]
fn replay_fuzz_sast_tree_sitter() -> Result<(), String> {
    for (_name, bytes) in load_target_corpus("fuzz_sast_tree_sitter")? {
        replay_sast_tree_sitter(&bytes);
    }
    Ok(())
}

#[test]
fn replay_synthetic_archive_bombs_and_multi_frame_zstd() {
    let mut multi_frame = Vec::new();
    push_zstd_raw_frame(&mut multi_frame, b"frame-one-ustar");
    push_zstd_raw_frame(&mut multi_frame, b"frame-two-ustar");
    let _ = fuzz_tar_stream_bytes(&multi_frame);

    // 300 * 128 KiB = 37.5 MiB expanded from ~1.2 KiB compressed bytes.
    let zstd_bomb = build_zstd_rle_bomb(300);
    assert!(zstd_bomb.len() < 2_048);
    let _ = fuzz_tar_stream_bytes(&zstd_bomb);

    // Truncated RFC 1952 gzip stream with deflated payload prefix.
    let gzip_trunc = [
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xed, 0xc1, 0x01, 0x0d, 0x00,
        0x00, 0x00, 0xc2, 0xa0, 0xf7,
    ];
    let _ = fuzz_tar_stream_bytes(&gzip_trunc);

    // Crafted multi-GiB member size inside a truncated POSIX ustar header.
    let ustar_bomb = build_truncated_ustar_header(b"layer/bomb.bin", b"77777777777\0");
    let _ = fuzz_tar_stream_bytes(&ustar_bomb);
}

#[test]
fn replay_zstd_skippable_prefixed_tar_seed() -> Result<(), String> {
    let seed_path =
        repo_root()?.join("fuzz/corpus/fuzz_lockfiles_and_tar/zstd_skippable_prefixed_tar");
    let bytes = fs::read(&seed_path)
        .map_err(|err| format!("failed reading {}: {err}", seed_path.display()))?;
    assert_eq!(fuzz_tar_stream_bytes(&bytes), Ok(1));

    let mut prefixed = Vec::new();
    prefixed.extend_from_slice(&0x184D_2A5Fu32.to_le_bytes());
    prefixed.extend_from_slice(&4u32.to_le_bytes());
    prefixed.extend_from_slice(b"meta");
    push_zstd_raw_frame(&mut prefixed, b"skippable-raw-frame");
    let _ = fuzz_tar_stream_bytes(&prefixed);
    Ok(())
}
