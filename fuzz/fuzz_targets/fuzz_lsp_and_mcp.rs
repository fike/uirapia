// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::io::Cursor;
use std::path::{Path, PathBuf};

use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, GitHistoryMode, RuleMetadata, ScanAdvisoriesStatus,
    Severity, SourcePosition,
};
use uirapia_lsp::{LspScanOutput, file_uri_to_path, run_lsp_loop, run_lsp_loop_with_context};
use uirapia_mcp::{
    McpBackend, McpSbomRequest, McpScanOutcome, McpScanRequest, TriageVexRequest, run_mcp_loop,
    wrap_untrusted_snippet,
};

fn mock_findings_for(path: &Path, text: &str) -> Vec<Finding> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut f = Finding::new(
        "UIRAPIA-FUZZ-001".to_string(),
        EngineKind::Sast,
        Severity::High,
        Confidence::High,
        text.chars().take(128).collect(),
        path.to_path_buf(),
        SourcePosition::from_1_based(1, 1),
        "a".repeat(64),
    );
    f.cwe = CweId::new(78);
    f.remediation = Some("Avoid untrusted sink".to_string());
    f.end_line = std::num::NonZeroUsize::new(1);
    f.snippet = Some(text.chars().take(256).collect());
    f.reachable = Some(true);
    f.epss = Some(0.42);
    f.epss_percentile = Some(0.84);
    f.kev = Some(false);
    f.purl = Some("pkg:npm/fuzz-pkg@1.0.0".to_string());
    vec![f]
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
            outcome.git_history_note = Some("no .git repository in fuzz sandbox".to_string());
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
        vec![
            RuleMetadata {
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
            },
            RuleMetadata {
                id: "UIRAPIA-FUZZ-IAC-001".to_string(),
                engine: EngineKind::Iac,
                languages: vec!["yaml".to_string()],
                severity: Severity::Medium,
                confidence: Confidence::Medium,
                cwe: CweId::new(250),
                owasp: Some("A05:2021".to_string()),
                message: "Mock IaC rule".to_string(),
                remediation: "Drop elevated privileges".to_string(),
                references: vec!["https://cwe.mitre.org/data/definitions/250.html".to_string()],
            },
        ]
    }

    fn rules_with_dir(&self, rules_dir: Option<&str>) -> Result<Vec<RuleMetadata>, String> {
        let mut list = self.rules();
        if rules_dir.is_some() {
            list.push(RuleMetadata {
                id: "ORG-FUZZ-002".to_string(),
                engine: EngineKind::Sast,
                languages: vec!["rust".to_string()],
                severity: Severity::Low,
                confidence: Confidence::High,
                cwe: CweId::new(20),
                owasp: None,
                message: "Custom fuzz rule".to_string(),
                remediation: "Validate input".to_string(),
                references: Vec::new(),
            });
        }
        Ok(list)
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
            "jsonrpc": "2.0", "method": "textDocument/didChange",
            "params": {
                "textDocument": { "uri": uri, "version": 3 },
                "contentChanges": [{ "text": &probe }]
            }
        }),
        json!({
            "jsonrpc": "2.0", "id": 99, "method": "textDocument/hover",
            "params": {
                "textDocument": { "uri": uri },
                "position": { "line": sl, "character": sc }
            }
        }),
        json!({
            "jsonrpc": "2.0", "method": "textDocument/didSave",
            "params": { "textDocument": { "uri": uri }, "text": &probe }
        }),
        json!({
            "jsonrpc": "2.0", "method": "workspace/didChangeWatchedFiles",
            "params": { "changes": [{ "uri": "file:///ws/uirapia.toml", "type": 2 }] }
        }),
        json!({
            "jsonrpc": "2.0", "method": "workspace/didChangeWorkspaceFolders",
            "params": { "event": { "added": [], "removed": [{ "uri": "file:///ws", "name": "ws" }] } }
        }),
        json!({ "jsonrpc": "2.0", "method": "textDocument/didClose", "params": { "textDocument": { "uri": uri } } }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown" }),
        json!({ "jsonrpc": "2.0", "method": "exit" }),
    ] {
        push_lsp_frame(&mut out, &msg);
    }
    out
}

fn push_mcp_line(out: &mut Vec<u8>, msg: &Value) {
    out.extend_from_slice(msg.to_string().as_bytes());
    out.push(b'\n');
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
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
        json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": "uirapia_scan", "arguments": { "path": &non_empty, "git_history": true, "max_findings": max_f } } }),
        json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": { "name": "uirapia_explain_rule", "arguments": { "rule_id": "ORG-FUZZ-002", "rules_dir": "rules" } } }),
        json!({ "jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": { "name": "uirapia_list_rules", "arguments": { "rules_dir": "rules", "engine": "sast", "language": "py" } } }),
        json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": { "name": "uirapia_image_scan", "arguments": { "path": &non_empty, "max_findings": max_f } } }),
        json!({ "jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": { "name": "uirapia_sbom", "arguments": { "path": &non_empty, "format": "cyclonedx", "with_vex": true } } }),
        json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": { "name": "uirapia_advisories_status", "arguments": { "path": &non_empty } } }),
        json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": { "name": "uirapia_triage_vex", "arguments": { "fingerprint": fp, "rule_id": "UIRAPIA-FUZZ-001", "status": "not_affected", "justification": "Fuzzed isolated verification note" } } }),
        json!({ "jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": { "name": "uirapia_list_plugins", "arguments": {} } }),
        json!({ "jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": { "name": "uirapia_run_plugin", "arguments": { "name": "fuzz-plugin", "args": [&probe], "max_findings": max_f } } }),
        json!({ "jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": { "name": "uirapia_scan", "arguments": { "unknown_key": &probe } } }),
    ] {
        push_mcp_line(&mut out, &msg);
    }
    out
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }

    let _ = run_lsp_loop(
        Cursor::new(data),
        Vec::new(),
        mock_findings_for,
        "0.0.0-fuzz",
    );

    let mut framed = format!("Content-Length: {}\r\n\r\n", data.len()).into_bytes();
    framed.extend_from_slice(data);
    let _ = run_lsp_loop(
        Cursor::new(framed.as_slice()),
        Vec::new(),
        mock_findings_for,
        "0.0.0-fuzz",
    );

    let _ = run_lsp_loop_with_context(
        Cursor::new(framed.as_slice()),
        Vec::new(),
        |_root, path, text| {
            let mut findings = mock_findings_for(path, text);
            if let Some(first) = findings.first_mut() {
                first.end_line = std::num::NonZeroUsize::new(2);
            }
            LspScanOutput::with_warnings(findings, vec!["fuzz warning".to_string()])
        },
        "0.0.0-fuzz",
    );

    let _ = run_mcp_loop(
        Cursor::new(data),
        Vec::new(),
        &MockFuzzBackend,
        "0.0.0-fuzz",
    );

    if let Ok(text) = std::str::from_utf8(data) {
        let lsp_session = build_lsp_session(text, data);
        let _ = run_lsp_loop_with_context(
            Cursor::new(lsp_session.as_slice()),
            Vec::new(),
            |_root, path, content| {
                let mut findings = mock_findings_for(path, content);
                if let Some(first) = findings.first_mut() {
                    first.end_line = std::num::NonZeroUsize::new(2);
                }
                LspScanOutput::with_warnings(findings, vec!["session warning".to_string()])
            },
            "0.0.0-fuzz",
        );

        let mcp_session = build_mcp_session(text, data);
        let _ = run_mcp_loop(
            Cursor::new(mcp_session.as_slice()),
            Vec::new(),
            &MockFuzzBackend,
            "0.0.0-fuzz",
        );

        let _ = file_uri_to_path(text);
        let _ = wrap_untrusted_snippet(text);
        let _ = uirapia_core::sanitize_metadata_field(text);
        let _ = mock_findings_for(&PathBuf::from(text), text);
    }
});
