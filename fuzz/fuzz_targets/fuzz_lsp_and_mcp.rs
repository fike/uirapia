// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::io::Cursor;
use std::path::{Path, PathBuf};

use libfuzzer_sys::fuzz_target;
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, RuleMetadata, Severity, SourcePosition,
};
use uirapia_lsp::{file_uri_to_path, run_lsp_loop};
use uirapia_mcp::{McpBackend, TriageVexRequest, run_mcp_loop, wrap_untrusted_snippet};

fn mock_findings_for(path: &Path, text: &str) -> Vec<Finding> {
    if text.is_empty() {
        return Vec::new();
    }
    vec![Finding {
        rule_id: "UIRAPIA-FUZZ-001".to_string(),
        engine: EngineKind::Sast,
        severity: Severity::High,
        confidence: Confidence::High,
        cwe: CweId::new(78),
        owasp: None,
        message: text.chars().take(128).collect(),
        remediation: Some("Avoid untrusted sink".to_string()),
        path: path.to_path_buf(),
        start: SourcePosition::from_1_based(1, 1),
        end_line: std::num::NonZeroUsize::new(1),
        snippet: Some(text.chars().take(256).collect()),
        fingerprint: "a".repeat(64),
        legacy_fingerprint: None,
        reachable: Some(true),
        epss: Some(0.42),
        epss_percentile: Some(0.84),
        kev: Some(false),
        purl: Some("pkg:npm/fuzz-pkg@1.0.0".to_string()),
        vex_status: None,
    }]
}

struct MockFuzzBackend;

impl McpBackend for MockFuzzBackend {
    fn scan(&self, path: &str, _diff_ref: Option<&str>) -> Result<Vec<Finding>, String> {
        Ok(mock_findings_for(Path::new(path), path))
    }

    fn sbom(&self, _path: &str, _format: &str, _with_vex: bool) -> Result<String, String> {
        Ok("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"components\":[]}".to_string())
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

    fn triage_vex(&self, req: &TriageVexRequest) -> Result<String, String> {
        Ok(format!("{{\"rule_id\":\"{}\"}}", req.rule_id))
    }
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
        Cursor::new(framed),
        Vec::new(),
        mock_findings_for,
        "0.0.0-fuzz",
    );

    let _ = run_mcp_loop(
        Cursor::new(data),
        Vec::new(),
        &MockFuzzBackend,
        "0.0.0-fuzz",
    );

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = file_uri_to_path(text);
        let _ = wrap_untrusted_snippet(text);
        let _ = mock_findings_for(&PathBuf::from(text), text);
    }
});
