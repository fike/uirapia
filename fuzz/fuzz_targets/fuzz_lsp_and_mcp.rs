// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::io::Cursor;
use std::path::{Path, PathBuf};

use libfuzzer_sys::fuzz_target;
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, RuleMetadata, Severity, SourcePosition,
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
        Ok(McpScanOutcome::new(mock_findings_for(
            Path::new(&req.path),
            &req.path,
        )))
    }

    fn sbom(&self, _req: &McpSbomRequest) -> Result<String, String> {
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
        let _ = file_uri_to_path(text);
        let _ = wrap_untrusted_snippet(text);
        let _ = uirapia_core::sanitize_metadata_field(text);
        let _ = mock_findings_for(&PathBuf::from(text), text);
    }
});
