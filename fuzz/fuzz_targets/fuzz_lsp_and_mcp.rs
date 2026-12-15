// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use uirapia_core::{Finding, RuleMetadata};
use uirapia_lsp::{file_uri_to_path, run_lsp_loop};
use uirapia_mcp::{McpBackend, run_mcp_loop, wrap_untrusted_snippet};

struct NoopFuzzBackend;

impl McpBackend for NoopFuzzBackend {
    fn scan(&self, _path: &str, _diff_ref: Option<&str>) -> Result<Vec<Finding>, String> {
        Ok(Vec::new())
    }

    fn sbom(&self, _path: &str, _format: &str, _with_vex: bool) -> Result<String, String> {
        Ok(String::new())
    }

    fn rules(&self) -> Vec<RuleMetadata> {
        Vec::new()
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }

    let _ = run_lsp_loop(
        Cursor::new(data),
        Vec::new(),
        |_path, _text| Vec::new(),
        "0.0.0-fuzz",
    );

    let mut framed = format!("Content-Length: {}\r\n\r\n", data.len()).into_bytes();
    framed.extend_from_slice(data);
    let _ = run_lsp_loop(
        Cursor::new(framed),
        Vec::new(),
        |_path, _text| Vec::new(),
        "0.0.0-fuzz",
    );

    let _ = run_mcp_loop(Cursor::new(data), Vec::new(), &NoopFuzzBackend, "0.0.0-fuzz");

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = file_uri_to_path(text);
        let _ = wrap_untrusted_snippet(text);
    }
});
