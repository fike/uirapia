// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use libfuzzer_sys::fuzz_target;
use uirapia_core::{LineIndex, ScannedFile};
use uirapia_iac::{
    extract_aibom_from_file, sanitize_aibom_endpoint_url, scan_file, scan_oci_image_config,
    strip_jsonc_preserving_lines,
};

fuzz_target!(|data: &[u8]| {
    if data.len() > 65_536 {
        return;
    }
    let Ok(content) = std::str::from_utf8(data) else {
        return;
    };

    let _ = scan_oci_image_config(Path::new("config.json"), content);
    let _ = strip_jsonc_preserving_lines(content);
    let _ = sanitize_aibom_endpoint_url(content);
    let _ = uirapia_sast::CustomRuleSet::from_yaml_str(content, Path::new("fuzz.yaml"));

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
        ".codex/config.toml",
        ".gemini/settings.json",
        "cline_mcp_settings.json",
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
        let file = ScannedFile {
            abs_path: PathBuf::from(rel),
            rel_path: PathBuf::from(rel),
            content: content.to_string(),
            line_index: LineIndex::lazy(),
        };
        let _ = scan_file(&file);
        let _ = extract_aibom_from_file(&file);
    }
});
