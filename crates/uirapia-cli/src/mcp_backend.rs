// SPDX-License-Identifier: Apache-2.0

//! Concrete [`McpBackend`] implementation confining `MCP` tool calls within the workspace root
//! and reusing the cached workspace rule loader.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use uirapia_core::{Finding, GitHistoryMode, RuleMetadata, discover_workspace_root};
use uirapia_mcp::{McpBackend, McpSbomRequest, McpScanOutcome, McpScanRequest, TriageVexRequest};
use uirapia_sarif::{
    build_cyclonedx_bom_with_baseline, build_openvex_document, to_cyclonedx_json_pretty,
    to_openvex_json_pretty,
};

use crate::lsp_scanner::LspDocumentScanner;
use crate::scan_engine::{
    SbomFormat, ScanInvocation, execute_scan, finalize_findings, generate_workspace_sbom,
};
use crate::workspace_ctx::ScanError;

/// Concrete [`McpBackend`] implementation confining `MCP` scans strictly within the workspace root.
#[derive(Debug)]
pub(crate) struct UirapiaMcpEngine {
    allowed_root: PathBuf,
    rule_cache: LspDocumentScanner,
}

impl UirapiaMcpEngine {
    pub(crate) fn from_cwd() -> Result<Self, String> {
        let cwd = env::current_dir().map_err(|e| format!("failed resolving CWD: {e}"))?;
        Ok(Self {
            allowed_root: discover_workspace_root(&cwd),
            rule_cache: LspDocumentScanner::new(),
        })
    }

    #[cfg(test)]
    pub(crate) fn from_root(root: PathBuf) -> Self {
        Self {
            allowed_root: root,
            rule_cache: LspDocumentScanner::new(),
        }
    }

    fn resolve_confined_path(&self, path: &str) -> Result<PathBuf, String> {
        let candidate = Path::new(path);
        let joined = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            self.allowed_root.join(candidate)
        };
        let canonical = fs::canonicalize(&joined)
            .map_err(|err| format!("invalid scan path `{path}`: {err}"))?;
        if !canonical.starts_with(&self.allowed_root) {
            return Err(format!(
                "path `{path}` escapes allowed MCP workspace root `{}`",
                self.allowed_root.display()
            ));
        }
        Ok(canonical)
    }
}

impl McpBackend for UirapiaMcpEngine {
    fn scan(&self, req: &McpScanRequest) -> Result<McpScanOutcome, String> {
        let canonical = self.resolve_confined_path(&req.path)?;
        let custom_rule_paths = req
            .rules_dir
            .as_deref()
            .map(|dir| self.resolve_confined_path(dir))
            .transpose()?
            .into_iter()
            .collect();
        let inv = ScanInvocation {
            target: canonical,
            fail_on_override: None,
            diff_ref: req.diff_ref.clone(),
            baseline_path: None,
            advisory_db_path: None,
            collect_sbom: false,
            git_history: req.git_history_mode.is_some_and(GitHistoryMode::is_enabled),
            git_history_mode: req.git_history_mode,
            max_commits: req.max_commits,
            custom_rule_paths,
            require_fresh_advisories: false,
            max_advisory_age_hours: None,
        };
        execute_scan(&inv)
            .map(|report| {
                let mut outcome = McpScanOutcome::new(report.findings);
                outcome.advisories_status = report.advisories_status;
                outcome.git_history_skipped = report.git_history_skipped_note.is_some();
                outcome.git_history_note = report.git_history_skipped_note;
                outcome
            })
            .map_err(|err| match err {
                ScanError::ConfigOrInput(m) | ScanError::Engine(m) => m,
            })
    }

    fn sbom(&self, req: &McpSbomRequest) -> Result<String, String> {
        let canonical = self.resolve_confined_path(&req.path)?;
        let fmt = SbomFormat::parse(&req.format)?;
        let effective_vex = req.with_vex || fmt == SbomFormat::OpenVex;
        let out = generate_workspace_sbom(&canonical, effective_vex, None, None).map_err(
            |err| match err {
                ScanError::ConfigOrInput(m) | ScanError::Engine(m) => m,
            },
        )?;
        match fmt {
            SbomFormat::CycloneDx => {
                let bom = build_cyclonedx_bom_with_baseline(
                    &out.workspace_name,
                    &out.report,
                    effective_vex,
                    out.loaded_baseline.as_ref(),
                    crate::VERSION,
                    None,
                );
                to_cyclonedx_json_pretty(&bom)
            }
            SbomFormat::OpenVex => {
                let doc = build_openvex_document(
                    &out.workspace_name,
                    &out.report,
                    out.loaded_baseline.as_ref(),
                    crate::VERSION,
                    None,
                );
                to_openvex_json_pretty(&doc)
            }
        }
    }

    fn scan_image(&self, path: &str) -> Result<Vec<Finding>, String> {
        let canonical = self.resolve_confined_path(path)?;
        let inv = crate::image_cmd::ImageScanInvocation {
            archive: canonical,
            fail_on_override: None,
            baseline_path: None,
            advisory_db_path: None,
        };
        crate::image_cmd::execute_image_scan(&inv)
            .map(|out| out.scan.findings)
            .map_err(|err| match err {
                ScanError::ConfigOrInput(m) | ScanError::Engine(m) => m,
            })
    }

    fn list_plugins(&self) -> Result<String, String> {
        let dir = crate::plugin_cmd::resolve_trusted_plugin_dir(None)?;
        let items = crate::plugin_cmd::list_registered_plugins(&dir)?;
        serde_json::to_string_pretty(&items)
            .map_err(|err| format!("failed serializing plugin list: {err}"))
    }

    fn run_plugin(&self, name: &str, args: &[String]) -> Result<Vec<Finding>, String> {
        let dir = crate::plugin_cmd::resolve_trusted_plugin_dir(None)?;
        crate::plugin_cmd::execute_verified_plugin(&dir, name, &self.allowed_root, args, 120)
            .map(|findings| finalize_findings(findings, None).findings)
            .map_err(|err| match err {
                ScanError::ConfigOrInput(m) | ScanError::Engine(m) => m,
            })
    }

    fn triage_vex(&self, req: &TriageVexRequest) -> Result<String, String> {
        crate::triage_vex::record_confined_triage(&self.allowed_root, req)
    }

    fn advisories_status(&self, path: &str, advisory_db: Option<&str>) -> Result<String, String> {
        let canonical = self.resolve_confined_path(path)?;
        let custom_db = advisory_db
            .map(|p| self.resolve_confined_path(p))
            .transpose()?;
        let status = crate::advisories_cmd::compute_workspace_advisory_status(
            &canonical,
            custom_db.as_deref(),
        )
        .map_err(|err| match err {
            ScanError::ConfigOrInput(m) | ScanError::Engine(m) => m,
        })?;
        serde_json::to_string_pretty(&status)
            .map_err(|err| format!("failed serializing advisory status: {err}"))
    }

    fn rules(&self) -> Vec<RuleMetadata> {
        self.rule_cache.workspace_rules(&self.allowed_root)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn mcp_engine_rules_reuses_cache_across_calls() {
        let Ok(dir) = TempDir::new() else {
            return;
        };
        let root = dir.path();
        let rules_dir = root.join("rules");
        assert!(fs::create_dir_all(&rules_dir).is_ok());
        assert!(fs::write(root.join("uirapia.toml"), "[rules]\ndirs = [\"rules\"]\n").is_ok());
        let yaml = "\
# SPDX-License-Identifier: Apache-2.0
id: ACME-MCP-CACHE-001
license: Apache-2.0
engine: sast
languages: [python]
severity: high
confidence: high
cwe: CWE-327
message: \"Cached custom rule\"
remediation: \"Fix it.\"
prefilters:
  - cached_fn
query: |
  (call
    function: (identifier) @finding
    (#eq? @finding \"cached_fn\"))
";
        assert!(fs::write(rules_dir.join("cached.yaml"), yaml).is_ok());

        let engine = UirapiaMcpEngine::from_root(root.to_path_buf());
        let first = engine.rules();
        assert!(first.iter().any(|r| r.id == "ACME-MCP-CACHE-001"));
        assert_eq!(engine.rule_cache.cache_stats(), (1, 0));

        let second = engine.rules();
        assert!(second.iter().any(|r| r.id == "ACME-MCP-CACHE-001"));
        assert_eq!(engine.rule_cache.cache_stats(), (1, 1));
    }
}
