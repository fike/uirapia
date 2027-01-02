// SPDX-License-Identifier: Apache-2.0

//! Concrete [`McpBackend`] implementation confining `MCP` tool calls within the workspace root
//! and reusing the cached workspace rule loader.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use uirapia_core::{
    Baseline, Finding, GitHistoryMode, RuleMetadata, UirapiaConfig, discover_workspace_root,
    ensure_no_symlink_between,
};
use uirapia_mcp::{
    McpBackend, McpImageScanRequest, McpSbomRequest, McpScanOutcome, McpScanRequest,
    TriageVexRequest,
};
use uirapia_sarif::{
    build_cyclonedx_bom_with_baseline, build_openvex_document, to_cyclonedx_json_pretty,
    to_openvex_json_pretty,
};

use crate::lsp_scanner::LspDocumentScanner;
use crate::scan_engine::{
    AibomMode, ChainsMode, SbomFormat, ScanInvocation, ScanReport, execute_scan, finalize_findings,
    generate_workspace_sbom,
};
use crate::workspace_ctx::{DEFAULT_BASELINE_FILENAME, ScanError, resolve_custom_rules};

fn build_mcp_image_scan_invocation(
    archive: PathBuf,
    vex_paths: Vec<PathBuf>,
    ignore_vendor_vex: bool,
    include_chains: bool,
) -> crate::image_cmd::ImageScanInvocation {
    crate::image_cmd::ImageScanInvocation {
        archive,
        fail_on_override: None,
        fail_on_ssvc: None,
        baseline_path: None,
        vex_paths,
        ignore_vendor_vex,
        advisory_db_path: None,
        chains_mode: ChainsMode::from_include_flag(include_chains),
        aibom_mode: AibomMode::Include,
        reject_symlink: true,
    }
}

fn scan_report_to_mcp_outcome(report: ScanReport) -> McpScanOutcome {
    let mut outcome = McpScanOutcome::new(report.findings);
    outcome.attack_chains = report.attack_chains;
    outcome.advisories_status = report.advisories_status;
    outcome.asset_context = Some(report.asset_context);
    for supp in &report.suppressed_findings {
        let key = supp.decision.authority.provenance_label().to_string();
        *outcome.vex_suppressions.entry(key).or_insert(0) += 1;
    }
    outcome.git_history_skipped = report.git_history_skipped_note.is_some();
    outcome.git_history_note = report.git_history_skipped_note;
    outcome
}

/// Concrete [`McpBackend`] implementation confining `MCP` scans strictly within the workspace root.
#[derive(Debug)]
pub(crate) struct UirapiaMcpEngine {
    allowed_root: PathBuf,
    rule_cache: LspDocumentScanner,
}

impl UirapiaMcpEngine {
    pub(crate) fn from_cwd() -> Result<Self, String> {
        let cwd = env::current_dir().map_err(|e| format!("failed resolving CWD: {e}"))?;
        Self::from_working_dir(&cwd)
    }

    fn from_working_dir(cwd: &Path) -> Result<Self, String> {
        let root = discover_workspace_root(cwd);
        let allowed_root = fs::canonicalize(&root).map_err(|e| {
            format!(
                "failed canonicalizing workspace root `{}`: {e}",
                root.display()
            )
        })?;
        Ok(Self {
            allowed_root,
            rule_cache: LspDocumentScanner::new(),
        })
    }

    #[cfg(test)]
    pub(crate) fn from_root(root: PathBuf) -> Self {
        let allowed_root = fs::canonicalize(&root).unwrap_or(root);
        Self {
            allowed_root,
            rule_cache: LspDocumentScanner::new(),
        }
    }

    fn resolve_confined_path(&self, path: &str) -> Result<PathBuf, String> {
        if path.trim().is_empty() {
            return Err("invalid scan path: path cannot be empty".to_string());
        }
        if path.contains('\0') {
            return Err("invalid scan path: path must not contain NUL bytes".to_string());
        }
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
        ensure_no_symlink_between(&self.allowed_root, &joined, false).map_err(|err| {
            format!(
                "path `{path}` traverses a symlink inside MCP workspace root `{}`: {err}",
                self.allowed_root.display()
            )
        })?;
        Ok(canonical)
    }

    fn load_workspace_baseline(&self) -> Result<Option<Baseline>, String> {
        let baseline_path = self.allowed_root.join(DEFAULT_BASELINE_FILENAME);
        match fs::symlink_metadata(&baseline_path) {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(format!(
                    "failed inspecting baseline `{}`: {err}",
                    baseline_path.display()
                ));
            }
        }
        Baseline::load(&baseline_path).map(Some).map_err(|err| {
            format!(
                "failed loading baseline `{}`: {err}",
                baseline_path.display()
            )
        })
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
        let vex_paths = req
            .vex_paths
            .iter()
            .map(|p| self.resolve_confined_path(p))
            .collect::<Result<Vec<_>, _>>()?;
        let inv = ScanInvocation {
            target: canonical,
            fail_on_override: None,
            fail_on_ssvc: None,
            diff_ref: req.diff_ref.clone(),
            baseline_path: None,
            advisory_db_path: None,
            collect_sbom: false,
            git_history: req.git_history_mode.is_some_and(GitHistoryMode::is_enabled),
            git_history_mode: req.git_history_mode,
            max_commits: req.max_commits,
            custom_rule_paths,
            vex_paths,
            vendor_vex_mode: crate::scan_engine::VendorVexMode::from_ignore_flag(
                req.ignore_vendor_vex,
            ),
            chains_mode: crate::scan_engine::ChainsMode::from_include_flag(req.include_chains),
            require_fresh_advisories: false,
            max_advisory_age_hours: None,
            max_line_bytes_override: None,
            slow_files_ms: None,
            ignore_inline_suppressions: crate::scan_engine::InlineSuppressionMode::Honor,
        };
        execute_scan(&inv)
            .map(scan_report_to_mcp_outcome)
            .map_err(|err| match err {
                ScanError::ConfigOrInput(m) | ScanError::Engine(m) => m,
            })
    }

    fn sbom(&self, req: &McpSbomRequest) -> Result<String, String> {
        let canonical = self.resolve_confined_path(&req.path)?;
        let fmt = SbomFormat::parse(&req.format)?;
        let effective_vex = req.with_vex || fmt == SbomFormat::OpenVex;
        let out = generate_workspace_sbom(
            &canonical,
            effective_vex,
            AibomMode::from_include_flag(req.include_aibom),
            None,
            None,
        )
        .map_err(|err| match err {
            ScanError::ConfigOrInput(m) | ScanError::Engine(m) => m,
        })?;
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
        self.scan_image_with_vex(path, &[], false)
    }

    fn scan_image_with_vex(
        &self,
        path: &str,
        vex_paths: &[String],
        ignore_vendor_vex: bool,
    ) -> Result<Vec<Finding>, String> {
        let mut req = McpImageScanRequest::new(path.to_string());
        req.vex_paths = vex_paths.to_vec();
        req.ignore_vendor_vex = ignore_vendor_vex;
        self.scan_image_with_request(&req).map(|out| out.findings)
    }

    fn scan_image_with_request(&self, req: &McpImageScanRequest) -> Result<McpScanOutcome, String> {
        let canonical = self.resolve_confined_path(&req.path)?;
        let resolved_vex = req
            .vex_paths
            .iter()
            .map(|p| self.resolve_confined_path(p))
            .collect::<Result<Vec<_>, _>>()?;
        let inv = build_mcp_image_scan_invocation(
            canonical,
            resolved_vex,
            req.ignore_vendor_vex,
            req.include_chains,
        );
        crate::image_cmd::execute_image_scan(&inv)
            .map(|out| scan_report_to_mcp_outcome(out.scan))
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
        let loaded_baseline = self.load_workspace_baseline()?;
        let dir = crate::plugin_cmd::resolve_trusted_plugin_dir(None)?;
        crate::plugin_cmd::execute_verified_plugin(&dir, name, &self.allowed_root, args, 120)
            .map(|findings| finalize_findings(findings, loaded_baseline.as_ref()).findings)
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

    fn rules_with_dir(&self, rules_dir: Option<&str>) -> Result<Vec<RuleMetadata>, String> {
        let Some(dir) = rules_dir else {
            return Ok(self.rules());
        };
        let canonical_dir = self.resolve_confined_path(dir)?;
        let repo_cfg =
            UirapiaConfig::load_from_root(&self.allowed_root).map_err(|err| err.to_string())?;
        let (_custom, active_rules) =
            resolve_custom_rules(Some(&self.allowed_root), Some(&repo_cfg), &[canonical_dir])
                .map_err(|err| match err {
                    ScanError::ConfigOrInput(m) | ScanError::Engine(m) => m,
                })?;
        Ok(active_rules)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn write_sample_rule(path: &Path, id: &str, needle: &str) {
        let yaml = format!(
            "\
# SPDX-License-Identifier: Apache-2.0
id: {id}
license: Apache-2.0
engine: sast
languages: [python]
severity: high
confidence: high
cwe: CWE-327
message: \"Cached custom rule\"
remediation: \"Fix it.\"
prefilters:
  - {needle}
query: |
  (call
    function: (identifier) @finding
    (#eq? @finding \"{needle}\"))
"
        );
        assert!(fs::write(path, yaml).is_ok());
    }

    #[test]
    fn mcp_engine_rules_reuses_cache_across_calls() {
        let Ok(dir) = TempDir::new() else {
            return;
        };
        let root = dir.path();
        let rules_dir = root.join("rules");
        assert!(fs::create_dir_all(&rules_dir).is_ok());
        assert!(fs::write(root.join("uirapia.toml"), "[rules]\ndirs = [\"rules\"]\n").is_ok());
        write_sample_rule(
            &rules_dir.join("cached.yaml"),
            "ACME-MCP-CACHE-001",
            "cached_fn",
        );

        let engine = UirapiaMcpEngine::from_root(root.to_path_buf());
        let first = engine.rules();
        assert!(first.iter().any(|r| r.id == "ACME-MCP-CACHE-001"));
        assert_eq!(engine.rule_cache.cache_stats(), (1, 0));

        let second = engine.rules();
        assert!(second.iter().any(|r| r.id == "ACME-MCP-CACHE-001"));
        assert_eq!(engine.rule_cache.cache_stats(), (1, 1));
    }

    #[test]
    fn mcp_engine_rules_with_dir_confines_paths_and_rejects_symlinks_and_escapes() {
        let Ok(dir) = TempDir::new() else {
            return;
        };
        let root = dir.path().join("ws");
        let outside = dir.path().join("outside");
        let extra = root.join("extra-rules");
        assert!(fs::create_dir_all(&extra).is_ok());
        assert!(fs::create_dir_all(&outside).is_ok());
        write_sample_rule(&extra.join("extra.yaml"), "ACME-MCP-EXTRA-001", "extra_fn");

        let engine = UirapiaMcpEngine::from_root(root.clone());
        let loaded = engine.rules_with_dir(Some("extra-rules"));
        assert!(loaded.is_ok_and(|list| list.iter().any(|r| r.id == "ACME-MCP-EXTRA-001")));
        assert!(engine.rules_with_dir(Some("../outside")).is_err());
        assert!(engine.rules_with_dir(Some("   ")).is_err());
        assert!(engine.rules_with_dir(Some("extra\0rules")).is_err());

        #[cfg(unix)]
        {
            let link = root.join("interior-link");
            assert!(std::os::unix::fs::symlink(&extra, &link).is_ok());
            assert!(engine.rules_with_dir(Some("interior-link")).is_err());
        }
    }

    #[test]
    fn mcp_engine_run_plugin_fails_closed_on_corrupt_or_symlink_baseline() {
        let Ok(dir) = TempDir::new() else {
            return;
        };
        let root = dir.path();
        assert!(fs::write(root.join(DEFAULT_BASELINE_FILENAME), "{corrupt json").is_ok());
        let engine = UirapiaMcpEngine::from_root(root.to_path_buf());
        let res = engine.run_plugin("demo-plugin", &[]);
        assert!(res.is_err_and(|m| m.contains("failed loading baseline")));

        #[cfg(unix)]
        {
            let sym_dir = TempDir::new();
            let Ok(sdir) = sym_dir else {
                return;
            };
            let sroot = sdir.path();
            assert!(
                std::os::unix::fs::symlink(
                    "/nonexistent/baseline.json",
                    sroot.join(DEFAULT_BASELINE_FILENAME)
                )
                .is_ok()
            );
            let sym_engine = UirapiaMcpEngine::from_root(sroot.to_path_buf());
            let sym_res = sym_engine.run_plugin("demo-plugin", &[]);
            assert!(sym_res.is_err_and(|m| m.contains("failed loading baseline")));
        }
    }

    #[test]
    fn mcp_engine_covers_openvex_sbom_image_scan_advisories_db_and_invalid_rules() {
        let Ok(dir) = TempDir::new() else {
            return;
        };
        let root = dir.path();
        assert!(
            fs::write(
                root.join("Cargo.lock"),
                "version = 3\n[[package]]\nname = \"demo-crate\"\nversion = \"1.0.0\"\n"
            )
            .is_ok()
        );
        assert!(fs::write(root.join("adv.json"), "[]\n").is_ok());
        assert!(fs::write(root.join("bad-adv.json"), "{corrupt").is_ok());
        assert!(fs::write(root.join("bad.tar"), vec![0u8; 1024]).is_ok());
        let bad_rules = root.join("bad-rules");
        assert!(fs::create_dir_all(&bad_rules).is_ok());
        assert!(fs::write(bad_rules.join("bad.yaml"), "id: BAD\nunknown_key: 1\n").is_ok());

        let engine = UirapiaMcpEngine::from_root(root.to_path_buf());
        let openvex = engine.sbom(&McpSbomRequest::new(
            ".".to_string(),
            "openvex".to_string(),
            false,
        ));
        assert!(openvex.is_ok_and(|doc| doc.contains("openvex")));

        assert!(engine.scan_image("bad.tar").is_err());
        assert!(engine.scan_image("../outside.tar").is_err());

        let status = engine.advisories_status(".", Some("adv.json"));
        assert!(status.is_ok_and(|json| json.contains("cache_present")));
        let bad_status = engine.advisories_status(".", Some("bad-adv.json"));
        assert!(bad_status.is_ok_and(|raw| {
            serde_json::from_str::<serde_json::Value>(&raw)
                .ok()
                .and_then(|v| v.get("cache_valid").and_then(serde_json::Value::as_bool))
                == Some(false)
        }));
        assert!(
            engine
                .advisories_status(".", Some("../outside.json"))
                .is_err()
        );

        assert!(engine.rules_with_dir(None).is_ok_and(|r| !r.is_empty()));
        assert!(engine.rules_with_dir(Some("bad-rules")).is_err());
    }

    #[test]
    fn sbom_cyclonedx_with_vex_false_omits_vulnerabilities_while_openvex_includes_them() {
        let Ok(tmp) = TempDir::new() else { return };
        let root = tmp.path();
        assert!(
            fs::write(
                root.join("Cargo.lock"),
                "version = 3\n\n[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n",
            )
            .is_ok()
        );
        let engine = UirapiaMcpEngine::from_root(root.to_path_buf());
        let cdx = engine.sbom(&McpSbomRequest::new(
            ".".to_string(),
            "cyclonedx".to_string(),
            false,
        ));
        assert!(cdx.is_ok(), "cyclonedx sbom failed: {cdx:?}");
        if let Ok(raw) = cdx {
            let parsed: Result<serde_json::Value, _> = serde_json::from_str(&raw);
            assert!(parsed.is_ok_and(|v| v.get("vulnerabilities").is_none()));
        }

        let openvex = engine.sbom(&McpSbomRequest::new(
            ".".to_string(),
            "openvex".to_string(),
            false,
        ));
        assert!(openvex.is_ok(), "openvex sbom failed: {openvex:?}");
        if let Ok(raw) = openvex {
            let parsed: Result<serde_json::Value, _> = serde_json::from_str(&raw);
            assert!(parsed.is_ok_and(|v| {
                v.get("statements")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|arr| !arr.is_empty())
            }));
        }
    }

    #[test]
    fn mcp_image_scan_invocation_rejects_symlinks() {
        let inv = build_mcp_image_scan_invocation(PathBuf::from("a.tar"), Vec::new(), false, false);
        assert!(inv.reject_symlink);
        assert_eq!(inv.chains_mode, ChainsMode::Disable);
        let inv_on =
            build_mcp_image_scan_invocation(PathBuf::from("a.tar"), Vec::new(), false, true);
        assert_eq!(inv_on.chains_mode, ChainsMode::Auto);
    }

    #[test]
    fn mcp_engine_scan_image_with_request_returns_chains_context_and_vex_suppressions() {
        let Ok(tmp) = TempDir::new() else { return };
        let root = tmp.path();
        let make_tar = |entries: &[(&str, &[u8])]| {
            let mut out = Vec::new();
            for &(name, data) in entries {
                let mut hdr = [0u8; 512];
                let nb = name.as_bytes();
                let nlen = nb.len().min(100);
                if let (Some(d), Some(s)) = (hdr.get_mut(..nlen), nb.get(..nlen)) {
                    d.copy_from_slice(s);
                }
                if let Some(slot) = hdr.get_mut(100..108) {
                    slot.copy_from_slice(b"0000644\0");
                }
                let sz = format!("{:011o}\0", data.len());
                if let Some(slot) = hdr.get_mut(124..136) {
                    slot.copy_from_slice(sz.as_bytes());
                }
                if let Some(slot) = hdr.get_mut(148..156) {
                    slot.copy_from_slice(b"        ");
                }
                if let Some(slot) = hdr.get_mut(156) {
                    *slot = b'0';
                }
                if let Some(slot) = hdr.get_mut(257..263) {
                    slot.copy_from_slice(b"ustar\0");
                }
                if let Some(slot) = hdr.get_mut(263..265) {
                    slot.copy_from_slice(b"00");
                }
                let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
                let sum_s = format!("{sum:06o}\0 ");
                if let Some(slot) = hdr.get_mut(148..156) {
                    slot.copy_from_slice(sum_s.as_bytes());
                }
                out.extend_from_slice(&hdr);
                out.extend_from_slice(data);
                let rem = data.len() % 512;
                if rem != 0 {
                    out.resize(out.len() + (512 - rem), 0);
                }
            }
            out.resize(out.len() + 1024, 0);
            out
        };
        let layer = make_tar(&[
            (
                "app/Cargo.lock",
                b"version = 3\n\n[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n",
            ),
            (
                "app/package-lock.json",
                br#"{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#,
            ),
        ]);
        let cfg = br#"{"config":{"User":"0","Cmd":["/app"]}}"#;
        let manifest = br#"[{"Config":"cfg.json","RepoTags":["mcp-img:1.0"],"Layers":["l1.tar"]}]"#;
        assert!(
            fs::write(
                root.join("img.tar"),
                make_tar(&[
                    ("l1.tar", &layer),
                    ("cfg.json", cfg),
                    ("manifest.json", manifest),
                ]),
            )
            .is_ok()
        );
        let vex = serde_json::json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [{
                "vulnerability": { "name": "CVE-2021-23337" },
                "products": [{ "@id": "pkg:npm/lodash@4.17.20" }],
                "status": "not_affected",
                "justification": "vulnerable_code_not_present"
            }]
        });
        assert!(fs::write(root.join("vex.json"), vex.to_string()).is_ok());

        let engine = UirapiaMcpEngine::from_root(root.to_path_buf());
        let mut req_on = McpImageScanRequest::new("img.tar".to_string());
        req_on.vex_paths = vec!["vex.json".to_string()];
        let out_on = engine.scan_image_with_request(&req_on);
        assert!(out_on.is_ok(), "mcp image scan failed: {out_on:?}");
        if let Ok(ok) = out_on {
            assert_ne!(ok.attack_chains, Vec::new());
            assert!(ok.asset_context.is_some());
            assert_eq!(ok.vex_suppressions.get("external_openvex"), Some(&1));
        }

        let mut req_off = req_on;
        req_off.include_chains = false;
        let out_off = engine.scan_image_with_request(&req_off);
        assert!(out_off.is_ok_and(|ok| ok.attack_chains.is_empty()));
    }

    #[test]
    fn mcp_engine_scan_returns_findings_and_asset_context() {
        let Ok(tmp) = TempDir::new() else { return };
        let root = tmp.path();
        assert!(
            fs::write(
                root.join("Cargo.lock"),
                "version = 3\n\n[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n",
            )
            .is_ok()
        );
        let engine = UirapiaMcpEngine::from_root(root.to_path_buf());
        let out = engine.scan(&McpScanRequest::new(".".to_string()));
        assert!(
            out.is_ok_and(|ok| !ok.findings.is_empty() && ok.asset_context.is_some()),
            "expected findings and asset_context from engine.scan"
        );
    }

    #[cfg(unix)]
    #[test]
    fn from_working_dir_canonicalizes_symlinked_root() {
        let Ok(tmp) = TempDir::new() else { return };
        let real_ws = tmp.path().join("real-ws");
        let link_ws = tmp.path().join("link-ws");
        assert!(fs::create_dir_all(&real_ws).is_ok());
        assert!(fs::write(real_ws.join("uirapia.toml"), "").is_ok());
        assert!(fs::write(real_ws.join("app.py"), "x = 1\n").is_ok());
        assert!(std::os::unix::fs::symlink(&real_ws, &link_ws).is_ok());

        let engine = UirapiaMcpEngine::from_working_dir(&link_ws);
        assert!(engine.is_ok(), "from_working_dir failed: {engine:?}");
        if let Ok(eng) = engine {
            let expected_root = fs::canonicalize(&real_ws).ok();
            assert_eq!(Some(eng.allowed_root.clone()), expected_root);
            let resolved = eng.resolve_confined_path("app.py");
            assert!(
                resolved.is_ok_and(|p| p == eng.allowed_root.join("app.py")),
                "expected confined path under canonical root"
            );
        }
    }

    #[test]
    fn load_workspace_baseline_returns_none_on_not_found_and_errors_otherwise() {
        let Ok(tmp) = TempDir::new() else { return };
        let empty_dir = tmp.path().join("ws");
        assert!(fs::create_dir_all(&empty_dir).is_ok());
        let ok_engine = UirapiaMcpEngine::from_root(empty_dir);
        assert!(
            ok_engine
                .load_workspace_baseline()
                .is_ok_and(|b| b.is_none())
        );

        // Regular file as allowed_root yields ENOTDIR (non-NotFound) even when running as root.
        let not_a_dir = tmp.path().join("regular-file");
        assert!(fs::write(&not_a_dir, b"not a directory").is_ok());
        let err_engine = UirapiaMcpEngine {
            allowed_root: not_a_dir,
            rule_cache: LspDocumentScanner::new(),
        };
        assert!(
            err_engine
                .load_workspace_baseline()
                .is_err_and(|msg| msg.contains("failed inspecting baseline")),
            "expected fail-closed error on non-NotFound symlink_metadata error"
        );
    }
}
