// SPDX-License-Identifier: Apache-2.0

//! End-to-end integration tests for `CycloneDX` 1.6 `--with-vex` triage overrides (`#85`).

#![forbid(unsafe_code)]

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use tempfile::TempDir;
use uirapia_sarif::{CdxVulnerability, CycloneDxBom, parse_cyclonedx_json, parse_openvex_json};

fn uirapia_bin() -> &'static str {
    env!("CARGO_BIN_EXE_uirapia")
}

const VALID_CDX_STATES: &[&str] = &[
    "resolved",
    "resolved_with_pedigree",
    "exploitable",
    "in_triage",
    "false_positive",
    "not_affected",
];

const VALID_CDX_JUSTIFICATIONS: &[&str] = &[
    "code_not_present",
    "code_not_reachable",
    "requires_configuration",
    "requires_dependency",
    "requires_environment",
    "protected_by_compiler",
    "protected_at_runtime",
    "protected_at_perimeter",
    "protected_by_mitigating_control",
];

fn create_multi_ecosystem_fixture() -> Option<TempDir> {
    let dir = TempDir::new().ok()?;
    let root = dir.path();
    fs::write(root.join(".git"), "").ok()?;
    fs::create_dir_all(root.join("src")).ok()?;
    fs::write(
        root.join("Cargo.lock"),
        "[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n",
    )
    .ok()?;
    fs::write(
        root.join("src/lib.rs"),
        "use openssl::ssl::SslConnector;\npub fn connect() {}\n",
    )
    .ok()?;
    fs::write(
        root.join("requirements.txt"),
        "requests==2.30.0\nurllib3==2.0.6\n",
    )
    .ok()?;
    fs::write(root.join("app.py"), "import requests\nimport urllib3\n").ok()?;
    fs::write(
        root.join("package-lock.json"),
        "{\n  \"name\": \"demo\",\n  \"packages\": {\n    \"\": {\"name\": \"demo\", \"version\": \"1.0.0\"},\n    \"node_modules/lodash\": {\"version\": \"4.17.20\"},\n    \"node_modules/axios\": {\"version\": \"0.27.2\"}\n  }\n}\n",
    )
    .ok()?;
    Some(dir)
}

fn assert_cyclonedx_schema_valid(bom: &CycloneDxBom) {
    assert_eq!(bom.bom_format, "CycloneDX");
    assert_eq!(bom.spec_version, "1.6");
    let vulns = bom.vulnerabilities.as_deref().unwrap_or(&[]);
    for vuln in vulns {
        assert!(
            VALID_CDX_STATES.contains(&vuln.analysis.state.as_str()),
            "invalid CycloneDX 1.6 analysis.state `{}` for `{}`",
            vuln.analysis.state,
            vuln.id
        );
        if let Some(just) = vuln.analysis.justification.as_deref() {
            assert_eq!(
                vuln.analysis.state, "not_affected",
                "analysis.justification `{just}` emitted when state is `{}`",
                vuln.analysis.state
            );
            assert!(
                VALID_CDX_JUSTIFICATIONS.contains(&just),
                "invalid CycloneDX 1.6 analysis.justification `{just}` for `{}`",
                vuln.id
            );
        }
    }
}

fn find_cdx_vuln<'a>(bom: &'a CycloneDxBom, id: &str) -> Option<&'a CdxVulnerability> {
    bom.vulnerabilities.as_deref()?.iter().find(|v| v.id == id)
}

fn vuln_fingerprint(bom: &CycloneDxBom, id: &str) -> String {
    let fp = find_cdx_vuln(bom, id)
        .and_then(|v| {
            v.properties
                .iter()
                .find(|p| p.name == "uirapia:fingerprint")
        })
        .map(|p| p.value.as_str())
        .unwrap_or_default()
        .to_string();
    assert_eq!(fp.len(), 64, "expected 64-hex fingerprint for `{id}`");
    fp
}

fn vuln_purl(vuln: &CdxVulnerability) -> Option<&str> {
    vuln.affects.first().map(|a| a.bom_ref.as_str())
}

fn run_sbom_cyclonedx(root: &Path, baseline: Option<&Path>) -> Option<CycloneDxBom> {
    let mut cmd = Command::new(uirapia_bin());
    cmd.args(["sbom", "--format", "cyclonedx", "--with-vex"]);
    if let Some(bl) = baseline {
        cmd.arg("--baseline").arg(bl);
    }
    let out = cmd.arg(root).output();
    assert!(out.is_ok(), "uirapia sbom failed: {out:?}");
    let res = out.ok()?;
    assert_eq!(
        res.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    let parsed = parse_cyclonedx_json(&String::from_utf8_lossy(&res.stdout));
    assert!(parsed.is_ok(), "invalid CycloneDX JSON: {parsed:?}");
    let bom = parsed.ok()?;
    assert_cyclonedx_schema_valid(&bom);
    Some(bom)
}

fn write_four_state_baseline(root: &Path, bom: &CycloneDxBom) {
    let baseline_json = serde_json::json!({
        "entries": [
            {
                "fingerprint": vuln_fingerprint(bom, "CVE-2023-2650"),
                "rule_id": "UIRAPIA-SCA-001",
                "status": "not_affected",
                "justification": "vulnerable_code_cannot_be_controlled_by_adversary: External cert validation disabled"
            },
            {
                "fingerprint": vuln_fingerprint(bom, "CVE-2023-32681"),
                "rule_id": "UIRAPIA-SCA-001",
                "status": "fixed",
                "justification": "Cherry-picked upstream fix"
            },
            {
                "fingerprint": vuln_fingerprint(bom, "CVE-2021-23337"),
                "rule_id": "UIRAPIA-SCA-001",
                "status": "affected",
                "justification": "Template engine reachable via plugin hook"
            },
            {
                "fingerprint": vuln_fingerprint(bom, "CVE-2023-45803"),
                "rule_id": "UIRAPIA-SCA-001",
                "status": "under_investigation",
                "justification": "Verifying redirect body stripping"
            }
        ]
    });
    assert!(
        fs::write(
            root.join(".uirapia-baseline.json"),
            baseline_json.to_string()
        )
        .is_ok()
    );
}

#[test]
fn sbom_cyclonedx_with_vex_applies_explicit_openvex_purl_overrides() {
    let Some(dir) = create_multi_ecosystem_fixture() else {
        return;
    };
    let root = dir.path();

    let Some(default_bom) = run_sbom_cyclonedx(root, None) else {
        return;
    };
    assert_eq!(
        default_bom
            .vulnerabilities
            .as_deref()
            .map_or(0, <[CdxVulnerability]>::len),
        5
    );
    assert_eq!(
        find_cdx_vuln(&default_bom, "CVE-2023-2650").map(|v| v.analysis.state.as_str()),
        Some("in_triage")
    );
    assert_eq!(
        find_cdx_vuln(&default_bom, "CVE-2021-23337")
            .and_then(|v| v.analysis.justification.as_deref()),
        Some("code_not_reachable")
    );

    let openvex_override = root.join("explicit.openvex.json");
    let vex_doc = serde_json::json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [
            {
                "vulnerability": { "name": "CVE-2023-2650" },
                "products": [{ "@id": "pkg:deb/debian/openssl@0.10.50" }],
                "status": "fixed",
                "status_notes": "Debian package patched independently"
            },
            {
                "vulnerability": { "name": "CVE-2023-32681" },
                "products": [{ "@id": "pkg:pypi/requests@2.30.0" }],
                "status": "fixed",
                "status_notes": "Backported redirect fix in vendor wheel"
            },
            {
                "vulnerability": { "name": "CVE-2021-23337" },
                "products": [{ "@id": "pkg:npm/lodash@4.17.20" }],
                "status": "affected",
                "action_statement": "Dynamic template invocation confirmed reachable"
            },
            {
                "vulnerability": { "name": "CVE-2023-45803" },
                "products": [{ "@id": "pkg:pypi/urllib3@2.0.6" }],
                "status": "under_investigation",
                "status_notes": "Auditing cross-origin redirect paths"
            }
        ]
    });
    assert!(fs::write(&openvex_override, vex_doc.to_string()).is_ok());

    let Some(ov_bom) = run_sbom_cyclonedx(root, Some(&openvex_override)) else {
        return;
    };
    assert_eq!(
        find_cdx_vuln(&ov_bom, "CVE-2023-2650").map(|v| v.analysis.state.as_str()),
        Some("in_triage")
    );
    assert_eq!(
        find_cdx_vuln(&ov_bom, "CVE-2023-32681").map(|v| v.analysis.state.as_str()),
        Some("resolved")
    );
    assert_eq!(
        find_cdx_vuln(&ov_bom, "CVE-2023-32681").and_then(|v| v.analysis.justification.as_deref()),
        None
    );
    assert_eq!(
        find_cdx_vuln(&ov_bom, "CVE-2021-23337").map(|v| v.analysis.state.as_str()),
        Some("exploitable")
    );
    assert_eq!(
        find_cdx_vuln(&ov_bom, "CVE-2023-45803").map(|v| v.analysis.state.as_str()),
        Some("in_triage")
    );
    assert_eq!(
        find_cdx_vuln(&ov_bom, "CVE-2023-45803").and_then(|v| v.analysis.detail.as_deref()),
        Some("Auditing cross-origin redirect paths")
    );
    assert_eq!(
        find_cdx_vuln(&ov_bom, "CVE-2023-45857").map(|v| v.analysis.state.as_str()),
        Some("not_affected")
    );
}

fn assert_four_state_baseline_bom(bom: &CycloneDxBom) {
    assert_eq!(
        find_cdx_vuln(bom, "CVE-2023-2650").map(|v| v.analysis.state.as_str()),
        Some("not_affected")
    );
    assert_eq!(
        find_cdx_vuln(bom, "CVE-2023-2650").and_then(|v| v.analysis.justification.as_deref()),
        Some("requires_configuration")
    );
    assert_eq!(
        find_cdx_vuln(bom, "CVE-2023-32681").map(|v| v.analysis.state.as_str()),
        Some("resolved")
    );
    assert_eq!(
        find_cdx_vuln(bom, "CVE-2023-32681").and_then(|v| v.analysis.justification.as_deref()),
        None
    );
    assert_eq!(
        find_cdx_vuln(bom, "CVE-2021-23337").map(|v| v.analysis.state.as_str()),
        Some("exploitable")
    );
    assert_eq!(
        find_cdx_vuln(bom, "CVE-2023-45803").map(|v| v.analysis.state.as_str()),
        Some("in_triage")
    );
    assert_eq!(
        find_cdx_vuln(bom, "CVE-2023-45857").map(|v| v.analysis.state.as_str()),
        Some("not_affected")
    );
}

#[test]
fn sbom_and_scan_cyclonedx_honor_baseline_overrides_and_openvex_parity() {
    let Some(dir) = create_multi_ecosystem_fixture() else {
        return;
    };
    let root = dir.path();
    let Some(default_bom) = run_sbom_cyclonedx(root, None) else {
        return;
    };
    write_four_state_baseline(root, &default_bom);

    let Some(auto_bom) = run_sbom_cyclonedx(root, None) else {
        return;
    };
    assert_four_state_baseline_bom(&auto_bom);

    let ov_cmd = Command::new(uirapia_bin())
        .args(["sbom", "--format", "openvex"])
        .arg(root)
        .output();
    assert!(ov_cmd.is_ok());
    let Ok(ov_res) = ov_cmd else { return };
    assert_eq!(ov_res.status.code(), Some(0));
    let parsed_ov = parse_openvex_json(&String::from_utf8_lossy(&ov_res.stdout));
    assert!(parsed_ov.is_ok(), "invalid OpenVEX JSON: {parsed_ov:?}");
    let Ok(ov_doc) = parsed_ov else { return };

    for stmt in &ov_doc.statements {
        let ov_purl = stmt
            .products
            .first()
            .and_then(|p| p.identifiers.as_ref())
            .map(|id| id.purl.as_str());
        let matching_cdx = auto_bom
            .vulnerabilities
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .find(|v| v.id == stmt.vulnerability.name && vuln_purl(v) == ov_purl);
        let expected_state = match stmt.status.as_str() {
            "not_affected" => "not_affected",
            "fixed" => "resolved",
            "under_investigation" => "in_triage",
            _ => "exploitable",
        };
        assert_eq!(
            matching_cdx.map(|v| v.analysis.state.as_str()),
            Some(expected_state),
            "OpenVEX/CycloneDX parity mismatch for `{}`",
            stmt.vulnerability.name
        );
    }

    let scan_cdx = Command::new(uirapia_bin())
        .args(["scan", "--format", "cyclonedx", "--fail-on", "high"])
        .arg(root)
        .output();
    assert!(scan_cdx.is_ok());
    if let Ok(scan_res) = scan_cdx {
        assert_eq!(scan_res.status.code(), Some(1));
        let parsed_scan = parse_cyclonedx_json(&String::from_utf8_lossy(&scan_res.stdout));
        assert!(parsed_scan.is_ok());
        if let Ok(scan_bom) = parsed_scan {
            assert_cyclonedx_schema_valid(&scan_bom);
            assert_four_state_baseline_bom(&scan_bom);
        }
    }
}

#[test]
fn mcp_triage_vex_roundtrips_into_mcp_sbom_cyclonedx_with_vex() {
    let Some(dir) = create_multi_ecosystem_fixture() else {
        return;
    };
    let root = dir.path();
    let Some(initial_bom) = run_sbom_cyclonedx(root, None) else {
        return;
    };

    let Ok(mut child) = Command::new(uirapia_bin())
        .arg("mcp")
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    else {
        return;
    };

    let reqs = format!(
        concat!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{}}}}\n",
            "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"uirapia_triage_vex\",\"arguments\":{{\"fingerprint\":\"{fp_openssl}\",\"rule_id\":\"UIRAPIA-SCA-001\",\"status\":\"not_affected\",\"vex_justification\":\"inline_mitigations_already_exist\",\"justification\":\"Mutual TLS validation rejects untrusted ASN.1 chains\"}}}}}}\n",
            "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"uirapia_triage_vex\",\"arguments\":{{\"fingerprint\":\"{fp_requests}\",\"rule_id\":\"UIRAPIA-SCA-001\",\"status\":\"fixed\",\"justification\":\"Upgraded internal vendored wheel to patched release v2.3.1 (PR #42)\"}}}}}}\n",
            "{{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{{\"name\":\"uirapia_triage_vex\",\"arguments\":{{\"fingerprint\":\"{fp_lodash}\",\"rule_id\":\"UIRAPIA-SCA-001\",\"status\":\"affected\",\"justification\":\"Dynamic plugin executes lodash template helper\"}}}}}}\n",
            "{{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{{\"name\":\"uirapia_sbom\",\"arguments\":{{\"path\":\".\",\"format\":\"cyclonedx\",\"with_vex\":true}}}}}}\n"
        ),
        fp_openssl = vuln_fingerprint(&initial_bom, "CVE-2023-2650"),
        fp_requests = vuln_fingerprint(&initial_bom, "CVE-2023-32681"),
        fp_lodash = vuln_fingerprint(&initial_bom, "CVE-2021-23337"),
    );
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(reqs.as_bytes());
    }
    let mcp_out = child.wait_with_output();
    assert!(mcp_out.is_ok(), "mcp invocation failed: {mcp_out:?}");
    let Ok(mcp_res) = mcp_out else { return };
    assert!(mcp_res.status.success());

    let stdout_str = String::from_utf8_lossy(&mcp_res.stdout);
    let lines: Vec<&str> = stdout_str.lines().collect();
    assert_eq!(lines.len(), 5);
    assert!(lines.get(1).is_some_and(|l| l.contains("inserted")));
    assert!(lines.get(2).is_some_and(|l| l.contains("inserted")));
    assert!(lines.get(3).is_some_and(|l| l.contains("inserted")));

    let sbom_rpc: serde_json::Value = lines
        .get(4)
        .and_then(|line| serde_json::from_str(line).ok())
        .unwrap_or(serde_json::Value::Null);
    let cdx_text = sbom_rpc
        .pointer("/result/content/0/text")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let parsed_bom = parse_cyclonedx_json(cdx_text);
    assert!(parsed_bom.is_ok(), "invalid CycloneDX JSON: {parsed_bom:?}");
    let Ok(mcp_bom) = parsed_bom else { return };
    assert_cyclonedx_schema_valid(&mcp_bom);

    assert_eq!(
        find_cdx_vuln(&mcp_bom, "CVE-2023-2650").map(|v| v.analysis.state.as_str()),
        Some("not_affected")
    );
    assert_eq!(
        find_cdx_vuln(&mcp_bom, "CVE-2023-2650").and_then(|v| v.analysis.justification.as_deref()),
        Some("protected_by_mitigating_control")
    );
    assert_eq!(
        find_cdx_vuln(&mcp_bom, "CVE-2023-32681").map(|v| v.analysis.state.as_str()),
        Some("resolved")
    );
    assert_eq!(
        find_cdx_vuln(&mcp_bom, "CVE-2023-32681").and_then(|v| v.analysis.justification.as_deref()),
        None
    );
    assert_eq!(
        find_cdx_vuln(&mcp_bom, "CVE-2021-23337").map(|v| v.analysis.state.as_str()),
        Some("exploitable")
    );
    assert_eq!(
        find_cdx_vuln(&mcp_bom, "CVE-2023-45803").map(|v| v.analysis.state.as_str()),
        Some("in_triage")
    );
    assert_eq!(
        find_cdx_vuln(&mcp_bom, "CVE-2023-45857").map(|v| v.analysis.state.as_str()),
        Some("not_affected")
    );
}

fn create_alias_vex_fixture() -> Option<(TempDir, std::path::PathBuf, std::path::PathBuf)> {
    let dir = TempDir::new().ok()?;
    let root = dir.path();
    fs::write(root.join(".git"), "").ok()?;
    fs::create_dir_all(root.join("src")).ok()?;
    fs::write(
        root.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"pkg-a\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"pkg-b\"\nversion = \"1.0.0\"\n",
    )
    .ok()?;
    fs::write(
        root.join("src/lib.rs"),
        "use pkg_a::run;\nuse pkg_b::run as run_b;\npub fn f() { run(); run_b(); }\n",
    )
    .ok()?;
    let adv_path = root.join("adv.json");
    let adv_json = serde_json::json!([
        {
            "package": "pkg-a",
            "ecosystem": "cargo",
            "fixed_version": "1.0.1",
            "cve": "CVE-2026-8888",
            "aliases": ["GHSA-8888-aaaa-bbbb"],
            "severity": "high",
            "epss": 0.2,
            "kev": false,
            "summary": "Alias suppressed advisory"
        },
        {
            "package": "pkg-b",
            "ecosystem": "cargo",
            "fixed_version": "1.0.1",
            "cve": "CVE-2026-9999",
            "severity": "high",
            "epss": 0.2,
            "kev": false,
            "summary": "Active advisory"
        }
    ]);
    fs::write(&adv_path, adv_json.to_string()).ok()?;
    let vex_path = root.join("alias.openvex.json");
    let vex_json = serde_json::json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [{
            "vulnerability": { "name": "GHSA-8888-aaaa-bbbb" },
            "products": [{ "@id": "pkg:cargo/pkg-a@1.0.0" }],
            "status": "not_affected",
            "justification": "vulnerable_code_not_present",
            "impact_statement": "Patched by alias-scoped vendor review"
        }]
    });
    fs::write(&vex_path, vex_json.to_string()).ok()?;
    Some((dir, adv_path, vex_path))
}

#[test]
fn scan_cyclonedx_and_openvex_preserve_vex_suppressions_and_match_aliases() {
    let Some((dir, adv_path, vex_path)) = create_alias_vex_fixture() else {
        return;
    };
    let run_fmt = |fmt: &str| {
        Command::new(uirapia_bin())
            .args(["scan", "--format", fmt, "--advisory-db"])
            .arg(&adv_path)
            .arg("--vex")
            .arg(&vex_path)
            .args(["--fail-on", "high"])
            .arg(dir.path())
            .output()
    };

    let cdx_out = run_fmt("cyclonedx");
    assert!(cdx_out.is_ok());
    if let Ok(out) = cdx_out {
        assert_eq!(out.status.code(), Some(1));
        let parsed = parse_cyclonedx_json(&String::from_utf8_lossy(&out.stdout));
        assert!(parsed.is_ok(), "invalid CycloneDX JSON: {parsed:?}");
        if let Ok(bom) = parsed {
            assert_cyclonedx_schema_valid(&bom);
            let a = find_cdx_vuln(&bom, "CVE-2026-8888");
            assert_eq!(a.map(|v| v.analysis.state.as_str()), Some("not_affected"));
            assert_eq!(
                a.and_then(|v| v.analysis.justification.as_deref()),
                Some("code_not_present")
            );
            assert_eq!(
                find_cdx_vuln(&bom, "CVE-2026-9999").map(|v| v.analysis.state.as_str()),
                Some("in_triage")
            );
        }
    }
    let ov_out = run_fmt("openvex");
    assert!(ov_out.is_ok());
    if let Ok(out) = ov_out {
        assert_eq!(out.status.code(), Some(1));
        let parsed = parse_openvex_json(&String::from_utf8_lossy(&out.stdout));
        assert!(parsed.is_ok(), "invalid OpenVEX JSON: {parsed:?}");
        if let Ok(doc) = parsed {
            let a = doc
                .statements
                .iter()
                .find(|s| s.vulnerability.name == "CVE-2026-8888");
            assert_eq!(a.map(|s| s.status.as_str()), Some("not_affected"));
            assert_eq!(
                a.and_then(|s| s.justification.as_deref()),
                Some("vulnerable_code_not_present")
            );
        }
    }
    let json_out = run_fmt("json");
    assert!(json_out.is_ok());
    if let Ok(out) = json_out {
        assert_eq!(out.status.code(), Some(1));
        let txt = String::from_utf8_lossy(&out.stdout);
        assert!(!txt.contains("CVE-2026-8888"));
        assert!(txt.contains("CVE-2026-9999"));
    }
}
