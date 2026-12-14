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
    assert_eq!(
        find_cdx_vuln(&auto_bom, "CVE-2023-2650").map(|v| v.analysis.state.as_str()),
        Some("not_affected")
    );
    assert_eq!(
        find_cdx_vuln(&auto_bom, "CVE-2023-2650").and_then(|v| v.analysis.justification.as_deref()),
        Some("requires_configuration")
    );
    assert_eq!(
        find_cdx_vuln(&auto_bom, "CVE-2023-32681").map(|v| v.analysis.state.as_str()),
        Some("resolved")
    );
    assert_eq!(
        find_cdx_vuln(&auto_bom, "CVE-2021-23337").map(|v| v.analysis.state.as_str()),
        Some("exploitable")
    );
    assert_eq!(
        find_cdx_vuln(&auto_bom, "CVE-2023-45803").map(|v| v.analysis.state.as_str()),
        Some("in_triage")
    );
    assert_eq!(
        find_cdx_vuln(&auto_bom, "CVE-2023-45857").map(|v| v.analysis.state.as_str()),
        Some("not_affected")
    );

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
            assert!(find_cdx_vuln(&scan_bom, "CVE-2023-2650").is_none());
            assert!(find_cdx_vuln(&scan_bom, "CVE-2023-32681").is_none());
            assert_eq!(
                find_cdx_vuln(&scan_bom, "CVE-2021-23337").map(|v| v.analysis.state.as_str()),
                Some("exploitable")
            );
            assert_eq!(
                find_cdx_vuln(&scan_bom, "CVE-2023-45803").map(|v| v.analysis.state.as_str()),
                Some("in_triage")
            );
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
            "{{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{{\"name\":\"uirapia_triage_vex\",\"arguments\":{{\"fingerprint\":\"{fp_requests}\",\"rule_id\":\"UIRAPIA-SCA-001\",\"status\":\"fixed\",\"justification\":\"Upgraded internal vendored wheel to patched release\"}}}}}}\n",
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
