// SPDX-License-Identifier: Apache-2.0

//! End-to-end integration tests for `CycloneDX` 1.6 `AIBOM` components, `OmniBOR`
//! (`gitoid:blob:sha256`) artifact hashes, strict redaction, `--no-aibom`, `--image`,
//! opt-in `--include-plugins` / `--plugin-dir`, and MCP `uirapia_sbom` (`#25`).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;
use uirapia_core::{compute_artifact_digests_bytes, is_valid_omnibor_gitoid};
use uirapia_sarif::{CycloneDxBom, parse_cyclonedx_json};

fn uirapia_bin() -> &'static str {
    env!("CARGO_BIN_EXE_uirapia")
}

fn build_ustar_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, data) in entries {
        let mut hdr = [0u8; 512];
        let name_bytes = name.as_bytes();
        let copy_len = name_bytes.len().min(100);
        if let (Some(dst), Some(src)) = (hdr.get_mut(..copy_len), name_bytes.get(..copy_len)) {
            dst.copy_from_slice(src);
        }
        if let Some(slot) = hdr.get_mut(100..108) {
            slot.copy_from_slice(b"0000644\0");
        }
        let size_str = format!("{:011o}\0", data.len());
        if let Some(slot) = hdr.get_mut(124..136) {
            slot.copy_from_slice(size_str.as_bytes());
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
        let sum_str = format!("{sum:06o}\0 ");
        if let Some(slot) = hdr.get_mut(148..156) {
            slot.copy_from_slice(sum_str.as_bytes());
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
}

fn assert_bom_refs_and_deps_valid(bom: &CycloneDxBom) {
    assert_eq!(bom.bom_format, "CycloneDX");
    assert_eq!(bom.spec_version, "1.6");
    let mut all_refs = BTreeSet::new();
    assert!(all_refs.insert(bom.metadata.component.bom_ref.as_str()));
    for comp in &bom.components {
        assert!(
            all_refs.insert(comp.bom_ref.as_str()),
            "duplicate component bom-ref: {}",
            comp.bom_ref
        );
    }
    for svc in &bom.services {
        assert!(
            all_refs.insert(svc.bom_ref.as_str()),
            "duplicate service bom-ref: {}",
            svc.bom_ref
        );
    }
    for dep in &bom.dependencies {
        assert!(
            all_refs.contains(dep.bom_ref.as_str()),
            "dangling dependency ref: {}",
            dep.bom_ref
        );
        for child in &dep.depends_on {
            assert!(
                all_refs.contains(child.as_str()),
                "dangling dependsOn ref: {child}"
            );
        }
    }
}

struct AiSecrets {
    env_secret: String,
    hdr_secret: String,
    arg_secret: String,
    url_pass: String,
    url_query: String,
    url_frag: String,
    url_path_tok: String,
    api_secret: String,
    skill_secret: String,
    modelfile_secret: String,
}

fn create_ai_workspace() -> Option<(TempDir, AiSecrets, Vec<u8>)> {
    let dir = TempDir::new().ok()?;
    let root = dir.path();
    fs::write(root.join(".git"), "").ok()?;
    fs::create_dir_all(root.join(".agents/skills/demo")).ok()?;
    fs::create_dir_all(root.join("models/demo-llm")).ok()?;

    let secrets = AiSecrets {
        env_secret: concat!("sk-live-", "WsEnvSecretValue111122223333").to_string(),
        hdr_secret: concat!("Bearer ", "WsHeaderSecretValue44445555").to_string(),
        arg_secret: concat!("ghp_", "ArgSecret1234567890123456789012345").to_string(),
        url_pass: "SecretPass9988".to_string(),
        url_query: "SecretQuery999".to_string(),
        url_frag: "fragSecret888".to_string(),
        url_path_tok: concat!("sk-proj-", "SecretPathToken1234567890").to_string(),
        api_secret: concat!("sk-proj-", "OpenCodeApiKey777788889999").to_string(),
        skill_secret: concat!("gho_", "SkillBodySecret00001111222233334444").to_string(),
        modelfile_secret: "ModelfileSystemPromptSecret6666".to_string(),
    };
    let reqs = "openai==1.55.0\nlangchain==0.3.7\ntransformers==4.46.0\nvllm==0.6.4\n";
    populate_ai_workspace(root, &secrets, reqs)?;
    Some((dir, secrets, reqs.as_bytes().to_vec()))
}

fn populate_ai_workspace(root: &std::path::Path, secrets: &AiSecrets, reqs: &str) -> Option<()> {
    fs::write(root.join("requirements.txt"), reqs).ok()?;
    fs::write(
        root.join("package-lock.json"),
        r#"{
  "name": "ai-demo",
  "packages": {
    "": {"name": "ai-demo", "version": "1.0.0"},
    "node_modules/@modelcontextprotocol/sdk": {"version": "1.1.0"}
  }
}
"#,
    )
    .ok()?;
    fs::write(
        root.join(".mcp.json"),
        format!(
            r#"{{
  "mcpServers": {{
    "local-cli": {{
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-memory@0.6.2", "--token={}"],
      "env": {{ "OPENAI_API_KEY": "{}" }}
    }},
    "remote-sse": {{
      "url": "https://admin:{}@10.20.30.40:8443/mcp/{}?api_key={}#{}",
      "headers": {{ "Authorization": "{}" }}
    }}
  }}
}}
"#,
            secrets.arg_secret,
            secrets.env_secret,
            secrets.url_pass,
            secrets.url_path_tok,
            secrets.url_query,
            secrets.url_frag,
            secrets.hdr_secret
        ),
    )
    .ok()?;
    fs::write(
        root.join("opencode.jsonc"),
        format!(
            r#"{{
  // OpenCode config with comments
  "model": "anthropic/claude-sonnet-4-5",
  "provider": {{
    "openai": {{
      "options": {{ "apiKey": "{}" }},
      "models": {{ "gpt-4o": {{ "name": "GPT-4o" }} }}
    }}
  }},
}}
"#,
            secrets.api_secret
        ),
    )
    .ok()?;
    fs::write(
        root.join(".agents/skills/demo/SKILL.md"),
        format!(
            "---\nname: demo-skill\nlicense: Apache-2.0\n---\n# Demo\nTOKEN={}\n",
            secrets.skill_secret
        ),
    )
    .ok()?;
    fs::write(root.join("AGENTS.md"), "# Agent Rules\n").ok()?;
    fs::write(
        root.join("Modelfile"),
        format!(
            "FROM llama3.2:3b\nSYSTEM secret {}\n",
            secrets.modelfile_secret
        ),
    )
    .ok()?;
    fs::write(
        root.join("models/demo-llm/config.json"),
        r#"{"model_type":"llama","architectures":["LlamaForCausalLM"],"transformers_version":"4.46.0","vocab_size":128256}"#,
    )
    .ok()?;
    fs::write(root.join("models/tiny.onnx"), b"fake-onnx-weights-bytes").ok()?;

    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(
            root.join("models/tiny.onnx"),
            root.join("models/link.onnx"),
        );
    }

    Some(())
}

fn assert_no_secret_leaked(stdout: &str, stderr: &str, secrets: &AiSecrets) {
    for (idx, needle) in [
        secrets.env_secret.as_str(),
        secrets.hdr_secret.as_str(),
        secrets.arg_secret.as_str(),
        secrets.url_pass.as_str(),
        secrets.url_query.as_str(),
        secrets.url_frag.as_str(),
        secrets.url_path_tok.as_str(),
        secrets.api_secret.as_str(),
        secrets.skill_secret.as_str(),
        secrets.modelfile_secret.as_str(),
        "10.20.30.40",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            !stdout.contains(needle),
            "stdout leaked synthetic test fixture secret at index {idx}"
        );
        assert!(
            !stderr.contains(needle),
            "stderr leaked synthetic test fixture secret at index {idx}"
        );
    }
}

#[test]
fn cli_sbom_emits_redacted_cyclonedx_16_aibom_and_omnibor_hashes() {
    let Some((dir, secrets, reqs_bytes)) = create_ai_workspace() else {
        return;
    };
    let req_digests = compute_artifact_digests_bytes(&reqs_bytes);
    let onnx_digests = compute_artifact_digests_bytes(b"fake-onnx-weights-bytes");

    let out = Command::new(uirapia_bin())
        .arg("sbom")
        .arg(dir.path())
        .output();
    assert!(out.is_ok());
    let Ok(res) = out else {
        return;
    };
    assert_eq!(res.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert_no_secret_leaked(&stdout, &stderr, &secrets);
    assert!(stderr.contains("service(s)"));

    let Ok(bom) = parse_cyclonedx_json(&stdout) else {
        assert!(
            parse_cyclonedx_json(&stdout).is_ok(),
            "invalid JSON: {stdout}"
        );
        return;
    };
    assert_bom_refs_and_deps_valid(&bom);

    assert!(bom.metadata.component.external_references.iter().any(|r| {
        r.url == req_digests.omnibor_gitoid
            && r.hashes
                .iter()
                .any(|h| h.alg == "SHA-256" && h.content == req_digests.sha256)
    }));

    for (pkg, expected_cat) in [
        ("openai", "llm-sdk"),
        ("langchain", "agent-framework"),
        ("transformers", "ml-framework"),
        ("vllm", "inference-runtime"),
        ("sdk", "mcp-sdk"),
    ] {
        assert!(
            bom.components.iter().any(|c| {
                c.name == pkg
                    && c.properties
                        .iter()
                        .any(|p| p.name == "uirapia:ai_category" && p.value == expected_cat)
            }),
            "missing AI SDK tag {expected_cat} on {pkg}"
        );
    }

    assert!(bom.components.iter().any(|c| {
        c.kind == "machine-learning-model"
            && c.name == "demo-llm"
            && c.model_card.as_ref().is_some_and(|mc| {
                mc.model_parameters.as_ref().is_some_and(|p| {
                    p.architecture_family.as_deref() == Some("llama")
                        && p.model_architecture.as_deref() == Some("LlamaForCausalLM")
                })
            })
    }));
    assert!(bom.components.iter().any(|c| {
        c.kind == "machine-learning-model"
            && c.name == "tiny.onnx"
            && c.omnibor_id == vec![onnx_digests.omnibor_gitoid.clone()]
    }));
    assert!(
        !bom.components.iter().any(|c| c.name == "link.onnx"),
        "symlinked model weights must be rejected"
    );
    assert!(bom.components.iter().any(|c| {
        c.kind == "file"
            && c.name == "demo-skill"
            && c.omnibor_id
                .first()
                .is_some_and(|id| is_valid_omnibor_gitoid(id))
    }));
    assert_eq!(bom.services.len(), 2);
    assert!(bom.services.iter().any(|s| {
        s.name == "remote-sse"
            && s.authenticated == Some(true)
            && s.endpoints == vec!["https://<redacted-private-host>:8443/mcp/<redacted>"]
    }));

    // `--no-aibom` omits AI models, MCP services, skills, and AI SDK tags while keeping lockfile OmniBOR.
    assert_no_aibom_and_scan_cyclonedx(dir.path(), &secrets, &req_digests.omnibor_gitoid);
}

fn assert_no_aibom_and_scan_cyclonedx(
    root: &std::path::Path,
    secrets: &AiSecrets,
    req_gitoid: &str,
) {
    let no_ai_out = Command::new(uirapia_bin())
        .args(["sbom", "--no-aibom"])
        .arg(root)
        .output();
    assert!(no_ai_out.is_ok());
    if let Ok(no_ai) = no_ai_out {
        assert_eq!(no_ai.status.code(), Some(0));
        let Ok(bom_min) = parse_cyclonedx_json(&String::from_utf8_lossy(&no_ai.stdout)) else {
            return;
        };
        assert_bom_refs_and_deps_valid(&bom_min);
        assert_eq!(bom_min.services, [] as [uirapia_sarif::CdxService; 0]);
        assert!(
            !bom_min
                .components
                .iter()
                .any(|c| c.kind == "machine-learning-model" || c.kind == "file")
        );
        assert!(
            !bom_min
                .components
                .iter()
                .any(|c| c.properties.iter().any(|p| p.name == "uirapia:ai_category"))
        );
        assert!(
            bom_min
                .metadata
                .component
                .external_references
                .iter()
                .any(|r| r.url == req_gitoid)
        );
    }

    // `uirapia scan --format cyclonedx` preserves AIBOM services and OmniBOR externalReferences.
    let scan_out = Command::new(uirapia_bin())
        .args(["scan", "--format", "cyclonedx", "--fail-on", "critical"])
        .arg(root)
        .output();
    assert!(scan_out.is_ok());
    if let Ok(scan_res) = scan_out {
        let s_out = String::from_utf8_lossy(&scan_res.stdout);
        let s_err = String::from_utf8_lossy(&scan_res.stderr);
        assert_no_secret_leaked(&s_out, &s_err, secrets);
        if let Ok(scan_bom) = parse_cyclonedx_json(&s_out) {
            assert_bom_refs_and_deps_valid(&scan_bom);
            assert_eq!(scan_bom.services.len(), 2);
            assert!(
                scan_bom
                    .metadata
                    .component
                    .external_references
                    .iter()
                    .any(|r| r.url == req_gitoid)
            );
        }
    }
}

#[test]
fn cli_sbom_image_emits_layer_omnibor_hashes_and_image_pkg_count_excludes_layers() {
    let Ok(dir) = TempDir::new() else {
        return;
    };
    let layer1 = build_ustar_tar(&[
        ("etc/os-release", b"ID=alpine\nVERSION_ID=3.20.0\n"),
        ("app/requirements.txt", b"openai==1.55.0\n"),
    ]);
    let layer_digests = compute_artifact_digests_bytes(&layer1);
    let cfg = br#"{"config":{"User":"65532:65532","Cmd":["/app"]}}"#;
    let manifest = br#"[{"Config":"cfg.json","RepoTags":["ai-img:1.0"],"Layers":["l1.tar"]}]"#;
    let archive_path = dir.path().join("ai-img.tar");
    assert!(
        fs::write(
            &archive_path,
            build_ustar_tar(&[
                ("l1.tar", &layer1),
                ("cfg.json", cfg),
                ("manifest.json", manifest),
            ])
        )
        .is_ok()
    );

    let sbom = Command::new(uirapia_bin())
        .args(["sbom", "--image"])
        .arg(&archive_path)
        .output();
    assert!(sbom.is_ok());
    if let Ok(res) = sbom {
        assert_eq!(res.status.code(), Some(0));
        let Ok(bom) = parse_cyclonedx_json(&String::from_utf8_lossy(&res.stdout)) else {
            return;
        };
        assert_bom_refs_and_deps_valid(&bom);
        assert!(bom.components.iter().any(|c| {
            c.kind == "container"
                && c.omnibor_id == vec![layer_digests.omnibor_gitoid.clone()]
                && c.hashes
                    .iter()
                    .any(|h| h.alg == "SHA-256" && h.content == layer_digests.sha256)
        }));
        assert!(
            bom.metadata
                .component
                .external_references
                .iter()
                .any(|r| r.url == layer_digests.omnibor_gitoid)
        );
        assert!(bom.components.iter().any(|c| {
            c.name == "openai"
                && c.properties
                    .iter()
                    .any(|p| p.name == "uirapia:ai_category" && p.value == "llm-sdk")
        }));
    }

    let img_scan = Command::new(uirapia_bin())
        .arg("image")
        .arg(&archive_path)
        .output();
    assert!(img_scan.is_ok());
    if let Ok(res) = img_scan {
        let stderr = String::from_utf8_lossy(&res.stderr);
        assert!(
            stderr.contains("1 layer(s), 1 package(s)"),
            "stderr: {stderr}"
        );
    }
}

#[cfg(unix)]
#[test]
fn cli_sbom_plugin_dir_emits_verified_plugin_omnibor_and_rejects_tampering() {
    use std::os::unix::fs::PermissionsExt as _;

    let Ok(dir) = TempDir::new() else {
        return;
    };
    let ws = dir.path().join("ws");
    let pdir = dir.path().join("plugins");
    assert!(fs::create_dir_all(&ws).is_ok());
    assert!(
        fs::write(
            ws.join("Cargo.lock"),
            "[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n"
        )
        .is_ok()
    );
    let src_bin = dir.path().join("uirapia-demo-aibom");
    let body = b"#!/bin/sh\necho '[]'\n";
    assert!(fs::write(&src_bin, body).is_ok());
    if let Ok(meta) = fs::metadata(&src_bin) {
        let mut perms = meta.permissions();
        perms.set_mode(0o700);
        assert!(fs::set_permissions(&src_bin, perms).is_ok());
    }
    let expected = compute_artifact_digests_bytes(body);

    let trust = Command::new(uirapia_bin())
        .args(["plugin", "trust"])
        .arg(&src_bin)
        .args(["--version", "1.2.3", "--plugin-dir"])
        .arg(&pdir)
        .output();
    assert!(trust.is_ok_and(|o| o.status.success()));

    let sbom = Command::new(uirapia_bin())
        .args(["sbom", "--plugin-dir"])
        .arg(&pdir)
        .arg(&ws)
        .output();
    assert!(sbom.is_ok());
    if let Ok(res) = sbom {
        assert_eq!(res.status.code(), Some(0));
        let Ok(bom) = parse_cyclonedx_json(&String::from_utf8_lossy(&res.stdout)) else {
            return;
        };
        assert!(bom.metadata.tools.components.iter().any(|t| {
            t.name == "demo-aibom"
                && t.version == "1.2.3"
                && t.omnibor_id == vec![expected.omnibor_gitoid.clone()]
                && t.hashes
                    .iter()
                    .any(|h| h.alg == "SHA-256" && h.content == expected.sha256)
                && t.properties
                    .iter()
                    .any(|p| p.name == "uirapia:plugin_verified" && p.value == "true")
        }));
    }

    // Tampering with plugin binary causes `uirapia sbom --plugin-dir` to fail closed (exit 2).
    assert!(
        fs::write(
            pdir.join("uirapia-demo-aibom"),
            b"#!/bin/sh\necho tampered\n"
        )
        .is_ok()
    );
    let tampered = Command::new(uirapia_bin())
        .args(["sbom", "--plugin-dir"])
        .arg(&pdir)
        .arg(&ws)
        .output();
    assert!(tampered.is_ok_and(|o| o.status.code() == Some(2)));
}

#[test]
fn mcp_sbom_supports_include_aibom_and_redacts_secrets() {
    let Some((dir, secrets, _)) = create_ai_workspace() else {
        return;
    };
    let reqs = format!(
        "{}\n{}\n{}\n",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "uirapia_sbom", "arguments": { "path": ".", "format": "cyclonedx" } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "uirapia_sbom", "arguments": { "path": ".", "format": "cyclonedx", "include_aibom": false } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "uirapia_sbom", "arguments": { "include_aibom": "no" } }
        }),
    );

    let child = Command::new(uirapia_bin())
        .arg("mcp")
        .current_dir(dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    assert!(child.is_ok());
    let Ok(mut proc) = child else {
        return;
    };
    if let Some(mut stdin) = proc.stdin.take() {
        assert!(stdin.write_all(reqs.as_bytes()).is_ok());
    }
    let out = proc.wait_with_output();
    assert!(out.is_ok());
    let Ok(proc_out) = out else {
        return;
    };
    let stdout = String::from_utf8_lossy(&proc_out.stdout);
    let stderr = String::from_utf8_lossy(&proc_out.stderr);
    assert_no_secret_leaked(&stdout, &stderr, &secrets);

    let lines: Vec<Value> = stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect();
    assert_eq!(lines.len(), 3);

    if let Some(txt) = lines
        .first()
        .and_then(|v| v.pointer("/result/content/0/text"))
        .and_then(Value::as_str)
    {
        if let Ok(bom) = parse_cyclonedx_json(txt) {
            assert_eq!(bom.services.len(), 2);
            assert!(
                bom.components
                    .iter()
                    .any(|c| c.kind == "machine-learning-model")
            );
        } else {
            assert!(parse_cyclonedx_json(txt).is_ok());
        }
    }
    if let Some(txt) = lines
        .get(1)
        .and_then(|v| v.pointer("/result/content/0/text"))
        .and_then(Value::as_str)
    {
        if let Ok(bom) = parse_cyclonedx_json(txt) {
            assert_eq!(bom.services, [] as [uirapia_sarif::CdxService; 0]);
            assert!(
                !bom.components
                    .iter()
                    .any(|c| c.kind == "machine-learning-model" || c.kind == "file")
            );
        } else {
            assert!(parse_cyclonedx_json(txt).is_ok());
        }
    }
    assert_eq!(
        lines.get(2).and_then(|v| v.pointer("/error/code")),
        Some(&json!(-32602))
    );
}
