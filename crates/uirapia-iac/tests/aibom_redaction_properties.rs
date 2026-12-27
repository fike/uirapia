// SPDX-License-Identifier: Apache-2.0

//! Property-based and unit tests guaranteeing strict `AIBOM` credential redaction, depth bounds,
//! and model/service extraction fidelity.

use std::path::PathBuf;

use proptest::prelude::*;
use uirapia_core::{LineIndex, SbomComponentType, ScannedFile, is_valid_omnibor_gitoid};
use uirapia_iac::{
    MAX_AIBOM_JSON_DEPTH, extract_aibom_from_file, is_aibom_manifest_path,
    is_binary_model_weight_path, sanitize_aibom_endpoint_url,
};

fn mem_file(rel: &str, content: &str) -> ScannedFile {
    ScannedFile {
        abs_path: PathBuf::from(rel),
        rel_path: PathBuf::from(rel),
        content: content.to_string(),
        line_index: LineIndex::lazy(),
    }
}

#[test]
fn sanitize_aibom_endpoint_url_redacts_secrets_and_private_hosts() {
    assert_eq!(
        sanitize_aibom_endpoint_url(concat!(
            "https://admin:SuperSecret@10.20.30.40:8443/mcp/",
            "sk-proj-",
            "SecretPathToken123456?api_key=QuerySecret#FragSecret"
        )),
        Some("https://<redacted-private-host>:8443/mcp/<redacted>".to_string())
    );
    assert_eq!(
        sanitize_aibom_endpoint_url("wss://svc.internal:9000/v1/stream"),
        Some("wss://<redacted-private-host>:9000/v1/stream".to_string())
    );
    assert_eq!(
        sanitize_aibom_endpoint_url("http://192.168.1.10/sse"),
        Some("http://<redacted-private-host>/sse".to_string())
    );
    assert_eq!(
        sanitize_aibom_endpoint_url("http://[fe80::1]:8080/mcp"),
        Some("http://<redacted-private-host>:8080/mcp".to_string())
    );
    assert_eq!(
        sanitize_aibom_endpoint_url("https://[::ffff:10.0.0.1]:8443/mcp"),
        Some("https://<redacted-private-host>:8443/mcp".to_string())
    );
    assert_eq!(
        sanitize_aibom_endpoint_url("https://[::ffff:169.254.169.254]/mcp"),
        Some("https://<redacted-private-host>/mcp".to_string())
    );
    assert_eq!(
        sanitize_aibom_endpoint_url("https://[::ffff:a9fe:a9fe]/mcp"),
        Some("https://<redacted-private-host>/mcp".to_string())
    );
    assert_eq!(
        sanitize_aibom_endpoint_url("http://[::ffff:100.64.0.1]:9000/sse"),
        Some("http://<redacted-private-host>:9000/sse".to_string())
    );
    assert_eq!(
        sanitize_aibom_endpoint_url("http://[::ffff:127.0.0.1]:8080/mcp"),
        Some("http://[::ffff:127.0.0.1]:8080/mcp".to_string())
    );
    assert_eq!(
        sanitize_aibom_endpoint_url("https://[::ffff:93.184.216.34]/mcp"),
        Some("https://[::ffff:93.184.216.34]/mcp".to_string())
    );
    assert_eq!(
        sanitize_aibom_endpoint_url("http://127.0.0.1:8080/mcp"),
        Some("http://127.0.0.1:8080/mcp".to_string())
    );
    assert_eq!(
        sanitize_aibom_endpoint_url("http://localhost:3000/sse?token=drop"),
        Some("http://localhost:3000/sse".to_string())
    );
    assert_eq!(
        sanitize_aibom_endpoint_url("http://[::1]:4000/mcp"),
        Some("http://[::1]:4000/mcp".to_string())
    );
    assert_eq!(
        sanitize_aibom_endpoint_url("https://api.example.org/mcp/a1b2c3d4e5f60718293a4b5c"),
        Some("https://api.example.org/mcp/<redacted>".to_string())
    );
    assert_eq!(
        sanitize_aibom_endpoint_url("https://api.example.org/v1/model-context-protocol"),
        Some("https://api.example.org/v1/model-context-protocol".to_string())
    );
    assert_eq!(sanitize_aibom_endpoint_url("file:///etc/passwd"), None);
    assert_eq!(sanitize_aibom_endpoint_url("https://:8080/mcp"), None);
    assert_eq!(sanitize_aibom_endpoint_url("   "), None);
}

#[test]
fn extract_aibom_redacts_mcp_opencode_skill_modelfile_and_hf_config() {
    let env_secret = concat!("sk-live-", "EnvSecretValue000011112222");
    let hdr_secret = concat!("Bearer ", "HeaderSecretValue33334444");
    let arg_secret = concat!("ghp_", "ArgSecretToken55556666777788889999");
    let api_secret = concat!("sk-proj-", "ProviderApiKey999900001111");
    let url_secret = "UrlQuerySecret22223333";
    let frag_secret = "UrlFragSecret44445555";
    let pass_secret = "UserInfoPass66667777";

    let opencode = format!(
        r#"{{
  // JSONC comment
  "model": "anthropic/claude-sonnet-4-5",
  "small_model": "openai/gpt-4o-mini",
  "agent": {{
    "reviewer": {{ "model": "google/gemini-2.5-pro" }}
  }},
  "provider": {{
    "openai": {{
      "options": {{ "apiKey": "{api_secret}", "baseURL": "https://private.corp/v1" }},
      "models": {{ "gpt-4.1": {{ "name": "GPT 4.1" }} }}
    }}
  }},
  "mcp": {{
    "servers": {{
      "nested-http": {{
        "type": "remote",
        "url": "https://user:{pass_secret}@172.16.5.4:8443/sse?key={url_secret}#{frag_secret}",
        "headers": {{ "Authorization": "{hdr_secret}" }},
        "environment": {{ "API_KEY": "{env_secret}" }},
        "enabled": true,
        "tools": ["scan", "sbom"],
      }},
      "cli-srv": {{
        "command": ["npx", "-y", "@modelcontextprotocol/server-memory@0.6.2", "--token={arg_secret}"],
        "env": {{ "OPENAI_API_KEY": "{env_secret}" }},
      }},
    }},
  }},
}}"#
    );
    let ext = extract_aibom_from_file(&mem_file("opencode.jsonc", &opencode));
    let dump = format!("{ext:?}");
    for (idx, secret) in [
        env_secret,
        hdr_secret,
        arg_secret,
        api_secret,
        url_secret,
        frag_secret,
        pass_secret,
        "172.16.5.4",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            !dump.contains(secret),
            "AIBOM extraction leaked synthetic test fixture secret at index {idx}"
        );
    }
    assert_eq!(ext.services.len(), 2);
    assert!(ext.services.iter().any(|s| {
        s.name == "nested-http"
            && s.authenticated == Some(true)
            && s.endpoints == vec!["https://<redacted-private-host>:8443/sse"]
            && s.properties
                .iter()
                .any(|p| p.name == "uirapia:mcp_header_names" && p.value == "Authorization")
            && s.properties
                .iter()
                .any(|p| p.name == "uirapia:mcp_tools" && p.value == "scan,sbom")
    }));
    assert!(ext.services.iter().any(|s| {
        s.name == "cli-srv"
            && s.authenticated == Some(true)
            && s.properties.iter().any(|p| {
                p.name == "uirapia:mcp_package"
                    && p.value == "@modelcontextprotocol/server-memory@0.6.2"
            })
            && s.properties
                .iter()
                .any(|p| p.name == "uirapia:mcp_pinned" && p.value == "true")
            && s.properties
                .iter()
                .any(|p| p.name == "uirapia:mcp_arg_count" && p.value == "3")
    }));
    assert_eq!(ext.components.len(), 4);
    assert!(
        ext.components
            .iter()
            .all(|c| c.component_type == SbomComponentType::MachineLearningModel)
    );
    let mut ext_ok = false;
    if !ext.root_external_references.is_empty() {
        ext_ok = ext
            .root_external_references
            .iter()
            .all(|r| is_valid_omnibor_gitoid(&r.url));
    }
    assert!(ext_ok);
}

#[test]
fn extract_aibom_handles_skill_modelfile_hf_config_and_depth_limit() {
    let skill_secret = concat!("gho_", "SkillBodySecret88889999000011112222");
    let modelfile_secret = "ModelfileSystemPromptSecret7777";
    let skill = format!(
        "---\nname: demo-skill\nlicense: Apache-2.0\n---\n# Secret\nTOKEN={skill_secret}\n"
    );
    let skill_ext = extract_aibom_from_file(&mem_file(".agents/skills/demo/SKILL.md", &skill));
    assert!(!format!("{skill_ext:?}").contains(skill_secret));
    assert_eq!(skill_ext.components.len(), 1);
    assert_eq!(
        skill_ext.components.first().map(|c| c.component_type),
        Some(SbomComponentType::File)
    );
    assert!(skill_ext.components.first().is_some_and(|c| {
        c.name == "demo-skill"
            && c.omnibor_gitoid
                .as_deref()
                .is_some_and(is_valid_omnibor_gitoid)
            && c.properties
                .iter()
                .any(|p| p.name == "uirapia:license" && p.value == "Apache-2.0")
    }));

    let modelfile = format!(
        "FROM llama3.2:3b\nADAPTER /models/lora.gguf\nSYSTEM Keep this secret: {modelfile_secret}\nMESSAGE user hello\n"
    );
    let mf_ext = extract_aibom_from_file(&mem_file("Modelfile", &modelfile));
    assert!(!format!("{mf_ext:?}").contains(modelfile_secret));
    assert_eq!(mf_ext.components.len(), 1);
    assert!(mf_ext.components.first().is_some_and(|c| {
        c.name == "llama3.2:3b"
            && c.properties
                .iter()
                .any(|p| p.name == "uirapia:model_adapters" && p.value == "lora.gguf")
    }));

    let hf_cfg = r#"{"model_type":"llama","architectures":["LlamaForCausalLM"],"transformers_version":"4.46.0","vocab_size":128256}"#;
    let hf_ext = extract_aibom_from_file(&mem_file("models/demo-llm/config.json", hf_cfg));
    assert_eq!(hf_ext.components.len(), 1);
    assert!(hf_ext.components.first().is_some_and(|c| {
        c.name == "demo-llm"
            && c.model_card.as_ref().is_some_and(|mc| {
                mc.architecture_family.as_deref() == Some("llama")
                    && mc.model_architecture.as_deref() == Some("LlamaForCausalLM")
                    && mc.tasks == vec!["text-generation"]
            })
    }));

    let non_hf_cfg = r#"{"theme":"dark","model_type":"custom"}"#;
    assert_eq!(
        extract_aibom_from_file(&mem_file("ui/config.json", non_hf_cfg)).components,
        [] as [uirapia_core::SbomComponent; 0]
    );

    let deep_json = format!(
        "{}{}",
        "{".repeat(MAX_AIBOM_JSON_DEPTH + 4),
        "}".repeat(MAX_AIBOM_JSON_DEPTH + 4)
    );
    assert_eq!(
        extract_aibom_from_file(&mem_file(".mcp.json", &deep_json)).services,
        [] as [uirapia_core::SbomService; 0]
    );
    assert!(is_aibom_manifest_path(std::path::Path::new(".cursorrules")));
    assert!(is_binary_model_weight_path(std::path::Path::new("a.gguf")));
}

#[test]
fn extract_aibom_preserves_dated_versioned_model_ids_while_redacting_secrets() {
    let high_entropy_tok = "K7mP2xQ9vL4nR8wT1yB6jF3h";
    let prefixed_tok = concat!("sk-proj-", "SecretModelKey999900001111");
    let opencode = format!(
        r#"{{
  "model": "anthropic/claude-3-5-sonnet-20241022",
  "small_model": "anthropic/claude-sonnet-4-5-20250929",
  "agent": {{
    "realtime": {{ "model": "openai/gpt-4o-realtime-preview-2024-12-17" }},
    "coder": {{ "model": "qwen/qwen2.5-coder-32b-instruct" }}
  }},
  "provider": {{
    "google": {{
      "models": {{
        "gemini-2.5-pro-preview-05-06": {{}},
        "{high_entropy_tok}": {{}},
        "{prefixed_tok}": {{}}
      }}
    }}
  }},
  "mcp": {{
    "servers": {{
      "remote": {{
        "url": "https://api.example.org/mcp/{high_entropy_tok}"
      }}
    }}
  }}
}}"#
    );
    let ext = extract_aibom_from_file(&mem_file("opencode.jsonc", &opencode));
    for expected in [
        "claude-3-5-sonnet-20241022",
        "claude-sonnet-4-5-20250929",
        "gpt-4o-realtime-preview-2024-12-17",
        "qwen2.5-coder-32b-instruct",
        "gemini-2.5-pro-preview-05-06",
    ] {
        assert!(
            ext.components.iter().any(|c| c.name == expected),
            "missing expected dated/versioned model ID"
        );
    }
    assert_eq!(ext.components.len(), 5);
    let dump = format!("{ext:?}");
    assert!(
        !dump.contains(high_entropy_tok),
        "AIBOM leaked high-entropy synthetic fixture"
    );
    assert!(
        !dump.contains(prefixed_tok),
        "AIBOM leaked prefixed synthetic fixture"
    );
    assert!(ext.services.iter().any(|s| {
        s.name == "remote" && s.endpoints == vec!["https://api.example.org/mcp/<redacted>"]
    }));

    let hf_cfg = r#"{"model_type":"qwen2","architectures":["Qwen2ForSequenceClassification"],"vocab_size":151936}"#;
    let hf_ext = extract_aibom_from_file(&mem_file("models/qwen2-cls/config.json", hf_cfg));
    assert_eq!(hf_ext.components.len(), 1);
    assert!(hf_ext.components.first().is_some_and(|c| {
        c.model_card
            .as_ref()
            .and_then(|mc| mc.model_architecture.as_deref())
            == Some("Qwen2ForSequenceClassification")
    }));
}

proptest! {
    #[test]
    fn mcp_config_never_leaks_arbitrary_secret_values(
        secret in "[A-Za-z0-9_\\-]{12,40}",
        hdr_val in "[A-Za-z0-9_\\-]{12,40}",
        arg_val in "[A-Za-z0-9_\\-]{12,40}",
        api_key in "[A-Za-z0-9_\\-]{12,40}",
    ) {
        let raw = format!(
            r#"{{
              "provider": {{ "p": {{ "options": {{ "apiKey": "SKP_{api_key}" }}, "models": {{ "m1": {{}} }} }} }},
              "mcpServers": {{
                "srv": {{
                  "command": "node",
                  "args": ["srv.js", "--secret=ARG_{arg_val}"],
                  "env": {{ "TOKEN": "ENV_{secret}" }},
                  "headers": {{ "Authorization": "HDR_{hdr_val}" }},
                  "url": "https://user:PASS_{secret}@10.0.0.1/mcp?token=QRY_{secret}#FRG_{secret}"
                }}
              }}
            }}"#
        );
        let extracted = extract_aibom_from_file(&mem_file(".mcp.json", &raw));
        let dump = format!("{extracted:?}");
        for needle in [
            format!("ENV_{secret}"),
            format!("HDR_{hdr_val}"),
            format!("ARG_{arg_val}"),
            format!("SKP_{api_key}"),
            format!("PASS_{secret}"),
            format!("QRY_{secret}"),
            format!("FRG_{secret}"),
            "10.0.0.1".to_string(),
        ] {
            prop_assert!(!dump.contains(&needle), "leaked secret in AIBOM");
        }
    }
}
