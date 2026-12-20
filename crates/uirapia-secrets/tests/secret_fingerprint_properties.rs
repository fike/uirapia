// SPDX-License-Identifier: Apache-2.0

//! Property-based invariants for secret `uirapia/v2` fingerprints and unquoted `SEC-004` guards
//! (`#89`).

use std::path::PathBuf;

use proptest::prelude::*;
use uirapia_core::{LineIndex, ScannedFile, compute_secret_fingerprint_v2, redact_secret};
use uirapia_secrets::{scan_file, scrub_secrets};

fn mem_file(rel: &str, content: &str) -> ScannedFile {
    ScannedFile {
        abs_path: PathBuf::from(rel),
        rel_path: PathBuf::from(rel),
        content: content.to_string(),
        line_index: LineIndex::lazy(),
    }
}

proptest! {
    #[test]
    fn prop_secret_fingerprint_v2_injective_and_non_leaking(
        mid_a in "[A-Za-z0-9]{16,32}",
        mid_b in "[A-Za-z0-9]{16,32}",
    ) {
        prop_assume!(mid_a != mid_b);
        let tok_a = format!("ghp_aaaa{mid_a}zz");
        let tok_b = format!("ghp_bbbb{mid_b}zz");
        // Notice `tok_a` and `tok_b` intentionally share the exact same 4-char prefix + 2-char suffix!
        prop_assert_eq!(redact_secret(&tok_a), redact_secret(&tok_b));

        let fp_a = compute_secret_fingerprint_v2("UIRAPIA-SEC-001", ".env", &tok_a);
        let fp_b = compute_secret_fingerprint_v2("UIRAPIA-SEC-001", ".env", &tok_b);
        prop_assert_eq!(fp_a.len(), 64);
        prop_assert_eq!(fp_b.len(), 64);
        prop_assert!(fp_a.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        prop_assert!(fp_b.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        prop_assert_ne!(&fp_a, &fp_b);
        prop_assert!(!fp_a.contains(&tok_a));
        prop_assert!(!fp_b.contains(&tok_b));
    }

    #[test]
    fn prop_unquoted_non_secrets_never_trigger_sec_004(
        seg1 in "[a-z0-9]{3,10}",
        seg2 in "[a-z0-9]{3,10}",
        upper in "[A-Z]{2,8}_[A-Z0-9_]{14,24}",
    ) {
        let src = format!(
            "api_key=https://{seg1}.example.com/{seg2}/token\n\
             secret_key=config/{seg1}/{seg2}.yaml\n\
             jwt_secret=${{{upper}}}\n\
             access_token=${upper}\n\
             client_secret={upper}\n"
        );
        let findings = scan_file(&mem_file(".env", &src));
        prop_assert_eq!(findings.len(), 0);
    }

    #[test]
    fn prop_dotted_key_human_camel_safe_and_high_entropy_secret_detected(
        ns in "[a-z]{3,8}",
        key_leaf in prop_oneof!["api_key", "secret_key", "client_secret", "access_token", "jwt_secret"],
        tail in "[a-zA-Z0-9]{16,24}",
    ) {
        let safe_src = format!(
            "{ns}.{key_leaf}=serviceConfig.defaultAccessToken\n\
             auth.client_secret=AppConfig.JwtSigningSecretProvider\n"
        );
        prop_assert_eq!(scan_file(&mem_file("config.properties", &safe_src)).len(), 0);

        let token = format!("sk-live-{tail}9876");
        let unsafe_src = format!("{ns}.{key_leaf}={token}\n");
        let findings = scan_file(&mem_file("config.properties", &unsafe_src));
        prop_assert_eq!(findings.len(), 1);
    }

    #[test]
    fn prop_scan_file_and_scrub_secrets_never_panic_on_arbitrary_utf8(raw in ".*") {
        let _ = scrub_secrets(&raw);
        let _ = scan_file(&mem_file("fuzz.env", &raw));
    }

    #[test]
    fn prop_scrub_secrets_masks_multiline_pem_and_quoted_json_secrets(
        body in "[A-Za-z0-9+/]{32,48}",
        tail_key in "[A-Za-z0-9]{20,28}",
    ) {
        let pem = format!(
            "-----BEGIN ENCRYPTED {}-----\nMIIFDjBABgkqhkiG9w0BBQ0wMzAbBgkqhkiG9w0BBQww\n{body}\n-----END ENCRYPTED {}-----\n",
            "PRIVATE KEY", "PRIVATE KEY"
        );
        let scrubbed_pem = scrub_secrets(&pem);
        prop_assert!(!scrubbed_pem.contains(&body));
        prop_assert!(!scrubbed_pem.contains("-----END ENCRYPTED"));

        let stripe = format!("{}{tail_key}", "sk_live_");
        let json = format!(r#"{{"api_key": "{stripe}"}}"#);
        let scrubbed_json = scrub_secrets(&json);
        prop_assert!(!scrubbed_json.contains(&stripe));
    }
}
