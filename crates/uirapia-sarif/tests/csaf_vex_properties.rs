// SPDX-License-Identifier: Apache-2.0

//! Property-based invariants for `OASIS CSAF 2.0` parsing, `CPE 2.3` parsing, fail-safe conflict
//! ordering, and multi-source `VEX` authority precedence (`ADR 0016`).

use std::path::PathBuf;

use proptest::prelude::*;
use serde_json::json;
use uirapia_core::{
    Baseline, BaselineEntry, Confidence, EngineKind, Finding, Severity, SourcePosition,
    VexAuthority, VexPolicy, VexStatus, parse_cpe23,
};
use uirapia_sarif::{
    parse_csaf_vex_json, parse_cyclonedx_vex_json_scoped, parse_vex_document_auto,
};

fn arb_vex_status() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("not_affected"),
        Just("fixed"),
        Just("under_investigation"),
        Just("affected"),
    ]
}

fn sample_sca_finding(fp: &str) -> Finding {
    let mut f = Finding::new(
        "UIRAPIA-SCA-001".to_string(),
        EngineKind::Sca,
        Severity::High,
        Confidence::High,
        "Vulnerable dependency `openssl@3.0.13` (CVE-2025-7777: prop test)".to_string(),
        PathBuf::from("var/lib/dpkg/status"),
        SourcePosition::one(),
        fp.to_string(),
    );
    f.purl = Some("pkg:deb/debian/openssl@3.0.13".to_string());
    f
}

fn single_entry_baseline(fp: &str, status: &str) -> Baseline {
    let mut bl = Baseline::default();
    bl.upsert_entry(BaselineEntry::new(
        fp.to_string(),
        "CVE-2025-7777".to_string(),
        status.to_string(),
        "property test entry".to_string(),
    ));
    bl
}

proptest! {
    #[test]
    fn prop_vex_csaf_and_cpe_parsers_never_panic(raw in ".*") {
        let _ = parse_csaf_vex_json(&raw);
        let _ = parse_cyclonedx_vex_json_scoped(&raw, None);
        let _ = parse_vex_document_auto(&raw, None);
        let _ = parse_cpe23(&raw);
    }

    #[test]
    fn prop_vex_authority_precedence_and_ignore_vendor_flag(
        ext_status in arb_vex_status(),
        vendor_status in arb_vex_status(),
        local_status in arb_vex_status(),
    ) {
        let fp = "a".repeat(64);
        let f = sample_sca_finding(&fp);

        let mut ext_plus_vendor = VexPolicy::empty();
        ext_plus_vendor.add_layer(VexAuthority::ExternalOpenVex, single_entry_baseline(&fp, ext_status));
        ext_plus_vendor.add_layer(VexAuthority::VendorCsaf, single_entry_baseline(&fp, vendor_status));
        let dec_ev = ext_plus_vendor.resolver().resolve_finding(&f);
        prop_assert_eq!(dec_ev.as_ref().map(|d| d.authority), Some(VexAuthority::VendorCsaf));
        prop_assert_eq!(dec_ev.as_ref().and_then(uirapia_core::VexDecision::parsed_status), VexStatus::parse(vendor_status));

        let mut full = VexPolicy::empty();
        full.add_layer(VexAuthority::ExternalOpenVex, single_entry_baseline(&fp, ext_status));
        full.add_layer(VexAuthority::VendorCsaf, single_entry_baseline(&fp, vendor_status));
        full.add_layer(VexAuthority::Local, single_entry_baseline(&fp, local_status));
        let dec_full = full.resolver().resolve_finding(&f);
        prop_assert_eq!(dec_full.as_ref().map(|d| d.authority), Some(VexAuthority::Local));
        prop_assert_eq!(dec_full.as_ref().and_then(uirapia_core::VexDecision::parsed_status), VexStatus::parse(local_status));

        let strict = ext_plus_vendor.without_vendor_vex();
        prop_assert!(strict.is_empty());
        prop_assert!(strict.resolver().resolve_finding(&f).is_none());

        let strict_with_local = full.without_vendor_vex();
        prop_assert_eq!(strict_with_local.layer_count(), 1);
        let dec_sl = strict_with_local.resolver().resolve_finding(&f);
        prop_assert_eq!(dec_sl.as_ref().map(|d| d.authority), Some(VexAuthority::Local));
    }

    #[test]
    fn prop_csaf_intra_document_conflict_always_fails_safe_to_affected(
        include_fixed in any::<bool>(),
        include_under_inv in any::<bool>(),
    ) {
        let mut product_status = serde_json::Map::new();
        product_status.insert("known_not_affected".to_string(), json!(["p1"]));
        if include_fixed {
            product_status.insert("fixed".to_string(), json!(["p1"]));
        }
        if include_under_inv {
            product_status.insert("under_investigation".to_string(), json!(["p1"]));
        }
        product_status.insert("known_affected".to_string(), json!(["p1"]));

        let csaf = json!({
            "document": { "csaf_version": "2.0", "category": "csaf_vex" },
            "product_tree": {
                "full_product_names": [{
                    "product_id": "p1",
                    "name": "openssl",
                    "product_identification_helper": { "purl": "pkg:deb/debian/openssl@3.0.13" }
                }]
            },
            "vulnerabilities": [{
                "cve": "CVE-2025-7777",
                "product_status": product_status
            }]
        });
        let doc = parse_csaf_vex_json(&csaf.to_string());
        prop_assert!(doc.is_ok());
        if let Ok(parsed) = doc {
            let mut policy = VexPolicy::empty();
            policy.add_layer(VexAuthority::VendorCsaf, parsed.into_baseline());
            let (active, suppressed) = policy.filter_findings_detailed(vec![sample_sca_finding(&"b".repeat(64))]);
            prop_assert!(suppressed.is_empty());
            prop_assert_eq!(active.len(), 1);
            prop_assert_eq!(
                active.first().and_then(|f| f.vex_status.as_deref()),
                Some("affected")
            );
        }
    }
}
