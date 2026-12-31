// SPDX-License-Identifier: Apache-2.0

//! Property-based invariants for `OSV` range filtering and multi-branch [`AdvisoryEntry`]
//! interval matching (`#78`, `#87`).

use proptest::prelude::*;
use uirapia_core::Severity;
use uirapia_sca::{
    AdvisoryEntry, AdvisoryVersionRange, compare_ecosystem_versions, fuzz_advisory_entries_json,
    fuzz_osv_vuln_json,
};

fn build_multi_branch_entry(i1: u64, d1: u64, i2: u64, d2: u64) -> AdvisoryEntry {
    AdvisoryEntry {
        package: "demo-pkg".to_string(),
        ecosystem: Some("npm".to_string()),
        fixed_version: Some(format!("0.{}.0", i2 + d2)),
        ranges: vec![
            AdvisoryVersionRange {
                introduced: Some(format!("0.{i1}.0")),
                fixed: Some(format!("0.{}.0", i1 + d1)),
                last_affected: None,
                limit: None,
            },
            AdvisoryVersionRange {
                introduced: Some(format!("0.{i2}.0")),
                fixed: Some(format!("0.{}.0", i2 + d2)),
                last_affected: None,
                limit: None,
            },
        ],
        cve: "CVE-2026-0078".to_string(),
        aliases: Vec::new(),
        cwe: None,
        severity: Severity::High,
        cvss_vector: None,
        cvss_score: None,
        epss: Some(0.0),
        epss_percentile: None,
        kev: Some(false),
        kev_date_added: None,
        kev_due_date: None,
        kev_ransomware_use: None,
        ssvc: None,
        summary: "Multi-branch property model".to_string(),
    }
}

proptest! {
    #[test]
    fn prop_disjoint_branch_intervals_never_leak_between_branches(
        i1 in 1u64..10u64,
        d1 in 1u64..10u64,
        i2 in 21u64..30u64,
        d2 in 1u64..10u64,
        probe in 0u64..45u64,
    ) {
        let entry = build_multi_branch_entry(i1, d1, i2, d2);
        let ver = format!("0.{probe}.0");
        let in_branch_1 = probe >= i1 && probe < i1 + d1;
        let in_branch_2 = probe >= i2 && probe < i2 + d2;

        prop_assert_eq!(entry.matches_version("npm", &ver), in_branch_1 || in_branch_2);
        if in_branch_1 {
            let expected = format!("0.{}.0", i1 + d1);
            prop_assert_eq!(entry.effective_fixed_version("npm", &ver), Some(expected.as_str()));
        } else if in_branch_2 {
            let expected = format!("0.{}.0", i2 + d2);
            prop_assert_eq!(entry.effective_fixed_version("npm", &ver), Some(expected.as_str()));
        }
    }

    #[test]
    fn prop_advisory_range_order_invariance(
        i1 in 1u64..10u64,
        d1 in 1u64..10u64,
        i2 in 21u64..30u64,
        d2 in 1u64..10u64,
        probe in 0u64..45u64,
    ) {
        let forward = build_multi_branch_entry(i1, d1, i2, d2);
        let mut reversed = forward.clone();
        reversed.ranges.reverse();
        let ver = format!("0.{probe}.0");

        prop_assert_eq!(
            forward.matches_version("npm", &ver),
            reversed.matches_version("npm", &ver)
        );
        prop_assert_eq!(
            forward.effective_fixed_version("npm", &ver),
            reversed.effective_fixed_version("npm", &ver)
        );
    }

    #[test]
    fn prop_last_affected_is_inclusive_upper_bound(
        intro in 1u64..15u64,
        span in 0u64..15u64,
        probe in 0u64..35u64,
    ) {
        let range = AdvisoryVersionRange {
            introduced: Some(format!("1.{intro}.0")),
            fixed: None,
            last_affected: Some(format!("1.{}.0", intro + span)),
            limit: None,
        };
        let ver = format!("1.{probe}.0");
        let expected = probe >= intro && probe <= intro + span;
        prop_assert_eq!(range.contains_version("cargo", &ver), expected);
    }

    #[test]
    fn prop_fuzz_osv_and_advisory_entry_parsers_never_panic(raw in ".*") {
        fuzz_osv_vuln_json(&raw);
        fuzz_advisory_entries_json(&raw);
    }

    #[test]
    fn prop_compare_ecosystem_versions_is_strict_weak_order_on_mixed_tokens(
        a in prop_oneof!["10.0.0", "RELEASE", "v2.0.0", "1a", "1.0.0-rc.2", "1.0.0-rc.10", "0", "latest"],
        b in prop_oneof!["10.0.0", "RELEASE", "v2.0.0", "1a", "1.0.0-rc.2", "1.0.0-rc.10", "0", "latest"],
        c in prop_oneof!["10.0.0", "RELEASE", "v2.0.0", "1a", "1.0.0-rc.2", "1.0.0-rc.10", "0", "latest"],
        eco in prop_oneof!["maven", "npm", "go", "pypi"],
    ) {
        use std::cmp::Ordering::{Equal, Greater, Less};
        let ab = compare_ecosystem_versions(&eco, &a, &b);
        let ba = compare_ecosystem_versions(&eco, &b, &a);
        let bc = compare_ecosystem_versions(&eco, &b, &c);
        let ac = compare_ecosystem_versions(&eco, &a, &c);
        prop_assert_eq!(compare_ecosystem_versions(&eco, &a, &a), Equal);
        prop_assert_eq!(ab, ba.reverse());
        if ab == Less && bc == Less {
            prop_assert_eq!(ac, Less);
        }
        if ab == Greater && bc == Greater {
            prop_assert_eq!(ac, Greater);
        }
        prop_assert_eq!(
            compare_ecosystem_versions("npm", "1.0.0-rc.2", "1.0.0-rc.10"),
            Less
        );
    }

    #[test]
    fn prop_os_ecosystem_versions_satisfy_strict_weak_order(
        a in prop_oneof!["1:1.2.11~rc1-1", "1:1.2.11-1+deb12u1", "1.2.11-r0", "1.2.11-r10", "0:1.0.0", "1.0_alpha2", "1.0_p1"],
        b in prop_oneof!["1:1.2.11~rc1-1", "1:1.2.11-1+deb12u1", "1.2.11-r0", "1.2.11-r10", "0:1.0.0", "1.0_alpha2", "1.0_p1"],
        c in prop_oneof!["1:1.2.11~rc1-1", "1:1.2.11-1+deb12u1", "1.2.11-r0", "1.2.11-r10", "0:1.0.0", "1.0_alpha2", "1.0_p1"],
        eco in prop_oneof!["deb", "apk", "Alpine:v3.20", "Debian:12"],
    ) {
        use std::cmp::Ordering::{Equal, Greater, Less};
        let ab = compare_ecosystem_versions(&eco, &a, &b);
        let ba = compare_ecosystem_versions(&eco, &b, &a);
        let bc = compare_ecosystem_versions(&eco, &b, &c);
        let ac = compare_ecosystem_versions(&eco, &a, &c);
        prop_assert_eq!(compare_ecosystem_versions(&eco, &a, &a), Equal);
        prop_assert_eq!(ab, ba.reverse());
        if ab == Less && bc == Less {
            prop_assert_eq!(ac, Less);
        }
        if ab == Greater && bc == Greater {
            prop_assert_eq!(ac, Greater);
        }
    }

    #[test]
    fn prop_limit_and_wildcard_star_behave_as_exclusive_and_unbounded(
        intro in 1u64..10u64,
        span in 1u64..10u64,
        probe in 0u64..30u64,
    ) {
        let limited = AdvisoryVersionRange {
            introduced: Some(format!("1.{intro}.0")),
            fixed: None,
            last_affected: None,
            limit: Some(format!("1.{}.0", intro + span)),
        };
        let ver = format!("1.{probe}.0");
        prop_assert_eq!(
            limited.contains_version("npm", &ver),
            probe >= intro && probe < intro + span
        );

        let unbounded = AdvisoryVersionRange {
            introduced: Some(format!("1.{intro}.0")),
            fixed: None,
            last_affected: None,
            limit: Some("*".to_string()),
        };
        prop_assert_eq!(unbounded.contains_version("npm", &ver), probe >= intro);
    }
}
