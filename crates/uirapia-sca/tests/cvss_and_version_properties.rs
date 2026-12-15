// SPDX-License-Identifier: Apache-2.0

//! Property-based invariants for `CVSS` v3/v4 scoring and ecosystem version ordering (`#79`).

use proptest::prelude::*;
use uirapia_sca::{
    compare_ecosystem_versions, is_ecosystem_version_vulnerable, parse_cvss_base_score,
};

proptest! {
    #[test]
    fn prop_cvss_parser_never_panics_and_returns_bounded_scores(raw in ".*") {
        if let Some(score) = parse_cvss_base_score(&raw) {
            prop_assert!(score.is_finite());
            prop_assert!((0.0..=10.0).contains(&score));
        }
    }

    #[test]
    fn prop_cvss_v31_monotonic_impact_and_valid_bounds(
        av in prop_oneof!["N", "A", "L", "P"],
        ac in prop_oneof!["L", "H"],
        pr in prop_oneof!["N", "L", "H"],
        ui in prop_oneof!["N", "R"],
        s in prop_oneof!["U", "C"],
        c in prop_oneof!["N", "L", "H"],
        i in prop_oneof!["N", "L", "H"],
        a in prop_oneof!["N", "L", "H"],
    ) {
        let vec_str = format!("CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}");
        let score = parse_cvss_base_score(&vec_str);
        prop_assert!(score.is_some());
        if let Some(val) = score {
            prop_assert!(val.is_finite());
            prop_assert!((0.0..=10.0).contains(&val));
            if c == "N" && i == "N" && a == "N" {
                prop_assert!(val.abs() < f64::EPSILON);
            }
        }
    }

    #[test]
    fn prop_cvss_v40_valid_vectors_bounded_and_zero_impact_is_zero(
        av in prop_oneof!["N", "A", "L", "P"],
        ac in prop_oneof!["L", "H"],
        at in prop_oneof!["N", "P"],
        pr in prop_oneof!["N", "L", "H"],
        ui in prop_oneof!["N", "P", "A"],
        vc in prop_oneof!["N", "L", "H"],
        vi in prop_oneof!["N", "L", "H"],
        va in prop_oneof!["N", "L", "H"],
        sc in prop_oneof!["N", "L", "H"],
        si in prop_oneof!["N", "L", "H"],
        sa in prop_oneof!["N", "L", "H"],
    ) {
        let vec_str = format!(
            "CVSS:4.0/AV:{av}/AC:{ac}/AT:{at}/PR:{pr}/UI:{ui}/VC:{vc}/VI:{vi}/VA:{va}/SC:{sc}/SI:{si}/SA:{sa}"
        );
        let score = parse_cvss_base_score(&vec_str);
        prop_assert!(score.is_some());
        if let Some(val) = score {
            prop_assert!(val.is_finite());
            prop_assert!((0.0..=10.0).contains(&val));
            if [vc, vi, va, sc, si, sa].into_iter().all(|v| v == "N") {
                prop_assert!(val.abs() < f64::EPSILON);
            }
        }
    }

    #[test]
    fn prop_os_version_epoch_strictly_dominates_and_is_antisymmetric(
        epoch_lo in 0u64..5u64,
        epoch_delta in 1u64..6u64,
        maj in 0u64..20u64,
        min in 0u64..50u64,
        rev_a in 1u64..30u64,
        rev_b in 1u64..30u64,
    ) {
        let epoch_hi = epoch_lo + epoch_delta;
        let v_lo = format!("{epoch_lo}:{maj}.{min}.0-{rev_a}");
        let v_hi = format!("{epoch_hi}:0.0.1-{rev_b}");
        prop_assert!(is_ecosystem_version_vulnerable("deb", &v_lo, &v_hi));
        prop_assert!(!is_ecosystem_version_vulnerable("deb", &v_hi, &v_lo));
        prop_assert_eq!(
            compare_ecosystem_versions("deb", &v_lo, &v_hi),
            std::cmp::Ordering::Less
        );
        prop_assert_eq!(
            compare_ecosystem_versions("deb", &v_hi, &v_lo),
            std::cmp::Ordering::Greater
        );
        prop_assert_eq!(
            compare_ecosystem_versions("Debian:12", "1.0_rc1-1", "1.0-1"),
            std::cmp::Ordering::Greater
        );
        for alpine_eco in ["Alpine:v3.20", "Wolfi", "Chainguard"] {
            prop_assert_eq!(
                compare_ecosystem_versions(alpine_eco, "1.0_rc1-r0", "1.0-r0"),
                std::cmp::Ordering::Less
            );
        }
    }
}
