// SPDX-License-Identifier: Apache-2.0

//! Property-based invariants for 1-byte bit-packed [`SsvcSignals`] and bounded
//! `CISA Vulnrichment` streaming parsers (`ADR 0014`).

use proptest::prelude::*;
use uirapia_sca::{
    SsvcAutomatable, SsvcExploitation, SsvcSignals, SsvcTechnicalImpact, fuzz_vulnrichment_payload,
};

fn arb_exploitation() -> impl Strategy<Value = Option<SsvcExploitation>> {
    prop_oneof![
        Just(None),
        Just(Some(SsvcExploitation::None)),
        Just(Some(SsvcExploitation::Poc)),
        Just(Some(SsvcExploitation::Active)),
    ]
}

fn arb_automatable() -> impl Strategy<Value = Option<SsvcAutomatable>> {
    prop_oneof![
        Just(None),
        Just(Some(SsvcAutomatable::No)),
        Just(Some(SsvcAutomatable::Yes)),
    ]
}

fn arb_technical_impact() -> impl Strategy<Value = Option<SsvcTechnicalImpact>> {
    prop_oneof![
        Just(None),
        Just(Some(SsvcTechnicalImpact::Partial)),
        Just(Some(SsvcTechnicalImpact::Total)),
    ]
}

proptest! {
    #[test]
    fn prop_ssvc_signals_bitpack_and_json_roundtrip(
        exp in arb_exploitation(),
        auto in arb_automatable(),
        impact in arb_technical_impact(),
    ) {
        let packed = SsvcSignals::new(exp, auto, impact);
        if exp.is_none() && auto.is_none() && impact.is_none() {
            prop_assert_eq!(packed, None);
        } else {
            let Some(sig) = packed else {
                prop_assert!(false, "expected Some(SsvcSignals) when at least one dimension set");
                return Ok(());
            };
            prop_assert_eq!(sig.exploitation(), exp);
            prop_assert_eq!(sig.automatable(), auto);
            prop_assert_eq!(sig.technical_impact(), impact);
            prop_assert_eq!(sig.is_complete(), exp.is_some() && auto.is_some() && impact.is_some());
            let Ok(json) = serde_json::to_string(&sig) else {
                prop_assert!(false, "serialize SsvcSignals failed");
                return Ok(());
            };
            let Ok(back) = serde_json::from_str::<SsvcSignals>(&json) else {
                prop_assert!(false, "deserialize SsvcSignals failed");
                return Ok(());
            };
            prop_assert_eq!(back, sig);
        }
    }

    #[test]
    fn prop_ssvc_signals_merge_forms_bounded_semilattice(
        e1 in arb_exploitation(),
        a1 in arb_automatable(),
        t1 in arb_technical_impact(),
        e2 in arb_exploitation(),
        a2 in arb_automatable(),
        t2 in arb_technical_impact(),
        e3 in arb_exploitation(),
        a3 in arb_automatable(),
        t3 in arb_technical_impact(),
    ) {
        let (Some(s1), Some(s2), Some(s3)) = (
            SsvcSignals::new(e1, a1, t1),
            SsvcSignals::new(e2, a2, t2),
            SsvcSignals::new(e3, a3, t3),
        ) else {
            return Ok(());
        };
        prop_assert_eq!(s1.merged_with(s1), s1);
        prop_assert_eq!(s1.merged_with(s2), s2.merged_with(s1));
        prop_assert_eq!(
            s1.merged_with(s2).merged_with(s3),
            s1.merged_with(s2.merged_with(s3))
        );
    }

    #[test]
    fn prop_vulnrichment_fuzz_entry_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        fuzz_vulnrichment_payload(&bytes);
    }

    #[test]
    fn prop_vulnrichment_fuzz_entry_never_panics_on_strings(raw in ".*") {
        fuzz_vulnrichment_payload(raw.as_bytes());
    }
}
