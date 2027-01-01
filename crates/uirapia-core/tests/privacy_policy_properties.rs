// SPDX-License-Identifier: Apache-2.0

//! Property-based invariants for `OsvPrivacyPolicy`, linear glob matching, and strict `https://`
//! registry prefix boundary checks (`ADR 0019`).

use proptest::prelude::*;
use uirapia_core::{
    AdvisoriesSectionConfig, OsvPrivacyPolicy, PackageExcludeRule, PublicRegistryPrefix,
    match_package_glob, parse_goprivate_patterns, parse_https_url_host_port_path,
};

proptest! {
    #[test]
    fn glob_matcher_never_panics_and_exact_literal_matches_self(
        pattern in "([a-zA-Z0-9._/@:?*-]{0,40})",
        text in "([a-zA-Z0-9._/@:-]{0,60})",
    ) {
        let _ = match_package_glob(&pattern, &text);
        let literal: String = text
            .chars()
            .filter(|c| !matches!(c, '*' | '?'))
            .collect();
        prop_assert!(match_package_glob(&literal, &literal));
        prop_assert!(match_package_glob("*", &text));
    }

    #[test]
    fn registry_prefix_never_matches_sibling_segment_or_userinfo(
        host in "[a-z]([a-z0-9-]{0,10}[a-z0-9])?\\.[a-z]{2,6}",
        seg in "[a-z0-9_-]{1,12}",
        suffix in "[a-z0-9_-]{1,8}",
    ) {
        let base = format!("https://{host}/{seg}");
        let prefix = PublicRegistryPrefix::parse(&base);
        prop_assert!(prefix.is_ok());
        if let Ok(p) = prefix {
            let child = format!("{base}/pkg");
            let sibling = format!("{base}-{suffix}/pkg");
            let userinfo = format!("https://user@{host}/{seg}/pkg");
            let insecure = format!("http://{host}/{seg}/pkg");
            let spoof = format!("https://{host}.evil.com/{seg}/pkg");
            prop_assert!(p.matches_url(&base));
            prop_assert!(p.matches_url(&child));
            prop_assert!(!p.matches_url(&sibling));
            prop_assert!(!p.matches_url(&userinfo));
            prop_assert!(!p.matches_url(&insecure));
            prop_assert!(!p.matches_url(&spoof));
        }
    }

    #[test]
    fn parsers_never_panic_on_arbitrary_strings(raw in "\\PC{0,120}") {
        let _ = PackageExcludeRule::parse(&raw);
        let _ = PublicRegistryPrefix::parse(&raw);
        let _ = parse_goprivate_patterns(&raw);
        let _ = parse_https_url_host_port_path(&raw);
        let cfg = AdvisoriesSectionConfig {
            exclude_packages: vec![raw.clone()],
            public_registries: vec![raw],
            ..Default::default()
        };
        let _ = OsvPrivacyPolicy::from_advisories_config(&cfg);
    }
}
