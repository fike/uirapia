// SPDX-License-Identifier: Apache-2.0

//! Bounded origin classifiers for `Cargo.lock`, `Gemfile.lock`, `composer.lock`, `pom.xml`,
//! `build.gradle(.kts)`, and `go.mod` (`ADR 0019` Phase 5).

use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::{Map, Value};
use uirapia_core::parse_https_url_host_port_path;

use crate::js_lockfiles::starts_with_ignore_ascii_case;
use crate::lockfiles::OsvQueryEligibility;

/// Maximum distinct `remote:` lines permitted in a single `Gemfile.lock` `GEM` section before
/// failing closed to `NonPublicLocalOrPrivate`.
pub(crate) const MAX_GEM_REMOTES_PER_BLOCK: usize = 16;

const PRIVATE_GO_TLDS: &[&str] = &[
    "local",
    "internal",
    "localhost",
    "lan",
    "home.arpa",
    "corp",
    "invalid",
    "test",
    "example",
];

fn strip_cargo_source_prefix(source: &str) -> Option<(bool, &str)> {
    let trimmed = source.trim();
    if starts_with_ignore_ascii_case(trimmed, "registry+") {
        Some((true, trimmed.get(9..)?))
    } else if starts_with_ignore_ascii_case(trimmed, "sparse+") {
        Some((false, trimmed.get(7..)?))
    } else {
        None
    }
}

/// Returns `true` when `source` strictly identifies the official `crates.io` git or sparse index
/// (case-insensitive scheme/host, default port only, no userinfo, no query, no fragment).
pub(crate) fn is_crates_io_source(source: &str) -> bool {
    let Some((is_git_registry, raw_url)) = strip_cargo_source_prefix(source) else {
        return false;
    };
    if raw_url.contains(['?', '#']) {
        return false;
    }
    parse_https_url_host_port_path(raw_url).is_some_and(|(host, port, path)| {
        port.is_none()
            && if is_git_registry {
                host == "github.com" && path == "/rust-lang/crates.io-index"
            } else {
                host == "index.crates.io" && path.is_empty()
            }
    })
}

/// Extracts a strictly validated `https://` registry URL from a `Cargo.lock` `source` value so
/// `[advisories].public_registries` can allowlist corporate mirrors.
pub(crate) fn extract_cargo_registry_url(source: &str) -> Option<String> {
    let (_, raw_url) = strip_cargo_source_prefix(source)?;
    parse_https_url_host_port_path(raw_url)?;
    Some(raw_url.to_string())
}

/// Classifies a `Cargo.lock` package `source` field into `(OsvQueryEligibility, registry_url)`.
pub(crate) fn classify_cargo_source(source: Option<&str>) -> (OsvQueryEligibility, Option<String>) {
    if source.is_some_and(is_crates_io_source) {
        (OsvQueryEligibility::VerifiedPublic, None)
    } else {
        (
            OsvQueryEligibility::NonPublicLocalOrPrivate,
            source.and_then(extract_cargo_registry_url),
        )
    }
}

fn is_canonical_rubygems_url(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    !trimmed.contains(['?', '#'])
        && parse_https_url_host_port_path(trimmed).is_some_and(|(host, port, path)| {
            port.is_none()
                && matches!(host.as_str(), "rubygems.org" | "index.rubygems.org")
                && path.is_empty()
        })
}

/// Classifies a `Gemfile.lock` section and its collected `remote:` URLs.
///
/// Marks `VerifiedPublic` only inside a `GEM` block with at least one `remote:` and every remote
/// strictly matching `rubygems.org` / `index.rubygems.org`. Valid non-canonical `https://` remotes
/// are deduplicated into `(registry_url, extra_registry_urls)` so `[advisories].public_registries`
/// promotes the gem only when **every** remote is allowlisted.
pub(crate) fn classify_gemfile_remotes(
    is_gem_section: bool,
    remotes: &[String],
) -> (OsvQueryEligibility, Option<String>, Vec<String>) {
    if !is_gem_section || remotes.is_empty() || remotes.len() > MAX_GEM_REMOTES_PER_BLOCK {
        return (
            OsvQueryEligibility::NonPublicLocalOrPrivate,
            None,
            Vec::new(),
        );
    }
    let mut non_canonical: Vec<String> = Vec::new();
    for remote in remotes {
        let trimmed = remote.trim();
        if is_canonical_rubygems_url(trimmed) {
            continue;
        }
        if parse_https_url_host_port_path(trimmed).is_none() {
            return (
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                None,
                Vec::new(),
            );
        }
        if !non_canonical.iter().any(|existing| existing == trimmed) {
            non_canonical.push(trimmed.to_string());
        }
    }
    if non_canonical.is_empty() {
        return (OsvQueryEligibility::VerifiedPublic, None, Vec::new());
    }
    let mut iter = non_canonical.into_iter();
    let first = iter.next();
    let extra: Vec<String> = iter.collect();
    (OsvQueryEligibility::NonPublicLocalOrPrivate, first, extra)
}

fn is_canonical_packagist_url(raw_url: &str) -> bool {
    parse_https_url_host_port_path(raw_url.trim()).is_some_and(|(host, port, _)| {
        port.is_none() && matches!(host.as_str(), "packagist.org" | "repo.packagist.org")
    })
}

fn has_invalid_composer_url_field(sub: &Map<String, Value>) -> bool {
    match sub.get("url") {
        None => false,
        Some(Value::String(url)) => parse_https_url_host_port_path(url).is_none(),
        Some(_) => true,
    }
}

fn has_non_public_composer_dist(obj: &Map<String, Value>) -> bool {
    let Some(dist) = obj.get("dist").and_then(Value::as_object) else {
        return false;
    };
    let bad_type = dist.get("type").and_then(Value::as_str).is_some_and(|t| {
        let trimmed = t.trim();
        trimmed.eq_ignore_ascii_case("path") || trimmed.eq_ignore_ascii_case("artifact")
    });
    bad_type || has_invalid_composer_url_field(dist)
}

fn has_non_public_composer_source(obj: &Map<String, Value>) -> bool {
    let Some(src) = obj.get("source").and_then(Value::as_object) else {
        return false;
    };
    let bad_type = src
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("path"));
    bad_type || has_invalid_composer_url_field(src)
}

/// Classifies a `composer.lock` package entry.
///
/// Honors `dist.type == "path"|"artifact"`, non-HTTPS/relative/SSH `dist.url` and `source.url`,
/// and `notification-url` (`packagist.org` / `repo.packagist.org` -> `VerifiedPublic`, corporate
/// `https://` -> `NonPublicLocalOrPrivate` with `registry_url`). Entries lacking
/// `notification-url` without private signals stay `UnknownOrigin` so GitHub zipballs served via
/// Packagist work without blindly allowlisting `api.github.com`.
pub(crate) fn classify_composer_package_origin(
    obj: &Map<String, Value>,
) -> (OsvQueryEligibility, Option<String>) {
    if has_non_public_composer_dist(obj) || has_non_public_composer_source(obj) {
        return (OsvQueryEligibility::NonPublicLocalOrPrivate, None);
    }
    match obj.get("notification-url") {
        Some(Value::String(raw_url)) => {
            let trimmed = raw_url.trim();
            if is_canonical_packagist_url(trimmed) {
                (OsvQueryEligibility::VerifiedPublic, None)
            } else if parse_https_url_host_port_path(trimmed).is_some() {
                (
                    OsvQueryEligibility::NonPublicLocalOrPrivate,
                    Some(trimmed.to_string()),
                )
            } else {
                (OsvQueryEligibility::NonPublicLocalOrPrivate, None)
            }
        }
        Some(Value::Null) | None => (OsvQueryEligibility::UnknownOrigin, None),
        Some(_) => (OsvQueryEligibility::NonPublicLocalOrPrivate, None),
    }
}

/// Returns `true` when `ver` ends with `-SNAPSHOT` (ASCII case-insensitive).
pub(crate) fn is_maven_snapshot_version(ver: &str) -> bool {
    let trimmed = ver.trim();
    let suffix = "-SNAPSHOT";
    trimmed
        .len()
        .checked_sub(suffix.len())
        .and_then(|start| trimmed.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

/// Classifies a Maven (`pom.xml`) or Gradle (`build.gradle(.kts)`) dependency coordinate.
///
/// Marks `<scope>system</scope>`, `<systemPath>`, missing/empty `<groupId>`, unresolved `${...}`
/// or mid-string `$` interpolation, and `*-SNAPSHOT` versions as `NonPublicLocalOrPrivate`.
pub(crate) fn classify_maven_gradle_origin(
    group: Option<&str>,
    artifact: &str,
    version: &str,
    scope: Option<&str>,
    has_system_path: bool,
) -> OsvQueryEligibility {
    let art = artifact.trim();
    let ver = version.trim();
    let bad_scope = scope.is_some_and(|s| s.trim().eq_ignore_ascii_case("system"));
    let bad_group = group.is_none_or(|g| {
        let t = g.trim();
        t.is_empty() || t.contains('$')
    });
    if has_system_path
        || bad_scope
        || bad_group
        || art.is_empty()
        || art.contains('$')
        || ver.is_empty()
        || ver.contains('$')
        || is_maven_snapshot_version(ver)
    {
        OsvQueryEligibility::NonPublicLocalOrPrivate
    } else {
        OsvQueryEligibility::UnknownOrigin
    }
}

/// Returns `true` when a `go.mod` `replace` target refers to a local filesystem path (`.`, `..`,
/// `./`, `../`, leading `/`, backslash `\`, or Windows drive letter prefix such as `C:`/`D:\`).
pub(crate) fn is_local_go_replace(target: &str) -> bool {
    let bytes = target.as_bytes();
    let is_windows_drive =
        bytes.first().is_some_and(u8::is_ascii_alphabetic) && bytes.get(1) == Some(&b':');
    target == "."
        || target == ".."
        || target.starts_with("./")
        || target.starts_with("../")
        || target.starts_with('/')
        || target.contains('\\')
        || is_windows_drive
}

fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
    let is_benchmark = octets[0] == 198 && (18..=19).contains(&octets[1]);
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || is_cgnat
        || is_benchmark
}

fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    let is_ula = (segs[0] & 0xFE00) == 0xFC00;
    let is_link_local = (segs[0] & 0xFFC0) == 0xFE80;
    let is_doc = segs[0] == 0x2001 && segs[1] == 0x0DB8;
    let mapped_non_public = ip.to_ipv4_mapped().is_some_and(is_non_public_ipv4);
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_ula
        || is_link_local
        || is_doc
        || mapped_non_public
}

/// Classifies a Go module path by host without forge-allowlisting public-looking vanity domains.
///
/// Marks dotless hosts, RFC 1918/loopback/link-local/CGNAT/ULA/documentation IPs, and reserved or
/// private TLDs (`.local`, `.internal`, `.localhost`, `.lan`, `.home.arpa`, `.corp`, `.invalid`,
/// `.test`, `.example`) as `NonPublicLocalOrPrivate`; everything else remains `UnknownOrigin`.
pub(crate) fn classify_go_module_origin(mod_path: &str) -> OsvQueryEligibility {
    let first_seg = mod_path.trim().split('/').next().unwrap_or("");
    if let Some(after_open) = first_seg.strip_prefix('[') {
        let Some((literal, _rest)) = after_open.split_once(']') else {
            return OsvQueryEligibility::NonPublicLocalOrPrivate;
        };
        return match literal.parse::<Ipv6Addr>() {
            Ok(ip) if !is_non_public_ipv6(ip) => OsvQueryEligibility::UnknownOrigin,
            _ => OsvQueryEligibility::NonPublicLocalOrPrivate,
        };
    }
    let host_no_port = first_seg
        .split_once(':')
        .map_or(first_seg, |(host, _)| host);
    let host = host_no_port.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.starts_with('.') || host.contains("..") || !host.contains('.') {
        return OsvQueryEligibility::NonPublicLocalOrPrivate;
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return if is_non_public_ipv4(ip) {
            OsvQueryEligibility::NonPublicLocalOrPrivate
        } else {
            OsvQueryEligibility::UnknownOrigin
        };
    }
    if PRIVATE_GO_TLDS
        .iter()
        .any(|tld| host == *tld || host.strip_suffix(tld).is_some_and(|p| p.ends_with('.')))
    {
        return OsvQueryEligibility::NonPublicLocalOrPrivate;
    }
    OsvQueryEligibility::UnknownOrigin
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn cargo_classifier_handles_case_insensitivity_and_rejects_spoofs() {
        for ok in [
            "registry+https://github.com/rust-lang/crates.io-index",
            "REGISTRY+HTTPS://GITHUB.COM:443/rust-lang/crates.io-index/",
            "sparse+https://index.crates.io/",
            "SPARSE+HTTPS://INDEX.CRATES.IO:443",
        ] {
            assert_eq!(
                classify_cargo_source(Some(ok)),
                (OsvQueryEligibility::VerifiedPublic, None),
                "expected VerifiedPublic for `{ok}`"
            );
        }
        assert_eq!(
            classify_cargo_source(None),
            (OsvQueryEligibility::NonPublicLocalOrPrivate, None)
        );
        for non_pub_no_url in [
            "git+https://git.corp.example/acme/lib.git#deadbeef",
            "registry+http://github.com/rust-lang/crates.io-index",
            "registry+https://user:pass@github.com/rust-lang/crates.io-index",
            "unknown+https://cargo.corp.example/index",
        ] {
            assert_eq!(
                classify_cargo_source(Some(non_pub_no_url)),
                (OsvQueryEligibility::NonPublicLocalOrPrivate, None),
                "expected None url for `{non_pub_no_url}`"
            );
        }
        for with_url in [
            (
                "registry+https://github.com/rust-lang/crates.io-index?q=1",
                "https://github.com/rust-lang/crates.io-index?q=1",
            ),
            (
                "sparse+https://index.crates.io/#frag",
                "https://index.crates.io/#frag",
            ),
            (
                "sparse+https://index.crates.io:8443/",
                "https://index.crates.io:8443/",
            ),
            (
                "registry+https://github.com/rust-lang/other-index",
                "https://github.com/rust-lang/other-index",
            ),
            (
                "sparse+https://index.crates.io/sub",
                "https://index.crates.io/sub",
            ),
            (
                "sparse+https://cargo.corp.example/index",
                "https://cargo.corp.example/index",
            ),
        ] {
            assert_eq!(
                classify_cargo_source(Some(with_url.0)),
                (
                    OsvQueryEligibility::NonPublicLocalOrPrivate,
                    Some(with_url.1.to_string())
                )
            );
        }
    }

    #[test]
    fn gemfile_classifier_requires_all_remotes_public_or_allowlisted() {
        let s = |v: &str| v.to_string();
        assert_eq!(
            classify_gemfile_remotes(true, &[s("https://rubygems.org/")]),
            (OsvQueryEligibility::VerifiedPublic, None, Vec::new())
        );
        assert_eq!(
            classify_gemfile_remotes(true, &[s("https://INDEX.RUBYGEMS.ORG:443/")]),
            (OsvQueryEligibility::VerifiedPublic, None, Vec::new())
        );
        assert_eq!(
            classify_gemfile_remotes(false, &[s("https://rubygems.org/")]),
            (
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                None,
                Vec::new()
            )
        );
        assert_eq!(
            classify_gemfile_remotes(true, &[]),
            (
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                None,
                Vec::new()
            )
        );
        assert_eq!(
            classify_gemfile_remotes(true, &[s("https://rubygems.org/?q=1")]),
            (
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                Some("https://rubygems.org/?q=1".to_string()),
                Vec::new()
            )
        );
        assert_eq!(
            classify_gemfile_remotes(
                true,
                &[
                    s("https://rubygems.org/"),
                    s("https://gem-a.corp.example/"),
                    s("https://gem-a.corp.example/"),
                    s("https://gem-b.corp.example/"),
                ]
            ),
            (
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                Some("https://gem-a.corp.example/".to_string()),
                vec!["https://gem-b.corp.example/".to_string()]
            )
        );
        assert_eq!(
            classify_gemfile_remotes(
                true,
                &[
                    s("https://gem-a.corp.example/"),
                    s("http://insecure.corp.example/")
                ]
            ),
            (
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                None,
                Vec::new()
            )
        );
        let exact: Vec<String> = (0..MAX_GEM_REMOTES_PER_BLOCK)
            .map(|_| s("https://rubygems.org/"))
            .collect();
        assert_eq!(
            classify_gemfile_remotes(true, &exact).0,
            OsvQueryEligibility::VerifiedPublic
        );
        let mut over = exact;
        over.push(s("https://rubygems.org/"));
        assert_eq!(
            classify_gemfile_remotes(true, &over),
            (
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                None,
                Vec::new()
            )
        );
    }

    #[test]
    fn composer_classifier_distinguishes_packagist_zipballs_from_private_vcs_and_path() {
        let obj = |v: Value| v.as_object().cloned().unwrap_or_default();
        assert_eq!(
            classify_composer_package_origin(&obj(json!({
                "notification-url": "https://packagist.org/downloads/",
                "dist": { "type": "zip", "url": "https://api.github.com/repos/v/p/zipball/1" }
            }))),
            (OsvQueryEligibility::VerifiedPublic, None)
        );
        assert_eq!(
            classify_composer_package_origin(&obj(json!({
                "notification-url": "https://REPO.PACKAGIST.ORG:443/downloads/"
            }))),
            (OsvQueryEligibility::VerifiedPublic, None)
        );
        assert_eq!(
            classify_composer_package_origin(&obj(json!({
                "dist": { "type": "zip", "url": "https://api.github.com/repos/v/p/zipball/1" }
            }))),
            (OsvQueryEligibility::UnknownOrigin, None)
        );
        assert_eq!(
            classify_composer_package_origin(&obj(json!({ "notification-url": null }))),
            (OsvQueryEligibility::UnknownOrigin, None)
        );
        assert_eq!(
            classify_composer_package_origin(&obj(json!({
                "notification-url": "https://artifactory.corp.example/php/notify"
            }))),
            (
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                Some("https://artifactory.corp.example/php/notify".to_string())
            )
        );
        for non_pub in [
            json!({ "dist": { "type": "PATH", "url": "https://example.com/a.zip" } }),
            json!({ "dist": { "type": "Artifact", "url": "https://example.com/a.zip" } }),
            json!({ "dist": { "type": "zip", "url": "../local.zip" } }),
            json!({ "dist": { "type": "zip", "url": 42 } }),
            json!({ "source": { "type": "path", "url": "https://example.com/a.git" } }),
            json!({ "source": { "type": "git", "url": "git@github.com:acme/priv.git" } }),
            json!({ "source": { "type": "git", "url": "ssh://git.corp.example/repo.git" } }),
            json!({ "notification-url": "http://packagist.org/downloads/" }),
            json!({ "notification-url": 123 }),
        ] {
            assert_eq!(
                classify_composer_package_origin(&obj(non_pub.clone())),
                (OsvQueryEligibility::NonPublicLocalOrPrivate, None),
                "expected NonPublicLocalOrPrivate for `{non_pub}`"
            );
        }
    }

    #[test]
    fn maven_classifier_covers_snapshots_placeholders_and_system_scope() {
        assert_eq!(
            classify_maven_gradle_origin(Some("org.apache"), "core", "1.0.0", None, false),
            OsvQueryEligibility::UnknownOrigin
        );
        assert_eq!(
            classify_maven_gradle_origin(
                Some("org.apache"),
                "core",
                "1.0.0",
                Some("compile"),
                false
            ),
            OsvQueryEligibility::UnknownOrigin
        );
        assert!(is_maven_snapshot_version("1.0-snapshot"));
        assert!(!is_maven_snapshot_version("1.0-SNAP"));
        for bad in [
            (None, "core", "1.0.0", None, false),
            (Some(" "), "core", "1.0.0", None, false),
            (Some("com.${org}"), "core", "1.0.0", None, false),
            (Some("com.acme"), "", "1.0.0", None, false),
            (Some("com.acme"), "art-$x", "1.0.0", None, false),
            (Some("com.acme"), "core", "", None, false),
            (Some("com.acme"), "core", "${project.version}", None, false),
            (Some("com.acme"), "core", "1.0.$rev", None, false),
            (Some("com.acme"), "core", "1.0.0-SNAPSHOT", None, false),
            (Some("com.acme"), "core", "1.0.0", Some("System"), false),
            (Some("com.acme"), "core", "1.0.0", None, true),
        ] {
            assert_eq!(
                classify_maven_gradle_origin(bad.0, bad.1, bad.2, bad.3, bad.4),
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                "expected NonPublicLocalOrPrivate for `{bad:?}`"
            );
        }
    }

    #[test]
    fn go_classifier_covers_replaces_ips_and_tlds() {
        for local in [
            ".", "..", "./a", "../a", "/abs", "a\\b", "C:/mod", "D:\\mod",
        ] {
            assert!(is_local_go_replace(local), "expected local: `{local}`");
        }
        assert!(!is_local_go_replace("github.com/org/mod"));
        assert!(!is_local_go_replace("1:mod"));

        for priv_mod in [
            "localmod",
            "localhost/app",
            ".hidden/app",
            "a..b/app",
            "10.0.0.1/svc",
            "172.16.0.1/svc",
            "192.168.1.1/svc",
            "127.0.0.1:8080/svc",
            "169.254.1.1/svc",
            "0.0.0.0/svc",
            "255.255.255.255/svc",
            "224.0.0.1/svc",
            "192.0.2.1/svc",
            "100.64.0.1/svc",
            "100.127.255.254/svc",
            "198.18.0.1/svc",
            "198.19.255.254/svc",
            "[::1]/svc",
            "[::]/svc",
            "[ff02::1]/svc",
            "[fd00::1]:8443/svc",
            "[fe80::1]/svc",
            "[2001:db8::1]/svc",
            "[::ffff:10.0.0.1]/svc",
            "[bad/svc",
            "svc.local/app",
            "svc.internal./app",
            "svc.localhost/app",
            "svc.lan/app",
            "svc.home.arpa/app",
            "svc.corp/app",
            "svc.invalid/app",
            "svc.test/app",
            "svc.example/app",
            "local/app",
            "[2001:0db8::1]/pkg",
            "2001:bad",
        ] {
            assert_eq!(
                classify_go_module_origin(priv_mod),
                OsvQueryEligibility::NonPublicLocalOrPrivate,
                "expected NonPublicLocalOrPrivate for `{priv_mod}`"
            );
        }
        for pub_mod in [
            "github.com/acme/svc",
            "100.63.255.255/pkg",
            "100.128.0.1/pkg",
            "198.17.0.1/pkg",
            "198.20.0.1/pkg",
            "[2606:4700::1]/pkg",
            "[2001:0db9::1]/pkg",
            "myhome.arpa/pkg",
        ] {
            assert_eq!(
                classify_go_module_origin(pub_mod),
                OsvQueryEligibility::UnknownOrigin,
                "expected UnknownOrigin for `{pub_mod}`"
            );
        }
    }

    mod prop_tests {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            #[test]
            fn prop_spoofed_cargo_and_rubygems_urls_never_verify_public(
                suffix in "[a-z0-9-]{1,10}",
                scheme in prop::sample::select(vec!["http://", "https://user@", "git+https://"]),
            ) {
                let cargo = format!("registry+{scheme}github.com.{suffix}/rust-lang/crates.io-index");
                prop_assert_ne!(classify_cargo_source(Some(&cargo)).0, OsvQueryEligibility::VerifiedPublic);
                let gem = format!("{scheme}rubygems.org.{suffix}/");
                prop_assert_ne!(classify_gemfile_remotes(true, &[gem]).0, OsvQueryEligibility::VerifiedPublic);
            }

            #[test]
            fn prop_go_private_tlds_always_classify_non_public(
                label in "[a-z][a-z0-9-]{1,10}",
                tld in prop::sample::select(vec!["local", "internal", "localhost", "lan", "home.arpa", "corp", "invalid", "test", "example"]),
            ) {
                let mod_path = format!("{label}.{tld}/pkg");
                prop_assert_eq!(
                    classify_go_module_origin(&mod_path),
                    OsvQueryEligibility::NonPublicLocalOrPrivate
                );
            }

            #[test]
            fn prop_maven_snapshot_and_placeholder_always_non_public(
                ver in "[0-9]+\\.[0-9]+",
                kind in 0u8..3u8,
            ) {
                let v = match kind {
                    0 => format!("{ver}-SNAPSHOT"),
                    1 => format!("{ver}-snapshot"),
                    _ => format!("{ver}.$rev"),
                };
                prop_assert_eq!(
                    classify_maven_gradle_origin(Some("org.apache"), "art", &v, None, false),
                    OsvQueryEligibility::NonPublicLocalOrPrivate
                );
            }

            #[test]
            fn prop_origin_classifiers_never_panic(raw in ".*") {
                let _ = classify_cargo_source(Some(&raw));
                let _ = classify_gemfile_remotes(true, std::slice::from_ref(&raw));
                let _ = classify_maven_gradle_origin(Some(&raw), &raw, &raw, Some(&raw), false);
                let _ = is_local_go_replace(&raw);
                let _ = classify_go_module_origin(&raw);
            }
        }
    }
}
