// SPDX-License-Identifier: Apache-2.0

//! Package URL (`pkg:` `PURL`) builder, parser, and ecosystem-aware matcher with qualifier support.

use std::fmt::Write as _;

use crate::sanitize::is_bidi_override;

/// Parsed `pkg:` Package URL (`PURL`) coordinates preserving type, namespace, name, version,
/// and sorted lowercase qualifiers (`?k=v`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParsedPurl {
    pub purl_type: String,
    pub namespace: Option<String>,
    pub name: String,
    pub version: Option<String>,
    pub qualifiers: Vec<(String, String)>,
}

fn collapse_pep503_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_sep = false;
    for c in raw.trim().chars() {
        if matches!(c, '-' | '_' | '.') {
            if !prev_sep {
                out.push('-');
                prev_sep = true;
            }
        } else {
            out.push(c.to_ascii_lowercase());
            prev_sep = false;
        }
    }
    out
}

fn normalize_ecosystem_pkg_name(purl_type: &str, name: &str) -> String {
    let trimmed = name.trim();
    match purl_type {
        "pypi" => collapse_pep503_name(trimmed),
        "cargo" => trimmed
            .chars()
            .map(|c| {
                if c == '_' {
                    '-'
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect(),
        _ => trimmed.to_ascii_lowercase(),
    }
}

impl ParsedPurl {
    /// Constructs a [`ParsedPurl`] with empty qualifiers.
    #[must_use]
    pub const fn new(
        purl_type: String,
        namespace: Option<String>,
        name: String,
        version: Option<String>,
    ) -> Self {
        Self {
            purl_type,
            namespace,
            name,
            version,
            qualifiers: Vec::new(),
        }
    }

    /// Returns `true` when `self` (rule coordinate) matches `candidate` (finding/component coordinate).
    ///
    /// Type, namespace presence/value, and normalized package name must match exactly; if `self.version`
    /// is `None`, any candidate version matches. When `self.qualifiers` is non-empty, every `(k, v)`
    /// pair in `self` must match an entry in `candidate.qualifiers` case-insensitively.
    #[must_use]
    pub fn matches(&self, candidate: &Self) -> bool {
        if self.purl_type != candidate.purl_type {
            return false;
        }
        let ns_matches = match (&self.namespace, &candidate.namespace) {
            (None, None) => true,
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        };
        if !ns_matches {
            return false;
        }
        if normalize_ecosystem_pkg_name(&self.purl_type, &self.name)
            != normalize_ecosystem_pkg_name(&candidate.purl_type, &candidate.name)
        {
            return false;
        }
        if let Some(expected_ver) = &self.version {
            let Some(actual_ver) = &candidate.version else {
                return false;
            };
            let clean_actual = actual_ver.trim_start_matches(['v', 'V']);
            let clean_exp = expected_ver.trim_start_matches(['v', 'V']);
            if actual_ver != expected_ver && clean_actual != clean_exp {
                return false;
            }
        }
        if !self.qualifiers.is_empty() {
            for (k, v) in &self.qualifiers {
                let found = candidate
                    .qualifiers
                    .iter()
                    .any(|(ck, cv)| ck.eq_ignore_ascii_case(k) && cv.eq_ignore_ascii_case(v));
                if !found {
                    return false;
                }
            }
        }
        true
    }
}

pub(crate) fn clean_untrusted_token(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|&c| !c.is_control() && !is_bidi_override(c))
        .collect()
}

fn purl_percent_encode(raw: &str, preserve_slash: bool) -> String {
    let cleaned = clean_untrusted_token(raw);
    let mut out = String::with_capacity(cleaned.len());
    for byte in cleaned.bytes() {
        let keep = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~')
            || (preserve_slash && byte == b'/');
        if keep {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn normalize_pypi_purl_name(raw: &str) -> String {
    collapse_pep503_name(&clean_untrusted_token(raw))
}

fn clean_composer_version(raw: &str) -> String {
    let cleaned = clean_untrusted_token(raw);
    match cleaned.strip_prefix(['v', 'V']) {
        Some(rest) if rest.chars().next().is_some_and(|c| c.is_ascii_digit()) => rest.to_string(),
        _ => cleaned,
    }
}

/// Constructs `(group, normalized_component_name, purl)` for a parsed workspace dependency.
///
/// # Examples
///
/// ```
/// use uirapia_core::{build_purl, parse_purl};
///
/// let (group, name, purl) = build_purl("cargo", "serde", None, "1.0.210", "Cargo.lock");
/// assert_eq!(group, None);
/// assert_eq!(name, "serde");
/// assert_eq!(purl, "pkg:cargo/serde@1.0.210");
/// let parsed = parse_purl(&purl);
/// assert_eq!(parsed.as_ref().map(|p| p.version.as_deref()), Some(Some("1.0.210")));
/// ```
#[must_use]
pub fn build_purl(
    ecosystem: &str,
    name: &str,
    osv_package: Option<&str>,
    version: &str,
    manifest_path: &str,
) -> (Option<String>, String, String) {
    let clean_name = clean_untrusted_token(name);
    let clean_ver = clean_untrusted_token(version);
    let enc_ver = purl_percent_encode(&clean_ver, false);

    match ecosystem.trim().to_ascii_lowercase().as_str() {
        "cargo" => {
            let enc = purl_percent_encode(&clean_name, false);
            (None, clean_name, format!("pkg:cargo/{enc}@{enc_ver}"))
        }
        "pypi" => {
            let norm = normalize_pypi_purl_name(&clean_name);
            let enc = purl_percent_encode(&norm, false);
            (None, clean_name, format!("pkg:pypi/{enc}@{enc_ver}"))
        }
        "npm" => build_npm_purl(&clean_name, &enc_ver),
        "go" => build_go_purl(&clean_name, osv_package, &enc_ver),
        "maven" => build_maven_purl(&clean_name, osv_package, &enc_ver),
        "packagist" => build_packagist_purl(&clean_name, &clean_ver),
        "rubygems" => {
            let enc = purl_percent_encode(&clean_name, false);
            (None, clean_name, format!("pkg:gem/{enc}@{enc_ver}"))
        }
        "apk" => build_os_purl("apk", "alpine", &clean_name, osv_package, &enc_ver),
        "deb" => build_os_purl("deb", "debian", &clean_name, osv_package, &enc_ver),
        "cpp" => {
            let enc = purl_percent_encode(&clean_name, false);
            if manifest_path
                .to_ascii_lowercase()
                .ends_with("conanfile.txt")
            {
                (None, clean_name, format!("pkg:conan/{enc}@{enc_ver}"))
            } else {
                (
                    Some("vcpkg".to_string()),
                    clean_name,
                    format!("pkg:generic/vcpkg/{enc}@{enc_ver}"),
                )
            }
        }
        other => {
            let ns = purl_percent_encode(other, false);
            let enc = purl_percent_encode(&clean_name, false);
            (
                None,
                clean_name,
                format!("pkg:generic/{ns}/{enc}@{enc_ver}"),
            )
        }
    }
}

fn build_os_purl(
    purl_type: &str,
    default_distro: &str,
    clean_name: &str,
    osv_package: Option<&str>,
    enc_ver: &str,
) -> (Option<String>, String, String) {
    let distro = clean_untrusted_token(osv_package.unwrap_or(default_distro)).to_ascii_lowercase();
    let distro = if distro.is_empty() {
        default_distro.to_string()
    } else {
        distro
    };
    let enc_distro = purl_percent_encode(&distro, false);
    let enc_name = purl_percent_encode(clean_name, false);
    (
        Some(distro),
        clean_name.to_string(),
        format!("pkg:{purl_type}/{enc_distro}/{enc_name}@{enc_ver}"),
    )
}

fn build_npm_purl(clean_name: &str, enc_ver: &str) -> (Option<String>, String, String) {
    if let Some((scope, pkg)) = clean_name.split_once('/')
        && let Some(scope_ident) = scope.strip_prefix('@')
    {
        let enc_scope = purl_percent_encode(scope_ident, false);
        let enc_pkg = purl_percent_encode(pkg, false);
        return (
            Some(scope.to_string()),
            pkg.to_string(),
            format!("pkg:npm/%40{enc_scope}/{enc_pkg}@{enc_ver}"),
        );
    }
    let enc = purl_percent_encode(clean_name, false);
    (
        None,
        clean_name.to_string(),
        format!("pkg:npm/{enc}@{enc_ver}"),
    )
}

fn build_go_purl(
    clean_name: &str,
    osv_package: Option<&str>,
    enc_ver: &str,
) -> (Option<String>, String, String) {
    let mod_path = osv_package
        .map(clean_untrusted_token)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| clean_name.to_string());
    let (group, comp_name) = match mod_path.rsplit_once('/') {
        Some((ns, pkg)) => (Some(ns.to_string()), pkg.to_string()),
        None => (None, mod_path.clone()),
    };
    let enc_mod = purl_percent_encode(&mod_path, true);
    (group, comp_name, format!("pkg:golang/{enc_mod}@{enc_ver}"))
}

fn build_maven_purl(
    clean_name: &str,
    osv_package: Option<&str>,
    enc_ver: &str,
) -> (Option<String>, String, String) {
    if let Some(coord) = osv_package.map(clean_untrusted_token)
        && let Some((grp, art)) = coord.split_once(':')
    {
        let enc_grp = purl_percent_encode(grp, false);
        let enc_art = purl_percent_encode(art, false);
        return (
            Some(grp.to_string()),
            art.to_string(),
            format!("pkg:maven/{enc_grp}/{enc_art}@{enc_ver}"),
        );
    }
    let enc = purl_percent_encode(clean_name, false);
    (
        None,
        clean_name.to_string(),
        format!("pkg:maven/{enc}@{enc_ver}"),
    )
}

fn build_packagist_purl(clean_name: &str, clean_ver: &str) -> (Option<String>, String, String) {
    let ver = purl_percent_encode(&clean_composer_version(clean_ver), false);
    if let Some((vendor, pkg)) = clean_name.split_once('/') {
        let enc_v = purl_percent_encode(vendor, false);
        let enc_p = purl_percent_encode(pkg, false);
        return (
            Some(vendor.to_string()),
            pkg.to_string(),
            format!("pkg:composer/{enc_v}/{enc_p}@{ver}"),
        );
    }
    let enc = purl_percent_encode(clean_name, false);
    (
        None,
        clean_name.to_string(),
        format!("pkg:composer/{enc}@{ver}"),
    )
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn purl_percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while let Some(&b) = bytes.get(idx) {
        if b == b'%'
            && let (Some(&hi), Some(&lo)) = (bytes.get(idx + 1), bytes.get(idx + 2))
            && let (Some(h), Some(l)) = (hex_nibble(hi), hex_nibble(lo))
        {
            decoded.push((h << 4) | l);
            idx += 3;
            continue;
        }
        decoded.push(b);
        idx += 1;
    }
    let utf8 = String::from_utf8_lossy(&decoded);
    clean_untrusted_token(&utf8)
}

fn parse_purl_qualifiers(raw_query: &str) -> Vec<(String, String)> {
    let mut quals = Vec::new();
    for pair in raw_query.split('&') {
        let Some((raw_k, raw_v)) = pair.split_once('=') else {
            continue;
        };
        let key = clean_untrusted_token(raw_k).to_ascii_lowercase();
        let val = purl_percent_decode(raw_v);
        if !key.is_empty() && !val.is_empty() {
            quals.push((key, val));
        }
    }
    quals.sort();
    quals
}

/// Parses a `pkg:` Package URL into structured [`ParsedPurl`] coordinates.
///
/// Returns `None` for non-`pkg:` strings or malformed PURLs missing a type or package name.
pub fn parse_purl(raw: &str) -> Option<ParsedPurl> {
    let trimmed = raw.trim();
    if !trimmed.get(..4)?.eq_ignore_ascii_case("pkg:") {
        return None;
    }
    let body = trimmed.get(4..)?;
    let without_subpath = body.split('#').next().unwrap_or(body);
    let (without_qual, qualifiers) = match without_subpath.split_once('?') {
        Some((prefix, query)) => (prefix, parse_purl_qualifiers(query)),
        None => (without_subpath, Vec::new()),
    };
    let without_leading = without_qual.trim_start_matches('/');
    let (raw_type, raw_rest) = without_leading.split_once('/')?;
    let purl_type = clean_untrusted_token(raw_type).to_ascii_lowercase();
    if purl_type.is_empty() {
        return None;
    }

    let (path_part, version) = match raw_rest.rsplit_once('@') {
        Some((prefix, rhs)) if !rhs.contains('/') => {
            let decoded_ver = purl_percent_decode(rhs);
            if decoded_ver.is_empty() {
                return None;
            }
            (prefix, Some(decoded_ver))
        }
        _ => (raw_rest, None),
    };

    let mut segments: Vec<String> = path_part
        .trim_matches('/')
        .split('/')
        .map(purl_percent_decode)
        .filter(|s| !s.is_empty())
        .collect();
    let name = segments.pop()?;
    let namespace = (!segments.is_empty()).then(|| segments.join("/"));

    Some(ParsedPurl {
        purl_type,
        namespace,
        name,
        version,
        qualifiers,
    })
}

/// Parsed concrete `CPE 2.3` software/OS coordinates extracted from vendor `CSAF 2.0` feeds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ParsedCpe {
    pub part: String,
    pub vendor: String,
    pub product: String,
    pub version: String,
}

/// Parses a concrete `CPE 2.3` formatted string (`cpe:2.3:<part>:<vendor>:<product>:<version>...`).
///
/// Fails closed (`None`) for non-`2.3` strings, parts outside `a`/`o`, malformed escapes, wrong
/// field counts, or wildcard/NA (`*` / `-`) `vendor`, `product`, or `version` fields.
///
/// # Examples
///
/// ```
/// use uirapia_core::parse_cpe23;
///
/// let cpe = parse_cpe23("cpe:2.3:a:debian:openssl:3.0.13-1~deb12u1:*:*:*:*:*:*:*");
/// assert_eq!(cpe.as_ref().map(|c| c.vendor.as_str()), Some("debian"));
/// assert_eq!(cpe.as_ref().map(|c| c.product.as_str()), Some("openssl"));
/// assert_eq!(parse_cpe23("cpe:2.3:a:debian:openssl:*:*:*:*:*:*:*:*"), None);
/// ```
#[must_use]
pub fn parse_cpe23(raw: &str) -> Option<ParsedCpe> {
    let trimmed = raw.trim();
    let mut parts = Vec::with_capacity(13);
    let mut current = String::new();
    let mut escaped = false;
    for ch in trimmed.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ':' {
            parts.push(current);
            current = String::new();
        } else {
            current.push(ch);
        }
    }
    if escaped {
        return None;
    }
    parts.push(current);
    if !(6..=13).contains(&parts.len()) {
        return None;
    }
    if !parts.first()?.eq_ignore_ascii_case("cpe") || parts.get(1)?.as_str() != "2.3" {
        return None;
    }
    let part = clean_untrusted_token(parts.get(2)?).to_ascii_lowercase();
    if part != "a" && part != "o" {
        return None;
    }
    let vendor = clean_untrusted_token(parts.get(3)?).to_ascii_lowercase();
    let product = clean_untrusted_token(parts.get(4)?).to_ascii_lowercase();
    let version = clean_untrusted_token(parts.get(5)?).to_ascii_lowercase();
    for field in [&vendor, &product, &version] {
        if field.is_empty() || field == "*" || field == "-" {
            return None;
        }
    }
    Some(ParsedCpe {
        part,
        vendor,
        product,
        version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purl_builders_handle_all_ecosystems() {
        let (_, _, cargo_purl) = build_purl("cargo", "openssl", None, "0.10.50", "Cargo.lock");
        assert_eq!(cargo_purl, "pkg:cargo/openssl@0.10.50");

        let (npm_grp, npm_name, npm_purl) =
            build_purl("npm", "@grpc/grpc-js", None, "1.14.0", "package-lock.json");
        assert_eq!(npm_grp.as_deref(), Some("@grpc"));
        assert_eq!(npm_name, "grpc-js");
        assert_eq!(npm_purl, "pkg:npm/%40grpc/grpc-js@1.14.0");

        let (_, _, pypi_purl) =
            build_purl("pypi", "Py_YAML.Core", None, "5.3.1", "requirements.txt");
        assert_eq!(pypi_purl, "pkg:pypi/py-yaml-core@5.3.1");

        let (go_grp, go_name, go_purl) = build_purl(
            "go",
            "gin",
            Some("github.com/gin-gonic/gin"),
            "v1.9.1",
            "go.mod",
        );
        assert_eq!(go_grp.as_deref(), Some("github.com/gin-gonic"));
        assert_eq!(go_name, "gin");
        assert_eq!(go_purl, "pkg:golang/github.com/gin-gonic/gin@v1.9.1");

        let (mvn_grp, mvn_name, mvn_purl) = build_purl(
            "maven",
            "log4j-core",
            Some("org.apache.logging.log4j:log4j-core"),
            "2.14.1",
            "pom.xml",
        );
        assert_eq!(mvn_grp.as_deref(), Some("org.apache.logging.log4j"));
        assert_eq!(mvn_name, "log4j-core");
        assert_eq!(
            mvn_purl,
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
        );

        let (_, _, php_purl) = build_purl(
            "packagist",
            "guzzlehttp/guzzle",
            None,
            "v7.4.1",
            "composer.lock",
        );
        assert_eq!(php_purl, "pkg:composer/guzzlehttp/guzzle@7.4.1");

        let (apk_grp, apk_name, apk_purl) = build_purl(
            "apk",
            "busybox",
            Some("alpine"),
            "1.36.1-r29",
            "lib/apk/db/installed",
        );
        assert_eq!(apk_grp.as_deref(), Some("alpine"));
        assert_eq!(apk_name, "busybox");
        assert_eq!(apk_purl, "pkg:apk/alpine/busybox@1.36.1-r29");

        let (deb_grp, deb_name, deb_purl) = build_purl(
            "deb",
            "openssl",
            Some("debian"),
            "3.0.13-1~deb12u1",
            "var/lib/dpkg/status",
        );
        assert_eq!(deb_grp.as_deref(), Some("debian"));
        assert_eq!(deb_name, "openssl");
        assert_eq!(deb_purl, "pkg:deb/debian/openssl@3.0.13-1~deb12u1");
    }

    #[test]
    fn parse_purl_preserves_scoped_qualifiers_and_rejects_malformed_inputs() {
        assert_eq!(
            parse_purl("pkg:npm/%40scope/pkg"),
            Some(ParsedPurl::new(
                "npm".to_string(),
                Some("@scope".to_string()),
                "pkg".to_string(),
                None,
            ))
        );
        let with_qual = parse_purl("pkg:deb/debian/openssl@3.0.13?DISTRO=bookworm&arch=amd64");
        assert_eq!(
            with_qual.as_ref().map(|p| p.qualifiers.clone()),
            Some(vec![
                ("arch".to_string(), "amd64".to_string()),
                ("distro".to_string(), "bookworm".to_string()),
            ])
        );
        let rule_arch = parse_purl("pkg:deb/debian/openssl@3.0.13?arch=amd64");
        let rule_arm = parse_purl("pkg:deb/debian/openssl@3.0.13?arch=arm64");
        let no_qual = parse_purl("pkg:deb/debian/openssl@3.0.13");
        if let (Some(cand), Some(r_amd), Some(r_arm), Some(r_any)) =
            (with_qual, rule_arch, rule_arm, no_qual)
        {
            assert!(r_amd.matches(&cand));
            assert!(!r_arm.matches(&cand));
            assert!(r_any.matches(&cand));
            assert!(!r_amd.matches(&r_any));
        }

        assert_eq!(parse_purl("pkg:cargo/"), None);
        assert_eq!(parse_purl("pkg:"), None);
    }

    #[test]
    fn parse_purl_rejects_empty_trailing_version_and_collapses_pep503_runs() {
        assert_eq!(parse_purl("pkg:cargo/openssl@"), None);
        assert_eq!(parse_purl("pkg:cargo/openssl@   "), None);
        assert_eq!(parse_purl("pkg:cargo/openssl@?arch=amd64"), None);
        assert_eq!(parse_purl("pkg:npm/@scope/pkg@"), None);
        assert!(parse_purl("pkg:npm/@scope/pkg").is_some());

        let (_, _, pypi_purl) = build_purl(
            "pypi",
            "Py__YAML..Core---Ext",
            None,
            "5.3.1",
            "requirements.txt",
        );
        assert_eq!(pypi_purl, "pkg:pypi/py-yaml-core-ext@5.3.1");

        let variants = [
            "pkg:pypi/foo__bar@1.0.0",
            "pkg:pypi/foo..bar@1.0.0",
            "pkg:pypi/foo---bar@1.0.0",
            "pkg:pypi/foo-bar@1.0.0",
        ];
        for a in variants {
            for b in variants {
                let pa = parse_purl(a);
                let pb = parse_purl(b);
                assert!(pa.is_some() && pb.is_some(), "failed parsing {a} or {b}");
                if let (Some(lhs), Some(rhs)) = (pa, pb) {
                    assert!(lhs.matches(&rhs), "expected `{a}` to match `{b}`");
                }
            }
        }
    }

    #[test]
    fn parse_cpe23_handles_escapes_and_rejects_wildcards_hardware_and_malformed() {
        let deb = parse_cpe23("cpe:2.3:a:debian:openssl:3.0.13-1~deb12u1:*:*:*:*:*:*:*");
        assert_eq!(
            deb,
            Some(ParsedCpe {
                part: "a".to_string(),
                vendor: "debian".to_string(),
                product: "openssl".to_string(),
                version: "3.0.13-1~deb12u1".to_string(),
            })
        );
        let escaped = parse_cpe23(r"CPE:2.3:O:Red_Hat:enterprise\:linux:9\.2");
        assert_eq!(
            escaped,
            Some(ParsedCpe {
                part: "o".to_string(),
                vendor: "red_hat".to_string(),
                product: "enterprise:linux".to_string(),
                version: "9.2".to_string(),
            })
        );
        let bidi = parse_cpe23("cpe:2.3:a:alpine:\u{202E}busybox\x07:1.36.1-r29");
        assert_eq!(bidi.as_ref().map(|c| c.product.as_str()), Some("busybox"));

        for invalid in [
            "cpe:/a:debian:openssl:3.0",
            "cpe:2.2:a:debian:openssl:3.0",
            "cpe:2.3:h:vendor:hw:1.0",
            "cpe:2.3:a:debian:openssl",
            "cpe:2.3:a:debian:openssl:1.0:a:b:c:d:e:f:g:h:extra",
            "cpe:2.3:a:*:openssl:1.0",
            "cpe:2.3:a:debian:-:1.0",
            "cpe:2.3:a:debian:openssl:*",
            "cpe:2.3:a:debian:openssl:-",
            "cpe:2.3:a:debian:openssl:",
            r"cpe:2.3:a:debian:openssl:1.0\",
        ] {
            assert_eq!(parse_cpe23(invalid), None, "expected None for {invalid:?}");
        }
    }
}
