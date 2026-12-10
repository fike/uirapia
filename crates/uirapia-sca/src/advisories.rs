// SPDX-License-Identifier: Apache-2.0

//! Curated offline `OSV`/`EPSS`/`CISA` `KEV` advisory database, custom JSON loader,
//! and `SemVer` version comparison for `uirapia-sca`.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use uirapia_core::{CweId, Severity};

/// Security advisory entry matching vulnerable versions strictly below `fixed_version`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdvisoryEntry {
    pub package: String,
    #[serde(default)]
    pub ecosystem: Option<String>,
    pub fixed_version: String,
    pub cve: String,
    #[serde(default)]
    pub cwe: Option<CweId>,
    pub severity: Severity,
    pub epss: f64,
    pub kev: bool,
    #[serde(default)]
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedSemver {
    pub(crate) tuple: (u64, u64, u64),
    pub(crate) subpatch: u64,
    pub(crate) prerelease: Option<String>,
}

fn split_numeric_and_suffix(seg: &str) -> Option<(u64, Option<&str>)> {
    let digit_len = seg.bytes().take_while(u8::is_ascii_digit).count();
    if digit_len == 0 {
        return None;
    }
    let num = seg.get(..digit_len)?.parse::<u64>().ok()?;
    let rest = seg.get(digit_len..).filter(|s| !s.is_empty());
    Some((num, rest))
}

pub(crate) fn parse_semver(raw: &str) -> Option<ParsedSemver> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V', '=']);
    if trimmed.is_empty() {
        return None;
    }
    let without_build = trimmed.split(['+', '#']).next().unwrap_or(trimmed);
    let (core, hyphen_pre) = match without_build.split_once('-') {
        Some((c, pre)) => (c, (!pre.is_empty()).then(|| pre.to_ascii_lowercase())),
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let (minor, minor_suf) = match parts.next() {
        Some(seg) => split_numeric_and_suffix(seg)?,
        None => (0, None),
    };
    let (patch, patch_suf) = match parts.next() {
        Some(seg) => split_numeric_and_suffix(seg)?,
        None => (0, None),
    };
    let mut subpatch = 0u64;
    let mut saw_subpatch = false;
    let mut extra_pre: Option<String> = minor_suf
        .or(patch_suf)
        .filter(|s| !s.starts_with("post"))
        .map(str::to_ascii_lowercase);
    for extra in parts {
        if extra.eq_ignore_ascii_case("post") || extra.to_ascii_lowercase().starts_with("post") {
            continue;
        }
        if extra.bytes().all(|b| b.is_ascii_digit()) {
            if !saw_subpatch && let Ok(num) = extra.parse::<u64>() {
                subpatch = num;
                saw_subpatch = true;
            }
            continue;
        }
        extra_pre = Some(extra.to_ascii_lowercase());
    }
    Some(ParsedSemver {
        tuple: (major, minor, patch),
        subpatch,
        prerelease: hyphen_pre.or(extra_pre),
    })
}

/// Parses a `SemVer`-like version string into a numeric `(major, minor, patch)` tuple.
pub fn parse_semver_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    parse_semver(raw).map(|v| v.tuple)
}

/// Returns `true` when `installed` is strictly older than `fixed_version`.
pub fn is_version_vulnerable(installed: &str, fixed_version: &str) -> bool {
    let Some(inst) = parse_semver(installed) else {
        return false;
    };
    let Some(fixed) = parse_semver(fixed_version) else {
        return false;
    };
    if inst.tuple != fixed.tuple {
        return inst.tuple < fixed.tuple;
    }
    if inst.subpatch != fixed.subpatch {
        return inst.subpatch < fixed.subpatch;
    }
    match (&inst.prerelease, &fixed.prerelease) {
        (Some(_), None) => true,
        (Some(ip), Some(fp)) => ip < fp,
        _ => false,
    }
}

fn cwe(num: u32) -> Option<CweId> {
    CweId::new(num)
}

/// Returns `true` when `installed` is strictly older than `fixed_version` using ecosystem-aware
/// ordering (`dpkg`/`apk` epoch + `~`/revision rules for OS packages, `SemVer` otherwise).
pub fn is_ecosystem_version_vulnerable(
    ecosystem: &str,
    installed: &str,
    fixed_version: &str,
) -> bool {
    let lower = ecosystem.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "apk" | "deb")
        || lower.starts_with("alpine")
        || lower.starts_with("wolfi")
        || lower.starts_with("chainguard")
        || lower.starts_with("debian")
        || lower.starts_with("ubuntu")
    {
        return compare_os_version(installed, fixed_version) == std::cmp::Ordering::Less;
    }
    is_version_vulnerable(installed, fixed_version)
}

fn normalize_alpine_prerelease(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    for tag in ["_alpha", "_beta", "_pre", "_rc", "_cvs", "_git"] {
        if s.contains(tag) {
            let replacement = tag.replacen('_', "~", 1);
            s = s.replace(tag, &replacement);
        }
    }
    s
}

fn split_epoch(raw: &str) -> (u64, &str) {
    if let Some((head, rest)) = raw.split_once(':')
        && !head.is_empty()
        && head.bytes().all(|b| b.is_ascii_digit())
    {
        return (head.parse::<u64>().unwrap_or(0), rest);
    }
    (0, raw)
}

fn os_char_rank(b: u8) -> u16 {
    if b == b'~' {
        0
    } else if b.is_ascii_alphabetic() {
        u16::from(b) + 2
    } else {
        u16::from(b) + 258
    }
}

fn trim_leading_zeros(digits: &[u8]) -> &[u8] {
    let first_non_zero = digits
        .iter()
        .position(|&b| b != b'0')
        .unwrap_or(digits.len());
    digits.get(first_non_zero..).unwrap_or(&[])
}

fn compare_os_part(a: &str, b: &str) -> std::cmp::Ordering {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut ai = 0usize;
    let mut bi = 0usize;

    while ai < ab.len() || bi < bb.len() {
        while ai < ab.len() || bi < bb.len() {
            let ac = ab.get(ai).copied().filter(|c| !c.is_ascii_digit());
            let bc = bb.get(bi).copied().filter(|c| !c.is_ascii_digit());
            if ac.is_none() && bc.is_none() {
                break;
            }
            let ar = ac.map_or(1u16, os_char_rank);
            let br = bc.map_or(1u16, os_char_rank);
            if ar != br {
                return ar.cmp(&br);
            }
            if ac.is_some() {
                ai += 1;
            }
            if bc.is_some() {
                bi += 1;
            }
        }

        let a_start = ai;
        while ab.get(ai).is_some_and(u8::is_ascii_digit) {
            ai += 1;
        }
        let b_start = bi;
        while bb.get(bi).is_some_and(u8::is_ascii_digit) {
            bi += 1;
        }
        let a_digits = trim_leading_zeros(ab.get(a_start..ai).unwrap_or(&[]));
        let b_digits = trim_leading_zeros(bb.get(b_start..bi).unwrap_or(&[]));
        let num_ord = a_digits
            .len()
            .cmp(&b_digits.len())
            .then_with(|| a_digits.cmp(b_digits));
        if num_ord != std::cmp::Ordering::Equal {
            return num_ord;
        }
    }
    std::cmp::Ordering::Equal
}

fn compare_os_version(a_raw: &str, b_raw: &str) -> std::cmp::Ordering {
    let a_norm = normalize_alpine_prerelease(a_raw);
    let b_norm = normalize_alpine_prerelease(b_raw);
    let (a_epoch, a_rest) = split_epoch(&a_norm);
    let (b_epoch, b_rest) = split_epoch(&b_norm);
    if a_epoch != b_epoch {
        return a_epoch.cmp(&b_epoch);
    }
    let (a_up, a_rev) = a_rest.rsplit_once('-').unwrap_or((a_rest, ""));
    let (b_up, b_rev) = b_rest.rsplit_once('-').unwrap_or((b_rest, ""));
    compare_os_part(a_up, b_up).then_with(|| compare_os_part(a_rev, b_rev))
}

fn npm_advisories() -> Vec<AdvisoryEntry> {
    vec![
        AdvisoryEntry {
            package: "lodash".to_string(),
            ecosystem: Some("npm".to_string()),
            fixed_version: "4.17.21".to_string(),
            cve: "CVE-2021-23337".to_string(),
            cwe: cwe(94),
            severity: Severity::High,
            epss: 0.0124,
            kev: false,
            summary: "Command injection via template function in lodash".to_string(),
        },
        AdvisoryEntry {
            package: "axios".to_string(),
            ecosystem: Some("npm".to_string()),
            fixed_version: "0.28.0".to_string(),
            cve: "CVE-2023-45857".to_string(),
            cwe: cwe(359),
            severity: Severity::Medium,
            epss: 0.0042,
            kev: false,
            summary: "Cross-site request forgery token leakage in axios".to_string(),
        },
        AdvisoryEntry {
            package: "xlsx".to_string(),
            ecosystem: Some("npm".to_string()),
            fixed_version: "0.19.3".to_string(),
            cve: "CVE-2023-30533".to_string(),
            cwe: cwe(1321),
            severity: Severity::High,
            epss: 0.0089,
            kev: false,
            summary: "Prototype pollution in SheetJS xlsx".to_string(),
        },
        AdvisoryEntry {
            package: "@grpc/grpc-js".to_string(),
            ecosystem: Some("npm".to_string()),
            fixed_version: "1.14.4".to_string(),
            cve: "CVE-2026-48068".to_string(),
            cwe: cwe(400),
            severity: Severity::High,
            epss: 0.0110,
            kev: false,
            summary: "Malformed gRPC request triggers server crash in @grpc/grpc-js".to_string(),
        },
        AdvisoryEntry {
            package: "@apollo/server".to_string(),
            ecosystem: Some("npm".to_string()),
            fixed_version: "5.4.0".to_string(),
            cve: "CVE-2026-23897".to_string(),
            cwe: cwe(400),
            severity: Severity::High,
            epss: 0.0080,
            kev: false,
            summary: "Denial of service in @apollo/server startStandaloneServer".to_string(),
        },
    ]
}

fn pypi_advisories() -> Vec<AdvisoryEntry> {
    vec![
        AdvisoryEntry {
            package: "PyYAML".to_string(),
            ecosystem: Some("pypi".to_string()),
            fixed_version: "5.4".to_string(),
            cve: "CVE-2020-14343".to_string(),
            cwe: cwe(20),
            severity: Severity::Critical,
            epss: 0.0431,
            kev: false,
            summary: "Arbitrary code execution on untrusted YAML input in PyYAML".to_string(),
        },
        AdvisoryEntry {
            package: "requests".to_string(),
            ecosystem: Some("pypi".to_string()),
            fixed_version: "2.31.0".to_string(),
            cve: "CVE-2023-32681".to_string(),
            cwe: cwe(200),
            severity: Severity::Medium,
            epss: 0.0035,
            kev: false,
            summary: "Proxy-Authorization header leak on cross-origin redirect in requests"
                .to_string(),
        },
        AdvisoryEntry {
            package: "urllib3".to_string(),
            ecosystem: Some("pypi".to_string()),
            fixed_version: "2.0.7".to_string(),
            cve: "CVE-2023-45803".to_string(),
            cwe: cwe(200),
            severity: Severity::Medium,
            epss: 0.0021,
            kev: false,
            summary: "Request body not stripped on HTTP redirect in urllib3".to_string(),
        },
        AdvisoryEntry {
            package: "ecdsa".to_string(),
            ecosystem: Some("pypi".to_string()),
            fixed_version: "0.20.0".to_string(),
            cve: "CVE-2024-23342".to_string(),
            cwe: cwe(203),
            severity: Severity::Medium,
            epss: 0.0019,
            kev: false,
            summary: "Minerva timing side-channel attack on P-256 ECDSA signatures in python-ecdsa"
                .to_string(),
        },
        AdvisoryEntry {
            package: "pillow".to_string(),
            ecosystem: Some("pypi".to_string()),
            fixed_version: "10.0.1".to_string(),
            cve: "CVE-2023-4863".to_string(),
            cwe: cwe(787),
            severity: Severity::Critical,
            epss: 0.9412,
            kev: true,
            summary: "Heap buffer overflow in bundled libwebp (CISA KEV)".to_string(),
        },
    ]
}

fn systems_advisories() -> Vec<AdvisoryEntry> {
    vec![
        AdvisoryEntry {
            package: "openssl".to_string(),
            ecosystem: Some("cargo".to_string()),
            fixed_version: "0.10.55".to_string(),
            cve: "CVE-2023-2650".to_string(),
            cwe: cwe(400),
            severity: Severity::High,
            epss: 0.0068,
            kev: false,
            summary: "Denial of service processing ASN.1 object identifiers in openssl".to_string(),
        },
        AdvisoryEntry {
            package: "jwt-go".to_string(),
            ecosystem: Some("go".to_string()),
            fixed_version: "4.0.0".to_string(),
            cve: "CVE-2020-26160".to_string(),
            cwe: cwe(287),
            severity: Severity::High,
            epss: 0.0156,
            kev: false,
            summary: "Audience claim verification bypass in dgrijalva/jwt-go".to_string(),
        },
        AdvisoryEntry {
            package: "quinn-proto".to_string(),
            ecosystem: Some("cargo".to_string()),
            fixed_version: "0.11.15".to_string(),
            cve: "CVE-2026-25800".to_string(),
            cwe: cwe(400),
            severity: Severity::High,
            epss: 0.0145,
            kev: false,
            summary: "Remote memory exhaustion in quinn-proto out-of-order stream reassembly"
                .to_string(),
        },
        AdvisoryEntry {
            package: "bytes".to_string(),
            ecosystem: Some("cargo".to_string()),
            fixed_version: "1.11.1".to_string(),
            cve: "CVE-2026-25541".to_string(),
            cwe: cwe(190),
            severity: Severity::High,
            epss: 0.0090,
            kev: false,
            summary: "Integer overflow in bytes BytesMut::reserve (RUSTSEC-2026-0007)".to_string(),
        },
        AdvisoryEntry {
            package: "grpc".to_string(),
            ecosystem: Some("go".to_string()),
            fixed_version: "1.79.3".to_string(),
            cve: "CVE-2026-33186".to_string(),
            cwe: cwe(285),
            severity: Severity::Critical,
            epss: 0.0320,
            kev: false,
            summary: "Authorization bypass via missing leading slash in :path in gRPC-Go"
                .to_string(),
        },
        AdvisoryEntry {
            package: "crypto".to_string(),
            ecosystem: Some("go".to_string()),
            fixed_version: "0.52.0".to_string(),
            cve: "CVE-2026-42508".to_string(),
            cwe: cwe(287),
            severity: Severity::Critical,
            epss: 0.0240,
            kev: false,
            summary: "Authentication bypass via unenforced @revoked status in golang.org/x/crypto"
                .to_string(),
        },
        AdvisoryEntry {
            package: "compress".to_string(),
            ecosystem: Some("go".to_string()),
            fixed_version: "1.18.7".to_string(),
            cve: "CVE-2026-63209".to_string(),
            cwe: cwe(787),
            severity: Severity::High,
            epss: 0.0130,
            kev: false,
            summary: "Integer overflow and out-of-bounds write/read in klauspost/compress/s2"
                .to_string(),
        },
    ]
}

fn maven_advisories() -> Vec<AdvisoryEntry> {
    vec![
        AdvisoryEntry {
            package: "log4j-core".to_string(),
            ecosystem: Some("maven".to_string()),
            fixed_version: "2.17.1".to_string(),
            cve: "CVE-2021-44228".to_string(),
            cwe: cwe(502),
            severity: Severity::Critical,
            epss: 0.9750,
            kev: true,
            summary: "Log4Shell JNDI remote code execution in Apache Log4j2 (CISA KEV)".to_string(),
        },
        AdvisoryEntry {
            package: "commons-text".to_string(),
            ecosystem: Some("maven".to_string()),
            fixed_version: "1.10.0".to_string(),
            cve: "CVE-2022-42889".to_string(),
            cwe: cwe(94),
            severity: Severity::Critical,
            epss: 0.9680,
            kev: true,
            summary: "Text4Shell script interpolation RCE in Apache Commons Text (CISA KEV)"
                .to_string(),
        },
        AdvisoryEntry {
            package: "spring-beans".to_string(),
            ecosystem: Some("maven".to_string()),
            fixed_version: "5.3.18".to_string(),
            cve: "CVE-2022-22965".to_string(),
            cwe: cwe(94),
            severity: Severity::Critical,
            epss: 0.9740,
            kev: true,
            summary: "Spring4Shell data-binding RCE in Spring Framework (CISA KEV)".to_string(),
        },
        AdvisoryEntry {
            package: "snakeyaml".to_string(),
            ecosystem: Some("maven".to_string()),
            fixed_version: "2.0.0".to_string(),
            cve: "CVE-2022-1471".to_string(),
            cwe: cwe(502),
            severity: Severity::High,
            epss: 0.0410,
            kev: false,
            summary: "Unsafe Constructor deserialization RCE in SnakeYAML".to_string(),
        },
        AdvisoryEntry {
            package: "jackson-databind".to_string(),
            ecosystem: Some("maven".to_string()),
            fixed_version: "2.13.5".to_string(),
            cve: "CVE-2022-42003".to_string(),
            cwe: cwe(502),
            severity: Severity::High,
            epss: 0.0150,
            kev: false,
            summary: "Deep wrapper array deserialization DoS in jackson-databind".to_string(),
        },
    ]
}

fn packagist_advisories() -> Vec<AdvisoryEntry> {
    vec![
        AdvisoryEntry {
            package: "facade/ignition".to_string(),
            ecosystem: Some("packagist".to_string()),
            fixed_version: "2.5.2".to_string(),
            cve: "CVE-2021-3129".to_string(),
            cwe: cwe(94),
            severity: Severity::Critical,
            epss: 0.9742,
            kev: true,
            summary: "Unauthenticated Phar deserialization RCE in Laravel Ignition (CISA KEV)"
                .to_string(),
        },
        AdvisoryEntry {
            package: "guzzlehttp/guzzle".to_string(),
            ecosystem: Some("packagist".to_string()),
            fixed_version: "7.4.5".to_string(),
            cve: "CVE-2022-31090".to_string(),
            cwe: cwe(200),
            severity: Severity::High,
            epss: 0.0085,
            kev: false,
            summary: "Authorization header leak on cross-host redirect in Guzzle".to_string(),
        },
        AdvisoryEntry {
            package: "firebase/php-jwt".to_string(),
            ecosystem: Some("packagist".to_string()),
            fixed_version: "6.0.0".to_string(),
            cve: "CVE-2021-46743".to_string(),
            cwe: cwe(347),
            severity: Severity::High,
            epss: 0.0190,
            kev: false,
            summary: "Algorithm confusion signature verification bypass in firebase/php-jwt"
                .to_string(),
        },
        AdvisoryEntry {
            package: "twig/twig".to_string(),
            ecosystem: Some("packagist".to_string()),
            fixed_version: "3.4.3".to_string(),
            cve: "CVE-2022-39261".to_string(),
            cwe: cwe(22),
            severity: Severity::High,
            epss: 0.0092,
            kev: false,
            summary: "Template loader path traversal outside configured namespace in Twig"
                .to_string(),
        },
        AdvisoryEntry {
            package: "symfony/http-kernel".to_string(),
            ecosystem: Some("packagist".to_string()),
            fixed_version: "6.0.20".to_string(),
            cve: "CVE-2022-24894".to_string(),
            cwe: cwe(200),
            severity: Severity::High,
            epss: 0.0061,
            kev: false,
            summary: "Private response headers stored in Symfony HTTP cache".to_string(),
        },
    ]
}

fn cpp_advisories() -> Vec<AdvisoryEntry> {
    vec![
        AdvisoryEntry {
            package: "libwebp".to_string(),
            ecosystem: Some("cpp".to_string()),
            fixed_version: "1.3.2".to_string(),
            cve: "CVE-2023-4863".to_string(),
            cwe: cwe(787),
            severity: Severity::Critical,
            epss: 0.9412,
            kev: true,
            summary: "Huffman table heap buffer overflow in libwebp (CISA KEV)".to_string(),
        },
        AdvisoryEntry {
            package: "zlib".to_string(),
            ecosystem: Some("cpp".to_string()),
            fixed_version: "1.2.12".to_string(),
            cve: "CVE-2022-37434".to_string(),
            cwe: cwe(787),
            severity: Severity::Critical,
            epss: 0.6820,
            kev: false,
            summary: "Heap buffer overflow in zlib inflateGetHeader".to_string(),
        },
        AdvisoryEntry {
            package: "expat".to_string(),
            ecosystem: Some("cpp".to_string()),
            fixed_version: "2.4.5".to_string(),
            cve: "CVE-2022-25235".to_string(),
            cwe: cwe(190),
            severity: Severity::Critical,
            epss: 0.0520,
            kev: false,
            summary: "Integer overflow / malformed UTF-8 processing in libexpat".to_string(),
        },
        AdvisoryEntry {
            package: "curl".to_string(),
            ecosystem: Some("cpp".to_string()),
            fixed_version: "8.4.0".to_string(),
            cve: "CVE-2023-38545".to_string(),
            cwe: cwe(787),
            severity: Severity::Critical,
            epss: 0.9320,
            kev: false,
            summary: "SOCKS5 handshake heap buffer overflow in libcurl".to_string(),
        },
    ]
}

fn rubygems_advisories() -> Vec<AdvisoryEntry> {
    vec![
        AdvisoryEntry {
            package: "actionpack".to_string(),
            ecosystem: Some("rubygems".to_string()),
            fixed_version: "6.0.3.7".to_string(),
            cve: "CVE-2021-22885".to_string(),
            cwe: cwe(200),
            severity: Severity::High,
            epss: 0.0140,
            kev: false,
            summary: "Information disclosure / unintended method invocation in Rails Action Pack"
                .to_string(),
        },
        AdvisoryEntry {
            package: "nokogiri".to_string(),
            ecosystem: Some("rubygems".to_string()),
            fixed_version: "1.13.4".to_string(),
            cve: "CVE-2022-24836".to_string(),
            cwe: cwe(400),
            severity: Severity::High,
            epss: 0.0095,
            kev: false,
            summary: "Regular expression denial of service in Nokogiri XML/HTML parser".to_string(),
        },
        AdvisoryEntry {
            package: "puma".to_string(),
            ecosystem: Some("rubygems".to_string()),
            fixed_version: "5.6.4".to_string(),
            cve: "CVE-2022-23634".to_string(),
            cwe: cwe(444),
            severity: Severity::High,
            epss: 0.0180,
            kev: false,
            summary: "HTTP request smuggling and response body information leak in Puma"
                .to_string(),
        },
        AdvisoryEntry {
            package: "rack".to_string(),
            ecosystem: Some("rubygems".to_string()),
            fixed_version: "2.2.3.1".to_string(),
            cve: "CVE-2022-30122".to_string(),
            cwe: cwe(400),
            severity: Severity::High,
            epss: 0.0070,
            kev: false,
            summary: "Denial of service crafting RFC2183 multipart headers in Rack".to_string(),
        },
        AdvisoryEntry {
            package: "rubyzip".to_string(),
            ecosystem: Some("rubygems".to_string()),
            fixed_version: "1.3.0".to_string(),
            cve: "CVE-2019-16892".to_string(),
            cwe: cwe(22),
            severity: Severity::High,
            epss: 0.0210,
            kev: false,
            summary: "Zip-Slip arbitrary file write via path traversal in rubyzip".to_string(),
        },
        AdvisoryEntry {
            package: "doorkeeper".to_string(),
            ecosystem: Some("rubygems".to_string()),
            fixed_version: "5.9.1".to_string(),
            cve: "CVE-2026-115472".to_string(),
            cwe: cwe(285),
            severity: Severity::High,
            epss: 0.0105,
            kev: false,
            summary: "Public OAuth client can revoke arbitrary access tokens in Doorkeeper"
                .to_string(),
        },
        AdvisoryEntry {
            package: "rails-html-sanitizer".to_string(),
            ecosystem: Some("rubygems".to_string()),
            fixed_version: "1.7.2".to_string(),
            cve: "CVE-2026-128069".to_string(),
            cwe: cwe(79),
            severity: Severity::High,
            epss: 0.0120,
            kev: false,
            summary: "Cross-site scripting via shared scrubber state in rails-html-sanitizer"
                .to_string(),
        },
    ]
}

fn os_advisories() -> Vec<AdvisoryEntry> {
    vec![
        AdvisoryEntry {
            package: "zlib1g".to_string(),
            ecosystem: Some("deb".to_string()),
            fixed_version: "1:1.2.11.dfsg-4".to_string(),
            cve: "CVE-2018-25032".to_string(),
            cwe: cwe(787),
            severity: Severity::High,
            epss: 0.0320,
            kev: false,
            summary: "Heap-based buffer over-read/corruption in zlib deflate".to_string(),
        },
        AdvisoryEntry {
            package: "libexpat1".to_string(),
            ecosystem: Some("deb".to_string()),
            fixed_version: "2.4.5-1".to_string(),
            cve: "CVE-2022-25235".to_string(),
            cwe: cwe(787),
            severity: Severity::Critical,
            epss: 0.0510,
            kev: false,
            summary: "Malformed UTF-8 sequence handling vulnerability in Expat XML parser"
                .to_string(),
        },
        AdvisoryEntry {
            package: "busybox".to_string(),
            ecosystem: Some("apk".to_string()),
            fixed_version: "1.34.1-r5".to_string(),
            cve: "CVE-2022-28391".to_string(),
            cwe: cwe(94),
            severity: Severity::Critical,
            epss: 0.0440,
            kev: false,
            summary: "Terminal escape sequence handling issue in BusyBox utilities".to_string(),
        },
    ]
}

/// Returns the built-in curated offline `OSV`/`EPSS`/`KEV` advisory catalog.
pub fn builtin_advisories() -> Vec<AdvisoryEntry> {
    let mut out = npm_advisories();
    out.extend(pypi_advisories());
    out.extend(systems_advisories());
    out.extend(maven_advisories());
    out.extend(packagist_advisories());
    out.extend(cpp_advisories());
    out.extend(rubygems_advisories());
    out.extend(os_advisories());
    out
}

pub(crate) fn load_advisories(custom_path: Option<&Path>) -> Result<Vec<AdvisoryEntry>, String> {
    let mut all = builtin_advisories();
    if let Some(path) = custom_path {
        let raw = fs::read_to_string(path).map_err(|err| {
            format!(
                "failed reading custom advisory database {}: {err}",
                path.display()
            )
        })?;
        let extra: Vec<AdvisoryEntry> = serde_json::from_str(&raw).map_err(|err| {
            format!(
                "invalid advisory database JSON in {}: {err}",
                path.display()
            )
        })?;
        all.extend(extra);
    }
    Ok(all)
}

pub(crate) fn matches_package_with_distro(
    advisory: &AdvisoryEntry,
    ecosystem: &str,
    distro_ecosystem: Option<&str>,
    dep_name: &str,
) -> bool {
    if let Some(adv_eco) = &advisory.ecosystem {
        let exact_eco = adv_eco.eq_ignore_ascii_case(ecosystem);
        let exact_distro =
            distro_ecosystem.is_some_and(|distro| adv_eco.eq_ignore_ascii_case(distro));
        if !exact_eco && !exact_distro {
            return false;
        }
    }
    if advisory.package.eq_ignore_ascii_case(dep_name) {
        return true;
    }
    if ecosystem == "pypi" {
        let norm_adv = advisory.package.to_ascii_lowercase().replace('_', "-");
        let norm_dep = dep_name.to_ascii_lowercase().replace('_', "-");
        return norm_adv == norm_dep;
    }
    false
}

pub(crate) fn matches_package(advisory: &AdvisoryEntry, ecosystem: &str, dep_name: &str) -> bool {
    matches_package_with_distro(advisory, ecosystem, None, dep_name)
}
