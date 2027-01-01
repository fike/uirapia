// SPDX-License-Identifier: Apache-2.0

//! Curated offline `OSV`/`EPSS`/`CISA` `KEV` advisory database, custom JSON loader,
//! and `SemVer` version comparison for `uirapia-sca`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read as _;
use std::path::Path;
use std::time::SystemTime;

use serde::{Deserialize, Deserializer, Serialize};
use uirapia_core::{
    CweId, DEFAULT_MAX_ADVISORY_AGE_HOURS, ScanAdvisoriesStatus, Severity, SsvcExploitation,
    SsvcSignals, format_unix_utc_rfc3339,
};

use crate::lockfiles::ParsedDependency;

const LEGACY_UNPATCHED_SENTINEL: &str = "999999.0.0";

fn deserialize_optional_fixed_version<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw: Option<String> = Option::deserialize(deserializer)?;
    Ok(raw
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != LEGACY_UNPATCHED_SENTINEL))
}

/// Inclusive/exclusive version interval representing one affected release branch of an
/// advisory (`OSV` `introduced`, `fixed`, `last_affected`, and `limit` events).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AdvisoryVersionRange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introduced: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_affected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<String>,
}

impl AdvisoryVersionRange {
    /// Returns `true` when `installed` lies inside this `[introduced, fixed)` /
    /// `[introduced, limit)` / `[introduced, last_affected]` interval using ecosystem-aware ordering.
    pub fn contains_version(&self, ecosystem: &str, installed: &str) -> bool {
        let inst_trimmed = installed.trim();
        if inst_trimmed.is_empty() {
            return false;
        }
        if !is_os_ecosystem(ecosystem) && parse_semver(inst_trimmed).is_none() {
            return false;
        }

        let intro = self
            .introduced
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let fixed = self
            .fixed
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let last = self
            .last_affected
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let limit = self
            .limit
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "*");

        if intro.is_none() && fixed.is_none() && last.is_none() && limit.is_none() {
            return false;
        }

        if let Some(intro_ver) = intro
            && intro_ver != "0"
        {
            let Some(ord) = compare_versions_checked(ecosystem, inst_trimmed, intro_ver) else {
                return false;
            };
            if ord == std::cmp::Ordering::Less {
                return false;
            }
        }

        if let Some(fix_ver) = fixed {
            let Some(ord) = compare_versions_checked(ecosystem, inst_trimmed, fix_ver) else {
                return false;
            };
            if ord != std::cmp::Ordering::Less {
                return false;
            }
        }

        if let Some(limit_ver) = limit {
            let Some(ord) = compare_versions_checked(ecosystem, inst_trimmed, limit_ver) else {
                return false;
            };
            if ord != std::cmp::Ordering::Less {
                return false;
            }
        }

        if let Some(last_ver) = last {
            let Some(ord) = compare_versions_checked(ecosystem, inst_trimmed, last_ver) else {
                return false;
            };
            if ord == std::cmp::Ordering::Greater {
                return false;
            }
        }

        true
    }
}

/// Security advisory entry matching vulnerable versions across `ranges`, or strictly below
/// `fixed_version` when `ranges` is empty (`v0.2.x` schema).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AdvisoryEntry {
    pub package: String,
    #[serde(default)]
    pub ecosystem: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_fixed_version"
    )]
    pub fixed_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<AdvisoryVersionRange>,
    pub cve: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub cwe: Option<CweId>,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_vector: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss_score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_percentile: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kev: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kev_date_added: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kev_due_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kev_ransomware_use: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssvc: Option<SsvcSignals>,
    #[serde(default)]
    pub summary: String,
}

impl AdvisoryEntry {
    /// Returns `true` when `installed` matches any affected interval in `self.ranges`,
    /// or strictly precedes `self.fixed_version` when `self.ranges` is empty.
    #[must_use]
    pub fn matches_version(&self, ecosystem: &str, installed: &str) -> bool {
        if self.ranges.is_empty() {
            return self
                .fixed_version
                .as_deref()
                .filter(|s| !s.trim().is_empty() && s.trim() != LEGACY_UNPATCHED_SENTINEL)
                .is_some_and(|fixed| is_ecosystem_version_vulnerable(ecosystem, installed, fixed));
        }
        self.ranges
            .iter()
            .any(|range| range.contains_version(ecosystem, installed))
    }

    /// Selects the lowest `fixed` version across intervals containing `installed`, falling back
    /// to `self.fixed_version` only when `self.ranges` is empty. Returns `None` for unpatched
    /// intervals or legacy `"999999.0.0"` sentinel records.
    pub fn effective_fixed_version(&self, ecosystem: &str, installed: &str) -> Option<&str> {
        if self.ranges.is_empty() {
            return self
                .fixed_version
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != LEGACY_UNPATCHED_SENTINEL);
        }
        self.ranges
            .iter()
            .filter(|range| range.contains_version(ecosystem, installed))
            .filter_map(|range| {
                range
                    .fixed
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != LEGACY_UNPATCHED_SENTINEL)
            })
            .min_by(|a, b| compare_ecosystem_versions(ecosystem, a, b))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedSemver {
    pub(crate) epoch: u64,
    pub(crate) tuple: (u64, u64, u64),
    pub(crate) subpatch: u64,
    pub(crate) prerelease: Option<String>,
    pub(crate) post: Option<u64>,
    pub(crate) dev: Option<u64>,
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

fn is_maven_final_qualifier(tok: &str) -> bool {
    tok.eq_ignore_ascii_case("release")
        || tok.eq_ignore_ascii_case("final")
        || tok.eq_ignore_ascii_case("ga")
}

enum PrefixedNum {
    Bare,
    Num(u64),
}

fn parse_prefixed_num(tok: &str, prefixes: &[&str]) -> Option<PrefixedNum> {
    let lower = tok.to_ascii_lowercase();
    for pref in prefixes {
        if let Some(rest) = lower.strip_prefix(pref) {
            if rest.is_empty() {
                return Some(PrefixedNum::Bare);
            }
            if rest.bytes().all(|b| b.is_ascii_digit()) {
                return rest.parse::<u64>().ok().map(PrefixedNum::Num);
            }
        }
    }
    None
}

fn apply_extra_qualifier(
    token: &str,
    prerelease: &mut Option<String>,
    post: &mut Option<u64>,
    dev: &mut Option<u64>,
    pending_post: &mut bool,
) {
    let trimmed = token.trim();
    if trimmed.is_empty() || is_maven_final_qualifier(trimmed) {
        return;
    }
    if let Some(parsed) = parse_prefixed_num(trimmed, &["post", "sp"]) {
        match parsed {
            PrefixedNum::Num(n) => {
                *post = Some(n);
                *pending_post = false;
            }
            PrefixedNum::Bare => {
                *post = post.or(Some(0));
                *pending_post = true;
            }
        }
        return;
    }
    if let Some(parsed) = parse_prefixed_num(trimmed, &["dev"]) {
        *dev = Some(match parsed {
            PrefixedNum::Num(n) => n,
            PrefixedNum::Bare => 0,
        });
        return;
    }
    *prerelease = Some(trimmed.to_ascii_lowercase());
}

pub(crate) fn parse_semver(raw: &str) -> Option<ParsedSemver> {
    let mut trimmed = raw.trim().trim_start_matches(['v', 'V', '=']);
    if trimmed.is_empty() {
        return None;
    }
    let mut epoch = 0u64;
    if let Some((ep, rest)) = trimmed.split_once('!')
        && !ep.is_empty()
        && ep.bytes().all(|b| b.is_ascii_digit())
    {
        epoch = ep.parse::<u64>().ok()?;
        trimmed = rest;
    }
    let without_build = trimmed.split(['+', '#']).next().unwrap_or(trimmed);
    let (core, hyphen_pre) = match without_build.split_once('-') {
        Some((c, pre)) => (c, (!pre.is_empty()).then_some(pre)),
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
    let mut prerelease: Option<String> = None;
    let mut post: Option<u64> = None;
    let mut dev: Option<u64> = None;
    let mut pending_post = false;

    if let Some(suf) = minor_suf.or(patch_suf) {
        apply_extra_qualifier(suf, &mut prerelease, &mut post, &mut dev, &mut pending_post);
    }
    for extra in parts {
        if extra.bytes().all(|b| b.is_ascii_digit()) {
            if pending_post {
                if let Ok(num) = extra.parse::<u64>() {
                    post = Some(num);
                }
                pending_post = false;
            } else if !saw_subpatch && let Ok(num) = extra.parse::<u64>() {
                subpatch = num;
                saw_subpatch = true;
            }
            continue;
        }
        pending_post = false;
        apply_extra_qualifier(
            extra,
            &mut prerelease,
            &mut post,
            &mut dev,
            &mut pending_post,
        );
    }
    if let Some(hpre) = hyphen_pre {
        let mut h_pre = None;
        let mut h_post = None;
        let mut h_dev = None;
        let mut h_pending = false;
        for seg in hpre.split(['.', '-']) {
            if h_pending && seg.bytes().all(|b| b.is_ascii_digit()) {
                h_post = seg.parse::<u64>().ok();
                h_pending = false;
            } else {
                h_pending = false;
                apply_extra_qualifier(seg, &mut h_pre, &mut h_post, &mut h_dev, &mut h_pending);
            }
        }
        if h_post.is_some() {
            post = h_post;
        }
        if h_dev.is_some() {
            dev = h_dev;
        }
        if h_pre.is_some() {
            prerelease = Some(hpre.to_ascii_lowercase());
        }
    }
    Some(ParsedSemver {
        epoch,
        tuple: (major, minor, patch),
        subpatch,
        prerelease,
        post,
        dev,
    })
}

/// Parses a `SemVer`-like version string into a numeric `(major, minor, patch)` tuple.
#[must_use]
pub fn parse_semver_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    parse_semver(raw).map(|v| v.tuple)
}

fn compare_numeric_str_ascii(a: &str, b: &str) -> std::cmp::Ordering {
    let ta = a.trim_start_matches('0');
    let tb = b.trim_start_matches('0');
    ta.len().cmp(&tb.len()).then_with(|| ta.cmp(tb))
}

fn next_alnum_chunk(s: &str, idx: &mut usize) -> Option<(bool, usize, usize)> {
    let bytes = s.as_bytes();
    let start = *idx;
    let first = *bytes.get(start)?;
    let is_num = first.is_ascii_digit();
    let mut end = start + 1;
    while let Some(&b) = bytes.get(end) {
        if b.is_ascii_digit() != is_num {
            break;
        }
        end += 1;
    }
    *idx = end;
    Some((is_num, start, end))
}

fn compare_alnum_segment(a_seg: &str, b_seg: &str) -> std::cmp::Ordering {
    let mut ai = 0usize;
    let mut bi = 0usize;
    loop {
        match (
            next_alnum_chunk(a_seg, &mut ai),
            next_alnum_chunk(b_seg, &mut bi),
        ) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some((a_num, a_s, a_e)), Some((b_num, b_s, b_e))) => {
                let a_slice = a_seg.get(a_s..a_e).unwrap_or("");
                let b_slice = b_seg.get(b_s..b_e).unwrap_or("");
                let ord = match (a_num, b_num) {
                    (true, true) => compare_numeric_str_ascii(a_slice, b_slice),
                    (true, false) => std::cmp::Ordering::Less,
                    (false, true) => std::cmp::Ordering::Greater,
                    (false, false) => a_slice.cmp(b_slice),
                };
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

fn compare_semver_prerelease(ap: &str, bp: &str) -> std::cmp::Ordering {
    let mut a_ids = ap.split('.');
    let mut b_ids = bp.split('.');
    loop {
        match (a_ids.next(), b_ids.next()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(a_seg), Some(b_seg)) => {
                let a_num = !a_seg.is_empty() && a_seg.bytes().all(|b| b.is_ascii_digit());
                let b_num = !b_seg.is_empty() && b_seg.bytes().all(|b| b.is_ascii_digit());
                let ord = match (a_num, b_num) {
                    (true, true) => compare_numeric_str_ascii(a_seg, b_seg),
                    (true, false) => std::cmp::Ordering::Less,
                    (false, true) => std::cmp::Ordering::Greater,
                    (false, false) => compare_alnum_segment(a_seg, b_seg),
                };
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

fn semver_phase(v: &ParsedSemver) -> u8 {
    if v.prerelease.is_none() && v.post.is_none() && v.dev.is_some() {
        0 // final dev: 1.0.0.dev1 < 1.0.0a1 < 1.0.0
    } else if v.prerelease.is_some() {
        1 // prerelease: 1.0.0a1 < 1.0.0
    } else {
        2 // final or post: 1.0.0 < 1.0.0.post1
    }
}

fn compare_dev_opt(a: Option<u64>, b: Option<u64>) -> std::cmp::Ordering {
    match (a, b) {
        (None, None) => std::cmp::Ordering::Equal,
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(an), Some(bn)) => an.cmp(&bn),
    }
}

fn compare_parsed_semver(pa: &ParsedSemver, pb: &ParsedSemver) -> std::cmp::Ordering {
    pa.epoch
        .cmp(&pb.epoch)
        .then_with(|| pa.tuple.cmp(&pb.tuple))
        .then_with(|| pa.subpatch.cmp(&pb.subpatch))
        .then_with(|| semver_phase(pa).cmp(&semver_phase(pb)))
        .then_with(|| match (&pa.prerelease, &pb.prerelease) {
            (Some(ap), Some(bp)) => compare_semver_prerelease(ap, bp),
            _ => std::cmp::Ordering::Equal,
        })
        .then_with(|| pa.post.cmp(&pb.post))
        .then_with(|| compare_dev_opt(pa.dev, pb.dev))
}

fn compare_versions_checked(ecosystem: &str, a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let ta = a.trim();
    let tb = b.trim();
    if ta.is_empty() || tb.is_empty() {
        return None;
    }
    if is_os_ecosystem(ecosystem) {
        return Some(compare_os_version(ta, tb, is_alpine_ecosystem(ecosystem)));
    }
    let pa = parse_semver(ta)?;
    let pb = parse_semver(tb)?;
    Some(compare_parsed_semver(&pa, &pb))
}

/// Returns `true` when `installed` is strictly older than `fixed_version`.
#[must_use]
pub fn is_version_vulnerable(installed: &str, fixed_version: &str) -> bool {
    let Some(inst) = parse_semver(installed) else {
        return false;
    };
    let Some(fixed) = parse_semver(fixed_version) else {
        return false;
    };
    compare_parsed_semver(&inst, &fixed) == std::cmp::Ordering::Less
}

fn cwe(num: u32) -> Option<CweId> {
    CweId::new(num)
}

fn is_alpine_ecosystem(ecosystem: &str) -> bool {
    let lower = ecosystem.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "apk")
        || lower.starts_with("alpine")
        || lower.starts_with("wolfi")
        || lower.starts_with("chainguard")
        || lower.starts_with("postmarketos")
}

pub(crate) fn is_os_ecosystem(ecosystem: &str) -> bool {
    let lower = ecosystem.trim().to_ascii_lowercase();
    is_alpine_ecosystem(&lower)
        || matches!(lower.as_str(), "deb")
        || lower.starts_with("debian")
        || lower.starts_with("ubuntu")
        || lower.starts_with("kali")
        || lower.starts_with("raspbian")
        || lower.starts_with("devuan")
        || lower.starts_with("linuxmint")
        || lower.starts_with("mint")
        || lower.starts_with("pop")
        || lower.starts_with("pureos")
        || lower.starts_with("tails")
        || lower.starts_with("parrot")
        || lower.starts_with("deepin")
        || lower.starts_with("elementary")
        || lower.starts_with("zorin")
        || lower.starts_with("mx")
}

/// Compares two package version strings using ecosystem-aware ordering (`dpkg`/`apk` epoch + `~`
/// rules for OS packages, `SemVer` tuple/subpatch/pre-release ordering otherwise).
#[must_use]
pub fn compare_ecosystem_versions(ecosystem: &str, a: &str, b: &str) -> std::cmp::Ordering {
    if is_os_ecosystem(ecosystem) {
        return compare_os_version(a, b, is_alpine_ecosystem(ecosystem));
    }
    match (parse_semver(a), parse_semver(b)) {
        (Some(pa), Some(pb)) => compare_parsed_semver(&pa, &pb),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.cmp(b),
    }
}

/// Returns `true` when `installed` is strictly older than `fixed_version` using ecosystem-aware
/// ordering (`dpkg`/`apk` epoch + `~`/revision rules for OS packages, `SemVer` otherwise).
#[must_use]
pub fn is_ecosystem_version_vulnerable(
    ecosystem: &str,
    installed: &str,
    fixed_version: &str,
) -> bool {
    if is_os_ecosystem(ecosystem) {
        return compare_os_version(installed, fixed_version, is_alpine_ecosystem(ecosystem))
            == std::cmp::Ordering::Less;
    }
    is_version_vulnerable(installed, fixed_version)
}

fn normalize_alpine_prerelease(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    // Only Alpine pre-release suffixes sort before the base release (`~` < alphanum in `os_char_rank`);
    // post-release suffixes (`_cvs`, `_git`, `_hg`, `_svn`, `_p`) already sort after the base release.
    for tag in ["_alpha", "_beta", "_pre", "_rc"] {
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

fn compare_os_version(a_raw: &str, b_raw: &str, alpine: bool) -> std::cmp::Ordering {
    let a_norm = if alpine {
        normalize_alpine_prerelease(a_raw)
    } else {
        a_raw.trim().to_string()
    };
    let b_norm = if alpine {
        normalize_alpine_prerelease(b_raw)
    } else {
        b_raw.trim().to_string()
    };
    let (a_epoch, a_rest) = split_epoch(&a_norm);
    let (b_epoch, b_rest) = split_epoch(&b_norm);
    if a_epoch != b_epoch {
        return a_epoch.cmp(&b_epoch);
    }
    let (a_up, a_rev) = a_rest.rsplit_once('-').unwrap_or((a_rest, ""));
    let (b_up, b_rev) = b_rest.rsplit_once('-').unwrap_or((b_rest, ""));
    compare_os_part(a_up, b_up).then_with(|| compare_os_part(a_rev, b_rev))
}

fn builtin_entry(
    ecosystem: &'static str,
    package: &'static str,
    fixed_version: &'static str,
    cve: &'static str,
    cwe_num: u32,
    triage: (Severity, f64, bool),
    summary: &'static str,
) -> AdvisoryEntry {
    AdvisoryEntry {
        package: package.to_string(),
        ecosystem: Some(ecosystem.to_string()),
        fixed_version: Some(fixed_version.to_string()),
        ranges: Vec::new(),
        cve: cve.to_string(),
        aliases: Vec::new(),
        cwe: cwe(cwe_num),
        severity: triage.0,
        cvss_vector: None,
        cvss_score: None,
        epss: Some(triage.1),
        epss_percentile: None,
        kev: Some(triage.2),
        kev_date_added: None,
        kev_due_date: None,
        kev_ransomware_use: None,
        ssvc: None,
        summary: summary.to_string(),
    }
}

fn npm_advisories() -> Vec<AdvisoryEntry> {
    vec![
        builtin_entry(
            "npm",
            "lodash",
            "4.17.21",
            "CVE-2021-23337",
            94,
            (Severity::High, 0.0124, false),
            "Command injection via template function in lodash",
        ),
        builtin_entry(
            "npm",
            "axios",
            "0.28.0",
            "CVE-2023-45857",
            359,
            (Severity::Medium, 0.0042, false),
            "Cross-site request forgery token leakage in axios",
        ),
        builtin_entry(
            "npm",
            "xlsx",
            "0.19.3",
            "CVE-2023-30533",
            1321,
            (Severity::High, 0.0089, false),
            "Prototype pollution in SheetJS xlsx",
        ),
        builtin_entry(
            "npm",
            "@grpc/grpc-js",
            "1.14.4",
            "CVE-2026-48068",
            400,
            (Severity::High, 0.0110, false),
            "Malformed gRPC request triggers server crash in @grpc/grpc-js",
        ),
        builtin_entry(
            "npm",
            "@apollo/server",
            "5.4.0",
            "CVE-2026-23897",
            400,
            (Severity::High, 0.0080, false),
            "Denial of service in @apollo/server startStandaloneServer",
        ),
    ]
}

fn pypi_advisories() -> Vec<AdvisoryEntry> {
    vec![
        builtin_entry(
            "pypi",
            "PyYAML",
            "5.4",
            "CVE-2020-14343",
            20,
            (Severity::Critical, 0.0431, false),
            "Arbitrary code execution on untrusted YAML input in PyYAML",
        ),
        builtin_entry(
            "pypi",
            "requests",
            "2.31.0",
            "CVE-2023-32681",
            200,
            (Severity::Medium, 0.0035, false),
            "Proxy-Authorization header leak on cross-origin redirect in requests",
        ),
        builtin_entry(
            "pypi",
            "urllib3",
            "2.0.7",
            "CVE-2023-45803",
            200,
            (Severity::Medium, 0.0021, false),
            "Request body not stripped on HTTP redirect in urllib3",
        ),
        builtin_entry(
            "pypi",
            "ecdsa",
            "0.20.0",
            "CVE-2024-23342",
            203,
            (Severity::Medium, 0.0019, false),
            "Minerva timing side-channel attack on P-256 ECDSA signatures in python-ecdsa",
        ),
        builtin_entry(
            "pypi",
            "pillow",
            "10.0.1",
            "CVE-2023-4863",
            787,
            (Severity::Critical, 0.9412, true),
            "Heap buffer overflow in bundled libwebp (CISA KEV)",
        ),
    ]
}

fn systems_advisories() -> Vec<AdvisoryEntry> {
    vec![
        builtin_entry(
            "cargo",
            "openssl",
            "0.10.55",
            "CVE-2023-2650",
            400,
            (Severity::High, 0.0068, false),
            "Denial of service processing ASN.1 object identifiers in openssl",
        ),
        builtin_entry(
            "go",
            "github.com/dgrijalva/jwt-go",
            "4.0.0",
            "CVE-2020-26160",
            287,
            (Severity::High, 0.0156, false),
            "Audience claim verification bypass in dgrijalva/jwt-go",
        ),
        builtin_entry(
            "cargo",
            "quinn-proto",
            "0.11.15",
            "CVE-2026-25800",
            400,
            (Severity::High, 0.0145, false),
            "Remote memory exhaustion in quinn-proto out-of-order stream reassembly",
        ),
        builtin_entry(
            "cargo",
            "bytes",
            "1.11.1",
            "CVE-2026-25541",
            190,
            (Severity::High, 0.0090, false),
            "Integer overflow in bytes BytesMut::reserve (RUSTSEC-2026-0007)",
        ),
        builtin_entry(
            "go",
            "google.golang.org/grpc",
            "1.79.3",
            "CVE-2026-33186",
            285,
            (Severity::Critical, 0.0320, false),
            "Authorization bypass via missing leading slash in :path in gRPC-Go",
        ),
        builtin_entry(
            "go",
            "golang.org/x/crypto",
            "0.52.0",
            "CVE-2026-42508",
            287,
            (Severity::Critical, 0.0240, false),
            "Authentication bypass via unenforced @revoked status in golang.org/x/crypto",
        ),
        builtin_entry(
            "go",
            "github.com/klauspost/compress",
            "1.18.7",
            "CVE-2026-63209",
            787,
            (Severity::High, 0.0130, false),
            "Integer overflow and out-of-bounds write/read in klauspost/compress/s2",
        ),
    ]
}

fn maven_advisories() -> Vec<AdvisoryEntry> {
    vec![
        builtin_entry(
            "maven",
            "org.apache.logging.log4j:log4j-core",
            "2.17.1",
            "CVE-2021-44228",
            502,
            (Severity::Critical, 0.9750, true),
            "Log4Shell JNDI remote code execution in Apache Log4j2 (CISA KEV)",
        ),
        builtin_entry(
            "maven",
            "org.apache.commons:commons-text",
            "1.10.0",
            "CVE-2022-42889",
            94,
            (Severity::Critical, 0.9680, true),
            "Text4Shell script interpolation RCE in Apache Commons Text (CISA KEV)",
        ),
        builtin_entry(
            "maven",
            "org.springframework:spring-beans",
            "5.3.18",
            "CVE-2022-22965",
            94,
            (Severity::Critical, 0.9740, true),
            "Spring4Shell data-binding RCE in Spring Framework (CISA KEV)",
        ),
        builtin_entry(
            "maven",
            "org.yaml:snakeyaml",
            "2.0.0",
            "CVE-2022-1471",
            502,
            (Severity::High, 0.0410, false),
            "Unsafe Constructor deserialization RCE in SnakeYAML",
        ),
        builtin_entry(
            "maven",
            "com.fasterxml.jackson.core:jackson-databind",
            "2.13.5",
            "CVE-2022-42003",
            502,
            (Severity::High, 0.0150, false),
            "Deep wrapper array deserialization DoS in jackson-databind",
        ),
    ]
}

fn packagist_advisories() -> Vec<AdvisoryEntry> {
    vec![
        builtin_entry(
            "packagist",
            "facade/ignition",
            "2.5.2",
            "CVE-2021-3129",
            94,
            (Severity::Critical, 0.9742, true),
            "Unauthenticated Phar deserialization RCE in Laravel Ignition (CISA KEV)",
        ),
        builtin_entry(
            "packagist",
            "guzzlehttp/guzzle",
            "7.4.5",
            "CVE-2022-31090",
            200,
            (Severity::High, 0.0085, false),
            "Authorization header leak on cross-host redirect in Guzzle",
        ),
        builtin_entry(
            "packagist",
            "firebase/php-jwt",
            "6.0.0",
            "CVE-2021-46743",
            347,
            (Severity::High, 0.0190, false),
            "Algorithm confusion signature verification bypass in firebase/php-jwt",
        ),
        builtin_entry(
            "packagist",
            "twig/twig",
            "3.4.3",
            "CVE-2022-39261",
            22,
            (Severity::High, 0.0092, false),
            "Template loader path traversal outside configured namespace in Twig",
        ),
        builtin_entry(
            "packagist",
            "symfony/http-kernel",
            "6.0.20",
            "CVE-2022-24894",
            200,
            (Severity::High, 0.0061, false),
            "Private response headers stored in Symfony HTTP cache",
        ),
    ]
}

fn cpp_advisories() -> Vec<AdvisoryEntry> {
    vec![
        builtin_entry(
            "cpp",
            "libwebp",
            "1.3.2",
            "CVE-2023-4863",
            787,
            (Severity::Critical, 0.9412, true),
            "Huffman table heap buffer overflow in libwebp (CISA KEV)",
        ),
        builtin_entry(
            "cpp",
            "zlib",
            "1.2.12",
            "CVE-2022-37434",
            787,
            (Severity::Critical, 0.6820, false),
            "Heap buffer overflow in zlib inflateGetHeader",
        ),
        builtin_entry(
            "cpp",
            "expat",
            "2.4.5",
            "CVE-2022-25235",
            190,
            (Severity::Critical, 0.0520, false),
            "Integer overflow / malformed UTF-8 processing in libexpat",
        ),
        builtin_entry(
            "cpp",
            "curl",
            "8.4.0",
            "CVE-2023-38545",
            787,
            (Severity::Critical, 0.9320, false),
            "SOCKS5 handshake heap buffer overflow in libcurl",
        ),
    ]
}

fn rubygems_advisories() -> Vec<AdvisoryEntry> {
    vec![
        builtin_entry(
            "rubygems",
            "actionpack",
            "6.0.3.7",
            "CVE-2021-22885",
            200,
            (Severity::High, 0.0140, false),
            "Information disclosure / unintended method invocation in Rails Action Pack",
        ),
        builtin_entry(
            "rubygems",
            "nokogiri",
            "1.13.4",
            "CVE-2022-24836",
            400,
            (Severity::High, 0.0095, false),
            "Regular expression denial of service in Nokogiri XML/HTML parser",
        ),
        builtin_entry(
            "rubygems",
            "puma",
            "5.6.4",
            "CVE-2022-23634",
            444,
            (Severity::High, 0.0180, false),
            "HTTP request smuggling and response body information leak in Puma",
        ),
        builtin_entry(
            "rubygems",
            "rack",
            "2.2.3.1",
            "CVE-2022-30122",
            400,
            (Severity::High, 0.0070, false),
            "Denial of service crafting RFC2183 multipart headers in Rack",
        ),
        builtin_entry(
            "rubygems",
            "rubyzip",
            "1.3.0",
            "CVE-2019-16892",
            22,
            (Severity::High, 0.0210, false),
            "Zip-Slip arbitrary file write via path traversal in rubyzip",
        ),
        builtin_entry(
            "rubygems",
            "doorkeeper",
            "5.9.1",
            "CVE-2026-115472",
            285,
            (Severity::High, 0.0105, false),
            "Public OAuth client can revoke arbitrary access tokens in Doorkeeper",
        ),
        builtin_entry(
            "rubygems",
            "rails-html-sanitizer",
            "1.7.2",
            "CVE-2026-128069",
            79,
            (Severity::High, 0.0120, false),
            "Cross-site scripting via shared scrubber state in rails-html-sanitizer",
        ),
    ]
}

fn os_advisories() -> Vec<AdvisoryEntry> {
    vec![
        builtin_entry(
            "deb",
            "zlib1g",
            "1:1.2.11.dfsg-4",
            "CVE-2018-25032",
            787,
            (Severity::High, 0.0320, false),
            "Heap-based buffer over-read/corruption in zlib deflate",
        ),
        builtin_entry(
            "deb",
            "libexpat1",
            "2.4.5-1",
            "CVE-2022-25235",
            787,
            (Severity::Critical, 0.0510, false),
            "Malformed UTF-8 sequence handling vulnerability in Expat XML parser",
        ),
        builtin_entry(
            "apk",
            "busybox",
            "1.34.1-r5",
            "CVE-2022-28391",
            94,
            (Severity::Critical, 0.0440, false),
            "Terminal escape sequence handling issue in BusyBox utilities",
        ),
    ]
}

/// Returns the built-in curated offline `OSV`/`EPSS`/`KEV` advisory catalog.
#[must_use]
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
    let mut all = Vec::new();
    if let Some(path) = custom_path {
        let (extra, _, _) = load_validated_cache_entries(path)?;
        all.extend(extra);
    }
    all.extend(builtin_advisories());
    Ok(all)
}

pub(crate) fn normalize_pep503_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut prev_dash = false;
    for ch in name.trim().chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !prev_dash {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        }
    }
    out
}

pub(crate) fn normalize_cargo_name(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('_', "-")
}

pub(crate) fn normalize_package_key(ecosystem: &str, name: &str) -> String {
    if ecosystem.eq_ignore_ascii_case("pypi") {
        normalize_pep503_name(name)
    } else if ecosystem.eq_ignore_ascii_case("cargo") || ecosystem.eq_ignore_ascii_case("crates.io")
    {
        normalize_cargo_name(name)
    } else {
        name.trim().to_ascii_lowercase()
    }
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
    if ecosystem.eq_ignore_ascii_case("pypi") {
        return normalize_pep503_name(&advisory.package) == normalize_pep503_name(dep_name);
    }
    if ecosystem.eq_ignore_ascii_case("cargo") || ecosystem.eq_ignore_ascii_case("crates.io") {
        return normalize_cargo_name(&advisory.package) == normalize_cargo_name(dep_name);
    }
    false
}

pub(crate) fn matches_dependency_with_distro(
    advisory: &AdvisoryEntry,
    dep: &ParsedDependency,
    distro_ecosystem: Option<&str>,
) -> bool {
    if let Some(adv_eco) = &advisory.ecosystem {
        let exact_eco = adv_eco.eq_ignore_ascii_case(dep.ecosystem);
        let exact_distro =
            distro_ecosystem.is_some_and(|distro| adv_eco.eq_ignore_ascii_case(distro));
        if !exact_eco && !exact_distro {
            return false;
        }
    }
    let adv_pkg = advisory.package.trim();
    if dep.ecosystem.eq_ignore_ascii_case("go") && adv_pkg.contains('/') {
        let target = dep.osv_package.as_deref().unwrap_or(&dep.name);
        return adv_pkg.eq_ignore_ascii_case(target);
    }
    if dep.ecosystem.eq_ignore_ascii_case("maven") && adv_pkg.contains(':') {
        let target = dep.osv_package.as_deref().unwrap_or(&dep.name);
        return adv_pkg.eq_ignore_ascii_case(target);
    }
    if matches_package_with_distro(advisory, dep.ecosystem, distro_ecosystem, &dep.name) {
        return true;
    }
    dep.osv_package.as_deref().is_some_and(|full| {
        full != dep.name
            && matches_package_with_distro(advisory, dep.ecosystem, distro_ecosystem, full)
    })
}

/// `O(1)` normalized index over [`AdvisoryEntry`] records keyed by `(ecosystem, package)` with
/// ecosystem-wildcard fallback, avoiding `O(D * A)` linear scans per dependency.
#[derive(Debug, Default)]
pub(crate) struct AdvisoryIndex {
    entries: Vec<AdvisoryEntry>,
    by_eco_pkg: HashMap<(String, String), Vec<usize>>,
    wildcard_eco_by_pkg: HashMap<String, Vec<usize>>,
}

impl AdvisoryIndex {
    pub(crate) fn from_advisories(entries: Vec<AdvisoryEntry>) -> Self {
        let mut by_eco_pkg: HashMap<(String, String), Vec<usize>> = HashMap::new();
        let mut wildcard_eco_by_pkg: HashMap<String, Vec<usize>> = HashMap::new();

        for (idx, entry) in entries.iter().enumerate() {
            if let Some(eco) = entry
                .ecosystem
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let eco_lower = eco.to_ascii_lowercase();
                let pkg_key = normalize_package_key(&eco_lower, &entry.package);
                by_eco_pkg
                    .entry((eco_lower, pkg_key))
                    .or_default()
                    .push(idx);
            } else {
                let raw_lower = entry.package.trim().to_ascii_lowercase();
                wildcard_eco_by_pkg.entry(raw_lower).or_default().push(idx);
                let pep = normalize_pep503_name(&entry.package);
                if !wildcard_eco_by_pkg
                    .get(&pep)
                    .is_some_and(|v| v.contains(&idx))
                {
                    wildcard_eco_by_pkg.entry(pep).or_default().push(idx);
                }
                let cargo = normalize_cargo_name(&entry.package);
                if !wildcard_eco_by_pkg
                    .get(&cargo)
                    .is_some_and(|v| v.contains(&idx))
                {
                    wildcard_eco_by_pkg.entry(cargo).or_default().push(idx);
                }
            }
        }

        Self {
            entries,
            by_eco_pkg,
            wildcard_eco_by_pkg,
        }
    }

    pub(crate) fn matching_for_dep(
        &self,
        dep: &ParsedDependency,
        distro_ecosystem: Option<&str>,
    ) -> Vec<&AdvisoryEntry> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let eco_lower = dep.ecosystem.to_ascii_lowercase();
        let distro_lower = distro_ecosystem.map(|d| d.trim().to_ascii_lowercase());

        let mut check_bucket = |bucket: Option<&Vec<usize>>| {
            let Some(indices) = bucket else { return };
            for &idx in indices {
                if let Some(adv) = self.entries.get(idx)
                    && seen.insert(idx)
                    && matches_dependency_with_distro(adv, dep, distro_ecosystem)
                {
                    out.push(adv);
                }
            }
        };

        let mut names = [dep.name.as_str(), dep.osv_package.as_deref().unwrap_or("")];
        if names[0] == names[1] {
            names[1] = "";
        }
        for name in names {
            if name.is_empty() {
                continue;
            }
            let norm = normalize_package_key(&eco_lower, name);
            check_bucket(self.by_eco_pkg.get(&(eco_lower.clone(), norm.clone())));
            if let Some(dl) = &distro_lower {
                check_bucket(
                    self.by_eco_pkg
                        .get(&(dl.clone(), name.trim().to_ascii_lowercase())),
                );
            }
            check_bucket(self.wildcard_eco_by_pkg.get(&norm));
        }

        out
    }
}

/// Bounded fuzz entry point exercising [`AdvisoryEntry`] JSON deserialization and version
/// interval evaluation across untrusted payloads.
#[doc(hidden)]
pub fn fuzz_advisory_entries_json(raw_json: &str) {
    let Ok(entries) = serde_json::from_str::<Vec<AdvisoryEntry>>(raw_json) else {
        return;
    };
    for entry in entries.iter().take(64) {
        let eco = entry.ecosystem.as_deref().unwrap_or("npm");
        let _ = entry.matches_version(eco, "1.2.3");
        let _ = entry.effective_fixed_version(eco, "1.2.3");
        let _ = entry.matches_version("deb", "1:1.2.11.dfsg-2");
        if let Some(ssvc) = entry.ssvc {
            let _ = ssvc.exploitation();
            let _ = ssvc.automatable();
            let _ = ssvc.technical_impact();
            let _ = ssvc.is_complete();
        }
    }
}

#[cfg(test)]
pub(crate) fn matches_package(advisory: &AdvisoryEntry, ecosystem: &str, dep_name: &str) -> bool {
    matches_package_with_distro(advisory, ecosystem, None, dep_name)
}

/// Maximum size accepted when inspecting `.uirapia-advisories.json` (`32 MiB`).
const MAX_ADVISORY_CACHE_BYTES: u64 = 32 * 1024 * 1024;

/// Default advisory cache staleness threshold in seconds (`168 hours` / 7 days),
/// unified with [`uirapia_core::DEFAULT_MAX_ADVISORY_AGE_HOURS`].
pub const DEFAULT_STALE_CACHE_THRESHOLD_SECS: u64 = DEFAULT_MAX_ADVISORY_AGE_HOURS * 3600;

/// Maximum tolerated forward clock skew (`5 minutes`) on cache `mtime` before failing closed.
const MAX_FUTURE_MTIME_SKEW_SECS: u64 = 300;

/// Offline advisory cache and workspace lockfile telemetry returned by `uirapia_advisories_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryDbStatus {
    pub builtin_advisories_count: usize,
    pub cache_path: String,
    pub cache_present: bool,
    pub cache_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_error: Option<String>,
    pub cached_advisories_count: usize,
    pub effective_advisories_count: usize,
    pub kev_advisories_count: usize,
    pub high_epss_advisories_count: usize,
    #[serde(default)]
    pub ssvc_advisories_count: usize,
    #[serde(default)]
    pub ssvc_complete_count: usize,
    #[serde(default)]
    pub ssvc_active_exploitation_count: usize,
    #[serde(default)]
    pub ssvc_automatable_count: usize,
    #[serde(default)]
    pub vulnrichment_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_modified_utc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_age_seconds: Option<u64>,
    pub ecosystems: BTreeMap<String, usize>,
    pub workspace_lockfiles_count: usize,
    pub workspace_lockfiles: Vec<String>,
    pub sync_recommended: bool,
}

struct AdvisorySummary {
    kev_count: usize,
    high_epss_count: usize,
    ssvc_count: usize,
    ssvc_complete_count: usize,
    ssvc_active_count: usize,
    ssvc_automatable_count: usize,
    ecosystems: BTreeMap<String, usize>,
}

fn summarize_advisories(entries: &[AdvisoryEntry]) -> AdvisorySummary {
    let mut kev_count = 0usize;
    let mut high_epss_count = 0usize;
    let mut ssvc_count = 0usize;
    let mut ssvc_complete_count = 0usize;
    let mut ssvc_active_count = 0usize;
    let mut ssvc_automatable_count = 0usize;
    let mut ecosystems = BTreeMap::new();
    for entry in entries {
        if entry.kev == Some(true) {
            kev_count += 1;
        }
        if entry.epss.is_some_and(|p| p >= 0.10) {
            high_epss_count += 1;
        }
        if let Some(ssvc) = entry.ssvc {
            ssvc_count += 1;
            if ssvc.is_complete() {
                ssvc_complete_count += 1;
            }
            if ssvc.exploitation() == Some(SsvcExploitation::Active) {
                ssvc_active_count += 1;
            }
            if ssvc.automatable() == Some(uirapia_core::SsvcAutomatable::Yes) {
                ssvc_automatable_count += 1;
            }
        }
        let eco = entry
            .ecosystem
            .as_deref()
            .unwrap_or("unspecified")
            .trim()
            .to_ascii_lowercase();
        let key = if eco.is_empty() {
            "unspecified".to_string()
        } else {
            eco
        };
        *ecosystems.entry(key).or_insert(0) += 1;
    }
    AdvisorySummary {
        kev_count,
        high_epss_count,
        ssvc_count,
        ssvc_complete_count,
        ssvc_active_count,
        ssvc_automatable_count,
        ecosystems,
    }
}

fn classify_vulnrichment_status(
    cache_present: bool,
    cache_valid: bool,
    cached_count: usize,
    ssvc_count: usize,
    cache_age_seconds: Option<u64>,
    max_age_secs: u64,
) -> &'static str {
    if !cache_present {
        "missing"
    } else if !cache_valid {
        "invalid"
    } else if cached_count == 0 {
        "empty"
    } else if ssvc_count == 0 {
        "unenriched"
    } else if cache_age_seconds.is_none_or(|age| age > max_age_secs) {
        "stale"
    } else {
        "fresh"
    }
}

#[cfg(unix)]
const fn unix_cache_open_flags() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ))]
    {
        0o400_000 | 0o4_000
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o100_000 | 0o4_000
    }
    #[cfg(all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64")))]
    {
        0o400_000 | 0o200
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0o400_000 | 0o40_000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x100 | 0x4
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64",
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "m68k",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

fn open_cache_file_no_follow(cache_file: &Path) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        let flags = unix_cache_open_flags();
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    opts.open(cache_file)
}

fn load_validated_cache_entries(
    cache_file: &Path,
) -> Result<(Vec<AdvisoryEntry>, u64, Option<u64>), String> {
    let meta = fs::symlink_metadata(cache_file).map_err(|err| {
        format!(
            "failed inspecting advisory cache `{}`: {err}",
            cache_file.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlinked advisory cache `{}`",
            cache_file.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "advisory cache `{}` is not a regular file",
            cache_file.display()
        ));
    }
    if meta.len() > MAX_ADVISORY_CACHE_BYTES {
        return Err(format!(
            "advisory cache `{}` exceeds 32 MiB limit ({} bytes)",
            cache_file.display(),
            meta.len()
        ));
    }
    let file = open_cache_file_no_follow(cache_file).map_err(|err| {
        format!(
            "failed reading advisory cache `{}`: {err}",
            cache_file.display()
        )
    })?;
    let opened_meta = file.metadata().map_err(|err| {
        format!(
            "failed inspecting opened advisory cache `{}`: {err}",
            cache_file.display()
        )
    })?;
    if !opened_meta.file_type().is_file() {
        return Err(format!(
            "advisory cache `{}` is not a regular file",
            cache_file.display()
        ));
    }
    if opened_meta.len() > MAX_ADVISORY_CACHE_BYTES {
        return Err(format!(
            "advisory cache `{}` exceeds 32 MiB limit ({} bytes)",
            cache_file.display(),
            opened_meta.len()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "refusing concurrent replacement of advisory cache `{}`",
                cache_file.display()
            ));
        }
    }
    let mtime_secs = opened_meta
        .modified()
        .ok()
        .or_else(|| meta.modified().ok())
        .and_then(|mtime| {
            mtime
                .duration_since(SystemTime::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs())
        });
    let mut raw_bytes = Vec::new();
    file.take(MAX_ADVISORY_CACHE_BYTES + 1)
        .read_to_end(&mut raw_bytes)
        .map_err(|err| {
            format!(
                "failed reading advisory cache `{}`: {err}",
                cache_file.display()
            )
        })?;
    if u64::try_from(raw_bytes.len()).unwrap_or(u64::MAX) > MAX_ADVISORY_CACHE_BYTES {
        return Err(format!(
            "advisory cache `{}` exceeds 32 MiB limit ({} bytes)",
            cache_file.display(),
            raw_bytes.len()
        ));
    }
    let raw = String::from_utf8(raw_bytes).map_err(|err| {
        format!(
            "advisory cache `{}` is not valid UTF-8: {err}",
            cache_file.display()
        )
    })?;
    let actual_size = u64::try_from(raw.len()).unwrap_or(meta.len());
    let extra: Vec<AdvisoryEntry> = serde_json::from_str(&raw).map_err(|err| {
        format!(
            "invalid advisory cache JSON in `{}`: {err}",
            cache_file.display()
        )
    })?;
    Ok((extra, actual_size, mtime_secs))
}

fn compute_cache_age_seconds(now_secs: Option<u64>, mtime_secs: Option<u64>) -> Option<u64> {
    let (Some(now), Some(mod_s)) = (now_secs, mtime_secs) else {
        return None;
    };
    if mod_s > now.saturating_add(MAX_FUTURE_MTIME_SKEW_SECS) {
        return None;
    }
    Some(now.saturating_sub(mod_s))
}

fn should_recommend_advisory_sync(
    lockfiles_count: usize,
    cache_present: bool,
    cache_valid: bool,
    cache_age_seconds: Option<u64>,
    max_age_secs: u64,
) -> bool {
    lockfiles_count > 0
        && (!cache_present
            || !cache_valid
            || cache_age_seconds.is_none_or(|age| age > max_age_secs))
}

/// Inspects the built-in offline catalog alongside `cache_file` (without making any network
/// calls), evaluating `sync_recommended` against `max_age_hours`.
pub fn inspect_advisory_cache_with_max_age(
    cache_file: &Path,
    display_cache_path: String,
    workspace_lockfiles: Vec<String>,
    max_age_hours: u64,
) -> AdvisoryDbStatus {
    let builtin = builtin_advisories();
    let builtin_count = builtin.len();
    let lockfiles_count = workspace_lockfiles.len();

    let mut combined = builtin;
    let (cache_present, cache_valid, cache_error, cached_count, size_bytes, mtime_secs) =
        match fs::symlink_metadata(cache_file) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                (false, false, None, 0usize, None, None)
            }
            _ => match load_validated_cache_entries(cache_file) {
                Ok((extra, bytes, modified)) => {
                    let count = extra.len();
                    combined.extend(extra);
                    (true, true, None, count, Some(bytes), modified)
                }
                Err(msg) => (true, false, Some(msg), 0usize, None, None),
            },
        };

    let summary = summarize_advisories(&combined);
    let now_secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs());
    let cache_modified_utc = mtime_secs.map(format_unix_utc_rfc3339);
    let cache_age_seconds = compute_cache_age_seconds(now_secs, mtime_secs);
    let max_age_secs = max_age_hours.saturating_mul(3600);
    let sync_recommended = should_recommend_advisory_sync(
        lockfiles_count,
        cache_present,
        cache_valid,
        cache_age_seconds,
        max_age_secs,
    );
    let vulnrichment_status = classify_vulnrichment_status(
        cache_present,
        cache_valid,
        cached_count,
        summary.ssvc_count,
        cache_age_seconds,
        max_age_secs,
    )
    .to_string();

    AdvisoryDbStatus {
        builtin_advisories_count: builtin_count,
        cache_path: display_cache_path,
        cache_present,
        cache_valid,
        cache_error,
        cached_advisories_count: cached_count,
        effective_advisories_count: combined.len(),
        kev_advisories_count: summary.kev_count,
        high_epss_advisories_count: summary.high_epss_count,
        ssvc_advisories_count: summary.ssvc_count,
        ssvc_complete_count: summary.ssvc_complete_count,
        ssvc_active_exploitation_count: summary.ssvc_active_count,
        ssvc_automatable_count: summary.ssvc_automatable_count,
        vulnrichment_status,
        cache_size_bytes: size_bytes,
        cache_modified_utc,
        cache_age_seconds,
        ecosystems: summary.ecosystems,
        workspace_lockfiles_count: lockfiles_count,
        workspace_lockfiles,
        sync_recommended,
    }
}

/// Inspects the built-in offline catalog alongside `cache_file` (without making any network calls),
/// using [`DEFAULT_MAX_ADVISORY_AGE_HOURS`] (`168 hours` / 7 days) as the staleness threshold.
#[must_use]
pub fn inspect_advisory_cache(
    cache_file: &Path,
    display_cache_path: String,
    workspace_lockfiles: Vec<String>,
) -> AdvisoryDbStatus {
    inspect_advisory_cache_with_max_age(
        cache_file,
        display_cache_path,
        workspace_lockfiles,
        DEFAULT_MAX_ADVISORY_AGE_HOURS,
    )
}

/// Evaluates whether `cache_file` is `"missing"`, `"fresh"`, `"stale"`, or `"invalid"` against
/// `max_age_hours` for scan notices and `--require-fresh-advisories` gating, also returning
/// validated parsed extra entries on `"fresh"`/`"stale"` so callers can reuse them without
/// re-reading or re-parsing `cache_file`.
#[must_use]
pub fn evaluate_scan_advisories_status_with_entries(
    cache_file: &Path,
    workspace_lockfiles: usize,
    max_age_hours: u64,
) -> (
    ScanAdvisoriesStatus,
    Option<String>,
    Option<Vec<AdvisoryEntry>>,
) {
    let builtin_count = builtin_advisories().len();
    match fs::symlink_metadata(cache_file) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (
            ScanAdvisoriesStatus {
                cache_state: "missing".to_string(),
                effective_advisories: builtin_count,
                workspace_lockfiles,
                sync_recommended: workspace_lockfiles > 0,
                cache_age_hours: None,
                max_age_hours,
            },
            None,
            None,
        ),
        _ => match load_validated_cache_entries(cache_file) {
            Ok((extra, _size_bytes, mtime_secs)) => {
                let now_secs = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .ok()
                    .map(|d| d.as_secs());
                let age_secs = compute_cache_age_seconds(now_secs, mtime_secs);
                let cache_age_hours = age_secs.map(|s| s / 3600);
                let max_age_secs = max_age_hours.saturating_mul(3600);
                // Fail closed if cache mtime could not be determined cleanly.
                let is_stale = age_secs.is_none_or(|secs| secs > max_age_secs);
                let cache_state = if is_stale { "stale" } else { "fresh" };
                (
                    ScanAdvisoriesStatus {
                        cache_state: cache_state.to_string(),
                        effective_advisories: builtin_count.saturating_add(extra.len()),
                        workspace_lockfiles,
                        sync_recommended: workspace_lockfiles > 0 && is_stale,
                        cache_age_hours,
                        max_age_hours,
                    },
                    None,
                    Some(extra),
                )
            }
            Err(err_msg) => (
                ScanAdvisoriesStatus {
                    cache_state: "invalid".to_string(),
                    effective_advisories: builtin_count,
                    workspace_lockfiles,
                    sync_recommended: workspace_lockfiles > 0,
                    cache_age_hours: None,
                    max_age_hours,
                },
                Some(err_msg),
                None,
            ),
        },
    }
}

/// Evaluates whether `cache_file` is `"missing"`, `"fresh"`, `"stale"`, or `"invalid"` against
/// `max_age_hours` for scan notices and `--require-fresh-advisories` gating.
#[must_use]
pub fn evaluate_scan_advisories_status(
    cache_file: &Path,
    workspace_lockfiles: usize,
    max_age_hours: u64,
) -> (ScanAdvisoriesStatus, Option<String>) {
    let (status, err, _entries) = evaluate_scan_advisories_status_with_entries(
        cache_file,
        workspace_lockfiles,
        max_age_hours,
    );
    (status, err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspect_advisory_cache_reports_missing_valid_and_corrupt_states() {
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("uirapia-adv-status-{pid}"));
        let _ = fs::create_dir_all(&dir);
        let cache = dir.join(".uirapia-advisories.json");
        let _ = fs::remove_file(&cache);

        let missing = inspect_advisory_cache(
            &cache,
            ".uirapia-advisories.json".to_string(),
            vec!["Cargo.lock".to_string()],
        );
        assert!(!missing.cache_present);
        assert!(!missing.cache_valid);
        assert!(missing.sync_recommended);
        assert!(missing.builtin_advisories_count > 20);
        assert_eq!(missing.workspace_lockfiles_count, 1);

        let entry = AdvisoryEntry {
            package: "serde".to_string(),
            ecosystem: Some("cargo".to_string()),
            fixed_version: Some("1.0.210".to_string()),
            ranges: Vec::new(),
            cve: "CVE-2099-0001".to_string(),
            aliases: Vec::new(),
            cwe: cwe(20),
            severity: Severity::High,
            cvss_vector: None,
            cvss_score: None,
            epss: Some(0.42),
            epss_percentile: None,
            kev: Some(true),
            kev_date_added: None,
            kev_due_date: None,
            kev_ransomware_use: None,
            ssvc: None,
            summary: "Test cached advisory".to_string(),
        };
        let encoded = serde_json::to_string(&vec![entry]).unwrap_or_default();
        assert!(fs::write(&cache, encoded).is_ok());

        let valid = inspect_advisory_cache(
            &cache,
            ".uirapia-advisories.json".to_string(),
            vec!["Cargo.lock".to_string()],
        );
        assert!(valid.cache_present);
        assert!(valid.cache_valid);
        assert_eq!(valid.cached_advisories_count, 1);
        assert!(!valid.sync_recommended);
        assert!(valid.cache_modified_utc.is_some());

        assert!(fs::write(&cache, b"{corrupt").is_ok());
        let corrupt = inspect_advisory_cache(
            &cache,
            ".uirapia-advisories.json".to_string(),
            vec!["Cargo.lock".to_string()],
        );
        assert!(corrupt.cache_present);
        assert!(!corrupt.cache_valid);
        assert!(corrupt.cache_error.is_some());
        assert!(corrupt.sync_recommended);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn advisory_entry_ranges_evaluate_multi_branch_last_affected_and_unpatched() {
        let multi = AdvisoryEntry {
            package: "axios".to_string(),
            ecosystem: Some("npm".to_string()),
            fixed_version: Some("1.16.0".to_string()),
            ranges: vec![
                AdvisoryVersionRange {
                    introduced: Some("0.1.0".to_string()),
                    fixed: Some("0.31.1".to_string()),
                    last_affected: None,
                    limit: None,
                },
                AdvisoryVersionRange {
                    introduced: Some("1.0.0".to_string()),
                    fixed: Some("1.16.0".to_string()),
                    last_affected: None,
                    limit: None,
                },
            ],
            cve: "CVE-2026-44494".to_string(),
            aliases: Vec::new(),
            cwe: cwe(1321),
            severity: Severity::High,
            cvss_vector: None,
            cvss_score: None,
            epss: Some(0.1),
            epss_percentile: None,
            kev: Some(false),
            kev_date_added: None,
            kev_due_date: None,
            kev_ransomware_use: None,
            ssvc: None,
            summary: "Multi-branch fix".to_string(),
        };
        assert!(!multi.matches_version("npm", "0.0.9"));
        assert!(multi.matches_version("npm", "0.1.0"));
        assert!(multi.matches_version("npm", "0.30.0"));
        assert_eq!(
            multi.effective_fixed_version("npm", "0.30.0"),
            Some("0.31.1")
        );
        assert!(!multi.matches_version("npm", "0.31.1"));
        assert!(!multi.matches_version("npm", "0.31.2"));
        assert!(!multi.matches_version("npm", "0.99.0"));
        assert!(multi.matches_version("npm", "1.0.0"));
        assert!(multi.matches_version("npm", "1.15.9"));
        assert_eq!(
            multi.effective_fixed_version("npm", "1.15.9"),
            Some("1.16.0")
        );
        assert!(!multi.matches_version("npm", "1.16.0"));

        let last_aff = AdvisoryVersionRange {
            introduced: Some("1.0.0".to_string()),
            fixed: None,
            last_affected: Some("1.5.2".to_string()),
            limit: None,
        };
        assert!(!last_aff.contains_version("npm", "0.9.9"));
        assert!(last_aff.contains_version("npm", "1.0.0"));
        assert!(last_aff.contains_version("npm", "1.5.2"));
        assert!(!last_aff.contains_version("npm", "1.5.3"));

        let unpatched = AdvisoryVersionRange {
            introduced: Some("2.0.0".to_string()),
            fixed: None,
            last_affected: None,
            limit: None,
        };
        assert!(!unpatched.contains_version("cargo", "1.9.9"));
        assert!(unpatched.contains_version("cargo", "2.0.0"));
        assert!(unpatched.contains_version("cargo", "2.4.1"));

        let zero_intro = AdvisoryVersionRange {
            introduced: Some("0".to_string()),
            fixed: Some("1.0.0".to_string()),
            last_affected: None,
            limit: None,
        };
        assert!(zero_intro.contains_version("npm", "0.0.0-alpha.1"));
        assert!(!zero_intro.contains_version("npm", "workspace:*"));
        assert!(!zero_intro.contains_version("npm", ""));

        let empty = AdvisoryVersionRange {
            introduced: None,
            fixed: None,
            last_affected: None,
            limit: None,
        };
        assert!(!empty.contains_version("npm", "1.0.0"));
    }

    #[test]
    fn legacy_advisory_json_without_ranges_remains_compatible() {
        let legacy_json = r#"[{
            "package": "lodash",
            "ecosystem": "npm",
            "fixed_version": "4.17.21",
            "cve": "CVE-2021-23337",
            "severity": "high",
            "epss": 0.01,
            "kev": false,
            "summary": "Legacy schema"
        }]"#;
        let parsed: Vec<AdvisoryEntry> = serde_json::from_str(legacy_json).unwrap_or_default();
        assert_eq!(parsed.len(), 1);
        if let Some(entry) = parsed.first() {
            assert_eq!(entry.ranges.len(), 0);
            assert!(entry.matches_version("npm", "4.17.20"));
            assert!(!entry.matches_version("npm", "4.17.21"));
            assert_eq!(
                entry.effective_fixed_version("npm", "4.17.20"),
                Some("4.17.21")
            );
        }

        let sentinel_json = r#"[{
            "package": "demo",
            "ecosystem": "npm",
            "fixed_version": "999999.0.0",
            "ranges": [{"introduced": "1.0.0"}],
            "cve": "CVE-2099-0099",
            "severity": "high",
            "epss": 0.0,
            "kev": false
        }]"#;
        let sentinel: Vec<AdvisoryEntry> = serde_json::from_str(sentinel_json).unwrap_or_default();
        assert_eq!(
            sentinel.first().and_then(|e| e.fixed_version.as_deref()),
            None
        );
        assert_eq!(
            sentinel
                .first()
                .and_then(|e| e.effective_fixed_version("npm", "1.2.0")),
            None
        );

        let range_only_json = r#"[{
            "package": "demo",
            "ecosystem": "pypi",
            "ranges": [{"introduced": "1.0.0", "last_affected": "1.2.0"}],
            "cve": "CVE-2099-0002",
            "severity": "medium",
            "epss": 0.0,
            "kev": false
        }]"#;
        let ranged: Vec<AdvisoryEntry> = serde_json::from_str(range_only_json).unwrap_or_default();
        assert_eq!(ranged.len(), 1);
        if let Some(entry) = ranged.first() {
            assert_eq!(entry.ranges.len(), 1);
            assert!(entry.matches_version("pypi", "1.2.0"));
            assert!(!entry.matches_version("pypi", "1.2.1"));
        }

        // Unenriched JSON omitting `epss` and `kev` deserializes as `None` (never fabricated 0.0/false).
        let unenriched_json = r#"[{
            "package": "demo",
            "ecosystem": "npm",
            "fixed_version": "2.0.0",
            "cve": "CVE-2099-0010",
            "severity": "medium"
        }]"#;
        let unenriched: Vec<AdvisoryEntry> =
            serde_json::from_str(unenriched_json).unwrap_or_default();
        assert_eq!(unenriched.first().and_then(|e| e.epss), None);
        assert_eq!(unenriched.first().and_then(|e| e.kev), None);
        // Legacy explicit `0.0` / `false` remain readable.
        assert_eq!(ranged.first().and_then(|e| e.epss), Some(0.0));
        assert_eq!(ranged.first().and_then(|e| e.kev), Some(false));
    }

    #[test]
    fn advisory_ranges_support_os_epochs_tildes_and_pep503_names() {
        let deb_entry = AdvisoryEntry {
            package: "zope.interface".to_string(),
            ecosystem: Some("pypi".to_string()),
            fixed_version: Some("1:1.2.11.dfsg-4".to_string()),
            ranges: vec![AdvisoryVersionRange {
                introduced: Some("1:1.2.11.dfsg-1".to_string()),
                fixed: Some("1:1.2.11.dfsg-4".to_string()),
                last_affected: None,
                limit: None,
            }],
            cve: "CVE-2099-0003".to_string(),
            aliases: Vec::new(),
            cwe: cwe(787),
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
            summary: "OS and PEP503 range check".to_string(),
        };
        assert!(matches_package(&deb_entry, "pypi", "zope_interface"));
        assert!(matches_package(&deb_entry, "pypi", "ZOPE-Interface"));
        assert!(!deb_entry.matches_version("deb", "1:1.2.11.dfsg-0"));
        assert!(deb_entry.matches_version("deb", "1:1.2.11.dfsg-2"));
        assert!(!deb_entry.matches_version("deb", "1:1.2.11.dfsg-4"));
        let cargo_entry = builtin_entry(
            "cargo",
            "serde_json",
            "1.0.99",
            "CVE-2099-0004",
            20,
            (Severity::Medium, 0.0, false),
            "Cargo underscore normalization",
        );
        assert!(matches_package(&cargo_entry, "cargo", "serde-json"));
    }

    #[test]
    fn evaluate_scan_advisories_status_reports_missing_fresh_stale_and_invalid() {
        let nanos = SystemTime::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("uirapia-eval-adv-{}-{nanos}", std::process::id()));
        assert!(fs::create_dir_all(&dir).is_ok());
        let cache = dir.join(".uirapia-advisories.json");

        // 1. Missing cache with lockfiles vs 0 lockfiles.
        let (missing_locked, err1) = evaluate_scan_advisories_status(&cache, 2, 168);
        assert!(err1.is_none());
        assert_eq!(missing_locked.cache_state, "missing");
        assert!(missing_locked.sync_recommended);
        assert_eq!(
            missing_locked.effective_advisories,
            builtin_advisories().len()
        );

        let (missing_empty, _) = evaluate_scan_advisories_status(&cache, 0, 168);
        assert_eq!(missing_empty.cache_state, "missing");
        assert!(!missing_empty.sync_recommended);

        // 2. Fresh cache -> fresh, sync_recommended = false.
        assert!(fs::write(&cache, "[]").is_ok());
        let (fresh, err2) = evaluate_scan_advisories_status(&cache, 1, 168);
        assert!(err2.is_none());
        assert_eq!(fresh.cache_state, "fresh");
        assert!(!fresh.sync_recommended);

        // 3. Stale cache (200h old > 168h) -> stale, sync_recommended = true.
        if let Ok(file) = fs::OpenOptions::new().write(true).open(&cache) {
            let old_time = SystemTime::now()
                .checked_sub(std::time::Duration::from_secs(200 * 3600))
                .unwrap_or(SystemTime::UNIX_EPOCH);
            let _ = file.set_modified(old_time);
        }
        let (stale, err3) = evaluate_scan_advisories_status(&cache, 1, 168);
        assert!(err3.is_none());
        assert_eq!(stale.cache_state, "stale");
        assert!(stale.sync_recommended);
        assert!(stale.cache_age_hours.is_some_and(|h| h >= 199));

        // 4. Corrupt JSON -> invalid with error message.
        assert!(fs::write(&cache, "{not json").is_ok());
        let (invalid, err4) = evaluate_scan_advisories_status(&cache, 1, 168);
        assert!(err4.is_some());
        assert_eq!(invalid.cache_state, "invalid");
        assert!(invalid.sync_recommended);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn evaluate_scan_advisories_status_rejects_oversized_cache_without_unbounded_read() {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "uirapia-sca-oversize-cache-{}-{nanos}",
            std::process::id()
        ));
        assert!(fs::create_dir_all(&dir).is_ok());
        let cache = dir.join(".uirapia-advisories.json");
        if let Ok(file) = fs::File::create(&cache) {
            assert!(file.set_len(MAX_ADVISORY_CACHE_BYTES + 4).is_ok());
        }
        let (status, err) = evaluate_scan_advisories_status(&cache, 1, 168);
        assert_eq!(status.cache_state, "invalid");
        assert!(err.is_some_and(|msg| msg.contains("exceeds 32 MiB limit")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_advisories_enforces_32mib_exact_boundary_symlink_and_mtime_fail_closed() {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "uirapia-sca-load-adv-{}-{nanos}",
            std::process::id()
        ));
        assert!(fs::create_dir_all(&dir).is_ok());

        let exact_cap = usize::try_from(MAX_ADVISORY_CACHE_BYTES).unwrap_or(32 * 1024 * 1024);
        let exact_file = dir.join("exact_32mib.json");
        let mut exact_payload = vec![b' '; exact_cap];
        if let Some(head) = exact_payload.get_mut(..2) {
            head.copy_from_slice(b"[]");
        }
        assert!(fs::write(&exact_file, &exact_payload).is_ok());
        let ok_exact = load_validated_cache_entries(&exact_file);
        assert!(
            ok_exact.is_ok(),
            "exact 32 MiB cache must pass: {ok_exact:?}"
        );
        if let Ok((entries, sz, _)) = ok_exact {
            assert_eq!(entries.len(), 0);
            assert_eq!(sz, MAX_ADVISORY_CACHE_BYTES);
        }
        assert!(load_advisories(Some(&exact_file)).is_ok());

        let over_file = dir.join("over_32mib.json");
        if let Ok(f) = fs::File::create(&over_file) {
            assert!(f.set_len(MAX_ADVISORY_CACHE_BYTES + 1).is_ok());
        }
        let err_over = load_advisories(Some(&over_file));
        assert!(err_over.is_err());

        #[cfg(unix)]
        {
            let target_json = dir.join("real.json");
            let link_json = dir.join("link.json");
            assert!(fs::write(&target_json, "[]").is_ok());
            assert!(std::os::unix::fs::symlink(&target_json, &link_json).is_ok());
            let symlink_err = load_advisories(Some(&link_json));
            assert!(symlink_err.is_err());
        }

        // Unreadable/pre-epoch mtime (`cache_age_seconds == None`) and cache_present/valid gates.
        assert!(!should_recommend_advisory_sync(
            0,
            false,
            false,
            None,
            DEFAULT_STALE_CACHE_THRESHOLD_SECS
        ));
        assert!(should_recommend_advisory_sync(
            1,
            false,
            true,
            Some(0),
            DEFAULT_STALE_CACHE_THRESHOLD_SECS
        ));
        assert!(should_recommend_advisory_sync(
            1,
            true,
            false,
            Some(0),
            DEFAULT_STALE_CACHE_THRESHOLD_SECS
        ));
        assert!(should_recommend_advisory_sync(
            1,
            true,
            true,
            None,
            DEFAULT_STALE_CACHE_THRESHOLD_SECS
        ));
        assert!(!should_recommend_advisory_sync(
            1,
            true,
            true,
            Some(DEFAULT_STALE_CACHE_THRESHOLD_SECS),
            DEFAULT_STALE_CACHE_THRESHOLD_SECS
        ));
        assert!(should_recommend_advisory_sync(
            1,
            true,
            true,
            Some(DEFAULT_STALE_CACHE_THRESHOLD_SECS + 1),
            DEFAULT_STALE_CACHE_THRESHOLD_SECS
        ));

        let pre_epoch = dir.join("pre_epoch.json");
        assert!(fs::write(&pre_epoch, "[]").is_ok());
        if let Some(before_epoch) =
            SystemTime::UNIX_EPOCH.checked_sub(std::time::Duration::from_secs(10))
            && let Ok(f) = fs::OpenOptions::new().write(true).open(&pre_epoch)
            && f.set_modified(before_epoch).is_ok()
        {
            let st = inspect_advisory_cache(
                &pre_epoch,
                "pre_epoch.json".to_string(),
                vec!["package-lock.json".to_string()],
            );
            assert!(st.cache_valid);
            assert!(st.cache_age_seconds.is_none());
            assert!(st.sync_recommended);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn future_mtime_beyond_300s_fails_closed_while_small_skew_remains_fresh() {
        assert_eq!(compute_cache_age_seconds(Some(1_000), Some(1_300)), Some(0));
        assert_eq!(compute_cache_age_seconds(Some(1_000), Some(1_301)), None);
        assert_eq!(compute_cache_age_seconds(Some(1_000), Some(900)), Some(100));
        assert_eq!(compute_cache_age_seconds(None, Some(900)), None);
        assert_eq!(compute_cache_age_seconds(Some(1_000), None), None);

        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "uirapia-sca-future-mtime-{}-{nanos}",
            std::process::id()
        ));
        assert!(fs::create_dir_all(&dir).is_ok());
        let cache = dir.join(".uirapia-advisories.json");
        assert!(fs::write(&cache, "[]").is_ok());

        // 1. Far future mtime (+600s > 300s tolerance) fails closed.
        if let Ok(file) = fs::OpenOptions::new().write(true).open(&cache) {
            let far_future = SystemTime::now() + std::time::Duration::from_secs(600);
            assert!(file.set_modified(far_future).is_ok());
        }
        let inspected_future = inspect_advisory_cache(
            &cache,
            ".uirapia-advisories.json".to_string(),
            vec!["Cargo.lock".to_string()],
        );
        assert!(inspected_future.cache_valid);
        assert!(inspected_future.cache_age_seconds.is_none());
        assert!(inspected_future.sync_recommended);

        let (eval_future, eval_err) = evaluate_scan_advisories_status(&cache, 1, 168);
        assert!(eval_err.is_none());
        assert_eq!(eval_future.cache_state, "stale");
        assert!(eval_future.cache_age_hours.is_none());
        assert!(eval_future.sync_recommended);

        // 2. Small forward skew (+60s <= 300s tolerance) remains fresh.
        if let Ok(file) = fs::OpenOptions::new().write(true).open(&cache) {
            let small_skew = SystemTime::now() + std::time::Duration::from_secs(60);
            assert!(file.set_modified(small_skew).is_ok());
        }
        let inspected_skew = inspect_advisory_cache(
            &cache,
            ".uirapia-advisories.json".to_string(),
            vec!["Cargo.lock".to_string()],
        );
        assert!(inspected_skew.cache_valid);
        assert_eq!(inspected_skew.cache_age_seconds, Some(0));
        assert!(!inspected_skew.sync_recommended);

        let (eval_skew, eval_skew_err) = evaluate_scan_advisories_status(&cache, 1, 168);
        assert!(eval_skew_err.is_none());
        assert_eq!(eval_skew.cache_state, "fresh");
        assert_eq!(eval_skew.cache_age_hours, Some(0));
        assert!(!eval_skew.sync_recommended);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn inspect_advisory_cache_agrees_with_168h_default_and_custom_max_age() {
        assert_eq!(DEFAULT_STALE_CACHE_THRESHOLD_SECS, 604_800);
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "uirapia-sca-168h-threshold-{}-{nanos}",
            std::process::id()
        ));
        assert!(fs::create_dir_all(&dir).is_ok());
        let cache = dir.join(".uirapia-advisories.json");
        assert!(fs::write(&cache, "[]").is_ok());

        if let Ok(file) = fs::OpenOptions::new().write(true).open(&cache) {
            let age_48h = SystemTime::now()
                .checked_sub(std::time::Duration::from_secs(48 * 3600))
                .unwrap_or(SystemTime::UNIX_EPOCH);
            assert!(file.set_modified(age_48h).is_ok());
        }

        let default_status = inspect_advisory_cache(
            &cache,
            ".uirapia-advisories.json".to_string(),
            vec!["Cargo.lock".to_string()],
        );
        assert!(default_status.cache_valid);
        assert!(!default_status.sync_recommended);

        let custom_24h = inspect_advisory_cache_with_max_age(
            &cache,
            ".uirapia-advisories.json".to_string(),
            vec!["Cargo.lock".to_string()],
            24,
        );
        assert!(custom_24h.cache_valid);
        assert!(custom_24h.sync_recommended);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_cache_file_no_follow_rejects_symlink_and_nonblocks_fifo() {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "uirapia-sca-nofollow-{}-{nanos}",
            std::process::id()
        ));
        assert!(fs::create_dir_all(&dir).is_ok());

        let target = dir.join("real.json");
        let symlink_path = dir.join("link.json");
        assert!(fs::write(&target, "[]").is_ok());
        assert!(std::os::unix::fs::symlink(&target, &symlink_path).is_ok());

        // Kernel O_NOFOLLOW must reject symlink directly even without fs::symlink_metadata.
        assert_ne!(unix_cache_open_flags(), 0);
        assert!(
            open_cache_file_no_follow(&symlink_path).is_err(),
            "open_cache_file_no_follow must reject symlinks via O_NOFOLLOW"
        );

        let fifo_path = dir.join("cache.fifo");
        let mkfifo_ok = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .is_ok_and(|s| s.success());
        if mkfifo_ok {
            let opened = open_cache_file_no_follow(&fifo_path);
            assert!(
                opened.is_ok(),
                "O_NONBLOCK open of FIFO must return immediately without blocking: {opened:?}"
            );
            if let Ok(file) = opened {
                let meta = file.metadata();
                assert!(meta.is_ok_and(|m| !m.file_type().is_file()));
            }
            let load_err = load_validated_cache_entries(&fifo_path);
            assert!(load_err.is_err());
            assert!(
                load_err
                    .err()
                    .unwrap_or_default()
                    .contains("not a regular file")
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pep440_maven_and_alnum_prerelease_version_ordering() {
        assert_eq!(
            compare_ecosystem_versions("pypi", "1.2.3", "1.2.3.post1"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_ecosystem_versions("pypi", "1.2.3.post2", "1.2.3.post10"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_ecosystem_versions("pypi", "1.0.0.dev1", "1.0.0a1"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_ecosystem_versions("pypi", "1.0.0a2", "1.0.0a10"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_ecosystem_versions("pypi", "1.0.0a10", "1.0.0"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_ecosystem_versions("pypi", "9.9.9", "1!0.1.0"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_ecosystem_versions("maven", "5.3.18.RELEASE", "5.3.18"),
            std::cmp::Ordering::Equal
        );
        assert_eq!(
            compare_ecosystem_versions("maven", "5.3.18.FINAL", "5.3.18"),
            std::cmp::Ordering::Equal
        );
        assert_eq!(
            compare_ecosystem_versions("maven", "5.3.18.GA", "5.3.18"),
            std::cmp::Ordering::Equal
        );
        assert_eq!(
            compare_ecosystem_versions("maven", "5.3.17.RELEASE", "5.3.18"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            compare_ecosystem_versions("maven", "5.3.18-RC1", "5.3.18.RELEASE"),
            std::cmp::Ordering::Less
        );
        assert!(!is_ecosystem_version_vulnerable(
            "maven",
            "5.3.18.RELEASE",
            "5.3.18"
        ));
    }

    #[test]
    fn advisory_db_status_tracks_ssvc_counts_and_all_vulnrichment_states() {
        assert_eq!(
            classify_vulnrichment_status(false, false, 0, 0, None, 3600),
            "missing"
        );
        assert_eq!(
            classify_vulnrichment_status(true, false, 0, 0, None, 3600),
            "invalid"
        );
        assert_eq!(
            classify_vulnrichment_status(true, true, 0, 0, Some(0), 3600),
            "empty"
        );
        assert_eq!(
            classify_vulnrichment_status(true, true, 2, 0, Some(0), 3600),
            "unenriched"
        );
        assert_eq!(
            classify_vulnrichment_status(true, true, 2, 1, Some(3601), 3600),
            "stale"
        );
        assert_eq!(
            classify_vulnrichment_status(true, true, 2, 1, None, 3600),
            "stale"
        );
        assert_eq!(
            classify_vulnrichment_status(true, true, 2, 1, Some(3600), 3600),
            "fresh"
        );

        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "uirapia-sca-ssvc-status-{}-{nanos}",
            std::process::id()
        ));
        assert!(fs::create_dir_all(&dir).is_ok());
        let cache = dir.join(".uirapia-advisories.json");

        let mut e1 = builtin_entry(
            "pypi",
            "pillow",
            "10.0.1",
            "CVE-2023-4863",
            787,
            (Severity::Critical, 0.94, true),
            "Full SSVC entry",
        );
        e1.ssvc = SsvcSignals::new(
            Some(SsvcExploitation::Active),
            Some(uirapia_core::SsvcAutomatable::Yes),
            Some(uirapia_core::SsvcTechnicalImpact::Total),
        );
        let mut e2 = builtin_entry(
            "npm",
            "lodash",
            "4.17.21",
            "CVE-2021-23337",
            94,
            (Severity::High, 0.02, false),
            "Partial SSVC entry",
        );
        e2.ssvc = SsvcSignals::new(Some(SsvcExploitation::Poc), None, None);

        let encoded = serde_json::to_string(&vec![e1, e2]).unwrap_or_default();
        assert!(fs::write(&cache, encoded).is_ok());
        let st = inspect_advisory_cache(
            &cache,
            ".uirapia-advisories.json".to_string(),
            vec!["Cargo.lock".to_string()],
        );
        assert_eq!(st.ssvc_advisories_count, 2);
        assert_eq!(st.ssvc_complete_count, 1);
        assert_eq!(st.ssvc_active_exploitation_count, 1);
        assert_eq!(st.ssvc_automatable_count, 1);
        assert_eq!(st.vulnrichment_status, "fresh");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn summarize_advisories_counts_exact_kev_and_epss_boundaries() {
        let mk = |cve: &str, kev: Option<bool>, epss: Option<f64>| AdvisoryEntry {
            package: "pkg".to_string(),
            ecosystem: Some("npm".to_string()),
            fixed_version: Some("2.0.0".to_string()),
            ranges: Vec::new(),
            cve: cve.to_string(),
            aliases: Vec::new(),
            cwe: CweId::new(1395),
            severity: Severity::High,
            cvss_vector: None,
            cvss_score: None,
            epss,
            epss_percentile: None,
            kev,
            kev_date_added: None,
            kev_due_date: None,
            kev_ransomware_use: None,
            ssvc: None,
            summary: "test".to_string(),
        };
        let summary = summarize_advisories(&[
            mk("CVE-2026-0001", Some(true), Some(0.10)),
            mk("CVE-2026-0002", Some(false), Some(0.09)),
            mk("CVE-2026-0003", None, None),
            mk("CVE-2026-0004", Some(false), Some(0.50)),
        ]);
        assert_eq!(summary.kev_count, 1);
        assert_eq!(summary.high_epss_count, 2);
    }
}
