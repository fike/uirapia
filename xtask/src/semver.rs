// SPDX-License-Identifier: Apache-2.0

//! Shared strict `SemVer` 2.0.0 parsing, comparison, and tag validation for `xtask` (`#450`).

use std::cmp::Ordering;

const MAX_SEMVER_TAG_LEN: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreId {
    Numeric(u64),
    AlphaNum(String),
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::AlphaNum(_)) => Ordering::Less,
            (Self::AlphaNum(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::AlphaNum(a), Self::AlphaNum(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SemVer {
    pub(crate) major: u64,
    pub(crate) minor: u64,
    pub(crate) patch: u64,
    pre: Vec<PreId>,
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_core_num(segment: &str, version: &str) -> Result<u64, String> {
    if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "release version `{version}` contains non-numeric SemVer component `{segment}`"
        ));
    }
    if segment.len() > 1 && segment.starts_with('0') {
        return Err(format!(
            "release version `{version}` contains leading zero in SemVer component `{segment}`"
        ));
    }
    segment
        .parse::<u64>()
        .map_err(|_| format!("release version `{version}` component `{segment}` overflows u64"))
}

pub(crate) fn parse_semver(version: &str) -> Result<SemVer, String> {
    if version.is_empty() || version.len() > MAX_SEMVER_TAG_LEN {
        return Err(format!(
            "release version `{version}` must be 1..={MAX_SEMVER_TAG_LEN} characters"
        ));
    }
    if !version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(format!(
            "release version `{version}` contains invalid SemVer character (allowed: [0-9A-Za-z.-])"
        ));
    }
    let (core, pre_opt) = match version.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (version, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    let [maj, min, pat] = parts.as_slice() else {
        return Err(format!(
            "release version `{version}` must follow `MAJOR.MINOR.PATCH[-PRERELEASE]`"
        ));
    };
    let major = parse_core_num(maj, version)?;
    let minor = parse_core_num(min, version)?;
    let patch = parse_core_num(pat, version)?;
    let mut pre = Vec::new();
    if let Some(pre_raw) = pre_opt {
        if pre_raw.is_empty() {
            return Err(format!(
                "release version `{version}` has empty pre-release identifier"
            ));
        }
        for ident in pre_raw.split('.') {
            if ident.is_empty() {
                return Err(format!(
                    "release version `{version}` contains empty pre-release identifier"
                ));
            }
            if ident.bytes().all(|b| b.is_ascii_digit()) {
                if ident.len() > 1 && ident.starts_with('0') {
                    return Err(format!(
                        "release version `{version}` contains leading zero in numeric pre-release `{ident}`"
                    ));
                }
                let num = ident.parse::<u64>().map_err(|_| {
                    format!("release version `{version}` pre-release `{ident}` overflows u64")
                })?;
                pre.push(PreId::Numeric(num));
            } else {
                pre.push(PreId::AlphaNum(ident.to_string()));
            }
        }
    }
    Ok(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

pub(crate) fn validate_semver_tag(tag: &str) -> Result<String, String> {
    let version = tag
        .strip_prefix('v')
        .ok_or_else(|| format!("release tag `{tag}` must start with `v` (e.g. `v0.2.0`)"))?;
    let _ = parse_semver(version)?;
    Ok(tag.to_string())
}

/// Strips an optional leading `v` and validates strict `SemVer` `MAJOR.MINOR.PATCH[-PRERELEASE]`.
pub(crate) fn normalize_semver_version(raw: &str) -> Result<String, String> {
    let normalized = raw.strip_prefix('v').unwrap_or(raw);
    let _ = parse_semver(normalized)?;
    Ok(normalized.to_string())
}

#[cfg(test)]
mod tests {
    use super::{normalize_semver_version, parse_semver, validate_semver_tag};

    #[test]
    fn validates_strict_semver_tags_normalization_and_precedence() -> Result<(), String> {
        for valid in ["v0.4.0", "v0.4.0-rc.1", "v0.4.0-alpha.0", "v1.2.3-beta-1.2"] {
            assert_eq!(validate_semver_tag(valid)?, valid);
        }
        assert_eq!(normalize_semver_version("0.3.0")?, "0.3.0");
        assert_eq!(normalize_semver_version("v0.3.0-rc.1")?, "0.3.0-rc.1");

        for invalid in [
            "0.4.0",
            "v0.4.0-a/b",
            "v0.4.0-../evil",
            "v0.4.0-rc..1",
            "v0.4.0-",
            "v0.4.0-rc.01",
            "v01.2.3",
            "v0.4.0+meta",
            "v0.4.0\\x",
        ] {
            assert!(
                validate_semver_tag(invalid).is_err(),
                "expected rejection for `{invalid}`"
            );
        }
        for bad_norm in ["abc", "v0.3.0-rc.01", "v0.3.0-a b", "v01.0.0", "0.3.0-"] {
            assert!(
                normalize_semver_version(bad_norm).is_err(),
                "expected normalize rejection for `{bad_norm}`"
            );
        }

        let ordered = [
            "0.4.0-alpha",
            "0.4.0-alpha.1",
            "0.4.0-beta.2",
            "0.4.0-beta.10",
            "0.4.0-rc.1",
            "0.4.0",
            "0.4.1",
        ];
        for pair in ordered.windows(2) {
            if let [lhs, rhs] = pair {
                assert!(parse_semver(lhs)? < parse_semver(rhs)?, "{lhs} < {rhs}");
            }
        }
        assert!(parse_semver("0.2.0")? > parse_semver("0.1.0")?);
        assert!(parse_semver("0.1.0")? <= parse_semver("0.1.0")?);
        Ok(())
    }
}
