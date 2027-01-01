// SPDX-License-Identifier: Apache-2.0

//! Declarative `OSV.dev` sync privacy policy (`[advisories]` in `uirapia.toml`, `ADR 0019`):
//! closed ecosystem allowlist, zero-dependency linear glob matching, strict `https://`
//! `public_registries` authority/path-boundary validation, and opt-in `GOPRIVATE` parsing.

use crate::config::AdvisoriesSectionConfig;
use crate::error::CoreError;

/// Maximum number of `exclude_packages` rules accepted across config, CLI, and `GOPRIVATE`.
pub const MAX_EXCLUDE_PATTERNS: usize = 1_024;

/// Maximum byte length of a single package exclude pattern (including `<ecosystem>:` prefix).
pub const MAX_PATTERN_BYTES: usize = 256;

/// Maximum count of wildcard characters (`*` or `?`) allowed in a single package exclude pattern.
pub const MAX_WILDCARDS_PER_PATTERN: usize = 8;

/// Maximum number of corporate `public_registries` HTTPS URL prefixes accepted in `uirapia.toml`.
pub const MAX_PUBLIC_REGISTRIES: usize = 64;

const MAX_REGISTRY_URL_BYTES: usize = 2_048;

/// Closed allowlist of ecosystems recognized in `[advisories].exclude_packages` (`<ecosystem>:<glob>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PrivacyEcosystem {
    Any,
    Cargo,
    Npm,
    Pypi,
    Go,
    Maven,
    Packagist,
    Rubygems,
    Apk,
    Deb,
}

impl PrivacyEcosystem {
    /// Parses a rule prefix (`*`, `cargo`/`crates.io`, `npm`, `pypi`, `go`, `maven`, `packagist`,
    /// `rubygems`, `apk`/`alpine`, `deb`/`debian`/`ubuntu`), rejecting unknown identifiers.
    #[must_use]
    pub fn from_rule_prefix(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "*" => Some(Self::Any),
            "cargo" | "crates.io" => Some(Self::Cargo),
            "npm" => Some(Self::Npm),
            "pypi" => Some(Self::Pypi),
            "go" => Some(Self::Go),
            "maven" => Some(Self::Maven),
            "packagist" => Some(Self::Packagist),
            "rubygems" => Some(Self::Rubygems),
            "apk" | "alpine" => Some(Self::Apk),
            "deb" | "debian" | "ubuntu" => Some(Self::Deb),
            _ => None,
        }
    }

    /// Maps a local or `OSV` target ecosystem label (stripping optional `:release` suffixes such
    /// as `Alpine:v3.20` or `Debian:12`) to its canonical [`PrivacyEcosystem`].
    #[must_use]
    pub fn from_target_ecosystem(raw: &str) -> Option<Self> {
        let base = raw.split(':').next().unwrap_or(raw).trim();
        match base.to_ascii_lowercase().as_str() {
            "cargo" | "crates.io" => Some(Self::Cargo),
            "npm" => Some(Self::Npm),
            "pypi" => Some(Self::Pypi),
            "go" => Some(Self::Go),
            "maven" => Some(Self::Maven),
            "packagist" => Some(Self::Packagist),
            "rubygems" => Some(Self::Rubygems),
            "apk" | "alpine" | "wolfi" | "chainguard" => Some(Self::Apk),
            "deb" | "debian" | "ubuntu" => Some(Self::Deb),
            _ => None,
        }
    }
}

fn normalize_pypi_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_sep = false;
    for ch in raw.trim().chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !prev_sep {
                out.push('-');
                prev_sep = true;
            }
        } else if matches!(ch, '*' | '?') {
            out.push(ch);
            prev_sep = false;
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        }
    }
    out
}

fn normalize_cargo_token(raw: &str) -> String {
    raw.trim()
        .chars()
        .map(|ch| {
            if ch == '_' {
                '-'
            } else {
                ch.to_ascii_lowercase()
            }
        })
        .collect()
}

fn normalize_go_token(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed.split_once('/') {
        Some((host, rest)) => format!("{}/{rest}", host.to_ascii_lowercase()),
        None => trimmed.to_string(),
    }
}

fn normalize_for_ecosystem(eco: PrivacyEcosystem, raw: &str) -> String {
    match eco {
        PrivacyEcosystem::Pypi => normalize_pypi_token(raw),
        PrivacyEcosystem::Cargo => normalize_cargo_token(raw),
        PrivacyEcosystem::Go => normalize_go_token(raw),
        PrivacyEcosystem::Any
        | PrivacyEcosystem::Npm
        | PrivacyEcosystem::Maven
        | PrivacyEcosystem::Packagist
        | PrivacyEcosystem::Rubygems
        | PrivacyEcosystem::Apk
        | PrivacyEcosystem::Deb => raw.trim().to_ascii_lowercase(),
    }
}

/// Iterative bounded glob matcher supporting `*` (including `/` and `:`) and `?` without
/// regex compilation, recursion, or backtracking `while` loops.
///
/// # Examples
///
/// ```
/// use uirapia_core::match_package_glob;
///
/// assert!(match_package_glob("@acme/*", "@acme/internal-sdk"));
/// assert!(match_package_glob("com.acme.*:*", "com.acme.auth:token-lib"));
/// assert!(match_package_glob("pkg-?", "pkg-1"));
/// assert!(!match_package_glob("pkg-?", "pkg-12"));
/// ```
#[must_use]
pub fn match_package_glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![false; p.len() + 1];
    if let Some(first) = dp.first_mut() {
        *first = true;
    }
    for (idx, &pc) in p.iter().enumerate() {
        if pc != '*' {
            break;
        }
        if let Some(slot) = dp.get_mut(idx + 1) {
            *slot = true;
        }
    }
    for &tc in &t {
        let mut next = vec![false; p.len() + 1];
        for (idx, &pc) in p.iter().enumerate() {
            let matched = if pc == '*' {
                next.get(idx).copied().unwrap_or(false) || dp.get(idx + 1).copied().unwrap_or(false)
            } else {
                (pc == '?' || pc == tc) && dp.get(idx).copied().unwrap_or(false)
            };
            if let Some(slot) = next.get_mut(idx + 1) {
                *slot = matched;
            }
        }
        dp = next;
    }
    dp.last().copied().unwrap_or(false)
}

/// Validated `<ecosystem>:<glob>` package exclusion rule used by `uirapia advisories sync`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageExcludeRule {
    ecosystem: PrivacyEcosystem,
    raw_pattern: String,
    normalized_pattern: String,
}

impl PackageExcludeRule {
    /// Parses and validates a single `<ecosystem>:<glob>` rule (or `*:<glob>` for all ecosystems).
    ///
    /// # Examples
    ///
    /// ```
    /// use uirapia_core::PackageExcludeRule;
    ///
    /// let pypi = PackageExcludeRule::parse("pypi:acme-*")?;
    /// assert!(pypi.matches("pypi", "Acme_Core", "Acme_Core"));
    /// assert!(!pypi.matches("npm", "acme-core", "acme-core"));
    /// # Ok::<(), uirapia_core::CoreError>(())
    /// ```
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        if raw.len() > MAX_PATTERN_BYTES {
            return Err(CoreError::InvalidInput(format!(
                "invalid `advisories.exclude_packages` entry: exceeds {MAX_PATTERN_BYTES} bytes"
            )));
        }
        if raw.chars().any(char::is_control) {
            return Err(CoreError::InvalidInput(
                "invalid `advisories.exclude_packages` entry: control characters are disallowed"
                    .to_string(),
            ));
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidInput(
                "invalid `advisories.exclude_packages` entry: pattern cannot be empty".to_string(),
            ));
        }
        if trimmed.chars().any(char::is_whitespace) {
            return Err(CoreError::InvalidInput(
                "invalid `advisories.exclude_packages` entry: whitespace is disallowed".to_string(),
            ));
        }
        let Some((eco_raw, pat_raw)) = trimmed.split_once(':') else {
            return Err(CoreError::InvalidInput(
                "invalid `advisories.exclude_packages` entry: expected `<ecosystem>:<glob>`"
                    .to_string(),
            ));
        };
        let Some(ecosystem) = PrivacyEcosystem::from_rule_prefix(eco_raw) else {
            return Err(CoreError::InvalidInput(format!(
                "invalid `advisories.exclude_packages` ecosystem prefix `{eco_raw}`"
            )));
        };
        if pat_raw.is_empty() {
            return Err(CoreError::InvalidInput(
                "invalid `advisories.exclude_packages` entry: glob after `:` cannot be empty"
                    .to_string(),
            ));
        }
        let wildcard_count = pat_raw.chars().filter(|ch| matches!(ch, '*' | '?')).count();
        if wildcard_count > MAX_WILDCARDS_PER_PATTERN {
            return Err(CoreError::InvalidInput(format!(
                "invalid `advisories.exclude_packages` entry: exceeds {MAX_WILDCARDS_PER_PATTERN} wildcards"
            )));
        }
        let normalized_pattern = normalize_for_ecosystem(ecosystem, pat_raw);
        Ok(Self {
            ecosystem,
            raw_pattern: trimmed.to_string(),
            normalized_pattern,
        })
    }

    /// Returns the parsed ecosystem scope for this rule.
    #[must_use]
    pub const fn ecosystem(&self) -> PrivacyEcosystem {
        self.ecosystem
    }

    /// Returns the validated rule string as configured.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw_pattern
    }

    /// Returns `true` when this rule matches `(target_eco, raw_name, osv_name)` using
    /// ecosystem-aware normalization.
    #[must_use]
    pub fn matches(&self, target_eco: &str, raw_name: &str, osv_name: &str) -> bool {
        let target = PrivacyEcosystem::from_target_ecosystem(target_eco);
        if self.ecosystem != PrivacyEcosystem::Any && target != Some(self.ecosystem) {
            return false;
        }
        match self.ecosystem {
            PrivacyEcosystem::Apk | PrivacyEcosystem::Deb => {
                let raw_norm = normalize_for_ecosystem(self.ecosystem, raw_name);
                let osv_norm = normalize_for_ecosystem(self.ecosystem, osv_name);
                match_package_glob(&self.normalized_pattern, &raw_norm)
                    || match_package_glob(&self.normalized_pattern, &osv_norm)
            }
            PrivacyEcosystem::Go
            | PrivacyEcosystem::Maven
            | PrivacyEcosystem::Cargo
            | PrivacyEcosystem::Npm
            | PrivacyEcosystem::Pypi
            | PrivacyEcosystem::Packagist
            | PrivacyEcosystem::Rubygems => {
                let candidate = normalize_for_ecosystem(self.ecosystem, osv_name);
                match_package_glob(&self.normalized_pattern, &candidate)
            }
            PrivacyEcosystem::Any => self.matches_any_ecosystem(target, raw_name, osv_name),
        }
    }

    fn matches_any_ecosystem(
        &self,
        target: Option<PrivacyEcosystem>,
        raw_name: &str,
        osv_name: &str,
    ) -> bool {
        match target {
            Some(PrivacyEcosystem::Go | PrivacyEcosystem::Maven) => match_package_glob(
                &self.normalized_pattern,
                &osv_name.trim().to_ascii_lowercase(),
            ),
            Some(eco @ (PrivacyEcosystem::Pypi | PrivacyEcosystem::Cargo)) => {
                let pat = normalize_for_ecosystem(eco, &self.normalized_pattern);
                let osv_norm = normalize_for_ecosystem(eco, osv_name);
                let raw_norm = normalize_for_ecosystem(eco, raw_name);
                match_package_glob(&pat, &osv_norm) || match_package_glob(&pat, &raw_norm)
            }
            _ => {
                match_package_glob(
                    &self.normalized_pattern,
                    &raw_name.trim().to_ascii_lowercase(),
                ) || match_package_glob(
                    &self.normalized_pattern,
                    &osv_name.trim().to_ascii_lowercase(),
                )
            }
        }
    }
}

fn parse_valid_host_and_port(authority: &str) -> Option<(String, Option<u16>)> {
    if authority.contains('@') {
        return None;
    }
    let (host, port_suffix) = if authority.starts_with('[') {
        let close_idx = authority.find(']')?;
        let inner = authority.get(1..close_idx)?;
        if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            return None;
        }
        let host = authority.get(..=close_idx)?.to_ascii_lowercase();
        let rest = authority.get(close_idx + 1..)?;
        (host, rest)
    } else {
        let (raw_host, port_str) = match authority.split_once(':') {
            Some((_, "")) => return None,
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if raw_host.is_empty()
            || raw_host
                .split('.')
                .any(|lbl| lbl.is_empty() || lbl.starts_with('-') || lbl.ends_with('-'))
            || !raw_host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return None;
        }
        let port = match port_str {
            None => None,
            Some(p) => parse_non_default_port(p).ok()?,
        };
        return Some((raw_host.to_ascii_lowercase(), port));
    };
    let port = if port_suffix.is_empty() {
        None
    } else {
        parse_non_default_port(port_suffix.strip_prefix(':')?).ok()?
    };
    Some((host, port))
}

fn parse_non_default_port(port_str: &str) -> Result<Option<u16>, ()> {
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(());
    }
    let port: u16 = port_str.parse().map_err(|_| ())?;
    if port == 0 {
        return Err(());
    }
    Ok((port != 443).then_some(port))
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn has_disallowed_percent_encoding(raw: &str) -> bool {
    raw.as_bytes().windows(3).any(|w| {
        matches!(w, [b'%', h1, h2] if matches!(
            (decode_hex_nibble(*h1), decode_hex_nibble(*h2)),
            (Some(hi), Some(lo)) if {
                let decoded = (hi << 4) | lo;
                decoded == b'\\' || decoded <= 0x1f || decoded == 0x7f
            }
        ))
    })
}

fn is_dot_traversal_segment(seg: &str) -> bool {
    seg == "."
        || seg == ".."
        || seg.eq_ignore_ascii_case("%2e")
        || seg.eq_ignore_ascii_case("%2e%2e")
        || seg.eq_ignore_ascii_case(".%2e")
        || seg.eq_ignore_ascii_case("%2e.")
}

fn has_dot_traversal_in_segment(seg: &str) -> bool {
    seg.to_ascii_lowercase()
        .split("%2f")
        .any(is_dot_traversal_segment)
}

fn normalize_registry_path(raw_path: &str) -> Option<String> {
    if has_disallowed_percent_encoding(raw_path) {
        return None;
    }
    let trimmed = raw_path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Some(String::new());
    }
    let rest = trimmed.strip_prefix('/')?;
    for seg in rest.split('/') {
        if seg.is_empty() || has_dot_traversal_in_segment(seg) {
            return None;
        }
    }
    Some(trimmed.to_string())
}

/// Strictly parses an `https://` URL into `(lowercase_host, non_default_port, normalized_path)`,
/// rejecting non-`https://` schemes, userinfo `@`, whitespace, control chars, backslashes,
/// percent-encoded backslashes (`%5c`) / control bytes (`%00`..`%1f`, `%7f`), and ambiguous `.` /
/// `..` / `%2e` / `%2f`-split traversal or empty path segments. Optional `?query` / `#fragment`
/// suffixes are stripped after the path for candidate lockfile URL comparison.
///
/// # Examples
///
/// ```
/// use uirapia_core::parse_https_url_host_port_path;
///
/// assert_eq!(
///     parse_https_url_host_port_path("https://Artifactory.Corp:443/api/npm/npm-virtual/?foo=1"),
///     Some(("artifactory.corp".to_string(), None, "/api/npm/npm-virtual".to_string()))
/// );
/// assert_eq!(parse_https_url_host_port_path("https://user@registry.npmjs.org/"), None);
/// assert_eq!(parse_https_url_host_port_path("http://registry.npmjs.org/"), None);
/// ```
#[must_use]
pub fn parse_https_url_host_port_path(raw: &str) -> Option<(String, Option<u16>, String)> {
    if raw.len() > MAX_REGISTRY_URL_BYTES || raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.chars().any(char::is_whitespace)
        || trimmed.contains('\\')
        || has_disallowed_percent_encoding(trimmed)
    {
        return None;
    }
    let scheme = trimmed.get(..8)?;
    if !scheme.eq_ignore_ascii_case("https://") {
        return None;
    }
    let after_scheme = trimmed.get(8..)?;
    let delim_idx = after_scheme.find(['/', '?', '#']);
    let (authority, path_and_tail) = match delim_idx {
        Some(idx) => (after_scheme.get(..idx)?, after_scheme.get(idx..)?),
        None => (after_scheme, ""),
    };
    let (host, port) = parse_valid_host_and_port(authority)?;
    let raw_path = if path_and_tail.starts_with('/') {
        let qf_idx = path_and_tail.find(['?', '#']);
        match qf_idx {
            Some(idx) => path_and_tail.get(..idx)?,
            None => path_and_tail,
        }
    } else {
        ""
    };
    let path = normalize_registry_path(raw_path)?;
    Some((host, port, path))
}

/// Validated `https://` prefix representing an operator-declared corporate proxy/mirror allowed
/// to be treated as `VerifiedPublic` during `uirapia advisories sync`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicRegistryPrefix {
    host: String,
    port: Option<u16>,
    path: String,
}

impl PublicRegistryPrefix {
    /// Parses and validates an `https://` registry prefix URL (disallowing userinfo `@`, query
    /// strings, fragments, backslashes, control chars, whitespace, and traversal segments).
    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        if raw.len() > MAX_REGISTRY_URL_BYTES {
            return Err(CoreError::InvalidInput(format!(
                "invalid `advisories.public_registries` URL: exceeds {MAX_REGISTRY_URL_BYTES} bytes"
            )));
        }
        if raw.chars().any(char::is_control) {
            return Err(CoreError::InvalidInput(
                "invalid `advisories.public_registries` URL: control characters are disallowed"
                    .to_string(),
            ));
        }
        let trimmed = raw.trim();
        if trimmed.contains(['?', '#']) {
            return Err(CoreError::InvalidInput(
                "invalid `advisories.public_registries` URL: query strings `?` and fragments `#` are disallowed"
                    .to_string(),
            ));
        }
        let Some((host, port, path)) = parse_https_url_host_port_path(trimmed) else {
            return Err(CoreError::InvalidInput(
                "invalid `advisories.public_registries` URL: expected strict `https://host[:port][/path]` without userinfo `@` or traversal segments"
                    .to_string(),
            ));
        };
        Ok(Self { host, port, path })
    }

    /// Returns `true` when `candidate_url` shares this exact `https://` host/port and matches
    /// `path` on a `/` segment boundary.
    ///
    /// # Examples
    ///
    /// ```
    /// use uirapia_core::PublicRegistryPrefix;
    ///
    /// let prefix = PublicRegistryPrefix::parse("https://artifactory.corp/npm")?;
    /// assert!(prefix.matches_url("https://artifactory.corp/npm/lodash"));
    /// assert!(!prefix.matches_url("https://artifactory.corp/npm-private/secret"));
    /// # Ok::<(), uirapia_core::CoreError>(())
    /// ```
    #[must_use]
    pub fn matches_url(&self, candidate_url: &str) -> bool {
        let Some((cand_host, cand_port, cand_path)) = parse_https_url_host_port_path(candidate_url)
        else {
            return false;
        };
        if cand_host != self.host || cand_port != self.port {
            return false;
        }
        if self.path.is_empty() {
            return true;
        }
        cand_path == self.path
            || cand_path
                .strip_prefix(&self.path)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Parses comma-separated Go `GOPRIVATE` module prefix globs into validated `go:*` exclude rules.
///
/// For each entry without a trailing `*`, emits both the exact module rule (`go:<pat>`) and the
/// subtree rule (`go:<pat>/*`) so `github.com/acme` matches `github.com/acme/lib` without
/// matching `github.com/acme-oss/lib`.
pub fn parse_goprivate_patterns(raw: &str) -> Result<Vec<PackageExcludeRule>, CoreError> {
    let mut rules = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains(':') {
            return Err(CoreError::InvalidInput(
                "invalid `GOPRIVATE` entry: `:` is not permitted in module prefix globs"
                    .to_string(),
            ));
        }
        let clean = trimmed.trim_end_matches('/');
        if clean.is_empty() {
            return Err(CoreError::InvalidInput(
                "invalid `GOPRIVATE` entry: empty module prefix".to_string(),
            ));
        }
        if rules.len() >= MAX_EXCLUDE_PATTERNS {
            return Err(CoreError::InvalidInput(format!(
                "invalid `GOPRIVATE`: exceeds {MAX_EXCLUDE_PATTERNS} total exclude rules"
            )));
        }
        rules.push(PackageExcludeRule::parse(&format!("go:{clean}"))?);
        if !clean.ends_with('*') {
            if rules.len() >= MAX_EXCLUDE_PATTERNS {
                return Err(CoreError::InvalidInput(format!(
                    "invalid `GOPRIVATE`: exceeds {MAX_EXCLUDE_PATTERNS} total exclude rules"
                )));
            }
            rules.push(PackageExcludeRule::parse(&format!("go:{clean}/*"))?);
        }
    }
    Ok(rules)
}

/// Compiled outbound privacy policy applied during `uirapia advisories sync` (`ADR 0019`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OsvPrivacyPolicy {
    exclude_rules: Vec<PackageExcludeRule>,
    public_registries: Vec<PublicRegistryPrefix>,
    only_verified_public: bool,
}

impl OsvPrivacyPolicy {
    /// Compiles and validates an [`OsvPrivacyPolicy`] from `uirapia.toml` `[advisories]`.
    pub fn from_advisories_config(cfg: &AdvisoriesSectionConfig) -> Result<Self, CoreError> {
        if cfg.exclude_packages.len() > MAX_EXCLUDE_PATTERNS {
            return Err(CoreError::InvalidInput(format!(
                "invalid `advisories.exclude_packages`: exceeds {MAX_EXCLUDE_PATTERNS} entries"
            )));
        }
        if cfg.public_registries.len() > MAX_PUBLIC_REGISTRIES {
            return Err(CoreError::InvalidInput(format!(
                "invalid `advisories.public_registries`: exceeds {MAX_PUBLIC_REGISTRIES} entries"
            )));
        }
        let mut exclude_rules = Vec::with_capacity(cfg.exclude_packages.len());
        for raw in &cfg.exclude_packages {
            exclude_rules.push(PackageExcludeRule::parse(raw)?);
        }
        let mut public_registries = Vec::with_capacity(cfg.public_registries.len());
        for raw in &cfg.public_registries {
            public_registries.push(PublicRegistryPrefix::parse(raw)?);
        }
        Ok(Self {
            exclude_rules,
            public_registries,
            only_verified_public: cfg.only_verified_public,
        })
    }

    /// Appends validated CLI `--exclude-package` rules, enforcing the combined
    /// [`MAX_EXCLUDE_PATTERNS`] limit.
    pub fn with_extra_excludes(&mut self, raw_patterns: &[String]) -> Result<(), CoreError> {
        if self.exclude_rules.len().saturating_add(raw_patterns.len()) > MAX_EXCLUDE_PATTERNS {
            return Err(CoreError::InvalidInput(format!(
                "invalid `exclude_packages`: exceeds {MAX_EXCLUDE_PATTERNS} total rules"
            )));
        }
        for raw in raw_patterns {
            self.exclude_rules.push(PackageExcludeRule::parse(raw)?);
        }
        Ok(())
    }

    /// Appends Go exclude rules parsed from an opt-in `GOPRIVATE` environment variable.
    pub fn with_goprivate(&mut self, raw_goprivate: &str) -> Result<(), CoreError> {
        let extra = parse_goprivate_patterns(raw_goprivate)?;
        if self.exclude_rules.len().saturating_add(extra.len()) > MAX_EXCLUDE_PATTERNS {
            return Err(CoreError::InvalidInput(format!(
                "invalid `GOPRIVATE`: exceeds {MAX_EXCLUDE_PATTERNS} total exclude rules"
            )));
        }
        self.exclude_rules.extend(extra);
        Ok(())
    }

    /// Overrides whether `UnknownOrigin` dependencies are withheld from `OSV.dev`.
    pub fn set_only_verified_public(&mut self, enabled: bool) {
        self.only_verified_public = enabled;
    }

    /// Returns `true` when only `VerifiedPublic` packages may be sent to `OSV.dev`.
    #[must_use]
    pub const fn only_verified_public(&self) -> bool {
        self.only_verified_public
    }

    /// Returns `true` when any exclude rule matches `(ecosystem, raw_name, osv_name)`.
    #[must_use]
    pub fn is_package_excluded(&self, ecosystem: &str, raw_name: &str, osv_name: &str) -> bool {
        self.exclude_rules
            .iter()
            .any(|rule| rule.matches(ecosystem, raw_name, osv_name))
    }

    /// Returns `true` when `url` matches an operator-declared `public_registries` HTTPS prefix.
    #[must_use]
    pub fn matches_public_registry(&self, url: &str) -> bool {
        self.public_registries
            .iter()
            .any(|prefix| prefix.matches_url(url))
    }

    /// Returns the number of compiled package exclusion rules.
    #[must_use]
    pub const fn exclude_rule_count(&self) -> usize {
        self.exclude_rules.len()
    }

    /// Returns the number of compiled corporate `public_registries` prefixes.
    #[must_use]
    pub const fn public_registry_count(&self) -> usize {
        self.public_registries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_package_glob_handles_wildcards_and_non_matches() {
        assert!(match_package_glob("", ""));
        assert!(match_package_glob("*", ""));
        assert!(match_package_glob("**", ""));
        assert!(match_package_glob("a*", "axx"));
        assert!(match_package_glob("a", "a"));
        assert!(match_package_glob("***", "anything/with:chars"));
        assert!(match_package_glob("@acme/*", "@acme/sdk"));
        assert!(match_package_glob("a*b*c", "axbybzc"));
        assert!(match_package_glob("ab*cd", "abxxcd"));
        assert!(!match_package_glob("ab*cd", "abxxce"));
        assert!(match_package_glob("a*bc*d", "axbbybcyd"));
        assert!(match_package_glob("pkg-?", "pkg-1"));
        assert!(!match_package_glob("pkg-?", "pkg-"));
        assert!(!match_package_glob("pkg-?", "pkg-12"));
        assert!(!match_package_glob("a*b", "axc"));
        assert!(match_package_glob("a*b", "ab"));
        assert!(!match_package_glob("", "a"));
    }

    #[test]
    fn exclude_rule_normalizes_per_ecosystem() {
        let pypi = PackageExcludeRule::parse("PYPI:Acme_Core");
        assert!(pypi.is_ok());
        if let Ok(r) = pypi {
            assert!(r.matches("pypi", "acme.core", "acme.core"));
            assert!(r.matches("PyPI", "ACME__CORE", "ACME__CORE"));
            assert!(r.matches("pypi", "acme-core", "acme-core"));
            assert!(!r.matches("pypi", "other-pkg", "other-pkg"));
            assert!(!r.matches("npm", "acme-core", "acme-core"));
        }

        assert_eq!(normalize_pypi_token("Acme___Core"), "acme-core");
        assert_eq!(normalize_pypi_token("a._-b"), "a-b");
        assert_eq!(normalize_pypi_token("a_*_b"), "a-*-b");
        assert_eq!(normalize_cargo_token("Acme_Core"), "acme-core");

        let pypi_glob = PackageExcludeRule::parse("pypi:a_*_b");
        assert!(pypi_glob.is_ok());
        if let Ok(r) = pypi_glob {
            assert!(r.matches("pypi", "a_x_b", "a_x_b"));
            assert!(r.matches("pypi", "a.x-b", "a.x-b"));
        }

        let cargo = PackageExcludeRule::parse("crates.io:acme_*");
        assert!(cargo.is_ok());
        if let Ok(r) = cargo {
            assert!(r.matches("cargo", "acme-utils", "acme-utils"));
            assert!(r.matches("cargo", "acme_utils", "acme_utils"));
            assert!(!r.matches("cargo", "other-crate", "other-crate"));
            assert!(!r.matches("pypi", "acme-utils", "acme-utils"));
        }

        let packagist = PackageExcludeRule::parse("packagist:acme/*");
        assert!(packagist.is_ok());
        if let Ok(r) = packagist {
            assert!(r.matches("packagist", "acme/sdk", "acme/sdk"));
            assert!(!r.matches("packagist", "vendor/public", "vendor/public"));
            assert!(!r.matches("npm", "acme/sdk", "acme/sdk"));
        }

        let rubygems = PackageExcludeRule::parse("rubygems:acme_*");
        assert!(rubygems.is_ok());
        if let Ok(r) = rubygems {
            assert!(r.matches("rubygems", "acme_gem", "acme_gem"));
            assert!(!r.matches("rubygems", "rails", "rails"));
            assert!(!r.matches("cargo", "acme_gem", "acme_gem"));
        }

        let go = PackageExcludeRule::parse("go:GitHub.com/Acme/*");
        assert!(go.is_ok());
        if let Ok(r) = go {
            assert!(r.matches("go", "short", "github.com/Acme/svc"));
            assert!(!r.matches("go", "short", "github.com/acme/svc"));
            assert!(!r.matches("go", "Acme/short", "github.com/other/short"));
        }

        let maven = PackageExcludeRule::parse("maven:com.Acme.*:*");
        assert!(maven.is_ok());
        if let Ok(r) = maven {
            assert!(r.matches("maven", "secret", "com.acme.auth:secret"));
            assert!(!r.matches("maven", "com.acme.auth", "org.public:com.acme.auth"));
        }

        let apk = PackageExcludeRule::parse("alpine:acme-*");
        assert!(apk.is_ok());
        if let Ok(r) = apk {
            assert!(r.matches("Alpine:v3.20", "acme-bin", "origin-pkg"));
            assert!(r.matches("Alpine:v3.20", "bin-pkg", "acme-origin"));
            assert!(r.matches("Wolfi", "acme-cli", "acme-cli"));
            assert!(!r.matches("Debian:12", "acme-bin", "acme-bin"));
        }

        let deb = PackageExcludeRule::parse("ubuntu:corp-*");
        assert!(deb.is_ok());
        if let Ok(r) = deb {
            assert!(r.matches("Debian:12", "corp-agent", "other"));
            assert!(r.matches("Ubuntu:24.04", "libcorp", "corp-source"));
        }
    }

    #[test]
    fn exclude_rule_any_ecosystem_and_bounds() {
        let any = PackageExcludeRule::parse("*:acme-*");
        assert!(any.is_ok());
        if let Ok(r) = any {
            assert_eq!(r.as_str(), "*:acme-*");
            assert_eq!(r.ecosystem(), PrivacyEcosystem::Any);
            assert!(r.matches("pypi", "Acme_Pkg", "Acme_Pkg"));
            assert!(r.matches("pypi", "acme_raw", "other_osv"));
            assert!(r.matches("pypi", "other_raw", "acme_osv"));
            assert!(!r.matches("pypi", "other_raw", "other_osv"));
            assert!(r.matches("cargo", "acme_pkg", "acme_pkg"));
            assert!(r.matches("npm", "acme-pkg", "acme-pkg"));
            assert!(!r.matches("npm", "lodash", "lodash"));
            assert!(r.matches("Debian:12", "acme-pkg", "other"));
            assert!(r.matches("go", "pkg", "acme-mod"));
            assert!(!r.matches("go", "acme-short", "github.com/other/short"));
        }

        for bad in [
            "",
            "   ",
            "no-colon",
            "nmp:@acme/*",
            "npm:",
            "npm:bad pattern",
            "npm:bad\npat",
            "npm:a*b*c*d*e*f*g*h*i*j",
        ] {
            assert!(
                PackageExcludeRule::parse(bad).is_err(),
                "expected rejection for `{bad}`"
            );
        }
        let exact_wildcards = "npm:a*b*c*d*e*f*g*h*i";
        assert!(PackageExcludeRule::parse(exact_wildcards).is_ok());
        let exact_len = format!("npm:{}", "a".repeat(MAX_PATTERN_BYTES - 4));
        assert_eq!(exact_len.len(), MAX_PATTERN_BYTES);
        assert!(PackageExcludeRule::parse(&exact_len).is_ok());
        let too_long = format!("npm:{}", "a".repeat(MAX_PATTERN_BYTES));
        assert!(PackageExcludeRule::parse(&too_long).is_err());
    }

    #[test]
    fn public_registry_prefix_enforces_https_authority_and_segment_boundaries() {
        let root_ok = PublicRegistryPrefix::parse("HTTPS://Artifactory.Corp:443/");
        assert!(root_ok.is_ok());
        if let Ok(p) = root_ok {
            assert!(p.matches_url("https://artifactory.corp/api/npm/foo"));
            assert!(p.matches_url("https://artifactory.corp:443/api/npm/foo?x=1"));
            assert!(!p.matches_url("https://artifactory.corp:8443/api/npm/foo"));
            assert!(!p.matches_url("https://artifactory.corp.evil.com/api/npm/foo"));
            assert!(!p.matches_url("https://user:pass@artifactory.corp/api/npm/foo"));
            assert!(!p.matches_url("http://artifactory.corp/api/npm/foo"));
        }

        let path_ok = PublicRegistryPrefix::parse("https://artifactory.corp/api/npm/npm-virtual/");
        assert!(path_ok.is_ok());
        if let Ok(p) = path_ok {
            assert!(p.matches_url("https://artifactory.corp/api/npm/npm-virtual"));
            assert!(p.matches_url("https://artifactory.corp/api/npm/npm-virtual/lodash"));
            assert!(!p.matches_url("https://artifactory.corp/api/npm/npm-virtual-private/lodash"));
            assert!(
                !p.matches_url("https://artifactory.corp/api/npm/npm-virtual/../private/lodash")
            );
        }

        let ipv6_ok = PublicRegistryPrefix::parse("https://[::1]:8443/npm");
        assert!(ipv6_ok.is_ok());
        if let Ok(p) = ipv6_ok {
            assert!(p.matches_url("https://[::1]:8443/npm/pkg"));
            assert!(!p.matches_url("https://[::1]/npm/pkg"));
        }

        assert_eq!(
            parse_https_url_host_port_path("https://evil.com?@registry.npmjs.org"),
            Some(("evil.com".to_string(), None, String::new()))
        );
        let exact_url = format!("https://a.io/{}", "p".repeat(MAX_REGISTRY_URL_BYTES - 13));
        assert_eq!(exact_url.len(), MAX_REGISTRY_URL_BYTES);
        assert!(parse_https_url_host_port_path(&exact_url).is_some());
        assert!(PublicRegistryPrefix::parse(&exact_url).is_ok());
        let over_url = format!("{exact_url}x");
        assert!(parse_https_url_host_port_path(&over_url).is_none());
        assert!(PublicRegistryPrefix::parse(&over_url).is_err());
        assert_eq!(parse_https_url_host_port_path("https://"), None);
        assert_eq!(parse_https_url_host_port_path("https://a.io/\n"), None);
        assert_eq!(parse_https_url_host_port_path("https://a b.io/x"), None);
        assert_eq!(parse_https_url_host_port_path("https://a.io/x y"), None);
        assert_eq!(parse_https_url_host_port_path("https://a.io\\x"), None);
        assert_eq!(parse_https_url_host_port_path(""), None);

        for bad in [
            "",
            "https://",
            "http://artifactory.corp/npm",
            "https://user@artifactory.corp/npm",
            "https://artifactory.corp/npm?x=1",
            "https://artifactory.corp/npm#frag",
            "https://artifactory.corp\\npm",
            "https://artifactory.corp:0/npm",
            "https://artifactory.corp:0443/npm",
            "https://artifactory.corp:/npm",
            "https://artifactory..corp/npm",
            "https://artifactory.corp./npm",
            "https://-bad.corp/npm",
            "https://bad-.corp/npm",
            "https://artifactory.corp/a//b",
            "https://artifactory.corp/a/../b",
            "https://artifactory.corp/a/./b",
            "https://artifactory.corp/a\nb",
            "https://artifactory.corp/a b",
            "https://[]/npm",
        ] {
            assert!(
                PublicRegistryPrefix::parse(bad).is_err(),
                "expected rejection for `{bad}`"
            );
        }
    }

    #[test]
    fn goprivate_and_policy_caps_work_fail_closed() {
        let parsed = parse_goprivate_patterns("github.com/acme, gitlab.corp.example/* , ");
        assert!(parsed.is_ok());
        if let Ok(rules) = parsed {
            assert_eq!(rules.len(), 3);
            assert!(
                rules
                    .iter()
                    .any(|r| r.matches("go", "x", "github.com/acme"))
            );
            assert!(
                rules
                    .iter()
                    .any(|r| r.matches("go", "x", "github.com/acme/lib"))
            );
            assert!(
                !rules
                    .iter()
                    .any(|r| r.matches("go", "x", "github.com/acme-oss/lib"))
            );
            assert!(
                rules
                    .iter()
                    .any(|r| r.matches("go", "x", "gitlab.corp.example/team/svc"))
            );
        }

        for bad in [
            "github.com/a b",
            "github.com/a\nb",
            "go:github.com/acme",
            "/",
            "a\tb",
        ] {
            assert!(parse_goprivate_patterns(bad).is_err());
        }

        let exact_excludes_cfg = AdvisoriesSectionConfig {
            exclude_packages: (0..MAX_EXCLUDE_PATTERNS)
                .map(|i| format!("npm:pkg-{i}"))
                .collect(),
            public_registries: (0..MAX_PUBLIC_REGISTRIES)
                .map(|i| format!("https://reg-{i}.example.com"))
                .collect(),
            ..Default::default()
        };
        let full_policy = OsvPrivacyPolicy::from_advisories_config(&exact_excludes_cfg);
        assert!(full_policy.is_ok());
        if let Ok(mut fp) = full_policy {
            assert_eq!(fp.exclude_rule_count(), MAX_EXCLUDE_PATTERNS);
            assert_eq!(fp.public_registry_count(), MAX_PUBLIC_REGISTRIES);
            assert!(fp.matches_public_registry("https://reg-0.example.com/npm/lodash"));
            assert!(!fp.matches_public_registry("https://evil.example.com/npm/lodash"));
            assert!(fp.with_extra_excludes(&[]).is_ok());
            assert!(
                fp.with_extra_excludes(&["npm:overflow".to_string()])
                    .is_err()
            );
            assert!(fp.with_goprivate("").is_ok());
            assert!(fp.with_goprivate("git.internal/overflow/*").is_err());
        }

        let too_many_excludes = AdvisoriesSectionConfig {
            exclude_packages: (0..=MAX_EXCLUDE_PATTERNS)
                .map(|i| format!("npm:pkg-{i}"))
                .collect(),
            ..Default::default()
        };
        assert!(OsvPrivacyPolicy::from_advisories_config(&too_many_excludes).is_err());

        let too_many_regs = AdvisoriesSectionConfig {
            public_registries: (0..=MAX_PUBLIC_REGISTRIES)
                .map(|i| format!("https://reg-{i}.example.com"))
                .collect(),
            ..Default::default()
        };
        assert!(OsvPrivacyPolicy::from_advisories_config(&too_many_regs).is_err());

        let mut policy = OsvPrivacyPolicy::default();
        assert!(!policy.only_verified_public());
        policy.set_only_verified_public(true);
        assert!(policy.only_verified_public());
        assert!(
            policy
                .with_extra_excludes(&["npm:@acme/*".to_string()])
                .is_ok()
        );
        assert_eq!(policy.exclude_rule_count(), 1);
        assert!(policy.is_package_excluded("npm", "@acme/sdk", "@acme/sdk"));
        assert!(!policy.is_package_excluded("npm", "lodash", "lodash"));
        assert!(policy.with_goprivate("git.internal/core").is_ok());
        assert_eq!(policy.exclude_rule_count(), 3);
        assert!(policy.is_package_excluded("go", "core", "git.internal/core/v2"));
    }

    #[test]
    fn registry_prefix_blocks_encoded_traversal_backslash_and_control_bytes_while_allowing_scoped()
    {
        let prefix = PublicRegistryPrefix::parse("https://artifactory.corp/api/npm/npm-virtual");
        assert!(prefix.is_ok());
        let Ok(prefix) = prefix else { return };

        for allowed in [
            "https://artifactory.corp/api/npm/npm-virtual/@scope%2fpkg/-/pkg-1.0.0.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/@scope%2Fpkg/-/pkg-1.0.0.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/@corp.io%2fpkg/-/pkg-1.0.0.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/pkg.1.0.0.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/.hidden/pkg.tgz",
        ] {
            assert!(
                prefix.matches_url(allowed),
                "expected legitimate scoped/dotted URL to match: `{allowed}`"
            );
        }

        for traversal_or_smuggled in [
            "https://artifactory.corp/api/npm/npm-virtual/%2e/pkg.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/%2E/pkg.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/%2e%2e/npm-private/pkg.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/%2E%2E/npm-private/pkg.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/.%2e/npm-private/pkg.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/%2e./npm-private/pkg.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/%2e%2e%2fnpm-private/pkg.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/%2E%2e%2Fnpm-private/pkg.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/..%2fnpm-private/pkg.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/.%2e%2fnpm-private/pkg.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/%2e.%2fnpm-private/pkg.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/sub%2f..%2fnpm-private/pkg.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/%5c..%5cnpm-private/pkg.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/%5Cnpm-private/pkg.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/pkg%00.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/pkg%0a.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/pkg%1f.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/pkg%7f.tgz",
            "https://artifactory.corp/api/npm/npm-virtual/pkg%7F.tgz",
        ] {
            assert_eq!(
                parse_https_url_host_port_path(traversal_or_smuggled),
                None,
                "expected parser to reject `{traversal_or_smuggled}`"
            );
            assert!(
                !prefix.matches_url(traversal_or_smuggled),
                "expected prefix to reject `{traversal_or_smuggled}`"
            );
            assert!(
                PublicRegistryPrefix::parse(traversal_or_smuggled).is_err(),
                "expected PublicRegistryPrefix::parse to reject `{traversal_or_smuggled}`"
            );
        }
    }

    #[test]
    fn decode_hex_nibble_and_query_fragment_percent_encoding_guards() {
        assert_eq!(decode_hex_nibble(b'0'), Some(0));
        assert_eq!(decode_hex_nibble(b'9'), Some(9));
        assert_eq!(decode_hex_nibble(b'a'), Some(10));
        assert_eq!(decode_hex_nibble(b'f'), Some(15));
        assert_eq!(decode_hex_nibble(b'A'), Some(10));
        assert_eq!(decode_hex_nibble(b'F'), Some(15));
        for non_hex in *b"/:@Gg" {
            assert_eq!(decode_hex_nibble(non_hex), None, "byte={non_hex}");
        }

        for bad in [
            "https://registry.npmjs.org/?q=%00",
            "https://registry.npmjs.org/?q=%1F",
            "https://registry.npmjs.org/#%7F",
            "https://registry.npmjs.org/?q=%5c",
            "https://registry.npmjs.org/#%5C",
            "https://registry.npmjs.org/a\\b",
        ] {
            assert_eq!(parse_https_url_host_port_path(bad), None, "{bad}");
        }

        assert_eq!(
            parse_https_url_host_port_path(
                "https://registry.npmjs.org/@scope%2fpkg?q=%20%2F%41%7E%FF"
            ),
            Some((
                "registry.npmjs.org".to_string(),
                None,
                "/@scope%2fpkg".to_string()
            ))
        );
    }

    proptest::proptest! {
        #[test]
        fn proptest_registry_prefix_rejects_encoded_dot_traversal_backslash_and_controls(
            host in "[a-z]([a-z0-9-]{0,8}[a-z0-9])?\\.[a-z]{2,5}",
            seg in "[a-z0-9_-]{1,10}",
            scope in "[a-z0-9_-]{1,10}",
            pkg in "[a-z0-9_.-]{1,10}",
            ctl_byte in proptest::prop_oneof![0u8..=0x1f, proptest::strategy::Just(0x7fu8)],
            dot_tok in proptest::sample::select(&[".", "..", "%2e", "%2E", "%2e%2e", "%2E%2E", ".%2e", "%2e."]),
            slash_tok in proptest::sample::select(&["/", "%2f", "%2F"]),
        ) {
            let base = format!("https://{host}/{seg}");
            let prefix = PublicRegistryPrefix::parse(&base);
            proptest::prop_assert!(prefix.is_ok());
            if let Ok(p) = prefix {
                let scoped_ok = format!("{base}/@{scope}%2f{pkg}.tgz");
                proptest::prop_assert!(p.matches_url(&scoped_ok));

                let dot_attack = format!("{base}/{dot_tok}{slash_tok}private/{pkg}.tgz");
                proptest::prop_assert!(!p.matches_url(&dot_attack));

                let backslash_attack = format!("{base}/%5cprivate/{pkg}.tgz");
                proptest::prop_assert!(!p.matches_url(&backslash_attack));

                let ctl_attack = format!("{base}/{pkg}%{ctl_byte:02x}.tgz");
                proptest::prop_assert!(!p.matches_url(&ctl_attack));
            }
        }
    }
}
