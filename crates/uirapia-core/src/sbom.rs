// SPDX-License-Identifier: Apache-2.0

//! Shared `SBOM` (`CycloneDX`), `OpenVEX`, `PURL`, and `RFC 3339` `UTC` timestamp primitives.

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{BaselineEntry, CweId, EngineKind, Finding, Severity, is_bidi_override};

/// Single third-party package component discovered in a workspace lockfile or manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomComponent {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub version: String,
    pub ecosystem: String,
    pub purl: String,
    pub manifest_paths: Vec<String>,
}

/// Vulnerable third-party component enriched with reachability, `EPSS`, `CISA` `KEV`, and fingerprint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SbomVulnerability {
    pub id: String,
    pub purl: String,
    pub package_name: String,
    pub installed_version: String,
    pub fixed_version: String,
    pub ecosystem: String,
    pub manifest_path: String,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cwe: Option<CweId>,
    pub summary: String,
    pub reachable: bool,
    pub epss: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epss_percentile: Option<f64>,
    pub kev: bool,
    pub fingerprint: String,
}

/// Combined workspace software inventory and vulnerability triage snapshot.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SbomReport {
    pub components: Vec<SbomComponent>,
    pub vulnerabilities: Vec<SbomVulnerability>,
}

/// Parsed `pkg:` Package URL (`PURL`) coordinates preserving type, namespace, name, and version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPurl {
    pub purl_type: String,
    pub namespace: Option<String>,
    pub name: String,
    pub version: Option<String>,
}

fn normalize_ecosystem_pkg_name(purl_type: &str, name: &str) -> String {
    let trimmed = name.trim();
    match purl_type {
        "pypi" => trimmed
            .chars()
            .map(|c| {
                if c == '_' || c == '.' {
                    '-'
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect(),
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
    /// Returns `true` when `self` (rule coordinate) matches `candidate` (finding/component coordinate).
    ///
    /// Type, namespace presence/value, and normalized package name must match exactly; if `self.version`
    /// is `None`, any candidate version matches.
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
        match &self.version {
            Some(expected_ver) => {
                let Some(actual_ver) = &candidate.version else {
                    return false;
                };
                let clean_actual = actual_ver.trim_start_matches(['v', 'V']);
                let clean_exp = expected_ver.trim_start_matches(['v', 'V']);
                actual_ver == expected_ver || clean_actual == clean_exp
            }
            None => true,
        }
    }
}

/// Parsed `OpenVEX` statement rule used to suppress or annotate matching `SCA` findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenVexRule {
    pub vuln_id: String,
    pub purl_type: Option<String>,
    pub pkg_namespace: Option<String>,
    pub pkg_name: Option<String>,
    pub pkg_version: Option<String>,
    pub status: String,
    pub justification: String,
    pub statement_ordinal: Option<usize>,
}

impl OpenVexRule {
    /// Returns `true` when this rule applies to a pre-parsed `PURL` candidate.
    pub fn matches_parsed_purl(&self, candidate: Option<&ParsedPurl>) -> bool {
        if self.purl_type.is_none() && self.pkg_namespace.is_none() && self.pkg_name.is_none() {
            return true;
        }
        let (Some(purl_type), Some(name), Some(cand)) =
            (&self.purl_type, &self.pkg_name, candidate)
        else {
            return false;
        };
        let rule_purl = ParsedPurl {
            purl_type: purl_type.clone(),
            namespace: self.pkg_namespace.clone(),
            name: name.clone(),
            version: self.pkg_version.clone(),
        };
        rule_purl.matches(cand)
    }

    /// Returns `true` when this rule applies to `target_purl` (matching `(type, namespace, name, version)`).
    pub fn matches_purl(&self, target_purl: &str) -> bool {
        if self.purl_type.is_none() && self.pkg_namespace.is_none() && self.pkg_name.is_none() {
            return true;
        }
        self.matches_parsed_purl(parse_purl(target_purl).as_ref())
    }
}

/// Formats a Unix epoch timestamp (seconds) as strict `UTC` `RFC 3339` (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_unix_utc_rfc3339(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let day_secs = secs % 86_400;
    let hour = day_secs / 3_600;
    let minute = (day_secs % 3_600) / 60;
    let second = day_secs % 60;

    // Howard Hinnant's civil_from_days algorithm over proleptic Gregorian days since 1970-01-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z.rem_euclid(146_097)).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Returns the current wall-clock time formatted as `RFC 3339` `UTC` (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn current_utc_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format_unix_utc_rfc3339(secs)
}

fn clean_untrusted_token(raw: &str) -> String {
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
    clean_untrusted_token(raw)
        .chars()
        .map(|c| {
            if c == '_' || c == '.' {
                '-'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

fn clean_composer_version(raw: &str) -> String {
    let cleaned = clean_untrusted_token(raw);
    match cleaned.strip_prefix(['v', 'V']) {
        Some(rest) if rest.chars().next().is_some_and(|c| c.is_ascii_digit()) => rest.to_string(),
        _ => cleaned,
    }
}

/// Constructs `(group, normalized_component_name, purl)` for a parsed workspace dependency.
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
        "apk" => {
            let distro =
                clean_untrusted_token(osv_package.unwrap_or("alpine")).to_ascii_lowercase();
            let distro = if distro.is_empty() {
                "alpine".to_string()
            } else {
                distro
            };
            let enc_distro = purl_percent_encode(&distro, false);
            let enc_name = purl_percent_encode(&clean_name, false);
            (
                Some(distro),
                clean_name,
                format!("pkg:apk/{enc_distro}/{enc_name}@{enc_ver}"),
            )
        }
        "deb" => {
            let distro =
                clean_untrusted_token(osv_package.unwrap_or("debian")).to_ascii_lowercase();
            let distro = if distro.is_empty() {
                "debian".to_string()
            } else {
                distro
            };
            let enc_distro = purl_percent_encode(&distro, false);
            let enc_name = purl_percent_encode(&clean_name, false);
            (
                Some(distro),
                clean_name,
                format!("pkg:deb/{enc_distro}/{enc_name}@{enc_ver}"),
            )
        }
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

fn extract_uirapia_fingerprint(text: &str) -> Option<String> {
    let idx = text.find("uirapia fingerprint:")?;
    let after = text.get(idx + "uirapia fingerprint:".len()..)?.trim_start();
    let hex_len = after.bytes().take_while(u8::is_ascii_hexdigit).count();
    (hex_len == 64)
        .then(|| after.get(..64))
        .flatten()
        .map(str::to_ascii_lowercase)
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

/// Parses a `pkg:` Package URL into structured [`ParsedPurl`] coordinates.
///
/// Returns `None` for non-`pkg:` strings or malformed PURLs missing a type or package name.
pub fn parse_purl(raw: &str) -> Option<ParsedPurl> {
    let trimmed = raw.trim();
    if !trimmed.get(..4)?.eq_ignore_ascii_case("pkg:") {
        return None;
    }
    let body = trimmed.get(4..)?;
    let without_qual = body.split(['?', '#']).next().unwrap_or(body);
    let without_leading = without_qual.trim_start_matches('/');
    let (raw_type, raw_rest) = without_leading.split_once('/')?;
    let purl_type = clean_untrusted_token(raw_type).to_ascii_lowercase();
    if purl_type.is_empty() {
        return None;
    }

    let (path_part, version) = match raw_rest.rsplit_once('@') {
        Some((prefix, rhs)) if !rhs.contains('/') => {
            let decoded_ver = purl_percent_decode(rhs);
            let ver = (!decoded_ver.is_empty()).then_some(decoded_ver);
            (prefix, ver)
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
    })
}

fn normalize_pkg_purl_candidate(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("pkg:"))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn collect_statement_purls(stmt: &Value) -> Vec<String> {
    let mut purls = Vec::new();
    let Some(products) = stmt.get("products").and_then(Value::as_array) else {
        return purls;
    };
    for prod in products {
        if let Some(id_str) = prod.get("@id").and_then(Value::as_str)
            && let Some(purl) = normalize_pkg_purl_candidate(id_str)
        {
            purls.push(purl);
        }
        if let Some(purl_str) = prod.pointer("/identifiers/purl").and_then(Value::as_str)
            && let Some(purl) = normalize_pkg_purl_candidate(purl_str)
        {
            purls.push(purl);
        }
        if let Some(subcomps) = prod.get("subcomponents").and_then(Value::as_array) {
            for sub in subcomps {
                if let Some(id_str) = sub.get("@id").and_then(Value::as_str)
                    && let Some(purl) = normalize_pkg_purl_candidate(id_str)
                {
                    purls.push(purl);
                }
            }
        }
    }
    purls
}

pub(crate) fn parse_openvex_statements(
    statements: &[Value],
) -> Result<(Vec<BaselineEntry>, Vec<OpenVexRule>), String> {
    let mut entries = Vec::new();
    let mut vex_rules = Vec::new();

    for (stmt_idx, stmt) in statements.iter().enumerate() {
        let status = stmt
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| "OpenVEX statement missing `status`".to_string())?
            .to_string();
        let vuln_id = stmt
            .pointer("/vulnerability/name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let justification = [
            "justification",
            "impact_statement",
            "status_notes",
            "action_statement",
        ]
        .into_iter()
        .filter_map(|k| stmt.get(k).and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join(" | ");

        let fp_opt = extract_uirapia_fingerprint(&justification);
        let has_fp = fp_opt.is_some();
        if let Some(fp) = fp_opt {
            entries.push(BaselineEntry {
                fingerprint: fp,
                rule_id: if vuln_id.is_empty() {
                    "UIRAPIA-OPENVEX".to_string()
                } else {
                    vuln_id.clone()
                },
                status: status.clone(),
                justification: justification.clone(),
                statement_ordinal: Some(stmt_idx),
            });
        }

        if !has_fp && !vuln_id.is_empty() {
            let has_products = stmt
                .get("products")
                .and_then(Value::as_array)
                .is_some_and(|arr| !arr.is_empty());
            let purls = collect_statement_purls(stmt);
            if purls.is_empty() {
                // Only emit a vulnerability-wide wildcard rule when no product coordinates were
                // supplied; non-PURL product entries (e.g. CPE/HTTPS URIs) must fail closed.
                if !has_products {
                    vex_rules.push(OpenVexRule {
                        vuln_id,
                        purl_type: None,
                        pkg_namespace: None,
                        pkg_name: None,
                        pkg_version: None,
                        status,
                        justification,
                        statement_ordinal: Some(stmt_idx),
                    });
                }
            } else {
                for purl in purls {
                    let Some(parsed) = parse_purl(&purl) else {
                        continue;
                    };
                    vex_rules.push(OpenVexRule {
                        vuln_id: vuln_id.clone(),
                        purl_type: Some(parsed.purl_type),
                        pkg_namespace: parsed.namespace,
                        pkg_name: Some(parsed.name),
                        pkg_version: parsed.version,
                        status: status.clone(),
                        justification: justification.clone(),
                        statement_ordinal: Some(stmt_idx),
                    });
                }
            }
        }
    }
    Ok((entries, vex_rules))
}

fn normalize_cmp_pkg(s: &str) -> String {
    s.trim()
        .chars()
        .map(|c| {
            if c == '_' || c == '.' {
                '-'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

fn extract_sca_message_vuln_id(message: &str) -> Option<&str> {
    let open_idx = message.find('(')?;
    let inside = message.get(open_idx + 1..)?;
    let tok = inside
        .split(|c: char| matches!(c, ':' | ',' | ')') || c.is_whitespace())
        .next()?
        .trim();
    (!tok.is_empty()).then_some(tok)
}

pub(crate) fn sca_finding_matches_vex_rule(finding: &Finding, rule: &OpenVexRule) -> bool {
    let rule_id = rule.vuln_id.trim();
    if finding.engine != EngineKind::Sca
        || rule_id.is_empty()
        || !extract_sca_message_vuln_id(&finding.message)
            .is_some_and(|id| id.eq_ignore_ascii_case(rule_id))
    {
        return false;
    }
    if rule.purl_type.is_none() && rule.pkg_namespace.is_none() && rule.pkg_name.is_none() {
        return true;
    }
    if let Some(finding_purl) = finding.purl.as_deref() {
        return rule.matches_purl(finding_purl);
    }
    // Fail closed for untyped/namespaced rules when a legacy external finding has no `purl`.
    if rule.purl_type.is_some() || rule.pkg_namespace.is_some() {
        return false;
    }
    let Some(expected_pkg) = &rule.pkg_name else {
        return false;
    };
    let Some(rest) = finding.message.strip_prefix("Vulnerable dependency `") else {
        return false;
    };
    let Some((coord, _)) = rest.split_once('`') else {
        return false;
    };
    let Some((actual_pkg, actual_ver)) = coord.rsplit_once('@') else {
        return false;
    };

    let actual_norm = normalize_cmp_pkg(actual_pkg);
    let expected_norm = normalize_cmp_pkg(expected_pkg);
    let actual_tail = actual_pkg.rsplit_once('/').map_or(actual_pkg, |(_, t)| t);
    let pkg_matches =
        actual_norm == expected_norm || normalize_cmp_pkg(actual_tail) == expected_norm;
    if !pkg_matches {
        return false;
    }
    match &rule.pkg_version {
        Some(expected_ver) => {
            let clean_actual = actual_ver.trim_start_matches(['v', 'V']);
            let clean_exp = expected_ver.trim_start_matches(['v', 'V']);
            actual_ver == expected_ver || clean_actual == clean_exp
        }
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::{
        Baseline, Confidence, CweId, EngineKind, Finding, Severity, SourcePosition,
        compute_fingerprint,
    };

    fn make_sca_test_finding(msg: &str, path: &str, fp: String, purl: &str) -> Finding {
        Finding {
            rule_id: "UIRAPIA-SCA-001".to_string(),
            engine: EngineKind::Sca,
            severity: Severity::High,
            confidence: Confidence::High,
            cwe: CweId::new(1395),
            owasp: None,
            message: msg.to_string(),
            remediation: None,
            path: PathBuf::from(path),
            start: SourcePosition::one(),
            end_line: None,
            snippet: None,
            fingerprint: fp,
            legacy_fingerprint: None,
            reachable: Some(true),
            epss: None,
            epss_percentile: None,
            kev: None,
            purl: Some(purl.to_string()),
            vex_status: None,
        }
    }

    #[test]
    fn openvex_non_purl_products_fail_closed_uppercase_purls_and_last_wins() {
        let doc = serde_json::json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [
                {
                    "vulnerability": { "name": "CVE-2023-2650" },
                    "products": [{
                        "@id": "https://example.com/other-app",
                        "identifiers": { "cpe23": "cpe:2.3:a:other:app:1.0:*:*:*:*:*:*:*" }
                    }],
                    "status": "not_affected",
                    "justification": "vulnerable_code_not_present"
                },
                {
                    "vulnerability": { "name": "CVE-2024-5555" },
                    "products": [{ "@id": "  PKG:cargo/serde@1.0.0  " }],
                    "status": "false_positive",
                    "impact_statement": "False alarm"
                },
                {
                    "vulnerability": { "name": "CVE-2024-6666" },
                    "products": [{ "@id": "pkg:npm/lodash@4.17.20" }],
                    "status": "not_affected",
                    "justification": "vulnerable_code_not_in_execute_path"
                },
                {
                    "vulnerability": { "name": "CVE-2024-6666" },
                    "products": [{ "@id": "pkg:npm/lodash@4.17.20" }],
                    "status": "affected",
                    "action_statement": "Re-opened after template sink discovered"
                },
                {
                    "vulnerability": { "name": "CVE-2024-7777" },
                    "products": [{ "@id": "pkg:cargo/ring@0.17.0" }],
                    "status": "resolved_with_pedigree",
                    "status_notes": "Patched fork"
                }
            ]
        });
        let Ok(bl) = Baseline::from_json_str(&doc.to_string()) else {
            return;
        };

        let findings = vec![
            make_sca_test_finding(
                "Vulnerable dependency `openssl@0.10.50` (CVE-2023-2650: ...)",
                "Cargo.lock",
                compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "openssl"),
                "pkg:cargo/openssl@0.10.50",
            ),
            make_sca_test_finding(
                "Vulnerable dependency `serde@1.0.0` (CVE-2024-5555: ...)",
                "Cargo.lock",
                compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "serde"),
                "pkg:cargo/serde@1.0.0",
            ),
            make_sca_test_finding(
                "Vulnerable dependency `lodash@4.17.20` (CVE-2024-6666: ...)",
                "package-lock.json",
                compute_fingerprint("UIRAPIA-SCA-001", "package-lock.json", "lodash"),
                "pkg:npm/lodash@4.17.20",
            ),
            make_sca_test_finding(
                "Vulnerable dependency `ring@0.17.0` (CVE-2024-7777: ...)",
                "Cargo.lock",
                compute_fingerprint("UIRAPIA-SCA-001", "Cargo.lock", "ring"),
                "pkg:cargo/ring@0.17.0",
            ),
        ];

        let (kept, suppressed) = bl.filter_findings(findings);
        assert_eq!(suppressed, 2);
        assert_eq!(kept.len(), 2);
        assert_eq!(
            kept.first().and_then(|f| f.purl.as_deref()),
            Some("pkg:cargo/openssl@0.10.50")
        );
        assert_eq!(
            kept.get(1).and_then(|f| f.purl.as_deref()),
            Some("pkg:npm/lodash@4.17.20")
        );
        assert_eq!(
            kept.get(1).and_then(|f| f.vex_status.as_deref()),
            Some("affected")
        );
    }

    #[test]
    fn exact_vuln_id_prevents_cve_prefix_suppression() {
        let doc = serde_json::json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [
                {
                    "vulnerability": { "name": "CVE-2024-1234" },
                    "products": [{ "@id": "pkg:npm/lodash@4.17.20" }],
                    "status": "not_affected",
                    "justification": "vulnerable_code_not_in_execute_path"
                },
                {
                    "vulnerability": { "name": "CVE-2024" },
                    "status": "not_affected",
                    "justification": "component_not_present"
                }
            ]
        });
        let Ok(bl) = Baseline::from_json_str(&doc.to_string()) else {
            return;
        };
        let findings = vec![
            make_sca_test_finding(
                "Vulnerable dependency `lodash@4.17.20` (CVE-2024-12345, KEV: prefix bypass)",
                "package-lock.json",
                compute_fingerprint("UIRAPIA-SCA-001", "package-lock.json", "lodash-12345"),
                "pkg:npm/lodash@4.17.20",
            ),
            make_sca_test_finding(
                "Vulnerable dependency `lodash@4.17.20` (cve-2024-1234: exact case-insensitive)",
                "package-lock.json",
                compute_fingerprint("UIRAPIA-SCA-001", "package-lock.json", "lodash-1234"),
                "pkg:npm/lodash@4.17.20",
            ),
        ];
        let (kept, suppressed) = bl.filter_findings(findings);
        assert_eq!(suppressed, 1);
        assert_eq!(kept.len(), 1);
        assert!(
            kept.first()
                .is_some_and(|f| f.message.contains("CVE-2024-12345"))
        );
    }
}
