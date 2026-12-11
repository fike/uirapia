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

/// Parsed `OpenVEX` statement rule used to suppress or annotate matching `SCA` findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenVexRule {
    pub vuln_id: String,
    pub pkg_name: Option<String>,
    pub pkg_version: Option<String>,
    pub status: String,
    pub justification: String,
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

fn parse_purl_name_version(purl: &str) -> (Option<String>, Option<String>) {
    let Some(body) = purl.trim().strip_prefix("pkg:") else {
        return (None, None);
    };
    let without_qual = body.split(['?', '#']).next().unwrap_or(body);
    let Some((_ptype, rest)) = without_qual.split_once('/') else {
        return (None, None);
    };
    let (path_part, version) = match rest.rsplit_once('@') {
        Some((p, v)) if !v.is_empty() => (p, Some(v.replace("%2B", "+"))),
        _ => (rest, None),
    };
    if path_part.is_empty() {
        return (None, version);
    }
    let name = if path_part.starts_with("%40") {
        path_part.replacen("%40", "@", 1)
    } else {
        path_part
            .rsplit('/')
            .next()
            .unwrap_or(path_part)
            .to_string()
    };
    (Some(name), version)
}

fn collect_statement_purls(stmt: &Value) -> Vec<String> {
    let mut purls = Vec::new();
    let Some(products) = stmt.get("products").and_then(Value::as_array) else {
        return purls;
    };
    for prod in products {
        if let Some(id_str) = prod.get("@id").and_then(Value::as_str)
            && id_str.starts_with("pkg:")
        {
            purls.push(id_str.to_string());
        }
        if let Some(purl_str) = prod.pointer("/identifiers/purl").and_then(Value::as_str)
            && purl_str.starts_with("pkg:")
        {
            purls.push(purl_str.to_string());
        }
        if let Some(subcomps) = prod.get("subcomponents").and_then(Value::as_array) {
            for sub in subcomps {
                if let Some(id_str) = sub.get("@id").and_then(Value::as_str)
                    && id_str.starts_with("pkg:")
                {
                    purls.push(id_str.to_string());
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

    for stmt in statements {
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
            });
        }

        if !vuln_id.is_empty() {
            let purls = collect_statement_purls(stmt);
            if purls.is_empty() {
                vex_rules.push(OpenVexRule {
                    vuln_id,
                    pkg_name: None,
                    pkg_version: None,
                    status,
                    justification,
                });
            } else {
                for purl in purls {
                    let (pkg_name, pkg_version) = parse_purl_name_version(&purl);
                    vex_rules.push(OpenVexRule {
                        vuln_id: vuln_id.clone(),
                        pkg_name,
                        pkg_version,
                        status: status.clone(),
                        justification: justification.clone(),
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

pub(crate) fn sca_finding_matches_vex_rule(finding: &Finding, rule: &OpenVexRule) -> bool {
    if finding.engine != EngineKind::Sca || !finding.message.contains(&rule.vuln_id) {
        return false;
    }
    let Some(expected_pkg) = &rule.pkg_name else {
        return true;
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
