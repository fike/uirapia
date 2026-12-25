// SPDX-License-Identifier: Apache-2.0

//! Deterministic `SHA-256` finding fingerprints (`uirapia/v1` and `uirapia/v2`).

use std::collections::HashMap;
use std::fmt::Write as _;

use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::model::Finding;

pub(crate) fn sha256_to_hex(digest: impl AsRef<[u8]>) -> String {
    let bytes = digest.as_ref();
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Computes a deterministic `uirapia/v1` `SHA-256` hex fingerprint for deduplication and `OpenVEX` baselines.
#[must_use]
pub fn compute_fingerprint(rule_id: &str, rel_path: &str, structural_token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b":");
    hasher.update(rel_path.as_bytes());
    hasher.update(b":");
    hasher.update(structural_token.trim().as_bytes());
    sha256_to_hex(hasher.finalize())
}

/// Computes an irreversible, collision-free `uirapia/v2` `SHA-256` hex fingerprint for detected
/// secrets without storing or exposing plaintext secret material.
#[must_use]
pub fn compute_secret_fingerprint_v2(rule_id: &str, rel_path: &str, raw_secret: &str) -> String {
    let mut inner = Sha256::new();
    inner.update(b"uirapia-secret-fp-v2:");
    inner.update(raw_secret.as_bytes());
    let secret_digest = sha256_to_hex(inner.finalize());

    let mut outer = Sha256::new();
    outer.update(b"uirapia/v2:secret\0");
    outer.update(rule_id.as_bytes());
    outer.update(b"\0");
    outer.update(rel_path.as_bytes());
    outer.update(b"\0");
    outer.update(secret_digest.as_bytes());
    sha256_to_hex(outer.finalize())
}

/// Normalizes structural AST/IaC text for `uirapia/v2` fingerprints by collapsing whitespace runs
/// into single spaces and capping output length cleanly at a UTF-8 boundary (`<= 512` bytes).
#[must_use]
pub fn normalize_structural_token(raw: &str) -> String {
    const MAX_TOKEN_BYTES: usize = 512;
    let mut out = String::new();
    for part in raw.split_whitespace() {
        let sep_len = usize::from(!out.is_empty());
        if out.len() + sep_len >= MAX_TOKEN_BYTES {
            break;
        }
        let remaining = MAX_TOKEN_BYTES.saturating_sub(out.len() + sep_len);
        let chunk = if part.len() <= remaining {
            part
        } else {
            let mut cut = remaining;
            while cut > 0 && !part.is_char_boundary(cut) {
                cut -= 1;
            }
            part.get(..cut).unwrap_or("")
        };
        if chunk.is_empty() {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(chunk);
        if chunk.len() < part.len() {
            break;
        }
    }
    out
}

/// Computes a line-shift-resilient `uirapia/v2` `SHA-256` hex fingerprint anchored on enclosing
/// scope, normalized structural token text, and deterministic within-scope occurrence ordinal.
///
/// # Examples
///
/// ```
/// use uirapia_core::compute_fingerprint_v2;
///
/// let fp_a = compute_fingerprint_v2("UIRAPIA-PY-001", "app.py", "run", "os.system( cmd )", 0);
/// let fp_b = compute_fingerprint_v2("UIRAPIA-PY-001", "app.py", "run", "os.system(  cmd  )", 0);
/// assert_eq!(fp_a.len(), 64);
/// assert_eq!(fp_a, fp_b);
/// ```
#[must_use]
pub fn compute_fingerprint_v2(
    rule_id: &str,
    rel_path: &str,
    scope: &str,
    structural_token: &str,
    occurrence_ordinal: usize,
) -> String {
    let norm_scope = normalize_structural_token(scope);
    let norm_tok = normalize_structural_token(structural_token);
    let mut hasher = Sha256::new();
    hasher.update(b"uirapia/v2\0");
    hasher.update(rule_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(rel_path.as_bytes());
    hasher.update(b"\0");
    hasher.update(norm_scope.as_bytes());
    hasher.update(b"\0");
    hasher.update(norm_tok.as_bytes());
    hasher.update(b"\0");
    hasher.update(occurrence_ordinal.to_string().as_bytes());
    sha256_to_hex(hasher.finalize())
}

/// Disambiguates duplicate identical `uirapia/v2` fingerprints within the same file/scope using
/// deterministic source-order occurrence ordinals while leaving distinct findings untouched.
pub fn disambiguate_v2_fingerprints(findings: &mut [Finding]) {
    let mut seen_counts: HashMap<String, usize> = HashMap::with_capacity(findings.len());
    for finding in findings {
        let base_fp = finding.fingerprint.clone();
        let entry = seen_counts.entry(base_fp).or_insert(0);
        let ordinal = *entry;
        *entry += 1;
        if ordinal > 0 {
            let mut hasher = Sha256::new();
            hasher.update(b"uirapia/v2:ord\0");
            hasher.update(finding.fingerprint.as_bytes());
            hasher.update(b"\0");
            hasher.update(ordinal.to_string().as_bytes());
            finding.fingerprint = sha256_to_hex(hasher.finalize());
        }
    }
}

/// Validates and normalizes a canonical 64-character lowercase `SHA-256` hex finding fingerprint.
pub fn validate_finding_fingerprint(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::InvalidInput(format!(
            "invalid finding fingerprint `{raw}` (expected 64 hexadecimal SHA-256 characters)"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::model::{Confidence, CweId, EngineKind, Severity, SourcePosition};

    fn make_fp_finding(fp: String) -> Finding {
        let mut f = Finding::new(
            "UIRAPIA-PY-003".to_string(),
            EngineKind::Sast,
            Severity::High,
            Confidence::High,
            "eval".to_string(),
            PathBuf::from("app.py"),
            SourcePosition::one(),
            fp,
        );
        f.cwe = CweId::new(1395);
        f
    }

    #[test]
    fn fingerprint_v2_normalization_domain_separation_and_disambiguation() {
        let collapsed = normalize_structural_token("  eval(\n\t  user_input  ) \r\n");
        assert_eq!(collapsed, "eval( user_input )");

        let with_emoji = format!("{}🦀trailing", "a".repeat(510));
        let capped = normalize_structural_token(&with_emoji);
        assert!(capped.len() <= 512);
        assert_eq!(capped, "a".repeat(510));
        assert!(!capped.ends_with(' '));

        let v1 = compute_fingerprint("UIRAPIA-PY-003", "app.py", "10:eval(a, b)");
        let v2_a = compute_fingerprint_v2("UIRAPIA-PY-003", "app.py", "handle", "eval(a, b)", 0);
        let v2_ws = compute_fingerprint_v2(
            "UIRAPIA-PY-003",
            "app.py",
            "  handle  ",
            "eval(a,\n\t   b)",
            0,
        );
        let v2_other_scope =
            compute_fingerprint_v2("UIRAPIA-PY-003", "app.py", "other", "eval(a, b)", 0);
        let v2_ord1 = compute_fingerprint_v2("UIRAPIA-PY-003", "app.py", "handle", "eval(a, b)", 1);

        assert_eq!(v2_a.len(), 64);
        assert!(
            v2_a.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_eq!(v2_a, v2_ws);
        assert_ne!(v2_a, v1);
        assert_ne!(v2_a, v2_other_scope);
        assert_ne!(v2_a, v2_ord1);

        let mut dup_list = vec![
            make_fp_finding(v2_a.clone()),
            make_fp_finding(v2_a.clone()),
            make_fp_finding(v2_a.clone()),
            make_fp_finding(v2_other_scope.clone()),
        ];
        disambiguate_v2_fingerprints(&mut dup_list);
        let fps: Vec<&str> = dup_list.iter().map(|f| f.fingerprint.as_str()).collect();
        assert_eq!(fps.first().copied(), Some(v2_a.as_str()));
        assert_eq!(fps.get(3).copied(), Some(v2_other_scope.as_str()));
        assert_ne!(fps.first(), fps.get(1));
        assert_ne!(fps.get(1), fps.get(2));
        assert_ne!(fps.first(), fps.get(2));
    }

    #[test]
    fn validate_fingerprint_normalizes_hex_and_rejects_invalid_inputs() {
        let fp = "A".repeat(64);
        assert_eq!(
            validate_finding_fingerprint(&fp).as_deref(),
            Ok("a".repeat(64).as_str())
        );
        assert!(validate_finding_fingerprint("short").is_err());
        assert!(validate_finding_fingerprint(&"g".repeat(64)).is_err());
    }
}
