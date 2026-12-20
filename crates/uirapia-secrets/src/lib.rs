// SPDX-License-Identifier: Apache-2.0

//! Contextual secret scanner combining `Aho-Corasick` SIMD prefiltering, ASCII-bounded
//! linear-time `Regex` automata (`.unicode(false)`), `Shannon` entropy scoring, placeholder
//! suppression, and mandatory secret redaction.

use std::collections::{BTreeMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use regex::bytes::{Regex, RegexBuilder};
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, RuleMetadata, ScannedFile, Severity,
    compute_fingerprint, compute_secret_fingerprint_v2, disambiguate_v2_fingerprints,
    redact_secret, sanitize_snippet,
};

mod git_history;

pub use git_history::{
    DEFAULT_MAX_HISTORY_COMMITS, GitHistoryReport, GitHistoryScanConfig, is_git_repository,
    is_not_a_git_repository_error, scan_git_history,
};

/// Minimum `Shannon` entropy (bits per character) required for generic secret assignments.
pub const MIN_GENERIC_ENTROPY: f64 = 3.5;

const MASK_SEC_001: u8 = 0b0001;
const MASK_SEC_002: u8 = 0b0010;
const MASK_SEC_003: u8 = 0b0100;
const MASK_SEC_004: u8 = 0b1000;

const PREFILTER_NEEDLES: &[(&str, u8)] = &[
    ("akia", MASK_SEC_001),
    ("ghp_", MASK_SEC_001),
    ("github_pat_", MASK_SEC_001),
    ("sk-ant-", MASK_SEC_002),
    ("sk-live-", MASK_SEC_002),
    ("sk-proj-", MASK_SEC_002),
    ("xoxb-", MASK_SEC_002),
    ("xoxa-", MASK_SEC_002),
    ("xoxp-", MASK_SEC_002),
    ("xoxr-", MASK_SEC_002),
    ("xoxs-", MASK_SEC_002),
    ("private key-----", MASK_SEC_003),
    ("api_key", MASK_SEC_004),
    ("api-key", MASK_SEC_004),
    ("apikey", MASK_SEC_004),
    ("secret_key", MASK_SEC_004),
    ("secret-key", MASK_SEC_004),
    ("secretkey", MASK_SEC_004),
    ("client_secret", MASK_SEC_004),
    ("client-secret", MASK_SEC_004),
    ("clientsecret", MASK_SEC_004),
    ("access_token", MASK_SEC_004),
    ("access-token", MASK_SEC_004),
    ("accesstoken", MASK_SEC_004),
    ("jwt_secret", MASK_SEC_004),
    ("jwt-secret", MASK_SEC_004),
    ("jwtsecret", MASK_SEC_004),
];

const PATTERN_SEC_001: &str =
    r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,})\b";
const PATTERN_SEC_002: &str = r"\b(?:sk-ant-api[A-Za-z0-9_-]{20,}|sk-(?:live|proj)-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{16,})\b";
const PATTERN_SEC_003: &str = r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PRIVATE )?PRIVATE KEY-----(?:\\r?\\n|\r?\n)(?:Proc-Type:[ \t]*4,ENCRYPTED|[A-Za-z0-9+/=]{24,})[^\r\n]*";
const PATTERN_SEC_004: &str = r#"(?i)(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|jwt[_-]?secret)[ \t]*[:=][ \t]*["']([^"'\s]{16,})["']"#;
const PATTERN_SEC_004_UNQUOTED: &str = r#"(?im)^[ \t]*(?:export[ \t]+|-[ \t]+)?(?:[A-Za-z0-9_.-]*[_.-])?(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|jwt[_-]?secret)[ \t]*[:=][ \t]*([^\s"'#`()\[\]{}<>;,|&!?*\\:=][^\s"'#`()\[\]{}<>;,|&!?*\\]{15,})[ \t]*(?:#[^\r\n]*)?\r?$"#;

#[derive(Debug, Clone, Copy)]
struct SecretRuleSpec {
    id: &'static str,
    severity: Severity,
    confidence: Confidence,
    owasp: &'static str,
    description: &'static str,
    remediation: &'static str,
}

const SEC_001: SecretRuleSpec = SecretRuleSpec {
    id: "UIRAPIA-SEC-001",
    severity: Severity::Critical,
    confidence: Confidence::High,
    owasp: "A07:2021",
    description: "Hardcoded cloud or VCS credential (`AWS` access key or `GitHub` PAT) detected",
    remediation: "Revoke the credential immediately and inject short-lived `OIDC` or secret-manager tokens.",
};

const SEC_002: SecretRuleSpec = SecretRuleSpec {
    id: "UIRAPIA-SEC-002",
    severity: Severity::Critical,
    confidence: Confidence::High,
    owasp: "A07:2021",
    description: "Hardcoded AI or SaaS API token (`Anthropic`, `OpenAI`/`Stripe`, or `Slack`) detected",
    remediation: "Rotate the exposed API key immediately and read credentials from environment or vault storage.",
};

const SEC_003: SecretRuleSpec = SecretRuleSpec {
    id: "UIRAPIA-SEC-003",
    severity: Severity::Critical,
    confidence: Confidence::High,
    owasp: "A02:2021",
    description: "Hardcoded `PEM` private key block detected in source or configuration",
    remediation: "Remove the private key from version control, rotate key material, and mount keys via a secret store.",
};

const SEC_004: SecretRuleSpec = SecretRuleSpec {
    id: "UIRAPIA-SEC-004",
    severity: Severity::High,
    confidence: Confidence::Medium,
    owasp: "A07:2021",
    description: "High-entropy hardcoded secret assigned to credential variable",
    remediation: "Externalize secrets into environment variables or a dedicated secret manager.",
};

impl SecretRuleSpec {
    fn to_metadata(self) -> RuleMetadata {
        RuleMetadata {
            id: self.id.to_string(),
            engine: EngineKind::Secrets,
            languages: vec!["all".to_string()],
            severity: self.severity,
            confidence: self.confidence,
            cwe: CweId::new(798),
            owasp: Some(self.owasp.to_string()),
            message: format!("{}.", self.description),
            remediation: self.remediation.to_string(),
            references: vec!["https://cwe.mitre.org/data/definitions/798.html".to_string()],
        }
    }
}

#[derive(Debug)]
struct CompiledScanner {
    prefilter: AhoCorasick,
    needle_masks: Vec<u8>,
    sec_001: Regex,
    sec_002: Regex,
    sec_003: Regex,
    sec_004: Regex,
    sec_004_unquoted: Regex,
}

impl CompiledScanner {
    fn compile_bounded_regex(pattern: &str) -> Option<Regex> {
        RegexBuilder::new(pattern)
            .unicode(false)
            .dfa_size_limit(512 * 1024)
            .build()
            .ok()
    }

    fn build() -> Option<Self> {
        let patterns: Vec<&str> = PREFILTER_NEEDLES.iter().map(|(p, _)| *p).collect();
        let needle_masks: Vec<u8> = PREFILTER_NEEDLES.iter().map(|(_, m)| *m).collect();
        let prefilter = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&patterns)
            .ok()?;
        Some(Self {
            prefilter,
            needle_masks,
            sec_001: Self::compile_bounded_regex(PATTERN_SEC_001)?,
            sec_002: Self::compile_bounded_regex(PATTERN_SEC_002)?,
            sec_003: Self::compile_bounded_regex(PATTERN_SEC_003)?,
            sec_004: Self::compile_bounded_regex(PATTERN_SEC_004)?,
            sec_004_unquoted: Self::compile_bounded_regex(PATTERN_SEC_004_UNQUOTED)?,
        })
    }

    pub(crate) fn candidate_mask(&self, content: &str) -> u8 {
        let mut mask = 0u8;
        for mat in self.prefilter.find_iter(content) {
            if let Some(bit) = self.needle_masks.get(mat.pattern().as_usize()) {
                mask |= *bit;
                if mask == (MASK_SEC_001 | MASK_SEC_002 | MASK_SEC_003 | MASK_SEC_004) {
                    break;
                }
            }
        }
        mask
    }
}

pub(crate) static SCANNER: LazyLock<Option<CompiledScanner>> =
    LazyLock::new(CompiledScanner::build);

#[derive(Debug, Clone, Copy)]
pub(crate) struct RawSecretHit<'a> {
    pub(crate) spec: &'static SecretRuleSpec,
    pub(crate) anchor_byte: usize,
    pub(crate) secret_value: &'a str,
}

/// Returns the canonical identifier of the `secrets` subsystem.
pub const fn subsystem_name() -> &'static str {
    "uirapia-secrets"
}

/// Returns the canonical [`EngineKind`] emitted by `uirapia-secrets`.
pub const fn default_engine_kind() -> EngineKind {
    EngineKind::Secrets
}

/// Returns metadata for all built-in secret detection rules.
pub fn builtin_rules() -> Vec<RuleMetadata> {
    vec![
        SEC_001.to_metadata(),
        SEC_002.to_metadata(),
        SEC_003.to_metadata(),
        SEC_004.to_metadata(),
    ]
}

/// Computes the `Shannon` entropy (in bits per Unicode scalar value) of `candidate`.
pub fn shannon_entropy(candidate: &str) -> f64 {
    if candidate.is_empty() {
        return 0.0;
    }
    if candidate.is_ascii() {
        let mut counts = [0u32; 128];
        let mut total: u32 = 0;
        for &byte in candidate.as_bytes() {
            total = total.saturating_add(1);
            if let Some(slot) = counts.get_mut(usize::from(byte)) {
                *slot = slot.saturating_add(1);
            }
        }
        let total_f = f64::from(total);
        let mut entropy = 0.0_f64;
        for count in counts {
            if count > 0 {
                let prob = f64::from(count) / total_f;
                entropy -= prob * prob.log2();
            }
        }
        return entropy;
    }
    let mut counts = BTreeMap::new();
    let mut total: u32 = 0;
    for ch in candidate.chars() {
        total = total.saturating_add(1);
        let entry = counts.entry(ch).or_insert(0u32);
        *entry = entry.saturating_add(1);
    }
    if total == 0 {
        return 0.0;
    }
    let total_f = f64::from(total);
    let mut entropy = 0.0_f64;
    for count in counts.into_values() {
        let prob = f64::from(count) / total_f;
        if prob > 0.0 {
            entropy -= prob * prob.log2();
        }
    }
    entropy
}

fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn has_at_least_four_distinct_chars(s: &str) -> bool {
    if s.is_ascii() {
        let mut mask = 0u128;
        for &b in s.as_bytes() {
            mask |= 1u128 << b;
            if mask.count_ones() >= 4 {
                return true;
            }
        }
        return false;
    }
    let mut distinct = HashSet::new();
    for ch in s.chars() {
        distinct.insert(ch);
        if distinct.len() >= 4 {
            return true;
        }
    }
    false
}

fn is_placeholder_or_env_ref(candidate: &str) -> bool {
    let trimmed = candidate.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('$')
        || trimmed.contains("${")
        || trimmed.contains("{{")
        || trimmed.contains("$ENV")
        || trimmed.contains("%s")
        || trimmed.contains('<')
        || trimmed.contains('>')
    {
        return true;
    }
    let ignored_prefixes = [
        "env::",
        "std::env",
        "process.env",
        "os.environ",
        "os.getenv",
        "system.getenv",
        "vault:",
        "op://",
        "arn:aws:secretsmanager:",
        "arn:aws:ssm:",
        "arn:aws:kms:",
        "changeme",
        "your_api_key",
        "your-api-key",
        "your_secret",
        "replace_me",
        "replace-me",
        "replace_with",
        "todo",
        "fixme",
        "insert_key",
    ];
    if ignored_prefixes
        .iter()
        .any(|p| starts_with_ignore_ascii_case(trimmed, p))
    {
        return true;
    }
    !has_at_least_four_distinct_chars(trimmed)
}

fn is_non_secret_generic_identifier(candidate: &str) -> bool {
    let trimmed = candidate.trim();
    if starts_with_ignore_ascii_case(trimmed, "http://")
        || starts_with_ignore_ascii_case(trimmed, "https://")
        || trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
    {
        return true;
    }
    // Exclude SCREAMING_SNAKE_CASE / storage-key constants (e.g. `HORUSEC_KEYCLOAK_CLIENT_SECRET`, `@HORUSEC:TOKEN`).
    let all_screaming = trimmed.chars().all(|c| {
        c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, '_' | ':' | '@' | '.' | '-')
    });
    if all_screaming {
        return true;
    }
    // Exclude plain snake_case / dotted config keys lacking uppercase or digits.
    trimmed
        .chars()
        .all(|c| c.is_ascii_lowercase() || matches!(c, '_' | '.' | '-'))
}

fn human_camel_word_count(seg: &str) -> Option<usize> {
    let bytes = seg.as_bytes();
    if bytes.len() < 3 {
        return None;
    }
    let mut words = 0usize;
    let mut word_start = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if !b.is_ascii_alphabetic() {
            return None;
        }
        if idx > 0 && b.is_ascii_uppercase() {
            if idx - word_start < 3 {
                return None;
            }
            words += 1;
            word_start = idx;
        }
    }
    if bytes.len() - word_start < 3 {
        return None;
    }
    Some(words + 1)
}

fn is_dotted_identifier_reference(trimmed: &str, entropy: f64) -> bool {
    if !trimmed.contains('.')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
    {
        return false;
    }
    let mut has_digits = false;
    let mut has_any_upper = false;
    let mut camel_word_total = 0usize;
    let mut all_human_parts = true;
    for seg in trimmed.split('.') {
        let starts_valid = seg
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
        if !starts_valid {
            return false;
        }
        let digits = seg.bytes().filter(u8::is_ascii_digit).count();
        let has_upper = seg.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = seg.bytes().any(|b| b.is_ascii_lowercase());
        if digits >= 3 || digits.saturating_mul(4) >= seg.len() {
            return false;
        }
        if has_upper && has_lower && digits > 0 {
            return false;
        }
        if digits > 0 {
            has_digits = true;
        }
        if has_upper {
            has_any_upper = true;
            for part in seg.split('_') {
                let Some(words) = human_camel_word_count(part) else {
                    return false;
                };
                camel_word_total += words;
            }
        } else {
            for part in seg.split('_') {
                if part.len() < 3 || !part.bytes().all(|b| b.is_ascii_alphabetic()) {
                    all_human_parts = false;
                } else {
                    camel_word_total += 1;
                }
            }
        }
    }
    let ceiling = if !has_digits && has_any_upper && all_human_parts && camel_word_total >= 2 {
        4.2
    } else {
        4.0
    };
    entropy < ceiling
}

fn is_non_secret_unquoted_value(candidate: &str, entropy: f64) -> bool {
    let trimmed = candidate.trim();
    if trimmed.contains("://") {
        return true;
    }
    if trimmed.starts_with("projects/") && trimmed.contains("/secrets/") {
        return true;
    }
    if trimmed.contains('/') {
        let lower = trimmed.to_ascii_lowercase();
        let config_or_key_exts = [
            ".yaml", ".yml", ".json", ".toml", ".txt", ".pem", ".key", ".env", ".cfg", ".conf",
            ".ini", ".crt", ".pub", ".p12", ".pfx", ".der", ".jks",
        ];
        if config_or_key_exts.iter().any(|ext| lower.ends_with(ext)) {
            return true;
        }
    }
    if is_dotted_identifier_reference(trimmed, entropy) {
        return true;
    }
    if trimmed.bytes().any(|b| b.is_ascii_digit())
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || matches!(b, b'.' | b'_'))
    {
        return false;
    }
    let mut total_words = 0usize;
    for part in trimmed.split(['.', '_']) {
        let Some(words) = human_camel_word_count(part) else {
            return false;
        };
        total_words += words;
    }
    let has_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase());
    let ceiling = if has_upper && total_words >= 2 {
        4.2
    } else {
        4.0
    };
    entropy < ceiling
}

fn overlaps_any(span: &Range<usize>, claimed: &[Range<usize>]) -> bool {
    claimed
        .iter()
        .any(|existing| span.start < existing.end && existing.start < span.end)
}

pub(crate) fn redacted_line_snippet(
    content: &str,
    byte_offset: usize,
    secrets_sorted: &[&str],
) -> Option<String> {
    let clamped = byte_offset.min(content.len());
    let line_start = content.get(..clamped)?.rfind('\n').map_or(0, |idx| idx + 1);
    let line_end = content
        .get(clamped..)?
        .find('\n')
        .map_or(content.len(), |rel| clamped + rel);
    let mut line = content
        .get(line_start..line_end)?
        .trim_end_matches('\r')
        .trim()
        .to_string();
    for secret in secrets_sorted {
        if !secret.is_empty() && line.contains(secret) {
            line = line.replace(secret, &redact_secret(secret));
        }
    }
    Some(sanitize_snippet(&line))
}

fn collect_regex_hits<'a>(
    re: &Regex,
    spec: &'static SecretRuleSpec,
    content: &'a str,
    claimed_spans: &mut Vec<Range<usize>>,
    hits: &mut Vec<RawSecretHit<'a>>,
) {
    for mat in re.find_iter(content.as_bytes()) {
        let Some(val) = content.get(mat.range()) else {
            continue;
        };
        if is_placeholder_or_env_ref(val) {
            continue;
        }
        claimed_spans.push(mat.range());
        hits.push(RawSecretHit {
            spec,
            anchor_byte: mat.start(),
            secret_value: val,
        });
    }
}

/// Scrubs any detected secret tokens from an arbitrary snippet string (used for cross-engine
/// snippet redaction so `SAST`/`IaC` findings never leak co-located credentials).
pub fn scrub_secrets(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let Some(scanner) = SCANNER.as_ref() else {
        return raw.to_string();
    };
    let hits = collect_secret_hits(scanner, raw);
    if hits.is_empty() {
        return raw.to_string();
    }
    let mut to_mask: Vec<&str> = hits.into_iter().map(|h| h.secret_value).collect();
    to_mask.sort_by_key(|s| std::cmp::Reverse(s.len()));
    to_mask.dedup();
    let mut out = raw.to_string();
    for secret in to_mask {
        if !secret.is_empty() && out.contains(secret) {
            out = out.replace(secret, &redact_secret(secret));
        }
    }
    out
}

fn collect_sec004_hits<'a>(
    re: &Regex,
    check_unquoted_guards: bool,
    content: &'a str,
    claimed_spans: &mut Vec<Range<usize>>,
    hits: &mut Vec<RawSecretHit<'a>>,
) {
    for caps in re.captures_iter(content.as_bytes()) {
        let Some(full) = caps.get(0) else {
            continue;
        };
        let Some(val_match) = caps.get(1) else {
            continue;
        };
        let span = val_match.range();
        let Some(val) = content.get(span.clone()) else {
            continue;
        };
        if overlaps_any(&span, claimed_spans)
            || is_placeholder_or_env_ref(val)
            || is_non_secret_generic_identifier(val)
        {
            continue;
        }
        let entropy = shannon_entropy(val);
        if entropy < MIN_GENERIC_ENTROPY
            || (check_unquoted_guards && is_non_secret_unquoted_value(val, entropy))
        {
            continue;
        }
        claimed_spans.push(span);
        hits.push(RawSecretHit {
            spec: &SEC_004,
            anchor_byte: full.start(),
            secret_value: val,
        });
    }
}

pub(crate) fn collect_secret_hits<'a>(
    scanner: &CompiledScanner,
    content: &'a str,
) -> Vec<RawSecretHit<'a>> {
    let mask = scanner.candidate_mask(content);
    if mask == 0 {
        return Vec::new();
    }

    let mut claimed_spans: Vec<Range<usize>> = Vec::new();
    let mut hits: Vec<RawSecretHit<'a>> = Vec::new();

    if mask & MASK_SEC_001 != 0 {
        collect_regex_hits(
            &scanner.sec_001,
            &SEC_001,
            content,
            &mut claimed_spans,
            &mut hits,
        );
    }
    if mask & MASK_SEC_002 != 0 {
        collect_regex_hits(
            &scanner.sec_002,
            &SEC_002,
            content,
            &mut claimed_spans,
            &mut hits,
        );
    }
    if mask & MASK_SEC_003 != 0 {
        collect_regex_hits(
            &scanner.sec_003,
            &SEC_003,
            content,
            &mut claimed_spans,
            &mut hits,
        );
    }
    if mask & MASK_SEC_004 != 0 {
        collect_sec004_hits(
            &scanner.sec_004,
            false,
            content,
            &mut claimed_spans,
            &mut hits,
        );
        collect_sec004_hits(
            &scanner.sec_004_unquoted,
            true,
            content,
            &mut claimed_spans,
            &mut hits,
        );
    }

    hits
}

/// Scans `file` in linear time using `Aho-Corasick` prefiltering and emits redacted [`Finding`]s.
pub fn scan_file(file: &ScannedFile) -> Vec<Finding> {
    if file.content.is_empty() {
        return Vec::new();
    }
    let Some(scanner) = SCANNER.as_ref() else {
        return Vec::new();
    };
    let hits = collect_secret_hits(scanner, &file.content);
    build_redacted_findings(file, &hits)
}

fn build_redacted_findings(file: &ScannedFile, hits: &[RawSecretHit<'_>]) -> Vec<Finding> {
    if hits.is_empty() {
        return Vec::new();
    }
    let mut all_secrets: Vec<&str> = hits.iter().map(|h| h.secret_value).collect();
    all_secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    all_secrets.dedup();

    let rel_path = file.rel_path_str();
    let mut findings: Vec<Finding> = hits
        .iter()
        .map(|hit| {
            let start = file
                .line_index
                .position_at_byte(&file.content, hit.anchor_byte);
            let redacted = redact_secret(hit.secret_value);
            let snippet = redacted_line_snippet(&file.content, hit.anchor_byte, &all_secrets);
            let legacy_fingerprint = Some(compute_fingerprint(hit.spec.id, &rel_path, &redacted));
            let fingerprint =
                compute_secret_fingerprint_v2(hit.spec.id, &rel_path, hit.secret_value);
            Finding {
                rule_id: hit.spec.id.to_string(),
                engine: EngineKind::Secrets,
                severity: hit.spec.severity,
                confidence: hit.spec.confidence,
                cwe: CweId::new(798),
                owasp: Some(hit.spec.owasp.to_string()),
                message: format!("{} ({redacted}).", hit.spec.description),
                remediation: Some(hit.spec.remediation.to_string()),
                path: file.rel_path.clone(),
                start,
                end_line: Some(start.line),
                snippet,
                fingerprint,
                legacy_fingerprint,
                reachable: None,
                epss: None,
                epss_percentile: None,
                kev: None,
                purl: None,
                vex_status: None,
            }
        })
        .collect();

    findings.sort_by(|a, b| {
        (a.start.line, a.start.column, &a.rule_id).cmp(&(b.start.line, b.start.column, &b.rule_id))
    });
    findings.dedup_by(|a, b| a.start == b.start && a.rule_id == b.rule_id);
    disambiguate_v2_fingerprints(&mut findings);
    findings
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use uirapia_core::{LineIndex, ScannedFile, Severity};

    use super::*;

    fn mem_file(rel_path: &str, content: &str) -> ScannedFile {
        ScannedFile {
            abs_path: PathBuf::from(rel_path),
            rel_path: PathBuf::from(rel_path),
            content: content.to_string(),
            line_index: LineIndex::new(content),
        }
    }

    #[test]
    fn scanner_automata_compile_and_rules_are_registered() {
        assert!(SCANNER.is_some());
        assert_eq!(builtin_rules().len(), 4);
        assert_eq!(subsystem_name(), "uirapia-secrets");
        assert_eq!(default_engine_kind(), EngineKind::Secrets);
    }

    #[test]
    fn detects_all_secret_categories_and_never_leaks_raw_secret() {
        let aws = concat!("AKIA", "9T7X2Q4M8L5P3R6K");
        let ghp = concat!("ghp_", "1234567890abcdefghijklmnopqrstuvwxyz");
        let ant = concat!("sk-ant-api03-", "AbCdEfGhIjKlMnOpQrStUvWxYz012345");
        let pem = concat!(
            "-----BEGIN RSA ",
            "PRIVATE KEY-----\nMIIEowIBAAKCAQEAv3F9x8Z2m4Q7p1L6n5R0t2Y8u4I6o8P0a2S4d6F8g0H2j4K6"
        );
        let jwt = "9f8e7d6c5b4a39281726354455667788QvWz";

        let src = format!(
            "aws = \"{aws}\"\nvcs = \"{ghp}\"\nai = \"{ant}\"\n{pem}\njwt_secret = \"{jwt}\"\n"
        );
        let findings = scan_file(&mem_file("config.toml", &src));
        assert_eq!(findings.len(), 5);

        let rules_hit: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(
            rules_hit,
            vec![
                "UIRAPIA-SEC-001",
                "UIRAPIA-SEC-001",
                "UIRAPIA-SEC-002",
                "UIRAPIA-SEC-003",
                "UIRAPIA-SEC-004",
            ]
        );

        // Security invariant: raw secrets must NEVER appear in any field of Finding.
        for f in &findings {
            let debug_dump = format!("{f:?}");
            for raw in [aws, ghp, ant, pem, jwt] {
                assert!(!debug_dump.contains(raw));
                assert!(!f.message.contains(raw));
                assert!(f.snippet.as_deref().is_none_or(|s| !s.contains(raw)));
            }
        }
    }

    #[test]
    fn suppresses_env_interpolations_placeholders_and_low_entropy_strings() {
        let clean = "\
api_key = \"${OPENAI_API_KEY}\"
secret_key = \"<YOUR_SECRET_KEY_HERE>\"
client_secret = \"changeme_changeme_changeme\"
access_token = \"xxxxxxxxxxxxxxxxxxxxxxxx\"
jwt_secret = \"aaaaaaaaaaaaaaaaaabbbbbb\"
api_key = \"process.env.STRIPE_SECRET_KEY\"
swagger_example = \"-----BEGIN RSA PRIVATE KEY-----\"
";
        assert_eq!(scan_file(&mem_file(".env.example", clean)).len(), 0);
    }

    #[test]
    fn mcp_corpus_fixture_detects_single_critical_secret_and_keeps_safe_clean() {
        let dir =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/corpus/iac/mcp-config");
        let unsafe_raw = fs::read_to_string(dir.join("unsafe.mcp.json")).unwrap_or_default();
        let safe_raw = fs::read_to_string(dir.join("safe.mcp.json")).unwrap_or_default();
        assert_ne!(unsafe_raw.len(), 0);
        assert_ne!(safe_raw.len(), 0);

        let findings = scan_file(&mem_file("unsafe.mcp.json", &unsafe_raw));
        assert_eq!(findings.len(), 1);
        if let Some(f) = findings.first() {
            assert_eq!(f.rule_id, "UIRAPIA-SEC-002");
            assert_eq!(f.severity, Severity::Critical);
            assert_eq!(f.start.line.get(), 7);
            let expected_raw = concat!("sk-live-", "hardcoded-example-token-000000");
            assert!(!format!("{f:?}").contains(expected_raw));
        }
        assert_eq!(scan_file(&mem_file("safe.mcp.json", &safe_raw)).len(), 0);
    }

    #[cfg(test)]
    fn isolate_git_test_command(cmd: &mut std::process::Command) -> &mut std::process::Command {
        let null_cfg = if cfg!(windows) { "NUL" } else { "/dev/null" };
        cmd.env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", null_cfg)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
    }

    #[cfg(test)]
    struct TestGitRepo {
        dir: PathBuf,
    }

    #[cfg(test)]
    impl TestGitRepo {
        fn new(tag: &str) -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "uirapia-secrets-test-{}-{}-{tag}",
                std::process::id(),
                id
            ));
            let _ = fs::remove_dir_all(&dir);
            let _ = fs::create_dir_all(&dir);
            let repo = Self { dir };
            repo.git(&["init", "-q"]);
            repo.git(&["config", "user.email", "test@uirapia.dev"]);
            repo.git(&["config", "user.name", "Uirapia Test"]);
            repo
        }

        fn git(&self, args: &[&str]) -> String {
            let mut cmd = std::process::Command::new("git");
            let out = isolate_git_test_command(&mut cmd)
                .args(args)
                .current_dir(&self.dir)
                .output();
            match out {
                Ok(res) if res.status.success() => {
                    String::from_utf8_lossy(&res.stdout).into_owned()
                }
                Ok(res) => {
                    let stderr = String::from_utf8_lossy(&res.stderr);
                    let stdout = String::from_utf8_lossy(&res.stdout);
                    assert!(
                        res.status.success(),
                        "git {args:?} failed: stdout={stdout} stderr={stderr}"
                    );
                    String::new()
                }
                Err(err) => {
                    assert!(
                        err.to_string().is_empty(),
                        "git {args:?} spawn failed: {err}"
                    );
                    String::new()
                }
            }
        }

        fn commit_file(&self, rel: &str, content: &str, msg: &str) {
            let full = self.dir.join(rel);
            if let Some(parent) = full.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(&full, content);
            self.git(&["add", rel]);
            self.git(&["commit", "-q", "-m", msg]);
        }
    }

    #[cfg(test)]
    impl Drop for TestGitRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn git_history_handles_empty_zero_commit_repo_gracefully() {
        let repo = TestGitRepo::new("empty");
        let report = scan_git_history(&repo.dir, &GitHistoryScanConfig::default());
        assert!(report.is_ok(), "unexpected error: {report:?}");
        if let Ok(ok) = report {
            assert_eq!(ok.commits_scanned, 0);
            assert_eq!(ok.findings.len(), 0);
        }
    }

    #[test]
    fn git_history_detects_deleted_secret_and_2line_pem_without_leaking() {
        let repo = TestGitRepo::new("deleted-secret");
        let leaked_token = concat!("ghp_", "9876543210zyxwvutsrqponmlkjihgfedcba");
        let pem = concat!(
            "-----BEGIN EC ",
            "PRIVATE KEY-----\nMHcCAQEEIPv5X8k9L2m4Q7p1R6n3T0y8U4i6O8p0A2s4D6f8G0h2\n-----END EC PRIVATE KEY-----\n"
        );

        repo.commit_file("README.md", "# clean start\n", "chore: initial");
        repo.commit_file(
            "config/creds.env",
            &format!("GITHUB_TOKEN=\"{leaked_token}\"\n"),
            "feat: add token",
        );
        repo.commit_file("certs/dev.pem", pem, "feat: add pem key");
        // Now delete both secrets in later commits.
        repo.commit_file(
            "config/creds.env",
            "GITHUB_TOKEN=\"${GITHUB_TOKEN}\"\n",
            "fix: scrub token",
        );
        repo.commit_file("certs/dev.pem", "# removed\n", "fix: remove pem key");

        let report = scan_git_history(
            &repo.dir,
            &GitHistoryScanConfig {
                max_commits: Some(0),
                diff_base_ref: None,
                exclude_prefixes: Vec::new(),
                ..GitHistoryScanConfig::default()
            },
        );
        assert!(report.is_ok(), "scan failed: {report:?}");
        let Ok(ok) = report else {
            return;
        };
        assert_eq!(ok.commits_scanned, 5);
        assert_eq!(ok.findings.len(), 2);

        let rules: HashSet<&str> = ok.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(rules.contains("UIRAPIA-SEC-001"));
        assert!(rules.contains("UIRAPIA-SEC-003"));
        for f in &ok.findings {
            let debug_dump = format!("{f:?}");
            assert!(!debug_dump.contains(leaked_token));
            assert!(!f.message.contains(leaked_token));
            assert!(f.message.contains("[commit "));
        }
    }

    #[test]
    fn git_history_respects_max_commits_diff_base_ref_and_excludes() {
        let repo = TestGitRepo::new("scoped");
        let old_tok = concat!("AKIA", "7Q2W4E6R8T0Y2U4I6O8P");
        let pr_tok = concat!("sk-ant-api03-", "PrBranchLeakedSecretToken123456789");
        let ignored_tok = concat!("sk-live-", "IgnoredVendorSecretToken000000");

        repo.commit_file(
            "old.env",
            &format!("AWS_ACCESS_KEY_ID=\"{old_tok}\"\n"),
            "old secret",
        );
        repo.git(&["tag", "v0.1.0"]);
        repo.commit_file(
            "src/api.env",
            &format!("ANTHROPIC=\"{pr_tok}\"\n"),
            "pr secret",
        );
        repo.commit_file(
            "vendor/skip.env",
            &format!("STRIPE=\"{ignored_tok}\"\n"),
            "vendor secret",
        );
        repo.commit_file("src/api.env", "ANTHROPIC=\"${ANTHROPIC}\"\n", "cleanup");

        // Limited to 1 commit -> only touches cleanup commit.
        let recent_only = scan_git_history(
            &repo.dir,
            &GitHistoryScanConfig {
                max_commits: Some(1),
                diff_base_ref: None,
                exclude_prefixes: Vec::new(),
                ..GitHistoryScanConfig::default()
            },
        );
        assert!(recent_only.is_ok());
        if let Ok(ok) = recent_only {
            assert_eq!(ok.commits_scanned, 1);
            assert_eq!(ok.findings.len(), 0);
        }

        // Scoped to v0.1.0..HEAD and excluding vendor -> only catches pr_tok.
        let pr_report = scan_git_history(
            &repo.dir,
            &GitHistoryScanConfig {
                max_commits: Some(0),
                diff_base_ref: Some("v0.1.0".to_string()),
                exclude_prefixes: vec!["vendor".to_string()],
                ..GitHistoryScanConfig::default()
            },
        );
        assert!(pr_report.is_ok(), "scoped scan failed: {pr_report:?}");
        if let Ok(ok) = pr_report {
            assert_eq!(ok.commits_scanned, 3);
            assert_eq!(ok.findings.len(), 1);
            if let Some(first) = ok.findings.first() {
                assert_eq!(first.path, PathBuf::from("src/api.env"));
                assert_eq!(first.rule_id, "UIRAPIA-SEC-002");
            }
        }
    }

    #[test]
    fn temp_git_repo_isolates_from_hostile_global_gitconfig() {
        let cfg_holder = TestGitRepo::new("hostile-cfg");
        let hostile_cfg = cfg_holder.dir.join("hostile.gitconfig");
        assert!(
            fs::write(
                &hostile_cfg,
                "[commit]\n\tgpgsign = true\n[tag]\n\tgpgsign = true\n[core]\n\teditor = false\n[gpg]\n\tprogram = false\n",
            )
            .is_ok()
        );

        let repo = TestGitRepo::new("hostile-isolated");
        assert!(fs::write(repo.dir.join("README.md"), "# secrets isolated\n").is_ok());
        repo.git(&["add", "README.md"]);

        let unisolated_commit = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", &hostile_cfg)
            .env("GIT_EDITOR", "false")
            .args(["commit", "-q", "-m", "chore: should fail"])
            .current_dir(&repo.dir)
            .output();
        assert!(
            unisolated_commit
                .as_ref()
                .is_ok_and(|o| !o.status.success())
        );

        let mut isolated_commit_cmd = std::process::Command::new("git");
        isolated_commit_cmd
            .env("GIT_CONFIG_GLOBAL", &hostile_cfg)
            .env("GIT_EDITOR", "false");
        let isolated_commit = isolate_git_test_command(&mut isolated_commit_cmd)
            .args(["commit", "-q", "-m", "chore: initial"])
            .current_dir(&repo.dir)
            .output();
        assert!(
            isolated_commit.as_ref().is_ok_and(|o| o.status.success()),
            "isolated commit failed: {isolated_commit:?}"
        );

        let unisolated_tag = std::process::Command::new("git")
            .env("GIT_CONFIG_GLOBAL", &hostile_cfg)
            .env("GIT_EDITOR", "false")
            .args(["tag", "should-fail"])
            .current_dir(&repo.dir)
            .output();
        assert!(unisolated_tag.as_ref().is_ok_and(|o| !o.status.success()));

        let mut isolated_tag_cmd = std::process::Command::new("git");
        isolated_tag_cmd
            .env("GIT_CONFIG_GLOBAL", &hostile_cfg)
            .env("GIT_EDITOR", "false");
        let isolated_tag = isolate_git_test_command(&mut isolated_tag_cmd)
            .args(["tag", "base-tag"])
            .current_dir(&repo.dir)
            .output();
        assert!(
            isolated_tag.as_ref().is_ok_and(|o| o.status.success()),
            "isolated tag failed: {isolated_tag:?}"
        );
    }

    #[test]
    fn distinct_secrets_with_identical_redacted_masks_keep_distinct_v2_fingerprints() {
        let ghp_a = concat!("ghp_", "1111aaaaaaaaaaaaaaaaaaaaaaaaaaaa00zz");
        let ghp_b = concat!("ghp_", "2222bbbbbbbbbbbbbbbbbbbbbbbbbbbb00zz");
        let gen_a = "abcd1111xKpQ9vL2mN8rT4wY6zB3cD99zz";
        let gen_b = "abcd2222pLmR7nK4vQ9tW3yZ8bC6fH99zz";
        assert_eq!(redact_secret(ghp_a), redact_secret(ghp_b));
        assert_eq!(redact_secret(gen_a), redact_secret(gen_b));

        let src = format!(
            "TOKEN_A=\"{ghp_a}\"\nTOKEN_B=\"{ghp_b}\"\nAPI_KEY=\"{gen_a}\"\nSECRET_KEY=\"{gen_b}\"\n"
        );
        let findings = scan_file(&mem_file("creds.env", &src));
        assert_eq!(findings.len(), 4);

        let unique_v2: HashSet<&str> = findings.iter().map(|f| f.fingerprint.as_str()).collect();
        assert_eq!(unique_v2.len(), 4);
        assert_eq!(
            findings
                .first()
                .and_then(|f| f.legacy_fingerprint.as_deref()),
            findings
                .get(1)
                .and_then(|f| f.legacy_fingerprint.as_deref())
        );
        assert_eq!(
            findings
                .get(2)
                .and_then(|f| f.legacy_fingerprint.as_deref()),
            findings
                .get(3)
                .and_then(|f| f.legacy_fingerprint.as_deref())
        );
        for f in &findings {
            let dump = format!("{f:?}");
            for raw in [ghp_a, ghp_b, gen_a, gen_b] {
                assert!(!dump.contains(raw));
            }
        }

        let repo = TestGitRepo::new("collision-hist");
        repo.commit_file("a.env", &format!("GH=\"{ghp_a}\"\n"), "first secret");
        repo.commit_file("a.env", &format!("GH=\"{ghp_b}\"\n"), "second secret");
        let hist = scan_git_history(&repo.dir, &GitHistoryScanConfig::default());
        assert!(hist.is_ok(), "git history failed: {hist:?}");
        if let Ok(ok) = hist {
            assert_eq!(ok.findings.len(), 2);
            let hist_fps: HashSet<&str> =
                ok.findings.iter().map(|f| f.fingerprint.as_str()).collect();
            assert_eq!(hist_fps.len(), 2);
        }
    }

    #[test]
    fn unquoted_env_and_yaml_secrets_are_detected_and_scrubbed_without_fps() {
        let jwt_tok =
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123XYZ789";
        let prod_tok = "k9Xm2Qp7Vr4Wn8Yt3Zb6Cd1Ef5Gh0Jk2";
        let yaml_key = "xK9mP2vL8nQ4wR7tY1zB5cD3fG6hJ0kM";
        let unsafe_src = format!(
            "JWT_SECRET={jwt_tok}\nexport ACCESS_TOKEN={prod_tok} # prod\napi_key: {yaml_key}\n  - client_secret: {prod_tok} # item\n"
        );
        let findings = scan_file(&mem_file(".env", &unsafe_src));
        assert_eq!(findings.len(), 4);
        assert!(findings.iter().all(|f| f.rule_id == "UIRAPIA-SEC-004"));

        let scrubbed = scrub_secrets(&unsafe_src);
        for raw in [jwt_tok, prod_tok, yaml_key] {
            assert!(!scrubbed.contains(raw));
        }

        let safe_src = "\
api_key: https://example.com/oauth/authorize
secret_key: /etc/ssl/certs/signing-key.pem
client_secret: config/secrets/staging_secret.yaml
jwt_secret: ${CI_JWT_SECRET}
access_token: $RUNTIME_ACCESS_TOKEN
API_KEY=HORUSEC_KEYCLOAK_CLIENT_SECRET
api_key = CustomProdApiKeyProvider
if access_token == expectedRuntimeValue123456: pass
";
        assert_eq!(scan_file(&mem_file("safe.yaml", safe_src)).len(), 0);
    }

    #[test]
    fn unquoted_secrets_corpus_fixture_detects_all_unsafe_and_keeps_safe_clean() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/corpus/secrets/unquoted-env-and-yaml");
        let u_env = fs::read_to_string(dir.join("unsafe.env")).unwrap_or_default();
        let s_env = fs::read_to_string(dir.join("safe.env")).unwrap_or_default();
        let u_yaml = fs::read_to_string(dir.join("unsafe.yaml")).unwrap_or_default();
        let s_yaml = fs::read_to_string(dir.join("safe.yaml")).unwrap_or_default();
        assert_ne!(u_env.len(), 0);
        assert_ne!(u_yaml.len(), 0);

        let f_env = scan_file(&mem_file("unsafe.env", &u_env));
        let f_yaml = scan_file(&mem_file("unsafe.yaml", &u_yaml));
        assert_eq!(f_env.len(), 3);
        assert_eq!(f_yaml.len(), 2);
        assert_eq!(scan_file(&mem_file("safe.env", &s_env)).len(), 0);
        assert_eq!(scan_file(&mem_file("safe.yaml", &s_yaml)).len(), 0);

        let code_fps = "\
self.access_token = config.oauth2_token
api_key = default_Api_Key_Val
access_token=serviceConfig.defaultAccessToken
auth.client_secret=AppConfig.JwtSigningSecretProvider
api_key: arn:aws:ssm:us-east-1:123456789012:parameter/prod/api_key
api_key: projects/my-proj-123/secrets/api-key/versions/latest
";
        assert_eq!(scan_file(&mem_file("app.py", code_fps)).len(), 0);
        assert_eq!(scan_file(&mem_file("config.yaml", code_fps)).len(), 0);

        // Assemble synthetic secret fixtures dynamically so self-dogfooding scans on this source file stay clean.
        let sample_prefix = "k9Xm2Qp7Vr4Wn8Yt";
        let sample_suffix = "3Zb6Cd1Ef5Gh0Jk2";
        let jwt_head = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.";
        let jwt_body = "eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123XYZ789";
        let dotted_entries = [
            ("auth.api_key", sample_prefix, sample_suffix),
            ("db.secret_key", sample_prefix, sample_suffix),
            ("oauth.client_secret", sample_prefix, sample_suffix),
            ("service.access_token", sample_prefix, sample_suffix),
            ("app.jwt_secret", jwt_head, jwt_body),
            ("API_KEY", "aB_cDeFg", "HiJkLmNoPq"),
            ("API_KEY", "AbCdEfGh", "IjKlMnOp"),
            ("SECRET_KEY", "v1.a9f8e7d6c5b4a392", "8172635445566778"),
            ("JWT_SECRET", "a1b2c3d4.", "e5f6a7b8c9d0"),
            ("API_KEY", "sk_1.", "aB2cD3eF4gH5i"),
            ("API_KEY", "projects/", "k9Xm2Qp7Vr4Wn8Yt3Zb6Cd1"),
        ];
        let dotted_and_medium_entropy_secrets =
            dotted_entries
                .into_iter()
                .fold(String::new(), |mut acc, (key, a, b)| {
                    use std::fmt::Write;
                    let _ = writeln!(acc, "{key}={a}{b}");
                    acc
                });
        let reg_findings = scan_file(&mem_file(
            "app.properties",
            &dotted_and_medium_entropy_secrets,
        ));
        assert_eq!(reg_findings.len(), 11);
        assert!(reg_findings.iter().all(|f| f.rule_id == "UIRAPIA-SEC-004"));
    }

    #[test]
    fn camel_dotted_and_unquoted_boundaries_kill_mutants() {
        use super::{
            human_camel_word_count, is_dotted_identifier_reference, is_non_secret_unquoted_value,
            shannon_entropy,
        };
        let is_human_camel_or_title_segment = |seg: &str| human_camel_word_count(seg).is_some();

        assert!(!is_human_camel_or_title_segment(""));
        assert!(!is_human_camel_or_title_segment("ab"));
        assert!(is_human_camel_or_title_segment("abc"));
        assert!(!is_human_camel_or_title_segment("FOO"));
        assert!(!is_human_camel_or_title_segment("abDef"));
        assert!(!is_human_camel_or_title_segment("abcDe"));
        assert!(is_human_camel_or_title_segment("abcDef"));
        assert!(!is_human_camel_or_title_segment("abc1def"));

        assert!(is_dotted_identifier_reference(
            "foo._bar_baz_qux_val",
            shannon_entropy("foo._bar_baz_qux_val")
        ));
        assert!(!is_dotted_identifier_reference(
            "foo.1bar_baz_qux",
            shannon_entropy("foo.1bar_baz_qux")
        ));
        assert!(!is_dotted_identifier_reference("ab12cdef.token", 3.2));
        assert!(!is_dotted_identifier_reference("abcdefghij123.tok", 3.2));
        assert!(!is_dotted_identifier_reference("cfg.myVar1longname", 3.2));
        assert!(!is_dotted_identifier_reference("cfg.myV12arlongnam", 3.2));
        assert!(!is_dotted_identifier_reference("cfg.Foo__BarBazQux", 3.2));
        assert!(!is_dotted_identifier_reference("cfg.Ab_Cd_Ef_Gh", 3.2));
        assert!(!is_dotted_identifier_reference("abcd.efghijklmnop", 4.0));
        assert!(is_dotted_identifier_reference("abcd.efghijklmnop", 3.99));

        assert!(is_dotted_identifier_reference(
            "serviceConfig.defaultAccessToken",
            shannon_entropy("serviceConfig.defaultAccessToken")
        ));
        assert!(is_dotted_identifier_reference(
            "AppConfig.JwtSigningSecretProvider",
            shannon_entropy("AppConfig.JwtSigningSecretProvider")
        ));

        // Single flat lowercase word stays bounded at `< 4.0` (does not receive the `4.2` ceiling).
        assert!(!is_non_secret_unquoted_value("abcdefghijklmnopqr", 4.0));
        assert!(is_non_secret_unquoted_value("abcdefghijklmnopqr", 3.99));
        // Multi-word lowercase (no uppercase CamelCase) stays bounded at `< 4.0`.
        assert!(!is_non_secret_unquoted_value("abcdefgh_ijklmnopqr", 4.0));
        assert!(is_non_secret_unquoted_value("abcdefgh_ijklmnopqr", 3.99));
        // Multi-word CamelCase without digits receives `< 4.2` ceiling.
        assert!(is_non_secret_unquoted_value("customApi_KeyName", 4.19));
        assert!(!is_non_secret_unquoted_value("customApi_KeyName", 4.2));
    }

    #[test]
    fn ascii_regex_scanner_compiles_and_matches_in_utf8_context() {
        assert!(super::SCANNER.is_some());
        let token = format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        let generic = "Xy9!mK2@pL7#qR4$tV8%wZ1";
        let source = format!(
            "// chave pública — credencial de produção\n\
             const tok = \"{token}\";\n\
             // configuração sensível\n\
             api_key = \"{generic}\"\n"
        );
        let findings = scan_file(&mem_file("config.js", &source));
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|f| f.rule_id == "UIRAPIA-SEC-001"));
        assert!(findings.iter().any(|f| f.rule_id == "UIRAPIA-SEC-004"));
        for finding in &findings {
            let debug_repr = format!("{finding:?}");
            assert!(!debug_repr.contains(&token));
            assert!(!debug_repr.contains(generic));
        }
    }
}
