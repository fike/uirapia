// SPDX-License-Identifier: Apache-2.0

//! Contextual secret scanner combining `Aho-Corasick` SIMD prefiltering, ASCII-bounded
//! linear-time `Regex` automata (`.unicode(false)`), `Shannon` entropy scoring, placeholder
//! suppression, and mandatory secret redaction.

use std::collections::{BTreeMap, HashSet};
use std::ops::Range;
use std::path::Path;
use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use regex::bytes::{Regex, RegexBuilder};
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, RuleMetadata, ScannedFile, Severity,
    compute_fingerprint, compute_secret_fingerprint_v2, disambiguate_v2_fingerprints,
    redact_secret, sanitize_snippet,
};

mod git_history;

#[doc(hidden)]
pub use git_history::fuzz_git_history_diff;
pub use git_history::{
    DEFAULT_MAX_HISTORY_COMMITS, GitHistoryReport, GitHistoryScanConfig, is_git_repository,
    is_not_a_git_repository_error, scan_git_history,
};

/// Minimum `Shannon` entropy (bits per character) required for generic secret assignments.
pub const MIN_GENERIC_ENTROPY: f64 = 3.5;

const MASK_SEC_001: u8 = 0b0000_0001;
const MASK_SEC_002: u8 = 0b0000_0010;
const MASK_SEC_003: u8 = 0b0000_0100;
const MASK_SEC_004: u8 = 0b0000_1000;
const MASK_SEC_001_DB_URL: u8 = 0b0001_0000;
const MASK_SEC_001_AZURE_GCP: u8 = 0b0010_0000;
const ALL_MASKS: u8 = 0b0011_1111;

const fn has_mask(mask: u8, bit: u8) -> bool {
    (mask & bit) != 0
}

const MAX_SNIPPET_WINDOW_BYTES: usize = 1024;

const PREFILTER_NEEDLES: &[(&str, u8)] = &[
    ("akia", MASK_SEC_001),
    ("asia", MASK_SEC_001),
    ("ghp_", MASK_SEC_001),
    ("gho_", MASK_SEC_001),
    ("ghu_", MASK_SEC_001),
    ("ghs_", MASK_SEC_001),
    ("ghr_", MASK_SEC_001),
    ("github_pat_", MASK_SEC_001),
    ("aiza", MASK_SEC_001),
    ("glpat-", MASK_SEC_001),
    ("npm_", MASK_SEC_001),
    ("pypi-", MASK_SEC_001),
    ("rubygems_", MASK_SEC_001),
    ("dckr_pat_", MASK_SEC_001),
    ("dop_v1_", MASK_SEC_001),
    ("hvs.", MASK_SEC_001),
    ("tskey-", MASK_SEC_001),
    ("postgres://", MASK_SEC_001_DB_URL),
    ("postgresql://", MASK_SEC_001_DB_URL),
    ("mysql://", MASK_SEC_001_DB_URL),
    ("mongodb://", MASK_SEC_001_DB_URL),
    ("mongodb+srv://", MASK_SEC_001_DB_URL),
    ("redis://", MASK_SEC_001_DB_URL),
    ("rediss://", MASK_SEC_001_DB_URL),
    ("amqp://", MASK_SEC_001_DB_URL),
    ("amqps://", MASK_SEC_001_DB_URL),
    ("accountkey=", MASK_SEC_001_AZURE_GCP),
    ("service_account", MASK_SEC_001_AZURE_GCP),
    ("sk-ant-", MASK_SEC_002),
    ("sk-live-", MASK_SEC_002),
    ("sk-proj-", MASK_SEC_002),
    ("sk-svcacct-", MASK_SEC_002),
    ("sk-admin-", MASK_SEC_002),
    ("sk_live_", MASK_SEC_002),
    ("rk_live_", MASK_SEC_002),
    ("xoxb-", MASK_SEC_002),
    ("xoxa-", MASK_SEC_002),
    ("xoxp-", MASK_SEC_002),
    ("xoxr-", MASK_SEC_002),
    ("xoxs-", MASK_SEC_002),
    ("hf_", MASK_SEC_002),
    ("whsec_", MASK_SEC_002),
    ("sk-or-v1-", MASK_SEC_002),
    ("gsk_", MASK_SEC_002),
    ("pplx-", MASK_SEC_002),
    ("xai-", MASK_SEC_002),
    ("r8_", MASK_SEC_002),
    ("sg.", MASK_SEC_002),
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
    ("password", MASK_SEC_004),
    ("passwd", MASK_SEC_004),
    ("auth_token", MASK_SEC_004),
    ("auth-token", MASK_SEC_004),
    ("authtoken", MASK_SEC_004),
    ("bearer_token", MASK_SEC_004),
    ("bearer-token", MASK_SEC_004),
    ("bearertoken", MASK_SEC_004),
    ("webhook_secret", MASK_SEC_004),
    ("webhook-secret", MASK_SEC_004),
    ("webhooksecret", MASK_SEC_004),
    ("signing_secret", MASK_SEC_004),
    ("signing-secret", MASK_SEC_004),
    ("signingsecret", MASK_SEC_004),
    ("encryption_key", MASK_SEC_004),
    ("encryption-key", MASK_SEC_004),
    ("encryptionkey", MASK_SEC_004),
    ("master_key", MASK_SEC_004),
    ("master-key", MASK_SEC_004),
    ("masterkey", MASK_SEC_004),
    ("private_key", MASK_SEC_004),
    ("private-key", MASK_SEC_004),
    ("privatekey", MASK_SEC_004),
];

const PATTERN_SEC_001: &str = r"\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,}|AIza[0-9A-Za-z_-]{35}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{40,}|rubygems_[a-fA-F0-9]{48}|dckr_pat_[A-Za-z0-9_-]{20,}|dop_v1_[a-fA-F0-9]{64}|hvs\.[A-Za-z0-9_-]{24,}|tskey-(?:auth|api)-[A-Za-z0-9_-]{20,})\b";
const PATTERN_SEC_001_DB_URL: &str = r#"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?)://[^:\s/"'@]{0,64}:([^\s/"'@#?]{8,})@[^\s/"']+"#;
const PATTERN_SEC_001_AZURE_KEY: &str = r"(?i)\bAccountKey=([A-Za-z0-9+/]{40,}={0,2})";
const PATTERN_SEC_001_GCP_SA: &str = r#""private_key_id"[ \t]*:[ \t]*"([a-fA-F0-9]{32,})""#;
const PATTERN_SEC_002: &str = r"\b(?:sk-ant-(?:api|admin)[A-Za-z0-9_-]{20,}|sk-(?:live|proj|svcacct|admin)-[A-Za-z0-9_-]{16,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{16,}|hf_[A-Za-z0-9]{30,}|whsec_[A-Za-z0-9]{24,}|sk-or-v1-[a-fA-F0-9]{48,}|gsk_[A-Za-z0-9]{40,}|pplx-[A-Za-z0-9]{40,}|xai-[A-Za-z0-9]{40,}|r8_[A-Za-z0-9]{36,}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b";
const PATTERN_SEC_003: &str = r#"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PRIVATE )?PRIVATE KEY-----(?:(?:\\r\\n|\\n)(?:Proc-Type:[ \t]*4,ENCRYPTED|[A-Za-z0-9+/=]{24,})[^\\\r\n"']*|(?:\r?\n)(?:Proc-Type:[ \t]*4,ENCRYPTED|[A-Za-z0-9+/=]{24,})[^\r\n]*)"#;
const PATTERN_SEC_004: &str = r#"(?i)(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|jwt[_-]?secret|password|passwd|auth[_-]?token|bearer[_-]?token|webhook[_-]?secret|signing[_-]?secret|encryption[_-]?key|master[_-]?key|private[_-]?key)["']?[ \t]*(?::|=>|=)[ \t]*["']([^"'\s]{16,})["']"#;
const PATTERN_SEC_004_UNQUOTED: &str = r#"(?im)^[ \t]*(?:export[ \t]+|-[ \t]+)?["']?(?:[A-Za-z0-9_.-]*[_.-])?(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|jwt[_-]?secret|password|passwd|auth[_-]?token|bearer[_-]?token|webhook[_-]?secret|signing[_-]?secret|encryption[_-]?key|master[_-]?key|private[_-]?key)["']?[ \t]*[:=][ \t]*([^\s"'#`()\[\]{}<>;,|&!?*\\:=][^\s"'#`()\[\]{}<>;,|&!?*\\]{15,})[ \t]*(?:#[^\r\n]*)?\r?$"#;

#[derive(Debug, Clone, Copy)]
struct SecretRuleSpec {
    id: &'static str,
    severity: Severity,
    confidence: Confidence,
    owasp: &'static str,
    description: &'static str,
    remediation: &'static str,
    extra_ref: Option<&'static str>,
}

const SEC_001: SecretRuleSpec = SecretRuleSpec {
    id: "UIRAPIA-SEC-001",
    severity: Severity::Critical,
    confidence: Confidence::High,
    owasp: "A07:2021",
    description: "Hardcoded cloud, VCS, registry, or database credential detected",
    remediation: "Revoke the credential immediately and inject short-lived `OIDC` or secret-manager tokens.",
    extra_ref: Some(
        "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens",
    ),
};

const SEC_002: SecretRuleSpec = SecretRuleSpec {
    id: "UIRAPIA-SEC-002",
    severity: Severity::Critical,
    confidence: Confidence::High,
    owasp: "A07:2021",
    description: "Hardcoded AI, SaaS, payment, or webhook API token detected",
    remediation: "Rotate the exposed API key immediately and read credentials from environment or vault storage.",
    extra_ref: None,
};

const SEC_003: SecretRuleSpec = SecretRuleSpec {
    id: "UIRAPIA-SEC-003",
    severity: Severity::Critical,
    confidence: Confidence::High,
    owasp: "A02:2021",
    description: "Hardcoded `PEM` private key block detected in source or configuration",
    remediation: "Remove the private key from version control, rotate key material, and mount keys via a secret store.",
    extra_ref: Some("https://www.rfc-editor.org/rfc/rfc7468"),
};

const SEC_004: SecretRuleSpec = SecretRuleSpec {
    id: "UIRAPIA-SEC-004",
    severity: Severity::High,
    confidence: Confidence::Medium,
    owasp: "A07:2021",
    description: "High-entropy hardcoded secret assigned to credential variable",
    remediation: "Externalize secrets into environment variables or a dedicated secret manager.",
    extra_ref: None,
};

impl SecretRuleSpec {
    fn to_metadata(self) -> RuleMetadata {
        let mut references = vec!["https://cwe.mitre.org/data/definitions/798.html".to_string()];
        if let Some(extra) = self.extra_ref {
            references.push(extra.to_string());
        }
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
            references,
        }
    }
}

#[derive(Debug)]
struct CompiledScanner {
    prefilter: AhoCorasick,
    needle_masks: Vec<u8>,
    sec_001: Regex,
    sec_001_db_url: Regex,
    sec_001_azure_key: Regex,
    sec_001_gcp_sa: Regex,
    sec_002: Regex,
    sec_003: Regex,
    sec_004: Regex,
    sec_004_unquoted: Regex,
}

impl CompiledScanner {
    fn compile_bounded_regex(pattern: &str) -> Option<Regex> {
        RegexBuilder::new(pattern)
            .unicode(false)
            .dfa_size_limit(64 * 1024)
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
            sec_001_db_url: Self::compile_bounded_regex(PATTERN_SEC_001_DB_URL)?,
            sec_001_azure_key: Self::compile_bounded_regex(PATTERN_SEC_001_AZURE_KEY)?,
            sec_001_gcp_sa: Self::compile_bounded_regex(PATTERN_SEC_001_GCP_SA)?,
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
                if mask == ALL_MASKS {
                    break;
                }
            }
        }
        mask
    }
}

pub(crate) static SCANNER: LazyLock<Option<CompiledScanner>> =
    LazyLock::new(CompiledScanner::build);

/// Precompiles the global secret-scanning automata (`Aho-Corasick` and bounded `Regex`es)
/// so parallel multi-file scans do not contend on first-touch `LazyLock` initialization.
///
/// # Examples
///
/// ```
/// uirapia_secrets::warm_up();
/// ```
pub fn warm_up() {
    let _ = SCANNER.as_ref();
}

#[derive(Debug, Clone)]
pub(crate) struct RawSecretHit<'a> {
    pub(crate) spec: &'static SecretRuleSpec,
    pub(crate) anchor_byte: usize,
    pub(crate) secret_value: &'a str,
    pub(crate) redact_range: Range<usize>,
}

#[derive(Debug, Clone)]
pub(crate) struct RedactionSpan {
    pub(crate) range: Range<usize>,
    pub(crate) replacement: String,
}

/// Returns the canonical identifier of the `secrets` subsystem.
#[must_use]
pub const fn subsystem_name() -> &'static str {
    "uirapia-secrets"
}

/// Returns the canonical [`EngineKind`] emitted by `uirapia-secrets`.
#[must_use]
pub const fn default_engine_kind() -> EngineKind {
    EngineKind::Secrets
}

/// Returns metadata for all built-in secret detection rules.
#[must_use]
pub fn builtin_rules() -> Vec<RuleMetadata> {
    vec![
        SEC_001.to_metadata(),
        SEC_002.to_metadata(),
        SEC_003.to_metadata(),
        SEC_004.to_metadata(),
    ]
}

/// Computes the `Shannon` entropy (in bits per Unicode scalar value) of `candidate`.
///
/// # Examples
///
/// ```
/// use uirapia_secrets::shannon_entropy;
///
/// assert_eq!(shannon_entropy("aaaa"), 0.0);
/// assert!(shannon_entropy("0123456789abcdef") > 3.5);
/// ```
#[must_use]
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
    let total_f = f64::from(total);
    let mut entropy = 0.0_f64;
    for count in counts.into_values() {
        let prob = f64::from(count) / total_f;
        entropy -= prob * prob.log2();
    }
    entropy
}

fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    haystack
        .len()
        .checked_sub(suffix.len())
        .and_then(|start| haystack.get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    let n_bytes = needle.as_bytes();
    if n_bytes.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(n_bytes.len())
        .any(|w| w.eq_ignore_ascii_case(n_bytes))
}

fn has_config_or_key_path_ext(trimmed: &str) -> bool {
    const CONFIG_OR_KEY_EXTS: &[&str] = &[
        ".yaml", ".yml", ".json", ".toml", ".txt", ".pem", ".key", ".env", ".cfg", ".conf", ".ini",
        ".crt", ".pub", ".p12", ".pfx", ".der", ".jks",
    ];
    if !trimmed.contains('/') {
        return false;
    }
    CONFIG_OR_KEY_EXTS
        .iter()
        .any(|ext| ends_with_ignore_ascii_case(trimmed, ext))
}

fn is_uuid(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(idx, &b)| {
        if matches!(idx, 8 | 13 | 18 | 23) {
            b == b'-'
        } else {
            b.is_ascii_hexdigit()
        }
    })
}

fn is_sri_digest(trimmed: &str) -> bool {
    let rest = if starts_with_ignore_ascii_case(trimmed, "sha256-")
        || starts_with_ignore_ascii_case(trimmed, "sha384-")
        || starts_with_ignore_ascii_case(trimmed, "sha512-")
    {
        trimmed.get(7..).unwrap_or("")
    } else {
        return false;
    };
    rest.len() >= 32
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

fn is_hash_digest(trimmed: &str) -> bool {
    for prefix in ["sha256:", "sha512:", "sha1:", "md5:", "gitoid:blob:sha256:"] {
        if starts_with_ignore_ascii_case(trimmed, prefix)
            && let Some(hex) = trimmed.get(prefix.len()..)
        {
            return hex.len() >= 32 && hex.bytes().all(|b| b.is_ascii_hexdigit());
        }
    }
    trimmed.len() == 64
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_sec004_placeholder(trimmed: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "example-",
        "example_",
        "placeholder",
        "dummy_",
        "dummy-",
        "sample_",
        "sample-",
        "not-a-secret",
        "not_a_secret",
    ];
    PREFIXES
        .iter()
        .any(|p| starts_with_ignore_ascii_case(trimmed, p))
        || contains_ascii_ci(trimmed, "placeholder")
        || contains_ascii_ci(trimmed, "not-a-secret")
        || contains_ascii_ci(trimmed, "not_a_secret")
}

fn is_trivial_db_password(pw: &str) -> bool {
    const DUMMY_PASSWORDS: &[&str] = &[
        "password",
        "postgres",
        "postgresql",
        "changeme",
        "secret123",
        "password123",
        "examplepass",
        "testpassword",
        "devpassword",
        "localdev",
    ];
    DUMMY_PASSWORDS
        .iter()
        .any(|dummy| pw.eq_ignore_ascii_case(dummy))
}

fn is_format_placeholder(pw: &str) -> bool {
    let Some(inner) = pw.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    inner
        .as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && inner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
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

fn is_opencode_placeholder(trimmed: &str) -> bool {
    let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    if inner.contains(['{', '}']) {
        return false;
    }
    if let Some(var) = inner.strip_prefix("env:") {
        return !var.is_empty() && !var.contains(":-");
    }
    if let Some(path) = inner.strip_prefix("file:") {
        return !path.is_empty();
    }
    false
}

/// Exact, case-sensitive allowlist of vendor-documented example credentials.
///
/// Matching is strictly exact (never loose substring matching on `"example"`/`"test"`/`"fake"`)
/// so real or synthetic provider tokens are never hidden.
pub(crate) fn is_vendor_documented_example_secret(candidate: &str) -> bool {
    const VENDOR_EXAMPLE_SECRETS: &[&str] = &[
        concat!("AKIA", "IOSFODNN7EXAMPLE"),
        concat!("AKIA", "I44QH8DHBEXAMPLE"),
        concat!("ASIA", "IOSFODNN7EXAMPLE"),
        concat!("wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY"),
        concat!("je7MtGbClwBF/2Zp9Utk/", "h3yCo8nvbEXAMPLEKEY"),
    ];
    VENDOR_EXAMPLE_SECRETS.contains(&candidate.trim())
}

fn is_doc_or_test_component(seg: &str) -> bool {
    [
        "doc",
        "docs",
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "fixture",
        "fixtures",
        "testdata",
        "example",
        "examples",
        "bench",
        "benches",
        "fuzz",
        "fuzz_targets",
    ]
    .iter()
    .any(|known| seg.eq_ignore_ascii_case(known))
}

fn is_doc_or_test_path(rel_path: &Path) -> bool {
    if let Some(ext) = rel_path.extension().and_then(|s| s.to_str())
        && ["md", "mdx", "rst", "adoc"]
            .iter()
            .any(|known| ext.eq_ignore_ascii_case(known))
    {
        return true;
    }
    if let Some(file_name) = rel_path.file_name().and_then(|s| s.to_str())
        && (starts_with_ignore_ascii_case(file_name, "readme.")
            || starts_with_ignore_ascii_case(file_name, "changelog.")
            || starts_with_ignore_ascii_case(file_name, "contributing.")
            || starts_with_ignore_ascii_case(file_name, "security."))
    {
        return true;
    }
    if let Some(stem) = rel_path.file_stem().and_then(|s| s.to_str()) {
        let stem_ext = Path::new(stem).extension().and_then(|e| e.to_str());
        if ends_with_ignore_ascii_case(stem, "_test")
            || ends_with_ignore_ascii_case(stem, "_tests")
            || stem_ext
                .is_some_and(|e| e.eq_ignore_ascii_case("test") || e.eq_ignore_ascii_case("spec"))
            || starts_with_ignore_ascii_case(stem, "test_")
        {
            return true;
        }
    }
    for comp in rel_path.components() {
        let std::path::Component::Normal(seg) = comp else {
            continue;
        };
        let Some(s) = seg.to_str() else {
            continue;
        };
        if is_doc_or_test_component(s) {
            return true;
        }
    }
    false
}

fn is_cfg_test_attribute(attr_inner: &str) -> bool {
    let compact: String = attr_inner
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact == "cfg(test)" {
        return true;
    }
    if let Some(rest) = compact
        .strip_prefix("cfg(all(")
        .and_then(|s| s.strip_suffix("))"))
    {
        return rest.split(',').any(|part| part == "test");
    }
    false
}

fn skip_rust_comment_or_literal(bytes: &[u8], i: usize, limit: usize) -> Option<usize> {
    let slice = bytes.get(i..limit)?;
    if slice.starts_with(b"//") {
        let len = slice
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or(slice.len());
        return Some(i + len);
    }
    if slice.starts_with(b"/*") {
        let mut cdepth = 1usize;
        let mut skip_next = false;
        let mut end = slice.len();
        for (offset, pair) in slice.get(2..)?.windows(2).enumerate() {
            if skip_next {
                skip_next = false;
                continue;
            }
            if pair == b"/*" {
                cdepth += 1;
                skip_next = true;
            } else if pair == b"*/" {
                cdepth -= 1;
                skip_next = true;
                if cdepth == 0 {
                    end = offset + 4;
                    break;
                }
            }
        }
        return Some(i + end);
    }
    if slice.starts_with(b"r") {
        let after_r = slice.get(1..)?;
        let hashes = after_r.iter().take_while(|&&b| b == b'#').count();
        if after_r.get(hashes) == Some(&b'"') {
            let body_start = 2 + hashes;
            let body = slice.get(body_start..).unwrap_or_default();
            for (pos, &b) in body.iter().enumerate() {
                if b == b'"'
                    && body
                        .get(pos + 1..pos + 1 + hashes)
                        .is_some_and(|tail| tail.iter().all(|&h| h == b'#'))
                {
                    return Some(i + body_start + pos + 1 + hashes);
                }
            }
            return Some(limit);
        }
    }
    if slice.starts_with(b"\"") {
        let mut escaped = false;
        for (offset, &b) in slice.get(1..).unwrap_or_default().iter().enumerate() {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                return Some(i + offset + 2);
            }
        }
        return Some(limit);
    }
    if slice.starts_with(b"'") {
        if slice.get(1) == Some(&b'\\') {
            let window_end = slice.len().min(11);
            if let Some(tail) = slice.get(3..window_end)
                && let Some(pos) = tail.iter().position(|&b| b == b'\'')
            {
                return Some(i + 3 + pos + 1);
            }
        } else if slice.get(2) == Some(&b'\'') {
            return Some(i + 3);
        }
    }
    None
}

fn is_inside_rust_cfg_test(content: &str, target_byte: usize) -> bool {
    let bytes = content.as_bytes();
    let limit = target_byte.min(bytes.len());
    let mut skip_until = 0usize;
    let mut depth = 0usize;
    let mut pending_cfg_test = false;
    let mut cfg_test_depths: Vec<usize> = Vec::new();

    for (i, &b) in bytes.get(..limit).unwrap_or_default().iter().enumerate() {
        if i < skip_until {
            continue;
        }
        if let Some(next) = skip_rust_comment_or_literal(bytes, i, limit) {
            skip_until = next;
            continue;
        }
        if b == b'#' && bytes.get(i + 1) == Some(&b'[') {
            let start = i + 2;
            let mut bracket_depth = 1usize;
            let mut end = bytes.len();
            for (rel, &ab) in bytes.get(start..).unwrap_or_default().iter().enumerate() {
                match ab {
                    b'[' => bracket_depth += 1,
                    b']' => {
                        bracket_depth -= 1;
                        if bracket_depth == 0 {
                            end = start + rel + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if bracket_depth == 0
                && let Some(inner) = content.get(start..end - 1)
                && is_cfg_test_attribute(inner)
            {
                pending_cfg_test = true;
            }
            skip_until = end;
            continue;
        }
        if b == b'{' {
            depth += 1;
            if pending_cfg_test {
                cfg_test_depths.push(depth);
                pending_cfg_test = false;
            }
        } else if b == b'}' {
            if cfg_test_depths.last() == Some(&depth) {
                cfg_test_depths.pop();
            }
            depth = depth.saturating_sub(1);
        } else if b == b';' {
            pending_cfg_test = false;
        }
    }

    !cfg_test_depths.is_empty()
}

/// Lowers confidence (never silently suppressing) for real secrets found in docs, test-only
/// paths, or Rust `#[cfg(test)]` blocks so they remain visible without triggering `Act` chains.
pub(crate) fn effective_secret_confidence(
    base: Confidence,
    rel_path: &Path,
    content: &str,
    anchor_byte: usize,
) -> Confidence {
    if is_doc_or_test_path(rel_path) {
        return Confidence::Low;
    }
    if rel_path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("rs"))
        && is_inside_rust_cfg_test(content, anchor_byte)
    {
        return Confidence::Low;
    }
    base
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
        || is_opencode_placeholder(trimmed)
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
        || has_config_or_key_path_ext(trimmed)
        || is_uuid(trimmed)
        || is_sri_digest(trimmed)
        || is_hash_digest(trimmed)
    {
        return true;
    }
    // Exclude SCREAMING_SNAKE_CASE / storage-key constants (e.g. `HORUSEC_KEYCLOAK_CLIENT_SECRET`, `@HORUSEC:TOKEN`)
    // and pure-letter uppercase words, while retaining bare uppercase hex/Base32 keys containing digits.
    let all_screaming_alphabet = trimmed.chars().all(|c| {
        c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, '_' | ':' | '@' | '.' | '-')
    });
    if all_screaming_alphabet {
        let has_separator = trimmed
            .bytes()
            .any(|b| matches!(b, b'_' | b':' | b'@' | b'.' | b'-'));
        let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
        if has_separator || !has_digit {
            return true;
        }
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
    if has_config_or_key_path_ext(trimmed) {
        return true;
    }
    if is_dotted_identifier_reference(trimmed, entropy) {
        return true;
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

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut out = idx.min(s.len());
    while out > 0 && !s.is_char_boundary(out) {
        out -= 1;
    }
    out
}

fn ceil_char_boundary(s: &str, idx: usize) -> usize {
    let mut out = idx.min(s.len());
    while out < s.len() && !s.is_char_boundary(out) {
        out += 1;
    }
    out
}

fn is_pem_end_marker(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with("-----END ") && trimmed.ends_with("PRIVATE KEY-----")
}

fn is_pem_header_line(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with("Proc-Type:") || trimmed.starts_with("DEK-Info:")
}

fn is_pem_base64_line(line: &str) -> bool {
    let trimmed = line.trim();
    !trimmed.is_empty()
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b' ' | b'\t'))
}

fn expand_pem_block_end(content: &str, match_start: usize, match_end: usize) -> usize {
    let mut cursor = match_end;
    let mut saw_header = content
        .get(match_start..match_end)
        .is_some_and(|prefix| prefix.contains("Proc-Type:"));

    if content
        .get(cursor..)
        .is_some_and(|rest| rest.starts_with("\\r\\n") || rest.starts_with("\\n"))
    {
        while let Some(rest) = content.get(cursor..) {
            let delim_len = if rest.starts_with("\\r\\n") {
                4
            } else if rest.starts_with("\\n") {
                2
            } else {
                break;
            };
            let seg_start = cursor + delim_len;
            let Some(after_delim) = content.get(seg_start..) else {
                break;
            };
            let seg_end_rel = after_delim
                .find("\\r\\n")
                .into_iter()
                .chain(after_delim.find("\\n"))
                .chain(after_delim.find(['"', '\'', '\r', '\n']))
                .min()
                .unwrap_or(after_delim.len());
            let Some(seg) = after_delim.get(..seg_end_rel) else {
                break;
            };
            if is_pem_end_marker(seg) {
                cursor = seg_start + seg_end_rel;
                break;
            }
            if is_pem_header_line(seg) {
                saw_header = true;
                cursor = seg_start + seg_end_rel;
                continue;
            }
            if saw_header && seg.trim().is_empty() {
                saw_header = false;
                cursor = seg_start + seg_end_rel;
                continue;
            }
            if is_pem_base64_line(seg) {
                cursor = seg_start + seg_end_rel;
                continue;
            }
            break;
        }
        return cursor;
    }

    while let Some(rest) = content.get(cursor..) {
        let delim_len = if rest.starts_with("\r\n") {
            2
        } else if rest.starts_with('\n') {
            1
        } else {
            break;
        };
        let line_start = cursor + delim_len;
        let Some(after_delim) = content.get(line_start..) else {
            break;
        };
        let line_len = after_delim.find('\n').unwrap_or(after_delim.len());
        let Some(raw_line) = after_delim.get(..line_len) else {
            break;
        };
        let line = raw_line.trim_end_matches('\r');
        let line_end = line_start + line.len();
        if is_pem_end_marker(line) {
            cursor = line_end;
            break;
        }
        if is_pem_header_line(line) {
            saw_header = true;
            cursor = line_end;
            continue;
        }
        if saw_header && line.trim().is_empty() {
            saw_header = false;
            cursor = line_end;
            continue;
        }
        if is_pem_base64_line(line) {
            cursor = line_end;
            continue;
        }
        break;
    }
    cursor
}

pub(crate) fn build_redaction_spans(hits: &[RawSecretHit<'_>]) -> Vec<RedactionSpan> {
    if hits.is_empty() {
        return Vec::new();
    }
    let mut items: Vec<RedactionSpan> = hits
        .iter()
        .filter(|h| !h.redact_range.is_empty())
        .map(|h| RedactionSpan {
            range: h.redact_range.clone(),
            replacement: redact_secret(h.secret_value),
        })
        .collect();
    items.sort_by(|a, b| {
        (a.range.start, std::cmp::Reverse(a.range.end))
            .cmp(&(b.range.start, std::cmp::Reverse(b.range.end)))
    });
    let mut merged: Vec<RedactionSpan> = Vec::with_capacity(items.len());
    for item in items {
        if let Some(last) = merged.last_mut()
            && item.range.start < last.range.end
        {
            if item.range.end > last.range.end {
                last.range.end = item.range.end;
            }
            continue;
        }
        merged.push(item);
    }
    merged
}

fn redact_slice_in_range(
    content: &str,
    slice_range: Range<usize>,
    spans: &[RedactionSpan],
) -> String {
    let start = floor_char_boundary(content, slice_range.start);
    let end = ceil_char_boundary(content, slice_range.end);
    if start >= end {
        return String::new();
    }
    let first_idx = spans.partition_point(|s| s.range.end <= start);
    let mut out = String::with_capacity(end - start);
    let mut cursor = start;
    for span in spans.get(first_idx..).unwrap_or(&[]) {
        if span.range.start >= end {
            break;
        }
        let red_start = floor_char_boundary(content, span.range.start.max(start));
        let red_end = ceil_char_boundary(content, span.range.end.min(end));
        if red_start > cursor
            && let Some(prefix) = content.get(cursor..red_start)
        {
            out.push_str(prefix);
        }
        if red_start < red_end {
            out.push_str(&span.replacement);
            cursor = cursor.max(red_end);
        }
    }
    if cursor < end
        && let Some(tail) = content.get(cursor..end)
    {
        out.push_str(tail);
    }
    out
}

pub(crate) fn redacted_line_snippet(
    content: &str,
    byte_offset: usize,
    hit_secret: &str,
    spans: &[RedactionSpan],
) -> Option<String> {
    let clamped = byte_offset.min(content.len());
    let line_start = content.get(..clamped)?.rfind('\n').map_or(0, |idx| idx + 1);
    let line_end = content
        .get(clamped..)?
        .find('\n')
        .map_or(content.len(), |rel| clamped + rel);
    let (win_start, win_end) = if line_end.saturating_sub(line_start) > MAX_SNIPPET_WINDOW_BYTES {
        let half = MAX_SNIPPET_WINDOW_BYTES / 2;
        (
            floor_char_boundary(content, clamped.saturating_sub(half).max(line_start)),
            ceil_char_boundary(content, clamped.saturating_add(half).min(line_end)),
        )
    } else {
        (line_start, line_end)
    };
    let mut line = redact_slice_in_range(content, win_start..win_end, spans);
    if !hit_secret.is_empty() && line.contains(hit_secret) {
        line = line.replace(hit_secret, &redact_secret(hit_secret));
    }
    Some(sanitize_snippet(line.trim_end_matches('\r').trim()))
}

fn collect_regex_hits<'a>(
    re: &Regex,
    spec: &'static SecretRuleSpec,
    expand_pem: bool,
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
        let redact_end = if expand_pem {
            expand_pem_block_end(content, mat.start(), mat.end())
        } else {
            mat.end()
        };
        let redact_range = mat.start()..redact_end;
        claimed_spans.push(redact_range.clone());
        hits.push(RawSecretHit {
            spec,
            anchor_byte: mat.start(),
            secret_value: val,
            redact_range,
        });
    }
}

/// Scrubs any detected secret tokens from an arbitrary snippet string in a single linear pass
/// (used for cross-engine snippet redaction so `SAST`/`IaC` findings never leak co-located
/// credentials or multiline `PEM` private key blocks).
///
/// # Examples
///
/// ```
/// use uirapia_secrets::scrub_secrets;
///
/// let token = format!("{}{}", "gho_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
/// let raw = format!(r#"{{"token": "{token}"}}"#);
/// let scrubbed = scrub_secrets(&raw);
/// assert!(!scrubbed.contains(&token));
/// assert!(scrubbed.contains("gho_"));
/// ```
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
    let spans = build_redaction_spans(&hits);
    redact_slice_in_range(raw, 0..raw.len(), &spans)
}

/// Scrubs any detected secret tokens from `text` in place, avoiding heap allocation when no
/// secrets are present. Returns `true` if `text` was modified.
///
/// # Examples
///
/// ```
/// use uirapia_secrets::scrub_secrets_in_place;
///
/// let mut clean = String::from("no credentials here");
/// assert!(!scrub_secrets_in_place(&mut clean));
///
/// let token = format!("{}{}", "gho_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
/// let mut raw = format!(r#"{{"token": "{token}"}}"#);
/// assert!(scrub_secrets_in_place(&mut raw));
/// assert!(!raw.contains(&token));
/// ```
pub fn scrub_secrets_in_place(text: &mut String) -> bool {
    if text.is_empty() {
        return false;
    }
    let Some(scanner) = SCANNER.as_ref() else {
        return false;
    };
    let hits = collect_secret_hits(scanner, text);
    if hits.is_empty() {
        return false;
    }
    let spans = build_redaction_spans(&hits);
    let redacted = redact_slice_in_range(text, 0..text.len(), &spans);
    *text = redacted;
    true
}

fn collect_db_url_hits<'a>(
    re: &Regex,
    content: &'a str,
    claimed_spans: &mut Vec<Range<usize>>,
    hits: &mut Vec<RawSecretHit<'a>>,
) {
    for caps in re.captures_iter(content.as_bytes()) {
        let (Some(full), Some(pw_match)) = (caps.get(0), caps.get(1)) else {
            continue;
        };
        let span = pw_match.range();
        let Some(pw) = content.get(span.clone()) else {
            continue;
        };
        if overlaps_any(&span, claimed_spans)
            || is_placeholder_or_env_ref(pw)
            || is_non_secret_generic_identifier(pw)
            || is_trivial_db_password(pw)
            || is_format_placeholder(pw)
            || shannon_entropy(pw) < 3.0
        {
            continue;
        }
        claimed_spans.push(span.clone());
        hits.push(RawSecretHit {
            spec: &SEC_001,
            anchor_byte: full.start(),
            secret_value: pw,
            redact_range: span,
        });
    }
}

fn collect_azure_key_hits<'a>(
    re: &Regex,
    content: &'a str,
    claimed_spans: &mut Vec<Range<usize>>,
    hits: &mut Vec<RawSecretHit<'a>>,
) {
    for caps in re.captures_iter(content.as_bytes()) {
        let (Some(full), Some(val_match)) = (caps.get(0), caps.get(1)) else {
            continue;
        };
        let span = val_match.range();
        let Some(val) = content.get(span.clone()) else {
            continue;
        };
        if overlaps_any(&span, claimed_spans)
            || is_placeholder_or_env_ref(val)
            || shannon_entropy(val) < MIN_GENERIC_ENTROPY
        {
            continue;
        }
        claimed_spans.push(span.clone());
        hits.push(RawSecretHit {
            spec: &SEC_001,
            anchor_byte: full.start(),
            secret_value: val,
            redact_range: span,
        });
    }
}

fn collect_gcp_service_account_hits<'a>(
    re: &Regex,
    content: &'a str,
    claimed_spans: &mut Vec<Range<usize>>,
    hits: &mut Vec<RawSecretHit<'a>>,
) {
    if !(content.contains("\"type\"") && content.contains("\"service_account\"")) {
        return;
    }
    for caps in re.captures_iter(content.as_bytes()) {
        let (Some(full), Some(val_match)) = (caps.get(0), caps.get(1)) else {
            continue;
        };
        let span = val_match.range();
        let Some(val) = content.get(span.clone()) else {
            continue;
        };
        if overlaps_any(&span, claimed_spans)
            || is_placeholder_or_env_ref(val)
            || shannon_entropy(val) < 3.0
        {
            continue;
        }
        claimed_spans.push(span.clone());
        hits.push(RawSecretHit {
            spec: &SEC_001,
            anchor_byte: full.start(),
            secret_value: val,
            redact_range: span,
        });
    }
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
            || is_sec004_placeholder(val)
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
        claimed_spans.push(span.clone());
        hits.push(RawSecretHit {
            spec: &SEC_004,
            anchor_byte: full.start(),
            secret_value: val,
            redact_range: span,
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
            false,
            content,
            &mut claimed_spans,
            &mut hits,
        );
    }
    if has_mask(mask, MASK_SEC_001_DB_URL) {
        collect_db_url_hits(
            &scanner.sec_001_db_url,
            content,
            &mut claimed_spans,
            &mut hits,
        );
    }
    if has_mask(mask, MASK_SEC_001_AZURE_GCP) {
        collect_azure_key_hits(
            &scanner.sec_001_azure_key,
            content,
            &mut claimed_spans,
            &mut hits,
        );
        collect_gcp_service_account_hits(
            &scanner.sec_001_gcp_sa,
            content,
            &mut claimed_spans,
            &mut hits,
        );
    }
    if mask & MASK_SEC_002 != 0 {
        collect_regex_hits(
            &scanner.sec_002,
            &SEC_002,
            false,
            content,
            &mut claimed_spans,
            &mut hits,
        );
    }
    if mask & MASK_SEC_003 != 0 {
        collect_regex_hits(
            &scanner.sec_003,
            &SEC_003,
            true,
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
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use uirapia_core::{LineIndex, ScannedFile};
/// use uirapia_secrets::scan_file;
///
/// let token = format!("{}{}", "gho_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
/// let content = format!("GITHUB_TOKEN={token}\n");
/// let file = ScannedFile {
///     abs_path: PathBuf::from("config.env"),
///     rel_path: PathBuf::from("config.env"),
///     line_index: LineIndex::new(&content),
///     content,
/// };
/// let findings = scan_file(&file);
/// assert!(findings.iter().any(|f| f.rule_id == "UIRAPIA-SEC-001"));
/// assert!(findings.iter().all(|f| f.snippet.as_deref().is_none_or(|s| !s.contains(&token))));
/// ```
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
    let spans = build_redaction_spans(hits);

    let rel_path = file.rel_path_str();
    let mut findings: Vec<Finding> = hits
        .iter()
        .filter(|hit| !is_vendor_documented_example_secret(hit.secret_value))
        .map(|hit| {
            let start = file
                .line_index
                .position_at_byte(&file.content, hit.anchor_byte);
            let redacted = redact_secret(hit.secret_value);
            let snippet =
                redacted_line_snippet(&file.content, hit.anchor_byte, hit.secret_value, &spans);
            let legacy_fingerprint = Some(compute_fingerprint(hit.spec.id, &rel_path, &redacted));
            let fingerprint =
                compute_secret_fingerprint_v2(hit.spec.id, &rel_path, hit.secret_value);
            let confidence = effective_secret_confidence(
                hit.spec.confidence,
                &file.rel_path,
                &file.content,
                hit.anchor_byte,
            );
            let mut finding = Finding::new(
                hit.spec.id.to_string(),
                EngineKind::Secrets,
                hit.spec.severity,
                confidence,
                format!("{} ({redacted}).", hit.spec.description),
                file.rel_path.clone(),
                start,
                fingerprint,
            );
            finding.cwe = CweId::new(798);
            finding.owasp = Some(hit.spec.owasp.to_string());
            finding.remediation = Some(hit.spec.remediation.to_string());
            finding.end_line = Some(start.line);
            finding.snippet = snippet;
            finding.legacy_fingerprint = legacy_fingerprint;
            finding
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

    #[test]
    fn detects_and_scrubs_quoted_json_dict_and_hashrocket_sec004_secrets() {
        let hex_key = concat!("4F8A9C2E7B1D6053", "A8E4C9F217B6D03E");
        let b32_key = concat!("JBSWY3DPEHPK3PXP", "7M2Q9R4T8V6W");
        let php_key = "m8Qp3Vr6Wn9Yt2Zb5Cd8Ef1Gh4Jk7Lm0";
        let payload = format!(
            "{{\n  \"api_key\": \"{hex_key}\",\n  \"client_secret\": \"{b32_key}\"\n}}\n\
             $cfg = ['secret_key' => '{php_key}'];\n"
        );
        let findings = scan_file(&mem_file("config.json", &payload));
        assert_eq!(findings.len(), 3);
        assert!(findings.iter().all(|f| f.rule_id == "UIRAPIA-SEC-004"));

        let scrubbed = scrub_secrets(&payload);
        for raw in [hex_key, b32_key, php_key] {
            assert!(!scrubbed.contains(raw));
        }
        assert!(scrubbed.contains("\"api_key\": \"4F8A"));
        assert!(scrubbed.contains("\"client_secret\": \"JBSW"));
    }

    #[test]
    fn detects_stripe_aws_asia_github_tokens_and_pkcs8_encrypted_pem() {
        let asia = concat!("ASIA", "Q9X7M2L5P3R6K8T4");
        let gho = concat!("gho_", "1234567890abcdefghijklmnopqrstuvwxyz");
        let ghu = concat!("ghu_", "abcdef1234567890ghijklmnopqrstuvwxyz");
        let ghs = concat!("ghs_", "zyxwvutsrqponmlkjihgfedcba0987654321");
        let ghr = concat!("ghr_", "0123456789ABCDEFGHIJKLMNOPQRSTUVWXyz");
        let sk_live = concat!("sk_live_", "51AbCdEfGhIjKlMnOpQrStUvWx");
        let rk_live = concat!("rk_live_", "51ZyXwVuTsRqPoNmLkJiHgFeDc");
        let svcacct = concat!("sk-svcacct-", "AbCdEfGhIjKlMnOpQrSt1234");
        let openai_admin = concat!("sk-admin-", "ZyXwVuTsRqPoNmLkJiHg5678");
        let ant_admin = concat!("sk-ant-admin01-", "AbCdEfGhIjKlMnOpQrStUvWx1234");
        let pkcs8 = concat!(
            "-----BEGIN ENCRYPTED ",
            "PRIVATE KEY-----\nMIIFDjBABgkqhkiG9w0BBQ0wMzAbBgkqhkiG9w0BBQww\n-----END ENCRYPTED PRIVATE KEY-----"
        );
        let src = format!(
            "a={asia}\nb={gho}\nc={ghu}\nd={ghs}\ne={ghr}\nf={sk_live}\ng={rk_live}\nh={svcacct}\ni={openai_admin}\nj={ant_admin}\n{pkcs8}\n"
        );
        let findings = scan_file(&mem_file("tokens.env", &src));
        assert_eq!(findings.len(), 11);
        let sec001 = findings
            .iter()
            .filter(|f| f.rule_id == "UIRAPIA-SEC-001")
            .count();
        let sec002 = findings
            .iter()
            .filter(|f| f.rule_id == "UIRAPIA-SEC-002")
            .count();
        let sec003 = findings
            .iter()
            .filter(|f| f.rule_id == "UIRAPIA-SEC-003")
            .count();
        assert_eq!((sec001, sec002, sec003), (5, 5, 1));
    }

    #[test]
    fn scrub_secrets_redacts_full_multiline_and_escaped_pem_blocks() {
        let line3 = "SECONDLINEBASE64MATERIALABCDEF0123456789";
        let line4 = "THIRDLINEBASE64MATERIALZYXWVU9876543210==";
        let full_pem = format!(
            "-----BEGIN RSA {}-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\n{line3}\n{line4}\n-----END RSA {}-----\ntrailing = true\n",
            "PRIVATE KEY", "PRIVATE KEY"
        );
        let scrubbed_full = scrub_secrets(&full_pem);
        assert!(!scrubbed_full.contains(line3));
        assert!(!scrubbed_full.contains(line4));
        assert!(!scrubbed_full.contains("DEK-Info:"));
        assert!(!scrubbed_full.contains("-----END RSA"));
        assert!(scrubbed_full.contains("trailing = true"));

        let trunc_pem = format!(
            "-----BEGIN EC {}-----\nMHcCAQEEIPv5X8k9L2m4Q7p1R6n3T0y8U4i6O8p0A2s4D6f8G0h2\n{line3}\n{line4}\n# end comment\n",
            "PRIVATE KEY"
        );
        let scrubbed_trunc = scrub_secrets(&trunc_pem);
        assert!(!scrubbed_trunc.contains(line3));
        assert!(!scrubbed_trunc.contains(line4));
        assert!(scrubbed_trunc.contains("# end comment"));

        let escaped_json = format!(
            "{{\"key\": \"-----BEGIN ENCRYPTED {}-----\\nMIIFDjBABgkqhkiG9w0BBQ0wMzAbBgkqhkiG9w0BBQww\\n{line3}\\n-----END ENCRYPTED {}-----\", \"service\": \"api\"}}",
            "PRIVATE KEY", "PRIVATE KEY"
        );
        let scrubbed_json = scrub_secrets(&escaped_json);
        assert!(!scrubbed_json.contains(line3));
        assert!(!scrubbed_json.contains("-----END ENCRYPTED"));
        assert!(scrubbed_json.contains("\"service\": \"api\""));
    }

    #[test]
    fn retains_uppercase_hex_and_base32_keys_while_suppressing_constants_and_opencode_env() {
        assert!(super::is_opencode_placeholder("{env:OPENAI_API_KEY}"));
        assert!(super::is_opencode_placeholder("{file:/run/secrets/key}"));
        assert!(!super::is_opencode_placeholder(
            "{env:TOKEN:-fallback-secret}"
        ));
        assert!(!super::is_opencode_placeholder("{env:}"));
        assert!(!super::is_opencode_placeholder("{file:}"));
        assert!(!super::is_opencode_placeholder("{env:FOO}{bar}"));
        assert!(!super::is_opencode_placeholder("plain"));

        assert!(super::is_non_secret_generic_identifier(
            "HORUSEC_KEYCLOAK_CLIENT_SECRET"
        ));
        assert!(super::is_non_secret_generic_identifier("@HORUSEC:TOKEN"));
        assert!(super::is_non_secret_generic_identifier(
            "PLACEHOLDERCONSTANT"
        ));
        assert!(!super::is_non_secret_generic_identifier(
            "4F8A9C2E7B1D6053A8E4C9F217B6D03E"
        ));
        assert!(!super::is_non_secret_generic_identifier(
            "JBSWY3DPEHPK3PXP7M2Q9R4T8V6W"
        ));
    }

    #[test]
    fn dense_multi_secret_redaction_scales_linearly_without_leaks() {
        use std::fmt::Write;
        use std::time::Instant;

        let mut tokens = Vec::with_capacity(500);
        let mut single_line = String::with_capacity(32_768);
        let mut multi_line = String::with_capacity(32_768);
        for i in 0..500usize {
            let tok = format!("sk_live_Tok{i:04}AbCdEfGhIjKlMnOpQr");
            let _ = write!(single_line, "\"k{i}\":\"{tok}\",");
            let _ = writeln!(multi_line, "k{i}={tok}");
            tokens.push(tok);
        }

        let start = Instant::now();
        let single_findings = scan_file(&mem_file("minified.json", &single_line));
        let single_scrubbed = scrub_secrets(&single_line);
        let multi_findings = scan_file(&mem_file("dense.env", &multi_line));
        let elapsed = start.elapsed();

        assert_eq!(single_findings.len(), 500);
        assert_eq!(multi_findings.len(), 500);
        for tok in &tokens {
            assert!(!single_scrubbed.contains(tok));
        }
        for f in single_findings.iter().chain(multi_findings.iter()) {
            let snip = f.snippet.as_deref().unwrap_or("");
            assert!(!snip.contains("AbCdEfGhIjKlMnOpQr"));
        }
        assert!(
            elapsed.as_secs() < 5,
            "dense multi-secret redaction took too long: {elapsed:?}"
        );
    }

    #[test]
    fn json_and_provider_tokens_corpus_fixture_matches_expected_and_keeps_safe_clean() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/corpus/secrets/json-and-provider-tokens");
        let unsafe_raw = fs::read_to_string(dir.join("unsafe.json")).unwrap_or_default();
        let safe_raw = fs::read_to_string(dir.join("safe.json")).unwrap_or_default();
        assert_ne!(unsafe_raw.len(), 0);
        assert_ne!(safe_raw.len(), 0);

        let findings = scan_file(&mem_file("unsafe.json", &unsafe_raw));
        assert_eq!(findings.len(), 5);
        assert_eq!(scan_file(&mem_file("safe.json", &safe_raw)).len(), 0);

        let scrubbed = scrub_secrets(&unsafe_raw);
        assert!(!scrubbed.contains("4F8A9C2E7B1D6053A8E4C9F217B6D03E"));
        assert!(!scrubbed.contains("JBSWY3DPEHPK3PXP7M2Q9R4T8V6W"));
    }

    #[test]
    fn pem_header_expansion_and_overlapping_span_merging_kill_mutants() {
        // 1. Escaped single-line JSON PEM with Proc-Type / DEK-Info headers and blank separator.
        let line3 = "ESCAPEDBODYBASE64LINE0123456789ABCDEF";
        let escaped_hdr = format!(
            "{{\"k\": \"-----BEGIN RSA {}-----\\nProc-Type: 4,ENCRYPTED\\nDEK-Info: AES-128-CBC,0123456789ABCDEF\\n\\n{line3}\\n-----END RSA {}-----\", \"ok\": 1}}",
            "PRIVATE KEY", "PRIVATE KEY"
        );
        let scrubbed_esc = scrub_secrets(&escaped_hdr);
        assert!(!scrubbed_esc.contains("DEK-Info:"));
        assert!(!scrubbed_esc.contains(line3));
        assert!(!scrubbed_esc.contains("-----END RSA"));
        assert!(scrubbed_esc.contains("\"ok\": 1"));

        // 2. Truncated multiline PEM stops at a blank line when no header separator is active.
        let trailing_token = "KEEPTHISAFTERBLANKLINE1234567890";
        let blank_break = format!(
            "-----BEGIN EC {}-----\nMHcCAQEEIPv5X8k9L2m4Q7p1R6n3T0y8U4i6O8p0A2s4D6f8G0h2\n\n{trailing_token}\n",
            "PRIVATE KEY"
        );
        let scrubbed_blank = scrub_secrets(&blank_break);
        assert!(!scrubbed_blank.contains("MHcCAQEEIPv5"));
        assert!(scrubbed_blank.contains(trailing_token));

        // 3. Direct span merging: partial overlap, nested span, and adjacent non-overlap.
        let mk = |range: Range<usize>| RawSecretHit {
            spec: &SEC_001,
            anchor_byte: range.start,
            secret_value: concat!("AKIA", "1234567890ABCDEF"),
            redact_range: range,
        };
        let merged =
            build_redaction_spans(&[mk(0..4), mk(4..8), mk(10..16), mk(12..20), mk(13..15)]);
        assert_eq!(merged.len(), 3);
        assert_eq!(merged.first().map(|s| &s.range), Some(&(0..4)));
        assert_eq!(merged.get(1).map(|s| &s.range), Some(&(4..8)));
        assert_eq!(merged.get(2).map(|s| &s.range), Some(&(10..20)));
    }

    fn extract_json_str_field(obj: &str, key: &str) -> Option<String> {
        let needle = format!("\"{key}\":");
        let after = obj.split_once(&needle)?.1.trim_start();
        let rest = after.strip_prefix('"')?;
        let end = rest.find('"')?;
        Some(rest.get(..end)?.to_string())
    }

    fn extract_json_usize_field(obj: &str, key: &str) -> Option<usize> {
        let needle = format!("\"{key}\":");
        let after = obj.split_once(&needle)?.1.trim_start();
        let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<usize>().ok()
    }

    type CorpusExpectedMap = BTreeMap<String, Vec<(String, usize, usize, String, String)>>;

    struct CorpusManifestData {
        scan_mode: Option<String>,
        expected_by_file: CorpusExpectedMap,
        clean_files: Vec<String>,
    }

    fn assemble_pem_fixture(template: &str) -> String {
        const PK_KIND: &str = "PRIVATE KEY";
        let begin_enc = format!("-----BEGIN ENCRYPTED {PK_KIND}-----");
        let end_enc = format!("-----END ENCRYPTED {PK_KIND}-----");
        let begin_rsa = format!("-----BEGIN RSA {PK_KIND}-----");
        let end_rsa = format!("-----END RSA {PK_KIND}-----");
        template
            .replace("{{PEM_BEGIN_ENCRYPTED}}", &begin_enc)
            .replace("{{PEM_END_ENCRYPTED}}", &end_enc)
            .replace("{{PEM_BEGIN_RSA}}", &begin_rsa)
            .replace("{{PEM_END_RSA}}", &end_rsa)
    }

    fn parse_corpus_manifest_json(raw: &str) -> CorpusManifestData {
        let scan_mode = extract_json_str_field(raw, "scan_mode");
        let mut expected_by_file: CorpusExpectedMap = BTreeMap::new();
        if let Some((_, after_exp)) = raw.split_once("\"expected_findings\"")
            && let Some((_, after_open)) = after_exp.split_once('[')
            && let Some((array_body, _)) = after_open.split_once(']')
            && let Some((_, after_brace)) = array_body.split_once('{')
        {
            for chunk in after_brace.split('{') {
                let Some((obj, _)) = chunk.split_once('}') else {
                    continue;
                };
                let rule_id = extract_json_str_field(obj, "rule_id").unwrap_or_default();
                if !rule_id.starts_with("UIRAPIA-SEC-") {
                    continue;
                }
                let file = extract_json_str_field(obj, "file").unwrap_or_default();
                let line = extract_json_usize_field(obj, "line").unwrap_or(0);
                let col = extract_json_usize_field(obj, "column").unwrap_or(0);
                let cwe = extract_json_str_field(obj, "cwe").unwrap_or_default();
                let sev = extract_json_str_field(obj, "severity").unwrap_or_default();
                expected_by_file
                    .entry(file)
                    .or_default()
                    .push((rule_id, line, col, cwe, sev));
            }
        }
        let mut clean_files = Vec::new();
        if let Some((_, after_clean)) = raw.split_once("\"must_be_clean_files\"")
            && let Some((_, after_open)) = after_clean.split_once('[')
            && let Some((array_body, _)) = after_open.split_once(']')
        {
            let mut rest = array_body;
            while let Some((_, after_q)) = rest.split_once('"') {
                let Some((name, tail)) = after_q.split_once('"') else {
                    break;
                };
                clean_files.push(name.to_string());
                rest = tail;
            }
        }
        CorpusManifestData {
            scan_mode,
            expected_by_file,
            clean_files,
        }
    }

    fn assemble_secrets_fixture(template: &str) -> String {
        template.replace("{{JOIN}}", "")
    }

    fn verify_corpus_manifest_dir(rel_dir: &str) {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(rel_dir);
        let raw = fs::read_to_string(base.join("expected.findings.json")).unwrap_or_default();
        assert_ne!(raw.len(), 0, "missing manifest in {rel_dir}");
        let manifest = parse_corpus_manifest_json(&raw);
        let is_assembled_pem = manifest.scan_mode.as_deref() == Some("assembled_pem");
        let is_assembled_secrets = manifest.scan_mode.as_deref() == Some("assembled_secrets");
        assert!(
            !manifest.expected_by_file.is_empty(),
            "no SEC entries in {rel_dir}"
        );
        for (file_rel, mut want) in manifest.expected_by_file {
            let src = fs::read_to_string(base.join(&file_rel)).unwrap_or_default();
            assert_ne!(src.len(), 0, "missing {rel_dir}/{file_rel}");
            let content = if is_assembled_pem {
                assemble_pem_fixture(&src)
            } else if is_assembled_secrets {
                assemble_secrets_fixture(&src)
            } else {
                src
            };
            let mut got: Vec<(String, usize, usize, String, String)> =
                scan_file(&mem_file(&file_rel, &content))
                    .into_iter()
                    .map(|f| {
                        (
                            f.rule_id,
                            f.start.line.get(),
                            f.start.column.get(),
                            f.cwe.map(|c| c.to_string()).unwrap_or_default(),
                            f.severity.as_str().to_string(),
                        )
                    })
                    .collect();
            got.sort();
            want.sort();
            assert_eq!(got, want, "manifest mismatch in {rel_dir}/{file_rel}");
        }
        for name in manifest.clean_files {
            let src = fs::read_to_string(base.join(&name)).unwrap_or_default();
            assert_ne!(src.len(), 0, "missing clean fixture {rel_dir}/{name}");
            let content = if is_assembled_pem {
                assemble_pem_fixture(&src)
            } else if is_assembled_secrets {
                assemble_secrets_fixture(&src)
            } else {
                src
            };
            assert_eq!(
                scan_file(&mem_file(&name, &content)).len(),
                0,
                "FP in {rel_dir}/{name}"
            );
        }
    }

    #[test]
    fn corpus_manifests_match_exactly() {
        verify_corpus_manifest_dir("testdata/corpus/secrets/json-and-provider-tokens");
        verify_corpus_manifest_dir("testdata/corpus/secrets/unquoted-env-and-yaml");
        verify_corpus_manifest_dir("testdata/corpus/secrets/pem-private-keys");
        verify_corpus_manifest_dir("testdata/corpus/secrets/modern-provider-tokens");
        verify_corpus_manifest_dir("testdata/corpus/iac/mcp-config");
    }

    #[test]
    fn shannon_entropy_ascii_and_unicode_exact_values_and_boundaries() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert_eq!(shannon_entropy("aaaa"), 0.0);
        assert_eq!(shannon_entropy("αααα"), 0.0);

        assert!((shannon_entropy("ab") - 1.0).abs() < 1e-12);
        assert!((shannon_entropy("αβ") - 1.0).abs() < 1e-12);
        assert!((shannon_entropy("αβγδ") - 2.0).abs() < 1e-12);

        let expected_skewed = -0.75_f64 * 0.75_f64.log2() - 0.25_f64 * 0.25_f64.log2();
        assert!((shannon_entropy("αααβ") - expected_skewed).abs() < 1e-12);

        let ascii_16 = shannon_entropy("0123456789abcdef");
        let unicode_16 = shannon_entropy("αβγδεζηθικλμνξοπ");
        assert!((ascii_16 - 4.0).abs() < 1e-12);
        assert!((unicode_16 - 4.0).abs() < 1e-12);
        assert!(ascii_16 > MIN_GENERIC_ENTROPY);
        assert!(unicode_16 > MIN_GENERIC_ENTROPY);

        assert!((shannon_entropy("aabbc") - shannon_entropy("ααββγ")).abs() < 1e-12);
    }

    #[test]
    fn is_non_secret_generic_identifier_and_unquoted_value_kill_all_guard_mutants() {
        for benign in [
            "http://Example.COM/Path123",
            "HTTP://Example.COM/Path123",
            "https://Example.COM/Path123",
            "/Etc/Ssl/PrivateKey123",
            "./Secrets/ApiKey123",
            "../Config/ApiKey123",
            "MY_SECRET_KEY_1",
            "ONLYUPPERCASE",
            "plain_snake_key",
            "dotted.config-key",
            "alllowercasekey",
        ] {
            assert!(
                super::is_non_secret_generic_identifier(benign),
                "expected benign generic identifier: {benign}"
            );
        }
        for (idx, candidate) in [
            "A1B2C3D4E5F67890",
            "AbCdEf1234567890XyZ",
            "snake_with_1_digit",
            "camelCaseSecret",
        ]
        .iter()
        .enumerate()
        {
            assert!(
                !super::is_non_secret_generic_identifier(candidate),
                "expected retained identifier at index {idx}"
            );
        }

        for (val, entropy) in [
            ("https://api.example.com/v1", 4.5),
            ("projects/demo/secrets/db-pass/versions/latest", 4.5),
            ("certs/tls/server.pem", 4.5),
            ("Config.AuthToken", 3.5),
            ("AuthTokenLabel", 3.5),
            ("auth_token_label", 3.5),
        ] {
            assert!(
                super::is_non_secret_unquoted_value(val, entropy),
                "expected benign unquoted value: ({val}, {entropy})"
            );
        }
        for (val, entropy) in [
            ("AuthTokenLabel", 4.25),
            ("auth_token_label", 4.05),
            ("SecretVal123", 3.0),
            ("AbcDef-GhiJkl", 3.0),
            ("AbcDef+GhiJkl", 3.0),
            ("", 0.0),
        ] {
            assert!(
                !super::is_non_secret_unquoted_value(val, entropy),
                "expected non-benign unquoted value: ({val}, {entropy})"
            );
        }
    }

    #[test]
    fn scrub_secrets_preserves_non_secrets_and_masks_single_multiple_and_cross_engine_snippets() {
        assert_eq!(scrub_secrets(""), "");
        let plain = "plain log line with no credentials";
        assert_eq!(scrub_secrets(plain), plain);

        let gh = format!("{}{}", "gho_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        let single_raw = format!(r#"{{"token": "{gh}"}}"#);
        let single_expected = format!(r#"{{"token": "{}"}}"#, redact_secret(&gh));
        let single_scrubbed = scrub_secrets(&single_raw);
        assert_eq!(single_scrubbed, single_expected);
        assert!(!single_scrubbed.contains(&gh));

        let stripe = format!("{}{}", "sk_live_", "9a8B7c6D5e4F3g2H1i0J9k8L");
        let aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let multi_raw = format!("gh={gh} stripe={stripe} aws={aws}");
        let multi_expected = format!(
            "gh={} stripe={} aws={}",
            redact_secret(&gh),
            redact_secret(&stripe),
            redact_secret(&aws)
        );
        let multi_scrubbed = scrub_secrets(&multi_raw);
        assert_eq!(multi_scrubbed, multi_expected);
        for tok in [&gh, &stripe, &aws] {
            assert!(!multi_scrubbed.contains(tok));
        }

        let cross_raw = format!(r#"subprocess.run(cmd, env={{"API_TOKEN": "{gh}"}}, shell=True)"#);
        let cross_expected = format!(
            r#"subprocess.run(cmd, env={{"API_TOKEN": "{}"}}, shell=True)"#,
            redact_secret(&gh)
        );
        let cross_scrubbed = scrub_secrets(&cross_raw);
        assert_eq!(cross_scrubbed, cross_expected);
        assert!(!cross_scrubbed.contains(&gh));
    }

    #[test]
    fn scrub_secrets_in_place_avoids_alloc_when_clean_and_matches_scrub_secrets() {
        let mut empty = String::new();
        assert!(!scrub_secrets_in_place(&mut empty));
        assert_eq!(empty, "");

        let mut clean = String::from("ordinary log line without secrets");
        let clean_ptr = clean.as_ptr();
        let clean_cap = clean.capacity();
        assert!(!scrub_secrets_in_place(&mut clean));
        assert_eq!(clean.as_ptr(), clean_ptr);
        assert_eq!(clean.capacity(), clean_cap);
        assert_eq!(clean, "ordinary log line without secrets");

        let gh = format!("{}{}", "gho_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
        let raw = format!(r#"subprocess.run(cmd, env={{"API_TOKEN": "{gh}"}}, shell=True)"#);
        let expected = scrub_secrets(&raw);
        let mut in_place = raw;
        assert!(scrub_secrets_in_place(&mut in_place));
        assert_eq!(in_place, expected);
        assert!(!in_place.contains(&gh));
    }

    #[test]
    fn vendor_documented_example_keys_are_suppressed_and_real_keys_calibrated() {
        let aws_example_id = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let aws_example_s3 = concat!("AKIA", "I44QH8DHBEXAMPLE");
        let aws_example_sts = concat!("ASIA", "IOSFODNN7EXAMPLE");
        let aws_example_secret = concat!("wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY");
        let aws_example_secret_2 = concat!("je7MtGbClwBF/2Zp9Utk/", "h3yCo8nvbEXAMPLEKEY");
        for ex in [
            aws_example_id,
            aws_example_s3,
            aws_example_sts,
            aws_example_secret,
            aws_example_secret_2,
        ] {
            assert!(is_vendor_documented_example_secret(ex));
        }
        let doc_content = format!(
            "id: {aws_example_id}\ns3: {aws_example_s3}\nsts: {aws_example_sts}\nsecret_key = \"{aws_example_secret}\"\nsecret_key_2 = \"{aws_example_secret_2}\"\n"
        );
        let doc_file = ScannedFile {
            abs_path: PathBuf::from("pkg/docs/x.md"),
            rel_path: PathBuf::from("pkg/docs/x.md"),
            line_index: uirapia_core::LineIndex::new(&doc_content),
            content: doc_content,
        };
        assert_eq!(scan_file(&doc_file), []);

        let synth_akia = format!("{}{}", "AKIA", "Q9X7M2L5P3R6K8T4");
        let synth_sts_key = format!("{}{}", "ASIA", "Q9X7M2L5P3R6K8T4");
        assert!(!is_vendor_documented_example_secret(&synth_akia));
        assert!(!is_vendor_documented_example_secret(&synth_sts_key));
        let doc_real = format!("id: {synth_akia}\n");
        let doc_real_file = ScannedFile {
            abs_path: PathBuf::from("pkg/docs/x.md"),
            rel_path: PathBuf::from("pkg/docs/x.md"),
            line_index: uirapia_core::LineIndex::new(&doc_real),
            content: doc_real,
        };
        let doc_findings = scan_file(&doc_real_file);
        assert_eq!(doc_findings.len(), 1);
        assert_eq!(
            doc_findings.first().map(|f| f.confidence),
            Some(Confidence::Low)
        );

        let rs_cfg_test = format!(
            "pub fn prod() {{ let brace = \"{{\"; let _ = brace; }}\n#[cfg(test)]\nmod tests {{\n    const K: &str = \"{synth_akia}\";\n}}\n"
        );
        let rs_file = ScannedFile {
            abs_path: PathBuf::from("src/lib.rs"),
            rel_path: PathBuf::from("src/lib.rs"),
            line_index: uirapia_core::LineIndex::new(&rs_cfg_test),
            content: rs_cfg_test,
        };
        let rs_findings = scan_file(&rs_file);
        assert_eq!(rs_findings.len(), 1);
        assert_eq!(
            rs_findings.first().map(|f| f.confidence),
            Some(Confidence::Low)
        );

        let prod_content = format!("const K: &str = \"{synth_akia}\";\n");
        let prod_file = ScannedFile {
            abs_path: PathBuf::from("src/auth.rs"),
            rel_path: PathBuf::from("src/auth.rs"),
            line_index: uirapia_core::LineIndex::new(&prod_content),
            content: prod_content,
        };
        let prod_findings = scan_file(&prod_file);
        assert_eq!(prod_findings.len(), 1);
        assert_eq!(
            prod_findings.first().map(|f| (f.severity, f.confidence)),
            Some((Severity::Critical, Confidence::High))
        );
    }

    #[test]
    fn skip_rust_comment_or_literal_and_cfg_test_helpers_cover_all_branches() {
        let skip = |s: &str| skip_rust_comment_or_literal(s.as_bytes(), 0, s.len());
        assert_eq!(skip("// abc\nx"), Some(6));
        assert_eq!(skip("// abc"), Some(6));
        assert_eq!(skip("/ x"), None);
        assert_eq!(skip("/* a */x"), Some(7));
        assert_eq!(skip("/* a /* b */ c */x"), Some(17));
        assert_eq!(skip("/* a /* bb */ c */x"), Some(18));
        assert_eq!(skip("/*/**/"), Some(6));
        assert_eq!(skip("/*/"), Some(3));
        assert_eq!(skip("/* a"), Some(4));
        assert_eq!(skip("/ *"), None);
        assert_eq!(skip("r\"a\"x"), Some(4));
        assert_eq!(skip("r#\"a\"b\"#x"), Some(8));
        assert_eq!(skip("r#\"#\"#x"), Some(6));
        assert_eq!(skip("r#\"a\"##x"), Some(6));
        assert_eq!(skip("r##\"a\"#b\"##x"), Some(11));
        assert_eq!(skip("r#\"abc"), Some(6));
        assert_eq!(skip("r#ident"), None);
        assert_eq!(skip_rust_comment_or_literal(b"r", 0, 1), None);
        assert_eq!(skip_rust_comment_or_literal(b"r##\"x\"##", 0, 2), None);
        assert_eq!(skip("\"a\"x"), Some(3));
        assert_eq!(skip("\"a\\\"b\\\\\"x"), Some(8));
        assert_eq!(skip("\"abc"), Some(4));
        assert_eq!(skip("'a'x"), Some(3));
        assert_eq!(skip("'\\''x"), Some(4));
        assert_eq!(skip("'\\u{1f600}'x"), Some(11));
        assert_eq!(skip("'a "), None);
        assert_eq!(skip("'\\123456789'x"), None);
        assert_eq!(skip("'\\"), None);
        assert_eq!(skip_rust_comment_or_literal(b"'\\a'", 0, 3), None);

        let skip_at_2 = |s: &str| skip_rust_comment_or_literal(s.as_bytes(), 2, s.len());
        assert_eq!(skip_at_2("  // abc\nx"), Some(8));
        assert_eq!(skip_at_2("  /* a */x"), Some(9));
        assert_eq!(skip_at_2("  r#\"a\"#x"), Some(8));
        assert_eq!(skip_at_2("  \"a\"x"), Some(5));
        assert_eq!(skip_at_2("  'a'x"), Some(5));
        assert_eq!(skip_at_2("  '\\''x"), Some(6));
    }

    #[test]
    fn cfg_test_and_doc_path_helpers_cover_all_branches() {
        assert!(is_cfg_test_attribute("cfg(test)"));
        assert!(is_cfg_test_attribute(" cfg ( test ) "));
        assert!(is_cfg_test_attribute("cfg(all(unix, test))"));
        assert!(!is_cfg_test_attribute("cfg(all(unix, not(test)))"));
        assert!(!is_cfg_test_attribute("cfg(feature = \"test\")"));

        for doc_path in [
            "a.md",
            "a.mdx",
            "a.rst",
            "a.adoc",
            "README.txt",
            "CHANGELOG.txt",
            "CONTRIBUTING.txt",
            "SECURITY.txt",
            "foo_test.rs",
            "foo_tests.rs",
            "foo.test.ts",
            "foo.spec.js",
            "test_foo.py",
            "doc/x.rs",
            "docs/x.rs",
            "test/x.rs",
            "tests/x.rs",
            "__tests__/x.js",
            "spec/x.rb",
            "specs/x.rb",
            "fixture/x.json",
            "fixtures/x.json",
            "testdata/x.env",
            "example/x.rs",
            "examples/x.rs",
            "bench/x.rs",
            "benches/x.rs",
            "fuzz/x.rs",
            "fuzz_targets/x.rs",
        ] {
            assert!(is_doc_or_test_path(Path::new(doc_path)), "{doc_path}");
        }
        for prod_path in ["src/main.rs", "src/testing.rs"] {
            assert!(!is_doc_or_test_path(Path::new(prod_path)), "{prod_path}");
        }

        let ext_mod = "#[cfg(test)]\nmod external;\npub fn prod() { let x = 1; }\n";
        let prod_idx = ext_mod.find("let x").unwrap_or(0);
        assert!(!is_inside_rust_cfg_test(ext_mod, prod_idx));

        let nested =
            "#[cfg(all(unix, test))]\nmod t { fn f() { if true { let s = 1; } } }\nlet after = 2;";
        let in_idx = nested.find("let s").unwrap_or(0);
        let after_idx = nested.find("let after").unwrap_or(0);
        assert!(is_inside_rust_cfg_test(nested, in_idx));
        assert!(!is_inside_rust_cfg_test(nested, after_idx));
        assert!(!is_inside_rust_cfg_test(nested, nested.len() + 50));

        let attr_brackets = "#[doc = \"[a]\"]\n#[cfg(test)]\nmod t { /* { */ // {\n let b = r#\"{\"#; let c = '{'; let k = 1; }";
        let k_idx = attr_brackets.find("let k").unwrap_or(0);
        assert!(is_inside_rust_cfg_test(attr_brackets, k_idx));
        assert!(!is_inside_rust_cfg_test(attr_brackets, attr_brackets.len()));

        let non_attr_bracket = "let a = [cfg(test)] { let k = 1; }";
        let non_attr_idx = non_attr_bracket.find("let k").unwrap_or(0);
        assert!(!is_inside_rust_cfg_test(non_attr_bracket, non_attr_idx));

        let tight_comment = "#[cfg(test)] mod t /* c */{ let k = 1; }";
        let tight_idx = tight_comment.find("let k").unwrap_or(0);
        assert!(is_inside_rust_cfg_test(tight_comment, tight_idx));

        let after_inner = "#[cfg(test)] mod t { fn f() { let a = 1; } let after_inner = 2; }";
        let after_inner_idx = after_inner.find("let after_inner").unwrap_or(0);
        assert!(is_inside_rust_cfg_test(after_inner, after_inner_idx));

        assert!(!is_inside_rust_cfg_test("#[cfg(test", 10));

        assert_eq!(
            effective_secret_confidence(Confidence::High, Path::new("src/APP.RS"), nested, in_idx),
            Confidence::Low
        );
        assert_eq!(
            effective_secret_confidence(
                Confidence::High,
                Path::new("src/APP.RS"),
                nested,
                after_idx
            ),
            Confidence::High
        );
        assert_eq!(
            effective_secret_confidence(Confidence::High, Path::new("docs/a.md"), "", 0),
            Confidence::Low
        );

        let vendor_examples = [
            concat!("AKIA", "IOSFODNN7EXAMPLE"),
            concat!("AKIA", "I44QH8DHBEXAMPLE"),
            concat!("ASIA", "IOSFODNN7EXAMPLE"),
            concat!("wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY"),
            concat!("je7MtGbClwBF/2Zp9Utk/", "h3yCo8nvbEXAMPLEKEY"),
        ];
        for sample in vendor_examples {
            assert!(is_vendor_documented_example_secret(sample));
        }
    }

    #[test]
    fn warm_up_and_zero_alloc_doc_or_test_path_checks() {
        warm_up();
        assert!(ends_with_ignore_ascii_case("foo_TEST", "_test"));
        assert!(!ends_with_ignore_ascii_case("a", "_test"));
        for doc_or_test in [
            "README.MD",
            "CHANGELOG.TXT",
            "CONTRIBUTING.TXT",
            "SECURITY.TXT",
            "FOO_TEST.rs",
            "bar_TESTS.go",
            "App.Spec.ts",
            "Widget.TEST.js",
            "TEST_auth.py",
            "Docs/guide.txt",
            "src/__TESTS__/a.txt",
            "notes.ADOC",
        ] {
            assert!(
                is_doc_or_test_path(Path::new(doc_or_test)),
                "expected doc/test path for `{doc_or_test}`"
            );
        }
        assert!(!is_doc_or_test_path(Path::new("src/main.rs")));
        assert!(!is_doc_or_test_path(Path::new("crates/app/config.toml")));
    }

    #[test]
    fn modern_secret_guards_and_boundaries_cover_all_helpers() {
        // contains_ascii_ci
        assert!(contains_ascii_ci("HelloWorld", ""));
        assert!(contains_ascii_ci("HelloWorld", "wOrLd"));
        assert!(!contains_ascii_ci("Hello", "world"));

        // has_config_or_key_path_ext
        assert!(has_config_or_key_path_ext("certs/tls/server.PEM"));
        assert!(!has_config_or_key_path_ext("server.pem"));
        assert!(!has_config_or_key_path_ext("certs/tls/server.bin"));

        // is_uuid
        assert!(is_uuid("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!is_uuid("550e8400-e29b-41d4-a716-44665544000"));
        assert!(!is_uuid("550e8400_e29b-41d4-a716-446655440000"));
        assert!(!is_uuid("550e8400-e29b-41d4-a716-44665544000g"));
        assert!(!is_uuid("550e8400-e29b_41d4-a716-446655440000"));
        assert!(!is_uuid("550e8400-e29b-41d4_a716-446655440000"));
        assert!(!is_uuid("550e8400-e29b-41d4-a716_446655440000"));

        // is_sri_digest
        let sri_body = "oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQ=";
        assert!(is_sri_digest(&format!("sha256-{sri_body}")));
        assert!(is_sri_digest(&format!("SHA384-{sri_body}")));
        assert!(is_sri_digest(&format!("sha512-{sri_body}")));
        assert!(!is_sri_digest(&format!("md5-{sri_body}")));
        assert!(!is_sri_digest("sha256-tooShort1234567890"));
        assert!(!is_sri_digest("sha256-abc!def@ghi#jkl$mno%pqr^stu&vwx*yz"));

        // is_hash_digest
        let hex32 = "0123456789abcdef0123456789abcdef";
        let hex64_lower = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert!(is_hash_digest(&format!("sha256:{hex32}")));
        assert!(is_hash_digest(&format!("SHA512:{hex32}")));
        assert!(is_hash_digest(&format!("sha1:{hex32}")));
        assert!(is_hash_digest(&format!("md5:{hex32}")));
        assert!(is_hash_digest(&format!("gitoid:blob:sha256:{hex32}")));
        assert!(!is_hash_digest("sha256:0123456789abcdef"));
        assert!(!is_hash_digest(&format!("sha256:{hex32}zz")));
        assert!(is_hash_digest(hex64_lower));
        assert!(!is_hash_digest(&hex64_lower.to_ascii_uppercase()));
        assert!(!is_hash_digest("4F8A9C2E7B1D6053A8E4C9F217B6D03E"));

        // is_sec004_placeholder
        for ph in [
            "example-token-1234567890",
            "EXAMPLE_VALUE_1234567890",
            "my_placeholder_1234567890",
            "dummy_secret_1234567890",
            "dummy-secret-1234567890",
            "sample_token_1234567890",
            "sample-token-1234567890",
            "this-is-not-a-secret-123",
            "this_is_not_a_secret_123",
        ] {
            assert!(is_sec004_placeholder(ph), "expected placeholder: {ph}");
        }
        assert!(!is_sec004_placeholder("P4ssW0rd_9xK2mL7qR5tV"));

        // is_trivial_db_password
        assert!(is_trivial_db_password("POSTGRES"));
        assert!(is_trivial_db_password("ChangeMe"));
        assert!(!is_trivial_db_password("S3cur3P4ssw0rd99"));

        // is_format_placeholder
        for ph in ["{db_exact_30}", "{_pw}", "{cfg.db_pass}"] {
            assert!(is_format_placeholder(ph), "expected placeholder: {ph}");
        }
        for raw in [
            "{}",
            "{1abc_def}",
            "{a!B2c#D4}",
            "x{db_pass}",
            "{db_pass}x",
            "{env:VAR:-default}",
        ] {
            assert!(!is_format_placeholder(raw), "must not suppress: {raw}");
        }
        let brace_secret = "{a!B2c*D4}";
        assert_eq!(
            scan_file(&mem_file(
                "db-ph.env",
                "DB=postgres://admin:{db_password}@db.example.com/app\n"
            ))
            .len(),
            0
        );
        assert_eq!(
            scan_file(&mem_file(
                "db-brace.env",
                &format!("DB=postgres://admin:{brace_secret}@db.example.com/app\n")
            ))
            .len(),
            1
        );

        // is_non_secret_generic_identifier integration with new guards & ALL_MASKS bitset
        assert_eq!(
            ALL_MASKS,
            MASK_SEC_001
                | MASK_SEC_002
                | MASK_SEC_003
                | MASK_SEC_004
                | MASK_SEC_001_DB_URL
                | MASK_SEC_001_AZURE_GCP
        );
        assert!(has_mask(MASK_SEC_001_DB_URL, MASK_SEC_001_DB_URL));
        assert!(!has_mask(MASK_SEC_002, MASK_SEC_001_DB_URL));
        assert!(!has_mask(MASK_SEC_001_DB_URL, MASK_SEC_001_AZURE_GCP));
        assert!(is_non_secret_generic_identifier("certs/tls/server.pem"));
        assert!(is_non_secret_generic_identifier(
            "550e8400-e29b-41d4-a716-446655440000"
        ));
        assert!(is_non_secret_generic_identifier(&format!(
            "sha384-{sri_body}"
        )));
        assert!(is_non_secret_generic_identifier(hex64_lower));
        assert!(!is_non_secret_generic_identifier("P4ssW0rd_9xK2mL7qR5tV"));
    }

    #[test]
    fn modern_provider_tokens_db_azure_redact_and_suppress_correctly() {
        let hf = concat!("hf_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7");
        let aiza = concat!("AI", "zaSyB1c2D3e4F5g6H7i8J9k0L1m2N3o4P5q6R");
        let glpat = concat!("gl", "pat-a1B2c3D4e5F6g7H8i9J0k1");
        let whsec = concat!("wh", "sec_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5");
        let db_pw = "S3cur3P4ssw0rd99";
        let az_key = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2==";

        let src = format!(
            "HF={hf}\nGM={aiza}\nGL={glpat}\nWH={whsec}\nDB=postgres://admin:{db_pw}@db.example.com/app\nAZ=AccountKey={az_key}\n"
        );
        let findings = scan_file(&mem_file("prod.env", &src));
        assert_eq!(findings.len(), 6, "got: {findings:?}");
        let scrubbed = scrub_secrets(&src);
        for raw in [hf, aiza, glpat, whsec, db_pw, az_key] {
            assert!(!scrubbed.contains(raw), "scrub_secrets leaked {raw}");
            for f in &findings {
                assert!(!format!("{f:?}").contains(raw), "Finding leaked {raw}");
            }
        }

        // Single-family scans kill mask `&` -> `^` mutants in collect_secret_hits.
        assert_eq!(
            scan_file(&mem_file(
                "db.env",
                &format!("DATABASE_URL=postgres://admin:{db_pw}@db.example.com/app\n")
            ))
            .len(),
            1
        );
        assert_eq!(
            scan_file(&mem_file("az.env", &format!("AccountKey={az_key}\n"))).len(),
            1
        );

        // Entropy boundaries: exact 3.0 (DB URL & GCP) and exact 3.5 (Azure) MUST be flagged;
        // 4+-distinct-char low-entropy values below threshold MUST be suppressed.
        let db_exact_30 = "A1b2C3d4";
        assert!((shannon_entropy(db_exact_30) - 3.0).abs() < 1e-12);
        assert_eq!(
            scan_file(&mem_file(
                "db-exact.env",
                &format!("DB=postgres://admin:{db_exact_30}@db.example.com/app\n")
            ))
            .len(),
            1
        );
        let az_exact_35 = "aaaaaabbbbbbccccccddddddeeefffggghhhiiijjjkkklll";
        assert!((shannon_entropy(az_exact_35) - 3.5).abs() < 1e-12);
        assert_eq!(
            scan_file(&mem_file(
                "az-exact.env",
                &format!("AccountKey={az_exact_35}\n")
            ))
            .len(),
            1
        );
        assert_eq!(
            scan_file(&mem_file(
                "low.env",
                "DB=postgres://admin:aaaaaaaaaabcd@db.example.com/app\nDB2=postgres://admin:password123@db.example.com/app\nDB3=postgres://admin:${DB_PASS}@db.example.com/app\nAZ=AccountKey=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaabcd==\nAZ2=AccountKey=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa==\n"
            ))
            .len(),
            0
        );
        // Pre-claimed span check kills overlaps_any `||` -> `&&` mutant directly.
        if let Some(scanner) = SCANNER.as_ref() {
            let az_line = format!("AccountKey={az_key}");
            let mut claimed = Vec::new();
            claimed.push(0..az_line.len());
            let mut hits = Vec::new();
            collect_azure_key_hits(
                &scanner.sec_001_azure_key,
                &az_line,
                &mut claimed,
                &mut hits,
            );
            assert!(hits.is_empty());
        }
    }

    #[test]
    fn gcp_service_account_and_git_history_modern_tokens_work() {
        let hf = concat!("hf_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7");
        let gcp_id = "0123456789abcdef0123456789abcdef01234567";

        // GCP SA requires both "type" and "service_account", >= 4 distinct chars, and entropy >= 3.0.
        let gcp_ok = format!(
            "{{\n  \"type\": \"service_account\",\n  \"private_key_id\": \"{gcp_id}\"\n}}\n"
        );
        assert_eq!(scan_file(&mem_file("sa.json", &gcp_ok)).len(), 1);
        let gcp_exact_30 = "{\"type\": \"service_account\", \"private_key_id\": \"01234567012345670123456701234567\"}";
        assert!((shannon_entropy("01234567012345670123456701234567") - 3.0).abs() < 1e-12);
        assert_eq!(scan_file(&mem_file("sa-exact.json", gcp_exact_30)).len(), 1);
        let gcp_missing_type =
            format!("{{\"note\": \"service_account\", \"private_key_id\": \"{gcp_id}\"}}");
        assert_eq!(
            scan_file(&mem_file("no-type.json", &gcp_missing_type)).len(),
            0
        );
        let gcp_wrong_type = format!("{{\"type\": \"user\", \"private_key_id\": \"{gcp_id}\"}}");
        assert_eq!(
            scan_file(&mem_file("wrong-type.json", &gcp_wrong_type)).len(),
            0
        );
        let gcp_low_ent = "{\"type\": \"service_account\", \"private_key_id\": \"00000000000000000000000000000123\"}";
        assert_eq!(scan_file(&mem_file("low-sa.json", gcp_low_ent)).len(), 0);
        let gcp_few_distinct = "{\"type\": \"service_account\", \"private_key_id\": \"012012012012012012012012012012012012\"}";
        assert_eq!(
            scan_file(&mem_file("few-sa.json", gcp_few_distinct)).len(),
            0
        );

        // Pre-claimed span check kills overlaps_any `||` -> `&&` mutant directly.
        if let Some(scanner) = SCANNER.as_ref() {
            let mut gcp_claimed = Vec::new();
            gcp_claimed.push(0..gcp_ok.len());
            let mut gcp_hits = Vec::new();
            collect_gcp_service_account_hits(
                &scanner.sec_001_gcp_sa,
                &gcp_ok,
                &mut gcp_claimed,
                &mut gcp_hits,
            );
            assert!(gcp_hits.is_empty());
        }

        // Ensure real SEC-001/002 token containing "placeholder" is NOT suppressed by SEC-004 guard.
        let sec002_ph = concat!("hf_", "placeholder1234567890abcdefghijklm");
        let ph_hits = scan_file(&mem_file("real.env", &format!("HF_TOKEN={sec002_ph}\n")));
        assert_eq!(ph_hits.len(), 1);
        assert_eq!(
            ph_hits.first().map(|f| f.rule_id.as_str()),
            Some("UIRAPIA-SEC-002")
        );

        // Ensure git history scanner detects newly added modern tokens via collect_secret_hits.
        let repo = TestGitRepo::new("modern-secret");
        let secret_line = format!("HF_TOKEN={hf}\n");
        repo.commit_file("config.env", &secret_line, "add hf token");
        repo.commit_file("config.env", "HF_TOKEN=${HF_TOKEN}\n", "remove hf token");
        let hist = scan_git_history(&repo.dir, &GitHistoryScanConfig::default());
        assert!(hist.is_ok_and(|r| r.findings.iter().any(|f| f.rule_id == "UIRAPIA-SEC-002")));
    }
}
