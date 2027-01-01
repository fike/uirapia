// SPDX-License-Identifier: Apache-2.0

//! Secret redaction, terminal/MCP snippet sanitization, Unicode `BiDi` detection, and plugin name
//! validation.

use crate::error::CoreError;

/// Validates a Uirapia external plugin name (`1..=48` chars of `[a-z0-9_-]`, starting with `[a-z0-9]`).
pub fn validate_plugin_name(raw: &str) -> Result<&str, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 48 {
        return Err(CoreError::InvalidInput(format!(
            "invalid plugin name `{raw}` (expected 1..=48 `[a-z0-9_-]` characters)"
        )));
    }
    let mut bytes = trimmed.bytes();
    let Some(first) = bytes.next() else {
        return Err(CoreError::InvalidInput(format!(
            "invalid plugin name `{raw}`"
        )));
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(CoreError::InvalidInput(format!(
            "invalid plugin name `{raw}` (must start with lowercase ASCII letter or digit)"
        )));
    }
    if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
        return Err(CoreError::InvalidInput(format!(
            "invalid plugin name `{raw}` (allowed characters: `a-z`, `0-9`, `-`, `_`)"
        )));
    }
    if matches!(
        trimmed,
        "scan"
            | "image"
            | "sbom"
            | "advisories"
            | "rules"
            | "merge"
            | "mcp"
            | "lsp"
            | "init"
            | "plugin"
            | "version"
            | "help"
    ) {
        return Err(CoreError::InvalidInput(format!(
            "plugin name `{trimmed}` collides with a built-in Uirapia subcommand"
        )));
    }
    Ok(trimmed)
}

/// Redacts a raw secret string so credentials are never leaked in SARIF, logs, or MCP payloads.
///
/// Short credentials (`<= 12` chars) are completely masked; medium (`13..=15`) keep only a 3-char
/// prefix; longer tokens (`>= 16`) keep at most 4 prefix + 2 suffix characters.
#[must_use]
pub fn redact_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 12 {
        return "********".to_string();
    }
    if chars.len() < 16 {
        let prefix: String = chars.iter().take(3).collect();
        return format!("{prefix}****");
    }
    let prefix: String = chars.iter().take(4).collect();
    let suffix: String = chars.iter().skip(chars.len() - 2).collect();
    format!("{prefix}****{suffix}")
}

/// Strips ANSI CSI (`\x1b[...@-~`) and OSC (`\x1b]...\x07` / `\x1b]...\x1b\\`) escape sequences
/// as well as ASCII/Unicode control and `BiDi` override characters from untrusted text, mapping
/// tabs to spaces.
///
/// Caps output length at `max_chars` visible characters and appends `"..."` only when additional
/// visible characters are truncated.
///
/// # Examples
///
/// ```
/// let raw = "\x1b]8;;https://example.com\x07click\x1b]8;;\x07 \x1b[31merr\u{202E}\x1b[0m";
/// assert_eq!(uirapia_core::sanitize_text_with_limit(raw, 64), "click err");
/// ```
#[must_use]
pub fn sanitize_text_with_limit(raw: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(max_chars));
    let mut char_count = 0usize;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for esc_ch in chars.by_ref() {
                        if ('@'..='~').contains(&esc_ch) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(osc_ch) = chars.next() {
                        if osc_ch == '\x07' {
                            break;
                        }
                        if osc_ch == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        let out_ch = if ch == '\t' {
            ' '
        } else if !ch.is_control() && !is_bidi_override(ch) {
            ch
        } else {
            continue;
        };
        if char_count >= max_chars {
            cleaned.push_str("...");
            break;
        }
        cleaned.push(out_ch);
        char_count += 1;
    }
    cleaned
}

/// Strips ANSI CSI/OSC escape sequences, ASCII/Unicode control characters, and `BiDi` overrides
/// for safe terminal output without truncating long paths or messages.
///
/// # Examples
///
/// ```
/// let path = "src/\x1b[31mapp\x1b[0m\u{202E}.py";
/// assert_eq!(uirapia_core::sanitize_terminal_text(path), "src/app.py");
/// ```
#[must_use]
pub fn sanitize_terminal_text(raw: &str) -> String {
    sanitize_text_with_limit(raw, usize::MAX)
}

/// Strips ANSI CSI/OSC escape sequences, ASCII/Unicode control characters, and `BiDi` overrides
/// from untrusted metadata fields (paths, rule IDs, remediations, URLs, SBOM/VEX fields) without
/// applying the 240-character snippet truncation cap.
///
/// # Examples
///
/// ```
/// let deep_path = format!("{}/app.py", "pkg/".repeat(70));
/// let raw = format!("\x1b[31m{deep_path}\u{202E}\x1b[0m");
/// let cleaned = uirapia_core::sanitize_metadata_field(&raw);
/// assert_eq!(cleaned, deep_path);
/// assert!(!cleaned.ends_with("..."));
/// ```
#[must_use]
pub fn sanitize_metadata_field(raw: &str) -> String {
    sanitize_text_with_limit(raw, usize::MAX)
}

/// Strips ANSI escape sequences and ASCII/Unicode control characters from untrusted code snippets,
/// capping output length at 240 characters.
#[must_use]
pub fn sanitize_snippet(raw: &str) -> String {
    sanitize_text_with_limit(raw, 240)
}

/// Detects Unicode `BiDi` Trojan-Source control characters (`CVE-2021-42574`).
#[must_use]
pub const fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{061C}'
    )
}

/// Computes the `Levenshtein` edit distance between `a` and `b` over Unicode scalar values
/// using ASCII case-insensitive comparison.
///
/// # Examples
///
/// ```
/// use uirapia_core::levenshtein_distance_ascii_ci;
///
/// assert_eq!(levenshtein_distance_ascii_ci("--Formt", "--format"), 1);
/// assert_eq!(levenshtein_distance_ascii_ci("JSON", "json"), 0);
/// ```
#[must_use]
pub fn levenshtein_distance_ascii_ci(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().map(|ch| ch.to_ascii_lowercase()).collect();
    let b_chars: Vec<char> = b.chars().map(|ch| ch.to_ascii_lowercase()).collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];

    for (i, a_ch) in a_chars.iter().enumerate() {
        if let Some(first) = curr.first_mut() {
            *first = i + 1;
        }
        for (j, b_ch) in b_chars.iter().enumerate() {
            let cost = usize::from(a_ch != b_ch);
            let del = prev
                .get(j + 1)
                .copied()
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            let ins = curr.get(j).copied().unwrap_or(usize::MAX).saturating_add(1);
            let sub = prev
                .get(j)
                .copied()
                .unwrap_or(usize::MAX)
                .saturating_add(cost);
            if let Some(slot) = curr.get_mut(j + 1) {
                *slot = del.min(ins).min(sub);
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev.last().copied().unwrap_or(usize::MAX)
}

/// Returns the first candidate with the minimum ASCII case-insensitive `Levenshtein` distance
/// within `min_distance..=max_distance(input_len, candidate_len)` (lengths counted in Unicode
/// scalar values).
///
/// # Examples
///
/// ```
/// use uirapia_core::suggest_closest_by;
///
/// let hint = suggest_closest_by("sarf", &["text", "json", "sarif"], 1, |_, _| 2);
/// assert_eq!(hint, Some("sarif"));
/// ```
#[must_use]
pub fn suggest_closest_by<'a>(
    input: &str,
    candidates: &[&'a str],
    min_distance: usize,
    max_distance: impl Fn(usize, usize) -> usize,
) -> Option<&'a str> {
    let input_len = input.chars().count();
    let mut best: Option<(&'a str, usize)> = None;
    for &cand in candidates {
        let dist = levenshtein_distance_ascii_ci(input, cand);
        let limit = max_distance(input_len, cand.chars().count());
        if dist >= min_distance && dist <= limit && best.is_none_or(|(_, best_d)| dist < best_d) {
            best = Some((cand, dist));
        }
    }
    best.map(|(cand, _)| cand)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_snippet_strips_ansi_bidi_and_redact_masks_secrets() {
        let hostile = "let x = \"\x1b[31mPWNED\u{202E}\x1b[0m\x07\";";
        assert_eq!(sanitize_snippet(hostile), "let x = \"PWNED\";");
        assert_eq!(redact_secret("short12chars"), "********");
        let sample_tok = concat!("sk-live-", "1234567890abcdef");
        assert_eq!(redact_secret(sample_tok), "sk-l****ef");
    }

    #[test]
    fn sanitize_terminal_text_strips_osc_csi_bidi_without_truncating() {
        let osc_bel =
            "\x1b]8;;https://evil.example\x07src/\x1b[31mapp\x1b[0m\u{202E}.py\x1b]8;;\x07";
        assert_eq!(sanitize_terminal_text(osc_bel), "src/app.py");
        let osc_st = "\x1b]0;spoofed title\x1b\\ok\tline\n";
        assert_eq!(sanitize_terminal_text(osc_st), "ok line");
        let unterminated = "head\x1b]8;;never-ends";
        assert_eq!(sanitize_terminal_text(unterminated), "head");
        let long_path = format!("{}/app.rs", "dir/".repeat(90));
        let sanitized = sanitize_terminal_text(&long_path);
        assert_eq!(sanitized, long_path);
        assert!(!sanitized.ends_with("..."));
    }

    #[test]
    fn sanitize_metadata_field_preserves_long_paths_and_remediations_while_stripping_escapes() {
        let deep_path = format!("{}/handler.py", "services/monorepo/pkg/".repeat(16));
        assert!(deep_path.chars().count() > 300);
        let hostile_path = format!("\x1b]8;;https://evil.example\x07{deep_path}\u{202E}\x1b[0m\n");
        let cleaned_path = sanitize_metadata_field(&hostile_path);
        assert_eq!(cleaned_path, deep_path);
        assert!(!cleaned_path.ends_with("..."));
        assert!(sanitize_snippet(&hostile_path).ends_with("..."));

        let long_rem = format!(
            "Replace unsafe API call. {} Always validate inputs before execution.",
            "Parameterize every SQL placeholder cleanly. ".repeat(8)
        );
        assert!(long_rem.chars().count() > 300);
        assert_eq!(
            sanitize_metadata_field(&format!("\x1b[33m{long_rem}\u{2066}\t")),
            format!("{long_rem} ")
        );
    }

    #[test]
    fn validate_plugin_name_enforces_zero_trust_bounds() {
        assert_eq!(validate_plugin_name("aws-cspm_v2"), Ok("aws-cspm_v2"));
        assert!(validate_plugin_name("").is_err());
        assert!(validate_plugin_name("-evil").is_err());
        assert!(validate_plugin_name("../escape").is_err());
        assert!(validate_plugin_name("BadCase").is_err());
        assert!(validate_plugin_name("scan").is_err());
        assert!(validate_plugin_name("plugin").is_err());
    }

    #[test]
    fn levenshtein_and_suggest_closest_by_cover_unicode_bounds_and_ties() {
        assert_eq!(levenshtein_distance_ascii_ci("", ""), 0);
        assert_eq!(levenshtein_distance_ascii_ci("", "abc"), 3);
        assert_eq!(levenshtein_distance_ascii_ci("abc", ""), 3);
        assert_eq!(levenshtein_distance_ascii_ci("café", "cafe"), 1);
        assert_eq!(levenshtein_distance_ascii_ci("SARIF", "sarif"), 0);
        assert_eq!(levenshtein_distance_ascii_ci("kitten", "sitting"), 3);
        assert_eq!(levenshtein_distance_ascii_ci("ab", "ba"), 2);
        assert_eq!(levenshtein_distance_ascii_ci("abcd", "abc"), 1);
        assert_eq!(levenshtein_distance_ascii_ci("abc", "abcd"), 1);

        // Exact match excluded when min_distance = 1, included when min_distance = 0.
        assert_eq!(
            suggest_closest_by("JSON", &["json", "jxon"], 1, |_, _| 2),
            Some("jxon")
        );
        assert_eq!(
            suggest_closest_by("JSON", &["json", "jxon"], 0, |_, _| 2),
            Some("json")
        );
        // Boundary: dist == limit matches; dist > limit rejected.
        assert_eq!(
            suggest_closest_by("ab", &["ac", "xy"], 1, |in_l, c_l| {
                assert_eq!(in_l, 2);
                assert_eq!(c_l, 2);
                1
            }),
            Some("ac")
        );
        assert_eq!(suggest_closest_by("ab", &["ad"], 1, |_, _| 0), None);
        // Tie-breaking keeps first candidate at equal distance; strictly smaller wins.
        assert_eq!(
            suggest_closest_by("cat", &["bat", "hat", "cat"], 1, |_, _| 2),
            Some("bat")
        );
        assert_eq!(
            suggest_closest_by("sarf", &["text", "sarif"], 1, |_, _| 2),
            Some("sarif")
        );
        assert_eq!(
            suggest_closest_by("sarf", &["text", "sarif"], 1, |_, _| 0),
            None
        );
        assert_eq!(
            suggest_closest_by("a", &["ab", "abc"], 1, |_, _| 1),
            Some("ab")
        );
        assert_eq!(
            suggest_closest_by("xyz", &["xya", "xyz"], 0, |_, _| 1),
            Some("xyz")
        );
    }
}
