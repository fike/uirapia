// SPDX-License-Identifier: Apache-2.0

//! Shared CLI argument parsing, `--flag=value` splitting, context-aware help detection,
//! typo suggestions, color policy, and safe hint formatting helpers.

use std::env;
use std::ffi::OsStr;
use std::io::{self, IsTerminal};
use std::path::Path;

use uirapia_core::sanitize_terminal_text;

use crate::CliError;

/// Splits `--flag=value` or `-f=value` into `(flag, Some(value))`.
pub(crate) fn split_option_arg(arg: &str) -> (&str, Option<&str>) {
    if arg.starts_with("--") && arg != "--" {
        if let Some((flag, val)) = arg.split_once('=') {
            return (flag, Some(val));
        }
    } else if arg.starts_with('-')
        && arg.len() > 2
        && arg.as_bytes().get(2) == Some(&b'=')
        && let Some((flag, val)) = arg.split_once('=')
    {
        return (flag, Some(val));
    }
    (arg, None)
}

/// Returns the inline value of a `--flag=value` option or consumes the next CLI token.
pub(crate) fn take_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    inline: Option<&'a str>,
    flag: &str,
    expected: &str,
) -> Result<&'a str, CliError> {
    if let Some(val) = inline {
        return Ok(val);
    }
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| CliError::Usage(format!("{flag} requires {expected}")))
}

/// Rejects an unexpected `=value` suffix on boolean flags.
pub(crate) fn reject_inline_value(flag: &str, inline: Option<&str>) -> Result<(), CliError> {
    if inline.is_some() {
        return Err(CliError::Usage(format!("`{flag}` does not take a value")));
    }
    Ok(())
}

/// Returns `true` if `-h` or `--help` appears before `--` in option position, skipping values
/// consumed by flags listed in `value_flags` (so `--description -h` never triggers help).
pub(crate) fn has_help_flag(args: &[String], value_flags: &[&str]) -> bool {
    let mut idx = 0usize;
    while let Some(arg) = args.get(idx) {
        if arg == "--" {
            break;
        }
        if arg == "-h" || arg == "--help" {
            return true;
        }
        let (flag, inline) = split_option_arg(arg);
        if inline.is_none() && value_flags.contains(&flag) {
            idx += 2;
            continue;
        }
        idx += 1;
    }
    false
}

fn levenshtein_ascii_ci(a: &str, b: &str) -> usize {
    let a_bytes: Vec<u8> = a.bytes().map(|c| c.to_ascii_lowercase()).collect();
    let b_bytes: Vec<u8> = b.bytes().map(|c| c.to_ascii_lowercase()).collect();
    let mut prev: Vec<usize> = (0..=b_bytes.len()).collect();
    let mut curr: Vec<usize> = vec![0; b_bytes.len() + 1];

    for (i, &ac) in a_bytes.iter().enumerate() {
        if let Some(first) = curr.first_mut() {
            *first = i + 1;
        }
        for (j, &bc) in b_bytes.iter().enumerate() {
            let cost = usize::from(ac != bc);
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

/// Returns the closest candidate string within a small edit distance, if any.
pub(crate) fn suggest_closest<'a>(input: &str, candidates: &[&'a str]) -> Option<&'a str> {
    if input.is_empty() {
        return None;
    }
    let max_dist = if input.len() >= 7 { 3 } else { 2 };
    let mut best: Option<(&'a str, usize)> = None;
    for &cand in candidates {
        let dist = levenshtein_ascii_ci(input, cand);
        if dist > 0 && dist <= max_dist && best.is_none_or(|(_, best_d)| dist < best_d) {
            best = Some((cand, dist));
        }
    }
    best.map(|(cand, _)| cand)
}

/// Formats an unknown-option usage error with an optional `did you mean` suggestion.
pub(crate) fn format_unknown_option(scope: &str, flag: &str, known: &[&str]) -> String {
    let clean = sanitize_terminal_text(flag);
    match suggest_closest(flag, known) {
        Some(hint) => format!("unknown {scope} `{clean}` (did you mean `{hint}`?)"),
        None => format!("unknown {scope} `{clean}`"),
    }
}

/// Formats an invalid-value usage error listing valid choices and an optional typo hint.
pub(crate) fn format_invalid_value(flag: &str, val: &str, valid: &[&str]) -> String {
    let clean = sanitize_terminal_text(val);
    let expected = valid.join(", ");
    match suggest_closest(val, valid) {
        Some(hint) => {
            format!("invalid {flag} `{clean}` (did you mean `{hint}`? expected: {expected})")
        }
        None => format!("invalid {flag} `{clean}` (expected: {expected})"),
    }
}

/// Two-mode output format (`text` or `json`) shared by `rules`, `advisories status`, and
/// `plugin list`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TextOrJsonFormat {
    Text,
    Json,
}

impl TextOrJsonFormat {
    /// Parses `text` or `json` case-insensitively with typo suggestions on error.
    pub(crate) fn parse(flag: &str, raw: &str) -> Result<Self, CliError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            _ => Err(CliError::Usage(format_invalid_value(
                flag,
                raw,
                &["text", "json"],
            ))),
        }
    }
}

/// Controls ANSI color rendering across text reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ColorChoice {
    #[default]
    Auto,
    Always,
    Never,
}

impl ColorChoice {
    /// Parses `auto`, `always`, or `never` case-insensitively.
    pub(crate) fn parse(raw: &str) -> Result<Self, CliError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "always" => Ok(Self::Always),
            "never" => Ok(Self::Never),
            _ => Err(CliError::Usage(format_invalid_value(
                "--color",
                raw,
                &["auto", "always", "never"],
            ))),
        }
    }

    /// Evaluates whether ANSI color escapes should be emitted for this invocation.
    pub(crate) fn should_color(self, is_stdout: bool) -> bool {
        match self {
            Self::Never => false,
            Self::Always => true,
            Self::Auto => is_stdout && use_ansi_color(),
        }
    }
}

/// Pure helper evaluating `NO_COLOR`, case-insensitive `TERM=dumb`, and TTY status.
pub(crate) fn use_ansi_color_env(
    no_color: Option<&OsStr>,
    term: Option<&str>,
    is_tty: bool,
) -> bool {
    if no_color.is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if term.is_some_and(|t| t.trim().eq_ignore_ascii_case("dumb")) {
        return false;
    }
    is_tty
}

/// Returns `true` when `stdout` supports ANSI color under the ambient environment.
pub(crate) fn use_ansi_color() -> bool {
    let no_color = env::var_os("NO_COLOR");
    let term = env::var("TERM").ok();
    use_ansi_color_env(
        no_color.as_deref(),
        term.as_deref(),
        io::stdout().is_terminal(),
    )
}

/// Formats `target` safely for inclusion in `uirapia advisories sync <target>` hints.
pub(crate) fn format_sync_hint_target(target: &Path) -> String {
    let raw = sanitize_terminal_text(&target.to_string_lossy());
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." {
        return ".".to_string();
    }
    let needs_quotes = trimmed
        .chars()
        .any(|c| c.is_whitespace() || c == '"' || c == '\\');
    let formatted = if needs_quotes {
        let escaped = trimmed.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        trimmed.to_string()
    };
    if trimmed.starts_with('-') {
        format!("-- {formatted}")
    } else {
        formatted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn split_option_arg_and_take_value_handle_inline_and_separate_values() {
        assert_eq!(
            split_option_arg("--format=json"),
            ("--format", Some("json"))
        );
        assert_eq!(split_option_arg("-f=sarif"), ("-f", Some("sarif")));
        assert_eq!(split_option_arg("-o=out.json"), ("-o", Some("out.json")));
        assert_eq!(split_option_arg("--flag="), ("--flag", Some("")));
        assert_eq!(split_option_arg("--"), ("--", None));
        assert_eq!(split_option_arg("-f"), ("-f", None));
        assert_eq!(split_option_arg("src/a=b.py"), ("src/a=b.py", None));

        let args = owned(&["--format", "json"]);
        let mut idx = 0;
        assert_eq!(
            take_value(&args, &mut idx, None, "--format", "a value").ok(),
            Some("json")
        );
        assert_eq!(idx, 1);
        assert!(take_value(&args, &mut idx, None, "--format", "a value").is_err());
        assert_eq!(
            take_value(&args, &mut idx, Some("sarif"), "--format", "a value").ok(),
            Some("sarif")
        );
        assert!(reject_inline_value("--force", Some("1")).is_err());
        assert!(reject_inline_value("--force", None).is_ok());
    }

    #[test]
    fn has_help_flag_skips_values_and_stops_at_double_dash() {
        assert!(!has_help_flag(
            &owned(&["--description", "-h"]),
            &["--description"]
        ));
        assert!(!has_help_flag(&owned(&["--diff", "--help"]), &["--diff"]));
        assert!(has_help_flag(
            &owned(&["--description=-h", "--help"]),
            &["--description"]
        ));
        assert!(has_help_flag(&owned(&["--git-history", "-h"]), &["--diff"]));
        assert!(!has_help_flag(&owned(&["--", "--help"]), &[]));
    }

    #[test]
    fn suggest_closest_formats_unknown_and_invalid_messages() {
        assert_eq!(
            suggest_closest("--formt", &["--format", "--fail-on"]),
            Some("--format")
        );
        assert_eq!(
            suggest_closest("sarf", &["text", "json", "sarif"]),
            Some("sarif")
        );
        assert_eq!(suggest_closest("zzzzzzzz", &["text", "json"]), None);
        assert!(
            format_unknown_option("scan option", "--formt", &["--format"])
                .contains("did you mean `--format`?")
        );
        assert!(
            format_invalid_value("--format", "sarf", &["text", "json", "sarif"])
                .contains("expected: text, json, sarif")
        );
    }

    #[test]
    fn formats_color_policy_and_sync_hint_work_as_expected() {
        assert_eq!(
            TextOrJsonFormat::parse("--format", "JSON").ok(),
            Some(TextOrJsonFormat::Json)
        );
        assert_eq!(
            TextOrJsonFormat::parse("--format", " Text ").ok(),
            Some(TextOrJsonFormat::Text)
        );
        assert!(TextOrJsonFormat::parse("--format", "yaml").is_err());

        assert_eq!(ColorChoice::parse("AUTO").ok(), Some(ColorChoice::Auto));
        assert_eq!(ColorChoice::parse("Always").ok(), Some(ColorChoice::Always));
        assert_eq!(ColorChoice::parse("never").ok(), Some(ColorChoice::Never));
        assert!(ColorChoice::parse("rainbow").is_err());
        assert!(ColorChoice::Always.should_color(false));
        assert!(!ColorChoice::Never.should_color(true));

        assert!(!use_ansi_color_env(
            Some(OsStr::new("1")),
            Some("xterm"),
            true
        ));
        assert!(use_ansi_color_env(
            Some(OsStr::new("")),
            Some("xterm"),
            true
        ));
        assert!(!use_ansi_color_env(None, Some("DUMB"), true));
        assert!(!use_ansi_color_env(None, Some("xterm"), false));
        assert!(use_ansi_color_env(None, Some("xterm-256color"), true));

        assert_eq!(format_sync_hint_target(Path::new(".")), ".");
        assert_eq!(format_sync_hint_target(Path::new("")), ".");
        assert_eq!(format_sync_hint_target(Path::new("apps/api")), "apps/api");
        assert_eq!(format_sync_hint_target(Path::new("my dir")), "\"my dir\"");
        assert_eq!(format_sync_hint_target(Path::new("-repo")), "-- -repo");
        assert_eq!(
            format_sync_hint_target(Path::new("src/\x1b[31mapp\x1b[0m")),
            "src/app"
        );
    }
}
