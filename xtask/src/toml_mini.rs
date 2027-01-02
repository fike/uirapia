// SPDX-License-Identifier: Apache-2.0

//! Shared zero-dependency TOML extractors for `Cargo.toml` and `fuzz/Cargo.toml` (`#450`).

pub(crate) fn extract_section_value(
    toml_text: &str,
    section_header: &str,
    key: &str,
) -> Option<String> {
    let mut in_section = false;
    for raw_line in toml_text.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_section = line == section_header;
            continue;
        }
        if !in_section || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == key
        {
            let value = rhs.trim().trim_matches('"').trim_matches('\'');
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

pub(crate) fn extract_array_section_values(
    toml_text: &str,
    array_header: &str,
    key: &str,
) -> Vec<String> {
    let mut values = Vec::new();
    let mut in_section = false;
    for raw_line in toml_text.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_section = line == array_header;
            continue;
        }
        if !in_section || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == key
        {
            let val = rhs.trim().trim_matches('"').trim_matches('\'');
            if !val.is_empty() {
                values.push(val.to_string());
            }
        }
    }
    values
}

pub(crate) fn extract_section_string_array(
    toml_text: &str,
    section_header: &str,
    key: &str,
) -> Vec<String> {
    let mut in_section = false;
    let mut in_array = false;
    let mut buf = String::new();
    for raw_line in toml_text.lines() {
        let line = raw_line.trim();
        if !in_array && line.starts_with('[') {
            in_section = line == section_header;
            continue;
        }
        if !in_section || line.starts_with('#') {
            continue;
        }
        if in_array {
            buf.push(' ');
            buf.push_str(line);
            if line.contains(']') {
                break;
            }
        } else if let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == key
        {
            in_array = true;
            buf.push_str(rhs);
            if rhs.contains(']') {
                break;
            }
        }
    }
    let mut items = Vec::new();
    let mut rest = buf.as_str();
    while let Some((_, after_open)) = rest.split_once('"') {
        let Some((val, tail)) = after_open.split_once('"') else {
            break;
        };
        if !val.is_empty() {
            items.push(val.to_string());
        }
        rest = tail;
    }
    items
}

pub(crate) fn extract_section_inline_table_field(
    toml_text: &str,
    section_header: &str,
    field: &str,
    line_filter: impl Fn(&str) -> bool,
) -> Vec<(String, String)> {
    let mut in_section = false;
    let mut result = Vec::new();
    for raw_line in toml_text.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_section = line == section_header;
            continue;
        }
        if !in_section || line.is_empty() || line.starts_with('#') || !line_filter(line) {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        if let Some((_, after_field)) = rhs.split_once(field)
            && let Some((_, after_eq)) = after_field.split_once('=')
            && let Some((_, quoted)) = after_eq.split_once('"')
            && let Some((val, _)) = quoted.split_once('"')
        {
            result.push((lhs.trim().to_string(), val.to_string()));
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{
        extract_array_section_values, extract_section_inline_table_field,
        extract_section_string_array, extract_section_value,
    };

    #[test]
    fn extracts_sections_arrays_and_inline_table_fields() {
        let sample = r#"
[workspace]
# comment
members = [
    "crates/uirapia-core",
    "xtask",
]

[workspace.package]
version = "0.4.0"
rust-version = '1.90'

[workspace.dependencies]
uirapia-core = { path = "crates/uirapia-core", version = "0.4.0" }
serde = "1.0.230"

[[bin]]
name = "fuzz_a"
path = "fuzz_targets/fuzz_a.rs"

[[bin]]
# ignored
name = "fuzz_b"
"#;
        assert_eq!(
            extract_section_value(sample, "[workspace.package]", "version").as_deref(),
            Some("0.4.0")
        );
        assert_eq!(
            extract_section_value(sample, "[workspace.package]", "rust-version").as_deref(),
            Some("1.90")
        );
        assert_eq!(
            extract_section_value(sample, "[workspace.package]", "missing"),
            None
        );
        assert_eq!(
            extract_section_string_array(sample, "[workspace]", "members"),
            vec!["crates/uirapia-core".to_string(), "xtask".to_string()]
        );
        assert_eq!(
            extract_section_inline_table_field(
                sample,
                "[workspace.dependencies]",
                "version",
                |l| { l.contains("crates/uirapia-") }
            ),
            vec![("uirapia-core".to_string(), "0.4.0".to_string())]
        );
        assert_eq!(
            extract_array_section_values(sample, "[[bin]]", "name"),
            vec!["fuzz_a".to_string(), "fuzz_b".to_string()]
        );
        assert_eq!(
            extract_section_string_array(
                "[workspace]\nmembers = [\"a\"]\n",
                "[workspace]",
                "members"
            ),
            vec!["a".to_string()]
        );
    }
}
