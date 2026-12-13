// SPDX-License-Identifier: Apache-2.0

//! Exact-line lockfile parsers for `Cargo.lock`, `poetry.lock`, `uv.lock`, `package-lock.json`,
//! `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `requirements.txt`, `go.mod`, `pom.xml`, `build.gradle`,
//! `composer.lock`, `conanfile.txt`, `vcpkg.json`, and `Gemfile.lock`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::{Map, Value};
use uirapia_core::{ScannedFile, SourcePosition};

use crate::js_lockfiles::{parse_bun_lock, parse_pnpm_lock_yaml, parse_yarn_lock};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedDependency {
    pub(crate) name: String,
    pub(crate) osv_package: Option<String>,
    pub(crate) version: String,
    pub(crate) ecosystem: &'static str,
    pub(crate) pos: SourcePosition,
}

/// Returns `true` when `rel_path` matches a supported lockfile or dependency manifest filename.
pub fn is_lockfile_path(rel_path: &Path) -> bool {
    let Some(name) = rel_path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if [
        "cargo.lock",
        "poetry.lock",
        "uv.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "requirements.txt",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "composer.lock",
        "conanfile.txt",
        "vcpkg.json",
        "gemfile.lock",
    ]
    .iter()
    .any(|cand| name.eq_ignore_ascii_case(cand))
    {
        return true;
    }
    let is_requirements_prefix = name
        .get(.."requirements".len())
        .is_some_and(|head| head.eq_ignore_ascii_case("requirements"));
    let is_txt_ext = rel_path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"));
    is_requirements_prefix && is_txt_ext
}

pub(crate) fn is_lockfile(file: &ScannedFile) -> bool {
    is_lockfile_path(&file.rel_path)
}

pub(crate) fn parse_lockfile(file: &ScannedFile) -> Vec<ParsedDependency> {
    let Some(name) = file.file_name_str() else {
        return Vec::new();
    };
    let lower = name.to_ascii_lowercase();
    if lower == "cargo.lock" {
        parse_toml_pkg_lock(file, "cargo")
    } else if lower == "poetry.lock" || lower == "uv.lock" {
        parse_toml_pkg_lock(file, "pypi")
    } else if lower == "package-lock.json" {
        parse_package_lock_json(file)
    } else if lower == "pnpm-lock.yaml" {
        parse_pnpm_lock_yaml(file)
    } else if lower == "yarn.lock" {
        parse_yarn_lock(file)
    } else if lower == "bun.lock" {
        parse_bun_lock(file)
    } else if lower == "go.mod" {
        parse_go_mod(file)
    } else if lower == "pom.xml" {
        parse_maven_pom_xml(file)
    } else if lower == "build.gradle" || lower == "build.gradle.kts" {
        parse_gradle_build(file)
    } else if lower == "composer.lock" {
        parse_composer_lock(file)
    } else if lower == "conanfile.txt" {
        parse_conanfile_txt(file)
    } else if lower == "vcpkg.json" {
        parse_vcpkg_json(file)
    } else if lower == "gemfile.lock" {
        parse_gemfile_lock(file)
    } else if lower == "requirements.txt"
        || (lower.starts_with("requirements")
            && file
                .extension_lower()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("txt")))
    {
        parse_requirements_txt(file)
    } else {
        Vec::new()
    }
}

fn flush_toml_pkg(
    out: &mut Vec<ParsedDependency>,
    ecosystem: &'static str,
    pkg_name: &mut Option<String>,
    pkg_ver: &mut Option<(String, usize)>,
) {
    if let (Some(name), Some((version, line))) = (pkg_name.take(), pkg_ver.take()) {
        out.push(ParsedDependency {
            name,
            osv_package: None,
            version,
            ecosystem,
            pos: SourcePosition::from_1_based(line, 1),
        });
    } else {
        *pkg_name = None;
        *pkg_ver = None;
    }
}

fn parse_toml_pkg_lock(file: &ScannedFile, ecosystem: &'static str) -> Vec<ParsedDependency> {
    let mut out = Vec::new();
    let mut in_pkg = false;
    let mut pkg_name: Option<String> = None;
    let mut pkg_ver: Option<(String, usize)> = None;

    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.split('#').next().unwrap_or("").trim();
        if trimmed == "[[package]]" {
            flush_toml_pkg(&mut out, ecosystem, &mut pkg_name, &mut pkg_ver);
            in_pkg = true;
        } else if trimmed.starts_with('[') {
            flush_toml_pkg(&mut out, ecosystem, &mut pkg_name, &mut pkg_ver);
            in_pkg = false;
        } else if in_pkg && let Some((lhs, rhs)) = trimmed.split_once('=') {
            let key = lhs.trim();
            let val = rhs.trim().trim_matches('"');
            if key == "name" && !val.is_empty() {
                pkg_name = Some(val.to_string());
            } else if key == "version" && !val.is_empty() {
                pkg_ver = Some((val.to_string(), line_no));
            }
        }
    }
    flush_toml_pkg(&mut out, ecosystem, &mut pkg_name, &mut pkg_ver);
    out
}

fn find_version_offset_after_key(content: &str, key_offset: usize) -> usize {
    let Some(tail) = content.get(key_offset..) else {
        return key_offset;
    };
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (rel_idx, ch) in tail.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => {
                if depth == 1
                    && tail
                        .get(rel_idx..)
                        .is_some_and(|rest| rest.starts_with("\"version\""))
                {
                    return key_offset + rel_idx;
                }
                in_str = true;
            }
            '{' => depth += 1,
            '}' => {
                if depth <= 1 {
                    break;
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    key_offset
}

fn locate_json_entry_pos(file: &ScannedFile, json_key: &str, version: &str) -> SourcePosition {
    let needle = format!("\"{json_key}\"");
    let mut search_from = 0usize;
    while let Some(slice) = file.content.get(search_from..) {
        let Some(rel) = slice.find(&needle) else {
            break;
        };
        let key_offset = search_from + rel;
        let ver_offset = find_version_offset_after_key(&file.content, key_offset);
        let ver_needle = format!("\"{version}\"");
        if file
            .content
            .get(ver_offset..ver_offset.saturating_add(160).min(file.content.len()))
            .is_some_and(|window| window.contains(&ver_needle))
        {
            return file.line_index.position_at_byte(&file.content, ver_offset);
        }
        search_from = key_offset + needle.len();
    }
    if let Some(first_key) = file.content.find(&needle) {
        let ver_offset = find_version_offset_after_key(&file.content, first_key);
        return file.line_index.position_at_byte(&file.content, ver_offset);
    }
    SourcePosition::one()
}

fn collect_npm_deps_tree(
    file: &ScannedFile,
    deps_map: &Map<String, Value>,
    seen: &mut BTreeSet<(String, String)>,
    out: &mut Vec<ParsedDependency>,
    depth: usize,
) {
    if depth > 16 {
        return;
    }
    for (pkg_name, entry) in deps_map {
        if let Some(ver) = entry.get("version").and_then(Value::as_str)
            && !pkg_name.is_empty()
            && !ver.is_empty()
            && seen.insert((pkg_name.clone(), ver.to_string()))
        {
            out.push(ParsedDependency {
                name: pkg_name.clone(),
                osv_package: None,
                version: ver.to_string(),
                ecosystem: "npm",
                pos: locate_json_entry_pos(file, pkg_name, ver),
            });
        }
        if let Some(nested) = entry.get("dependencies").and_then(Value::as_object) {
            collect_npm_deps_tree(file, nested, seen, out, depth + 1);
        }
    }
}

fn parse_package_lock_json(file: &ScannedFile) -> Vec<ParsedDependency> {
    let Ok(root) = serde_json::from_str::<Value>(&file.content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();

    if let Some(packages) = root.get("packages").and_then(Value::as_object) {
        for (key, entry) in packages {
            if key.is_empty() {
                continue;
            }
            let Some(ver) = entry.get("version").and_then(Value::as_str) else {
                continue;
            };
            let derived = key
                .rsplit_once("node_modules/")
                .map_or(key.as_str(), |(_, tail)| tail);
            let pkg_name = entry
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(derived);
            if !pkg_name.is_empty()
                && !ver.is_empty()
                && seen.insert((pkg_name.to_string(), ver.to_string()))
            {
                out.push(ParsedDependency {
                    name: pkg_name.to_string(),
                    osv_package: None,
                    version: ver.to_string(),
                    ecosystem: "npm",
                    pos: locate_json_entry_pos(file, key, ver),
                });
            }
        }
    }
    if let Some(deps) = root.get("dependencies").and_then(Value::as_object) {
        collect_npm_deps_tree(file, deps, &mut seen, &mut out, 0);
    }
    out
}

fn parse_requirements_txt(file: &ScannedFile) -> Vec<ParsedDependency> {
    let mut out = Vec::new();
    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let without_comment = raw_line.split('#').next().unwrap_or("").trim();
        if without_comment.is_empty() || without_comment.starts_with('-') {
            continue;
        }
        let spec = without_comment.split(';').next().unwrap_or("").trim();
        let Some((raw_pkg, raw_ver)) = spec.split_once("===").or_else(|| spec.split_once("=="))
        else {
            continue;
        };
        let pkg = raw_pkg.split('[').next().unwrap_or(raw_pkg).trim();
        let cleaned_ver = raw_ver.trim_end_matches('\\').trim();
        let ver = cleaned_ver
            .split(|c: char| c == ',' || c.is_ascii_whitespace())
            .next()
            .unwrap_or(cleaned_ver)
            .trim();
        if !pkg.is_empty() && !ver.is_empty() {
            out.push(ParsedDependency {
                name: pkg.to_string(),
                osv_package: None,
                version: ver.to_string(),
                ecosystem: "pypi",
                pos: SourcePosition::from_1_based(line_no, 1),
            });
        }
    }
    out
}

fn parse_go_mod(file: &ScannedFile) -> Vec<ParsedDependency> {
    let mut out = Vec::new();
    let mut in_require = false;
    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.split("//").next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed
            .strip_prefix("require")
            .is_some_and(|r| r.trim_start().starts_with('('))
        {
            in_require = true;
            continue;
        }
        if in_require && trimmed == ")" {
            in_require = false;
            continue;
        }
        let body = if let Some(rest) = trimmed
            .strip_prefix("require")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            rest.trim()
        } else if in_require {
            trimmed
        } else {
            continue;
        };
        let mut cols = body.split_whitespace();
        let (Some(mod_path), Some(ver)) = (cols.next(), cols.next()) else {
            continue;
        };
        let mut segments = mod_path.rsplit('/');
        let last_seg = segments.next().unwrap_or(mod_path);
        let is_go_major_suffix = last_seg
            .strip_prefix('v')
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
        let short_name = if is_go_major_suffix {
            segments.next().unwrap_or(last_seg)
        } else {
            last_seg
        };
        out.push(ParsedDependency {
            name: short_name.to_string(),
            osv_package: Some(mod_path.to_string()),
            version: ver.to_string(),
            ecosystem: "go",
            pos: SourcePosition::from_1_based(line_no, 1),
        });
    }
    out
}

fn extract_xml_tag_value<'a>(line: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let (_, after_open) = line.split_once(&open)?;
    let (val, _) = after_open.split_once(&close)?;
    Some(val.trim())
}

fn collect_pom_properties(content: &str) -> BTreeMap<String, String> {
    let mut props = BTreeMap::new();
    let mut in_props = false;
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("<properties>") {
            in_props = true;
            continue;
        }
        if trimmed.starts_with("</properties>") {
            in_props = false;
            continue;
        }
        if in_props
            && let Some(after_lt) = trimmed.strip_prefix('<')
            && !after_lt.starts_with('/')
            && !after_lt.starts_with('!')
            && let Some((tag, rest)) = after_lt.split_once('>')
        {
            let close = format!("</{tag}>");
            if let Some((val, _)) = rest.split_once(&close) {
                props.insert(tag.trim().to_string(), val.trim().to_string());
            }
        }
    }
    props
}

fn parse_maven_pom_xml(file: &ScannedFile) -> Vec<ParsedDependency> {
    let props = collect_pom_properties(&file.content);
    let mut out = Vec::new();
    let mut in_dep_mgmt = false;
    let mut in_dep = false;
    let mut group: Option<String> = None;
    let mut artifact: Option<String> = None;
    let mut version: Option<(String, usize)> = None;

    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.contains("<dependencyManagement>") {
            in_dep_mgmt = true;
        } else if trimmed.contains("</dependencyManagement>") {
            in_dep_mgmt = false;
        } else if !in_dep_mgmt && trimmed.starts_with("<dependency>") {
            in_dep = true;
            group = None;
            artifact = None;
            version = None;
        } else if in_dep && trimmed.starts_with("</dependency>") {
            if let (Some(art), Some((ver, ver_line))) = (artifact.take(), version.take()) {
                let osv_package = group.take().map(|grp| format!("{grp}:{art}"));
                out.push(ParsedDependency {
                    name: art,
                    osv_package,
                    version: ver,
                    ecosystem: "maven",
                    pos: SourcePosition::from_1_based(ver_line, 1),
                });
            }
            in_dep = false;
        } else if in_dep {
            if let Some(grp) = extract_xml_tag_value(trimmed, "groupId") {
                let resolved = grp
                    .strip_prefix("${")
                    .and_then(|s| s.strip_suffix('}'))
                    .and_then(|k| props.get(k))
                    .map_or_else(|| grp.to_string(), Clone::clone);
                group = Some(resolved);
            } else if let Some(art) = extract_xml_tag_value(trimmed, "artifactId") {
                artifact = Some(art.to_string());
            } else if let Some(raw_ver) = extract_xml_tag_value(trimmed, "version") {
                let resolved = raw_ver
                    .strip_prefix("${")
                    .and_then(|s| s.strip_suffix('}'))
                    .and_then(|k| props.get(k))
                    .map_or_else(|| raw_ver.to_string(), Clone::clone);
                version = Some((resolved, line_no));
            }
        }
    }
    out
}

fn parse_gradle_build(file: &ScannedFile) -> Vec<ParsedDependency> {
    let mut out = Vec::new();
    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with("id ") || line.starts_with("id(") {
            continue;
        }
        for quote in ['\'', '"'] {
            let mut parts = line.split(quote);
            let _ = parts.next();
            while let Some(coord) = parts.next() {
                let mut segs = coord.split(':');
                if let (Some(grp), Some(art), Some(ver)) = (segs.next(), segs.next(), segs.next())
                    && segs.next().is_none()
                    && grp.contains('.')
                    && !art.is_empty()
                    && !ver.is_empty()
                    && !ver.starts_with('$')
                {
                    out.push(ParsedDependency {
                        name: art.trim().to_string(),
                        osv_package: Some(format!("{}:{}", grp.trim(), art.trim())),
                        version: ver.trim().to_string(),
                        ecosystem: "maven",
                        pos: SourcePosition::from_1_based(line_no, 1),
                    });
                }
                let _ = parts.next();
            }
        }
    }
    out
}

fn parse_composer_lock(file: &ScannedFile) -> Vec<ParsedDependency> {
    let Ok(root) = serde_json::from_str::<Value>(&file.content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor_byte = 0usize;
    for section in ["packages", "packages-dev"] {
        let Some(arr) = root.get(section).and_then(Value::as_array) else {
            continue;
        };
        for item in arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let (Some(name), Some(ver)) = (
                obj.get("name").and_then(Value::as_str),
                obj.get("version").and_then(Value::as_str),
            ) else {
                continue;
            };
            let needle = format!("\"{name}\"");
            let name_off = file
                .content
                .get(cursor_byte..)
                .and_then(|s| s.find(&needle))
                .map_or(cursor_byte, |rel| cursor_byte + rel);
            let ver_off = file
                .content
                .get(name_off..)
                .and_then(|s| s.find("\"version\""))
                .map_or(name_off, |rel| name_off + rel);
            cursor_byte = ver_off.saturating_add(9).min(file.content.len());
            let pos = file.line_index.position_at_byte(&file.content, ver_off);
            out.push(ParsedDependency {
                name: name.to_string(),
                osv_package: None,
                version: ver.to_string(),
                ecosystem: "packagist",
                pos,
            });
        }
    }
    out
}

fn parse_conanfile_txt(file: &ScannedFile) -> Vec<ParsedDependency> {
    let mut out = Vec::new();
    let mut in_requires = false;
    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_requires = matches!(
                trimmed,
                "[requires]" | "[tool_requires]" | "[build_requires]"
            );
            continue;
        }
        if !in_requires {
            continue;
        }
        let without_channel = trimmed.split('@').next().unwrap_or(trimmed).trim();
        if let Some((pkg, ver)) = without_channel.split_once('/') {
            let clean_ver = ver.split('#').next().unwrap_or(ver).trim();
            if !pkg.trim().is_empty() && !clean_ver.is_empty() {
                out.push(ParsedDependency {
                    name: pkg.trim().to_string(),
                    osv_package: None,
                    version: clean_ver.to_string(),
                    ecosystem: "cpp",
                    pos: SourcePosition::from_1_based(line_no, 1),
                });
            }
        }
    }
    out
}

fn parse_vcpkg_json(file: &ScannedFile) -> Vec<ParsedDependency> {
    let Ok(root) = serde_json::from_str::<Value>(&file.content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor_byte = 0usize;
    for section in ["dependencies", "overrides"] {
        let Some(arr) = root.get(section).and_then(Value::as_array) else {
            continue;
        };
        for item in arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let Some(name) = obj.get("name").and_then(Value::as_str) else {
                continue;
            };
            let ver_opt = ["version", "version>=", "version-semver", "version-string"]
                .iter()
                .find_map(|k| obj.get(*k).and_then(Value::as_str));
            let Some(ver) = ver_opt else {
                continue;
            };
            let needle = format!("\"{name}\"");
            let name_off = file
                .content
                .get(cursor_byte..)
                .and_then(|s| s.find(&needle))
                .map_or(cursor_byte, |rel| cursor_byte + rel);
            cursor_byte = name_off
                .saturating_add(needle.len())
                .min(file.content.len());
            let pos = file.line_index.position_at_byte(&file.content, name_off);
            out.push(ParsedDependency {
                name: name.to_string(),
                osv_package: None,
                version: ver.to_string(),
                ecosystem: "cpp",
                pos,
            });
        }
    }
    out
}

fn parse_gemfile_lock(file: &ScannedFile) -> Vec<ParsedDependency> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut in_specs = false;
    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed_end = raw_line.trim_end();
        if trimmed_end.is_empty() {
            continue;
        }
        if !trimmed_end.starts_with(' ') {
            in_specs = false;
            continue;
        }
        if trimmed_end == "  specs:" {
            in_specs = true;
            continue;
        }
        if !in_specs {
            continue;
        }
        let Some(after_indent) = trimmed_end.strip_prefix("    ") else {
            continue;
        };
        if after_indent.starts_with(' ') {
            continue;
        }
        let Some((gem_name, rest)) = after_indent.trim().split_once(" (") else {
            continue;
        };
        let Some(raw_ver) = rest.strip_suffix(')') else {
            continue;
        };
        let clean_ver = raw_ver.split('-').next().unwrap_or(raw_ver).trim();
        let clean_name = gem_name.trim();
        if !clean_name.is_empty()
            && !clean_ver.is_empty()
            && seen.insert((clean_name.to_string(), clean_ver.to_string()))
        {
            out.push(ParsedDependency {
                name: clean_name.to_string(),
                osv_package: None,
                version: clean_ver.to_string(),
                ecosystem: "rubygems",
                pos: SourcePosition::from_1_based(line_no, 1),
            });
        }
    }
    out
}
