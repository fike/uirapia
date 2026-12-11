// SPDX-License-Identifier: Apache-2.0

//! Bounded, zero-dependency line-state parsers for `pnpm-lock.yaml` (`v5.4`–`v9`) and
//! `yarn.lock` (`Classic v1` & `Berry v2`–`v4`).

use std::collections::BTreeSet;

use uirapia_core::{ScannedFile, SourcePosition};

use crate::lockfiles::ParsedDependency;

const MAX_LOCKFILE_DEPENDENCIES: usize = 100_000;
const MAX_KEY_BYTES: usize = 512;

fn strip_matching_quotes(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('\'') && trimmed.ends_with('\''))
            || (trimmed.starts_with('"') && trimmed.ends_with('"')))
    {
        return trimmed.get(1..trimmed.len() - 1).unwrap_or(trimmed).trim();
    }
    trimmed
}

fn is_valid_npm_pkg_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 214 {
        return false;
    }
    if name.contains(char::is_whitespace) || name.contains(['(', ')', '&', '*', ':']) {
        return false;
    }
    let Some(first) = name.bytes().next() else {
        return false;
    };
    first.is_ascii_alphanumeric() || first == b'@'
}

fn clean_semver_token(raw: &str) -> Option<String> {
    let stripped = strip_matching_quotes(raw);
    let clean = match stripped.strip_prefix(['v', 'V']) {
        Some(rest) if rest.bytes().next().is_some_and(|b| b.is_ascii_digit()) => rest,
        _ => stripped,
    };
    if clean.is_empty()
        || clean == "0.0.0-use.local"
        || !clean.bytes().next().is_some_and(|b| b.is_ascii_digit())
        || clean.contains(char::is_whitespace)
        || clean.contains(['\'', '"', ':', '&', '*'])
    {
        return None;
    }
    Some(clean.to_string())
}

fn find_npm_name_and_rest(spec: &str) -> Option<(&str, &str)> {
    let search_start = if spec.starts_with('@') {
        spec.find('/').map(|i| i + 1)?
    } else {
        0
    };
    let tail = spec.get(search_start..)?;
    let rel_at = tail.find('@')?;
    let at_pos = search_start + rel_at;
    let name = spec.get(..at_pos)?;
    let rest = spec.get(at_pos + 1..)?;
    Some((name, rest))
}

fn split_pnpm_name_and_version(spec: &str) -> Option<(String, String)> {
    let clean = spec.split('(').next().unwrap_or(spec).trim();
    let search_start = if clean.starts_with('@') {
        clean.find('/').map(|i| i + 1)?
    } else {
        0
    };
    let tail = clean.get(search_start..)?;

    let (raw_name, raw_ver) = if let Some(rel_at) = tail.find('@') {
        let at_pos = search_start + rel_at;
        let lhs = clean.get(..at_pos)?;
        let rhs = clean.get(at_pos + 1..)?;
        if let Some(aliased) = rhs.strip_prefix("npm:") {
            return split_pnpm_name_and_version(aliased);
        }
        (lhs, rhs)
    } else {
        let rel_slash = tail.find('/')?;
        let slash_pos = search_start + rel_slash;
        (clean.get(..slash_pos)?, clean.get(slash_pos + 1..)?)
    };

    if !is_valid_npm_pkg_name(raw_name) {
        return None;
    }
    let ver_no_peers = raw_ver.split('_').next().unwrap_or(raw_ver);
    let version = clean_semver_token(ver_no_peers)?;
    Some((raw_name.to_string(), version))
}

fn parse_pnpm_package_key(raw_key: &str) -> Option<(String, String)> {
    let unquoted = strip_matching_quotes(raw_key);
    if unquoted.is_empty()
        || unquoted.len() > MAX_KEY_BYTES
        || unquoted.starts_with(['&', '*'])
        || unquoted.chars().any(char::is_control)
    {
        return None;
    }
    let trimmed = unquoted.strip_prefix('/').unwrap_or(unquoted);
    if trimmed.starts_with("link:")
        || trimmed.starts_with("file:")
        || trimmed.starts_with("workspace:")
    {
        return None;
    }
    split_pnpm_name_and_version(trimmed)
}

#[derive(Debug)]
struct PendingPnpmEntry {
    name: Option<String>,
    version: Option<String>,
    line: usize,
}

fn flush_pnpm_entry(
    pending: &mut Option<PendingPnpmEntry>,
    seen: &mut BTreeSet<(String, String)>,
    out: &mut Vec<ParsedDependency>,
) {
    let Some(entry) = pending.take() else {
        return;
    };
    if out.len() >= MAX_LOCKFILE_DEPENDENCIES {
        return;
    }
    if let (Some(name), Some(version)) = (entry.name, entry.version)
        && is_valid_npm_pkg_name(&name)
        && seen.insert((name.clone(), version.clone()))
    {
        out.push(ParsedDependency {
            name,
            osv_package: None,
            version,
            ecosystem: "npm",
            pos: SourcePosition::from_1_based(entry.line, 1),
        });
    }
}

pub(crate) fn parse_pnpm_lock_yaml(file: &ScannedFile) -> Vec<ParsedDependency> {
    let mut out = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut in_pkg_section = false;
    let mut pending: Option<PendingPnpmEntry> = None;

    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with([' ', '\t']) {
            flush_pnpm_entry(&mut pending, &mut seen, &mut out);
            let section = trimmed.split(" #").next().unwrap_or(trimmed).trim();
            in_pkg_section = section == "packages:" || section == "snapshots:";
            continue;
        }
        if !in_pkg_section || out.len() >= MAX_LOCKFILE_DEPENDENCIES {
            continue;
        }

        if let Some(after2) = raw_line.strip_prefix("  ")
            && !after2.starts_with([' ', '\t'])
        {
            flush_pnpm_entry(&mut pending, &mut seen, &mut out);
            let without_comment = after2.split(" #").next().unwrap_or(after2).trim_end();
            let Some(raw_key) = without_comment.strip_suffix(':') else {
                continue;
            };
            let parsed = parse_pnpm_package_key(raw_key);
            pending = Some(PendingPnpmEntry {
                name: parsed.as_ref().map(|(n, _)| n.clone()),
                version: parsed.map(|(_, v)| v),
                line: line_no,
            });
        } else if let Some(after4) = raw_line.strip_prefix("    ")
            && !after4.starts_with([' ', '\t'])
            && let Some(cur) = pending.as_mut()
            && let Some((k, v)) = after4.split_once(':')
        {
            let key = k.trim();
            let val = v.split(" #").next().unwrap_or(v).trim();
            if key == "name" && cur.name.is_none() {
                let candidate = strip_matching_quotes(val);
                if is_valid_npm_pkg_name(candidate) {
                    cur.name = Some(candidate.to_string());
                }
            } else if key == "version"
                && cur.version.is_none()
                && let Some(clean_ver) = clean_semver_token(val)
            {
                cur.version = Some(clean_ver);
                cur.line = line_no;
            }
        }
    }

    flush_pnpm_entry(&mut pending, &mut seen, &mut out);
    out
}

fn parse_yarn_header_pkg(raw_header: &str) -> Option<String> {
    let first_selector = raw_header
        .split(',')
        .next()
        .unwrap_or(raw_header)
        .trim()
        .trim_matches(['"', '\'', ' ']);
    if first_selector.is_empty()
        || first_selector.len() > MAX_KEY_BYTES
        || first_selector.contains("@workspace:")
        || first_selector.contains("@portal:")
        || first_selector.contains("@link:")
        || first_selector.contains("@file:")
    {
        return None;
    }

    let (lhs_name, rhs_spec) = find_npm_name_and_rest(first_selector)?;
    let resolved = if let Some(after_npm) = rhs_spec.strip_prefix("npm:") {
        find_npm_name_and_rest(after_npm).map_or(lhs_name, |(real_pkg, _)| real_pkg)
    } else if let Some(after_patch) = rhs_spec.strip_prefix("patch:") {
        find_npm_name_and_rest(after_patch).map_or(lhs_name, |(real_pkg, _)| real_pkg)
    } else {
        lhs_name
    };

    is_valid_npm_pkg_name(resolved).then(|| resolved.to_string())
}

fn flush_yarn_entry(
    pkg_name: &mut Option<String>,
    pkg_ver: &mut Option<(String, usize)>,
    seen: &mut BTreeSet<(String, String)>,
    out: &mut Vec<ParsedDependency>,
) {
    if out.len() >= MAX_LOCKFILE_DEPENDENCIES {
        *pkg_name = None;
        *pkg_ver = None;
        return;
    }
    if let (Some(name), Some((version, line))) = (pkg_name.take(), pkg_ver.take())
        && seen.insert((name.clone(), version.clone()))
    {
        out.push(ParsedDependency {
            name,
            osv_package: None,
            version,
            ecosystem: "npm",
            pos: SourcePosition::from_1_based(line, 1),
        });
    } else {
        *pkg_name = None;
        *pkg_ver = None;
    }
}

pub(crate) fn parse_yarn_lock(file: &ScannedFile) -> Vec<ParsedDependency> {
    let mut out = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut current_pkg: Option<String> = None;
    let mut current_ver: Option<(String, usize)> = None;

    for (idx, raw_line) in file.content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw_line.starts_with([' ', '\t']) {
            flush_yarn_entry(&mut current_pkg, &mut current_ver, &mut seen, &mut out);
            if out.len() >= MAX_LOCKFILE_DEPENDENCIES {
                break;
            }
            if trimmed == "__metadata:" {
                continue;
            }
            if let Some(header) = trimmed.strip_suffix(':') {
                current_pkg = parse_yarn_header_pkg(header);
            }
            continue;
        }

        if current_pkg.is_none() {
            continue;
        }
        let Some(field) = raw_line.strip_prefix("  ") else {
            continue;
        };
        if field.starts_with([' ', '\t']) {
            continue;
        }
        if field.starts_with("resolution:")
            && (field.contains("@workspace:")
                || field.contains("@portal:")
                || field.contains("@link:")
                || field.contains("@file:"))
        {
            current_pkg = None;
            current_ver = None;
            continue;
        }
        if let Some(raw_val) = field
            .strip_prefix("version ")
            .or_else(|| field.strip_prefix("version:"))
            && let Some(clean_ver) = clean_semver_token(raw_val)
        {
            current_ver = Some((clean_ver, line_no));
        }
    }

    flush_yarn_entry(&mut current_pkg, &mut current_ver, &mut seen, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use uirapia_core::{Confidence, LineIndex, build_purl};

    use super::*;
    use crate::scan_workspace;

    fn mem_file(rel: &str, content: &str) -> ScannedFile {
        ScannedFile {
            abs_path: PathBuf::from(rel),
            rel_path: PathBuf::from(rel),
            content: content.to_string(),
            line_index: LineIndex::new(content),
        }
    }

    #[test]
    fn pnpm_v6_and_v9_parse_scoped_aliased_and_peer_packages_with_reachability() {
        let pnpm_v6 = "\
lockfileVersion: '6.0'

dependencies:
  '@grpc/grpc-js':
    specifier: ^1.14.0
    version: 1.14.0
  lodash:
    specifier: ^4.17.20
    version: 4.17.20

packages:

  /@grpc/grpc-js@1.14.0:
    resolution: {integrity: sha512-abc}

  /lodash@4.17.20(peer@1.0.0):
    resolution: {integrity: sha512-def}

  /local-pkg@link:../packages/local:
    resolution: {directory: ../packages/local}
";
        let app_ts = "import * as grpc from '@grpc/grpc-js';\nexport const g = grpc;\n";
        let files = vec![
            mem_file("pnpm-lock.yaml", pnpm_v6),
            mem_file("src/client.ts", app_ts),
        ];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 2);

        let grpc = findings
            .iter()
            .find(|f| f.message.contains("@grpc/grpc-js@1.14.0"));
        let lodash = findings
            .iter()
            .find(|f| f.message.contains("lodash@4.17.20"));
        assert_eq!(grpc.and_then(|f| f.reachable), Some(true));
        assert_eq!(grpc.map(|f| f.confidence), Some(Confidence::High));
        assert_eq!(grpc.map(|f| f.start.line.get()), Some(13));
        assert_eq!(lodash.and_then(|f| f.reachable), Some(false));
        assert_eq!(lodash.map(|f| f.confidence), Some(Confidence::Low));
        assert_eq!(lodash.map(|f| f.start.line.get()), Some(16));

        let pnpm_v9 = "\
lockfileVersion: '9.0'
packages:
  '@apollo/server@5.3.0':
    resolution: {integrity: sha512-xyz}
  lodash-alias@npm:lodash@4.17.20:
    resolution: {integrity: sha512-def}
snapshots:
  '@apollo/server@5.3.0(graphql@16.8.1)': {}
";
        let v9_deps = parse_pnpm_lock_yaml(&mem_file("pnpm-lock.yaml", pnpm_v9));
        assert_eq!(v9_deps.len(), 2);
        assert!(
            v9_deps
                .iter()
                .any(|d| d.name == "@apollo/server" && d.version == "5.3.0")
        );
        assert!(
            v9_deps
                .iter()
                .any(|d| d.name == "lodash" && d.version == "4.17.20")
        );
        let (_, _, purl) = build_purl("npm", "@grpc/grpc-js", None, "1.14.0", "pnpm-lock.yaml");
        assert_eq!(purl, "pkg:npm/%40grpc/grpc-js@1.14.0");
    }

    #[test]
    fn yarn_classic_v1_and_berry_v2_plus_parse_with_reachability_and_purls() {
        let yarn_v1 = "\
# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1

\"@grpc/grpc-js@^1.14.0\":
  version \"1.14.0\"
  resolved \"https://registry.yarnpkg.com/@grpc/grpc-js/-/grpc-js-1.14.0.tgz\"

lodash@^4.17.20, lodash@^4.17.21:
  version \"4.17.20\"

my-axios@npm:axios@^0.21.1:
  version \"0.27.2\"
";
        let src_js = "const grpc = require('@grpc/grpc-js');\nmodule.exports = grpc;\n";
        let files = vec![mem_file("yarn.lock", yarn_v1), mem_file("index.js", src_js)];
        let findings = scan_workspace(&files, None).unwrap_or_default();
        assert_eq!(findings.len(), 3);
        let grpc = findings
            .iter()
            .find(|f| f.message.contains("@grpc/grpc-js@1.14.0"));
        let axios = findings.iter().find(|f| f.message.contains("axios@0.27.2"));
        assert_eq!(grpc.and_then(|f| f.reachable), Some(true));
        assert_eq!(grpc.map(|f| f.start.line.get()), Some(5));
        assert_eq!(axios.and_then(|f| f.reachable), Some(false));
        assert_eq!(axios.map(|f| f.start.line.get()), Some(12));

        let yarn_berry = "\
__metadata:
  version: 8
  cacheKey: 10

\"@apollo/server@npm:^5.3.0, @apollo/server@npm:^5.3.1\":
  version: 5.3.0
  resolution: \"@apollo/server@npm:5.3.0\"
  dependencies:
    graphql: \"npm:^16.8.0\"

\"lodash@patch:lodash@npm%3A4.17.20#~/.yarn/patches/lodash.patch\":
  version: 4.17.20
  resolution: \"lodash@patch:lodash@npm%3A4.17.20#~/.yarn/patches/lodash.patch\"

\"monorepo-root@workspace:.\":
  version: 0.0.0-use.local
  resolution: \"monorepo-root@workspace:.\"
";
        let berry_deps = parse_yarn_lock(&mem_file("yarn.lock", yarn_berry));
        assert_eq!(berry_deps.len(), 2);
        assert!(
            berry_deps
                .iter()
                .any(|d| d.name == "@apollo/server" && d.version == "5.3.0")
        );
        assert!(
            berry_deps
                .iter()
                .any(|d| d.name == "lodash" && d.version == "4.17.20")
        );
        let (_, _, purl) = build_purl("npm", "@apollo/server", None, "5.3.0", "yarn.lock");
        assert_eq!(purl, "pkg:npm/%40apollo/server@5.3.0");
    }
}
