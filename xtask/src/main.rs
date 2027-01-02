// SPDX-License-Identifier: Apache-2.0

//! Workspace automation (`cargo xtask`) for Uirapia.
//!
//! Commands:
//! - `cargo xtask sync-agents [--check]`: Projects `.agents/` single-source-of-truth definitions
//!   into Antigravity, Claude Code, Cursor, GitHub Copilot, and VS Code/MCP adapter files, and
//!   validates `AGENTS.md` size budgets + `SKILL.md` Apache-2.0 metadata.
//! - `cargo xtask changelog [--check | --version X.Y.Z [--date YYYY-MM-DD] [--dry-run]]`:
//!   Validates conflict-free `changelog.d/` fragments and compiles them into `CHANGELOG.md`.
//! - `cargo xtask check-docs`: Enforces fast continuous release-readiness parity (Cargo MSRV
//!   and workspace dep versions, `changelog.d/`, `docs/` navigation and relative link parity,
//!   `site/` source HTML/CSS & defensive JS hygiene, and `fuzz/Cargo.toml` MSRV/target parity).
//! - `cargo xtask verify`: Runs `sync-agents --check`, SPDX Apache-2.0 header checks,
//!   `.sumex/pipeline.ts` CAS `inputs` validation, `check-docs`, `cargo fmt`,
//!   `cargo clippy --workspace -- -D warnings`, `fuzz/` Clippy `-D warnings`,
//!   `cargo test --workspace`, and `cargo deny` (when installed).
//! - `cargo xtask release-check [--tag vX.Y.Z]`: Enforces full pre-release doc, rule, MSRV,
//!   binary size (`< 20 MiB`), corpus (`0` FP), `mdBook`/site, and `verify` readiness.
//! - `cargo xtask check-binary-size <--build | <PATH> [...]>`: Enforces the `< 20 MiB` release
//!   binary budget (`warn >= 18.50 MiB`) across one or more built binaries (or builds `uirapia`).
//! - `cargo xtask check-msrv [--require]`: Verifies workspace and `fuzz/` targets compile under
//!   the `[workspace.package].rust-version` toolchain when installed (or fails with `--require`).
//! - `cargo xtask check-tag <TAG> [--match-workspace]`: Validates a strict `SemVer` `vX.Y.Z` tag
//!   and optionally enforces parity with `Cargo.toml` `[workspace.package].version`.
//! - `cargo xtask release-macos [OPTIONS]`: Cross-compiles, verifies (64-bit Mach-O & `< 20 MiB`),
//!   packages, checksums (`SHA256SUMS.macos.txt`), and optionally uploads macOS release archives
//!   via `osxcross` (`ADR 0013`).
//! - `cargo xtask build-site [--out <dir>] [--browser | --require-browser]`: Assembles static site
//!   assets (`site/`), compiles canonical `docs/` via `mdbook` into `.site-dist/` (or `--out <dir>`),
//!   validates compiled HTML/edit URLs/Mermaid/internal links/SVGs, and optionally runs headless
//!   Chrome/CDP reflow, zero-JS panel, and SVG bounding-box checks.
//! - `cargo xtask pr-guardrails --files-json <path> --body-file <path> [OPTIONS]`: Computes PR
//!   size labels (`size/XS`..`size/XL`, excluding lockfiles, corpus, generated adapters, and assets)
//!   and evaluates non-blocking atomic-scope and 4-surface documentation guardrails.
//! - `cargo xtask scorecard-local`: Runs a local `OpenSSF` Scorecard container audit over a clean
//!   workspace snapshot and enforces target supply-chain check scores.
//!
//! Design decision (`#450`): `xtask/Cargo.toml` stays strictly zero-dependency (`std`-only) so
//! `.github/workflows/pr-guardrails.yml` compiles cleanly in ~1-2s without a Cargo cache or
//! registry downloads. Shared parsing/filesystem/hashing helpers live in `fs_util`, `json`,
//! `semver`, and `toml_mini`.

mod changelog;
mod fs_util;
mod json;
mod pr_guardrails;
mod release_check;
mod release_macos;
mod rules_parity;
mod scorecard;
mod security_hygiene;
mod semver;
mod site_browser;
mod site_check;
mod sumex_inputs;
mod toml_mini;

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs as unix_fs;
#[cfg(windows)]
use std::os::windows::fs as windows_fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const MAX_AGENTS_MD_BYTES: usize = 24_000;

#[derive(Debug, Clone)]
struct SubagentSpec {
    name: String,
    description: String,
    claude_tools: String,
    copilot_tools: String,
    body: String,
}

fn workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR")
        .map_err(|err| format!("CARGO_MANIFEST_DIR not set: {err}"))?;
    Path::new(&manifest_dir)
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "failed to resolve workspace root from xtask".to_string())
}

fn parse_frontmatter(raw: &str, origin: &Path) -> Result<(Vec<(String, String)>, String), String> {
    let normalized = raw.replace("\r\n", "\n");
    let rest = normalized.strip_prefix("---\n").ok_or_else(|| {
        format!(
            "{}: missing YAML frontmatter opening `---`",
            origin.display()
        )
    })?;
    let (fm_block, body) = rest.split_once("\n---\n").ok_or_else(|| {
        format!(
            "{}: missing YAML frontmatter closing `---`",
            origin.display()
        )
    })?;

    let mut pairs = Vec::new();
    for line in fm_block.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((key, val)) = trimmed.split_once(':') {
            let clean_val = rules_parity::parse_yaml_scalar(val, origin, 0)?;
            pairs.push((key.trim().to_string(), clean_val));
        }
    }
    Ok((pairs, body.trim_start_matches('\n').to_string()))
}

fn get_field<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn parse_tools_list(raw: &str, field: &str, origin: &Path) -> Result<Vec<String>, String> {
    let inner = raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| {
            format!(
                "{}: `{field}` must be a bracketed list (e.g. `{field}: [Read, Grep, Glob, Bash]`)",
                origin.display()
            )
        })?;
    let items: Vec<String> = inner
        .split(',')
        .map(|item| item.trim().trim_matches(['"', '\'']).to_string())
        .filter(|item| !item.is_empty())
        .collect();
    if items.is_empty() {
        return Err(format!(
            "{}: `{field}` list cannot be empty",
            origin.display()
        ));
    }
    Ok(items)
}

fn is_readonly_subagent(
    name: &str,
    description: &str,
    body: &str,
    pairs: &[(String, String)],
) -> bool {
    name == "adversarial-reviewer"
        || description.to_ascii_lowercase().contains("read-only")
        || body.to_ascii_lowercase().contains("strictly **read-only**")
        || get_field(pairs, "readonly").is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

fn validate_pack_subagents(dir: &Path) -> Result<Vec<String>, String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed to read {}: {err}", dir.display()))?;

    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("md") {
            files.push(path);
        }
    }
    files.sort();

    if files.is_empty() {
        return Err(format!("no pack subagent specs found in {}", dir.display()));
    }

    let mut names = Vec::with_capacity(files.len());
    for path in &files {
        let raw = fs::read_to_string(path)
            .map_err(|err| format!("failed reading {}: {err}", path.display()))?;
        let (pairs, _body) = parse_frontmatter(&raw, path)?;
        let _name = get_field(&pairs, "name")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{}: missing `name` in frontmatter", path.display()))?;
        let _description = get_field(&pairs, "description")
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{}: missing `description` in frontmatter", path.display()))?;
        let license = get_field(&pairs, "license")
            .ok_or_else(|| format!("{}: missing `license` in frontmatter", path.display()))?;
        if license != "Apache-2.0" {
            return Err(format!(
                "{}: expected `license: Apache-2.0`, got `{license}`",
                path.display()
            ));
        }
        if get_field(&pairs, "claude_tools").is_some()
            || get_field(&pairs, "copilot_tools").is_some()
        {
            return Err(format!(
                "{}: distributable pack subagents must use `tools:` and must not define internal `claude_tools` / `copilot_tools` keys",
                path.display()
            ));
        }
        let tools_raw = get_field(&pairs, "tools").ok_or_else(|| {
            format!(
                "{}: missing read-only `tools:` in frontmatter",
                path.display()
            )
        })?;
        for tool in parse_tools_list(tools_raw, "tools", path)? {
            if !matches!(
                tool.as_str(),
                "Read" | "Grep" | "Glob" | "Bash" | "read" | "search" | "shell"
            ) {
                return Err(format!(
                    "{}: non-read-only tool `{tool}` is forbidden in distributable reviewer subagent",
                    path.display()
                ));
            }
        }
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("invalid UTF-8 pack subagent filename: {}", path.display()))?;
        names.push(file_name.to_string());
    }
    Ok(names)
}

fn load_subagents(root: &Path) -> Result<Vec<SubagentSpec>, String> {
    load_subagents_from(&root.join(".agents/subagents"))
}

fn load_subagents_from(dir: &Path) -> Result<Vec<SubagentSpec>, String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed to read {}: {err}", dir.display()))?;

    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("md") {
            files.push(path);
        }
    }
    files.sort();

    if files.is_empty() {
        return Err(format!("no subagent specs found in {}", dir.display()));
    }

    let mut specs = Vec::with_capacity(files.len());
    for path in files {
        let raw = fs::read_to_string(&path)
            .map_err(|err| format!("failed reading {}: {err}", path.display()))?;
        let (pairs, body) = parse_frontmatter(&raw, &path)?;
        let name = get_field(&pairs, "name")
            .ok_or_else(|| format!("{}: missing `name` in frontmatter", path.display()))?
            .to_string();
        let description = get_field(&pairs, "description")
            .ok_or_else(|| format!("{}: missing `description` in frontmatter", path.display()))?
            .to_string();
        let claude_tools = get_field(&pairs, "claude_tools")
            .ok_or_else(|| format!("{}: missing `claude_tools` in frontmatter", path.display()))?
            .to_string();
        let copilot_tools = get_field(&pairs, "copilot_tools")
            .ok_or_else(|| format!("{}: missing `copilot_tools` in frontmatter", path.display()))?
            .to_string();
        let license = get_field(&pairs, "license")
            .ok_or_else(|| format!("{}: missing `license` in frontmatter", path.display()))?;
        if license != "Apache-2.0" {
            return Err(format!(
                "{}: expected `license: Apache-2.0`, got `{license}`",
                path.display()
            ));
        }
        let claude_list = parse_tools_list(&claude_tools, "claude_tools", &path)?;
        let copilot_list = parse_tools_list(&copilot_tools, "copilot_tools", &path)?;
        if is_readonly_subagent(&name, &description, &body, &pairs) {
            for tool in claude_list {
                if !matches!(tool.as_str(), "Read" | "Grep" | "Glob" | "Bash") {
                    return Err(format!(
                        "{}: non-read-only tool `{tool}` in `claude_tools` is forbidden for read-only subagent `{name}`",
                        path.display()
                    ));
                }
            }
            for tool in copilot_list {
                if !matches!(tool.as_str(), "read" | "search" | "shell") {
                    return Err(format!(
                        "{}: non-read-only tool `{tool}` in `copilot_tools` is forbidden for read-only subagent `{name}`",
                        path.display()
                    ));
                }
            }
        }

        specs.push(SubagentSpec {
            name,
            description,
            claude_tools,
            copilot_tools,
            body,
        });
    }
    Ok(specs)
}

fn extract_relative_skill_links(markdown: &str) -> Vec<String> {
    let mut targets = Vec::new();
    let mut in_fence = false;
    for line in markdown.lines() {
        let trimmed_line = line.trim_start();
        if trimmed_line.starts_with("```") || trimmed_line.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let mut rest = line;
        while let Some((_, after_open)) = rest.split_once("](") {
            let Some((target, after_close)) = after_open.split_once(')') else {
                break;
            };
            let path_only = target.trim().split('#').next().unwrap_or("");
            if !path_only.is_empty()
                && !path_only.starts_with("http://")
                && !path_only.starts_with("https://")
                && !path_only.starts_with("mailto:")
                && !path_only.chars().any(char::is_whitespace)
            {
                targets.push(path_only.to_string());
            }
            rest = after_close;
        }
    }
    targets
}

fn validate_skill_relative_links(
    skills_root: &Path,
    skill_dir: &Path,
    skill_md: &Path,
    body: &str,
) -> Result<(), String> {
    let rel_dir = skill_dir.strip_prefix(skills_root).map_err(|err| {
        format!(
            "{}: failed resolving relative dir: {err}",
            skill_md.display()
        )
    })?;
    let base_parts: Vec<String> = rel_dir
        .iter()
        .filter_map(|os| os.to_str())
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .map(ToString::to_string)
        .collect();

    for target in extract_relative_skill_links(body) {
        if target.starts_with('/') {
            return Err(format!(
                "{}: absolute link target `{target}` is not allowed; use a relative link",
                skill_md.display()
            ));
        }
        let mut parts = base_parts.clone();
        for segment in target.split('/') {
            match segment {
                "" | "." => {}
                ".." => {
                    if parts.pop().is_none() {
                        return Err(format!(
                            "{}: relative link `{target}` escapes skills root {}",
                            skill_md.display(),
                            skills_root.display()
                        ));
                    }
                }
                other => parts.push(other.to_string()),
            }
        }
        let mut resolved = skills_root.to_path_buf();
        for part in parts {
            resolved.push(part);
        }
        if !resolved.is_file() {
            return Err(format!(
                "{}: broken relative link `{target}` (expected file at {})",
                skill_md.display(),
                resolved.display()
            ));
        }
    }
    Ok(())
}

fn validate_skills_dir(dir: &Path) -> Result<Vec<String>, String> {
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("failed to read skills directory {}: {err}", dir.display()))?;
    let mut dirs = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path();
        if path.is_dir() {
            dirs.push(path);
        }
    }
    dirs.sort();

    let mut skill_names = Vec::with_capacity(dirs.len());
    for path in dirs {
        let dir_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| format!("invalid UTF-8 skill directory: {}", path.display()))?;
        let skill_md = path.join("SKILL.md");
        let raw = fs::read_to_string(&skill_md)
            .map_err(|err| format!("missing or unreadable {}: {err}", skill_md.display()))?;
        let (pairs, body) = parse_frontmatter(&raw, &skill_md)?;
        let name = get_field(&pairs, "name")
            .ok_or_else(|| format!("{}: missing `name`", skill_md.display()))?;
        if name != dir_name {
            return Err(format!(
                "{}: skill `name` (`{name}`) must match directory (`{dir_name}`)",
                skill_md.display()
            ));
        }
        let desc = get_field(&pairs, "description")
            .ok_or_else(|| format!("{}: missing `description`", skill_md.display()))?;
        if desc.is_empty() || desc.len() > 1024 {
            return Err(format!(
                "{}: `description` must be 1..=1024 chars",
                skill_md.display()
            ));
        }
        let license = get_field(&pairs, "license")
            .ok_or_else(|| format!("{}: missing `license: Apache-2.0`", skill_md.display()))?;
        if license != "Apache-2.0" {
            return Err(format!(
                "{}: expected `license: Apache-2.0`, found `{license}`",
                skill_md.display()
            ));
        }
        validate_skill_relative_links(dir, &path, &skill_md, &body)?;
        skill_names.push(dir_name.to_string());
    }
    Ok(skill_names)
}

fn validate_agents_md_budgets(root: &Path) -> Result<(), String> {
    for rel in ["AGENTS.md", "crates/AGENTS.md", "rules/AGENTS.md"] {
        let p = root.join(rel);
        let content = fs::read_to_string(&p)
            .map_err(|err| format!("missing required rule file {}: {err}", p.display()))?;
        if content.len() > MAX_AGENTS_MD_BYTES {
            return Err(format!(
                "{} exceeds {} byte rule cap ({} bytes)",
                p.display(),
                MAX_AGENTS_MD_BYTES,
                content.len()
            ));
        }
    }
    Ok(())
}

fn ensure_file(
    path: &Path,
    expected: &str,
    check_only: bool,
    drift: &mut Vec<String>,
) -> Result<(), String> {
    let current = fs::read_to_string(path).ok();
    if current.as_deref() == Some(expected) {
        return Ok(());
    }
    if check_only {
        drift.push(format!("out-of-sync file: {}", path.display()));
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed creating dir {}: {err}", parent.display()))?;
    }
    fs::write(path, expected).map_err(|err| format!("failed writing {}: {err}", path.display()))
}

fn ensure_symlink(
    link_path: &Path,
    target: &str,
    check_only: bool,
    drift: &mut Vec<String>,
) -> Result<(), String> {
    if let Ok(existing) = fs::read_link(link_path)
        && existing == Path::new(target)
    {
        return Ok(());
    }
    #[cfg(windows)]
    if fs::read_to_string(link_path).is_ok_and(|s| s.trim() == target) {
        return Ok(());
    }
    if check_only {
        drift.push(format!(
            "out-of-sync symlink: {} -> {target}",
            link_path.display()
        ));
        return Ok(());
    }
    if let Some(parent) = link_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed creating dir {}: {err}", parent.display()))?;
    }
    if link_path.symlink_metadata().is_ok() {
        fs::remove_file(link_path)
            .or_else(|_| fs::remove_dir_all(link_path))
            .map_err(|err| format!("failed removing stale {}: {err}", link_path.display()))?;
    }
    #[cfg(unix)]
    {
        unix_fs::symlink(target, link_path)
            .map_err(|err| format!("failed creating symlink {}: {err}", link_path.display()))
    }
    #[cfg(windows)]
    {
        windows_fs::symlink_dir(target, link_path)
            .map_err(|err| format!("failed creating symlink {}: {err}", link_path.display()))
    }
}

fn prune_orphaned_entries(
    dir: &Path,
    expected_names: &BTreeSet<String>,
    check_only: bool,
    drift: &mut Vec<String>,
) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    let mut entries = Vec::new();
    for entry in
        fs::read_dir(dir).map_err(|err| format!("failed reading {}: {err}", dir.display()))?
    {
        let entry = entry.map_err(|err| err.to_string())?;
        entries.push((entry.file_name(), entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (file_name, path) in entries {
        let is_expected = file_name
            .to_str()
            .is_some_and(|name| expected_names.contains(name));
        if is_expected {
            continue;
        }
        if check_only {
            drift.push(format!("orphaned generated entry: {}", path.display()));
            continue;
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| format!("failed inspecting stale {}: {err}", path.display()))?;
        if meta.file_type().is_dir() {
            fs::remove_dir_all(&path)
                .map_err(|err| format!("failed removing stale dir {}: {err}", path.display()))?;
        } else {
            fs::remove_file(&path)
                .map_err(|err| format!("failed removing stale file {}: {err}", path.display()))?;
        }
    }
    Ok(())
}

fn sync_subagent_projections(
    root: &Path,
    subagents: &[SubagentSpec],
    check_only: bool,
    drift: &mut Vec<String>,
) -> Result<(), String> {
    let mut expected_md = BTreeSet::new();
    let mut expected_copilot = BTreeSet::new();
    for spec in subagents {
        expected_md.insert(format!("{}.md", spec.name));
        expected_copilot.insert(format!("{}.agent.md", spec.name));

        let claude_agent = format!(
            "---\nname: {}\ndescription: \"{}\"\ntools: {}\n---\n\n<!-- Generated by `cargo xtask sync-agents` from `.agents/subagents/{}.md` -->\n\n{}",
            spec.name, spec.description, spec.claude_tools, spec.name, spec.body
        );
        ensure_file(
            &root.join(format!(".claude/agents/{}.md", spec.name)),
            &claude_agent,
            check_only,
            drift,
        )?;

        let cursor_agent = format!(
            "---\nname: {}\ndescription: \"{}\"\n---\n\n<!-- Generated by `cargo xtask sync-agents` from `.agents/subagents/{}.md` -->\n\n{}",
            spec.name, spec.description, spec.name, spec.body
        );
        ensure_file(
            &root.join(format!(".cursor/agents/{}.md", spec.name)),
            &cursor_agent,
            check_only,
            drift,
        )?;

        let copilot_agent = format!(
            "---\nname: {}\ndescription: \"{}\"\ntools: {}\n---\n\n<!-- Generated by `cargo xtask sync-agents` from `.agents/subagents/{}.md` -->\n\n{}",
            spec.name, spec.description, spec.copilot_tools, spec.name, spec.body
        );
        ensure_file(
            &root.join(format!(".github/agents/{}.agent.md", spec.name)),
            &copilot_agent,
            check_only,
            drift,
        )?;
    }

    prune_orphaned_entries(
        &root.join(".claude/agents"),
        &expected_md,
        check_only,
        drift,
    )?;
    prune_orphaned_entries(
        &root.join(".cursor/agents"),
        &expected_md,
        check_only,
        drift,
    )?;
    prune_orphaned_entries(
        &root.join(".github/agents"),
        &expected_copilot,
        check_only,
        drift,
    )?;
    Ok(())
}

fn sync_agents(root: &Path, check_only: bool) -> Result<(), String> {
    validate_agents_md_budgets(root)?;
    let internal_skills = validate_skills_dir(&root.join(".agents/skills"))?;
    let pack_skills = validate_skills_dir(&root.join("integrations/agent-pack/skills"))?;
    let pack_subagents = validate_pack_subagents(&root.join("integrations/agent-pack/subagents"))?;
    let subagents = load_subagents(root)?;

    let mut drift = Vec::new();

    let claude_md = "<!-- SPDX-License-Identifier: Apache-2.0 -->\n\
        <!-- Generated by `cargo xtask sync-agents` — edit `AGENTS.md` instead. -->\n\n\
        @AGENTS.md\n";
    ensure_file(&root.join("CLAUDE.md"), claude_md, check_only, &mut drift)?;
    ensure_symlink(
        &root.join(".claude/skills"),
        "../.agents/skills",
        check_only,
        &mut drift,
    )?;

    let skills_json = "{\n  \"entries\": [\n    { \"path\": \".agents/skills\" },\n    { \"path\": \"integrations/agent-pack/skills\" }\n  ]\n}\n";
    ensure_file(
        &root.join(".agents/skills.json"),
        skills_json,
        check_only,
        &mut drift,
    )?;

    let mcp_json = "{\n  \"mcpServers\": {\n    \"uirapia\": {\n      \"command\": \"cargo\",\n      \"args\": [\"run\", \"--quiet\", \"-p\", \"uirapia\", \"--\", \"mcp\"]\n    }\n  }\n}\n";
    for mcp_rel in [".agents/mcp_config.json", ".mcp.json", ".cursor/mcp.json"] {
        ensure_file(&root.join(mcp_rel), mcp_json, check_only, &mut drift)?;
    }
    let vscode_mcp_json = "{\n  \"servers\": {\n    \"uirapia\": {\n      \"type\": \"stdio\",\n      \"command\": \"cargo\",\n      \"args\": [\"run\", \"--quiet\", \"-p\", \"uirapia\", \"--\", \"mcp\"]\n    }\n  }\n}\n";
    ensure_file(
        &root.join(".vscode/mcp.json"),
        vscode_mcp_json,
        check_only,
        &mut drift,
    )?;

    let crates_rules = fs::read_to_string(root.join("crates/AGENTS.md"))
        .map_err(|err| format!("failed reading crates/AGENTS.md: {err}"))?;
    let cursor_rust_mdc = format!(
        "---\ndescription: \"Defensive Rust 2024 engineering rules for Uirapia crates\"\nglobs: \"crates/**/*.rs\"\nalwaysApply: false\n---\n\n{crates_rules}"
    );
    ensure_file(
        &root.join(".cursor/rules/rust-crates.mdc"),
        &cursor_rust_mdc,
        check_only,
        &mut drift,
    )?;

    let sec_rules = fs::read_to_string(root.join("rules/AGENTS.md"))
        .map_err(|err| format!("failed reading rules/AGENTS.md: {err}"))?;
    let cursor_rules_mdc = format!(
        "---\ndescription: \"Uirapia detection rule authoring and precision standards\"\nglobs: \"rules/**/*\"\nalwaysApply: false\n---\n\n{sec_rules}"
    );
    ensure_file(
        &root.join(".cursor/rules/detection-rules.mdc"),
        &cursor_rules_mdc,
        check_only,
        &mut drift,
    )?;

    let root_agents_md = fs::read_to_string(root.join("AGENTS.md"))
        .map_err(|err| format!("failed reading AGENTS.md: {err}"))?;
    let copilot_instructions = format!(
        "<!-- Generated by `cargo xtask sync-agents` from `AGENTS.md` — do not edit manually. -->\n\n{root_agents_md}"
    );
    ensure_file(
        &root.join(".github/copilot-instructions.md"),
        &copilot_instructions,
        check_only,
        &mut drift,
    )?;

    sync_subagent_projections(root, &subagents, check_only, &mut drift)?;
    sync_cli_embedded_skills(root, &pack_skills, &pack_subagents, check_only, &mut drift)?;
    validate_init_cmd_parity(
        &root.join("crates/uirapia-cli/src/init_cmd.rs"),
        &pack_skills,
        &pack_subagents,
    )?;

    if !drift.is_empty() {
        return Err(format!(
            "agent adapter drift detected ({} item(s)):\n  - {}\nRun `cargo xtask sync-agents` to update.",
            drift.len(),
            drift.join("\n  - ")
        ));
    }

    let mode = if check_only {
        "verified"
    } else {
        "synchronized"
    };
    let _ = writeln!(
        io::stdout(),
        "xtask: {mode} {} subagents, {} internal skills, {} distributable AppSec skills, and {} distributable subagent(s).",
        subagents.len(),
        internal_skills.len(),
        pack_skills.len(),
        pack_subagents.len()
    );
    Ok(())
}

fn format_set_diff(expected: &BTreeSet<String>, actual: &BTreeSet<String>) -> String {
    let missing: Vec<&str> = expected.difference(actual).map(String::as_str).collect();
    let extra: Vec<&str> = actual.difference(expected).map(String::as_str).collect();
    let mut parts = Vec::new();
    if !missing.is_empty() {
        parts.push(format!("missing: [{}]", missing.join(", ")));
    }
    if !extra.is_empty() {
        parts.push(format!("extra: [{}]", extra.join(", ")));
    }
    parts.join("; ")
}

fn validate_init_cmd_parity(
    init_cmd_path: &Path,
    pack_skills: &[String],
    pack_subagents: &[String],
) -> Result<(), String> {
    let content = fs::read_to_string(init_cmd_path)
        .map_err(|err| format!("failed reading {}: {err}", init_cmd_path.display()))?;
    let mut embedded_skills = BTreeSet::new();
    let mut embedded_subagents = BTreeSet::new();
    let needle = "include_str!(\"../assets/agent-pack/";
    let mut rest = content.as_str();
    while let Some((_, after)) = rest.split_once(needle) {
        let Some((rel, tail)) = after.split_once("\")") else {
            return Err(format!(
                "{}: unterminated `include_str!` literal referencing agent-pack assets",
                init_cmd_path.display()
            ));
        };
        if let Some(subagent) = rel.strip_prefix("subagents/") {
            embedded_subagents.insert(subagent.to_string());
        } else if let Some(skill) = rel.strip_suffix("/SKILL.md") {
            embedded_skills.insert(skill.to_string());
        } else {
            return Err(format!(
                "{}: unexpected embedded agent-pack asset path `{rel}`",
                init_cmd_path.display()
            ));
        }
        rest = tail;
    }

    let expected_skills: BTreeSet<String> = pack_skills.iter().cloned().collect();
    if embedded_skills != expected_skills {
        return Err(format!(
            "{}: embedded skills out of sync with integrations/agent-pack/skills ({})",
            init_cmd_path.display(),
            format_set_diff(&expected_skills, &embedded_skills)
        ));
    }

    let expected_subagents: BTreeSet<String> = pack_subagents.iter().cloned().collect();
    if embedded_subagents != expected_subagents {
        return Err(format!(
            "{}: embedded subagents out of sync with integrations/agent-pack/subagents ({})",
            init_cmd_path.display(),
            format_set_diff(&expected_subagents, &embedded_subagents)
        ));
    }
    Ok(())
}

fn sync_cli_embedded_skills(
    root: &Path,
    pack_skills: &[String],
    pack_subagents: &[String],
    check_only: bool,
    drift: &mut Vec<String>,
) -> Result<(), String> {
    let assets_root = root.join("crates/uirapia-cli/assets/agent-pack");
    let mut expected_root_entries = BTreeSet::new();
    expected_root_entries.insert("subagents".to_string());
    let expected_skill_files = BTreeSet::from(["SKILL.md".to_string()]);

    for skill in pack_skills {
        expected_root_entries.insert(skill.clone());
        let src = root
            .join("integrations/agent-pack/skills")
            .join(skill)
            .join("SKILL.md");
        let body = fs::read_to_string(&src)
            .map_err(|err| format!("failed reading {}: {err}", src.display()))?;
        let dest_dir = assets_root.join(skill);
        ensure_file(&dest_dir.join("SKILL.md"), &body, check_only, drift)?;
        prune_orphaned_entries(&dest_dir, &expected_skill_files, check_only, drift)?;
    }

    let mut expected_subagents = BTreeSet::new();
    let subagents_dest_dir = assets_root.join("subagents");
    for subagent in pack_subagents {
        expected_subagents.insert(subagent.clone());
        let src = root
            .join("integrations/agent-pack/subagents")
            .join(subagent);
        let body = fs::read_to_string(&src)
            .map_err(|err| format!("failed reading {}: {err}", src.display()))?;
        ensure_file(&subagents_dest_dir.join(subagent), &body, check_only, drift)?;
    }

    prune_orphaned_entries(&assets_root, &expected_root_entries, check_only, drift)?;
    prune_orphaned_entries(&subagents_dest_dir, &expected_subagents, check_only, drift)?;
    Ok(())
}

fn should_check_spdx(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
        n == "Cargo.toml"
            || Path::new(n)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("rs") || ext.eq_ignore_ascii_case("ts"))
    })
}

fn check_spdx_headers(root: &Path) -> Result<(), String> {
    let sumex_pipeline = root.join(".sumex/pipeline.ts");
    if !sumex_pipeline.is_file() {
        return Err(format!(
            "missing required Sumex pipeline definition {}",
            sumex_pipeline.display()
        ));
    }

    let mut missing = Vec::new();
    let root_cargo = root.join("Cargo.toml");
    if !root_cargo.is_file() {
        return Err(format!("missing required {}", root_cargo.display()));
    }
    let root_cargo_text = fs::read_to_string(&root_cargo)
        .map_err(|err| format!("failed reading {}: {err}", root_cargo.display()))?;
    let root_head: String = root_cargo_text
        .lines()
        .take(5)
        .collect::<Vec<_>>()
        .join("\n");
    if !root_head.contains("SPDX-License-Identifier: Apache-2.0") {
        missing.push(root_cargo.display().to_string());
    }

    let mut stack = vec![
        root.join("crates"),
        root.join("xtask"),
        root.join(".sumex"),
        root.join("fuzz"),
    ];
    while let Some(dir) = stack.pop() {
        if !dir.exists() {
            continue;
        }
        let entries =
            fs::read_dir(&dir).map_err(|err| format!("failed reading {}: {err}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|err| err.to_string())?;
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().and_then(|n| n.to_str()) == Some("target") {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if should_check_spdx(&path) {
                let text = fs::read_to_string(&path)
                    .map_err(|err| format!("failed reading {}: {err}", path.display()))?;
                let first_lines: String = text.lines().take(5).collect::<Vec<_>>().join("\n");
                if !first_lines.contains("SPDX-License-Identifier: Apache-2.0") {
                    missing.push(path.display().to_string());
                }
            }
        }
    }
    if !missing.is_empty() {
        missing.sort();
        return Err(format!(
            "missing `SPDX-License-Identifier: Apache-2.0` header in:\n  - {}",
            missing.join("\n  - ")
        ));
    }
    Ok(())
}

fn run_cmd(root: &Path, program: &str, args: &[&str]) -> Result<(), String> {
    let _ = writeln!(
        io::stdout(),
        "xtask: running `{program} {}`",
        args.join(" ")
    );
    let status = Command::new(program)
        .args(args)
        .current_dir(root)
        .status()
        .map_err(|err| format!("failed to spawn `{program}`: {err}"))?;
    if !status.success() {
        return Err(format!(
            "command `{program} {}` failed with {status}",
            args.join(" ")
        ));
    }
    Ok(())
}

fn verify(root: &Path) -> Result<(), String> {
    sync_agents(root, true)?;
    check_spdx_headers(root)?;
    sumex_inputs::check_sumex_pipeline_inputs(root)?;
    release_check::check_fast_repo_parity(root)?;
    security_hygiene::check_all(root)?;
    run_cmd(root, "cargo", &["fmt", "--all", "--", "--check"])?;
    run_cmd(
        root,
        "cargo",
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
    )?;
    run_cmd(
        root,
        "cargo",
        &[
            "clippy",
            "--manifest-path",
            "fuzz/Cargo.toml",
            "--bins",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
    )?;
    run_cmd(root, "cargo", &["test", "--workspace"])?;

    if Command::new("cargo")
        .args(["deny", "--version"])
        .output()
        .is_ok_and(|o| o.status.success())
    {
        run_cmd(root, "cargo", &["deny", "check"])?;
    } else {
        let _ = writeln!(
            io::stdout(),
            "xtask: note: `cargo-deny` not installed locally; CI runs `cargo deny check` against deny.toml."
        );
    }
    let _ = writeln!(io::stdout(), "xtask: all verification gates PASSED.");
    Ok(())
}

pub(crate) fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst)
        .map_err(|err| format!("failed creating directory {}: {err}", dst.display()))?;
    let entries =
        fs::read_dir(src).map_err(|err| format!("failed reading {}: {err}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir_recursive(&path, &target)?;
        } else {
            fs::copy(&path, &target).map_err(|err| {
                format!(
                    "failed copying {} to {}: {err}",
                    path.display(),
                    target.display()
                )
            })?;
        }
    }
    Ok(())
}

fn fnv1a_hex(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let digest = format!("{hash:016x}");
    digest.get(..12).unwrap_or(&digest).to_string()
}

fn hash_asset_file(path: &Path) -> Result<String, String> {
    let bytes =
        fs::read(path).map_err(|err| format!("failed reading {}: {err}", path.display()))?;
    Ok(fnv1a_hex(&bytes))
}

fn stamp_html_file(path: &Path, replacements: &[(&str, &str)]) -> Result<(), String> {
    let original = fs::read_to_string(path)
        .map_err(|err| format!("failed reading {}: {err}", path.display()))?;
    let mut updated = original.clone();
    for &(from, to) in replacements {
        if updated.contains(from) {
            updated = updated.replace(from, to);
        }
    }
    if updated != original {
        fs::write(path, updated)
            .map_err(|err| format!("failed writing {}: {err}", path.display()))?;
    }
    Ok(())
}

fn stamp_html_asset_hashes(dir: &Path, replacements: &[(&str, &str)]) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("failed reading directory {}: {err}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path();
        if path.is_dir() {
            stamp_html_asset_hashes(&path, replacements)?;
        } else if path.extension().is_some_and(|ext| ext == "html") {
            stamp_html_file(&path, replacements)?;
        }
    }
    Ok(())
}

fn find_opening_body_tag_end(html: &str) -> Option<usize> {
    let bytes = html.as_bytes();
    let needle = b"<body";
    let end_limit = bytes.len().checked_sub(needle.len())?;
    let mut pos = 0usize;
    while pos <= end_limit {
        let candidate = bytes.get(pos..pos + needle.len())?;
        if candidate.eq_ignore_ascii_case(needle)
            && bytes
                .get(pos + needle.len())
                .is_some_and(|&next| next == b'>' || next.is_ascii_whitespace())
            && let Some(rel_close) = bytes
                .get(pos + needle.len()..)
                .and_then(|tail| tail.iter().position(|&ch| ch == b'>'))
        {
            return Some(pos + needle.len() + rel_close + 1);
        }
        pos += 1;
    }
    None
}

fn postprocess_mdbook_html(html: &str, rel_to_site_root: &str, is_toc: bool) -> String {
    const EDIT_BAD: &str = "https://github.com/fike/uirapia/edit/main/site/mdbook/../../docs/";
    const EDIT_GOOD: &str = "https://github.com/fike/uirapia/edit/main/docs/";
    const REDUNDANT_THEME_IDS: &[&str] = &[
        "id=\"mdbook-theme-rust\"",
        "id=\"mdbook-theme-navy\"",
        "id=\"mdbook-theme-ayu\"",
        "id=\"rust\"",
        "id=\"navy\"",
        "id=\"ayu\"",
    ];

    let normalized = html.replace(EDIT_BAD, EDIT_GOOD);
    let mut lines_out = Vec::new();
    let mut in_menu_title = false;
    for line in normalized.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("<li") && REDUNDANT_THEME_IDS.iter().any(|pat| line.contains(pat)) {
            continue;
        }
        if trimmed.starts_with("<link rel=\"stylesheet\"")
            && (trimmed.contains("\"fonts/fonts") || trimmed.contains("/fonts/fonts"))
        {
            continue;
        }
        if !is_toc && trimmed.starts_with("<link rel=\"shortcut icon\"") {
            continue;
        }
        let mut updated = line.to_string();
        if updated.contains("<h1 class=\"menu-title\">") {
            updated = updated.replace("<h1 class=\"menu-title\">", "<div class=\"menu-title\">");
            if updated.contains("</h1>") {
                updated = updated.replacen("</h1>", "</div>", 1);
            } else {
                in_menu_title = true;
            }
        } else if in_menu_title && updated.contains("</h1>") {
            updated = updated.replacen("</h1>", "</div>", 1);
            in_menu_title = false;
        }
        if !is_toc && updated.contains("<main>") {
            updated = updated.replace("<main>", "<main id=\"main-content\" tabindex=\"-1\">");
        }
        lines_out.push(updated);
    }
    let mut out = lines_out.join("\n");
    if normalized.ends_with('\n') {
        out.push('\n');
    }
    if !is_toc {
        if !out.contains("class=\"uirapia-skip-link\"")
            && let Some(insert_at) = find_opening_body_tag_end(&out)
        {
            out.insert_str(
                insert_at,
                "\n    <a class=\"uirapia-skip-link\" href=\"#main-content\">Skip to main content</a>",
            );
        }
        if !out.contains("class=\"uirapia-home-link\"")
            && let Some(pos) = out.find("<div class=\"right-buttons\">")
        {
            let insert_at = pos + "<div class=\"right-buttons\">".len();
            let home_html = format!(
                "\n                        <a class=\"uirapia-home-link\" href=\"{rel_to_site_root}\" aria-label=\"Uirapia Home\"><span aria-hidden=\"true\">&#8592;</span> <span class=\"uirapia-home-full\">Uirapia</span> <span>Home</span></a>"
            );
            out.insert_str(insert_at, &home_html);
        }
    }
    out
}

fn postprocess_mdbook_dir(docs_root: &Path, dir: &Path) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("failed reading directory {}: {err}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path();
        if path.is_dir() {
            if path == docs_root.join("fonts") {
                fs::remove_dir_all(&path)
                    .map_err(|err| format!("failed removing {}: {err}", path.display()))?;
                continue;
            }
            postprocess_mdbook_dir(docs_root, &path)?;
        } else if path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            n.starts_with("favicon")
                && Path::new(n)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("png"))
        }) {
            fs::remove_file(&path)
                .map_err(|err| format!("failed removing {}: {err}", path.display()))?;
        } else if path.extension().is_some_and(|ext| ext == "html") {
            let rel = path
                .strip_prefix(docs_root)
                .map_err(|err| err.to_string())?;
            let depth = rel.components().count().saturating_sub(1);
            let rel_to_site_root = "../".repeat(depth + 1);
            let is_toc = rel
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "toc.html");
            let raw = fs::read_to_string(&path)
                .map_err(|err| format!("failed reading {}: {err}", path.display()))?;
            let updated = postprocess_mdbook_html(&raw, &rel_to_site_root, is_toc);
            if updated != raw {
                fs::write(&path, updated)
                    .map_err(|err| format!("failed writing {}: {err}", path.display()))?;
            }
        }
    }
    Ok(())
}

const PROTECTED_SITE_DIRS: &[&str] = &[
    ".git",
    ".github",
    ".agents",
    ".claude",
    ".cursor",
    ".vscode",
    ".sumex",
    "crates",
    "docs",
    "site",
    "rules",
    "testdata",
    "xtask",
    "fuzz",
    "integrations",
    "changelog.d",
    "presentations",
];

fn resolve_confined_site_out_dir(root: &Path, raw: &Path) -> Result<PathBuf, String> {
    if raw.as_os_str().is_empty() {
        return Err("`build-site --out` path cannot be empty".to_string());
    }
    for comp in raw.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(format!(
                "`build-site --out` `{}` must not contain `..` traversal",
                raw.display()
            ));
        }
    }
    let resolved = if raw.is_absolute() {
        if !raw.starts_with(root) {
            return Err(format!(
                "`build-site --out` `{}` must remain inside workspace root `{}`",
                raw.display(),
                root.display()
            ));
        }
        raw.to_path_buf()
    } else {
        root.join(raw)
    };
    let rel = resolved
        .strip_prefix(root)
        .map_err(|_| "failed stripping workspace root from `build-site --out`".to_string())?;
    let mut normalized = Vec::new();
    let mut cursor = root.to_path_buf();
    for comp in rel.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(seg) => {
                normalized.push(seg.to_os_string());
                cursor.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&cursor)
                    && meta.file_type().is_symlink()
                {
                    return Err(format!(
                        "`build-site --out` component `{}` is a symlink (forbidden)",
                        cursor.display()
                    ));
                }
            }
            _ => {
                return Err(format!(
                    "`build-site --out` `{}` contains unsupported path component",
                    raw.display()
                ));
            }
        }
    }
    let Some(first) = normalized.first() else {
        return Err("`build-site --out` cannot target the workspace root".to_string());
    };
    if let Some(first_str) = first.to_str()
        && PROTECTED_SITE_DIRS.contains(&first_str)
    {
        return Err(format!(
            "`build-site --out` cannot target protected repository directory `{first_str}`"
        ));
    }
    let mut final_path = root.to_path_buf();
    for seg in normalized {
        final_path.push(seg);
    }
    Ok(final_path)
}

fn ensure_required_site_files(out_dir: &Path, docs_out: &Path) -> Result<(), String> {
    for required in [
        out_dir.join("index.html"),
        docs_out.join("index.html"),
        out_dir.join(".well-known/security.txt"),
    ] {
        if !required.is_file() {
            return Err(format!(
                "site build incomplete: missing {}",
                required.display()
            ));
        }
    }
    Ok(())
}

fn build_site(
    root: &Path,
    out_dir: &Path,
    browser_mode: site_browser::BrowserCheckMode,
) -> Result<(), String> {
    let out_dir = resolve_confined_site_out_dir(root, out_dir)?;
    let out_dir = out_dir.as_path();
    let site_dir = root.join("site");
    let mdbook_dir = site_dir.join("mdbook");
    if !mdbook_dir.join("book.toml").is_file() {
        return Err(format!(
            "missing mdBook configuration at {}",
            mdbook_dir.join("book.toml").display()
        ));
    }

    if out_dir.exists() {
        fs::remove_dir_all(out_dir)
            .map_err(|err| format!("failed cleaning {}: {err}", out_dir.display()))?;
    }
    fs::create_dir_all(out_dir)
        .map_err(|err| format!("failed creating {}: {err}", out_dir.display()))?;

    for file_name in [".nojekyll", "index.html", "404.html"] {
        let src = site_dir.join(file_name);
        let dst = out_dir.join(file_name);
        fs::copy(&src, &dst).map_err(|err| {
            format!(
                "failed copying {} to {}: {err}",
                src.display(),
                dst.display()
            )
        })?;
    }

    for dir_name in ["styles", "scripts", "assets", ".well-known"] {
        let src = site_dir.join(dir_name);
        if src.is_dir() {
            copy_dir_recursive(&src, &out_dir.join(dir_name))?;
        }
    }

    let main_css_hash = hash_asset_file(&site_dir.join("styles/main.css"))?;
    let main_js_hash = hash_asset_file(&site_dir.join("scripts/main.js"))?;
    let main_css_stamped = format!("./styles/main.css?v={main_css_hash}\"");
    let main_js_stamped = format!("./scripts/main.js?v={main_js_hash}\"");
    let root_css_stamped = format!("/uirapia/styles/main.css?v={main_css_hash}\"");
    let root_js_stamped = format!("/uirapia/scripts/main.js?v={main_js_hash}\"");
    for file_name in ["index.html", "404.html"] {
        stamp_html_file(
            &out_dir.join(file_name),
            &[
                ("./styles/main.css\"", &main_css_stamped),
                ("./scripts/main.js\"", &main_js_stamped),
                ("/uirapia/styles/main.css\"", &root_css_stamped),
                ("/uirapia/scripts/main.js\"", &root_js_stamped),
            ],
        )?;
    }

    let docs_out = out_dir.join("docs");
    let mdbook_arg = mdbook_dir
        .to_str()
        .ok_or_else(|| "non-UTF-8 path for site/mdbook".to_string())?;
    let docs_out_arg = docs_out
        .to_str()
        .ok_or_else(|| "non-UTF-8 output path for docs".to_string())?;

    if !Command::new("mdbook")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return Err(
            "`mdbook` binary not found on PATH; install mdbook (v0.4.40+) to build /docs/"
                .to_string(),
        );
    }

    run_cmd(root, "mdbook", &["build", mdbook_arg, "-d", docs_out_arg])?;
    postprocess_mdbook_dir(&docs_out, &docs_out)?;

    let book_css_hash = hash_asset_file(&mdbook_dir.join("theme/uirapia-book.css"))?;
    let book_js_hash = hash_asset_file(&mdbook_dir.join("theme/uirapia-book.js"))?;
    let book_css_stamped = format!("theme/uirapia-book.css?v={book_css_hash}\"");
    let book_js_stamped = format!("theme/uirapia-book.js?v={book_js_hash}\"");
    stamp_html_asset_hashes(
        &docs_out,
        &[
            ("theme/uirapia-book.css\"", &book_css_stamped),
            ("theme/uirapia-book.js\"", &book_js_stamped),
        ],
    )?;

    ensure_required_site_files(out_dir, &docs_out)?;
    let summary = site_check::validate_built_site(root, out_dir)?;
    site_browser::run_browser_smoke(out_dir, browser_mode)?;

    let _ = writeln!(
        io::stdout(),
        "xtask: built and validated static site into {} ({} HTML pages, {} internal refs, {} SVG files)",
        out_dir.display(),
        summary.html_files,
        summary.internal_refs,
        summary.svg_files
    );
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BuildSiteOptions {
    out_dir: PathBuf,
    browser_mode: site_browser::BrowserCheckMode,
}

fn parse_build_site_args(root: &Path, args: &[String]) -> Result<BuildSiteOptions, String> {
    let mut raw_out = Path::new(".site-dist");
    let mut browser_mode = site_browser::BrowserCheckMode::Skip;
    let rest = args.get(1..).unwrap_or(&[]);
    let mut idx = 0usize;
    while let Some(arg) = rest.get(idx) {
        match arg.as_str() {
            "--out" => {
                let Some(val) = rest.get(idx + 1) else {
                    return Err("missing directory value after `--out`".to_string());
                };
                raw_out = Path::new(val);
                idx += 2;
            }
            "--browser" => {
                if browser_mode == site_browser::BrowserCheckMode::Skip {
                    browser_mode = site_browser::BrowserCheckMode::Optional;
                }
                idx += 1;
            }
            "--require-browser" => {
                browser_mode = site_browser::BrowserCheckMode::Required;
                idx += 1;
            }
            other => return Err(format!("unknown argument for `build-site`: {other}")),
        }
    }
    let out_dir = resolve_confined_site_out_dir(root, raw_out)?;
    Ok(BuildSiteOptions {
        out_dir,
        browser_mode,
    })
}

fn parse_sync_agents_args(rest: &[String]) -> Result<bool, String> {
    match rest {
        [] => Ok(false),
        [flag] if flag == "--check" => Ok(true),
        [other, ..] => Err(format!(
            "unknown argument for `sync-agents`: `{other}` (usage: cargo xtask sync-agents [--check])"
        )),
    }
}

fn ensure_no_extra_args(cmd: &str, rest: &[String]) -> Result<(), String> {
    if let Some(extra) = rest.first() {
        return Err(format!("unexpected argument `{extra}` for `{cmd}`"));
    }
    Ok(())
}

fn main() -> ExitCode {
    let result = (|| -> Result<(), String> {
        let root = workspace_root()?;
        let args: Vec<String> = env::args().skip(1).collect();
        let rest = args.get(1..).unwrap_or(&[]);
        match args.first().map(String::as_str) {
            Some("sync-agents") => {
                let check_only = parse_sync_agents_args(rest)?;
                sync_agents(&root, check_only)
            }
            Some("changelog") => changelog::run(&root, &args),
            Some("check-docs") => {
                ensure_no_extra_args("check-docs", rest)?;
                release_check::check_fast_repo_parity(&root)
            }
            Some("verify") => {
                ensure_no_extra_args("verify", rest)?;
                verify(&root)
            }
            Some("release-check") => release_check::run(&root, &args),
            Some("check-binary-size") => release_check::run_check_binary_size(&root, &args),
            Some("check-msrv") => release_check::run_check_msrv(&root, &args),
            Some("check-tag") => release_check::run_check_tag(&root, &args),
            Some("release-macos") => release_macos::run(&root, &args),
            Some("build-site") => {
                let opts = parse_build_site_args(&root, &args)?;
                build_site(&root, &opts.out_dir, opts.browser_mode)
            }
            Some("pr-guardrails") => pr_guardrails::run(&args),
            Some("scorecard-local") => {
                ensure_no_extra_args("scorecard-local", rest)?;
                scorecard::run(&root)
            }
            _ => Err(
                "usage: cargo xtask <sync-agents [--check] | changelog [--check | --version X.Y.Z [--date YYYY-MM-DD] [--dry-run]] | check-docs | verify | release-check [--tag vX.Y.Z] | check-binary-size <--build | <PATH> [...]> | check-msrv [--require] | check-tag <TAG> [--match-workspace] | release-macos [OPTIONS] | build-site [--out <dir>] [--browser | --require-browser] | pr-guardrails --files-json <path> --body-file <path> | scorecard-local>"
                    .to_string(),
            ),
        }
    })();

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "xtask error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_AGENTS_MD_BYTES, check_spdx_headers, copy_dir_recursive, ensure_no_extra_args,
        hash_asset_file, load_subagents_from, parse_build_site_args, parse_frontmatter,
        parse_sync_agents_args, parse_tools_list, postprocess_mdbook_dir, postprocess_mdbook_html,
        prune_orphaned_entries, stamp_html_asset_hashes, stamp_html_file, sync_agents,
        validate_agents_md_budgets, validate_init_cmd_parity, validate_pack_subagents,
        validate_skills_dir,
    };
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir(prefix: &str) -> Result<PathBuf, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    #[test]
    fn validate_pack_subagents_enforces_readonly_tools_and_forbids_internal_keys()
    -> Result<(), String> {
        let dir = temp_dir("uirapia-xtask-pack")?;
        let _cleanup = Cleanup(dir.clone());
        let file = dir.join("reviewer.md");

        fs::write(
            &file,
            "---\nname: r\ndescription: \"d\"\nlicense: Apache-2.0\ntools: [Read, Grep, Glob, Bash]\n---\n\nBody\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_pack_subagents(&dir)?,
            vec!["reviewer.md".to_string()]
        );

        fs::write(
            &file,
            "---\nname: r\ndescription: \"d\"\nlicense: Apache-2.0\nclaude_tools: \"[Read]\"\ntools: [Read]\n---\n\nBody\n",
        )
        .map_err(|e| e.to_string())?;
        assert!(validate_pack_subagents(&dir).is_err());

        fs::write(
            &file,
            "---\nname: r\ndescription: \"d\"\nlicense: Apache-2.0\ntools: [Read, Write]\n---\n\nBody\n",
        )
        .map_err(|e| e.to_string())?;
        assert!(validate_pack_subagents(&dir).is_err());

        fs::write(
            &file,
            "---\nname: r\ndescription: \"d\"\nlicense: Apache-2.0\n---\n\nBody\n",
        )
        .map_err(|e| e.to_string())?;
        assert!(validate_pack_subagents(&dir).is_err());
        Ok(())
    }

    #[test]
    fn prune_orphaned_entries_reports_and_removes_stale_files_and_dirs() -> Result<(), String> {
        let dir = temp_dir("uirapia-xtask-orphans")?;
        let _cleanup = Cleanup(dir.clone());
        fs::write(dir.join("keep.md"), "ok").map_err(|e| e.to_string())?;
        fs::write(dir.join("stale.md"), "old").map_err(|e| e.to_string())?;
        fs::create_dir_all(dir.join("stale-dir")).map_err(|e| e.to_string())?;
        fs::write(dir.join("stale-dir/SKILL.md"), "old").map_err(|e| e.to_string())?;

        let expected = BTreeSet::from(["keep.md".to_string()]);
        let mut drift = Vec::new();
        prune_orphaned_entries(&dir, &expected, true, &mut drift)?;
        assert_eq!(drift.len(), 2);
        assert!(dir.join("stale.md").exists());
        assert!(dir.join("stale-dir").exists());

        drift.clear();
        prune_orphaned_entries(&dir, &expected, false, &mut drift)?;
        assert_eq!(drift, Vec::<String>::new());
        assert!(dir.join("keep.md").exists());
        assert!(!dir.join("stale.md").exists());
        assert!(!dir.join("stale-dir").exists());
        Ok(())
    }

    #[test]
    fn validate_init_cmd_parity_detects_missing_and_extra_entries() -> Result<(), String> {
        let dir = temp_dir("uirapia-xtask-init-parity")?;
        let _cleanup = Cleanup(dir.clone());
        let init_rs = dir.join("init_cmd.rs");
        fs::write(
            &init_rs,
            "const S: &[&str] = &[\n    include_str!(\"../assets/agent-pack/alpha/SKILL.md\"),\n    include_str!(\"../assets/agent-pack/subagents/rev.md\"),\n];\n",
        )
        .map_err(|e| e.to_string())?;

        validate_init_cmd_parity(&init_rs, &["alpha".to_string()], &["rev.md".to_string()])?;

        let missing_skill = validate_init_cmd_parity(
            &init_rs,
            &["alpha".to_string(), "beta".to_string()],
            &["rev.md".to_string()],
        )
        .err()
        .ok_or_else(|| "expected missing skill error".to_string())?;
        assert!(missing_skill.contains("missing: [beta]"));

        let extra_skill = validate_init_cmd_parity(&init_rs, &[], &["rev.md".to_string()])
            .err()
            .ok_or_else(|| "expected extra skill error".to_string())?;
        assert!(extra_skill.contains("extra: [alpha]"));

        let missing_subagent = validate_init_cmd_parity(
            &init_rs,
            &["alpha".to_string()],
            &["rev.md".to_string(), "extra.md".to_string()],
        )
        .err()
        .ok_or_else(|| "expected missing subagent error".to_string())?;
        assert!(missing_subagent.contains("missing: [extra.md]"));
        Ok(())
    }

    #[test]
    fn load_subagents_enforces_readonly_guard_on_adversarial_reviewer() -> Result<(), String> {
        let dir = temp_dir("uirapia-xtask-readonly")?;
        let _cleanup = Cleanup(dir.clone());
        let file = dir.join("adversarial-reviewer.md");

        fs::write(
            &file,
            "---\nname: adversarial-reviewer\ndescription: \"Read-only reviewer.\"\nlicense: Apache-2.0\nclaude_tools: \"[Read, Grep, Glob, Bash]\"\ncopilot_tools: '[\"read\", \"search\", \"shell\"]'\n---\n\nBody\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(load_subagents_from(&dir)?.len(), 1);

        fs::write(
            &file,
            "---\nname: adversarial-reviewer\ndescription: \"Read-only reviewer.\"\nlicense: Apache-2.0\nclaude_tools: \"[Read, Edit]\"\ncopilot_tools: '[\"read\", \"search\", \"shell\"]'\n---\n\nBody\n",
        )
        .map_err(|e| e.to_string())?;
        assert!(load_subagents_from(&dir).is_err());

        fs::write(
            &file,
            "---\nname: adversarial-reviewer\ndescription: \"Read-only reviewer.\"\nlicense: Apache-2.0\nclaude_tools: \"[Read]\"\ncopilot_tools: '[\"read\", \"edit\"]'\n---\n\nBody\n",
        )
        .map_err(|e| e.to_string())?;
        assert!(load_subagents_from(&dir).is_err());
        Ok(())
    }

    #[test]
    fn validate_skills_dir_checks_relative_links_and_ignores_fences_and_urls() -> Result<(), String>
    {
        let root = temp_dir("uirapia-xtask-skill-links")?;
        let _cleanup = Cleanup(root.clone());
        fs::create_dir_all(root.join("alpha/assets")).map_err(|e| e.to_string())?;
        fs::create_dir_all(root.join("beta")).map_err(|e| e.to_string())?;
        fs::write(root.join("alpha/assets/schema.json"), "{}").map_err(|e| e.to_string())?;
        fs::write(
            root.join("beta/SKILL.md"),
            "---\nname: beta\ndescription: \"Beta skill\"\nlicense: Apache-2.0\n---\n\nBody\n",
        )
        .map_err(|e| e.to_string())?;

        let alpha_md = root.join("alpha/SKILL.md");
        fs::write(
            &alpha_md,
            "---\nname: alpha\ndescription: \"Alpha skill\"\nlicense: Apache-2.0\n---\n\nSee [schema](./assets/schema.json#top), [beta](../beta/SKILL.md), [web](https://example.com), and:\n\n```markdown\n[ignored](./does-not-exist.md)\n```\n",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            validate_skills_dir(&root)?,
            vec!["alpha".to_string(), "beta".to_string()]
        );

        fs::write(
            &alpha_md,
            "---\nname: alpha\ndescription: \"Alpha skill\"\nlicense: Apache-2.0\n---\n\n[broken](./missing.md)\n",
        )
        .map_err(|e| e.to_string())?;
        assert!(validate_skills_dir(&root).is_err());

        fs::write(
            &alpha_md,
            "---\nname: alpha\ndescription: \"Alpha skill\"\nlicense: Apache-2.0\n---\n\n[abs](/etc/passwd)\n",
        )
        .map_err(|e| e.to_string())?;
        assert!(validate_skills_dir(&root).is_err());

        fs::write(
            &alpha_md,
            "---\nname: alpha\ndescription: \"Alpha skill\"\nlicense: Apache-2.0\n---\n\n[escape](../../outside.md)\n",
        )
        .map_err(|e| e.to_string())?;
        assert!(validate_skills_dir(&root).is_err());
        Ok(())
    }

    #[test]
    fn check_spdx_headers_covers_root_cargo_sumex_and_fuzz_skipping_target() -> Result<(), String> {
        let root = temp_dir("uirapia-xtask-spdx")?;
        fs::create_dir_all(root.join("crates")).map_err(|e| e.to_string())?;
        fs::create_dir_all(root.join("xtask")).map_err(|e| e.to_string())?;
        fs::create_dir_all(root.join("fuzz/fuzz_targets")).map_err(|e| e.to_string())?;
        fs::create_dir_all(root.join("fuzz/target/debug")).map_err(|e| e.to_string())?;
        let _cleanup = Cleanup(root.clone());

        assert!(check_spdx_headers(&root).is_err());

        fs::create_dir_all(root.join(".sumex")).map_err(|e| e.to_string())?;
        let pipeline = root.join(".sumex/pipeline.ts");
        fs::write(&pipeline, "export default {};\n").map_err(|e| e.to_string())?;
        assert!(check_spdx_headers(&root).is_err());

        fs::write(
            &pipeline,
            "// SPDX-License-Identifier: Apache-2.0\nexport default {};\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(root.join("Cargo.toml"), "[workspace]\n").map_err(|e| e.to_string())?;
        assert!(
            check_spdx_headers(&root)
                .err()
                .is_some_and(|e| e.contains("Cargo.toml"))
        );

        fs::write(
            root.join("Cargo.toml"),
            "# SPDX-License-Identifier: Apache-2.0\n[workspace]\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(root.join("fuzz/Cargo.toml"), "[package]\n").map_err(|e| e.to_string())?;
        fs::write(root.join("fuzz/target/debug/gen.rs"), "fn main() {}\n")
            .map_err(|e| e.to_string())?;
        assert!(
            check_spdx_headers(&root)
                .err()
                .is_some_and(|e| e.contains("fuzz/Cargo.toml"))
        );

        fs::write(
            root.join("fuzz/Cargo.toml"),
            "# SPDX-License-Identifier: Apache-2.0\n[package]\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            root.join("fuzz/fuzz_targets/t.rs"),
            "// SPDX-License-Identifier: Apache-2.0\n",
        )
        .map_err(|e| e.to_string())?;
        check_spdx_headers(&root)?;
        Ok(())
    }

    #[test]
    fn parse_sync_agents_and_build_site_out_dir_are_strict_and_confined() -> Result<(), String> {
        assert!(!parse_sync_agents_args(&[])?);
        assert!(parse_sync_agents_args(&["--check".to_string()])?);
        assert!(parse_sync_agents_args(&["--chek".to_string()]).is_err());
        assert!(parse_sync_agents_args(&["--check".to_string(), "extra".to_string()]).is_err());
        assert!(ensure_no_extra_args("verify", &[]).is_ok());
        assert!(ensure_no_extra_args("verify", &["extra".to_string()]).is_err());

        let root = temp_dir("uirapia-xtask-out")?;
        let _cleanup = Cleanup(root.clone());
        assert_eq!(
            parse_build_site_args(&root, &["build-site".to_string()])?.out_dir,
            root.join(".site-dist")
        );
        assert_eq!(
            parse_build_site_args(&root, &["build-site".to_string()])?.browser_mode,
            super::site_browser::BrowserCheckMode::Skip
        );
        let opts = parse_build_site_args(
            &root,
            &[
                "build-site".to_string(),
                "--browser".to_string(),
                "--out".to_string(),
                "dist/site".to_string(),
                "--require-browser".to_string(),
            ],
        )?;
        assert_eq!(opts.out_dir, root.join("dist/site"));
        assert_eq!(
            opts.browser_mode,
            super::site_browser::BrowserCheckMode::Required
        );
        assert!(
            parse_build_site_args(&root, &["build-site".to_string(), "--out".to_string()]).is_err()
        );
        assert!(
            parse_build_site_args(&root, &["build-site".to_string(), "--bogus".to_string()])
                .is_err()
        );
        for bad in [".", "../escape", "/tmp/outside", "crates", ".git", ""] {
            assert!(
                parse_build_site_args(
                    &root,
                    &[
                        "build-site".to_string(),
                        "--out".to_string(),
                        bad.to_string(),
                    ]
                )
                .is_err(),
                "expected rejection for `{bad}`"
            );
        }
        #[cfg(unix)]
        {
            let link = root.join("sym-out");
            std::os::unix::fs::symlink("/tmp", &link).map_err(|e| e.to_string())?;
            assert!(
                parse_build_site_args(
                    &root,
                    &[
                        "build-site".to_string(),
                        "--out".to_string(),
                        "sym-out".to_string(),
                    ]
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn postprocess_mdbook_html_supports_v04_and_v05_markup() {
        let v05 = "\
<link rel=\"icon\" href=\"favicon.svg\">\n\
<link rel=\"shortcut icon\" href=\"favicon.png\">\n\
<link rel=\"preload\" href=\"../assets/fonts/work-sans-latin.woff2\" as=\"font\" type=\"font/woff2\" crossorigin>\n\
<link rel=\"stylesheet\" href=\"../fonts/fonts-9644e21d.css\">\n\
<body>\n\
<ul id=\"mdbook-theme-list\">\n\
  <li role=\"none\"><button role=\"menuitem\" class=\"theme\" id=\"mdbook-theme-light\">Light</button></li>\n\
  <li role=\"none\"><button role=\"menuitem\" class=\"theme\" id=\"mdbook-theme-rust\">Rust</button></li>\n\
  <li role=\"none\"><button role=\"menuitem\" class=\"theme\" id=\"mdbook-theme-coal\">Coal</button></li>\n\
  <li role=\"none\"><button role=\"menuitem\" class=\"theme\" id=\"mdbook-theme-navy\">Navy</button></li>\n\
  <li role=\"none\"><button role=\"menuitem\" class=\"theme\" id=\"mdbook-theme-ayu\">Ayu</button></li>\n\
</ul>\n\
<h1 class=\"menu-title\">Uirapia Documentation</h1>\n\
<div class=\"right-buttons\">\n\
  <a href=\"https://github.com/fike/uirapia/edit/main/site/mdbook/../../docs/README.md\" rel=\"edit\">Edit</a>\n\
</div>\n\
<main>\n\
<h1>Hub</h1>\n\
</main>\n";
        let out_v05 = postprocess_mdbook_html(v05, "../", false);
        assert!(!out_v05.contains("shortcut icon"));
        assert!(!out_v05.contains("fonts/fonts-9644e21d.css"));
        assert!(out_v05.contains("../assets/fonts/work-sans-latin.woff2"));
        assert!(!out_v05.contains("mdbook-theme-rust"));
        assert!(!out_v05.contains("mdbook-theme-navy"));
        assert!(!out_v05.contains("mdbook-theme-ayu"));
        assert!(out_v05.contains("mdbook-theme-light"));
        assert!(out_v05.contains("mdbook-theme-coal"));
        assert!(out_v05.contains("<div class=\"menu-title\">Uirapia Documentation</div>"));
        assert_eq!(out_v05.matches("<h1").count(), 1);
        assert!(out_v05.contains("class=\"uirapia-skip-link\" href=\"#main-content\""));
        assert!(out_v05.contains("<main id=\"main-content\" tabindex=\"-1\">"));
        assert!(out_v05.contains("class=\"uirapia-home-link\" href=\"../\""));
        assert!(out_v05.contains("aria-label=\"Uirapia Home\""));
        assert!(out_v05.contains(">Uirapia</span> <span>Home<"));
        assert!(!out_v05.contains("Uirapia</span><span>Home"));
        assert!(out_v05.contains("https://github.com/fike/uirapia/edit/main/docs/README.md"));

        let v04 = "\
<link rel=\"stylesheet\" href=\"fonts/fonts.css\">\n\
<body class=\"sidebar-visible no-js\">\n\
<ul id=\"theme-list\">\n\
  <li role=\"none\"><button role=\"menuitem\" class=\"theme\" id=\"rust\">Rust</button></li>\n\
  <li role=\"none\"><button role=\"menuitem\" class=\"theme\" id=\"navy\">Navy</button></li>\n\
  <li role=\"none\"><button role=\"menuitem\" class=\"theme\" id=\"ayu\">Ayu</button></li>\n\
  <li role=\"none\"><button role=\"menuitem\" class=\"theme\" id=\"coal\">Coal</button></li>\n\
</ul>\n\
<h1 class=\"menu-title\">Uirapia Documentation</h1>\n\
<div class=\"right-buttons\">\n\
  <a href=\"https://github.com/fike/uirapia/edit/main/site/mdbook/../../docs/README.md\" title=\"Suggest an edit\" aria-label=\"Suggest an edit\"></a>\n\
</div>\n\
<main><h1>Page</h1></main>\n";
        let out_v04 = postprocess_mdbook_html(v04, "../../", false);
        assert!(!out_v04.contains("fonts/fonts.css"));
        assert!(!out_v04.contains("id=\"rust\""));
        assert!(!out_v04.contains("id=\"navy\""));
        assert!(!out_v04.contains("id=\"ayu\""));
        assert!(out_v04.contains("id=\"coal\""));
        assert!(out_v04.contains(
            "<body class=\"sidebar-visible no-js\">\n    <a class=\"uirapia-skip-link\" href=\"#main-content\">Skip to main content</a>"
        ));
        assert!(out_v04.contains("class=\"uirapia-home-link\" href=\"../../\""));
        assert!(out_v04.contains("https://github.com/fike/uirapia/edit/main/docs/README.md"));
        assert_eq!(out_v04.matches("<h1").count(), 1);

        let toc_out = postprocess_mdbook_html(
            "<link rel=\"stylesheet\" href=\"fonts/fonts.css\">\n<body></body>\n",
            "../",
            true,
        );
        assert!(!toc_out.contains("fonts/fonts.css"));
    }

    fn write_test_file(root: &std::path::Path, rel: &str, body: &str) -> Result<(), String> {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&full, body).map_err(|e| e.to_string())
    }

    #[test]
    fn sync_agents_generates_verifies_detects_drift_and_repairs_orphans() -> Result<(), String> {
        let root = temp_dir("uirapia-xtask-sync-agents")?;
        let _cleanup = Cleanup(root.clone());
        write_test_file(&root, "AGENTS.md", "# Root\n")?;
        write_test_file(&root, "crates/AGENTS.md", "# Crates\n")?;
        write_test_file(&root, "rules/AGENTS.md", "# Rules\n")?;
        write_test_file(
            &root,
            ".agents/skills/demo/SKILL.md",
            "---\nname: demo\ndescription: \"Demo\"\nlicense: Apache-2.0\n---\n\nBody\n",
        )?;
        write_test_file(
            &root,
            ".agents/subagents/dev.md",
            "---\nname: dev\ndescription: \"Dev\"\nlicense: Apache-2.0\nclaude_tools: \"[Read, Edit]\"\ncopilot_tools: '[\"read\", \"edit\"]'\n---\n\nBody\n",
        )?;
        write_test_file(
            &root,
            "integrations/agent-pack/skills/pack-a/SKILL.md",
            "---\nname: pack-a\ndescription: \"Pack\"\nlicense: Apache-2.0\n---\n\nBody\n",
        )?;
        write_test_file(
            &root,
            "integrations/agent-pack/subagents/rev.md",
            "---\nname: rev\ndescription: \"Rev\"\nlicense: Apache-2.0\ntools: [Read, Grep]\n---\n\nBody\n",
        )?;
        write_test_file(
            &root,
            "crates/uirapia-cli/src/init_cmd.rs",
            "const A: &str = include_str!(\"../assets/agent-pack/pack-a/SKILL.md\");\nconst B: &str = include_str!(\"../assets/agent-pack/subagents/rev.md\");\n",
        )?;

        sync_agents(&root, false)?;
        sync_agents(&root, true)?;
        assert!(root.join("CLAUDE.md").is_file());
        assert!(root.join(".github/agents/dev.agent.md").is_file());
        assert!(
            root.join("crates/uirapia-cli/assets/agent-pack/pack-a/SKILL.md")
                .is_file()
        );

        write_test_file(&root, "CLAUDE.md", "drifted\n")?;
        write_test_file(&root, ".claude/agents/orphan.md", "stale\n")?;
        #[cfg(unix)]
        {
            let _ = fs::remove_file(root.join(".claude/skills"));
            std::os::unix::fs::symlink("../wrong", root.join(".claude/skills"))
                .map_err(|e| e.to_string())?;
        }
        let drift_err = sync_agents(&root, true)
            .err()
            .ok_or_else(|| "expected drift error".to_string())?;
        assert!(drift_err.contains("out-of-sync file"));
        assert!(drift_err.contains("orphaned generated entry"));

        sync_agents(&root, false)?;
        sync_agents(&root, true)?;
        assert!(!root.join(".claude/agents/orphan.md").exists());

        write_test_file(&root, "AGENTS.md", &"a".repeat(MAX_AGENTS_MD_BYTES + 1))?;
        assert!(validate_agents_md_budgets(&root).is_err());
        Ok(())
    }

    #[test]
    fn site_copy_hash_stamp_and_postprocess_mdbook_dir_work() -> Result<(), String> {
        let root = temp_dir("uirapia-xtask-site-ops")?;
        let _cleanup = Cleanup(root.clone());
        let src = root.join("src");
        let dst = root.join("dst");
        write_test_file(&src, "styles/main.css", "body{color:red;}\n")?;
        write_test_file(
            &src,
            "docs/index.html",
            "<body><div class=\"right-buttons\"></div><main><h1>Top</h1></main><link href=\"theme/uirapia-book.css\"></body>\n",
        )?;
        write_test_file(
            &src,
            "docs/nested/page.html",
            "<body><div class=\"right-buttons\"></div><main><h1>Nested</h1></main><link href=\"theme/uirapia-book.css\"></body>\n",
        )?;
        write_test_file(
            &src,
            "docs/toc.html",
            "<link rel=\"stylesheet\" href=\"fonts/fonts.css\"><body></body>\n",
        )?;
        write_test_file(&src, "docs/fonts/default.woff2", "font")?;
        write_test_file(&src, "docs/favicon.png", "png")?;

        copy_dir_recursive(&src, &dst)?;
        let css_hash = hash_asset_file(&dst.join("styles/main.css"))?;
        assert_eq!(css_hash.len(), 12);

        let docs_dst = dst.join("docs");
        postprocess_mdbook_dir(&docs_dst, &docs_dst)?;
        assert!(!docs_dst.join("fonts").exists());
        assert!(!docs_dst.join("favicon.png").exists());

        let stamped_css = format!("theme/uirapia-book.css?v={css_hash}\"");
        stamp_html_asset_hashes(&docs_dst, &[("theme/uirapia-book.css\"", &stamped_css)])?;
        let top_html =
            fs::read_to_string(docs_dst.join("index.html")).map_err(|e| e.to_string())?;
        assert!(top_html.contains("class=\"uirapia-home-link\" href=\"../\""));
        assert!(top_html.contains(&stamped_css));
        let nested_html =
            fs::read_to_string(docs_dst.join("nested/page.html")).map_err(|e| e.to_string())?;
        assert!(nested_html.contains("class=\"uirapia-home-link\" href=\"../../\""));
        stamp_html_file(&docs_dst.join("toc.html"), &[("fonts.css", "x.css")])?;
        Ok(())
    }

    #[test]
    fn parse_frontmatter_and_tools_list_reject_malformed_inputs() -> Result<(), String> {
        let origin = PathBuf::from("test.md");
        assert!(parse_frontmatter("no frontmatter", &origin).is_err());
        assert!(parse_frontmatter("---\nname: a\nno closing", &origin).is_err());
        let (pairs, body) = parse_frontmatter(
            "---\r\n# comment\r\n\r\nname: 'demo'\r\nlicense: \"Apache-2.0\"\r\n---\r\n\r\nHello\r\n",
            &origin,
        )?;
        assert_eq!(pairs.len(), 2);
        assert_eq!(body, "Hello\n");
        assert_eq!(
            parse_tools_list("[Read, \"Grep\"]", "tools", &origin)?,
            vec!["Read".to_string(), "Grep".to_string()]
        );
        assert!(parse_tools_list("Read, Grep", "tools", &origin).is_err());
        assert!(parse_tools_list("[  ]", "tools", &origin).is_err());
        Ok(())
    }
}
