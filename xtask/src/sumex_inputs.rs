// SPDX-License-Identifier: Apache-2.0

//! Deterministic validator ensuring `.sumex/pipeline.ts` CAS `inputs` globs match real workspace
//! files read by each stage and never leak `fuzz/target/`, `target/`, or workspace-irrelevant `fuzz/`
//! inputs into workspace stages.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::Path;

const SKIPPED_WALK_DIRS: &[&str] = &[
    ".git",
    "target",
    ".site-dist",
    ".sumex-data",
    "presentations",
    "node_modules",
    "dist",
    ".horusec",
];

const FUZZ_TARGET_PROBES: &[&str] = &[
    "fuzz/target/debug/build/gen.rs",
    "fuzz/target/release/artifact",
];
const ROOT_TARGET_PROBES: &[&str] = &["target/debug/build/gen.rs", "target/release/uirapia"];
const FUZZ_SOURCE_PROBES: &[&str] = &[
    "fuzz/Cargo.toml",
    "fuzz/fuzz_targets/fuzz_core_text_and_paths.rs",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SumexStep {
    pub(crate) name: String,
    pub(crate) stage: Option<String>,
    pub(crate) command: Vec<String>,
    pub(crate) inputs: Vec<String>,
    pub(crate) outputs: Vec<String>,
}

#[derive(Debug, Default)]
struct WorkspaceInventory {
    files: BTreeSet<String>,
    crates: Vec<String>,
    fuzz_crate_deps: Vec<String>,
    compile_includes: Vec<String>,
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn skip_ws_and_comments(bytes: &[u8], mut pos: usize) -> Result<usize, String> {
    while let Some(&b) = bytes.get(pos) {
        if b.is_ascii_whitespace() {
            pos += 1;
            continue;
        }
        if b == b'/' && bytes.get(pos + 1) == Some(&b'/') {
            pos += 2;
            while let Some(&ch) = bytes.get(pos) {
                pos += 1;
                if ch == b'\n' {
                    break;
                }
            }
            continue;
        }
        if b == b'/' && bytes.get(pos + 1) == Some(&b'*') {
            pos += 2;
            let mut closed = false;
            while pos + 1 < bytes.len() {
                if bytes.get(pos) == Some(&b'*') && bytes.get(pos + 1) == Some(&b'/') {
                    pos += 2;
                    closed = true;
                    break;
                }
                pos += 1;
            }
            if !closed {
                return Err("unterminated block comment in `.sumex/pipeline.ts`".to_string());
            }
            continue;
        }
        break;
    }
    Ok(pos)
}

fn parse_js_string(bytes: &[u8], start: usize) -> Result<(String, usize), String> {
    let Some(&quote) = bytes.get(start) else {
        return Err("unexpected EOF while parsing string in `.sumex/pipeline.ts`".to_string());
    };
    if !matches!(quote, b'"' | b'\'' | b'`') {
        return Err(format!(
            "expected string literal at byte {start} in `.sumex/pipeline.ts`"
        ));
    }
    let mut pos = start + 1;
    let mut raw = Vec::new();
    while let Some(&b) = bytes.get(pos) {
        if b == b'\\' {
            let Some(&next) = bytes.get(pos + 1) else {
                return Err("truncated escape in `.sumex/pipeline.ts` string".to_string());
            };
            raw.push(next);
            pos += 2;
            continue;
        }
        if b == quote {
            let decoded = String::from_utf8(raw)
                .map_err(|_| "invalid UTF-8 in `.sumex/pipeline.ts` string".to_string())?;
            return Ok((decoded, pos + 1));
        }
        raw.push(b);
        pos += 1;
    }
    Err("unterminated string literal in `.sumex/pipeline.ts`".to_string())
}

fn parse_js_string_array_with_consts(
    bytes: &[u8],
    start: usize,
    consts: &BTreeMap<String, Vec<String>>,
) -> Result<(Vec<String>, usize), String> {
    let mut pos = skip_ws_and_comments(bytes, start)?;
    if bytes.get(pos) != Some(&b'[') {
        return Err(format!(
            "expected `[` at byte {pos} in `.sumex/pipeline.ts`"
        ));
    }
    pos += 1;
    let mut items = Vec::new();
    loop {
        pos = skip_ws_and_comments(bytes, pos)?;
        let Some(&b) = bytes.get(pos) else {
            return Err("unterminated array in `.sumex/pipeline.ts`".to_string());
        };
        if b == b']' {
            return Ok((items, pos + 1));
        }
        let next_pos = if bytes.get(pos..pos + 3) == Some(b"...") {
            let ident_start = skip_ws_and_comments(bytes, pos + 3)?;
            let mut ident_end = ident_start;
            while bytes.get(ident_end).is_some_and(|&ch| is_ident_byte(ch)) {
                ident_end += 1;
            }
            let slice = bytes.get(ident_start..ident_end).ok_or_else(|| {
                "invalid spread identifier slice in `.sumex/pipeline.ts`".to_string()
            })?;
            let ident = std::str::from_utf8(slice).map_err(|_| {
                "invalid UTF-8 in spread identifier in `.sumex/pipeline.ts`".to_string()
            })?;
            if ident.is_empty() {
                return Err(format!(
                    "expected identifier after `...` at byte {pos} in `.sumex/pipeline.ts`"
                ));
            }
            let expanded = consts.get(ident).ok_or_else(|| {
                format!(
                    "unknown array constant `{ident}` referenced via spread in `.sumex/pipeline.ts`"
                )
            })?;
            items.extend(expanded.iter().cloned());
            ident_end
        } else {
            let (val, after_str) = parse_js_string(bytes, pos)?;
            items.push(val);
            after_str
        };
        pos = skip_ws_and_comments(bytes, next_pos)?;
        match bytes.get(pos) {
            Some(b',') => pos += 1,
            Some(b']') => return Ok((items, pos + 1)),
            _ => {
                return Err(format!(
                    "expected `,` or `]` in array at byte {pos} in `.sumex/pipeline.ts`"
                ));
            }
        }
    }
}

fn parse_js_string_array(bytes: &[u8], start: usize) -> Result<(Vec<String>, usize), String> {
    parse_js_string_array_with_consts(bytes, start, &BTreeMap::new())
}

fn parse_top_level_const_array(
    bytes: &[u8],
    const_kw_pos: usize,
    consts: &mut BTreeMap<String, Vec<String>>,
) -> Result<Option<usize>, String> {
    let name_start = skip_ws_and_comments(bytes, const_kw_pos + 5)?;
    let mut name_end = name_start;
    while bytes.get(name_end).is_some_and(|&ch| is_ident_byte(ch)) {
        name_end += 1;
    }
    if name_end == name_start {
        return Ok(None);
    }
    let slice = bytes
        .get(name_start..name_end)
        .ok_or_else(|| "invalid const name slice in `.sumex/pipeline.ts`".to_string())?;
    let name = std::str::from_utf8(slice)
        .map_err(|_| "invalid UTF-8 const name in `.sumex/pipeline.ts`".to_string())?;
    let mut pos = skip_ws_and_comments(bytes, name_end)?;
    if bytes.get(pos) == Some(&b':') {
        pos += 1;
        while let Some(&ch) = bytes.get(pos) {
            if ch == b'/'
                && (bytes.get(pos + 1) == Some(&b'/') || bytes.get(pos + 1) == Some(&b'*'))
            {
                pos = skip_ws_and_comments(bytes, pos)?;
                continue;
            }
            if matches!(ch, b'=' | b';' | b'{') {
                break;
            }
            pos += 1;
        }
    }
    if bytes.get(pos) != Some(&b'=') {
        return Ok(None);
    }
    let rhs_pos = skip_ws_and_comments(bytes, pos + 1)?;
    if bytes.get(rhs_pos) != Some(&b'[') {
        return Ok(None);
    }
    let (items, after_arr) = parse_js_string_array_with_consts(bytes, rhs_pos, consts)?;
    if consts.contains_key(name) {
        return Err(format!(
            "duplicate top-level array constant `{name}` in `.sumex/pipeline.ts`"
        ));
    }
    consts.insert(name.to_string(), items);
    let mut end_pos = skip_ws_and_comments(bytes, after_arr)?;
    if bytes.get(end_pos..end_pos + 2) == Some(b"as")
        && bytes.get(end_pos + 2).is_some_and(|&ch| !is_ident_byte(ch))
    {
        let after_as = skip_ws_and_comments(bytes, end_pos + 2)?;
        if bytes.get(after_as..after_as + 5) == Some(b"const")
            && bytes.get(after_as + 5).is_none_or(|&ch| !is_ident_byte(ch))
        {
            end_pos = skip_ws_and_comments(bytes, after_as + 5)?;
        }
    }
    if bytes.get(end_pos) == Some(&b';') {
        end_pos += 1;
    }
    Ok(Some(end_pos))
}

fn skip_balanced_value(bytes: &[u8], start: usize) -> Result<usize, String> {
    let mut pos = skip_ws_and_comments(bytes, start)?;
    let mut depth = 0usize;
    while let Some(&b) = bytes.get(pos) {
        match b {
            b'/' if bytes.get(pos + 1) == Some(&b'/') || bytes.get(pos + 1) == Some(&b'*') => {
                pos = skip_ws_and_comments(bytes, pos)?;
                continue;
            }
            b'"' | b'\'' | b'`' => {
                let (_, next_pos) = parse_js_string(bytes, pos)?;
                pos = next_pos;
                continue;
            }
            b'{' | b'[' | b'(' => depth += 1,
            b'}' | b']' | b')' => {
                if depth == 0 {
                    return Ok(pos);
                }
                depth -= 1;
            }
            b',' if depth == 0 => return Ok(pos),
            _ => {}
        }
        pos += 1;
    }
    if depth != 0 {
        return Err("unterminated nested value in `.sumex/pipeline.ts`".to_string());
    }
    Ok(pos)
}

fn parse_step_object(
    bytes: &[u8],
    name: String,
    start: usize,
    consts: &BTreeMap<String, Vec<String>>,
) -> Result<(SumexStep, usize), String> {
    let mut pos = skip_ws_and_comments(bytes, start)?;
    if bytes.get(pos) != Some(&b'{') {
        return Err(format!(
            "step `{name}`: expected `{{` at byte {pos} in `.sumex/pipeline.ts`"
        ));
    }
    pos += 1;
    let mut stage = None;
    let mut command = Vec::new();
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();

    loop {
        pos = skip_ws_and_comments(bytes, pos)?;
        let Some(&b) = bytes.get(pos) else {
            return Err(format!("step `{name}`: unterminated object literal"));
        };
        if b == b'}' {
            return Ok((
                SumexStep {
                    name,
                    stage,
                    command,
                    inputs,
                    outputs,
                },
                pos + 1,
            ));
        }
        let (key, after_key) = if matches!(b, b'"' | b'\'') {
            parse_js_string(bytes, pos)?
        } else {
            let key_start = pos;
            while bytes.get(pos).is_some_and(|&ch| is_ident_byte(ch)) {
                pos += 1;
            }
            let slice = bytes
                .get(key_start..pos)
                .ok_or_else(|| format!("step `{name}`: invalid property slice"))?;
            let k = std::str::from_utf8(slice)
                .map_err(|_| format!("step `{name}`: invalid UTF-8 property key"))?;
            if k.is_empty() {
                return Err(format!(
                    "step `{name}`: expected property key at byte {key_start}"
                ));
            }
            (k.to_string(), pos)
        };
        pos = skip_ws_and_comments(bytes, after_key)?;
        if bytes.get(pos) != Some(&b':') {
            return Err(format!("step `{name}`: expected `:` after `{key}`"));
        }
        pos = skip_ws_and_comments(bytes, pos + 1)?;
        pos = match key.as_str() {
            "stage" => {
                let (val, next_pos) = parse_js_string(bytes, pos)?;
                stage = Some(val);
                next_pos
            }
            "command" => {
                let (vals, next_pos) = parse_js_string_array(bytes, pos)?;
                command = vals;
                next_pos
            }
            "inputs" => {
                let (vals, next_pos) = parse_js_string_array_with_consts(bytes, pos, consts)?;
                inputs = vals;
                next_pos
            }
            "outputs" => {
                let (vals, next_pos) = parse_js_string_array_with_consts(bytes, pos, consts)?;
                outputs = vals;
                next_pos
            }
            _ => skip_balanced_value(bytes, pos)?,
        };
        pos = skip_ws_and_comments(bytes, pos)?;
        match bytes.get(pos) {
            Some(b',') => pos += 1,
            Some(b'}') => {}
            _ => {
                return Err(format!(
                    "step `{name}`: expected `,` or `}}` after `{key}` at byte {pos}"
                ));
            }
        }
    }
}

fn validate_parsed_step(step: &SumexStep, seen_names: &mut BTreeSet<String>) -> Result<(), String> {
    if !seen_names.insert(step.name.clone()) {
        return Err(format!("duplicate step name `{}`", step.name));
    }
    if step.command.is_empty() {
        return Err(format!(
            "step `{}` has empty or missing `command`",
            step.name
        ));
    }
    if step.inputs.is_empty() {
        return Err(format!(
            "step `{}` has empty or missing `inputs`",
            step.name
        ));
    }
    let mut seen_inputs = BTreeSet::new();
    for pat in &step.inputs {
        if pat.trim().is_empty() {
            return Err(format!("step `{}` has an empty input glob", step.name));
        }
        if !seen_inputs.insert(pat.as_str()) {
            return Err(format!(
                "step `{}` declares duplicate input glob `{pat}`",
                step.name
            ));
        }
    }
    Ok(())
}

pub(crate) fn parse_sumex_pipeline_steps(source: &str) -> Result<Vec<SumexStep>, String> {
    let bytes = source.as_bytes();
    let mut pos = 0usize;
    let mut consts = BTreeMap::new();
    let mut steps = Vec::new();
    let mut seen_names = BTreeSet::new();

    while pos < bytes.len() {
        let Some(&b) = bytes.get(pos) else {
            break;
        };
        if b == b'/' && (bytes.get(pos + 1) == Some(&b'/') || bytes.get(pos + 1) == Some(&b'*')) {
            pos = skip_ws_and_comments(bytes, pos)?;
            continue;
        }
        if matches!(b, b'"' | b'\'' | b'`') {
            let (_, next_pos) = parse_js_string(bytes, pos)?;
            pos = next_pos;
            continue;
        }
        let prev_ok = pos == 0 || bytes.get(pos - 1).is_none_or(|&p| !is_ident_byte(p));
        if prev_ok
            && bytes.get(pos..pos + 5) == Some(b"const")
            && bytes.get(pos + 5).is_some_and(|&ch| !is_ident_byte(ch))
            && let Some(next_pos) = parse_top_level_const_array(bytes, pos, &mut consts)?
        {
            pos = next_pos;
            continue;
        }
        if prev_ok && bytes.get(pos..pos + 4) == Some(b"step") {
            let after_ident = skip_ws_and_comments(bytes, pos + 4)?;
            if bytes.get(after_ident) == Some(&b'(') {
                let name_start = skip_ws_and_comments(bytes, after_ident + 1)?;
                let (name, after_name) = parse_js_string(bytes, name_start)?;
                let comma_pos = skip_ws_and_comments(bytes, after_name)?;
                if bytes.get(comma_pos) != Some(&b',') {
                    return Err(format!("step `{name}`: expected `,` after step name"));
                }
                let (step, after_obj) = parse_step_object(bytes, name, comma_pos + 1, &consts)?;
                validate_parsed_step(&step, &mut seen_names)?;
                steps.push(step);
                pos = after_obj;
                continue;
            }
        }
        pos += 1;
    }

    if steps.is_empty() {
        return Err("no `step(...)` definitions found in `.sumex/pipeline.ts`".to_string());
    }
    Ok(steps)
}

fn normalize_glob_str(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    replaced
        .strip_prefix("./")
        .unwrap_or(&replaced)
        .trim_start_matches('/')
        .to_string()
}

fn segment_matches(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let mut prev = vec![false; t.len() + 1];
    if let Some(first) = prev.first_mut() {
        *first = true;
    }
    for &pb in p {
        let mut curr = vec![false; t.len() + 1];
        if pb == b'*' {
            if let Some(first) = curr.first_mut() {
                *first = prev.first().copied().unwrap_or(false);
            }
            for j in 1..=t.len() {
                let match_empty = prev.get(j).copied().unwrap_or(false);
                let match_more = curr.get(j - 1).copied().unwrap_or(false);
                if let Some(slot) = curr.get_mut(j) {
                    *slot = match_empty || match_more;
                }
            }
        } else {
            for j in 1..=t.len() {
                let prev_diag = prev.get(j - 1).copied().unwrap_or(false);
                if let Some(slot) = curr.get_mut(j) {
                    *slot = prev_diag && t.get(j - 1) == Some(&pb);
                }
            }
        }
        prev = curr;
    }
    prev.last().copied().unwrap_or(false)
}

fn is_rust_source(rel: &str) -> bool {
    Path::new(rel)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
}

#[must_use]
pub(crate) fn glob_matches(pattern: &str, path: &str) -> bool {
    let pattern_norm = normalize_glob_str(pattern);
    let target_norm = normalize_glob_str(path);
    let pattern_segs: Vec<&str> = pattern_norm.split('/').filter(|s| !s.is_empty()).collect();
    let target_segs: Vec<&str> = target_norm.split('/').filter(|s| !s.is_empty()).collect();

    let mut prev = vec![false; target_segs.len() + 1];
    if let Some(first) = prev.first_mut() {
        *first = true;
    }
    for &pseg in &pattern_segs {
        let mut curr = vec![false; target_segs.len() + 1];
        if pseg == "**" {
            if let Some(first) = curr.first_mut() {
                *first = prev.first().copied().unwrap_or(false);
            }
            for j in 1..=target_segs.len() {
                let zero_segs = prev.get(j).copied().unwrap_or(false);
                let more_segs = curr.get(j - 1).copied().unwrap_or(false);
                if let Some(slot) = curr.get_mut(j) {
                    *slot = zero_segs || more_segs;
                }
            }
        } else {
            for j in 1..=target_segs.len() {
                let prev_diag = prev.get(j - 1).copied().unwrap_or(false);
                let seg_ok = target_segs
                    .get(j - 1)
                    .is_some_and(|&tseg| segment_matches(pseg, tseg));
                if let Some(slot) = curr.get_mut(j) {
                    *slot = prev_diag && seg_ok;
                }
            }
        }
        prev = curr;
    }
    prev.last().copied().unwrap_or(false)
}

#[must_use]
pub(crate) fn inputs_cover_path(inputs: &[String], rel_path: &str) -> bool {
    inputs.iter().any(|pat| glob_matches(pat, rel_path))
}

fn walk_workspace_files(root: &Path, dir: &Path, out: &mut BTreeSet<String>) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed reading {}: {err}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|err| err.to_string())?.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| format!("failed stating {}: {err}", path.display()))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .map_err(|err| err.to_string())?
            .to_string_lossy()
            .replace('\\', "/");
        if meta.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if SKIPPED_WALK_DIRS.contains(&name) || rel == "fuzz/target" {
                continue;
            }
            walk_workspace_files(root, &path, out)?;
        } else if meta.is_file() {
            out.insert(rel);
        }
    }
    Ok(())
}

fn parse_workspace_members(cargo_toml: &str) -> Vec<String> {
    let mut in_ws = false;
    let mut in_members = false;
    let mut buf = String::new();
    for raw_line in cargo_toml.lines() {
        let line = raw_line.trim();
        if !in_members && line.starts_with('[') {
            in_ws = line == "[workspace]";
            continue;
        }
        if !in_ws || line.starts_with('#') {
            continue;
        }
        if in_members {
            buf.push(' ');
            buf.push_str(line);
            if line.contains(']') {
                break;
            }
        } else if let Some((_, rhs)) = line.split_once("members")
            && let Some((_, after_eq)) = rhs.split_once('=')
        {
            in_members = true;
            buf.push_str(after_eq);
            if after_eq.contains(']') {
                break;
            }
        }
    }
    let mut members = Vec::new();
    let mut rest = buf.as_str();
    while let Some((_, after_open)) = rest.split_once('"') {
        let Some((val, tail)) = after_open.split_once('"') else {
            break;
        };
        if !val.is_empty() {
            members.push(val.to_string());
        }
        rest = tail;
    }
    members
}

fn parse_fuzz_local_deps(fuzz_toml: &str) -> Vec<String> {
    let mut deps = Vec::new();
    let mut in_deps = false;
    for raw_line in fuzz_toml.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_deps = line == "[dependencies]";
            continue;
        }
        if !in_deps || line.starts_with('#') {
            continue;
        }
        if let Some((_, after_path)) = line.split_once("path")
            && let Some((_, after_eq)) = after_path.split_once('=')
            && let Some((_, after_q)) = after_eq.split_once('"')
            && let Some((val, _)) = after_q.split_once('"')
            && let Some(rel) = val.strip_prefix("../")
        {
            deps.push(rel.to_string());
        }
    }
    deps.sort();
    deps.dedup();
    deps
}

fn resolve_rel_to_file(source_rel: &str, include_arg: &str) -> Option<String> {
    let mut parts: Vec<&str> = Path::new(source_rel)
        .parent()
        .map(|p| {
            p.iter()
                .filter_map(|os| os.to_str())
                .filter(|seg| !seg.is_empty() && *seg != ".")
                .collect()
        })
        .unwrap_or_default();
    let normalized = include_arg.replace('\\', "/");
    for seg in normalized.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

fn discover_crate_compile_includes(source_rel: &str, source_text: &str) -> Vec<String> {
    let mut includes = Vec::new();
    for macro_needle in ["include_str!(\"", "include_bytes!(\""] {
        let mut rest = source_text;
        while let Some((_, after)) = rest.split_once(macro_needle) {
            let Some((arg, tail)) = after.split_once("\")") else {
                break;
            };
            if let Some(resolved) = resolve_rel_to_file(source_rel, arg) {
                includes.push(resolved);
            }
            rest = tail;
        }
    }
    includes
}

fn build_workspace_inventory(root: &Path) -> Result<WorkspaceInventory, String> {
    let mut inv = WorkspaceInventory::default();
    walk_workspace_files(root, root, &mut inv.files)?;
    let root_cargo = fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|err| format!("failed reading Cargo.toml: {err}"))?;
    inv.crates = parse_workspace_members(&root_cargo)
        .into_iter()
        .filter(|m| m.starts_with("crates/"))
        .collect();
    if let Ok(fuzz_toml) = fs::read_to_string(root.join("fuzz/Cargo.toml")) {
        inv.fuzz_crate_deps = parse_fuzz_local_deps(&fuzz_toml);
    }
    for rel in &inv.files {
        if rel.starts_with("crates/") && rel.contains("/src/") && is_rust_source(rel) {
            let Ok(text) = fs::read_to_string(root.join(rel)) else {
                continue;
            };
            for inc in discover_crate_compile_includes(rel, &text) {
                if inv.files.contains(&inc) {
                    inv.compile_includes.push(inc);
                }
            }
        }
    }
    inv.compile_includes.sort();
    inv.compile_includes.dedup();
    Ok(inv)
}

fn cmd_starts_with(command: &[String], prefix: &[&str]) -> bool {
    command.len() >= prefix.len()
        && command
            .iter()
            .zip(prefix.iter())
            .all(|(got, want)| got == want)
}

fn step_allows_fuzz(step: &SumexStep) -> bool {
    step.command.iter().any(|arg| arg == "fuzz/Cargo.toml")
        || cmd_starts_with(&step.command, &["cargo", "fmt"])
        || cmd_starts_with(&step.command, &["cargo", "xtask", "check-docs"])
        || cmd_starts_with(&step.command, &["cargo", "xtask", "check-msrv"])
        || cmd_starts_with(&step.command, &["cargo", "xtask", "release-check"])
        || cmd_starts_with(&step.command, &["cargo", "xtask", "scorecard-local"])
        || step.command.windows(2).any(|w| {
            w.first().map(String::as_str) == Some("scan")
                && w.get(1).map(String::as_str) == Some(".")
        })
}

fn push_if_present(inv: &WorkspaceInventory, req: &mut BTreeSet<String>, rel: &str) {
    if inv.files.contains(rel) {
        req.insert(rel.to_string());
    }
}

fn push_first_matching(inv: &WorkspaceInventory, req: &mut BTreeSet<String>, prefix: &str) {
    if let Some(first) = inv.files.iter().find(|p| p.starts_with(prefix)) {
        req.insert(first.clone());
    }
}

fn push_workspace_compile_inputs(inv: &WorkspaceInventory, req: &mut BTreeSet<String>) {
    for krate in &inv.crates {
        push_if_present(inv, req, &format!("{krate}/Cargo.toml"));
        push_if_present(inv, req, &format!("{krate}/README.md"));
        push_if_present(inv, req, &format!("{krate}/src/lib.rs"));
        push_if_present(inv, req, &format!("{krate}/src/main.rs"));
    }
    for inc in &inv.compile_includes {
        req.insert(inc.clone());
    }
    push_if_present(inv, req, "xtask/Cargo.toml");
    push_if_present(inv, req, "xtask/src/main.rs");
}

fn push_xtask_inputs(inv: &WorkspaceInventory, req: &mut BTreeSet<String>) {
    push_if_present(inv, req, ".cargo/config.toml");
    push_if_present(inv, req, "xtask/Cargo.toml");
    for rel in &inv.files {
        if rel.starts_with("xtask/src/") && is_rust_source(rel) {
            req.insert(rel.clone());
        }
    }
}

fn push_fuzz_inputs(inv: &WorkspaceInventory, req: &mut BTreeSet<String>) {
    push_if_present(inv, req, "fuzz/Cargo.toml");
    push_if_present(inv, req, "fuzz/Cargo.lock");
    for rel in &inv.files {
        if rel.starts_with("fuzz/fuzz_targets/") && is_rust_source(rel) {
            req.insert(rel.clone());
        }
    }
}

fn push_policy_root_inputs(inv: &WorkspaceInventory, req: &mut BTreeSet<String>) {
    for path in [
        "uirapia.toml",
        "deny.toml",
        "install.sh",
        ".gitattributes",
        "LICENSE",
        "NOTICE",
        "README.md",
        "CHANGELOG.md",
        "GOVERNANCE.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CODE_OF_CONDUCT.md",
        "PRODUCT.md",
        "ROADMAP.md",
        "DESIGN.md",
        ".sumex/pipeline.ts",
        ".github/workflows/ci.yml",
    ] {
        push_if_present(inv, req, path);
    }
    for prefix in ["changelog.d/", "docs/", "site/", "rules/", "integrations/"] {
        push_first_matching(inv, req, prefix);
    }
}

fn push_agent_inputs(inv: &WorkspaceInventory, req: &mut BTreeSet<String>) {
    for path in [
        "AGENTS.md",
        "crates/AGENTS.md",
        "rules/AGENTS.md",
        "CLAUDE.md",
        ".mcp.json",
        ".agents/skills.json",
        ".vscode/mcp.json",
        ".github/copilot-instructions.md",
        "crates/uirapia-cli/src/init_cmd.rs",
    ] {
        push_if_present(inv, req, path);
    }
    for prefix in [
        ".agents/skills/",
        ".agents/subagents/",
        ".cursor/",
        ".github/agents/",
        "integrations/agent-pack/",
        "crates/uirapia-cli/assets/agent-pack/",
    ] {
        push_first_matching(inv, req, prefix);
    }
}

fn push_docs_parity_inputs(inv: &WorkspaceInventory, req: &mut BTreeSet<String>) {
    for path in [
        "README.md",
        "CHANGELOG.md",
        ".github/workflows/scorecard.yml",
        ".github/workflows/fuzz.yml",
        "fuzz/Cargo.toml",
        "docs/README.md",
        "docs/SUMMARY.md",
        "site/index.html",
        "site/404.html",
        "site/mdbook/book.toml",
    ] {
        push_if_present(inv, req, path);
    }
    push_first_matching(inv, req, "changelog.d/");
    push_first_matching(inv, req, "rules/");
}

fn push_integration_inputs(inv: &WorkspaceInventory, req: &mut BTreeSet<String>) {
    push_workspace_compile_inputs(inv, req);
    for path in [
        "uirapia.toml",
        ".github/workflows/ci.yml",
        "AGENTS.md",
        ".agents/skills/author-ast-rule/assets/rule.schema.json",
        "docs/tutorials/quickstart.md",
        "docs/reference/rules.md",
        "site/index.html",
        "install.sh",
        ".sumex/pipeline.ts",
    ] {
        push_if_present(inv, req, path);
    }
    push_first_matching(inv, req, "rules/");
    push_first_matching(inv, req, "testdata/corpus/");
    push_first_matching(inv, req, "fuzz/corpus/");
    for rel in &inv.files {
        if rel.starts_with("crates/") && rel.contains("/tests/") && is_rust_source(rel) {
            req.insert(rel.clone());
        }
    }
}

fn push_fmt_inputs(inv: &WorkspaceInventory, req: &mut BTreeSet<String>) {
    for krate in &inv.crates {
        push_if_present(inv, req, &format!("{krate}/Cargo.toml"));
        push_first_matching(inv, req, &format!("{krate}/src/"));
    }
    push_if_present(inv, req, "xtask/Cargo.toml");
    push_first_matching(inv, req, "xtask/src/");
    push_if_present(inv, req, "fuzz/Cargo.toml");
    for rel in &inv.files {
        if rel.starts_with("fuzz/fuzz_targets/") && is_rust_source(rel) {
            req.insert(rel.clone());
        }
    }
}

fn push_full_repo_audit_inputs(inv: &WorkspaceInventory, req: &mut BTreeSet<String>) {
    push_workspace_compile_inputs(inv, req);
    push_fuzz_inputs(inv, req);
    push_policy_root_inputs(inv, req);
    push_first_matching(inv, req, "testdata/corpus/");
    push_first_matching(inv, req, "fuzz/corpus/");
}

fn required_inputs_for_step(step: &SumexStep, inv: &WorkspaceInventory) -> BTreeSet<String> {
    let mut req_set = BTreeSet::new();
    let req = &mut req_set;
    if step.command.first().map(String::as_str) == Some("cargo") {
        req.insert("Cargo.toml".to_string());
        req.insert("Cargo.lock".to_string());
    }
    if cmd_starts_with(&step.command, &["cargo", "xtask"]) {
        push_xtask_inputs(inv, req);
    }
    match step.name.as_str() {
        "check" | "clippy" | "binary-size" | "mutation-core" => {
            push_workspace_compile_inputs(inv, req);
            if step.name == "mutation-core" {
                push_if_present(inv, req, "uirapia.toml");
                push_if_present(inv, req, ".cargo/mutants.toml");
            }
        }
        "msrv" => {
            push_workspace_compile_inputs(inv, req);
            push_fuzz_inputs(inv, req);
        }
        "deny" => {
            push_workspace_compile_inputs(inv, req);
            push_if_present(inv, req, "deny.toml");
        }
        "mutation-engines" | "mutation-sast" => {
            push_workspace_compile_inputs(inv, req);
            push_if_present(inv, req, "uirapia.toml");
            push_if_present(inv, req, ".cargo/mutants.toml");
            push_first_matching(inv, req, "rules/");
            push_first_matching(inv, req, "testdata/corpus/");
        }
        "mutation-protocols-cli" => {
            push_integration_inputs(inv, req);
            push_if_present(inv, req, ".cargo/mutants.toml");
        }
        "fuzz-clippy" => {
            push_fuzz_inputs(inv, req);
            for krate in &inv.fuzz_crate_deps {
                push_if_present(inv, req, &format!("{krate}/Cargo.toml"));
                push_if_present(inv, req, &format!("{krate}/README.md"));
                push_if_present(inv, req, &format!("{krate}/src/lib.rs"));
            }
        }
        "fmt" => push_fmt_inputs(inv, req),
        "changelog-check" => {
            push_if_present(inv, req, "CHANGELOG.md");
            push_first_matching(inv, req, "changelog.d/");
        }
        "sync-agents-check" => push_agent_inputs(inv, req),
        "docs-parity" => push_docs_parity_inputs(inv, req),
        "verify-site" => {
            for path in [
                "site/index.html",
                "site/404.html",
                "site/mdbook/book.toml",
                "docs/SUMMARY.md",
            ] {
                push_if_present(inv, req, path);
            }
        }
        "test-unit" => {
            push_workspace_compile_inputs(inv, req);
            push_if_present(inv, req, "uirapia.toml");
            push_if_present(inv, req, ".github/workflows/ci.yml");
            push_if_present(inv, req, "AGENTS.md");
            push_first_matching(inv, req, "rules/");
            push_first_matching(inv, req, "testdata/corpus/");
        }
        "test-integration" | "coverage" => push_integration_inputs(inv, req),
        "coverage-xtask" => push_xtask_inputs(inv, req),
        "sast-uirapia" => {
            push_workspace_compile_inputs(inv, req);
            push_fuzz_inputs(inv, req);
            push_policy_root_inputs(inv, req);
            push_agent_inputs(inv, req);
        }
        "release-check" => {
            push_full_repo_audit_inputs(inv, req);
            push_agent_inputs(inv, req);
            push_if_present(inv, req, ".cargo/mutants.toml");
        }
        "ossf-scorecard" => push_full_repo_audit_inputs(inv, req),
        "cross-build-macos" => {
            push_workspace_compile_inputs(inv, req);
            for path in ["LICENSE", "NOTICE", "README.md"] {
                push_if_present(inv, req, path);
            }
        }
        "publish-macos-release" => {
            req.insert("dist/macos/sample.tar.gz".to_string());
        }
        _ => {}
    }
    req_set
}

fn validate_step_rules(
    step: &SumexStep,
    inv: &WorkspaceInventory,
    declared_outputs: &BTreeSet<&str>,
    errors: &mut Vec<String>,
) {
    let allow_fuzz = step_allows_fuzz(step);
    for pat in &step.inputs {
        if FUZZ_TARGET_PROBES.iter().any(|p| glob_matches(pat, p)) {
            errors.push(format!(
                "step `{}` input `{pat}` leaks `fuzz/target/` artifacts; use `fuzz/Cargo.toml`, `fuzz/Cargo.lock`, and `fuzz/fuzz_targets/**/*.rs`",
                step.name
            ));
        }
        if ROOT_TARGET_PROBES.iter().any(|p| glob_matches(pat, p)) {
            errors.push(format!(
                "step `{}` input `{pat}` leaks `target/` build artifacts",
                step.name
            ));
        }
        if !allow_fuzz && FUZZ_SOURCE_PROBES.iter().any(|p| glob_matches(pat, p)) {
            errors.push(format!(
                "step `{}` input `{pat}` leaks `fuzz/` sources into a workspace-only stage",
                step.name
            ));
        }
        if !declared_outputs.contains(pat.as_str())
            && !inv.files.iter().any(|f| glob_matches(pat, f))
        {
            errors.push(format!(
                "step `{}` input glob `{pat}` matches 0 tracked workspace files and is not a declared step output",
                step.name
            ));
        }
    }
    for req_path in required_inputs_for_step(step, inv) {
        if !inputs_cover_path(&step.inputs, &req_path) {
            errors.push(format!(
                "step `{}` missing required CAS input covering `{req_path}`",
                step.name
            ));
        }
    }
}

fn extract_package_name(cargo_toml: &str) -> Option<String> {
    let mut in_package = false;
    for raw_line in cargo_toml.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if !in_package || line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((lhs, rhs)) = line.split_once('=')
            && lhs.trim() == "name"
        {
            let name = rhs.trim().trim_matches('"').trim_matches('\'');
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn extract_command_packages(command: &[String]) -> BTreeSet<String> {
    let mut pkgs = BTreeSet::new();
    let mut idx = 0usize;
    while let Some(arg) = command.get(idx) {
        if arg == "-p" || arg == "--package" {
            if let Some(val) = command.get(idx + 1) {
                pkgs.insert(val.clone());
                idx += 2;
                continue;
            }
        } else if let Some(val) = arg.strip_prefix("--package=") {
            pkgs.insert(val.to_string());
        }
        idx += 1;
    }
    pkgs
}

fn validate_mutation_crate_coverage(
    root: &Path,
    steps: &[SumexStep],
    inv: &WorkspaceInventory,
    errors: &mut Vec<String>,
) {
    let mutation_steps: Vec<&SumexStep> = steps
        .iter()
        .filter(|s| s.stage.as_deref() == Some("scheduled") && s.name.starts_with("mutation-"))
        .collect();
    if mutation_steps.is_empty() {
        return;
    }
    let mut covered = BTreeSet::new();
    for step in mutation_steps {
        covered.extend(extract_command_packages(&step.command));
    }
    for krate_dir in &inv.crates {
        let cargo_path = root.join(krate_dir).join("Cargo.toml");
        let Ok(toml_src) = fs::read_to_string(&cargo_path) else {
            continue;
        };
        if let Some(pkg_name) = extract_package_name(&toml_src)
            && !covered.contains(&pkg_name)
        {
            errors.push(format!(
                "scheduled `mutation-*` steps omit workspace crate `{pkg_name}` ({krate_dir})"
            ));
        }
    }
}

fn validate_verify_step_covers_all_step_globs(
    steps: &[SumexStep],
    inv: &WorkspaceInventory,
    declared_outputs: &BTreeSet<&str>,
    errors: &mut Vec<String>,
) {
    for verify_step in steps {
        let runs_xtask_validation =
            cmd_starts_with(&verify_step.command, &["cargo", "xtask", "verify"])
                || cmd_starts_with(&verify_step.command, &["cargo", "xtask", "release-check"]);
        if !runs_xtask_validation {
            continue;
        }
        let sandbox_set: BTreeSet<&str> = inv
            .files
            .iter()
            .filter(|f| inputs_cover_path(&verify_step.inputs, f))
            .map(String::as_str)
            .collect();
        for other in steps {
            for pat in &other.inputs {
                if declared_outputs.contains(pat.as_str()) {
                    continue;
                }
                let matched: Vec<&str> = inv
                    .files
                    .iter()
                    .filter(|f| glob_matches(pat, f))
                    .map(String::as_str)
                    .collect();
                if matched.is_empty() {
                    continue;
                }
                let missing: Vec<&str> = matched
                    .into_iter()
                    .filter(|f| !sandbox_set.contains(f))
                    .collect();
                if !missing.is_empty() {
                    let mut sample = missing
                        .iter()
                        .take(5)
                        .copied()
                        .collect::<Vec<_>>()
                        .join(", ");
                    if missing.len() > 5 {
                        use std::fmt::Write as _;
                        let _ = write!(sample, " (+{} more)", missing.len() - 5);
                    }
                    errors.push(format!(
                        "step `{}` runs xtask pipeline validation but its CAS inputs omit files matched by step `{}` input glob `{pat}`: {sample}",
                        verify_step.name, other.name
                    ));
                }
            }
        }
    }
}

fn validate_sumex_pipeline(root: &Path, pipeline_src: &str) -> Result<usize, String> {
    let steps = parse_sumex_pipeline_steps(pipeline_src)?;
    let inv = build_workspace_inventory(root)?;
    let declared_outputs: BTreeSet<&str> = steps
        .iter()
        .flat_map(|s| s.outputs.iter().map(String::as_str))
        .collect();
    let mut errors = Vec::new();
    for step in &steps {
        validate_step_rules(step, &inv, &declared_outputs, &mut errors);
    }
    validate_verify_step_covers_all_step_globs(&steps, &inv, &declared_outputs, &mut errors);
    validate_mutation_crate_coverage(root, &steps, &inv, &mut errors);
    if !errors.is_empty() {
        return Err(format!(
            ".sumex/pipeline.ts CAS input validation failed ({} issue(s)):\n  - {}",
            errors.len(),
            errors.join("\n  - ")
        ));
    }
    Ok(steps.len())
}

pub(crate) fn check_sumex_pipeline_inputs(root: &Path) -> Result<(), String> {
    let pipeline_path = root.join(".sumex/pipeline.ts");
    let source = fs::read_to_string(&pipeline_path)
        .map_err(|err| format!("failed reading {}: {err}", pipeline_path.display()))?;
    let count = validate_sumex_pipeline(root, &source)?;
    let _ = writeln!(
        io::stdout(),
        "xtask: verified {count} Sumex pipeline step(s) CAS inputs in .sumex/pipeline.ts."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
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

    fn write_file(root: &Path, rel: &str, body: &str) -> Result<(), String> {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&full, body).map_err(|e| e.to_string())
    }

    fn seed_min_workspace(root: &Path) -> Result<(), String> {
        write_file(
            root,
            "Cargo.toml",
            "[workspace]\nmembers = [\"xtask\", \"crates/demo\"]\n",
        )?;
        write_file(root, "Cargo.lock", "")?;
        write_file(root, ".cargo/config.toml", "[alias]\nxtask = \"run\"\n")?;
        write_file(
            root,
            ".cargo/mutants.toml",
            "exclude_globs = [\"xtask/**\"]\n",
        )?;
        write_file(root, "xtask/Cargo.toml", "[package]\nname = \"xtask\"\n")?;
        write_file(root, "xtask/src/main.rs", "fn main() {}\n")?;
        write_file(
            root,
            "crates/demo/Cargo.toml",
            "[package]\nname = \"demo\"\n",
        )?;
        write_file(root, "crates/demo/README.md", "# demo\n")?;
        write_file(
            root,
            "crates/demo/src/lib.rs",
            "const A: &str = include_str!(\"../assets/pack.txt\");\n",
        )?;
        write_file(root, "crates/demo/assets/pack.txt", "ok\n")?;
        write_file(root, "crates/demo/tests/it.rs", "#[test] fn ok() {}\n")?;
        write_file(
            root,
            "fuzz/Cargo.toml",
            "[dependencies]\ndemo = { path = \"../crates/demo\" }\n",
        )?;
        write_file(root, "fuzz/Cargo.lock", "")?;
        write_file(root, "fuzz/fuzz_targets/t.rs", "fn main() {}\n")?;
        write_file(root, "fuzz/corpus/fuzz_core_text_and_paths/seed", "s")?;
        write_file(root, ".sumex/pipeline.ts", "")?;
        write_file(root, "uirapia.toml", "")?;
        write_file(root, ".github/workflows/ci.yml", "")?;
        write_file(root, ".github/workflows/fuzz.yml", "")?;
        write_file(root, "AGENTS.md", "")?;
        write_file(root, "rules/r.yaml", "")?;
        write_file(root, "testdata/corpus/c.py", "")?;
        Ok(())
    }

    #[test]
    fn glob_matches_handles_exact_single_star_and_globstar_boundaries() {
        assert!(glob_matches("Cargo.toml", "Cargo.toml"));
        assert!(glob_matches("./Cargo.toml", "Cargo.toml"));
        assert!(!glob_matches("Cargo.toml", "xtask/Cargo.toml"));
        assert!(glob_matches(
            "crates/*/Cargo.toml",
            "crates/demo/Cargo.toml"
        ));
        assert!(glob_matches("crates/**/Cargo.toml", "crates/Cargo.toml"));
        assert!(glob_matches(
            "crates/**/Cargo.toml",
            "crates/a/b/Cargo.toml"
        ));
        assert!(glob_matches("crates/**/*.rs", "crates/demo/src/lib.rs"));
        assert!(!glob_matches("crates/*.rs", "crates/demo/src/lib.rs"));
        assert!(glob_matches("fuzz/**/*", "fuzz/target/debug/build/gen.rs"));
        assert!(glob_matches(
            "fuzz/**/*.rs",
            "fuzz/target/debug/build/gen.rs"
        ));
        assert!(!glob_matches(
            "fuzz/fuzz_targets/**/*.rs",
            "fuzz/target/debug/build/gen.rs"
        ));
        assert!(glob_matches(
            "fuzz/fuzz_targets/**/*.rs",
            "fuzz/fuzz_targets/a.rs"
        ));
        assert!(glob_matches("xtask/**/*.rs", "xtask/src/main.rs"));
        assert!(glob_matches(
            "crates/**/assets/**/*",
            "crates/demo/assets/a/b.txt"
        ));
        assert!(!glob_matches("site/*.html", "site/nested/a.html"));
        assert!(inputs_cover_path(
            &["Cargo.toml".to_string(), "crates/**/*.rs".to_string()],
            "crates/demo/src/lib.rs"
        ));
        assert!(!inputs_cover_path(
            &["Cargo.toml".to_string()],
            "crates/demo/src/lib.rs"
        ));
    }

    #[test]
    fn parse_sumex_pipeline_steps_handles_comments_nested_braces_and_errors() -> Result<(), String>
    {
        let src = r#"
// SPDX-License-Identifier: Apache-2.0
/* step("commented", {}) */
export default definePipeline({
  steps: [
    evalStep("ignored-eval", { rubric: "step('fake', {})" }),
    step("check", {
      stage: "pre_pr",
      command: ["cargo", "check"],
      inputs: ["Cargo.toml", "Cargo.lock"],
      resources: { vcpus: 2, memory_mb: 1024 },
      outputs: ["dist/macos/**/*"],
    }),
  ],
});
"#;
        let parsed = parse_sumex_pipeline_steps(src)?;
        assert_eq!(parsed.len(), 1);
        if let Some(first) = parsed.first() {
            assert_eq!(first.name, "check");
            assert_eq!(first.stage.as_deref(), Some("pre_pr"));
            assert_eq!(first.command, vec!["cargo", "check"]);
            assert_eq!(first.inputs, vec!["Cargo.toml", "Cargo.lock"]);
            assert_eq!(first.outputs, vec!["dist/macos/**/*"]);
        }

        for bad in [
            "export default {};",
            "step(\"a\", { command: [\"cargo\"], inputs: [\"Cargo.toml\"] }); step(\"a\", { command: [\"cargo\"], inputs: [\"Cargo.toml\"] });",
            "step(\"a\", { inputs: [\"Cargo.toml\"] });",
            "step(\"a\", { command: [\"cargo\"] });",
            "step(\"a\", { command: [\"cargo\"], inputs: [\"Cargo.toml\", \"Cargo.toml\"] });",
            "step(\"a\", { command: [\"cargo\"], inputs: [\"\"] });",
            "step(\"a\", { command: [\"cargo\"], inputs: [\"Cargo.toml\"]",
            "/* unterminated",
        ] {
            assert!(
                parse_sumex_pipeline_steps(bad).is_err(),
                "expected parse rejection for: {bad}"
            );
        }
        Ok(())
    }

    #[test]
    fn discover_crate_compile_includes_resolves_relative_literals() {
        let src = r#"
            const A: &str = include_str!("../assets/pack.txt");
            const B: &[u8] = include_bytes!("sub/data.bin");
        "#;
        assert_eq!(
            discover_crate_compile_includes("crates/demo/src/init.rs", src),
            vec![
                "crates/demo/assets/pack.txt".to_string(),
                "crates/demo/src/sub/data.bin".to_string()
            ]
        );
    }

    #[test]
    fn validate_sumex_pipeline_enforces_required_inputs_leakage_and_outputs() -> Result<(), String>
    {
        let root = temp_dir("uirapia-xtask-sumex")?;
        let _cleanup = Cleanup(root.clone());
        seed_min_workspace(&root)?;

        let clean = r#"
step("check", {
  command: ["cargo", "check"],
  inputs: ["Cargo.toml", "Cargo.lock", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs"],
});
step("fuzz-clippy", {
  command: ["cargo", "clippy", "--manifest-path", "fuzz/Cargo.toml"],
  inputs: ["Cargo.toml", "Cargo.lock", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "fuzz/Cargo.toml", "fuzz/Cargo.lock", "fuzz/fuzz_targets/**/*.rs"],
});
step("cross-build-macos", {
  command: ["cargo", "xtask", "release-macos"],
  inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "xtask/Cargo.toml", "xtask/**/*.rs", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*"],
  outputs: ["dist/macos/**/*"],
});
step("publish-macos-release", {
  stage: "release",
  command: ["cargo", "xtask", "release-macos", "--upload-only"],
  inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "xtask/Cargo.toml", "xtask/**/*.rs", "dist/macos/**/*"],
});
step("test-integration", {
  command: ["cargo", "test", "--workspace", "--tests"],
  inputs: ["Cargo.toml", "Cargo.lock", "uirapia.toml", ".github/workflows/ci.yml", "AGENTS.md", ".sumex/pipeline.ts", "rules/**/*", "testdata/**/*", "fuzz/corpus/**/*", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "crates/**/tests/**/*.rs", "xtask/Cargo.toml", "xtask/**/*.rs"],
});
"#;
        assert_eq!(validate_sumex_pipeline(&root, clean)?, 5);

        let missing_asset = r#"
step("check", {
  command: ["cargo", "check"],
  inputs: ["Cargo.toml", "Cargo.lock", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "xtask/Cargo.toml", "xtask/**/*.rs"],
});
"#;
        assert!(
            validate_sumex_pipeline(&root, missing_asset)
                .err()
                .is_some_and(|e| e.contains("crates/demo/assets/pack.txt"))
        );

        let missing_sumex_in_it = r#"
step("test-integration", {
  command: ["cargo", "test", "--workspace", "--tests"],
  inputs: ["Cargo.toml", "Cargo.lock", "uirapia.toml", ".github/workflows/ci.yml", "AGENTS.md", "rules/**/*", "testdata/**/*", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "crates/**/tests/**/*.rs", "xtask/Cargo.toml", "xtask/**/*.rs"],
});
"#;
        assert!(
            validate_sumex_pipeline(&root, missing_sumex_in_it)
                .err()
                .is_some_and(|e| e.contains(".sumex/pipeline.ts"))
        );

        let fuzz_target_leak = r#"
step("fmt", {
  command: ["cargo", "fmt", "--all", "--", "--check"],
  inputs: ["Cargo.toml", "Cargo.lock", "crates/**/Cargo.toml", "crates/**/*.rs", "xtask/Cargo.toml", "xtask/**/*.rs", "fuzz/Cargo.toml", "fuzz/**/*.rs"],
});
"#;
        assert!(
            validate_sumex_pipeline(&root, fuzz_target_leak)
                .err()
                .is_some_and(|e| e.contains("fuzz/target/"))
        );

        let fuzz_workspace_leak = r#"
step("check", {
  command: ["cargo", "check"],
  inputs: ["Cargo.toml", "Cargo.lock", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs", "fuzz/Cargo.toml"],
});
"#;
        assert!(
            validate_sumex_pipeline(&root, fuzz_workspace_leak)
                .err()
                .is_some_and(|e| e.contains("workspace-only stage"))
        );

        let dead_glob = r#"
step("check", {
  command: ["cargo", "check"],
  inputs: ["Cargo.toml", "Cargo.lock", "does-not-exist/*.rs", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs"],
});
"#;
        assert!(
            validate_sumex_pipeline(&root, dead_glob)
                .err()
                .is_some_and(|e| e.contains("matches 0 tracked workspace files"))
        );
        Ok(())
    }

    fn seed_full_workspace(root: &Path) -> Result<(), String> {
        seed_min_workspace(root)?;
        for rel in [
            "CHANGELOG.md",
            "changelog.d/1.added.md",
            "README.md",
            "deny.toml",
            "LICENSE",
            "NOTICE",
            "SECURITY.md",
            "GOVERNANCE.md",
            "CONTRIBUTING.md",
            "CODE_OF_CONDUCT.md",
            "PRODUCT.md",
            "ROADMAP.md",
            "DESIGN.md",
            "install.sh",
            ".gitattributes",
            "docs/README.md",
            "docs/SUMMARY.md",
            "docs/tutorials/quickstart.md",
            "docs/reference/rules.md",
            "site/index.html",
            "site/404.html",
            "site/mdbook/book.toml",
            "crates/AGENTS.md",
            "rules/AGENTS.md",
            "CLAUDE.md",
            ".mcp.json",
            ".agents/skills.json",
            ".agents/skills/author-ast-rule/assets/rule.schema.json",
            ".agents/subagents/dev.md",
            ".cursor/mcp.json",
            ".vscode/mcp.json",
            ".github/agents/dev.agent.md",
            ".github/copilot-instructions.md",
            ".github/workflows/scorecard.yml",
            "integrations/agent-pack/skills/s/SKILL.md",
            "crates/uirapia-cli/src/init_cmd.rs",
            "crates/uirapia-cli/assets/agent-pack/s/SKILL.md",
        ] {
            write_file(root, rel, "")?;
        }
        Ok(())
    }

    #[test]
    fn validate_sumex_pipeline_covers_all_step_categories_and_target_leak() -> Result<(), String> {
        let root = temp_dir("uirapia-xtask-sumex-all")?;
        let _cleanup = Cleanup(root.clone());
        seed_full_workspace(&root)?;

        let pipeline = r#"
step("changelog-check", { command: ["cargo", "xtask", "changelog", "--check"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "xtask/Cargo.toml", "xtask/**/*.rs", "CHANGELOG.md", "changelog.d/**/*"] });
step("sync-agents-check", { command: ["cargo", "xtask", "sync-agents", "--check"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "xtask/Cargo.toml", "xtask/**/*.rs", "AGENTS.md", "crates/AGENTS.md", "rules/AGENTS.md", "CLAUDE.md", ".mcp.json", ".agents/**/*", ".cursor/**/*", ".vscode/**/*", ".github/agents/**/*", ".github/copilot-instructions.md", "integrations/**/*", "crates/uirapia-cli/src/init_cmd.rs", "crates/uirapia-cli/assets/**/*"] });
step("docs-parity", { command: ["cargo", "xtask", "check-docs"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "xtask/Cargo.toml", "xtask/**/*.rs", "README.md", "CHANGELOG.md", "changelog.d/**/*", ".github/workflows/scorecard.yml", ".github/workflows/fuzz.yml", "fuzz/Cargo.toml", "docs/**/*", "site/**/*", "rules/**/*"] });
step("fmt", { command: ["cargo", "fmt", "--all", "--", "--check"], inputs: ["Cargo.toml", "Cargo.lock", "crates/**/Cargo.toml", "crates/**/*.rs", "xtask/Cargo.toml", "xtask/**/*.rs", "fuzz/Cargo.toml", "fuzz/fuzz_targets/**/*.rs"] });
step("deny", { command: ["cargo", "deny", "check"], inputs: ["Cargo.toml", "Cargo.lock", "deny.toml", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs"] });
step("test-unit", { command: ["cargo", "test", "--workspace", "--lib"], inputs: ["Cargo.toml", "Cargo.lock", "uirapia.toml", ".github/workflows/ci.yml", "AGENTS.md", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs", "rules/**/*", "testdata/**/*"] });
step("coverage", { command: ["cargo", "llvm-cov", "--workspace"], inputs: ["Cargo.toml", "Cargo.lock", "uirapia.toml", ".github/workflows/ci.yml", "AGENTS.md", ".sumex/pipeline.ts", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/tests/**/*.rs", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs", "rules/**/*", "testdata/**/*", "fuzz/corpus/**/*", ".agents/skills/author-ast-rule/assets/rule.schema.json", "docs/tutorials/quickstart.md", "docs/reference/rules.md", "site/index.html", "install.sh"] });
step("coverage-xtask", { command: ["cargo", "llvm-cov", "-p", "xtask"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "xtask/Cargo.toml", "xtask/**/*.rs"] });
step("verify-site", { command: ["cargo", "xtask", "build-site"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "xtask/Cargo.toml", "xtask/**/*.rs", "site/**/*", "docs/**/*"] });
step("sast-uirapia", { command: ["cargo", "run", "--release", "-p", "uirapia", "--", "scan", "."], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "uirapia.toml", "deny.toml", ".gitattributes", "LICENSE", "NOTICE", "README.md", "CHANGELOG.md", "GOVERNANCE.md", "CONTRIBUTING.md", "SECURITY.md", "CODE_OF_CONDUCT.md", "PRODUCT.md", "ROADMAP.md", "DESIGN.md", "install.sh", "changelog.d/**/*", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs", "fuzz/Cargo.toml", "fuzz/Cargo.lock", "fuzz/fuzz_targets/**/*.rs", "docs/**/*", "site/**/*", "rules/**/*", "integrations/**/*", "AGENTS.md", "crates/AGENTS.md", "rules/AGENTS.md", "CLAUDE.md", ".mcp.json", ".agents/**/*", ".cursor/**/*", ".vscode/**/*", ".github/**/*", ".sumex/**/*"] });
step("release-check", { stage: "release", command: ["cargo", "xtask", "release-check"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", ".cargo/mutants.toml", "uirapia.toml", "deny.toml", ".gitattributes", "LICENSE", "NOTICE", "README.md", "CHANGELOG.md", "GOVERNANCE.md", "CONTRIBUTING.md", "SECURITY.md", "CODE_OF_CONDUCT.md", "PRODUCT.md", "ROADMAP.md", "DESIGN.md", "install.sh", "changelog.d/**/*", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs", "fuzz/Cargo.toml", "fuzz/Cargo.lock", "fuzz/fuzz_targets/**/*.rs", "docs/**/*", "site/**/*", "rules/**/*", "testdata/**/*", "fuzz/corpus/**/*", "integrations/**/*", "AGENTS.md", "crates/AGENTS.md", "rules/AGENTS.md", "CLAUDE.md", ".mcp.json", ".agents/**/*", ".cursor/**/*", ".vscode/**/*", ".github/**/*", ".sumex/**/*"] });
step("mutation-core", { stage: "scheduled", command: ["cargo", "mutants", "-p", "demo"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/mutants.toml", "uirapia.toml", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs"] });
step("mutation-engines", { stage: "scheduled", command: ["cargo", "mutants", "-p", "demo"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/mutants.toml", "uirapia.toml", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs", "rules/**/*", "testdata/**/*"] });
step("mutation-sast", { stage: "scheduled", command: ["cargo", "mutants", "-p", "demo"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/mutants.toml", "uirapia.toml", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs", "rules/**/*", "testdata/**/*"] });
step("mutation-protocols-cli", { stage: "scheduled", command: ["cargo", "mutants", "-p", "demo"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/mutants.toml", "uirapia.toml", ".github/workflows/ci.yml", "AGENTS.md", ".sumex/pipeline.ts", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/tests/**/*.rs", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs", "rules/**/*", "testdata/**/*", "fuzz/corpus/**/*", ".agents/skills/author-ast-rule/assets/rule.schema.json", "docs/tutorials/quickstart.md", "docs/reference/rules.md", "site/index.html", "install.sh"] });
step("ossf-scorecard", { stage: "scheduled", command: ["cargo", "xtask", "scorecard-local"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "uirapia.toml", "deny.toml", ".gitattributes", "LICENSE", "NOTICE", "README.md", "CHANGELOG.md", "GOVERNANCE.md", "CONTRIBUTING.md", "SECURITY.md", "CODE_OF_CONDUCT.md", "PRODUCT.md", "ROADMAP.md", "DESIGN.md", "install.sh", "changelog.d/**/*", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs", "fuzz/Cargo.toml", "fuzz/Cargo.lock", "fuzz/fuzz_targets/**/*.rs", "docs/**/*", "site/**/*", "rules/**/*", "testdata/**/*", "fuzz/corpus/**/*", "integrations/**/*", ".github/**/*", ".sumex/**/*"] });
"#;
        write_file(&root, ".sumex/pipeline.ts", pipeline)?;
        check_sumex_pipeline_inputs(&root)?;

        let missing_mutant_crate = r#"
step("mutation-core", {
  stage: "scheduled",
  command: ["cargo", "mutants", "--package=other"],
  inputs: ["Cargo.toml", "Cargo.lock", ".cargo/mutants.toml", "uirapia.toml", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs"],
});
"#;
        assert!(
            validate_sumex_pipeline(&root, missing_mutant_crate)
                .err()
                .is_some_and(|e| e.contains("omit workspace crate `demo`"))
        );

        let root_target_leak = r#"
step("check", {
  command: ["cargo", "check"],
  inputs: ["Cargo.toml", "Cargo.lock", "target/**/*", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs"],
});
"#;
        assert!(
            validate_sumex_pipeline(&root, root_target_leak)
                .err()
                .is_some_and(|e| e.contains("leaks `target/` build artifacts"))
        );
        Ok(())
    }

    #[test]
    fn validate_verify_step_enforces_sandbox_parity_with_other_steps() -> Result<(), String> {
        let root = temp_dir("uirapia-xtask-sumex-verify-parity")?;
        let _cleanup = Cleanup(root.clone());
        seed_full_workspace(&root)?;
        write_file(&root, "extra.toml", "key = 1\n")?;

        let verify_omits_extra = r#"
step("produce", { command: ["tool"], inputs: ["Cargo.toml"], outputs: ["dist/out/**/*"] });
step("custom", { command: ["tool"], inputs: ["extra.toml", "dist/out/**/*", "missing-file.txt"] });
step("verify-all", { command: ["cargo", "xtask", "verify"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "xtask/Cargo.toml", "xtask/**/*.rs"] });
"#;
        let err = validate_sumex_pipeline(&root, verify_omits_extra)
            .err()
            .unwrap_or_default();
        assert!(
            err.contains(
                "step `verify-all` runs xtask pipeline validation but its CAS inputs omit files matched by step `custom` input glob `extra.toml`"
            ),
            "unexpected error: {err}"
        );
        assert!(
            !err.contains("omit files matched by step `custom` input glob `dist/out/**/*`"),
            "declared outputs must not be flagged: {err}"
        );
        assert!(
            !err.contains("omit files matched by step `custom` input glob `missing-file.txt`"),
            "dead globs must not duplicate in verify parity check: {err}"
        );

        let verify_covers_extra = r#"
step("produce", { command: ["tool"], inputs: ["Cargo.toml"], outputs: ["dist/out/**/*"] });
step("custom", { command: ["tool"], inputs: ["extra.toml", "dist/out/**/*"] });
step("verify-all", { command: ["cargo", "xtask", "verify"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "xtask/Cargo.toml", "xtask/**/*.rs", "extra.toml"] });
"#;
        validate_sumex_pipeline(&root, verify_covers_extra)?;

        let release_omits_mutants = r#"
step("mutation-core", { stage: "scheduled", command: ["cargo", "mutants", "-p", "demo"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/mutants.toml", "uirapia.toml", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs"] });
step("release-check", { stage: "release", command: ["cargo", "xtask", "release-check"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "uirapia.toml", "deny.toml", ".gitattributes", "LICENSE", "NOTICE", "README.md", "CHANGELOG.md", "GOVERNANCE.md", "CONTRIBUTING.md", "SECURITY.md", "CODE_OF_CONDUCT.md", "PRODUCT.md", "ROADMAP.md", "DESIGN.md", "install.sh", "changelog.d/**/*", "crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*", "xtask/Cargo.toml", "xtask/**/*.rs", "fuzz/Cargo.toml", "fuzz/Cargo.lock", "fuzz/fuzz_targets/**/*.rs", "docs/**/*", "site/**/*", "rules/**/*", "testdata/**/*", "fuzz/corpus/**/*", "integrations/**/*", "AGENTS.md", "crates/AGENTS.md", "rules/AGENTS.md", "CLAUDE.md", ".mcp.json", ".agents/**/*", ".cursor/**/*", ".vscode/**/*", ".github/**/*", ".sumex/**/*"] });
"#;
        let rc_err = validate_sumex_pipeline(&root, release_omits_mutants)
            .err()
            .unwrap_or_default();
        assert!(
            rc_err.contains(
                "step `release-check` missing required CAS input covering `.cargo/mutants.toml`"
            ) && rc_err.contains(
                "omit files matched by step `mutation-core` input glob `.cargo/mutants.toml`"
            ),
            "unexpected release-check error: {rc_err}"
        );

        let scorecard_omits_deny = r#"
step("ossf-scorecard", { stage: "scheduled", command: ["cargo", "xtask", "scorecard-local"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "xtask/Cargo.toml", "xtask/**/*.rs"] });
"#;
        let sc_err = validate_sumex_pipeline(&root, scorecard_omits_deny)
            .err()
            .unwrap_or_default();
        assert!(
            sc_err
                .contains("step `ossf-scorecard` missing required CAS input covering `deny.toml`"),
            "unexpected ossf-scorecard error: {sc_err}"
        );
        Ok(())
    }

    #[test]
    fn validate_verify_step_rejects_partial_glob_overlap_and_lists_missing_files()
    -> Result<(), String> {
        let root = temp_dir("uirapia-xtask-sumex-partial-glob")?;
        let _cleanup = Cleanup(root.clone());
        seed_full_workspace(&root)?;
        write_file(&root, "scripts/a.md", "# doc\n")?;
        write_file(&root, "scripts/b.py", "x = 1\n")?;

        let partial = r#"
step("custom", { command: ["tool"], inputs: ["scripts/**/*"] });
step("verify-all", { command: ["cargo", "xtask", "verify"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "xtask/Cargo.toml", "xtask/**/*.rs", "scripts/a.md"] });
"#;
        let err = validate_sumex_pipeline(&root, partial)
            .err()
            .unwrap_or_default();
        assert!(
            err.contains(
                "step `verify-all` runs xtask pipeline validation but its CAS inputs omit files matched by step `custom` input glob `scripts/**/*`: scripts/b.py"
            ),
            "expected partial overlap error naming scripts/b.py, got: {err}"
        );

        let full_glob = r#"
step("custom", { command: ["tool"], inputs: ["scripts/**/*"] });
step("verify-all", { command: ["cargo", "xtask", "verify"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "xtask/Cargo.toml", "xtask/**/*.rs", "scripts/**/*"] });
"#;
        validate_sumex_pipeline(&root, full_glob)?;
        let full_explicit = r#"
step("custom", { command: ["tool"], inputs: ["scripts/**/*"] });
step("verify-all", { command: ["cargo", "xtask", "verify"], inputs: ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "xtask/Cargo.toml", "xtask/**/*.rs", "scripts/a.md", "scripts/b.py"] });
"#;
        validate_sumex_pipeline(&root, full_explicit)?;
        Ok(())
    }

    #[test]
    fn parse_and_validate_const_array_spreads_msrv_and_binary_size() -> Result<(), String> {
        let src = r#"
const NON_ARRAY = "ignored";
const BASE: readonly string[] = ["Cargo.toml", "Cargo.lock"] as const;
const EXTENDED = [...BASE, "xtask/Cargo.toml", "xtask/**/*.rs"] as const;
step("custom", {
  command: ["cargo", "check"],
  inputs: [...EXTENDED, ".cargo/config.toml"],
});
"#;
        let parsed = parse_sumex_pipeline_steps(src)?;
        assert_eq!(parsed.len(), 1);
        if let Some(first) = parsed.first() {
            assert_eq!(
                first.inputs,
                vec![
                    "Cargo.toml",
                    "Cargo.lock",
                    "xtask/Cargo.toml",
                    "xtask/**/*.rs",
                    ".cargo/config.toml",
                ]
            );
        }

        for bad in [
            r#"step("a", { command: ["c"], inputs: [...MISSING] });"#,
            r#"const A = ["Cargo.toml"]; const A = ["Cargo.lock"]; step("a", { command: ["c"], inputs: [...A] });"#,
            r#"const A = ["Cargo.toml"]; step("a", { command: ["c"], inputs: [...A, "Cargo.toml"] });"#,
        ] {
            assert!(
                parse_sumex_pipeline_steps(bad).is_err(),
                "expected rejection for: {bad}"
            );
        }

        let root = temp_dir("uirapia-xtask-sumex-msrv-size")?;
        let _cleanup = Cleanup(root.clone());
        seed_min_workspace(&root)?;
        let pipeline = r#"
const BASE = ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "xtask/Cargo.toml", "xtask/**/*.rs"] as const;
const CRATES = ["crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*"] as const;
const FUZZ = ["fuzz/Cargo.toml", "fuzz/Cargo.lock", "fuzz/fuzz_targets/**/*.rs"] as const;
step("msrv", { command: ["cargo", "xtask", "check-msrv"], inputs: [...BASE, ...CRATES, ...FUZZ] });
step("binary-size", { command: ["cargo", "xtask", "check-binary-size", "--build"], inputs: [...BASE, ...CRATES] });
"#;
        assert_eq!(validate_sumex_pipeline(&root, pipeline)?, 2);

        let msrv_missing_fuzz = r#"
const BASE = ["Cargo.toml", "Cargo.lock", ".cargo/config.toml", "xtask/Cargo.toml", "xtask/**/*.rs"] as const;
const CRATES = ["crates/**/Cargo.toml", "crates/**/*.rs", "crates/**/*.md", "crates/**/assets/**/*"] as const;
step("msrv", { command: ["cargo", "xtask", "check-msrv"], inputs: [...BASE, ...CRATES] });
"#;
        assert!(
            validate_sumex_pipeline(&root, msrv_missing_fuzz)
                .err()
                .is_some_and(|e| e.contains("fuzz/Cargo.toml"))
        );
        Ok(())
    }
}
