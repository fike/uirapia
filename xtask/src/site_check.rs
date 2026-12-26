// SPDX-License-Identifier: Apache-2.0

//! Deterministic validator for compiled static site HTML, internal links/anchors,
//! SVG assets, and source Markdown Mermaid fences.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SiteCheckSummary {
    pub(crate) html_files: usize,
    pub(crate) internal_refs: usize,
    pub(crate) svg_files: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HtmlTag {
    name: String,
    attrs: Vec<(String, String)>,
}

impl HtmlTag {
    fn attr(&self, target: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == target)
            .map(|(_, v)| v.as_str())
    }
}

pub(crate) fn validate_built_site(root: &Path, out_dir: &Path) -> Result<SiteCheckSummary, String> {
    crate::release_check::check_defensive_js(root)?;

    let index_html = read_text(&out_dir.join("index.html"))?;
    let not_found_html = read_text(&out_dir.join("404.html"))?;
    let docs_not_found_html = read_text(&out_dir.join("docs/404.html"))?;
    let book_css = read_text(&root.join("site/mdbook/theme/uirapia-book.css"))?;
    crate::release_check::check_site_html_hygiene(
        &index_html,
        &not_found_html,
        &docs_not_found_html,
        &book_css,
    )?;

    for (label, html) in [("index.html", &index_html), ("404.html", &not_found_html)] {
        if html.contains("<code class=\"language-mermaid\">") {
            return Err(format!(
                "{}/{label} contains an unrendered Mermaid code block",
                out_dir.display()
            ));
        }
    }

    crate::release_check::check_built_docs_html_parity(root, &out_dir.join("docs"))?;
    let (html_files, internal_refs) = check_built_html_links(out_dir)?;
    let svg_files = check_svg_dir(out_dir)?;
    Ok(SiteCheckSummary {
        html_files,
        internal_refs,
        svg_files,
    })
}

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|err| format!("failed reading {}: {err}", path.display()))
}

fn collect_files_with_ext(
    dir: &Path,
    target_ext: &str,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let entries =
        fs::read_dir(dir).map_err(|err| format!("failed reading {}: {err}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|err| err.to_string())?.path();
        if path.is_dir() {
            collect_files_with_ext(&path, target_ext, out)?;
        } else if path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case(target_ext))
        {
            out.push(path);
        }
    }
    Ok(())
}

fn is_ascii_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'.')
}

fn skip_ws(bytes: &[u8], mut cursor: usize) -> usize {
    while let Some(&byte) = bytes.get(cursor) {
        if byte.is_ascii_whitespace() {
            cursor += 1;
        } else {
            break;
        }
    }
    cursor
}

fn find_bytes_case_insensitive(haystack: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || start >= haystack.len() {
        return None;
    }
    let end_limit = haystack.len().checked_sub(needle.len())?;
    let mut pos = start;
    while pos <= end_limit {
        let slice = haystack.get(pos..pos + needle.len())?;
        if slice.eq_ignore_ascii_case(needle) {
            return Some(pos);
        }
        pos += 1;
    }
    None
}

fn skip_raw_element_body(bytes: &[u8], start: usize, tag_name: &str) -> usize {
    let needle = format!("</{tag_name}");
    let mut search_from = start;
    while let Some(found) = find_bytes_case_insensitive(bytes, search_from, needle.as_bytes()) {
        let after = found + needle.len();
        let next = bytes.get(after).copied();
        if matches!(next, Some(b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r')) {
            if let Some(close_rel) = bytes
                .get(after..)
                .and_then(|s| s.iter().position(|&c| c == b'>'))
            {
                return after + close_rel + 1;
            }
            return bytes.len();
        }
        search_from = after;
    }
    bytes.len()
}

fn parse_attr_value(bytes: &[u8], mut cursor: usize) -> (String, usize) {
    cursor = skip_ws(bytes, cursor);
    match bytes.get(cursor).copied() {
        Some(quote @ (b'"' | b'\'')) => {
            let val_start = cursor + 1;
            let mut pos = val_start;
            while let Some(&byte) = bytes.get(pos) {
                if byte == quote {
                    let raw = bytes.get(val_start..pos).unwrap_or(&[]);
                    return (String::from_utf8_lossy(raw).into_owned(), pos + 1);
                }
                pos += 1;
            }
            let raw = bytes.get(val_start..).unwrap_or(&[]);
            (String::from_utf8_lossy(raw).into_owned(), bytes.len())
        }
        Some(_) => {
            let val_start = cursor;
            let mut pos = val_start;
            while let Some(&byte) = bytes.get(pos) {
                if byte.is_ascii_whitespace() || byte == b'>' {
                    break;
                }
                pos += 1;
            }
            let raw = bytes.get(val_start..pos).unwrap_or(&[]);
            (String::from_utf8_lossy(raw).into_owned(), pos)
        }
        None => (String::new(), cursor),
    }
}

fn parse_opening_tag(bytes: &[u8], lt_pos: usize) -> Option<(HtmlTag, usize)> {
    let name_start = lt_pos + 1;
    let first = bytes.get(name_start).copied()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    let mut cursor = name_start;
    while let Some(&byte) = bytes.get(cursor) {
        if is_ascii_ident_byte(byte) {
            cursor += 1;
        } else {
            break;
        }
    }
    let tag_name = String::from_utf8_lossy(bytes.get(name_start..cursor)?).to_ascii_lowercase();
    let mut attrs = Vec::new();
    loop {
        cursor = skip_ws(bytes, cursor);
        let Some(&byte) = bytes.get(cursor) else {
            break;
        };
        if byte == b'>' {
            cursor += 1;
            break;
        }
        if byte == b'/' && bytes.get(cursor + 1) == Some(&b'>') {
            cursor += 2;
            break;
        }
        let attr_start = cursor;
        while let Some(&ch) = bytes.get(cursor) {
            if is_ascii_ident_byte(ch) {
                cursor += 1;
            } else {
                break;
            }
        }
        if cursor == attr_start {
            cursor += 1;
            continue;
        }
        let attr_name = String::from_utf8_lossy(bytes.get(attr_start..cursor).unwrap_or(&[]))
            .to_ascii_lowercase();
        let after_ws = skip_ws(bytes, cursor);
        let (attr_val, next_cursor) = if bytes.get(after_ws) == Some(&b'=') {
            parse_attr_value(bytes, after_ws + 1)
        } else {
            (String::new(), cursor)
        };
        attrs.push((attr_name, attr_val));
        cursor = next_cursor;
    }
    Some((
        HtmlTag {
            name: tag_name,
            attrs,
        },
        cursor,
    ))
}

fn scan_html_tags(html: &str) -> Vec<HtmlTag> {
    let bytes = html.as_bytes();
    let mut tags = Vec::new();
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        let Some(rel_lt) = bytes
            .get(cursor..)
            .and_then(|s| s.iter().position(|&c| c == b'<'))
        else {
            break;
        };
        let lt_pos = cursor + rel_lt;
        if bytes.get(lt_pos..lt_pos + 4) == Some(b"<!--") {
            cursor = find_bytes_case_insensitive(bytes, lt_pos + 4, b"-->")
                .map_or(bytes.len(), |end| end + 3);
            continue;
        }
        if bytes.get(lt_pos + 1) == Some(&b'!') || bytes.get(lt_pos + 1) == Some(&b'?') {
            cursor = bytes
                .get(lt_pos + 2..)
                .and_then(|s| s.iter().position(|&c| c == b'>'))
                .map_or(bytes.len(), |end| lt_pos + 2 + end + 1);
            continue;
        }
        if let Some((tag, next_pos)) = parse_opening_tag(bytes, lt_pos) {
            let skip_body = tag.name == "script" || tag.name == "style";
            let raw_name = tag.name.clone();
            tags.push(tag);
            cursor = if skip_body {
                skip_raw_element_body(bytes, next_pos, &raw_name)
            } else {
                next_pos
            };
        } else {
            cursor = lt_pos + 1;
        }
    }
    tags
}

fn decode_basic_entities(raw: &str) -> String {
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut pos = 0usize;
    while let Some(&byte) = bytes.get(pos) {
        if byte == b'%'
            && let Some(hi) = bytes.get(pos + 1).copied().and_then(hex_nibble)
            && let Some(lo) = bytes.get(pos + 2).copied().and_then(hex_nibble)
        {
            out.push((hi << 4) | lo);
            pos += 3;
        } else {
            out.push(byte);
            pos += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_external_or_ignored_ref(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    value.is_empty()
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("mailto:")
        || lower.starts_with("data:")
        || lower.starts_with("javascript:")
        || lower.starts_with("tel:")
        || lower.starts_with("blob:")
        || lower.starts_with("about:")
        || lower.starts_with("//")
}

fn normalize_rel_path(base: &Path, relative: &str) -> Result<PathBuf, String> {
    let mut parts: Vec<String> = Vec::new();
    for comp in base.components() {
        if let Component::Normal(seg) = comp {
            parts.push(seg.to_string_lossy().into_owned());
        }
    }
    for comp in Path::new(relative).components() {
        match comp {
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(format!("path `{relative}` escapes site root"));
                }
            }
            Component::Normal(seg) => {
                parts.push(seg.to_string_lossy().into_owned());
            }
        }
    }
    let mut out = PathBuf::new();
    for seg in parts {
        out.push(seg);
    }
    Ok(out)
}

fn base_dir_from_href(base_href: &str) -> PathBuf {
    let stripped = base_href
        .strip_prefix("/uirapia/")
        .or_else(|| base_href.strip_prefix('/'))
        .unwrap_or(base_href);
    normalize_rel_path(Path::new(""), stripped).unwrap_or_default()
}

fn resolve_site_target(
    source_rel: &Path,
    base_href: Option<&str>,
    decoded_path: &str,
) -> Result<PathBuf, String> {
    if decoded_path.is_empty() {
        return Ok(source_rel.to_path_buf());
    }
    if decoded_path == "/uirapia" || decoded_path == "/uirapia/" {
        return Ok(PathBuf::new());
    }
    if let Some(sub) = decoded_path.strip_prefix("/uirapia/") {
        return normalize_rel_path(Path::new(""), sub);
    }
    if let Some(sub) = decoded_path.strip_prefix('/') {
        return normalize_rel_path(Path::new(""), sub);
    }
    let base_dir = base_href.map_or_else(
        || {
            source_rel
                .parent()
                .map_or_else(PathBuf::new, Path::to_path_buf)
        },
        base_dir_from_href,
    );
    normalize_rel_path(&base_dir, decoded_path)
}

fn collect_html_ids_and_base(tags: &[HtmlTag]) -> (BTreeSet<String>, Option<String>) {
    let mut ids = BTreeSet::new();
    let mut base_href = None;
    for tag in tags {
        if tag.name == "base"
            && base_href.is_none()
            && let Some(href) = tag.attr("href")
        {
            base_href = Some(href.trim().to_string());
        }
        for key in ["id", "name"] {
            if let Some(val) = tag.attr(key) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    ids.insert(trimmed.to_string());
                    let decoded = decode_basic_entities(trimmed);
                    if decoded != trimmed {
                        ids.insert(decoded);
                    }
                }
            }
        }
    }
    (ids, base_href)
}

fn ref_attr_for_tag(tag_name: &str) -> Option<&'static str> {
    match tag_name {
        "a" | "link" | "area" => Some("href"),
        "img" | "script" | "source" | "iframe" | "embed" => Some("src"),
        _ => None,
    }
}

pub(crate) fn check_built_html_links(out_dir: &Path) -> Result<(usize, usize), String> {
    let mut files = Vec::new();
    collect_files_with_ext(out_dir, "html", &mut files)?;
    files.sort();
    if files.is_empty() {
        return Err(format!("no HTML files found under {}", out_dir.display()));
    }

    let mut parsed_pages: Vec<(PathBuf, Vec<HtmlTag>, Option<String>)> =
        Vec::with_capacity(files.len());
    let mut ids_by_file: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
    for path in &files {
        let rel = path
            .strip_prefix(out_dir)
            .map_err(|err| err.to_string())?
            .to_path_buf();
        let html = read_text(path)?;
        let tags = scan_html_tags(&html);
        let (ids, base_href) = collect_html_ids_and_base(&tags);
        ids_by_file.insert(rel.clone(), ids);
        parsed_pages.push((rel, tags, base_href));
    }

    let mut refs_checked = 0usize;
    let mut errors = Vec::new();
    for (rel, tags, base_href) in &parsed_pages {
        validate_page_refs(
            out_dir,
            rel,
            tags,
            base_href.as_deref(),
            &ids_by_file,
            &mut refs_checked,
            &mut errors,
        );
    }

    if !errors.is_empty() {
        let shown: Vec<&str> = errors.iter().take(25).map(String::as_str).collect();
        let suffix = if errors.len() > 25 {
            format!("\n  ... and {} more", errors.len() - 25)
        } else {
            String::new()
        };
        return Err(format!(
            "compiled HTML contains {} broken internal link(s)/anchor(s):\n  - {}{suffix}",
            errors.len(),
            shown.join("\n  - ")
        ));
    }
    Ok((files.len(), refs_checked))
}

fn validate_page_refs(
    out_dir: &Path,
    rel: &Path,
    tags: &[HtmlTag],
    base_href: Option<&str>,
    ids_by_file: &BTreeMap<PathBuf, BTreeSet<String>>,
    refs_checked: &mut usize,
    errors: &mut Vec<String>,
) {
    for tag in tags {
        let Some(attr_name) = ref_attr_for_tag(&tag.name) else {
            continue;
        };
        let Some(raw_attr) = tag.attr(attr_name) else {
            continue;
        };
        let trimmed = decode_basic_entities(raw_attr.trim());
        if is_external_or_ignored_ref(&trimmed) {
            continue;
        }
        *refs_checked += 1;
        let (path_and_query, frag_opt) = match trimmed.split_once('#') {
            Some((left, frag)) => (left, Some(frag)),
            None => (trimmed.as_str(), None),
        };
        let raw_path = path_and_query
            .split_once('?')
            .map_or(path_and_query, |(left, _)| left);
        let decoded_path = percent_decode(raw_path);
        let mut target = match resolve_site_target(rel, base_href, &decoded_path) {
            Ok(resolved) => resolved,
            Err(err) => {
                errors.push(format!(
                    "{}: `{attr_name}=\"{trimmed}\"` ({err})",
                    rel.display()
                ));
                continue;
            }
        };
        let full_target = out_dir.join(&target);
        if target.as_os_str().is_empty() || decoded_path.ends_with('/') || full_target.is_dir() {
            target.push("index.html");
        }
        if !out_dir.join(&target).is_file() {
            errors.push(format!(
                "{}: `{attr_name}=\"{trimmed}\"` -> missing `{}`",
                rel.display(),
                target.display()
            ));
            continue;
        }
        if let Some(frag) = frag_opt
            && !frag.is_empty()
            && target
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("html"))
        {
            let decoded_frag = percent_decode(frag);
            let known_ids = ids_by_file.get(&target);
            let found =
                known_ids.is_some_and(|set| set.contains(frag) || set.contains(&decoded_frag));
            if !found {
                errors.push(format!(
                    "{}: `{attr_name}=\"{trimmed}\"` -> missing anchor `#{frag}` in `{}`",
                    rel.display(),
                    target.display()
                ));
            }
        }
    }
}

fn parse_viewbox(raw: &str) -> Result<(f64, f64, f64, f64), String> {
    let nums: Vec<f64> = raw
        .split(|ch: char| ch.is_ascii_whitespace() || ch == ',')
        .filter(|tok| !tok.is_empty())
        .map(|tok| {
            tok.parse::<f64>()
                .map_err(|_| format!("invalid viewBox number `{tok}`"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let [min_x, min_y, width, height] = nums.as_slice() else {
        return Err(format!("viewBox `{raw}` must contain exactly 4 numbers"));
    };
    if !min_x.is_finite() || !min_y.is_finite() || !width.is_finite() || !height.is_finite() {
        return Err(format!("viewBox `{raw}` must contain finite numbers"));
    }
    if *width <= 0.0 || *height <= 0.0 {
        return Err(format!("viewBox `{raw}` width and height must be positive"));
    }
    Ok((*min_x, *min_y, *width, *height))
}

pub(crate) fn validate_svg_markup(path: &Path, svg: &str) -> Result<(), String> {
    let lower = svg.to_ascii_lowercase();
    if !lower.contains("<svg") || !lower.contains("</svg>") {
        return Err(format!(
            "{} missing `<svg>` root element or closing `</svg>`",
            path.display()
        ));
    }
    for banned in ["<script", "javascript:", "onload=", "onclick=", "onerror="] {
        if lower.contains(banned) {
            return Err(format!(
                "{} contains forbidden active SVG token `{banned}`",
                path.display()
            ));
        }
    }
    let tags = scan_html_tags(svg);
    let root_svg = tags
        .iter()
        .find(|tag| tag.name == "svg")
        .ok_or_else(|| format!("{} missing parseable `<svg>` opening tag", path.display()))?;
    let is_svg_webfont = tags.iter().any(|tag| tag.name == "font-face")
        && !tags.iter().any(|tag| tag.name == "text");
    let viewbox = if is_svg_webfont {
        None
    } else {
        let viewbox_raw = root_svg
            .attr("viewbox")
            .ok_or_else(|| format!("{} missing `viewBox` attribute", path.display()))?;
        let parsed =
            parse_viewbox(viewbox_raw).map_err(|err| format!("{}: {err}", path.display()))?;
        if root_svg.attr("role") == Some("img") && !tags.iter().any(|tag| tag.name == "title") {
            return Err(format!(
                "{} sets `role=\"img\"` without a `<title>` element",
                path.display()
            ));
        }
        Some(parsed)
    };

    let mut seen_ids = BTreeSet::new();
    let has_group_transform = tags
        .iter()
        .any(|tag| tag.name == "g" && tag.attr("transform").is_some());
    for tag in &tags {
        if let Some(id_val) = tag.attr("id")
            && !id_val.trim().is_empty()
            && !seen_ids.insert(id_val.trim().to_string())
        {
            return Err(format!(
                "{} defines duplicate `id=\"{}\"`",
                path.display(),
                id_val.trim()
            ));
        }
        if let Some((min_x, min_y, width, height)) = viewbox
            && tag.name == "text"
            && !has_group_transform
            && tag.attr("transform").is_none()
            && let Some(pos_x) = tag.attr("x").and_then(|v| v.trim().parse::<f64>().ok())
            && let Some(pos_y) = tag.attr("y").and_then(|v| v.trim().parse::<f64>().ok())
            && (pos_x < min_x || pos_x > min_x + width || pos_y < min_y || pos_y > min_y + height)
        {
            return Err(format!(
                "{} has `<text>` anchor ({pos_x}, {pos_y}) outside viewBox ({min_x}, {min_y}, {width}, {height})",
                path.display()
            ));
        }
    }
    Ok(())
}

pub(crate) fn check_svg_dir(dir: &Path) -> Result<usize, String> {
    if !dir.is_dir() {
        return Ok(0);
    }
    let mut files = Vec::new();
    collect_files_with_ext(dir, "svg", &mut files)?;
    files.sort();
    for path in &files {
        let svg = read_text(path)?;
        validate_svg_markup(path, &svg)?;
    }
    Ok(files.len())
}

fn parse_fence_marker(line: &str) -> Option<(u8, usize, &str)> {
    let trimmed = line.trim_start();
    let first = *trimmed.as_bytes().first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let count = trimmed.bytes().take_while(|&b| b == first).count();
    if count < 3 {
        return None;
    }
    let info = trimmed.get(count..).unwrap_or("").trim();
    Some((first, count, info))
}

pub(crate) fn check_docs_no_raw_mermaid(docs_dir: &Path) -> Result<usize, String> {
    if !docs_dir.is_dir() {
        return Ok(0);
    }
    let mut files = Vec::new();
    collect_files_with_ext(docs_dir, "md", &mut files)?;
    files.sort();
    for path in &files {
        let content = read_text(path)?;
        let mut active_fence: Option<(u8, usize)> = None;
        for (idx, line) in content.lines().enumerate() {
            if let Some((ch, count, info)) = parse_fence_marker(line) {
                match active_fence {
                    None => {
                        let lang = info
                            .split_whitespace()
                            .next()
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        if lang == "mermaid" {
                            return Err(format!(
                                "{}:{}: raw `mermaid` fence is not rendered by mdBook (commit an SVG under `docs/assets/` instead)",
                                path.display(),
                                idx + 1
                            ));
                        }
                        active_fence = Some((ch, count));
                    }
                    Some((open_ch, open_count))
                        if ch == open_ch && count >= open_count && info.is_empty() =>
                    {
                        active_fence = None;
                    }
                    Some(_) => {}
                }
            }
        }
    }
    Ok(files.len())
}

#[cfg(test)]
mod tests {
    use super::{
        check_built_html_links, check_docs_no_raw_mermaid, check_svg_dir, percent_decode,
        resolve_site_target, scan_html_tags, validate_svg_markup,
    };
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempCleanup(PathBuf);
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mk_tmp(prefix: &str) -> Result<PathBuf, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    fn write_rel(root: &Path, rel: &str, body: &str) -> Result<(), String> {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(full, body).map_err(|e| e.to_string())
    }

    #[test]
    fn scan_html_tags_skips_comments_and_script_bodies_but_reads_script_src() {
        let html = r#"<!-- <a href="ignored.html"> --><script src="app.js">const s = '<a href="nope.html">';</script><style>.x{content:"<img src='no.png'>"}</style><a href='page.html' id=hero>Hi</a>"#;
        let tags = scan_html_tags(html);
        assert_eq!(tags.len(), 3);
        assert_eq!(tags.first().and_then(|t| t.attr("src")), Some("app.js"));
        assert_eq!(tags.get(2).and_then(|t| t.attr("href")), Some("page.html"));
        assert_eq!(tags.get(2).and_then(|t| t.attr("id")), Some("hero"));
    }

    #[test]
    fn percent_decode_and_resolve_site_target_cover_all_forms() -> Result<(), String> {
        assert_eq!(percent_decode("hello%20world%2Ftest"), "hello world/test");
        assert_eq!(percent_decode("bad%zz"), "bad%zz");
        assert_eq!(
            resolve_site_target(Path::new("docs/a.html"), None, "")?,
            PathBuf::from("docs/a.html")
        );
        assert_eq!(
            resolve_site_target(Path::new("docs/a.html"), None, "../styles/main.css")?,
            PathBuf::from("styles/main.css")
        );
        assert_eq!(
            resolve_site_target(Path::new("docs/404.html"), None, "/uirapia/assets/a.svg")?,
            PathBuf::from("assets/a.svg")
        );
        assert_eq!(
            resolve_site_target(Path::new("docs/404.html"), None, "/uirapia")?,
            PathBuf::new()
        );
        assert_eq!(
            resolve_site_target(Path::new("docs/404.html"), None, "/uirapia/")?,
            PathBuf::new()
        );
        assert_eq!(
            resolve_site_target(
                Path::new("docs/nested/404.html"),
                Some("/uirapia/docs/"),
                "ref/cli.html"
            )?,
            PathBuf::from("docs/ref/cli.html")
        );
        assert!(resolve_site_target(Path::new("index.html"), None, "../outside.html").is_err());
        Ok(())
    }

    #[test]
    fn check_built_html_links_accepts_valid_site_and_rejects_broken_targets() -> Result<(), String>
    {
        let dir = mk_tmp("uirapia-site-links")?;
        let _cleanup = TempCleanup(dir.clone());
        write_rel(
            &dir,
            "index.html",
            r##"<a href="/uirapia/">Root</a><a href="docs/#intro">Docs</a><a href="docs/ref/cli.html#flags">CLI</a><a href="#top">Top</a><a href="https://example.com">Ext</a><a href="mailto:a@b.c">Mail</a><link rel="stylesheet" href="styles/main.css?v=123"><img src="/uirapia/assets/logo.svg"><section id="top"></section>"##,
        )?;
        write_rel(
            &dir,
            "docs/index.html",
            r#"<h1 id="intro">Intro</h1><a href="../">Home</a>"#,
        )?;
        write_rel(&dir, "docs/ref/cli.html", r#"<h2 id="flags">Flags</h2>"#)?;
        write_rel(&dir, "styles/main.css", "body{}")?;
        write_rel(
            &dir,
            "assets/logo.svg",
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"></svg>"#,
        )?;

        let (html_count, ref_count) = check_built_html_links(&dir)?;
        assert_eq!(html_count, 3);
        assert!(ref_count >= 6);

        write_rel(&dir, "bad.html", r#"<a href="missing.html">Nope</a>"#)?;
        assert!(
            check_built_html_links(&dir)
                .err()
                .is_some_and(|e| e.contains("missing `missing.html`"))
        );
        let _ = fs::remove_file(dir.join("bad.html"));

        write_rel(&dir, "bad_anchor.html", r#"<a href="docs/#nope">Nope</a>"#)?;
        assert!(
            check_built_html_links(&dir)
                .err()
                .is_some_and(|e| e.contains("missing anchor `#nope`"))
        );
        let _ = fs::remove_file(dir.join("bad_anchor.html"));

        write_rel(&dir, "escape.html", r#"<a href="../../etc/passwd">Esc</a>"#)?;
        assert!(
            check_built_html_links(&dir)
                .err()
                .is_some_and(|e| e.contains("escapes site root"))
        );
        Ok(())
    }

    #[test]
    fn validate_svg_markup_and_dir_enforce_safety_bounds_and_ids() -> Result<(), String> {
        let dir = mk_tmp("uirapia-site-svg")?;
        let _cleanup = TempCleanup(dir.clone());
        let good = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 50" role="img"><title id="t">Ok</title><text x="20" y="30">Label</text></svg>"#;
        write_rel(&dir, "ok.svg", good)?;
        let webfont = r#"<svg xmlns="http://www.w3.org/2000/svg"><defs><font id="fa"><font-face font-family="FontAwesome"/><glyph unicode="a"/></font></defs></svg>"#;
        write_rel(&dir, "webfont.svg", webfont)?;
        assert_eq!(check_svg_dir(&dir)?, 2);

        for bad in [
            "<svg></svg>",
            r#"<svg viewBox="0 0 0 50"></svg>"#,
            r#"<svg viewBox="0 0 100 50"><script>alert(1)</script></svg>"#,
            r#"<svg viewBox="0 0 100 50"><rect onclick="x()"/></svg>"#,
            r#"<svg viewBox="0 0 100 50" role="img"><rect/></svg>"#,
            r#"<svg viewBox="0 0 100 50"><rect id="a"/><rect id="a"/></svg>"#,
            r#"<svg viewBox="0 0 100 50"><text x="120" y="20">Clip</text></svg>"#,
            r#"<svg><defs><font id="f"><font-face font-family="X"/><script>bad()</script></font></defs></svg>"#,
            r#"<svg><defs><font id="f"><font-face font-family="X"/><glyph id="f"/></font></defs></svg>"#,
        ] {
            assert!(
                validate_svg_markup(Path::new("bad.svg"), bad).is_err(),
                "expected SVG rejection for {bad}"
            );
        }
        assert_eq!(check_svg_dir(&dir.join("missing"))?, 0);
        Ok(())
    }

    #[test]
    fn check_docs_no_raw_mermaid_catches_real_fences_and_ignores_nested_examples()
    -> Result<(), String> {
        let dir = mk_tmp("uirapia-docs-mermaid")?;
        let _cleanup = TempCleanup(dir.clone());
        write_rel(
            &dir,
            "clean.md",
            "# Clean\n\n````markdown\n```mermaid\nflowchart LR\n```\n````\n",
        )?;
        assert_eq!(check_docs_no_raw_mermaid(&dir)?, 1);

        write_rel(&dir, "bad.md", "# Bad\n\n```mermaid\nflowchart LR\n```\n")?;
        assert!(
            check_docs_no_raw_mermaid(&dir)
                .err()
                .is_some_and(|e| e.contains("raw `mermaid` fence"))
        );
        Ok(())
    }
}
