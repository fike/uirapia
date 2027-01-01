// SPDX-License-Identifier: Apache-2.0

//! Conflict-free Keep a Changelog fragments (`changelog.d/`) validator and compiler.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const CHANGELOG_DIR: &str = "changelog.d";
const CHANGELOG_FILE: &str = "CHANGELOG.md";
const MAX_FRAGMENT_BYTES: u64 = 32 * 1024;
const MAX_FRAGMENT_ID_LEN: usize = 80;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Category {
    Added,
    Changed,
    Deprecated,
    Removed,
    Fixed,
    Security,
}

impl Category {
    const ALL: [Self; 6] = [
        Self::Added,
        Self::Changed,
        Self::Deprecated,
        Self::Removed,
        Self::Fixed,
        Self::Security,
    ];

    fn from_filename_token(token: &str) -> Option<Self> {
        match token {
            "added" => Some(Self::Added),
            "changed" => Some(Self::Changed),
            "deprecated" => Some(Self::Deprecated),
            "removed" => Some(Self::Removed),
            "fixed" => Some(Self::Fixed),
            "security" => Some(Self::Security),
            _ => None,
        }
    }

    fn from_heading(heading: &str) -> Option<Self> {
        match heading {
            "### Added" => Some(Self::Added),
            "### Changed" => Some(Self::Changed),
            "### Deprecated" => Some(Self::Deprecated),
            "### Removed" => Some(Self::Removed),
            "### Fixed" => Some(Self::Fixed),
            "### Security" => Some(Self::Security),
            _ => None,
        }
    }

    const fn heading(self) -> &'static str {
        match self {
            Self::Added => "### Added",
            Self::Changed => "### Changed",
            Self::Deprecated => "### Deprecated",
            Self::Removed => "### Removed",
            Self::Fixed => "### Fixed",
            Self::Security => "### Security",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Fragment {
    path: PathBuf,
    file_name: String,
    sort_key: (u64, String),
    category: Category,
    body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ChangelogAction {
    Check,
    Compile {
        version: Option<String>,
        date: Option<String>,
        dry_run: bool,
    },
}

const USAGE: &str = "usage: cargo xtask changelog [--check | [--version <X.Y.Z>] [--date <YYYY-MM-DD>] [--dry-run]]";

fn parse_semver_version(raw: &str) -> Result<String, String> {
    let normalized = raw.strip_prefix('v').unwrap_or(raw);
    let (core, pre) = match normalized.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (normalized, None),
    };
    if let Some(pre_str) = pre
        && (pre_str.is_empty() || pre_str.chars().any(char::is_whitespace))
    {
        return Err(format!("invalid SemVer pre-release suffix in `{raw}`"));
    }
    let parts: Vec<&str> = core.split('.').collect();
    let [major, minor, patch] = parts.as_slice() else {
        return Err(format!(
            "version `{raw}` must follow `MAJOR.MINOR.PATCH` (optionally prefixed with `v`)"
        ));
    };
    for segment in [*major, *minor, *patch] {
        if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "version `{raw}` contains non-numeric SemVer component `{segment}`"
            ));
        }
    }
    Ok(normalized.to_string())
}

fn validate_iso_date(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    if bytes.len() != 10 || bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return Err(format!("date `{raw}` must follow `YYYY-MM-DD`"));
    }
    for (idx, byte) in bytes.iter().enumerate() {
        if idx != 4 && idx != 7 && !byte.is_ascii_digit() {
            return Err(format!("date `{raw}` must follow `YYYY-MM-DD`"));
        }
    }
    let year: u32 = raw
        .get(0..4)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid year in date `{raw}`"))?;
    let month: u32 = raw
        .get(5..7)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid month in date `{raw}`"))?;
    let day: u32 = raw
        .get(8..10)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid day in date `{raw}`"))?;

    if !(1..=12).contains(&month) {
        return Err(format!(
            "month `{month:02}` out of range 01..=12 in `{raw}`"
        ));
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let is_leap =
                (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
            if is_leap { 29 } else { 28 }
        }
        _ => 0,
    };
    if day < 1 || day > max_day {
        return Err(format!(
            "day `{day:02}` out of range 01..={max_day:02} in `{raw}`"
        ));
    }
    Ok(raw.to_string())
}

fn parse_args(rest: &[String]) -> Result<ChangelogAction, String> {
    let mut check_only = false;
    let mut dry_run = false;
    let mut version: Option<String> = None;
    let mut date: Option<String> = None;

    let mut idx = 0usize;
    while let Some(arg) = rest.get(idx) {
        match arg.as_str() {
            "--check" => {
                check_only = true;
                idx += 1;
            }
            "--dry-run" => {
                dry_run = true;
                idx += 1;
            }
            "--version" => {
                let val = rest.get(idx + 1).ok_or_else(|| {
                    "missing version value after `--version` (expected e.g. 0.3.0)".to_string()
                })?;
                version = Some(parse_semver_version(val)?);
                idx += 2;
            }
            "--date" => {
                let val = rest.get(idx + 1).ok_or_else(|| {
                    "missing date value after `--date` (expected YYYY-MM-DD)".to_string()
                })?;
                date = Some(validate_iso_date(val)?);
                idx += 2;
            }
            other => {
                return Err(format!(
                    "unknown argument for `changelog`: `{other}` ({USAGE})"
                ));
            }
        }
    }

    if check_only && (dry_run || version.is_some() || date.is_some()) {
        return Err(format!(
            "`--check` cannot be combined with `--version`, `--date`, or `--dry-run` ({USAGE})"
        ));
    }
    if date.is_some() && version.is_none() {
        return Err(format!("`--date` requires `--version` ({USAGE})"));
    }

    if check_only {
        Ok(ChangelogAction::Check)
    } else {
        Ok(ChangelogAction::Compile {
            version,
            date,
            dry_run,
        })
    }
}

/// Converts days since the Unix epoch (1970-01-01) to proleptic Gregorian `(year, month, day)`.
fn civil_from_unix_days(days_since_epoch: i64) -> Result<(i64, u32, u32), String> {
    // Howard Hinnant's civil-from-days algorithm using Euclidean division.
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year_base = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = year_base + i64::from(month <= 2);

    let month_u32 =
        u32::try_from(month).map_err(|err| format!("computed month overflow: {err}"))?;
    let day_u32 = u32::try_from(day).map_err(|err| format!("computed day overflow: {err}"))?;
    Ok((year, month_u32, day_u32))
}

fn today_utc_date() -> Result<String, String> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| format!("system clock before Unix epoch: {err}"))?
        .as_secs();
    let days = i64::try_from(secs / 86_400)
        .map_err(|err| format!("system clock day count overflow: {err}"))?;
    let (year, month, day) = civil_from_unix_days(days)?;
    Ok(format!("{year:04}-{month:02}-{day:02}"))
}

fn validate_fragment_id(id: &str, file_name: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_FRAGMENT_ID_LEN {
        return Err(format!(
            "{CHANGELOG_DIR}/{file_name}: identifier `{id}` must be 1..={MAX_FRAGMENT_ID_LEN} chars (use `<issue-or-slug>.<category>.md`)"
        ));
    }
    if id.eq_ignore_ascii_case("readme") {
        return Err(format!(
            "{CHANGELOG_DIR}/{file_name}: reserved identifier `{id}` is not allowed for fragments"
        ));
    }
    let Some(first) = id.as_bytes().first() else {
        return Err(format!("{CHANGELOG_DIR}/{file_name}: empty identifier"));
    };
    if !first.is_ascii_alphanumeric() {
        return Err(format!(
            "{CHANGELOG_DIR}/{file_name}: identifier `{id}` must start with an ASCII letter or digit"
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "{CHANGELOG_DIR}/{file_name}: identifier `{id}` may contain only ASCII letters, digits, `-`, or `_`"
        ));
    }
    Ok(())
}

fn parse_sort_key(id: &str, file_name: &str) -> (u64, String) {
    let digits_len = id.bytes().take_while(u8::is_ascii_digit).count();
    let num = id
        .get(..digits_len)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(u64::MAX);
    (num, file_name.to_string())
}

fn is_single_line_html_comment(trimmed: &str) -> bool {
    trimmed.starts_with("<!--") && trimmed.ends_with("-->")
}

fn normalize_and_validate_fragment_body(raw: &str, origin: &Path) -> Result<String, String> {
    let normalized = raw.replace("\r\n", "\n");
    for (idx, line) in normalized.lines().enumerate() {
        if line.starts_with("<<<<<<<") || line.starts_with("=======") || line.starts_with(">>>>>>>")
        {
            return Err(format!(
                "{}:{}: contains git merge conflict marker",
                origin.display(),
                idx + 1
            ));
        }
    }

    let mut lines: Vec<&str> = normalized.lines().map(str::trim_end).collect();
    while let Some(first) = lines.first().copied() {
        let trimmed = first.trim();
        if trimmed.is_empty() || is_single_line_html_comment(trimmed) {
            lines.remove(0);
        } else {
            break;
        }
    }
    while let Some(last) = lines.last().copied() {
        if last.trim().is_empty() {
            lines.pop();
        } else {
            break;
        }
    }

    let Some(first_line) = lines.first().copied() else {
        return Err(format!(
            "{}: changelog fragment is empty after stripping comments",
            origin.display()
        ));
    };
    if !first_line.starts_with("- ") {
        return Err(format!(
            "{}: first line of changelog fragment must be a Keep a Changelog bullet (`- ...`)",
            origin.display()
        ));
    }

    for (idx, line) in lines.iter().enumerate() {
        let trimmed_start = line.trim_start();
        if trimmed_start.starts_with('#') {
            return Err(format!(
                "{}: line {} contains a Markdown heading (`#`); category comes from `<id>.<category>.md` filename",
                origin.display(),
                idx + 1
            ));
        }
        if idx > 0 && !line.is_empty() && !line.starts_with("- ") && !line.starts_with("  ") {
            return Err(format!(
                "{}: line {} must start with `- ` (bullet) or `  ` (indented continuation)",
                origin.display(),
                idx + 1
            ));
        }
    }

    Ok(lines.join("\n"))
}

fn load_fragment_entry(entry: &fs::DirEntry) -> Result<Option<Fragment>, String> {
    let path = entry.path();
    let meta = fs::symlink_metadata(&path)
        .map_err(|err| format!("failed stating {}: {err}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "symlinks are forbidden inside `{CHANGELOG_DIR}/`: {}",
            path.display()
        ));
    }
    if meta.file_type().is_dir() {
        return Err(format!(
            "subdirectories are forbidden inside `{CHANGELOG_DIR}/`: {}",
            path.display()
        ));
    }
    let file_name = entry
        .file_name()
        .to_str()
        .ok_or_else(|| {
            format!(
                "non-UTF-8 filename in `{CHANGELOG_DIR}/`: {}",
                path.display()
            )
        })?
        .to_string();
    if file_name == "README.md" {
        return Ok(None);
    }
    let Some(stem) = file_name.strip_suffix(".md") else {
        return Err(format!(
            "{CHANGELOG_DIR}/{file_name}: invalid changelog fragment filename; expected `<id>.<category>.md`"
        ));
    };
    let Some((id, cat_tok)) = stem.rsplit_once('.') else {
        return Err(format!(
            "{CHANGELOG_DIR}/{file_name}: invalid changelog fragment filename; expected `<id>.<category>.md`"
        ));
    };
    validate_fragment_id(id, &file_name)?;
    let category = Category::from_filename_token(cat_tok).ok_or_else(|| {
        format!(
            "{CHANGELOG_DIR}/{file_name}: unknown category `{cat_tok}` (expected one of: added, changed, deprecated, removed, fixed, security)"
        )
    })?;
    if meta.len() > MAX_FRAGMENT_BYTES {
        return Err(format!(
            "{CHANGELOG_DIR}/{file_name}: exceeds {MAX_FRAGMENT_BYTES} byte limit ({} bytes)",
            meta.len()
        ));
    }
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("failed reading {}: {err}", path.display()))?;
    let first_lines: String = raw.lines().take(5).collect::<Vec<_>>().join("\n");
    if !first_lines.contains("SPDX-License-Identifier: Apache-2.0") {
        return Err(format!(
            "{CHANGELOG_DIR}/{file_name}: missing `<!-- SPDX-License-Identifier: Apache-2.0 -->` header in its first 5 lines"
        ));
    }
    let body = normalize_and_validate_fragment_body(&raw, &path)?;
    let sort_key = parse_sort_key(id, &file_name);
    Ok(Some(Fragment {
        path,
        file_name,
        sort_key,
        category,
        body,
    }))
}

fn load_fragments(root: &Path) -> Result<Vec<Fragment>, String> {
    let dir = root.join(CHANGELOG_DIR);
    let dir_meta = fs::symlink_metadata(&dir).map_err(|err| {
        format!(
            "missing `{CHANGELOG_DIR}/` directory ({}): {err}",
            dir.display()
        )
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(format!(
            "`{CHANGELOG_DIR}` ({}) must be a real directory, not a symlink",
            dir.display()
        ));
    }

    let readme_path = dir.join("README.md");
    let readme_meta = fs::symlink_metadata(&readme_path).map_err(|err| {
        format!(
            "missing required `{CHANGELOG_DIR}/README.md` ({}): {err}",
            readme_path.display()
        )
    })?;
    if readme_meta.file_type().is_symlink() || !readme_meta.file_type().is_file() {
        return Err(format!(
            "`{CHANGELOG_DIR}/README.md` ({}) must be a regular file",
            readme_path.display()
        ));
    }
    let readme_text = fs::read_to_string(&readme_path)
        .map_err(|err| format!("failed reading {}: {err}", readme_path.display()))?;
    let first_lines: String = readme_text.lines().take(5).collect::<Vec<_>>().join("\n");
    if !first_lines.contains("SPDX-License-Identifier: Apache-2.0") {
        return Err(format!(
            "{} is missing `SPDX-License-Identifier: Apache-2.0` in its first 5 lines",
            readme_path.display()
        ));
    }

    let entries =
        fs::read_dir(&dir).map_err(|err| format!("failed reading {}: {err}", dir.display()))?;
    let mut fragments = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        if let Some(fragment) = load_fragment_entry(&entry)? {
            fragments.push(fragment);
        }
    }

    fragments.sort_by(|a, b| a.sort_key.cmp(&b.sort_key));
    Ok(fragments)
}

fn parse_unreleased_buckets(lines: &[&str]) -> Result<BTreeMap<Category, Vec<String>>, String> {
    let mut buckets: BTreeMap<Category, Vec<String>> = BTreeMap::new();
    let mut current_category: Option<Category> = None;

    for (idx, &raw_line) in lines.iter().enumerate() {
        let line = raw_line.trim_end();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("### ") {
            let cat = Category::from_heading(trimmed).ok_or_else(|| {
                format!(
                    "{CHANGELOG_FILE} `[Unreleased]` contains unrecognized subsection heading `{trimmed}` (expected Added, Changed, Deprecated, Removed, Fixed, or Security)"
                )
            })?;
            current_category = Some(cat);
            continue;
        }
        if current_category.is_none() && is_single_line_html_comment(trimmed) {
            continue;
        }
        let Some(cat) = current_category else {
            return Err(format!(
                "{CHANGELOG_FILE} `[Unreleased]` contains content before any `### Category` heading (offset line {})",
                idx + 1
            ));
        };
        if line.starts_with("- ") {
            buckets.entry(cat).or_default().push(line.to_string());
        } else if line.starts_with("  ") {
            let entries = buckets.entry(cat).or_default();
            if let Some(last) = entries.last_mut() {
                last.push('\n');
                last.push_str(line);
            } else {
                return Err(format!(
                    "{CHANGELOG_FILE} `[Unreleased]` has indented continuation line without preceding bullet (offset line {})",
                    idx + 1
                ));
            }
        } else {
            return Err(format!(
                "{CHANGELOG_FILE} `[Unreleased]` line `{line}` must be a bullet (`- ...`) or indented continuation"
            ));
        }
    }

    Ok(buckets)
}

struct ChangelogSections<'a> {
    header: Vec<&'a str>,
    unreleased: Vec<&'a str>,
    tail: Vec<&'a str>,
}

fn split_changelog_sections(changelog_raw: &str) -> Result<ChangelogSections<'_>, String> {
    let lines: Vec<&str> = changelog_raw.lines().map(str::trim_end).collect();
    let unreleased_idx = lines
        .iter()
        .position(|line| line.trim() == "## [Unreleased]")
        .ok_or_else(|| format!("{CHANGELOG_FILE} missing `## [Unreleased]` heading"))?;

    let after_unreleased_start = unreleased_idx + 1;
    let tail_offset = lines
        .get(after_unreleased_start..)
        .unwrap_or(&[])
        .iter()
        .position(|line| {
            let trimmed = line.trim();
            trimmed.starts_with("## [") || trimmed.starts_with("[Unreleased]: ")
        })
        .map_or(lines.len(), |pos| after_unreleased_start + pos);

    let header = lines.get(..=unreleased_idx).unwrap_or(&[]).to_vec();
    let unreleased = lines
        .get(after_unreleased_start..tail_offset)
        .unwrap_or(&[])
        .to_vec();
    let mut tail = lines.get(tail_offset..).unwrap_or(&[]).to_vec();
    while tail.last().is_some_and(|l| l.trim().is_empty()) {
        tail.pop();
    }

    Ok(ChangelogSections {
        header,
        unreleased,
        tail,
    })
}

fn render_buckets(buckets: &BTreeMap<Category, Vec<String>>) -> String {
    let mut sections = Vec::new();
    for cat in Category::ALL {
        if let Some(entries) = buckets.get(&cat)
            && !entries.is_empty()
        {
            let mut section = String::from(cat.heading());
            section.push('\n');
            section.push_str(&entries.join("\n"));
            sections.push(section);
        }
    }
    sections.join("\n\n")
}

fn rewrite_reference_links(tail_lines: &[&str], version: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(tail_lines.len() + 1);
    let mut inserted = false;
    for &line in tail_lines {
        if !inserted
            && let Some(after_prefix) = line.strip_prefix("[Unreleased]: ")
            && let Some((repo_base, range)) = after_prefix.trim().split_once("/compare/")
            && let Some(prev_tag) = range.strip_suffix("...HEAD")
            && !repo_base.is_empty()
            && !prev_tag.is_empty()
        {
            out.push(format!(
                "[Unreleased]: {repo_base}/compare/v{version}...HEAD"
            ));
            out.push(format!(
                "[{version}]: {repo_base}/compare/{prev_tag}...v{version}"
            ));
            inserted = true;
            continue;
        }
        out.push(line.to_string());
    }
    out
}

fn compile_changelog_text(
    changelog_raw: &str,
    fragments: &[Fragment],
    version: Option<&str>,
    date: Option<&str>,
) -> Result<String, String> {
    let normalized = changelog_raw.replace("\r\n", "\n");
    let sections = split_changelog_sections(&normalized)?;
    let mut buckets = parse_unreleased_buckets(&sections.unreleased)?;

    for fragment in fragments {
        buckets
            .entry(fragment.category)
            .or_default()
            .push(fragment.body.clone());
    }

    let rendered = render_buckets(&buckets);
    let header_text = sections.header.join("\n");

    if let Some(ver) = version {
        let heading_prefix = format!("## [{ver}]");
        if sections
            .tail
            .iter()
            .any(|line| line.trim().starts_with(&heading_prefix))
        {
            return Err(format!(
                "{CHANGELOG_FILE} already contains `{heading_prefix}`"
            ));
        }
        if rendered.is_empty() {
            return Err(format!(
                "cannot cut changelog release `{ver}`: both `[Unreleased]` and `{CHANGELOG_DIR}/` are empty"
            ));
        }
        let release_date = date.ok_or_else(|| "missing release date".to_string())?;
        let updated_tail = rewrite_reference_links(&sections.tail, ver);

        let mut out = header_text;
        out.push_str("\n\n## [");
        out.push_str(ver);
        out.push_str("] - ");
        out.push_str(release_date);
        out.push_str("\n\n");
        out.push_str(&rendered);
        if !updated_tail.is_empty() {
            out.push_str("\n\n");
            out.push_str(&updated_tail.join("\n"));
        }
        out.push('\n');
        return Ok(out);
    }

    let mut out = header_text;
    if !rendered.is_empty() {
        out.push_str("\n\n");
        out.push_str(&rendered);
    }
    if !sections.tail.is_empty() {
        out.push_str("\n\n");
        out.push_str(&sections.tail.join("\n"));
    }
    out.push('\n');
    Ok(out)
}

pub(crate) fn check(root: &Path) -> Result<(), String> {
    let changelog_path = root.join(CHANGELOG_FILE);
    let changelog_raw = fs::read_to_string(&changelog_path)
        .map_err(|err| format!("failed reading {}: {err}", changelog_path.display()))?;
    let normalized = changelog_raw.replace("\r\n", "\n");
    let sections = split_changelog_sections(&normalized)?;
    let _ = parse_unreleased_buckets(&sections.unreleased)?;
    let fragments = load_fragments(root)?;

    let _ = writeln!(
        io::stdout(),
        "xtask changelog: verified {} fragment(s) in {CHANGELOG_DIR}/.",
        fragments.len()
    );
    Ok(())
}

pub(crate) fn ensure_no_pending_fragments(root: &Path) -> Result<(), String> {
    let fragments = load_fragments(root)?;
    if fragments.is_empty() {
        return Ok(());
    }
    let names: Vec<&str> = fragments.iter().map(|f| f.file_name.as_str()).collect();
    Err(format!(
        "uncompiled changelog fragment(s) remain in `{CHANGELOG_DIR}/`: {}\nRun `cargo xtask changelog --version <X.Y.Z>` before cutting a release.",
        names.join(", ")
    ))
}

pub(crate) fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let action = parse_args(args.get(1..).unwrap_or(&[]))?;
    match action {
        ChangelogAction::Check => check(root),
        ChangelogAction::Compile {
            version,
            date,
            dry_run,
        } => {
            let fragments = load_fragments(root)?;
            if version.is_none() && fragments.is_empty() {
                let _ = writeln!(
                    io::stdout(),
                    "xtask changelog: no fragments found in {CHANGELOG_DIR}/."
                );
                return Ok(());
            }

            let resolved_date = if version.is_some() {
                Some(match date {
                    Some(explicit) => explicit,
                    None => today_utc_date()?,
                })
            } else {
                None
            };

            let changelog_path = root.join(CHANGELOG_FILE);
            let changelog_raw = fs::read_to_string(&changelog_path)
                .map_err(|err| format!("failed reading {}: {err}", changelog_path.display()))?;
            let updated = compile_changelog_text(
                &changelog_raw,
                &fragments,
                version.as_deref(),
                resolved_date.as_deref(),
            )?;

            if dry_run {
                let _ = io::stdout().write_all(updated.as_bytes());
                return Ok(());
            }

            fs::write(&changelog_path, updated)
                .map_err(|err| format!("failed writing {}: {err}", changelog_path.display()))?;

            for fragment in &fragments {
                fs::remove_file(&fragment.path).map_err(|err| {
                    format!(
                        "failed removing consumed fragment {}: {err}",
                        fragment.path.display()
                    )
                })?;
            }

            match version {
                Some(ver) => {
                    let _ = writeln!(
                        io::stdout(),
                        "xtask changelog: released [{ver}] in {CHANGELOG_FILE} (consumed {} fragment(s)).",
                        fragments.len()
                    );
                }
                None => {
                    let _ = writeln!(
                        io::stdout(),
                        "xtask changelog: folded {} fragment(s) into {CHANGELOG_FILE} [Unreleased].",
                        fragments.len()
                    );
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CHANGELOG_DIR, Category, ChangelogAction, check, civil_from_unix_days,
        compile_changelog_text, ensure_no_pending_fragments, load_fragments, parse_args, run,
    };
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn temp_workspace(tag: &str) -> Result<(PathBuf, Cleanup), String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "uirapia-xtask-changelog-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(dir.join(CHANGELOG_DIR)).map_err(|e| e.to_string())?;
        fs::write(
            dir.join(CHANGELOG_DIR).join("README.md"),
            "# Fragments\n\n<!-- SPDX-License-Identifier: Apache-2.0 -->\n",
        )
        .map_err(|e| e.to_string())?;
        Ok((dir.clone(), Cleanup(dir)))
    }

    fn write_sample_changelog(root: &Path) -> Result<(), String> {
        let content = "\
# Changelog

<!-- SPDX-License-Identifier: Apache-2.0 -->

## [Unreleased]

### Added
- **Existing Added (`#70`):** Existing entry.

### Fixed
- **Existing Fixed (`#86`):** Existing fix.

## [0.2.1] - 2026-12-12

### Added
- **Earlier Release:** Prior entry.

[Unreleased]: https://github.com/fike/uirapia/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/fike/uirapia/compare/v0.2.0...v0.2.1
";
        fs::write(root.join("CHANGELOG.md"), content).map_err(|e| e.to_string())
    }

    fn s(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn parse_args_valid_and_invalid() -> Result<(), String> {
        assert_eq!(parse_args(&s(&["--check"]))?, ChangelogAction::Check);
        assert_eq!(
            parse_args(&s(&[]))?,
            ChangelogAction::Compile {
                version: None,
                date: None,
                dry_run: false,
            }
        );
        assert_eq!(
            parse_args(&s(&["--dry-run"]))?,
            ChangelogAction::Compile {
                version: None,
                date: None,
                dry_run: true,
            }
        );
        assert_eq!(
            parse_args(&s(&["--version", "0.3.0"]))?,
            ChangelogAction::Compile {
                version: Some("0.3.0".to_string()),
                date: None,
                dry_run: false,
            }
        );
        assert_eq!(
            parse_args(&s(&[
                "--version",
                "v0.3.0-rc.1",
                "--date",
                "2026-12-14",
                "--dry-run"
            ]))?,
            ChangelogAction::Compile {
                version: Some("0.3.0-rc.1".to_string()),
                date: Some("2026-12-14".to_string()),
                dry_run: true,
            }
        );

        assert!(parse_args(&s(&["--check", "--dry-run"])).is_err());
        assert!(parse_args(&s(&["--check", "--version", "0.3.0"])).is_err());
        assert!(parse_args(&s(&["--date", "2026-12-14"])).is_err());
        assert!(parse_args(&s(&["--version", "0.3.0", "--date", "2026-13-01"])).is_err());
        assert!(parse_args(&s(&["--version", "0.3.0", "--date", "bad"])).is_err());
        assert!(parse_args(&s(&["--version", "abc"])).is_err());
        assert!(parse_args(&s(&["--version"])).is_err());
        assert!(parse_args(&s(&["--unknown"])).is_err());
        Ok(())
    }

    #[test]
    fn civil_from_unix_days_known_dates() -> Result<(), String> {
        assert_eq!(civil_from_unix_days(0)?, (1970, 1, 1));
        assert_eq!(civil_from_unix_days(19_782)?, (2024, 2, 29));
        assert_eq!(civil_from_unix_days(20_799)?, (2026, 12, 12));
        Ok(())
    }

    #[test]
    fn load_fragments_validates_filenames_categories_spdx_and_content() -> Result<(), String> {
        let (root, _cleanup) = temp_workspace("validate")?;
        let dir = root.join(CHANGELOG_DIR);

        // Missing SPDX header in changelog.d/README.md fails.
        fs::write(dir.join("README.md"), "# No license header\n").map_err(|e| e.to_string())?;
        assert!(load_fragments(&root).is_err());
        fs::write(
            dir.join("README.md"),
            "# Fragments\n\n<!-- SPDX-License-Identifier: Apache-2.0 -->\n",
        )
        .map_err(|e| e.to_string())?;

        // Missing README fails.
        fs::remove_file(dir.join("README.md")).map_err(|e| e.to_string())?;
        assert!(load_fragments(&root).is_err());
        fs::write(
            dir.join("README.md"),
            "# Fragments\n\n<!-- SPDX-License-Identifier: Apache-2.0 -->\n",
        )
        .map_err(|e| e.to_string())?;

        // Invalid filenames / categories / contents.
        let invalid_cases = [
            (
                "85.bugfix.md",
                "<!-- SPDX-License-Identifier: Apache-2.0 -->\n- **Fix (`#85`):** Bad category.\n",
            ),
            (
                "bad.txt",
                "<!-- SPDX-License-Identifier: Apache-2.0 -->\n- **Fix:** Not markdown.\n",
            ),
            (
                "missingcat.md",
                "<!-- SPDX-License-Identifier: Apache-2.0 -->\n- **Fix:** Missing category segment.\n",
            ),
            (
                "85.added.md",
                "- **Missing SPDX (`#85`):** Must be rejected.\n",
            ),
            ("85.added.md", ""),
            (
                "85.added.md",
                "<!-- SPDX-License-Identifier: Apache-2.0 -->\n\n",
            ),
            (
                "85.added.md",
                "<!-- SPDX-License-Identifier: Apache-2.0 -->\nNot a bullet.\n",
            ),
            (
                "85.added.md",
                "<!-- SPDX-License-Identifier: Apache-2.0 -->\n### Added\n- **Bad:** Heading inside fragment.\n",
            ),
            (
                "85.added.md",
                "<!-- SPDX-License-Identifier: Apache-2.0 -->\n<<<<<<< HEAD\n- **Conflict:** Bad.\n>>>>>>> branch\n",
            ),
        ];
        for (name, body) in invalid_cases {
            let p = dir.join(name);
            fs::write(&p, body).map_err(|e| e.to_string())?;
            let res = load_fragments(&root);
            let _ = fs::remove_file(&p);
            assert!(res.is_err(), "expected `{name}` to be rejected");
        }

        // Valid fragments (all carrying leading SPDX comment), sorted numerically.
        fs::write(
            dir.join("108.added.md"),
            "<!-- SPDX-License-Identifier: Apache-2.0 -->\n\n- **Later ID (`#108`):** Added compiler.\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            dir.join("58.added.md"),
            "<!-- SPDX-License-Identifier: Apache-2.0 -->\n\n- **Earlier ID (`#58`):** Added Sumex rules.\n  With indented detail line.\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            dir.join("85.fixed.md"),
            "<!-- SPDX-License-Identifier: Apache-2.0 -->\n\n- **Fix SBOM (`#85`):** Fixed override.\n",
        )
        .map_err(|e| e.to_string())?;

        let loaded = load_fragments(&root)?;
        let names: Vec<&str> = loaded.iter().map(|f| f.file_name.as_str()).collect();
        assert_eq!(names, vec!["58.added.md", "85.fixed.md", "108.added.md"]);
        assert_eq!(loaded.first().map(|f| f.category), Some(Category::Added));
        assert_eq!(loaded.get(1).map(|f| f.category), Some(Category::Fixed));
        assert_eq!(
            loaded.get(2).map(|f| f.body.as_str()),
            Some("- **Later ID (`#108`):** Added compiler.")
        );
        Ok(())
    }

    #[test]
    fn compile_folds_into_unreleased_preserving_existing_entries() -> Result<(), String> {
        let (root, _cleanup) = temp_workspace("fold")?;
        write_sample_changelog(&root)?;
        let dir = root.join(CHANGELOG_DIR);
        fs::write(
            dir.join("58.added.md"),
            "<!-- SPDX-License-Identifier: Apache-2.0 -->\n\n- **Sumex Rules (`#58`):** Added rules.\n  With extra detail.\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            dir.join("99.security.md"),
            "<!-- SPDX-License-Identifier: Apache-2.0 -->\n\n- **Hardening (`#99`):** Security fix.\n",
        )
        .map_err(|e| e.to_string())?;

        let fragments = load_fragments(&root)?;
        let raw = fs::read_to_string(root.join("CHANGELOG.md")).map_err(|e| e.to_string())?;
        let compiled = compile_changelog_text(&raw, &fragments, None, None)?;

        let expected = "\
# Changelog

<!-- SPDX-License-Identifier: Apache-2.0 -->

## [Unreleased]

### Added
- **Existing Added (`#70`):** Existing entry.
- **Sumex Rules (`#58`):** Added rules.
  With extra detail.

### Fixed
- **Existing Fixed (`#86`):** Existing fix.

### Security
- **Hardening (`#99`):** Security fix.

## [0.2.1] - 2026-12-12

### Added
- **Earlier Release:** Prior entry.

[Unreleased]: https://github.com/fike/uirapia/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/fike/uirapia/compare/v0.2.0...v0.2.1
";
        assert_eq!(compiled, expected);
        Ok(())
    }

    #[test]
    fn compile_cuts_versioned_release_and_updates_compare_links() -> Result<(), String> {
        let (root, _cleanup) = temp_workspace("release")?;
        write_sample_changelog(&root)?;
        let dir = root.join(CHANGELOG_DIR);
        fs::write(
            dir.join("85.fixed.md"),
            "<!-- SPDX-License-Identifier: Apache-2.0 -->\n\n- **CycloneDX VEX (`#85`):** Apply overrides.\n",
        )
        .map_err(|e| e.to_string())?;

        let fragments = load_fragments(&root)?;
        let raw = fs::read_to_string(root.join("CHANGELOG.md")).map_err(|e| e.to_string())?;
        let released = compile_changelog_text(&raw, &fragments, Some("0.3.0"), Some("2026-12-14"))?;

        let expected = "\
# Changelog

<!-- SPDX-License-Identifier: Apache-2.0 -->

## [Unreleased]

## [0.3.0] - 2026-12-14

### Added
- **Existing Added (`#70`):** Existing entry.

### Fixed
- **Existing Fixed (`#86`):** Existing fix.
- **CycloneDX VEX (`#85`):** Apply overrides.

## [0.2.1] - 2026-12-12

### Added
- **Earlier Release:** Prior entry.

[Unreleased]: https://github.com/fike/uirapia/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/fike/uirapia/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/fike/uirapia/compare/v0.2.0...v0.2.1
";
        assert_eq!(released, expected);

        // Duplicate version release must fail.
        assert!(compile_changelog_text(&released, &[], Some("0.3.0"), Some("2026-12-14")).is_err());
        // Empty release (neither [Unreleased] entries nor fragments) must fail.
        assert!(compile_changelog_text(&released, &[], Some("0.4.0"), Some("2026-12-15")).is_err());
        Ok(())
    }

    #[test]
    fn run_dry_run_preserves_fragments_and_real_run_consumes_them() -> Result<(), String> {
        let (root, _cleanup) = temp_workspace("e2e")?;
        write_sample_changelog(&root)?;
        let dir = root.join(CHANGELOG_DIR);
        let frag = dir.join("108.added.md");
        fs::write(
            &frag,
            "<!-- SPDX-License-Identifier: Apache-2.0 -->\n\n- **Changelog Fragments (`#108`):** Added compiler.\n",
        )
        .map_err(|e| e.to_string())?;

        check(&root)?;
        assert!(ensure_no_pending_fragments(&root).is_err());

        // Dry run keeps fragment and original CHANGELOG.md untouched.
        let before = fs::read_to_string(root.join("CHANGELOG.md")).map_err(|e| e.to_string())?;
        run(
            &root,
            &s(&[
                "changelog",
                "--version",
                "0.3.0",
                "--date",
                "2026-12-14",
                "--dry-run",
            ]),
        )?;
        assert!(frag.is_file());
        let after_dry = fs::read_to_string(root.join("CHANGELOG.md")).map_err(|e| e.to_string())?;
        assert_eq!(before, after_dry);

        // Real run updates CHANGELOG.md, removes fragment, preserves README.md, and clears check.
        run(
            &root,
            &s(&["changelog", "--version", "0.3.0", "--date", "2026-12-14"]),
        )?;
        assert!(!frag.exists());
        assert!(dir.join("README.md").is_file());
        ensure_no_pending_fragments(&root)?;

        let final_changelog =
            fs::read_to_string(root.join("CHANGELOG.md")).map_err(|e| e.to_string())?;
        assert!(final_changelog.contains("## [0.3.0] - 2026-12-14"));
        assert!(final_changelog.contains("- **Changelog Fragments (`#108`):** Added compiler."));
        Ok(())
    }
}
