// SPDX-License-Identifier: Apache-2.0

//! Lock-free snapshot cache and in-memory document scanner shared by `uirapia lsp` and
//! `MCP` `rules()` queries.

use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::SystemTime;

use uirapia_core::{
    Baseline, CoreError, DEFAULT_MAX_FILE_BYTES, LineIndex, MAX_BASELINE_BYTES, RuleMetadata,
    ScannedFile, UirapiaConfig, first_line_exceeding_bytes, normalize_rel_path,
    read_bounded_regular_file, sanitize_terminal_text,
};
#[cfg(test)]
use uirapia_core::{Finding, discover_workspace_root};
use uirapia_lsp::LspScanOutput;

use crate::scan_engine::finalize_findings;
use crate::workspace_ctx::{
    DEFAULT_ADVISORY_CACHE_FILENAME, DEFAULT_BASELINE_FILENAME, all_builtin_rules,
    resolve_custom_rules,
};

const MAX_CACHED_LSP_WORKSPACES: usize = 16;
const MAX_WATCHED_RULE_DIR_DEPTH: usize = 8;
const MAX_LSP_ADVISORY_CACHE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_STAMP_HASH_BYTES: u64 = 256 * 1024;

fn fnv1a_bytes(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryStamp {
    Missing,
    File {
        len: u64,
        modified: Option<SystemTime>,
        #[cfg(unix)]
        dev: u64,
        #[cfg(unix)]
        ino: u64,
        #[cfg(unix)]
        ctime: i64,
        #[cfg(unix)]
        ctime_nsec: i64,
        content_hash: Option<u64>,
    },
    Dir {
        modified: Option<SystemTime>,
    },
    Other,
}

impl EntryStamp {
    fn capture(path: &Path) -> Self {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return Self::Missing;
        };
        let modified = meta.modified().ok();
        if meta.file_type().is_symlink() {
            Self::Other
        } else if meta.is_file() {
            let len = meta.len();
            let content_hash = if len <= MAX_STAMP_HASH_BYTES {
                match read_bounded_regular_file(path, MAX_STAMP_HASH_BYTES, true) {
                    Ok(bytes) => Some(fnv1a_bytes(&bytes)),
                    Err(CoreError::SymlinkRejected(_) | CoreError::PathPolicy(_)) => {
                        return Self::Other;
                    }
                    Err(_) => None,
                }
            } else {
                None
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                Self::File {
                    len,
                    modified,
                    dev: meta.dev(),
                    ino: meta.ino(),
                    ctime: meta.ctime(),
                    ctime_nsec: meta.ctime_nsec(),
                    content_hash,
                }
            }
            #[cfg(not(unix))]
            {
                Self::File {
                    len,
                    modified,
                    content_hash,
                }
            }
        } else if meta.is_dir() {
            Self::Dir { modified }
        } else {
            Self::Other
        }
    }
}

fn is_yaml_rule_file(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
}

fn normalize_lexical_confined(canonical_root: &Path, raw: &str) -> Option<PathBuf> {
    let candidate = Path::new(raw);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        canonical_root.join(candidate)
    };
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            Component::CurDir => {}
            other => normalized.push(other),
        }
    }
    normalized.starts_with(canonical_root).then_some(normalized)
}

fn collect_dir_rule_stamps(
    canonical_root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<(PathBuf, EntryStamp)>,
) {
    if depth > MAX_WATCHED_RULE_DIR_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    children.sort();
    for child in children {
        let stamp = EntryStamp::capture(&child);
        if matches!(stamp, EntryStamp::Other) {
            out.push((child, stamp));
            continue;
        }
        if matches!(stamp, EntryStamp::Dir { .. }) {
            if fs::canonicalize(&child).is_ok_and(|real| real.starts_with(canonical_root)) {
                out.push((child.clone(), stamp));
                collect_dir_rule_stamps(canonical_root, &child, depth + 1, out);
            }
        } else if is_yaml_rule_file(&child) {
            out.push((child, stamp));
        }
    }
}

fn collect_watched_rule_entries(
    ws_root: &Path,
    rule_dirs: &[String],
) -> Vec<(PathBuf, EntryStamp)> {
    let canonical_root = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
    let mut out = Vec::new();
    for raw in rule_dirs {
        let Some(confined) = normalize_lexical_confined(&canonical_root, raw) else {
            continue;
        };
        let stamp = EntryStamp::capture(&confined);
        out.push((confined.clone(), stamp.clone()));
        if matches!(stamp, EntryStamp::Dir { .. })
            && fs::canonicalize(&confined).is_ok_and(|real| real.starts_with(&canonical_root))
        {
            collect_dir_rule_stamps(&canonical_root, &confined, 0, &mut out);
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

/// Immutable per-workspace snapshot shared across concurrent `LSP` and `MCP` callers via [`Arc`].
#[derive(Debug)]
pub(crate) struct LspWorkspaceSnapshot {
    pub(crate) config: Option<UirapiaConfig>,
    pub(crate) custom_rules: Option<uirapia_sast::CustomRuleSet>,
    pub(crate) active_rules: Vec<RuleMetadata>,
    pub(crate) baseline: Option<Baseline>,
    pub(crate) advisories: Arc<[uirapia_sca::AdvisoryEntry]>,
    pub(crate) warnings: Vec<String>,
}

#[derive(Debug)]
struct CachedWorkspaceEntry {
    config_path: PathBuf,
    config_stamp: EntryStamp,
    watched_entries: Vec<(PathBuf, EntryStamp)>,
    baseline_path: PathBuf,
    baseline_stamp: EntryStamp,
    advisories_path: PathBuf,
    advisories_stamp: EntryStamp,
    snapshot: Arc<LspWorkspaceSnapshot>,
}

fn load_baseline_with_warnings(
    path: &Path,
    stamp: &EntryStamp,
    warnings: &mut Vec<String>,
) -> Option<Baseline> {
    match stamp {
        EntryStamp::Missing => None,
        EntryStamp::Other | EntryStamp::Dir { .. } => {
            warnings.push(format!(
                "uirapia lsp: ignoring non-regular or symlinked baseline `{}`",
                path.display()
            ));
            None
        }
        EntryStamp::File { len, .. } if *len > MAX_BASELINE_BYTES => {
            warnings.push(format!(
                "uirapia lsp: ignoring oversized baseline `{}` ({len} bytes > {MAX_BASELINE_BYTES})",
                path.display()
            ));
            None
        }
        EntryStamp::File { .. } => match Baseline::load(path) {
            Ok(bl) => Some(bl),
            Err(err) => {
                warnings.push(format!(
                    "uirapia lsp: failed loading baseline `{}`: {err}",
                    path.display()
                ));
                None
            }
        },
    }
}

fn load_advisories_with_warnings(
    path: &Path,
    stamp: &EntryStamp,
    warnings: &mut Vec<String>,
) -> Vec<uirapia_sca::AdvisoryEntry> {
    match stamp {
        EntryStamp::Missing => uirapia_sca::builtin_advisories(),
        EntryStamp::Other | EntryStamp::Dir { .. } => {
            warnings.push(format!(
                "uirapia lsp: ignoring non-regular or symlinked advisory cache `{}`; using built-in catalog",
                path.display()
            ));
            uirapia_sca::builtin_advisories()
        }
        EntryStamp::File { len, .. } if *len > MAX_LSP_ADVISORY_CACHE_BYTES => {
            warnings.push(format!(
                "uirapia lsp: ignoring oversized advisory cache `{}` ({len} bytes > {MAX_LSP_ADVISORY_CACHE_BYTES}); using built-in catalog",
                path.display()
            ));
            uirapia_sca::builtin_advisories()
        }
        EntryStamp::File { .. } => match uirapia_sca::load_advisory_entries(Some(path)) {
            Ok(entries) => entries,
            Err(err) => {
                warnings.push(format!(
                    "uirapia lsp: failed loading advisory cache `{}` ({err}); using built-in catalog",
                    path.display()
                ));
                uirapia_sca::builtin_advisories()
            }
        },
    }
}

impl CachedWorkspaceEntry {
    fn load(ws_root: &Path) -> Self {
        let mut warnings = Vec::new();
        let config_path = ws_root.join("uirapia.toml");
        let config_stamp = EntryStamp::capture(&config_path);
        let config = match &config_stamp {
            EntryStamp::Missing => None,
            EntryStamp::Other | EntryStamp::Dir { .. } => {
                warnings.push(format!(
                    "uirapia lsp: refusing non-regular or symlinked config `{}`",
                    config_path.display()
                ));
                None
            }
            EntryStamp::File { .. } => match UirapiaConfig::load_from_root(ws_root) {
                Ok(cfg) => Some(cfg),
                Err(err) => {
                    warnings.push(format!(
                        "uirapia lsp: failed loading `{}`: {err}",
                        config_path.display()
                    ));
                    None
                }
            },
        };
        let watched_entries = config
            .as_ref()
            .map(|cfg| collect_watched_rule_entries(ws_root, &cfg.rules.dirs))
            .unwrap_or_default();
        let (custom_rules, active_rules) = match config.as_ref() {
            Some(cfg) => match resolve_custom_rules(Some(ws_root), Some(cfg), &[]) {
                Ok((set, merged)) => (Some(set), merged),
                Err(
                    crate::workspace_ctx::ScanError::ConfigOrInput(msg)
                    | crate::workspace_ctx::ScanError::Engine(msg),
                ) => {
                    warnings.push(format!("uirapia lsp: custom rules disabled: {msg}"));
                    (None, all_builtin_rules())
                }
            },
            None => (None, all_builtin_rules()),
        };
        let baseline_path = ws_root.join(DEFAULT_BASELINE_FILENAME);
        let baseline_stamp = EntryStamp::capture(&baseline_path);
        let baseline = load_baseline_with_warnings(&baseline_path, &baseline_stamp, &mut warnings);
        let advisories_path = ws_root.join(DEFAULT_ADVISORY_CACHE_FILENAME);
        let advisories_stamp = EntryStamp::capture(&advisories_path);
        let advisories_vec =
            load_advisories_with_warnings(&advisories_path, &advisories_stamp, &mut warnings);
        let snapshot = Arc::new(LspWorkspaceSnapshot {
            config,
            custom_rules,
            active_rules,
            baseline,
            advisories: Arc::from(advisories_vec),
            warnings,
        });
        Self {
            config_path,
            config_stamp,
            watched_entries,
            baseline_path,
            baseline_stamp,
            advisories_path,
            advisories_stamp,
            snapshot,
        }
    }

    fn is_fresh(&self) -> bool {
        if EntryStamp::capture(&self.config_path) != self.config_stamp {
            return false;
        }
        if EntryStamp::capture(&self.baseline_path) != self.baseline_stamp {
            return false;
        }
        if EntryStamp::capture(&self.advisories_path) != self.advisories_stamp {
            return false;
        }
        self.watched_entries
            .iter()
            .all(|(path, expected)| EntryStamp::capture(path) == *expected)
    }
}

#[derive(Debug)]
struct CacheSlot {
    entry: Arc<CachedWorkspaceEntry>,
    last_used_tick: u64,
}

#[derive(Debug, Default)]
struct LspRuleCacheState {
    workspaces: HashMap<PathBuf, CacheSlot>,
    clock: u64,
    #[cfg(test)]
    reloads: usize,
    #[cfg(test)]
    hits: usize,
}

/// Stateful document scanner for `uirapia lsp` (and cached rule loader for `MCP`) that stores
/// immutable [`Arc<LspWorkspaceSnapshot>`] values and never holds its [`Mutex`] across disk I/O
/// or Tree-sitter query compilation.
#[derive(Debug, Default)]
pub(crate) struct LspDocumentScanner {
    cache: Mutex<LspRuleCacheState>,
}

impl LspDocumentScanner {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn workspace_snapshot(&self, ws_root: &Path) -> Arc<LspWorkspaceSnapshot> {
        let cache_key = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
        let cached_entry = {
            let mut state = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            let next_tick = state.clock.wrapping_add(1);
            state.clock = next_tick;
            state.workspaces.get_mut(&cache_key).map(|slot| {
                slot.last_used_tick = next_tick;
                Arc::clone(&slot.entry)
            })
        };

        if let Some(entry) = cached_entry
            && entry.is_fresh()
        {
            #[cfg(test)]
            {
                let mut state = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
                state.hits += 1;
            }
            return Arc::clone(&entry.snapshot);
        }

        let fresh = Arc::new(CachedWorkspaceEntry::load(&cache_key));
        let snapshot = Arc::clone(&fresh.snapshot);
        {
            let mut state = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if !state.workspaces.contains_key(&cache_key)
                && state.workspaces.len() >= MAX_CACHED_LSP_WORKSPACES
                && let Some(lru_key) = state
                    .workspaces
                    .iter()
                    .min_by_key(|(_, slot)| slot.last_used_tick)
                    .map(|(key, _)| key.clone())
            {
                state.workspaces.remove(&lru_key);
            }
            let next_tick = state.clock.wrapping_add(1);
            state.clock = next_tick;
            state.workspaces.insert(
                cache_key,
                CacheSlot {
                    entry: fresh,
                    last_used_tick: next_tick,
                },
            );
            #[cfg(test)]
            {
                state.reloads += 1;
            }
        }
        snapshot
    }

    pub(crate) fn workspace_rules(&self, ws_root: &Path) -> Vec<RuleMetadata> {
        self.workspace_snapshot(ws_root).active_rules.clone()
    }

    #[cfg(test)]
    pub(crate) fn cache_stats(&self) -> (usize, usize) {
        let state = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        (state.reloads, state.hits)
    }

    #[cfg(test)]
    pub(crate) fn cached_len(&self) -> usize {
        let state = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        state.workspaces.len()
    }

    #[cfg(test)]
    pub(crate) fn cached_config(&self, ws_root: &Path) -> Option<UirapiaConfig> {
        let cache_key = fs::canonicalize(ws_root).unwrap_or_else(|_| ws_root.to_path_buf());
        let state = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .workspaces
            .get(&cache_key)
            .and_then(|slot| slot.entry.snapshot.config.clone())
    }

    pub(crate) fn scan_document_in_root(
        &self,
        matching_root: &Path,
        path: &Path,
        text: &str,
    ) -> LspScanOutput {
        let config_root = resolve_confined_config_root(matching_root, path);
        let rel_path = resolve_lsp_rel_path(&config_root, path);
        let snapshot = self.workspace_snapshot(&config_root);
        let warnings = snapshot.warnings.clone();
        if snapshot
            .config
            .as_ref()
            .is_some_and(|cfg| uirapia_core::is_path_excluded(&rel_path, &cfg.scan.exclude))
        {
            return LspScanOutput::with_warnings(Vec::new(), warnings);
        }
        let max_file_bytes = snapshot
            .config
            .as_ref()
            .and_then(|cfg| cfg.scan.max_file_bytes)
            .unwrap_or(DEFAULT_MAX_FILE_BYTES);
        if (text.len() as u64) > max_file_bytes {
            let mut lsp_warnings = warnings;
            let clean_path = sanitize_terminal_text(&rel_path.to_string_lossy().replace('\\', "/"));
            lsp_warnings.push(format!(
                "uirapia lsp: skipped `{clean_path}` (file size {} bytes exceeds [scan].max_file_bytes = {max_file_bytes})",
                text.len()
            ));
            return LspScanOutput::with_warnings(Vec::new(), lsp_warnings);
        }
        if let Some(max_line_bytes) = snapshot
            .config
            .as_ref()
            .and_then(|cfg| cfg.scan.max_line_bytes)
            && let Some(line_bytes) = first_line_exceeding_bytes(text, max_line_bytes)
        {
            let mut lsp_warnings = warnings;
            let clean_path = sanitize_terminal_text(&rel_path.to_string_lossy().replace('\\', "/"));
            lsp_warnings.push(format!(
                "uirapia lsp: skipped `{clean_path}` (line length {line_bytes} bytes exceeds [scan].max_line_bytes = {max_line_bytes})"
            ));
            return LspScanOutput::with_warnings(Vec::new(), lsp_warnings);
        }
        let file = ScannedFile {
            abs_path: path.to_path_buf(),
            rel_path,
            content: text.to_string(),
            line_index: LineIndex::new(text),
        };
        let mut out = uirapia_sast::scan_file_with_custom(&file, snapshot.custom_rules.as_ref());
        out.extend(uirapia_secrets::scan_file(&file));
        out.extend(uirapia_iac::scan_file(&file));
        if uirapia_sca::is_sca_lockfile(&file) {
            out.extend(uirapia_sca::scan_lockfile_with_advisories(
                &file,
                &snapshot.advisories,
            ));
        }
        let out = if let Some(cfg) = snapshot.config.as_ref() {
            uirapia_core::apply_rule_policy(out, &cfg.rules).0
        } else {
            out
        };
        let mut finalized = finalize_findings(out, snapshot.baseline.as_ref()).findings;
        let context = snapshot
            .config
            .as_ref()
            .map(|cfg| cfg.context)
            .unwrap_or_default();
        uirapia_core::apply_ssvc_assessments(&mut finalized, context);
        let chains_cfg = snapshot
            .config
            .as_ref()
            .map(|cfg| cfg.chains)
            .unwrap_or_default();
        let _ = uirapia_core::correlate_attack_chains(
            &mut finalized,
            uirapia_core::ChainCorrelationConfig::new(
                chains_cfg.enabled,
                chains_cfg
                    .max_chains
                    .unwrap_or(uirapia_core::DEFAULT_MAX_ATTACK_CHAINS),
                context.internet_exposed,
            ),
        );
        LspScanOutput::with_warnings(finalized, warnings)
    }

    #[cfg(test)]
    pub(crate) fn scan_document(&self, path: &Path, text: &str) -> Vec<Finding> {
        let ws_root = discover_lsp_workspace_root(path);
        self.scan_document_in_root(&ws_root, path, text).findings
    }
}

fn resolve_confined_config_root(matching_root: &Path, path: &Path) -> PathBuf {
    let start = if path.is_dir() {
        path
    } else {
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(matching_root)
    };
    for ancestor in start.ancestors() {
        if !ancestor.starts_with(matching_root) {
            break;
        }
        if fs::symlink_metadata(ancestor.join("uirapia.toml")).is_ok() {
            return ancestor.to_path_buf();
        }
        if ancestor == matching_root {
            break;
        }
    }
    matching_root.to_path_buf()
}

fn resolve_lsp_rel_path(ws_root: &Path, path: &Path) -> PathBuf {
    normalize_rel_path(ws_root, path)
        .or_else(|| {
            fs::canonicalize(path)
                .ok()
                .and_then(|canon| normalize_rel_path(ws_root, &canon))
        })
        .or_else(|| {
            let mut tail_rev = Vec::new();
            for anc in path.ancestors() {
                if anc.exists() {
                    let canon_anc = fs::canonicalize(anc).ok()?;
                    let mut rebased = canon_anc;
                    for seg in tail_rev.into_iter().rev() {
                        rebased.push(seg);
                    }
                    return normalize_rel_path(ws_root, &rebased);
                }
                if let Some(name) = anc.file_name() {
                    tail_rev.push(name.to_os_string());
                } else {
                    break;
                }
            }
            None
        })
        .unwrap_or_else(|| PathBuf::from("document"))
}

#[cfg(test)]
fn discover_lsp_workspace_root(path: &Path) -> PathBuf {
    let mut cur = if path.exists() {
        discover_workspace_root(path)
    } else if let Some(existing) = path.ancestors().find(|a| a.exists()) {
        discover_workspace_root(existing)
    } else {
        discover_workspace_root(path)
    };
    while cur.join(".git").is_file() && !cur.join("uirapia.toml").is_file() {
        let Some(parent) = cur.parent() else {
            break;
        };
        let next = discover_workspace_root(parent);
        if next == cur || (!next.join("uirapia.toml").is_file() && !next.join(".git").exists()) {
            break;
        }
        cur = next;
    }
    cur
}

/// Scans an in-memory document strictly confined to `matching_root` (used by `uirapia lsp`).
pub(crate) fn scan_in_memory_document_in_root(
    matching_root: &Path,
    path: &Path,
    text: &str,
) -> LspScanOutput {
    static GLOBAL_LSP_SCANNER: OnceLock<LspDocumentScanner> = OnceLock::new();
    GLOBAL_LSP_SCANNER
        .get_or_init(LspDocumentScanner::new)
        .scan_document_in_root(matching_root, path, text)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tempfile::TempDir;
    use uirapia_core::Severity;

    use super::*;

    fn write_custom_rule_file(path: &Path, id: &str, fn_name: &str) {
        let yaml = format!(
            "\
# SPDX-License-Identifier: Apache-2.0
id: {id}
license: Apache-2.0
engine: sast
languages: [python]
severity: high
confidence: high
cwe: CWE-327
message: \"Banned `{fn_name}()` call\"
remediation: \"Use sha256 instead.\"
prefilters:
  - {fn_name}
query: |
  (call
    function: (identifier) @finding
    (#eq? @finding \"{fn_name}\"))
"
        );
        assert!(fs::write(path, yaml).is_ok());
    }

    fn write_with_future_mtime(path: &Path, content: &str, secs: u64) {
        assert!(fs::write(path, content).is_ok());
        if let Ok(file) = fs::OpenOptions::new().write(true).open(path) {
            let _ = file.set_modified(SystemTime::now() + Duration::from_secs(secs));
        }
    }

    #[test]
    fn lsp_scanner_caches_config_and_custom_rules_and_invalidates_on_changes() {
        let Ok(dir) = TempDir::new() else {
            return;
        };
        let root = dir.path();
        let rules_dir = root.join("rules");
        let sub_dir = rules_dir.join("nested");
        assert!(fs::create_dir_all(&sub_dir).is_ok());

        let toml_path = root.join("uirapia.toml");
        assert!(fs::write(&toml_path, "[rules]\ndirs = [\"rules\"]\n").is_ok());
        let rule_path = rules_dir.join("acme.yaml");
        write_custom_rule_file(&rule_path, "ACME-PY-001", "weak_fn_one");

        let app_py = root.join("app.py");
        let other_py = root.join("other.py");
        assert!(fs::write(&app_py, "weak_fn_one()\n").is_ok());
        assert!(fs::write(&other_py, "weak_fn_two()\n").is_ok());

        let scanner = LspDocumentScanner::new();

        let f1 = scanner.scan_document(&app_py, "weak_fn_one()\n");
        assert!(f1.iter().any(|f| f.rule_id == "ACME-PY-001"));
        assert_eq!(scanner.cache_stats(), (1, 0));

        let f2 = scanner.scan_document(&app_py, "x = 1\nweak_fn_one()\n");
        assert!(f2.iter().any(|f| f.rule_id == "ACME-PY-001"));
        let f3 = scanner.scan_document(&other_py, "weak_fn_one()\n");
        assert!(f3.iter().any(|f| f.rule_id == "ACME-PY-001"));
        assert_eq!(scanner.cache_stats(), (1, 2));

        write_custom_rule_file(&rule_path, "ACME-PY-002", "weak_fn_two_extended");
        if let Ok(file) = fs::OpenOptions::new().write(true).open(&rule_path) {
            let _ = file.set_modified(SystemTime::now() + Duration::from_secs(2));
        }
        let f4 = scanner.scan_document(&other_py, "weak_fn_two_extended()\n");
        assert!(f4.iter().any(|f| f.rule_id == "ACME-PY-002"));
        assert!(!f4.iter().any(|f| f.rule_id == "ACME-PY-001"));
        assert_eq!(scanner.cache_stats().0, 2);

        let nested_rule = sub_dir.join("extra.yml");
        write_custom_rule_file(&nested_rule, "ACME-PY-003", "weak_fn_three");
        if let Ok(d) = fs::File::open(&sub_dir) {
            let _ = d.set_modified(SystemTime::now() + Duration::from_secs(4));
        }
        let f5 = scanner.scan_document(&app_py, "weak_fn_two_extended()\nweak_fn_three()\n");
        assert!(f5.iter().any(|f| f.rule_id == "ACME-PY-002"));
        assert!(f5.iter().any(|f| f.rule_id == "ACME-PY-003"));
        assert_eq!(scanner.cache_stats().0, 3);

        assert!(fs::write(&toml_path, "[scan]\nfail_on = \"medium\"\n").is_ok());
        if let Ok(file) = fs::OpenOptions::new().write(true).open(&toml_path) {
            let _ = file.set_modified(SystemTime::now() + Duration::from_secs(6));
        }
        let f6 = scanner.scan_document(&app_py, "weak_fn_two_extended()\nweak_fn_three()\n");
        assert!(!f6.iter().any(|f| f.rule_id.starts_with("ACME-PY-")));
        assert_eq!(scanner.cache_stats().0, 4);
        assert_eq!(
            scanner.cached_config(root).and_then(|c| c.scan.fail_on),
            Some(Severity::Medium)
        );
    }

    #[test]
    fn lsp_scanner_enforces_exclude_max_bytes_and_baseline_hot_reload() {
        let Ok(dir) = TempDir::new() else {
            return;
        };
        let root = dir.path();
        assert!(fs::create_dir_all(root.join("vendor")).is_ok());
        assert!(
            fs::write(
                root.join("uirapia.toml"),
                "[scan]\nexclude = [\"vendor\", \"ignored.py\"]\nmax_file_bytes = 256\n"
            )
            .is_ok()
        );

        let app_py = root.join("app.py");
        let app_code = "eval(user_input)\n";
        assert!(fs::write(&app_py, app_code).is_ok());

        let scanner = LspDocumentScanner::new();
        let active = scanner.scan_document(&app_py, app_code);
        assert!(active.iter().any(|f| f.rule_id == "UIRAPIA-PY-003"));
        let Some(app_fp) = active
            .iter()
            .find(|f| f.rule_id == "UIRAPIA-PY-003")
            .map(|f| f.fingerprint.clone())
        else {
            return;
        };
        assert_eq!(scanner.cache_stats(), (1, 0));

        assert_eq!(
            scanner
                .scan_document(&root.join("vendor/lib.py"), app_code)
                .len(),
            0
        );
        assert_eq!(
            scanner
                .scan_document(&root.join("ignored.py"), app_code)
                .len(),
            0
        );
        let oversized = format!("{}eval(user_input)\n", "x = 1\n".repeat(60));
        assert!(oversized.len() > 256);
        assert_eq!(
            scanner
                .scan_document(&root.join("big.py"), &oversized)
                .len(),
            0
        );
        assert_eq!(scanner.cache_stats(), (1, 3));

        let bl_path = root.join(DEFAULT_BASELINE_FILENAME);
        let bl_suppressed = serde_json::json!({
            "entries": [{
                "fingerprint": app_fp,
                "rule_id": "UIRAPIA-PY-003",
                "status": "not_affected",
                "justification": "Suppressed via baseline test"
            }]
        });
        write_with_future_mtime(&bl_path, &bl_suppressed.to_string(), 2);
        assert_eq!(scanner.scan_document(&app_py, app_code).len(), 0);
        assert_eq!(scanner.cache_stats().0, 2);

        let bl_investigating = serde_json::json!({
            "entries": [{
                "fingerprint": app_fp,
                "rule_id": "UIRAPIA-PY-003",
                "status": "under_investigation",
                "justification": "Re-opened for review"
            }]
        });
        write_with_future_mtime(&bl_path, &bl_investigating.to_string(), 4);
        let reopened = scanner.scan_document(&app_py, app_code);
        assert_eq!(
            reopened
                .iter()
                .find(|f| f.rule_id == "UIRAPIA-PY-003")
                .and_then(|f| f.vex_status.as_deref()),
            Some("under_investigation")
        );
        assert_eq!(scanner.cache_stats().0, 3);
    }

    #[test]
    fn lsp_scanner_scans_lockfiles_with_cached_advisories_and_corrupt_fallback() {
        let Ok(dir) = TempDir::new() else {
            return;
        };
        let root = dir.path();
        assert!(fs::write(root.join("uirapia.toml"), "[scan]\nfail_on = \"high\"\n").is_ok());

        let scanner = LspDocumentScanner::new();
        let cargo_lock = root.join("Cargo.lock");
        let cargo_text = "[[package]]\nname = \"openssl\"\nversion = \"0.10.50\"\n";
        let cargo_findings = scanner.scan_document(&cargo_lock, cargo_text);
        assert!(
            cargo_findings
                .iter()
                .any(|f| f.rule_id == uirapia_sca::RULE_SCA_VULNERABLE_DEP
                    && f.message.contains("CVE-2023-2650"))
        );

        let pkg_lock = root.join("package-lock.json");
        let pkg_text = "{\n  \"packages\": {\n    \"node_modules/acme-lsp-pkg\": { \"version\": \"1.0.0\" }\n  }\n}\n";
        assert_eq!(scanner.scan_document(&pkg_lock, pkg_text).len(), 0);
        assert_eq!(scanner.cache_stats(), (1, 1));

        let adv_path = root.join(DEFAULT_ADVISORY_CACHE_FILENAME);
        let adv_json = r#"[{
            "package": "acme-lsp-pkg",
            "ecosystem": "npm",
            "fixed_version": "1.2.0",
            "cve": "CVE-2026-8888",
            "severity": "critical",
            "epss": 0.91,
            "kev": true,
            "summary": "Custom LSP advisory hit"
        }]"#;
        write_with_future_mtime(&adv_path, adv_json, 2);
        let custom_sca = scanner.scan_document(&pkg_lock, pkg_text);
        assert!(
            custom_sca
                .iter()
                .any(|f| f.rule_id == uirapia_sca::RULE_SCA_VULNERABLE_DEP
                    && f.message.contains("CVE-2026-8888"))
        );
        assert_eq!(scanner.cache_stats().0, 2);

        write_with_future_mtime(&adv_path, "{not valid json", 4);
        let fallback_sca = scanner.scan_document(&cargo_lock, cargo_text);
        assert!(
            fallback_sca
                .iter()
                .any(|f| f.message.contains("CVE-2023-2650"))
        );
        assert_eq!(scanner.cache_stats().0, 3);
    }

    #[test]
    fn lsp_scanner_lru_evicts_only_least_recently_used_workspace() {
        let Ok(base) = TempDir::new() else {
            return;
        };
        let mut dirs = Vec::new();
        for idx in 0..=MAX_CACHED_LSP_WORKSPACES {
            let ws = base.path().join(format!("ws-{idx}"));
            assert!(fs::create_dir_all(&ws).is_ok());
            assert!(fs::write(ws.join("uirapia.toml"), "[scan]\nfail_on = \"high\"\n").is_ok());
            dirs.push(ws);
        }

        let scanner = LspDocumentScanner::new();
        for ws in dirs.iter().take(MAX_CACHED_LSP_WORKSPACES) {
            let _ = scanner.workspace_snapshot(ws);
        }
        assert_eq!(scanner.cached_len(), MAX_CACHED_LSP_WORKSPACES);
        assert_eq!(scanner.cache_stats(), (MAX_CACHED_LSP_WORKSPACES, 0));

        // Touch workspace #0 so workspace #1 becomes the least recently used entry.
        if let Some(ws0) = dirs.first() {
            let _ = scanner.workspace_snapshot(ws0);
        }
        assert_eq!(scanner.cache_stats(), (MAX_CACHED_LSP_WORKSPACES, 1));

        // Inserting the 17th workspace must evict only workspace #1.
        if let Some(ws16) = dirs.get(MAX_CACHED_LSP_WORKSPACES) {
            let _ = scanner.workspace_snapshot(ws16);
        }
        assert_eq!(scanner.cached_len(), MAX_CACHED_LSP_WORKSPACES);
        assert_eq!(scanner.cache_stats(), (MAX_CACHED_LSP_WORKSPACES + 1, 1));

        if let Some(ws0) = dirs.first() {
            let _ = scanner.workspace_snapshot(ws0);
        }
        for ws in dirs.iter().take(MAX_CACHED_LSP_WORKSPACES).skip(2) {
            let _ = scanner.workspace_snapshot(ws);
        }
        assert_eq!(
            scanner.cache_stats(),
            (
                MAX_CACHED_LSP_WORKSPACES + 1,
                1 + 1 + (MAX_CACHED_LSP_WORKSPACES - 2)
            )
        );

        // Accessing evicted workspace #1 causes a reload.
        if let Some(ws1) = dirs.get(1) {
            let _ = scanner.workspace_snapshot(ws1);
        }
        assert_eq!(scanner.cache_stats().0, MAX_CACHED_LSP_WORKSPACES + 2);
    }

    #[test]
    fn lsp_scanner_workspace_rules_caches_and_reloads_on_rule_change() {
        let Ok(dir) = TempDir::new() else {
            return;
        };
        let root = dir.path();
        let rules_dir = root.join("rules");
        assert!(fs::create_dir_all(&rules_dir).is_ok());
        assert!(fs::write(root.join("uirapia.toml"), "[rules]\ndirs = [\"rules\"]\n").is_ok());
        let rule_path = rules_dir.join("custom.yaml");
        write_custom_rule_file(&rule_path, "ACME-RULE-001", "banned_one");

        let scanner = LspDocumentScanner::new();
        let r1 = scanner.workspace_rules(root);
        assert!(r1.iter().any(|r| r.id == "ACME-RULE-001"));
        assert_eq!(scanner.cache_stats(), (1, 0));

        let r2 = scanner.workspace_rules(root);
        assert!(r2.iter().any(|r| r.id == "ACME-RULE-001"));
        assert_eq!(scanner.cache_stats(), (1, 1));

        write_custom_rule_file(&rule_path, "ACME-RULE-002", "banned_two");
        if let Ok(file) = fs::OpenOptions::new().write(true).open(&rule_path) {
            let _ = file.set_modified(SystemTime::now() + Duration::from_secs(2));
        }
        let r3 = scanner.workspace_rules(root);
        assert!(r3.iter().any(|r| r.id == "ACME-RULE-002"));
        assert!(!r3.iter().any(|r| r.id == "ACME-RULE-001"));
        assert_eq!(scanner.cache_stats().0, 2);
    }

    #[test]
    fn lsp_scanner_confines_config_root_surfaces_warnings_and_hashes_same_len_edits() {
        let Ok(dir) = TempDir::new() else {
            return;
        };
        let outer = dir.path();
        let inner = outer.join("ws");
        assert!(fs::create_dir_all(&inner).is_ok());
        assert!(fs::write(outer.join("uirapia.toml"), "[scan]\nfail_on = \"low\"\n").is_ok());
        let app = inner.join("app.py");
        assert!(fs::write(&app, "eval(x)\n").is_ok());

        let scanner = LspDocumentScanner::new();
        assert_eq!(resolve_confined_config_root(&inner, &app), inner);
        let confined = scanner.scan_document_in_root(&inner, &app, "eval(x)\n");
        assert_eq!(confined.warnings, Vec::<String>::new());
        assert!(
            confined
                .findings
                .iter()
                .any(|f| f.rule_id == "UIRAPIA-PY-003")
        );

        let cfg = inner.join("uirapia.toml");
        assert!(fs::write(&cfg, "[scan]\nmax_file_bytes = 100\n").is_ok());
        let _ = scanner.scan_document_in_root(&inner, &app, "eval(x)\n");
        assert_eq!(
            scanner
                .cached_config(&inner)
                .and_then(|c| c.scan.max_file_bytes),
            Some(100)
        );
        // Same byte length edit invalidates immediately via content hash.
        assert!(fs::write(&cfg, "[scan]\nmax_file_bytes = 200\n").is_ok());
        let _ = scanner.scan_document_in_root(&inner, &app, "eval(x)\n");
        assert_eq!(
            scanner
                .cached_config(&inner)
                .and_then(|c| c.scan.max_file_bytes),
            Some(200)
        );

        assert!(fs::write(&cfg, "[scan]\nunknown_key = 1\n").is_ok());
        assert!(fs::write(inner.join(DEFAULT_BASELINE_FILENAME), "{bad").is_ok());
        assert!(fs::write(inner.join(DEFAULT_ADVISORY_CACHE_FILENAME), "{bad").is_ok());
        let warned = scanner.scan_document_in_root(&inner, &app, "eval(x)\n");
        assert!(warned.warnings.iter().any(|w| w.contains("uirapia.toml")));
        assert!(warned.warnings.iter().any(|w| w.contains("baseline")));
        assert!(warned.warnings.iter().any(|w| w.contains("advisory cache")));

        assert!(fs::write(&cfg, "[rules]\ndirs = [\"missing.yaml\"]\n").is_ok());
        let rule_warn = scanner.scan_document_in_root(&inner, &app, "eval(x)\n");
        assert!(
            rule_warn
                .warnings
                .iter()
                .any(|w| w.contains("custom rules"))
        );
    }

    #[test]
    fn lsp_scanner_skips_long_line_files_with_explicit_warning() {
        let Ok(dir) = TempDir::new() else {
            return;
        };
        let root = dir.path();
        assert!(fs::write(root.join("uirapia.toml"), "[scan]\nmax_line_bytes = 64\n").is_ok());
        let minified = root.join("bundle.min.js");
        let normal = root.join("app.py");
        let long_js = format!("const pad = \"{}\"; eval(x);", "a".repeat(80));
        assert!(fs::write(&minified, &long_js).is_ok());
        assert!(fs::write(&normal, "eval(x)\n").is_ok());

        let scanner = LspDocumentScanner::new();
        let skipped = scanner.scan_document_in_root(root, &minified, &long_js);
        assert_eq!(skipped.findings, [] as [uirapia_core::Finding; 0]);
        assert!(skipped.warnings.iter().any(|w| {
            w.contains("uirapia lsp: skipped `bundle.min.js`")
                && w.contains("[scan].max_line_bytes = 64")
        }));

        let active = scanner.scan_document_in_root(root, &normal, "eval(x)\n");
        assert_eq!(active.warnings, [] as [String; 0]);
        assert!(
            active
                .findings
                .iter()
                .any(|f| f.rule_id == "UIRAPIA-PY-003")
        );
    }

    #[test]
    fn lsp_scanner_applies_ssvc_context_and_single_file_chains() {
        let Ok(dir) = TempDir::new() else {
            return;
        };
        let root = dir.path();
        let cfg = root.join("uirapia.toml");
        assert!(fs::write(&cfg, "[scan]\nmax_file_bytes = 512\n").is_ok());
        let app_py = root.join("app.py");
        let app_code = "eval(user_input)\n";
        assert!(fs::write(&app_py, app_code).is_ok());

        let scanner = LspDocumentScanner::new();
        let default_res = scanner.scan_document_in_root(root, &app_py, app_code);
        let default_f = default_res
            .findings
            .iter()
            .find(|f| f.rule_id == "UIRAPIA-PY-003");
        assert_eq!(
            default_f.and_then(|f| f.ssvc_decision),
            Some(uirapia_core::SsvcDecision::Track)
        );
        assert_eq!(
            default_f.and_then(|f| f.bod_26_04_sla),
            Some(uirapia_core::Bod2604Sla::ScheduledUpgrade)
        );

        assert!(
            fs::write(
                &cfg,
                "[scan]\nmax_file_bytes = 512\n[context]\ninternet_exposed = true\nmission_impact = \"high\"\n"
            )
            .is_ok()
        );
        let ctx_res = scanner.scan_document_in_root(root, &app_py, app_code);
        let ctx_f = ctx_res
            .findings
            .iter()
            .find(|f| f.rule_id == "UIRAPIA-PY-003");
        assert_eq!(
            ctx_f.and_then(|f| f.ssvc_decision),
            Some(uirapia_core::SsvcDecision::Attend)
        );
        assert_eq!(
            ctx_f.and_then(|f| f.bod_26_04_sla),
            Some(uirapia_core::Bod2604Sla::Days14)
        );

        let synthetic_tok = concat!("AKIA", "9T7X2Q4M8L5P3R6K");
        let deploy_yaml = root.join("deploy.yaml");
        let deploy_text = format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      containers:\n        - name: app\n          image: nginx:1.25\n          env:\n            - name: AWS_ACCESS_KEY_ID\n              value: \"{synthetic_tok}\"\n          securityContext:\n            privileged: true\n"
        );
        let chained = scanner.scan_document_in_root(root, &deploy_yaml, &deploy_text);
        let chain_ids: std::collections::BTreeSet<&str> = chained
            .findings
            .iter()
            .flat_map(|f| f.attack_chains.iter().map(|c| c.attack_chain_id.as_str()))
            .collect();
        assert_eq!(chain_ids.len(), 2);

        assert!(
            fs::write(
                &cfg,
                "[scan]\nmax_file_bytes = 512\n[chains]\nmax_chains = 1\n"
            )
            .is_ok()
        );
        let capped = scanner.scan_document_in_root(root, &deploy_yaml, &deploy_text);
        let capped_ids: std::collections::BTreeSet<&str> = capped
            .findings
            .iter()
            .flat_map(|f| f.attack_chains.iter().map(|c| c.attack_chain_id.as_str()))
            .collect();
        assert_eq!(capped_ids.len(), 1);

        assert!(
            fs::write(
                &cfg,
                "[scan]\nmax_file_bytes = 512\n[chains]\nenabled = false\n"
            )
            .is_ok()
        );
        let disabled = scanner.scan_document_in_root(root, &deploy_yaml, &deploy_text);
        assert!(disabled.findings.iter().all(|f| f.attack_chains.is_empty()));
    }

    #[test]
    fn lsp_scanner_warns_on_max_file_bytes_boundary_and_skips_excluded_quietly() {
        let Ok(dir) = TempDir::new() else {
            return;
        };
        let root = dir.path();
        assert!(
            fs::write(
                root.join("uirapia.toml"),
                "[scan]\nmax_file_bytes = 512\nexclude = [\"ignored.py\"]\n"
            )
            .is_ok()
        );
        let scanner = LspDocumentScanner::new();
        let app_code = "eval(user_input)\n";
        let exact = format!("{}\n{app_code}", "#".repeat(512 - app_code.len() - 1));
        assert_eq!(exact.len(), 512);
        let exact_res = scanner.scan_document_in_root(root, &root.join("exact.py"), &exact);
        assert_eq!(exact_res.warnings, [] as [String; 0]);
        assert!(
            exact_res
                .findings
                .iter()
                .any(|f| f.rule_id == "UIRAPIA-PY-003")
        );

        let over = format!("x{exact}");
        let over_res = scanner.scan_document_in_root(root, &root.join("over.py"), &over);
        assert_eq!(over_res.findings, [] as [uirapia_core::Finding; 0]);
        assert!(over_res.warnings.iter().any(|w| {
            w.contains("uirapia lsp: skipped `over.py`")
                && w.contains("[scan].max_file_bytes = 512")
        }));

        let excl_res = scanner.scan_document_in_root(root, &root.join("ignored.py"), &over);
        assert_eq!(excl_res.findings, [] as [uirapia_core::Finding; 0]);
        assert_eq!(excl_res.warnings, [] as [String; 0]);
    }
}
