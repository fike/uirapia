// SPDX-License-Identifier: Apache-2.0

//! Shared workspace resolution, configuration loading, rule aggregation, and default root-file
//! lookup helpers shared across CLI subcommands, `LSP`, and `MCP`.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use uirapia_core::{
    DEFAULT_MAX_FILE_BYTES, RuleMetadata, UirapiaConfig, WalkConfig, discover_workspace_candidates,
    discover_workspace_root, normalize_rel_path,
};

pub(crate) const DEFAULT_ADVISORY_CACHE_FILENAME: &str = ".uirapia-advisories.json";
pub(crate) const DEFAULT_BASELINE_FILENAME: &str = ".uirapia-baseline.json";

#[derive(Debug, Clone)]
pub(crate) enum ScanError {
    ConfigOrInput(String),
    Engine(String),
}

/// Aggregates metadata from all four built-in Uirapia engines.
pub(crate) fn all_builtin_rules() -> Vec<RuleMetadata> {
    let mut rules = uirapia_sast::builtin_rules();
    rules.extend(uirapia_secrets::builtin_rules());
    rules.extend(uirapia_sca::builtin_rules());
    rules.extend(uirapia_iac::builtin_rules());
    rules
}

/// Extends active detection rules with descriptive `UIRAPIA-CHAIN-001..005` correlation pattern
/// metadata for `uirapia rules explain`.
pub(crate) fn all_explainable_rules(mut active_rules: Vec<RuleMetadata>) -> Vec<RuleMetadata> {
    active_rules.extend(uirapia_core::builtin_attack_chain_rules());
    active_rules
}

/// Resolves declarative YAML custom SAST rules from workspace `uirapia.toml` (`[rules].dirs`,
/// strictly confined to `ws_root`) and explicit `--rules` operator paths.
pub(crate) fn resolve_custom_rules(
    ws_root: Option<&Path>,
    repo_cfg: Option<&UirapiaConfig>,
    cli_paths: &[PathBuf],
) -> Result<(uirapia_sast::CustomRuleSet, Vec<RuleMetadata>), ScanError> {
    let confined_paths: Vec<PathBuf> = repo_cfg
        .map(|cfg| cfg.rules.dirs.iter().map(PathBuf::from).collect())
        .unwrap_or_default();
    let custom = uirapia_sast::CustomRuleSet::load_combined(ws_root, &confined_paths, cli_paths)
        .map_err(ScanError::ConfigOrInput)?;

    let mut active_rules = all_builtin_rules();
    let builtin_ids: HashSet<String> = active_rules
        .iter()
        .map(|r| r.id.to_ascii_lowercase())
        .collect();
    for meta in custom.metadata() {
        if builtin_ids.contains(&meta.id.to_ascii_lowercase()) {
            return Err(ScanError::ConfigOrInput(format!(
                "custom rule `{}` collides with a built-in Uirapia rule ID",
                meta.id
            )));
        }
        active_rules.push(meta.clone());
    }
    Ok((custom, active_rules))
}

fn root_file_present(path: &Path) -> bool {
    !matches!(
        fs::symlink_metadata(path),
        Err(ref err) if err.kind() == std::io::ErrorKind::NotFound
    )
}

fn resolve_default_root_file(
    anchor: &Path,
    filename: &str,
    explicit: Option<&Path>,
) -> Option<PathBuf> {
    explicit.map(Path::to_path_buf).or_else(|| {
        let parent_root = anchor.parent().map(discover_workspace_root);
        if let Some(root) = parent_root {
            let p = root.join(filename);
            if root_file_present(&p) {
                return Some(p);
            }
        }
        env::current_dir()
            .ok()
            .map(|cwd| cwd.join(filename))
            .filter(|p| root_file_present(p))
    })
}

pub(crate) fn resolve_default_advisory_db(
    anchor: &Path,
    explicit: Option<&Path>,
) -> Option<PathBuf> {
    resolve_default_root_file(anchor, DEFAULT_ADVISORY_CACHE_FILENAME, explicit)
}

pub(crate) fn resolve_default_baseline(anchor: &Path, explicit: Option<&Path>) -> Option<PathBuf> {
    resolve_default_root_file(anchor, DEFAULT_BASELINE_FILENAME, explicit)
}

/// Loads `uirapia.toml` for OCI container archive subcommands (`image`, `advisories sync --image`),
/// preferring the archive's parent workspace root and falling back to the current directory.
///
/// Uses `fs::symlink_metadata` so broken symlinks or non-regular `uirapia.toml` entries fail
/// closed with `ScanError::ConfigOrInput` instead of being silently ignored.
pub(crate) fn load_image_workspace_config(archive: &Path) -> Result<UirapiaConfig, ScanError> {
    if let Some(parent) = archive.parent().filter(|p| !p.as_os_str().is_empty()) {
        let parent_root = discover_workspace_root(parent);
        let cfg_path = parent_root.join("uirapia.toml");
        if !matches!(
            fs::symlink_metadata(&cfg_path),
            Err(ref err) if err.kind() == std::io::ErrorKind::NotFound
        ) {
            return UirapiaConfig::load_from_root(&parent_root)
                .map_err(|e| ScanError::ConfigOrInput(e.to_string()));
        }
    }
    if let Ok(cwd) = env::current_dir() {
        let cwd_root = discover_workspace_root(&cwd);
        return UirapiaConfig::load_from_root(&cwd_root)
            .map_err(|e| ScanError::ConfigOrInput(e.to_string()));
    }
    Ok(UirapiaConfig::default())
}

pub(crate) fn workspace_display_name(ws_root: &Path, canonical_root: &Path) -> String {
    ws_root
        .file_name()
        .or_else(|| canonical_root.file_name())
        .map_or_else(
            || "workspace".to_string(),
            |n| n.to_string_lossy().into_owned(),
        )
}

fn normalize_rel_segments(raw: &str) -> String {
    raw.trim()
        .replace('\\', "/")
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// Rebases workspace-relative `[scan].exclude` entries against `target_dir`.
///
/// Entries equal to or above `target_dir` are dropped so explicitly scanning an excluded directory
/// still works, while nested exclusions (including Windows `\` and `./` forms) remain active.
pub(crate) fn rebase_exclude_prefixes(
    ws_root: &Path,
    target_dir: &Path,
    excludes: &[String],
) -> Vec<String> {
    let target_rel = target_dir.strip_prefix(ws_root).map_or_else(
        |_| String::new(),
        |rel| normalize_rel_segments(&rel.to_string_lossy()),
    );
    if target_rel.is_empty() {
        return excludes
            .iter()
            .map(|raw| normalize_rel_segments(raw))
            .filter(|s| !s.is_empty())
            .collect();
    }
    let target_prefix = format!("{target_rel}/");
    excludes
        .iter()
        .filter_map(|raw| {
            let clean = normalize_rel_segments(raw);
            if clean.is_empty() {
                return None;
            }
            clean.strip_prefix(&target_prefix).map(ToOwned::to_owned)
        })
        .collect()
}

/// Classifies OCI / Docker archive errors into configuration/input (`exit 2`) vs. engine (`exit 3`).
///
/// Matches specific archive/compression/tar/budget phrases (never bare `"safety limit"` or
/// `"byte safety limit"`, which also appear in remote HTTP advisory sync errors).
pub(crate) fn classify_oci_image_error(err: String) -> ScanError {
    const INPUT_ERROR_PATTERNS: &[&str] = &[
        "invalid ",
        "missing ",
        "no readable OCI or Docker manifest",
        "advisory cache",
        "advisory database",
        "symlink",
        "not a regular file",
        "does not exist",
        "concurrent replacement",
        "corrupt gzip",
        "corrupt deflate",
        "zstd block decode error",
        "zstd stream exceeded",
        "zstd skippable frame exceeded",
        "truncated zstd skippable",
        "decompression ratio exceeded 100:1 safety limit (possible decompression bomb)",
        "archive decompressed stream exceeded",
        "tar header checksum",
        "truncated 512-byte tar",
        "unexpected EOF inside tar",
        "tar archive exceeded",
        "tar entry size",
        "negative GNU base-256",
        "global PAX header exceeded",
        "container image metadata exceeded memory safety limit",
        "maximum supported layer limit",
        "maximum supported alias limit",
    ];
    if INPUT_ERROR_PATTERNS.iter().any(|p| err.contains(p)) {
        ScanError::ConfigOrInput(err)
    } else {
        ScanError::Engine(err)
    }
}

pub(crate) struct PreparedTarget {
    pub(crate) ws_root: PathBuf,
    pub(crate) canonical_root: PathBuf,
    pub(crate) candidate_paths: Vec<(PathBuf, PathBuf)>,
    pub(crate) exclude_prefixes: Vec<String>,
    pub(crate) single_file_rel: Option<PathBuf>,
    pub(crate) repo_cfg: UirapiaConfig,
    pub(crate) max_file_bytes: u64,
    pub(crate) resolved_advisory_db: Option<PathBuf>,
    pub(crate) resolved_baseline: Option<PathBuf>,
}

pub(crate) fn prepare_target(
    target: &Path,
    diff_ref: Option<&str>,
    advisory_db_path: Option<&Path>,
    baseline_path: Option<&Path>,
) -> Result<PreparedTarget, ScanError> {
    if !target.exists() {
        return Err(ScanError::ConfigOrInput(format!(
            "scan path does not exist: {}",
            target.display()
        )));
    }
    let ws_root = discover_workspace_root(target);
    let repo_cfg = UirapiaConfig::load_from_root(&ws_root)
        .map_err(|e| ScanError::ConfigOrInput(e.to_string()))?;
    let max_file_bytes = repo_cfg
        .scan
        .max_file_bytes
        .unwrap_or(DEFAULT_MAX_FILE_BYTES);
    let canonical_target = fs::canonicalize(target).ok();
    let single_file_rel = if target.is_file() {
        canonical_target
            .as_deref()
            .and_then(|real| normalize_rel_path(&ws_root, real))
    } else {
        None
    };
    let exclude_prefixes = if target.is_file() {
        Vec::new()
    } else {
        rebase_exclude_prefixes(
            &ws_root,
            canonical_target.as_deref().unwrap_or(&ws_root),
            &repo_cfg.scan.exclude,
        )
    };
    let mut walk_cfg = WalkConfig::new();
    walk_cfg.max_file_bytes = max_file_bytes;
    walk_cfg.git_diff_ref = diff_ref.map(str::to_owned);
    walk_cfg.exclude_prefixes.clone_from(&exclude_prefixes);
    let (canonical_root, candidate_paths) = discover_workspace_candidates(target, &walk_cfg)
        .map_err(|err| {
            if err.is_config_or_input() {
                ScanError::ConfigOrInput(err.to_string())
            } else {
                ScanError::Engine(err.to_string())
            }
        })?;
    let resolved_advisory_db = advisory_db_path.map(Path::to_path_buf).or_else(|| {
        let candidate = ws_root.join(DEFAULT_ADVISORY_CACHE_FILENAME);
        root_file_present(&candidate).then_some(candidate)
    });
    let resolved_baseline = baseline_path.map(Path::to_path_buf).or_else(|| {
        let candidate = ws_root.join(DEFAULT_BASELINE_FILENAME);
        root_file_present(&candidate).then_some(candidate)
    });

    Ok(PreparedTarget {
        ws_root,
        canonical_root,
        candidate_paths,
        exclude_prefixes,
        single_file_rel,
        repo_cfg,
        max_file_bytes,
        resolved_advisory_db,
        resolved_baseline,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebase_exclude_prefixes_handles_root_subdir_explicit_target_and_windows_paths() {
        let root = Path::new("/repo");
        let excludes = vec![
            r"testdata\corpus\".to_string(),
            "./apps/api/gen".to_string(),
            "api".to_string(),
            ".".to_string(),
        ];
        assert_eq!(
            rebase_exclude_prefixes(root, root, &excludes),
            vec!["testdata/corpus", "apps/api/gen", "api"]
        );
        assert_eq!(
            rebase_exclude_prefixes(root, Path::new("/repo/testdata"), &excludes),
            vec!["corpus"]
        );
        assert_eq!(
            rebase_exclude_prefixes(root, Path::new("/repo/testdata/corpus"), &excludes),
            Vec::<String>::new()
        );
        assert_eq!(
            rebase_exclude_prefixes(root, Path::new("/repo/testdata/corpus/python"), &excludes),
            Vec::<String>::new()
        );
        assert_eq!(
            rebase_exclude_prefixes(root, Path::new("/repo/apps"), &excludes),
            vec!["api/gen"]
        );
        assert_eq!(
            rebase_exclude_prefixes(root, Path::new("/repo/other"), &excludes),
            Vec::<String>::new()
        );
    }

    #[test]
    fn classify_oci_image_error_maps_input_and_engine_errors() {
        assert!(matches!(
            classify_oci_image_error("archive is missing a valid manifest".to_string()),
            ScanError::ConfigOrInput(_)
        ));
        assert!(matches!(
            classify_oci_image_error(
                "image archive contains layers but no readable OCI or Docker manifest".to_string()
            ),
            ScanError::ConfigOrInput(_)
        ));
        assert!(matches!(
            classify_oci_image_error("refusing symlink archive".to_string()),
            ScanError::ConfigOrInput(_)
        ));
        assert!(matches!(
            classify_oci_image_error(
                "failed opening image archive /tmp/fifo: path policy: path `/tmp/fifo` is not a regular file"
                    .to_string()
            ),
            ScanError::ConfigOrInput(_)
        ));
        for input_err in [
            "failed reading tar header: corrupt gzip stream: corrupt deflate stream",
            "failed reading tar header: zstd block decode error: bad block",
            "decompression ratio exceeded 100:1 safety limit (possible decompression bomb)",
            "truncated 512-byte tar header block",
            "tar header checksum mismatch",
        ] {
            assert!(
                matches!(
                    classify_oci_image_error(input_err.to_string()),
                    ScanError::ConfigOrInput(_)
                ),
                "expected ConfigOrInput for {input_err}"
            );
        }
        assert!(matches!(
            classify_oci_image_error(
                "failed opening image archive /tmp/a.tar: permission denied".to_string()
            ),
            ScanError::Engine(_)
        ));
        assert!(matches!(
            classify_oci_image_error("OSV response exceeded 16 MiB byte safety limit".to_string()),
            ScanError::Engine(_)
        ));
    }

    #[test]
    fn default_root_files_and_image_config_fail_closed_on_non_regular_and_broken_symlinks() {
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let root = tmp
            .path()
            .canonicalize()
            .unwrap_or_else(|_| tmp.path().to_path_buf());
        let anchor = root.join("image.tar");
        assert!(fs::write(&anchor, b"placeholder").is_ok());

        // Directories named as default root files must still be returned and rejected downstream.
        let adv_dir = root.join(DEFAULT_ADVISORY_CACHE_FILENAME);
        let bl_dir = root.join(DEFAULT_BASELINE_FILENAME);
        assert!(fs::create_dir(&adv_dir).is_ok());
        assert!(fs::create_dir(&bl_dir).is_ok());
        assert_eq!(
            resolve_default_advisory_db(&anchor, None),
            Some(adv_dir.clone())
        );
        assert_eq!(
            resolve_default_baseline(&anchor, None),
            Some(bl_dir.clone())
        );
        let prep_dir = prepare_target(&root, None, None, None);
        assert!(prep_dir.is_ok());
        if let Ok(prep) = prep_dir {
            assert_eq!(prep.resolved_advisory_db, Some(adv_dir.clone()));
            assert_eq!(prep.resolved_baseline, Some(bl_dir.clone()));
        }
        assert!(uirapia_core::Baseline::load(&bl_dir).is_err());

        // Non-regular uirapia.toml directory must fail closed in load_image_workspace_config & prepare_target.
        let cfg_dir = root.join("uirapia.toml");
        assert!(fs::create_dir(&cfg_dir).is_ok());
        assert!(matches!(
            load_image_workspace_config(&anchor),
            Err(ScanError::ConfigOrInput(_))
        ));
        assert!(matches!(
            prepare_target(&root, None, None, None),
            Err(ScanError::ConfigOrInput(_))
        ));

        #[cfg(unix)]
        {
            let Ok(tmp_sym) = tempfile::tempdir() else {
                return;
            };
            let sym_root = tmp_sym
                .path()
                .canonicalize()
                .unwrap_or_else(|_| tmp_sym.path().to_path_buf());
            let sym_anchor = sym_root.join("image.tar");
            assert!(fs::write(&sym_anchor, b"placeholder").is_ok());

            let adv_link = sym_root.join(DEFAULT_ADVISORY_CACHE_FILENAME);
            let bl_link = sym_root.join(DEFAULT_BASELINE_FILENAME);
            assert!(
                std::os::unix::fs::symlink("/nonexistent-uirapia-adv-target", &adv_link).is_ok()
            );
            assert!(std::os::unix::fs::symlink("/nonexistent-uirapia-bl-target", &bl_link).is_ok());
            assert_eq!(
                resolve_default_advisory_db(&sym_anchor, None),
                Some(adv_link.clone())
            );
            assert_eq!(
                resolve_default_baseline(&sym_anchor, None),
                Some(bl_link.clone())
            );
            let prep_sym = prepare_target(&sym_root, None, None, None);
            assert!(prep_sym.is_ok());
            if let Ok(prep) = prep_sym {
                assert_eq!(prep.resolved_advisory_db, Some(adv_link));
                assert_eq!(prep.resolved_baseline, Some(bl_link.clone()));
            }
            assert!(uirapia_core::Baseline::load(&bl_link).is_err());

            let cfg_link = sym_root.join("uirapia.toml");
            assert!(
                std::os::unix::fs::symlink("/nonexistent-uirapia-cfg-target", &cfg_link).is_ok()
            );
            assert!(matches!(
                load_image_workspace_config(&sym_anchor),
                Err(ScanError::ConfigOrInput(_))
            ));
            assert!(matches!(
                prepare_target(&sym_root, None, None, None),
                Err(ScanError::ConfigOrInput(_))
            ));
        }
    }
}
