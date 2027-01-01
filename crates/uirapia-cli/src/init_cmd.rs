// SPDX-License-Identifier: Apache-2.0

//! Implements `uirapia init [--agents]` to scaffold `uirapia.toml` and install the distributable
//! Apache-2.0 `AppSec` Agent Skills pack into a target workspace.

use std::fs;
use std::io;
use std::path::Path;

use uirapia_core::{CoreError, create_dir_all_no_symlink, safe_write_file_atomic_no_symlink};

use crate::workspace_ctx::ScanError;

const STARTER_CONFIG_TOML: &str = "\
# SPDX-License-Identifier: Apache-2.0
# Uirapia configuration

[scan]
fail_on = \"high\"
max_file_bytes = 4194304
# max_line_bytes = 65536
# git_history = \"auto\"

# [advisories]
# require_fresh = false
# max_age_hours = 168
# exclude_packages = [\"npm:@acme/*\", \"go:github.com/acme/*\"]
# public_registries = []
# only_verified_public = false
# respect_goprivate = false

# [rules]
# dirs = [\"rules/custom\"]

# [context]
# internet_exposed = false
# mission_impact = \"medium\"

# [chains]
# enabled = true
# max_chains = 64
";

const EMBEDDED_SKILLS: &[(&str, &str)] = &[
    (
        "uirapia-scan-guard",
        include_str!("../assets/agent-pack/uirapia-scan-guard/SKILL.md"),
    ),
    (
        "uirapia-smart-triage",
        include_str!("../assets/agent-pack/uirapia-smart-triage/SKILL.md"),
    ),
    (
        "uirapia-safe-remediate",
        include_str!("../assets/agent-pack/uirapia-safe-remediate/SKILL.md"),
    ),
    (
        "uirapia-audit-agentic-config",
        include_str!("../assets/agent-pack/uirapia-audit-agentic-config/SKILL.md"),
    ),
    (
        "uirapia-supply-chain-sbom",
        include_str!("../assets/agent-pack/uirapia-supply-chain-sbom/SKILL.md"),
    ),
    (
        "uirapia-custom-rule-author",
        include_str!("../assets/agent-pack/uirapia-custom-rule-author/SKILL.md"),
    ),
];

const EMBEDDED_SUBAGENTS: &[(&str, &str)] = &[(
    "uirapia-appsec-reviewer.md",
    include_str!("../assets/agent-pack/subagents/uirapia-appsec-reviewer.md"),
)];

/// Summary of files created, overwritten, or preserved by [`run_init`].
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct InitReport {
    pub(crate) created: Vec<String>,
    pub(crate) overwritten: Vec<String>,
    pub(crate) skipped: Vec<String>,
}

fn map_core_err(context: &str, err: &CoreError) -> ScanError {
    if err.is_config_or_input() {
        ScanError::ConfigOrInput(format!("{context}: {err}"))
    } else {
        ScanError::Engine(format!("{context}: {err}"))
    }
}

fn write_init_file(
    path: &Path,
    body: &str,
    force: bool,
    report: &mut InitReport,
) -> Result<(), ScanError> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            safe_write_file_atomic_no_symlink(path, body.as_bytes())
                .map_err(|e| map_core_err(&format!("failed writing {}", path.display()), &e))?;
            report.created.push(path.display().to_string());
            Ok(())
        }
        Ok(meta) if meta.file_type().is_symlink() => Err(ScanError::ConfigOrInput(format!(
            "refusing symlinked target `{}`",
            path.display()
        ))),
        Ok(meta) if !meta.file_type().is_file() => Err(ScanError::ConfigOrInput(format!(
            "target path `{}` is not a regular file",
            path.display()
        ))),
        Ok(_) if force => {
            safe_write_file_atomic_no_symlink(path, body.as_bytes())
                .map_err(|e| map_core_err(&format!("failed writing {}", path.display()), &e))?;
            report.overwritten.push(path.display().to_string());
            Ok(())
        }
        Ok(_) => {
            report.skipped.push(path.display().to_string());
            Ok(())
        }
        Err(err) => Err(ScanError::Engine(format!(
            "failed inspecting {}: {err}",
            path.display()
        ))),
    }
}

/// Initializes `uirapia.toml` and (when `install_agents` is true) installs `.agents/skills/*`
/// and `.agents/subagents/*` atomically without following symlinks.
///
/// Existing regular files are preserved and recorded in [`InitReport::skipped`] unless `force` is
/// `true`; symlinks and non-regular targets are always refused.
pub(crate) fn run_init(
    target_dir: &Path,
    install_agents: bool,
    force: bool,
) -> Result<InitReport, ScanError> {
    create_dir_all_no_symlink(None, target_dir)
        .map_err(|err| map_core_err(&format!("failed preparing {}", target_dir.display()), &err))?;

    let mut report = InitReport::default();
    let cfg_path = target_dir.join("uirapia.toml");
    write_init_file(&cfg_path, STARTER_CONFIG_TOML, force, &mut report)?;

    if install_agents {
        for (skill_name, skill_body) in EMBEDDED_SKILLS {
            let skill_dir = target_dir.join(".agents/skills").join(skill_name);
            create_dir_all_no_symlink(Some(target_dir), &skill_dir).map_err(|err| {
                map_core_err(&format!("failed creating {}", skill_dir.display()), &err)
            })?;
            let skill_file = skill_dir.join("SKILL.md");
            write_init_file(&skill_file, skill_body, force, &mut report)?;
        }

        let subagents_dir = target_dir.join(".agents/subagents");
        create_dir_all_no_symlink(Some(target_dir), &subagents_dir).map_err(|err| {
            map_core_err(
                &format!("failed creating {}", subagents_dir.display()),
                &err,
            )
        })?;
        for (subagent_file_name, subagent_body) in EMBEDDED_SUBAGENTS {
            let subagent_file = subagents_dir.join(subagent_file_name);
            write_init_file(&subagent_file, subagent_body, force, &mut report)?;
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn run_init_creates_skips_and_overwrites_with_force() {
        let Ok(tmp) = TempDir::new() else {
            return;
        };
        let root = tmp.path();
        let first = run_init(root, true, false);
        assert!(first.is_ok());
        if let Ok(r) = first {
            assert_eq!(
                r.created.len(),
                1 + EMBEDDED_SKILLS.len() + EMBEDDED_SUBAGENTS.len()
            );
            assert_eq!(r.overwritten, Vec::<String>::new());
            assert_eq!(r.skipped, Vec::<String>::new());
        }

        let cfg = root.join("uirapia.toml");
        let skill = root.join(".agents/skills/uirapia-scan-guard/SKILL.md");
        assert!(fs::write(&cfg, "# custom\n").is_ok());
        assert!(fs::write(&skill, "# custom skill\n").is_ok());

        let second = run_init(root, true, false);
        assert!(second.is_ok());
        if let Ok(r) = second {
            assert_eq!(r.created, Vec::<String>::new());
            assert_eq!(r.overwritten, Vec::<String>::new());
            assert_eq!(
                r.skipped.len(),
                1 + EMBEDDED_SKILLS.len() + EMBEDDED_SUBAGENTS.len()
            );
        }
        assert_eq!(fs::read_to_string(&cfg).ok().as_deref(), Some("# custom\n"));
        assert_eq!(
            fs::read_to_string(&skill).ok().as_deref(),
            Some("# custom skill\n")
        );

        let forced = run_init(root, true, true);
        assert!(forced.is_ok());
        if let Ok(r) = forced {
            assert_eq!(r.created, Vec::<String>::new());
            assert_eq!(r.skipped, Vec::<String>::new());
            assert_eq!(
                r.overwritten.len(),
                1 + EMBEDDED_SKILLS.len() + EMBEDDED_SUBAGENTS.len()
            );
        }
        assert_eq!(
            fs::read_to_string(&cfg).ok().as_deref(),
            Some(STARTER_CONFIG_TOML)
        );
    }

    #[test]
    fn run_init_rejects_file_target_and_dir_at_config_path() {
        let Ok(tmp) = TempDir::new() else {
            return;
        };
        let file_target = tmp.path().join("plain-file");
        assert!(fs::write(&file_target, "x").is_ok());
        assert!(matches!(
            run_init(&file_target, false, false),
            Err(ScanError::ConfigOrInput(_))
        ));

        let ws = tmp.path().join("ws");
        assert!(fs::create_dir_all(ws.join("uirapia.toml")).is_ok());
        assert!(matches!(
            run_init(&ws, false, true),
            Err(ScanError::ConfigOrInput(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn run_init_always_refuses_symlinks_even_with_force() {
        use std::os::unix::fs::symlink;

        let Ok(tmp) = TempDir::new() else {
            return;
        };
        let ws = tmp.path().join("ws");
        let outside = tmp.path().join("outside");
        assert!(fs::create_dir_all(&ws).is_ok());
        assert!(fs::create_dir_all(&outside).is_ok());

        let target_cfg = outside.join("real.toml");
        assert!(fs::write(&target_cfg, "keep").is_ok());
        assert!(symlink(&target_cfg, ws.join("uirapia.toml")).is_ok());
        assert!(matches!(
            run_init(&ws, false, true),
            Err(ScanError::ConfigOrInput(_))
        ));
        assert_eq!(
            fs::read_to_string(&target_cfg).ok().as_deref(),
            Some("keep")
        );

        let ws2 = tmp.path().join("ws2");
        let skill_dir = ws2.join(".agents/skills/uirapia-scan-guard");
        assert!(fs::create_dir_all(&skill_dir).is_ok());
        let target_skill = outside.join("SKILL.md");
        assert!(fs::write(&target_skill, "keep-skill").is_ok());
        assert!(symlink(&target_skill, skill_dir.join("SKILL.md")).is_ok());
        assert!(matches!(
            run_init(&ws2, true, true),
            Err(ScanError::ConfigOrInput(_))
        ));
        assert_eq!(
            fs::read_to_string(&target_skill).ok().as_deref(),
            Some("keep-skill")
        );
    }
}
