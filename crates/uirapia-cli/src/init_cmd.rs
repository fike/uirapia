// SPDX-License-Identifier: Apache-2.0

//! Implements `uirapia init [--agents]` to scaffold `uirapia.toml` and install the distributable
//! Apache-2.0 `AppSec` Agent Skills pack into a target workspace.

use std::fs;
use std::io;
use std::path::Path;

use uirapia_core::{create_dir_all_no_symlink, safe_write_file_atomic_no_symlink};

const STARTER_CONFIG_TOML: &str = "\
# SPDX-License-Identifier: Apache-2.0
# Uirapia configuration

[scan]
fail_on = \"high\"
max_file_bytes = 4194304
# git_history = \"auto\"

# [advisories]
# require_fresh = false
# max_age_hours = 168

# [rules]
# dirs = [\"rules/custom\"]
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

/// Initializes `uirapia.toml` and (when `install_agents` is true) installs `.agents/skills/*`
/// and `.agents/subagents/*` atomically without following symlinks.
pub(crate) fn run_init(target_dir: &Path, install_agents: bool) -> Result<Vec<String>, String> {
    create_dir_all_no_symlink(None, target_dir)
        .map_err(|err| format!("failed preparing {}: {err}", target_dir.display()))?;

    let mut created = Vec::new();
    let cfg_path = target_dir.join("uirapia.toml");
    match fs::symlink_metadata(&cfg_path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            safe_write_file_atomic_no_symlink(&cfg_path, STARTER_CONFIG_TOML.as_bytes())
                .map_err(|err| format!("failed writing {}: {err}", cfg_path.display()))?;
            created.push(cfg_path.display().to_string());
        }
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "refusing symlinked config file `{}`",
                cfg_path.display()
            ));
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(format!(
                "config path `{}` is not a regular file",
                cfg_path.display()
            ));
        }
        Ok(_) => {}
        Err(err) => {
            return Err(format!("failed inspecting {}: {err}", cfg_path.display()));
        }
    }

    if install_agents {
        for (skill_name, skill_body) in EMBEDDED_SKILLS {
            let skill_dir = target_dir.join(".agents/skills").join(skill_name);
            create_dir_all_no_symlink(Some(target_dir), &skill_dir)
                .map_err(|err| format!("failed creating {}: {err}", skill_dir.display()))?;
            let skill_file = skill_dir.join("SKILL.md");
            safe_write_file_atomic_no_symlink(&skill_file, skill_body.as_bytes())
                .map_err(|err| format!("failed writing {}: {err}", skill_file.display()))?;
            created.push(skill_file.display().to_string());
        }

        let subagents_dir = target_dir.join(".agents/subagents");
        create_dir_all_no_symlink(Some(target_dir), &subagents_dir)
            .map_err(|err| format!("failed creating {}: {err}", subagents_dir.display()))?;
        for (subagent_file_name, subagent_body) in EMBEDDED_SUBAGENTS {
            let subagent_file = subagents_dir.join(subagent_file_name);
            safe_write_file_atomic_no_symlink(&subagent_file, subagent_body.as_bytes())
                .map_err(|err| format!("failed writing {}: {err}", subagent_file.display()))?;
            created.push(subagent_file.display().to_string());
        }
    }

    Ok(created)
}
