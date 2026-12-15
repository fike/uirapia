// SPDX-License-Identifier: Apache-2.0

//! Implements `uirapia init [--agents]` to scaffold `uirapia.toml` and install the distributable
//! Apache-2.0 `AppSec` Agent Skills pack into a target workspace.

use std::fs;
use std::path::Path;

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
/// and `.agents/subagents/*`.
pub(crate) fn run_init(target_dir: &Path, install_agents: bool) -> Result<Vec<String>, String> {
    if !target_dir.exists() {
        fs::create_dir_all(target_dir)
            .map_err(|err| format!("failed creating {}: {err}", target_dir.display()))?;
    }

    let mut created = Vec::new();
    let cfg_path = target_dir.join("uirapia.toml");
    if !cfg_path.exists() {
        fs::write(&cfg_path, STARTER_CONFIG_TOML)
            .map_err(|err| format!("failed writing {}: {err}", cfg_path.display()))?;
        created.push(cfg_path.display().to_string());
    }

    if install_agents {
        for (skill_name, skill_body) in EMBEDDED_SKILLS {
            let skill_dir = target_dir.join(".agents/skills").join(skill_name);
            fs::create_dir_all(&skill_dir)
                .map_err(|err| format!("failed creating {}: {err}", skill_dir.display()))?;
            let skill_file = skill_dir.join("SKILL.md");
            fs::write(&skill_file, skill_body)
                .map_err(|err| format!("failed writing {}: {err}", skill_file.display()))?;
            created.push(skill_file.display().to_string());
        }

        let subagents_dir = target_dir.join(".agents/subagents");
        fs::create_dir_all(&subagents_dir)
            .map_err(|err| format!("failed creating {}: {err}", subagents_dir.display()))?;
        for (subagent_file_name, subagent_body) in EMBEDDED_SUBAGENTS {
            let subagent_file = subagents_dir.join(subagent_file_name);
            fs::write(&subagent_file, subagent_body)
                .map_err(|err| format!("failed writing {}: {err}", subagent_file.display()))?;
            created.push(subagent_file.display().to_string());
        }
    }

    Ok(created)
}
