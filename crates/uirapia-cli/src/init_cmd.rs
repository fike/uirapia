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
";

const EMBEDDED_SKILLS: &[(&str, &str)] = &[
    (
        "uirapia-scan-guard",
        include_str!("../../../integrations/agent-pack/skills/uirapia-scan-guard/SKILL.md"),
    ),
    (
        "uirapia-smart-triage",
        include_str!("../../../integrations/agent-pack/skills/uirapia-smart-triage/SKILL.md"),
    ),
    (
        "uirapia-safe-remediate",
        include_str!("../../../integrations/agent-pack/skills/uirapia-safe-remediate/SKILL.md"),
    ),
    (
        "uirapia-audit-agentic-config",
        include_str!(
            "../../../integrations/agent-pack/skills/uirapia-audit-agentic-config/SKILL.md"
        ),
    ),
];

/// Initializes `uirapia.toml` and (when `install_agents` is true) installs `.agents/skills/*`.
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
    }

    Ok(created)
}
