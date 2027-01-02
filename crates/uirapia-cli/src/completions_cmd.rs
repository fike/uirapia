// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency static shell completion generator for `uirapia completions <shell>`.
//!
//! Reads directly from the canonical `TOP_LEVEL_COMMANDS` and `*_KNOWN_FLAGS` slices across
//! CLI modules so emitted completions stay synchronized without adding `clap_complete`.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::process::ExitCode;

use crate::advisories_cmd::{ADVISORIES_STATUS_KNOWN_FLAGS, ADVISORIES_SYNC_KNOWN_FLAGS};
use crate::baseline_cmd::BASELINE_AUDIT_KNOWN_FLAGS;
use crate::cli_args::{format_invalid_value, format_unknown_option, has_help_flag};
use crate::diff_cmd::DIFF_KNOWN_FLAGS;
use crate::doctor_cmd::DOCTOR_KNOWN_FLAGS;
use crate::image_cmd::IMAGE_KNOWN_FLAGS;
use crate::plugin_cmd::{
    PLUGIN_LIST_KNOWN_FLAGS, PLUGIN_RUN_KNOWN_FLAGS, PLUGIN_TARGET_KNOWN_FLAGS,
    PLUGIN_TRUST_KNOWN_FLAGS,
};
use crate::sbom_cmd::SBOM_KNOWN_FLAGS;
use crate::{
    CliError, INIT_KNOWN_FLAGS, MERGE_KNOWN_FLAGS, RULES_EXPLAIN_KNOWN_FLAGS, RULES_KNOWN_FLAGS,
    SCAN_KNOWN_FLAGS, TOP_LEVEL_COMMANDS, write_help,
};

const SUPPORTED_SHELLS: &[&str] = &["bash", "zsh", "fish", "powershell", "elvish"];
const COMPLETIONS_KNOWN_FLAGS: &[&str] = &["--help", "-h"];
const HELP_ONLY_FLAGS: &[&str] = &["--help", "-h"];

const COMPLETIONS_USAGE: &str = "\
Generate shell completion scripts from canonical CLI command and flag metadata.

USAGE:
    uirapia completions <SHELL>

SHELLS:
    bash                       GNU Bash completion script
    zsh                        Zsh compdef completion script
    fish                       Fish completion script
    powershell                 PowerShell Register-ArgumentCompleter script
    elvish                     Elvish edit:completion:arg-completer script

OPTIONS:
    -h, --help                 Print this help message
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    PowerShell,
    Elvish,
}

impl CompletionShell {
    fn parse(raw: &str) -> Result<Self, CliError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "bash" => Ok(Self::Bash),
            "zsh" => Ok(Self::Zsh),
            "fish" => Ok(Self::Fish),
            "powershell" => Ok(Self::PowerShell),
            "elvish" => Ok(Self::Elvish),
            _ => Err(CliError::Usage(format_invalid_value(
                "shell",
                raw,
                SUPPORTED_SHELLS,
            ))),
        }
    }
}

struct SubcommandSpec {
    name: &'static str,
    summary: &'static str,
    flags: &'static [&'static str],
}

struct CommandSpec {
    name: &'static str,
    summary: &'static str,
    flags: &'static [&'static str],
    subcommands: &'static [SubcommandSpec],
}

const ADVISORIES_SUBS: &[SubcommandSpec] = &[
    SubcommandSpec {
        name: "sync",
        summary: "Sync OSV.dev, EPSS, KEV, and Vulnrichment SSVC advisories",
        flags: ADVISORIES_SYNC_KNOWN_FLAGS,
    },
    SubcommandSpec {
        name: "status",
        summary: "Inspect offline advisory catalog telemetry",
        flags: ADVISORIES_STATUS_KNOWN_FLAGS,
    },
];

const PLUGIN_SUBS: &[SubcommandSpec] = &[
    SubcommandSpec {
        name: "list",
        summary: "List registered plugins and verify SHA-256 digests",
        flags: PLUGIN_LIST_KNOWN_FLAGS,
    },
    SubcommandSpec {
        name: "trust",
        summary: "Install a plugin binary and pin its SHA-256 digest",
        flags: PLUGIN_TRUST_KNOWN_FLAGS,
    },
    SubcommandSpec {
        name: "verify",
        summary: "Verify pinned SHA-256 digests without executing",
        flags: PLUGIN_TARGET_KNOWN_FLAGS,
    },
    SubcommandSpec {
        name: "remove",
        summary: "Remove a trusted plugin entry and executable",
        flags: PLUGIN_TARGET_KNOWN_FLAGS,
    },
    SubcommandSpec {
        name: "run",
        summary: "Verify SHA-256 and execute a trusted plugin",
        flags: PLUGIN_RUN_KNOWN_FLAGS,
    },
];

const BASELINE_SUBS: &[SubcommandSpec] = &[SubcommandSpec {
    name: "audit",
    summary: "Detect and optionally prune orphaned baseline/OpenVEX suppressions",
    flags: BASELINE_AUDIT_KNOWN_FLAGS,
}];

const RULES_SUBS: &[SubcommandSpec] = &[SubcommandSpec {
    name: "explain",
    summary: "Show detailed metadata and remediation for one rule",
    flags: RULES_EXPLAIN_KNOWN_FLAGS,
}];

const COMPLETIONS_SUBS: &[SubcommandSpec] = &[
    SubcommandSpec {
        name: "bash",
        summary: "GNU Bash completion script",
        flags: &[],
    },
    SubcommandSpec {
        name: "zsh",
        summary: "Zsh compdef completion script",
        flags: &[],
    },
    SubcommandSpec {
        name: "fish",
        summary: "Fish completion script",
        flags: &[],
    },
    SubcommandSpec {
        name: "powershell",
        summary: "PowerShell Register-ArgumentCompleter script",
        flags: &[],
    },
    SubcommandSpec {
        name: "elvish",
        summary: "Elvish edit:completion:arg-completer script",
        flags: &[],
    },
];

const COMMAND_SPECS: &[CommandSpec] = &[
    CommandSpec {
        name: "scan",
        summary: "Scan repository or file",
        flags: SCAN_KNOWN_FLAGS,
        subcommands: &[],
    },
    CommandSpec {
        name: "image",
        summary: "Stream OCI or Docker container archive",
        flags: IMAGE_KNOWN_FLAGS,
        subcommands: &[],
    },
    CommandSpec {
        name: "sbom",
        summary: "Emit CycloneDX 1.6 SBOM or OpenVEX statement",
        flags: SBOM_KNOWN_FLAGS,
        subcommands: &[],
    },
    CommandSpec {
        name: "advisories",
        summary: "Sync or inspect offline advisory caches",
        flags: HELP_ONLY_FLAGS,
        subcommands: ADVISORIES_SUBS,
    },
    CommandSpec {
        name: "plugin",
        summary: "Manage and run SHA-256 verified plugins",
        flags: HELP_ONLY_FLAGS,
        subcommands: PLUGIN_SUBS,
    },
    CommandSpec {
        name: "rules",
        summary: "List or explain detection rules",
        flags: RULES_KNOWN_FLAGS,
        subcommands: RULES_SUBS,
    },
    CommandSpec {
        name: "merge",
        summary: "Deduplicate and merge SARIF 2.1.0 reports",
        flags: MERGE_KNOWN_FLAGS,
        subcommands: &[],
    },
    CommandSpec {
        name: "diff",
        summary: "Compare two SARIF 2.1.0 snapshots",
        flags: DIFF_KNOWN_FLAGS,
        subcommands: &[],
    },
    CommandSpec {
        name: "doctor",
        summary: "Run offline workspace and environment diagnostics",
        flags: DOCTOR_KNOWN_FLAGS,
        subcommands: &[],
    },
    CommandSpec {
        name: "baseline",
        summary: "Audit or prune orphaned baseline/OpenVEX suppressions",
        flags: HELP_ONLY_FLAGS,
        subcommands: BASELINE_SUBS,
    },
    CommandSpec {
        name: "mcp",
        summary: "Start MCP JSON-RPC server over stdio",
        flags: HELP_ONLY_FLAGS,
        subcommands: &[],
    },
    CommandSpec {
        name: "lsp",
        summary: "Start LSP server over stdio",
        flags: HELP_ONLY_FLAGS,
        subcommands: &[],
    },
    CommandSpec {
        name: "init",
        summary: "Create starter uirapia.toml and Agent Skills",
        flags: INIT_KNOWN_FLAGS,
        subcommands: &[],
    },
    CommandSpec {
        name: "completions",
        summary: "Generate shell completion scripts",
        flags: COMPLETIONS_KNOWN_FLAGS,
        subcommands: COMPLETIONS_SUBS,
    },
    CommandSpec {
        name: "version",
        summary: "Print version information",
        flags: HELP_ONLY_FLAGS,
        subcommands: &[],
    },
    CommandSpec {
        name: "help",
        summary: "Print help message",
        flags: HELP_ONLY_FLAGS,
        subcommands: &[],
    },
];

fn join_words<'a>(parts: impl Iterator<Item = &'a str>) -> String {
    parts.collect::<Vec<_>>().join(" ")
}

fn quote_single_list(items: &[&str]) -> String {
    items
        .iter()
        .map(|item| format!("'{item}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_bash() -> String {
    let mut out = String::from(
        "# SPDX-License-Identifier: Apache-2.0\n\
         _uirapia_completions() {\n\
             local cur cmd sub\n\
             COMPREPLY=()\n\
             cur=\"${COMP_WORDS[COMP_CWORD]}\"\n\
             cmd=\"${COMP_WORDS[1]:-}\"\n\
             sub=\"${COMP_WORDS[2]:-}\"\n\n\
             if [[ $COMP_CWORD -eq 1 ]]; then\n",
    );
    let top_words = join_words(TOP_LEVEL_COMMANDS.iter().copied());
    let _ = writeln!(
        out,
        "        COMPREPLY=( $(compgen -W \"{top_words}\" -- \"$cur\") )\n        return 0\n    fi\n\n    case \"$cmd\" in"
    );
    for spec in COMMAND_SPECS {
        let _ = writeln!(out, "        {})", spec.name);
        let flags_words = join_words(spec.flags.iter().copied());
        if spec.subcommands.is_empty() {
            let _ = writeln!(
                out,
                "            COMPREPLY=( $(compgen -W \"{flags_words}\" -- \"$cur\") )"
            );
        } else {
            let sub_and_flags = join_words(
                spec.subcommands
                    .iter()
                    .map(|s| s.name)
                    .chain(spec.flags.iter().copied()),
            );
            let _ = writeln!(
                out,
                "            if [[ $COMP_CWORD -eq 2 ]]; then\n                COMPREPLY=( $(compgen -W \"{sub_and_flags}\" -- \"$cur\") )\n            else\n                case \"$sub\" in"
            );
            for sub in spec.subcommands {
                let sf = join_words(sub.flags.iter().copied());
                let _ = writeln!(
                    out,
                    "                    {})\n                        COMPREPLY=( $(compgen -W \"{sf}\" -- \"$cur\") )\n                        ;;",
                    sub.name
                );
            }
            let _ = writeln!(
                out,
                "                    *)\n                        COMPREPLY=( $(compgen -W \"{flags_words}\" -- \"$cur\") )\n                        ;;\n                esac\n            fi"
            );
        }
        out.push_str("            ;;\n");
    }
    out.push_str(
        "    esac\n\
             return 0\n\
         }\n\
         complete -F _uirapia_completions -o default uirapia\n",
    );
    out
}

fn render_zsh() -> String {
    let mut out = String::from(
        "#compdef uirapia\n# SPDX-License-Identifier: Apache-2.0\n\n_uirapia() {\n    local -a commands\n    commands=(\n",
    );
    for spec in COMMAND_SPECS {
        let _ = writeln!(out, "        '{}:{}'", spec.name, spec.summary);
    }
    out.push_str(
        "    )\n    _arguments -C \\\n        '1:command:->command' \\\n        '*::arg:->args'\n\n    case $state in\n        command)\n            _describe 'command' commands\n            ;;\n        args)\n            case $words[1] in\n",
    );
    for spec in COMMAND_SPECS {
        let _ = writeln!(out, "                {})", spec.name);
        if spec.subcommands.is_empty() {
            let args_list = spec
                .flags
                .iter()
                .map(|f| format!("'{f}'"))
                .collect::<Vec<_>>()
                .join(" ");
            let _ = writeln!(out, "                    _arguments {args_list}");
        } else {
            out.push_str(
                "                    local -a subcommands\n                    subcommands=(\n",
            );
            for sub in spec.subcommands {
                let _ = writeln!(
                    out,
                    "                        '{}:{}'",
                    sub.name, sub.summary
                );
            }
            out.push_str("                    )\n                    if (( CURRENT == 2 )); then\n                        _describe 'subcommand' subcommands\n");
            if !spec.flags.is_empty() {
                let args_list = spec
                    .flags
                    .iter()
                    .map(|f| format!("'{f}'"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let _ = writeln!(out, "                        _arguments {args_list}");
            }
            out.push_str("                    else\n                        case $words[2] in\n");
            for sub in spec.subcommands {
                let args_list = sub
                    .flags
                    .iter()
                    .map(|f| format!("'{f}'"))
                    .collect::<Vec<_>>()
                    .join(" ");
                let _ = writeln!(
                    out,
                    "                            {})\n                                _arguments {args_list}\n                                ;;",
                    sub.name
                );
            }
            out.push_str("                        esac\n                    fi\n");
        }
        out.push_str("                    ;;\n");
    }
    out.push_str("            esac\n            ;;\n    esac\n}\n\n_uirapia \"$@\"\n");
    out
}

fn push_fish_flag(out: &mut String, cond: &str, flag: &str) {
    if let Some(long) = flag.strip_prefix("--") {
        let _ = writeln!(out, "complete -c uirapia -n '{cond}' -l {long}");
    } else if let Some(short) = flag.strip_prefix('-') {
        let _ = writeln!(out, "complete -c uirapia -n '{cond}' -s {short}");
    }
}

fn render_fish() -> String {
    let mut out = String::from("# SPDX-License-Identifier: Apache-2.0\n");
    for spec in COMMAND_SPECS {
        let _ = writeln!(
            out,
            "complete -c uirapia -n '__fish_use_subcommand' -a '{}' -d '{}'",
            spec.name, spec.summary
        );
    }
    for spec in COMMAND_SPECS {
        let base_cond = if spec.subcommands.is_empty() {
            format!("__fish_seen_subcommand_from {}", spec.name)
        } else {
            let sub_names = join_words(spec.subcommands.iter().map(|s| s.name));
            for sub in spec.subcommands {
                let _ = writeln!(
                    out,
                    "complete -c uirapia -n '__fish_seen_subcommand_from {}; and not __fish_seen_subcommand_from {sub_names}' -a '{}' -d '{}'",
                    spec.name, sub.name, sub.summary
                );
                let sub_cond = format!(
                    "__fish_seen_subcommand_from {}; and __fish_seen_subcommand_from {}",
                    spec.name, sub.name
                );
                for flag in sub.flags {
                    push_fish_flag(&mut out, &sub_cond, flag);
                }
            }
            format!(
                "__fish_seen_subcommand_from {}; and not __fish_seen_subcommand_from {sub_names}",
                spec.name
            )
        };
        for flag in spec.flags {
            push_fish_flag(&mut out, &base_cond, flag);
        }
    }
    out
}

fn render_powershell() -> String {
    let mut out = String::from(
        "# SPDX-License-Identifier: Apache-2.0\n\
         Register-ArgumentCompleter -Native -CommandName uirapia -ScriptBlock {\n\
             param($wordToComplete, $commandAst, $cursorPosition)\n\
             $tokens = $commandAst.CommandElements | ForEach-Object { $_.Extent.Text }\n\
             $cmd = if ($tokens.Count -ge 2) { $tokens[1] } else { '' }\n\
             $sub = if ($tokens.Count -ge 3) { $tokens[2] } else { '' }\n\
             $candidates = @()\n",
    );
    let top_list = quote_single_list(TOP_LEVEL_COMMANDS);
    let _ = writeln!(
        out,
        "    if ($tokens.Count -le 2 -and $wordToComplete -eq $cmd) {{\n        $candidates = @({top_list})\n    }} else {{\n        switch ($cmd) {{"
    );
    for spec in COMMAND_SPECS {
        let _ = writeln!(out, "            '{}' {{", spec.name);
        if spec.subcommands.is_empty() {
            let list = quote_single_list(spec.flags);
            let _ = writeln!(out, "                $candidates = @({list})");
        } else {
            let sub_and_flags: Vec<&str> = spec
                .subcommands
                .iter()
                .map(|s| s.name)
                .chain(spec.flags.iter().copied())
                .collect();
            let top_sub = quote_single_list(&sub_and_flags);
            let _ = writeln!(
                out,
                "                if ($tokens.Count -le 3 -and $wordToComplete -eq $sub) {{\n                    $candidates = @({top_sub})\n                }} else {{\n                    switch ($sub) {{"
            );
            for sub in spec.subcommands {
                let list = quote_single_list(sub.flags);
                let _ = writeln!(
                    out,
                    "                        '{}' {{ $candidates = @({list}) }}",
                    sub.name
                );
            }
            let fallback = quote_single_list(spec.flags);
            let _ = writeln!(
                out,
                "                        default {{ $candidates = @({fallback}) }}\n                    }}\n                }}"
            );
        }
        out.push_str("            }\n");
    }
    out.push_str(
        "        }\n\
             }\n\
             $candidates | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object {\n\
                 [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n\
             }\n\
         }\n",
    );
    out
}

fn render_elvish() -> String {
    let mut out = String::from(
        "# SPDX-License-Identifier: Apache-2.0\n\
         set edit:completion:arg-completer[uirapia] = {|@words|\n\
             var n = (count $words)\n\
             if (<= $n 2) {\n",
    );
    let top_words = join_words(TOP_LEVEL_COMMANDS.iter().copied());
    let _ = writeln!(
        out,
        "        for c [{top_words}] {{ cand $c $c }}\n        return\n    }}\n    var cmd = $words[1]"
    );
    for spec in COMMAND_SPECS {
        let _ = writeln!(out, "    if (==s $cmd '{}') {{", spec.name);
        if spec.subcommands.is_empty() {
            let list = join_words(spec.flags.iter().copied());
            let _ = writeln!(out, "        for c [{list}] {{ cand $c $c }}");
        } else {
            let top_sub = join_words(
                spec.subcommands
                    .iter()
                    .map(|s| s.name)
                    .chain(spec.flags.iter().copied()),
            );
            let _ = writeln!(
                out,
                "        if (<= $n 3) {{\n            for c [{top_sub}] {{ cand $c $c }}\n            return\n        }}\n        var sub = $words[2]"
            );
            for sub in spec.subcommands {
                let list = join_words(sub.flags.iter().copied());
                let _ = writeln!(
                    out,
                    "        if (==s $sub '{}') {{ for c [{list}] {{ cand $c $c }}; return }}",
                    sub.name
                );
            }
            let fallback = join_words(spec.flags.iter().copied());
            let _ = writeln!(out, "        for c [{fallback}] {{ cand $c $c }}");
        }
        out.push_str("    }\n");
    }
    out.push_str("}\n");
    out
}

pub(crate) fn render_completions(shell: CompletionShell) -> String {
    match shell {
        CompletionShell::Bash => render_bash(),
        CompletionShell::Zsh => render_zsh(),
        CompletionShell::Fish => render_fish(),
        CompletionShell::PowerShell => render_powershell(),
        CompletionShell::Elvish => render_elvish(),
    }
}

fn parse_completions_args(args: &[String]) -> Result<CompletionShell, CliError> {
    let mut shell: Option<CompletionShell> = None;
    let mut after_double_dash = false;
    for arg in args {
        if after_double_dash {
            if shell.is_some() {
                return Err(CliError::Usage(format!(
                    "unexpected extra argument `{arg}` (run `uirapia completions --help`)"
                )));
            }
            shell = Some(CompletionShell::parse(arg)?);
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            return Err(CliError::Usage(format_unknown_option(
                "completions flag",
                arg,
                COMPLETIONS_KNOWN_FLAGS,
            )));
        }
        if shell.is_some() {
            return Err(CliError::Usage(format!(
                "unexpected extra argument `{arg}` (run `uirapia completions --help`)"
            )));
        }
        shell = Some(CompletionShell::parse(arg)?);
    }
    shell.ok_or_else(|| {
        CliError::Usage(format!(
            "missing shell name (expected one of: {})",
            SUPPORTED_SHELLS.join(", ")
        ))
    })
}

pub(crate) fn cmd_completions(args: &[String]) -> Result<ExitCode, CliError> {
    if has_help_flag(args, &[]) {
        return write_help(COMPLETIONS_USAGE);
    }
    let shell = parse_completions_args(args)?;
    let script = render_completions(shell);
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(script.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|err| CliError::Engine(err.to_string()))?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn shell_parsing_and_arg_validation() {
        assert_eq!(
            CompletionShell::parse("bash").ok(),
            Some(CompletionShell::Bash)
        );
        assert_eq!(
            CompletionShell::parse("ZSH").ok(),
            Some(CompletionShell::Zsh)
        );
        assert_eq!(
            CompletionShell::parse(" Fish ").ok(),
            Some(CompletionShell::Fish)
        );
        assert_eq!(
            CompletionShell::parse("PowerShell").ok(),
            Some(CompletionShell::PowerShell)
        );
        assert_eq!(
            CompletionShell::parse("elvish").ok(),
            Some(CompletionShell::Elvish)
        );

        let typo = CompletionShell::parse("bsh").err();
        assert!(
            typo.is_some_and(|e| matches!(e, CliError::Usage(m) if m.contains("did you mean")))
        );
        let missing = parse_completions_args(&[]).err();
        assert!(
            missing.is_some_and(|e| matches!(e, CliError::Usage(m) if m.contains("missing shell")))
        );
        let extra = parse_completions_args(&owned(&["bash", "zsh"])).err();
        assert!(
            extra.is_some_and(|e| matches!(e, CliError::Usage(m) if m.contains("extra argument")))
        );
        let extra_dd = parse_completions_args(&owned(&["--", "bash", "zsh"])).err();
        assert!(
            extra_dd
                .is_some_and(|e| matches!(e, CliError::Usage(m) if m.contains("extra argument")))
        );
        let bad_flag = parse_completions_args(&owned(&["--bogus"])).err();
        assert!(bad_flag.is_some_and(|e| matches!(e, CliError::Usage(m) if m.contains("--bogus"))));
        let dash_shell = parse_completions_args(&owned(&["-"])).err();
        assert!(dash_shell.is_some_and(|e| matches!(e, CliError::Usage(m) if m.contains("shell"))));
        assert_eq!(
            parse_completions_args(&owned(&["--", "fish"])).ok(),
            Some(CompletionShell::Fish)
        );
    }

    #[test]
    fn all_shells_cover_canonical_commands_subcommands_and_flags() {
        let spec_names: Vec<&str> = COMMAND_SPECS.iter().map(|c| c.name).collect();
        assert_eq!(spec_names.as_slice(), TOP_LEVEL_COMMANDS);

        for shell in [
            CompletionShell::Bash,
            CompletionShell::Zsh,
            CompletionShell::Fish,
            CompletionShell::PowerShell,
            CompletionShell::Elvish,
        ] {
            let script = render_completions(shell);
            for cmd in TOP_LEVEL_COMMANDS {
                assert!(script.contains(cmd), "{shell:?} missing command `{cmd}`");
            }
            for spec in COMMAND_SPECS {
                for flag in spec.flags {
                    let needle = if shell == CompletionShell::Fish {
                        flag.trim_start_matches('-')
                    } else {
                        *flag
                    };
                    assert!(
                        script.contains(needle),
                        "{shell:?} missing flag `{flag}` for `{}`",
                        spec.name
                    );
                }
                for sub in spec.subcommands {
                    assert!(
                        script.contains(sub.name),
                        "{shell:?} missing subcommand `{} {}`",
                        spec.name,
                        sub.name
                    );
                    for flag in sub.flags {
                        let needle = if shell == CompletionShell::Fish {
                            flag.trim_start_matches('-')
                        } else {
                            *flag
                        };
                        assert!(
                            script.contains(needle),
                            "{shell:?} missing flag `{flag}` for `{} {}`",
                            spec.name,
                            sub.name
                        );
                    }
                }
            }
        }
    }
}
