---
name: threat-model-feature
description: "Performs STRIDE threat modeling against untrusted repository, Git, lockfile, OCI archive, YAML rule, plugin, HTTPS feed, SARIF, or MCP inputs. Use when designing or reviewing parsers, walkers, or MCP/LSP endpoints."
license: Apache-2.0
---

# STRIDE Threat Modeling for Uirapia Features

## Steps

1. Read `docs/security/threat-model.md` and `docs/security/assurance-case.md` to review existing mitigations and trust boundaries.
2. Enumerate every untrusted input touched by the feature (filenames, symlinks, file bytes, AST depth, lockfiles, `.git` objects/configs, streaming OCI `.tar`/`.tar.gz`/`.tar.zst` archives, custom YAML rules, external subprocess plugin outputs, `OSV`/`EPSS`/`KEV` HTTPS responses, SARIF/OpenVEX fields, and MCP arguments).
3. Evaluate all six STRIDE dimensions:
   - **Spoofing:** Can baseline/OpenVEX suppressions or custom YAML rule IDs shadow built-in rules silently, or can lockfile/registry URLs spoof trusted public registry authorities via suffix lookalikes (`registry.npmjs.org.evil.com`), userinfo (`user:pass@...`), `%3A` percent-encoding, or path-traversal bypasses?
   - **Tampering:** Can symlink/relative paths, Tar-Slip paths, `[rules].dirs`, or `uirapia_triage_vex` write or read outside the canonical workspace root?
   - **Repudiation:** Do parse/config/rule/cache/plugin failures return explicit non-zero exit codes?
   - **Information Disclosure:** Are matched secrets always redacted and cross-engine snippets scrubbed, and are private package names, corporate scopes, internal registry URLs, custom `/etc/os-release` `ID=` values, ambient credentials, and dual-source OCI provenance bypasses prevented from leaking to `OSV.dev` or `stderr`?
   - **Denial of Service:** Are file size, AST/YAML/HCL depth, Zstd/tar stream budgets, HTTP response sizes, plugin `stdio`/timeouts, `QueryCursor` matches, and regex complexity strictly bounded?
   - **Elevation of Privilege / Agent Hijacking:** Are ANSI/BiDi control sequences stripped, MCP code snippets fenced in `<untrusted_code_snippet>`, and plugin `trust`/`remove` kept CLI-only?
4. Update `docs/security/threat-model.md` and add regression fixtures or fuzz targets under `fuzz/` / crate tests.
