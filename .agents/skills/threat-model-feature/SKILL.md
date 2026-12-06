---
name: threat-model-feature
description: "Performs STRIDE threat modeling against untrusted repository, Git, lockfile, SARIF, or MCP inputs. Use when designing or reviewing parsers, walkers, autofix, or MCP/LSP endpoints."
license: Apache-2.0
---

# STRIDE Threat Modeling for Uirapia Features

## Steps

1. Read `docs/security/threat-model.md` to review existing mitigations and boundaries.
2. Enumerate every untrusted input touched by the feature (filenames, symlinks, file bytes, AST depth, lockfiles, `.git` objects, SARIF fields, MCP arguments).
3. Evaluate all six STRIDE dimensions:
   - **Spoofing:** Can baseline/inline suppressions be forged silently?
   - **Tampering:** Can symlink/relative paths write or read outside the workspace root?
   - **Repudiation:** Do parse/config failures return explicit non-zero exit codes?
   - **Information Disclosure:** Are matched secrets redacted by default?
   - **Denial of Service:** Are file size, recursion depth, regex complexity, and memory bounded?
   - **Elevation of Privilege / Agent Hijacking:** Are ANSI control sequences stripped and MCP code snippets isolated against indirect prompt injection?
4. Update `docs/security/threat-model.md` and add regression fixtures under `tests/adversarial/`.
