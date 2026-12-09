# Uirapia Threat Model (STRIDE)

<!-- SPDX-License-Identifier: Apache-2.0 -->

Uirapia scans **untrusted source trees, lockfiles, Git histories, and external SARIF files**, and exposes findings to **human terminals, IDEs (`lsp`), and AI Code Agents (`mcp`)**. Every input from a scanned workspace is treated as adversarial.

| STRIDE Category | Attack Vector Against Uirapia | Required Mitigation / Invariant |
| :--- | :--- | :--- |
| **Spoofing** | Malicious `.uirapia-baseline.json` or forged inline suppression comment hiding backdoors in a PR. | Report suppressed findings explicitly in audit/CI summary mode; bind OpenVEX/baseline suppressions to AST structural fingerprints and git blame metadata. |
| **Tampering** | Symlink escape (`../../etc/passwd`) during workspace traversal or SARIF autofix path traversal writing outside repo root. | Canonicalize paths against workspace root; never follow symlinks escaping root; restrict autofix writes strictly to tracked/in-root files. |
| **Repudiation** | Silent CI pass when an engine or rule fails to parse config (historical `-e=false` anti-pattern). | Distinct non-zero exit codes for scan findings (`1`), configuration/CLI errors (`2`), and internal engine errors (`3`); never swallow engine failures silently. |
| **Information Disclosure** | Leaking raw secret values in SARIF artifacts, logs, or telemetry uploaded to shared CI logs. | Redact matched secret values by default (`sha256` fingerprint + masked preview), requiring explicit `--unredacted` opt-in for local debugging. |
| **Denial of Service** | 0–3 byte files, 2 GB single-line minified bundles, deeply nested AST/YAML/HCL bombs, YAML alias expansion, `.git` pack bombs, or catastrophic regex backtracking (ReDoS). | Linear-time DFA regexes (`regex`/`aho-corasick`), bounded-stack zero-DOM IaC scanners (`MAX_YAML_DEPTH = 32`, `MAX_HCL_DEPTH = 64`), YAML block-scalar & heredoc bounds, configurable max file size & AST recursion depth, bounded Rayon threadpool, and `proptest`/`cargo-fuzz` gates. |
| **Elevation of Privilege / Agent Hijacking** | **Indirect Prompt Injection / MCP Tool Poisoning:** Adversarial instructions placed inside source code comments, untrusted lockfiles (`PURL` / `SBOM` metadata), or vulnerability samples read by an AI Agent via `uirapia mcp`, or ANSI terminal escape sequences in source snippets. | Strip control/ANSI escape characters and BiDi overrides in terminal snippets, `PURL` percent-encoding, and `SBOM`/`OpenVEX` descriptions; wrap untrusted code snippets in explicit untrusted-data delimiters in MCP responses; confine `uirapia_scan` and `uirapia_sbom` strictly inside canonical workspace root; never execute commands or scripts from scanned repositories. |
