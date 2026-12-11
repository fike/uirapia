# Security Policy

<!-- SPDX-License-Identifier: Apache-2.0 -->

Uirapia is an Application Security tool that parses untrusted repositories, lockfiles, configuration manifests, and Git histories. Security defects in Uirapia itself are treated as **P0 blockers**.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` / `main` | Yes |

## Coordinated Vulnerability Disclosure (CVD)

**Do not open public GitHub issues for suspected security vulnerabilities.**

Please report vulnerabilities privately via **[GitHub Security Advisories (Private Vulnerability Reporting)](https://github.com/fike/uirapia/security/advisories/new)** on the Uirapia repository, or consult our machine-readable [RFC 9116 `security.txt`](https://fike.github.io/uirapia/.well-known/security.txt), including:
1. Affected crate, command, rule, or agent/MCP integration.
2. Minimal reproduction payload (e.g., crafted source file, symlink layout, lockfile, or MCP tool call).
3. Impact assessment (e.g., crash/DoS, ReDoS, path traversal, arbitrary file read, command injection, SARIF/ANSI terminal injection, or indirect prompt injection via MCP).

### Response Targets (OpenSSF Gold Aligned)
- **Acknowledgement:** within **48 hours**.
- **Triage & Severity Confirmation:** within **5 business days**.
- **Fix & Coordinated Advisory / CVE Publication:** target **14–30 days** depending on complexity.

## In-Scope Threat Classes for Uirapia

See [docs/security/threat-model.md](https://github.com/fike/uirapia/blob/main/docs/security/threat-model.md) for our complete STRIDE threat model. Key invariants enforced across all crates:
- `#![forbid(unsafe_code)]` across parser, rule, and protocol crates.
- `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` in library crates: malformed or 0-byte/binary inputs must never panic.
- No shell command interpolation (`sh -c`); external process invocations (if any) must pass explicit argument arrays.
- Strict workspace boundary enforcement (no uncontrolled symlink traversal outside the scan root).
- Sanitisation of untrusted source snippets returned over `uirapia mcp` and `uirapia lsp` to mitigate indirect prompt injection and terminal escape injection.
