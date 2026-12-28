# Security Policy

<!-- SPDX-License-Identifier: Apache-2.0 -->

Uirapia is an Application Security tool that parses untrusted repositories, lockfiles, configuration manifests, Git histories, OCI container archives, custom YAML rule packs, CycloneDX/OpenVEX documents, external plugin outputs, and HTTPS advisory feeds. Security defects in Uirapia itself are treated as **P0 blockers**.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.4.x` / `main` | Yes |
| `0.3.x` / `0.2.x` / `0.1.x` | Security upgrade to `0.4.x` recommended |

## Coordinated Vulnerability Disclosure (CVD)

**Do not open public GitHub issues for suspected security vulnerabilities.**

Please report vulnerabilities privately via **[GitHub Security Advisories (Private Vulnerability Reporting)](https://github.com/fike/uirapia/security/advisories/new)** on the Uirapia repository, or consult our machine-readable [RFC 9116 `security.txt`](https://fike.github.io/uirapia/.well-known/security.txt), including:
1. Affected crate, command, rule, or agent/MCP integration.
2. Minimal reproduction payload (e.g., crafted source file, symlink layout, lockfile, OCI container tarball, custom YAML rule, OpenVEX/SARIF file, or MCP tool call).
3. Impact assessment (e.g., crash/DoS, ReDoS, path traversal, arbitrary file read, command injection, SARIF/ANSI terminal injection, or indirect prompt injection via MCP).

### Response Targets (OpenSSF Silver & Gold Aligned)
- **Acknowledgement:** within **48 hours**.
- **Triage & Severity Confirmation:** within **5 business days**.
- **Fix & Coordinated Advisory / CVE Publication:** target **14–30 days** depending on complexity.

### Vulnerability Response & Patch Workflow
1. **Intake & Private Acknowledgement (`<= 48 hours`):** Reports submitted via [GitHub Private Vulnerability Reporting](https://github.com/fike/uirapia/security/advisories/new) remain confidential within a private GitHub Security Advisory workspace.
2. **Triage & Impact Assessment (`<= 5 business days`):** Maintainers reproduce the issue, determine affected versions/targets, classify `CWE`, `CVSS`, and `SSVC` severity, and confirm scope boundaries.
3. **Private Remediation & Regression Testing:** Fixes and regression tests (unit/integration and fuzz cases where applicable) are developed in the private advisory temporary fork without exposing exploit details prematurely.
4. **Coordinated Release, CVE Publication & Signed Artifacts:** Upon release, Uirapia publishes patched `crates.io` crates and Cosign/SLSA-signed binaries, requests/publishes the GitHub Security Advisory / `CVE`, and identifies fixed vulnerabilities explicitly in [`CHANGELOG.md`](./CHANGELOG.md) and GitHub Release Notes.

### Reporter Credit & Recognition Policy
Uirapia publicly credits all security researchers by name or handle in the published GitHub Security Advisory, [`CHANGELOG.md`](./CHANGELOG.md), and GitHub Release Notes for every resolved vulnerability report, unless the reporter requests anonymity.

## In-Scope Threat Classes & Assurance Case

See [`docs/security/assurance-case.md`](./docs/security/assurance-case.md) and [`docs/security/threat-model.md`](./docs/security/threat-model.md) for our complete formal security assurance case and STRIDE threat model. Key invariants enforced across all crates:
- `#![forbid(unsafe_code)]` across parser, rule, and protocol crates.
- `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]` in library crates: malformed or 0-byte/binary inputs must never panic.
- No shell command interpolation (`sh -c`); external process invocations (if any) must pass explicit argument arrays.
- Strict workspace boundary enforcement (no uncontrolled symlink traversal outside the scan root).
- Sanitisation of untrusted source snippets returned over `uirapia mcp` and `uirapia lsp` to mitigate indirect prompt injection and terminal escape injection.
