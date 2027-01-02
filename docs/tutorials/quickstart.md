# Quickstart Tutorial: Your First Scan, Live Advisory Sync & Suppression

<!-- SPDX-License-Identifier: Apache-2.0 -->

In 10 minutes, this hands-on tutorial walks you through installing `uirapia`, running your first **100% offline** scan, reading the output (including `reachable: true` vs. `false`), enriching results with live `OSV.dev` + `FIRST.org EPSS` + `CISA KEV` telemetry, and recording a reviewed suppression so CI exits `0`.

> **New to MCP, Agent Skills, EPSS/KEV, or OpenVEX?** Read the 5-minute [Modern AppSec Concepts & Glossary](../explanation/appsec-concepts-and-glossary.md) alongside this tutorial.

---

## Step 1. Install `uirapia` and Verify the Binary

Install the pre-built release binary for Linux or macOS (`x86_64` / `ARM64` — verifies `SHA256SUMS.txt` / `SHA256SUMS.macos.txt` automatically):

```bash
curl -fsSL https://raw.githubusercontent.com/fike/uirapia/main/install.sh | sh
uirapia --version
```

> **Note (`PATH`):** By default, `install.sh` installs `uirapia` to `$HOME/.local/bin`. If `uirapia --version` reports `command not found`, add it to your shell `PATH` (`export PATH="$HOME/.local/bin:$PATH"`) or install directly into a system directory with `--dir /usr/local/bin`.

*(Alternative channels—Cargo `cargo install uirapia --locked`, Windows `.zip` archives, source builds, and SLSA/Cosign signature verification—are documented in [Releases & Pre-Built Binaries](../reference/releases.md).)*

---

## Step 2. Initialize Project Configuration (`uirapia.toml`)

Inside any repository you want to scan:

```bash
# Creates uirapia.toml (add --agents to also install Apache-2.0 AppSec skills for AI coding agents)
uirapia init
```

`uirapia init` generates a minimal starter `uirapia.toml`:

```toml
[scan]
fail_on = "high"
max_file_bytes = 4194304
# max_line_bytes = 65536
# git_history = "auto"

# [advisories]
# require_fresh = false
# max_age_hours = 168

# [rules]
# dirs = ["rules/custom"]

# [context]
# internet_exposed = false
# mission_impact = "medium"

# [chains]
# enabled = true
# max_chains = 64
```

You can optionally add `exclude = ["testdata/corpus"]` or `max_history_commits = 500` under `[scan]` as your workflow grows (see [CLI & Configuration Reference](../reference/cli.md#configuration-uirapiatoml)).

---

## Step 3. Run Your First Offline Scan

Run `uirapia scan .`—it performs **zero network calls** and inspects SAST (`Tree-sitter`), Secrets, built-in Reachable SCA, and IaC/Agentic configs in a single parallel pass:

```bash
uirapia scan .
```

Findings write to `stdout`, while the scan summary writes to `stderr` so you can pipe structured output cleanly:

```text
[HIGH] UIRAPIA-PY-001 (CWE-78) [ssvc: Attend] app/worker.py:42:12 — `subprocess.run` invoked with `shell=True` on dynamic command input.
    | subprocess.run(f"tar -czf {archive} .", shell=True)
[CRITICAL] UIRAPIA-SEC-001 (CWE-798) [ssvc: Attend] config/dev.env:3:1 — Hardcoded AWS access key detected.
    | AWS_ACCESS_KEY_ID=AKIA************MPLE
[CRITICAL] UIRAPIA-SCA-001 (CWE-502) [ssvc: Act] requirements.txt:12:1 — Vulnerable dependency `PyYAML@5.3.1` (CVE-2020-14343 [CISA KEV]; upgrade to >= `5.4`; reachable: imported in workspace sources)
    | PyYAML==5.3.1

uirapia: scanned 128 file(s) -> 3 finding(s) (3 >= high, 0 suppressed)
```

Notice four built-in AppSec safeguards right away:
1. **Redacted snippets:** Secrets are masked (`AKIA************MPLE`) before reaching your terminal, CI logs, or AI agent context.
2. **Workspace Import Reachability:** `PyYAML` is flagged as `reachable: imported in workspace sources` (`high` confidence) because your Python files actually `import yaml`. Transitive packages never imported in your workspace are downgraded to `low` confidence (`reachable: false` in JSON/SARIF).
3. **Deterministic `SSVC v2.1` + `CISA BOD 26-04` prioritization & Attack Chains:** Every finding carries an inline `[ssvc: Act|Attend|Track*|Track]` urgency badge driven by `[context]` in `uirapia.toml` (gate CI directly with `--fail-on-ssvc act`), and correlated cross-domain paths annotate participating findings (`UIRAPIA-CHAIN-001..005`; opt out via `--no-chains`).
4. **Deterministic exit codes:** `0` (clean / below `--fail-on`), `1` (finding met or exceeded `--fail-on`), `2` (invalid CLI flag, config, or rule), `3` (internal I/O/engine error).

![Anatomy of a Uirapia Finding Line](../assets/finding-anatomy.svg)

To scan only files changed on your current branch:

```bash
uirapia scan . --diff origin/main --fail-on high
```

### Inspect & Fix a Finding (`uirapia rules explain`)

Always try explaining and fixing a finding before reaching for suppression (Step 5):

```bash
# Works 100% offline for all 72 built-in rules and UIRAPIA-CHAIN-001..005
uirapia rules explain UIRAPIA-PY-001
```

Replacing `shell=True` with an explicit argument sequence fixes `UIRAPIA-PY-001` cleanly:

```python
# Before (unsafe — invokes a shell)
subprocess.run(f"tar -czf {archive} .", shell=True, check=True)

# After (safe — explicit argument array)
subprocess.run(["tar", "-czf", archive, "."], check=True)
```

For *Unsafe → Safe* examples covering SQL injection, secrets, SCA dependencies, Kubernetes, and MCP configs, see **[Reading Findings, Explaining Rules & Fixing Common Vulnerabilities](./reading-and-fixing-findings.md)**.

---

## Step 4. Sync Live `OSV.dev`, `FIRST.org EPSS`, `CISA KEV` & `CISA Vulnrichment` Telemetry (Optional)

Because `uirapia scan` is offline by default, you opt in explicitly whenever you want fresh upstream vulnerability and exploitability data for your workspace lockfiles:

```bash
# Queries OSV.dev + FIRST.org EPSS (30-day exploit probability + percentile) + CISA KEV
# + CISA Vulnrichment SSVC signals and caches results locally in .uirapia-advisories.json
# (pass --no-enrich for OSV.dev only)
uirapia advisories sync .

# Inspect cache coverage and freshness offline
uirapia advisories status .

# Re-run offline scan in JSON format to see fingerprints, reachable flags, epss, kev,
# ssvc_decision, and bod_26_04_sla
uirapia scan . --format json
```

Every finding in `--format json` includes a canonical **64-character `SHA-256` hex `fingerprint`**, which you will use in Step 5.

---

## Step 5. Suppress a Reviewed Finding and Re-Verify Exit Code `0`

Suppose your security team reviews a finding (for example, a non-cryptographic `MD5` hash used only for cache sharding) and approves an exception. Grab its **64-hex `fingerprint`** from `uirapia scan . --format json` and record it in `.uirapia-baseline.json` at the repository root (auto-discovered on every scan):

```json
{
  "entries": [
    {
      "fingerprint": "a3f1c8e294b07d651234567890abcdef1234567890abcdef1234567890abcdef",
      "rule_id": "UIRAPIA-GO-003",
      "status": "not_affected",
      "justification": "MD5 is used exclusively for non-cryptographic metric shard routing."
    }
  ]
}
```

Re-run your scan:

```bash
uirapia scan . --fail-on high
```

Uirapia matches the 64-hex fingerprint, suppresses that specific finding, reports the suppressed count on `stderr` (so exceptions are never silent), and exits `0` once no unsuppressed findings remain at or above `high`.

> **Tip: `.uirapia-baseline.json` vs. `OpenVEX v0.2.0`:** Use `.uirapia-baseline.json` when you want lightweight, auto-discovered suppressions across SAST, Secrets, IaC, and SCA inside your repo. Use standard `OpenVEX v0.2.0` JSON-LD (`--format openvex` / `--baseline triage.openvex.json`) when exchanging triage statements with compliance tools or external stakeholders.

---

## Troubleshooting Common Exit Codes & Suppressions

| Symptom | Why It Happens | Fix |
| :--- | :--- | :--- |
| `exit 2` with `--require-fresh-advisories` | Lockfiles exist without a valid or fresh `.uirapia-advisories.json` (default `168`h TTL). | Run `uirapia advisories sync .` or adjust `--max-advisory-age-hours`. |
| `exit 2` with `--git-history` | Bare `--git-history` (`always`) requires a `.git` repository directory. | Pass `--git-history=auto` in `.git`-less CI/tarballs to scan files and skip Git history cleanly. |
| Baseline or OpenVEX did not suppress a finding | Only `not_affected` and `fixed` suppress findings; `under_investigation` and `affected` remain blocking, or the 64-hex `fingerprint` / `purl` did not match. | Check `status` and copy the exact 64-hex `fingerprint` (and full `purl` for OpenVEX SCA) from `uirapia scan . --format json`. |
| `[scan].exclude` did not skip a target | Exclusions apply when scanning the workspace root so explicit subdirectory or single-file checks still run. | Scan the workspace root (`uirapia scan .`) or pass non-excluded paths directly. |
| File path starting with `-` rejected as a flag | CLI flags start with `-`. | Place `--` before positional paths: `uirapia scan -- -odd-file.py`. |

---

## Next Steps (How-To Guides)

Now that your first scan is running, pick the guide you need next:
- **[Reading Findings, Explaining Rules & Fixing Common Vulnerabilities](./reading-and-fixing-findings.md)** — Field-by-field finding anatomy, `uirapia rules explain`, 5 *Unsafe → Safe* code fixes, and a Fix vs. Suppress guide.
- **[AI Code Agents (`MCP`, `Skills`), Editors (`LSP`), and CI/CD](../how-to/ai-agents-and-ci.md)** — Connect Claude Code, Cursor, Antigravity, Copilot, OpenCode, Neovim/VS Code/Helix, and GitHub Actions SARIF uploads.
- **[SBOM Generation (`CycloneDX 1.6`), `OpenVEX v0.2.0` & SCA Triage](../how-to/sbom-openvex-and-sca-triage.md)** — Export SBOMs, prioritize with Reachability + EPSS + KEV, and manage OpenVEX baselines.
- **[Containers (`uirapia image`), Git History Secrets & Cloud IaC](../how-to/containers-git-history-and-iac.md)** — Scan `docker save` / `podman save` archives without Docker, audit Kubernetes/Helm & Terraform, and sweep `.git` commit history.
- **[Custom YAML SAST Rules & Zero-Trust Plugins](../how-to/custom-rules-and-plugins.md)** — Author org-specific `Tree-sitter` YAML rules and run `SHA-256`-pinned external plugins.
