# Tutorial: Reading Findings, Explaining Rules & Fixing Common Vulnerabilities

<!-- SPDX-License-Identifier: Apache-2.0 -->

You just ran `uirapia scan .` and saw one or more findings—now what? This hands-on tutorial shows any developer (no prior security background required) how to read every piece of a finding, ask Uirapia to explain the rule offline, apply the right code fix, and verify the fix passes CI.

> **Unfamiliar with `SAST`, `AST`, `CWE`, `CVE`, or `SARIF`?** Skim the 3-minute [AppSec and SAST 101](../explanation/appsec-concepts-and-glossary.md#0-appsec-and-sast-101-for-developers-no-prior-security-experience-required) primer first.

---

## Step 1. Read the Anatomy of a Finding

![Anatomy of a Uirapia Finding Line](../assets/finding-anatomy.svg)

Here is a realistic finding line emitted by `uirapia scan .`:

```text
[CRITICAL] UIRAPIA-SCA-001 (CWE-502) [ssvc: Act] [chain: UIRAPIA-CHAIN-001 -> critical] requirements.txt:12:1 — Vulnerable dependency `PyYAML@5.3.1` (CVE-2020-14343 [CISA KEV]; upgrade to >= `5.4`; reachable: imported in workspace sources)
    | PyYAML==5.3.1
```

Every token answers one concrete question:

| Token | Question It Answers | Meaning in This Example |
| :--- | :--- | :--- |
| `[CRITICAL]` | *How bad is this bug class?* | Severity (`info`, `low`, `medium`, `high`, or `critical`). Controls `--fail-on`. |
| `UIRAPIA-SCA-001` | *Which rule fired?* | Unique rule ID. Pass it to `uirapia rules explain` to get remediation advice. |
| `(CWE-502)` | *What category of flaw is this?* | Common Weakness Enumeration ID (`CWE-502` = Deserialization of Untrusted Data). |
| `[ssvc: Act]` | *How urgently should I act?* | Operational priority from `SSVC v2.1` + `CISA BOD 26-04`: `Act` (`3 days & forensic triage`), `Attend` (`14 days`), `Track*` (`60 days`), or `Track` (routine upgrade). |
| `[chain: UIRAPIA-CHAIN-001 -> critical]` | *Does this combine with another flaw?* | Optional attack-chain badge showing multiple active findings compound in the same workload scope. Original severities and fingerprints stay unchanged. |
| `requirements.txt:12:1` | *Where is it?* | File path, 1-based line number, and column number. |
| `| PyYAML==5.3.1` | *What matched?* | Scrubbed source snippet (any accidental secrets are masked before printing). |

---

## Step 2. Explain Any Rule or Attack Chain Offline (`uirapia rules explain`)

Never guess what a rule means or patch blindly. Run `uirapia rules explain <ID>`—it works **100% offline**:

```bash
uirapia rules explain UIRAPIA-PY-001
```

```text
Rule:        UIRAPIA-PY-001
Engine:      sast
Severity:    high
Confidence:  high
Languages:   python
CWE:         CWE-78
OWASP:       A03:2021
Message:     `subprocess` invoked with `shell=True`, enabling OS command injection.
Remediation: Pass an explicit argument sequence (`["cmd", arg]`) with `shell=False`.
References:
  - https://cwe.mitre.org/data/definitions/78.html
  - https://docs.python.org/3/library/subprocess.html#security-considerations
```

Attack-chain IDs work the exact same way (`UIRAPIA-CHAIN-001..005`):

```bash
uirapia rules explain UIRAPIA-CHAIN-001
```

```text
Rule:        UIRAPIA-CHAIN-001
Engine:      iac
Severity:    high
Confidence:  high
Languages:   multi-domain
CWE:         CWE-284
OWASP:       A05:2021
Message:     Exposed/Privileged Infrastructure -> Application/Dependency Exploitation: infrastructure exposure or elevated runtime privileges compound an application or non-unreachable dependency weakness in the same workload scope (escalates to Critical/Act for 3-step chains or internet-exposed contexts).
Remediation: Remove unnecessary network exposure or privileged runtime settings, patch or isolate the paired application/dependency sink, and verify the chain clears with `uirapia scan`.
```

*(If you use an AI Code Agent connected to `uirapia mcp`, it calls the equivalent `uirapia_explain_rule` tool.)*

---

## Step 3. Fix the 5 Most Common Finding Families (*Unsafe → Safe*)

### 1. Command Injection (`UIRAPIA-PY-001`, `JS-003`, `GO-001`, `RS-001` — `CWE-78`)

Passing user input through a shell (`shell=True`, `sh -c`) lets characters like `;` or `$(...)` run extra OS commands. Pass an **explicit argument list** instead so the OS never invokes a shell:

```python
# Unsafe (triggers UIRAPIA-PY-001)
subprocess.run(f"tar -czf {archive} .", shell=True, check=True)

# Safe (no shell interpretation)
subprocess.run(["tar", "-czf", archive, "."], check=True)
```

### 2. SQL Injection (`UIRAPIA-PY-002`, `JAVA-002`, `PHP-002`, `RB-002` — `CWE-89`)

Building SQL strings with f-strings or `+` lets untrusted input rewrite the query itself. Pass values as **bind parameters** so the database driver keeps SQL structure and user data strictly separate:

```python
# Unsafe (triggers UIRAPIA-PY-002)
cursor.execute(f"SELECT id, role FROM users WHERE email = '{email}'")

# Safe (parameterized query)
cursor.execute("SELECT id, role FROM users WHERE email = %s", (email,))
```

### 3. Hardcoded Secret (`UIRAPIA-SEC-001..004` — `CWE-798`)

Credentials committed in source code or `.env` files can be scraped immediately from Git history. Read secrets from environment variables or a secret manager—and **rotate** any key that was ever committed:

```python
# Unsafe (redacted example — triggers UIRAPIA-SEC-001)
API_TOKEN = "AKIA************MPLE"

# Safe (loaded from runtime environment)
import os

API_TOKEN = os.environ["API_TOKEN"]
```

After removing and rotating the key, check whether it still lingers in older commits:

```bash
uirapia scan . --git-history=auto --fail-on high
```

### 4. Vulnerable Dependency (`UIRAPIA-SCA-001` — `CWE-1395`)

Start with **`[ssvc: Act]`** and **`reachable: true`** findings first (transitively unused dependencies marked `reachable: false` are downgraded to `low` confidence). Upgrade the package in your manifest to at least the reported `fixed_version` and regenerate your lockfile:

```bash
# Example (Python pip/uv): upgrade PyYAML >= 5.4 and regenerate lockfile
# requirements.txt: PyYAML>=5.4
uv lock && uirapia scan . --fail-on high
```

### 5. Cloud IaC & AI Agent Config (`UIRAPIA-K8S-005`, `UIRAPIA-MCP-001`)

Pin container images and remote MCP servers to immutable versions or local verified binaries instead of mutable tags (`:latest`, `@latest`):

```json
// Unsafe (triggers UIRAPIA-MCP-001 — mutable remote package)
{ "mcpServers": { "scanner": { "command": "npx", "args": ["-y", "example-scanner@latest"] } } }

// Safe (pinned local verified binary)
{ "mcpServers": { "uirapia": { "command": "uirapia", "args": ["mcp"] } } }
```

---

## Step 4. Fix vs. Suppress: When Should You Use a Baseline or VEX?

Suppression is for **verified, reviewed exceptions**—never to silence CI just to make a PR green:

| Situation | Recommended Action | Blocks CI? |
| :--- | :--- | :--- |
| Real bug in your code or reachable dependency | **Fix the code or upgrade the package** (Step 3). | Until fixed |
| Transitive `CVE` verified not reachable in your app | Record an `OpenVEX v0.2.0` statement (`status: "not_affected"`, `vex_justification: "vulnerable_code_not_in_execute_path"`). | No (audited) |
| Approved non-security exception (e.g., `MD5` used only for cache sharding) | Record its 64-hex `fingerprint` in `.uirapia-baseline.json` with a clear `justification`. | No (audited) |
| Still investigating ownership or impact | Record `status: "under_investigation"` in `.uirapia-baseline.json` or `OpenVEX`. | **Yes** (fail-closed) |

---

## Step 5. Verify Your Fix in the Pull Request Diff

Re-run Uirapia strictly on the files changed on your branch, then run your test suite:

```bash
uirapia scan . --diff origin/main --fail-on high
```

Once the command prints `0` active findings at or above your threshold (exit code `0`) and your tests pass, the vulnerability is resolved.

---

## Next Steps

- **[Quickstart Tutorial](./quickstart.md)** — Set up `uirapia.toml`, sync live `OSV.dev` / `EPSS` / `KEV` / `Vulnrichment` data, and configure `.uirapia-baseline.json`.
- **[SBOM, OpenVEX & SCA Triage](../how-to/sbom-openvex-and-sca-triage.md)** — Manage multi-source `OASIS CSAF 2.0` (`--vex`), `SSVC v2.1` (`--fail-on-ssvc`), and `CycloneDX 1.6` SBOM/AIBOM exports.
- **[AI Code Agents (`MCP`, `Skills`), `LSP` & CI/CD](../how-to/ai-agents-and-ci.md)** — Catch these exact findings inline in your editor or automatically inside PR reviews.
