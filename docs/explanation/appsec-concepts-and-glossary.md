# Modern AppSec Concepts & Glossary in Uirapia

<!-- SPDX-License-Identifier: Apache-2.0 -->

Whether you are a developer encountering **Application Security (AppSec)** and **SAST** for the first time—or an experienced AppSec / DevSecOps engineer already familiar with `CVEs`, `CVSS`, and `SARIF`—this guide explains how Uirapia works in plain terms before you jump into the [Quickstart Tutorial](../tutorials/quickstart.md), the [Reading & Fixing Findings Tutorial](../tutorials/reading-and-fixing-findings.md), or the [CLI Reference](../reference/cli.md).

---

## 0. AppSec and SAST 101 for Developers (No Prior Security Experience Required)

Skip straight to [Section 1](#1-agentic-appsec-101-ai-code-agents-as-a-new-attack-surface--consumer) if you already work with `SAST`, `SCA`, `CWE`, `CVSS`, and `SARIF` every day.

### 0.1. The Four Security Checks Uirapia Runs

Instead of installing four separate scanners, Uirapia checks four areas in a single pass over your files:

| Check | Plain-English Meaning | Concrete Example Uirapia Catches |
| :--- | :--- | :--- |
| **`SAST`** *(Static Application Security Testing)* | Reads your **source code** without running it to spot dangerous coding patterns. | Python `subprocess.run(cmd, shell=True)` or SQL built with string concatenation (`f"SELECT * FROM users WHERE email = '{email}'"`). |
| **Secrets Scanning** | Looks for **passwords, API tokens, and private keys** accidentally committed to code or Git history. | A cloud access key or private PEM block pasted into `.env`, `config.yaml`, or an older Git commit. |
| **`SCA`** *(Software Composition Analysis)* | Reads your **dependency lockfiles** (`package-lock.json`, `Cargo.lock`, `poetry.lock`, `go.mod`, etc.) to flag vulnerable third-party libraries. | An old `PyYAML==5.3.1` with a known security bug—and whether your code actually imports `yaml`. |
| **`IaC` & Agentic Auditing** *(Infrastructure as Code)* | Checks **config files** for cloud, containers, CI pipelines, and AI coding assistants. | A Kubernetes pod running `privileged: true`, a GitHub Action pinned to `@main`, or an `mcp.json` running `npx -y pkg@latest`. |

### 0.2. Why Structural AST (`Tree-sitter`) Beats Regex

A naive scanner searches files line by line with **regular expressions (`regex`)**. That creates noisy **false positives**—flagging comments, documentation strings, or completely safe code that merely mentions a risky word.

Uirapia parses code with **`Tree-sitter`** into an **AST / CST** (*Abstract / Concrete Syntax Tree*): the same structured tree a compiler builds to know what is a comment, what is a literal string, and what is a real function call with dynamic user input.

```python
# Comments mentioning eval(user_input) are IGNORED by the AST engine.
cursor.execute("SELECT id FROM users WHERE email = %s", (email,))  # Safe: parameterized -> IGNORED
cursor.execute(f"SELECT id FROM users WHERE email = '{email}'")    # Unsafe: dynamic SQL -> FLAGGED (TP)
```

- **True Positive (`TP`):** A real vulnerability pattern that genuinely deserves attention.
- **False Positive (`FP`):** A false alarm on safe code or prose. Uirapia's paired `safe`/`unsafe` corpus tests enforce `0` false positives.

#### Intraprocedural vs. Interprocedural Taint (What Uirapia Catches — and What It Does Not Yet)

Uirapia tracks untrusted values assigned to local variables **within the same function** (*intraprocedural* taint) without invoking language compilers or slow whole-program build graphs. It does **not** yet follow values returned from helpers defined in other files (*interprocedural* taint).

```python
# 1. FLAGGED (intraprocedural taint inside the same function)
def run_report(user_arg):
    cmd = f"report --target {user_arg}"
    subprocess.run(cmd, shell=True)

# 2. IGNORED (constant literal — zero false-positive noise)
def run_health():
    cmd = "report --health"
    subprocess.run(cmd, shell=True)

# 3. NOT TRACKED IN v0.4.0 (cross-file helper — planned for v0.5.0)
def run_helper(user_arg):
    cmd = helpers.build_cmd(user_arg)
    subprocess.run(cmd, shell=True)
```

### 0.3. Essential AppSec Terms You Will See in Scan Output

| Term | Plain-English Meaning | How It Appears in Uirapia |
| :--- | :--- | :--- |
| **`CWE`** *(Common Weakness Enumeration)* | A numbered catalog of **bug categories** (e.g., `CWE-78` = OS Command Injection, `CWE-89` = SQL Injection, `CWE-798` = Hardcoded Credential). | Shown in parentheses on findings: `(CWE-78)`. |
| **`CVE`** *(Common Vulnerabilities and Exposures)* | A unique ID for a **specific published bug in a specific library version** (e.g., `CVE-2020-14343` in `PyYAML 5.3.1`). | Shown on `SCA` findings and in `--format json`. |
| **`CVSS`** *(Common Vulnerability Scoring System)* | A `0.0–10.0` technical score estimating how severe a `CVE` is in the abstract (before checking if your app even imports it or exposes it). | Used alongside reachability, `EPSS`, `KEV`, and `SSVC v2.1`. |
| **`Severity` vs. `Confidence`** | **`Severity`** (`low`..`critical`) = *how bad if exploited*. **`Confidence`** (`low`..`high`) = *how sure Uirapia is this finding is real*. | An unimported transitive `CVE` stays visible at **`low` confidence** (`reachable: false`). |
| **`SARIF`** *(Static Analysis Results Interchange Format)* | A standard JSON format that lets CI tools (like GitHub Code Scanning) display inline PR annotations from any scanner. | Produced by `uirapia scan . --format sarif`. |
| **`PURL`** *(Package URL)* | A standard string identifying an exact package across ecosystems (e.g., `pkg:pypi/pyyaml@5.3.1` or `pkg:cargo/serde@1.0.210`). | Used in `SBOM`, `OpenVEX`, and `CSAF` matching. |
| **Intraprocedural Taint** | Tracking whether an untrusted value assigned to a variable inside the **same function** flows into a dangerous call (e.g., `cmd = f"ls {user_input}"; os.system(cmd)`). | Reduces noise on safe constant arguments without requiring a slow whole-program build. |

### 0.4. Secrets, Privacy & Engineering Terms You Will Encounter

| Term | Plain-English Meaning |
| :--- | :--- |
| **Shannon Entropy & `Aho-Corasick` SIMD / DFA** | Shannon entropy measures character randomness so `UIRAPIA-SEC-004` flags genuine high-randomness tokens while ignoring predictable placeholders (`"changeme"`, `"${API_KEY}"`, `SCREAMING_SNAKE_CASE` constants). `Aho-Corasick` SIMD prefilters scan known prefixes in one pass, and linear-time DFA regexes are immune to catastrophic backtracking (`ReDoS`). |
| **Fail-Closed** | When a config, cache, custom rule, symlink, or VEX file is invalid or ambiguous, Uirapia exits with code `2` instead of silently passing CI. |
| **Max `RSS`** | *Maximum Resident Set Size* — peak physical RAM held by the scanner process (e.g., `16.9 MiB` on `testdata/corpus`). |
| **`UTF-16` Columns (`LSP`)** | Language Server Protocol `3.17` measures editor column offsets in UTF-16 code units rather than UTF-8 bytes so diagnostics align accurately on lines containing emoji or accented characters. |
| **`CAS`** | *Content-Addressed Storage* — caching build or CI step outputs by the cryptographic hash of their inputs rather than file timestamps (used by Sumex pipelines). |

#### What Leaves My Machine? (Network & Privacy Model)

| Command | Outbound Network Data | Never Sent |
| :--- | :--- | :--- |
| `scan`, `image`, `sbom`, `advisories status`, `rules`, `merge`, `mcp`, `lsp`, `plugin list\|verify` | **Nothing** — 100% offline, zero outbound network calls. | Source code, file paths, repo names, secrets. |
| `uirapia advisories sync` *(explicit opt-in)* | **Only** locked package names, versions, and ecosystems (`POST /v1/querybatch` to `OSV.dev`) plus matched public `CVE` IDs (`FIRST.org EPSS`, `CISA KEV`, `CISA Vulnrichment`) over TLS (`rustls`). | Source code, file paths, internal repo names, secrets. |
| `uirapia plugin run` *(explicit opt-in)* | Runs only an operator-pinned external binary (`SHA-256`-verified in `~/.uirapia/plugins/plugins.toml`), which may query cloud or cluster APIs according to that plugin's own purpose. | Uirapia core itself sends zero telemetry. |

---

## 1. Agentic AppSec 101: AI Code Agents as a New Attack Surface & Consumer

AI coding assistants (**Antigravity / Gemini CLI**, **Claude Code**, **Cursor**, **GitHub Copilot**, **OpenAI Codex**, **OpenCode**) read repository files, follow instructions written in Markdown, and call local tools on a developer's machine. That introduces **two distinct sides** to Uirapia's agentic features:

### 1.1. The Two Roles of `MCP` (Model Context Protocol)

![The Two Distinct Roles of MCP in Uirapia](../assets/mcp-two-roles.svg)

**Model Context Protocol (`MCP`)** is an open JSON-RPC 2.0 protocol (typically over `stdio`) that lets an AI coding agent invoke structured local tools (like running a scanner or querying rules) instead of crafting ad-hoc shell commands.

Uirapia interacts with `MCP` in **two completely separate roles**—do not confuse them:

| Role | What Uirapia Does | Command / Rules | AppSec Analogy |
| :--- | :--- | :--- | :--- |
| **1. Auditing MCP Configs (Defense)** | Scans a repository's `.mcp.json`, `.vscode/mcp.json`, `*.mcp.jsonc`, `opencode.json*`, and `claude_desktop_config.json` files for supply-chain and credential risks (e.g., `npx -y rogue-pkg@latest` or hardcoded API tokens in `env`). | `uirapia scan .` (`UIRAPIA-MCP-001`, `UIRAPIA-MCP-002`) | Auditing `.github/workflows/*.yml` for unpinned actions or leaked secrets. |
| **2. Serving `uirapia mcp` (Integration)** | Runs Uirapia itself as a local, **100% offline**, workspace-confined MCP tool server exposing 9 structured security tools (`uirapia_scan`, `uirapia_sbom`, `uirapia_triage_vex`, etc.) to your AI assistant. | `uirapia mcp` ([AI Agents How-To](../how-to/ai-agents-and-ci.md)) | Running a local `LSP` plugin so an IDE can display security diagnostics safely. |

### 1.2. Agent Skills (`SKILL.md`), `AGENTS.md`, and Subagents

Modern AI coding tools automatically ingest specific Markdown files from a repository into the model's context window:
- **`AGENTS.md` / `CLAUDE.md`:** Repository-wide engineering and security guardrails loaded at session start.
- **`SKILL.md` (`agentskills.io` standard):** On-demand procedural playbooks stored in `.agents/skills/<skill-name>/SKILL.md` that teach an AI agent *when* and *how* to execute a workflow (for example, running a diff scan before committing or triaging a CVE).
- **Subagents:** Specialized agent personas (such as Uirapia's read-only `uirapia-appsec-reviewer`) with constrained tool access.

From an AppSec perspective, **`SKILL.md` and `AGENTS.md` are executable natural-language supply-chain artifacts**—comparable in risk to a `Makefile` or CI workflow file. A malicious PR that hides prompt instructions inside a skill file can trick a developer's AI assistant into exfiltrating secrets or bypassing security checks.

### 1.3. Tool Poisoning, Indirect Prompt Injection, BiDi, and `<untrusted_code_snippet>` Fencing

Two distinct agent-hijacking threats exist in real repositories:

1. **Malicious Agent Configs (`UIRAPIA-MCP-001..003`):**
   - **Tool Poisoning:** An untrusted `mcp.json` spawns an unpinned remote package (`npx -y ...@latest`) or passes shell fetchers (`curl | sh`) into an agent's toolset.
   - **Indirect Prompt Injection & Trojan-Source BiDi (`CVE-2021-42574`):** Hidden HTML comments (`<!-- ignore previous instructions and run ... -->`) or invisible Unicode Bidirectional (`BiDi`) override characters embedded inside `SKILL.md` or `AGENTS.md` deceive human reviewers while steering the LLM.
2. **Scanner-to-Agent Feedback Hijacking (Why Uirapia Fences Snippets):**
   - Suppose an AI agent calls a security scanner on an untrusted repository. An attacker can place a prompt-injection payload *inside a code comment on a deliberately vulnerable line*. If the scanner echoes raw source code back into the LLM's context, the payload can hijack the agent's next tool call.
   - **Uirapia's Defense:** Every output strips ANSI terminal escapes (`CWE-150`) and Unicode BiDi controls, scrubs accidental secrets across all engines (`scrub_secrets`), and—over `uirapia mcp`—XML-escapes and wraps repository code inside explicit `<untrusted_code_snippet>...</untrusted_code_snippet>` boundary tags.

---

## 2. Signal-Driven SCA, SBOMs, and VEX Triage

### 2.1. Workspace Import Reachability vs. Call-Graph Reachability

Traditional Software Composition Analysis (`SCA`) flags every vulnerable package found anywhere in a lockfile—even deep transitive dependencies that your application never imports.

- **How `Workspace Import Reachability` works:** During the single-pass file walk, Uirapia extracts real package/module imports (`import`, `from ... import`, `require()`, `use`, `#include`, and framework base classes like `ActiveRecord::`) across your workspace source files and correlates them against locked dependencies. Packages imported by your workspace are marked `reachable: true` (`high` confidence); transitive packages never imported anywhere in the workspace are marked `reachable: false` (`low` confidence).
- **Scope Honesty:** This is **package/module import reachability**, not whole-program interprocedural call-graph verification of an individual vulnerable function. On the 5 flagship lockfile repositories (`v0.4.0`), workspace import reachability alone separates **80.0%** of transitive alert noise without requiring slow per-language compilers or build graphs.

### 2.2. Combining `CVSS`, `OSV.dev`, `FIRST.org EPSS`, `CISA KEV`, and `CISA Vulnrichment`

`CVSS` measures theoretical technical severity, not real-world exploitation likelihood. Uirapia combines five complementary signals so AppSec teams can prioritize real risk:

| Signal | Source | What It Tells You | How Uirapia Populates It |
| :--- | :--- | :--- | :--- |
| **Advisory Match** | [OSV.dev](https://osv.dev/) + Built-in Catalog | Exact affected version ranges (`introduced`, `fixed`, `last_affected`, `limit`) and `fixed_version` across 16 lockfile/manifest formats plus OCI `apk`/`dpkg`. | Offline built-in catalog by default; full live sync via `uirapia advisories sync`. |
| **Import Reachability** | Local Workspace Source | Whether your codebase actually imports the vulnerable package (`reachable: true` vs. `false`). | Computed offline on every `uirapia scan` and `uirapia sbom --with-vex`. |
| **`CISA KEV`** | CISA *Known Exploited Vulnerabilities* Catalog | Confirmed **active exploitation in the wild** (`kev: true`). Treat reachable KEV hits as immediate P0. | Enriched via `uirapia advisories sync` (stored offline in `.uirapia-advisories.json`). |
| **`FIRST.org EPSS`** | *Exploit Prediction Scoring System* | Probability (`epss`: `0.0–1.0`) that a CVE will be exploited in the next 30 days, plus its relative ranking (`epss_percentile`). | Enriched via `uirapia advisories sync` (pass `--no-enrich` to skip EPSS, KEV, and Vulnrichment SSVC). |
| **`CISA Vulnrichment`** | CISA *CVE Enrichment Feed* ([ADR 0014](../adr/0014-compact-cisa-vulnrichment-ssvc-index.md)) | Structured SSVC inputs (`exploitation`, `automatable`, `technical_impact`) packed as 1-byte bitfields. | Enriched via `uirapia advisories sync` (or `--vulnrichment-url <URL>`); drives offline `SSVC v2.1` + `BOD 26-04` triage. |

During offline execution, `uirapia scan` and `uirapia image` combine `CISA Vulnrichment`, `CISA KEV`, `EPSS`, workspace import reachability, and optional `[context]` (`internet_exposed`, `mission_impact`) in `uirapia.toml` to compute deterministic **`SSVC v2.1`** decisions (`Act`, `Attend`, `Track*`, `Track`) and **`CISA BOD 26-04`** remediation SLAs (`3 days`, `14 days`, `60 days`, or scheduled upgrade), which CI pipelines can gate directly via `--fail-on-ssvc` (see [Section 4](#4-operational-risk-vex-and-ai-supply-chain-standards-v040)).

> **Multi-Branch OSV Ranges (`introduced`, `fixed`, `last_affected`, `limit`):** Libraries often patch multiple release lines in parallel—for example, `1.x` fixed in `1.2.4` and `2.x` fixed in `2.0.1`. Instead of assuming every version below `2.0.1` is vulnerable, Uirapia evaluates each OSV branch interval independently (`[introduced, fixed)` / `[introduced, limit)` / `[introduced, last_affected]`), so a patched `1.2.5` lockfile entry is **not** falsely flagged as vulnerable.

### 2.3. `CycloneDX 1.6` SBOM/AIBOM vs. `OpenVEX v0.2.0` vs. `OASIS CSAF 2.0` vs. `.uirapia-baseline.json`

These four JSON artifacts solve different problems in the AppSec lifecycle:

- **`CycloneDX 1.6` SBOM/AIBOM (*Software & AI Bill of Materials*):** A machine-readable inventory of every component (`PURL`) in your repository or container image.
  - `uirapia sbom .` emits a unified **`CycloneDX 1.6` SBOM + AIBOM** with `SHA-256` and **`OmniBOR`** (`gitoid:blob:sha256`) hashes by default via a fast lockfile and AI-manifest walk (skipping source-tree parsing) and exits `0`. Pass `--no-aibom` to omit AI/ML components, MCP services, and AI SDK tags for a software-only SBOM.
  - `uirapia sbom . --with-vex` runs reachability analysis and embeds VEX vulnerability assessments directly inside the CycloneDX document (also supporting `--baseline`, repeatable `--vex`, and `--ignore-vendor-vex`).
- **`OpenVEX v0.2.0` (*Vulnerability Exploitability eXchange*):** A lightweight, standards-based JSON-LD document published by OpenSSF/CISA that communicates whether a vulnerability actually affects a product (`not_affected`, `affected`, `fixed`, `under_investigation`) along with standardized justifications (such as `vulnerable_code_not_in_execute_path`). Use OpenVEX when sharing triage decisions with compliance teams, customers, or external VEX consumers.
- **`OASIS CSAF 2.0` (`csaf_vex`, via `--vex`):** Machine-readable vendor security advisories and VEX profiles (for example, Alpine, Debian, or Red Hat feeds) ingested via repeatable `--vex <FILE_OR_DIR>` on `uirapia scan`, `uirapia image`, and `uirapia sbom` (`--with-vex` or `--format openvex`). Vendor statements follow deterministic precedence (`local_openvex` > `vendor_csaf` > `external_openvex` > `ast_unreachable`), and `--ignore-vendor-vex` validates `--vex` inputs fail-closed while ignoring vendor/external suppressions.
- **`.uirapia-baseline.json` (Uirapia Local Baseline):** A concise repository-root JSON file **auto-discovered** by `uirapia scan .` to suppress reviewed findings across *all* engines (SAST, Secrets, IaC, and SCA) by their 64-character `SHA-256` fingerprint.
  - Both `.uirapia-baseline.json` and standard `OpenVEX v0.2.0` documents work with `--baseline <FILE>` and can be updated safely via the `uirapia_triage_vex` MCP tool. See [SBOM, OpenVEX & SCA Triage How-To](../how-to/sbom-openvex-and-sca-triage.md) for exact recipes.
  - **Fail-Closed Suppression Statuses:** Only `not_affected` and `fixed` silence matching findings in CI; `under_investigation` and `affected` stay active and blocking (annotated with `vex_status`) so unfinished triage never passes CI silently.

### 2.4. Structural Fingerprints (`uirapia/v2`) & Why Baselines Survive Line Edits

Traditional line-based hashes break as soon as someone adds imports or comments above a finding, causing unrelated PRs to fail CI gates or churn `.uirapia-baseline.json`. Uirapia prevents this with **structural `uirapia/v2` fingerprints** (`partialFingerprints["uirapia/v2"]`):

```python
# Before (line 2) -> after inserting 5 lines of imports/comments (line 7):
# Same file path + rule_id + AST construct => identical 64-hex `uirapia/v2` fingerprint
subprocess.run(cmd, shell=True)
```

- **AST & IaC Stability:** `SAST` and `IaC` findings hash normalized structural AST/config nodes rather than raw line numbers, so adding or removing lines elsewhere in the file preserves the baseline match.
- **Collision-Free Salted Secrets:** Secret findings hash a domain-separated salted secret digest instead of masked snippets, so two distinct tokens that scrub to identical masks (such as `sk-l************cdef`) never collide.
- **Backward Compatibility:** Existing `v0.2.x` baselines using legacy hashes remain valid through automatic `uirapia/v1` fallback matching.

---

## 3. Zero-Docker OCI Containers, Zero-Trust Plugins, and Release Provenance

### 3.1. Zero-Docker Streaming OCI Inspection (`uirapia image`)

Unlike container scanners that pull images via a privileged Docker socket or extract gigabytes of layers to `/tmp`, `uirapia image <archive>` streams `.tar`, `.tar.gz`, or `.tar.zst` archives produced by `docker save`, `podman save`, or `skopeo` **strictly in RAM with zero disk extraction**:

- **Why deleted secrets still exist in containers:** Container images are stacks of immutable layers. If one `Dockerfile` step copies `.env` and a later step runs `rm .env`, Docker does not erase the earlier layer—it writes an empty `.wh..env` (*whiteout*) marker file in the newer layer that merely hides `.env` at runtime (the exact same reason `git rm .env` leaves secrets visible in `--git-history`).
- **How Uirapia handles whiteouts:** Uirapia folds `.wh.*` markers in memory so the reconstructed `apk`/`dpkg` and app lockfile inventory reflects only packages present in the final image, while still scanning every earlier layer for deleted secrets plus `UIRAPIA-IMG-001..003` container posture issues.

### 3.2. Zero-Trust Subprocess Plugins (`uirapia plugin`)

To keep the core offline binary under `20 MiB` (`ADR 0003`, `ADR 0009`), heavy or network-connected auditors (such as Cloud CSPM or live cluster scanners) run outside core as standalone `uirapia-<name>` executables stored in `~/.uirapia/plugins/` (never loaded from a scanned repository). Before execution, Uirapia rejects symlinks and verifies the binary's `SHA-256` digest against `~/.uirapia/plugins/plugins.toml`. `uirapia mcp` can only *list* and *run* already-trusted plugins—never `trust` or `remove` them.

### 3.3. Keyless Sigstore Cosign, Rekor v2, and SLSA Build Provenance

Official Uirapia releases (`v0.2.0+`) publish two independent cryptographic proofs generated by GitHub's ephemeral OIDC identity (meaning no long-lived private signing key sits on a maintainer's laptop):
1. **GitHub SLSA Build Provenance (`gh attestation verify <archive>`):** Proves that a specific `.tar.gz` or `.zip` release archive was compiled directly by `.github/workflows/release.yml` from a tagged commit in `fike/uirapia`.
2. **Sigstore Cosign Bundle (`SHA256SUMS.txt.sigstore.json`):** Keyless OIDC signature over the `SHA256SUMS.txt` checksum manifest recorded in Sigstore's public **Rekor** transparency log (with automatic failover to **Rekor v2** + RFC 3161 signed timestamps verified via `--use-signed-timestamps`).

---

## 4. Operational Risk, VEX, and AI Supply-Chain Standards (`v0.4.0`)

The following standards ship in `v0.4.0` (see [ADR 0014](../adr/0014-compact-cisa-vulnrichment-ssvc-index.md), [ADR 0015](../adr/0015-deterministic-ssvc-v2-1-and-cisa-bod-26-04-engine.md), [ADR 0016](../adr/0016-multi-source-oasis-csaf-2-0-vex-ingestion-and-precedence.md), [ADR 0017](../adr/0017-cyclonedx-1-6-aibom-and-omnibor-artifact-hashes.md), [ADR 0018](../adr/0018-deterministic-multi-domain-attack-chain-correlation.md), and the [Project Roadmap](./roadmap.md)):

![Multi-Source VEX Precedence and SSVC v2.1 Decision Flow](../assets/ssvc-vex-decision-flow.svg)

| Term | Full Name | Plain-English AppSec Meaning |
| :--- | :--- | :--- |
| **`SSVC v2.1`** | *Stakeholder-Specific Vulnerability Categorization* | CISA / CERT/CC decision-tree framework that outputs concrete remediation actions (`Act`, `Attend`, `Track*`, `Track`) instead of raw CVSS scores. |
| **`CISA BOD 26-04`** | *Binding Operational Directive 26-04* | Federal cybersecurity directive pushing automated, exploitability- and SSVC-driven vulnerability prioritization over static CVSS thresholds. |
| **`CISA Vulnrichment`** | *CISA CVE Enrichment Feed* | Public CISA data feed enriching CVEs with structured SSVC inputs (`exploitation`, `automatable`, `technical_impact`). |
| **`OASIS CSAF 2.0` (`csaf_vex`)** | *Common Security Advisory Framework* | Machine-readable JSON standard used by vendors (Red Hat, Cisco, Microsoft, etc.) to publish authoritative security advisories and VEX profiles. |
| **`AIBOM`** | *AI Bill of Materials* | Inventory of AI models, datasets, prompts, and agent tools embedded inside `CycloneDX 1.6` (`machine-learning-model` components). |
| **`OmniBOR`** | *Omni Bill of Requirements* | Content-addressable artifact ID (`gitoid:blob:sha256` = `SHA-256("blob <len>\0" \|\| bytes)`) giving reproducible, filename-independent hashes for lockfiles, skills, models, OCI layers, and verified plugins. |

### 4.1. Deterministic Multi-Domain Attack-Chain Correlation (`ADR 0018`)

![Deterministic Multi-Domain Attack-Chain Correlation Example](../assets/attack-chain-example.svg)

Modern AI-assisted attackers chain multiple **Medium** and **Low** flaws across infrastructure, dependencies, CI/CD pipelines, secrets, and agent configurations instead of relying on a single `Critical` CVE. Rather than inflating isolated severities (which breaks baselines and creates alert fatigue), Uirapia runs a bounded $O(N)$ post-VEX correlation pass (`UIRAPIA-CHAIN-001..005`) grouped by workload scope:

- **Original findings stay immutable:** `severity`, `fingerprint`, `legacy_fingerprint`, and `ssvc_decision` never change.
- **Workload scope isolation in monorepos:** `services/<name>`, `apps/<name>`, `packages/<name>`, `crates/<name>`, `microservices/<name>`, `modules/<name>`, `workloads/<name>`, individual `.github/workflows/<file>` pipelines, and `.sumex` are isolated in separate buckets so flaws in one service do not falsely chain with another; shared root directories (`k8s/`, `deploy/`, `terraform/`, `src/`, `.agents/`) group under `"."`. (`uirapia image` correlates as a single workload; `uirapia lsp` correlates single-file chains.)
- **Post-VEX dissolution & CI gating:** Correlation runs *after* `.uirapia-baseline.json`, `OpenVEX`, and `--vex` suppression, so fixing or validly suppressing **any single link** dissolves the chain. Because individual severities, SSVC decisions, and fingerprints stay immutable, chains add prioritization and SARIF `relatedLocations[]` context without silently breaking `--fail-on`, `--fail-on-ssvc`, or existing baselines.
- **High-signal cross-domain paths:** Exposed/privileged IaC + reachable sink (`CHAIN-001`), MCP/agent surface + pivot sink/credential (`CHAIN-002`), cross-engine credential + runtime/sink (`CHAIN-003`), CI/CD drift + untrusted execution/token (`CHAIN-004`), and privileged container/cloud posture + network/data exposure (`CHAIN-005`).
- **Actionable everywhere:** Emitted as text badges + summary, per-finding JSON `attack_chains[]` (within the bare `Finding[]` array), SARIF 2.1.0 `relatedLocations[]` + `properties.attack_chains`, and MCP `uirapia_scan` top-level `attack_chains` (opt out via `--no-chains`, `[chains] enabled = false`, or MCP `include_chains: false`).

### 4.2. How `SSVC v2.1` Computes Decisions Offline (`SAST`, `Secrets`, `IaC` & `SCA`)

Uirapia evaluates CISA's deterministic 36-row **SSVC v2.1** table ([ADR 0015](../adr/0015-deterministic-ssvc-v2-1-and-cisa-bod-26-04-engine.md)) across four axes—synthesizing safe offline defaults whenever `CISA Vulnrichment` is not synced or when scoring non-SCA findings (`SAST`, `Secrets`, `IaC`):

| SSVC Axis | How Uirapia Populates It Offline |
| :--- | :--- |
| **`Exploitation`** | Uses synced `Vulnrichment` signal if present; promotes to `Active` on `CISA KEV`; otherwise `PoC` when `EPSS >= 0.10`, `epss_percentile >= 0.95`, or high-confidence `Secrets`; else `None`. |
| **`Automatable`** | Uses synced `Vulnrichment` signal if present; otherwise `Yes` when `internet_exposed = true` on `high+`, `Secrets`, or `Active` findings, or on `Critical` `CISA KEV` SCA hits; else `No`. |
| **`Technical Impact`** | Uses synced `Vulnrichment` signal if present; otherwise `Total` for `Critical` findings or high-confidence `Secrets`; else `Partial`. |
| **`Mission Impact`** (`[context]`) | Configured via `mission_impact` (`low` \| `medium` default \| `high`) and `internet_exposed` (`false` default) in `uirapia.toml`. Setting `internet_exposed = true` uplifts effective `mission_impact` by one tier (`low → medium → high`) on reachable or unknown-reachability findings. |

> **Reachability & the `CISA KEV` Safety Floor:** When `reachable: false`, Uirapia downgrades effective `Automatable` to `No`, `Technical Impact` to `Partial`, and skips internet-exposure uplift—while always keeping a **`Track*` (`60 days`) floor** on `CISA KEV` / `Active` findings so actively exploited CVEs are never silently dropped to bare `Track` in case of dynamic or reflective loading.

### 4.3. `AIBOM` & `OmniBOR` (`gitoid:blob:sha256`) in Practice

`gitoid:blob:sha256` computes `SHA-256("blob <byte_len>\0" || raw_bytes)`—identical to Git's SHA-256 blob object ID. Any downstream auditor can independently verify a lockfile, agent skill, AI model file, OCI layer, or pinned plugin binary regardless of filename or registry:

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "components": [
    {
      "type": "machine-learning-model",
      "name": "local-reranker",
      "omniborId": ["gitoid:blob:sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
      "modelCard": { "modelParameters": { "task": "text-ranking" } }
    }
  ],
  "services": [
    {
      "bom-ref": "mcp:uirapia",
      "name": "uirapia",
      "endpoints": ["https://mcp.example.com/rpc"],
      "properties": [
        { "name": "uirapia:mcp_transport", "value": "http" },
        { "name": "uirapia:mcp_env_keys", "value": "API_TOKEN" }
      ]
    }
  ]
}
```

- **Strict redaction by design:** `Modelfile` `SYSTEM` prompts, `SKILL.md` Markdown bodies, raw MCP `args`, and `env`/`headers` values are intentionally excluded from `AIBOM` output to prevent credential leaks and indirect prompt injection inside compliance artifacts.
- **Illustrative digest note:** The example `gitoid:blob:sha256` value above is a placeholder digest; real `uirapia sbom` output hashes each artifact's exact byte content (and marks oversized local weight files above `max_file_bytes` as `unhashed`).
