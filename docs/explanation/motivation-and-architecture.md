# Motivation & Single-Pass Engine Architecture

<!-- SPDX-License-Identifier: Apache-2.0 -->

## 1. Origin: Name & Lessons from Legacy Polyglot Orchestrators

The name **Uirapia** (`/ˌwɪr.əˈpiː.ə/`, *"wee-ruh-PEE-uh"*) blends **Uirapuru**—the Amazonian songbird famed for a clear, unmistakable call that silences surrounding forest noise (*high signal, low alert fatigue*)—with **Harpia**—the Harpy Eagle (*Harpia harpyja*), the apex raptor of the Americas known for acute visual precision (*structural AST vulnerability hunting*).

Technically, Uirapia began with a comprehensive engineering post-mortem of legacy multi-scanner orchestrators—specifically a 9-repository audit of the archived **Horusec** ecosystem (`horusec`, `horusec-engine`, `horusec-devkit`, `horusec-platform`, `horusec-operator`, `horusec-vscode-plugin`).

That audit surfaced four systemic architectural failure modes that still plague first-generation DevSecOps tooling:

1. **Docker-in-Docker (`DinD`) Fragility:** Cloning workspaces into `.horusec/` and launching 12+ root-privileged scanner containers (`Bandit`, `Brakeman`, `SpotBugs`, `Gosec`, `Semgrep`, `Gitleaks`) broke rootless CI runners (Kubernetes pods, GitHub Actions containers, Nix/Devbox shells) and froze bundled analyzer versions for years.
2. **Regex Fallback Noise & Quadratic I/O:** When Docker was disabled, legacy engines fell back to line/file regular expressions that fired on comments, docstrings, and parameterized SQL, while re-reading files per ruleset (`O(files * rules)` disk I/O).
3. **Unprioritized Vulnerability Floods:** Traditional SCA scanners emit hundreds of flat alerts for transitive dependencies that the application never imports or invokes, causing alert fatigue and ignored CI gates.
4. **Incompatibility with AI Code Agents:** AI coding assistants iterate in tight `edit -> verify -> fix` loops lasting milliseconds to a few seconds. A scanner that requires `10–60 seconds` of startup, `1 GiB+` of RAM, or lacks `MCP`/`LSP` and prompt-injection checks cannot participate in agentic workflows.

---

## 2. Core Design Principles & Workspace Architecture

![Uirapia Single-Pass O(F + R) Scanning Pipeline](../assets/single-pass-pipeline.svg)

```text
uirapia/
├── crates/
│   ├── uirapia-core/      # Single-pass walker, LineIndex, sanitizer, SSVC v2.1 / BOD 26-04, VEX precedence, chains
│   ├── uirapia-sast/      # Tree-sitter AST engine (11 grammars, 29 built-in rules + YAML custom rule packs)
│   ├── uirapia-secrets/   # Aho-Corasick SIMD prefilter, Shannon entropy, cross-engine scrubber, .git history
│   ├── uirapia-sca/       # 16 lockfile parsers, OSV/EPSS/KEV/Vulnrichment sync, reachability, OCI tarballs
│   ├── uirapia-iac/       # K8s/Helm, Terraform/OpenTofu, OCI config, AIBOM, MCP/SKILL.md, GHA, Dockerfiles, Sumex
│   ├── uirapia-sarif/     # SARIF 2.1.0, CycloneDX 1.6 SBOM/AIBOM + OmniBOR, CSAF 2.0 VEX, OpenVEX v0.2.0, merge
│   ├── uirapia-mcp/       # Confined JSON-RPC 2.0 MCP server (9 tools) with <untrusted_code_snippet> fencing
│   ├── uirapia-lsp/       # UTF-16 JSON-RPC 2.0 LSP server with SSVC v2.1 & single-file chains
│   └── uirapia-cli/       # Single-binary CLI entry point (scan, image, sbom, advisories, plugin, rules, merge, mcp, lsp, init)
├── integrations/agent-pack/ # Distributable Apache-2.0 AppSec skills & read-only reviewer subagent
├── rules/                 # Built-in Apache-2.0 rule descriptors (CWE & OWASP mapped)
├── testdata/corpus/       # Paired unsafe/safe ground-truth fixtures across all engines
└── xtask/                 # Multi-agent adapter projection, site build, verify & release-check gates
```

### 2.1. Zero-Docker Single-Pass Execution (`uirapia-core`)
Every `uirapia scan` performs **exactly one parallel filesystem traversal**:
- `ignore::WalkBuilder` honors `.gitignore`, `.ignore`, and `uirapia.toml` exclusions while enforcing `follow_links(false)` and canonical workspace-root confinement (`CWE-22` / symlink escape prevention).
- Each non-binary source file (up to `4 MiB` default, UTF-8 and UTF-16 BOM aware) is decoded **once** into an immutable `ScannedFile` carrying a precomputed 1-based UTF-8 and UTF-16 `LineIndex`.
- `rayon` dispatches `ScannedFile` slices across all CPU cores, running `uirapia-sast`, `uirapia-secrets`, and `uirapia-iac` in memory before `uirapia-sca` correlates lockfiles against collected workspace imports.

### 2.2. Structural AST Analysis Over Regex (`uirapia-sast`)
Instead of fragile regular expressions, Uirapia embeds **11 native Tree-sitter grammars** across **9 language ecosystems** (grouped into 8 SAST modules):
- **Python** (`tree-sitter-python`)
- **JavaScript, TypeScript & TSX** (`tree-sitter-javascript`, `tree-sitter-typescript`)
- **Go** (`tree-sitter-go`)
- **Rust** (`tree-sitter-rust`)
- **Java** (`tree-sitter-java`)
- **PHP** (`tree-sitter-php`)
- **C & C++** (`tree-sitter-c`, `tree-sitter-cpp`)
- **Ruby / Rails** (`tree-sitter-ruby`)

Because rules inspect typed CST/AST nodes and intraprocedural variable scopes:
- Commented-out code and static string literals never trigger injection rules.
- Safe idioms—such as Python parameterized `cursor.execute(sql, (param,))`, Ruby multi-argument `system("ping", "-c", "1", host)` or `json_escape(x).html_safe`, PHP `escapeshellarg()`, and C `if { free(p); } else { use(p); }`—are structurally recognized and excluded.
- Pathological generated files are bounded by `MAX_AST_DEPTH` (`256`), guaranteeing deterministic linear-time traversal without stack overflows.

### 2.3. SIMD Prefiltered Secrets + Cross-Engine Scrubbing (`uirapia-secrets`)
- Known token prefixes (cloud keys, VCS tokens, payment keys, Slack/AI tokens, PEM private keys with validated base64 bodies) are prefiltered in a single SIMD pass via `aho-corasick` before confirmation regexes run.
- Generic credential assignments combine identifier heuristics (excluding `SCREAMING_SNAKE_CASE` enum constants, env-var interpolations `${VAR}`, and URLs) with **Shannon entropy** thresholds.
- **Cross-engine secret scrubbing:** Every code snippet emitted by SAST, SCA, or IaC is passed through `uirapia_secrets::scrub_secrets` before reaching `text`, `json`, `sarif`, `lsp`, or `mcp` outputs—ensuring an injection finding on a line containing a live API key never leaks that secret into CI logs or LLM context windows.

### 2.4. Workspace Import Reachability & Opt-In Advisory Sync (`uirapia-sca`)
- Exact-line parsers extract locked versions from **16 manifest/lockfile formats**: `Cargo.lock`, `poetry.lock`, `uv.lock`, `requirements*.txt`, `package-lock.json`, `pnpm-lock.yaml` (v5.4–v9), `yarn.lock` (Classic v1 & Berry v2–v4), `bun.lock` (JSONC), `go.mod`, `pom.xml`, `build.gradle`, `build.gradle.kts`, `composer.lock`, `conanfile.txt`, `vcpkg.json`, and `Gemfile.lock`.
- `uirapia scan` runs **100% offline** by default against Uirapia's built-in curated catalog (`OSV`, `EPSS`, `CISA KEV`) plus `.uirapia-advisories.json` when present.
- `uirapia advisories sync` queries `OSV.dev` (`/v1/querybatch` + parallel `/v1/vulns/{id}` over `rustls`), enriches matched CVEs with `FIRST.org` `EPSS` (*Exploit Prediction Scoring System* — probability + `epss_percentile`), the `CISA KEV` (*Known Exploited Vulnerabilities*) JSON feed, and compact `CISA Vulnrichment` SSVC signals ([ADR 0014](../adr/0014-compact-cisa-vulnrichment-ssvc-index.md)), and exports updated `.uirapia-advisories.json` bundles (taking precedence over static built-in records for matched CVEs during scans).
- Workspace import graphs (`use`, `import`, `require`, `#include`, framework base classes) classify each vulnerable dependency as `reachable: true` (`high` confidence) or `reachable: false` (`low` confidence), cutting transitive alert noise by **72.5%** on large real-world repositories, while `uirapia-core` evaluates deterministic **`SSVC v2.1`** + **`CISA BOD 26-04`** decisions ([ADR 0015](../adr/0015-deterministic-ssvc-v2-1-and-cisa-bod-26-04-engine.md)) and post-VEX multi-domain **attack-chain correlation** (`UIRAPIA-CHAIN-001..005`, [ADR 0018](../adr/0018-deterministic-multi-domain-attack-chain-correlation.md)).

### 2.5. Agentic Security & Defensive Output Hygiene (`uirapia-iac`, `uirapia-mcp`, `uirapia-lsp`)
- Audits AI Code Agent configurations (`mcp.json`, `.vscode/mcp.json`, `*.mcp.jsonc`, `opencode.json*`, `claude_desktop_config.json`) for unpinned remote execution (`npx -y pkg@latest`), shell command wrappers, and hardcoded `env` secrets (`UIRAPIA-MCP-001..002`), and Sumex `.sumex/*.ts` pipelines (`UIRAPIA-SUMEX-001..004`).
- Audits `SKILL.md` and `AGENTS.md` files for hidden HTML comment prompt-injection overrides, covert remote script execution, and invisible Unicode **Trojan-Source BiDi** control characters (`UIRAPIA-MCP-003`).
- Strips ANSI terminal escapes (`CWE-150`) and Unicode BiDi overrides from all snippets, and wraps code returned by `uirapia mcp` in explicit `<untrusted_code_snippet>` boundary tags so malicious repository comments cannot hijack calling LLMs.

### 2.6. Zero-Allocation Cloud IaC & Streaming OCI Inspection ([ADR 0005](../adr/0005-zero-alloc-k8s-helm-terraform-iac.md), [ADR 0008](../adr/0008-streaming-oci-container-image-inspection.md))
- Kubernetes/Helm (`UIRAPIA-K8S-001..005`) and Terraform/OpenTofu (`UIRAPIA-TF-001..005`) run on SIMD-prefiltered, bounded-stack zero-DOM state machines (`MAX_YAML_DEPTH = 32`, `MAX_HCL_DEPTH = 64`), avoiding heavy YAML AST or `OPA/Rego` VMs.
- `uirapia image` streams `.tar`, `.tar.gz`, and `.tar.zst` OCI archives (`flate2` + pure-Rust `ruzstd`) strictly in memory with zero disk extraction, folding `.wh.*` overlay whiteouts to reconstruct OS (`apk`/`dpkg`) and container lockfile inventories while retaining multi-layer deleted-secret detection (`12.6 MB` Max RSS on a `1.64 GB` `node:24-bookworm` tarball).

### 2.7. Streaming Git History & Native SBOM/OpenVEX ([ADR 0006](../adr/0006-native-cyclonedx-sbom-and-openvex.md), [ADR 0007](../adr/0007-streaming-git-history-secret-scanning.md))
- `--git-history` (`--git-history=<never|auto|always>`) streams `git log -p --cc -U0` directly through bounded buffers (`64 KiB` lines / `256 KiB` hunks with 1-line overlap), concurrent bounded `stderr` draining (`MAX_STDERR_BYTES = 8 KiB` drained to EOF), C-quoted diff path unquoting, and hardened Git flags/env (`-c core.fsmonitor=false -c diff.external= -c diff.mnemonicPrefix=false -c diff.noprefix=false -c diff.submodule=short -c diff.suppressBlankEmpty=false -c protocol.allow=never -c core.sshCommand=false -c credential.helper= --no-ext-diff --no-textconv --src-prefix=a/ --dst-prefix=b/ --`, `GIT_NO_LAZY_FETCH=1`, `GIT_TERMINAL_PROMPT=0`, inherited `GIT_*` repo/hook/transport env scrubbing), avoiding temporary worktrees and shell interpolation while allowing `--git-history=auto` to skip `.git`-less CAS sandboxes cleanly.
- `uirapia-sarif` emits native `CycloneDX 1.6` SBOM/**AIBOM** documents with `OmniBOR` (`gitoid:blob:sha256`) hashes ([ADR 0017](../adr/0017-cyclonedx-1-6-aibom-and-omnibor-artifact-hashes.md); fast lockfile + AI manifest path when `--with-vex` is omitted), parses multi-source **`OASIS CSAF 2.0`** (`csaf_vex`) advisories ([ADR 0016](../adr/0016-multi-source-oasis-csaf-2-0-vex-ingestion-and-precedence.md)), and emits bidirectional `OpenVEX v0.2.0` JSON-LD triage documents with zero extra dependencies.

### 2.8. Extensibility Without Bloat: YAML CST Rules & Zero-Trust Plugins ([ADR 0009](../adr/0009-zero-trust-subprocess-plugin-dispatcher.md), [ADR 0011](../adr/0011-declarative-yaml-custom-sast-rules.md))
- Declarative YAML custom SAST rules (`--rules`, `[rules].dirs`) compile into native `Tree-sitter` queries executed on the **exact same single-pass CST** already built for built-in rules, protected by prefilters, `QueryCursor::set_match_limit(1024)`, and workspace/symlink confinement.
- Heavy or networked external auditors (such as Cloud CSPM or live cluster probes) stay out of core as `uirapia-<name>` subprocesses pinned by `SHA-256` inside `~/.uirapia/plugins/plugins.toml`—keeping the core binary under the `20 MiB` release-check budget while preventing hostile repositories from planting executables.
