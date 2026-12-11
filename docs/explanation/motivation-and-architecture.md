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

## 2. Core Design Principles

### 2.1. Zero-Docker Single-Pass Execution (`uirapia-core`)
Every `uirapia scan` performs **exactly one parallel filesystem traversal**:
- `ignore::WalkBuilder` honors `.gitignore`, `.ignore`, and `uirapia.toml` exclusions while enforcing `follow_links(false)` and canonical workspace-root confinement (`CWE-22` / symlink escape prevention).
- Each non-binary source file (up to `4 MiB` default, UTF-8 and UTF-16 BOM aware) is decoded **once** into an immutable `ScannedFile` carrying a precomputed 1-based UTF-8 and UTF-16 `LineIndex`.
- `rayon` dispatches `ScannedFile` slices across all CPU cores, running `uirapia-sast`, `uirapia-secrets`, and `uirapia-iac` in memory before `uirapia-sca` correlates lockfiles against collected workspace imports.

### 2.2. Structural AST Analysis Over Regex (`uirapia-sast`)
Instead of fragile regular expressions, Uirapia embeds native **Tree-sitter** parsers across **9 language ecosystems**:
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
- Pathological generated files are bounded by `MAX_AST_DEPTH` (`192`), guaranteeing deterministic linear-time traversal without stack overflows.

### 2.3. SIMD Prefiltered Secrets + Cross-Engine Scrubbing (`uirapia-secrets`)
- Known token prefixes (cloud keys, VCS tokens, payment keys, Slack/AI tokens, PEM private keys with validated base64 bodies) are prefiltered in a single SIMD pass via `aho-corasick` before confirmation regexes run.
- Generic credential assignments combine identifier heuristics (excluding `SCREAMING_SNAKE_CASE` enum constants, env-var interpolations `${VAR}`, and URLs) with **Shannon entropy** thresholds.
- **Cross-engine secret scrubbing:** Every code snippet emitted by SAST, SCA, or IaC is passed through `uirapia_secrets::scrub_secrets` before reaching `text`, `json`, `sarif`, `lsp`, or `mcp` outputs—ensuring an injection finding on a line containing a live API key never leaks that secret into CI logs or LLM context windows.

### 2.4. Source-Level Reachable SCA & Opt-In OSV Sync (`uirapia-sca`)
- Exact-line parsers extract locked versions from **14 manifest/lockfile formats**: `Cargo.lock`, `poetry.lock`, `uv.lock`, `requirements*.txt`, `package-lock.json`, `pnpm-lock.yaml` (v5.4–v9), `yarn.lock` (Classic v1 & Berry v2–v4), `go.mod`, `pom.xml`, `build.gradle`, `build.gradle.kts`, `composer.lock`, `conanfile.txt`, `vcpkg.json`, and `Gemfile.lock`.
- `uirapia scan` runs **100% offline** by default against Uirapia's built-in curated catalog (`OSV`, `EPSS`, `CISA KEV`) plus `.uirapia-advisories.json` when present.
- `uirapia advisories sync` queries `OSV.dev` (`/v1/querybatch` + parallel `/v1/vulns/{id}` over `rustls`), enriches matched CVEs with `FIRST.org` `EPSS` (probability + `epss_percentile`) and the `CISA KEV` JSON feed, and exports updated `.uirapia-advisories.json` bundles (taking precedence over static built-in records for matched CVEs).
- Workspace import graphs (`use`, `import`, `require`, `#include`, framework base classes) classify each vulnerable dependency as `reachable: true` (`Confidence::High`) or `reachable: false` (`Confidence::Low`), cutting transitive alert noise by **~72.5%** on large real-world repositories.

### 2.5. Agentic Security & Defensive Output Hygiene (`uirapia-iac`, `uirapia-mcp`, `uirapia-lsp`)
- Audits AI Code Agent configurations (`mcp.json` / `.vscode/mcp.json`) for unpinned remote execution (`npx -y pkg@latest`), shell command wrappers, and hardcoded `env` secrets (`UIRAPIA-MCP-001..002`).
- Audits `SKILL.md` and `AGENTS.md` files for hidden HTML comment prompt-injection overrides, covert remote script execution, and invisible Unicode **Trojan-Source BiDi** control characters (`UIRAPIA-MCP-003`).
- Strips ANSI terminal escapes (`CWE-150`) and Unicode BiDi overrides from all snippets, and wraps code returned by `uirapia mcp` in explicit untrusted-data boundary tags so malicious repository comments cannot hijack calling LLMs.
