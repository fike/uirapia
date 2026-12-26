# ADR 0018: Deterministic Multi-Domain Attack-Chain Correlation

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2026-12-26
- **License:** Apache-2.0

## Context

Recent frontier AI offensive evaluations and incidents—including the July 2026 Hugging Face / OpenAI security report and the UK AISI *The Last Ones* 32-step cyber range cited at CERT.br 14º Fórum de CSIRTs 2026—show that automated attackers routinely chain **Medium** and **Low** findings across infrastructure manifests, dependencies, secrets, CI/CD pipelines, and application code at machine scale. Defending purely via cloud frontier LLM correlation runs into prohibitive token budgets (`10×100M` tokens) and compliance refusals.

Because Uirapia already evaluates **SAST**, **Secrets**, **Workspace Import Reachability SCA**, and **IaC / Kubernetes / Helm / Terraform / OCI / Sumex / MCP** findings in a single offline pass, it can correlate high-signal cross-domain **attack chains deterministically** in Rust—without introducing false-positive alert fatigue on isolated Low/Medium findings and without outbound LLM calls.

## Considered Alternatives

1. **Blanket severity uplift on Medium/Low findings:** Rejected. Promoting isolated flaws destroys triage signal, causes alert fatigue, and churns `.uirapia-baseline.json` and `OpenVEX v0.2.0` suppressions.
2. **Unbounded $O(N^2)$ graph correlation or LLM-in-the-loop correlation:** Rejected. Pairwise correlation over adversarial repositories with thousands of identical findings creates algorithmic-complexity DoS ($O(N^2)$ CPU/RAM), while cloud LLM calls break Uirapia's offline single-binary architecture and latency budget.
3. **Bounded, bucket-indexed $O(N)$ deterministic post-scan correlation (`uirapia-core::chains`):** Chosen. Runs once over already-collected active `Vec<Finding>` after VEX/SSVC evaluation with strict input, bucket, per-role representative, chain, and step caps, emitting synthetic chain metadata while leaving individual finding severities, fingerprints, and SSVC decisions completely immutable.

## Decision

### 1. Crate Boundaries & Zero New Dependencies

- Add `crates/uirapia-core/src/chains.rs` re-exported from `uirapia-core` with zero new third-party crates (`Cargo.toml`, `Cargo.lock`, and `deny.toml` unchanged).
- Extend `Finding` with backward-compatible `#[serde(default, skip_serializing_if = "Vec::is_empty")] pub attack_chains: Vec<FindingChainSummary>`.
- Extend `UirapiaConfig` with `[chains]` (`enabled: bool` default `true`, `max_chains: Option<usize>` validated in `1..=MAX_ATTACK_CHAINS_CAP`).
- Wire post-VEX correlation in `crates/uirapia-cli/src/scan_engine.rs` (`ChainScopeMode::WorkspaceBuckets`) and `crates/uirapia-cli/src/image_cmd.rs` (`ChainScopeMode::SingleWorkload`).
- Surface chains via `crates/uirapia-sarif` (`relatedLocations` + `properties`), `crates/uirapia-mcp` (`include_chains` + `attack_chains`), and `crates/uirapia-cli` (`--no-chains`, text badges/section, JSON, and `stderr` summary).

### 2. Workload Scope Isolation & Strict $O(N)$ Resource Bounds

`derive_workload_scope(path)` isolates monorepo workloads (`services/<name>`, `apps/<name>`, `packages/<name>`, `crates/<name>`, `microservices/<name>`, `modules/<name>`, `workloads/<name>`), individual GitHub Actions workflows (`.github/workflows/<file>`), and `.sumex`, while grouping root-level shared manifests (`k8s/`, `deploy/`, `terraform/`, `src/`, `.agents/`, etc.) under `"."`.

Bounded constants enforced in `correlate_attack_chains`:

- `MAX_CORRELATION_INPUT_FINDINGS = 50_000`
- `MAX_BUCKETS = 256`
- Top-2 distinct-fingerprint representatives per `(scope, role)` slot (preferring distinct `rule_id` for the second slot)
- `DEFAULT_MAX_ATTACK_CHAINS = 64` (configurable up to `MAX_ATTACK_CHAINS_CAP = 256`)
- `MAX_CHAIN_STEPS = 4`
- `MAX_RELATED_LOCATIONS_PER_RESULT = 16`

### 3. Five Deterministic Cross-Domain Chain Patterns

Each chain produces a deterministic identifier `format!("{pattern_id}:{short_hex}")` using the first 16 hex chars of `compute_fingerprint("attack-chain-v1", pattern_id, &ordered_step_fingerprints)`:

| Pattern ID | Title | Required Capabilities | Priority & SSVC Hint |
| :--- | :--- | :--- | :--- |
| `UIRAPIA-CHAIN-001` | Exposed/Privileged Infrastructure → Application/Dependency Exploitation | Exposure or Privileged + App/Dep Sink (`reachable != Some(false)`) in same scope (optional 3rd step: complementary Exposure/Privileged or Credential) | `Critical`/`Act` for 3-step or `internet_exposed`; else `High`/`Attend` |
| `UIRAPIA-CHAIN-002` | Agent / MCP Surface → Application Sink or Credential Pivot | Agent/MCP (bucket or root `"."`) + Pivot Sink (`reachable == Some(true)` for SCA) or Credential (distinct finding) | `Critical`/`Act` for 3-step or `UIRAPIA-MCP-003` + Credential; else `High`/`Attend` |
| `UIRAPIA-CHAIN-003` | Credential Exposure → Exposed Runtime or Exploitable Sink | Credential (or `CWE-327` weak crypto, scoped strictly to `CHAIN-003` and excluded from agent/CI credential pivots) + (Exposure, Privileged, or Pivot Sink) across **distinct `EngineKind`** | `Critical`/`Act` for `Secrets`/`IMG-002`/`MCP-002`/`CWE-798`; else `High`/`Attend` |
| `UIRAPIA-CHAIN-004` | CI/CD Supply-Chain Drift → Untrusted Execution or Token Exposure | CI Supply Chain (`GHA-001`/`SUMEX-004`) + (CI Exec/Token in same bucket or Credential in bucket/`"."`) | `Critical`/`Act` for `GHA-002`/`SUMEX-002` or Credential; else `High`/`Attend` |
| `UIRAPIA-CHAIN-005` | Privileged Container/Cloud Posture → Network or Data Exposure | (Exposure or Unencrypted Data) + Privileged Runtime with **distinct `rule_id`** | `Critical`/`Act` if any step is `Critical` or high-risk pair (`TF-001`/`TF-002`/`K8S-002` × `K8S-001`/`K8S-004`/`TF-004`); else `High`/`Attend` |

### 4. Immutability, SARIF 2.1.0, CLI & MCP Schema

- **Signal Integrity:** Correlation runs *after* VEX suppression (so suppressed findings cannot form phantom chains) and **never** mutates individual `severity`, `fingerprint`, `legacy_fingerprint`, or `ssvc_decision`.
- **SARIF 2.1.0:** `findings_to_sarif_with_chains` emits `properties.attack_chains` and deduplicated `relatedLocations[]` (1-based `id`, capped at `16` per result) on participating results, plus `run.properties.attack_chains` when non-empty.
- **CLI & Config:** Enabled by default; opt out via `--no-chains` or `[chains] enabled = false`. Invalid `[chains].max_chains` (`0` or `> 256`) fails closed with exit code `2`.
- **MCP (`uirapia_scan`):** Accepts `include_chains: bool` (default `true`), sanitizes all chain metadata and peer fingerprints against prompt/control-character injection, and returns top-level `attack_chains` summary alongside paginated findings.

## Consequences

- **Positive:** Highlights real multi-step exploit paths built from Low/Medium flaws in linear $O(N)$ time with zero extra disk I/O, zero network calls, and stable baseline/OpenVEX fingerprints.
- **Trade-offs / Risks:** Heuristic scope bucketing and top-2 representative slots trade exhaustive path enumeration for guaranteed bounded $O(N)$ execution. Uncommon custom monorepo directory layouts outside the allowlist fall back to first-segment or root `"."` bucketing.
- **Security & License Impact:** Zero new dependencies (`deny.toml` unchanged). Strict caps prevent algorithmic complexity DoS (`CWE-400`); all emitted chain strings pass terminal/MCP sanitization (`CWE-150`, `CWE-94`). Documented in `docs/security/threat-model.md` and `docs/security/assurance-case.md`.
