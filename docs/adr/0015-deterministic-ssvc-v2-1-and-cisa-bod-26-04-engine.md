<!-- SPDX-License-Identifier: Apache-2.0 -->

# ADR 0015: Deterministic SSVC v2.1 and CISA BOD 26-04 Decision Engine

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Uirapia maintainers
- **License:** Apache-2.0

## Context

Per [Issue #23](https://github.com/fike/uirapia/issues/23), static CVSS scores measure theoretical severity rather than operational risk. Having already added `FIRST.org` `EPSS` (`epss` + `epss_percentile`) and `CISA KEV` enrichment ([ADR 0012](./0012-live-epss-kev-sync-and-pnpm-yarn-lockfiles.md)) plus compact 1-byte `CISA Vulnrichment` SSVC signals ([ADR 0014](./0014-compact-cisa-vulnrichment-ssvc-index.md)), Uirapia needs a deterministic decision layer that combines threat telemetry, **Workspace Import Reachability**, and organizational asset posture into actionable **CISA SSVC v2.1** decisions (`Track`, `Track*`, `Attend`, `Act`) and **CISA BOD 26-04** remediation SLAs (`fix on scheduled upgrade`, `60 days`, `14 days`, `3 days & forensic triage`).

Constraints:

- **Pure `O(1)` Hot-Path Evaluation:** Zero heap allocations during evaluation, zero extra file I/O, preserving single-pass `O(F + R)` scanning.
- **Zero New Cargo Dependencies:** Preserve `< 20 MiB` release binary budget ([ADR 0003](./0003-modular-plugins-and-roadmap.md)) and `Cargo.lock` / `deny.toml` unchanged.
- **Fail-Closed Context & Safety Transparency:** Validate `[context]` in `uirapia.toml` strictly with `#[serde(deny_unknown_fields)]` and never silently drop `CISA KEV` / `Active` findings without auditable non-reachability or explicit `OpenVEX` justification.

## Considered Alternatives

1. **Option A — Static CVSS Thresholds + Ad-Hoc Heuristics:** Continues over-alerting on unreachable transitive CVEs and provides no auditable `BOD 26-04` SLA contract for teams or AI agents. **Rejected.**
2. **Option B — External Policy Engine (`OPA/Rego` or Python sidecar):** Violates Uirapia's single-binary `< 20 MiB` design, adds runtime dependencies, and introduces variable CI/MCP latency. **Rejected.**
3. **Option C — Pure `O(1)` Static 36-Row CISA SSVC v2.1 Table + BOD 26-04 SLA Bijection in `uirapia-core`:** Compile-time checked, allocation-free, mathematically proven monotonic across all 36 tuples, and directly reusable across CLI, SARIF, `uirapia image`, and MCP. **Selected.**

## Decision

1. **`[context]` Schema in `uirapia.toml` (`uirapia-core::config`):**
   - Add optional `[context]` table (`#[serde(deny_unknown_fields)]`) with:
     - `internet_exposed: bool` (default `false`)
     - `mission_impact: "low" | "medium" | "high"` (default `"medium"`)
   - Absent `[context]` falls back safely to conservative defaults (`internet_exposed = false`, `mission_impact = "medium"`).

2. **Canonical 36-Row CISA SSVC v2.1 Table & BOD 26-04 SLA Mapping (`uirapia-core::ssvc`):**
   - Define `SsvcDecision` (`Track < TrackStar < Attend < Act`) and `Bod2604Sla` (`ScheduledUpgrade < Days60 < Days14 < Days3ForensicTriage`) with order-preserving bijection:
     - `Act` → `"3 days & forensic triage"`
     - `Attend` → `"14 days"`
     - `Track*` → `"60 days"`
     - `Track` → `"fix on scheduled upgrade"`
   - Implement `const fn evaluate_cisa_ssvc_table(exploitation, automatable, technical_impact, mission_impact) -> SsvcDecision`:

| Exploitation | Automatable | Technical Impact | Low | Medium | High |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `none` | `no` | `partial` | `Track` | `Track` | `Track` |
| `none` | `no` | `total` | `Track` | `Track` | `Track*` |
| `none` | `yes` | `partial` | `Track` | `Track` | `Attend` |
| `none` | `yes` | `total` | `Track` | `Track` | `Attend` |
| `poc` | `no` | `partial` | `Track` | `Track` | `Track*` |
| `poc` | `no` | `total` | `Track` | `Track*` | `Attend` |
| `poc` | `yes` | `partial` | `Track` | `Track` | `Attend` |
| `poc` | `yes` | `total` | `Track` | `Attend` | `Attend` |
| `active` | `no` | `partial` | `Track` | `Track` | `Attend` |
| `active` | `no` | `total` | `Track` | `Attend` | `Act` |
| `active` | `yes` | `partial` | `Attend` | `Attend` | `Act` |
| `active` | `yes` | `total` | `Attend` | `Act` | `Act` |

3. **Signal Synthesis, Exposure Uplift & Reachability Policy (`evaluate_finding_ssvc`):**
   - **`raw_exploitation`:** Starts from `finding.ssvc.exploitation()`, promotes to `Active` when `kev == Some(true)`; otherwise upgrades absent/`None` to `Poc` when `epss >= 0.10` or `epss_percentile >= 0.95` (ignoring non-finite values), or for high-confidence `Secrets` findings; else `None`.
   - **`raw_automatable`:** Uses explicit `finding.ssvc.automatable()` when present; otherwise `Yes` when `(internet_exposed && (severity >= High || Secrets || raw_exploitation == Active))` or `(Sca && kev == Some(true) && severity == Critical)`; else `No`.
   - **`raw_technical_impact`:** Uses explicit `finding.ssvc.technical_impact()` when present; otherwise `Total` for `Critical` or high-confidence `Secrets`; else `Partial`.
   - **Reachability interaction:**
     - `reachable == Some(false)` downgrades effective `automatable` to `No`, `technical_impact` to `Partial`, and skips internet-exposure mission uplift. When `kev == Some(true)` or `raw_exploitation == Active`, effective `exploitation` becomes `Poc`; otherwise `None`.
     - `reachable == Some(true)` or `None` uplifts `effective_mission_impact` by one tier (`Low → Medium → High`) when `internet_exposed == true`.
     - Across both branches, whenever `kev == Some(true)` or `raw_exploitation == Active`, `evaluate_finding_ssvc` enforces a mandatory **`Track*` (`60 days`) watch-list floor** (while `evaluate_cisa_ssvc_table` remains the exact canonical 36-row CISA table). This ensures actively exploited findings are never downgraded to bare `Track` and preserves `unreachable <= reachable` monotonicity even for low-severity findings with explicit `automatable = no`.

4. **CLI, SARIF 2.1.0, MCP & Agent Pack Surface:**
   - Extend `Finding` (`uirapia-core`) with optional `ssvc`, `ssvc_decision`, and `bod_26_04_sla` (backward-compatible serde defaults).
   - Propagate `adv.ssvc` into `Finding` in `uirapia-sca::build_sca_finding_from_parts`, apply assessments in `execute_scan` and `execute_image_scan`, and round-trip `properties.{ssvc,ssvc_decision,bod_26_04_sla}` in `uirapia-sarif`.
   - Add `--fail-on-ssvc <act|attend|track-star>` to `uirapia scan` (rejecting `track` and unknown values with exit `2`) and `[ssvc: ...]` badge in text output when present.
   - Surface `asset_context` in MCP `uirapia_scan`, accept optional `ssvc_decision` in `uirapia_triage_vex` (emitting `ssvc_decision`, `bod_26_04_sla`, and `asset_context`), and refuse suppressing an `Act` finding as `not_affected` without an explicit `vex_justification`.
   - Update `integrations/agent-pack/skills/uirapia-smart-triage/SKILL.md` and synchronize via `cargo xtask sync-agents`.

## Consequences

- **Positive:**
  - Pure `O(1)` decision evaluation replaces subjective raw CVSS triage with auditable SSVC v2.1 + CISA BOD 26-04 SLAs across CLI, SARIF, MCP, and AI skills.
  - Exhaustive `36 × 36` monotonicity checks mathematically prevent lower-risk inputs from producing higher-urgency outcomes.
  - `--fail-on-ssvc` allows CI pipelines to gate specifically on operational urgency (e.g., failing on `Act` while keeping unreachable high-CVSS transitive packages non-blocking).
- **Trade-offs / Risks:**
  - Default heuristics for non-Vulnrichment findings (SAST/Secrets/IaC) intentionally prioritize precision over deep dataflow analysis; organizations should configure `[context]` explicitly for internet-facing or mission-critical repositories.
- **Security & License Impact:**
  - **Supply Chain (`Cargo.lock` / `deny.toml`):** Zero new Cargo dependencies; `Apache-2.0` unchanged.
  - **Threat Model ([`threat-model.md`](../security/threat-model.md)):** Strict `#[serde(deny_unknown_fields)]` validation on `[context]` with safe conservative defaults; `NaN`/infinite `EPSS` values fail safe; `CISA KEV`/`Active` findings (reachable or unreachable) retain a `Track*` floor; `uirapia_triage_vex` blocks suppressing `Act` findings as `not_affected` without an explicit `vex_justification`.
