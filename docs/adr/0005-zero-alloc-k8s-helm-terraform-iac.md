# ADR 0005: Zero-Allocation Kubernetes, Helm, and Terraform IaC Auditing

<!-- SPDX-License-Identifier: Apache-2.0 -->

- **Status:** Accepted
- **Date:** 2026-12-09
- **License:** Apache-2.0

## Context

`ADR 0003` scheduled Infrastructure-as-Code (`Kubernetes`, `Helm`, `Terraform`) auditing for the core Uirapia binary while preserving the architectural constraints validated by `ADR 0002` and Uirapia's Phase 2 memory benchmarks:

- Real-world YAML repositories are massive: `kubernetes/kubernetes` (`25,621` scanned files) contains `6,764` `.yaml`/`.yml` files (`10.74 MB`, single manifests up to `458.2 KB`), and Phase 2 reduced baseline scanning on that repository to **`0.484 s`** wall time and **`324.5 MB`** peak RSS across 32 Rayon threads.
- Real-world Helm chart templates (`templates/*.yaml`) interleave raw Go template directives (`{{- if .Values.enabled }}`, `name: {{ include "..." . }}`, `{{- toYaml . | nindent 8 }}`) directly inside YAML indentation structures, which causes strict YAML 1.2 parsers to reject valid templates.
- All workspace crates compile under `#![forbid(unsafe_code)]`, `Apache-2.0` license policy (`deny.toml`), and strict bounds/panic safety (`clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::indexing_slicing`).

## Considered Alternatives

1. **Full DOM YAML (`saphyr` / `yaml-rust2`) + C-backed `tree-sitter-hcl` Grammar:**
   - *Pros:* Complete language syntax trees.
   - *Cons:* Allocates per-document `Value`/map nodes across 32 parallel worker threads on thousands of YAML files, enlarges binary size and FFI attack surface, introduces YAML alias-expansion (*Billion Laughs*) DoS risk, and fails outright on unrendered Helm `{{ ... }}` control-flow directives.
2. **Line-by-Line Regular Expressions Only:**
   - *Pros:* Minimal footprint.
   - *Cons:* Produces unacceptable false positives on literal scripts inside `ConfigMap` block scalars (`data: |`), comments, non-workload CRDs, `egress` firewall rules, IAM `Deny` guardrails, and HTTP->HTTPS redirect `aws_lb_listener` blocks.

## Decision

Implement `Kubernetes / Helm` (`crates/uirapia-iac/src/k8s_helm.rs`) and `Terraform / OpenTofu` (`crates/uirapia-iac/src/terraform.rs`) auditing using **zero-new-dependency, SIMD-prefiltered, bounded-stack streaming state machines**:

1. **SIMD `Aho-Corasick` Prefilters:** Before entering structural scanning, every `.yaml`/`.yml` or `.tf`/`.tf.json`/`.tofu`/`.tofu.json` file runs through a compiled `AhoCorasick` automaton (reusing the workspace's existing `aho-corasick` crate). Non-Kubernetes/non-Helm YAML files and variable/output-only `.tf`/`.tofu` files exit in nanoseconds.
2. **Bounded-Stack Zero-Copy YAML & Helm Scanner (`MAX_YAML_DEPTH = 32`):**
   - Tracks document boundaries (`---` / `...`), `kind` scoping (workload kinds vs. `Role`/`ClusterRole` RBAC vs. Helm `values*.yaml`), and block scalar states (`|` / `>`) using stack-allocated frames borrowing `&str` slices directly from `ScannedFile::content`.
   - Ignores standalone Helm template directive lines (`{{ ... }}` / `{{- ... }}`) without corrupting the indentation stack, and recognizes dynamic `{{ ... }}` / `${...}` image values so unrendered Helm charts produce zero false positives.
3. **Bounded-Stack Zero-Copy HCL2 Lexer & `.tf.json`/`.tofu.json` Correlation (`MAX_HCL_DEPTH = 64`):**
   - Scans `.tf`/`.tofu` byte cursors over comments (`#`, `//`, `/* ... */`), escaped strings with `${...}` interpolations, `<<EOF`/`<<-EOF` heredocs, `jsonencode({...})` expressions, and nested blocks.
   - Correlates sibling attributes on block close (`}`) — suppressing `egress` / `Outbound` / `Deny` network rules, `Effect = "Deny"` IAM guardrails, and HTTP `aws_lb_listener` redirect-to-HTTPS resources.
   - Parses `.tf.json`/`.tofu.json` using the existing `serde_json` dependency in `crates/uirapia-iac`.

## Consequences

- **Positive:**
  - **Zero new external crates** (`Cargo.lock` dependency graph stays minimal and 100% Apache-2.0/MIT).
  - **`O(1)` stack memory (`< 4 KiB` per worker)** and `O(N)` single-pass throughput over untrusted IaC files, avoiding YAML alias bombs and C FFI allocations.
  - Adds **10 built-in rules (`UIRAPIA-K8S-001..005`, `UIRAPIA-TF-001..005`)**, raising Uirapia from `39` to **`49` built-in rules**.
- **Trade-offs / Risks:**
  - Single-file intraprocedural scope does not evaluate cross-module Terraform `var.*` indirection across separate directories or external Helm chart sub-dependencies (`charts/*.tgz`); those remain explicit deferred scope boundaries.
- **Security & License Impact:**
  - Strict nesting bounds (`MAX_YAML_DEPTH = 32`, `MAX_HCL_DEPTH = 64`) prevent stack overflow on adversarial deep inputs. Zero `unsafe` code; 100% `Apache-2.0`.
