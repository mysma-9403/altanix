# ADR 0001: Phased Implementation Strategy for the Altanix Verified Changes Engine

- **Status:** Accepted
- **Date:** 2026-11-19
- **Context:** Upgrading Altanix from an AI-assisted PR reviewer into an evidence-backed Verified Changes Engine aligned with `altanix_architektura_i_plan_implementacji.pdf`.

## Decision

We adopt an evolutionary, modular implementation strategy inside the single high-performance Rust workspace rather than rewriting the platform into fragmented microservices:

1. **Canonical Domain Schemas & Contracts First**
   - Establish JSON Schemas under `schemas/` (`finding.schema.json`, `proof-bundle.schema.json`, `architecture-contract.schema.json`) and map them 1:1 to strongly typed Rust structs with `serde` serialization.

2. **Explicit Provenance & Verification Lifecycle**
   - Replace binary "valid/invalid" assumptions with `VerificationStatus` (`Candidate`, `SyntaxValidated`, `PathConfirmed`, `Reproduced`, `RegressionTested`, `Rejected`) and `AdapterProvenance` (`NativeCompilerApi`, `LanguageServer`, `TreeSitterAst`, `HeuristicFallback`).

3. **Gradual Rollout for Architectural Contracts**
   - Introduce `ContractEnforcementMode` (`ObserveOnly`, `Warning`, `Enforce`) and time-bounded `ArchContractException` records so enterprise teams can onboard legacy repositories without alert fatigue.

4. **Sandboxed Verification & Deterministic Classification**
   - Enforce `RunnerSandboxPolicy` (`network_egress_allowed: false`, CPU/memory/PID caps, secret log redaction) in `IsolatedVerificationRunner`. Pass/fail status (`VerificationRunStatus`) is determined strictly by deterministic exit codes and AST verification rules, never by unverified LLM assertions.

5. **Split Benchmark Corpus (Development vs. Holdout)**
   - Maintain a versioned benchmark suite (`src/benchmark_suite.rs`) with `DatasetSplit::Development` and `DatasetSplit::Holdout`, reporting p50/p95 latency and transparent methodology constraints.

## Consequences

- **Positive:** Zero regressions across the existing 55+ unit tests; full backward compatibility with the existing CLI and Axum HTTP server; immediate availability of SARIF 2.1.0, GitHub Check Runs payloads, and reproducible benchmark endpoints (`/api/benchmark`, `/api/sarif/demo`).
- **Trade-offs:** Static heuristic fallbacks remain available for languages without native compiler adapters, but their lower confidence ceiling is explicitly disclosed via `AdapterProvenance` and `LanguageSupportMatrix`.
