# Altanix — Current State Architecture & Codebase Map

## 1. Executive Overview

Altanix is a Rust-based (`tokio`, `axum`, `clap`, `serde`, `sha2`) Verified Changes Engine and AppSec Code Review platform supporting both:
- **CLI / CI Execution Mode** (`altanix scan`, `altanix benchmark`, `altanix sarif`)
- **Multi-Tenant Control Plane & Webhook Server** (`src/server.rs`, `src/queue.rs`, `src/tenant.rs`)

## 2. Module Inventory & Data Flow

| Module | File Path | Responsibility |
| :--- | :--- | :--- |
| **CLI & Entrypoint** | `src/main.rs` | Command routing, CLI subcommands, environment configuration, server bootstrap |
| **Review Orchestrator** | `src/orchestrator.rs` | Multi-stage PR analysis pipeline coordinating static engines, semantic graph, contracts, proof synthesis, and AI review |
| **Semantic Code Graph** | `src/semantic_graph.rs` | Multi-level code representation (nodes, edges, language adapter registry, incremental invalidation, blast radius calculation) |
| **Proof-Carrying Findings** | `src/proof_finding.rs` | Verification status lifecycle (`candidate` -> `path_confirmed` -> `reproduced` -> `regression_tested`), 7D security risk model, SARIF 2.1.0 & GitHub Check Runs exporter |
| **Architectural Contracts** | `src/arch_contracts.rs` | Declarative architecture rules as code (`observe-only`, `warning`, `enforce`), scoped exceptions with `expires_at`, drift tracking |
| **Autonomous Fix & Sandbox** | `src/autonomous_fix.rs` | Deterministic patch synthesis, `RunnerSandboxPolicy` enforcement, secret log redaction, closed-loop verification receipts |
| **Benchmark Suite** | `src/benchmark_suite.rs` | Public reproducible golden corpus with `Development` vs `Holdout` split, precision/recall/F1, p50/p95 latency, and methodology disclosure |
| **Taint & Security Engines** | `src/taint_analysis.rs`, `src/cve_sentinel.rs`, `src/vuln_client.rs` | Source-to-sink taint flow tracking, OSV.dev advisory lookup, reachable vs unreachable CVE analysis |
| **Concurrency & AST** | `src/deadlock_detector.rs`, `src/ast_engine.rs`, `src/semver_guard.rs` | Async mutex across `.await` detection, structural AST rules, breaking API detection |
| **Control Plane & Web UI** | `src/server.rs`, `src/landing.rs`, `src/report.rs` | Axum HTTP API (`/api/benchmark`, `/api/sarif/demo`, webhooks), multi-language documentation & benchmark portal |

## 3. Data Flow Pipeline (PR / Diff Review)

```mermaid
flowchart TD
    Diff["Git Diff / PR Webhook"] --> Parser["DiffParser (src/diff_parser.rs)"]
    Parser --> Graph["SemanticCodeGraph & Language Adapters (src/semantic_graph.rs)"]
    Graph --> Blast["Incremental Invalidation & Blast Radius"]
    Parser --> Contracts["ContractHierarchy & Rollout Enforcement (src/arch_contracts.rs)"]
    Parser --> Static["Deadlock, Taint, SemVer & CVE Reachability"]
    Blast --> Proof["ProofFinding & 7D Security Risk Scoring (src/proof_finding.rs)"]
    Contracts --> Proof
    Static --> Proof
    Proof --> Fixer["IsolatedVerificationRunner & AutonomousFixEngine (src/autonomous_fix.rs)"]
    Fixer --> Output["SARIF 2.1.0 / GitHub Check Runs / HTML & Markdown Report"]
```
