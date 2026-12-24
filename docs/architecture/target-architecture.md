# Altanix — Target Architecture Specification

## 1. Core Architectural Principles

1. **Control Plane vs. Isolated Analysis Runner Separation**
   - The HTTP API and webhook receiver (`Control Plane`) never execute untrusted repository code or arbitrary build scripts directly.
   - Dynamic test verification, differential testing, and patch validation run inside an ephemeral, resource-capped sandbox policy (`RunnerSandboxPolicy` / `IsolatedVerificationRunner`) with default-deny network egress, strict CPU/memory/process limits, read-only mounts, and automatic secret redaction on all captured stdout/stderr logs.

2. **Evidence-Based Findings Over Unverified Heuristic Claims**
   - Every finding carries an explicit `VerificationStatus`:
     - `Candidate`: Initial heuristic or LLM-flagged pattern requiring validation.
     - `SyntaxValidated`: Confirmed syntactically via AST/tree-sitter/compiler front-end.
     - `PathConfirmed`: Full source-to-sink taint trace or call-graph path established.
     - `Reproduced`: Confirmed via deterministic reproduction test or counterexample.
     - `RegressionTested`: Patch verified with passing regression test and zero new warnings.
     - `Rejected`: Filtered out by false-positive guardrails before reaching the developer.

3. **Multi-Level Language Adapter Architecture**
   - Rather than claiming uniform deep semantic mastery across every programming language, Altanix models analysis fidelity per language adapter (`NativeCompilerApi`, `LanguageServer`, `TreeSitterAst`, `HeuristicFallback`) with explicit `LanguageSupportMatrix` capabilities (`TypeResolution`, `CrossFileCallGraph`, `TaintTracking`, `SqlMigrationAnalysis`).

4. **Architectural Contracts with Gradual Rollout**
   - Teams adopt architectural governance incrementally via `ContractEnforcementMode`:
     - `ObserveOnly`: Logs drift metrics to `ArchFactStore` without failing CI.
     - `Warning`: Surfaces non-blocking PR annotations with concrete remediation steps.
     - `Enforce`: Blocks merge on violation unless covered by an active, non-expired `ArchContractException` (`ticket_id`, `approved_by`, `expires_at`, `scope_files`).

5. **7-Dimensional Security & CVE Risk Prioritization**
   - Dependency and taint findings are scored across 7 orthogonal dimensions:
     1. Known Vulnerability Severity
     2. Call-Graph Reachability
     3. Attacker Input Control
     4. Service Exposure
     5. Active Runtime Mitigations
     6. Fix / Upgrade Availability
     7. Blast Radius

6. **Versioned, Reproducible Open Benchmark (Dev vs. Holdout Split)**
   - Evaluation metrics separate `DatasetSplit::Development` (used during rule design) from `DatasetSplit::Holdout` (isolated test set) and report Precision, Recall, F1, Verified Autofix Rate, p50/p95 runtime latency, and explicit scope limitations.
