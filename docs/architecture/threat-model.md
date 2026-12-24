# Threat Model and Execution Isolation Architecture (Analysis Runner Threat Model)

**Status:** Approved (Phase 2 — Verified Changes Engine)  
**Components:** Control Plane (`src/server.rs`, `src/orchestrator.rs`), Ephemeral Analysis Runner (`src/autonomous_fix.rs`), Artifact & Evidence Store (`src/proof_finding.rs`)

---

## 1. Architectural Context and Trust Boundary

Altanix processes untrusted source code coming from external repositories and open pull requests (including PRs from forks). In line with the target architecture specification:

> **Overriding principle:** The API server process (**Control Plane**) **never** directly executes the analyzed code, build scripts, compiler macros or unit tests from the customer's repository. All dynamic analysis, compilation and patch verification (`IsolatedVerificationRunner`) happens outside the API process — in an isolated, ephemeral execution environment (**Ephemeral Sandboxed Runner**).

```mermaid
flowchart LR
    PR["Untrusted Pull Request / Diff"] --> CP["Control Plane (API / Orchestrator)"]
    CP -->|"Job Spec + Read-Only Snapshot"| SB["Ephemeral Sandboxed Runner"]
    subgraph Sandbox["Isolation Boundary (MicroVM / Container Sandbox)"]
        SB -->|"Egress Blocked / No Secrets"| VER["IsolatedVerificationRunner"]
        VER -->|"Redacted Logs + Deterministic Status"| REC["FixVerificationReceipt"]
    end
    REC -->|"Signed JSON / SARIF 2.1.0"| CP
```

---

## 2. Threat Identification (STRIDE) and Defense Mechanisms

| ID | Threat Category | Attack Vector | Mitigation in Altanix (`RunnerSandboxPolicy`) |
| :--- | :--- | :--- | :--- |
| **TM-01** | **Remote Code Execution (RCE) in the API process** | A malicious PR contains a crafted `build.rs`, a procedural macro or a unit test that executes code during analysis. | Complete separation of the Control Plane from the Analysis Runner. Static analysis in the API operates solely on syntax trees / graphs without invoking the compiler on the API host. |
| **TM-02** | **Secret and Token Exfiltration (Credential Theft)** | Test code in the PR tries to read environment variables (`GITHUB_TOKEN`, `GEMINI_API_KEY`, private keys) and send them to an external server. | 1. `strip_production_secrets: true` — the runner environment carries none of the Control Plane's production secrets.<br>2. `network_egress_blocked: true` — no internet connectivity during the test phase.<br>3. `IsolatedVerificationRunner::redact_sensitive_logs` — automatic redaction of token patterns (`ghp_*`, `sk_live_*`, `AKIA*`, `Bearer`, PEM keys) from the `stdout`/`stderr` streams. |
| **TM-03** | **Resource Exhaustion / Denial of Service (Fork Bomb / OOM / Infinite Loop)** | The PR contains an infinite loop in a test, allocates gigabytes of memory or runs a fork bomb (`while(1) fork()`). | Hard limits in `RunnerSandboxPolicy`:<br>- `max_cpu_cores: 2.0`<br>- `max_memory_mb: 2048`<br>- `max_execution_secs: 60` (once exceeded, the status deterministically becomes `VerificationRunStatus::Inconclusive`)<br>- `max_processes: 64` (`pids.max` limit in cgroups) |
| **TM-04** | **Cross-Tenant Contamination** | A malicious job writes files into a shared `/tmp` directory or modifies another customer's dependency cache. | `ephemeral_workspace: true` — every job receives a fresh, single-use filesystem (ephemeral rootfs/tmpfs) that is destroyed immediately after the run completes. No writable volumes are shared between tenants. |
| **TM-05** | **Verification Verdict Manipulation (LLM Hallucinated Verification)** | The LLM claims in its description that the patch "passed the tests" even though the test was never run or failed. | The deterministic `VerificationRunStatus` state machine (`not_run`, `inconclusive`, `reproduced`, `not_reproduced`, `regression_tested`) is derived exclusively from exit codes (`pre_patch_exit_codes` vs `post_patch_exit_codes`) and from repeated runs that detect flaky tests. |
| **TM-06** | **Unauthorized Branch Modification (Unapproved Auto-Commit)** | An automatic patch introduces a subtle business-logic change directly into the PR branch without the author's knowledge. | `human_approval_required: true` — the default safe mode publishes the patch only as a verified suggestion block (`github_suggestion_block`) signed with `patch_sha256`, which requires explicit approval by a reviewer. |

---

## 3. Tenant and Workspace Isolation Policy

1. **Single-Use Workspace (`ephemeral_workspace: true`):**
   - Every verification job starts from a clean read-only snapshot plus a private, size-limited writable layer.
   - Once the `FixVerificationReceipt` has been generated, the whole working tree and all child processes are unconditionally removed.
2. **Cache and Artifact Isolation:**
   - Cache keys (`diff_cache`), semantic graphs (`SemanticCodeGraph`) and architectural facts (`ArchFactStore`) are namespaced by the organization/repository identifier (`owner/repo`).

---

## 4. Network Egress Policy

- **Outbound traffic blocked by default (`network_egress_blocked: true`):**
  - During compilation and regression test execution the runner has no access to the external network or to the Control Plane's internal network (no access to the cloud metadata endpoint `169.254.169.254` or to local databases).
- **Explicit allowlist (`allowed_hosts`):**
  - Empty by default (`[]`). Any dependency download happens in a separate image preparation phase before the network is frozen, and a wildcard (`*`) combined with disabled egress blocking is rejected by `RunnerSandboxPolicy::validate_security_invariants()`.

---

## 5. Resource Limits and Negative Failure Modes

`IsolatedVerificationRunner::evaluate_run` handles every failure state deterministically:

- **Timeout (`elapsed_secs > max_execution_secs`):** Aborts execution, sets `timed_out: true` and `policy_compliant: false`, and classifies the run as `VerificationRunStatus::Inconclusive`.
- **RAM / process limit exceeded (`memory_used_mb > max_memory_mb` or `spawned_processes > max_processes`):** Rejects the run as a policy violation (`policy_compliant: false`, status `Inconclusive`).
- **Crash / signal (`crashed_or_killed: true`):** Classifies the result as `Inconclusive` with the cause described in `failure_mode`.
- **Flaky tests (`flaky_detected: true`):** If repeated runs of the test before or after the patch return inconsistent exit codes (e.g. `[1, 0, 1]`), the runner marks the test as flaky and assigns the `Inconclusive` status, preventing the patch from being falsely marked as `RegressionTested`.
- **Oversized logs (`log_truncated: true`):** Output streams exceeding `max_log_bytes` (4 KiB per evidence buffer by default) are safely truncated on a UTF-8 character boundary after secrets have been redacted.

---

## 6. Incident Response Runbook

### Scenario A: Network connection attempt detected from inside the Sandbox Runner
1. **Symptom:** `SandboxExecutionResult` contains `policy_compliant: false` and `failure_mode: "Network egress blocked by sandbox policy: attempted connection to '...'"`.
2. **Automatic action:** The runner immediately blocks the connection, marks the verification as `Inconclusive` and does not issue `sandbox_verified: true`.
3. **Operational action:** Inspect the related commit SHA in the PR for malicious code in `build.rs`, macros or tests; if an exfiltration attempt is confirmed, block the account/fork in the tenant configuration.

### Scenario B: Repeated CPU/RAM/timeout limit violations (DoS)
1. **Symptom:** A growing share of runs with the `Inconclusive` status (`timed_out: true` or `Memory limit exceeded`).
2. **Automatic action:** The job is killed after `max_execution_secs` (60 s), and the Control Plane returns only the results of the deterministic static analysis (`SyntaxAndDelimiters`, `TargetIssueEliminated`) without running the heavy execution tests.

### Scenario C: Suspected token leak in diagnostic logs
1. **Symptom:** A new token format from an external provider appears that is not covered by the existing regular expression.
2. **Operational action:**
   - Revoke the suspicious token at the provider.
   - Extend the `SECRET_REDACTION_RE` pattern in `src/autonomous_fix.rs` and add a regression case to `test_secret_log_redaction`.
