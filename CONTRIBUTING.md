# Contributing to Altanix

Thanks for your interest. Altanix is a small Rust project with one firm rule:
a finding must be something a reviewer can verify. Contributions that make
reviews more reliable are the most welcome ones.

## Development setup

```bash
git clone https://github.com/mysma-9403/altanix
cd altanix
cargo build
cargo test                      # CLI, analyzers and pipeline (no network needed)
cargo test --features server    # also the optional self-hosted bot
cargo clippy --all-targets -- -D warnings
cargo fmt --all
```

Try your build on the demo change without any API key:

```bash
cargo run -- scan --diff-file examples/demo-repo/PR_WALKTHROUGH.diff --llm-provider none --open
```

Add `--mock` to exercise the LLM stages with canned answers, or export
`GEMINI_API_KEY` / `LLM_BASE_URL` for a real model.

## Where things live

| Area | Files |
| --- | --- |
| Pipeline (parse, enrich, LLM stages, filters, anchoring) | `src/orchestrator.rs`, `src/review_filters.rs`, `src/static_findings.rs` |
| Deterministic analyzers | `src/taint_analysis.rs`, `src/deadlock_detector.rs`, `src/ai_guard.rs`, `src/conventions_guard.rs`, `src/arch_contracts.rs`, `src/cve_sentinel.rs`, `src/vuln_client.rs` |
| Prompts (embedded) | `prompts/*.md`, `src/prompts.rs` |
| Outputs | `src/summary.rs` (Markdown), `src/report.rs` (HTML), `src/sarif.rs`, `src/github.rs`, `src/ci_output.rs` |
| CLI and configuration | `src/main.rs`, `src/scan.rs`, `src/config.rs` |
| GitHub Action | `action.yml`, `action/install.sh` |
| Self-hosted bot (feature `server`) | `src/server.rs`, `src/tenant.rs`, `src/queue.rs`, `src/landing.rs` |

## Reporting a wrong finding (the most useful contribution)

Add a case to the analyzer corpus in `tests/fixtures/analyzers/`: a small
unified diff (`<name>.diff`) and the expectation (`<name>.expected.json`) with
`must` findings, `must_not` categories and optionally `skipped_files`. Run
`cargo test corpus`. A failing case with a clear diff is a perfect bug report;
a passing case documents behaviour we promise to keep.

## Adding or tuning an analyzer

1. Keep it deterministic and explainable: every finding needs a line, a short
   reason and a remediation hint. If the heuristic cannot be sure, lower the
   confidence or do not report.
2. Add a regression test for the true positive and at least one for the false
   positive you are avoiding. Tests live next to the code in `#[cfg(test)]`.
3. Convert the result into an `InlineComment` in `src/static_findings.rs` so it
   flows through the noise filter, line anchoring, GitHub review, JSON, HTML and
   SARIF like every other finding.

## Changing a prompt

Prompts are in `prompts/` and compiled into the binary. Keep the JSON schema at
the end of each prompt unchanged unless you also update `src/models.rs`; keep
the evidence rules (only cite lines that exist in the diff, no style comments,
an empty result is fine).

## Pull requests

- One topic per pull request; small is good.
- Run `cargo fmt`, `cargo clippy --all-targets -- -D warnings` and `cargo test`.
- Describe the behaviour change and, for analyzers, paste a before/after
  finding. Altanix reviews its own pull requests, so expect a bot comment.
- By contributing you agree that your contribution is licensed under the MIT
  license of this repository.

## Reporting bugs and ideas

Use the issue templates. For security issues see [SECURITY.md](SECURITY.md).

## Before you push

`scripts/check.sh` runs the same formatting, clippy and test steps as CI for both
feature sets; a push that passes it locally passes the Lint and Test jobs.
