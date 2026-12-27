<p align="center"><img src="assets/logo.svg" alt="Altanix" width="112" height="112"></p>

# Altanix

**Evidence-first code review for pull requests.**

Altanix combines deterministic analyzers (taint flows, lock hazards, dependency
advisories, AI-generated-code smells, architecture contracts) with an optional
LLM review that is not allowed to make things up: every finding is anchored to
a line that exists in the diff, every skipped or failed step is announced in the
review, and without any model Altanix still reviews your change.

It runs as a local CLI, as a GitHub Action, as a GitLab CI step, as an MCP
server for coding agents, and optionally as a self-hosted GitHub App.

[![CI](https://github.com/mysma-9403/altanix/actions/workflows/ci.yml/badge.svg)](https://github.com/mysma-9403/altanix/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mysma-9403/altanix?include_prereleases)](https://github.com/mysma-9403/altanix/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](Cargo.toml)

Polish readers: [README.pl.md](README.pl.md).

## Why another review bot?

Most AI review bots forward the diff to a model and post whatever comes back.
Three things go wrong in practice, and Altanix is built around their fixes:

| Problem | What Altanix does |
| --- | --- |
| The model cites a line that is not part of the diff. GitHub rejects the whole review, or the comment lands on the wrong code. | Every finding is **anchored**: the line must exist in the new version of the diff, nearby lines are snapped (max 5), anything else is demoted to a file-level note instead of being dropped. |
| The model times out, hits a quota or returns broken JSON, and the bot posts an empty or invented review. | Every LLM stage has retries with backoff, one JSON-repair round and multiple provider fallbacks. When a stage still fails, the review says so in a **notice** and contains only deterministic findings. Canned answers exist only behind an explicit `--mock` flag. |
| Lock files, vendored code and generated assets eat the context window and produce noise. | A **noise filter** removes them before anything reaches a model, a **character budget** trims the rest by priority and lists what was left out, and a confidence threshold plus learned project rules suppress the remaining chatter. |

Other design choices:

- **Deterministic core.** Taint analysis, concurrency hazards, slopsquatted
  dependencies, hard-coded secrets, live OSV.dev advisories for changed lock
  files, architecture contracts and project conventions (i18n parity, reusable
  components, layering) run without a model and tag their findings `static`.
- **Your rules win.** `.altanix.yml` holds invariants such as
  `never suggest Box<dyn Read>`; matching comments are suppressed and matching
  code suggestions are rejected before they reach the pull request.
- **Local first.** `altanix scan --local` reviews uncommitted changes on your
  machine. Point `LLM_BASE_URL` at Ollama or vLLM and nothing leaves your
  network except the package names of changed lock files, which are checked
  against OSV.dev.
- **One result, many surfaces.** The same review becomes a GitHub pull request
  review, workflow annotations, a job summary, a JSON report, a self-contained
  HTML report and a SARIF 2.1.0 file for GitHub code scanning.

## Quick start

### Install

```bash
# Homebrew (macOS, Linux); recent Homebrew versions ask you to trust third-party taps once
brew tap mysma-9403/tap && brew trust --tap mysma-9403/tap && brew install altanix

# macOS / Linux installer script
curl -fsSL https://raw.githubusercontent.com/mysma-9403/altanix/main/install.sh | bash

# Windows (PowerShell)
irm https://raw.githubusercontent.com/mysma-9403/altanix/main/install.ps1 | iex

# From source (Rust 1.88+)
cargo install --locked --git https://github.com/mysma-9403/altanix altanix

# Container
docker run --rm -v "$PWD":/work ghcr.io/mysma-9403/altanix scan --local
```

Prebuilt binaries for Linux (x86_64, arm64), macOS (Intel, Apple Silicon) and
Windows are attached to every [release](https://github.com/mysma-9403/altanix/releases)
together with a `SHA256SUMS` file.

### Review your working tree

```bash
cd your-repo
altanix scan --local --open        # deterministic analyzers only, HTML report opens in the browser
```

### Turn on the AI review

```bash
export GEMINI_API_KEY=...                      # Google Gemini, or
export LLM_BASE_URL=http://localhost:11434/v1  # any OpenAI-compatible endpoint (Ollama, vLLM, LM Studio, OpenAI)
export LLM_MODEL=qwen2.5-coder:14b

altanix scan                                   # current branch against origin/HEAD (auto-detected)
altanix scan --base origin/main --fail-on high # exit code 1 when a HIGH or CRITICAL finding exists
```

### Add it to a repository

```bash
altanix init --workflow   # writes .altanix.yml and .github/workflows/altanix.yml
```

A real review posted by the action, including an inline finding on an SQL
injection in the demo corpus: [pull request #11](https://github.com/mysma-9403/altanix/pull/11).

## GitHub Action

```yaml
name: Altanix code review
on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
permissions:
  contents: read
  pull-requests: write
  security-events: write   # only for upload_sarif
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: mysma-9403/altanix@v0
        with:
          gemini_api_key: ${{ secrets.GEMINI_API_KEY }}   # optional
          language: en
          fail_on: critical
          upload_sarif: true
```

The action downloads a prebuilt binary (seconds, no Rust toolchain required),
fetches the pull request diff from the GitHub API, publishes one review with
inline comments, adds workflow annotations and a job summary, and exposes
outputs such as `risk_score`, `critical_count` and `max_severity`. Pull
requests from forks receive no secrets and a read-only token: the review then
runs with the deterministic analyzers and lands in the job summary. See
[docs/github-action.md](docs/github-action.md) for every input and output.

Once `issue_comment` is among the triggers, `/altanix review`, `/altanix ask
<question>` and `/altanix describe` work from pull request comments; `labels`,
`approve_on_clean`, `update_pr_description` and `skip_draft` inputs cover the
usual bot conveniences. See [docs/github-action.md](docs/github-action.md).

## What Altanix checks

| Engine | Source tag | Examples |
| --- | --- | --- |
| Taint analysis | `static` | HTTP, CLI, environment or file input reaching SQL, shell, filesystem or eval sinks without a sanitizer; parameterised queries and `Command::arg` are not reported |
| Concurrency radar | `static` | synchronous guard held across `.await`, async lock held across I/O, re-locking a held non-reentrant lock, AB-BA lock order inversion (Rust, Go, Java/Kotlin, C#, Python, C++) |
| AI-code guard | `static` | typosquatted or non-existent packages, `assert!(true)` tests, swallowed exceptions, `todo!()` stubs, hard-coded credentials |
| Dependency advisories | `static` | packages added or bumped in `Cargo.lock` / `package-lock.json` checked live against OSV.dev |
| Architecture contracts | `contract` | domain code importing infrastructure, evidence hash and an optionally verified fix |
| Project conventions | `convention` | missing i18n keys across locales, hard-coded UI text, raw widgets where a shared component exists, HTTP or SQL inside UI layers |
| LLM triage | `llm` | walkthrough, key changes, per-file review priority |
| LLM deep review | `llm` | logic errors, edge cases, N+1 and unbounded queries, resource leaks, concurrency; one-click `suggestion` blocks only when self-contained |
| LLM security audit | `llm` | OWASP / CWE classes, reachability of advisories, exploit scenario and remediation |
| LLM docs and tests | `llm` | missing docstrings, Mermaid diagrams, regression tests for the changed symbols |

## How a review is produced

```mermaid
flowchart LR
    A[diff: git, GitHub API, file] --> B[parse + drop noise files]
    B --> C[AST symbols, callers, repo graph, contracts]
    C --> D[size budget]
    D --> E[LLM triage]
    E --> F[LLM review ∥ security]
    F --> G[LLM docs ∥ tests]
    C --> H[deterministic analyzers]
    G --> I[confidence + noise filters, suggestion validation]
    H --> I
    I --> J[anchor every finding to a diff line]
    J --> K[JSON · HTML · SARIF · GitHub review · annotations · job summary]
```

Before anything is published, code suggestions are verified on the runner: each
one is applied to a copy of the real file and parsed with the local toolchain
(or tree-sitter in the `ast` build); suggestions that break the file are
withheld. `--run-generated-tests` additionally executes generated tests in the
checkout and drops the failing ones.

## Configuration

`altanix init` writes a commented `.altanix.yml`. Precedence everywhere is
command-line flag, then environment variable, then `.altanix.yml`, then the
built-in default.

```yaml
language: en                 # en, pl, de, es, fr, auto
min_confidence: 0.80
fail_on: critical            # none | low | medium | high | critical
request_changes_on: none     # submit as "Request changes" at this severity
ignore:
  - "**/*.snap"
  - "fixtures/"
rules:
  - "never suggest Box<dyn Read>; the codec is zero-copy by design"
guidelines: |
  Handlers live in src/api, business rules in src/domain. Domain code must not import sqlx.
llm:
  provider: auto             # auto | gemini | openai-compatible | none
  model: gemini-flash-latest
  # base_url: http://localhost:11434/v1
stages: { triage: true, review: true, security: true, docs: true, tests: true }
max_diff_chars: 160000
```

Details: [docs/configuration.md](docs/configuration.md).

## Models

| Provider | How | Notes |
| --- | --- | --- |
| Google Gemini | `GEMINI_API_KEY`, optional `GEMINI_MODEL` | default `gemini-flash-latest`, automatic fallback to `gemini-flash-lite-latest`; `Retry-After` honoured on 429 |
| OpenAI-compatible | `LLM_BASE_URL`, `LLM_MODEL`, optional `LLM_API_KEY` | Ollama, vLLM, LM Studio, LiteLLM, OpenAI, Azure OpenAI gateways; tried before Gemini when both are set |
| None | `--llm-provider none` or no key | deterministic analyzers only; the review says so |

Every call has a 90 second timeout, three attempts with exponential backoff and
a JSON-repair round. Prompts are embedded in the binary and can be overridden
per file with `--prompts-dir`. See [docs/llm-providers.md](docs/llm-providers.md).

## Outputs and exit codes

| Output | Flag | Content |
| --- | --- | --- |
| JSON | `--output` (default `.ai-review-output/review_result.json`) | the complete review: summary, findings with `source`, notices, skipped files, unanchored findings |
| HTML | `--html-output` (default next to the JSON) | self-contained, offline, HTML-escaped report |
| SARIF 2.1.0 | `--sarif-output` | for `github/codeql-action/upload-sarif` and other SARIF consumers |
| GitHub review | `--repo owner/name --pr N --publish` | one review with inline comments, refreshed in place on new commits |
| Terminal | default, `--json` for machine-readable | findings sorted by severity with their source |

Exit codes: `0` clean or below the `fail_on` threshold, `1` findings at or
above the threshold, `2` the review could not be completed.

## CLI overview

| Command | Purpose |
| --- | --- |
| `altanix scan` | review a branch, the working tree (`--local`), staged changes (`--staged`), a diff file or a pull request |
| `altanix review-pr --owner o --repo r --pr N [--publish]` | review an open GitHub pull request |
| `altanix review-mr --project-id g/r --mr N` | review a GitLab merge request and post a note |
| `altanix init [--workflow]` | write `.altanix.yml` and a workflow |
| `altanix taint-check`, `deadlock-check`, `ai-guard`, `semver-check`, `mutation-check` | run one deterministic analyzer |
| `altanix vuln-check --file Cargo.lock`, `altanix sentinel-scan` | dependency advisories for a lock file or a whole repository |
| `altanix audit-repo`, `altanix compliance-report` | whole-repository architecture audit and an EU CRA / NIS2 / DORA evidence report |
| `altanix format-diff` | print the line-numbered diff the model sees |
| `altanix mcp` | Model Context Protocol server over stdio |

Run `altanix <command> --help` for all flags.

## MCP server

```json
{ "mcpServers": { "altanix": { "command": "altanix", "args": ["mcp"] } } }
```

Exposes the deterministic analyzers (`altanix_taint_check`,
`altanix_deadlock_check`, `altanix_ai_slop_guard`, `altanix_semver_check`,
`altanix_cve_reachability`, `altanix_compliance_report`) to Claude Code, Cursor,
Windsurf and other MCP clients. See [docs/mcp.md](docs/mcp.md).

## Self-hosted bot (optional)

`cargo build --release --features server` adds `altanix serve`, a GitHub App
webhook server with a review queue, per-installation settings and a `@bot
learn: rule` command that stores repository rules. There are no plans, trials
or billing: the bot uses the server-wide model key. It is not needed for the
CLI or the action. See [docs/self-hosting.md](docs/self-hosting.md).

## Pre-commit hook

Review the staged diff before every commit with [pre-commit](https://pre-commit.com):

```yaml
repos:
  - repo: https://github.com/mysma-9403/altanix
    rev: v0.5.0
    hooks:
      - id: altanix          # uses the altanix binary on PATH
      # - id: altanix-cargo  # or let pre-commit build it with cargo
```

Without a model key the hook runs the deterministic analyzers only and fails
the commit on HIGH or CRITICAL findings.

## Status and limits

- The deterministic analyzers are pattern-based and explainable, not full
  semantic analysis. They are tuned for Rust, TypeScript/JavaScript, Python, Go,
  Java, Kotlin, C#, PHP, Ruby and Dart/Flutter; other languages get the LLM stages
  and the generic checks.
- LLM findings depend on the model you bring. They carry their confidence and
  are marked `llm`; treat them as a second reviewer, not as ground truth.
- The analyzer corpus in `tests/fixtures/analyzers` holds true and false
  positives across Rust, Python, JavaScript, Go, Java, Kotlin, C#, PHP and Ruby; `cargo test corpus`
  runs it. Published precision and recall numbers on top of it are the next step.
  Run `altanix scan --mock` or the demo in `examples/demo-repo` to see the whole
  pipeline end to end.

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
Security reports: [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).
