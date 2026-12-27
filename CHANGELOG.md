# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.6.0] - 2026-12-27

### Changed
- The HTML report fits a phone: single column, tables become labelled cards, code blocks
  scroll, a light theme follows the system setting, and severity chips sit above the findings.
- GitHub summaries fold the file table (more than 8 files), hot-path alerts (more than 5) and
  the blast-radius diagram into collapsible sections so the comment reads well on mobile.

### Removed
- The paid-service leftovers of the optional self-hosted bot (`server` feature): Stripe
  billing endpoints, plans, trials and the paywall, plan-based model routing, and API keys
  stored per installation (BYOK). A self-hosted Altanix is a plain GitHub App bot that uses
  the server-wide model key from the environment; tenant records written by older versions
  still load.

## [0.5.0] - 2026-12-27

### Added
- Pull request commands (GitHub Actions `issue_comment` events): `/altanix review`,
  `/altanix ask <question>` (answers grounded in the diff with file:line citations) and
  `/altanix describe` (refreshes an Altanix summary section of the description);
  `altanix pr-command` subcommand and a `commands` action input.
- Pull request conveniences: `labels` (size/* and altanix:<category>), `approve_on_clean` (no MEDIUM-or-worse finding),
  `update_pr_description`, `skip_drafts`, available as config keys, environment variables
  and action inputs.
- Review profiles (`profile: strict|balanced|relaxed`, `--profile`) and path-specific
  reviewer instructions (`path_instructions`).
- Deterministic pull request hygiene checks (`pr_checks`): size threshold and size labels,
  title pattern, description length, binary files, missing changelog entry, large added files.
- `--import-sarif FILE`: results of other tools (semgrep, eslint, ruff, gosec, trivy, …) join the
  review as deterministic findings; `--code-quality-output FILE` writes a GitLab Code Quality report.
- Azure OpenAI endpoints are authenticated with the `api-key` header; a table of known-good
  OpenAI-compatible providers (Anthropic, OpenRouter, Groq, Mistral, DeepSeek, Together).

## [0.4.0] - 2026-12-26

### Added
- Runner-side verification: code suggestions are applied to a copy of the real file and
  parsed with the local toolchain (rustfmt, py_compile, node --check, ruby -c, php -l,
  gofmt; tree-sitter in the `ast` build) and withheld when the file no longer parses;
  `--run-generated-tests` executes generated tests in the checkout and drops failing ones.
- Incremental re-reviews: a published review records its commit; the next run on the same
  pull request sends only the files changed since then to the model, keeps earlier comments
  and lists resolved ones (`--no-incremental`, `ALTANIX_INCREMENTAL=0`).
- Disk cache of model answers keyed by prompt, schema and model (`--no-cache`,
  `ALTANIX_LLM_CACHE=0`): re-runs on the same commit make no provider calls.
- A notice when a change adds 30+ source lines without touching any test file.
- `.pre-commit-hooks.yaml`: `altanix` (binary on PATH) and `altanix-cargo` (built by
  pre-commit) hooks that review the staged diff.
- Inline suppressions (`altanix-ignore`, `altanix-ignore: CWE-89, SECURITY`,
  `altanix-ignore-next-line -- reason`) and a baseline file (`--update-baseline`,
  `--baseline`, `baseline:` in `.altanix.yml`) for adopting Altanix in existing repositories;
  suppressed counts appear in the notices.
- Opt-in `ast` cargo feature with tree-sitter grammars for 13 languages (`syntax` module:
  syntax errors and function spans), the first step of replacing the regex heuristics.
- Verification pass: after review and security, the model re-reads each of its own
  findings against the diff and withdraws unsupported ones; withdrawn findings are listed
  in the summary and the JSON (`stages.verify`, `--no-verify`).
- Token usage per stage in the JSON output, the Markdown summary and the console, with an
  estimated cost when prices are configured; `llm.stage_models` routes stages to different
  models (cheap for triage, strong for security).
- Schema-guided model output: each stage's JSON schema is sent as Gemini `responseSchema`
  or OpenAI-compatible `response_format: json_schema`, with automatic fallback to plain
  JSON mode for endpoints that reject it.
- End-to-end tests of the LLM path against a scripted HTTP server: retries with
  `Retry-After`, JSON repair, schema rejection, provider fallback, anchoring and
  the no-fabrication guarantee; GitHub publishing tests for 422/403 fallbacks and
  in-place updates.
- Taint analysis for PHP (superglobals, Laravel request accessors, PDO/mysqli, Eloquent raw
  queries, `shell_exec`/`passthru`), Ruby (`params`, `find_by_sql`, `connection.execute`,
  `Open3`/`IO.popen`) and Kotlin (Ktor `call.request`, JDBC), with `"$var"`, `"${var}"`,
  `"{$var}"` and `"#{var}"` interpolation recognised as string composition.
- Concurrency analysis for Java/Kotlin `synchronized` and C# `lock` blocks, Python
  `with lock:` blocks (indentation-scoped), explicit
  `lock()/acquire()` pairs (Java `ReentrantLock`, Python `threading.Lock`, C++ `std::mutex`)
  and C++ RAII guards: lock-order inversions across languages, double acquisition of
  non-reentrant locks; reentrant monitors are not flagged.
- Hardcoded-secret detection recognises GitHub, GitLab, npm, OpenAI, Anthropic, AWS, Slack,
  Stripe live, Google and SendGrid credentials, private keys, JWTs and quoted
  `password`/`secret` literals, and skips placeholders, environment lookups and scanner
  pattern definitions.
- Analyzer corpus cases for Java, Kotlin, C#, PHP and Ruby (SQL and command injection,
  prepared statements and placeholders).
- `GEMINI_BASE_URL` to route Gemini requests through a gateway; configurable retry backoff.
- Weekly `cargo audit` workflow and a minimum-supported-Rust check in CI.
- A deterministic finding is no longer dropped as a duplicate of a nearby model finding
  of the same category when the two carry different CWE ids.
- Credential-looking values are masked before the diff is sent to a model, and the
  model input is explicitly framed as untrusted author content (prompt-injection guard).
- Review summaries and inline comment bodies are capped below GitHub's 65,536-character
  limit with a pointer to the full report instead of being rejected.
- Pull requests too large for GitHub's diff endpoint (HTTP 406) are reviewed from
  the files API instead of being reported as empty.
- Unknown keys in `.altanix.yml` are reported as warnings with a "did you mean" hint
  instead of being silently ignored.

### Security
- Updated `url` to 2.5.9 (RUSTSEC-2026-0592, stack overflow on nested `blob:` URLs)
  and moved off the yanked `pin-project-lite` 0.2.17.

### Changed
- Minimum supported Rust is 1.88 (required by current dependencies); `cargo check` on
  that toolchain runs in CI.
- A repository without commits is reviewed from its staged files instead of
  reporting "no changes"; running outside a git repository without `--diff-file`
  is a clear error (exit 2) instead of a silent empty review.
- A failed GitHub publish is reported with its cause and, inside GitHub Actions,
  as a workflow warning annotation.
- Diff files are decoded leniently: UTF-16 with a byte-order mark (PowerShell
  redirection), a UTF-8 BOM and stray non-UTF-8 bytes no longer abort the scan.
- Model answers are parsed leniently: quoted numbers, percentages, lower-case or
  synonymous categories and severities; malformed individual findings are skipped
  and counted instead of discarding the whole stage.
- Taint analysis recognises typed declarations (`String id = …`), ignores
  identifiers inside string literals while keeping interpolations, and knows
  Java/C# request sources, SQL and process sinks.
- The hot-path radar no longer duplicates the concurrency analyzer's lock-across-await finding.

## [0.3.0] - 2026-12-24

The first open-source release that supersedes every earlier build. The version
jumps to 0.3.0 because the private Homebrew tap had already published 0.2.x
builds of the closed-source predecessor; 0.3.0 is newer than anything installed
from it.

### Changed
- Homebrew formula uses `on_arm` / `on_intel` blocks and the published tap at
  `mysma-9403/homebrew-tap` points at GitHub Releases.

## [0.1.2] - 2026-12-24

### Fixed
- The action aborted with `EXTRA_ARGS: unbound variable` when `extra_args` was
  left empty (the default). CI now also runs the action with default inputs.

## [0.1.1] - 2026-12-24

### Fixed
- Empty action inputs (for example the default `min_confidence`) were exported as
  empty environment variables and made the CLI fail to parse them; empty values
  are now treated as unset on both sides.
- Debug builds could overflow the 1 MiB main-thread stack on Windows; the CLI now
  runs its pipeline on a dedicated large-stack thread and boxes the largest futures.
- `--json` output stayed pure JSON inside GitHub Actions (annotations go to stderr).
- Release workflow YAML was invalid; workflow files are now linted in CI.
- Dependabot ignores major version bumps that need code changes.

## [0.1.0] - 2026-12-24

First open-source release (MIT). Compared with the internal SaaS prototype:

### Review reliability
- Every finding is anchored to a line that exists in the diff; nearby lines are
  snapped and the rest are demoted to file-level notes instead of being dropped
  or rejected by the GitHub API.
- LLM calls have timeouts, retries with backoff (honouring `Retry-After`), a
  JSON-repair round, schema validation and ordered provider fallbacks. A failed
  stage leaves a notice in the review; canned answers exist only behind `--mock`.
- Without any model Altanix runs the deterministic analyzers and says so,
  instead of refusing to run.
- Generated, vendored, binary, minified and lock files never reach the model;
  a character budget trims large diffs by priority and lists omitted files.
- Deterministic findings (taint, concurrency, AI-code guard) flow through the
  same filters, anchoring and outputs as model findings and carry a `source` tag.
- Taint analysis matches identifiers as whole words, recognises parameterised
  SQL and `Command::arg`, reports inline source-to-sink expressions and grades
  HTTP sources higher than local ones.
- Concurrency detection tracks guard scopes, distinguishes `std::sync` from
  `tokio::sync` guards, ignores temporary guards and understands Go `Lock()`/`Unlock()`.
- Architectural contract violations are mapped back to real file lines.
- Code suggestions are validated and project rules from `.altanix.yml` suppress
  matching comments.

### CLI, configuration and outputs
- New `scan` options: `--fail-on <severity>`, `--request-changes-on`,
  `--sarif-output`, `--json`, `--ignore`, `--rule`, `--max-diff-chars`,
  `--max-comments`, `--no-docs`, `--no-tests`, `--diff-source`, `--publish`.
- `.altanix.yml` configuration with CLI > environment > file > default precedence.
- `altanix init [--workflow]` writes a starter configuration and workflow.
- Automatic base branch detection (`GITHUB_BASE_REF`, `origin/HEAD`, common names).
- SARIF 2.1.0 export for GitHub code scanning.
- Self-contained, HTML-escaped HTML report without external assets.
- GitHub Actions integration: annotations, job summary and step outputs.
- Prompts are embedded in the binary (overridable with `--prompts-dir`); caches
  live in the platform cache directory instead of the repository.
- `--version`, `-v/-q` log levels, exit codes 0/1/2, English output.

### GitHub integration
- Reviews are recognised by a hidden marker (works with any posting account),
  refreshed in place and collapsed when superseded.
- Inline placement rejected by GitHub falls back to a findings table; a token
  without write access (fork pull requests) no longer fails the run.
- "Request changes" is opt-in; the footer no longer advertises a paid plan.

### Distribution
- Composite GitHub Action that downloads a checksum-verified release binary
  (with `cargo install` fallback) and uploads SARIF optionally.
- Release workflow for Linux (musl, x86_64 and arm64), macOS (Intel and Apple
  Silicon), Windows, `.deb`, `SHA256SUMS`, GHCR image and crates.io.
- `install.sh` / `install.ps1`, Dockerfile, packaging templates.
- Crate renamed to `altanix`; the self-hosted server moved behind the `server`
  feature; rustls instead of OpenSSL.

### Removed
- Hard-coded Stripe and GitHub App credentials, pricing and marketing copy,
  business documents and outreach logs.
