# GitHub Action

`mysma-9403/altanix` is a composite action. It installs a prebuilt release
binary (verified against `SHA256SUMS`), runs `altanix scan` against the pull
request and, if asked, uploads SARIF to code scanning. No Rust toolchain is
needed on the runner; when no binary exists for the platform it falls back to
`cargo install`.

## Minimal workflow

```yaml
name: Altanix code review
on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
permissions:
  contents: read
  pull-requests: write
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: mysma-9403/altanix@v0
        with:
          gemini_api_key: ${{ secrets.GEMINI_API_KEY }}
```

Pin a release (`@v0.1.0`) for reproducibility, or `@v0` to follow compatible
updates (the release workflow moves the major tag).

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `version` | matches the action ref | Release to install: `vX.Y.Z`, `latest`, or `local` to build the action's own checkout. |
| `gemini_api_key` | | Google Gemini key. Without any model the deterministic analyzers run alone. |
| `llm_base_url` | | OpenAI-compatible endpoint (Ollama, vLLM, LM Studio, LiteLLM, OpenAI). |
| `llm_api_key` | | Bearer token for `llm_base_url`. |
| `model` | provider default | Model name. |
| `llm_provider` | `auto` | `auto`, `gemini`, `openai-compatible`, `none`. |
| `github_token` | `${{ github.token }}` | Token for reading the PR and publishing the review. |
| `language` | `en` | `en`, `pl`, `de`, `es`, `fr`, `auto`. |
| `min_confidence` | config or `0.80` | Confidence threshold. |
| `fail_on` | `critical` | Fail the job at this severity (`none` disables the gate). |
| `request_changes_on` | `none` | Submit as "Request changes" at this severity. |
| `publish` | `true` | Post the review on the pull request. |
| `upload_sarif` | `false` | Upload SARIF to code scanning (needs `security-events: write`). |
| `sarif_file` | `altanix.sarif` | SARIF path. |
| `report_dir` | `.ai-review-output` | JSON and HTML report directory. |
| `working_directory` | `.` | Repository checkout to review (monorepos). |
| `extra_args` | | Appended to `altanix scan`, e.g. `--max-comments 20 --no-tests`. |
| `commands` | `true` | Answer `/altanix review`, `/altanix ask <question>` and `/altanix describe` typed in pull request comments (add `issue_comment` to the workflow triggers). |
| `skip_draft` | `false` | Skip draft pull requests. |
| `labels` | `false` | Apply `size/*` and `altanix:<category>` labels. |
| `approve_on_clean` | `false` | Submit APPROVE when no MEDIUM-or-worse finding exists and the security audit passed; the repository must allow Actions to approve pull requests. |
| `update_pr_description` | `false` | Keep an Altanix summary section (walkthrough, key changes, per-file table) at the end of the description. |

`.altanix.yml` in the repository is honoured; inputs override it.

## Outputs

`risk_score`, `critical_count`, `high_count`, `findings_count`, `max_severity`,
`security_audit_passed`, `report_json`, `report_html`, `sarif_file`,
`published`, `summary` (Markdown) and `exit_code`.

```yaml
      - id: altanix
        uses: mysma-9403/altanix@v0
      - if: steps.altanix.outputs.critical_count != '0'
        run: echo "::warning::${{ steps.altanix.outputs.critical_count }} critical finding(s)"
```

## What the job produces

- One pull request review with inline comments (refreshed in place on new
  commits, older revisions collapsed), submitted as a comment or as "Request
  changes" depending on `request_changes_on`.
- Workflow annotations on the changed lines (`error` for CRITICAL and HIGH,
  `warning` for MEDIUM, `notice` for LOW and for run notices).
- A job summary with the same Markdown as the review.
- JSON and HTML reports in `report_dir`; upload them with
  `actions/upload-artifact` if you want to keep them.
- Optionally SARIF in the Security tab.

The gate (`fail_on`) is enforced after SARIF upload, so the upload happens even
when the job fails. Exit code 2 (the review could not run) fails the step
immediately.

## Commands in pull request comments

With `issue_comment` among the workflow triggers, anyone with write access can
talk to the reviewer in the conversation:

| Comment | Effect |
| --- | --- |
| `/altanix review [--no-verify] [--no-incremental] [--profile strict]` | review again (only these switches are accepted from comments) |
| `/altanix ask <question>` | an answer grounded in the diff, with `file:line` citations |
| `/altanix describe` | refresh the Altanix summary section of the description |
| `/altanix help` | list the commands |

```yaml
on:
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
  issue_comment:
    types: [created]

permissions:
  contents: read
  pull-requests: write
  issues: write

jobs:
  review:
    if: ${{ github.event_name != 'issue_comment' || (github.event.issue.pull_request && startsWith(github.event.comment.body, '/altanix')) }}
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: mysma-9403/altanix@v0
        with:
          gemini_api_key: ${{ secrets.GEMINI_API_KEY }}
          labels: true
```

The command step reacts with 👀 when it starts and 🚀 when it is done; the
regular review, SARIF upload and gate steps are skipped on comment events.

## Verification on the runner

The scan runs where the repository is checked out, so proposals are checked
against the real files before they are published:

- **Code suggestions** are applied to a temporary copy of the file and parsed
  with the syntax checker available on the runner (`rustfmt`, `python3 -m
  py_compile`, `node --check`, `ruby -c`, `php -l`, `gofmt`; with the `ast`
  build, tree-sitter for 13 languages). A suggestion that breaks the file is
  withheld and the comment says so.
- **Generated tests** are executed when the job passes `--run-generated-tests`
  (through `extra_args`): the file is written into the checkout, run with its
  framework (pytest, jest, vitest, mocha, go test, cargo test, rspec, phpunit),
  then removed. Failing tests are dropped from the review, the others carry a
  `verification` outcome in the JSON. `ALTANIX_TEST_TIMEOUT_SECS` (default 120)
  bounds each run.

## Incremental re-reviews

Every published review records the commit it looked at (a hidden
`<!-- altanix-head: … -->` marker). When a pull request gets new commits, the
next run asks GitHub which files changed since that commit and sends only
those to the model; the deterministic analyzers still cover the whole diff,
earlier inline comments are kept, duplicates are skipped and comments whose
finding disappeared are listed under "Resolved since the previous review".
Disable with `--no-incremental` or `ALTANIX_INCREMENTAL=0`.

## Large pull requests

GitHub refuses to render the unified diff of pull requests with more than 300
files or roughly 20,000 changed lines. Altanix then rebuilds the diff from the
pull request files API (up to 3,000 files); files whose patch GitHub withholds
are listed as skipped binaries. The character budget (`max_diff_chars`) still
applies, so the review names the files it could not read.

## Pull requests from forks

GitHub gives `pull_request` jobs from forks a read-only token and no secrets.
Altanix detects the missing write permission, keeps the job green, writes the
review to the job summary and annotations, and reports the situation. If you
want inline comments on fork PRs, run the action in a `pull_request_target`
workflow and check out the PR head explicitly; read GitHub's guidance on the
security implications first.

## Self-hosted models in CI

```yaml
      - uses: mysma-9403/altanix@v0
        with:
          llm_base_url: http://ollama.internal:11434/v1
          model: qwen2.5-coder:32b
```

The diff never leaves your infrastructure; only package names of changed lock
files are sent to OSV.dev.

## GitLab CI

```yaml
altanix:
  image: ghcr.io/mysma-9403/altanix:latest
  script:
    - altanix review-mr --project-id "$CI_PROJECT_PATH" --mr "$CI_MERGE_REQUEST_IID" --base-url "$CI_SERVER_URL" --fail-on high
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
```

Set `GITLAB_TOKEN` (API scope) and a model key as CI variables.
