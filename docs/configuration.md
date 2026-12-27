# Configuration

Altanix reads settings from four places. The first one that defines a value
wins:

1. command-line flags (`altanix scan --help`),
2. environment variables,
3. `.altanix.yml` in the repository root (also `.altanix.yaml`, `altanix.yml`, `.github/altanix.yml`),
4. built-in defaults.

`altanix init` writes a fully commented starter file. Unknown keys in the file
are ignored but reported as warnings, with a hint when a known key is close
(`min_confidance` → `min_confidence`).

## `.altanix.yml`

| Key | Type | Default | Flag / environment variable | Meaning |
| --- | --- | --- | --- | --- |
| `language` | `en` `pl` `de` `es` `fr` `auto` | `en` | `--language`, `ALTANIX_LANGUAGE` | Language of comments, summaries and reports. `auto` lets the model follow the repository. |
| `min_confidence` | 0.0-1.0 | `0.80` | `--min-confidence`, `ALTANIX_MIN_CONFIDENCE` | Findings below this confidence are never published. Deterministic findings carry fixed confidences between 0.80 and 0.90. |
| `fail_on` | `none` `low` `medium` `high` `critical` | `none` (action: `critical`) | `--fail-on`, `ALTANIX_FAIL_ON` | Exit with code 1 when a finding of at least this severity exists. |
| `request_changes_on` | severity or `none` | `none` | `--request-changes-on`, `ALTANIX_REQUEST_CHANGES_ON` | Submit the GitHub review as "Request changes" at this severity; otherwise every review is a neutral comment. |
| `ignore` | list of globs | `[]` | `--ignore GLOB` (repeatable) | Paths that never reach the reviewer. gitignore-like: `dir/` means the whole directory, a pattern without `/` matches at any depth. Generated, vendored, binary and lock files are always skipped. |
| `rules` | list of strings | `[]` | `--rule TEXT` (repeatable) | Repository invariants injected into every prompt. `never suggest X` also suppresses comments mentioning X and rejects code suggestions containing it; `no unwrap` and `no clone` reject suggestions that add them. |
| `guidelines` | multi-line string | none | | Free-form architecture notes appended to the repository context of every prompt. |
| `llm.provider` | `auto` `gemini` `openai-compatible` `none` | `auto` | `--llm-provider`, `ALTANIX_LLM_PROVIDER` | `auto` uses an OpenAI-compatible endpoint when `LLM_BASE_URL` is set and Gemini when `GEMINI_API_KEY` is set (in that order); `none` disables the LLM stages. |
| `llm.model` | string | provider default | `--model`, `ALTANIX_MODEL`, `GEMINI_MODEL`, `LLM_MODEL` | Model name. |
| `llm.base_url` | URL | none | `--llm-base-url`, `LLM_BASE_URL` | OpenAI-compatible chat completions endpoint. |
| `llm.api_key_env` | string | none | `--llm-api-key`, `LLM_API_KEY`, `--gemini-api-key`, `GEMINI_API_KEY` | Name of the environment variable that holds the key (keys never belong in the file). |
| `llm.timeout_secs` | integer | `90` | `ALTANIX_LLM_TIMEOUT_SECS` | Per-request timeout. |
| `llm.stage_models` | map | none | | Model per stage (`triage`, `review`, `security`, `docs`, `tests`, `verify`), e.g. a cheap model for triage and a strong one for security. `--model` overrides all of them. |
| `llm.price_per_million_input_tokens`, `llm.price_per_million_output_tokens` | number | none | `ALTANIX_PRICE_PER_MILLION_INPUT`, `ALTANIX_PRICE_PER_MILLION_OUTPUT` | USD prices that turn the token report into an estimated cost per review. |
| `stages.triage` … `stages.verify` | booleans | all `true` | `--no-docs`, `--no-tests`, `--no-verify` | Enable or disable individual LLM stages. `verify` is the second pass that withdraws model findings the diff does not support. |
| `max_diff_chars` | integer | `160000` | `--max-diff-chars`, `ALTANIX_MAX_DIFF_CHARS` | Character budget for the decorated diff sent to the model. Larger diffs are trimmed by priority (source files first) and the omitted files are listed in the review. |
| `max_comments` | integer | unlimited | `--max-comments` | Cap on inline comments; the rest stays in the JSON and SARIF reports and a notice says how many were held back. |
| `profile` | `strict` `balanced` `relaxed` | `balanced` | `--profile`, `ALTANIX_PROFILE` | Presets: strict reports from confidence 0.70, balanced from 0.80, relaxed from 0.90 with at most 10 comments. Explicit `min_confidence`/`max_comments` win. |
| `path_instructions` | list of `{path, instructions}` | `[]` | | Reviewer instructions sent to the model only when a changed file matches the glob (`src/api/**`). |
| `labels` | boolean | `false` | `ALTANIX_LABELS` | Apply `size/*` and `altanix:<category>` labels to the pull request. |
| `approve_on_clean` | boolean | `false` | `ALTANIX_APPROVE_ON_CLEAN` | Submit APPROVE when no MEDIUM-or-worse finding exists and the security audit passed. |
| `update_pr_description` | boolean | `false` | `ALTANIX_UPDATE_PR_DESCRIPTION` | Maintain an Altanix summary section at the end of the pull request description. |
| `skip_drafts` | boolean | `false` | `ALTANIX_SKIP_DRAFTS` | Do not review draft pull requests. |
| `pr_checks` | map | see below | | Deterministic hygiene checks: `max_changed_lines` (800), `title_pattern` (regex), `description_min_chars`, `require_changelog`, `max_file_bytes_added` (1 MB), `flag_binary_files`, `size_labels`. Results appear as notices. |
| `baseline` | path | `.altanix-baseline.json` when present | `--baseline`, `ALTANIX_BASELINE`; `--update-baseline` writes it | Known findings that are not reported again (see below). |

## Other environment variables

| Variable | Purpose |
| --- | --- |
| `GITHUB_TOKEN` | Reading the pull request diff and publishing the review. Set automatically in GitHub Actions. |
| `GITHUB_REPOSITORY`, `GITHUB_BASE_REF`, `GITHUB_REF` | Set by GitHub Actions; used to find the repository, base branch and pull request number. |
| `GITHUB_API_URL` | GitHub Enterprise Server API endpoint (set automatically on GHES runners). |
| `GEMINI_BASE_URL` | Alternative Gemini API root (a proxy or gateway); default `https://generativelanguage.googleapis.com`. |
| `ALTANIX_CACHE_DIR` | Where repository graph snapshots, learned rules and cached model answers are kept (default: platform cache directory). |
| `ALTANIX_LLM_CACHE` | `0` disables the disk cache of model answers (also `--no-cache`); identical prompts are otherwise answered from the cache for 7 days. |
| `ALTANIX_PROMPTS_DIR` | Directory with prompt overrides; files are named like the embedded prompts (`01_triage_prompt.md`, …). |
| `RUST_LOG` | Log filter, e.g. `altanix=debug`. `-v` / `-q` adjust the default. |

## Diff sources

| Flag | Diff |
| --- | --- |
| default | `git diff <base>...HEAD` where `<base>` is `--base`, `GITHUB_BASE_REF`, the remote default branch (`origin/HEAD`), or the first of `origin/main`, `origin/master`, `origin/develop`, `main`, `master`, `develop`. Inside GitHub Actions with `--repo`/`--pr` the diff comes from the GitHub API instead. |
| `--local` | uncommitted changes (`git diff HEAD`; in a repository without commits, the staged files) |
| `--staged` | staged changes |
| `--diff-file FILE` | a unified diff |
| `--diff-source github` | always fetch the pull request diff from the API |

## Other outputs and inputs

| Flag | Purpose |
| --- | --- |
| `--import-sarif FILE` (repeatable) | Merge results of other tools (semgrep, eslint, ruff, gosec, trivy …) from SARIF 2.1.0 files into the review as deterministic findings, anchored to the diff. |
| `--code-quality-output FILE` | Write a GitLab Code Quality report for merge request widgets. |
| `--profile strict\|balanced\|relaxed` | Review preset (see `profile`). |

Outside a git repository only `--diff-file` works; the other modes exit with
code 2 and say so.

## Suppressing findings on purpose

Two mechanisms, both reported in the review's notices so nothing disappears
silently:

- **Inline markers** in the changed code, in any comment syntax:
  `// altanix-ignore` silences every finding on that line,
  `// altanix-ignore: CWE-89, SECURITY` only the listed CWE ids or categories,
  `// altanix-ignore-next-line -- reason` the following line, with a justification
  that is shown in the logs.
- **A baseline file** for adopting Altanix in an existing repository:
  `altanix scan --update-baseline` writes the current findings to
  `.altanix-baseline.json` (or `--baseline FILE`, `ALTANIX_BASELINE`,
  `baseline:` in `.altanix.yml`) and exits 0; later scans pick the default file
  up automatically and skip findings whose signature (path, category, CWE and
  headline without line numbers) is listed. Commit the file next to
  `.altanix.yml`.

## Project rules in practice

```yaml
rules:
  - "never suggest Box<dyn Read>; PacketIter borrows &[u8] zero-copy"
  - "never suggest replacing tokio::sync::Mutex with std::sync::Mutex in async code"
  - "no unwrap in src/ outside tests"
```

Rules are shown to the model as mandatory, matched against generated comments
(the phrase after `never suggest` is looked up case-insensitively) and against
code suggestions before publication.
