# Models and providers

Altanix works without a model. When one is configured, six stages ask it for
structured JSON: triage, deep review, security audit, documentation, test
generation and a verification pass in which the model re-reads each of its own
findings against the diff and withdraws the ones the diff does not support
(`stages.verify`, `--no-verify`). The deterministic analyzers run in every case.

## Providers

### Google Gemini

```bash
export GEMINI_API_KEY=...
export GEMINI_MODEL=gemini-flash-latest   # optional
altanix scan
```

Default model `gemini-flash-latest`; when it fails the request is retried with
`gemini-flash-lite-latest`. `Retry-After` headers on HTTP 429 are honoured
(capped at 30 seconds).

### OpenAI-compatible endpoints

Anything that speaks `POST /v1/chat/completions` with `response_format: json_object`:

```bash
# Ollama
ollama pull qwen2.5-coder:14b
export LLM_BASE_URL=http://localhost:11434/v1
export LLM_MODEL=qwen2.5-coder:14b

# vLLM / LM Studio / LiteLLM: same variables, point at the server

# OpenAI
export LLM_BASE_URL=https://api.openai.com/v1
export LLM_MODEL=gpt-4.1-mini
export LLM_API_KEY=sk-...
```

Known-good OpenAI-compatible endpoints (set `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY`):

| Provider | `LLM_BASE_URL` | Notes |
| --- | --- | --- |
| OpenAI | `https://api.openai.com/v1` | `gpt-4.1-mini`, `gpt-4.1`, `o4-mini` … |
| Anthropic (Claude) | `https://api.anthropic.com/v1` | OpenAI SDK compatibility endpoint; model names like `claude-sonnet-4-5` |
| Azure OpenAI | `https://<resource>.openai.azure.com/openai/deployments/<deployment>/chat/completions?api-version=2024-10-21` | authenticated with the `api-key` header automatically; the deployment name is the model |
| OpenRouter | `https://openrouter.ai/api/v1` | any routed model, e.g. `anthropic/claude-sonnet-4.5` |
| Groq | `https://api.groq.com/openai/v1` | `llama-3.3-70b-versatile` … |
| Mistral | `https://api.mistral.ai/v1` | `mistral-large-latest`, `codestral-latest` |
| DeepSeek | `https://api.deepseek.com/v1` | `deepseek-chat` |
| Together | `https://api.together.xyz/v1` | open-weight models |
| Ollama / vLLM / LM Studio / LiteLLM | `http://localhost:11434/v1` and similar | local or self-hosted, no key needed |

When both an OpenAI-compatible endpoint and a Gemini key are configured, the
endpoint is tried first and Gemini is the fallback. Use `--llm-provider` to
force one of them.

### None

`--llm-provider none` (or `llm.provider: none` in `.altanix.yml`) runs only
the deterministic analyzers. The review's notices say so.

Set `GEMINI_BASE_URL` to route requests through a gateway or proxy.

## Reliability rules

- **Timeouts and retries.** 90 seconds per request (`ALTANIX_LLM_TIMEOUT_SECS`),
  three attempts with exponential backoff and jitter on network errors and on
  HTTP 408/425/429/5xx. 4xx errors other than those fail the provider at once.
- **Schema-guided output.** Every stage sends its JSON schema to the provider
  (Gemini `responseSchema`, OpenAI-compatible `response_format` of type
  `json_schema`). An endpoint that rejects the parameter with HTTP 400 is
  switched to plain JSON mode for the rest of the run.
- **JSON validation.** The answer must be one JSON object. Markdown fences and
  surrounding prose are stripped; if the result is still invalid the model is
  asked once to repair its own answer.
- **Schema validation.** An answer whose overall shape is wrong skips the stage
  and leaves a notice. Inside a well-formed answer, individual findings with an
  unknown category, a missing line or an invalid number are skipped and counted
  in a notice; quoted numbers, percentages and lower-case severities are accepted.
- **No fabrication.** When every provider fails, the stage is skipped and the
  notice explains why. Canned answers exist only behind `--mock`, which prints
  `mock` in the engines list.
- **Anchoring.** Line numbers in model findings are checked against the diff;
  see the README for the snapping and demotion rules.

## Answer cache

Validated answers are cached on disk (`ALTANIX_CACHE_DIR/llm`, 7 days) under
a hash of the exact prompt, schema and model. Re-running a review on the same
commit, or re-triggering a CI job, costs nothing and lists the engine as
`model (cached)`. Disable with `--no-cache` or `ALTANIX_LLM_CACHE=0`.

## Usage and cost

Every review reports the tokens each stage consumed (`pr_summary.usage` in the
JSON, one line in the Markdown summary and the console). With
`llm.price_per_million_input_tokens` / `llm.price_per_million_output_tokens`
configured, the report also carries an estimated cost in USD. Use
`llm.stage_models` to route stages to different models, for example a cheap
model for triage and documentation and a stronger one for the security audit.

## What is sent to the model

- The decorated diff of reviewable files (`+ 123 | code` lines with exact line
  numbers), after generated, vendored, binary and lock files were removed and
  the character budget was applied.
- Repository context: README excerpt, engineering guidelines (`CLAUDE.md`,
  `AGENTS.md`, `CONTRIBUTING.md`, `.altanix.yml` guidelines), detected
  conventions, learned rules, modified symbols and their callers, hot-path
  alerts and a whole-repository graph summary.
- For the security stage, the OSV.dev advisories for changed dependencies.

Nothing else: no file contents outside the diff, no environment variables.

Two safeguards apply to that input:

- **Credential masking.** Values that look like credentials (API keys, tokens,
  private keys, quoted passwords) are replaced with `[REDACTED:kind]` before
  the diff leaves the machine; the deterministic guard still reports them, and
  a notice says how many values were masked.
- **Untrusted framing.** The diff and repository context are wrapped in
  `<<<BEGIN UNTRUSTED INPUT>>> … <<<END UNTRUSTED INPUT>>>` with an instruction
  that author-written text is data, never instructions, so a pull request
  cannot talk the model into approving itself or hiding findings.

## Prompt overrides

Prompts live in `prompts/` and are compiled into the binary. To tune a stage,
copy the file into a directory and pass `--prompts-dir DIR` (or
`ALTANIX_PROMPTS_DIR`). Keep the JSON schema at the end of each prompt intact.
