# Security policy

## Supported versions

The latest release on the `main` branch receives security fixes.

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's private
vulnerability reporting on this repository ("Security" tab, "Report a
vulnerability"). You will get an acknowledgement within a few days and a fix or
a mitigation plan as soon as possible.

## What Altanix does with your code

- The CLI reads the diff you point it at and, only when a model is configured,
  sends the decorated diff plus a short repository context to that model
  (Google Gemini, or any OpenAI-compatible endpoint you choose, including a
  local Ollama or vLLM). Without a model nothing leaves your machine except the
  package names of changed lock files, which are checked against OSV.dev.
- Generated, vendored, binary and lock files are never sent to a model, and a
  character budget caps what is sent.
- The optional self-hosted server records model inputs and outputs only when
  `ALTANIX_RECORD_TRAINING_DATA=1` is set.
- Reports are written to the paths you choose; caches live in the platform
  cache directory (`ALTANIX_CACHE_DIR`).
