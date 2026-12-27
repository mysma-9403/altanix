# Self-hosted bot (optional)

The `server` cargo feature adds `altanix serve`: an axum web server that
receives GitHub App webhooks, queues and debounces pull request events, runs the
same review pipeline as the CLI and publishes the result as the bot account.
It also exposes a small dashboard and remembers rules taught with
`@your-bot learn: rule` comments.

The self-hosted bot has no plans, trials or billing: every installation is
active as soon as the GitHub App is installed, and every review uses the
server-wide model key (`GEMINI_API_KEY`, or `LLM_BASE_URL` with
`LLM_API_KEY`). Installations cannot store their own model keys; per-installation
settings are limited to the comment language, the confidence threshold and
custom security rules.

The CLI, the GitHub Action and the MCP server do not need it.

## Build and run

The Linux release binaries and the `ghcr.io/mysma-9403/altanix` image are built
with the `server` feature, so `altanix serve` is available there out of the box.
On other platforms build it yourself:

```bash
cargo build --release --features server
./target/release/altanix serve --port 3000 --host 0.0.0.0
```

or with Docker (the image is built with the feature enabled):

```bash
cd deploy
cp .env.example .env     # fill in the values
docker compose up -d
```

## GitHub App setup

1. Create a GitHub App (Settings → Developer settings → GitHub Apps).
   - Webhook URL: `https://your-host/api/webhooks/github`
   - Webhook secret: a long random string (`openssl rand -hex 32`)
   - Repository permissions: Pull requests (read and write), Checks (read and
     write), Contents (read)
   - Subscribe to events: Pull request, Issue comment
2. Generate a private key (`.pem`) and note the App ID.
3. Install the app on the repositories you want reviewed.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `GITHUB_APP_ID` | App ID |
| `GITHUB_APP_PRIVATE_KEY_PATH` | Path to the `.pem` file |
| `GITHUB_WEBHOOK_SECRET` | Webhook secret (comma-separated list accepted during rotation) |
| `GEMINI_API_KEY` | Server-wide model key, used for every installation |
| `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY` | OpenAI-compatible endpoint used before Gemini |
| `ALTANIX_DATA_DIR` | Persistent state (tenants, repository memory); default `data` |
| `ALTANIX_RECORD_TRAINING_DATA` | `1` to record model inputs and outputs for later fine-tuning; off by default |
| `RUST_LOG` | Log filter, e.g. `warn,altanix=info` |

Keep the private key and secrets out of the repository (`.gitignore` already
excludes `*.pem`, `.env`, `secrets/` and `data/`).

## Operations

- `GET /health` reports status.
- The queue debounces rapid pushes (`--debounce-secs`, default 15) and cancels
  reviews superseded by a newer commit.
- Old review revisions are collapsed in place on the pull request so the
  conversation stays readable.
