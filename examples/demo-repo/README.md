# Demo change

`PR_WALKTHROUGH.diff` is a small, deliberately flawed pull request against the
sources in `src/` and `migrations/`. It exercises several analyzers at once:

| File | What is wrong | Who catches it |
| --- | --- | --- |
| `src/payment_service.rs` | an async mutex guard stays held while the payment gateway is awaited | concurrency radar (`static`) |
| `src/event_bus.rs` | an unbounded channel is introduced | hot-path radar (summary alert) |
| `src/domain/order.rs` | domain code imports the Postgres infrastructure layer | architecture contracts (`contract`) |
| `migrations/20261119_orders_status.sql` | `ADD COLUMN ... NOT NULL` without a default | hot-path radar, LLM review when a model is configured |
| `src/user_lookup.rs` | a query parameter is interpolated into SQL text | taint analysis (`static`) |

Run it without any API key:

```bash
altanix scan --diff-file examples/demo-repo/PR_WALKTHROUGH.diff --llm-provider none --open
```

Add `--mock` to see the LLM stages with canned answers, or set
`GEMINI_API_KEY` / `LLM_BASE_URL` for a real model.

<!-- smoke test of the comment commands; safe to remove -->
