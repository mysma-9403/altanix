## What changes and why

<!-- One paragraph. Link the issue if there is one. -->

## How it was verified

- [ ] `cargo test` (and `cargo test --features server` when the server changed)
- [ ] `cargo clippy --all-targets -- -D warnings`
- [ ] `cargo fmt --all`
- [ ] For analyzer changes: a regression test for the true positive and one for the avoided false positive

## Example finding (analyzer or prompt changes)

<!-- Paste a before/after finding on a small diff, or "n/a". -->
