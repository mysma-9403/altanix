#!/usr/bin/env bash
# Runs exactly what CI runs: formatting, clippy for both feature sets, and the
# test suites. Use it before every push: `scripts/check.sh`.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== rustfmt"; cargo fmt --all -- --check
echo "== clippy (default)"; cargo clippy --all-targets -- -D warnings
echo "== clippy (server)"; cargo clippy --all-targets --features server -- -D warnings
echo "== tests (default)"; cargo test --locked --quiet
echo "== tests (server)"; cargo test --locked --features server --quiet
if command -v ruby >/dev/null 2>&1; then
  echo "== workflow YAML"
  for f in .github/workflows/*.yml action.yml; do ruby -ryaml -e "YAML.load_file('$f')"; done
fi
echo "all checks passed"
