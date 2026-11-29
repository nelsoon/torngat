#!/usr/bin/env bash
# Stop: if Rust files changed, the agent may not finish while fmt or clippy fail.
# Exit 2 sends the output back to the agent. Tests stay with scripts/ci-local.sh (needs swtpm).
set -uo pipefail
input=$(cat)
[[ $(jq -r '.stop_hook_active // false' <<<"$input") == true ]] && exit 0
cd "$(git rev-parse --show-toplevel)"
changed=$( { git diff --name-only HEAD; git ls-files --others --exclude-standard; } | grep -E '\.rs$|Cargo\.(toml|lock)$' || true)
[[ -z "$changed" ]] && exit 0
if ! out=$(cargo fmt --all --check 2>&1); then
  echo "cargo fmt --check failed; run cargo fmt --all:" >&2; echo "$out" | tail -40 >&2; exit 2
fi
if ! out=$(cargo clippy --workspace --all-targets --all-features --locked -- -D warnings 2>&1); then
  echo "clippy failed; fix before finishing:" >&2; echo "$out" | grep -E '^(error|warning)|-->' | head -60 >&2; exit 2
fi
exit 0
