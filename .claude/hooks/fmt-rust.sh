#!/usr/bin/env bash
# PostToolUse (Edit|Write): rustfmt the edited file if it is Rust.
set -euo pipefail
f=$(jq -r '.tool_input.file_path // empty')
[[ "$f" == *.rs && -f "$f" ]] || exit 0
rustfmt --edition 2024 "$f" 2>&1 >&2 || true
