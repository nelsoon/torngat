#!/usr/bin/env bash
# Runs the same checks as .github/workflows/ci.yml, one after the other (CI runs them as parallel
# jobs, and the tests in three partitions that together are the whole run). Run before pushing.
# scripts/test-ci-workflow.sh checks that every command here is run once by a job of ci.yml.
# Needs the tpm2-tss development files (pkg-config tss2-esys) and swtpm for the TPM tests.
set -euo pipefail
cd "$(dirname "$0")/.."
# As CI and the release build: AWS-LC from its source, never a system install (scripts/release/build-binaries.sh).
export AWS_LC_SYS_USE_SYSTEM=0
unset AWS_LC_SYS_USE_SYSTEM_x86_64_unknown_linux_gnu
if ! pkg-config --exists tss2-esys; then
  echo "ci-local: pkg-config cannot find tss2-esys (install libtss2-dev or set PKG_CONFIG_PATH)" >&2
  exit 1
fi
scripts/test-push-guard.sh | grep -v '^ok'
scripts/test-swtpm.sh | grep -v '^ok'
scripts/test-simplify-gate.sh | grep -v '^ok'
scripts/test-shell-write-guard.sh
scripts/test-gate-workflows.sh
scripts/test-image-keys.sh | grep -v '^ok'
scripts/test-release-name.sh | grep -v '^ok'
scripts/test-boot-check.sh | grep -v "^ok"
scripts/test-release-workflow.sh | grep -v '^ok'
scripts/test-ci-workflow.sh | grep -v '^ok'
scripts/test-ci-mtimes.sh | grep -v '^ok'
scripts/test-notes-map-test.sh | grep -v '^ok'
scripts/test-integrity-test.sh | grep -v '^ok'
scripts/test-notes-map.sh | grep -v '^ok'
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo clippy -p torngatd --no-default-features --locked -- -D warnings
scripts/test-no-schemas.sh | grep -v '^ok'
# A TPM test fails, not skips, when the swtpm variables are missing (as in CI).
export TORNGAT_REQUIRE_TPM=1
# The trap first: a start that fails before swtpm runs leaves none. One that fails after it
# (before this shell has its owner) leaves it running, and the stop names its pid to kill.
trap 'scripts/swtpm.sh stop' EXIT
# Not eval of a command substitution: it returns 0 when the start fails, and the TPM tests would skip and pass.
out=$(scripts/swtpm.sh start)
eval "$out"
if cargo nextest --version >/dev/null 2>&1; then
  cargo nextest run --workspace --all-features --locked
  cargo test --workspace --all-features --locked --doc
else
  echo "ci-local: cargo-nextest is not installed (cargo install cargo-nextest --locked): running cargo test instead (CI runs nextest)" >&2
  cargo test --workspace --all-features --locked
fi
cargo deny check
skipped=""
if command -v corepack >/dev/null || command -v pnpm >/dev/null; then
  scripts/web-check.sh
else
  skipped=", but the checks of web/ were skipped: neither corepack nor pnpm is installed (CI runs them)"
fi
if command -v go >/dev/null; then
  scripts/formulas-check.sh
else
  skipped+=", but the checks of formulas/ were skipped: Go is not installed (CI runs them)"
fi
echo "ci-local: all checks passed$skipped"
