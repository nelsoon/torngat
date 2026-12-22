#!/usr/bin/env bash
# Every check of web/: what .github/workflows/web.yml runs, and scripts/ci-local.sh when
# corepack or pnpm is there. Needs the Node version web/.nvmrc names, the pnpm that
# web/package.json names (corepack fetches it), and Playwright's Chromium once, in web/:
#   corepack pnpm exec playwright install --only-shell chromium
set -euo pipefail
cd "$(dirname "$0")/../web"
if command -v corepack >/dev/null; then pnpm() { corepack pnpm "$@"; }; fi
pnpm install --frozen-lockfile
pnpm run format:check
pnpm run lint
pnpm run typecheck
pnpm run test
pnpm run build
pnpm run test:browser
pnpm audit
# Last: a licence that waits for the owner's decision does not hide the other results.
pnpm licenses list --json | node scripts/licences.js
