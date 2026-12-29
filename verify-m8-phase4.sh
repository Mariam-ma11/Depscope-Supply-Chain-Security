#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
case "${1:-}" in
  ""|--full) ;;
  *) echo 'Usage: bash verify-m8-phase4.sh [--full]' >&2; exit 2 ;;
esac
(cd frontend-phase3 && node --test tests/*.test.mjs && node tests/m8-benchmark.mjs && node tests/benchmark.mjs)
node release/check-viewer.mjs
if [[ "${1:-}" == --full ]]; then
  # Existing release runner runs typecheck/build, mock API and browser tests,
  # including the new M8 spec. Docker downloads may take time.
  bash verify.sh
  # Use installed project Playwright (or explicitly supplied local module/browser).
  (cd frontend-phase3 && npm ci --no-audit --no-fund)
  if [[ -z "${DEPSCOPE_CHROMIUM_PATH:-}" ]]; then
    (cd frontend-phase3 && npx --no-install playwright install chromium)
  fi
  node release/m8-viewer-browser.mjs
fi
echo 'PASS: requested M8 checks; real scanner and public hosting acceptance are separate.'
