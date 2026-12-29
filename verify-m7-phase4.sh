#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
case "${1:-}" in
  ""|--full) ;;
  *) echo 'Usage: bash verify-m7-phase4.sh [--full]' >&2; exit 2 ;;
esac
python3 -B backend/scripts/m7_phase4_smoke.py
(cd frontend-phase3 && node --test tests/*.test.mjs)
if ! command -v go >/dev/null || ! go version 2>/dev/null | grep -q '^go version go'; then
  echo 'BLOCKED: Go compiler unavailable; Go, binary smoke and deployment checks not run.' >&2
  exit 2
fi
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
(cd backend && go test -race ./internal/githubintegration -count=1 -v && go vet ./internal/githubintegration ./cmd/m7-webhook-server ./cmd/m7-github-connect && go build -trimpath -o "$tmp/m7" ./cmd/m7-webhook-server && go test ./internal/githubintegration -run '^$' -bench '^BenchmarkM7Phase4' -benchtime=100ms)
python3 -B backend/scripts/m7_phase4_smoke.py --binary "$tmp/m7"
if [[ "${1:-}" == --full ]]; then
  bash backend/scripts/m7_phase3_docker_smoke.sh
  bash verify.sh
fi
echo 'PASS: requested M7 checks (synthetic local delivery; not live GitHub or deployment).'
