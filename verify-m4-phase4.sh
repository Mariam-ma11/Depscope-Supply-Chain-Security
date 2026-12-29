#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
(cd backend && go test ./internal/scanners ./pkg/scannercontract ./internal/orchestrator -run '^TestM4' -count=1 -v && go test ./internal/scanners -run '^$' -bench '^BenchmarkM4Phase4' -benchtime=100ms)
(cd frontend-phase3 && node --test tests/m4-p4.test.mjs)
if [[ ${1:-} == --full ]]; then
  command -v gitleaks >/dev/null || { echo 'BLOCKED: real Gitleaks missing'; exit 1; }
  : "${M4_TEST_DATABASE_URL:?Set disposable loopback scanova_test database URL}"
  (cd backend && go test -tags integration ./internal/orchestrator -run '^TestM4Phase3PostgresPersistence$' -count=1 -v)
  bash verify.sh
fi
