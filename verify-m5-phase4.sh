#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
(cd backend && go test ./internal/scanners ./pkg/scannercontract && go test ./internal/scanners -run '^TestM5' -count=1 -v && go test ./internal/scanners -run '^$' -bench '^BenchmarkM5Phase4' -benchtime=100ms)
(cd frontend-phase3 && node --test tests/*.test.mjs)
if [[ ${1:-} == --full ]]; then
 command -v trivy >/dev/null || { echo 'BLOCKED: Trivy missing'; exit 1; }
 : "${M1_TEST_DATABASE_URL:?Set disposable local test database URL}"
 (cd backend && go test -tags=m5live ./internal/scanners -run '^TestM5RealContainerVulnerabilityScan$' -count=1 -v && go test -tags integration ./internal/orchestrator -run '^TestM5LiveTrivy' -count=1 -v)
 bash verify.sh
fi
