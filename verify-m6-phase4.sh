#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
(cd backend/internal/maliciouspackage && go test engine.go analysis.go risk.go prioritization.go engine_test.go analysis_test.go risk_test.go prioritization_test.go m6_phase4_test.go -count=1 -v && go test engine.go analysis.go risk.go prioritization.go engine_test.go m6_phase4_test.go -run '^$' -bench '^BenchmarkM6Phase4' -benchtime=100ms)
(cd backend && go test ./internal/m6review)
(cd frontend-phase3 && node --test tests/*.test.mjs)
if [[ ${1:-} == --full ]]; then
 : "${M1_TEST_DATABASE_URL:?Set isolated scanova_test database URL}"
 (cd backend && go test -tags integration ./internal/maliciouspackage -run '^TestM6RealScanRiskPostgresHTTP$' -count=1 -v)
 bash verify.sh
fi
