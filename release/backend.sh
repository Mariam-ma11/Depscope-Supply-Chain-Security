#!/usr/bin/env bash
set -euo pipefail
mkdir /tmp/backend
cp -R /input/backend/. /tmp/backend/
cd /tmp/backend
rm -f .env
export GOMAXPROCS=3
go version
go mod download
go mod verify
if [[ "$DEPSCOPE_DEMO_MODE" != yes ]]; then
go vet ./...
go build ./...
go test -race -p 2 -count=1 ./...
fi
export DATABASE_URL="$M1_TEST_DATABASE_URL"
go run ./cmd/migrate up
go run ./cmd/migrate version
unset DATABASE_URL
if [[ "$DEPSCOPE_DEMO_MODE" != yes ]]; then
export M4_TEST_DATABASE_URL="$M1_TEST_DATABASE_URL"
go test -race -p 1 -count=1 -tags=integration -timeout 180s -v \
  -run '^(TestM1P4T0[23].*|TestPostgresSchemaIntegration|TestM13EndToEndSQL|TestM14DatabaseLifecycle|TestM15RealResultsPersistAtomically|TestM24ReportAtomicPersistenceAndOwnerScope|TestPersistRealRiskInsideTransaction|TestM4Phase3PostgresPersistence|TestM6RealScanRiskPostgresHTTP)$' \
  ./internal/database ./internal/router ./internal/orchestrator ./internal/m1risk ./internal/maliciouspackage
go test -p 1 -tags=integration -run '^$' -bench '^BenchmarkM1P4T05' -benchtime=2s -benchmem ./internal/router ./internal/orchestrator
fi
go build -o /tmp/api ./cmd/api
export APP_ENV=test HTTP_PORT=8090 ALLOWED_ORIGINS=http://127.0.0.1:5178 DATABASE_URL="$M1_TEST_DATABASE_URL"
uid=$(go run ./cmd/devseed)
export DEPSCOPE_DEV_USER_ID="$uid" DEPSCOPE_DEMO_API_TOKEN="$DEPSCOPE_RELEASE_TOKEN"
echo DEPSCOPE_BACKEND_READY
exec /tmp/api
