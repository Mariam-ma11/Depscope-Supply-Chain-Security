#!/usr/bin/env bash
# Local, opt-in: real scanners against an isolated fixture, never an existing DB.
set -euo pipefail
cd "$(dirname "$0")"
root="$(pwd -P)"
case "${1:-}" in
  ""|--live-only) ;;
  *) echo 'Usage: bash verify-phase4-live.sh [--live-only]' >&2; exit 2 ;;
esac
umask 077
for bin in docker go node npm python3 git openssl curl syft osv-scanner gitleaks trivy; do
  command -v "$bin" >/dev/null || { echo "BLOCKED: missing $bin"; exit 2; }
done
go version | grep -q '^go version go' || { echo 'BLOCKED: Go compiler unavailable'; exit 2; }
docker info >/dev/null 2>&1 || { echo 'BLOCKED: start Docker Desktop'; exit 2; }
logs="$(mktemp -d "$root/checks.XXXXXXXX")"
printf 'Private logs: %s\n' "$logs"
db='' api_pid='' ui_pid='' fixture=''
cleanup() {
  [[ -z "$ui_pid" ]] || { kill "$ui_pid" 2>/dev/null || true; wait "$ui_pid" 2>/dev/null || true; }
  [[ -z "$api_pid" ]] || { kill "$api_pid" 2>/dev/null || true; wait "$api_pid" 2>/dev/null || true; }
  [[ -z "$db" ]] || docker rm -fv "$db" >/dev/null 2>&1 || true
  rm -f "$logs/token"
  [[ -z "$fixture" ]] || rm -rf -- "$fixture"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
# No inherited development/production identity or configuration.
unset DEPSCOPE_DEV_USER_ID DEPSCOPE_DEMO_API_TOKEN DEPSCOPE_READER_OWNER_ID DEPSCOPE_READER_SHA256 DEPSCOPE_READER_EXPIRES MIGRATIONS_PATH
export APP_ENV=test DEPSCOPE_REAL_SCAN_ENABLED=false DEPSCOPE_M2_INTEGRATION_ENABLED=false DEPSCOPE_M6_INTEGRATION_ENABLED=false
unset DEPSCOPE_M6_TRUSTED_GO
export HTTP_PORT=8090 ALLOWED_ORIGINS=http://127.0.0.1:5178
# Reject an existing API before any local request is made.
python3 - <<'PY'
import socket
with socket.socket() as s:
    try: s.bind(("127.0.0.1",8090))
    except OSError: raise SystemExit("BLOCKED: port 8090 already in use; stop the other API")
PY
if [[ "${1:-}" != --live-only ]]; then
echo '1/4 Offline regression and isolated PostgreSQL/browser checks'
bash verify.sh --offline >"$logs/offline.log" 2>&1
python3 -B -m unittest discover -s backend/scripts -p 'test_m3_p4.py' -v >>"$logs/offline.log" 2>&1
bash verify.sh 2>&1 | tee "$logs/full.log"
fi
echo '2/4 Actual Gitleaks, signed webhook smoke and Go regression'
(cd backend && go test ./internal/scanners -run '^TestM4(RealGitleaksCLIIntegration|DetectionEngine|Phase3RealGitleaks)' -count=1 -v) 2>&1 | tee "$logs/gitleaks.log"
if [[ "${1:-}" != --live-only ]]; then
  bash verify-m7-phase4.sh 2>&1 | tee "$logs/m7.log"
  bash backend/scripts/m7_phase3_docker_smoke.sh 2>&1 | tee "$logs/m7-docker.log"
fi
echo '3/4 Disposable live test database and trusted scan fixture'
pass="$(openssl rand -hex 24)"
export POSTGRES_PASSWORD="$pass"
db="$(docker run -d --tmpfs /var/lib/postgresql/data -p 127.0.0.1::5432 -e POSTGRES_PASSWORD -e POSTGRES_DB=scanova_test postgres:16)"
unset POSTGRES_PASSWORD
for i in {1..60}; do
  if docker exec "$db" pg_isready -U postgres -d scanova_test >/dev/null 2>&1; then break; fi
  sleep 1
done
docker exec "$db" pg_isready -U postgres -d scanova_test >/dev/null
port="$(docker port "$db" 5432/tcp | sed -n 's/^127\.0\.0\.1://p')"
[[ "$port" =~ ^[0-9]+$ ]] || { echo 'Database port not found'; exit 1; }
export DATABASE_URL="postgres://postgres:$pass@127.0.0.1:$port/scanova_test?sslmode=disable"
unset pass
export M1_TEST_DATABASE_URL="$DATABASE_URL" M4_TEST_DATABASE_URL="$DATABASE_URL"
# Keep the workspace minimal: no user source, credentials or arbitrary repository code.
# OSV honors ignore rules. Do not nest the fixture beneath this repository's
# ignored checks.* log directory. Keep it in its own canonical Git worktree.
fixture="$(mktemp -d "${TMPDIR:-/tmp}/depscope-p4-fixture.XXXXXXXX")"
fixture="$(cd "$fixture" && pwd -P)"
mkdir -p "$logs/artifacts" "$logs/reports/Downloads" "$logs/bin"
cp backend/go.mod backend/go.sum "$fixture/"
# A Go source fixture with actual package imports and a known vulnerable npm
# lockfile. No dependency installation or source execution in the scan target.
cat > "$fixture/main.go" <<'GO'
package main

import (
    _ "github.com/gin-gonic/gin"
    _ "github.com/jackc/pgx/v5/stdlib"
)

func main() {}
GO
cat > "$fixture/package.json" <<'JSON'
{"name":"depscope-live-fixture","version":"1.0.0","private":true,"dependencies":{"lodash":"4.17.20"}}
JSON
cat > "$fixture/package-lock.json" <<'JSON'
{"name":"depscope-live-fixture","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"depscope-live-fixture","version":"1.0.0","dependencies":{"lodash":"4.17.20"}},"node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"}}}
JSON
git -C "$fixture" init -q
git -C "$fixture" add go.mod go.sum main.go package.json package-lock.json
git -C "$fixture" -c user.name=DEPSCOPE -c user.email=fixture@depscope.test -c commit.gpgsign=false commit -qm 'Trusted scan fixture'
export DEPSCOPE_SCAN_WORKSPACE="$fixture" DEPSCOPE_ARTIFACT_DIR="$logs/artifacts"
export DEPSCOPE_CONTAINER_IMAGE=alpine:3.17.1 REAL_TASK_TIMEOUT=480s
# Devseed must run BEFORE enabling the real orchestrator (it requires an owner).
(cd backend && go run ./cmd/migrate up && go build -o "$logs/bin/api" ./cmd/api && for member in 2 3 5 6; do go build -o "$logs/bin/m${member}verify" "./cmd/m${member}verify"; done) >"$logs/setup.log" 2>&1
DEPSCOPE_DEV_USER_ID="$(cd backend && go run ./cmd/devseed)"
export DEPSCOPE_DEV_USER_ID
export DEPSCOPE_DEMO_API_TOKEN="$(openssl rand -hex 32)"
printf '%s' "$DEPSCOPE_DEMO_API_TOKEN" > "$logs/token"
export DEPSCOPE_VERIFY_TOKEN_FILE="$logs/token"
export DEPSCOPE_REAL_SCAN_ENABLED=true DEPSCOPE_M2_INTEGRATION_ENABLED=true DEPSCOPE_M2_METADATA_MODE=online DEPSCOPE_M6_INTEGRATION_ENABLED=true
export DEPSCOPE_VERIFY_API=http://127.0.0.1:8090
(cd backend && exec "$logs/bin/api") >"$logs/live-api.log" 2>&1 &
api_pid=$!
for i in {1..60}; do
  kill -0 "$api_pid" 2>/dev/null || { echo 'API startup failed; see live-api.log'; exit 1; }
  if curl --silent --fail "$DEPSCOPE_VERIFY_API/ready" >/dev/null; then break; fi
  sleep 1
done
curl --silent --fail "$DEPSCOPE_VERIFY_API/ready" >/dev/null
DEPSCOPE_VERIFY_PROJECT="$(python3 - <<'PY'
import json, os, urllib.request
req=urllib.request.Request(os.environ["DEPSCOPE_VERIFY_API"]+"/api/v1/projects",data=json.dumps({"name":"Phase 4 live fixture","repository_url":"https://github.com/example/fixture"}).encode(),headers={"Authorization":"Bearer "+os.environ["DEPSCOPE_DEMO_API_TOKEN"],"Content-Type":"application/json"},method="POST")
with urllib.request.urlopen(req,timeout=20) as response:
    print(json.load(response)["project"]["id"])
PY
)"
export DEPSCOPE_VERIFY_PROJECT
echo '4/4 Authenticated real scans: OSV, Syft, Gitleaks, Trivy, risk reconciliation'
export DEPSCOPE_M2_CONFIRM_LOCAL=yes DEPSCOPE_M3_CONFIRM_LOCAL=yes DEPSCOPE_M5_CONFIRM_LOCAL=yes DEPSCOPE_M6_CONFIRM_LOCAL=yes
export DEPSCOPE_M3_ROOT_PURL=pkg:golang/scanova/backend
for member in 2 3 5 6; do
  echo "Running M$member live verifier (new real scan)"
  if ! HOME="$logs/reports" "$logs/bin/m${member}verify" 2>&1 | tee "$logs/m${member}-live.log"; then
    failed_scan="$(sed -n 's/^Fresh scan: //p' "$logs/m${member}-live.log" | tail -1)"
    if [[ -n "$failed_scan" ]]; then
      python3 release/diagnose-phase4-live.py "$failed_scan" || true
    fi
    # Report only controlled persistence error categories, never raw API logs.
    python3 - "$logs/live-api.log" <<'PYDIAG'
import json, re, sys
for line in open(sys.argv[1]):
    try: d=json.loads(line)
    except ValueError: continue
    if d.get("msg")=="real_result_persistence_failed":
        kind,reason=d.get("scanner_type",""),d.get("reason","")
        if kind in ("dependency","sbom","secret","container") and re.fullmatch(r"[a-z0-9_]+",reason):
            print(f"Persistence {kind}: {reason}")
PYDIAG
    exit 1
  fi
done
export M8_SCAN_ID="$(sed -n 's/^Fresh scan: //p' "$logs/m6-live.log" | tail -1)"
[[ "$M8_SCAN_ID" =~ ^[0-9a-fA-F-]{36}$ ]] || { echo 'Missing real scan ID'; exit 1; }
echo '5/5 Browser with real scan and report download'
(cd frontend-phase3 && npm ci --no-audit --no-fund && npm run build && npx --no-install playwright install chromium) >"$logs/ui-setup.log" 2>&1
(cd frontend-phase3 && exec ./node_modules/.bin/vite preview --host 127.0.0.1 --port 5178 --strictPort) >"$logs/live-ui.log" 2>&1 &
ui_pid=$!
for i in {1..60}; do
  kill -0 "$ui_pid" 2>/dev/null || { echo 'UI startup failed'; exit 1; }
  if curl --silent --fail http://127.0.0.1:5178/ready >/dev/null; then break; fi
  sleep 1
done
curl --silent --fail http://127.0.0.1:5178/ready >/dev/null
(cd frontend-phase3 && ./node_modules/.bin/playwright test tests/live.spec.mjs --grep 'authenticated browser views and redacted report' --timeout 90000) 2>&1 | tee "$logs/live-browser.log"
echo 'PASS: live scanner/API/browser checks. Actual GitHub delivery and deployment are separate.' | tee "$logs/result.txt"
