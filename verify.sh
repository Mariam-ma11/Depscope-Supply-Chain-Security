#!/usr/bin/env bash
# Disposable database. Only --demo publishes a port, bound to host loopback.
set -euo pipefail
cd "$(dirname "$0")"
if [[ ${1:-} == --offline ]]; then
  python3 -B -m unittest discover -s backend/scripts -p 'test_m2*.py' -v
  node release/check-viewer.mjs
  cd frontend-phase3
  node --test tests/*.test.mjs
  node tests/benchmark.mjs
  exit 0
fi
if ! command -v docker >/dev/null || ! docker info >/dev/null 2>&1; then
  echo 'Start Docker Desktop, then run bash verify.sh. For just Node and Python run bash verify.sh --offline.' >&2
  exit 2
fi
umask 077
pass=$(openssl rand -hex 20)
DEPSCOPE_RELEASE_TOKEN=$(openssl rand -hex 32)
export DEPSCOPE_RELEASE_TOKEN
export POSTGRES_PASSWORD="$pass"
export M1_TEST_DATABASE_URL="postgres://postgres:$pass@127.0.0.1:5432/scanova_test?sslmode=disable"
logs=$(mktemp -d "$PWD/checks.XXXXXXXX")
echo "Local test output in $logs"
db=''; api=''; ui=''
export DEPSCOPE_DEMO_MODE=no
publish=()
if [[ ${1:-} == --demo ]]; then
  export DEPSCOPE_DEMO_MODE=yes
  publish=(-p 127.0.0.1:5178:5178)
fi
cleanup() {
  if [[ -n "$ui" ]]; then docker rm -fv "$ui" >/dev/null 2>&1 || true; fi
  if [[ -n "$api" ]]; then docker logs "$api" >"$logs/backend.log" 2>&1 || true; docker rm -fv "$api" >/dev/null || true; fi
  if [[ -n "$db" ]]; then docker rm -fv "$db" >/dev/null || true; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
db=$(docker run -d ${publish[@]+"${publish[@]}"} --tmpfs /var/lib/postgresql/data -e POSTGRES_PASSWORD -e POSTGRES_DB=scanova_test postgres:16)
for i in {1..60}; do
  if docker exec "$db" pg_isready -h 127.0.0.1 -U postgres -d scanova_test >/dev/null; then break; fi
  sleep 1
done
docker exec "$db" pg_isready -h 127.0.0.1 -U postgres -d scanova_test
net="container:$db"
echo 'Preparing the isolated backend. The first run downloads dependencies.'
api=$(docker run -d --network "$net" -v "$PWD/backend:/input/backend:ro" -v "$PWD/release:/checks:ro" \
      -e DEPSCOPE_DEMO_MODE -e DEPSCOPE_RELEASE_TOKEN -e M1_TEST_DATABASE_URL golang:1.24-bookworm bash /checks/backend.sh)
for i in {1..600}; do
  docker logs "$api" >"$logs/backend.log" 2>&1
  if grep -q '^DEPSCOPE_BACKEND_READY' "$logs/backend.log"; then break; fi
  if [[ $(docker inspect --format '{{.State.Running}}' "$api") != true ]]; then
    tail -45 "$logs/backend.log"; exit 1
  fi
  if (( i % 15 == 0 )); then tail -2 "$logs/backend.log"; fi
  sleep 2
done
grep -q '^DEPSCOPE_BACKEND_READY' "$logs/backend.log" || { echo 'Go checks timed out'; exit 1; }
if [[ "$DEPSCOPE_DEMO_MODE" == yes ]]; then
  ui=$(docker run -d --network "$net" -v "$PWD/frontend-phase3:/input/frontend-phase3:ro" -v "$PWD/release:/checks:ro" -e DEPSCOPE_RELEASE_TOKEN node:22-bookworm bash /checks/demo.sh)
  for i in {1..300}; do
    if docker logs "$ui" 2>&1 | grep -q 'DEPSCOPE_DEMO_READY'; then break; fi
    if [[ $(docker inspect --format '{{.State.Running}}' "$ui") != true ]]; then docker logs "$ui"; exit 1; fi
    sleep 2
  done
  docker logs "$ui" 2>&1 | grep -q 'DEPSCOPE_DEMO_READY' || { echo 'Demo startup timed out'; exit 1; }
  printf 'Local mock demo at http://127.0.0.1:5178\nTemporary demo token: %s\nChoose the saved scan. Ctrl+C stops this disposable demo.\n' "$DEPSCOPE_RELEASE_TOKEN"
  docker wait "$ui" >/dev/null
  exit 0
fi
grep -E '^(BenchmarkM1P4|--- PASS: TestM1P4T0[23])' "$logs/backend.log"
docker run --rm --network "$net" --shm-size=512m -v "$PWD/frontend-phase3:/input/frontend-phase3:ro" \
  -v "$PWD/release:/checks:ro" -e DEPSCOPE_RELEASE_TOKEN mcr.microsoft.com/playwright:v1.56.1-noble bash /checks/dashboard.sh 2>&1 | tee "$logs/dashboard.log"
docker run --rm --network none -v "$PWD/backend/scripts:/scripts:ro" python:3.12-slim \
  python -B -m unittest discover -s /scripts -p "test_m2*.py" -v 2>&1 | tee "$logs/python.log"
echo 'PASS: release checks including browser mock scan. External scanner binaries were not exercised.' | tee "$logs/result.txt"
