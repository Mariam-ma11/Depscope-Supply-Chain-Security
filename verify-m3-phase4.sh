#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
(cd backend && python3 -B -m unittest discover -s scripts -p 'test_m3_p4.py' -v && go test ./internal/m3sbomcheck ./cmd/m3verify)
(cd frontend-phase3 && node --test tests/*.test.mjs)
(cd backend && python3 -B scripts/m3_p4_benchmark.py)
if [[ ${1:-} == --full ]]; then bash verify.sh; fi
