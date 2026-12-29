#!/usr/bin/env bash
# Fast, offline suite. For the isolated actual Go/Postgres/browser suite: bash verify.sh
set -euo pipefail
cd "$(dirname "$0")"
mode=${1:---offline}
if [[ "$mode" != --offline && "$mode" != --full ]]; then
  echo 'Usage: bash verify-m2-phase4.sh [--offline|--full]' >&2
  exit 2
fi
bash verify-m2-p4-t01.sh
(
  cd backend
  python3 -B scripts/m2_p4_t02_review.py \
    --analysis scripts/fixtures/m2_phase4/analysis.synthetic.json \
    --source scripts/fixtures/m2_phase4/source.synthetic.json
  python3 -B scripts/m2_p4_t05_benchmark.py --repetitions 5
)
node release/check-viewer.mjs
(cd frontend-phase3 && node --test tests/*.test.mjs)
echo 'PASS: M2 Phase 4 offline validation. Go, SQL, real scanner and browser runs not included.'
if [[ "$mode" == --full ]]; then
  bash verify.sh
fi
