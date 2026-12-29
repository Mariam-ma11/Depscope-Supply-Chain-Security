#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/backend"
python3 -B -m unittest discover -s scripts -p 'test_m2*.py' -v
python3 -B scripts/m2_p4_t01_validate.py \
  --analysis scripts/fixtures/m2_phase4/analysis.synthetic.json \
  --source scripts/fixtures/m2_phase4/source.synthetic.json \
  --persisted scripts/fixtures/m2_phase4/pages.synthetic.json
echo 'PASS: M2 P4 T01 offline checks. Real scan validation is not included.'
