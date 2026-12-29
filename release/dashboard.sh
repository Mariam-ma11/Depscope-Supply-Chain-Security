#!/usr/bin/env bash
set -euo pipefail
mkdir /tmp/dashboard
cp -R /input/frontend-phase3/. /tmp/dashboard/
cd /tmp/dashboard
rm -f .env .env.*
npm ci --no-audit --no-fund
npm test
npm run build
node tests/benchmark.mjs
npm run dev &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
node --input-type=module <<'JS'
for(let n=0;n<60;n++){
  try{if((await fetch('http://127.0.0.1:5178/ready')).ok)process.exit(0)}catch{}
  await new Promise(done=>setTimeout(done,500));
}
throw Error('Timed out waiting for the proxied database readiness check');
JS
./node_modules/.bin/playwright test tests/release.spec.mjs tests/m2-p4-t04.spec.mjs tests/m8-p4.spec.mjs --timeout 90000
