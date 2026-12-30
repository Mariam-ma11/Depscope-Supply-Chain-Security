#!/usr/bin/env bash
# Build the existing frontend/API/worker; no deployment, secrets, or sudo.
set -euo pipefail
cd "$(dirname "$0")/../.."
out="${1:?provide new absolute build output directory}"
[[ "$out" = /* && ! -e "$out" ]] || { echo "Use an unused absolute directory"; exit 2; }
umask 077
mkdir -p "$out/bin" "$out/backend" "$out/web" "$out/config"
(cd backend; for app in api phase5worker phase5invite migrate; do go build -trimpath -o "$out/bin/$app" "./cmd/$app"; done)
cp -R backend/migrations "$out/backend/"
(cd frontend-phase3; npm ci --no-audit --no-fund; npm test; npm run build)
cp -R frontend-phase3/dist/. "$out/web/"
cp release/phase5-deploy/{Caddyfile,*.service,*.timer,*.env.example,security_gate.py} "$out/config/"
echo "Build ready; install using operator deployment guide. No server was changed."
