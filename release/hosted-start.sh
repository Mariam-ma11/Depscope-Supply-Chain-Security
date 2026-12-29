#!/bin/sh
set -eu
[ "${APP_ENV:-}" = production ] && [ "${DEPSCOPE_REAL_SCAN_ENABLED:-}" = false ] && [ -n "${HOSTED_PREVIEW_TOKEN:-}" ] || exit 1
# The Blueprint creates a fresh database solely for this synthetic classroom fixture.
cd /app
/app/migrate up
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -q -f /app/hosted-fixture.sql >/dev/null
exec /app/hostedpreview
