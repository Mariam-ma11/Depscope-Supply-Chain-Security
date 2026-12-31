#!/usr/bin/env bash
# Trusted host only. The sandbox remains offline throughout.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
root="${1:?Expected the absolute feed directory}"
[[ "$root" = /* && "$root" != / && -d "$root" && "$(realpath "$root")" = "$root" ]] || exit 2
check() {
 python3 - "$root" "$1" <<'PY'
import datetime as dt, json, hashlib, pathlib, re, subprocess, sys
root=pathlib.Path(sys.argv[1])
try:
    p=root/'manifest.json'
    if p.is_symlink() or p.stat().st_size>4096 or p.stat().st_mode & 0o022: sys.exit(1)
    d=json.loads(p.read_bytes())
    now=dt.datetime.now(dt.timezone.utc)
    def age(key):
        return (now-dt.datetime.fromisoformat(d[key].replace('Z','+00:00'))).total_seconds()
    if not -60<=age('created')<int(sys.argv[2]):sys.exit(1)
    if 'trivy_db_updated_at' in d:
        if not -60<=age('trivy_db_updated_at')<604800:sys.exit(1)
    elif int(sys.argv[2])<=86400:sys.exit(1)
    for key in ('catalog','intel'):
        f=pathlib.Path(d[key+'_path'])
        if f.resolve()!=f or root not in f.parents or not f.is_file():sys.exit(1)
        if hashlib.sha256(f.read_bytes()).hexdigest()!=d[key+'_sha256']:sys.exit(1)
    if not re.fullmatch('sha256:[0-9a-f]{64}',d['image']):sys.exit(1)
    subprocess.run(['docker','image','inspect',d['image']],stdout=subprocess.DEVNULL,check=True,timeout=30)
except Exception: sys.exit(1)
PY
}
if [[ "${2:-}" == --check ]]; then check 604800; exit; fi
if [[ "${2:-}" != --force ]] && check 86400; then exit 0; fi
echo "Refreshing eight OSV databases, Trivy and threat intelligence."
if bash release/phase5-deploy/refresh-advisories.sh "$root" && check 86400; then
 echo "Verified updated scanner feed."
 exit 0
fi
if check 604800; then
 echo "WARNING: Refresh failed. Using the last validated snapshot. Check its date in Reports." >&2
 [[ "${2:-}" != --force ]] && exit 0
fi
echo "Could not confirm a new feed. Inspect the download log before retrying." >&2
exit 1
