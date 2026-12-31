#!/usr/bin/env bash
set -euo pipefail
# Run from trusted source checkout on dedicated linux/amd64 scanner host.
# No user projects or secrets are read by this job.
cd "$(dirname "$0")/../.."
root="${1:?provide absolute operator-managed feed directory}"
[[ "$root" = /* && "$root" != / && ! -L "$root" ]] || exit 2
umask 022
mkdir -p "$root"
[[ "$(realpath "$root")" = "$root" ]] || exit 2
exec 9>"$root/.refresh.lock"; flock -n 9 || exit 0
stage="$(mktemp -d "$root/.staging.XXXXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
bin="$stage/bin"; ctx="$stage/context"; mkdir -p "$ctx"
python3 release/install-phase4-scanners.py "$bin"
cp "$bin/"{syft,gitleaks,osv-scanner,trivy} "$ctx/"
mkdir -p "$ctx/runtime/etc" "$ctx/rules" "$ctx/osv-db/osv-scalibr"
printf 'depscope:x:65532:65532:Scanner:/tmp:/nonexistent\n' > "$ctx/runtime/etc/passwd"
printf 'depscope:x:65532:\n' > "$ctx/runtime/etc/group"
for scanner in syft gitleaks osv-scanner trivy; do
  ldd "$bin/$scanner" > "$stage/$scanner.ldd" 2>&1 || true
  if grep -q 'not found' "$stage/$scanner.ldd"; then exit 1; fi
  awk '$1 ~ /^\// {print $1} $2=="=>" && $3 ~ /^\// {print $3}' "$stage/$scanner.ldd" | while read -r lib; do cp -L --parents "$lib" "$ctx/runtime/"; done
done
printf '[extend]\nuseDefault = true\n' > "$ctx/rules/gitleaks.toml"
printf '# trusted empty override\n' > "$ctx/rules/osv.toml"
printf '{}\n' > "$ctx/rules/trivy.yaml"
touch "$ctx/rules/ignore"
for eco in npm Go PyPI Maven NuGet RubyGems crates.io Packagist; do
  mkdir -p "$ctx/osv-db/osv-scalibr/$eco"
  curl --fail --silent --show-error --location --proto =https --retry 4 --connect-timeout 30 --max-time 900 --max-filesize 500000000 "https://osv-vulnerabilities.storage.googleapis.com/$eco/all.zip" -o "$ctx/osv-db/osv-scalibr/$eco/all.zip"
  python3 - "$ctx/osv-db/osv-scalibr/$eco/all.zip" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    entries=z.infolist()
    if not entries or not any(i.filename.endswith(".json") for i in entries):
        raise ValueError("Empty advisory snapshot")
    if sum(i.file_size for i in entries)>4*1024**3 or any(i.file_size>64*1024**2 for i in entries):
        raise ValueError("Advisory snapshot exceeds integrity check limits")
    if z.testzip() is not None:
        raise ValueError("Corrupted advisory snapshot")
PY
done
mkdir -p "$ctx/trivy-db"
for attempt in 1 2 3; do
 if timeout 900 "$bin/trivy" image --cache-dir "$ctx/trivy-db" --download-db-only --db-repository public.ecr.aws/aquasecurity/trivy-db:2 --db-repository ghcr.io/aquasecurity/trivy-db:2; then break; fi
 [[ "$attempt" -lt 3 ]] || exit 1
 sleep $((attempt * 10))
done
python3 release/phase5-deploy/check-trivy-db.py "$ctx/trivy-db/db" > "$stage/trivy-updated"
find "$ctx/rules" "$ctx/osv-db" "$ctx/trivy-db" -type d -exec chmod 0755 {} +
find "$ctx/rules" "$ctx/osv-db" "$ctx/trivy-db" -type f -exec chmod 0444 {} +
generation="generation-$(date -u +%Y%m%dT%H%M%S)-$(basename "$stage" | cut -d. -f3)"
tag="depscope-p5-feed:$generation"
docker build -q -f release/phase5-m5-scanners.Dockerfile -t "$tag" "$ctx"
image="$(docker image inspect --format '{{.Id}}' "$tag")"
mkdir "$stage/output"
python3 release/m6_catalog.py --db-root "$ctx/osv-db/osv-scalibr" --out "$stage/output/mal.json"
curl -fsSL --proto =https --retry 4 --connect-timeout 30 --max-time 300 --max-filesize 20000000 https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json -o "$stage/kev.json"
curl -fsSL --proto =https --retry 4 --connect-timeout 30 --max-time 300 --max-filesize 64000000 https://epss.empiricalsecurity.com/epss_scores-current.csv.gz -o "$stage/epss.csv.gz"
python3 release/phase5_intel.py --kev "$stage/kev.json" --epss "$stage/epss.csv.gz" --out "$stage/output/intel.json"
chmod 0644 "$stage/output/"*.json
mv "$stage/output" "$root/$generation"
# The only activation point is an atomic rename, after all feeds validate.
python3 - "$root" "$generation" "$image" "$(cat "$stage/trivy-updated")" <<'PY'
import datetime,hashlib,json,os,pathlib,re,sys,tempfile
root=pathlib.Path(sys.argv[1]);folder=root/sys.argv[2];image=sys.argv[3]
assert re.fullmatch(r"sha256:[a-f0-9]{64}",image)
data={"trivy_db_updated_at":sys.argv[4],"created":datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),"image":image}
for name,file in (("catalog","mal.json"),("intel","intel.json")):
    p=folder/file
    data[name+"_path"]=str(p)
    data[name+"_sha256"]=hashlib.sha256(p.read_bytes()).hexdigest()
(folder/"generation.json").write_text(json.dumps({"image":image,"tag":"depscope-p5-feed:"+folder.name}))
fd,tmp=tempfile.mkstemp(dir=root,prefix=".manifest-")
try:
    with os.fdopen(fd,"w") as out:
        json.dump(data,out,separators=(",",":"));out.flush();os.fsync(out.fileno())
    os.chmod(tmp,0o644)
    os.replace(tmp,root/"manifest.json")
finally:
    if os.path.exists(tmp): os.unlink(tmp)
print("Published advisory generation",folder.name)
PY

# Opt-in, dedicated daemon only. Lock fd 9 remains held during cleanup.
if [[ -n "${DEPSCOPE_FEED_PRUNE_DAYS:-}" ]]; then
  python3 release/phase5-deploy/prune-feeds.py "$root" "${DEPSCOPE_FEED_PRUNE_DAYS}" "${DEPSCOPE_FEED_ACTIVE_ACK:-/var/lib/depscope-worker/work/feed-active}"
fi
