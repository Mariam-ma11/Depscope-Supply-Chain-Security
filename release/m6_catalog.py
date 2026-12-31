"""Build an exact-version, metadata-only index from trusted OSV ecosystem ZIPs.
No packages are downloaded or executed. Ranges are deliberately not inferred.
"""
import argparse, collections, json, pathlib, re, zipfile
p=argparse.ArgumentParser()
p.add_argument("--db-root",required=True);p.add_argument("--out",required=True)
a=p.parse_args()
rows=set();truncated=False
mal=re.compile(r"MAL-[0-9]{4}-[0-9]{1,12}\Z")
name=re.compile(r"[A-Za-z0-9@][A-Za-z0-9._@/+~:-]{0,199}\Z")
version=re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~!:-]{0,99}\Z")
ecosystems=(("npm","npm"),("PyPI","pypi"),("Go","go"),("Maven","maven"),("NuGet","nuget"),("RubyGems","gem"),("crates.io","cargo"),("Packagist","composer"))
for ecosystem,normalized in ecosystems:
    if not (pathlib.Path(a.db_root)/ecosystem/"all.zip").is_file():
        truncated=True
        continue
    with zipfile.ZipFile(pathlib.Path(a.db_root)/ecosystem/"all.zip") as z:
        for info in sorted(z.infolist(),key=lambda x:x.filename):
            advisory=pathlib.PurePosixPath(info.filename).stem
            if not mal.fullmatch(advisory):continue
            if info.file_size>1_000_000:truncated=True;continue
            d=json.loads(z.read(info))
            if d.get("id")!=advisory or d.get("withdrawn"):continue
            for affected in d.get("affected",[]):
                pkg=affected.get("package",{});n=pkg.get("name","")
                if pkg.get("ecosystem")!=ecosystem or not name.fullmatch(n):continue
                for v in affected.get("versions",[]):
                    if isinstance(v,str) and version.fullmatch(v):
                        if len(rows)>=100000:truncated=True;break
                        rows.add((normalized,n,v,advisory))
counts=collections.Counter(); entries=[]
for ec,n,v,ad in sorted(rows):
    canonical=n.lower() if ec in ("npm","pypi","nuget","composer") else n
    if ec=="pypi":canonical=re.sub(r"[-_.]+","-",canonical)
    key=ec,canonical,v.removeprefix("v") if ec=="go" else v
    if counts[key]>=20:truncated=True;continue
    counts[key]+=1;entries.append(dict(ecosystem=ec,name=n,version=v,advisory=ad))
assert entries,"No exact-version MAL advisory evidence found"
data=json.dumps(dict(schema="m6-osv-mal-exact-v1",truncated=truncated,entries=entries),separators=(",",":")).encode()
assert len(data)<=32*1024*1024
pathlib.Path(a.out).write_bytes(data)
print("M6 exact-version catalog:",len(entries),"entries; truncated:",truncated)
