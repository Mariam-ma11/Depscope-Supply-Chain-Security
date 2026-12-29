"""Build a bounded local advisory snapshot from official public feeds, no repository data."""
import argparse, csv, datetime as dt, gzip, hashlib, io, json, math, os, re, tempfile
from pathlib import Path

CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}\Z")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
MAX = 64 * 1024 * 1024
def date(s):
    if not isinstance(s,str) or not DATE.fullmatch(s):
        raise ValueError("invalid feed date")
    return dt.date.fromisoformat(s)
def load(kev, epss, today):
    with open(kev,"rb") as f:
        raw=f.read(MAX+1)
    if len(raw)>MAX: raise ValueError("KEV size")
    k=json.loads(raw)
    kd=k["dateReleased"][:10]
    if date(kd)>today or not isinstance(k["vulnerabilities"],list) or k["count"]!=len(k["vulnerabilities"]): raise ValueError("KEV metadata")
    known=set()
    for v in k["vulnerabilities"]:
        c=v["cveID"]
        if not CVE.fullmatch(c) or c in known: raise ValueError("KEV CVE")
        known.add(c)
    if not 100<=len(known)<=10000: raise ValueError("KEV incomplete")
    with gzip.open(epss,"rb") as f:
        raw=f.read(MAX+1)
    if len(raw)>MAX: raise ValueError("EPSS size")
    stream=io.StringIO(raw.decode("ascii"),newline="")
    header=stream.readline()
    m=re.search(r"score_date:(\d{4}-\d{2}-\d{2})",header)
    if not m: raise ValueError("EPSS date missing")
    ed=m.group(1)
    if not 0<=(today-date(ed)).days<=3: raise ValueError("EPSS stale or future")
    r=csv.DictReader(stream)
    if r.fieldnames!=["cve","epss","percentile"]: raise ValueError("EPSS columns")
    scores={}
    for row in r:
        c=row["cve"]; p=float(row["epss"]); q=float(row["percentile"])
        if not CVE.fullmatch(c) or c in scores or not all(math.isfinite(x) and 0<=x<=1 for x in (p,q)): raise ValueError("EPSS row")
        scores[c]=[p,q]
        if len(scores)>1000000: raise ValueError("EPSS limit")
    if len(scores)<100000: raise ValueError("EPSS incomplete")
    return {"schema":"depscope-intel-v1","retrieved":str(today),"kev_date":kd,"epss_date":ed,"kev":sorted(known),"epss":scores}
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--kev",required=True);p.add_argument("--epss",required=True);p.add_argument("--out",required=True)
    a=p.parse_args(); data=load(a.kev,a.epss,dt.datetime.now(dt.timezone.utc).date())
    b=json.dumps(data,separators=(",",":"),allow_nan=False).encode()
    if len(b)>MAX: raise ValueError("snapshot size")
    out=Path(a.out)
    fd,tmp=tempfile.mkstemp(dir=out.parent,prefix=".intel-")
    try:
        with os.fdopen(fd,"wb") as f: f.write(b)
        os.replace(tmp,out)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    print("KEV",len(data["kev"]),data["kev_date"],"EPSS",len(data["epss"]),data["epss_date"],"SHA256",hashlib.sha256(b).hexdigest())
if __name__=="__main__": main()
