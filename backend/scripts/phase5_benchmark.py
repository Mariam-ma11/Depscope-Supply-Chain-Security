"""Disposable live six-scan queue benchmark; evaluates only explicitly labelled pairs."""
import concurrent.futures as cf
import datetime as dt
import io
import json
import os
import threading
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path

BASE = "http://127.0.0.1:8090/api/v1"
# Original small manifests, matched to explicit vulnerable/fixed labels in the supplied reference dataset (known-versions).
DATASET = Path(__file__).resolve().parents[2] / "dataset" / "expected.json"
LABELS = json.loads(DATASET.read_text())["labels"]
def archive(fixed,large=False,override=None):
    deps={p:f if fixed else o for eco,p,o,f,_ in LABELS if eco=="npm"}
    if override:deps[override[0]]=override[1]
    root={"name":"depscope-eval-fixture","version":"1.0.0","dependencies":deps}
    lock={**root,"lockfileVersion":2,"requires":True,
          "packages":{"":root,**{"node_modules/"+p:{"version":v,"resolved":f"https://registry.npmjs.org/{p}/-/{p}-{v}.tgz"} for p,v in deps.items()}},
          "dependencies":{p:{"version":v} for p,v in deps.items()}}
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w",zipfile.ZIP_DEFLATED) as z:
        z.writestr("services/web/package.json",json.dumps(root))
        z.writestr("services/web/package-lock.json",json.dumps(lock))
        z.writestr("services/python/requirements.txt","".join(f"{p}=={f if fixed else o}\n" for eco,p,o,f,_ in LABELS if eco=="PyPI"))
        z.writestr("services/go/go.mod","module fixture.example/benchmark\n\ngo 1.23.0\n\nrequire (\n"+"".join(f" {p} v{f if fixed else o}\n" for eco,p,o,f,_ in LABELS if eco=="Go")+")\n")
        z.writestr("services/java/gradle.lockfile","".join(f"{p}:{f if fixed else o}=runtimeClasspath\n" for eco,p,o,f,_ in LABELS if eco=="Maven")+"empty=\n")
        z.writestr("Dockerfile","FROM alpine:3.17.1\nUSER 1000\n")
        if large:
            # Original inert files simulate a larger source tree, no generated code executed.
            for i in range(1200):z.writestr(f"docs/service-{i//100}/note-{i}.txt",f"Benchmark text file {i}\n")
    return buf.getvalue()

def call(token,path,body=None):
    headers={"Authorization":"Bearer "+token}
    if body is not None:headers["Content-Type"]="application/zip"
    req=urllib.request.Request(BASE+path,data=body,headers=headers)
    try:
        with urllib.request.urlopen(req,timeout=20) as res:return res.status,json.load(res)
    except urllib.error.HTTPError as e:return e.code,None

def get(token,path):
    code,out=call(token,path)
    assert code==200,(code,path.rsplit("/",1)[-1])
    return out

def stamp(x):return dt.datetime.fromisoformat(x.replace("Z","+00:00")).timestamp()
def scan(i,token,barrier):
    fixed=i%2==1
    path="/phase5/zip-scans?authorized=yes&request_id="+str(uuid.uuid4())
    raw=archive(fixed,large=i==0)
    barrier.wait()
    t=time.monotonic()
    for _ in range(30):
        code,out=call(token,path,raw)
        if code==202:break
        assert code==429,code
        time.sleep(.3)
    else:raise RuntimeError("admission did not complete")
    id=out["scan"]["id"]
    base="/scans/"+id
    for _ in range(300):
        v=get(token,base)["scan"]
        if v["status"] in ("completed","partial","failed","cancelled"):break
        time.sleep(3)
    else:raise RuntimeError("scan timeout")
    assert v["status"] in ("completed","partial"),v["status"]
    tasks=get(token,base+"/tasks")["tasks"]
    states={t["scanner_type"]:t["status"] for t in tasks}
    assert set(states)=={"sbom","dependency","secret","container"} and all(x in ("completed","partial") for x in states.values()),states
    analysis=get(token,base+"/dependency-analysis")["analysis"]
    rows=analysis["findings"]
    # Absence is counted only when OSV itself reported the extracted coordinate.
    def key(eco,name,version):
        if eco=="PyPI":name=name.lower().replace("_","-")
        if eco=="Go":version=version.removeprefix("v")
        return eco,name,version
    checked=analysis["coverage"]["checked_coordinates"]
    assert not analysis["coverage"]["coordinate_list_truncated"]
    observed={key(r["ecosystem"],r["name"],r["version"]) for r in checked}
    assert get(token,base+"/sbom")["components"], "empty SBOM"
    pairs=[]
    for eco,p,o,f,cve in LABELS:
        version=f if fixed else o
        assert key(eco,p,version) in observed,("missing extracted coordinate",eco,p,version)
        found=any(key(r["ecosystem"],r["package_name"],r["installed_version"])==key(eco,p,version) and cve in r["advisory_ids"] for r in rows)
        pairs.append({"ecosystem":eco,"package":p,"version":version,"advisory":cve,"expected":not fixed,"detected":found})
    return {"scan_id":id,"fixture":"fixed" if fixed else "vulnerable","large_tree":i==0,"terminal":v["status"],"tasks":states,"queue_seconds":round(stamp(v["started_at"])-stamp(v["created_at"]),2),"run_seconds":round(stamp(v["completed_at"])-stamp(v["started_at"]),2),"wall_seconds":round(time.monotonic()-t,2),"labels":pairs}

def verify_live_upgrade(token,before_id):
    # Use a scanner-reported exact target, not a guessed "latest" version.
    base="/scans/"+before_id
    actions=[]
    for page in range(1,101):
        response=get(token,base+"/actions?page="+str(page)+"&limit=100")
        actions.extend(response["actions"])
        if len(actions)>=response["total"]:break
    npm_names={p for eco,p,_,_,_ in LABELS if eco=="npm"}
    candidates=[a for a in actions if a["ecosystem"]=="npm" and a["package_name"] in npm_names and a.get("fixed_version") and all(not x.get("confirmed_malicious") for x in a["technical_details"])]
    if not candidates:raise RuntimeError("no exact target action for upgrade verification")
    selected=candidates[0]
    # These are trusted synthetic inert manifests, not edits to untrusted projects.
    raw=archive(False,override=(selected["package_name"],selected["fixed_version"]))
    code,created=call(token,"/phase5/zip-scans?authorized=yes&request_id="+str(uuid.uuid4()),raw)
    assert code==202,code
    candidate=created["scan"]["id"]
    for _ in range(300):
        status=get(token,"/scans/"+candidate)["scan"]["status"]
        if status in ("completed","partial","failed","cancelled"):break
        time.sleep(3)
    else:raise RuntimeError("upgrade scan timeout")
    assert status in ("completed","partial"),status
    route=base+"/actions/"+selected["id"]+"/verify?candidate_scan_id="+candidate
    obs=get(token,route)["observation"]
    assert obs["not_reported"]+obs["remaining"]+obs["unassessed"]==selected["findings_count"],obs
    assert obs["not_reported"]+obs["remaining"]>0,obs
    return {"baseline_scan_id":before_id,"candidate_scan_id":candidate,"package":selected["package_name"],"fixed_version":selected["fixed_version"],"observation":obs}

def sample(stop,out):
    prev=None
    while not stop.is_set():
        m=dict((line.split(":")[0],int(line.split()[1])) for line in Path("/proc/meminfo").read_text().splitlines() if line.split()[1].isdigit())
        cpu=list(map(int,Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
        cur=(sum(cpu),cpu[3]+cpu[4])
        if prev and cur[0]>prev[0]:
            out.append((round((cur[0]-prev[0]-cur[1]+prev[1])*100/(cur[0]-prev[0]),1),round((m["MemTotal"]-m["MemAvailable"])/1024)))
        prev=cur
        stop.wait(1)
def main():
    tokens=[os.environ["P5_ZIP_TOKEN"],os.environ["P5_ZIP_OTHER_TOKEN"]]
    stop=threading.Event();samples=[];th=threading.Thread(target=sample,args=(stop,samples));th.start()
    barrier=threading.Barrier(6)
    try:
        with cf.ThreadPoolExecutor(max_workers=6) as pool:
            futures=[pool.submit(scan,i,tokens[i//3],barrier) for i in range(6)]
            runs=[f.result() for f in futures]
    finally:
        stop.set();th.join()
    # Deduplicate repeated controls; differing detections across runs are reported as unstable.
    groups={}
    for r in runs:
        for x in r["labels"]:
            k=(x["ecosystem"],x["package"],x["version"],x["advisory"],x["expected"])
            groups.setdefault(k,set()).add(x["detected"])
    unstable=sum(len(v)>1 for v in groups.values())
    tp=fp=fn=tn=0
    for (*_,expected),values in groups.items():
        # Conservative: disagreement counts as miss for positives and false alarm for negatives.
        detected=all(values) if expected else any(values)
        if expected and detected:tp+=1
        elif expected:fn+=1
        elif detected:fp+=1
        else:tn+=1
    precision=tp/(tp+fp) if tp+fp else None
    recall=tp/(tp+fn) if tp+fn else None
    f1=2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None
    per_eco={}
    for eco in sorted({k[0] for k in groups}):
        values=[(k[-1],v) for k,v in groups.items() if k[0]==eco]
        per_eco[eco]={"true_positive":sum(exp and all(v) for exp,v in values),"false_negative":sum(exp and not all(v) for exp,v in values),"false_positive":sum(not exp and any(v) for exp,v in values),"true_negative":sum(not exp and not any(v) for exp,v in values)}
    result={"per_ecosystem":per_eco,"scope":"32 labelled package/version/advisory pairs across npm, PyPI, Go and Maven; six real ZIP jobs, two owners, one serial worker, one 1200-file synthetic tree; not global accuracy",
            "tp":tp,"fp":fp,"fn":fn,"tn":tn,"unstable_pairs":unstable,"precision":precision,"recall":recall,"f1":f1,
            "host_peak_cpu_percent":max((x[0] for x in samples),default=None),"host_peak_ram_mib":max((x[1] for x in samples),default=None),
            "runs":runs}
    result["real_upgrade_observation"]=verify_live_upgrade(tokens[0],runs[0]["scan_id"])
    print("BENCHMARK "+json.dumps(result),flush=True)
    assert not unstable,"inconsistent detection"
    # Regression threshold on the explicitly labelled pairs, not a general guarantee.
    assert tp>=12 and fp==0 and all(x["true_positive"]>=3 for x in per_eco.values()),"labelled control regression"
if __name__=="__main__":main()

