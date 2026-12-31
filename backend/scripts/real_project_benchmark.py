"""Opt-in operator benchmark of immutable public manifests; never executes source.
Positive controls are not exhaustive. Additional findings are unlabelled.
Optional comparison accepts independently produced evidence on identical ZIP bytes.
"""
import argparse
import hashlib
import io
import json
import os
import re
import time
import urllib.request
import uuid
import zipfile
from pathlib import Path
from phase5_benchmark import call, get

DATASET = Path(__file__).resolve().parents[2] / "dataset" / "real_project_controls.json"
def coordinate(eco, name, version):
    if eco == "PyPI":
        name = re.sub(r"[-_.]+", "-", name.lower())
    if eco == "Go":
        version = version.removeprefix("v")
    return eco, name, version

def fetch_zip(spec):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for file in spec["files"]:
            url = "https://raw.githubusercontent.com/" + spec["repo"] + "/" + spec["commit"] + "/" + file
            with urllib.request.urlopen(url, timeout=45) as response:
                data = response.read(8*1024*1024+1)
            if len(data)>8*1024*1024:
                raise RuntimeError("manifest exceeds benchmark limit")
            info=zipfile.ZipInfo(file, (1980,1,1,0,0,0))
            info.compress_type=zipfile.ZIP_DEFLATED
            info.external_attr=0o100644<<16
            z.writestr(info,data)
    raw=buf.getvalue()
    if len(raw)>8*1024*1024:
        raise RuntimeError("archive too large")
    return raw

def scan(token,raw):
    start=time.monotonic()
    route="/phase5/zip-scans?authorized=yes&request_id="+str(uuid.uuid4())
    for _ in range(30):
        code,out=call(token,route,raw)
        if code==202: break
        if code!=429: raise RuntimeError("ZIP submission failed: "+str(code))
        time.sleep(1)
    else: raise RuntimeError("queue deadline")
    sid=out["scan"]["id"]
    base="/scans/"+sid
    for _ in range(300):
        state=get(token,base)["scan"]["status"]
        if state in ("completed","partial","failed","cancelled"):break
        time.sleep(3)
    else: raise RuntimeError("scan deadline")
    if state not in ("completed","partial"):
        raise RuntimeError("real-project scan did not produce evidence: "+state)
    analysis=get(token,base+"/dependency-analysis")["analysis"]
    coverage=analysis.get("coverage") or {}
    return dict(status=state,wall_seconds=round(time.monotonic()-start,2),
                checked_coordinates=coverage.get("checked_coordinates",[]),
                coordinate_list_truncated=coverage.get("coordinate_list_truncated",True),
                findings=[dict(ecosystem=x["ecosystem"],name=x["package_name"],version=x["installed_version"],advisory_ids=x["advisory_ids"]) for x in analysis["findings"]])

def evaluate(labels, evidence):
    found={(coordinate(x["ecosystem"],x["name"],x["version"]),a) for x in evidence["findings"] for a in x["advisory_ids"]}
    checked={coordinate(x["ecosystem"],x["name"],x["version"]) for x in evidence["checked_coordinates"]}
    keys={(coordinate(eco,n,v),a) for _,eco,n,v,a in labels}
    matched=keys&found
    missing={x for x in keys-matched if x[0] in checked and not evidence["coordinate_list_truncated"]}
    unassessed=keys-matched-missing
    return dict(reference_pairs=len(keys),matched=len(matched),not_reported_on_checked_coordinate=len(missing),
                unassessed=len(unassessed),reference_detection_rate=len(matched)/len(keys) if keys else None,
                additional_unlabelled_advisory_ids=len(found-keys),precision=None,false_positives=None,
                wall_seconds=evidence.get("wall_seconds"),status=evidence.get("status"))

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--prepare-dir",type=Path,help="Save exact input ZIPs for an independent comparison")
    p.add_argument("--prepare-only",action="store_true")
    p.add_argument("--baseline",type=Path,help="Independent normalized evidence JSON for the exact ZIPs")
    p.add_argument("--out",type=Path)
    args=p.parse_args()
    if args.prepare_only and not args.prepare_dir: p.error("--prepare-only requires --prepare-dir")
    dataset=json.loads(DATASET.read_text())
    baseline=json.loads(args.baseline.read_text()) if args.baseline else {}
    report={"dataset_sha256":hashlib.sha256(DATASET.read_bytes()).hexdigest(),"scope":dataset["scope"],"projects":{}}
    for name,spec in dataset["projects"].items():
        raw=fetch_zip(spec);sha=hashlib.sha256(raw).hexdigest()
        if args.prepare_dir:
            args.prepare_dir.mkdir(parents=True,exist_ok=True)
            (args.prepare_dir/(name+".zip")).write_bytes(raw)
        entry={"commit":spec["commit"],"archive_sha256":sha}
        if not args.prepare_only:
            labels=[x for x in dataset["labels"] if x[0]==name]
            evidence=scan(os.environ["P5_ZIP_TOKEN"],raw)
            entry["depscope"]=evaluate(labels,evidence)
            if name in baseline:
                other=baseline[name]
                if other.get("archive_sha256")!=sha: raise RuntimeError("comparison input hash mismatch")
                if other.get("status") not in ("completed","partial"): raise RuntimeError("baseline scan must contain completed or partial evidence")
                entry["independent_baseline"]=evaluate(labels,other)
                entry["comparison_basis"]="Operator-supplied common-input evidence; tool provenance and feed equivalence not independently established."
        report["projects"][name]=entry
    data=json.dumps(report,indent=2)
    if args.out:args.out.write_text(data+"\n")
    print("REAL_PROJECT_BENCHMARK "+data)
if __name__=="__main__":main()
