#!/usr/bin/env python3
"""Measure offline validation only, with generated fictional data."""
import argparse
import copy
import json
import math
from pathlib import Path
import statistics
import time
import m2_p4_t01_validate as qa
from m2_p4_t02_review import review

BASE = Path(__file__).parent / "fixtures" / "m2_phase4" / "analysis.synthetic.json"


def fixture(n):
    r = qa.load(BASE)
    rep = r["analysis"]
    seed = rep["findings"][0]
    rep["metadata_mode"] = "offline"
    rep["findings"] = []
    rows = []
    source = {"schema_version":"m2.2-v1","scanner_status":"completed",
              "summary":{}, "findings":[],
              "inventory":{"schema_version":"m2.1-v1","manifests":["go.mod"],
                           "dependencies":[],"summary":{"total":n,"direct":n,"transitive":0,"unknown":0}}}
    for i in range(n):
        f = copy.deepcopy(seed)
        # Deliberately use the same package name with different versions to test
        # indexed lookups instead of a quadratic repeated name scan.
        version = str(i) + ".0.0"
        f.update(installed_version=version, metadata_status="offline",
                 advisory_ids=["CVE-2099-0001"], source_vulnerability_ids=["CVE-2099-0001"],
                 source_finding_ids=["source-"+str(i)])
        f["id"] = qa.stable_id(f)
        rep["findings"].append(f)
        raw = {"id":"source-"+str(i),"package_name":f["package_name"],
               "installed_version":version,"severity":"HIGH","vulnerability_id":f["primary_advisory_id"]}
        source["findings"].append({"finding":raw,"match_status":"matched","relationship":"direct","ecosystem":"go","manifest":"go.mod"})
        source["inventory"]["dependencies"].append({"name":f["package_name"],"version":"v"+version,
                  "ecosystem":"go","relationship":"direct","manifest":"go.mod"})
        rows.append({"id":"row-"+str(i),"scan_id":r["scan_id"],"scanner_type":"dependency","category":"dependency",
                     "fingerprint":qa.sha("dependency|"+f["id"]+"|"+f["package_name"]+"|"+version+"|"),
                     "package_name":f["package_name"],"installed_version":version,
                     "vulnerability_id":f["primary_advisory_id"],"fixed_version":f["fixed_version"],"severity":"HIGH"})
    inv = {"total_dependencies":n,"direct_dependencies":n,"transitive_dependencies":0,"unknown_dependencies":0,
           "total_findings":n,"matched_findings":n,"unmatched_findings":0,"ambiguous_findings":0}
    rep["inventory_summary"] = source["summary"] = inv
    rep["summary"].update(source_findings=n,processed_findings=n,collapsed_duplicates=0,
                          severity_counts={"HIGH":n},priority_counts={"P2":n},
                          with_reported_fix=n,metadata_fetched=0,metadata_unavailable=0)
    pages = [{"scan_id":r["scan_id"],"total":n,"offset":i,"limit":100,"findings":rows[i:i+100]}
             for i in range(0,max(n,1),100)]
    return r,source,pages


def benchmark(sizes=(100,1000,5000), repetitions=5):
    metrics=[]
    for size in sizes:
        r,s,p=fixture(size)
        def run():
            v=qa.validate(r,s,p)
            result=review(r,s)
            assert v["processed_findings"]==size and result["raw_severity_crosscheck"]=="PASS"
        run()
        samples=[]
        for _ in range(repetitions):
            start=time.perf_counter()
            run()
            samples.append((time.perf_counter()-start)*1000)
        metrics.append({"findings":size,"samples":repetitions,"median_ms":round(statistics.median(samples),3),
                        "p95_ms":round(sorted(samples)[math.ceil(.95*len(samples))-1],3),
                        "max_ms":round(max(samples),3)})
    return {"scope":"offline T01/T02 + synthetic persisted row comparison; excludes fixture creation, OSV, HTTP, SQL and browser",
            "measurements":metrics}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repetitions",type=int,default=5)
    a=p.parse_args()
    if not 3<=a.repetitions<=20: p.error("repetitions must be 3..20")
    print(json.dumps(benchmark(repetitions=a.repetitions),indent=2))
