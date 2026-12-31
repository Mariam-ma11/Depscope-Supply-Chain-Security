"""CI-only authenticated end-to-end gate. Tokens enter via environment, not logs."""
import json, os, time, urllib.request, urllib.error, uuid

base = "http://127.0.0.1:8090/api/v1"
token = os.environ["P5_TEST_TOKEN"]
other = os.environ["P5_OTHER_TOKEN"]
repo = os.environ["P5_TEST_REPO"]
branch = os.environ["P5_TEST_BRANCH"]
def call(method, path, payload=None, bearer=token, expected=200):
    req = urllib.request.Request(base + path, method=method,
        headers={"Authorization": "Bearer " + bearer, "Content-Type": "application/json"},
        data=None if payload is None else json.dumps(payload).encode())
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            assert response.status == expected, (method, path, response.status)
            return json.load(response)
    except urllib.error.HTTPError as exc:
        assert exc.code == expected, (method, path, exc.code)
        return {}
p = call("POST", "/projects", {"name":"Phase 5 isolated acceptance","repository_url":repo,"default_branch":branch}, expected=201)["project"]["id"]
req = {"authorized":True,"request_id":str(uuid.uuid4()),**({"commit":os.environ["GITHUB_SHA"]} if os.environ.get("GITHUB_SHA") else {})}
result = call("POST",f"/projects/{p}/isolated-scans",req, expected=202)
scan = result["scan"]["id"]
coverage_path = f"/projects/{p}/branch-coverage"
call("GET", coverage_path, bearer=other, expected=404)
observed = call("GET", coverage_path)
assert observed["project_id"] == p and not observed["truncated"]
if "commit" in req:
    assert observed["branches"] == [], "pin incorrectly attributed to branch"
else:
    assert observed["branches"][0]["scan_id"] == scan
assert call("POST",f"/projects/{p}/isolated-scans",req, expected=202)["scan"]["id"] == scan
call("GET",f"/scans/{scan}/job",bearer=other,expected=404)
deadline = time.monotonic()+480
while time.monotonic()<deadline:
    job = call("GET",f"/scans/{scan}/job")["job"]
    if job["status"] in ("completed","partial","failed","cancelled"):
        break
    time.sleep(3)
else:
    raise AssertionError("worker deadline")
tasks = {t["scanner_type"]:t for t in call("GET",f"/scans/{scan}/tasks")["tasks"]}
statuses = {key:value["status"] for key,value in tasks.items()}
assert job["status"] == "partial", (job["status"], statuses)
assert set(tasks)=={"sbom","secret","dependency","container"}
assert statuses["sbom"]=="completed" and statuses["secret"] in ("completed","partial"), statuses
assert statuses["container"]=="partial", statuses
assert statuses["dependency"] == "partial", statuses
analysis=call("GET",f"/scans/{scan}/dependency-analysis")
assert analysis["scan_id"]==scan and analysis["analysis"]["source_schema_version"]=="m2.5-isolated-osv-v1"
assert analysis["analysis"]["findings"], "expected real dependency matches"
call("GET",f"/scans/{scan}/dependency-analysis",bearer=other,expected=404)
assert analysis["analysis"]["summary"]["processed_findings"]==len(analysis["analysis"]["findings"])
print("PASS persisted dependency evidence and owner-scoped API, findings:",len(analysis["analysis"]["findings"]))
assert len(job["resolved_commit"])==40
sbom = call("GET",f"/scans/{scan}/sbom")
assert sbom["scan_id"]==scan and sbom["documents"] and sbom["components"]
for r in call("GET",f"/scans/{scan}/findings?scanner_type=secret&limit=100")["findings"]:
    assert r.get("evidence_redacted") in (None,"[REDACTED]")
print("PASS live repository, separate worker, PostgreSQL, API owner scope, idempotency, persisted SBOM; task statuses:", statuses)
graph=call("GET",f"/scans/{scan}/sbom-graph")
assert graph["scan_id"]==scan and graph["project_id"]==p
assert graph["graph"]["source_sha256"]==sbom["documents"][0]["sha256"]
nodes=graph["graph"]["nodes"];edges=graph["graph"]["edges"];ids={n["id"] for n in nodes}
assert nodes and edges and len(ids)==len(nodes) and all(e["from"] in ids and e["to"] in ids for e in edges)
call("GET",f"/scans/{scan}/sbom-graph",bearer=other,expected=404)
print("PASS persisted digest-bound SBOM graph and owner isolation:",len(nodes),"nodes,",len(edges),"edges")
# Same pinned source again, as an independent scan, for real compare UI.
second=call("POST",f"/projects/{p}/isolated-scans",{"authorized":True,"request_id":str(uuid.uuid4()),**({"commit":os.environ["GITHUB_SHA"]} if os.environ.get("GITHUB_SHA") else {})},expected=202)["scan"]["id"]
deadline=time.monotonic()+480
while time.monotonic()<deadline:
    j=call("GET",f"/scans/{second}/job")["job"]
    if j["status"] in ("completed","partial","failed","cancelled"):break
    time.sleep(3)
else: raise AssertionError("second scan deadline")
assert j["status"]=="partial" and j["resolved_commit"]==job["resolved_commit"]
assert call("GET",f"/scans/{second}/sbom-graph")["graph"]["nodes"]
print("PASS second real scan for inventory comparison")
for sid in (scan,second):
    secret=call("GET",f"/scans/{sid}/secret-analysis")
    assert secret["project_id"]==p and secret["scan_id"]==sid
    a=secret["analysis"];assert a["schema"]=="m4.5-v1" and a["history_status"] in ("ancestry-bounded","ancestry-complete")
    snaps=a["snapshots"];assert 2<=len(snaps)<=33 and len({s["commit"] for s in snaps})==len(snaps) and snaps[0]["commit"]==job["resolved_commit"] and snaps[0]["scope"]=="current"
    assert any(s["scope"]=="ancestor" and s["status"]=="scanned" for s in snaps)
    assert sum(s["count"] for s in snaps)==len(a["findings"])
    for f in a["findings"]:
        assert set(f)=={"id","commit","scope","kind","file_alias","file_type","line","severity"}
    call("GET",f"/scans/{sid}/secret-analysis",bearer=other,expected=404)
    call("GET",f"/scans/{sid}/secret-analysis",bearer="",expected=401)
    print("PASS real pinned commit ancestry, redacted report, authentication and owner scope:",len(snaps),"snapshots",len(a["findings"]),"occurrences")
for sid in (scan,second):
    report=call("GET",f"/scans/{sid}/container-analysis")
    a=report["analysis"]
    assert report["scan_id"]==sid and report["project_id"]==p
    assert a["schema"]=="m5.5-v1" and a["source_status"]=="scanned" and a["image_status"]=="scanned",a["image_status"]
    assert a["archive_sha256"]==os.environ["DEPSCOPE_PHASE5_IMAGE_SHA256"]
    assert any(f["scope"]=="image" and f["kind"]=="package-vulnerability" for f in a["findings"])
    assert any(f["scope"]=="image" and f["kind"]!="package-vulnerability" for f in a["findings"])
    call("GET",f"/scans/{sid}/container-analysis",bearer=other,expected=404)
    call("GET",f"/scans/{sid}/container-analysis",bearer="",expected=401)
    print("PASS authenticated container review, real approved image, digest and owner isolation:",len(a["findings"]),"findings")
for sid in (scan,second):
    report=call("GET",f"/scans/{sid}/malicious-package-review")
    a=report["analysis"];assert report["scan_id"]==sid and report["project_id"]==p
    assert a["schema"]=="m6.5-v1" and a["catalog_status"] in ("exact-versions","truncated")
    assert a["catalog_digest"]==os.environ["DEPSCOPE_M6_CATALOG_SHA256"] and a["catalog_entries"]>0
    assert a["inventory_count"]>0 and a["rows"]
    assert all((x["score"] is None)==(not x["signals"]) for x in a["rows"])
    call("GET",f"/scans/{sid}/malicious-package-review",bearer=other,expected=404)
    call("GET",f"/scans/{sid}/malicious-package-review",bearer="",expected=401)
    print("PASS real repository package review, catalog digest and owner isolation:",len(a["rows"]),"rows,",sum(x["score"] is not None for x in a["rows"]),"with indicators; catalog",a["catalog_entries"],"entries")

if os.environ.get('DEPSCOPE_INTEL_PATH'):
    # Exact CVE enrichment is owner-scoped and uses the verified report-time snapshot.
    intel=call("GET",f"/scans/{scan}/threat-intel")
    assert intel["scan_id"]==scan and intel["status"]=="available" and len(intel["sha256"])==64
    assert len(intel["rows"])>0 and all(r["cve"].startswith("CVE-") and r["kev"] in ("listed","not-listed") and (r["epss"] is None or 0<=r["epss"]<=1) for r in intel["rows"])
    call("GET",f"/scans/{scan}/threat-intel",bearer=other,expected=404)
    print("PASS official KEV/EPSS snapshot: exact CVEs",len(intel["rows"]),"scored",sum(r["epss"] is not None for r in intel["rows"]),"KEV",sum(r["kev"]=="listed" for r in intel["rows"]))
