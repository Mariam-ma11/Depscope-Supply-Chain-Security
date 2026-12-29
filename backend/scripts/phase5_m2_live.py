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
req = {"authorized":True,"request_id":str(uuid.uuid4())}
result = call("POST",f"/projects/{p}/isolated-scans",req, expected=202)
scan = result["scan"]["id"]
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
