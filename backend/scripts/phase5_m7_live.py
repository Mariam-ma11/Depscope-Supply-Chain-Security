"""Disposable CI only. Real GitHub commit acquisition; synthetic signed delivery."""
import hashlib, hmac, json, os, time, urllib.error, urllib.request, uuid

BASE = "http://127.0.0.1:8090/api/v1"
token, other = os.environ["P5_TEST_TOKEN"], os.environ["P5_OTHER_TOKEN"]
project = os.environ["DEPSCOPE_M7_PROJECT"]
repo, branch, sha = os.environ["DEPSCOPE_M7_REPOSITORY"], os.environ["DEPSCOPE_M7_BRANCH"], os.environ["GITHUB_SHA"]
secret = os.environ["DEPSCOPE_M7_WEBHOOK_SECRET"].encode()
def call(method, path, payload=None, bearer=token, expected=200, headers=None):
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(BASE+path, method=method, data=data, headers={"Content-Type":"application/json","Authorization":"Bearer "+bearer, **(headers or {})})
    try:
        with urllib.request.urlopen(req,timeout=15) as r:
            assert r.status == expected, (path,r.status,expected)
            return json.load(r) if r.status != 204 else {}
    except urllib.error.HTTPError as e:
        assert e.code == expected, (path,e.code,expected)
        return {}
def hook(payload, kind="push", valid=True, expected=202):
    sig = hmac.new(secret if valid else b"wrong",json.dumps(payload).encode(),hashlib.sha256).hexdigest()
    return call("POST","/github/webhook",payload,bearer="",expected=expected,headers={"X-Hub-Signature-256":"sha256="+sig,"X-GitHub-Event":kind,"X-GitHub-Delivery":str(uuid.uuid4())})
payload={"repository":{"id":int(os.environ["DEPSCOPE_M7_REPOSITORY_ID"]),"full_name":repo.removeprefix("https://github.com/")},"ref":"refs/heads/"+branch,"after":sha}
hook(payload,valid=False,expected=401)
hook({**payload,"ref":"refs/heads/not-approved"},expected=204)
first=hook(payload);sid=first["scan_id"]
assert not first["reused"] and first["commit"]==sha
assert hook(payload)["scan_id"]==sid
assert hook(payload)["reused"]
assert call("GET","/phase5/operations")["scope"]=="owner"
assert all(v==0 for v in call("GET","/phase5/operations",bearer=other)["queue"].values())
call("GET","/phase5/operations",bearer="",expected=401)
rid=payload["repository"]["id"]
pr={"repository":payload["repository"],"action":"opened","pull_request":{"head":{"sha":sha,"repo":{"id":rid}},"base":{"ref":branch,"repo":{"id":rid}}}}
assert hook(pr,"pull_request")["scan_id"]==sid
pr["pull_request"]["head"]["repo"]["id"]=rid+1
hook(pr,"pull_request",expected=204)
endpoint=f"/scans/{sid}/security-gate?commit={sha}"
call("GET",endpoint,bearer=other,expected=404)
call("GET",endpoint,bearer="",expected=401)
call("GET",f"/scans/{sid}/security-gate?commit={'a'*40}",expected=409)
assert call("GET",endpoint)["decision"] in ("pending","blocked")
deadline=time.monotonic()+540
while time.monotonic()<deadline:
    job=call("GET",f"/scans/{sid}/job")["job"]
    if job["status"] in ("completed","partial","failed","cancelled"):break
    time.sleep(4)
else: raise AssertionError("worker deadline")
assert job["requested_commit"]==job["resolved_commit"]==sha
tasks={x["scanner_type"]:x["status"] for x in call("GET",f"/scans/{sid}/tasks")["tasks"]}
assert set(tasks)=={"dependency","secret","sbom","container"} and tasks["sbom"]=="completed"
assert tasks["dependency"] in ("completed","partial") and tasks["secret"] in ("completed","partial") and tasks["container"] in ("completed","partial")
gate=call("GET",endpoint)
assert gate["scan_id"]==sid and gate["commit"]==sha and gate["decision"]=="blocked",gate
assert call("GET",f"/scans/{sid}/sbom")["components"]
assert hook(payload)["scan_id"]==sid
# Authenticated branch and commit choice; no additional source runs needed.
request={"authorized":True,"request_id":str(uuid.uuid4()),"commit":sha}
x=call("POST",f"/projects/{project}/isolated-scans",request,expected=202)
assert x["job"]["requested_commit"]==sha
assert call("POST",f"/projects/{project}/isolated-scans",request,expected=202)["reused"]
call("POST",f"/projects/{project}/isolated-scans",{**request,"commit":"b"*40},expected=409)
call("POST",f"/projects/{project}/isolated-scans",{**request,"branch":"main"},expected=400)
print("PASS signed push/PR, replay dedupe, owner isolation, pinned real scan, strict gate:",tasks,gate["reason"])
