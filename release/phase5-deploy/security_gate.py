"""Run only in trusted CI; never execute or checkout the repository being scanned."""
import hashlib, json, os, re, sys, time, urllib.parse, urllib.request, uuid
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
def main():
    base=os.environ["DEPSCOPE_GATE_URL"].rstrip("/")
    u=urllib.parse.urlsplit(base)
    if u.scheme!="https" or not u.hostname or u.username or u.password or u.query or u.fragment or u.path: raise ValueError("HTTPS origin required")
    project,sha=os.environ["DEPSCOPE_GATE_PROJECT"],os.environ["DEPSCOPE_GATE_COMMIT"]
    repo=os.environ["DEPSCOPE_GATE_REPOSITORY"]
    uuid.UUID(project)
    if not re.fullmatch("[a-f0-9]{40}",sha): raise ValueError("full commit required")
    def call(path,data=None):
        r=urllib.request.Request(base+"/api/v1"+path,data=None if data is None else json.dumps(data).encode(),headers={"Authorization":"Bearer "+os.environ["DEPSCOPE_GATE_TOKEN"],"Content-Type":"application/json"})
        with opener.open(r,timeout=15) as response:
            raw=response.read(1024*1024+1)
            if len(raw)>1024*1024: raise ValueError("oversize response")
            return json.loads(raw)
    p=call("/projects/"+project)["project"]
    if p["repository_url"]!=repo: raise ValueError("project repository mismatch")
    owner=call("/phase5/me")["user"]["id"];uuid.UUID(owner)
    # Same deterministic key as signed webhook; same commit can be delivered by both paths.
    data="\x00".join(["depscope-m7-v1",owner,project,repo,p["default_branch"],sha]).encode()
    b=bytearray(hashlib.sha256(data).digest()[:16]);b[6]=(b[6]&15)|0x80;b[8]=(b[8]&63)|0x80
    req=str(uuid.UUID(bytes=bytes(b)))
    s=call("/projects/"+project+"/isolated-scans",{"authorized":True,"request_id":req,"commit":sha})
    job=s["job"];sid=job["scan_id"];uuid.UUID(sid)
    if job["repository_url"]!=repo or job["requested_commit"]!=sha: raise ValueError("source mismatch")
    deadline=time.monotonic()+1200
    while time.monotonic()<deadline:
        gate=call("/scans/"+sid+"/security-gate?commit="+sha)
        if gate["scan_id"]!=sid or gate["commit"]!=sha or gate["policy"]!="m7-strict-v1": raise ValueError("gate attribution mismatch")
        if gate["decision"]=="passed":
            print("Configured DEPSCOPE policy passed for exact commit",sha);return 0
        if gate["decision"]=="blocked":
            print("DEPSCOPE policy blocked; inspect authenticated scan",sid);return 1
        if gate["decision"]!="pending": raise ValueError("unknown gate state")
        time.sleep(10)
    return 1
if __name__=="__main__":
    try: sys.exit(main())
    except Exception: print("DEPSCOPE gate unavailable or invalid; fail closed",file=sys.stderr);sys.exit(1)
