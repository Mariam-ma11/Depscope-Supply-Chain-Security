"""HTTPS reverse-proxy test on a disposable CI host, using a local trusted CA."""
import http.client
import json
import os
import ssl
import urllib.error
import urllib.request
import uuid

base="https://localhost:8443"
ctx=ssl.create_default_context(cafile=os.environ["P5_PROXY_CA"])
client=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx))
token=os.environ["P5_ZIP_TOKEN"]
def req(path,auth=False,body=None):
    headers={"Authorization":"Bearer "+token} if auth else {}
    if body is not None:headers["Content-Type"]="application/zip"
    r=urllib.request.Request(base+path,data=body,headers=headers)
    try:
        with client.open(r,timeout=30) as res:return res.status,res.headers,res.read(1024*1024)
    except urllib.error.HTTPError as e:return e.code,e.headers,e.read(65536)
status,headers,_=req("/")
assert status==200 and "noindex" in headers.get("X-Robots-Tag","").lower(),status
assert req("/ready")[0]==200
assert req("/api/v1/projects")[0]==401
status,_,raw=req("/api/v1/projects",True)
assert status==200 and "projects" in json.loads(raw)
# Invalid ZIP remains invalid; 3 MiB must reach the API rather than be blocked
# by the general 2 MB body ceiling. Oversized bodies must be rejected.
def zip_url():return "/api/v1/phase5/zip-scans?authorized=yes&request_id="+str(uuid.uuid4())
assert req(zip_url(),True,b"x"*(3*1024*1024))[0]==400,"3 MiB ZIP did not reach input validation"
# Use HTTP Expect: 100-continue and send only headers. The proxy should
# reject the declared length immediately, before any uploaded bytes. Clients
# that ignore Expect may instead observe a transport abort on early rejection.
for length in (8*1024*1024+1,9*1024*1024):
    conn=http.client.HTTPSConnection("localhost",8443,context=ctx,timeout=10)
    try:
        conn.putrequest("POST",zip_url())
        conn.putheader("Authorization","Bearer "+token)
        conn.putheader("Content-Type","application/zip")
        conn.putheader("Content-Length",str(length))
        conn.putheader("Expect","100-continue")
        conn.endheaders()
        with conn.getresponse() as response:
            assert response.status==413,("oversized declared body not rejected",response.status)
    finally:conn.close()
print("PASS real HTTPS Caddy route, trusted local CA, noindex, authenticated access, 3 MiB validation and 8 MiB ZIP ceiling")
