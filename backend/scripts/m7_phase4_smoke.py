"""Exercise a built local webhook binary against a synthetic HTTP backend.
No GitHub network requests, no real tokens, no scanner execution.
"""
import argparse
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO = "Mariam-ma11/supply-chain-security-platform"
PROJECT = "2fbb9555-769d-4ebf-991f-896e3d9b81c9"
DELIVERY = "aaaaaaaa-bbbb-4444-8888-999999999999"


def payload(repo=REPO, ref="refs/heads/main", commit="a"*40):
    return json.dumps({"ref": ref, "after": commit,
                       "repository": {"id": 415, "full_name": repo}}).encode()


def signed_headers(raw, key, delivery=DELIVERY, kind="push"):
    return {"Content-Type": "application/json", "X-GitHub-Delivery": delivery,
            "X-GitHub-Event": kind,
            "X-Hub-Signature-256": "sha256=" + hmac.new(key.encode(), raw, hashlib.sha256).hexdigest()}


def request(port, method, path, raw=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=12)
    try:
        conn.request(method, path, body=raw, headers=headers or {})
        result = conn.getresponse()
        return result.status, result.read(4096)
    finally:
        conn.close()


class FixtureTests(unittest.TestCase):
    def test_hmac_changes_with_body(self):
        self.assertNotEqual(signed_headers(b"a", "key")["X-Hub-Signature-256"],
                            signed_headers(b"b", "key")["X-Hub-Signature-256"])

    def test_http_transport(self):
        with ThreadingHTTPServer(("127.0.0.1", 0), FixtureBackend) as server:
            server.token = "fixture"
            server.calls = []
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                self.assertEqual(request(server.server_port, "POST", "/bad")[0], 403)
                self.assertEqual(request(server.server_port, "POST", "/api/v1/projects/"+PROJECT+"/scans", b"{}", {"Authorization":"Bearer fixture"})[0], 202)
                self.assertEqual(len(server.calls), 1)
            finally:
                server.shutdown()
                thread.join()


class FixtureBackend(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/api/v1/projects/"+PROJECT+"/scans" or self.headers.get("Authorization") != "Bearer "+self.server.token:
            self.send_response(403)
        else:
            self.server.calls.append(self.path)
            self.send_response(202)
        self.end_headers()


def require(condition, label):
    if not condition:
        raise RuntimeError("FAIL: "+label)
    print("PASS:", label, flush=True)


def smoke(binary):
    key, token = secrets.token_hex(32), secrets.token_hex(32)
    with tempfile.TemporaryDirectory(prefix="m7-p4-") as temp, ThreadingHTTPServer(("127.0.0.1", 0), FixtureBackend) as backend:
        backend.token, backend.calls = token, []
        thread = threading.Thread(target=backend.serve_forever, daemon=True)
        thread.start()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        env = dict(os.environ, M7_GITHUB_REPOSITORY=REPO, M7_TRUSTED_BRANCH_REF="refs/heads/main",
                   M7_DEPSCOPE_PROJECT_ID=PROJECT, M7_WEBHOOK_SECRET=key, M7_SERVICE_TOKEN=token,
                   M7_BACKEND_BASE_URL=f"http://127.0.0.1:{backend.server_port}",
                   M7_DELIVERY_STATE_DIR=str(Path(temp)/"ledger"), M7_SCAN_MODE="create_only",
                   M7_LISTEN_ADDR=f"127.0.0.1:{port}")
        def start():
            proc = subprocess.Popen([binary], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(100):
                    if proc.poll() is not None:
                        raise RuntimeError("receiver exited during startup")
                    try:
                        if request(port, "GET", "/healthz") == (200, b"ok"):
                            return proc
                    except OSError:
                        pass
                    time.sleep(.1)
                raise RuntimeError("receiver health timeout")
            except BaseException:
                stop(proc)
                raise
        def stop(proc):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        def send(raw, secret=key, delivery=DELIVERY, kind="push"):
            return request(port,"POST","/github/webhooks",raw,signed_headers(raw,secret,delivery,kind))[0]
        proc = None
        try:
            proc = start()
            require(send(payload(), "bad-key")==401, "wrong HMAC rejected")
            require(send(payload(repo="other/project"))==403, "wrong repository rejected")
            require(send(payload(ref="refs/heads/feature"), delivery="22222222-2222-4222-8222-222222222222")==202 and not backend.calls, "unapproved branch ignored")
            require(send(payload())==202 and len(backend.calls)==1, "signed push created one synthetic scan")
            require(send(payload(),delivery=DELIVERY.upper())==200 and len(backend.calls)==1, "canonical replay suppressed")
            require(send(payload()+b" ")==409 and len(backend.calls)==1, "conflicting delivery rejected")
            stop(proc)
            proc = start()
            require(send(payload(),delivery="33333333-3333-4333-8333-333333333333")==202 and len(backend.calls)==1, "journal survives restart")
        finally:
            if proc is not None:
                stop(proc)
            backend.shutdown()
            thread.join()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary")
    args = ap.parse_args()
    if args.binary:
        smoke(str(Path(args.binary).resolve()))
    else:
        unittest.main(argv=[__file__])
