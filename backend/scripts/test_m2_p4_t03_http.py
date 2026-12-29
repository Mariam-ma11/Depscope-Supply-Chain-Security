"""Actual loopback HTTP transport with a synthetic, read-only API server."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import m2_p4_t01_validate as qa
from m2_p4_t03_acceptance import snapshot
from test_m2_p4_t01_validate import fixtures


class TestT03HTTP(unittest.TestCase):
    def setUp(self):
        self.analysis,self.source,pages=fixtures()
        self.sid=self.analysis["scan_id"]
        self.token="synthetic-qa-"+"a"*32
        self.calls=[]
        self.redirected=0
        outer=self
        root="/api/v1/scans/"+self.sid
        full=dict(scan_id=self.sid,total=2,offset=0,limit=100,
                  findings=[p["findings"][0] for p in pages])

        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*_): pass
            def send_json(self,body,status=200):
                data=json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                outer.calls.append(self.path)
                if self.path=="/api/v1/redirect":
                    self.send_response(302)
                    self.send_header("Location","/api/v1/redirect-target")
                    self.end_headers()
                    return
                if self.path=="/api/v1/redirect-target":
                    outer.redirected+=1
                    self.send_json({})
                    return
                if self.headers.get("Authorization")!="Bearer "+outer.token:
                    self.send_json({"error":"unauthorized"},401)
                    return
                if self.path==root:
                    self.send_json({"scan":{"id":outer.sid,"execution_mode":"real","status":"completed"}})
                elif self.path==root+"/tasks":
                    self.send_json({"scan_id":outer.sid,"tasks":[
                       dict(scan_id=outer.sid,scanner_type=k,status="completed")
                       for k in ("dependency","sbom","secret","container")]})
                elif self.path==root+"/dependency-analysis":
                    self.send_json(outer.analysis)
                elif self.path==root+"/findings?scanner_type=dependency&limit=100&offset=0":
                    self.send_json(full)
                else:
                    self.send_json({},404)

        try:
            self.server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        except OSError:
            self.skipTest("loopback sockets unavailable")
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.base="http://127.0.0.1:"+str(self.server.server_port)

    def tearDown(self):
        if hasattr(self,"server"):
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=2)

    def test_actual_http_read_only_fixture(self):
        result=snapshot(self.sid,qa.local_getter(self.base,self.token),
                        qa.local_getter(self.base,"",allow_unauthenticated=True),
                        qa.local_getter(self.base,"w"*32),self.source)
        self.assertEqual(result["repeat_read"],"PASS")
        self.assertEqual(result["authentication_probes"],"PASS")
        self.assertEqual(len(self.calls),8)

    def test_actual_redirect_refused(self):
        get=qa.local_getter(self.base,self.token)
        with self.assertRaisesRegex(qa.InvalidReport,"API_HTTP_302"):
            get("/api/v1/redirect")
        self.assertEqual(self.redirected,0)
