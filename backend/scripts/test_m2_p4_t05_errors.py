import io
import json
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch
import urllib.error
import m2_p4_t01_validate as qa
from m2_p4_t05_benchmark import fixture
from test_m2_p4_t01_validate import fixtures


class Response(io.BytesIO):
    def read1(self,n): return self.read(n)


class TestT05(unittest.TestCase):
    def getter(self, responses):
        with patch.object(qa.urllib.request, "build_opener") as opener:
            opener.return_value.open.side_effect=responses
            return qa.local_getter("http://127.0.0.1:8086","a"*32)

    def test_bounded_json_file(self):
        with tempfile.TemporaryDirectory() as d, patch.object(qa,"MAX_BYTES",10):
            p=Path(d)/"big.json";p.write_text(" "*11)
            with self.assertRaisesRegex(qa.InvalidReport,"INPUT_SIZE_TYPE"):
                qa.load(p)

    def test_nonfinite_json_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"bad.json";p.write_text('{"count":NaN}')
            with self.assertRaisesRegex(qa.InvalidReport,"INVALID_JSON_NUMBER"):
                qa.load(p)

    def test_finding_limit(self):
        r,_,_=fixtures()
        with patch.object(qa,"MAX_FINDINGS",2):
            with self.assertRaisesRegex(qa.InvalidReport,"FINDING_LIMIT"):
                qa.validate(r)

    def test_http_size_budget_is_cumulative(self):
        with patch.object(qa,"MAX_API_BYTES",10):
            get=self.getter([Response(b'{"a":1}'),Response(b'{"b":2}')])
            self.assertEqual(get("/api/v1/one"),{"a":1})
            with self.assertRaisesRegex(qa.InvalidReport,"API_INPUT_SIZE"):
                get("/api/v1/two")

    def test_timeout(self):
        get=self.getter([TimeoutError("PRIVATE_MARKER")])
        with self.assertRaisesRegex(qa.InvalidReport,"API_TIMEOUT"):
            get("/api/v1/one")

    def test_deadline(self):
        with patch.object(qa,"MAX_API_SECONDS",-1):
            get=self.getter([])
            with self.assertRaisesRegex(qa.InvalidReport,"API_DEADLINE"):
                get("/api/v1/one")

    def test_http_error_does_not_expose_response(self):
        get=self.getter([urllib.error.HTTPError("http://127.0.0.1:8086/api/v1/one",503,"PRIVATE_MARKER",{},None)])
        with self.assertRaisesRegex(qa.InvalidReport,"^API_HTTP_503$"):
            get("/api/v1/one")

    def test_malformed_http_json(self):
        get=self.getter([Response(b'{bad')])
        with self.assertRaisesRegex(qa.InvalidReport,"API_UNAVAILABLE_OR_INVALID"):
            get("/api/v1/one")

    def test_http_path_guard(self):
        get=self.getter([])
        for path in ("https://example.invalid","//example.invalid","/api/v1/../bad"):
            with self.subTest(path=path),self.assertRaisesRegex(qa.InvalidReport,"API_PATH"):
                get(path)

    def test_large_same_package_inventory(self):
        r,s,p=fixture(1000)
        self.assertEqual(qa.validate(r,s,p)["processed_findings"],1000)

    def test_empty_fixture(self):
        r,s,p=fixture(0)
        self.assertEqual(qa.validate(r,s,p)["review"]["zero_findings_not_proof_of_safety"],1)
