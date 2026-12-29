import copy
import unittest
import m2_p4_t01_validate as qa
from m2_p4_t03_acceptance import snapshot
from test_m2_p4_t01_validate import fixtures


class TestT03(unittest.TestCase):
    def setUp(self):
        self.analysis, self.source, pages = fixtures()
        self.sid = self.analysis["scan_id"]
        self.meta = {"scan": {"id": self.sid, "execution_mode": "real", "status": "completed"}}
        self.tasks = {"scan_id": self.sid, "tasks": [
            dict(scan_id=self.sid, scanner_type=k, status="completed")
            for k in ("dependency","sbom","secret","container")]}
        self.page = dict(scan_id=self.sid, total=2, offset=0, limit=100,
                         findings=[p["findings"][0] for p in pages])
        self.calls = []

    def get(self, path):
        self.calls.append(path)
        if path.endswith("/dependency-analysis"): return copy.deepcopy(self.analysis)
        if path.endswith("/tasks"): return copy.deepcopy(self.tasks)
        if "/findings?" in path: return copy.deepcopy(self.page)
        return copy.deepcopy(self.meta)

    def unauthorized(self, path):
        raise qa.InvalidReport("API_HTTP_401")

    def run_check(self, get=None, missing=None, wrong=None):
        return snapshot(self.sid,get or self.get,missing or self.unauthorized,
                        wrong or self.unauthorized,self.source)

    def test_success(self):
        out=self.run_check()
        self.assertEqual(out["repeat_read"],"PASS")
        self.assertEqual(out["direct_sql_test"],"RUN_SEPARATELY")
        self.assertEqual(len(self.calls),6)

    def test_missing_token_not_rejected(self):
        with self.assertRaisesRegex(qa.InvalidReport,"AUTH_ACCEPTED_UNAUTHORIZED"):
            self.run_check(missing=lambda _: {})

    def test_wrong_token_wrong_status(self):
        def reject(_): raise qa.InvalidReport("API_HTTP_500")
        with self.assertRaisesRegex(qa.InvalidReport,"AUTH_NOT_401"):
            self.run_check(wrong=reject)

    def test_mock_rejected(self):
        self.meta["scan"]["execution_mode"]="mock"
        with self.assertRaisesRegex(qa.InvalidReport,"REAL_TERMINAL_SCAN_REQUIRED"):
            self.run_check()

    def test_wrong_scan_task(self):
        self.tasks["tasks"][0]["scan_id"]="other"
        with self.assertRaisesRegex(qa.InvalidReport,"TASK_SCOPE"):
            self.run_check()

    def test_wrong_status(self):
        self.meta["scan"]["status"]="partial"
        self.tasks["tasks"][0]["status"]="partial"
        with self.assertRaisesRegex(qa.InvalidReport,"DEPENDENCY_TASK_REPORT_STATUS"):
            self.run_check()

    def test_inconsistent_terminal_task(self):
        self.tasks["tasks"][1]["status"]="running"
        with self.assertRaisesRegex(qa.InvalidReport,"TASK_TERMINAL_STATUS"):
            self.run_check()

    def test_duplicate_task(self):
        self.tasks["tasks"][1]["scanner_type"]="dependency"
        with self.assertRaisesRegex(qa.InvalidReport,"TASK_SCOPE"):
            self.run_check()

    def test_missing_task(self):
        self.tasks["tasks"].pop()
        with self.assertRaisesRegex(qa.InvalidReport,"DEPENDENCY_TASK_STATUS"):
            self.run_check()

    def test_changed_persisted_value(self):
        self.page["findings"][0]["fixed_version"]="0"
        with self.assertRaisesRegex(qa.InvalidReport,"ROW_FIELD_MISMATCH"):
            self.run_check()

    def test_unstable_second_read(self):
        def get(path):
            answer=self.get(path)
            if "/findings?" in path and len(self.calls)>4:
                answer["findings"][0]["id"]="changed"
            return answer
        with self.assertRaisesRegex(qa.InvalidReport,"READ_INSTABILITY"):
            self.run_check(get=get)
