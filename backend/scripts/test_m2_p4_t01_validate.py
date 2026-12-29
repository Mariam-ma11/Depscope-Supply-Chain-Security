import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import m2_p4_t01_validate as qa

FIX = Path(__file__).parent / "fixtures" / "m2_phase4"


def fixtures():
    return tuple(qa.load(FIX / name) for name in
                 ("analysis.synthetic.json", "source.synthetic.json", "pages.synthetic.json"))


class TestT01(unittest.TestCase):
    def setUp(self):
        self.report, self.source, self.pages = fixtures()
        self.analysis = self.report["analysis"]
        self.f = self.analysis["findings"][0]

    def reject(self, code, **kw):
        with self.assertRaisesRegex(qa.InvalidReport, "^" + code + "$"):
            qa.validate(self.report, **kw)

    def test_valid_full_crosscheck(self):
        out = qa.validate(self.report, self.source, self.pages)
        self.assertEqual(out["validation"], "PASS_WITH_REVIEW")
        self.assertEqual(out["source_findings"], 3)
        self.assertEqual(out["processed_findings"], 2)
        self.assertEqual(out["source_crosscheck"], "PASS")
        self.assertEqual(out["persisted_export_crosscheck"], "PASS")

    def test_optional_checks_not_claimed(self):
        out = qa.validate(self.report)
        self.assertEqual(out["source_crosscheck"], "NOT_RUN")
        self.assertEqual(out["persisted_export_crosscheck"], "NOT_RUN")

    def test_counts_corrupted(self):
        self.analysis["summary"]["processed_findings"] += 1
        self.reject("FINDING_COUNTS")

    def test_boolean_count(self):
        self.analysis["summary"]["with_reported_fix"] = True
        self.reject("SUMMARY_COUNT")

    def test_inventory_count_corrupted(self):
        self.analysis["inventory_summary"]["total_dependencies"] += 1
        self.reject("INVENTORY_DEPENDENCY_COUNTS")

    def test_matched_missing_version(self):
        self.f["installed_version"] = ""
        self.reject("MATCHED_IDENTITY_MISSING")

    def test_package_tamper_without_id(self):
        self.f["package_name"] = "different/package"
        self.reject("STABLE_ID")

    def test_version_tamper_even_with_rehashed_id(self):
        self.f["installed_version"] = "9.9.9"
        self.f["id"] = qa.stable_id(self.f)
        self.reject("SOURCE_PACKAGE_VERSION", source=self.source)

    def test_inventory_version_changed(self):
        self.source["inventory"]["dependencies"][0]["version"] = "v9.9.9"
        self.reject("SOURCE_INVENTORY_MATCH", source=self.source)

    def test_inventory_relationship_changed(self):
        self.source["inventory"]["dependencies"][0]["relationship"] = "transitive"
        self.source["inventory"]["dependencies"][1]["relationship"] = "direct"
        self.reject("SOURCE_INVENTORY_MATCH", source=self.source)

    def test_bad_cve(self):
        self.f["advisory_ids"][0] = "CVE-2026-1"
        self.reject("CVE_FORMAT")

    def test_primary_not_in_aliases(self):
        self.f["primary_advisory_id"] = "CVE-2099-0002"
        self.reject("PRIMARY_ADVISORY")

    def test_source_id_reuse(self):
        self.analysis["findings"][1]["source_finding_ids"] = [self.f["source_finding_ids"][0]]
        self.reject("SOURCE_ID_REUSED")

    def test_invented_source_advisory(self):
        self.f["source_vulnerability_ids"].append("CVE-2099-0002")
        self.reject("SOURCE_ADVISORY_MISMATCH", source=self.source)

    def test_fix_provenance(self):
        self.f["fix_evidence"] = "guaranteed safe"
        self.reject("FIX_PROVENANCE")

    def test_fake_primary_fix(self):
        self.f["fixed_version"] = "100.0"
        self.reject("PRIMARY_FIX")

    def test_multiple_fixes_not_single_recommendation(self):
        self.f["fixed_versions"].append("2.0")
        self.reject("PRIMARY_FIX")

    def test_unknown_review(self):
        out = qa.validate(self.report)
        self.assertEqual(out["review"]["unknown_severity"], 1)
        self.assertEqual(out["review"]["unmatched_or_ambiguous"], 1)

    def test_partial_review(self):
        self.analysis["scanner_status"] = "partial"
        self.assertEqual(qa.validate(self.report)["review"]["partial_scan"], 1)

    def test_empty_not_safe(self):
        self.analysis["findings"] = []
        self.analysis["summary"].update(source_findings=0, processed_findings=0,
            collapsed_duplicates=0, severity_counts={}, priority_counts={}, with_reported_fix=0)
        self.analysis["inventory_summary"].update(total_findings=0, matched_findings=0,
            unmatched_findings=0, ambiguous_findings=0)
        self.assertEqual(qa.validate(self.report)["review"]["zero_findings_not_proof_of_safety"], 1)

    def test_persisted_wrong_version(self):
        self.pages[0]["findings"][0]["installed_version"] = "9.9"
        self.reject("ROW_FIELD_MISMATCH", pages=self.pages)

    def test_persisted_wrong_fix(self):
        self.pages[0]["findings"][0]["fixed_version"] = "9.9"
        self.reject("ROW_FIELD_MISMATCH", pages=self.pages)

    def test_persisted_wrong_severity(self):
        self.pages[0]["findings"][0]["severity"] = "LOW"
        self.reject("ROW_FIELD_MISMATCH", pages=self.pages)

    def test_persisted_wrong_scan(self):
        self.pages[0]["scan_id"] = "other"
        self.reject("PAGE_SCAN_ID", pages=self.pages)

    def test_persisted_missing_page(self):
        self.reject("PERSISTED_COVERAGE", pages=self.pages[:1])

    def test_persisted_duplicate_page(self):
        self.reject("PAGE_OFFSET", pages=[self.pages[0], self.pages[0]])

    def test_persisted_wrong_fingerprint(self):
        self.pages[0]["findings"][0]["fingerprint"] = "fake"
        self.reject("ROW_IDENTITY", pages=self.pages)

    def test_persisted_wrong_offset(self):
        self.pages[1]["offset"] = 0
        self.reject("PAGE_OFFSET", pages=self.pages)

    def test_existing_scan_read_only(self):
        calls = []
        def get(path):
            calls.append(path)
            if path.endswith("/dependency-analysis"):
                return self.report
            return dict(scan_id=self.report["scan_id"], total=2, offset=0, limit=100,
                        findings=[p["findings"][0] for p in self.pages])
        a, pages = qa.fetch_existing(self.report["scan_id"], get)
        self.assertEqual(qa.validate(a, self.source, pages)["persisted_export_crosscheck"], "PASS")
        self.assertEqual(len(calls), 2)

    def test_existing_scan_page_mismatch(self):
        def get(path):
            if path.endswith("/dependency-analysis"):
                return self.report
            return self.pages[0]
        with self.assertRaisesRegex(qa.InvalidReport, "API_PAGE_MISMATCH"):
            qa.fetch_existing(self.report["scan_id"], get)

    def test_remote_api_rejected(self):
        for url in ["https://127.0.0.1:8085","http://example.invalid:8085",
                    "http://127.0.0.1:8085/path","http://user@127.0.0.1:8085"]:
            with self.subTest(url=url), self.assertRaisesRegex(qa.InvalidReport, "LOCAL_API_URL"):
                qa.local_getter(url, "x"*32)

    def test_bad_scan_id_no_request(self):
        with self.assertRaisesRegex(qa.InvalidReport, "SCAN_ID_FORMAT"):
            qa.fetch_existing("../projects", lambda _: self.fail("unexpected request"))

    def test_duplicate_json_keys(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"bad.json"
            p.write_text('{"a":1,"a":2}')
            with self.assertRaisesRegex(qa.InvalidReport, "DUPLICATE_JSON_KEY"):
                qa.load(p)

    def test_cli_fail_no_raw_data(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"bad.json"
            self.f["package_name"] = "private-package-example"
            p.write_text(json.dumps(self.report))
            proc = subprocess.run([sys.executable, str(Path(qa.__file__)),
                                   "--analysis", str(p)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("STABLE_ID", proc.stderr)
            self.assertNotIn("private-package-example", proc.stderr + proc.stdout)


if __name__ == "__main__":
    unittest.main()
