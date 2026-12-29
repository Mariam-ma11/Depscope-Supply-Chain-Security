import unittest
import copy
import m2_p4_t01_validate as qa
from m2_p4_t02_review import review
from test_m2_p4_t01_validate import fixtures


class TestT02(unittest.TestCase):
    def setUp(self):
        self.payload, self.source, _ = fixtures()
        self.r = self.payload["analysis"]
        self.f = self.r["findings"][0]

    def severity(self, level):
        old, new = self.f["severity"], level
        self.r["summary"]["severity_counts"][old] -= 1
        self.r["summary"]["severity_counts"][new] = self.r["summary"]["severity_counts"].get(new, 0) + 1
        p, q = self.f["priority"], qa.SEVERITIES[new]
        self.r["summary"]["priority_counts"][p] -= 1
        self.r["summary"]["priority_counts"][q] = self.r["summary"]["priority_counts"].get(q, 0) + 1
        self.f.update(severity=new, priority=q)

    def test_dedup_count(self):
        out = review(self.payload, self.source)
        self.assertEqual(out["collapsed_duplicates"], 1)
        self.assertEqual(out["raw_severity_crosscheck"], "PASS")

    def test_all_priority_mapping(self):
        for level, priority in qa.SEVERITIES.items():
            with self.subTest(level=level):
                self.setUp()
                self.severity(level)
                self.assertEqual(self.f["priority"], priority)
                # A wrong mapping is rejected even if summary agrees with it.
                self.f["priority"] = "invalid"
                with self.assertRaisesRegex(qa.InvalidReport, "SEVERITY_PRIORITY"):
                    review(self.payload)

    def test_conflicting_raw_severity_preserves_highest(self):
        self.source["findings"][0]["finding"]["severity"] = "LOW"
        self.assertEqual(review(self.payload, self.source)["raw_severity_crosscheck"], "PASS")

    def test_downgraded_high(self):
        self.severity("LOW")
        with self.assertRaisesRegex(qa.InvalidReport, "SEVERITY_DOWNGRADE"):
            review(self.payload, self.source)

    def test_inflated_known_severity(self):
        self.severity("CRITICAL")
        with self.assertRaisesRegex(qa.InvalidReport, "UNSUPPORTED_SEVERITY_UPGRADE"):
            review(self.payload, self.source)

    def test_unknown_metadata_enrichment(self):
        self.source["findings"][1]["finding"]["severity"] = "UNKNOWN"
        self.severity("CRITICAL")
        self.f["severity_source"]="osv-ecosystem-specific"
        self.assertEqual(review(self.payload, self.source)["raw_severity_crosscheck"], "PASS")

    def test_missing_severity_provenance(self):
        self.source["findings"][1]["finding"]["severity"] = "UNKNOWN"
        self.severity("CRITICAL")
        with self.assertRaisesRegex(qa.InvalidReport, "SEVERITY_PROVENANCE"):
            review(self.payload, self.source)

    def test_offline_unknown_not_inflated(self):
        self.r["metadata_mode"]="offline"
        self.source["findings"][1]["finding"]["severity"] = "UNKNOWN"
        self.severity("CRITICAL")
        with self.assertRaisesRegex(qa.InvalidReport, "UNSUPPORTED_SEVERITY_UPGRADE"):
            review(self.payload, self.source)

    def test_primary_alias_preference(self):
        self.f["primary_advisory_id"]="GHSA-demo-test-only"
        self.f["id"]=qa.stable_id(self.f)
        with self.assertRaisesRegex(qa.InvalidReport, "PRIMARY_ALIAS_ORDER"):
            review(self.payload)

    def test_shared_alias_different_scope_not_duplicate(self):
        self.r["findings"][1]["advisory_ids"].append(self.f["primary_advisory_id"])
        self.r["findings"][1]["primary_advisory_id"]=self.f["primary_advisory_id"]
        self.r["findings"][1]["id"]=qa.stable_id(self.r["findings"][1])
        self.assertEqual(review(self.payload)["overlapping_aliases_require_review"], 0)

    def test_overlapping_aliases_same_scope_review(self):
        f=copy.deepcopy(self.f)
        f["advisory_ids"]=["CVE-2099-0000", self.f["primary_advisory_id"]]
        f["primary_advisory_id"]="CVE-2099-0000"
        f["id"]=qa.stable_id(f)
        f["source_finding_ids"]=["raw-extra"]
        self.r["findings"].append(f)
        self.r["summary"]["source_findings"]+=1
        self.r["summary"]["processed_findings"]+=1
        self.r["summary"]["with_reported_fix"]+=1
        self.r["summary"]["severity_counts"]["HIGH"]+=1
        self.r["summary"]["priority_counts"]["P2"]+=1
        self.r["inventory_summary"]["total_findings"]+=1
        self.r["inventory_summary"]["matched_findings"]+=1
        self.assertEqual(review(self.payload)["overlapping_aliases_require_review"],1)
