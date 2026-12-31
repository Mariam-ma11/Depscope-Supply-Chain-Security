import unittest
from real_project_benchmark import evaluate
class Evaluation(unittest.TestCase):
    def test_positive_controls_are_not_false_positives(self):
        labels=[("p","npm","x","1","CVE-2020-1234"),("p","npm","y","1","CVE-2020-5678"),("p","npm","z","1","CVE-2020-9999")]
        evidence={"findings":[{"ecosystem":"npm","name":"x","version":"1","advisory_ids":["CVE-2020-1234","CVE-2020-9000"]}],"checked_coordinates":[{"ecosystem":"npm","name":"y","version":"1"}],"coordinate_list_truncated":False}
        r=evaluate(labels,evidence)
        self.assertEqual((r["matched"],r["not_reported_on_checked_coordinate"],r["unassessed"]),(1,1,1))
        self.assertIsNone(r["false_positives"])
        self.assertEqual(r["additional_unlabelled_advisory_ids"],1)
if __name__=="__main__":unittest.main()
