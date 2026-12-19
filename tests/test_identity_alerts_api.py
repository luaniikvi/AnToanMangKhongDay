"""End-to-end: a real PCAP through the API must create a rule-based alert."""

import unittest
from pathlib import Path

from tests.test_csv_roundtrip import LocalAPICase

CAPTURE = Path(__file__).resolve().parents[2] / "redteam-tool" / "mon0test.pcapng"


@unittest.skipUnless(CAPTURE.is_file(), "The impersonation capture is not present")
class IdentityAlertTests(LocalAPICase):
    def test_rule_hit_creates_a_rule_based_alert(self):
        with self.backend() as runtime:
            job = self.ingest(CAPTURE.name, CAPTURE.read_bytes())
            rows = self.request("/alerts?job_id=" + job["id"])["items"]
            # `origin` is constrained to manual_review/automatic_policy; `basis`
            # is what separates a deterministic address assertion from a model
            # cluster, so that is the field under test.
            ruled = [row for row in rows if row.get("basis") == "address_rule"]
            self.assertTrue(ruled, [(row.get("origin"), row.get("basis")) for row in rows])
            rules = {row["title"].split(" · ")[0] for row in ruled}
            self.assertIn("BSSID_MULTIPLE_SSIDS", rules)
            for row in ruled:
                self.assertEqual(row["class_id"], 2)
                self.assertEqual(row["predicted_label"], "impersonation")
                # A completed job promotes its alerts out of "provisional".
                self.assertEqual(row["evidence_status"], "valid")
                self.assertFalse(row["evidence"].get("attack_confirmed", False))
                self.assertEqual(row["detection_source"], "Quy tắc danh tính Wi-Fi")
                self.assertIsNone(row["prediction_score"])
            summary = job["summary"]
            self.assertEqual(summary["identity_rules"]["counters"]["findings"], len(ruled))
            # No detections row was written for the rule hit, so the history table
            # cannot present it as a model prediction.
            detections = self.request("/detections?job_id=" + job["id"])["items"]
            self.assertFalse([d for d in detections if d["source_row"] == 67 and d["class_id"] == 2],
                             "a rule alert must not masquerade as a model impersonation prediction")

    def test_clean_capture_creates_no_rule_alert(self):
        clean = Path(__file__).resolve().parents[2] / "redteam-tool" / "t.pcapng"
        if not clean.is_file():
            self.skipTest("The clean capture is not present")
        with self.backend():
            job = self.ingest(clean.name, clean.read_bytes())
            rows = self.request("/alerts?job_id=" + job["id"])["items"]
            self.assertFalse([r for r in rows if r.get("basis") == "address_rule"])
            self.assertEqual(job["summary"]["identity_rules"]["counters"]["findings"], 0)


if __name__ == "__main__":
    unittest.main()
