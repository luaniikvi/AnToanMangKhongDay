"""Rule assertions reach the same bounded policy as model predictions."""

import unittest

from backend.app.core.threat_policy import VERSION, feed, initial_state, policy_info


def prediction(row, class_id=1, score=0.95):
    return {
        "source_row": row,
        "source_timestamp": str(1700000000 + row),
        "timestamp": "2026-01-01T00:00:00.000Z",
        "class_id": class_id,
        "predicted_label": "flooding",
        "prediction_score": score,
        "status": "predicted",
        "available_features": 40,
        "feature_coverage": 0.6,
        "bssid": None,
        "ssid": None,
    }


def rule(row, rule_id="SSID_TWIN_SAME_CHANNEL", bssid="02:11:22:33:44:55", ssid="Net", severity="high"):
    return {
        "source_row": row,
        "source_timestamp": str(1700000000 + row),
        "timestamp": "2026-01-01T00:00:00.000Z",
        "class_id": 2,
        "predicted_label": "impersonation",
        "prediction_score": None,
        "status": "insufficient_data",
        "available_features": 0,
        "feature_coverage": 0.0,
        "bssid": bssid,
        "ssid": ssid,
        "rule_id": rule_id,
        "rule_name": "Cùng SSID trên cùng kênh bởi BSSID khác nhà sản xuất",
        "rule_severity": severity,
    }


class RulePolicyTests(unittest.TestCase):
    def test_one_rule_hit_creates_an_alert(self):
        """A single evil-twin advertisement must not wait for three samples."""
        state = initial_state("pcap")
        changes = feed(state, [rule(1)])
        self.assertEqual(len(changes), 1)
        event = changes[0]["event"]
        self.assertEqual(event["rule_id"], "SSID_TWIN_SAME_CHANNEL")
        self.assertEqual(event["origin"], "rule_based")
        self.assertEqual(event["policy_severity"], "high")
        self.assertEqual(event["class_id"], 2)
        self.assertEqual(event["basis"], "address_rule")

    def test_rule_hit_is_not_gated_by_the_model_score_floor(self):
        state = initial_state("pcap")
        changes = feed(state, [rule(1)])
        self.assertTrue(changes)
        self.assertEqual(state["counts"]["below_policy"], 0)

    def test_two_rules_on_one_row_are_two_findings(self):
        state = initial_state("pcap")
        changes = feed(state, [rule(1, "BSSID_MULTIPLE_SSIDS", severity="medium"),
                               rule(1, "SSID_TWIN_SAME_CHANNEL", severity="high")])
        self.assertEqual(len(changes), 2)
        self.assertEqual({c["event"]["rule_id"] for c in changes},
                         {"BSSID_MULTIPLE_SSIDS", "SSID_TWIN_SAME_CHANNEL"})

    def test_model_and_rule_may_share_a_row(self):
        """A rule assertion and a model prediction on one frame are both kept."""
        state = initial_state("pcap")
        changes = feed(state, [prediction(1), prediction(2), rule(2), prediction(3)])
        kinds = {c["event"].get("rule_id") or "model" for c in changes}
        self.assertIn("model", kinds)
        self.assertIn("SSID_TWIN_SAME_CHANNEL", kinds)
        # The shared row is not counted twice as a duplicate.
        self.assertEqual(state["counts"]["duplicate_rows_ignored"], 0)

    def test_same_rule_repeating_extends_one_finding(self):
        state = initial_state("pcap")
        changes = feed(state, [rule(1), rule(2)])
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["event"]["sample_count"], 2)
        self.assertEqual(changes[0]["members"], [1, 2])

    def test_distinct_networks_under_one_rule_stay_separate(self):
        """Four unrelated networks must not collapse into one alert."""
        state = initial_state("pcap")
        changes = feed(state, [
            rule(1, bssid="02:11:22:33:44:55", ssid="A"),
            rule(2, bssid="02:11:22:33:44:66", ssid="B"),
            rule(3, bssid="02:11:22:33:44:77", ssid="C"),
        ])
        self.assertEqual(len(changes), 3)
        self.assertEqual({c["event"]["first_ssid"] for c in changes}, {"A", "B", "C"})

    def test_rule_severity_overrides_the_window_ladder(self):
        """A high-severity rule stays high even with a single sample."""
        state = initial_state("pcap")
        event = feed(state, [rule(1, severity="high")])[0]["event"]
        self.assertEqual(event["policy_severity"], "high")
        self.assertEqual(event["peak_window_count"], 1)

    def test_low_severity_rule_stays_low(self):
        state = initial_state("pcap")
        event = feed(state, [rule(1, "BSSID_CHANNEL_MOVED", severity="low")])[0]["event"]
        self.assertEqual(event["policy_severity"], "low")

    def test_model_path_is_unchanged(self):
        """Three qualifying predictions still form a cluster, as before."""
        state = initial_state("pcap")
        changes = feed(state, [prediction(1), prediction(2), prediction(3)])
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["event"]["predicted_label"], "flooding")
        self.assertEqual(state["counts"]["events_created"], 1)

    def test_policy_declares_rule_semantics(self):
        info = policy_info()
        self.assertEqual(info["version"], VERSION)
        self.assertEqual(info["rule_based"]["minimum_samples"], 1)


if __name__ == "__main__":
    unittest.main()
