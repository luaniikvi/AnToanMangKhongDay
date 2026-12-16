"""Offline contract tests. Artifacts exist only in a temporary project subdirectory."""

import csv
import json
import math
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import numpy as np

from backend.app.config import PROJECT_ROOT
from backend.app.core import network_ai as ai
from training import network

PROVENANCE = dict(dataset="offline fixture", source="unit test", license_note="test only", normal_label="baseline")


def sample(n, abnormal=False):
    count = n + 2 + (200 if abnormal else 0)
    size = 200 if abnormal else 64
    return {
        "flow_id": f"F{count}", "src_ip": "192.0.2.1", "protocol": "TCP",
        "fwd_packets": count, "bwd_packets": 0, "fwd_bytes": count * size,
        "bwd_bytes": 0, "retransmissions": 0, "duration": 1.0, "active_time": 1,
        "idle_time": 0, "length_min": size, "length_max": size, "length_std": 0,
        "length_mean": size, "flags": {"ACK": count}, "iat_mean": 1 / (count - 1),
        "iat_min": 1 / (count - 1), "iat_max": 1 / (count - 1), "iat_std": 0,
        "packets_per_second": count, "bytes_per_second": count * size,
        "syn_ack_ratio": 0, "upload_download_ratio": None,
    }


def examples():
    for i, partition in enumerate(network.SPLITS):
        for n in range(i * 20, (i + 1) * 20):
            for abnormal in (False, True):
                flow = sample(n, abnormal)
                yield {
                    **flow, "group": f"group{i}", "partition": partition,
                    "label": "deviation" if abnormal else "baseline",
                    "flags": json.dumps(flow["flags"]),
                }


class NetworkModelTests(unittest.TestCase):
    def setUp(self):
        work = PROJECT_ROOT / "work"
        work.mkdir(exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=work)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.csv = self.root / "flows.csv"
        target = patch.object(ai, "MODEL_DIR", self.root / "network")
        target.start()
        self.addCleanup(target.stop)

    def write(self, rows):
        with self.csv.open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)

    def test_shared_vector_excludes_identity_and_rejects_bad_inputs(self):
        row = sample(0)
        vector = ai.flow_vector(row)
        self.assertEqual(len(vector), len(ai.FEATURES))
        self.assertTrue(math.isnan(vector[ai.FEATURES.index("upload_download_ratio")]))
        np.testing.assert_equal(vector, ai.flow_vector({
            **row, "src_ip": "2001:db8::100", "flow_id": "different", "timestamp": 100, "label": "bad",
        }))
        for invalid in ({"duration": "inf"}, {"length_min": 12345}, {"flags": {"SYN": -3}},
                        {"protocol": "UDP"}, {"flags": "not-json"}, {"fwd_packets": 0}):
            with self.assertRaises(ValueError):
                ai.flow_vector({**row, **invalid})

    def test_missing_and_invalid_artifacts_never_load_pickles(self):
        ai.MODEL_DIR.mkdir()
        (ai.MODEL_DIR / "network_model.pkl").write_bytes(b"not trusted")
        model = ai.NetworkModel()
        self.assertEqual(model.status()["status"], "untrained")
        self.assertEqual(model.predict([sample(1)]), [])
        (ai.MODEL_DIR / "current.json").write_text('{"version": "../untrusted"}')
        self.assertEqual(ai.NetworkModel().status()["status"], "invalid")

    def test_training_validation_and_leakage(self):
        rows = list(examples())
        self.write(rows + [rows[0], {**rows[0], "group": "group2", "partition": "test"}])
        info = network.train(self.csv, **PROVENANCE, validate_only=True)
        self.assertEqual(info["duplicate_ids_removed"], 1)
        self.assertEqual(info["cross_partition_duplicates_removed"], 1)
        self.assertFalse(ai.MODEL_DIR.exists())
        for edit in ({"partition": "test"}, {"label": "other"}, {"duration": "nan"}, {"group": ""}):
            self.write(rows + [{**rows[0], **edit}])
            with self.assertRaises(ValueError):
                network.train(self.csv, **PROVENANCE)
        self.assertFalse(ai.MODEL_DIR.exists())

    def test_roundtrip_prediction_shap_and_integrity(self):
        self.write(list(examples()))
        metadata = network.train(self.csv, **PROVENANCE)
        model = ai.NetworkModel()
        info = model.status()
        self.assertTrue(info["ready"], info)
        self.assertEqual(info["version"], metadata["version"])
        evaluation = info["evaluation"]
        self.assertEqual(sum(map(sum, evaluation["confusion_matrix"])), evaluation["test_rows"])
        self.assertEqual(set(evaluation["feature_importance"]), set(ai.FEATURES))
        self.assertGreater(evaluation["benchmark"]["flows_per_second"], 0)
        results = model.predict([{}, sample(10), sample(10, True)])
        self.assertEqual([row["is_anomaly"] for row in results], [False, True])
        flagged = results[-1]
        self.assertTrue(flagged["explanation"])
        total = flagged["expected_margin"] + flagged["other_contributions"]
        total += sum(part["contribution"] for part in flagged["explanation"])
        self.assertAlmostEqual(total, flagged["raw_margin"])
        raw = model._booster.predict(ai.flow_vector(sample(10, True))[None, :], raw_score=True, num_threads=2)
        self.assertAlmostEqual(total, raw[0, 1])
        json.dumps(results, allow_nan=False)
        release = ai.MODEL_DIR / metadata["version"]
        (release / "feature_schema.json").write_text("{}")
        self.assertFalse(ai.NetworkModel().status()["ready"])

    def test_api_export_keeps_unlabeled_rows_and_omits_identifiers(self):
        key = "a" * 32
        client = Mock()
        client.get.side_effect = [
            {"status": "complete", "source_sha256": "b" * 64},
            {"items": [sample(1)], "total": 2}, {"items": [sample(2)], "total": 2},
        ]
        self.assertEqual(network.export(client, [key, key], self.csv), 2)
        with self.csv.open(encoding="utf-8-sig") as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(rows[0]["label"], "")
        self.assertNotIn("src_ip", rows[0])
        np.testing.assert_equal(ai.flow_vector(rows[0]), ai.flow_vector(sample(1)))
        with self.assertRaises(FileExistsError):
            network.export(client, [key], self.csv)
        with self.assertRaises(ValueError):
            network.train(self.csv, **PROVENANCE)


if __name__ == "__main__":
    unittest.main()
