"""Hợp đồng Qt và SQLite cách ly. Dữ liệu tạo cho kiểm thử, không dùng đo hiệu quả AI."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch
from uuid import uuid4

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication

from desktop.model_view import Model, read_benchmark
from desktop.qt_pages import History
from file_manager import ID_TO_LABEL
from tests.test_csv_roundtrip import LocalAPICase


def seed_rows(rt, classes=(1, 0, 2, None, 3, 1, 2), mode="replay"):
    db, key = rt.db, uuid4().hex
    db.write("create_job", dict(id=key, filename="kiểm thử.csv", kind="csv", source_bytes=10,
                                input_path=None, csv_layout="awid", settings={}, mode=mode))
    db.write("start", dict(id=key))
    rows = []
    for i, label in enumerate(classes, 1):
        status = "insufficient_data" if label is None else "low_confidence" if i == 3 else "predicted"
        rows.append(dict(source_row=i, source_timestamp=None, timestamp="2026-12-15T12:00:00.000+00:00",
                         class_id=label, predicted_label=ID_TO_LABEL.get(label),
                         prediction_score=None if label is None else .51 if i == 3 else .71,
                         status=status, available_features=0 if label is None else 1,
                         feature_coverage=0 if label is None else 1/75, expected_class_id=None, class_probabilities=None))
    db.write("append_batch", dict(id=key, records=rows, progress={}, model_checksum="contract", feature_schema_checksum="contract"))
    counts = {label: classes.count(i) for i, label in ID_TO_LABEL.items()}
    db.write("finish", dict(id=key, status="complete", summary=dict(samples=len(rows), class_counts=counts,
                                                                   predicted_samples=sum(counts.values()))))
    return key


class HistoryContract(LocalAPICase):
    def test_flagged_and_quality_are_independent_before_paging(self):
        with self.backend() as rt:
            key = seed_rows(rt)
            seed_rows(rt, (0, 1), "offline")
            query = "/history?flagged=true&mode=replay&limit=2"
            pages = [self.request(query + "&offset=" + str(i)) for i in (0, 2, 4, 6)]
            self.assertEqual([p["total"] for p in pages], [5]*4)
            rows = [r for page in pages for r in page["items"]]
            self.assertEqual([r["source_row"] for r in rows], [7, 6, 5, 3, 1])
            self.assertEqual({r["job_id"] for r in rows}, {key})
            self.assertEqual(self.request(query + "&status=low_confidence")["total"], 1)
            self.assertEqual(self.request(query + "&status=insufficient_data")["total"], 0)
            self.assertEqual(self.request("/detections?flagged=true&job_id=" + key)["total"], 5)
            self.assertEqual(self.request("/history?q=" + key)["total"], 7)
            self.assertEqual(self.request("/analysis/jobs?session_list=true&q=" + key)["total"], 1)
            self.assertEqual(self.request("/dashboard/stats")["threat_predictions"], 6)


class ReviewUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def test_dashboard_filter_removes_hidden_local_query(self):
        app = Mock(page_size=2)
        page = History(app)
        self.addCleanup(page.deleteLater)
        page.table.search.setText("khác")
        page.from_time.setText("12/12/2026")
        page.mode.setCurrentIndex(1)
        page.quality.setCurrentIndex(2)
        page.open_flagged(18)
        self.assertEqual(page.table.search.text(), "")
        self.assertIsNone(page.filters["mode"])
        self.assertIsNone(page.filters["status"])
        self.assertIsNone(page.filters["from_time"])
        self.assertTrue(page.filters["flagged"])
        self.assertIn("18", page.scope_note(7))
        self.assertIn("7", page.scope_note(7))
        app.navigate.assert_called_with("history")

    def test_model_sections_survive_missing_metadata_and_report(self):
        view = Model(Mock())
        self.addCleanup(view.deleteLater)
        view.mapping(dict(features=[dict(feature="feat_0", awid_index=0, awid_field="tên", tshark_field="frame.time")]))
        view.info_failed("Gián đoạn")
        self.assertIn("Gián đoạn", view.status.text())
        self.assertEqual(view.table.proxy.rowCount(), 1)
        view.query.setText("frame.time")
        self.assertEqual(view.table.proxy.rowCount(), 1)
        view.received(({"status":"unloaded"}, None, None))
        self.assertIn("Chưa nạp", view.status.text())
        self.assertIn("Không có thông tin phiên bản", view.status.text())
        view.model_status({"status":"untrained", "message":"Chưa huấn luyện"})
        self.assertIn("Chưa huấn luyện", view.network_state.text())
        self.assertTrue(view.awid.scores.isHidden())
        self.assertTrue(view.holdout.scores.isHidden())

    def test_evaluator_output_is_separate_from_awid_test_and_requires_both_hashes(self):
        import numpy as np
        import pandas as pd
        from backend.app.core.evaluation import run_evaluation

        # Contract only. Never open a dataset, deserialize a cache or fit an estimator.
        model = Mock()
        info = {"checksums": {"wifi_ids_lgbm.pkl": "a"*64, "model_features.pkl": "b"*64}}
        model.model_info.return_value = info
        model._class_ids = list(range(4))
        model._model.predict_proba.return_value = np.full((4, 4), .25)
        fixture = pd.DataFrame({"contract": [1, 2, 3, 4]})
        with patch("backend.app.core.evaluation.load_holdout", return_value=(fixture, np.arange(4))):
            report = run_evaluation(model)
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1] / "work") as temp:
            root = Path(temp)
            (root / "work").mkdir()
            path = root / "work/evaluation.json"
            path.write_text(json.dumps(report))
            self.assertIsNone(read_benchmark(info, root))
            parsed = read_benchmark(info, root, cached_split=True)
            self.assertEqual(parsed[0]["evaluated_rows"], 4)
            view = Model(Mock())
            self.addCleanup(view.deleteLater)
            view.received((info, None, parsed))
            self.assertTrue(view.awid.scores.isHidden())
            self.assertFalse(view.holdout.scores.isHidden())
            self.assertEqual(view.holdout.matrix.proxy.rowCount(), 4)
            for changes in (dict(model_checksums={}), dict(split_rows=3), dict(class_order=[])):
                path.write_text(json.dumps(dict(report, **changes)))
                self.assertIsNone(read_benchmark(info, root, cached_split=True))

    def test_awid_report_requires_order_hash_support_and_finite_metrics(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "work").mkdir()
            path = root / "work/evaluation.json"
            hashes = {"wifi_ids_lgbm.pkl":"a", "model_features.pkl":"b"}
            info = dict(checksums=hashes)
            rows = [dict(label=label, support=1, f1=1, precision=1, recall=1) for label in ID_TO_LABEL.values()]
            report = dict(artifact_sha256_after=hashes, scope="awid-test", status="evaluated",
                          metrics=dict(evaluated_rows=4, per_class=rows, accuracy=1, macro_f1=1))
            for bad in ({}, dict(report, artifact_sha256_after={}), dict(report, metrics=dict(report["metrics"], per_class=rows[::-1])),
                        dict(report, metrics=dict(report["metrics"], evaluated_rows=5)),
                        dict(report, metrics=dict(report["metrics"], accuracy=float("nan")))):
                path.write_text(json.dumps(bad))
                self.assertIsNone(read_benchmark(info, root))
            path.write_text(json.dumps(report))
            self.assertEqual(read_benchmark(info, root)[0]["per_class"], rows)


class AlertsContract(LocalAPICase):
    def test_related_sample_state_and_attention_agree(self):
        with self.backend() as rt:
            key = seed_rows(rt, (1, 0, 2, 1))
            rows = self.request("/history?ascending=true")["items"]
            note = "Kiểm tra thủ công"
            alert = self.request("/alerts", dict(detection_id=rows[0]["id"], severity="medium",
                                                 title="Kiểm thử", note=note), expected=201)
            path = "/alerts/" + alert["id"]
            self.assertEqual(alert["linked_samples"], [dict(id=rows[0]["id"], job_id=key, source_row=1)])
            self.assertEqual(alert["retained_evidence"], 1)
            self.assertEqual(self.request("/alerts?attention=true")["total"], 1)
            result = self.request(path, dict(status="resolved", reviewed_sample_count=1, note="Đã đối chiếu"), method="PATCH")
            self.assertEqual(result["note"], "Đã đối chiếu")
            self.assertEqual(self.request("/alerts?attention=true")["total"], 0)
            self.assertEqual(self.request("/dashboard/stats")["alerts_requiring_attention"], 0)
            self.assertEqual(self.request("/alerts?status=resolved")["items"][0]["note"], "Đã đối chiếu")


class AlertSelection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def test_late_detail_failed_save_and_draft(self):
        from desktop.qt_pages import Alerts
        app = MagicMock(page_size=50)
        pending = []
        def enqueue(key, load, receive, error):
            pending.append((key, load, receive, error))
            return True
        app.work.side_effect = enqueue
        page = Alerts(app)
        self.addCleanup(page.deleteLater)
        def item(key):
            return dict(id=key, title=key, filename="Kiểm thử", severity="medium", status="open", note="Gốc",
                        sample_count=1, origin="manual_review", severity_overridden=True, mode="replay", job_id="job")
        a, b = item("A"), item("B")
        page.select(a)
        page.select(b)
        self.assertFalse(page.save_button.isEnabled())
        pending.pop()[2](a)
        self.assertIsNone(page.current)
        pending.pop()[2](b)
        self.assertEqual(page.current["id"], "B")
        page.note.setText("Nội dung B")
        page.save()
        _, load, _, fail = pending.pop()
        load()
        self.assertEqual(app.api.request.call_args.args[1], "/api/alerts/B")
        fail(ValueError("Lỗi ghi"))
        self.assertEqual(page.note.text(), "Nội dung B")
        self.assertTrue(page.save_button.isEnabled())
        page.select(a)
        pending.pop()[2](a)
        self.assertEqual(page.note.text(), "Gốc")
        page.select(b)
        pending.pop()[2](b)
        self.assertEqual(page.note.text(), "Nội dung B")
        page.save()
        late = pending.pop()[2]
        page.select(a)
        pending.pop()[2](a)
        page.note.setText("Đang nhập A")
        late(dict(b, note="Nội dung B"))
        self.assertEqual(page.note.text(), "Đang nhập A")
        self.assertEqual(page.current["id"], "A")
        app.pages.__getitem__.return_value.refresh.assert_called_once()
