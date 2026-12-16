"""Native workflows with local, deterministic test observations. No interface is opened."""
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QMimeData, QPoint, QPointF, QTimer, Qt, QUrl
from PySide6.QtGui import QDragEnterEvent, QDropEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QFileDialog, QLineEdit
from desktop.design import DARK, LIGHT, stylesheet
from desktop.inspection import Analysis, BAD_EXTENSION, FILE_CHANGED, FeatureDialog, PREVIEW, evaluation_html
from desktop.qt_base import choose_file
from desktop.network import Network, TABLES, audit_text
from desktop.qt_pages import Reports
from desktop.wireless import Monitoring
from tests.network_fixtures import ethernet, radiotap

ROOT = Path(__file__).resolve().parents[1]


class InspectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def page(self, cls):
        app = Mock(page_size=25, ready=True, limits={})
        page = cls(app)
        self.addCleanup(page.deleteLater)
        self.addCleanup(page.close)
        page.show()
        return page

    def settle(self):
        for _ in range(5):
            self.qt.processEvents()

    def test_filters_tab_scoping_and_resizing(self):
        page = self.page(Network)
        page.refresh = Mock()
        for theme in (DARK, LIGHT):
            page.setStyleSheet(stylesheet(theme, 16))
            page.resize(764, 700)
            for index, kind in enumerate(TABLES):
                page.tabs.setCurrentIndex(index)
                self.assertEqual(page.kind, kind)
                self.settle()
                self.assertEqual(page.horizontalScrollBar().maximum(), 0, kind)
            page.open_session("a"*32, "dns", ip="2001:db8::10")
            page.response.setCurrentIndex(2)
            page.apply()
            self.assertEqual(page.params["response"], "true")
            page.open_session("b"*32, "events", flow_id="F1", category="DNS")
            self.assertNotIn("response", page.params)
            self.assertEqual((page.params["flow_id"], page.params["category"]), ("F1", "DNS"))
            self.assertFalse(page.params["ip"])
            page.offset = 50
            page.query.setText("example.org")
            page.since.setText("2026-01-01 00:00:00")
            page.apply()
            self.assertEqual(page.offset, 0)
            self.assertGreater(page.params["since"], 0)

    def test_evidence_replaces_rows_on_session_change(self):
        page = self.page(Network)
        job = dict(id="a"*32, filename="test.pcap")
        packet = dict(number=1, timestamp=1700000000.1, src_ip="192.0.2.1", dst_ip="192.0.2.2")
        snapshot = dict(summary=dict(packets=1, bytes=54), mode="network", status="complete")
        page.received((0, [job], job["id"], snapshot, dict(items=[packet], total=1)))
        page.grid.table.selectRow(0)
        self.assertEqual(page.grid.current()["raw"], packet)
        page.apply(refresh=False)
        self.assertFalse(page.grid.current())
        page.received((0, [job], job["id"], snapshot, dict(items=[packet], total=1)))
        self.assertFalse(page.grid.current(), "stale HTTP responses must not repopulate a new session")

    def test_multi_select_and_single_capture_key_scope(self):
        page = self.page(Analysis)
        (ROOT / "work").mkdir(exist_ok=True)
        with TemporaryDirectory(dir=ROOT/"work") as tmp:
            inputs = [Path(tmp)/"a.pcap", Path(tmp)/"b.pcap"]
            inputs[0].write_bytes(ethernet())
            inputs[1].write_bytes(radiotap())
            requests, started, released = [], [], []
            def handle(method, url, **kwargs):
                if method == "DELETE":
                    released.append(url)
                    return {}
                if url.endswith("/start"):
                    self.assertNotIn("upload", kwargs)
                    started.append(url)
                    return {"id": str(len(started))}
                self.assertNotIn("csv_layout", kwargs["params"])
                requests.append((url, kwargs["upload"], kwargs["params"]["analysis_mode"]))
                return dict(id=url.split("/")[-1], filename=kwargs["upload"].name, size=67, expires_in=900,
                            status="Tương thích", can_start=True, format="PCAP")
            page.app.work.side_effect = lambda _, fn, ok, err=None: (ok(fn()), True)[1]
            page.app.api.request.side_effect = handle
            page.app.api.get.return_value = {"status":"complete"}
            page.request = lambda k, fn, cb: cb(fn())
            page.refresh = Mock()
            page.set_files(inputs)
            self.assertEqual(page.selected_paths, inputs)
            self.assertTrue(page.use_key.isHidden())
            self.assertTrue(page.start_button.isEnabled())
            self.assertFalse(started)
            page.set_files(inputs[-1:])
            page.analysis_mode.setCurrentIndex(1)
            self.assertTrue(page.use_key.isHidden())
            self.assertEqual(requests[-1][2], "network")
            self.assertCountEqual(released, [url for url, *_ in requests[:3]])
            page.set_files(inputs)
            self.assertEqual([path for _, path, _ in requests[-2:]], inputs)
            self.assertEqual(page.preview_file.count(), 2)
            page.analyze()
            self.assertEqual(started, [requests[-2][0] + "/start"])
            page.poll_batch()
            self.assertEqual(started, [url + "/start" for url, *_ in requests[-2:]])
            self.assertFalse(page.batch_timer.isActive())
            self.assertFalse(page.start_button.isEnabled())

    def test_key_dialog_clears_field_and_rejects_unconfirmed_use(self):
        page = self.page(Analysis)
        fields = []
        def enter():
            dialog = self.qt.activeModalWidget()
            fields.extend(dialog.findChildren(QLineEdit))
            fields[-1].setText("test-invalid-key")
            dialog.accept()
        QTimer.singleShot(0, enter)
        self.assertIsNone(page.key_dialog())
        self.assertFalse(fields[-1].text())
        page.app.api.request.assert_not_called()

    def test_picker_and_drop_use_final_extension_and_cancel_pending_preview(self):
        page = self.page(Analysis)
        page.colors, page.font_size = DARK, 15
        page.resize(768, 720)
        page.setStyleSheet(stylesheet(DARK, 15))
        self.settle()
        filters = []
        def inspect_picker():
            dialog = self.qt.activeModalWidget()
            if isinstance(dialog, QFileDialog):
                filters.extend(dialog.nameFilters())
                dialog.reject()
        QTimer.singleShot(0, inspect_picker)
        self.assertIsNone(choose_file(page, multiple=True))
        self.assertEqual(filters, ["Dữ liệu mạng (*.csv *.pcap *.pcapng)"])
        with patch("desktop.inspection.choose_file", return_value=None) as pick:
            QTest.mouseClick(page.drop, Qt.MouseButton.LeftButton)
            pick.assert_called_once_with(page, multiple=True)
        def drop(path):
            mime = QMimeData()
            mime.setUrls([QUrl.fromLocalFile(str(path))])
            args = Qt.DropAction.CopyAction, mime, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier
            self.qt.sendEvent(page.drop, QDragEnterEvent(QPoint(3, 3), *args))
            self.qt.sendEvent(page.drop, QDropEvent(QPointF(3, 3), *args))
        with TemporaryDirectory(dir=ROOT/"work") as tmp:
            file = Path(tmp)/"data.CsV"
            file.write_text("test", encoding="utf-8")
            drop(file)
            self.assertEqual(page.selected_paths, [file])
            transfer = page.transfer
            self.assertIsNotNone(transfer)
            self.assertFalse(page.start_button.isEnabled())
            for suffix in ("csv.exe", "txt", "zip", "cap", "xlsx", "7z", "json", "pdf", "rar"):
                drop(file.with_suffix("." + suffix))
                self.assertEqual(str(page.app.error.call_args.args[0]), BAD_EXTENSION)
                self.assertFalse(page.selected_paths or page.start_button.isEnabled())
            self.assertTrue(transfer.cancelled.is_set())

    def test_preview_replacement_cancel_rejection_and_source_change(self):
        page = self.page(Analysis)
        pending, released, started = [], [], []
        def work(name, fn, done, fail=None):
            if name.startswith("analysis:preview:"):
                pending.append((name.split(":")[-1], done))
            else:
                try:
                    done(fn())
                except ValueError as exc:
                    fail(exc)
            return True
        def request(method, url, **kwargs):
            (released if method == "DELETE" else started).append(url)
        page.app.work.side_effect = work
        page.app.api.request.side_effect = request
        with TemporaryDirectory(dir=ROOT/"work") as tmp:
            paths = [Path(tmp)/"first.csv", Path(tmp)/"second.CSV"]
            for path in paths:
                path.write_text("test", encoding="utf-8")
                page.set_file(path)
            item = dict(status="Tương thích", can_start=True, deadline=float("inf"), stamp=(4, 0, 0))
            pending[0][1](dict(item, id=pending[0][0], filename=paths[0].name))
            self.assertFalse(page.previews or page.start_button.isEnabled())
            self.assertEqual(released, [PREVIEW + pending[0][0]])
            page.cancel_button.click()
            pending[1][1](dict(item, id=pending[1][0], filename=paths[1].name))
            self.assertFalse(page.previews or page.start_button.isEnabled())
            self.assertEqual(released[-1], PREVIEW + pending[1][0])
            page.set_file(paths[1])
            pending[2][1](dict(id=pending[2][0], filename=paths[1].name, status="Không đủ thông tin",
                               can_start=False, reason="Cần tiêu đề chuẩn."))
            self.assertEqual(page.preview_summary.text(), "Cần tiêu đề chuẩn.")
            self.assertFalse(page.start_button.isEnabled())
            page.set_file(paths[0])
            pending[3][1](dict(item, id=pending[3][0], filename=paths[0].name))
            self.assertTrue(page.start_button.isEnabled())
            paths[0].write_text("different version", encoding="utf-8")
            page.start_button.click()
            self.assertFalse(started)
            self.assertIn(FILE_CHANGED, page.message.text())
            self.assertIn(PREVIEW + pending[3][0], released)

    def test_feature_table_and_scores_match_ground_truth_denominators(self):
        from backend.app.core.file_analysis import LabelMetrics
        page = self.page(Analysis)
        features = [dict(name=f"feat_{i}", source=None, status="Chưa xác định",
                         coverage=None if i == 0 else 0) for i in range(75)]
        dialog = FeatureDialog(page, dict(filename="sample.csv", features=features, checked_samples=3))
        self.addCleanup(dialog.deleteLater)
        self.addCleanup(dialog.close)
        for theme in (DARK, LIGHT):
            dialog.setStyleSheet(stylesheet(theme, 16))
            dialog.resize(740, 480)
            dialog.show()
            self.settle()
            self.assertEqual(dialog.grid.proxy.rowCount(), 75)
            self.assertEqual(dialog.grid.model.rows[0]["presence"], "Chưa xác định")
            self.assertEqual(dialog.grid.model.rows[1]["presence"], "0,00%")
        labels = LabelMetrics()
        job = dict(status="complete", retained_rows=1, summary=dict(samples=4))
        labels.add(0, Mock(class_id=None))
        job["summary"]["metrics"] = labels.to_dict()
        self.assertNotIn("Accuracy", evaluation_html(job, DARK))
        for expected, predicted in ((0, 1), (2, 0), (3, 3)):
            labels.add(expected, Mock(class_id=predicted))
        job["summary"]["metrics"] = labels.to_dict()
        html = evaluation_html(job, DARK)
        for token in ("3/4", "đánh giá 1 mẫu", "Accuracy 33.33%", "Weighted-F1", "FP", "FN", "Precision", "Recall"):
            self.assertIn(token, html)
        # Flooding has no reference rows and Impersonation has no predictions.
        self.assertEqual(html.count(">—</td>"), 2)
        self.assertIn("mẫu số bằng 0", html)
        labels = LabelMetrics()
        labels.add(0, Mock(class_id=0))
        job["summary"]["metrics"] = labels.to_dict()
        self.assertEqual(evaluation_html(job, LIGHT).count(">—</td>"), 9)

    def test_usb_monitor_auto_capture(self):
        page = self.page(Monitoring)
        card = dict(name="usb0", id="a"*24, description="USB")
        devices = [dict(name="eth0", id="b"*24, description="LAN"), card]
        page.discovery(({"items": devices}, {"items": [], "radios": {"usb0": dict(usb=True, mode="managed")}}))
        self.assertEqual(page.interface.count(), 2)
        self.assertEqual(page.interface.currentData(), card)
        page.bssid.setText("02:00:00:00:12:34")
        page.frequency.setText("2412")
        page.authorized.setChecked(True)
        page.ack.setChecked(True)
        page.request = lambda key, fn, callback: fn()
        page.start_live()
        page.app.api.request.assert_not_called()
        page.radios["usb0"]["mode"] = "monitor"
        page.start_live()
        body = page.app.api.request.call_args.args[-1]
        self.assertEqual(body["analysis_mode"], "auto")
        self.assertTrue(body["usb_monitor_only"])
        self.assertIsNone(body["duration_seconds"])
        self.assertTrue(body["monitor_mode"] and body["monitor_mode_ack"])
        self.assertEqual(body["network_bssid"], "02:00:00:00:12:34")
        self.assertEqual(body["frequency_mhz"], 2412)

    def test_report_reimport_layout(self):
        page = self.page(Reports)
        page.job_choices = [("x","example",1,None)]
        page.job.addItem("example","x")
        # The combo keeps a placeholder until a real session is selected, as it does in received().
        page.job.setCurrentIndex(page.job.findData("x"))
        page.format.setCurrentIndex(page.format.findData("analysis"))
        page.create()
        page.app.work.call_args.args[1]()
        body = page.app.api.request.call_args.args[-1]
        self.assertEqual(body, dict(job_id="x", scope="retained_detections", format="csv", layout="analysis"))

    def test_audit_does_not_turn_missing_data_into_success(self):
        value = audit_text({"success_rate": None, "reason":"Thiếu dữ liệu.", "networks":[]})
        self.assertIn("Thiếu dữ liệu.", value)
        self.assertNotIn("100%", value)
