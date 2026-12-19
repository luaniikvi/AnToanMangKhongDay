"""Isolated UI contract checks. Fixtures never demonstrate detection efficacy."""

import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QColor, QPainter, QPixmap
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from desktop.design import DARK, LIGHT, stylesheet
from desktop.inspection import Analysis, SampleDialog, inspect
from desktop.presentation import present_analysis
from desktop.qt_app import SentinelWindow
from desktop.runtime import LocalRuntime
from desktop.sample_view import stored_scores, strongest

ROOT = Path(__file__).resolve().parents[1]


class DesktopInspection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def wait(self, predicate):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            self.qt.processEvents()
            if predicate():
                return
            time.sleep(.015)
        self.fail(f"Không nhận phản hồi tại dòng {predicate.__code__.co_firstlineno}")

    def test_real_model_offline_contract(self):
        """Synthetic CSV, actual local FastAPI, SQLite, saved estimator and TreeSHAP."""
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as directory:
            folder = Path(directory)
            window = SentinelWindow(LocalRuntime(folder / "runtime"))
            window.resize(1000, 680)
            window.show()
            try:
                self.wait(lambda: window.ready)
                window.navigate("analysis")
                page = window.pages["analysis"]
                names = window.api.get("/api/model/info")["schema"]["names"]
                fixture = folder / "Kiểm thử có dấu.csv"
                width = len(names)
                fixture.write_text(",".join(names) + "\n" + ",".join(["0"] + ["?"] * (width - 1)) + "\n"
                                   + ",".join(["?"] * width) + "\n", encoding="utf-8")
                empty = folder / "Tệp rỗng.csv"
                empty.touch()
                page.set_files([empty, fixture])
                self.wait(page.start_button.isEnabled)
                self.assertFalse(page.previews[0]["can_start"])
                self.assertFalse(page.previews[1]["has_labels"])
                self.assertEqual(len(page.preview_ids), 1)
                self.assertIn("1 tệp hợp lệ", page.start_button.text())
                page.preview_file.setCurrentIndex(1)
                self.assertFalse(page.preview_notes.isVisible())
                self.assertIn(f"{width} cột", page.preview_summary.text())
                page.preview_more.click()
                self.assertTrue(page.preview_notes.isVisible())
                self.assertIn("Thiếu dữ liệu", page.preview_notes.toPlainText())
                page.start_button.click()
                self.wait(lambda: page.job and page.job["status"] == "complete" and page.records.model.rows)
                self.assertTrue(page.source.isHidden())
                self.assertEqual(page.job_total, 1)
                self.assertFalse(page.tabs.isTabVisible(1))
                self.assertEqual(page.job["summary"]["insufficient_samples"], 1)
                self.assertEqual(page.job["summary"]["predicted_samples"], 1)
                self.assertTrue(page.summary_details.isHidden())
                page.summary_more.click()
                self.assertTrue(page.notices.isVisible())
                page.summary_more.click()
                grid = page.records
                index = next(i for i, record in enumerate(grid.model.rows) if record["class_id"] is not None)
                grid.table.selectRow(grid.proxy.mapFromSource(grid.model.index(index, 0)).row())
                selected = grid.current()
                start = time.perf_counter()
                self.assertTrue(page.explain_button.isEnabled())
                dialog = page.explain_row()
                self.wait(lambda: dialog.tabs.count() > 0)
                duration = time.perf_counter() - start
                self.assertEqual(dialog.record["id"], selected["id"])
                self.assertEqual(dialog.record["job_id"], page.job_id)
                self.assertEqual(len(dialog.scores), 4)
                self.assertEqual(len(dialog.xai["features"]), width)
                self.assertEqual(len(dialog.factors), 3)
                reference_xai, reference_scores = dialog.xai, dialog.scores
                for entry in dialog.xai["classes"].values():
                    self.assertAlmostEqual(entry["base"] + sum(entry["contributions"]), entry["raw"], places=7)
                if os.environ.get("SENTINEL_CONTRACT_SCREENSHOT") == "1":
                    print(f"Qt XAI, 1 mẫu fixture, API tới giao diện {duration * 1000:.1f} ms")
                    self.qt.processEvents()
                    self.save_contract(dialog)
                dialog.reject()
                self.qt.processEvents()
                self.assertEqual(grid.current(), selected)

                # Reopen the exact same classified row through the paginated history.
                window.navigate("history")
                history = window.pages["history"]
                history.query.setText(selected["job_id"])
                history.apply()
                self.wait(lambda: not history.busy and history.table.table.isEnabled()
                          and len(history.table.model.rows) == 2)
                self.assertEqual({r["job_id"] for r in history.table.model.rows}, {selected["job_id"]})
                row = next(i for i, r in enumerate(history.table.model.rows) if r["id"] == selected["id"])
                position = history.table.proxy.mapFromSource(history.table.model.index(row, 0))
                history.table.table.setCurrentIndex(position)
                history.table.table.selectRow(position.row())
                history.table.table.setFocus()
                self.qt.processEvents()
                before = (history.offset, history.query.text(), history.verticalScrollBar().value(),
                          history.table.table.verticalScrollBar().value(), history.table.current()["id"])
                QTest.keyClick(history.table.table, Qt.Key.Key_Return)
                self.wait(lambda: isinstance(self.qt.activeModalWidget(), SampleDialog)
                          and self.qt.activeModalWidget().tabs.count() > 0)
                reopened = self.qt.activeModalWidget()
                for field in ("id", "job_id", "source_row", "mode", "class_id", "prediction_score"):
                    self.assertEqual(reopened.record[field], selected[field])
                self.assertEqual(reopened.scores, reference_scores)
                self.assertEqual(reopened.xai, reference_xai)
                QTest.keyClick(reopened, Qt.Key.Key_Escape)
                self.wait(lambda: self.qt.activeModalWidget() is None)
                self.assertEqual(window.page, "history")
                self.assertEqual((history.offset, history.query.text(), history.verticalScrollBar().value(),
                                  history.table.table.verticalScrollBar().value(), history.table.current()["id"]), before)
                window.navigate("analysis")
                page.quality.setCurrentIndex(page.quality.findData("insufficient_data"))
                page.filter_rows()
                self.wait(lambda: len(grid.model.rows) == 1)
                self.assertEqual(grid.model.rows[0]["available_features"], 0)
                self.assertIsNone(grid.model.rows[0]["predicted_label"])
                grid.table.selectRow(0)
                dialog = page.explain_row()
                self.wait(lambda: dialog.tabs.count() > 0)
                self.assertIsNone(dialog.xai)
                self.assertFalse(dialog.scores)
                self.assertFalse(hasattr(dialog, "to_report"))
                dialog.reject()
                self.qt.processEvents()

                # A deliberately different fixture label exercises the matrix-to-row link.
                labeled = folder / "Đối chiếu.csv"
                expected = (selected["class_id"] + 1) % 4
                target = ("normal", "flooding", "impersonation", "injection")[expected]
                labeled.write_text(",".join(["class", *names]) + "\n"
                                   + ",".join([target, "0"] + ["?"] * (len(names) - 1)) + "\n", encoding="utf-8")
                page.set_file(labeled)
                self.wait(page.start_button.isEnabled)
                page.start_button.click()
                self.wait(lambda: page.job and page.job["status"] == "complete" and grid.model.rows)
                self.assertTrue(page.tabs.isTabVisible(1))
                link = f"matrix:{expected}/{selected['class_id']}"
                self.assertIn(link, page.evaluation.toHtml())
                page.tabs.setCurrentIndex(1)
                page.evaluation.anchorClicked.emit(QUrl(link))
                self.wait(lambda: grid.model.rows)
                self.assertEqual(page.tabs.currentIndex(), 0)
                self.assertEqual(page.criteria["class_id"], selected["class_id"])
                self.assertEqual(page.criteria["expected_class_id"], expected)
                self.assertEqual(grid.model.rows[0]["expected_class_id"], expected)
                self.assertEqual(grid.model.rows[0]["job_id"], page.job_id)
                self.assertEqual(page.horizontalScrollBar().maximum(), 0)
                grid.table.selectRow(0)
                dialog = page.explain_row()
                self.wait(lambda: hasattr(dialog, "to_report"))
                dialog.to_report.click()
                reports = window.pages["reports"]
                self.wait(lambda: reports.job.currentData() == page.job_id)
                self.assertEqual(window.page, "reports")
                self.assertEqual(reports.scope.currentData(), "ai_summary")
                self.assertEqual(reports.detection_id, grid.current()["id"])
                self.assertTrue(reports.example.isChecked())
                reports.redact.setChecked(True)
                reports.format.setCurrentIndex(reports.format.findData("csv"))
                reports.create_button.click()
                self.wait(lambda: reports.report_rows and reports.report_rows[0]["status"] == "ready"
                          and not reports.busy)
                report = reports.report_rows[0]
                self.assertEqual(report["job_id"], page.job_id)
                self.assertEqual(report["metadata"]["detection_id"], reports.detection_id)
                reports.table.table.selectRow(0)
                destination = folder / "Tóm tắt AI.csv"
                with patch("desktop.qt_pages.save_file", return_value=str(destination)):
                    reports.download_button.click()
                    self.wait(lambda: destination.is_file() and not reports.transfer)
                exported = destination.read_text(encoding="utf-8-sig")
                for value in (page.job_id, "TreeSHAP", "Offline"):
                    self.assertIn(value, exported)
                self.assertNotIn(labeled.name, exported)
                window.navigate("analysis")
                page.jobs.search.setText("không khớp")
                page.open_sessions(completed=True)
                self.wait(lambda: not page.busy)
                self.assertEqual(page.job_query, "")
                self.assertEqual(page.job_total, 2)
                self.assertEqual(page.job_status.currentData(), "complete")
                self.assertEqual(page.tabs.currentIndex(), 2)
                self.assertFalse(window.error_log)
            finally:
                window.health = {}
                window.close()
                self.wait(lambda: window.closed)

    def test_explanation_stale_identity_and_closure(self):
        app = Mock(colors=DARK, page_size=50, page="analysis")
        page = Analysis(app)
        self.addCleanup(page.deleteLater)
        self.addCleanup(page.close)
        page.show()
        selected = {"id": 9, "job_id": "abc"}
        replies = []
        app.work.side_effect = lambda key, call, done, failed: replies.append(done) or True
        dialog = inspect(page, selected, current=lambda: selected)
        self.assertIs(inspect(page, selected, current=lambda: selected), dialog)
        self.assertEqual(len(replies), 1)
        selected["id"] = 10
        replies.pop()({"detection": {"id": 9, "job_id": "abc"}})
        self.assertFalse(dialog.isVisible())
        dialog = inspect(page, selected)
        replies.pop()({"detection": {"id": 10, "job_id": "another"}})
        self.assertIn("không khớp", dialog.identity.text())
        self.assertFalse(hasattr(dialog, "to_report"))
        dialog.reject()
        dialog = inspect(page, selected)
        dialog.reject()
        self.qt.processEvents()
        replies.pop()({})
        self.assertFalse(page.pending_requests)
        self.assertFalse(any(w.isVisible() for w in page.findChildren(SampleDialog)))

    def test_stored_values_only(self):
        self.assertEqual(stored_scores({"prediction_score": .2, "predicted_label": "injection"}), [("injection", .2)])
        self.assertEqual(stored_scores({"class_probabilities": None}), [])
        xai = {"features": list(range(5)), "classes": {"normal": {"contributions": [0., -2., .5, 0., 1.]}}}
        self.assertEqual(strongest(xai, "normal"), [(1, -2.), (4, 1.), (2, .5)])
        missing = present_analysis({"status": "complete", "summary": {}})
        self.assertEqual(missing.metrics, (None,) * 4)
        hybrid = present_analysis({"status": "complete", "kind": "pcap", "summary": {
            "samples": 12, "wireless_samples": 4, "analysis_mode": "hybrid", "predicted_samples": 3,
            "class_counts": {"normal": 1, "flooding": 0, "impersonation": 2, "injection": 0},
            "insufficient_samples": 1}})
        self.assertIn("2/3 khung đã phân loại", hybrid.message)

    def test_wrapped_long_name_and_preview_at_16px(self):
        page = Analysis(Mock(colors=LIGHT, page_size=50, page="analysis"))
        self.addCleanup(page.deleteLater)
        self.addCleanup(page.close)
        page.setStyleSheet(stylesheet(LIGHT, 16))
        page.show()
        page.path_label.setText(("W" * 32 + "\u200b") * 4 + ".pcapng")
        page.path_label.show()
        page.source_help.hide()
        page.advanced.show()
        page.preview_card.show()
        page.preview_summary.setText("Kiểm tra cấu trúc và dữ liệu đọc được. " * 6)
        for width in (740, 1110, 720):
            page.resize(width, 610)
            for _ in range(6):
                self.qt.processEvents()
            self.assertEqual(page.horizontalScrollBar().maximum(), 0)
            for label in (page.drop.caption, page.path_label, page.preview_summary):
                self.assertGreaterEqual(label.height(), label.heightForWidth(label.width()))

    @staticmethod
    def save_contract(dialog):
        """Opt-in, clearly labelled rendering check without any personal identifiers."""
        target = ROOT / "work/desktop-20261216/xai-contract.png"
        target.parent.mkdir(parents=True, exist_ok=True)
        from backend.app.core.inference import get_inference_engine

        width = len(get_inference_engine().schema.names)
        dialog.identity.setText(f"Tệp (Offline)   ·   Phiên kiểm thử cách ly   ·   1/{width} đặc trưng quan sát được")
        image = dialog.grab()
        canvas = QPixmap(image.width(), image.height() + 48)
        canvas.fill(QColor("#f1be69"))
        painter = QPainter(canvas)
        painter.drawPixmap(0, 48, image)
        painter.setPen(QColor("#111a21"))
        painter.drawText(0, 0, canvas.width(), 48, Qt.AlignmentFlag.AlignCenter,
                         "Kali Linux · Qt offscreen · CSV tổng hợp kiểm thử giao diện · Không dùng làm bằng chứng phát hiện")
        painter.end()
        if not target.exists():
            canvas.save(str(target))
