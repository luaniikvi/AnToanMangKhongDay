"""Thử nghiệm cách ly của cửa sổ desktop và dịch vụ loopback. Không khởi động Live."""

import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QLabel

from backend.app.config import PROJECT_ROOT
from backend.app.core.errors import ArtifactError
from desktop.qt_app import SentinelWindow
from desktop.runtime import LocalRuntime
from tests.test_desktop_review import seed_rows


class DesktopJourneys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory(dir=PROJECT_ROOT/"work")))

    def wait(self, check):
        end = time.monotonic() + 20
        while time.monotonic() < end:
            self.app.processEvents()
            if check():
                return
            time.sleep(.01)
        self.fail(f"Không nhận phản hồi tại dòng {check.__code__.co_firstlineno}")

    def window(self, ready=True):
        w = SentinelWindow(LocalRuntime(self.folder))
        w.resize(1000, 680)
        w.show()
        self.addCleanup(self.close, w)
        if ready:
            self.wait(lambda: w.ready and w.health and not w.worker.pending)
        return w

    def close(self, w):
        if not w.closed:
            w.close()
            self.wait(lambda: w.closed)
        self.assertFalse(w.timer.isActive() or w.worker._thread.is_alive() or w.host.ready)
        if w.events:
            self.assertFalse(w.events.thread.is_alive())

    def test_preview_cancel_save_all_groups_and_restart(self):
        w = self.window()
        w.navigate("settings")
        settings = w.pages["settings"]
        self.wait(lambda: settings.loaded and settings.network_settings.data)
        self.assertFalse(settings.appearance_save.isVisible())
        self.assertFalse(settings.save_button.isVisible())
        settings.font.setValue(16)
        settings.theme.setCurrentIndex(1)
        self.assertTrue(settings.appearance_save.isVisible())
        settings.preview()
        self.assertEqual((w.theme_name, w.font_size), ("light", 16))
        w.toggle_sidebar()
        settings.undo_appearance()
        self.assertEqual((w.theme_name, w.font_size), ("dark", 14))
        settings.font.setValue(15)
        settings.theme.setCurrentIndex(1)
        settings.appearance()
        settings.batch.setValue(79)
        self.assertTrue(settings.save_button.isVisible())
        settings.undo()
        self.assertFalse(settings.save_button.isVisible())
        self.assertEqual(settings.batch.value(), 512)
        settings.batch.setValue(77)
        settings.page_size.setValue(17)
        settings.threshold.setValue(.713)
        settings.save()
        self.wait(lambda: w.page_size == 17)
        settings.tabs.setCurrentIndex(1)
        rules = settings.network_settings
        self.assertFalse(rules.save_button.isVisible())
        rules.inputs["window"].setValue(27)
        self.assertTrue(rules.save_button.isVisible())
        rules.undo.click()
        self.assertEqual(rules.inputs["window"].value(), rules.data["window"])
        rules.inputs["window"].setValue(17)
        rules.inputs["dns_flood"].setValue(117)
        rules.save()
        self.wait(lambda: rules.isEnabled() and rules.data["window"] == 17)
        settings.tabs.setCurrentIndex(2)
        self.assertTrue(settings.resource_text.isVisible())
        self.assertIn("SQLite", settings.resource_text.text())
        self.close(w)
        other = self.window()
        page = other.pages["settings"]
        self.assertTrue(other.collapsed)
        self.assertEqual((other.theme_name, other.font_size), ("light", 15))
        self.assertEqual((page.batch.value(), page.page_size.value(), page.threshold.value()), (77, 17, .713))
        self.assertEqual(page.network_settings.inputs["window"].value(), 17)
        self.assertEqual(page.network_settings.inputs["dns_flood"].value(), 117)
        self.assertEqual(other.api.get("/api/settings")["settings"], page.saved_values)
        self.assertEqual(other.api.get("/api/network/config"), page.network_settings.data)
        self.assertFalse(other.error_log)

    def test_failed_settings_reconnect_and_retained_page(self):
        w = self.window()
        w.navigate("settings")
        page = w.pages["settings"]
        page.batch.setValue(93)
        rt = w.host.app.state.runtime
        rt.jobs.reserve_stream("contract")
        try:
            page.save()
            self.wait(lambda: page.inference.isEnabled() and bool(w.error_log))
            self.assertEqual(page.batch.value(), 93)
            self.assertEqual(w.api.get("/api/settings")["settings"]["batch_size"], 512)
            with self.assertRaisesRegex(Exception, "Chờ tác vụ"):
                w.api.request("PUT", "/api/network/config", page.network_settings.data)
        finally:
            rt.jobs.release_stream("contract")
        page.save()
        self.wait(lambda: page.saved_values["batch_size"] == 93)
        original = w.events
        with patch.object(w.api, "get", side_effect=ConnectionError("Kiểm thử mất kết nối")):
            w.check_health()
            self.wait(lambda: w.disconnected)
            self.assertIn("dữ liệu cũ", w.connection.text())
            self.assertIn(w.last_health, w.connection.text())
            self.assertFalse(page.save_button.isEnabled())
        w.refresh()
        self.wait(lambda: not w.disconnected)
        self.assertIs(w.events, original)
        self.assertTrue(page.save_button.isEnabled())
        self.assertEqual(page.batch.value(), 93)

    def test_dashboard_history_explanation_and_manual_alert(self):
        w = self.window()
        rt = w.host.app.state.runtime
        key = seed_rows(rt)
        rt.invalidate()
        w.page_size = 2
        dash, history, alerts = [w.pages[k] for k in ("dashboard", "history", "alerts")]
        w.refresh()
        self.wait(lambda: dash.flagged_count == 5)
        QTest.qWait(100)  # QScrollArea resolves the second layout pass after the graphs appear.
        self.assertEqual(dash.metrics.values[0].text(), "7")
        self.assertTrue(dash.readout.isVisible())
        self.assertLess(dash.readout.mapTo(w, dash.readout.rect().bottomRight()).y(), 680)
        for card in dash.metrics.cards:
            self.assertGreaterEqual(card.height(), card.layout().minimumSize().height())
        dash.metrics.cards[2].click()
        self.wait(lambda: w.page == "history" and not history.busy)
        self.assertTrue(history.filters["flagged"])
        self.assertEqual(len(history.table.model.rows), 2)
        history.page(1)
        self.wait(lambda: history.displayed_offset == 2)
        grid = history.table
        grid.table.selectRow(0)
        record = grid.current()
        self.assertEqual(record["job_id"], key)
        QTest.keyClick(grid.table, Qt.Key.Key_Return)
        self.wait(lambda: hasattr(history, "_sample_dialog") and history._sample_dialog.tabs.count())
        dialog = history._sample_dialog
        self.assertEqual(dialog.record["id"], record["id"])
        self.assertIsNone(dialog.xai)  # Fixture checksum intentionally differs.
        self.assertTrue(any("thay đổi" in label.text() for label in dialog.findChildren(QLabel)))
        QTest.keyClick(dialog, Qt.Key.Key_Escape)
        self.assertEqual(grid.current()["id"], record["id"])
        self.assertEqual(history.offset, 2)
        history.review_note.setText("Ghi chú cho dòng cũ")
        history.open_flagged(5)
        self.assertFalse(grid.table.isEnabled())
        self.assertEqual(grid.current(), {})
        self.assertFalse(history.review_button.isEnabled())
        self.assertEqual(history.review_note.text(), "")
        self.wait(lambda: not history.busy and grid.table.isEnabled())
        history.page(1)
        self.wait(lambda: history.displayed_offset == 2 and grid.table.isEnabled())
        grid.table.selectRow(0)
        self.assertEqual(grid.current()["id"], record["id"])
        history.review_title.setText("Kiểm tra nội bộ")
        history.review_note.setText("Đối chiếu")
        history.review_button.click()
        self.wait(lambda: dash.metrics.values[3].text() == "1")
        dash.metrics.cards[3].click()
        self.wait(lambda: not alerts.busy and len(alerts.table.model.rows) == 1)
        alerts.table.table.selectRow(0)
        self.wait(lambda: alerts.current is not None)
        self.assertEqual(alerts.evidence.currentData()["id"], record["id"])
        alerts.open_evidence.click()
        self.wait(lambda: alerts._sample_dialog.tabs.count())
        self.assertEqual(alerts._sample_dialog.record["id"], record["id"])
        alerts._sample_dialog.reject()
        alerts.note.setText("Đã kiểm tra")
        alerts.next_status.setCurrentIndex(alerts.next_status.findData("resolved"))
        alerts.save_button.click()
        self.wait(lambda: not alerts.table.model.rows and dash.metrics.values[3].text() == "0")
        self.assertEqual(w.api.get("/api/alerts")["items"][0]["note"], "Đã kiểm tra")
        self.assertFalse(w.error_log)

    def test_legacy_summary_never_turns_unknown_totals_into_zero(self):
        w = self.window()
        rt = w.host.app.state.runtime
        seed_rows(rt)
        key = "b" * 32
        rt.db.write("create_job", dict(id=key, filename="cũ.csv", kind="csv", source_bytes=10,
                                        input_path=None, csv_layout="awid", settings={}, mode="offline"))
        rt.db.write("start", dict(id=key))
        rt.db.write("finish", dict(id=key, status="complete", summary={"class_counts": None}))
        rt.invalidate()
        w.refresh()
        page = w.pages["dashboard"]
        # Counters now lead with analysed/classified samples; the completed-session
        # count moved next to the recent-session table.
        self.wait(lambda: page.session_count.text().startswith("2 phiên"))
        self.assertEqual([v.text() for v in page.metrics.values], ["—", "—", "—", "0"])
        self.assertIn("Thiếu số liệu", page.readout.text())
        self.assertEqual(page.classes.values, [])
        self.assertEqual(page.timeline.values, [7])
        self.assertTrue(page.retained_action.isVisible())
        page.retained_action.click()
        history = w.pages["history"]
        self.wait(lambda: not history.busy and w.page == "history")
        self.assertEqual(len(history.table.model.rows), 5)
        self.assertFalse(w.error_log)

    def test_model_failure_keeps_local_information_and_no_service(self):
        with patch("backend.app.core.inference.InferenceEngine.load", side_effect=ArtifactError("Kiểm thử")):
            w = self.window(False)
            self.assertEqual(w.page, "model")
            self.assertIsNone(w.host.thread)
            self.assertIn("chưa nạp", w.ai.text())
            self.assertTrue(w.pages["model"].tabs.isEnabled())

    def test_retained_explanation_matches_across_counter_and_grouped_alert(self):
        """Use the existing offline policy fixture, with no injected predictions or alerts."""
        from backend.app.core.awid_mapping import schema_document

        w = self.window()
        w.resize(1366, 768)
        source = self.folder / "Nhóm kiểm thử.csv"
        header = ",".join(schema_document()["columns"][:-1]) + "\n"
        line = ",".join(["0"] * 154) + "\n"
        source.write_text(header + line * 5, encoding="utf-8")
        w.navigate("analysis")
        analysis = w.pages["analysis"]
        analysis.set_file(source)
        self.wait(analysis.start_button.isEnabled)
        analysis.start_button.click()
        self.wait(lambda: analysis.job and analysis.job["status"] == "complete" and not analysis.busy)
        key = analysis.job_id
        self.wait(lambda: len(analysis.records.model.rows) == 5)
        QTest.qWait(50)
        table = analysis.records.table
        self.assertEqual(analysis.verticalScrollBar().value(), 0)
        self.assertLess(table.viewport().mapTo(w, table.visualRect(table.model().index(4, 0)).bottomLeft()).y(),
                        w.height())
        w.navigate("dashboard")
        dash, history, alerts = [w.pages[k] for k in ("dashboard", "history", "alerts")]
        self.wait(lambda: not dash.busy and dash.flagged_count == 5)
        self.assertEqual(dash.metrics.values[3].text(), "1")
        dash.metrics.cards[2].click()
        self.wait(lambda: not history.busy and len(history.table.model.rows) == 5)
        history.table.table.selectRow(1)
        sample = history.table.current()
        self.assertEqual(sample["job_id"], key)
        QTest.keyClick(history.table.table, Qt.Key.Key_Return)
        self.wait(lambda: hasattr(history, "_sample_dialog") and history._sample_dialog.tabs.count())
        dialog = history._sample_dialog
        self.assertEqual(dialog.record["id"], sample["id"])
        self.assertTrue(dialog.xai and dialog.factors)
        reference = dialog.xai
        QTest.keyClick(dialog, Qt.Key.Key_Escape)
        self.assertEqual(history.table.current()["id"], sample["id"])
        self.assertTrue(history.filters["flagged"])
        w.navigate("dashboard")
        self.wait(lambda: not dash.busy)
        dash.metrics.cards[3].click()
        self.wait(lambda: not alerts.busy and len(alerts.table.model.rows) == 1)
        alerts.table.table.selectRow(0)
        self.wait(lambda: alerts.current and alerts.evidence.count() == 5)
        self.assertEqual((alerts.current["job_id"], alerts.current["origin"]), (key, "automatic_policy"))
        index = next(i for i in range(alerts.evidence.count()) if alerts.evidence.itemData(i)["id"] == sample["id"])
        alerts.evidence.setCurrentIndex(index)
        alerts.open_evidence.click()
        self.wait(lambda: hasattr(alerts, "_sample_dialog") and alerts._sample_dialog.tabs.count())
        linked = alerts._sample_dialog
        self.assertEqual((linked.record["id"], linked.record["job_id"]), (sample["id"], key))
        self.assertEqual(linked.xai, reference)
        linked.reject()
        alerts.note.setText("Đã đối chiếu mẫu thử")
        alerts.next_status.setCurrentIndex(alerts.next_status.findData("resolved"))
        alerts.save_button.click()
        self.wait(lambda: not alerts.table.model.rows and dash.metrics.values[3].text() == "0")
        self.assertEqual(dash.flagged_count, 5)
        self.assertEqual(w.api.get("/api/alerts", job_id=key)["items"][0]["note"], "Đã đối chiếu mẫu thử")
        self.assertFalse(w.error_log)
