"""Qt contract fixtures only. No interface, application history or real traffic."""
import os
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from desktop.api import ApiError
from desktop.design import DARK, LIGHT, stylesheet
from desktop.network import Network, TABLES
from desktop.wireless import Monitoring, WirelessDialog


IDLE = {"active": False, "status": "idle"}
JOB = dict(id="a" * 32, mode="replay", filename="Kiểm thử" + "ệ" * 170 + ".pcap",
           created_at="2026-01-02T02:00:00+00:00")
OTHER = dict(JOB, id="b"*32, mode="offline")
SNAP = dict(job_id=JOB["id"], status="complete", mode="hybrid", retained={"packets": 3},
            summary=dict(packets=7, bytes=1024, start=12.14, end=14.2, dns=dict(queries=0),
                         timeline=[dict(timestamp=12, bytes=101, queries=0)], bin_seconds=1))


class TestMonitorContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def page(self, kind):
        app = Mock(page_size=25)
        app.pages = {"network": Mock(), "reports": Mock(), "analysis": Mock()}
        page = kind(app)
        self.addCleanup(page.deleteLater)
        self.addCleanup(page.close)
        page.resize(744, 604)
        page.setStyleSheet(stylesheet(DARK, 16))
        page.show()
        return page

    def settle(self):
        for _ in range(5):
            self.qt.processEvents()

    def test_hot_unplug_replacement_and_mode_rejection(self):
        page = self.page(Monitoring)
        usb = dict(id="first", name="radio", description="Thử nghiệm")
        radio = dict(usb=True, mode="managed", ifindex=1, phy=1)
        network = dict(ssid="test", interface_description="radio", bssid="02:00:00:00:00:01")
        inventory = {"items": [network], "radios": {"radio": radio}}
        page.discovery(({"items": [usb]}, inventory))
        page.network.setCurrentIndex(1)
        self.assertEqual(page.interface.currentData(), usb)
        with patch("desktop.wireless.confirm", return_value=False):
            page.switch_mode()
        page.app.host.switch_wifi_mode.assert_not_called()
        page.authorized.setChecked(True)
        page.discovery(({"items": []}, {"items": []}))
        page.discovery(({"items": [dict(usb, id="other")]}, inventory))
        self.assertIsNone(page.interface.currentData())
        # The card was replaced and then lost, but the destination BSSID did not
        # change, so the acknowledgement still stands; capture itself is blocked
        # because there is no device to capture with.
        self.assertTrue(page.authorized.isChecked())
        self.assertFalse(page.live_start.isEnabled())
        self.assertIn("chọn lại", page.diagnostic.text())
        page.app.api.request.assert_not_called()

    def test_stop_uses_active_id_after_tab_switch_or_refresh_failure(self):
        page = self.page(Monitoring)
        page.interface.addItem("Chỉ dùng trong kiểm thử", {"id": "e" * 24})
        live = dict(active=True, status="running", session_id="live1", packet_rate=4.1, processed_samples=8,
                    class_counts=dict(normal=2, flooding=0, impersonation=0, injection=0))
        page.received((live, IDLE, dict(items=[])))
        self.assertIn("2 mẫu Wi-Fi", page.current_status.text())
        self.assertIn("8 gói", page.current_status.text())
        self.assertEqual(page.chart.values, [4.1])
        self.assertFalse(page.rate_card.isHidden())
        replay = dict(active=True, status="replaying", session_id="replay1",
                      source={"filename": JOB["filename"]}, processed_samples=0)
        page.received((IDLE, replay, ApiError("Lỗi đọc danh sách")))
        self.assertEqual(page.chart.values, [])
        self.assertTrue(page.rate_card.isHidden())
        self.assertIn("Đang chờ", page.current_status.text())
        self.assertIn("Replay", page.rate_caption.text())
        self.assertIn("danh sách", page.replay_note.text())
        for tab in (1, 0):
            page.tabs.setCurrentIndex(tab)
            self.settle()
            self.assertEqual(page.horizontalScrollBar().maximum(), 0)
            self.assertTrue(page.replay_stop.isVisible())
            self.assertLess(page.replay_stop.mapTo(page, page.replay_stop.rect().bottomRight()).y(), page.height())
            bar = page.verticalScrollBar()
            bar.setValue(bar.maximum())
            self.settle()
            self.assertGreaterEqual(page.replay_stop.mapTo(page, page.replay_stop.rect().topLeft()).y(), 0)
        page.received(ApiError("Dịch vụ ngắt"))
        self.assertIn("Dữ liệu cũ lúc", page.current_status.text())
        self.assertFalse(page.live_start.isEnabled())
        self.assertTrue(page.replay_stop.isEnabled())
        page.replay_stop.click()
        page.app.work.call_args.args[1]()
        page.app.api.request.assert_called_once_with("POST", "/api/replay/stop", {"session_id": "replay1"})
        page.received((IDLE, IDLE, {"items": []}))
        self.assertFalse(page.replay_stop.isVisible())
        self.assertTrue(page.live_start.isEnabled())

    def test_frame_uses_requested_job_and_current_record(self):
        page = Mock()
        holder = Mock(page=page, job=JOB)
        table = Mock()
        holder.tables = {"frames": table}
        table.current.return_value = {"id": "detection"}
        with patch("desktop.wireless.inspect") as check:
            WirelessDialog.open_frame(holder)
        check.assert_called_once_with(page, {"job_id": JOB["id"], "id": "detection"},
                                      owner=holder, current=table.current)

    def test_keyboard_never_starts_and_missing_source_is_not_substituted(self):
        page = self.page(Monitoring)
        page.tabs.setCurrentIndex(1)
        page.received((IDLE, IDLE, dict(items=[JOB, OTHER])))
        page.source.setCurrentIndex(0)
        self.assertTrue(page.replay_start.isEnabled())
        page.replay_start.setFocus()
        QTest.keyClick(page.replay_start, Qt.Key.Key_Return)
        page.app.work.assert_not_called()
        page.received((IDLE, IDLE, dict(items=[OTHER])))
        self.assertIsNone(page.source.currentData())
        self.assertFalse(page.replay_start.isEnabled())

    def test_out_of_order_snapshots_clear_chart_and_do_not_switch_session(self):
        page = self.page(Network)
        page.received((0, [JOB, OTHER], JOB["id"], SNAP, dict(items=[{"number": 9}], total=1)))
        self.assertIn("Phát lại", page.scope.text())
        self.assertIn("3 / 7", page.scope.text())
        self.assertEqual(page.traffic.chart.values, [101])
        page.report_link.click()
        page.app.pages["reports"].select_job.assert_called_once_with(JOB["id"])
        page.analysis_link.click()
        page.app.pages["analysis"].choose_job.assert_called_once_with(JOB["id"], resume=True)
        page.open_session(OTHER["id"], "dns")
        self.assertEqual(page.traffic.chart.values, [])
        self.assertFalse(page.report_link.isEnabled())
        self.assertFalse(page.grid.model.rows)
        page.received((0, [JOB], JOB["id"], SNAP, dict(items=[{"number": 9}], total=1)))
        self.assertEqual(page.job_id, OTHER["id"])
        self.assertFalse(page.grid.model.rows)
        self.assertFalse(page.traffic.chart.values)
        page.received((page.version, [JOB], OTHER["id"], {"missing": True}, {}))
        self.assertEqual(page.jobs.currentData(), OTHER["id"])
        self.assertIn("không còn lưu", page.scope.text())
        self.assertFalse(page.report_link.isEnabled())

    def test_direct_lookup_avoids_substitution_outside_recent_page(self):
        page = self.page(Network)
        page.open_session(JOB["id"], "events")
        page.app.api.get.side_effect = [dict(items=[OTHER], total=209), JOB, SNAP, dict(items=[], total=0)]
        page.refresh()
        task = page.app.work.call_args.args[1]
        result = task()
        page.received(result)
        self.assertEqual(page.jobs.currentData(), JOB["id"])
        self.assertIn(JOB["filename"], page.jobs.toolTip())
        self.assertEqual(page.app.api.get.call_args.args[0], "/api/jobs/" + JOB["id"] + "/network/events")
        page.app.api.get.side_effect = [dict(items=[OTHER], total=1), ApiError("Thiếu phiên", status=404)]
        page.received(task())
        self.assertEqual(page.jobs.currentData(), JOB["id"])
        self.assertFalse(page.report_link.isEnabled())

    def test_tabs_with_data_narrow_both_themes(self):
        page = self.page(Network)
        for colors in (DARK, LIGHT):
            page.setStyleSheet(stylesheet(colors, 16))
            for index, kind in enumerate(TABLES):
                page.tabs.setCurrentIndex(index)
                page.received((page.version, [JOB], JOB["id"], SNAP, dict(items=[], total=0)))
                self.settle()
                self.assertEqual(page.horizontalScrollBar().maximum(), 0, kind)
                self.assertTrue(page.jobs.isEnabled())
                if kind == "dns":
                    self.assertIn("truy vấn DNS", page.info.text())
                if kind == "flows":
                    self.assertEqual(page.sort.currentData(), "start")


class TestReplayDesktop(unittest.TestCase):
    """Full desktop contract on test PCAPs only. No calls to physical capture."""

    def test_replay_then_stop_another_source(self):
        import struct
        from pathlib import Path
        from tempfile import TemporaryDirectory

        from desktop.qt_app import SentinelWindow
        from desktop.runtime import LocalRuntime
        from tests.network_fixtures import ethernet, mixed
        from tests.test_ui_roundtrip import TSHARK, ROOT, wait

        if not TSHARK:
            self.skipTest("Cần TShark để đọc bản ghi ngoại tuyến")
        qt = QApplication.instance() or QApplication([])
        pump = qt.processEvents
        (ROOT / "work").mkdir(exist_ok=True)
        folder = Path(self.enterContext(TemporaryDirectory(dir=ROOT / "work")))
        host = LocalRuntime(folder / "runtime", tshark=Path(TSHARK))
        self.addCleanup(host.close)
        window = SentinelWindow(host)
        window.resize(1000, 680)
        window.show()

        def close():
            window.health = {}
            window.close()
            wait(lambda: window.closed, pump)
            self.assertFalse(host.thread.is_alive())
            self.assertFalse(window.worker._thread.is_alive())
        self.addCleanup(close)
        wait(lambda: window.ready or host.error, pump)
        self.assertFalse(host.error)
        monitor = window.pages["live"]
        network = window.pages["network"]
        reports = window.pages["reports"]
        analysis = window.pages["analysis"]
        config = window.api.get("/api/network/config")
        config.update(local_networks=["192.0.2.0/24"], trusted_dns=["192.0.2.53"])
        config["thresholds"]["dns_flood"] = 1
        window.api.request("PUT", "/api/network/config", config)

        def start(filename, body):
            window.navigate("live")
            monitor.tabs.setCurrentIndex(1)
            source = folder / filename
            source.write_bytes(body)
            monitor.upload_source(source)
            wait(lambda: monitor.source.findText(filename) >= 0, pump)
            monitor.source.setCurrentIndex(monitor.source.findText(filename))
            self.assertTrue(monitor.replay_start.isEnabled())
            monitor.replay_start.click()

        start("Thử nghiệm.pcapng", mixed())
        wait(lambda: monitor.states.get("replay", {}).get("status") == "complete", pump)
        original = monitor.states["replay"]["session_id"]
        self.assertFalse(monitor.states["live"]["active"])
        monitor.replay_view.click()
        wait(lambda: len(network.grid.model.rows) == 8, pump)
        self.assertEqual(network.job_id, original)
        self.assertIn("Replay", network.scope.text())
        network.tabs.setCurrentIndex(list(TABLES).index("dns"))
        wait(lambda: len(network.grid.model.rows) == 2, pump)
        self.assertTrue(network.overview.isHidden())
        self.assertTrue(network.traffic_toggle.isVisible())
        network.grid.table.selectRow(0)
        dns_record = network.grid.current()["raw"]
        network.traffic_toggle.click()
        pump()
        self.assertTrue(network.overview.isVisible())
        network.traffic_toggle.click()
        self.assertTrue(network.overview.isHidden())
        self.assertEqual(network.grid.current()["raw"], dns_record)
        self.assertEqual(network.job_id, original)
        network.analysis_link.click()
        wait(lambda: window.page == "analysis" and analysis.job_id == original and analysis.record_items, pump)
        sample = analysis.record_items[0]
        analysis.quality.setCurrentIndex(analysis.quality.findData(sample["status"]))
        analysis.filter_rows()
        wait(lambda: not analysis.busy and analysis.record_items, pump)
        analysis.records.table.selectRow(0)
        analysis.network_button.click()
        wait(lambda: window.page == "network" and network.kind == "dns" and not network.busy, pump)
        network.tabs.setCurrentIndex(list(TABLES).index("events"))
        network.category.setCurrentIndex(network.category.findData("DNS"))
        network.source.setCurrentIndex(network.source.findData("rule"))
        network.apply()
        wait(lambda: not network.busy and len(network.grid.model.rows) == 1, pump)
        network.grid.table.selectRow(0)
        event = network.grid.current()["raw"]
        self.assertEqual((event["category"], event["source"]), ("DNS", "rule"))
        self.assertFalse(event["confirmed"])
        from PySide6.QtWidgets import QDialog, QLabel
        def inspect_dialog(dialog):
            self.assertTrue(any(original in label.text() and "Replay" in label.text()
                                for label in dialog.findChildren(QLabel)))
            dialog.reject()
        with patch.object(QDialog, "exec", inspect_dialog):
            network.inspect()
        network.analysis_link.click()
        wait(lambda: window.page == "analysis" and not analysis.busy, pump)
        self.assertEqual(analysis.job_id, original)
        self.assertEqual(analysis.quality.currentData(), sample["status"])
        self.assertEqual(analysis.records.current()["id"], sample["id"])
        analysis.network_button.click()
        wait(lambda: window.page == "network" and not network.busy, pump)
        self.assertEqual((network.job_id, network.kind, network.category.currentData(), network.source.currentData()),
                         (original, "events", "DNS", "rule"))
        self.assertEqual(network.grid.current()["raw"], event)
        window.navigate("history")
        history = window.pages["history"]
        history.query.setText(original)
        history.apply()
        wait(lambda: not history.busy and history.table.model.rows, pump)
        self.assertEqual({(i["job_id"], i["mode"]) for i in history.table.model.rows}, {(original, "replay")})
        window.navigate("network")
        wait(lambda: not network.busy and network.report_link.isEnabled(), pump)
        network.report_link.click()
        wait(lambda: reports.job.currentData() == original, pump)
        self.assertEqual(window.api.get("/api/analysis/jobs/" + original)["mode"], "replay")
        reports.format.setCurrentIndex(reports.format.findData("csv"))
        reports.create_button.click()
        wait(lambda: reports.report_rows and reports.report_rows[0]["status"] == "ready", pump)
        reports.table.table.selectRow(0)
        target = folder / "Báo cáo phát lại.csv"
        with patch("desktop.qt_pages.save_file", return_value=str(target)):
            reports.download_button.click()
            wait(target.is_file, pump)
        exported = target.read_text(encoding="utf-8-sig")
        self.assertIn(original, exported)
        self.assertIn("Phát lại (Replay)", exported)
        # Slow the second packet so the UI can issue an explicit Stop.
        data = bytearray(ethernet())
        struct.pack_into("<I", data, 24 + 16 + 60, 1700000050)
        start("Dừng thử.pcap", data)
        wait(lambda: monitor.replay_stop.isEnabled(), pump)
        stopped = monitor.states["replay"]["session_id"]
        self.assertNotEqual(stopped, original)
        monitor.replay_stop.click()
        wait(lambda: monitor.states["replay"]["status"] == "cancelled", pump)
        self.assertEqual(window.api.get("/api/jobs/" + stopped + "/network/packets")["total"], 0)
        self.assertFalse(monitor.replay_stop.isVisible())
        self.assertFalse(window.error_log)
