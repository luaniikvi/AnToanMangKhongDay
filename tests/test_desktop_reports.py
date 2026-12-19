"""Isolated fixtures, real loopback encoders and Qt. No live network or efficacy claims."""
import csv
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
from unittest import TestCase
from unittest.mock import Mock, patch
from zipfile import ZipFile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication
from backend.app.services.errors import ServiceError
from backend.app.services.pdf_report import capabilities
from backend.app.services.report_summary import report_identity
from desktop.api import ApiError, LocalClient, UploadProgress
from tests.network_fixtures import ethernet, mixed, wifi
from tests.test_csv_roundtrip import LocalAPICase


class PresentationTests(LocalAPICase):
    def test_summary_quota_leaves_no_file_or_database_record(self):
        with self.backend(report_storage_bytes=1024) as runtime:
            names = runtime.engine.schema.names
            data = (",".join(names) + "\n" + ",".join(["1"] * len(names)) + "\n").encode()
            key = self.ingest("input.csv", data)["id"]
            self.assertEqual(self.export(key, layout="ai_summary", expected=507), "report_quota")
            self.assertEqual(self.request("/reports")["total"], 0)
            self.assertFalse(list(runtime.storage.reports.iterdir()))

    def test_replay_source_and_hybrid_totals(self):
        if not shutil.which("tshark"):
            self.skipTest("Thiếu TShark")
        with self.backend():
            source = self.request("/replay/sources?filename=private.pcapng", mixed(), expected=201)
            result = self.request("/replay/start", dict(source_id=source["id"], speed=16), expected=202)
            key = result["session_id"]
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                job = self.request("/analysis/jobs/" + key)
                if job["status"] not in ("queued", "running"):
                    break
                time.sleep(.05)
            self.assertEqual(job["status"], "complete")
            raw = self.export(key, layout="ai_summary").decode("utf-8-sig")
            metrics = {row[1]:row[2] for row in csv.reader(io.StringIO(raw))}
            self.assertIn("Phát lại (Replay)", metrics["Nguồn dữ liệu"])
            self.assertIn("8 gói đã đọc", metrics["Phạm vi"])
            self.assertEqual(metrics["Khung Wi-Fi đã đọc"], "1")
            self.assertEqual(metrics["Mã phiên"], key)

    def test_disconnect_during_generation_removes_only_partial_report(self):
        with self.backend() as runtime:
            names = runtime.engine.schema.names
            data = (",".join(names) + "\n" + ",".join(["1"] * len(names)) + "\n").encode()
            key = self.ingest("input.csv", data)["id"]
            client = LocalClient(runtime.config.port)
            transfer = UploadProgress()
            started = threading.Event()

            def interrupted(output, headers, rows):
                output.write(b"partial")
                started.set()
                if not output.cancelled.wait(5):
                    raise RuntimeError("Chưa nhận yêu cầu hủy.")
                output.write(b"unreachable")

            with patch.object(runtime.reports, "_csv", side_effect=interrupted), ThreadPoolExecutor(1) as pool:
                future = pool.submit(client.request, "POST", "/api/reports", dict(job_id=key), transfer=transfer)
                self.assertTrue(started.wait(4))
                transfer.cancel()
                with self.assertRaises((OSError, HTTPException, ApiError)):
                    future.result(timeout=6)
                deadline = time.monotonic() + 4
                while time.monotonic() < deadline and list(runtime.storage.reports.iterdir()):
                    time.sleep(.04)
                self.assertEqual(list(runtime.storage.reports.iterdir()), [])
                self.assertEqual(self.request("/reports")["total"], 0)
            self.assertTrue(self.export(key, layout="ai_summary"))

    def test_summary_export_and_example(self):
        with self.backend() as runtime:
            names = runtime.engine.schema.names
            data = ("\n".join(",".join(row) for row in (names, ["1"]*len(names), ["?"]*len(names))) + "\n").encode()
            job = self.ingest("PrivateName.csv", data)
            key = job["id"]
            rows = self.request("/detections?job_id=" + key + "&ascending=true")["items"]
            body = dict(job_id=key, layout="ai_summary", redact_network=True, detection_id=rows[0]["id"])
            self.request("/reports", dict(body, layout="technical"), expected=422)
            foreign = self.ingest("Other.csv", data)
            self.request("/reports", dict(body, job_id=foreign["id"]), expected=409)
            self.request("/reports", dict(body, detection_id=rows[1]["id"]), expected=409)
            for fmt in ("csv", "pdf", "xlsx"):
                if not capabilities()[fmt]:
                    continue
                result = self.request("/reports", dict(body, format=fmt), expected=201)
                self.assertEqual(result["metadata"]["detection_id"], rows[0]["id"])
                self.assertNotIn("PrivateName", report_identity(result)["filename"])
                raw = self.request(f'/reports/{result["id"]}/download', binary=True)
                if fmt == "pdf":
                    self.assertTrue(raw.startswith(b"%PDF"))
                    if not shutil.which("pdftotext"):
                        continue
                    text = subprocess.check_output(["pdftotext", "-", "-"], input=raw, timeout=10).decode()
                    if shutil.which("pdfinfo"):
                        info = subprocess.check_output(["pdfinfo", "-"], input=raw, timeout=10)
                        self.assertIn(b"A4", info)
                elif fmt == "xlsx":
                    with ZipFile(io.BytesIO(raw)) as book:
                        self.assertIsNone(book.testzip())
                        text = book.read("xl/worksheets/sheet1.xml").decode()
                        self.assertNotIn("<f>", text)
                else:
                    text = raw.decode("utf-8-sig")
                    metrics = {row[1]: row[2] for row in csv.reader(io.StringIO(text))}
                    self.assertEqual(metrics["Đã phân loại"], "1")
                    self.assertEqual(metrics["Thiếu dữ liệu"], "1")
                    self.assertEqual(metrics["Dòng CSV đã đọc"], "2")
                for expected in ("LightGBM", key, "TreeSHAP", "Chưa có nhãn gốc", "Offline"):
                    self.assertIn(expected, text, fmt)
                self.assertNotIn("PrivateName", text)
            cancelled = threading.Event()
            cancelled.set()
            with self.assertRaises(ServiceError) as caught:
                runtime.reports.create(key, layout="ai_summary", cancelled=cancelled)
            self.assertEqual(caught.exception.code, "report_cancelled")
            self.assertFalse(list(runtime.storage.reports.glob("*.part")))

    def test_redaction_and_network_only(self):
        if not shutil.which("tshark"):
            self.skipTest("Thiếu TShark")
        with self.backend():
            for name, data in (("private-wifi.pcap", wifi()), ("private-net.pcap", ethernet())):
                job = self.ingest(name, data)
                record = self.request("/reports", dict(job_id=job["id"], layout="ai_summary",
                                                       redact_network=True), expected=201)
                raw = self.request("/reports/" + record["id"] + "/download", binary=True).decode("utf-8-sig")
                for token in (name, "Sentinel-Test", "example.org", "192.0.2."):
                    self.assertNotIn(token, raw)
                self.assertNotIn("Sentinel-Test", report_identity(record)["filename"])
                if name == "private-net.pcap":
                    self.assertIn("Truy vấn DNS", raw)
                    self.assertNotIn("AWID", raw)
                    self.assertNotIn("Phân bố AI", raw)
                else:
                    self.assertIn("AWID", raw)


class DownloadTests(TestCase):
    def test_no_overwrite_or_partial_download(self):
        with tempfile.TemporaryDirectory() as directory, patch("desktop.api.http.client.HTTPConnection") as conn:
            path = Path(directory) / "Đã lưu.csv"
            path.write_bytes(b"original")
            response = conn.return_value.getresponse.return_value
            response.status = 200
            response.getheader.return_value = "3"
            response.read.side_effect = [b"new", b""]
            client = LocalClient(8000)
            with self.assertRaisesRegex(ApiError, "đã tồn tại"):
                client.download("f"*32, path)
            self.assertEqual(path.read_bytes(), b"original")
            response.read.side_effect = [b"new", b""]
            with patch("desktop.api.os.link", side_effect=PermissionError), self.assertRaisesRegex(ApiError, "quyền lưu"):
                client.download("f"*32, path.with_name("khác.csv"))
            progress = UploadProgress()
            progress.cancel()
            with self.assertRaisesRegex(ApiError, "Đã hủy"):
                client.download("f"*32, path, transfer=progress)
            self.assertEqual(list(path.parent.iterdir()), [path])


class SelectionTests(TestCase):
    def test_selected_session_never_falls_back_and_scope_tracks_user_choice(self):
        from desktop.design import DARK, LIGHT, stylesheet
        from desktop.reports import Reports

        qt = QApplication.instance() or QApplication([])
        page = Reports(Mock(page_size=50))
        self.addCleanup(page.deleteLater)
        self.addCleanup(page.close)
        page.refresh = Mock()
        first = dict(id="a"*32, mode="replay", name="Đồ án " * 30, filename="test.pcap",
                     session_at="2026-12-16T00:00:00Z", analysis_mode="wireless", has_vectors=True,
                     retained_rows=2, wireless_samples=20, network_packets=25, retained_packets=7)
        other = dict(first, id="b"*32, analysis_mode="network", has_vectors=False)
        listing = dict(offset=0, limit=50, total=0, items=[])
        caps = dict(pdf=True, xlsx=True)
        page.select_job(first["id"], detection_id=12)
        page.show()
        for theme in (LIGHT, DARK):
            page.setStyleSheet(stylesheet(theme, 16))
            page.resize(720, 600)
            page.received((listing, dict(items=[other, first]), caps))
            for _ in range(4):
                qt.processEvents()
            self.assertEqual(page.horizontalScrollBar().maximum(), 0)
            self.assertEqual(page.job.currentData(), first["id"])
            self.assertIn("Replay", page.preview.text())
            self.assertIn("2/20", page.preview.text())
            self.assertIn("7/25", page.preview.text())
            self.assertTrue(page.example.isVisible() and page.example.isChecked())
            self.assertTrue(page.empty_reports.isVisible())
            self.assertTrue(page.list_actions.isHidden())
            self.assertFalse(page.query.isVisible())
            page.search_button.click()
            self.assertTrue(page.query.isVisible())
            page.search_button.click()
            self.assertEqual(page.job.currentData(), first["id"])
        page.redact.setChecked(True)
        page.create_button.click()
        page.app.work.call_args.args[1]()
        request = page.app.api.request.call_args.args[-1]
        self.assertEqual(request, dict(job_id=first["id"], detection_id=12, layout="ai_summary", format="csv",
                                       scope="retained_detections", redact_network=True))
        failure = page.app.work.call_args.args[3]
        page.cancel_button.click()
        failure(RuntimeError("cancelled"))
        self.assertIsNone(page.transfer)
        page.received((listing, dict(items=[other]), caps))
        self.assertIsNone(page.job.currentData())
        self.assertFalse(page.create_button.isEnabled())
        self.assertIn("Không tìm thấy phiên", page.preview.text())
        page.job.setCurrentIndex(0)
        self.assertIsNone(page.detection_id)
        self.assertEqual(page.scope.currentText(), "Tóm tắt mạng")
        page.format.setCurrentIndex(page.format.findData("analysis"))
        self.assertFalse(page.create_button.isEnabled())
