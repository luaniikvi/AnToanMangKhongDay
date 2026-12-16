"""Local exports using the real analysis core and file encoders, no traffic is sent."""

import csv
from pathlib import Path
import shutil
from types import SimpleNamespace
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
from zipfile import ZipFile

import numpy as np

from backend.app.config import PROJECT_ROOT
from backend.app.core.analysis_types import AnalysisConfig
from backend.app.core.csv_analysis import iter_csv_chunks
from backend.app.core.inference import get_inference_engine
from backend.app.core.network import NetworkAnalyzer
from backend.app.services import pdf_report
from backend.app.services.errors import ServiceError
from backend.app.services.report_summary import report_identity
from backend.app.services.reports import EVENTS, Reports, spreadsheet_text


class NetworkReportTests(unittest.TestCase):
    def setUp(self):
        work = PROJECT_ROOT / "work"
        work.mkdir(exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=work)
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        analyzer = NetworkAnalyzer({"trusted_dns": ["192.0.2.100"]})
        fields = {
            "frame.number": "1", "frame.time_epoch": "1700000000.05", "frame.len": "90",
            "frame.cap_len": "90", "frame.protocols": "eth:ip:udp:dns",
            "ip.src": "192.0.2.1", "ip.dst": "192.0.2.53", "udp.srcport": "1025",
            "udp.dstport": "53", "dns.flags.response": "0", "dns.qry.name": "=test.example",
            "dns.id": "1", "dns.qry.type": "1",
        }
        packets = [analyzer.feed(fields)]
        packets.append(analyzer.feed({
            **fields, "frame.number": "2", "frame.time_epoch": "1700000000.06", "dns.flags.response": "1",
            "ip.src": "192.0.2.53", "ip.dst": "192.0.2.1", "udp.srcport": "53", "udp.dstport": "1025",
            "dns.flags.rcode": "3",
        }))
        self.tables = {**analyzer.drain(True), "packets": packets}
        net = analyzer.summary()
        net.update(retained={k: len(v) for k, v in self.tables.items()}, incidents=0,
                   ai={"ready": False, "status": "untrained", "message": "Chưa có mô hình mạng."})
        self.job = {
            "id": "0" * 32, "mode": "offline", "status": "complete", "source_sha256": "b" * 64,
            "filename": "capture.pcap", "kind": "pcap", "retained_rows": 0,
            "finished_at": "2026-01-01T11:00:00+00:00",
            "summary": {"analysis_mode": "network", "samples": 2, "wireless_samples": 0, "network": net},
        }
        self.db = Mock()
        self.db.read.side_effect = self.read
        self.reports = Reports(SimpleNamespace(report_storage_bytes=20 * 1024**2, csv_upload_bytes=16 * 1024**2), self.db,
                               SimpleNamespace(reports=self.path), Mock())

    def read(self, operation, data):
        if operation == "job":
            return self.job
        if operation == "alert_boundary":
            return {"total": 0, "max_rowid": 0}
        if operation == "report_stats":
            return {"ssid": None}
        if operation == "network_page":
            rows = self.tables.get(data["table"], [])
            return {"items": rows[data["offset"]:][:data["limit"]], "total": len(rows)}
        if operation == "report":
            return next(p for p in self.path.glob(f'*{data["id"]}.*') if p.suffix != ".part")
        if operation == "analysis_vectors":
            return [item for item in self.vectors if item[0] > data["after"]][:data["limit"]]
        raise AssertionError(operation)

    def test_csv_groups_and_spreadsheet_safety(self):
        for value in ("=cmd", " +1", "-foo", "@bar", "\tfoo", "\rfoo", "\ufeff =test", "＝test"):
            self.assertTrue(spreadsheet_text(value).startswith("'"))
        csv_path = self.reports.create(self.job["id"])
        self.assertTrue(csv_path.read_bytes().startswith(b"\xef\xbb\xbf"))
        with csv_path.open(encoding="utf-8-sig") as stream:
            rows = list(csv.reader(stream))
        self.assertEqual(len([row for row in rows if row[0] == "Network Packets"]), 2)
        self.assertTrue(any(row[0] == "Security Alerts" and "DNS-01" in row for row in rows))
        self.assertTrue(any("'=test.example" in row for row in rows))
        self.assertFalse(any("=test.example" in row for row in rows))
        events = self.reports.create(self.job["id"], "threat_events").read_text("utf-8-sig")
        self.assertIn("DNS-01", events)
        self.assertNotIn("Network Packets", events)

    def test_wifi_alert_mirror_is_counted_and_exported_once(self):
        self.tables["events"].append({
            "event_id": "wifi-one", "source": "wifi_ai", "category": "Wi-Fi", "title": "Mirror",
        })
        net = self.job["summary"]["network"]
        net["retained"]["events"] += 1
        net["alerts"]["Wi-Fi"] = 1

        def read(operation, data):
            if operation == "alert_boundary":
                return {"total": 1, "max_rowid": 1}
            return self.read(operation, data)

        self.db.read.side_effect = read
        values = [None] * len(EVENTS)
        values[-2] = "wifi-one"
        with patch.object(self.reports, "_events", return_value=[(values, "normal")]):
            path = self.reports.create(self.job["id"], scope="threat_events")
        meta = self.db.write.call_args_list[-1].args[1]["metadata"]
        self.assertEqual(meta["scope_items_total"], 2)
        self.assertEqual(meta["scope_items_included"], 2)
        self.assertEqual(meta["unique_alerts"], 2)
        body = path.read_text("utf-8-sig")
        self.assertEqual(body.count("wifi-one"), 1)
        self.assertNotIn("Mirror", body)

    @unittest.skipUnless(pdf_report.capabilities()["xlsx"], "XlsxWriter unavailable")
    def test_multi_sheet_workbook(self):
        path = self.reports.create(self.job["id"], format="xlsx")
        with ZipFile(path) as book:
            self.assertIsNone(book.testzip())
            manifest = book.read("xl/workbook.xml")
            for name in (b"Session Summary", b"Network Packets", b"Network Flows",
                         b"DNS Queries and Responses", b"Security Alerts", b"Recommendations"):
                self.assertIn(name, manifest)
            sheets = [book.read(p) for p in book.namelist() if p.startswith("xl/worksheets/sheet")]
            self.assertTrue(all(b"<autoFilter" in text and b'state="frozen"' in text for text in sheets))
            self.assertFalse(any(b"<f>" in text for text in sheets))
            self.assertTrue(any(b"conditionalFormatting" in text for text in sheets))
            self.assertTrue(any(b"=test.example" in text for text in sheets))

    @unittest.skipUnless(pdf_report.capabilities()["pdf"], "ReportLab or fonts unavailable")
    def test_pdf_contains_observed_evidence(self):
        path = self.reports.create(self.job["id"], "threat_events", "pdf")
        self.assertTrue(path.read_bytes().startswith(b"%PDF-"))
        if shutil.which("pdftotext"):
            body = subprocess.check_output(["pdftotext", str(path), "-"], timeout=10).decode()
            for text in ("DNS-01", "NXDOMAIN", "192.0.2.53", "DNS và mDNS", "Giới hạn dữ liệu"):
                self.assertIn(text, body)
            self.assertNotIn("Tổng khung 802.11 phân tích", body)

    def test_exact_reimport_and_incomplete_rejection(self):
        with self.assertRaises(ServiceError) as error:
            self.reports.create(self.job["id"], layout="analysis")
        self.assertEqual(error.exception.status, 409)
        engine = get_inference_engine()
        names = engine.schema.names
        values = np.random.default_rng(123).normal(size=(201, len(names))).astype("<f4")
        values[0, 0] = np.nan
        self.vectors = [(i * 2 + 1, row.tobytes()) for i, row in enumerate(values)]
        self.job["summary"].update(feature_schema_checksum=engine.schema.checksum,
                                   wireless_samples=len(values), samples=len(values) * 2)
        path = self.reports.create(self.job["id"], layout="analysis")
        self.assertEqual(path.read_text("utf-8").splitlines()[0], ",".join(names))
        chunks = list(iter_csv_chunks(path, engine.schema, AnalysisConfig(csv_layout="features"), None))
        prediction = engine.predict_features(chunks[0].frame)
        restored = np.frombuffer(prediction.vectors, dtype="<f4").reshape(values.shape)
        np.testing.assert_equal(restored, values)
        self.reports.config.csv_upload_bytes = 1024
        with self.assertRaises(ServiceError) as error:
            self.reports.create(self.job["id"], layout="analysis")
        self.assertEqual(error.exception.code, "analysis_size")
        self.reports.config.csv_upload_bytes = 16 * 1024**2
        self.vectors.pop()
        with self.assertRaises(ServiceError) as error:
            self.reports.create(self.job["id"], layout="analysis")
        self.assertEqual(error.exception.code, "analysis_incomplete")
        self.assertEqual(list(self.path.iterdir()), [path])
        self.job["summary"]["feature_schema_checksum"] = "incorrect"
        with self.assertRaises(ServiceError) as error:
            self.reports.create(self.job["id"], layout="analysis")
        self.assertEqual(error.exception.code, "analysis_schema")
        info = report_identity({"format": "csv", "created_at": self.job["finished_at"], "metadata": {"layout": "analysis"}})
        self.assertIn("AWID75", info["filename"])


if __name__ == "__main__":
    unittest.main()
