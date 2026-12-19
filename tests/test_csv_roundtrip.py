"""Exercise the real loopback API, SQLite and report downloads in an isolated runtime."""

from contextlib import contextmanager
import csv
import io
import json
from pathlib import Path
import shutil
import socket
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError
from urllib.request import build_opener, ProxyHandler, Request
from zipfile import ZipFile

import numpy as np
import pandas as pd

from backend.app.config import PROJECT_ROOT
from backend.app.core.inference import get_inference_engine
from backend.app.core.awid_mapping import schema_document
from backend.app.main import create_app
from backend.app.server_config import ServerConfig
from backend.app.services.pdf_report import capabilities
from tests.network_fixtures import ethernet, mixed, radiotap, wifi
from backend.app.config import MODEL_FEATURE_COUNT


class LocalAPICase(unittest.TestCase):
    def setUp(self):
        work = PROJECT_ROOT / "work"
        work.mkdir(exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=work)
        self.addCleanup(temp.cleanup)
        self.runtime = Path(temp.name)
        self.http = build_opener(ProxyHandler({}))

    @contextmanager
    def backend(self, **options):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
            cfg = ServerConfig(runtime_dir=self.runtime, port=port, **options)
            self.base = f"http://127.0.0.1:{port}/api"
            app = create_app(cfg)
            server = cfg.build_server(app, desktop=True)
            thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
            thread.start()
            try:
                deadline = time.monotonic() + 30
                while not server.started:
                    if not thread.is_alive() or time.monotonic() >= deadline:
                        self.fail("Test API did not start")
                    time.sleep(0.025)
                yield app.state.runtime
            finally:
                server.should_exit = True
                thread.join(timeout=20)
                self.assertFalse(thread.is_alive(), "Test API did not stop cleanly")

    def request(self, path, data=None, *, expected=200, binary=False, method=None, headers=None):
        headers = dict(headers or {})
        if isinstance(data, dict):
            headers.setdefault("Content-Type", "application/json")
            data = json.dumps(data).encode()
        elif data is not None:
            headers.setdefault("Content-Type", "application/octet-stream")
        try:
            response = self.http.open(Request(self.base + path, data=data, headers=headers, method=method), timeout=45)
        except HTTPError as exc:
            response = exc
        with response:
            raw = response.read()
            self.assertEqual(response.status, expected, (path, raw[:1200]))
            return raw if binary else json.loads(raw)

    def ingest(self, name, data, *, expected="complete"):
        kind = "csv" if name.endswith(".csv") else "pcap"
        submit = self.request(f"/analyze/{kind}?filename={name}", data, expected=202)
        deadline = time.monotonic() + 45
        while True:
            job = self.request("/analysis/jobs/" + submit["id"])
            if job["status"] in ("failed", "complete", "cancelled"):
                self.assertEqual(job["status"], expected, (name, job.get("error")))
                return job
            self.assertLess(time.monotonic(), deadline, f"Job timed out for {name}")
            time.sleep(0.04)

    def export(self, key, *, layout="analysis", fmt="csv", scope="retained_detections", expected=201):
        record = self.request("/reports", {
            "job_id": key, "format": fmt, "scope": scope, "layout": layout,
        }, expected=expected)
        if expected != 201:
            return record["error"]["code"]
        self.assertEqual(record["metadata"]["layout"], layout)
        data = self.request(f'/reports/{record["id"]}/download', binary=True)
        self.assertEqual(len(data), record["bytes"])
        return data

    def detections(self, key):
        rows = []
        while True:
            page = self.request(f"/detections?job_id={key}&ascending=true&limit=200&offset={len(rows)}")
            rows.extend(page["items"])
            if len(rows) >= page["total"]:
                return [
                    tuple(row[k] for k in ("status", "class_id", "predicted_label", "prediction_score",
                                          "class_probabilities", "available_features", "feature_schema_checksum"))
                    for row in rows
                ]
            self.assertTrue(page["items"])

    @staticmethod
    def vectors(runtime, key):
        after = 0
        vectors = []
        while True:
            rows = runtime.db.read("analysis_vectors", {"job_id": key, "after": after, "limit": 200})
            if not rows:
                return np.frombuffer(b"".join(vectors), dtype="<f4").reshape(-1, MODEL_FEATURE_COUNT)
            vectors.extend(raw for _, raw in rows)
            after = rows[-1][0]

    def roundtrip(self, runtime, job):
        key = job["id"]
        body = self.export(key)
        data = list(csv.reader(io.StringIO(body.decode("utf-8"))))
        self.assertEqual(tuple(data[0]), get_inference_engine().schema.names)
        self.assertTrue(all(len(row) == MODEL_FEATURE_COUNT for row in data))
        count = job["summary"]["wireless_samples"]
        self.assertEqual(len(data), count + 1)
        self.assertIn(b"?", body)
        reimported = self.ingest("reimport.csv", body)
        other = reimported["id"]
        self.assertEqual(reimported["summary"]["samples"], count)
        self.assertEqual(reimported["summary"]["compatibility"]["layout"], "features")
        before, after = self.vectors(runtime, key), self.vectors(runtime, other)
        self.assertEqual(before.shape, (count, MODEL_FEATURE_COUNT))
        np.testing.assert_equal(after, before)
        detections = self.detections(key)
        self.assertEqual(len(detections), min(count, runtime.config.max_detections_per_job))
        self.assertEqual(job["summary"]["class_counts"], reimported["summary"]["class_counts"])
        if len(detections) < count:
            # Re-run the trusted engine on *all* persisted inputs, even past the SQL
            # history cutoff. An identical first page alone is insufficient.
            def probabilities(values):
                engine = get_inference_engine()
                result = engine.predict_features(pd.DataFrame(values, columns=engine.schema.names))
                return [row.class_probabilities for row in result.predictions]

            left, right = probabilities(before), probabilities(after)
            self.assertEqual(left, right)
            self.assertEqual(len(left), count)
            self.assertTrue(any(left[len(detections):]))
            self.assertEqual([row[4] for row in detections], left[:len(detections)])
        self.assertTrue(any(item[4] for item in detections))
        self.assertEqual(detections, self.detections(other))
        self.assertEqual(self.export(other), body)
        return body


class RoundTripTests(LocalAPICase):
    def test_legacy_csv_pagination_restart_and_rejection(self):
        # 205 rows exercise two DB pages. Include hex, missing values and labels.
        header = ",".join(schema_document()["columns"]) + "\n"
        def sample(n):
            row = ["?"] * 154
            row[7], row[8], row[13], row[63], row[65], row[66] = str(n + 64), str(n + 64), "14", "0x08", "0", "8"
            return ",".join([*row, "normal"]) + "\n"
        data = (header + "".join(sample(n) for n in range(205))).encode()
        with self.backend() as runtime:
            job = self.ingest("input.csv", data)
            body = self.roundtrip(runtime, job)
            report = self.export(job["id"], layout="technical")
            rejected = self.ingest("report.csv", report, expected="failed")
            self.assertEqual(rejected["error"]["code"], "csv_schema")
            self.export(job["id"], fmt="xlsx", expected=422)
        with self.backend() as runtime:
            self.assertEqual(self.export(job["id"]), body)
            self.assertEqual(self.vectors(runtime, job["id"]).shape, (205, MODEL_FEATURE_COUNT))
        with self.backend(csv_upload_bytes=1024):
            self.assertEqual(self.export(job["id"], expected=413), "analysis_size")
            self.assertFalse(list(self.runtime.rglob(".sentinel-report-*.part")))

    def test_complete_vectors_outlive_detail_limit_across_batches(self):
        engine = get_inference_engine()
        lines = [",".join(engine.schema.names)]
        for row in range(517):
            values = [str((row + i) % 17) if i % 4 else "?" for i in range(MODEL_FEATURE_COUNT)]
            lines.append(",".join(values))
        with self.backend(max_detections_per_job=2) as runtime:
            job = self.ingest("named.csv", "\n".join(lines).encode())
            self.assertEqual(job["retained_rows"], 2)
            self.assertEqual(job["summary"]["wireless_samples"], 517)
            self.roundtrip(runtime, job)

    @unittest.skipUnless(shutil.which("tshark"), "TShark unavailable")
    def test_wireless_radiotap_and_multi_interface_capture(self):
        # A repeated PCAP record stays strictly offline. No driver access is needed.
        raw = wifi()
        multiple = raw + raw[24:] * 3
        with self.backend() as runtime:
            for name, capture, expected in (
                ("raw.pcap", raw, 1), ("repeat.pcap", multiple, 4),
                ("radio.pcap", radiotap(), 1), ("mixed.pcapng", mixed(), 1),
            ):
                with self.subTest(kind=name):
                    job = self.ingest(name, capture)
                    self.assertEqual(job["summary"]["wireless_samples"], expected)
                    self.roundtrip(runtime, job)
                    if name == "raw.pcap":
                        self.check_wifi_reports(job["id"])
                    if name == "mixed.pcapng":
                        self.assertEqual(job["summary"]["analysis_mode"], "hybrid")
                        self.assertGreater(job["summary"]["samples"], expected)
                        self.check_reports(job["id"])
            net = self.ingest("network.pcap", ethernet())
            self.assertEqual(self.export(net["id"], expected=409), "analysis_unavailable")
            self.check_reports(net["id"])
            from desktop.api import LocalClient
            from training.network import export

            client = LocalClient(runtime.config.port)
            output = self.runtime / "unlabeled.csv"
            self.assertEqual(export(client, [net["id"]], output), net["summary"]["network"]["flows"])
            with output.open(encoding="utf-8-sig", newline="") as stream:
                rows = list(csv.DictReader(stream))
            self.assertTrue(rows)
            self.assertTrue(all(row["label"] == "" for row in rows))

    def check_wifi_reports(self, key):
        technical = self.export(key, layout="technical")
        for label in (b"Wireless Security", b"Wireless Packets", b"Sentinel-Test", b"WPA2", b"CCMP-128"):
            self.assertIn(label, technical)
        self.assertIn(b"AWID 2", self.export(key, layout="summary"))
        if capabilities()["pdf"]:
            pdf = self.export(key, layout="technical", scope="threat_events", fmt="pdf")
            self.assertTrue(pdf.startswith(b"%PDF-"))
        if capabilities()["xlsx"]:
            xlsx = self.export(key, layout="technical", fmt="xlsx")
            with ZipFile(io.BytesIO(xlsx)) as book:
                self.assertIsNone(book.testzip())
                self.assertIn(b"Wireless Security", book.read("xl/workbook.xml"))

    def check_reports(self, key):
        technical = self.export(key, layout="technical")
        self.assertIn(b"Network Packets", technical)
        self.assertIn(b"example.org", technical)
        self.assertIn(b"192.0.2.10", technical)
        self.assertIn(b"DNS", self.export(key, layout="summary"))
        self.assertIn(b"Session Summary", self.export(key, layout="technical", scope="threat_events"))
        rejected = self.ingest("summary.csv", technical, expected="failed")
        self.assertEqual(rejected["error"]["code"], "csv_schema")
        if capabilities()["pdf"]:
            pdf = self.export(key, layout="technical", scope="threat_events", fmt="pdf")
            self.assertTrue(pdf.startswith(b"%PDF-"))
        if capabilities()["xlsx"]:
            xlsx = self.export(key, layout="technical", fmt="xlsx")
            with ZipFile(io.BytesIO(xlsx)) as book:
                self.assertIsNone(book.testzip())
                self.assertIn(b"Network Flows", book.read("xl/workbook.xml"))


if __name__ == "__main__":
    unittest.main()
