"""Exercise the app's real HTTP preview lifecycle against an isolated SQLite runtime."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from http.client import HTTPConnection
import os
import shutil
from threading import Event
import time
from unittest import skipUnless
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

from backend.app.core.analysis_errors import CaptureToolError
from backend.app.core.analysis_types import AnalysisConfig, check_cancel
from backend.app.core.awid_mapping import schema_document
from backend.app.core.file_preview import PREVIEW_ROWS
from backend.app.core.inference import get_inference_engine
from tests.network_fixtures import ethernet, mixed, radiotap, wifi
from tests.test_csv_roundtrip import LocalAPICase


def table(rows=1, *, labels=False, reverse=False, label="normal"):
    names = list(get_inference_engine().schema.names)
    data = ["0"] * len(names)
    if reverse:
        names.reverse()
        data.reverse()
    if labels:
        names.insert(5, "class")
        data.insert(5, label)
    return (",".join(names) + "\n" + (",".join(data) + "\n") * rows).encode()


def ticket():
    return "/analysis/preview/" + uuid4().hex


class PreviewAPI(LocalAPICase):
    def preview(self, name, body, mode="auto", **options):
        path = ticket()
        response = self.request(f"{path}?filename={name}&analysis_mode={mode}", body, **options)
        return path, response

    def wait_for(self, condition):
        until = time.monotonic() + 45
        while time.monotonic() < until:
            if result := condition():
                return result
            time.sleep(.035)
        self.fail("Timed out waiting for worker or copy cleanup")

    def terminal(self, key, expected="complete"):
        def finished():
            job = self.request("/analysis/jobs/" + key)
            return job if job["status"] not in {"running", "queued"} else None
        job = self.wait_for(finished)
        self.assertEqual(job["status"], expected, job["error"])
        return job

    def start(self, path):
        return self.request(path + "/start", b"", expected=202)["id"]

    def clean(self, rt):
        # Observe the storage lock. Unlink and release happen in one critical section.
        self.wait_for(lambda: not rt.storage.stats()["active_upload_copies"])
        self.assertFalse(list(self.runtime.rglob(".sentinel-upload-*.part")))
        self.assertFalse(rt.previews.entries)

    def test_read_only_quality_details_and_single_use(self):
        with self.backend() as rt:
            before = rt.db.read("dashboard")
            width = len(rt.engine.schema.names)
            body = table(1, labels=True) + (",".join(["?"] * 5 + ["normal"] + ["?"] * (width - 6) + ["0"]) +
                                           "\n" + ",".join(["?"] * 5 + ["normal"] + ["?"] * (width - 5))).encode()
            with patch.object(rt.engine, "_predict", side_effect=AssertionError("preview made a prediction")):
                path, p = self.preview("data.CsV", body)
            self.assertEqual(p["sha256"], sha256(body).hexdigest())
            self.assertEqual(p["status"], "Tương thích")
            self.assertTrue(p["complete_scan"] and p["can_start"] and p["has_labels"])
            self.assertEqual((p["column_count"], p["mapped_count"], p["missing_count"]), (width + 1, width, 0))
            self.assertEqual((p["total_rows"], p["checked_rows"], p["checked_samples"]), (3, 3, 3))
            self.assertEqual(p["single_value_samples"], 1)
            self.assertEqual(p["insufficient_samples"], 1)
            # The first sample is complete, the second carries one value, the third none.
            self.assertAlmostEqual(p["coverage"], (width + 1) / (3 * width))
            self.assertEqual([r["name"] for r in p["features"]], list(rt.engine.schema.names))
            self.assertTrue(all(r["meaning"] and r["source"] == r["name"] for r in p["features"]))
            self.assertEqual(p["features"][-1]["coverage"], 2/3)
            self.assertEqual(before, rt.db.read("dashboard"))
            self.assertEqual(rt.jobs.stats()["admitted_uploads_and_jobs"], 0)
            for endpoint in ("analysis/jobs", "analysis/sessions", "reports", "alerts", "detections"):
                self.assertEqual(self.request("/" + endpoint)["total"], 0)
            key = self.start(path)
            self.request(path + "/start", b"", expected=410)
            summary = self.terminal(key)["summary"]
            self.assertEqual((summary["predicted_samples"], summary["insufficient_samples"]), (2, 1))
            self.assertEqual(summary["source_sha256"], p["sha256"])
            m = summary["metrics"]
            self.assertEqual((m["evaluated_rows"], m["excluded_insufficient_rows"]), (2, 1))
            self.assertEqual(sum(r["false_positive"] for r in m["per_class"]), m["incorrect"])
            self.assertEqual(sum(r["false_negative"] for r in m["per_class"]), m["incorrect"])
            self.clean(rt)

    def test_malformed_and_unknown_input_cannot_be_started(self):
        with self.backend() as rt:
            self.preview("empty.csv", b"", expected=422)
            self.preview("..%2Fbad.csv", table(), expected=422)
            for name in ("x.csv.exe", "a.ZIP", "x.cap", "a.txt", "a.rar", "a.7z", "a.xlsx", "a.json", "x.pdf"):
                _, response = self.preview(name, table(), expected=415)
                self.assertEqual(response["error"]["message"],
                    "Định dạng không được hỗ trợ. Vui lòng chọn file CSV, PCAP hoặc PCAPNG.")
            _, pdf = self.preview("report.pdf", b"%PDF", headers={"Content-Type": "application/pdf"}, expected=415)
            self.assertEqual(pdf["error"]["code"], "file_type")
            self.request("/analyze/csv?filename=x.CSV.EXE", table(), expected=415)
            self.request("/analyze/pcap?filename=x.cap", wifi(), expected=415)
            for name, data, code in (
                ("bad.csv", wifi(), "invalid_csv"), ("bad.csv", b"\xff\n", "invalid_csv"),
                ("file.csv", table(labels=True, label="alien"), "unknown_label"),
                ("fields.csv", b"No.,Time,Source,Destination,Protocol,Length,Info\n", "csv_evidence"),
                ("bad.pcap", table(), "invalid_capture"), ("bad.pcapng", wifi(), "capture_extension"),
                ("bad.pcap", mixed(), "capture_extension"), ("short.pcap", wifi()[:-1], "invalid_capture"),
            ):
                with self.subTest(name=name, error=code):
                    path, result = self.preview(name, data)
                    self.assertFalse(result["can_start"])
                    self.assertEqual(result["error_code"], code)
                    self.assertTrue(result["reason"])
                    self.request(path + "/start", b"", expected=410)
            self.clean(rt)

    def test_partial_tshark_missing_feature_names_and_blanks(self):
        with self.backend() as rt:
            names = list(rt.engine.schema.names)
            _, bad = self.preview("missing.csv", (",".join(names[1:]) + "\n").encode())
            self.assertFalse(bad["can_start"])
            self.assertEqual(bad["missing_features"], names[:1])
            path, ok = self.preview("technical.csv",
                b"frame.number,wlan.fc.type,wlan.fc.retry,notes\n5,2,True,text\n")
            self.assertEqual(ok["status"], "Tương thích một phần")
            self.assertEqual((ok["mapped_count"], ok["missing_count"]), (2, len(names) - 2))
            self.assertEqual(ok["ignored_columns"], ["notes"])
            self.assertTrue(ok["can_start"])
            key = self.start(path)
            s = self.terminal(key)["summary"]
            row = self.request("/detections?job_id=" + key)["items"][0]
            self.assertEqual(row["source_row"], 2)
            detail = self.request(f"/detections/{row['id']}/explanation")
            self.assertEqual(detail["frame"]["frame.number"], "5")
            self.assertEqual(s["compatibility"]["layout"], "tshark")
            self.assertEqual(s["input_information"]["minimum_observed_values"], 2)
            self.assertIsNone(s["metrics"])
            blank = table(0, labels=True) + (",".join(["?"] * 5 + ["normal"] + ["?"] * (len(names) - 5)) + "\n").encode()
            path, p = self.preview("no-values.csv", blank)
            self.assertEqual(p["insufficient_samples"], 1)
            metrics = self.terminal(self.start(path))["summary"]["metrics"]
            self.assertIsNone(metrics["accuracy"])
            self.assertEqual(metrics["evaluated_rows"], 0)
            self.clean(rt)

    def test_recheck_bytes_not_only_size_and_clean_expired_cancelled(self):
        with self.backend() as rt:
            path, p = self.preview("sample.csv", table())
            lease = rt.previews.entries[p["id"]].lease
            lease.path.write_bytes(table().replace(b"0", b"1"))
            self.request(path + "/start", b"", expected=409)
            path, p = self.preview("sample.csv", table())
            rt.previews.entries[p["id"]].deadline = 1
            self.request(path + "/start", b"", expected=410)
            path, p = self.preview("sample.csv", table())
            for _ in range(2):
                self.request(path, method="DELETE")
            self.clean(rt)
            self.assertEqual(self.request("/analysis/jobs")["total"], 0)

    def test_late_failure_and_cancellation_do_not_publish(self):
        with self.backend() as rt:
            body = table(520) + b"broken,width\n"
            path, p = self.preview("late.csv", body)
            self.assertTrue(p["can_start"])
            self.assertFalse(p["complete_scan"])
            self.assertIsNone(p["total_rows"])
            self.assertEqual(p["checked_rows"], PREVIEW_ROWS)
            failed = self.terminal(self.start(path), "failed")
            self.assertIn("522", failed["error"]["message"])
            self.assertEqual(failed["retained_rows"], 0)
            self.assertEqual(len(self.vectors(rt, failed["id"])), 0)
            self.assertTrue(failed["results_provisional"])
            self.assertTrue(all(a["evidence_status"] == "invalidated"
                                for a in self.request("/alerts?job_id=" + failed["id"])["items"]))
            path, _ = self.preview("cancel.csv", table(12000))
            key = self.start(path)
            self.wait_for(lambda: self.request("/analysis/jobs/" + key)["retained_rows"] > 0)
            self.request("/analysis/jobs/" + key + "/cancel", b"", expected=202)
            job = self.terminal(key, "cancelled")
            self.assertEqual(job["retained_rows"], 0)
            self.assertFalse(len(self.vectors(rt, key)))
            self.clean(rt)
            path, _ = self.preview("new.csv", table())
            self.terminal(self.start(path))
            self.clean(rt)

    def test_cancel_during_upload_and_inspection(self):
        with self.backend() as rt, ThreadPoolExecutor(max_workers=1) as pool:
            url = urlsplit(self.base)
            conn = HTTPConnection(url.hostname, url.port, timeout=10)
            self.addCleanup(conn.close)
            path = ticket()
            conn.request("POST", "/api" + path + "?filename=slow.csv", body=b"pending",
                         headers={"Content-Type":"text/csv", "Content-Length":"100000"})
            self.wait_for(lambda: bool(rt.storage._leases))
            self.request(path, method="DELETE")
            response = conn.getresponse()
            self.assertEqual(response.status, 422, response.read())
            self.clean(rt)
            entered = Event()
            def blocked(lease, engine, settings, mode, cancel):
                entered.set()
                self.assertTrue(cancel.wait(10))
                check_cancel(cancel)
            with patch("backend.app.main.inspect_upload", side_effect=blocked):
                path = ticket()
                handle = pool.submit(self.request, path + "?filename=busy.csv", table(), expected=422)
                self.assertTrue(entered.wait(10))
                self.request(path, method="DELETE")
                self.assertEqual(handle.result()["error"]["code"], "cancelled")
            self.clean(rt)

    def test_direct_legacy_hints_cannot_bypass_schema_or_affect_events(self):
        with self.backend() as rt:
            samples = []
            for labels, reverse, label in [(False,False,"normal"), (True,True,"flooding"), (True,False,"normal")]:
                data = table(11, labels=labels, reverse=reverse, label=label)
                key = self.request("/analyze/csv?filename=x.CSV&csv_layout=awid", data, expected=202)["id"]
                summary = self.terminal(key)["summary"]
                self.assertEqual(summary["compatibility"]["layout"], "features")
                self.assertEqual(summary["threat_policy"]["events_created"], 1)
                if labels:
                    self.assertEqual(summary["metrics"]["correct"], summary["class_counts"][label])
                else:
                    self.assertIsNone(summary["metrics"])
                alerts = self.request("/alerts?job_id=" + key)["items"]
                samples.append((self.vectors(rt, key).tobytes(), self.detections(key), summary["threat_policy"],
                                [(a["sample_count"], a["class_id"], a["severity"]) for a in alerts]))
            self.assertEqual(samples[0], samples[1])
            self.assertEqual(samples[1], samples[2])
            header = ",".join(schema_document()["columns"][:-1])
            key = self.request("/analyze/csv?filename=raw.csv&csv_layout=features",
                               (header + "\n" + ",".join(["?"] * 154)).encode(), expected=202)["id"]
            self.assertEqual(self.terminal(key)["summary"]["compatibility"]["layout"], "awid")

    def test_configurable_csv_limits_do_not_change_capture_limits(self):
        with patch.dict(os.environ, WIFI_SENTINEL_CSV_MIB="1"), self.backend() as rt:
            limits = self.request("/settings")["read_only_limits"]
            self.assertEqual(limits["csv_upload_bytes"], 1024 * 1024)
            self.assertEqual(AnalysisConfig().max_csv_bytes, limits["csv_upload_bytes"])
            self.assertEqual(limits["capture_upload_bytes"], 64 * 1024 * 1024)
            # Check rejection before sending the body. A sender still writing after
            # the server issues 413 can hit a platform-dependent broken pipe.
            headers = {"Content-Length": str(1024 * 1024 + 1), "Expect": "100-continue"}
            self.preview("large.csv", b"", headers=headers, expected=413)
            self.request("/analyze/csv?filename=large.csv", b"", headers=headers, expected=413)
            # Without a declared size, the append path enforces the same budget.
            from backend.app.services.errors import ServiceError
            lease = rt.storage.acquire("stream.csv", "csv", None)
            try:
                rt.storage.append(lease, b"0" * (1024 * 1024))
                with self.assertRaises(ServiceError) as error:
                    rt.storage.append(lease, b"0")
                self.assertEqual(error.exception.status, 413)
            finally:
                rt.storage.discard(lease)
            self.clean(rt)
        for invalid in ("0", "513", "NaN"):
            with patch.dict(os.environ, WIFI_SENTINEL_CSV_MIB=invalid), self.assertRaises(ValueError):
                AnalysisConfig()

    def test_capture_diagnosis_separates_missing_incompatible_tool_and_fields(self):
        with self.backend(tshark_path=self.runtime / "missing-tshark") as rt:
            _, p = self.preview("valid.PCAP", wifi())
            self.assertEqual(p["error_code"], "missing_tshark")
            self.assertFalse(p["can_start"])
            for code in ("unsupported_tshark", "field_mapping"):
                with patch("backend.app.core.tshark.find_tshark", return_value=self.runtime), \
                        patch("backend.app.core.tshark.TShark.probe", side_effect=CaptureToolError(code, "probe")):
                    _, p = self.preview("valid.PCAP", wifi())
                    self.assertEqual(p["error_code"], code)
                    self.assertFalse(p["can_start"])
            self.clean(rt)

    @skipUnless(shutil.which("tshark"), "TShark unavailable")
    def test_capture_modes_and_tool_real_preview(self):
        with self.backend() as rt:
            for name, data, total, wireless in (("wifi.PCAP", wifi(), 1, 1), ("radio.pcap", radiotap(), 1, 1),
                                                ("mixed.PCAPNG", mixed(), 8, 1), ("network.pcap", ethernet(), 7, 0)):
                with self.subTest(name=name):
                    path, p = self.preview(name, data)
                    self.assertTrue(p["can_start"], p["reason"])
                    self.assertEqual((p["total_rows"], p["checked_samples"]), (total, wireless))
                    if not wireless:
                        self.assertIsNone(p["coverage"])
                        self.assertEqual(p["mapped_count"], 0)
                    self.request(path, method="DELETE")
            _, p = self.preview("net.pcap", ethernet(), "wireless")
            self.assertFalse(p["can_start"])
            self.assertEqual(p["error_code"], "not_80211")
            self.clean(rt)
