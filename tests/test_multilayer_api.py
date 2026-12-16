"""End-to-end passive workflows. No adapter discovery, network access or radio."""
import io
import json
from contextlib import closing
import secrets
import shutil
import sqlite3
import struct
import sys
import time
from threading import Event, Timer
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from backend.app.core.live_capture import DumpcapPump
from backend.app.core.errors import PredictionError
from backend.app.core.awid_mapping import schema_document
from backend.app.database.network import correlate
from tests.network_fixtures import ethernet, mixed, wifi, _block
from tests.test_csv_roundtrip import LocalAPICase
from tests.test_session_key import encrypted_fixture, BSSID, DEVICE


@unittest.skipUnless(shutil.which("tshark"), "TShark required")
class MultilayerAPI(LocalAPICase):
    def wait_job(self, key, expected="complete"):
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            job = self.request("/analysis/jobs/" + key)
            if job["status"] not in ("queued", "running"):
                self.assertEqual(job["status"], expected, job["error"])
                return job["summary"]
            time.sleep(.05)
        self.fail("Timeout waiting for completion")

    def test_review_lifecycle_missing_cache_and_bulk_delete(self):
        with self.backend() as rt:
            with patch("backend.app.main.cached_evaluation", side_effect=PredictionError("test cache missing")):
                self.assertEqual(self.request("/model/evaluation", expected=409)["error"]["code"],
                                 "evaluation_unavailable")
            # Exercise the existing classifier and its actual triage thresholds.
            line = (",".join(["0"] * 154) + "\n").encode("ascii")
            header = (",".join(schema_document()["columns"][:-1]) + "\n").encode()
            first = self.ingest("single.csv", header + line)["id"]
            second = self.ingest("cluster.csv", header + line * 5)["id"]
            automatic = self.request("/alerts?job_id=" + second)["items"]
            self.assertEqual(len(automatic), 1)
            self.assertEqual(automatic[0]["origin"], "automatic_policy")
            self.assertEqual(automatic[0]["sample_count"], 5)
            detection = self.request("/detections?job_id=" + first)["items"][0]
            payload = dict(detection_id=detection["id"], title="Đối chiếu", note="Ca thử", severity="low")
            entry = self.request("/alerts", payload, expected=201)
            self.request("/alerts", payload, expected=409)
            path = "/alerts/" + entry["id"]
            for status in ("investigating", "resolved", "open"):
                self.assertEqual(self.request(path, {"status":status}, method="PATCH")["status"], status)
            self.assertTrue(self.export(first))
            self.assertTrue(self.export(second, layout="technical", scope="threat_events"))
            ids = [first, second]
            self.assertCountEqual(self.request("/analysis/jobs/delete", {"ids":ids})["deleted"], ids)
            for endpoint in ("/analysis/jobs", "/detections", "/reports", "/alerts"):
                self.assertEqual(self.request(endpoint)["total"], 0)
            self.assertFalse(list(rt.storage.reports.iterdir()))

    def test_download_cleanup_and_delete_do_not_race(self):
        with self.backend() as rt:
            data = (",".join(schema_document()["columns"][:-1]) + "\n" + ",".join(["1"] * 154) + "\n").encode()
            key = self.ingest("allowed.csv", data)["id"]
            self.export(key)
            path = next(rt.storage.reports.iterdir())
            rt.storage.pin(path)
            try:
                self.request("/analysis/jobs/delete", {"ids":[key]}, expected=409)
                self.assertTrue(path.is_file())
                self.assertEqual(self.request("/reports")["total"], 1)
                # Simulate FileResponse closing a handle just after the last byte.
                closer = Timer(.05, rt.storage.unpin, args=[path])
                closer.start()
                try:
                    result = self.request("/analysis/jobs/delete", {"ids":[key]})
                    self.assertEqual(result["deleted"], [key])
                finally:
                    closer.join()
            finally:
                if rt.storage.stats()["active_downloads"]:
                    rt.storage.unpin(path)
            self.assertFalse(path.exists())

    def test_mode_isolation(self):
        with self.backend():
            def run(content, mode, status="complete"):
                suffix = "pcapng" if content.startswith(b"\x0a\x0d\x0d\x0a") else "pcap"
                path = f"/analyze/pcap?filename=test.{suffix}&analysis_mode={mode}"
                key = self.request(path, content, expected=202)["id"]
                return self.wait_job(key, status)
            self.assertEqual(run(ethernet(), "wireless", "failed")["status"], "failed")
            radio = run(wifi(), "wireless")
            self.assertEqual(radio["analysis_mode"], "wireless")
            self.assertEqual(radio["network"]["network_packets"], 0)
            self.assertEqual(radio["network"]["flows"], 0)
            self.assertEqual(run(mixed(), "network")["wireless_samples"], 0)

    def test_replay_filters_incident_and_deletion(self):
        with self.backend(stream_batch_rows=2) as rt:
            cfg = self.request("/network/config")
            cfg.update(local_networks=["192.0.2.0/24"], trusted_dns=["192.0.2.53"])
            cfg["thresholds"]["dns_flood"] = 1
            self.request("/network/config", cfg, method="PUT")
            self.request("/network/config", dict(cfg, gateways=["broken"]), method="PUT", expected=422)
            self.assertEqual(self.request("/network/config"), cfg)
            source = self.request("/replay/sources?filename=test.pcapng", mixed(), expected=201)
            result = self.request("/replay/start", dict(source_id=source["id"], speed=16), expected=202)
            key = result["session_id"]
            summary = self.wait_job(key)
            self.assertEqual(summary["analysis_mode"], "hybrid")
            self.assertEqual(summary["samples"], 8)
            self.assertEqual(summary["wireless_samples"], 1)
            root = f"/jobs/{key}/network"
            snapshot = self.request(root)
            self.assertEqual(snapshot["summary"]["dns"]["matched"], 1)
            self.assertEqual(snapshot["summary"]["flows"], 3)
            self.assertEqual(snapshot["summary"]["alerts"]["DNS"], 2)
            self.assertGreaterEqual(snapshot["summary"]["incidents"], 1)
            self.assertEqual(self.request(root+"/events?category=DNS&source=rule")["total"], 1)
            event = self.request(root+"/events?source=statistical")["items"][0]
            self.assertFalse(event["confirmed"])
            self.assertEqual(self.request(root+"/dns?response=true&flow_id=F2")["total"], 1)
            self.assertEqual(self.request(root+"/packets?ip=192.0.2.10&q=example.org")["total"], 2)
            self.assertEqual(self.request(root+"/flows?sort=packets&desc=true&limit=1")["items"][0]["packets"], 3)
            self.assertEqual(self.request(root+"/flows?limit=1&offset=1")["items"][0]["protocol"], "UDP")
            self.request(root+"/flows?sort=arbitrary", expected=422)
            self.request(root+"/other", expected=404)
            self.assertTrue(self.request(root+"/devices")["total"])
            self.assertTrue(self.request(root+"/links")["total"])
            self.request("/analysis/jobs/"+key, {"name":"Phòng thực hành"}, method="PATCH")
            self.assertEqual(self.request("/analysis/jobs?session_list=true")["items"][0]["name"], "Phòng thực hành")
            self.assertIn(b"DNS-01", self.export(key, layout="technical"))
            self.assertTrue(self.export(key))
            self.assertTrue(list(rt.storage.reports.iterdir()))
            # Replay source, vectors, events, reports and both session records are owned copies.
            result = self.request("/analysis/jobs/delete", {"ids":[key]})
            self.assertEqual(result["deleted"], [key])
            self.assertFalse(list(rt.storage.reports.iterdir()))
            self.assertFalse(list(rt.storage.captures.iterdir()))
            with closing(sqlite3.connect(rt.db.path)) as conn, conn:
                for table in ("awid_vectors","wireless_observations","network_records","reports","detections","alerts","analysis_jobs",
                              "analysis_sessions","replay_sources","capture_networks"):
                    self.assertEqual(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0, table)
                self.assertFalse(conn.execute("PRAGMA foreign_key_check").fetchall())

    def test_continuous_live_waits_for_stop_and_outlasts_recording(self):
        ready, release, stopped = Event(), Event(), Event()
        packet = wifi()
        class Pipe(io.BytesIO):
            def read(self, size=-1):
                ready.set()
                release.wait(15)
                data = super().read(size)
                if not data:
                    stopped.wait(45)
                return data

        with self.backend(stream_queue_items=4096, stream_batch_rows=256, stream_max_seconds=1,
                          max_detections_per_job=20, live_no_traffic_seconds=.05) as rt:
            rt.streaming.diagnostics = Mock(spec=["capabilities"])
            rt.streaming.diagnostics.capabilities.return_value = dict(
                name="offline", tools={"dumpcap":"fixture-only"}, current_mode="monitor", blockers=[])
            pipe = Pipe(packet[:24] + packet[24:] * 2001)
            popen = Mock(return_value=SimpleNamespace(stdout=pipe, stderr=io.BytesIO(),
                terminate=stopped.set, poll=lambda: 0 if stopped.is_set() else None, wait=lambda **kw: 0))
            rt.streaming.pump_factory = lambda *a, **kw: DumpcapPump(*a, popen=popen, **kw)
            acquire = rt.storage.acquire
            def small_archive(name, *args, **kwargs):
                if name == "pending.pcap":
                    kwargs["reserve_bytes"] = len(packet)
                return acquire(name, *args, **kwargs)
            rt.storage.acquire = small_archive
            try:
                cfg = dict(authorized=True, interface_id="c"*24, network_bssid=BSSID,
                           monitor_mode_ack=True, record_capture=True)
                key = self.request("/capture/start", cfg, expected=202)["id"]
                self.assertTrue(ready.wait(10))
                self.assertNotIn("-a", popen.call_args.args[0])
                time.sleep(1.1)
                self.assertTrue(self.request("/capture/status")["active"])
                release.set()
                deadline = time.monotonic() + 35
                while time.monotonic() < deadline:
                    state = self.request("/capture/status")
                    if not state["active"] or state["processed_samples"] >= 2001:
                        break
                    time.sleep(.1)
                self.assertTrue(state["active"], state.get("error"))
                self.assertEqual(state["processed_samples"], 2001)
                self.assertIn("PCAP", state["recording_note"])
                self.request("/capture/stop", {"session_id": key}, expected=202)
                summary = self.wait_job(key)
                self.assertEqual(summary["stop_reason"], "user_stop")
                self.assertEqual(summary["recorded_packets"], 1)
                self.assertEqual(summary["samples"], 2001)
                self.assertTrue(summary["recording_full"])
                self.assertEqual(summary["retained_vectors"], 20)
                self.assertEqual(len(rt.db.read("analysis_vectors", {"job_id": key, "after": 0, "limit": 100})), 20)
                self.assertTrue(self.export(key))
            finally:
                release.set()
                stopped.set()

    def test_monitor_visibility(self):
        from backend.app.services.streaming import visibility_note
        self.assertNotIn("mã hóa", visibility_note({"wireless": {"protected": 0}}))
        self.assertIn("Chưa đọc được gói IP", visibility_note({}))
        network = {"wireless": {"protected": 3, "already_readable": 1},
                   "source_ips": 2, "layers": {"UDP": 4, "DNS": 2}}
        self.assertIn("2 khung dữ liệu được mã hóa", visibility_note(network))
        self.assertIn("DNS 2", visibility_note(network))
        network["wireless"]["already_readable"] = 3
        self.assertNotIn("mã hóa", visibility_note(network))

    def test_managed_and_raw_live_from_memory_pipe(self):
        # Exercise the real Dumpcap PCAP reader, queue, chunks, recording and DB.
        # Only Popen and OS capability detection are replaced. Nothing is sent.
        with self.backend(stream_batch_rows=2) as rt:
            rt.streaming.diagnostics = Mock(spec=["capabilities"])
            cfg = dict(authorized=True, interface_id="c"*24, duration_seconds=30,
                       network_bssid=None, monitor_mode=False, record_capture=True, analysis_mode="network")
            self.request("/capture/start", dict(cfg, authorized=False), expected=422)
            self.request("/capture/start", dict(cfg, monitor_mode=True), expected=422)
            for capture, raw in ((ethernet(), False), (wifi(), True)):
                calls = []
                def popen(args, **options):
                    calls.append(args)
                    return SimpleNamespace(stdout=io.BytesIO(capture), stderr=io.BytesIO(),
                                           wait=lambda **kw: 0, poll=lambda: 0)
                rt.streaming.pump_factory = lambda *a, **kw: DumpcapPump(*a, popen=popen, **kw)
                rt.streaming.diagnostics.capabilities.return_value = dict(
                    name="offline", tools={"dumpcap":"fixture-only"}, current_mode="monitor" if raw else "managed",
                    blockers=[] if raw else [{"code":"monitor_unsupported", "message":"No monitor"}],
                    network_blockers=[])
                options = dict(cfg, network_bssid=BSSID, analysis_mode="auto", monitor_mode_ack=True) if raw else cfg
                if raw:
                    options.update(usb_monitor_only=True, monitor_mode=True)
                with patch("backend.app.core.wifi_connection.linux_radios",
                           return_value={"offline": {"usb": True, "mode": "monitor"}}):
                    key = self.request("/capture/start", options, expected=202)["id"]
                    summary = self.wait_job(key)
                self.assertIn("recording_id", summary)
                self.assertEqual(summary["capture_evidence"]["queue"]["dropped_packets"], 0)
                self.assertEqual(summary["analysis_mode"], "wireless" if raw else "network")
                self.assertEqual("-f" in calls[0], raw)
                self.assertNotIn("-I", calls[0])
                if raw:
                    self.assertTrue(self.export(key))
                else:
                    self.assertIn("-p", calls[0])
                    self.assertEqual(summary["network"]["dns"]["matched"], 1)
                    page = self.request(f"/jobs/{key}/network/packets")
                    self.assertEqual([p["number"] for p in page["items"]], list(range(1,8)))
                deadline = time.monotonic() + 10
                while self.request("/capture/status")["active"]:
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(.02)

            jobs = self.request("/analysis/jobs")["items"]
            self.assertEqual(len(jobs), 2)
            self.assertEqual({row["mode"] for row in jobs}, {"live"})
            self.assertEqual(len(self.request("/replay/sources")["items"]), 2)

    def test_rejection_recovery_and_restart_explanation(self):
        with self.backend() as rt:
            self.request("/analyze/pcap?filename=../bad.pcap", ethernet(), expected=422)
            self.ingest("bad.pcap", b"broken", expected="failed")
            self.ingest("bad.pcapng", mixed()[:-1], expected="failed")
            self.ingest("secrets.pcapng", mixed()+_block(10, bytes(8)), expected="failed")
            key = self.ingest("wifi.pcap", wifi())["id"]
            row = self.request("/detections?job_id="+key)["items"][0]
            path = rt.db.path
            self.assertIsNotNone(self.request(f"/detections/{row['id']}/explanation")["explanation"])
        # Simulate v4 history without new network tables, plus an interrupted analysis.
        with closing(sqlite3.connect(path)) as conn, conn:
            conn.execute("PRAGMA user_version=4")
            conn.execute("DROP TABLE network_config")
            conn.execute("DROP TABLE network_records")
        with self.backend() as rt:
            self.assertEqual(self.request("/analysis/jobs/"+key)["status"], "complete")
            detail = self.request(f"/detections/{row['id']}/explanation")
            self.assertIsNotNone(detail["explanation"])
            self.assertEqual(detail["frame"]["wlan.ssid"], "Sentinel-Test")
            self.assertEqual(self.request(f"/analysis/jobs/{key}/wireless")["observed"], 1)
            self.assertIn(b"Management", self.export(key, layout="technical"))
            with closing(sqlite3.connect(path)) as conn, conn:
                self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 5)
                conn.execute("UPDATE analysis_jobs SET status='running' WHERE id=?", (key,))
        with self.backend() as rt:
            self.assertEqual(self.request("/analysis/jobs/"+key)["status"], "failed")
            self.assertEqual(self.vectors(rt,key).size, 0)

    def test_cancel_replay_clears_provisional_rows(self):
        with self.backend(stream_batch_rows=1):
            data = bytearray(ethernet())
            struct.pack_into("<I",data,24+16+60,1700000050)
            source = self.request("/replay/sources?filename=cancel.pcap", bytes(data), expected=201)
            key = self.request("/replay/start", dict(source_id=source["id"]), expected=202)["id"]
            deadline = time.monotonic() + 25
            url = f"/jobs/{key}/network/packets"
            while not self.request(url)["items"]:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(.05)
            self.request("/replay/stop", {"session_id":key}, expected=202)
            self.wait_job(key, "cancelled")
            self.assertEqual(self.request(url)["total"], 0)

    @unittest.skipUnless(sys.platform == "linux", "Linux memfd required")
    def test_scoped_key_is_one_use_and_not_persisted(self):
        with self.backend() as rt:
            secret = secrets.token_bytes(16)
            content = encrypted_fixture(secret, layered=True)
            body = dict(authorized=True, bssid=BSSID, device=DEVICE, key_type="tk", key=secret.hex())
            self.request("/network/keys", dict(body, authorized=False), expected=403)
            wrong = self.request("/network/keys", dict(body, key_type="password"), expected=422)
            self.assertNotIn(secret.hex(), json.dumps(wrong))
            token = self.request("/network/keys", body)["token"]
            headers = {"X-Session-Token":token}
            path = "/analyze/pcap?filename=ccmp.pcap"
            key = self.request(path, content, expected=202, headers=headers)["id"]
            summary = self.wait_job(key)
            self.assertEqual(summary["network"]["wireless"]["decrypted"], 2)
            self.assertEqual(summary["network"]["dns"]["queries"], 1)
            self.request(path, content, expected=409, headers=headers)
            preview = "/analysis/preview/" + secrets.token_hex(16)
            checked = self.request(preview + "?filename=ccmp.pcap", content)
            self.assertTrue(checked["can_start"])
            self.assertNotIn(secret.hex(), json.dumps(checked))
            second = self.request("/network/keys", body)["token"]
            rechecked = self.request(preview + "/start", b"", expected=202, headers={"X-Session-Token":second})
            same = self.wait_job(rechecked["id"])
            self.assertEqual(same["network"]["wireless"]["decrypted"], 2)
            self.assertEqual(self.detections(key), self.detections(rechecked["id"]))
            self.assertNotIn(second.encode(), rt.db.path.read_bytes())
            report = self.export(key, layout="technical")
            for value in (token, secret.hex()):
                self.assertFalse(value.encode() in report)
                self.assertFalse(value.encode() in rt.db.path.read_bytes())
                self.assertFalse(value in json.dumps(summary))


class CorrelationTest(unittest.TestCase):
    def test_evidence_never_blends_scores_or_crosses_interfaces(self):
        e = dict(event_id="1",title="Wi-Fi",timestamp=10,source="wifi_ai",severity="low",
                 interface="a",src_mac=DEVICE,vlan="2",confidence=.86)
        f = dict(e,event_id="2",title="DNS",timestamp=12,source="rule",confidence="medium")
        self.assertFalse(correlate([e,dict(f,interface="b")]))
        self.assertFalse(correlate([e,dict(f,vlan="3")]))
        self.assertFalse(correlate([e,dict(f,timestamp=41)]))
        incident = correlate([e,f])[0]
        self.assertFalse(incident["confirmed"])
        self.assertNotIn("confidence",incident)
        self.assertEqual(incident["event_ids"],["1","2"])
