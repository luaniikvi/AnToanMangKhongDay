"""Offline UI regression with isolated local services, TShark and the saved AWID model.

No capture interface, keys, Internet service or user profile are needed. Chromium
uses its normal sandbox. Only the native save path chooser is substituted.
"""
import csv
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.request import urlopen

from desktop.api import LocalClient
from desktop.runtime import LocalRuntime
from tests.network_fixtures import ethernet, radiotap
from backend.app.config import MODEL_FEATURE_COUNT

ROOT = Path(__file__).resolve().parents[1]
CHROME = shutil.which("chromium") or shutil.which("chromium-browser")
TSHARK = os.environ.get("WIFI_SENTINEL_TSHARK") or shutil.which("tshark")


def wait(condition, pump=None):
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if pump:
            pump()
        value = condition()
        if value:
            return value
        time.sleep(0.08)
    raise TimeoutError(f"UI condition timed out at line {condition.__code__.co_firstlineno}")


class Chromium:
    """Drive the local test tab using Chromium's own DevTools protocol."""

    def __init__(self, folder, cleanup):
        from websockets.sync.client import connect

        env = dict(os.environ, TMPDIR=str(folder), XDG_CONFIG_HOME=str(folder / "config"),
                   XDG_CACHE_HOME=str(folder / "cache"))
        profile = folder / "profile"
        process = subprocess.Popen([
            CHROME, "--headless", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
            "--disable-sync", "--disable-background-networking", "--disable-component-update",
            "--disable-extensions", "--disable-breakpad", "--remote-debugging-port=0",
            f"--user-data-dir={profile}", "about:blank",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)

        def close():
            process.terminate()
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(5)

        cleanup(close)

        def debug_port():
            if process.poll() is not None:
                raise RuntimeError("Chromium exited before creating its temporary test profile")
            address = profile / "DevToolsActivePort"
            if address.is_file():
                return int(address.read_text().splitlines()[0])

        port = wait(debug_port)
        with urlopen(f"http://127.0.0.1:{port}/json/list", timeout=5) as response:
            tab = next(page for page in json.load(response) if page["type"] == "page")
        self.ws = connect(tab["webSocketDebuggerUrl"], proxy=None)
        cleanup(self.ws.close)
        self.sequence = 0
        self.rpc("Runtime.enable")
        self.rpc("Browser.setDownloadBehavior", behavior="allow", downloadPath=str(folder))

    def rpc(self, method, **params):
        self.sequence += 1
        self.ws.send(json.dumps(dict(id=self.sequence, method=method, params=params)))
        while True:
            response = json.loads(self.ws.recv(timeout=15))
            if response.get("method") == "Runtime.exceptionThrown" or "error" in response:
                raise AssertionError(response)
            if response.get("id") == self.sequence:
                return response["result"]

    def js(self, expression):
        data = self.rpc("Runtime.evaluate", expression=expression, returnByValue=True)
        if "exceptionDetails" in data:
            raise AssertionError(data["exceptionDetails"])
        return data["result"].get("value")

    def select_files(self, *paths):
        wait(lambda: self.js("!!document.querySelector('#analysis-file')"))
        doc = self.rpc("DOM.getDocument")
        control = self.rpc("DOM.querySelector", nodeId=doc["root"]["nodeId"], selector="#analysis-file")
        self.rpc("DOM.setFileInputFiles", nodeId=control["nodeId"], files=list(map(str, paths)))

    def drop(self, name, text):
        self.js(f"""(() => {{
          const data = new DataTransfer();
          data.items.add(new File([{json.dumps(text)}], {json.dumps(name)}));
          document.querySelector('#file-dropzone').dispatchEvent(new DragEvent('drop',
            {{dataTransfer:data,cancelable:true,bubbles:true}}));
        }})()""")

    def upload(self, *paths):
        self.select_files(*paths)
        wait(lambda: self.js("document.querySelector('.upload-actions .primary')?.disabled===false"))
        self.js("document.querySelector('.upload-actions .primary').click()")


@unittest.skipUnless(TSHARK, "TShark required for offline capture import")
class RoundTrip(unittest.TestCase):
    def setUp(self):
        (ROOT / "work").mkdir(exist_ok=True)
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory(dir=ROOT / "work")))
        self.host = LocalRuntime(self.folder / "runtime", tshark=Path(TSHARK))
        self.addCleanup(self.host.close)
        self.wifi = self.folder / "authorized.pcap"
        self.lan = self.folder / "lan.pcap"
        self.wifi.write_bytes(radiotap())
        self.lan.write_bytes(ethernet())
        self.pump = None

    def finished(self, count):
        def check():
            jobs = self.api.get("/api/analysis/jobs", session_list=True)["items"]
            self.assertFalse([j["filename"] for j in jobs if j["status"] in ("failed", "cancelled")])
            if len(jobs) == count and all(j["status"] == "complete" for j in jobs):
                return jobs
        return wait(check, self.pump)

    def verify(self, file):
        with file.open(encoding="utf-8-sig", newline="") as handle:
            self.assertEqual([len(row) for row in csv.reader(handle)], [MODEL_FEATURE_COUNT, MODEL_FEATURE_COUNT])
        jobs = self.finished(3)
        result = next(item for item in jobs if item["filename"] == file.name)
        self.assertEqual(result["samples"], 1)
        original = next(item for item in jobs if item["filename"] == self.wifi.name)
        def predictions(job):
            rows = self.api.get("/api/detections", job_id=job["id"])["items"]
            return [(row["predicted_label"], row["prediction_score"], row["status"]) for row in rows]
        self.assertEqual(predictions(result), predictions(original))

    def open_browser(self):
        self.host.start()
        wait(lambda: self.host.ready or self.host.error)
        self.assertFalse(self.host.error)
        self.api = LocalClient(self.host.port)
        browser = Chromium(self.folder, self.addCleanup)
        browser.rpc("Page.navigate", url=f"http://127.0.0.1:{self.host.port}/#/analysis")
        return browser

    @unittest.skipUnless(CHROME and getattr(os, "geteuid", lambda: 1)() != 0,
                         "Requires sandboxed Chromium and a non-root desktop user")
    def test_browser_preview(self):
        browser = self.open_browser()
        js = browser.js
        wait(lambda: js("!!document.querySelector('#analysis-file')"))
        self.assertEqual(js("document.querySelector('#analysis-file').accept"), ".csv,.pcap,.pcapng")
        self.assertFalse(js("!!document.querySelector('#csv-layout')"))
        submit = "document.querySelector('.upload-actions .primary')"
        preview = "document.querySelector('#file-previews')"
        self.assertTrue(js(submit + ".disabled"))
        self.assertEqual(js(submit + ".innerText"), "Bắt đầu phân tích")
        browser.drop("mau.csv.exe", "invalid")
        # Loading limits and recent sessions can finish after the drop target is mounted.
        wait(lambda: js(preview + ".querySelector('.file-preview') !== null"))
        self.assertIn("Định dạng không được hỗ trợ. Vui lòng chọn file CSV, PCAP hoặc PCAPNG.",
                      js(preview + ".innerText"))
        self.assertTrue(js(submit + ".disabled"))
        browser.drop("summary.csv", "No.,Time,Source,Destination,Protocol,Length,Info\n1,0,a,b,DNS,80,x\n")
        wait(lambda: js(preview + ".innerText.includes('Wireshark')"))
        self.assertTrue(js(submit + ".disabled"))

        names = self.api.get("/api/model/info")["schema"]["names"]
        header = ",".join(["class", *reversed(names), "note"])
        row = ",".join(["normal", "0", *(["?"] * 74), "first"])
        missing = ",".join(["injection", *(["?"] * MODEL_FEATURE_COUNT), "second"])
        data = "\n".join([header, row, missing, ""])
        browser.select_files(self.wifi)
        # Change the selection while TShark may still own the prior capture.
        browser.drop("nguon.CSV", data)
        wait(lambda: js(submit + ".disabled===false"))
        self.assertEqual(js(preview + ".querySelectorAll('.file-preview').length"), 1)
        text = js(preview + ".innerText")
        for expected in ("nguon.CSV", "Tương thích", f"{MODEL_FEATURE_COUNT}/{MODEL_FEATURE_COUNT}", f"1/{MODEL_FEATURE_COUNT}", "Cột bỏ qua"):
            self.assertIn(expected, text)
        self.assertNotIn(self.wifi.name, text)
        self.assertEqual(self.api.get("/api/analysis/jobs")["total"], 0)
        self.assertEqual(self.api.get("/api/detections")["total"], 0)
        self.assertEqual(self.api.get("/api/alerts")["total"], 0)
        self.assertEqual(self.api.get("/api/reports")["total"], 0)
        self.assertEqual(self.api.get("/api/dashboard/stats")["completed_sessions"], 0)
        js(preview + ".querySelector('button').click()")
        self.assertEqual(js("document.querySelectorAll('.feature-preview tbody tr').length"), MODEL_FEATURE_COUNT)
        self.assertEqual(js("[...document.querySelectorAll('.feature-preview tbody tr')].map(tr=>tr.cells[0].innerText)"),
                         names)
        for width in (390, 1024):
            browser.rpc("Emulation.setDeviceMetricsOverride", width=width, height=768, deviceScaleFactor=1, mobile=False)
            self.assertTrue(js("document.querySelector('#app-dialog').getBoundingClientRect().right<=innerWidth"))
            self.assertTrue(js("document.querySelector('.dialog-footer .button').getBoundingClientRect().bottom<=innerHeight"))
        js("document.querySelector('.dialog-footer .button').click()")
        js("document.querySelector('#theme-toggle').click()")
        js("document.querySelector('.upload-actions .actions button').click()")
        self.assertTrue(js(submit + ".disabled"))
        uploads = self.folder / "runtime" / "uploads"
        wait(lambda: not list(uploads.glob("*")))
        self.assertEqual(self.api.get("/api/analysis/jobs")["total"], 0)

        # A successful preview cannot authorize a subsequently modified local file.
        edited = self.folder / "edited.csv"
        edited.write_text(data, encoding="utf-8")
        browser.select_files(edited)
        wait(lambda: js(submit + ".disabled===false"))
        edited.write_text(data + row + "\n", encoding="utf-8")
        js(submit + ".click()")
        wait(lambda: js("document.body.innerText.includes('đã thay đổi')"))
        self.assertEqual(self.api.get("/api/analysis/jobs")["total"], 0)
        browser.drop("nguon.CSV", data)
        wait(lambda: js(submit + ".disabled===false"))
        js(submit + ".click()")
        self.finished(1)
        wait(lambda: js("!!document.querySelector('#file-evaluation')"))
        text = js("document.querySelector('#file-evaluation').innerText")
        for field in ("1 / 2", "Accuracy", "Macro F1", "Weighted F1", "Precision", "Recall",
                      "F1-score", "Confusion Matrix", "(FP)", "(FN)"):
            self.assertIn(field, text)
        self.assertEqual(js("document.querySelectorAll('#file-evaluation tbody tr').length"), 8)
        self.assertEqual(js("document.querySelectorAll('.class-distribution>div').length"), 4)
        self.assertIn(f"0/{MODEL_FEATURE_COUNT}", js("document.querySelector('.analysis-results').innerText"))
        self.assertIn(f"1/{MODEL_FEATURE_COUNT}", js("document.querySelector('.analysis-results').innerText"))
        js("location.hash='#/analysis'")
        wait(lambda: js("!!document.querySelector('#analysis-file')"))
        browser.drop("missing.csv", header + "\n" + missing + "\n")
        wait(lambda: js(submit + ".disabled===false"))
        js(submit + ".click()")
        self.finished(2)
        wait(lambda: js("!!document.querySelector('.analysis-results .evaluation-empty')"))
        self.assertFalse(js("!!document.querySelector('#file-evaluation')"))
        self.assertIn("thiếu dữ liệu", js("document.querySelector('.evaluation-empty').innerText"))

    @unittest.skipUnless(CHROME and getattr(os, "geteuid", lambda: 1)() != 0,
                         "Requires sandboxed Chromium and a non-root desktop user")
    def test_browser_cancel(self):
        browser = self.open_browser()
        js = browser.js
        names = self.api.get("/api/model/info")["schema"]["names"]
        large = self.folder / "large.CSV"
        with large.open("wb") as handle:
            handle.write((",".join(names) + "\n").encode())
            block = (b"0," + b"?," * 73 + b"?\n") * 1024
            for _ in range(224):
                handle.write(block)
        self.assertGreater(large.stat().st_size, 32 * 1024 * 1024)
        uploads = self.folder / "runtime" / "uploads"
        wait(lambda: js("!!document.querySelector('.analysis-input>.subtext')?.innerText"))
        browser.rpc("Network.enable")
        browser.rpc("Network.emulateNetworkConditions", offline=False, latency=0,
                    downloadThroughput=-1, uploadThroughput=1024 * 1024)
        browser.select_files(large)
        wait(lambda: any(path.stat().st_size > 0 for path in uploads.iterdir()))
        js("document.querySelector('.analysis-review .progress-block button').click()")
        browser.rpc("Network.emulateNetworkConditions", offline=False, latency=0,
                    downloadThroughput=-1, uploadThroughput=-1)
        wait(lambda: not list(uploads.iterdir()))
        self.assertEqual(self.api.get("/api/analysis/jobs")["total"], 0)
        self.assertTrue(js("document.querySelector('.upload-actions .primary').disabled"))
        browser.select_files(large)
        wait(lambda: js("!document.querySelector('.upload-actions .primary').disabled"))
        self.assertIn("Chưa xác định", js("document.querySelector('.preview-facts').innerText"))
        js("document.querySelector('.upload-actions .primary').click()")
        wait(lambda: js("!!document.querySelector('.analysis-results') && !!document.querySelector('.actions .danger')"))
        js("document.querySelector('.actions .danger').click()")
        wait(lambda: self.api.get("/api/analysis/jobs")["items"][0]["status"] == "cancelled")
        wait(lambda: not list(uploads.iterdir()))
        self.assertEqual(self.api.get("/api/detections")["total"], 0)
        self.assertFalse(js("!!document.querySelector('.class-distribution')"))
        js("location.hash='#/analysis'")
        browser.select_files(self.lan)
        wait(lambda: js("!document.querySelector('.upload-actions .primary').disabled"))
        self.assertIn(self.lan.name, js("document.querySelector('#file-previews').innerText"))
        captures = self.folder / "runtime" / "captures"
        self.assertEqual(len(list(captures.iterdir())), 1)
        js("location.hash='#/dashboard'")
        wait(lambda: not list(captures.iterdir()))

    @unittest.skipUnless(CHROME and getattr(os, "geteuid", lambda: 1)() != 0,
                         "Requires sandboxed Chromium and a non-root desktop user")
    def test_browser(self):
        browser = self.open_browser()
        browser.upload(self.lan, self.wifi)
        jobs = self.finished(2)
        source = next(item["id"] for item in jobs if item["analysis_mode"] == "wireless")
        browser.js("location.hash='#/network'")
        wait(lambda: browser.js("document.body.innerText.includes('192.0.2.10')"))
        browser.js("document.querySelector('#theme-toggle').click()")
        browser.js("location.hash='#/reports'")
        wait(lambda: browser.js("location.hash==='#/reports' && !!document.querySelector('#reports-format')"))
        browser.js("document.querySelector('.page-header .primary').click()")
        wait(lambda: browser.js("document.querySelector('#report-job')?.options.length===3"))
        browser.js(f"""for (const [id,value] of [['report-job',{json.dumps(source)}],['report-format','analysis']]) {{
          const field=document.getElementById(id);
          field.value=value;
          field.dispatchEvent(new Event('change'));
        }}""")
        wait(lambda: browser.js("document.querySelector('.dialog-footer .primary')?.disabled===false"))
        browser.js("document.querySelector('.dialog-footer .primary').click()")
        wait(lambda: browser.js("!!document.querySelector('a[download]')"))
        browser.js("document.querySelector('a[download]').click()")
        file = wait(lambda: next(self.folder.glob("*.csv"), None))
        browser.js("location.hash='#/analysis'")
        browser.upload(file)
        self.verify(file)
        wait(lambda: browser.js("!!document.querySelector('.analysis-results .evaluation-empty')"))
        self.assertFalse(browser.js("!!document.querySelector('#file-evaluation')"))
        routes = browser.js("[...document.querySelectorAll('a[data-route]')].map(n=>n.dataset.route)")
        self.assertEqual(len(set(routes)), 9)
        for width in (1024, 390):
            browser.rpc("Emulation.setDeviceMetricsOverride", width=width, height=768, deviceScaleFactor=1, mobile=False)
            browser.js("document.querySelector('#theme-toggle').click()")
            for route in routes:
                browser.js("location.hash='#/" + route + "'")
                wait(lambda: browser.js(f"document.body.dataset.route==='{route}' && !!document.querySelector('#view .page-header')"))
                time.sleep(.18)
                self.assertFalse(browser.js("document.querySelector('#view > .page-notice:not([hidden])')?.innerText"),
                                 (width, route))
                self.assertTrue(browser.js("document.querySelector('#view .page-header').getBoundingClientRect().right <= innerWidth + 1"),
                                (width, route))
                self.assertEqual(browser.js("document.querySelector('a[data-route][aria-current=page]')?.dataset.route"), route)

    def test_qt(self):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        from desktop.qt_app import SentinelWindow

        qt = QApplication.instance() or QApplication([])
        self.pump = qt.processEvents
        window = SentinelWindow(self.host)
        window.show()

        def close():
            window.health = {}
            window.close()
            wait(lambda: window.closed, self.pump)

        self.addCleanup(close)
        wait(lambda: window.ready or self.host.error, self.pump)
        self.assertFalse(self.host.error)
        self.api = window.api
        window.navigate("analysis")
        analysis = window.pages["analysis"]
        rejected = self.folder / "summary.CSV"
        rejected.write_text("No.,Time,Source,Destination,Protocol,Length,Info\n1,1,a,b,IP,10,x\n", encoding="utf-8")
        analysis.set_file(rejected)
        wait(lambda: analysis.transfer is None, self.pump)
        self.assertFalse(analysis.start_button.isEnabled())
        self.assertIn("Wireshark", analysis.preview_summary.text() + analysis.preview_notes.toPlainText())
        analysis.set_file(self.wifi)
        wait(lambda: analysis.start_button.isEnabled(), self.pump)
        for width in (1024, 1360):
            window.resize(width, 768)
            window.toggle_theme()
            for _ in range(4):
                self.pump()
            self.assertEqual(analysis.horizontalScrollBar().maximum(), 0)
            self.assertGreaterEqual(analysis.start_button.width(), analysis.start_button.minimumSizeHint().width())
            self.assertGreaterEqual(analysis.drop.caption.height(),
                                    analysis.drop.caption.heightForWidth(analysis.drop.caption.width()))
        analysis.cancel_button.click()
        wait(lambda: not list(self.host.runtime_dir.rglob("*.part")), self.pump)
        self.assertFalse(analysis.start_button.isEnabled())
        analysis.set_files([self.lan, self.wifi])
        wait(lambda: analysis.start_button.isEnabled(), self.pump)
        self.assertEqual(self.api.get("/api/analysis/jobs")["total"], 0)
        self.assertEqual(len(analysis.previews), 2)
        self.assertEqual(len(analysis.previews[1]["features"]), MODEL_FEATURE_COUNT)
        analysis.start_button.click()
        jobs = self.finished(2)
        keys = {j["analysis_mode"]:j["id"] for j in jobs}
        net = window.pages["network"]
        net.open_session(keys["network"], "dns")
        wait(lambda: len(net.grid.model.rows) == 2, self.pump)
        window.toggle_theme()
        net.response.setCurrentIndex(2)
        net.apply()
        wait(lambda: len(net.grid.model.rows) == 1, self.pump)
        self.assertEqual(net.grid.model.rows[0]["domain"], "example.org")
        window.navigate("reports")
        reports = window.pages["reports"]
        reports.select_job(keys["wireless"])
        wait(lambda: reports.job.currentData() == keys["wireless"], self.pump)
        reports.format.setCurrentIndex(reports.format.findData("analysis"))
        reports.create_button.click()
        wait(lambda: reports.report_rows and reports.report_rows[0]["status"] == "ready", self.pump)
        file = self.folder / "features.csv"
        reports.table.table.selectRow(0)
        with patch("desktop.qt_pages.save_file", return_value=str(file)):
            reports.download_button.click()
            wait(file.is_file, self.pump)
        window.navigate("analysis")
        wait(lambda: analysis.job and analysis.job["status"] == "complete", self.pump)
        analysis.set_files([file])
        wait(lambda: analysis.start_button.isEnabled(), self.pump)
        self.assertEqual(self.api.get("/api/analysis/jobs")["total"], 2)
        self.assertEqual(analysis.previews[0]["mapped_count"], MODEL_FEATURE_COUNT)
        self.assertFalse(analysis.previews[0]["has_labels"])
        analysis.start_button.click()
        self.verify(file)
        self.assertEqual(len(window.pages), 9)
        for width in (1024, 1360):
            window.resize(width, 768)
            window.toggle_theme()
            for name, page in window.pages.items():
                window.navigate(name)
                for _ in range(4):
                    self.pump()
                    time.sleep(.025)
                self.assertIs(window.stack.currentWidget(), page)
                self.assertTrue(window.nav[name].isChecked())
                self.assertLessEqual(page.width(), window.width())
        self.assertFalse(window.error_log, window.error_log)
