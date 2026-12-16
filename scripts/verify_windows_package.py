"""Exercise a trusted, locally built Windows ZIP in an isolated extraction. No live capture."""
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from zipfile import ZipFile

import psutil

from package_windows import APP, ROOT, ZIP, DEMO, MODELS, digest

sys.path.insert(0, str(ROOT))
from desktop.api import LocalClient


def windows(pid):
    result = {}
    user = ctypes.windll.user32

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def collect(hwnd, _):
        owner = wintypes.DWORD()
        user.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid:
            title = ctypes.create_unicode_buffer(256)
            user.GetWindowTextW(hwnd, title, 256)
            if title.value:
                result[title.value] = hwnd
        return True

    user.EnumWindows(collect, 0)
    return result


def health(proc, monitor):
    deadline = time.monotonic() + 100
    while proc.poll() is None and time.monotonic() < deadline:
        for conn in monitor.net_connections(kind="tcp"):
            if conn.status != "LISTEN":
                continue
            assert conn.laddr.ip == "127.0.0.1"
            client = LocalClient(conn.laddr.port)
            try:
                data = client.get("/api/health")
            except (OSError, TimeoutError):
                continue
            if data.get("model_loaded") and data.get("status") == "ok" and APP in windows(proc.pid):
                return client
        time.sleep(.5)
    raise RuntimeError(f"Desktop startup failed, exit={proc.poll()}, windows={list(windows(proc.pid))}")


def analyze(client, path):
    kind = "csv" if path.suffix == ".csv" else "pcap"
    options = {"filename": path.name}
    if kind == "csv":
        options["csv_layout"] = "awid"
    job = client.request("POST", "/api/analyze/" + kind, params=options, upload=path, max_upload=33554432)
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        record = client.get("/api/analysis/jobs/" + job["id"])
        if record["status"] not in ("queued", "running"):
            assert record["status"] == "complete", str(record)[:1500]
            return record
        time.sleep(.2)
    raise TimeoutError("Offline analysis timed out")


def run(archive, test_pcap):
    from backend.app.core.inference import InferenceEngine
    from backend.app.core.csv_analysis import iter_csv_chunks
    from backend.app.core.analysis_types import AnalysisConfig

    assert digest(archive) == archive.with_suffix(".zip.sha256").read_text().split()[0]
    dest = Path(tempfile.mkdtemp(prefix="Thử bản ZIP ", dir=ROOT / "work/wids-audit"))
    print(dest, flush=True)
    with ZipFile(archive) as package:
        assert all(n.startswith(APP + "/") and ".." not in Path(n).parts for n in package.namelist())
        package.extractall(dest)
    app = dest / APP
    content = app / "_internal"
    for item in [*MODELS, DEMO]:
        assert digest(content / item) == digest(ROOT / item)
    assert not (content / "runtime").exists()
    engine = InferenceEngine().load()
    expected = {}
    for chunk in iter_csv_chunks(ROOT / DEMO, engine.schema, AnalysisConfig()):
        expected.update(zip(chunk.source_rows, engine.predict_raw(chunk.frame).predictions, strict=True))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "QT_", "VIRTUAL_ENV", "PYSIDE"))}
    system_root = os.environ["SystemRoot"]
    env["PATH"] = os.pathsep.join([system_root + r"\System32", system_root])
    env["TMP"] = env["TEMP"] = env["TMPDIR"] = str(dest)
    start = time.monotonic()
    proc = subprocess.Popen([str(app / (APP + ".exe"))], cwd=dest, env=env)
    monitor = psutil.Process(proc.pid)
    result = {}
    try:
        client = health(proc, monitor)
        result["ready_seconds"] = round(time.monotonic() - start, 3)
        print("Desktop and API ready", result, flush=True)
        assert not client.get("/api/analysis/jobs")["items"]
        insights = client.get("/api/model/insights")
        assert len(insights["features"]) == 75 and all(v["available"] for v in insights["visuals"])
        job = analyze(client, content / DEMO)
        rows = client.get("/api/detections", job_id=job["id"], limit=150)["items"]
        assert {r["source_row"] for r in rows} == expected.keys() and len(rows) == len(expected)
        for row in rows:
            prediction = expected[row["source_row"]]
            assert row["predicted_label"] == prediction.predicted_label
            assert row["class_probabilities"] == prediction.class_probabilities
        result["identical_predictions"] = len(rows)
        result["score_values"] = sum(len(r["class_probabilities"]) for r in rows)
        explanation = client.get(f"/api/detections/{rows[0]['id']}/explanation")["explanation"]
        assert len(explanation["features"]) == 75 and len(explanation["classes"]) == 4
        result["xai_max_error"] = max(abs(v["base"] + sum(v["contributions"]) - v["raw"])
                                      for v in explanation["classes"].values())
        assert result["xai_max_error"] < 1e-7
        for fmt, scope in [("csv", "retained_detections"), ("pdf", "threat_events")]:
            report = client.request("POST", "/api/reports", {"job_id": job["id"], "scope": scope, "format": fmt})
            target = dest / ("export." + fmt)
            client.download(report["id"], target)
            assert ("Dự đoán AI" in target.read_text(encoding="utf-8-sig") if fmt == "csv" else target.read_bytes().startswith(b"%PDF"))
            result[fmt + "_bytes"] = target.stat().st_size
        if test_pcap:
            capture = analyze(client, ROOT / "work/offline-samples/Network_Join_Nokia_Mobile.pcap")
            result["offline_pcap_rows"] = capture["summary"]["samples"]
            assert result["offline_pcap_rows"] > 0
        time.sleep(6)
        result["peak_working_set"] = monitor.memory_info().peak_wset
        cpu = monitor.cpu_times()
        result["cpu_seconds"] = round(cpu.user + cpu.system, 3)
    finally:
        handle = windows(proc.pid).get(APP)
        if handle:
            ctypes.windll.user32.PostMessageW(handle, 0x0010, 0, 0)
        try:
            proc.wait(timeout=25)
        except subprocess.TimeoutExpired:
            proc.terminate()
            proc.wait(timeout=10)
            raise
    assert proc.returncode == 0
    result["exit"] = proc.returncode
    result["zip_sha256"] = digest(archive)
    print(json.dumps(result, indent=2))
    (dest / "smoke.json").write_text(json.dumps(result, indent=2), encoding="utf-8")


if __name__ == "__main__":
    run(ROOT / "dist/Windows-x64" / ZIP, "--pcap" in sys.argv)
