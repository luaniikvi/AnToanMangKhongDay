"""Phase 3 software contracts. Constructed inputs are NOT independent traffic.

Tests that seed review evidence explicitly use contract records, never attack
ground truth or production alerts. File/inference integration uses real artifacts.
"""

from dataclasses import replace
import asyncio
from datetime import datetime, timezone
import csv
import io
import json
from pathlib import Path
import threading
import time
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
import httpx2
from starlette.websockets import WebSocketDisconnect

from backend.app.core.inference import artifact_checksums, get_inference_engine
from backend.app.main import create_app
from backend.app.server_config import ServerConfig
from backend.app.services.errors import ServiceError
from capture_fixtures import pcap_bytes, pcapng_bytes


BASE = "http://127.0.0.1:8000"


def contract_csv(count=5, *, missing=False, labeled=False):
    # Shape/value contract fixture, not observed Wi-Fi traffic or known labels.
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    for index in range(count):
        row = ["?"] * 154 if missing else [str(n % 2) for n in range(154)]
        if labeled: row.append(["normal", "flooding", "impersonation", "injection"][index % 4])
        writer.writerow(row)
    return output.getvalue().encode()


@pytest.fixture
def client(tmp_path):
    app = create_app(ServerConfig(runtime_dir=tmp_path, event_interval=.01))
    with TestClient(app, base_url=BASE) as result:
        yield result
    rt = app.state.runtime
    assert not rt.db._thread.is_alive() and not rt.jobs._thread.is_alive()
    assert not rt.jobs.stats()["admitted_uploads_and_jobs"]


def submit(client, body=None, filename="CONTRACT.csv"):
    response = client.post("/api/analyze/csv", params={"filename": filename}, content=body or contract_csv(),
                           headers={"Content-Type": "text/csv"})
    assert response.status_code == 202, response.text
    return response.json()["id"]


def wait_job(client, key, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = client.get(f"/api/analysis/jobs/{key}")
        assert response.status_code == 200, response.text
        job = response.json()
        if job["status"] in {"complete", "failed", "cancelled"}:
            # Wait for owned upload cleanup/admission release as well.
            if client.app.state.runtime.jobs.stats()["admitted_uploads_and_jobs"] == 0:
                return job
        time.sleep(.02)
    raise AssertionError("Contract job did not finish")


def test_health_model_dashboard_empty_without_fake_live(client):
    before = artifact_checksums()
    health = client.get("/api/health").json()
    assert health["status"] == "ok" and health["mode"] == "offline"
    assert health["database"]["bytes"] < health["database"]["budget_bytes"]
    assert health["jobs"]["analysis_workers"] == 1
    assert health["features"]["automatic_alert_policy"]  # Implemented by Phase 6; empty input still creates nothing.
    info = client.get("/api/model/info").json()
    assert info["schema"]["count"] == 75 and info["runtime_cpu_threads"] == 2
    metrics = client.get("/api/model/metrics").json()
    assert metrics["source"] == "saved_training_metadata" and metrics["current_network_accuracy"] is None
    stats = client.get("/api/dashboard/stats").json()
    assert stats["samples"] == 0 and stats["packet_rate"] is None
    assert client.get("/api/alerts").json()["total"] == 0
    assert client.get("/docs").status_code == 404  # No hidden CDN UI.
    schema = client.get("/openapi.json").json()
    assert "/api/analyze/pcap" in schema["paths"]
    assert artifact_checksums() == before


def test_real_model_upload_history_metrics_sessions_and_restart(tmp_path):
    cfg = ServerConfig(runtime_dir=tmp_path, max_detections_per_job=3)
    app = create_app(cfg)
    before = artifact_checksums()
    with TestClient(app, base_url=BASE) as client:
        key = submit(client, contract_csv(7, labeled=True))
        result = wait_job(client, key)
        assert result["status"] == "complete" and result["summary"]["samples"] == 7
        assert result["retained_rows"] == 3 and result["retention"]["omitted_rows"] == 4
        assert not result["results_provisional"] and "input_path" not in result
        assert result["summary"]["source"] == "CONTRACT.csv"
        assert result["summary"]["metrics"]["labeled_rows"] == 7
        assert not result["summary"]["independent_evaluation_performed"]
        rows = client.get("/api/detections", params={"job_id": key, "limit": 2}).json()
        assert rows["total"] == 3 and len(rows["items"]) == 2
        assert all(row["mode"] == "offline" and not row["results_provisional"] for row in rows["items"])
        last = client.get("/api/history", params={"job_id": key, "offset": 2}).json()
        assert len(last["items"]) == 1
        assert client.get(f"/api/analysis/sessions/{key}").json()["job_id"] == key
        assert client.get("/api/analysis/sessions").json()["total"] == 1
        assert client.get("/api/analysis/jobs", params={"status": "complete"}).json()["total"] == 1
        assert client.get("/api/dashboard/stats").json()["samples"] == 7
        report = client.post("/api/reports", json={"job_id": key}).json()
        assert not report["metadata"]["all_input_results_included"]
        assert report["metadata"]["retained_rows"] == 3 and report["metadata"]["input_samples"] == 7
        assert not list((tmp_path / "uploads").iterdir())
        assert client.get("/api/alerts").json()["total"] == 0  # This contract input does not meet Phase 6 evidence thresholds.
    with TestClient(create_app(cfg), base_url=BASE) as client:
        result = client.get(f"/api/analysis/jobs/{key}").json()
        assert result["status"] == "complete" and result["retained_rows"] == 3
        assert client.get("/api/history").json()["total"] == 3
    assert artifact_checksums() == before


def test_input_information_survives_retention_and_restart(tmp_path):
    """CONTRACT upload: quality totals cover rows omitted from detailed history."""
    cfg = ServerConfig(runtime_dir=tmp_path, max_detections_per_job=1)
    row = ['?'] * 154
    row[7] = '64'  # frame.len, verified by the bundled AWID publisher schema.
    body = contract_csv(1) + (','.join(row) + '\n').encode() * 2
    before = artifact_checksums()
    with TestClient(create_app(cfg), base_url=BASE) as client:
        key = submit(client, body, 'CONTRACT-information.csv')
        result = wait_job(client, key)
        assert result['status'] == 'complete' and result['retained_rows'] == 1
        assert result['summary']['samples'] == 3
        assert result['summary']['input_information']['single_value_samples'] == 2
        assert result['summary']['input_information']['minimum_observed_values'] == 1
    with TestClient(create_app(cfg), base_url=BASE) as client:
        result = client.get(f'/api/analysis/jobs/{key}').json()
        assert result['summary']['input_information']['single_value_samples'] == 2
        assert result['retention']['omitted_rows'] == 2
        from desktop.presentation import present_analysis
        view = present_analysis(result)
        assert any('2 dòng dữ liệu chỉ đọc được một thông tin' in item for item in view.notices)
        assert view.tone == 'warn'
    assert artifact_checksums() == before


@pytest.mark.parametrize("kind", ["pcap", "pcapng"])
def test_actual_tshark_pcap_upload(client, kind):
    from backend.app.core.tshark import find_tshark
    try: find_tshark()
    except Exception as exc: pytest.skip(f"Actual TShark unavailable: {exc}")
    body = pcap_bytes() if kind == "pcap" else pcapng_bytes()
    response = client.post("/api/analyze/pcap", params={"filename": f"CONTRACT.{kind}"}, content=body,
                           headers={"Content-Type": "application/octet-stream"})
    assert response.status_code == 202
    result = wait_job(client, response.json()["id"])
    assert result["status"] == "complete" and result["summary"]["samples"] == 5
    assert result["mode"] == "offline" and result["kind"] == kind
    assert result["summary"]["compatibility"]["tshark"]["version"].startswith("5.0.")
    assert not list(client.app.state.runtime.storage.captures.iterdir())


@pytest.mark.parametrize("kind,body,code", [
    ("csv", b"1,2,3\n", "csv_schema"),
    ("pcap", pcap_bytes([b"\0" * 64], link=1), "wrong_link_type"),
    ("pcap", b"not a capture", "invalid_capture"),
])
def test_analysis_errors_are_failed_jobs_not_normal(client, kind, body, code):
    response = client.post(f"/api/analyze/{kind}", params={"filename": f"CONTRACT.{kind}"}, content=body,
                           headers={"Content-Type": "application/octet-stream"})
    assert response.status_code == 202
    result = wait_job(client, response.json()["id"])
    assert result["status"] == "failed" and result["error"]["code"] == code
    assert result["retained_rows"] == 0
    assert client.get("/api/history").json()["total"] == 0
    assert client.get("/api/dashboard/stats").json()["samples"] == 0


def test_all_missing_rows_and_late_error_rollback(client):
    key = submit(client, contract_csv(missing=True))
    result = wait_job(client, key)
    assert result["summary"]["insufficient_samples"] == 5
    assert all(row["class_id"] is None for row in client.get("/api/history").json()["items"])
    # Force at least one persisted chunk, then a schema error near the end.
    key2 = submit(client, contract_csv(600) + b"1,2,3\n")
    result = wait_job(client, key2)
    assert result["status"] == "failed" and result["summary"]["samples"] >= 512
    assert result["retained_rows"] == 0
    assert client.get("/api/detections", params={"job_id": key2, "include_provisional": True}).json()["total"] == 0


@pytest.mark.parametrize("filename", ["../x.csv", "D:\\x.csv", "x/evil.csv", "x.pkl", "..csv", "x\x00.csv"])
def test_no_path_traversal_or_pickle_upload(client, filename):
    response = client.post("/api/analyze/csv", params={"filename": filename}, content=contract_csv(), headers={"Content-Type": "text/csv"})
    assert response.status_code in (415, 422)
    assert client.app.state.runtime.jobs.stats()["admitted_uploads_and_jobs"] == 0
    assert not list(client.app.state.runtime.storage.uploads.iterdir())


def test_upload_limits_chunked_and_content_types(tmp_path):
    cfg = ServerConfig(runtime_dir=tmp_path, csv_upload_bytes=1024, csv_storage_bytes=1024)
    with TestClient(create_app(cfg), base_url=BASE) as client:
        response = client.post("/api/analyze/csv?filename=CONTRACT.csv", content=b"x" * 2048, headers={"Content-Type": "text/csv"})
        assert response.status_code == 413
        def chunks():
            yield b"x" * 600
            yield b"x" * 600
        response = client.post("/api/analyze/csv?filename=CONTRACT.csv", content=chunks(), headers={"Content-Type": "text/csv"})
        assert response.status_code == 413, response.text
        assert not list((tmp_path / "uploads").iterdir())
        assert client.app.state.runtime.jobs.stats()["admitted_uploads_and_jobs"] == 0
        response = client.post("/api/analyze/csv?filename=x.csv", content=b"", headers={"Content-Type": "text/csv"})
        assert response.status_code in (400, 413)
        response = client.post("/api/analyze/csv?filename=x.csv", json={"path": "D:/private.csv"})
        assert response.status_code == 415
        response = client.post("/api/analyze/csv?filename=x.csv", content=contract_csv(1), headers={"Content-Type": "text/csv", "Content-Encoding": "gzip"})
        assert response.status_code == 415


def test_host_origin_body_and_pagination_validation(client):
    assert client.get("/api/health", headers={"Host": "evil.example"}).status_code == 403
    assert client.put("/api/settings", json={}, headers={"Origin": "https://evil.example"}).status_code == 403
    allowed = client.get("/api/health", headers={"Origin": BASE})
    assert allowed.status_code == 200 and allowed.headers["access-control-allow-origin"] == BASE
    for params in [{"limit": 201}, {"offset": -1}, {"class_id": "0 OR 1=1"}, {"mode": "fake-live"}, {"from_time": "2026-12-04"}]:
        assert client.get("/api/history", params=params).status_code == 422
    assert client.get("/api/analysis/jobs/not-a-uuid").status_code == 422
    assert client.get(f"/api/analysis/jobs/{uuid4().hex}").status_code == 404
    assert client.put("/api/settings", content=b"{" + b"x" * 20000, headers={"Content-Type": "application/json"}).status_code == 413
    assert client.put("/api/settings", json={"batch_size": True}).status_code == 422
    assert client.put("/api/settings", json={"model_path": "untrusted.pkl"}).status_code == 422
    assert client.get("/api/history", params={"from_time": "2026-12-05T00:00:00Z", "to_time": "2026-12-04T00:00:00Z"}).status_code == 422


def test_settings_persist_and_apply_without_artifact_write(tmp_path):
    cfg = ServerConfig(runtime_dir=tmp_path)
    before = artifact_checksums()
    settings = {"confidence_threshold": .75, "batch_size": 128, "theme": "light", "page_size": 20}
    with TestClient(create_app(cfg), base_url=BASE) as client:
        assert client.put("/api/settings", json=settings).status_code == 200
        assert client.get("/api/model/info").json()["confidence_threshold"] == .75
        key = submit(client)
        result = wait_job(client, key)
        assert result["settings"] == settings
    with TestClient(create_app(cfg), base_url=BASE) as client:
        assert client.get("/api/settings").json()["settings"] == settings
    assert artifact_checksums() == before


def test_capacity_cancel_and_event_loop_responsiveness(tmp_path, monkeypatch):
    cfg = ServerConfig(runtime_dir=tmp_path, max_jobs=2, event_interval=.01)
    app = create_app(cfg)
    entered, release = threading.Event(), threading.Event()
    with TestClient(app, base_url=BASE) as client:
        rt = app.state.runtime
        original = rt.engine.predict_raw
        def slow_contract_inference(*args, **kwargs):
            # Delay only the real call to prove the API loop stays responsive.
            entered.set()
            release.wait(3)
            return original(*args, **kwargs)
        monkeypatch.setattr(rt.engine, "predict_raw", slow_contract_inference)
        first = submit(client)
        assert entered.wait(2)
        second = submit(client)
        rejected = client.post("/api/analyze/csv?filename=CONTRACT.csv", content=contract_csv(), headers={"Content-Type": "text/csv"})
        assert rejected.status_code == 429
        start = time.monotonic()
        assert client.get("/api/health").status_code == 200
        assert time.monotonic() - start < 1
        assert client.put("/api/settings", json={}).status_code == 409
        assert client.post(f"/api/analysis/jobs/{first}/cancel").status_code == 202
        assert client.post(f"/api/analysis/jobs/{second}/cancel").status_code == 202
        release.set()
        assert wait_job(client, first)["status"] == "cancelled"
        assert wait_job(client, second)["status"] == "cancelled"
        assert client.get("/api/history").json()["total"] == 0
        assert client.post(f"/api/analysis/jobs/{first}/cancel").status_code == 409


def test_model_artifacts_loaded_once_across_jobs_and_info_requests(tmp_path, monkeypatch):
    import backend.app.core.inference as module
    calls = []
    original = module.load_model_for_inference
    def observed_load():
        calls.append(1)
        return original()  # Actual supplied artifacts; no estimator double.
    monkeypatch.setattr(module, "load_model_for_inference", observed_load)
    engine = module.InferenceEngine()
    with TestClient(create_app(ServerConfig(runtime_dir=tmp_path), engine=engine), base_url=BASE) as client:
        for _ in range(2):
            wait_job(client, submit(client))
            assert client.get("/api/model/info").status_code == 200
    assert len(calls) == 1


def test_incomplete_upload_timeout_releases_copy_and_job_slot(tmp_path):
    async def scenario():
        cfg = ServerConfig(runtime_dir=tmp_path, upload_idle_seconds=.05, upload_timeout_seconds=1)
        app = create_app(cfg)
        async with app.router.lifespan_context(app):
            async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app), base_url=BASE) as client:
                async def stalled_contract_body():
                    yield b"CONTRACT partial upload"
                    await asyncio.sleep(1)
                    yield b"never accepted"
                result = await client.post("/api/analyze/csv?filename=CONTRACT.csv", content=stalled_contract_body(),
                                           headers={"Content-Type": "text/csv"})
                assert result.status_code == 408, result.text
                assert app.state.runtime.jobs.stats()["admitted_uploads_and_jobs"] == 0
                assert not list((tmp_path / "uploads").iterdir())
    asyncio.run(scenario())


def test_startup_model_failure_closes_database_and_releases_runtime(tmp_path):
    from backend.app.core.errors import ArtifactError
    from backend.app.services.process_lock import ProcessLock
    class BrokenArtifactContract:
        def load(self): raise ArtifactError("Explicit missing-artifact contract condition")
    app = create_app(ServerConfig(runtime_dir=tmp_path), engine=BrokenArtifactContract())
    with pytest.raises(ArtifactError):
        with TestClient(app, base_url=BASE): pass
    lock = ProcessLock(tmp_path)
    lock.acquire()
    lock.close()


def test_phase2_cli_respects_active_default_runtime_owner(tmp_path, monkeypatch, capsys):
    import scripts.analyze_file as cli
    import backend.app.core.analysis_export as export
    from backend.app.services.process_lock import ProcessLock
    monkeypatch.setattr(cli, "ROOT", tmp_path)
    monkeypatch.setattr(export, "REPORT_DIR", tmp_path / "runtime" / "reports")
    source = tmp_path / "CONTRACT.csv"
    source.write_bytes(contract_csv(1))
    lock = ProcessLock(tmp_path / "runtime")
    lock.acquire()
    try:
        code = cli.main([str(source)])
        assert code == 2
        assert json.loads(capsys.readouterr().err)["code"] == "runtime_in_use"
        assert not (tmp_path / "runtime" / "reports").exists()
    finally: lock.close()


def test_csv_reports_retention_scope_download_and_delete(client):
    key = submit(client)
    wait_job(client, key)
    response = client.post("/api/reports", json={"job_id": key})
    assert response.status_code == 201, response.text
    report = response.json()
    assert report["status"] == "ready" and report["metadata"]["all_input_results_included"]
    assert "path" not in report
    download = client.get(f"/api/reports/{report['id']}/download")
    assert download.status_code == 200 and "attachment" in download.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(download.text)))
    assert len(rows) == 5 and all(row["mode"] == "offline" for row in rows)
    assert client.app.state.runtime.storage.stats()["active_downloads"] == 0
    assert client.delete(f"/api/analysis/jobs/{key}").status_code == 409
    assert client.delete(f"/api/reports/{report['id']}").status_code == 200
    assert client.get(f"/api/reports/{report['id']}").status_code == 404
    assert client.delete(f"/api/analysis/jobs/{key}").status_code == 200
    assert client.get("/api/history").json()["total"] == 0


def test_report_quota_discards_owned_partial_and_metadata(tmp_path):
    cfg = ServerConfig(runtime_dir=tmp_path, report_storage_bytes=1024)
    with TestClient(create_app(cfg), base_url=BASE) as client:
        key = submit(client)
        wait_job(client, key)
        response = client.post("/api/reports", json={"job_id": key})
        assert response.status_code == 507
        assert client.get("/api/reports").json()["total"] == 0
        assert not list((tmp_path / "reports").iterdir())


def test_readable_summary_csv_matches_persisted_counts_and_preserves_raw_export(client):
    # Constructed contract input, not independent traffic or attack evidence.
    key=submit(client,filename='=CONTRACT.csv');job=wait_job(client,key)
    response=client.post('/api/reports',json={'job_id':key,'layout':'summary'})
    assert response.status_code==201,response.text
    report=response.json();assert report['metadata']['summary_covers_all_input']
    assert not report['metadata']['all_input_results_included'] and report['metadata']['technical_rows_included']==0
    body=client.get('/api/reports/'+report['id']+'/download').content
    assert body.startswith(b'\xef\xbb\xbf')
    rows=dict(csv.reader(io.StringIO(body.decode('utf-8-sig'))))
    assert rows['Tệp phân tích']=="'=CONTRACT.csv"  # Spreadsheet formula injection is escaped.
    assert int(rows['Tổng số mẫu'])==job['summary']['samples']==5
    for key_name,label in (('normal','Bình thường'),('flooding','Flooding'),('impersonation','Giả mạo'),('injection','Chèn gói')):
        assert int(rows[label])==job['summary']['class_counts'][key_name]
    raw=client.post('/api/reports',json={'job_id':key}).json()
    raw_rows=list(csv.DictReader(io.StringIO(client.get('/api/reports/'+raw['id']+'/download').text)))
    assert len(raw_rows)==5 and 'predicted_label' in raw_rows[0]
    assert raw['metadata']['layout']=='technical'


def test_readable_summary_abstains_for_unobserved_samples_and_rejects_mixed_layouts(client):
    key=submit(client,body=contract_csv(missing=True));wait_job(client,key)
    report=client.post('/api/reports',json={'job_id':key,'layout':'summary'}).json()
    data=client.get('/api/reports/'+report['id']+'/download').content.decode('utf-8-sig')
    rows=dict(csv.reader(io.StringIO(data)))
    assert rows['Kết quả tổng quát']=='Chưa đủ dữ liệu để nhận định'
    assert int(rows['Chưa thể phân loại'])==5 and int(rows['Đã phân loại'])==0
    assert client.post('/api/reports',json={'job_id':key,'layout':'summary','scope':'threat_events'}).status_code==422
    assert client.post('/api/reports',json={'job_id':key,'layout':'summary','scope':'threat_events','format':'pdf'}).status_code==422


def test_readable_summary_quota_rolls_back_files_and_record(tmp_path):
    cfg=ServerConfig(runtime_dir=tmp_path,report_storage_bytes=1024)
    with TestClient(create_app(cfg),base_url=BASE) as client:
        key=submit(client);wait_job(client,key)
        assert client.post('/api/reports',json={'job_id':key,'layout':'summary'}).status_code==507
        assert client.get('/api/reports').json()['total']==0 and not list((tmp_path/'reports').iterdir())


def test_report_active_download_pin_prevents_delete(client):
    key = submit(client)
    wait_job(client, key)
    report = client.post("/api/reports", json={"job_id": key}).json()
    rt = client.app.state.runtime
    path = Path(rt.db.read("report_private", {"id": report["id"]})["path"])
    rt.storage.pin(path)
    try:
        assert client.delete(f"/api/reports/{report['id']}").status_code == 409
        assert path.exists()
    finally: rt.storage.unpin(path)
    assert client.delete(f"/api/reports/{report['id']}").status_code == 200


def test_failed_terminal_persistence_is_honest_and_recovered(tmp_path, monkeypatch):
    cfg = ServerConfig(runtime_dir=tmp_path)
    with TestClient(create_app(cfg), base_url=BASE) as client:
        rt = client.app.state.runtime
        original = rt.db.write
        def fail_terminal(op, payload=None):
            if op == "finish": raise ServiceError("database_quota", "Explicit contract persistence failure", 507)
            return original(op, payload)
        monkeypatch.setattr(rt.db, "write", fail_terminal)
        key = submit(client)
        result = wait_job(client, key)
        assert result["status"] == "failed" and not result["terminal_status_durable"]
        assert result["error"]["code"] == "terminal_persistence_failed"
        assert client.get("/api/health").json()["status"] == "degraded"
        assert client.get("/api/history").json()["total"] == 0
        response = client.post("/api/analyze/csv?filename=CONTRACT.csv", content=contract_csv(), headers={"Content-Type": "text/csv"})
        assert response.status_code == 503
    with TestClient(create_app(cfg), base_url=BASE) as client:
        job = client.get(f"/api/analysis/jobs/{key}").json()
        assert job["status"] == "failed" and job["error"]["code"] == "server_interrupted"
        assert job["retained_rows"] == 0


def test_same_runtime_rejects_second_app_without_breaking_first(client):
    cfg = client.app.state.runtime.config
    with pytest.raises(ServiceError) as exc:
        with TestClient(create_app(cfg), base_url=BASE): pass
    assert exc.value.code == "runtime_in_use"
    assert client.get("/api/health").json()["status"] == "ok"


def test_startup_recovers_owned_copy_and_interrupted_report(tmp_path):
    from backend.app.database.store import Store
    from backend.app.services.storage import Storage
    cfg = ServerConfig(runtime_dir=tmp_path)
    db = Store(cfg)
    db.start()
    storage = Storage(cfg)
    lease = storage.acquire("CONTRACT.csv", "csv", 4)
    storage.append(lease, b"TEST")
    storage.finish(lease)
    db.write("create_job", {"id": lease.id, "filename": lease.filename, "kind": "csv", "source_bytes": 4,
        "input_path": str(lease.path), "csv_layout": "awid", "settings": {}})
    # Separate completed contract job for report reservation recovery.
    key = uuid4().hex
    db.write("create_job", {"id": key, "filename": "CONTRACT.csv", "kind": "csv", "source_bytes": 1,
        "input_path": None, "csv_layout": "awid", "settings": {}})
    db.write("finish", {"id": key, "status": "complete", "summary": {"samples": 0}})
    report_id = uuid4().hex
    final = storage.reports / f".sentinel-report-{report_id}.csv"
    part = final.with_suffix(".part")
    part.write_bytes(b"CONTRACT unfinished report")
    db.write("report", {"id": report_id, "job_id": key, "path": str(final), "metadata": {}})
    db.close()  # Deliberate interrupted-state fixture, not application success.
    with TestClient(create_app(cfg), base_url=BASE) as client:
        result = client.get(f"/api/analysis/jobs/{lease.id}").json()
        assert result["status"] == "failed" and result["error"]["code"] == "server_interrupted"
        assert not lease.path.exists() and not part.exists()
        assert client.get("/api/reports").json()["total"] == 0


def seed_contract_review_evidence(rt, *, class_id=1, status="predicted", job_status="complete"):
    """Explicit DB fixture only: tests alert API rules, never security efficacy."""
    key = uuid4().hex
    rt.db.write("create_job", {"id": key, "filename": "CONTRACT-NOT-TRAFFIC.csv", "kind": "csv", "source_bytes": 1,
        "input_path": None, "csv_layout": "awid", "settings": {}})
    rt.db.write("start", {"id": key})
    checksum = "0" * 64  # Explicit contract identifier, not the real model hash.
    rt.db.write("append", {"id": key, "progress": {}, "model_checksum": checksum, "feature_schema_checksum": checksum,
        "records": [{"source_row": 1, "source_timestamp": None, "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
          "class_id": class_id, "predicted_label": ["normal", "flooding", "impersonation", "injection"][class_id],
          "prediction_score": .8, "status": status, "available_features": 75, "feature_coverage": 1,
          "expected_class_id": None, "class_probabilities": None}]})
    if job_status == "complete":
        rt.db.write("finish", {"id": key, "status": "complete", "summary": {"samples": 1}, "error": None})
    record = rt.db.read("detections", {"job_id": key, "include_provisional": True})["items"][0]
    return key, record["id"]


def test_manual_review_alert_lifecycle_and_protected_history(client):
    key, evidence = seed_contract_review_evidence(client.app.state.runtime)
    response = client.post("/api/alerts", json={"detection_id": evidence, "severity": "medium", "title": "Contract review", "note": "Contract fixture, not traffic evidence"})
    assert response.status_code == 201, response.text
    alert = response.json()
    assert alert["origin"] == "manual_review" and alert["mode"] == "offline" and alert["status"] == "open"
    assert client.get("/api/alerts", params={"status": "open"}).json()["total"] == 1
    assert client.get("/api/alerts", params={"class_id": 1}).json()["total"] == 1
    assert client.get("/api/history", params={"severity": "medium"}).json()["items"][0]["alert_id"] == alert["id"]
    assert client.delete(f"/api/analysis/jobs/{key}").status_code == 409
    assert client.patch(f"/api/alerts/{alert['id']}", json={"status": "investigating"}).status_code == 200
    assert client.patch(f"/api/alerts/{alert['id']}", json={"status": "resolved"}).status_code == 200
    assert client.patch(f"/api/alerts/{alert['id']}", json={"status": "investigating"}).status_code == 409
    assert client.patch(f"/api/alerts/{alert['id']}", json={}).status_code == 422
    assert client.delete(f"/api/analysis/jobs/{key}").status_code == 200


@pytest.mark.parametrize("label,state,job_state", [(0, "predicted", "complete"), (1, "low_confidence", "complete"), (1, "predicted", "running")])
def test_alerts_refuse_normal_uncertain_or_provisional_evidence(client, label, state, job_state):
    _, evidence = seed_contract_review_evidence(client.app.state.runtime, class_id=label, status=state, job_status=job_state)
    response = client.post("/api/alerts", json={"detection_id": evidence, "severity": "low", "title": "Contract", "note": "Contract only"})
    assert response.status_code == 409
    assert client.get("/api/alerts").json()["total"] == 0


def test_websocket_delivery_reconnect_origin_and_cleanup(client):
    rt = client.app.state.runtime
    with client.websocket_connect("ws://127.0.0.1:8000/ws/events") as ws:
        hello = ws.receive_json()
        assert hello["type"] == "hello" and hello["resync_required"]
        ws.send_text("ping")
        assert ws.receive_json()["type"] == "pong"
        rt.events.offer("contract.protocol_check", {"purpose": "protocol test only"}, key="contract")
        assert ws.receive_json()["type"] == "contract.protocol_check"
    with client.websocket_connect("ws://127.0.0.1:8000/ws/events") as ws:
        assert ws.receive_json()["action"] == "refetch_rest"
    assert rt.events.stats()["subscribers"] == 0
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("ws://127.0.0.1:8000/ws/events", headers={"Origin": "https://evil.example"}): pass


@pytest.mark.parametrize("kind", ["binary", "oversize", "command"])
def test_websocket_invalid_messages_close(client, kind):
    with client.websocket_connect("ws://127.0.0.1:8000/ws/events") as ws:
        ws.receive_json()
        if kind == "binary": ws.send_bytes(b"not text")
        else: ws.send_text("x" * 5000 if kind == "oversize" else "capture.start")
        with pytest.raises(WebSocketDisconnect): ws.receive_text()
    assert client.app.state.runtime.events.stats()["subscribers"] == 0


@pytest.mark.parametrize("path,method", [("/api/interfaces", "get"), ("/api/capture/start", "post"),
    ("/api/capture/stop", "post"), ("/api/replay/start", "post")])
def test_capture_routes_require_explicit_valid_start_and_never_auto_capture(client, path, method):
    response = getattr(client, method)(path)
    assert response.status_code == (200 if method == 'get' else 422)
    assert client.get("/api/capture/status").json()["capture_verified"] is False
