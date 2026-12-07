"""SQLite/storage invariants with explicitly labeled contract records only."""

from dataclasses import replace
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import threading
from uuid import uuid4

import pytest

from backend.app.database.store import Store, now
from backend.app.server_config import ServerConfig
from backend.app.services.errors import ServiceError
from backend.app.services.process_lock import ProcessLock
from backend.app.services.storage import Storage


@pytest.fixture
def store(tmp_path):
    result = Store(ServerConfig(runtime_dir=tmp_path, db_budget_bytes=2 * 1024 ** 2))
    result.start()
    try: yield result
    finally: result.close()


def create_contract_job(store, records=0, *, finish=True):
    """DB contract fixtures; no real traffic, labels or attack efficacy evidence."""
    key = uuid4().hex
    store.write("create_job", {"id": key, "filename": "CONTRACT.csv", "kind": "csv", "source_bytes": 1,
        "input_path": None, "csv_layout": "awid", "settings": {}})
    store.write("start", {"id": key})
    for offset in range(0, records, 256):
        values = [{"source_row": i + 1, "source_timestamp": None, "timestamp": now(), "class_id": 0,
            "predicted_label": "normal", "prediction_score": .9, "status": "predicted", "available_features": 75,
            "feature_coverage": 1.0, "expected_class_id": None, "class_probabilities": None}
            for i in range(offset, min(offset + 256, records))]
        store.write("append", {"id": key, "records": values, "progress": {}, "model_checksum": "c" * 64, "feature_schema_checksum": "d" * 64})
    if finish:
        store.write("finish", {"id": key, "status": "complete", "summary": {"samples": records, "mode": "offline"}})
    return key


def test_database_budget_counts_wal_shm_and_page_limit(store):
    initial = store.stats()
    assert initial["main_limit_bytes"] <= initial["budget_bytes"] * .4
    store.write("settings", {"CONTRACT": "initial"})
    successes = 0
    for index in range(30):
        try:
            store.write("model", {"checksum": f"{index:064x}", "info": {"CONTRACT_PADDING": "x" * 60_000}})
            successes += 1
        except ServiceError as exc:
            assert exc.code == "database_quota" and exc.status == 507
            break
    else:
        pytest.fail("Scaled DB cap did not reject writes")
    assert successes > 0
    stats = store.stats()
    assert stats["bytes"] == sum(stats["files"].values()) <= stats["budget_bytes"]
    assert stats["files"]["main"] <= stats["main_limit_bytes"]
    store.write("settings", {"CONTRACT": "still writable small metadata"})
    assert store.read("settings")["CONTRACT"] == "still writable small metadata"


def test_pinned_wal_reader_prevents_unbounded_followup_writes(store):
    store.write("settings", {"CONTRACT": "before"})
    reader = sqlite3.connect(store.path)
    try:
        reader.execute("BEGIN")
        assert "before" in reader.execute("SELECT value_json FROM settings").fetchone()[0]
        store.write("settings", {"CONTRACT": "after"})
        assert store.stats()["files"]["wal"] > 0
        with pytest.raises(ServiceError) as exc: store.write("settings", {"CONTRACT": "must wait"})
        assert exc.value.code == "database_busy"
        assert store.stats()["bytes"] < store.config.db_budget_bytes
    finally:
        reader.close()
    store.write("settings", {"CONTRACT": "reader released"})
    assert store.stats()["files"]["wal"] == 0


def test_retention_prunes_terminal_jobs_and_reclaims_physical_pages(store):
    key = create_contract_job(store, 900)
    before = store.stats()["files"]["main"]
    with closing(sqlite3.connect(store.path)) as connection:
        connection.execute("UPDATE analysis_jobs SET finished_at='2000-01-01T00:00:00.000+00:00' WHERE id=?", (key,))
        connection.commit()
    result = store.write("maintenance")
    assert result["pruned_jobs"] == 1
    assert store.read("jobs")["total"] == store.read("detections")["total"] == 0
    # Incremental vacuum is bounded, so allow several passes to reclaim pages.
    for _ in range(5): store.write("maintenance")
    assert store.stats()["files"]["main"] < before
    assert store.stats()["files"]["wal"] == 0


def test_history_slot_cap_preserves_running_jobs(tmp_path):
    cfg = ServerConfig(runtime_dir=tmp_path, history_max_jobs=2)
    db = Store(cfg)
    db.start()
    try:
        one = create_contract_job(db, finish=False)
        two = create_contract_job(db, finish=False)
        with pytest.raises(ServiceError) as exc: create_contract_job(db)
        assert exc.value.code == "history_quota"
        db.write("finish", {"id": one, "status": "cancelled", "summary": {}})
        three = create_contract_job(db)
        assert db.read("jobs")["total"] == 2
        assert db.read("job", {"id": two})["status"] == "running"
        assert db.read("job", {"id": three})["status"] == "complete"
    finally: db.close()


def test_history_row_cap_is_explicit_and_does_not_stop_full_summary(tmp_path):
    db = Store(ServerConfig(runtime_dir=tmp_path, history_max_rows=4, max_detections_per_job=3))
    db.start()
    try:
        first = create_contract_job(db, 3)
        # Protect the earlier session with an explicit contract report reservation.
        report_id = uuid4().hex
        db.write("report", {"id": report_id, "job_id": first,
                 "path": str(tmp_path / "reports" / f".sentinel-report-{report_id}.csv"), "metadata": {"CONTRACT": True}})
        second = create_contract_job(db, 3)
        assert db.read("detections")["total"] == 4
        assert db.read("job", {"id": second})["retention"]["omitted_rows"] == 2
        assert db.read("job", {"id": first})["summary"]["samples"] == 3
    finally: db.close()


def test_row_pressure_keeps_new_session_by_pruning_old_eligible_session(tmp_path):
    db = Store(ServerConfig(runtime_dir=tmp_path, history_max_rows=4, max_detections_per_job=3))
    db.start()
    try:
        old = create_contract_job(db, 3)
        new = create_contract_job(db, 3)
        with pytest.raises(ServiceError): db.read("job", {"id": old})
        assert db.read("job", {"id": new})["retained_rows"] == 3
        assert db.read("detections")["total"] == 3
    finally: db.close()


def test_failed_job_rolls_back_partial_records_and_recovers_interrupted_jobs(store):
    key = create_contract_job(store, 3, finish=False)
    assert store.read("detections")["total"] == 0
    assert store.read("detections", {"include_provisional": True})["total"] == 3
    store.write("finish", {"id": key, "status": "failed", "summary": {"samples": 3}, "error": {"code": "CONTRACT_LATE_ERROR"}})
    assert store.read("detections", {"include_provisional": True})["total"] == 0
    interrupted = create_contract_job(store, 3, finish=False)
    recovered = store.write("recover")
    assert set(recovered) == {"inputs", "building_reports"}
    job = store.read("job", {"id": interrupted})
    assert job["status"] == "failed" and job["error"]["code"] == "server_interrupted"
    assert job["retained_rows"] == 0


def test_writer_queue_has_item_byte_and_message_limits(tmp_path, monkeypatch):
    cfg = ServerConfig(runtime_dir=tmp_path, db_queue_items=1, db_queue_bytes=1024, db_request_bytes=1024)
    db = Store(cfg)
    db.start()
    entered, release = threading.Event(), threading.Event()
    original = db._operation
    def delayed(conn, op, payload):
        if payload.get("CONTRACT_BLOCK"):
            entered.set()
            assert release.wait(3)
        return original(conn, op, payload)
    monkeypatch.setattr(db, "_operation", delayed)
    try:
        first = db.submit("settings", {"CONTRACT_BLOCK": True})
        assert entered.wait(1)
        second = db.submit("settings", {"CONTRACT": "queued"})
        with pytest.raises(ServiceError) as exc: db.submit("settings", {"CONTRACT": "overflow"})
        assert exc.value.code == "database_busy"
        with pytest.raises(ServiceError) as exc: db.submit("settings", {"CONTRACT": "x" * 2000})
        assert exc.value.code == "database_request_limit"
        assert db.stats()["queued_bytes"] <= 1024
        release.set()
        first.result(timeout=3)
        second.result(timeout=3)
    finally:
        release.set()
        db.close()
    with pytest.raises(ServiceError): db.submit("settings", {})


def test_transaction_error_is_rolled_back_and_writer_survives(store):
    store.write("settings", {"CONTRACT": "before"})
    with pytest.raises(ServiceError): store.write("does-not-exist", {})
    assert store.read("settings") == {"CONTRACT": "before"}
    assert store.stats()["writer_alive"]
    store.write("settings", {"CONTRACT": "after"})


def test_unknown_database_is_not_overwritten(tmp_path):
    cfg = ServerConfig(runtime_dir=tmp_path)
    with closing(sqlite3.connect(tmp_path / "sentinel.sqlite3")) as conn:
        conn.execute("CREATE TABLE user_data(value TEXT)")
        conn.execute("INSERT INTO user_data VALUES ('CONTRACT USER FILE')")
        conn.commit()
    before = (tmp_path / "sentinel.sqlite3").read_bytes()
    db = Store(cfg)
    with pytest.raises(ServiceError) as exc: db.start()
    assert exc.value.code == "database_schema"
    db.close()
    assert (tmp_path / "sentinel.sqlite3").read_bytes() == before


def test_process_lock_and_owned_upload_reservations(tmp_path):
    lock, second = ProcessLock(tmp_path), ProcessLock(tmp_path)
    lock.acquire()
    try:
        with pytest.raises(ServiceError) as exc: second.acquire()
        assert exc.value.code == "runtime_in_use"
    finally: lock.close()
    second.acquire()
    second.close()
    cfg = ServerConfig(runtime_dir=tmp_path, csv_upload_bytes=1024, csv_storage_bytes=1500)
    storage = Storage(cfg)
    lease = storage.acquire("CONTRACT.csv", "csv", None)
    try:
        with pytest.raises(ServiceError) as exc: storage.acquire("OTHER-CONTRACT.csv", "csv", None)
        assert exc.value.code == "upload_quota"
        storage.append(lease, b"x" * 800)
        with pytest.raises(ServiceError): storage.append(lease, b"x" * 300)
        assert storage.stats()["reserved_unwritten_bytes"] == 224
        outside = tmp_path / "DO-NOT-DELETE.csv"
        outside.write_text("Contract user file", encoding="utf8")
        with pytest.raises(ServiceError): storage.discard_path(outside)
        assert outside.read_text() == "Contract user file"
    finally: storage.discard(lease)
    assert storage.stats()["csv_upload_bytes"] == 0


@pytest.mark.parametrize("setting,value", [("db_budget_bytes", 201 * 1024 ** 2), ("max_jobs", 0),
    ("ws_queue_items", True), ("capture_storage_bytes", 501 * 1024 ** 2), ("port", 80),
    ("event_interval", float("nan"))])
def test_invalid_server_limits_rejected(tmp_path, setting, value):
    with pytest.raises(ValueError): ServerConfig(runtime_dir=tmp_path, **{setting: value})
