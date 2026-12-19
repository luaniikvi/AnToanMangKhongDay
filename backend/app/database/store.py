"""One sqlite3 writer with byte/item backpressure and bounded transactions.

Main DB <=40% of the combined budget. A checkpoint must truncate WAL before
another transaction; cache spilling is disabled. This reserves room for one
transaction's WAL plus SHM, including when an external reader pins that WAL.
Read connections never outlive one short paginated query.
"""

import base64
from concurrent.futures import Future
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import queue
import sqlite3
import threading

from ..server_config import ServerConfig
from ..services.errors import ServiceError, missing
from .threats import apply_policy, audit, migrate_schema


APP_ID = 0x57534649
TERMINAL = ("complete", "failed", "cancelled")


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def encode(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))


def job_record(row, private=False):
    if row is None:
        raise missing("Analysis job")
    value = dict(row)
    for key in ("summary", "progress", "error", "settings"):
        raw = value.pop(key + "_json")
        value[key] = json.loads(raw) if raw is not None else None
    if not private:
        value.pop("input_path", None)
    value["cancel_requested"] = bool(value["cancel_requested"])
    value["results_provisional"] = value["status"] != "complete"
    value["retention"] = {"policy": "first_n_records", "retained_rows": value["retained_rows"],
                          "total_samples": value["summary"].get("samples"),
                          "omitted_rows": max(0, value["summary"].get("wireless_samples", value["summary"].get("samples", 0)) - value["retained_rows"])}
    return value


def detection_record(row):
    value = dict(row)
    value["class_probabilities"] = json.loads(value["class_probabilities"]) if value["class_probabilities"] else None
    value["results_provisional"] = value.pop("job_status", "complete") != "complete"
    return value


def save_networks(conn, job_id, rows, networks):
    if not networks:
        return
    conn.executemany("""INSERT OR IGNORE INTO frame_networks(detection_id,bssid,ssid)
                        SELECT id,?,? FROM detections WHERE job_id=? AND source_row=?""",
                     ((bssid, ssid, job_id, row['source_row'])
                      for row, (bssid, ssid, _) in zip(rows, networks) if bssid or ssid))
    # A conflicting advertisement makes the mapping ambiguous for the entire job.
    conn.executemany("""INSERT INTO capture_networks(job_id,bssid,ssid) VALUES (?,?,?)
                        ON CONFLICT(job_id,bssid) DO UPDATE SET ssid=NULL
                        WHERE capture_networks.ssid <> excluded.ssid""",
                     {(job_id, bssid, ssid) for bssid, ssid, advertised in networks if advertised})


class Store:
    def __init__(self, config: ServerConfig):
        self.config = config
        self.path = config.runtime_dir / "sentinel.sqlite3"
        self._queue = queue.Queue(maxsize=config.db_queue_items)
        self._lock = threading.Lock()
        self._queued_bytes = 0
        self._closed = False
        self._ready = Future()
        self._thread = threading.Thread(target=self._serve, name="sqlite-writer", daemon=True)
        self.main_limit_bytes = 0

    def start(self):
        self._thread.start()
        self._ready.result(timeout=15)

    def submit(self, operation: str, payload=None) -> Future:
        raw = encode({"operation": operation, "payload": payload or {}}).encode("utf-8")
        if len(raw) > self.config.db_request_bytes:
            raise ServiceError("database_request_limit", "Database request exceeds the bounded writer message size", 413)
        future = Future()
        with self._lock:
            if self._closed or not self._thread.is_alive():
                raise ServiceError("database_closed", "Database writer is unavailable", 503)
            if self._queued_bytes + len(raw) > self.config.db_queue_bytes:
                raise ServiceError("database_busy", "Database writer byte queue is full", 503)
            try:
                self._queue.put_nowait((raw, future))
            except queue.Full as exc:
                raise ServiceError("database_busy", "Database writer item queue is full", 503) from exc
            self._queued_bytes += len(raw)
        return future

    def write(self, operation: str, payload=None):
        return self.submit(operation, payload).result()

    def close(self):
        with self._lock:
            self._closed = True
        if self._thread.is_alive():
            self._queue.put(None, timeout=5)
            self._thread.join(timeout=10)
            if self._thread.is_alive():
                raise ServiceError("database_shutdown", "Database writer did not stop cleanly", 503)

    def stats(self):
        files = {}
        for suffix in ("", "-wal", "-shm"):
            try:
                files["main" if not suffix else suffix[1:]] = Path(str(self.path) + suffix).stat().st_size
            except FileNotFoundError:
                files["main" if not suffix else suffix[1:]] = 0
        with self._lock:
            pending = self._queued_bytes
        return {"bytes": sum(files.values()), "files": files, "budget_bytes": self.config.db_budget_bytes,
                "main_limit_bytes": self.main_limit_bytes, "queued_items": self._queue.qsize(), "queued_bytes": pending,
                "writer_alive": self._thread.is_alive()}

    def _open_writer(self):
        self.config.runtime_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path, timeout=.25, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            self._configure_writer(conn)
            return conn
        except Exception:
            conn.close()
            raise

    def _configure_writer(self, conn):
        application = conn.execute("PRAGMA application_id").fetchone()[0]
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        existing = conn.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
        if existing and (application != APP_ID or version not in (1, 2, 3, 4, 5)):
            conn.close()
            raise ServiceError("database_schema", "Refusing an unknown database/schema; existing data is not overwritten", 503)
        if not existing:
            conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
        for statement in ("PRAGMA foreign_keys=ON", "PRAGMA journal_mode=WAL", "PRAGMA synchronous=FULL",
                          "PRAGMA busy_timeout=250", "PRAGMA wal_autocheckpoint=0", "PRAGMA journal_size_limit=0",
                          "PRAGMA temp_store=MEMORY", "PRAGMA cache_size=-4096", "PRAGMA cache_spill=OFF"):
            conn.execute(statement)
        page_size = conn.execute("PRAGMA page_size").fetchone()[0]
        maximum = int(self.config.db_budget_bytes * .40) // page_size
        actual = conn.execute(f"PRAGMA max_page_count={maximum}").fetchone()[0]
        self.main_limit_bytes = maximum * page_size
        if actual > maximum:
            conn.close()
            raise ServiceError("database_quota", "Existing database exceeds the safe main-file admission limit", 507)
        migrate_schema(conn, Path(__file__).with_name("schema.sql").read_text(encoding="utf-8"))
        conn.execute(f"PRAGMA application_id={APP_ID}")
        self._checkpoint(conn, strict=True)

    def _checkpoint(self, conn, *, strict):
        busy, _, _ = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        state = self.stats()
        if state["bytes"] > self.config.db_budget_bytes:
            raise ServiceError("database_quota", "Combined SQLite/WAL/SHM budget exhausted", 507)
        if strict and (busy or state["files"]["wal"] > 0):
            raise ServiceError("database_busy", "A reader pins the WAL; new writes wait for a safe checkpoint", 503)

    def _serve(self):
        conn = None
        try:
            conn = self._open_writer()
            self._ready.set_result(True)
            while True:
                item = self._queue.get()
                if item is None:
                    break
                raw, future = item
                with self._lock:
                    self._queued_bytes -= len(raw)
                if not future.set_running_or_notify_cancel():
                    continue
                try:
                    request = json.loads(raw)
                    self._checkpoint(conn, strict=True)
                    conn.execute("BEGIN IMMEDIATE")
                    result = self._operation(conn, request["operation"], request["payload"])
                    conn.execute("COMMIT")
                    self._checkpoint(conn, strict=False)
                    future.set_result(result)
                except Exception as exc:
                    if conn.in_transaction:
                        conn.rollback()
                    if isinstance(exc, sqlite3.Error):
                        code = getattr(exc, "sqlite_errorcode", None)
                        if code == sqlite3.SQLITE_FULL:
                            exc = ServiceError("database_quota", "SQLite main-file page limit reached; no fake result was saved", 507)
                        elif code in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                            exc = ServiceError("database_busy", "SQLite is busy; retry after the reader releases its transaction", 503)
                        else:
                            exc = ServiceError("database_error", "Database transaction failed and was rolled back", 503)
                    future.set_exception(exc)
        except Exception as exc:
            if not self._ready.done():
                self._ready.set_exception(exc)
        finally:
            if conn is not None:
                try:
                    self._checkpoint(conn, strict=False)
                finally:
                    conn.close()

    def _delete_job(self, conn, job_id):
        row = conn.execute("DELETE FROM analysis_jobs WHERE id=? RETURNING session_id", (job_id,)).fetchone()
        if row:
            conn.execute("DELETE FROM analysis_sessions WHERE id=?", (row[0],))

    @staticmethod
    def _deletion_plan(conn, keys):
        # Capture ownership is recorded on the source as well as on completed jobs.
        # Keep every source referenced by a surviving LIVE or REPLAY job.
        jobs = list(conn.execute("""SELECT id,status,kind,
            json_extract(summary_json,'$.source_id') AS source_id,
            json_extract(summary_json,'$.recording_id') AS recording_id FROM analysis_jobs ORDER BY id"""))
        targets = {r["id"] for r in jobs if r["id"] in keys and r["status"] in TERMINAL}
        surviving = {j["id"] for j in jobs} - targets
        refs = {}
        for job in jobs:
            for column in ("source_id", "recording_id"):
                if job[column]:
                    refs.setdefault(job[column], set()).add(job["id"])
        sources = []
        for row in conn.execute("""SELECT id,path,filename,kind,bytes,sha256,provenance,
                json_extract(metadata_json,'$.capture_job_id') AS owner FROM replay_sources ORDER BY id"""):
            owners = refs.get(row["id"], set())
            if row["owner"]:
                owners.add(row["owner"])
            if owners & targets and not owners & surviving:
                sources.append(dict(row))
        all_reports = list(conn.execute("SELECT id,job_id,path,format,bytes,status FROM reports ORDER BY id"))
        reports = [dict(r) for r in all_reports if r["job_id"] in targets]
        kept_paths = {r["path"] for r in all_reports if r["job_id"] not in targets}
        if any(r["path"] in kept_paths for r in reports):
            raise ServiceError("report_shared", "Báo cáo còn được phiên khác tham chiếu. Đã hủy xóa.", 409)
        if any(r["status"] != "ready" for r in reports):
            raise ServiceError("report_busy", "Có báo cáo đang tạo. Hãy thử lại sau.", 409)
        return dict(ids=sorted(targets), reports=reports, sources=sources,
                    uploads=[dict(id=j["id"], kind=j["kind"]) for j in jobs if j["id"] in targets])

    def _prune(self, conn, *, need_slot=False, needed_rows=0):
        if conn.execute("SELECT 1 FROM session_deletion WHERE committed=0").fetchone():
            if need_slot and conn.execute("SELECT count(*) FROM analysis_jobs").fetchone()[0] >= self.config.history_max_jobs:
                raise ServiceError("history_busy", "Đang cập nhật lịch sử phân tích.", 409)
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=self.config.history_days)).isoformat(timespec="milliseconds")
        candidates = conn.execute("""SELECT j.id,j.finished_at,j.retained_rows FROM analysis_jobs j
            WHERE j.status IN ('complete','failed','cancelled')
            AND NOT EXISTS(SELECT 1 FROM alerts a WHERE a.job_id=j.id
                           AND a.status!='resolved' AND a.evidence_status!='invalidated')
            AND NOT EXISTS(SELECT 1 FROM reports r WHERE r.job_id=j.id)
            ORDER BY j.created_at LIMIT 16""").fetchall()
        count = conn.execute("SELECT count(*) FROM analysis_jobs").fetchone()[0]
        rows = conn.execute("SELECT count(*) FROM detections").fetchone()[0]
        removed = 0
        for candidate in candidates:
            if candidate["finished_at"] < cutoff or (need_slot and count >= self.config.history_max_jobs) or (needed_rows and rows + needed_rows > self.config.history_max_rows):
                self._delete_job(conn, candidate["id"])
                count -= 1
                rows -= candidate["retained_rows"]
                removed += 1
        if need_slot and count >= self.config.history_max_jobs:
            raise ServiceError("history_quota", "History is full; active jobs, reports and unresolved alerts are protected", 507)
        return removed

    def _operation(self, conn, op, data):
        if op == "rename":
            changed = conn.execute("UPDATE analysis_sessions SET name=? WHERE id=? AND finished_at IS NOT NULL",
                                   (data["name"], data["id"]))
            if not changed.rowcount:
                raise ServiceError("session_state", "Chỉ đổi tên phiên đã kết thúc.", 409)
            return data
        if op == "network_config":
            conn.execute("INSERT OR REPLACE INTO network_config VALUES (1,?)", (encode(data),))
            return data
        if op == "network_batch":
            from .network import insert_rows
            if not conn.execute("SELECT 1 FROM analysis_jobs WHERE id=? AND status='running'", (data["id"],)).fetchone():
                raise ServiceError("job_state", "Phiên đã kết thúc.", 409)
            insert_rows(conn, data["id"], data["kind"], data["start"], data["rows"], encode)
            return True
        if op == 'approved_aps':
            conn.execute('INSERT OR REPLACE INTO approved_aps VALUES (1,?)', (encode(data),))
            return data
        if op == "model":
            conn.execute("INSERT OR REPLACE INTO model_metadata VALUES (?,?,?)", (data["checksum"], encode(data["info"]), now()))
            return True
        if op == "settings":
            conn.execute("INSERT OR REPLACE INTO settings VALUES (1,?)", (encode(data),))
            return data
        if op == "recover":
            paths = [row[0] for row in conn.execute("SELECT input_path FROM analysis_jobs WHERE input_path IS NOT NULL")]
            report_paths = [row[0] for row in conn.execute("SELECT path FROM reports WHERE status='building'")]
            conn.execute("DELETE FROM reports WHERE status='building'")
            timestamp = now()
            error = encode({"code": "server_interrupted", "message": "Server stopped before this job completed; no automatic restart"})
            conn.execute("UPDATE alerts SET evidence_status='invalidated',invalidation_reason='server_interrupted',updated_at=? WHERE job_id IN (SELECT id FROM analysis_jobs WHERE status IN ('queued','running'))", (timestamp,))
            conn.execute("DELETE FROM threat_state")
            for table in ("awid_vectors", "network_records"):
                conn.execute(f"DELETE FROM {table} WHERE job_id IN (SELECT id FROM analysis_jobs WHERE status IN ('queued','running'))")
            conn.execute("DELETE FROM detections WHERE job_id IN (SELECT id FROM analysis_jobs WHERE status IN ('queued','running'))")
            conn.execute("UPDATE analysis_jobs SET status='failed',finished_at=?,error_json=?,retained_rows=0 WHERE status IN ('queued','running')", (timestamp, error))
            conn.execute("UPDATE analysis_sessions SET finished_at=? WHERE finished_at IS NULL", (timestamp,))
            conn.execute("UPDATE analysis_jobs SET input_path=NULL")
            return {"inputs": paths, "building_reports": report_paths}
        if op == "create_job":
            self._prune(conn, need_slot=True)
            mode = data.get("mode", "offline")
            if mode not in ('offline', 'live', 'replay'): raise ServiceError('mode', 'Invalid analysis provenance', 422)
            conn.execute("INSERT INTO analysis_sessions VALUES (?,?,?,?,NULL)", (data["id"], data["filename"], mode, now()))
            conn.execute("""INSERT INTO analysis_jobs
                (id,session_id,mode,kind,filename,source_bytes,input_path,csv_layout,status,created_at,settings_json)
                VALUES (?,?,?,?,?,?,?,?,'queued',?,?)""",
                (data["id"], data["id"], mode, data["kind"], data["filename"], data["source_bytes"],
                 data["input_path"], data["csv_layout"], now(), encode(data["settings"])))
            if data.get("source_id"):
                conn.execute("UPDATE analysis_jobs SET summary_json=? WHERE id=?",
                             (encode({"source_id": data["source_id"]}), data["id"]))
            return data["id"]
        if op == "start":
            row = conn.execute("SELECT status,cancel_requested FROM analysis_jobs WHERE id=?", (data["id"],)).fetchone()
            if row is None: raise missing("Analysis job")
            if row["status"] != "queued" or row["cancel_requested"]: return False
            conn.execute("UPDATE analysis_jobs SET status='running',started_at=? WHERE id=?", (now(), data["id"]))
            return True
        if op in ("append", "append_batch"):
            row = conn.execute("SELECT id,kind,status,retained_rows,mode FROM analysis_jobs WHERE id=?", (data["id"],)).fetchone()
            if row is None: raise missing("Analysis job")
            if row["status"] != "running": raise ServiceError("job_state", "Job is no longer running", 409)
            incoming = data.get('records', [])
            # Rule assertions are not predictions: no vector, no score, no
            # detections row. They reach the policy as policy-only input.
            rule_incoming = data.get('rule_records', [])
            if len(incoming) > 512: raise ServiceError("database_request_limit", "At most 512 observations per transaction", 413)
            self._prune(conn, needed_rows=min(len(incoming), self.config.max_detections_per_job - row["retained_rows"]))
            count = conn.execute("SELECT count(*) FROM detections").fetchone()[0]
            available = max(0, min(self.config.max_detections_per_job - row["retained_rows"], self.config.history_max_rows - count))
            from .network import save_vectors
            # Continuous captures keep feature vectors only for retained detail rows.
            limit = available if (data.get("summary") or {}).get("continuous_live") else None
            save_vectors(conn, data["id"], incoming, data.get("vectors"), limit=limit)
            records = incoming[:available]
            if len(records) > 512: raise ServiceError("database_request_limit", "At most 512 records per transaction", 413)
            conn.executemany("""INSERT INTO detections(job_id,source_row,source_timestamp,timestamp,mode,class_id,
                predicted_label,prediction_score,status,available_features,feature_coverage,expected_class_id,
                class_probabilities,model_checksum,feature_schema_checksum) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                [(data["id"], r["source_row"], r["source_timestamp"], r["timestamp"], row['mode'], r["class_id"],
                  r["predicted_label"], r["prediction_score"], r["status"], r["available_features"], r["feature_coverage"],
                  r["expected_class_id"], encode(r["class_probabilities"]) if r["class_probabilities"] is not None else None,
                  data["model_checksum"], data["feature_schema_checksum"]) for r in records])
            networks = data.get("networks") or []
            if networks and len(networks) != len(incoming):
                raise ServiceError("frame_alignment", "Frame metadata does not match prediction rows", 422)
            for record, (bssid, ssid, _) in zip(incoming, networks):
                record["bssid"], record["ssid"] = bssid, ssid
            save_networks(conn, data["id"], records, networks)
            frames = data.get("frames") or []
            if frames and len(frames) != len(incoming):
                raise ServiceError("frame_alignment", "Số khung và số vector không khớp.", 422)
            conn.executemany("""INSERT INTO wireless_observations(detection_id,metadata)
                                SELECT id,? FROM detections WHERE job_id=? AND source_row=?""",
                             ((base64.b64decode(frame), data["id"], rec["source_row"])
                              for rec, frame in zip(records, frames) if frame))
            scope = (data.get('summary') or {}).get('network_observation')
            if scope and not row['retained_rows']:
                save_networks(conn, data["id"], [], [(scope['bssid'], scope['ssid'], True)])
            conn.execute("UPDATE analysis_jobs SET retained_rows=retained_rows+?,progress_json=? WHERE id=?",
                         (len(records), encode(data["progress"]), data["id"]))
            if data.get('summary') is not None:
                conn.execute('UPDATE analysis_jobs SET summary_json=? WHERE id=?', (encode(data['summary']), data['id']))
            if op == 'append_batch':
                # The policy advances a monotonic source-row cursor, so rule
                # records must interleave with the predictions they belong to
                # instead of being appended after them.
                policy_input = sorted(incoming + rule_incoming,
                                      key=lambda item: (item['source_row'], 1 if item.get('rule_id') else 0))
                changes = apply_policy(conn, row, policy_input, data, now(), encode) if policy_input else {"count":0}
                return {'retained_rows': len(records), 'alert_changes': changes}
            return len(records)
        if op == "finish":
            row = conn.execute("SELECT cancel_requested FROM analysis_jobs WHERE id=?", (data["id"],)).fetchone()
            if row is None: raise missing("Analysis job")
            status = "cancelled" if row["cancel_requested"] and data["status"] == "complete" else data["status"]
            if status not in TERMINAL: raise ServiceError("job_state", "Invalid terminal job status", 409)
            summary = dict(data["summary"])
            summary["analysis_status"] = summary.get("status")
            summary["status"] = status
            error = data.get("error")
            policy = conn.execute('SELECT state_json FROM threat_state WHERE job_id=?', (data['id'],)).fetchone()
            if policy:
                state = json.loads(policy[0])
                summary['threat_policy'] = {'version': state['version'], 'basis': state['basis'], **state['counts']}
                conn.execute('DELETE FROM threat_state WHERE job_id=?', (data['id'],))
            conn.execute('UPDATE alerts SET evidence_status=?,invalidation_reason=?,updated_at=? WHERE job_id=? AND origin=\'automatic_policy\'',
                         ('valid' if status == 'complete' else 'invalidated', None if status == 'complete' else (error or {}).get('code', status), now(), data['id']))
            if status == "complete" and summary.get("network"):
                from .network import finalize
                finalize(conn, data["id"], summary["network"], encode)
            if status != "complete":
                conn.execute("DELETE FROM network_records WHERE job_id=?", (data["id"],))
                conn.execute("DELETE FROM awid_vectors WHERE job_id=?", (data["id"],))
                summary.pop("network", None)
                conn.execute("DELETE FROM detections WHERE job_id=?", (data["id"],))
                conn.execute("UPDATE analysis_jobs SET retained_rows=0 WHERE id=?", (data["id"],))
                summary["retained_detections"] = 0
                if status == "cancelled" and not error:
                    error = {"code": "cancelled", "message": "Cancellation requested before completion was committed"}
            conn.execute("""UPDATE analysis_jobs SET status=?,finished_at=?,summary_json=?,error_json=?,
                source_sha256=?,source_bytes=COALESCE(?,source_bytes),input_path=NULL WHERE id=?""", (status, now(), encode(summary),
                encode(error) if error else None, summary.get("source_sha256"), summary.get('source_bytes'), data["id"]))
            conn.execute("UPDATE analysis_sessions SET finished_at=? WHERE id=?", (now(), data["id"]))
            return status
        if op == "cancel":
            row = conn.execute("SELECT status FROM analysis_jobs WHERE id=?", (data["id"],)).fetchone()
            if row is None: raise missing("Analysis job")
            if row["status"] in TERMINAL: raise ServiceError("job_state", "Job has already finished", 409)
            conn.execute("UPDATE analysis_jobs SET cancel_requested=1 WHERE id=?", (data["id"],))
            return True
        if op == "prepare_delete":
            plan = self._deletion_plan(conn, set(data["ids"]))
            if plan["ids"]:
                conn.execute("INSERT INTO session_deletion(slot,token,plan_json) VALUES(1,?,?)",
                             (data["token"], encode(plan)))
            existing = {r[0] for r in conn.execute("SELECT id FROM analysis_jobs")}
            return dict(plan=plan, missing=sorted(set(data["ids"]) - existing))
        if op == "commit_delete":
            entry = conn.execute("SELECT plan_json FROM session_deletion WHERE token=? AND committed=0",
                                 (data["token"],)).fetchone()
            if not entry:
                raise missing("Deletion")
            plan = json.loads(entry[0])
            if self._deletion_plan(conn, set(plan["ids"])) != plan:
                raise ServiceError("history_changed", "Dữ liệu liên quan đã thay đổi. Hãy thử lại.", 409)
            for key in plan["ids"]:
                self._delete_job(conn, key)
            conn.executemany("DELETE FROM replay_sources WHERE id=?", [(s["id"],) for s in plan["sources"]])
            conn.execute("UPDATE session_deletion SET committed=1 WHERE token=?", (data["token"],))
            return True
        if op == "finish_delete":
            conn.execute("DELETE FROM session_deletion WHERE token=?", (data["token"],))
            return True
        if op == "alert_create":
            row = conn.execute("SELECT d.*,j.status AS job_status FROM detections d JOIN analysis_jobs j ON j.id=d.job_id WHERE d.id=?", (data["detection_id"],)).fetchone()
            if row is None: raise missing("Detection")
            if row["job_status"] != "complete" or row["status"] != "predicted" or row["class_id"] not in (1, 2, 3):
                raise ServiceError("alert_evidence", "Manual review alerts require a completed non-Normal prediction with sufficient confidence", 409)
            if row['automatic_alert_id'] or conn.execute("SELECT 1 FROM alerts WHERE detection_id=?", (data["detection_id"],)).fetchone():
                raise ServiceError("alert_exists", "This detection already has a review alert", 409)
            if conn.execute("SELECT count(*) FROM alerts").fetchone()[0] >= 1000:
                raise ServiceError("alert_quota", "Alert retention limit reached", 507)
            evidence = {'attack_confirmed': False, 'score_mean': row['prediction_score'],
                        'model_checksum': row['model_checksum'], 'feature_schema_checksum': row['feature_schema_checksum'],
                        'samples': [{key: row[key] for key in ('source_row', 'source_timestamp', 'timestamp', 'prediction_score', 'feature_coverage')} ]}
            conn.execute("""INSERT INTO alerts(id,detection_id,job_id,mode,origin,status,severity,title,note,created_at,updated_at,
                class_id,predicted_label,sample_count,first_source_row,last_source_row,last_observed_at,evidence_status,
                basis,policy_severity,evidence_json,severity_overridden)
                VALUES (?,?,?,?,'manual_review','open',?,?,?,?,?,?,?,1,?,?,?,'valid','single_prediction',?,?,1)""", (
                data['id'], data['detection_id'], row['job_id'], row['mode'], data['severity'], data['title'], data['note'], now(), now(),
                row['class_id'], row['predicted_label'], row['source_row'], row['source_row'], row['timestamp'], data['severity'], encode(evidence)))
            audit(conn, data['id'], 'manual_created', now(), new_status='open', new_severity=data['severity'], note=data['note'])
            return data["id"]
        if op == "alert_update":
            row = conn.execute("SELECT * FROM alerts WHERE id=?", (data["id"],)).fetchone()
            if row is None: raise missing("Alert")
            state = data.get("status", row["status"])
            allowed = {"open": {"open", "investigating", "resolved"}, "investigating": {"open", "investigating", "resolved"}, "resolved": {"resolved", "open"}}
            if state not in allowed[row["status"]]: raise ServiceError("alert_state", "Reopen a resolved alert before investigating it", 409)
            severity = data.get('severity', row['severity'])
            override = row['severity_overridden'] or ('severity' in data and severity != row['severity'])
            if data.get('use_policy_severity'):
                if row['origin'] != 'automatic_policy':
                    raise ServiceError('alert_policy','Manual review alerts do not have an automatic priority policy',409)
                severity, override = row['policy_severity'], False
            reviewed = data.get('reviewed_sample_count', row['sample_count'])
            if reviewed > row['sample_count']:
                raise ServiceError('review_evidence','Cannot acknowledge observations that do not exist',409)
            conn.execute("UPDATE alerts SET status=?,severity=?,note=?,updated_at=?,reviewed_count=?,severity_overridden=? WHERE id=?", (
                state, severity, data.get("note", row["note"]), now(), max(row['reviewed_count'], reviewed) if 'status' in data else row['reviewed_count'], int(override), data["id"]))
            audit(conn, data['id'], 'review_updated', now(), old_status=row['status'], new_status=state,
                  old_severity=row['severity'], new_severity=severity, note=data.get('note', row['note']))
            return data["id"]
        if op == "report":
            job = conn.execute("SELECT status FROM analysis_jobs WHERE id=?", (data["job_id"],)).fetchone()
            if job is None: raise missing("Analysis job")
            if job["status"] != "complete": raise ServiceError("job_state", "Only completed analyses can be exported", 409)
            if conn.execute("SELECT count(*) FROM reports").fetchone()[0] >= 200:
                raise ServiceError("report_quota", "Report count limit reached", 507)
            conn.execute("INSERT INTO reports(id,job_id,path,bytes,created_at,status,scope,metadata_json,format) VALUES (?,?,?,?,?,'building',?,?,?)", (
                data["id"], data["job_id"], data["path"], 0, now(), data.get('scope', 'retained_detections'), encode(data["metadata"]), data.get('format', 'csv')))
            return data["id"]
        if op == "report_ready":
            conn.execute("UPDATE reports SET status='ready',bytes=?,metadata_json=? WHERE id=?", (data["bytes"], encode(data["metadata"]), data["id"]))
            return data["id"]
        if op == "delete_report":
            conn.execute("DELETE FROM reports WHERE id=?", (data["id"],))
            return True
        if op == 'source_create':
            if conn.execute('SELECT count(*) FROM replay_sources').fetchone()[0] >= 64:
                raise ServiceError('recording_quota', 'At most 64 recorded capture sources; remove an unused source first', 507)
            conn.execute('INSERT INTO replay_sources VALUES (?,?,?,?,?,?,?,?,?)', (data['id'], data['filename'], data['kind'],
                data['path'], data['bytes'], data['sha256'], now(), data['provenance'], encode(data['metadata'])))
            if data['provenance'] == 'application_live_capture':
                job_id = data['metadata']['capture_job_id']
                updated = conn.execute("""UPDATE analysis_jobs SET filename=?
                                          WHERE id=? AND mode='live' AND status='running'""",
                                       (data['filename'], job_id))
                if not updated.rowcount:
                    raise ServiceError('job_state', 'Recording has no active Live job', 409)
                conn.execute('UPDATE analysis_sessions SET name=? WHERE id=(SELECT session_id FROM analysis_jobs WHERE id=?)',
                             (data['filename'], job_id))
            return data['id']
        if op == 'source_delete':
            conn.execute('DELETE FROM replay_sources WHERE id=?', (data['id'],))
            return True
        if op == "maintenance":
            removed = self._prune(conn)
            conn.execute("PRAGMA incremental_vacuum(256)")
            return {"pruned_jobs": removed}
        raise ServiceError("database_operation", "Unknown internal database operation", 500)

    def read(self, operation: str, data=None):
        from .queries import query
        conn = sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=.25)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA query_only=ON")
            conn.execute("PRAGMA cache_size=-2048")
            conn.execute("BEGIN")
            return query(conn, operation, data or {})
        except sqlite3.OperationalError as exc:
            raise ServiceError("database_busy", "Database read is temporarily unavailable", 503) from exc
        finally:
            conn.close()
