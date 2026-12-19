"""One analysis thread, bounded admission including uploads and queued jobs."""

from contextlib import closing
from dataclasses import dataclass, replace
import queue
import threading
import time
import uuid

from ..core.analysis_errors import AnalysisError
from ..core.analysis_types import AnalysisConfig, check_cancel
from ..core.file_analysis import FileAnalyzer
from ..database.store import encode
from ..database.network import NetworkSink, vector_payload
from ..core.multilayer import CaptureSession
from .errors import ServiceError
from .evidence import EvidenceCache
from ..core.frame_view import csv_frames, network_fields, pack_frames


DEFAULT_SETTINGS = {"confidence_threshold": .6, "batch_size": 512, "theme": "dark", "page_size": 50}


@dataclass(slots=True)
class Job:
    slot: str
    lease: object
    cancel: threading.Event
    metadata_bytes: int
    mode: str
    network_config: dict
    session_key: object = None


class JobManager:
    def __init__(self, config, engine, db, storage, events):
        self.config, self.engine, self.db, self.storage, self.events = config, engine, db, storage, events
        self._lock = threading.RLock()
        self._slots = set()
        self._jobs = {}
        self._failures = {}
        self.evidence = EvidenceCache()
        self._metadata_bytes = 0
        self._queue = queue.Queue(maxsize=config.max_jobs)
        self._closing = False
        self._stream = None
        self.settings = dict(DEFAULT_SETTINGS)
        self.analyzer = FileAnalyzer(engine, AnalysisConfig(chunk_rows=512, max_csv_bytes=config.csv_upload_bytes), config.tshark_path)
        self._thread = threading.Thread(target=self._serve, name="file-analysis-worker", daemon=True)

    def start(self, settings=None):
        self.settings = dict(settings or DEFAULT_SETTINGS)
        self.engine.config = replace(self.engine.config, confidence_threshold=self.settings["confidence_threshold"], batch_size=self.settings["batch_size"])
        self._thread.start()

    def reserve(self):
        with self._lock:
            if self._closing or self._failures:
                raise ServiceError("analysis_unavailable", "Analysis service is stopping or has an unresolved persistence failure", 503)
            if self._stream is not None: raise ServiceError('stream_busy', 'Stop Live/Replay before submitting file jobs', 409)
            if len(self._slots) >= self.config.max_jobs:
                raise ServiceError("job_capacity", "Analysis/upload capacity reached; wait for an existing job", 429)
            slot = uuid.uuid4().hex
            self._slots.add(slot)
            return slot

    def release(self, slot):
        with self._lock: self._slots.discard(slot)

    def reserve_stream(self, key):
        with self._lock:
            if self._closing or self._failures: raise ServiceError('analysis_unavailable', 'Analysis persistence/service unavailable', 503)
            if self._stream is not None or self._slots: raise ServiceError('stream_busy', 'Wait for all jobs/uploads or the active Live/Replay session', 409)
            self._stream = key
            return dict(self.settings)

    def release_stream(self, key):
        with self._lock:
            if self._stream == key: self._stream = None

    def submit(self, slot, lease, layout, mode="auto", session_key=None):
        with self._lock:
            if slot not in self._slots or self._closing:
                raise ServiceError("analysis_unavailable", "Upload admission has expired", 503)
            network_config = self.db.read("network_config")
            payload = {"id": lease.id, "filename": lease.filename, "kind": lease.kind,
                "source_bytes": lease.written, "input_path": str(lease.path), "csv_layout": layout,
                "settings": {**self.settings, "network":network_config, "analysis_mode":mode}}
            metadata_bytes = len(encode(payload).encode("utf8"))
            if metadata_bytes > self.config.job_metadata_bytes or self._metadata_bytes + metadata_bytes > self.config.job_queue_bytes:
                raise ServiceError("job_capacity", "Job metadata byte budget reached", 429)
            self.db.write("create_job", payload)
            job = Job(slot, lease, threading.Event(), metadata_bytes, mode, network_config, session_key)
            self._jobs[lease.id] = job
            self._metadata_bytes += metadata_bytes
            lease.transferred = True
            self._queue.put_nowait(job)  # capacity includes uploads: a reserved slot guarantees this fits
        self.events.offer("job.updated", {"job_id": lease.id, "status": "queued"}, key=lease.id, mode="offline")
        return lease.id

    def update_network_settings(self, values):
        with self._lock:
            if self._slots or self._stream is not None:
                raise ServiceError("settings_busy", "Chờ tác vụ kết thúc trước khi lưu quy tắc mạng.", 409)
            return self.db.write("network_config", values)

    def update_settings(self, values):
        with self._lock:
            if self._slots or self._stream is not None:
                raise ServiceError("settings_busy", "Chờ tải tệp và phân tích hoàn tất trước khi lưu cấu hình xử lý.", 409)
            self.db.write("settings", values)
            self.settings = dict(values)
            self.engine.config = replace(self.engine.config, confidence_threshold=values["confidence_threshold"], batch_size=values["batch_size"])
        self.events.offer("settings.updated", {"settings": values})
        return dict(values)

    def cancel(self, key):
        self.db.write("cancel", {"id": key})
        with self._lock:
            job = self._jobs.get(key)
            if job: job.cancel.set()
        self.events.offer("job.cancel_requested", {"job_id": key}, key=key, mode="offline")

    def discard_sessions(self, keys):
        self.evidence.discard_many(keys)
        with self._lock:
            for key in keys:
                self._failures.pop(key, None)

    def stats(self):
        with self._lock:
            return {"admitted_uploads_and_jobs": len(self._slots), "capacity": self.config.max_jobs,
                    'stream_active': self._stream is not None,
                    "queued_jobs": self._queue.qsize(), "analysis_workers": 1,
                    "metadata_bytes": self._metadata_bytes, "metadata_budget_bytes": self.config.job_queue_bytes,
                    "worker_alive": self._thread.is_alive(), "persistence_failures": len(self._failures)}

    def overlay(self, record):
        with self._lock:
            error = self._failures.get(record["id"])
        if error:
            return {**record, "status": "failed", "persisted_status": record["status"],
                    "terminal_status_durable": False, "results_provisional": True, "error": error}
        return {**record, "terminal_status_durable": True}

    def stop(self):
        with self._lock:
            self._closing = True
            for job in self._jobs.values(): job.cancel.set()
        if self._thread.is_alive():
            self._thread.join(timeout=10)
            if self._thread.is_alive():
                raise ServiceError("analysis_shutdown", "Analysis worker has not stopped; cleanup cannot be claimed complete", 503)

    def _finish(self, key, status, summary, error):
        for attempt in range(5):
            try:
                result = self.db.write("finish", {"id": key, "status": status, "summary": summary, "error": error})
                self.events.offer('alerts.changed', {'job_id': key, 'reason': 'evidence_finalized', 'analysis_status': result},
                                  key='alerts.'+key, mode=summary.get('mode', 'offline'))
                if result != 'complete':
                    self.evidence.discard(key)
                return result
            except ServiceError as exc:
                if exc.code != "database_busy" or attempt == 4: raise
                time.sleep(.05)

    @staticmethod
    def _rule_records(run, chunk, records):
        """Address-rule assertions for this chunk, shaped like policy input.

        The classifier row for the same frame stays untouched; these are extra
        records carrying `rule_id`, which the policy routes separately. A frame
        the model already called impersonation is skipped because the model row
        is stronger evidence and would otherwise double-count the sample.
        """
        hits = getattr(run, "rule_hits", None)
        if hits is None or chunk.inference is None:
            return []
        by_row = {record["source_row"]: record for record in records}
        out = []
        for row, findings in hits().items():
            base = by_row.get(row)
            for finding in findings:
                if base and base.get("class_id") == 2 and base.get("status") == "predicted":
                    continue
                out.append({
                    "source_row": row,
                    "source_timestamp": base["source_timestamp"] if base else None,
                    "timestamp": base["timestamp"] if base else None,
                    "class_id": 2,
                    "predicted_label": "impersonation",
                    "prediction_score": None,
                    "status": "insufficient_data",
                    "available_features": 0,
                    "feature_coverage": 0.0,
                    "expected_class_id": None,
                    "class_probabilities": None,
                    "mode": "offline",
                    "rule_id": finding["rule"],
                    "rule_name": finding["reason"],
                    "rule_severity": finding["severity"],
                    "rule_expected": finding["expected"],
                    "rule_evidence": finding["evidence"],
                    "bssid": finding["bssid"],
                    "ssid": finding["ssid"],
                })
        return out

    def _serve(self):
        while True:
            try:
                job = self._queue.get(timeout=.1)
            except queue.Empty:
                if self._closing: return
                continue
            self._run(job)

    def _run(self, job):
        key = job.lease.id
        run = None
        summary = {"mode": "offline", "samples": 0, "source_bytes": job.lease.written}
        retained = 0
        status, error = "failed", None
        try:
            check_cancel(job.cancel)
            if not self.db.write("start", {"id": key}):
                raise AnalysisError("cancelled", "Job was cancelled before analysis started")
            self.events.offer("job.updated", {"job_id": key, "status": "running"}, key=key, mode="offline")
            analyzer = self.analyzer
            session = None if job.lease.kind == "csv" else CaptureSession(
                config=job.network_config, mode=job.mode, sink=NetworkSink(self.db, key, job.cancel),
                session_key=job.session_key)
            run = analyzer.run(job.lease.path, kind=job.lease.kind, cancel=job.cancel, session=session)
            run.expected_sha256 = job.lease.expected_sha256
            last_update = 0.0
            with closing(run.iter_chunks()) as chunks:
                for chunk in chunks:
                    check_cancel(job.cancel)
                    # All observed predictions reach the bounded policy, even
                    # after detailed history retention fills. No second model.
                    records = list(chunk.rows())
                    rule_records = self._rule_records(run, chunk, records)
                    if records or rule_records or time.monotonic() - last_update >= 1:
                        frames = (csv_frames(chunk.raw_csv, len(records)) if getattr(chunk, 'raw_csv', None) is not None
                                  else getattr(chunk, 'frames', ()))
                        appended = self.db.write("append_batch", {"id": key, "records": records, "rule_records": rule_records, "progress": chunk.progress,
                            "networks": [network_fields(frame) for frame in frames],
                            "frames": pack_frames(frames) if retained < self.config.max_detections_per_job else [],
                            "summary": run.summary if session else None,
                            "vectors": vector_payload(chunk.inference),
                            "model_checksum": chunk.inference.model_checksum if chunk.inference else None,
                            "feature_schema_checksum": chunk.inference.feature_schema_checksum if chunk.inference else None})
                        retained += appended['retained_rows']
                        n = appended['retained_rows']
                        self.evidence.put(key, records, chunk.inference, n, frames)
                        self.publish_alert_changes(key, 'offline', appended['alert_changes'])
                        last_update = time.monotonic()
                        self.events.offer("job.progress", {"job_id": key, **chunk.progress}, key=key, mode="offline")
            check_cancel(job.cancel)
            summary = run.summary
            status = "complete"
        except Exception as exc:
            if run is not None: summary = run.summary
            status = "cancelled" if getattr(exc, "code", None) == "cancelled" else "failed"
            message = "Đã hủy phân tích. Kết quả tạm không được dùng để kết luận." if status == "cancelled" else str(exc)[:4096]
            error = {"code": getattr(exc, "code", "analysis_failed"), "message": message}
        finally:
            if job.session_key:
                job.session_key.close()
            summary["source"] = job.lease.filename
            summary["mode"] = "offline"
            # Finish closing the owned snapshot before a terminal status can be read.
            try:
                self.storage.discard(job.lease)
                summary["input_copy_retained"] = False
            except Exception as exc:
                status = "failed"
                summary["input_copy_retained"] = True
                error = {"code": "upload_cleanup_failed", "message": str(exc)[:4096]}
                with self._lock:
                    self._failures[key] = error
            summary["retained_detections"] = retained if status == "complete" else 0
            summary["detail_retention_policy"] = "first_n_records; full-file counts remain in this summary"
            try:
                status = self._finish(key, status, summary, error)
            except Exception as exc:
                status = "failed"
                error = {"code": "terminal_persistence_failed", "message": str(exc)[:4096]}
                with self._lock: self._failures[key] = error
            with self._lock:
                self._jobs.pop(key, None)
                self._metadata_bytes -= job.metadata_bytes
                self._slots.discard(job.slot)
            self.events.offer("job.updated", {"job_id": key, "status": status, "retained_rows": retained if status == "complete" else 0,
                                               "error": error}, key=key, mode="offline")

    def publish_alert_changes(self, key, mode, changes):
        if changes['count']:
            self.events.offer('alerts.changed', {'job_id': key, **changes, 'evidence_status': 'provisional'},
                              key='alerts.'+key, mode=mode)
