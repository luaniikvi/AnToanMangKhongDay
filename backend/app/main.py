"""Local API, SOC UI and evidence-based triage. Startup never trains/captures."""

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import logging
import threading
from pathlib import Path
import time
from typing import Annotated, Literal
from uuid import UUID, uuid4

import anyio
from fastapi import FastAPI, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from starlette.requests import ClientDisconnect
from starlette.responses import FileResponse, JSONResponse
from starlette.staticfiles import StaticFiles

from file_manager import ID_TO_LABEL, MODEL_PATH
from .api.guard import LocalGuard
from .api.network import router as network_router
from .core.session_key import SessionKeys
from .core.network_ai import get_network_model
from .api.presentation import router as presentation_router
from .core import wireless as wireless_views
from .api.schemas import DeleteSessions, AlertCreate, AlertStatus, AlertUpdate, AlertOrigin, EvidenceStatus, CaptureStart, JobStatus, Mode, PredictionStatus, ReplayStart, ReportCreate, ReportFormat, ReportScope, Settings, Severity, StreamStop
from .core.analysis_errors import AnalysisError
from .core.errors import PredictionError
from .core.evaluation import cached_evaluation
from .core.inference import get_inference_engine
from .database.store import Store
from .server_config import ServerConfig
from .services.errors import ServiceError
from .services.events import EventHub, wire
from .services.jobs import JobManager
from .services.previews import Previews
from .core.file_preview import inspect_upload
from .core.analysis_types import check_cancel
from .core.file_analysis import _input_hash
from .services.process_lock import ProcessLock
from .services.reports import Reports
from .services.report_summary import report_identity
from .services.pdf_report import capabilities as report_capabilities
from .services.defense import catalogue as playbook_catalogue, playbook, recommendations
from .core.threat_policy import policy_info
from .services.storage import SessionDeletion, Storage, validate_filename
from .services.recordings import Recordings
from .services.streaming import Streaming

log = logging.getLogger("wifi_sentinel")
Limit = Annotated[int, Query(ge=1, le=200)]
Offset = Annotated[int, Query(ge=0, le=1_000_000)]


def timestamp(value):
    if value is None: return None
    if value.tzinfo is None:
        raise ServiceError("time_filter", "Time filters require an explicit timezone", 422)
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds")


def time_range(from_time, to_time):
    start, end = timestamp(from_time), timestamp(to_time)
    if start and end and start > end:
        raise ServiceError("time_filter", "from_time must be before to_time", 422)
    return start, end


class Runtime:
    def __init__(self, config, engine):
        self.config, self.engine = config, engine
        self.db = Store(config)
        self.keys = SessionKeys()
        self.previews = Previews(self)
        self.storage = None
        self.jobs = None
        self.events = EventHub(config)
        self.reports = None
        self.recordings = None
        self.streaming = None
        self.io_slots = asyncio.Semaphore(4)
        self.wireless_slot = asyncio.Semaphore(1)
        self.started = time.monotonic()
        self._dashboard_revision = 0
        self._dashboard = None
        self.maintenance_task = None

    async def work(self, function, *args, **kwargs):
        async with self.io_slots:
            return await asyncio.to_thread(function, *args, **kwargs)

    async def dashboard(self):
        while True:
            revision = self._dashboard_revision
            cached = self._dashboard
            if cached and cached[0] == revision and time.monotonic() - cached[1] < 1:
                snapshot = cached[2]
                break
            snapshot = await self.work(self.db.read, "dashboard")
            if revision == self._dashboard_revision:
                self._dashboard = (revision, time.monotonic(), snapshot)
                break
        live = self.streaming.status('live') if self.streaming else None
        replay = self.streaming.status('replay') if self.streaming else None
        current = live if live and live['active'] else replay if replay and replay['active'] else None
        return {**snapshot, "resource_state": self.jobs.stats(),
                'current_stream': current, 'packet_rate': live['packet_rate'] if live and live['active'] else None,
                'live_monitoring': live['status'] if live else 'initializing',
                'stream_sessions': [s['session_id'] for s in (live, replay) if s and s.get('session_id')]}

    def invalidate(self):
        self._dashboard_revision += 1
        self._dashboard = None

    def delete_sessions(self, keys):
        # A stream can be terminal in SQL just before its worker has released
        # the capture and published the final state. Leave it alone until idle.
        active = {s["session_id"] for s in (self.streaming.status("live"), self.streaming.status("replay"))
                  if s["active"]} & keys
        result = self.deletion.delete(keys - active)
        result["skipped"].extend(sorted(active))
        deleted = set(result["deleted"])
        if deleted:
            self.jobs.discard_sessions(deleted)
            self.streaming.discard_sessions(deleted)
            self.invalidate()
            self.events.offer("history.changed", {"operation": "deleted", "count": len(deleted)})
        return result

    async def maintenance(self):
        try:
            while True:
                await asyncio.sleep(30)
                try:
                    await self.previews.expire()
                    await self.work(self.deletion.retry_cleanup)
                    result = await self.work(self.db.write, "maintenance")
                    if result["pruned_jobs"]:
                        self.invalidate()
                        self.events.offer("history.changed", result)
                except (ServiceError, OSError) as exc:
                    log.warning("Database maintenance deferred: %s", exc)
        except asyncio.CancelledError:
            return


class PinnedReportResponse(FileResponse):
    def __init__(self, path, storage, **kwargs):
        self.storage = storage
        self.report_path = path
        super().__init__(path, **kwargs)

    async def __call__(self, scope, receive, send):
        self.storage.pin(self.report_path)
        try:
            await super().__call__(scope, receive, send)
        finally:
            self.storage.unpin(self.report_path)


def create_app(config: ServerConfig | None = None, *, engine=None):
    config = config or ServerConfig()

    @asynccontextmanager
    async def lifespan(app):
        lock = ProcessLock(config.runtime_dir)
        runtime = Runtime(config, engine or get_inference_engine())
        acquired = False
        db_started = False
        try:
            await runtime.work(lock.acquire)
            acquired = True
            await runtime.work(runtime.db.start)
            db_started = True
            runtime.storage = await runtime.work(Storage, config)
            runtime.recordings = Recordings(config, runtime.db, runtime.storage)
            runtime.reports = Reports(config, runtime.db, runtime.storage, runtime.events)
            runtime.deletion = SessionDeletion(runtime.db, runtime.storage, runtime.recordings, runtime.reports)
            await runtime.work(runtime.deletion.recover)
            recovery = await runtime.work(runtime.db.write, "recover")
            await runtime.work(runtime.db.write, "maintenance")
            await runtime.work(runtime.storage.recover, recovery["inputs"])
            await runtime.work(runtime.recordings.recover)
            await runtime.work(runtime.reports.recover, recovery["building_reports"])
            await runtime.work(runtime.engine.load)
            saved = await runtime.work(runtime.db.read, "settings")
            settings = Settings.model_validate(saved or {}).model_dump()
            await runtime.work(runtime.db.write, "settings", settings)
            runtime.jobs = JobManager(config, runtime.engine, runtime.db, runtime.storage, runtime.events)
            runtime.reports.evidence = runtime.jobs.evidence
            await runtime.work(runtime.jobs.start, settings)
            runtime.streaming = Streaming(config, runtime.engine, runtime.db, runtime.storage, runtime.jobs, runtime.recordings, runtime.events)
            info = await runtime.work(runtime.engine.model_info)
            await runtime.work(runtime.db.write, "model", {"checksum": info["checksums"]["wifi_ids_lgbm.pkl"], "info": info})
            network_info = await runtime.work(lambda: get_network_model().status())
            if network_info.get("ready"):
                await runtime.work(runtime.db.write, "model", {"checksum": network_info["model_checksum"],
                    "info": {k:v for k,v in network_info.items() if k != "evaluation"}})
            runtime.events.start()
            runtime.maintenance_task = asyncio.create_task(runtime.maintenance(), name="database-maintenance")
            app.state.runtime = runtime
            yield
        finally:
            runtime.keys.close()
            await runtime.previews.expire(all_entries=True)
            if runtime.maintenance_task is not None:
                runtime.maintenance_task.cancel()
                await runtime.maintenance_task
            try:
                try:
                    if runtime.streaming is not None: await runtime.work(runtime.streaming.close)
                finally:
                    if runtime.jobs is not None: await runtime.work(runtime.jobs.stop)
            finally:
                try:
                    await runtime.events.close()
                finally:
                    try:
                        if db_started or runtime.db._thread.is_alive(): await runtime.work(runtime.db.close)
                    finally:
                        if acquired: await runtime.work(lock.close)

    # No CDN-backed Swagger/ReDoc UI in this local-first API-only phase.
    app = FastAPI(title="WiFi Sentinel AI", version="0.8.0", lifespan=lifespan, docs_url=None, redoc_url=None)
    app.add_middleware(CORSMiddleware, allow_origins=list(config.origins), allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
                       allow_headers=["Content-Type"], expose_headers=["Content-Disposition"])
    app.add_middleware(LocalGuard, config=config)
    static_root = Path(__file__).with_name("static")
    app.mount("/static", StaticFiles(directory=static_root), name="static")
    app.include_router(presentation_router)
    app.include_router(network_router)

    @app.exception_handler(ServiceError)
    async def service_error(request, exc):
        return JSONResponse({"error": {"code": exc.code, "message": str(exc)}}, status_code=exc.status)

    @app.exception_handler(AnalysisError)
    async def source_error(request, exc):
        return JSONResponse({'error': {'code': exc.code, 'message': str(exc)[:4096]}}, status_code=422)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        if request.url.path == "/api/network/keys":
            return JSONResponse({"error":{"code":"key_format","message":"Kiểm tra phạm vi và định dạng khóa phiên TK."}}, status_code=422)
        details = [{"loc": list(error["loc"]), "message": error["msg"][:256], "type": error["type"]} for error in exc.errors()[:10]]
        return JSONResponse({"error": {"code": "validation_error", "message": "Request validation failed", "details": details}}, status_code=422)

    @app.exception_handler(Exception)
    async def unexpected_error(request, exc):
        log.error("Backend request failed", exc_info=exc)
        return JSONResponse({"error": {"code": "internal_error", "message": "Request failed; no prediction or success was fabricated"}}, status_code=500)

    def runtime(request):
        return request.app.state.runtime

    @app.get("/")
    async def root():
        return FileResponse(static_root / "index.html", media_type="text/html", headers={"Cache-Control": "no-store"})

    @app.get("/api")
    async def api_metadata():
        return {"application": "WiFi Sentinel AI", "phase": 7, "api_schema": "/openapi.json", "dashboard_ui": "/"}

    @app.get("/api/health")
    async def health(request: Request):
        rt = runtime(request)
        database = await rt.work(rt.db.stats)
        storage = await rt.work(rt.storage.stats)
        jobs = rt.jobs.stats()
        live, replay = rt.streaming.status('live'), rt.streaming.status('replay')
        current_mode = 'live' if live['active'] else 'replay' if replay['active'] else 'offline'
        return {"status": "degraded" if jobs["persistence_failures"] or rt.streaming._failed else "ok", "phase": 7, "mode": current_mode,
                "uptime_seconds": time.monotonic() - rt.started, "model_loaded": True, "database": database,
                "storage": storage, "jobs": jobs, "websocket": rt.events.stats(),
                "features": {"frontend": True, "csv": True, "pcap": True, "websocket": True, "manual_review_alerts": True,
                             "automatic_alert_policy": True, "live": True, "replay": True, 'pdf_reports':report_capabilities()['pdf']},
                'capture_path_verified': live['capture_verified']}

    @app.get("/api/model/info")
    async def model_info(request: Request):
        rt = runtime(request)
        return await rt.work(rt.engine.model_info)

    @app.get("/api/model/metrics")
    async def model_metrics(request: Request):
        rt = runtime(request)
        info = await rt.work(rt.engine.model_info)
        return {"source": "saved_training_metadata", "recorded": info["recorded_training_metadata"],
                "independent_evaluation_performed": False, "current_network_accuracy": None}

    async def receive_file(request, rt, filename, kind, state=None):
        content_type = request.headers.get("content-type", "").split(";", 1)[0].lower()
        if content_type not in {"application/octet-stream", "application/vnd.tcpdump.pcap", "application/x-pcapng", "text/csv"}:
            # A dropped PDF/ZIP should have the same extension diagnostic with or without a MIME hint.
            validate_filename(filename, kind)
            raise ServiceError("content_type", "Gửi trực tiếp nội dung tệp CSV, PCAP hoặc PCAPNG.", 415)
        if request.headers.get("content-encoding", "identity") != "identity":
            raise ServiceError("content_encoding", "Không nhận nội dung tải lên đã nén. Hãy chọn tệp gốc.", 415)
        declared = int(request.headers["content-length"]) if "content-length" in request.headers else None
        lease = await rt.work(rt.storage.acquire, filename, kind, declared)
        stop = asyncio.create_task(state.stopped.wait()) if state else None
        try:
            stream = request.stream()
            try:
                async with asyncio.timeout(config.upload_timeout_seconds):
                    while True:
                        try:
                            if stop is None:
                                chunk = await asyncio.wait_for(anext(stream), timeout=config.upload_idle_seconds)
                            else:
                                read = asyncio.create_task(anext(stream))
                                try:
                                    done, _ = await asyncio.wait((read, stop), timeout=config.upload_idle_seconds,
                                                                 return_when=asyncio.FIRST_COMPLETED)
                                    check_cancel(state.cancel)
                                    if not done:
                                        raise asyncio.TimeoutError
                                    chunk = read.result()
                                finally:
                                    read.cancel()
                                    await asyncio.gather(read, return_exceptions=True)
                        except StopAsyncIteration:
                            break
                        if chunk:
                            await rt.work(rt.storage.append, lease, chunk)
            except asyncio.TimeoutError as exc:
                raise ServiceError("upload_timeout", "Tải tệp quá thời gian cho phép. Bản tạm đã được hủy.", 408) from exc
            except ClientDisconnect as exc:
                raise ServiceError("upload_disconnected", "Kết nối tải tệp đã đóng.", 400) from exc
            finally:
                await stream.aclose()
            await rt.work(rt.storage.finish, lease)
            return lease
        except BaseException:
            await rt.work(rt.storage.discard, lease)
            raise
        finally:
            if stop:
                stop.cancel()

    async def upload(request, filename, kind, layout, *, recording=False, analysis_mode="auto", preview_id=None):
        rt = runtime(request)
        slot = rt.jobs.reserve()
        lease = session_key = None
        try:
            if preview_id is None:
                lease = await receive_file(request, rt, filename, kind)
            else:
                state = await rt.previews.claim(preview_id)
                lease, analysis_mode = state.lease, state.mode
                kind = "csv" if lease.kind == "csv" else "pcap"
                try:
                    checksum = await rt.work(_input_hash, lease.path, state.cancel, lease.written)
                except (AnalysisError, OSError):
                    checksum = None
                if not checksum or checksum != lease.expected_sha256:
                    raise ServiceError("input_changed", "Tệp đã thay đổi sau khi kiểm tra. Hãy chọn lại tệp.", 409)
            # Once handoff begins, finish it even if the HTTP caller disconnects.
            token = request.headers.get("x-session-token")
            if token is not None:
                if recording or kind != "pcap" or analysis_mode != "auto":
                    raise ServiceError("key_scope", "Khóa chỉ áp dụng cho một tệp capture ngoại tuyến ở chế độ tự động.", 422)
                session_key = rt.keys.claim(token)
            task = asyncio.create_task(rt.work(rt.recordings.register, lease) if recording else
                                       rt.work(rt.jobs.submit, slot, lease, layout, analysis_mode, session_key))
            try:
                key = await asyncio.shield(task)
            except asyncio.CancelledError:
                await task
                raise
            rt.invalidate()
            if recording:
                rt.events.offer('sources.updated', {'source_id': key['id']}, mode='replay')
                return key
            return {"id": key, "session_id": key, "mode": "offline", "job_url": f"/api/analysis/jobs/{key}"}
        finally:
            if lease is None or not lease.transferred:
                if session_key: session_key.close()
                if lease is not None: await rt.work(rt.storage.discard, lease)
                rt.jobs.release(slot)
            elif recording: rt.jobs.release(slot)

    binary_body = {"requestBody": {"required": True, "content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}}}

    @app.post("/api/analysis/preview/{key}", openapi_extra=binary_body)
    async def preview_file(request: Request, key: UUID, filename: Annotated[str, Query(min_length=1, max_length=200)],
                           analysis_mode: Literal["auto", "network", "wireless"] = "auto"):
        rt = runtime(request)
        kind = "csv" if Path(filename).suffix.lower() == ".csv" else "pcap"
        state = rt.previews.begin(key.hex, "auto" if kind == "csv" else analysis_mode)
        try:
            state.lease = await receive_file(request, rt, filename, kind, state)
            check_cancel(state.cancel)
            work = asyncio.create_task(rt.work(inspect_upload, state.lease, rt.engine, config, state.mode, state.cancel))
            try:
                while not work.done():
                    await asyncio.wait((work,), timeout=.2)
                    if await request.is_disconnected():
                        state.cancel.set()
                result = work.result()
            finally:
                if not work.done():
                    state.cancel.set()
                    await asyncio.gather(work, return_exceptions=True)
            check_cancel(state.cancel)
            if result["can_start"]:
                state.lease.expected_sha256 = result["sha256"]
                state.deadline = time.monotonic() + rt.previews.ttl
            return dict(result, id=key.hex, expires_in=rt.previews.ttl if state.deadline else None)
        finally:
            if state.deadline is None:
                if rt.previews.entries.get(key.hex) is state:
                    rt.previews.entries.pop(key.hex)
                if state.lease:
                    await rt.work(rt.storage.discard, state.lease)

    @app.delete("/api/analysis/preview/{key}")
    async def cancel_preview(request: Request, key: UUID):
        await runtime(request).previews.discard(key.hex)
        return {"id": key.hex, "status": "cancelled"}

    @app.post("/api/analysis/preview/{key}/start", status_code=202)
    async def start_preview(request: Request, key: UUID):
        return await upload(request, None, None, "auto", preview_id=key.hex)

    @app.post("/api/analyze/csv", status_code=202, openapi_extra=binary_body)
    async def analyze_csv(request: Request, filename: Annotated[str, Query(min_length=1, max_length=200)],
                          csv_layout: Literal["awid", "features", "auto"] = "auto"):
        return await upload(request, filename, "csv", "auto")

    @app.post("/api/analyze/pcap", status_code=202, openapi_extra=binary_body)
    async def analyze_pcap(request: Request, filename: Annotated[str, Query(min_length=1, max_length=200)],
                           analysis_mode: Literal["auto","network","wireless"] = "auto"):
        return await upload(request, filename, "pcap", "awid", analysis_mode=analysis_mode)

    @app.post('/api/replay/sources', status_code=201, openapi_extra=binary_body)
    async def add_recorded_source(request: Request, filename: Annotated[str, Query(min_length=1, max_length=200)]):
        return await upload(request, filename, 'pcap', 'awid', recording=True)

    @app.get('/api/replay/sources')
    async def recorded_sources(request: Request, limit: Limit = 50, offset: Offset = 0):
        rt = runtime(request)
        return await rt.work(rt.db.read, 'sources', {'limit': limit, 'offset': offset})

    @app.delete('/api/replay/sources/{key}')
    async def remove_recorded_source(request: Request, key: UUID):
        rt = runtime(request)
        await rt.work(rt.recordings.remove, key.hex)
        rt.events.offer('sources.updated', {'source_id': key.hex}, mode='replay')
        return {'id': key.hex, 'deleted': True}

    @app.get("/api/analysis/jobs")
    async def jobs(request: Request, limit: Limit = 50, offset: Offset = 0, status: JobStatus | None = None,
                   mode: Mode | None = None, session_list: bool = False, network_only: bool = False,
                   q: Annotated[str | None, Query(max_length=128)] = None):
        rt = runtime(request)
        result = await rt.work(rt.db.read, "jobs", {"limit": limit, "offset": offset, "status": status,
                                                   "mode": mode, "session_list": session_list, "network_only": network_only, "q": q})
        result["items"] = [rt.jobs.overlay(row) for row in result["items"]]
        return result

    @app.get("/api/analysis/jobs/{key}")
    async def job(request: Request, key: UUID):
        rt = runtime(request)
        return rt.jobs.overlay(await rt.work(rt.db.read, "job", {"id": key.hex}))

    @app.post("/api/analysis/jobs/{key}/cancel", status_code=202)
    async def cancel_job(request: Request, key: UUID):
        rt = runtime(request)
        record = await rt.work(rt.db.read, 'job', {'id': key.hex})
        await rt.work(rt.streaming.cancel_job, key.hex)
        await rt.work(rt.jobs.cancel, key.hex)
        return {"id": key.hex, "cancel_requested": True, "mode": record['mode']}

    @app.post("/api/analysis/jobs/delete")
    async def delete_sessions(request: Request, body: DeleteSessions):
        rt = runtime(request)
        return await rt.work(rt.delete_sessions, {key.hex for key in body.ids})

    @app.delete("/api/analysis/jobs/{key}")
    async def delete_job(request: Request, key: UUID):
        rt = runtime(request)
        result = await rt.work(rt.delete_sessions, {key.hex})
        if result["missing"]:
            raise ServiceError("not_found", "Phiên không còn tồn tại.", 404)
        if result["skipped"]:
            raise ServiceError("job_state", "Cần dừng phiên đang chạy trước khi xóa.", 409)
        return {"deleted": key.hex, "cleanup_pending": result["cleanup_pending"]}

    @app.get("/api/analysis/sessions")
    async def sessions(request: Request, limit: Limit = 50, offset: Offset = 0, mode: Mode | None = None):
        rt = runtime(request)
        return await rt.work(rt.db.read, "sessions", {"limit": limit, "offset": offset, "mode": mode})

    @app.get("/api/analysis/sessions/{key}")
    async def session(request: Request, key: UUID):
        rt = runtime(request)
        return await rt.work(rt.db.read, "session", {"id": key.hex})

    sections = Literal['frames','aps','devices']
    if wireless_views.ENABLE_AP_REVIEW:
        from .api.schemas import ApprovedList
        sections = Literal['frames','aps','devices','rules']

        @app.get('/api/wireless/approved')
        async def approved(request: Request):
            rt = runtime(request)
            return await rt.work(rt.db.read, 'approved_aps')

        @app.put('/api/wireless/approved')
        async def save_approved(request: Request, body: ApprovedList):
            rt = runtime(request)
            return await rt.work(rt.db.write, 'approved_aps', body.model_dump())

    @app.get('/api/analysis/jobs/{key}/wireless')
    async def wireless(request: Request, key: UUID, offset: Offset = 0,
                       section: sections='frames',
                       kind: Literal['Management','Control','Data'] | None = None,
                       q: Annotated[str, Query(max_length=96)]=''):
        rt = runtime(request)
        async with rt.wireless_slot:
            job = await rt.work(rt.db.read, 'job', {'id':key.hex})
            if job['status']!='complete':
                raise ServiceError('not_final','Chờ phiên phân tích hoàn tất.',409)
            records, times = await rt.work(rt.db.read, 'observations', {'job_id':key.hex})
            profiles = []
            if wireless_views.ENABLE_AP_REVIEW:
                profiles = (await rt.work(rt.db.read, 'approved_aps'))['items']
            return await rt.work(wireless_views.overview, rt.jobs.evidence, key.hex, records, times,
                                 profiles, q, kind, offset, section)

    @app.get("/api/detections/{key}/explanation")
    async def explanation(request: Request, key: int):
        return await explain_sample(runtime(request), key)

    async def explain_sample(rt, key, job_id=None):
        if not 0 < key < 2**63:
            raise ServiceError('invalid_id', 'ID không hợp lệ', 422)
        row = await rt.work(rt.db.read, 'detection', {'id': key})
        if job_id is not None and row["job_id"] != job_id:
            raise ServiceError("report_example", "Mẫu đã chọn thuộc phiên khác.", 409)
        if row['results_provisional']:
            raise ServiceError('not_final', 'Chờ phiên phân tích hoàn tất.', 409)
        vector, frame = rt.jobs.evidence.get(row['job_id'], row['source_row'])
        if not frame:
            frame = await rt.work(rt.db.read, "wireless_observation", {"id": key})
        if (row["feature_schema_checksum"] != rt.engine.schema.checksum or
                row["model_checksum"] != rt.engine.model_info()["checksums"].get(Path(MODEL_PATH).name)):
            return dict(detection=row, frame=frame, explanation=None,
                        notice="Mô hình hoặc lược đồ đã thay đổi từ khi phân tích phiên.")
        if vector is None:
            saved = await rt.work(rt.db.read, "analysis_vectors", {
                "job_id": row["job_id"], "after": row["source_row"] - 1, "limit": 1})
            if saved and saved[0][0] == row["source_row"]:
                vector = saved[0][1]
        result = {'detection': row, 'frame': frame, 'explanation': None}
        if vector is None:
            result['notice'] = 'Không còn đầu vào trong bộ nhớ. Hãy phân tích lại file để xem XAI.'
        elif row['class_id'] is None:
            result['notice'] = 'Không đủ dữ liệu để phân loại.'
        elif not all(isinstance((row.get('class_probabilities') or {}).get(label), (int, float))
                     for label in ID_TO_LABEL.values()):
            result['notice'] = 'Thiếu bộ điểm bốn lớp để đối chiếu giải thích với dự đoán đã lưu.'
        else:
            try:
                result['explanation'] = await rt.work(rt.engine.explain, vector, row['class_probabilities'])
            except PredictionError as exc:
                raise ServiceError('explanation_invalid', str(exc), 409) from exc
        return result

    @app.get("/api/detections")
    @app.get("/api/history")
    async def detections(request: Request, limit: Limit = 50, offset: Offset = 0, job_id: UUID | None = None,
                         flagged: bool = False,
                         expected_class_id: Annotated[int | None, Query(ge=0, le=3)] = None,
                         comparison: Literal['correct','wrong','fp','fn','flood_miss'] | None = None,
                         ascending: bool = False,
                         class_id: Annotated[int | None, Query(ge=0, le=3)] = None, mode: Mode | None = None,
                         severity: Severity | None = None,
                         status: PredictionStatus | None = None, from_time: datetime | None = None, to_time: datetime | None = None,
                         include_provisional: bool = False, q: Annotated[str | None, Query(max_length=128)] = None):
        rt = runtime(request)
        start, end = time_range(from_time, to_time)
        return await rt.work(rt.db.read, "detections", {"limit": limit, "offset": offset,
            "flagged": flagged, "expected_class_id": expected_class_id, "comparison": comparison, "ascending": ascending,
            "job_id": job_id.hex if job_id else None, "class_id": class_id, "mode": mode, "status": status,
            "severity": severity, "include_filename": request.url.path.endswith("/history"),
            "from_time": start, "to_time": end, "include_provisional": include_provisional, 'q':q})

    @app.get('/api/threat-policy')
    async def threat_policy():
        return {'implemented':True, 'policy':policy_info(), 'alert_limit':1000,
                'review_actions_per_alert':20, 'recommendations':{str(key):recommendations(key) for key in (1,2,3)},
                'evidence_states':['provisional','valid','invalidated'],
                'lifecycle':'Open / Investigating / Resolved; new evidence preserves review state and flags activity after review'}

    @app.get('/api/playbooks')
    async def playbooks():
        return {'version': 'playbook-v1', 'classes': playbook_catalogue(),
                'scope': 'Hướng dẫn phòng thủ gắn với nhãn phân loại, không phải kết luận tấn công đã xác minh.'}

    @app.get('/api/playbooks/{class_id}')
    async def playbook_one(class_id: int):
        if class_id not in (0, 1, 2, 3):
            raise ServiceError('not_found', 'Playbook is only defined for classes 0-3', 404)
        return playbook(class_id)

    @app.get('/api/model/evaluation')
    async def model_evaluation(request: Request, sample: Annotated[int | None, Query(ge=1000, le=575_000)] = 120_000):
        rt = runtime(request)
        try:
            return await rt.work(cached_evaluation, rt.engine, sample=sample)
        except PredictionError as exc:
            raise ServiceError("evaluation_unavailable",
                               "Chưa thể đánh giá AWID. Kiểm tra tập kiểm thử đã tiền xử lý và thứ tự 75 đặc trưng.", 409) from exc

    @app.get('/api/analysis/jobs/{key}/explanations')
    async def job_explanations(request: Request, key: UUID):
        rt = runtime(request)
        record = await rt.work(rt.db.read, 'job', {'id': key.hex})
        summary = record.get('summary') or {}
        return {
            'job_id': key.hex, 'status': record['status'],
            'results_provisional': record['status'] != 'complete',
            'method': 'exact_tree_shap', 'version': 'tree-shap-v1',
            'units': 'log-odds margin (not probability)',
            'explanation_status': summary.get('explanation_status'),
            'candidate_limit': 24,
            'thresholds': {'minimum_score': .80, 'classes': ['flooding', 'impersonation', 'injection']},
            'items': summary.get('explanations') or [],
            'note': 'Shapley values explain the model output for a specific packet; they do not prove an attack.',
        }

    @app.get("/api/dashboard/stats")
    async def dashboard(request: Request):
        return await runtime(request).dashboard()

    @app.get("/api/alerts")
    async def alerts(request: Request, limit: Limit = 50, offset: Offset = 0, status: AlertStatus | None = None,
                     severity: Severity | None = None, mode: Mode | None = None,
                     class_id: Annotated[int | None, Query(ge=1, le=3)] = None,
                     origin: AlertOrigin | None = None, evidence_status: EvidenceStatus | None = None,
                     job_id: UUID | None = None, q: Annotated[str | None, Query(max_length=128)] = None,
                     by_detection: bool = False, ascending: bool = False, attention: bool = False,
                     from_time: datetime | None = None, to_time: datetime | None = None):
        rt = runtime(request)
        start, end = time_range(from_time, to_time)
        return await rt.work(rt.db.read, "alerts", {"limit":limit, "offset":offset, "status":status, "severity":severity,
            "mode":mode, "class_id":class_id, 'origin':origin, 'evidence_status':evidence_status,
            'by_detection':by_detection, 'ascending':ascending, 'attention':attention,
            'job_id':job_id.hex if job_id else None, 'q':q, 'from_time':start, 'to_time':end})

    @app.get("/api/alerts/{key}")
    async def alert(request: Request, key: UUID):
        rt = runtime(request)
        return await rt.work(rt.db.read, "alert", {"id": key.hex})

    @app.post("/api/alerts", status_code=201)
    async def create_alert(request: Request, body: AlertCreate):
        rt = runtime(request)
        key = uuid4().hex
        await rt.work(rt.db.write, "alert_create", {"id": key, **body.model_dump()})
        result = await rt.work(rt.db.read, "alert", {"id": key})
        rt.invalidate()
        rt.events.offer("alert.updated", {"alert_id": key, "origin": "manual_review", "status": result["status"]}, key=key, mode=result["mode"])
        return result

    @app.patch("/api/alerts/{key}")
    async def update_alert(request: Request, key: UUID, body: AlertUpdate):
        rt = runtime(request)
        await rt.work(rt.db.write, "alert_update", {"id": key.hex, **body.model_dump(exclude_none=True)})
        result = await rt.work(rt.db.read, "alert", {"id": key.hex})
        rt.invalidate()
        rt.events.offer("alert.updated", {"alert_id": key.hex, "status": result["status"], "origin": result["origin"]}, key=key.hex, mode=result["mode"])
        return result

    @app.get("/api/reports")
    async def reports(request: Request, limit: Limit = 50, offset: Offset = 0, job_id: UUID | None = None,
                      format: ReportFormat | None = None, scope: ReportScope | None = None):
        rt = runtime(request)
        return await rt.work(rt.db.read, "reports", {"limit": limit, "offset": offset,
            'job_id':job_id.hex if job_id else None, 'format':format, 'scope':scope})

    @app.get('/api/reports/capabilities')
    async def formats():
        return report_capabilities()

    @app.post("/api/reports", status_code=201)
    async def create_report(request: Request, body: ReportCreate):
        rt = runtime(request)
        example = None
        if body.detection_id is not None:
            example = await explain_sample(rt, body.detection_id, body.job_id.hex)
            if not example.get("explanation"):
                raise ServiceError("report_example", example["notice"], 409)
        model = await rt.work(rt.engine.model_info) if body.layout == "ai_summary" else None
        cancelled = threading.Event()
        work = asyncio.create_task(rt.work(
            rt.reports.create, body.job_id.hex, body.scope, body.format, body.layout,
            redact_network=body.redact_network, example=example, model=model, cancelled=cancelled,
        ))
        try:
            while not work.done():
                await asyncio.wait((work,), timeout=.1)
                if not work.done() and await request.is_disconnected():
                    cancelled.set()
            return work.result()
        finally:
            if not work.done():
                cancelled.set()
                await asyncio.gather(work, return_exceptions=True)

    @app.get("/api/reports/{key}")
    async def get_report(request: Request, key: UUID):
        rt = runtime(request)
        return await rt.work(rt.db.read, "report", {"id": key.hex})

    @app.get("/api/reports/{key}/download")
    async def download_report(request: Request, key: UUID):
        rt = runtime(request)
        record = await rt.work(rt.db.read, "report_private", {"id": key.hex})
        if record["status"] != "ready": raise ServiceError("report_state", "Report is still being built", 409)
        mime = {"pdf": "application/pdf", "csv": "text/csv",
                "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}
        return await rt.work(PinnedReportResponse, Path(record["path"]), rt.storage,
                             filename=report_identity(record)["filename"], media_type=mime[record["format"]])

    @app.delete("/api/reports/{key}")
    async def delete_report(request: Request, key: UUID):
        rt = runtime(request)
        await rt.work(rt.reports.delete, key.hex)
        return {"deleted": key.hex}

    @app.get("/api/settings")
    async def settings(request: Request):
        rt = runtime(request)
        tools = await rt.work(rt.streaming.diagnostics.tools)
        return {"settings": dict(rt.jobs.settings),
                "tools_found": {name: bool(tools.get(name)) for name in ("tshark", "dumpcap")},
                "read_only_limits": {
            "csv_storage_bytes": config.csv_storage_bytes,
            "database_bytes_including_wal_shm": config.db_budget_bytes, "capture_bytes": config.capture_storage_bytes,
            "csv_upload_bytes": config.csv_upload_bytes, "capture_upload_bytes": config.capture_upload_bytes,
            "report_bytes": config.report_storage_bytes, "retained_detections_per_job": config.max_detections_per_job,
            "history_jobs": config.history_max_jobs, "history_rows": config.history_max_rows,
            "history_days": config.history_days, "analysis_workers": 1, "inference_cpu_threads": 2,
            'stream_queue_items': config.stream_queue_items, 'stream_queue_bytes': config.stream_queue_bytes,
            'stream_batch_rows': config.stream_batch_rows, 'stream_batch_bytes': config.stream_batch_bytes,
            'stream_max_seconds': config.stream_max_seconds,
        }}

    @app.put("/api/settings")
    async def save_settings(request: Request, body: Settings):
        rt = runtime(request)
        return {"settings": await rt.work(rt.jobs.update_settings, body.model_dump())}

    @app.get("/api/capture/status")
    @app.get("/api/replay/status")
    async def capture_status(request: Request, include_frames: bool = False):
        mode = 'replay' if '/replay/' in request.url.path else 'live'
        return runtime(request).streaming.status(mode, include_frames=include_frames)

    @app.get("/api/interfaces")
    async def interfaces(request: Request, refresh: bool = False):
        rt = runtime(request)
        return await rt.work(rt.streaming.diagnostics.interfaces, refresh)

    @app.get('/api/interfaces/{key}/capabilities')
    async def interface_capabilities(request: Request, key: str, refresh: bool = False):
        rt = runtime(request)
        return await rt.work(rt.streaming.diagnostics.capabilities, key, refresh)

    @app.get('/api/wifi/connection')
    async def wifi_connection(request: Request, include_available: bool = False, refresh: bool = False):
        rt = runtime(request)
        refresh = include_available and refresh and not rt.streaming.status('live')['active']
        return await rt.work(rt.streaming.diagnostics.connected_networks, include_available, refresh=refresh)

    @app.post("/api/capture/start", status_code=202)
    async def start_capture(request: Request, body: CaptureStart):
        rt = runtime(request)
        if body.duration_seconds is not None and body.duration_seconds > config.stream_max_seconds: raise ServiceError('duration_limit', 'Session exceeds configured duration limit', 422)
        return JSONResponse(await rt.work(rt.streaming.start_live, body.model_dump()), status_code=202)

    @app.post("/api/capture/stop", status_code=202)
    async def stop_capture(request: Request, body: StreamStop):
        rt = runtime(request)
        return JSONResponse(await rt.work(rt.streaming.request_stop, 'live', body.session_id.hex), status_code=202)

    @app.post("/api/replay/start", status_code=202)
    async def start_replay(request: Request, body: ReplayStart):
        rt = runtime(request)
        if body.duration_seconds > config.stream_max_seconds: raise ServiceError('duration_limit', 'Replay exceeds configured duration limit', 422)
        options = {**body.model_dump(), 'source_id': body.source_id.hex}
        return JSONResponse(await rt.work(rt.streaming.start_replay, options), status_code=202)

    @app.post("/api/replay/stop", status_code=202)
    async def stop_replay(request: Request, body: StreamStop):
        rt = runtime(request)
        return JSONResponse(await rt.work(rt.streaming.request_stop, 'replay', body.session_id.hex), status_code=202)

    @app.websocket("/ws/events")
    async def websocket_events(socket: WebSocket):
        rt = socket.app.state.runtime
        try:
            subscriber = rt.events.subscribe()
        except ServiceError:
            await socket.close(code=1013)
            return
        sender = receiver = None
        try:
            await socket.accept()

            async def send_events():
                while True:
                    try:
                        message = await asyncio.wait_for(subscriber.get(), timeout=15)
                    except asyncio.TimeoutError:
                        message = wire({"type": "heartbeat", "server_id": rt.events.server_id, "sequence": rt.events.sequence})
                    await asyncio.wait_for(socket.send_text(message), timeout=5)
                    if '"type":"server_stopping"' in message:
                        await socket.close(code=1001)
                        return

            async def receive_control():
                last_ping = 0.0
                while True:
                    packet = await socket.receive()
                    if packet["type"] == "websocket.disconnect":
                        raise WebSocketDisconnect(packet.get("code", 1000))
                    message = packet.get("text")
                    if message is None:
                        await socket.close(code=1003)
                        return
                    if len(message.encode("utf8")) > 4096 or message != "ping" or time.monotonic() - last_ping < 1:
                        await socket.close(code=1008)
                        return
                    last_ping = time.monotonic()
                    subscriber.offer(wire({"type": "pong", "server_id": rt.events.server_id}))

            sender = asyncio.create_task(send_events())
            receiver = asyncio.create_task(receive_control())
            done, _ = await asyncio.wait((sender, receiver), return_when=asyncio.FIRST_COMPLETED)
            for task in done: task.result()
        except (WebSocketDisconnect, asyncio.TimeoutError, RuntimeError):
            pass
        except asyncio.CancelledError:
            pass
        finally:
            rt.events.unsubscribe(subscriber)
            for task in (sender, receiver):
                if task is not None: task.cancel()
            with anyio.CancelScope(shield=True):
                await asyncio.gather(*(task for task in (sender, receiver) if task is not None), return_exceptions=True)

    return app


app = create_app()
