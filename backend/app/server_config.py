"""Local runtime settings for one local process and one analysis worker."""

import math
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from .config import MIB, PROJECT_ROOT, InferenceConfig, csv_upload_limit


def prepare_environment() -> Path:
    """Set process limits before importing Qt, NumPy or the API."""
    temp = PROJECT_ROOT / "work" / "server-temp"
    temp.mkdir(parents=True, exist_ok=True)
    for key in ("TEMP", "TMP", "TMPDIR"):
        os.environ[key] = str(temp)
    threads = str(InferenceConfig().cpu_threads)
    for key in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
        os.environ[key] = threads
    sys.dont_write_bytecode = True
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    return temp


@dataclass(frozen=True, slots=True)
class ServerConfig:
    runtime_dir: Path = PROJECT_ROOT / "runtime"
    port: int = 8000
    db_budget_bytes: int = 200 * MIB
    db_queue_items: int = 32
    db_queue_bytes: int = 4 * MIB
    db_request_bytes: int = MIB
    max_jobs: int = 3
    job_queue_bytes: int = 16 * 1024
    job_metadata_bytes: int = 4096
    csv_upload_bytes: int = field(default_factory=csv_upload_limit)
    capture_upload_bytes: int = 64 * MIB
    csv_storage_bytes: int = 512 * MIB
    capture_storage_bytes: int = 500 * MIB
    report_storage_bytes: int = 100 * MIB
    max_detections_per_job: int = 20_000
    history_max_rows: int = 100_000
    history_max_jobs: int = 200
    history_days: int = 30
    ws_clients: int = 16
    ws_queue_items: int = 8
    ws_queue_bytes: int = 64 * 1024
    event_items: int = 32
    event_bytes: int = 256 * 1024
    event_max_bytes: int = 16 * 1024
    event_interval: float = 1.0
    upload_idle_seconds: float = 30.0
    upload_timeout_seconds: float = 120.0
    tshark_path: Path | None = None
    stream_queue_items: int = 256
    stream_queue_bytes: int = 4 * MIB
    stream_batch_bytes: int = 2 * MIB
    stream_batch_rows: int = 128
    stream_flush_seconds: float = 0.5
    live_no_traffic_seconds: float = 15.0
    stream_max_seconds: int = 600

    def __post_init__(self):
        root = Path(self.runtime_dir).resolve()
        if not root.is_relative_to(PROJECT_ROOT) or root.relative_to(PROJECT_ROOT).parts[:1] not in [
            ("runtime",),
            ("work",),
        ]:
            raise ValueError("Runtime must be inside this project's runtime/ or work/ directory")
        object.__setattr__(self, "runtime_dir", root)
        for name, minimum, maximum in (
            ("port", 1024, 65535),
            ("db_budget_bytes", 256 * 1024, 200 * MIB),
            ("db_queue_items", 1, 64),
            ("db_queue_bytes", 1024, 8 * MIB),
            ("db_request_bytes", 1024, MIB),
            ("max_jobs", 1, 4),
            ("job_queue_bytes", 1024, 64 * 1024),
            ("job_metadata_bytes", 512, 4096),
            ("csv_upload_bytes", 1, 512 * MIB),
            ("capture_upload_bytes", 1, 500 * MIB),
            ("csv_storage_bytes", 1, 1024 * MIB),
            ("capture_storage_bytes", 1, 500 * MIB),
            ("report_storage_bytes", 1024, 100 * MIB),
            ("max_detections_per_job", 1, 20_000),
            ("history_max_rows", 1, 100_000),
            ("history_max_jobs", 1, 1000),
            ("history_days", 1, 365),
            ("ws_clients", 1, 32),
            ("ws_queue_items", 1, 32),
            ("ws_queue_bytes", 1024, 256 * 1024),
            ("event_items", 1, 64),
            ("event_bytes", 1024, MIB),
            ("event_max_bytes", 1024, 16 * 1024),
            ("stream_queue_items", 1, 4096),
            ("stream_queue_bytes", 262_160, 16 * MIB),
            ("stream_batch_bytes", 262_200, 4 * MIB),
            ("stream_batch_rows", 1, 512),
            ("stream_max_seconds", 1, 3600),
        ):
            value = getattr(self, name)
            if type(value) is not int or not minimum <= value <= maximum:
                raise ValueError(f"{name} must be an integer in [{minimum}, {maximum}]")
        if (
            isinstance(self.event_interval, bool)
            or not isinstance(self.event_interval, (int, float))
            or not math.isfinite(self.event_interval)
            or not 0.01 <= self.event_interval <= 10
        ):
            raise ValueError("event_interval must be between .01 and 10 seconds")
        if self.db_request_bytes > self.db_queue_bytes:
            raise ValueError("A DB request must fit within the writer queue byte budget")
        if self.job_metadata_bytes > self.job_queue_bytes:
            raise ValueError("One job's metadata must fit within its byte queue budget")
        for name in (
            "upload_idle_seconds",
            "upload_timeout_seconds",
            "stream_flush_seconds",
            "live_no_traffic_seconds",
        ):
            value = getattr(self, name)
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or not 0.05 <= value <= 3600
            ):
                raise ValueError(f"{name} must be finite and between .05 and 3600 seconds")

    @property
    def origins(self):
        return tuple(f"http://{host}:{self.port}" for host in ("localhost", "127.0.0.1", "[::1]"))

    def build_server(self, app, *, desktop: bool = False):
        """Run the same loopback-only API in both launchers, with desktop logging kept intact."""
        import uvicorn

        logging_options = {"log_config": None} if desktop else {"log_level": "info"}
        return uvicorn.Server(
            uvicorn.Config(
                app,
                host="127.0.0.1",
                port=self.port,
                workers=1,
                reload=False,
                loop="asyncio",
                http="h11",
                ws="websockets-sansio",
                ws_max_size=4096,
                ws_max_queue=self.ws_queue_items,
                ws_per_message_deflate=False,
                limit_concurrency=32,
                timeout_keep_alive=5,
                timeout_graceful_shutdown=15,
                proxy_headers=False,
                access_log=False,
                **logging_options,
            )
        )
