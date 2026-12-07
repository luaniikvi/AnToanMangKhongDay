"""Owned upload copies, reservations and cleanup; never accept server file paths."""

from dataclasses import dataclass
from pathlib import Path
import re
import shutil
import threading
import uuid

from ..server_config import ServerConfig
from .errors import ServiceError
from .path_safety import linked


def file_bytes(root: Path):
    if linked(root): raise ServiceError('storage_path','Managed storage cannot be a symlink or junction',503)
    total = 0
    for index, path in enumerate(root.iterdir()):
        if index >= 1024:
            raise ServiceError("storage_file_limit", "Too many files in managed storage", 507)
        if linked(path):
            raise ServiceError("storage_path", "Symlinks are not allowed inside managed storage", 503)
        if path.is_file(): total += path.stat().st_size
        elif path.is_dir():
            raise ServiceError("storage_path", "Unexpected subdirectory inside managed file storage", 503)
    return total


def validate_filename(filename: str, kind: str):
    if (not filename or len(filename) > 200 or filename in {".", ".."} or ".." in filename
            or any(c in filename for c in '/\\:\x00') or any(ord(c) < 32 for c in filename)):
        raise ServiceError("filename", "Use a plain file name without paths or control characters", 422)
    suffix = Path(filename).suffix.lower()
    if suffix not in ({".csv"} if kind == "csv" else {".pcap", ".pcapng"}):
        raise ServiceError("file_type", "File extension is incompatible with this analysis endpoint", 415)
    return "csv" if kind == "csv" else suffix[1:]


@dataclass(slots=True)
class UploadLease:
    id: str
    filename: str
    kind: str
    path: Path
    reserved: int
    declared: int | None
    file: object
    written: int = 0
    transferred: bool = False


class Storage:
    def __init__(self, config: ServerConfig):
        self.config = config
        self.uploads = config.runtime_dir / "uploads"
        self.captures = config.runtime_dir / "captures"
        self.reports = config.runtime_dir / "reports"
        self._lock = threading.RLock()
        self._leases = {}
        self._pins = {}
        for path in (self.uploads, self.captures, self.reports):
            if linked(path): raise ServiceError("storage_path", "Managed storage cannot be a symlink or junction", 503)
            path.mkdir(parents=True, exist_ok=True)
        marker = config.runtime_dir / ".managed-by-wifi-sentinel"
        self._previous_managed = marker.exists()
        if not marker.exists(): marker.write_text("Owned temporary copies and reports; not a user dataset directory.\n", encoding="utf8")

    def acquire(self, filename: str, kind: str, declared: int | None, *, reserve_bytes=None):
        kind = validate_filename(filename, kind)
        limit = self.config.csv_upload_bytes if kind == "csv" else self.config.capture_upload_bytes
        if declared is not None and (declared <= 0 or declared > limit):
            raise ServiceError("upload_limit", f"Upload must contain 1–{limit} bytes", 413)
        root = self.uploads if kind == "csv" else self.captures
        budget = self.config.csv_storage_bytes if kind == "csv" else self.config.capture_storage_bytes
        reserve = limit if declared is None else declared
        if reserve_bytes is not None:
            if declared is not None or type(reserve_bytes) is not int or not 24 <= reserve_bytes <= limit:
                raise ServiceError('upload_limit', 'Invalid internal capture-buffer reservation', 413)
            reserve = reserve_bytes
        with self._lock:
            pending = sum(max(0, item.reserved - item.written) for item in self._leases.values() if item.path.parent == root)
            if file_bytes(root) + pending + reserve > budget:
                raise ServiceError("upload_quota", "Upload storage is full, including active files and byte reservations", 507)
            if shutil.disk_usage(root).free < reserve + 1024 * 1024:
                raise ServiceError("disk_full", "Not enough free disk space for this upload reservation", 507)
            key = uuid.uuid4().hex
            path = root / f".sentinel-upload-{key}.{kind}.part"
            lease = UploadLease(key, filename, kind, path, reserve, declared, path.open("xb"))
            self._leases[key] = lease
            return lease

    def append(self, lease: UploadLease, chunk: bytes):
        with self._lock:
            if self._leases.get(lease.id) is not lease or lease.file.closed:
                raise ServiceError("upload_state", "Upload is no longer writable", 409)
            if lease.written + len(chunk) > lease.reserved:
                raise ServiceError("upload_limit", "Stream exceeds the declared size or upload limit", 413)
            try:
                lease.file.write(chunk)
                lease.file.flush()
                lease.written += len(chunk)
            except OSError as exc:
                raise ServiceError("disk_full", "Cannot write upload to local storage", 507) from exc

    def finish(self, lease: UploadLease):
        with self._lock:
            lease.file.close()
            if not lease.written or (lease.declared is not None and lease.declared != lease.written):
                raise ServiceError("upload_length", "Upload is empty or its actual length differs from Content-Length", 400)

    def discard(self, lease: UploadLease):
        with self._lock:
            lease.file.close()
            self.discard_path(lease.path)
            self._leases.pop(lease.id, None)

    def discard_path(self, path):
        candidate = Path(path)
        if candidate.parent not in (self.uploads, self.captures) or not re.fullmatch(r"\.sentinel-upload-[0-9a-f]{32}\.(csv|pcap|pcapng)\.part", candidate.name):
            raise ServiceError("storage_path", "Refusing to remove a file outside the owned upload namespace", 500)
        if linked(candidate) or linked(candidate.parent):
            raise ServiceError("storage_path", "Refusing to follow a managed-file symlink", 500)
        candidate.unlink(missing_ok=True)

    def recover(self, registered):
        with self._lock:
            for path in registered:
                if path is not None: self.discard_path(path)
            if self._previous_managed:
                for root in (self.uploads, self.captures):
                    for path in root.glob(".sentinel-upload-*.part"):
                        self.discard_path(path)

    def retain_capture(self, lease):
        with self._lock:
            if lease.path.parent != self.captures or not lease.file.closed or self._leases.get(lease.id) is not lease:
                raise ServiceError('storage_path', 'Only a completed owned capture may be retained', 409)
            target = self.captures / f'.sentinel-recording-{lease.id}.{lease.kind}'
            if target.exists() or linked(target) or linked(target.parent): raise ServiceError('storage_path', 'Capture identity already exists or storage is linked', 409)
            lease.path.rename(target)
            self._leases.pop(lease.id, None)
            lease.transferred = True
            return target

    def remove_capture(self, path):
        with self._lock:
            candidate = Path(path)
            if candidate.parent != self.captures or not re.fullmatch(r'\.sentinel-recording-[0-9a-f]{32}\.(pcap|pcapng)', candidate.name) or linked(candidate) or linked(candidate.parent):
                raise ServiceError('storage_path', 'Refusing an unowned recorded capture path', 500)
            candidate.unlink(missing_ok=True)

    def pin(self, path: Path):
        with self._lock:
            if path.parent != self.reports or linked(path) or linked(path.parent) or not path.is_file():
                raise ServiceError("report_file_missing", "Stored report file is unavailable", 410)
            self._pins[path] = self._pins.get(path, 0) + 1

    def unpin(self, path):
        with self._lock:
            count = self._pins.get(path, 0)
            if count <= 1: self._pins.pop(path, None)
            else: self._pins[path] = count - 1

    def remove_report(self, path):
        with self._lock:
            if path.parent != self.reports or not re.fullmatch(r"\.sentinel-report-[0-9a-f]{32}\.(csv|pdf)", path.name) or linked(path) or linked(path.parent):
                raise ServiceError("storage_path", "Refusing to remove an unowned report file", 500)
            if self._pins.get(path):
                raise ServiceError("report_in_use", "A report download is active", 409)
            path.unlink(missing_ok=True)

    def stats(self):
        with self._lock:
            return {"csv_upload_bytes": file_bytes(self.uploads), "capture_bytes": file_bytes(self.captures),
                    "report_bytes": file_bytes(self.reports), "active_upload_copies": len(self._leases),
                    "reserved_unwritten_bytes": sum(max(0, x.reserved - x.written) for x in self._leases.values()),
                    "active_downloads": sum(self._pins.values())}
