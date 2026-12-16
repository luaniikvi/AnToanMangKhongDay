"""Owned upload copies, reservations and cleanup; never accept server file paths."""

from dataclasses import dataclass
import errno
import os
from pathlib import Path
import re
import shutil
import threading
import uuid

from ..core.analysis_errors import UNSUPPORTED_FILE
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
        raise ServiceError("file_type", UNSUPPORTED_FILE, 415)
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
    expected_sha256: str | None = None


def publish_capture(source, target):
    """Move a finished lease without ever replacing an existing destination."""
    if os.name == 'nt':
        source.rename(target)  # Windows rename refuses existing destinations.
        return
    try:
        os.link(source, target)
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS):
            raise
        # Shared and removable volumes may not support hard links.
        with source.open('rb') as original, target.open('xb') as output:
            try:
                shutil.copyfileobj(original, output)
                output.flush()
            except OSError:
                target.unlink()
                raise
    try:
        source.unlink()
    except OSError:
        target.unlink()
        raise


class Storage:
    def __init__(self, config: ServerConfig):
        self.config = config
        self.uploads = config.runtime_dir / "uploads"
        self.captures = config.runtime_dir / "captures"
        self.reports = config.runtime_dir / "reports"
        self._lock = threading.RLock()
        self._leases = {}
        self._pins = {}
        self._downloads = threading.Condition(self._lock)
        for path in (self.uploads, self.captures, self.reports):
            if linked(path): raise ServiceError("storage_path", "Managed storage cannot be a symlink or junction", 503)
            path.mkdir(parents=True, exist_ok=True)
        marker = config.runtime_dir / ".managed-by-wifi-sentinel"
        self._previous_managed = marker.exists()
        if not marker.exists(): marker.write_text("Owned temporary copies and reports; not a user dataset directory.\n", encoding="utf8")

    def acquire(self, filename: str, kind: str, declared: int | None, *, reserve_bytes=None):
        kind = validate_filename(filename, kind)
        limit = self.config.csv_upload_bytes if kind == "csv" else self.config.capture_upload_bytes
        if declared == 0:
            raise ServiceError("empty_input", "Tệp trống. Hãy chọn tệp có dữ liệu.", 422)
        if declared is not None and (declared < 0 or declared > limit):
            raise ServiceError("upload_limit", f"Tệp phải có từ 1 đến {limit} byte. Hãy chọn tệp nhỏ hơn.", 413)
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
                raise ServiceError("upload_quota", "Không đủ chỗ cho bản tạm. Hãy bỏ bớt tệp đang chờ hoặc đợi phiên khác kết thúc.", 507)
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

    def retain_capture(self, lease, *, live_name=None, taken=()):
        with self._lock:
            if (lease.path.parent != self.captures or not lease.file.closed
                    or self._leases.get(lease.id) is not lease or linked(lease.path) or linked(self.captures)):
                raise ServiceError('storage_path', 'Only a completed owned capture may be retained', 409)
            if live_name:
                validate_filename(live_name, 'pcap')
            base = live_name or f'.sentinel-recording-{lease.id}.{lease.kind}'
            # Publish without replacing a file, even if another writer wins the race.
            for serial in range(1, 2049):
                name = base if serial == 1 else f'{Path(base).stem}_{serial}.pcap'
                if name.casefold() in taken:
                    continue
                target = self.captures / name
                try:
                    publish_capture(lease.path, target)
                except FileExistsError:
                    if live_name:
                        continue
                    raise ServiceError('storage_path', 'Capture identity already exists', 409)
                break
            else:
                raise ServiceError('storage_path', 'No unique recording name available', 409)
            if live_name:
                lease.filename = target.name
            self._leases.pop(lease.id, None)
            lease.transferred = True
            return target

    def remove_capture(self, path, *, live_name=None):
        with self._lock:
            candidate = Path(path)
            legacy = re.fullmatch(r'\.sentinel-recording-[0-9a-f]{32}\.(pcap|pcapng)', candidate.name)
            named = live_name == candidate.name and re.fullmatch(
                r'.+_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(?:_\d+)?\.pcap', candidate.name
            )
            if (candidate.parent != self.captures or not (legacy or named)
                    or linked(candidate) or linked(candidate.parent)):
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
            if count <= 1:
                self._pins.pop(path, None)
                self._downloads.notify_all()
            else:
                self._pins[path] = count - 1

    def settle_downloads(self, path=None):
        # The client may receive the last byte just before FileResponse closes
        # its handle. Wait only before preparing the deletion journal. Existing
        # pin checks still refuse to remove a file that is being transferred.
        with self._downloads:
            self._downloads.wait_for(lambda: not (self._pins if path is None else self._pins.get(path)), timeout=.25)

    def remove_report(self, path):
        self.settle_downloads(path)
        with self._lock:
            if path.parent != self.reports or not re.fullmatch(r"\.sentinel-report-[0-9a-f]{32}\.(csv|pdf|xlsx)", path.name) or linked(path) or linked(path.parent):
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


class SessionDeletion:
    """Journal the exact DB snapshot before moving owned files on their own volume."""

    def __init__(self, db, storage, recordings, reports):
        self.db, self.storage = db, storage
        self.recordings, self.reports = recordings, reports

    def _files(self, entry):
        token, plan = entry["token"], entry["plan"]
        if not re.fullmatch("[0-9a-f]{32}", token):
            raise ServiceError("storage_path", "Nhật ký xóa không hợp lệ.", 500)
        for item in plan["reports"]:
            path = Path(item["path"])
            root = self.storage.reports
            expected = f".sentinel-report-{item['id']}.{item['format']}"
            owned = path.name == expected and bool(re.fullmatch(r"\.sentinel-report-[0-9a-f]{32}\.(csv|pdf|xlsx)", expected))
            yield root, path, owned, item
            yield root, root / Path(expected).with_suffix(".part").name, owned, None
        for item in plan["sources"]:
            path = Path(item["path"])
            owned = path.name == f".sentinel-recording-{item['id']}.{item['kind']}"
            if item["provenance"] == "application_live_capture" and path.name == item["filename"]:
                owned = owned or bool(re.fullmatch(r'.+_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(?:_\d+)?\.pcap', path.name))
            yield self.storage.captures, path, owned, item
        for job in plan["uploads"]:
            root = self.storage.uploads if job["kind"] == "csv" else self.storage.captures
            name = f".sentinel-upload-{job['id']}.{job['kind']}.part"
            if re.fullmatch(r"\.sentinel-upload-[0-9a-f]{32}\.(csv|pcap|pcapng)\.part", name):
                yield root, root / name, True, None

    def _move_files(self, entry, *, prepare=False):
        from ..core.file_analysis import _input_hash

        for i, (root, path, owned, item) in enumerate(self._files(entry)):
            staged = root / f".sentinel-delete-{entry['token']}-{i}.part"
            if linked(root) or linked(root.parent) or linked(staged):
                raise ServiceError("storage_path", "Thư mục lưu trữ hoặc file tạm không hợp lệ.", 409)
            if not prepare and not staged.exists():
                continue
            if not owned or path.parent != root or linked(path):
                raise ServiceError("storage_path", "Không thể xác nhận quyền sở hữu file trong kho ứng dụng.", 409)
            if prepare:
                if self.storage._pins.get(path) or (item and item["id"] in self.recordings._pins):
                    raise ServiceError("file_busy", "File đang được tải hoặc phát lại. Hãy thử lại sau.", 409)
                if not path.exists():
                    continue
                if staged.exists() or not path.is_file():
                    raise ServiceError("storage_path", "Không thể chuyển file vào vùng chờ xóa.", 409)
                if item and (path.stat().st_size != item["bytes"] or
                             ("sha256" in item and _input_hash(path, None, item["bytes"]) != item["sha256"])):
                    raise ServiceError("input_changed", "File đã thay đổi. Đã hủy xóa để bảo vệ dữ liệu.", 409)
                path.rename(staged)
            elif entry["committed"]:
                staged.unlink()
            else:
                # Recovery may encounter a newly created file. Never overwrite it.
                publish_capture(staged, path)

    def recover(self):
        entry = self.db.read("pending_delete")
        if entry:
            self._move_files(entry)
            self.db.write("finish_delete", {"token": entry["token"]})

    def retry_cleanup(self):
        with self.storage._lock:
            self.recover()

    def delete(self, keys):
        if not self.reports._lock.acquire(blocking=False):
            raise ServiceError("report_busy", "Đang xử lý báo cáo. Hãy thử xóa lại sau.", 409)
        try:
            self.storage.settle_downloads()
            with self.recordings._lock, self.storage._lock:
                self.recover()
                token = uuid.uuid4().hex
                prepared = self.db.write("prepare_delete", {"ids": sorted(keys), "token": token})
                plan = prepared["plan"]
                result = dict(deleted=plan["ids"], missing=prepared["missing"],
                              skipped=sorted(keys - set(plan["ids"]) - set(prepared["missing"])),
                              cleanup_pending=False)
                if not plan["ids"]:
                    return result
                try:
                    self._move_files(dict(token=token, plan=plan), prepare=True)
                    self.db.write("commit_delete", {"token": token})
                except Exception:
                    # A failed checkpoint can follow a successful COMMIT. Consult SQLite
                    # before deciding whether the original filenames must be restored.
                    entry = self.db.read("pending_delete")
                    if not entry or not entry["committed"]:
                        self.recover()
                        raise
                try:
                    self.recover()
                except (OSError, ServiceError):
                    # Files remain quarantined. Retry on maintenance and before startup.
                    result["cleanup_pending"] = True
                return result
        except OSError as exc:
            raise ServiceError("delete_storage", "Không thể xử lý file lưu trữ. Kiểm tra quyền ghi và file đang mở.", 503) from exc
        finally:
            self.reports._lock.release()
