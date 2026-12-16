"""Local HTTP transport and WebSocket notifications for the native GUI."""

import http.client
import json
import os
import re
import socket
import tempfile
import threading
import uuid
from pathlib import Path
from urllib.parse import urlencode

from backend.app.config import MIB


class ApiError(Exception):
    def __init__(self, message, code="desktop_request", status=None):
        super().__init__(message)
        self.code, self.status = code, status


class UploadProgress:
    """Link the Qt cancel button to the current upload and response wait."""

    def __init__(self):
        self.sent = 0
        self.size = 0
        self.cancelled = threading.Event()
        self.connection = None

    def cancel(self):
        self.cancelled.set()
        sock = getattr(self.connection, "sock", None)
        if sock:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # The worker may already have closed the connection.

    def blocks(self, handle, size):
        while self.sent < size:
            if self.cancelled.is_set():
                raise ApiError("Đã hủy tải file.", "cancelled")
            data = handle.read(min(256 * 1024, size - self.sent))
            if not data:
                raise ApiError("File đã thay đổi trong khi tải. Vui lòng chọn lại.", "input_changed")
            yield data
            self.sent += len(data)


class LocalClient:
    MAX_JSON = 2 * MIB
    MAX_DOWNLOAD = 100 * MIB

    def __init__(self, port):
        if not isinstance(port, int) or not 1024 <= port <= 65535:
            raise ValueError("Expected a local application port")
        self.port = port

    def _path(self, path, params=None):
        if not path.startswith("/api/") or any(x in path for x in ("\r", "\n", "://", "\\")):
            raise ValueError("Only local application API paths are allowed")
        values = {k: v for k, v in (params or {}).items() if v is not None and v != ""}
        return path + ("?" + urlencode(values) if values else "")

    @staticmethod
    def _decode(raw, status):
        try:
            value = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            raise ApiError("Dịch vụ local trả dữ liệu không hợp lệ", status=status) from None
        if status >= 400:
            error = value.get("error", {}) if isinstance(value, dict) else {}
            detail = error.get("message", "Yêu cầu chưa thực hiện được")
            if error.get("details"):
                detail += ": " + "; ".join(str(x.get("message", "")) for x in error["details"][:5])
            raise ApiError(detail, error.get("code", "desktop_request"), status)
        return value

    def request(self, method, path, body=None, *, params=None, upload=None, max_upload=None,
                session_token=None, transfer=None):
        path = self._path(path, params)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=240 if upload is not None or (method == "POST" and path in ("/api/reports", "/api/analysis/jobs/delete")) else 30)
        handle = None
        try:
            headers = {"Accept": "application/json"}
            if transfer is not None and path == "/api/reports":
                transfer.connection = conn
                if transfer.cancelled.is_set():
                    raise ApiError("Đã hủy xuất báo cáo.", "cancelled")
            if session_token:
                endpoint = path.split("?")[0]
                if method != "POST" or not (
                    (upload is not None and endpoint == "/api/analyze/pcap")
                    or re.fullmatch(r"/api/analysis/preview/[0-9a-f]{32}/start", endpoint)
                ):
                    raise ValueError("Khóa phiên chỉ dùng cho bản ghi Wi-Fi.")
                headers["X-Session-Token"] = session_token
            if upload is not None:
                source = Path(upload)
                size = source.stat().st_size
                if not source.is_file() or size <= 0:
                    raise ValueError("File trống hoặc không còn tồn tại. Hãy chọn file có dữ liệu.")
                if max_upload is not None and size > max_upload:
                    raise ValueError(f"File vượt giới hạn {max_upload / MIB:g} MiB. Hãy chọn file nhỏ hơn.")
                handle = source.open("rb")
                data = handle
                if transfer is not None:
                    transfer.connection = conn
                    transfer.size = size
                    if transfer.cancelled.is_set():
                        raise ApiError("Đã hủy tải file.", "cancelled")
                    data = transfer.blocks(handle, size)
                headers.update({"Content-Type": "application/octet-stream", "Content-Length": str(size)})
            else:
                data = None if body is None else json.dumps(body, allow_nan=False).encode("utf-8")
                if data is not None:
                    headers["Content-Type"] = "application/json"
            conn.request(method, path, body=data, headers=headers)
            response = conn.getresponse()
            raw = response.read(self.MAX_JSON + 1)
            if len(raw) > self.MAX_JSON:
                raise ApiError("Phản hồi vượt giới hạn; thu hẹp bộ lọc hoặc số dòng")
            return self._decode(raw, response.status)
        finally:
            if transfer is not None:
                transfer.connection = None
            if handle:
                handle.close()
            conn.close()

    def get(self, path, **params):
        return self.request("GET", path, params=params)

    def download(self, report_id, target, *, transfer=None):
        key = uuid.UUID(str(report_id)).hex
        target = Path(target).expanduser()
        if not target.is_absolute() or not target.parent.is_dir():
            raise ValueError("Chọn một thư mục lưu báo cáo đang tồn tại.")
        if target.is_dir():
            raise ValueError("Hãy nhập tên file báo cáo.")
        if target.suffix.lower() not in {".csv", ".pdf", ".xlsx"}:
            raise ValueError("Báo cáo phải có đuôi .csv, .xlsx hoặc .pdf")
        part = None
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            if transfer is not None:
                transfer.connection = conn
                if transfer.cancelled.is_set():
                    raise ApiError("Đã hủy tải báo cáo.", "cancelled")
            conn.request("GET", self._path("/api/reports/" + key + "/download"))
            response = conn.getresponse()
            if response.status != 200:
                self._decode(response.read(self.MAX_JSON), response.status)
                raise ApiError("Không tải được báo cáo", status=response.status)
            size = 0
            expected = response.getheader("Content-Length")
            with tempfile.NamedTemporaryFile(
                dir=target.parent, prefix=".sentinel-download-", suffix=".part", delete=False
            ) as output:
                part = Path(output.name)
                while block := response.read(65536):
                    if transfer is not None and transfer.cancelled.is_set():
                        raise ApiError("Đã hủy tải báo cáo.", "cancelled")
                    size += len(block)
                    if size > self.MAX_DOWNLOAD:
                        raise ApiError("Báo cáo vượt giới hạn tải xuống")
                    output.write(block)
            if not size or (expected is not None and size != int(expected)):
                raise ApiError("Báo cáo tải chưa đầy đủ. Hãy thử lưu lại.")
            if transfer is not None and transfer.cancelled.is_set():
                raise ApiError("Đã hủy tải báo cáo.", "cancelled")
            # Publish atomically without overwriting a file created while downloading.
            os.link(part, target)
            return {"path": str(target), "bytes": size}
        except FileExistsError as exc:
            raise ApiError("Tên tệp đã tồn tại. Hãy chọn tên khác.", "report_exists") from exc
        except PermissionError as exc:
            raise ApiError("Không có quyền lưu ở đây. Chọn thư mục khác hoặc đóng tệp đang mở.") from exc
        except (OSError, http.client.HTTPException) as exc:
            raise ApiError("Không thể lưu báo cáo. Kiểm tra kết nối, dung lượng và hỗ trợ liên kết cứng của ổ lưu.") from exc
        finally:
            if transfer is not None:
                transfer.connection = None
            conn.close()
            if part is not None:
                part.unlink(missing_ok=True)


class EventWatcher:
    """WebSocket hints are coalesced; history/results still come from real REST data."""

    def __init__(self, port):
        self.port, self.changed = port, threading.Event()
        self.stopped = threading.Event()
        self.connected = False
        self.connection = None
        self.thread = threading.Thread(target=self._run, name="desktop-events", daemon=True)
        self.thread.start()

    def _run(self):
        from websockets.exceptions import WebSocketException
        from websockets.sync.client import connect

        while not self.stopped.is_set():
            try:
                with connect(
                    f"ws://127.0.0.1:{self.port}/ws/events",
                    origin=f"http://127.0.0.1:{self.port}",
                    open_timeout=3,
                    close_timeout=1,
                    max_size=4096,
                    max_queue=8,
                ) as stream:
                    self.connection, self.connected = stream, True
                    self.changed.set()
                    while not self.stopped.is_set():
                        # close() interrupts recv immediately, including on an idle connection.
                        stream.recv()
                        self.changed.set()
            except (OSError, TimeoutError, WebSocketException):
                # The REST fallback remains available while the local server restarts.
                pass
            finally:
                self.connection = None
                self.connected = False
            self.stopped.wait(2)

    def close(self):
        self.stopped.set()
        connection = self.connection
        if connection:
            connection.close()
        self.thread.join(timeout=5)
        return not self.thread.is_alive()
