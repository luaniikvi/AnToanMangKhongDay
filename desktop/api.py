"""Bounded local transport and background work for the native GUI."""

import http.client
import json
import os
from pathlib import Path
import queue
import threading
from urllib.parse import urlencode
import uuid


class ApiError(Exception):
    def __init__(self, message, code='desktop_request', status=None):
        super().__init__(message)
        self.code, self.status = code, status


class LocalClient:
    MAX_JSON = 2 * 1024 * 1024
    MAX_DOWNLOAD = 100 * 1024 * 1024

    def __init__(self, port):
        if not isinstance(port, int) or not 1024 <= port <= 65535:
            raise ValueError('Expected a local application port')
        self.port = port

    def _path(self, path, params=None):
        if not path.startswith('/api/') or any(x in path for x in ('\r', '\n', '://', '\\')):
            raise ValueError('Only local application API paths are allowed')
        values = {k: v for k, v in (params or {}).items() if v is not None and v != ''}
        return path + ('?' + urlencode(values) if values else '')

    @staticmethod
    def _decode(raw, status):
        try:
            value = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            raise ApiError('Dịch vụ local trả dữ liệu không hợp lệ', status=status) from None
        if status >= 400:
            error = value.get('error', {}) if isinstance(value, dict) else {}
            detail = error.get('message', 'Yêu cầu chưa thực hiện được')
            if error.get('details'):
                detail += ': ' + '; '.join(str(x.get('message', '')) for x in error['details'][:5])
            raise ApiError(detail, error.get('code', 'desktop_request'), status)
        return value

    def request(self, method, path, body=None, *, params=None, upload=None, max_upload=None):
        path = self._path(path, params)
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=30 if upload is None else 240)
        handle = None
        try:
            headers = {'Accept': 'application/json'}
            if upload is not None:
                source = Path(upload)
                size = source.stat().st_size
                if not source.is_file() or size <= 0:
                    raise ValueError('Chọn file có dữ liệu')
                if max_upload is not None and size > max_upload:
                    raise ValueError('File vượt giới hạn dung lượng của ứng dụng')
                handle = source.open('rb')
                data = handle
                headers.update({'Content-Type': 'application/octet-stream', 'Content-Length': str(size)})
            else:
                data = None if body is None else json.dumps(body, allow_nan=False).encode('utf-8')
                if data is not None:
                    headers['Content-Type'] = 'application/json'
            conn.request(method, path, body=data, headers=headers)
            response = conn.getresponse()
            raw = response.read(self.MAX_JSON + 1)
            if len(raw) > self.MAX_JSON:
                raise ApiError('Phản hồi vượt giới hạn; thu hẹp bộ lọc hoặc số dòng')
            return self._decode(raw, response.status)
        finally:
            if handle:
                handle.close()
            conn.close()

    def get(self, path, **params):
        return self.request('GET', path, params=params)

    def download(self, report_id, target):
        key = uuid.UUID(str(report_id)).hex
        target = Path(target)
        if target.suffix.lower() not in {'.csv', '.pdf'}:
            raise ValueError('Báo cáo phải có đuôi .csv hoặc .pdf')
        part = target.with_name('.sentinel-download-' + uuid.uuid4().hex + '.part')
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=30)
        try:
            conn.request('GET', self._path('/api/reports/' + key + '/download'))
            response = conn.getresponse()
            if response.status != 200:
                self._decode(response.read(self.MAX_JSON), response.status)
                raise ApiError('Không tải được báo cáo', status=response.status)
            size = 0
            with part.open('xb') as output:
                while block := response.read(65536):
                    size += len(block)
                    if size > self.MAX_DOWNLOAD:
                        raise ApiError('Báo cáo vượt giới hạn tải xuống')
                    output.write(block)
            os.replace(part, target)
            return {'path': str(target), 'bytes': size}
        finally:
            conn.close()
            part.unlink(missing_ok=True)


class Worker:
    """One bounded work queue; callbacks run only when the Tk thread drains it."""
    def __init__(self):
        self.tasks, self.results = queue.Queue(maxsize=16), queue.Queue(maxsize=24)
        self.pending = set()
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self._run, name='desktop-requests', daemon=True)
        self.thread.start()

    def submit(self, key, function, callback, error_callback):
        if self.stopped.is_set() or key in self.pending:
            return False
        try:
            self.tasks.put_nowait((key, function, callback, error_callback))
        except queue.Full:
            return False
        self.pending.add(key)
        return True

    def _run(self):
        while not self.stopped.is_set():
            try:
                key, function, callback, on_error = self.tasks.get(timeout=.1)
            except queue.Empty:
                continue
            try:
                data, error = function(), None
            except Exception as exc:
                data, error = None, exc
            while not self.stopped.is_set():
                try:
                    self.results.put((key, callback, on_error, data, error), timeout=.1)
                    break
                except queue.Full:
                    continue

    def drain(self):
        for _ in range(24):
            try:
                key, callback, on_error, data, error = self.results.get_nowait()
            except queue.Empty:
                return
            self.pending.discard(key)
            try:
                (on_error if error else callback)(error if error else data)
            except Exception as exc:
                on_error(exc)

    def close(self, timeout=3):
        self.stopped.set()
        self.thread.join(timeout=timeout)
        return not self.thread.is_alive()


class EventWatcher:
    """WebSocket hints are coalesced; history/results still come from real REST data."""
    def __init__(self, port):
        self.port, self.changed = port, threading.Event()
        self.stopped = threading.Event()
        self.connected = False
        self.connection = None
        self.thread = threading.Thread(target=self._run, name='desktop-events', daemon=True)
        self.thread.start()

    def _run(self):
        from websockets.sync.client import connect
        while not self.stopped.is_set():
            try:
                with connect(f'ws://127.0.0.1:{self.port}/ws/events',
                             origin=f'http://127.0.0.1:{self.port}', open_timeout=3,
                             close_timeout=1, max_size=4096, max_queue=8) as stream:
                    self.connection, self.connected = stream, True
                    self.changed.set()
                    while not self.stopped.is_set():
                        try:
                            stream.recv(timeout=.5)
                            self.changed.set()
                        except TimeoutError:
                            continue
            except Exception:
                self.connected = False
            finally:
                self.connection = None
                self.connected = False
            self.stopped.wait(2)

    def close(self):
        self.stopped.set()
        if self.connection:
            self.connection.close()
        self.thread.join(timeout=5)
        return not self.thread.is_alive()
