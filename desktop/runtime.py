"""Own one loopback server for the lifetime of the native window. No browser."""

import socket
import subprocess
import sys
import threading
from pathlib import Path

WIFI_MODE_HELPER = Path("/usr/local/libexec/wifi-sentinel-mode")


def _change_mode(name, radio, target, frequency):
    """Launch the installed helper from the native UI only, never from a web route."""
    if sys.platform != "linux" or not radio.get("usb") or target not in ("managed", "monitor"):
        raise ValueError("Chọn một USB Wi-Fi trên Linux.")
    helper = WIFI_MODE_HELPER
    if not helper.is_file():
        raise RuntimeError("Chưa cài trình chuyển chế độ USB. Xem mục Linux trong README.")
    for path in (helper, *helper.parents):
        info = path.lstat()
        if path.is_symlink() or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError("Kiểm tra chủ sở hữu và quyền ghi của trình chuyển chế độ USB.")
    args = [
        "/usr/bin/pkexec",
        "--disable-internal-agent",
        str(helper),
        name,
        str(radio["ifindex"]),
        str(radio["phy"]),
        target,
        str(frequency),
    ]
    try:
        proc = subprocess.run(
            args, stdin=subprocess.DEVNULL, capture_output=True, text=True, errors="replace", timeout=150
        )
    except FileNotFoundError as exc:
        raise RuntimeError("Không tìm thấy pkexec. Kiểm tra Polkit trên Linux.") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Hết thời gian đổi chế độ. Kiểm tra lại trạng thái USB.") from exc
    if proc.returncode in (126, 127):
        raise RuntimeError("Đã hủy hoặc chưa được hệ thống cấp quyền đổi chế độ USB.")
    if proc.returncode:
        raise RuntimeError(proc.stderr.strip()[-500:] or "Không đổi được chế độ USB Wi-Fi.")


class LocalRuntime:
    def __init__(self, runtime_dir: Path, *, port=0, tshark=None):
        self.runtime_dir = Path(runtime_dir)
        self.requested_port, self.tshark = port, tshark
        self.port = None
        self.server = self.app = self.error = None
        self.thread = self.sock = None
        self._closing = threading.Event()

    def start(self):
        if self.thread is not None:
            raise RuntimeError("Desktop runtime can only be started once")
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            self.sock.bind(("127.0.0.1", self.requested_port))
            self.port = self.sock.getsockname()[1]
            self.sock.listen(64)
        except Exception:
            self.sock.close()
            raise
        self.thread = threading.Thread(target=self._run, name="desktop-local-services", daemon=True)
        self.thread.start()

    def _run(self):
        try:
            from backend.app.main import create_app
            from backend.app.server_config import ServerConfig

            config = ServerConfig(runtime_dir=self.runtime_dir, port=self.port, tshark_path=self.tshark)
            self.app = create_app(config)
            self.server = config.build_server(self.app, desktop=True)
            if not self._closing.is_set():
                self.server.run(sockets=[self.sock])
                if not self.server.started:
                    self.error = "Không khởi động được dịch vụ local. Kiểm tra cửa sổ ứng dụng khác đang dùng cùng kho dữ liệu."
        except BaseException as exc:
            self.error = str(exc)[:2000] or type(exc).__name__
        finally:
            if self.sock:
                self.sock.close()

    @property
    def ready(self):
        return bool(self.server and self.server.started and self.thread and self.thread.is_alive())

    def switch_wifi_mode(self, interface, radio, target, frequency):
        if self._closing.is_set() or not self.ready:
            raise RuntimeError("Dịch vụ chưa sẵn sàng.")
        rt = self.app.state.runtime
        # The existing reservation also excludes simultaneous Start requests over HTTP.
        key = "desktop-wifi-mode"
        rt.jobs.reserve_stream(key)
        try:
            inventory = rt.streaming.diagnostics.interfaces(refresh=True)
            device = next((d for d in inventory["items"] if d["id"] == interface["id"]), None)
            if not device or device["name"] != interface["name"]:
                raise RuntimeError("Thiết bị thu đã thay đổi. Hãy đọc lại danh sách.")
            _change_mode(device["name"], radio, target, frequency)
        finally:
            rt.jobs.release_stream(key)

    def close(self, timeout=25):
        self._closing.set()
        if self.server:
            self.server.should_exit = True
        if self.thread:
            self.thread.join(timeout=timeout)
            return not self.thread.is_alive()
        if self.sock:
            self.sock.close()
        return True
