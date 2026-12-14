"""Own one loopback server for the lifetime of the native window. No browser."""

from pathlib import Path
import socket
import threading


def configure_display():
    """Use Windows DPI for this process only, before creating the first Tk window."""
    import os
    if os.name != 'nt':
        return 'platform_default'
    import ctypes
    try:
        if ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return 'per_monitor_v2'
    except (AttributeError, OSError):
        pass
    try:
        if ctypes.windll.shcore.SetProcessDpiAwareness(1) == 0:
            return 'system_aware'
    except (AttributeError, OSError):
        pass
    return 'existing_process_setting'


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
            raise RuntimeError('Desktop runtime can only be started once')
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            self.sock.bind(('127.0.0.1', self.requested_port))
            self.port = self.sock.getsockname()[1]
            self.sock.listen(64)
        except Exception:
            self.sock.close()
            raise
        self.thread = threading.Thread(target=self._run, name='desktop-local-services', daemon=True)
        self.thread.start()

    def _run(self):
        try:
            import uvicorn
            from backend.app.main import create_app
            from backend.app.server_config import ServerConfig
            config = ServerConfig(runtime_dir=self.runtime_dir, port=self.port, tshark_path=self.tshark)
            self.app = create_app(config)
            self.server = uvicorn.Server(uvicorn.Config(
                self.app, host='127.0.0.1', port=self.port, workers=1, reload=False,
                loop='asyncio', http='h11', ws='websockets-sansio', ws_max_size=4096,
                ws_max_queue=8, ws_per_message_deflate=False, limit_concurrency=32,
                timeout_keep_alive=5, timeout_graceful_shutdown=15,
                proxy_headers=False, access_log=False, log_config=None))
            if not self._closing.is_set():
                self.server.run(sockets=[self.sock])
                if not self.server.started:
                    self.error = 'Không khởi động được dịch vụ local. Kiểm tra cửa sổ ứng dụng khác đang dùng cùng kho dữ liệu.'
        except BaseException as exc:
            self.error = str(exc)[:2000] or type(exc).__name__
        finally:
            if self.sock:
                self.sock.close()

    @property
    def ready(self):
        return bool(self.server and self.server.started and self.thread and self.thread.is_alive())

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
