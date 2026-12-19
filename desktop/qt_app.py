"""Native Qt SOC shell. Reuses the existing bounded API/runtime and estimator."""

import json
from datetime import datetime
import logging
import queue
import sys
import threading
from pathlib import Path

from PySide6.QtCore import (QLoggingCategory, QObject, QSettings, QSize, Qt,
                            QTimer, Signal, Slot)
from PySide6.QtGui import QColor, QFont, QIcon, QKeySequence, QPalette, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from .api import EventWatcher, LocalClient
from .design import DARK, LIGHT, button, icon, stylesheet, text
from .presentation import present_analysis
from .qt_base import StandardDialogStyle, confirm
from .qt_pages import PAGES
from .runtime import LocalRuntime

PAGE_TITLES = {key: title for key, title, _ in PAGES}


class Worker(QObject):
    """Bound pending work by key and deliver every callback on the GUI thread."""

    completed = Signal(object)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.tasks = queue.Queue(maxsize=16)
        self.pending = set()
        self.stopped = threading.Event()
        self.completed.connect(self.deliver, Qt.ConnectionType.QueuedConnection)
        self._thread = threading.Thread(target=self._run, name="desktop-requests", daemon=True)
        self._thread.start()

    def submit(self, key, function, callback, error_callback):
        if self.stopped.is_set() or key in self.pending or len(self.pending) >= self.tasks.maxsize:
            return False
        self.pending.add(key)
        self.tasks.put_nowait((key, function, callback, error_callback))
        return True

    def _run(self):
        while not self.stopped.is_set():
            task = self.tasks.get()
            if task is None or self.stopped.is_set():
                return
            key, function, callback, on_error = task
            try:
                data, error = function(), None
            except Exception as exc:
                data, error = None, exc
            self.completed.emit((key, callback, on_error, data, error))

    @Slot(object)
    def deliver(self, result):
        key, callback, on_error, data, error = result
        self.pending.discard(key)
        if self.stopped.is_set():
            return
        if error is not None:
            on_error(error)
            return
        try:
            callback(data)
        except Exception as exc:
            on_error(exc)

    def close(self, timeout=3):
        self.stopped.set()
        try:
            self.tasks.put_nowait(None)
        except queue.Full:
            pass  # The worker will see the stop flag before taking another task.
        self._thread.join(timeout=timeout)
        return not self._thread.is_alive()


class SentinelWindow(QMainWindow):
    shutdown_finished = Signal(bool)

    def __init__(self, host):
        # Load trusted inference libraries/artifact before Qt starts dispatching
        # paint events. PySide's numpy conversion can otherwise contend with
        # the background runtime's first heavy imports on Windows.
        from backend.app.core.inference import get_inference_engine

        from backend.app.core.errors import ArtifactError

        load_error = None
        try:
            get_inference_engine().load()
        except ArtifactError:
            load_error = "Không nạp được mô hình Wi-Fi. Kiểm tra hai tệp gốc và môi trường Python, sau đó mở lại ứng dụng."
        super().__init__()
        self.host = host
        self.worker = Worker(self)
        self.api = None
        self.events = None
        self.ready = False
        QSettings.setDefaultFormat(QSettings.Format.IniFormat)
        QSettings.setPath(
            QSettings.Format.IniFormat, QSettings.Scope.UserScope, str(Path(host.runtime_dir) / "gui-config")
        )
        self.page_size = 50
        self.limits = {}
        self.health = {}
        self.load_error = load_error
        self.last_health = None
        self.disconnected = False
        self.page = "dashboard"
        self.poll_tick = 0
        self.refresh_at = 0
        self.startup_error = None
        self.closing = False
        self.closed = False
        self.error_log = []
        self.shutdown_finished.connect(self.shutdown_done)
        self.appearance_path = Path(host.runtime_dir) / "desktop-appearance.json"
        appearance = {}
        try:
            if self.appearance_path.is_file() and self.appearance_path.stat().st_size < 4096:
                appearance = json.loads(self.appearance_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
        if not isinstance(appearance, dict):
            appearance = {}
        if type(appearance.get("font_size")) is not int:
            appearance["font_size"] = 14
        self.theme_name = appearance.get("theme", "dark")
        self.theme_name = self.theme_name if self.theme_name in ("dark", "light") else "dark"
        self.font_size = max(12, min(16, int(appearance["font_size"])))
        self.saved_appearance = self.theme_name, self.font_size
        self.collapsed = bool(appearance.get("collapsed", False))
        self.colors = DARK if self.theme_name == "dark" else LIGHT
        self.setWindowTitle("WiFi Sentinel AI")
        self.setWindowIcon(QIcon(str(Path(__file__).with_name("assets") / "sentinel.ico")))
        self.resize(1440, 960)
        self.setMinimumSize(1000, 680)
        shell = QWidget()
        shell.setObjectName("shell")
        self.setCentralWidget(shell)
        layout = QHBoxLayout(shell)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.sidebar = QFrame()
        self.sidebar.setObjectName("sidebar")
        self.side = QVBoxLayout(self.sidebar)
        self.side.setContentsMargins(12, 16, 12, 16)
        self.side.setSpacing(4)
        layout.addWidget(self.sidebar)
        brand = QHBoxLayout()
        brand.setContentsMargins(0, 0, 0, 0)
        brand.setSpacing(4)
        self.logo = QLabel()
        self.logo.setFixedSize(40, 40)
        self.logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.logo.setAccessibleName("WiFi Sentinel AI")
        self.brand = text("WiFi Sentinel AI", "brand")
        brand.addStretch()
        brand.addWidget(self.logo)
        brand.addWidget(self.brand, 0, Qt.AlignmentFlag.AlignVCenter)
        brand.addStretch()
        self.side.addLayout(brand)
        self.side.addSpacing(8)
        self.groups = []
        self.nav = {}
        for key, title, _ in PAGES:
            group = {"analysis": "Phân tích", "history": "Kiểm tra kết quả", "model": "Hệ thống"}.get(key)
            if group:
                self.groups.append(text(group, "eyebrow"))
                self.side.addWidget(self.groups[-1])
            nav = button(title, lambda name=key: self.navigate(name), key)
            nav.setProperty("nav", True)
            nav.setCheckable(True)
            nav.setIconSize(QSize(18, 18))
            nav.setToolTip(title)
            nav.setAccessibleName(title)
            self.nav[key] = nav
            self.side.addWidget(nav)
        self.side.addStretch()
        self.collapse = button("Thu gọn", self.toggle_sidebar, "collapse", "ghost")
        self.side.addWidget(self.collapse)
        right = QVBoxLayout()
        right.setContentsMargins(0, 0, 0, 0)
        right.setSpacing(0)
        layout.addLayout(right, 1)
        header = QFrame()
        header.setObjectName("topbar")
        header.setFixedHeight(52)
        bar = QHBoxLayout(header)
        bar.setContentsMargins(20, 0, 20, 0)
        bar.setSpacing(12)
        self.breadcrumb = text("", "title")
        bar.addWidget(self.breadcrumb)
        bar.addStretch()
        self.connection = text("Đang khởi động…", "muted")
        bar.addWidget(self.connection)
        self.ai = text("AI đang nạp", "muted")
        bar.addWidget(self.ai)
        self.theme_button = button("", self.toggle_theme, "sun")
        self.theme_button.setToolTip("Chuyển giao diện sáng / tối")
        bar.addWidget(self.theme_button)
        self.refresh_button = button("", self.refresh, "refresh")
        self.refresh_button.setToolTip("Làm mới trang hiện tại")
        bar.addWidget(self.refresh_button)
        right.addWidget(header)
        self.toast = QFrame()
        self.toast.setObjectName("toast")
        toast_box = QHBoxLayout(self.toast)
        toast_box.setContentsMargins(16, 9, 12, 9)
        self.toast_label = text("", wrap=True)
        toast_box.addWidget(self.toast_label, 1)
        toast_box.addWidget(button("", self.toast.hide, "close", "ghost"))
        self.toast.hide()
        right.addWidget(self.toast)
        self.toast_timer = QTimer(self.toast)
        self.toast_timer.setSingleShot(True)
        self.toast_timer.timeout.connect(self.toast.hide)
        self.stack = QStackedWidget()
        right.addWidget(self.stack, 1)
        self.pages = {}
        for key, _, kind in PAGES:
            page = kind(self)
            page.page_heading.hide()
            self.pages[key] = page
            self.stack.addWidget(page)
        self.apply_theme(self.theme_name)
        self.update_sidebar()
        self.navigate("dashboard")
        QShortcut(QKeySequence("Ctrl+R"), self, self.refresh)
        QShortcut(QKeySequence("Ctrl+="), self, lambda: self.zoom(1))
        QShortcut(QKeySequence("Ctrl+-"), self, lambda: self.zoom(-1))
        self.timer = QTimer(self)
        self.timer.setInterval(100)
        self.timer.timeout.connect(self.tick)
        self.timer.start()
        if load_error:
            # The shared backend requires this model at startup. Keep local help and images available.
            self.timer.stop()
            self.connection.setText("Dịch vụ chưa khởi động")
            self.ai.setText("AI Wi-Fi chưa nạp")
            self.pages["model"].info_failed(load_error)
            self.pages["model"].count.setText("Không thể đối chiếu thứ tự đặc trưng.")
            self.pages["model"].network_state.setText("Chưa kết nối dịch vụ AI mạng.")
            self.navigate("model")
            for key, nav in self.nav.items():
                nav.setEnabled(key == "model")
            self.refresh_button.setEnabled(False)
            self.notify(load_error, True)
        else:
            self.host.start()

    def zoom(self, delta):
        size = max(12, min(16, self.font_size + delta))
        if size != self.font_size:
            self.font_size = size
            self.apply_theme(self.theme_name, True)

    def apply_theme(self, name, save=False):
        self.theme_name = name
        self.colors = DARK if name == "dark" else LIGHT
        c = self.colors
        palette = QPalette()
        for role, key in (
            (QPalette.ColorRole.Window, "bg"),
            (QPalette.ColorRole.WindowText, "text"),
            (QPalette.ColorRole.Base, "inset"),
            (QPalette.ColorRole.AlternateBase, "panel"),
            (QPalette.ColorRole.Text, "text"),
            (QPalette.ColorRole.Button, "panel"),
            (QPalette.ColorRole.ButtonText, "text"),
            (QPalette.ColorRole.Highlight, "selected"),
            (QPalette.ColorRole.HighlightedText, "text"),
            (QPalette.ColorRole.ToolTipBase, "panel"),
            (QPalette.ColorRole.ToolTipText, "text"),
            (QPalette.ColorRole.Light, "line"),
            (QPalette.ColorRole.Mid, "line"),
            (QPalette.ColorRole.Dark, "bg"),
            (QPalette.ColorRole.Link, "accent"),
        ):
            palette.setColor(role, QColor(c[key]))
        palette.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text, QColor(c["muted"]))
        palette.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, QColor(c["muted"]))
        QApplication.instance().setPalette(palette)
        self.setStyleSheet(stylesheet(c, self.font_size))
        self.logo.setPixmap(icon("shield", c["accent"], 32).pixmap(32, 32))
        for control in self.findChildren(QPushButton):
            if control.property("nav"):
                continue
            glyph = control.property("glyph")
            if glyph:
                control.setIcon(
                    icon(
                        glyph,
                        "#ffffff" if control.property("variant") == "stop" else c["on"]
                        if control.property("variant") == "primary"
                        else c["bad"]
                        if control.property("variant") == "danger"
                        else c["muted"],
                    )
                )
        for key, nav in self.nav.items():
            nav.setIcon(icon(key, self.colors["accent"] if key == self.page else self.colors["muted"]))
        settings = self.pages["settings"]
        settings.theme.setCurrentIndex(settings.theme.findData(name))
        settings.font.setValue(self.font_size)
        self.update_sidebar()
        self.render_health()
        analysis = self.pages["analysis"]
        if analysis.job:
            analysis.heading.setStyleSheet("color:" + c[present_analysis(analysis.job).tone])
        self.toast_label.setStyleSheet("color:" + c["bad" if self.toast.property("error") else "text"])
        if save:
            return self.save_appearance()
        return True

    def save_appearance(self, *, sidebar_only=False):
        name, size = self.saved_appearance if sidebar_only else (self.theme_name, self.font_size)
        try:
            self.appearance_path.parent.mkdir(parents=True, exist_ok=True)
            part = self.appearance_path.with_suffix(".tmp")
            part.write_text(
                json.dumps(
                    {"theme": name, "font_size": size, "collapsed": self.collapsed}
                ),
                encoding="utf-8",
            )
            part.replace(self.appearance_path)
            self.saved_appearance = name, size
            self.pages["settings"].appearance_changed()
            return True
        except OSError as exc:
            self.error(exc)
            return False

    def toggle_theme(self):
        self.apply_theme("light" if self.theme_name == "dark" else "dark", True)

    def toggle_sidebar(self):
        self.collapsed = not self.collapsed
        self.update_sidebar()
        self.save_appearance(sidebar_only=True)

    def update_breadcrumb(self):
        self.breadcrumb.setText(PAGE_TITLES[self.page])
        self.breadcrumb.setToolTip(self.pages[self.page].accessibleDescription())
        self.render_health()

    def resizeEvent(self, event):
        if hasattr(self, "breadcrumb"):
            self.update_breadcrumb()
        super().resizeEvent(event)

    def update_sidebar(self):
        for group in self.groups:
            group.setVisible(not self.collapsed)
        width = max(228, self.brand.fontMetrics().horizontalAdvance(self.brand.text()) + 88,
                    max(nav.fontMetrics().horizontalAdvance(PAGE_TITLES[key]) + 92 for key, nav in self.nav.items()))
        self.sidebar.setFixedWidth(74 if self.collapsed else width)
        for key, title, _ in PAGES:
            self.nav[key].setText("" if self.collapsed else title)
        self.brand.setVisible(not self.collapsed)
        title = "Mở rộng" if self.collapsed else "Thu gọn"
        glyph = "expand" if self.collapsed else "collapse"
        self.collapse.setProperty("glyph", glyph)
        self.collapse.setIcon(icon(glyph, self.colors["muted"]))
        self.collapse.setText("" if self.collapsed else title)
        self.collapse.setAccessibleName(title)
        self.collapse.setToolTip(title)

    def sessions_deleted(self, keys):
        self.pages["dashboard"].refresh()
        self.pages["history"].refresh()
        self.pages["alerts"].discard_sessions(keys)
        self.pages["reports"].discard_sessions(keys)
        self.pages["live"].refresh()
        network = self.pages["network"]
        if network.job_id in keys:
            network.reset()

    def navigate(self, key):
        if self.load_error and key != "model":
            self.notify(self.load_error, True)
            return
        previous = self.page
        self.page = key
        self.stack.setCurrentWidget(self.pages[key])
        self.update_breadcrumb()
        if key != previous:
            self.nav[previous].setChecked(False)
            self.nav[previous].setIcon(icon(previous, self.colors["muted"]))
            self.nav[key].setIcon(icon(key, self.colors["accent"]))
        self.nav[key].setChecked(True)
        if key != previous and self.nav[previous].hasFocus():
            self.nav[key].setFocus(Qt.FocusReason.OtherFocusReason)
        self.refresh()

    def notify(self, message, error=False):
        self.toast.setProperty("error", error)
        self.toast_label.setText(str(message)[:1400])
        self.toast_label.setStyleSheet("color:" + self.colors["bad" if error else "text"])
        self.toast.show()
        self.toast_timer.start(12000 if error else 6000)

    def error(self, exc):
        message = str(exc)[:1500]
        self.error_log.append(message)
        self.error_log = self.error_log[-30:]
        logging.getLogger(__name__).warning("Yêu cầu desktop thất bại (%s)", type(exc).__name__)
        self.notify(message, True)

    def work(self, key, function, callback, on_error=None):
        if not self.ready or self.closing:
            return False
        return self.worker.submit(key, function, callback, on_error or self.error)

    def refresh(self):
        if self.ready and getattr(self, "disconnected", False):
            SentinelWindow.check_health(self)
        if self.ready:
            self.events.changed.clear()
            self.pages[self.page].refresh()
            self.refresh_at = self.poll_tick + 3

    def tick(self):
        if self.closing:
            return
        if not self.ready:
            if not self.host.ready:
                if self.host.error and self.host.error != self.startup_error:
                    self.timer.setInterval(1000)
                    self.startup_error = self.host.error
                    self.connection.setText("Dịch vụ chưa sẵn sàng")
                    self.notify(self.startup_error, True)
                return
            self.api = LocalClient(self.host.port)
            self.events = EventWatcher(self.host.port)
            self.ready = True
            # Results arrive by signal. Only coalesced WebSocket hints and health checks need a clock.
            self.timer.setTimerType(Qt.TimerType.PreciseTimer)
            self.timer.setInterval(1000)
            if self.page != "settings":
                self.pages["settings"].refresh()
            self.refresh()
        # Use the one-second Qt tick directly. Measuring wall time a second time
        # can accidentally skip a refresh when the previous callback ran late.
        if self.poll_tick % 5 == 0:
            SentinelWindow.check_health(self)
        if self.poll_tick >= self.refresh_at or self.events.changed.is_set():
            self.refresh()
        self.poll_tick += 1

    def check_health(self):
        self.work("health", lambda: self.api.get("/api/health"), self.health_received, lambda exc: self.health_failed(exc))

    def health_failed(self, exc):
        self.disconnected = True
        self.render_health()
        self.pages["settings"].update_health()
        self.error(exc)

    def health_received(self, value):
        reconnect = self.disconnected
        self.health = value
        self.last_health = datetime.now().strftime("%H:%M:%S")
        self.disconnected = False
        self.render_health()
        if self.page == "settings":
            self.pages["settings"].update_health()
        if reconnect:
            self.notify("Đã kết nối lại. Đang đọc dữ liệu mới…")
            self.refresh()

    def render_health(self):
        if not self.health and not self.disconnected:
            return
        healthy = self.health.get("status") == "ok" and not self.disconnected
        compact = self.width() < 1200
        if self.disconnected:
            stamp = " · " + self.last_health if self.last_health else ""
            self.connection.setText("Mất kết nối · dữ liệu cũ" + stamp)
            self.connection.setToolTip("Lần nhận trạng thái gần nhất" + stamp + ". Bấm Làm mới để thử lại.")
            self.ai.hide()
        else:
            self.connection.setText(("Đã kết nối" if compact else "Dịch vụ đã kết nối") if healthy else "Kiểm tra dịch vụ")
            self.connection.setToolTip("Lần nhận trạng thái dịch vụ gần nhất " + self.last_health)
            self.ai.show()
            self.ai.setText("AI Wi-Fi đã nạp" if self.health.get("model_loaded") else "AI Wi-Fi chưa nạp")
            self.ai.setToolTip("Trạng thái hiện tại của dịch vụ. Mở phiên để xem nhánh phân tích đã chạy.")
        style = "color:" + self.colors["good" if healthy else "warn"]
        if self.connection.styleSheet() != style:
            self.connection.setStyleSheet(style)

    def closeEvent(self, event):
        if self.closed:
            event.accept()
            return
        event.ignore()
        if self.closing:
            return
        if self.pages["live"].mode_changing:
            self.notify("Chờ USB đổi chế độ xong hoặc hủy hộp xác thực của hệ thống trước khi đóng.")
            return
        jobs = self.health.get("jobs") or {}
        if (jobs.get("stream_active") or jobs.get("admitted_uploads_and_jobs")) and not confirm(
            self, "Dừng tác vụ và đóng", "Có tác vụ đang hoạt động. Dừng tác vụ và đóng ứng dụng?"
        ):
            return
        self.closing = True
        self.pages["reports"].cancel()
        analysis = self.pages["analysis"]
        if analysis.transfer:
            analysis.transfer.cancel()
        for page in self.pages.values():
            for timer in page.findChildren(QTimer):
                timer.stop()
        self.notify("Đang dừng tác vụ và đóng dịch vụ local…")
        self.stack.setEnabled(False)

        def close_services():
            try:
                events_ok = self.events.close() if self.events else True
                host_ok = self.host.close()
                worker_ok = self.worker.close(5)
                ok = events_ok and host_ok and worker_ok
            except Exception:
                ok = False
            self.shutdown_finished.emit(ok)

        threading.Thread(target=close_services, name="qt-desktop-close", daemon=True).start()

    def shutdown_done(self, ok):
        if ok:
            self.closed = True
            self.timer.stop()
            self.close()
        else:
            self.closing = False
            self.stack.setEnabled(True)
            self.error(RuntimeError("Chưa xác nhận dọn sạch tác vụ. Hãy kiểm tra và thử đóng lại."))


def silence_atspi_warnings():
    """Drop Qt's at-spi text-event warnings, which are noise, not a fault.

    When an accessibility bus is running (QT_ACCESSIBILITY=1, or GNOME's
    toolkit-accessibility setting), Qt bridges every widget to AT-SPI. The
    bridge emits "Received text event for invalid interface" for widgets it
    looked up after the object was already replaced, and each one is printed to
    stderr by qWarning. The tool has no text-input widget that hits this, so
    the message carries no information about the app's state.
    """
    QLoggingCategory.setFilterRules("qt.accessibility.atspi.warning=false")


def run(runtime_dir, *, port=0, tshark=None):
    silence_atspi_warnings()
    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setStyle("Fusion")
    app.installEventFilter(StandardDialogStyle(app))
    app.setApplicationName("WiFi Sentinel AI")
    app.setFont(QFont("Segoe UI" if sys.platform == "win32" else "DejaVu Sans", 10))
    host = LocalRuntime(runtime_dir, port=port, tshark=tshark)
    window = SentinelWindow(host)
    window.show()
    try:
        app.exec()
    finally:
        host.close()
